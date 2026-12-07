//! Tier 1 Recovery: Cross-platform OS Trash / Recycle Bin parsing, `.DS_Store` Put-Back
//! reconstruction, Broomie audit-log 1-Click Undo correlation, and safe restore.

use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(unix)]
use std::ffi::CString;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local, NaiveDateTime, TimeZone, Utc};
use tempfile::Builder;

use crate::model::{
    AuditDeletionRef, AuditUndoSession, ConflictPolicy, EmptyTrashSummary, RecoveryError,
    RecoveryExportItemResult, RecoveryExportSummary, TrashEmptyError, TrashItem,
    TrashPermissionNotice, TrashScanReport,
};
use crate::safety::{
    available_space_bytes, numbered_filename, portable_name, validate_safe_restore_target,
    write_atomic_noclobber,
};

/// Actionable macOS guidance surfaced when `~/.Trash` rejects enumeration with `PermissionDenied`.
pub const MACOS_TRASH_FDA_HINT: &str = "macOS requires Full Disk Access to read ~/.Trash (clicking 'Allow' on standard folder prompts only grants Documents/Downloads/Desktop). Enable Broomie in System Settings -> Privacy & Security -> Full Disk Access, then quit and reopen Broomie.";

fn linux_trash_permission_hint(trash_dir: &Path) -> String {
    format!(
        "Insufficient permissions to read Trash directory {}. Check directory ownership and permissions.",
        trash_dir.display()
    )
}

/// Parsed Finder Put-Back attributes (`ptbL` / `ptbN`) from a macOS `.DS_Store` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DsStorePutBack {
    /// Put-back parent directory path (`ptbL`).
    pub ptb_l: Option<String>,
    /// Put-back original filename (`ptbN`).
    pub ptb_n: Option<String>,
}

/// Scans the current OS's standard user and mountpoint trash directories, returning all
/// accessible items alongside any non-fatal permission notices (such as missing macOS FDA).
pub fn scan_trash_items() -> Result<TrashScanReport, RecoveryError> {
    #[cfg(target_os = "linux")]
    {
        list_linux_trash_report()
    }
    #[cfg(target_os = "macos")]
    {
        list_macos_trash_report()
    }
    #[cfg(target_os = "windows")]
    {
        Ok(TrashScanReport {
            items: list_windows_trash()?,
            permission_notices: Vec::new(),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(TrashScanReport::default())
    }
}

/// Lists trash items discovered across the current OS's standard user and mountpoint trash
/// directories.
pub fn list_trash_items() -> Result<Vec<TrashItem>, RecoveryError> {
    Ok(scan_trash_items()?.items)
}

/// Scans explicit FreeDesktop Trash directories (`dirs`), skipping unreadable directories with
/// non-fatal [`TrashPermissionNotice`] entries rather than aborting the scan.
pub fn scan_linux_trash_roots(dirs: &[PathBuf]) -> Result<TrashScanReport, RecoveryError> {
    let mut seen = HashSet::new();
    let mut items = Vec::new();
    let mut permission_notices = Vec::new();
    for dir in dirs {
        let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        if !seen.insert(key) {
            continue;
        }
        match list_linux_trash_in_dir(dir) {
            Ok(sub) => items.extend(sub),
            Err(RecoveryError::PermissionDenied { path, hint }) => {
                tracing::debug!(
                    path = %path.display(),
                    "skipping Linux trash directory without permission"
                );
                permission_notices.push(TrashPermissionNotice { path, hint });
            }
            Err(err) => return Err(err),
        }
    }
    items.sort_by(|a, b| b.deleted_at.cmp(&a.deleted_at).then(a.name.cmp(&b.name)));
    Ok(TrashScanReport {
        items,
        permission_notices,
    })
}

/// Discovers Linux FreeDesktop Trash directories (`$XDG_DATA_HOME/Trash`, `~/.local/share/Trash`,
/// and mountpoint `.Trash-$UID` / `.Trash/$UID`).
#[cfg(target_os = "linux")]
pub fn list_linux_trash() -> Result<Vec<TrashItem>, RecoveryError> {
    Ok(list_linux_trash_report()?.items)
}

#[cfg(target_os = "linux")]
fn discover_linux_trash_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        dirs.push(PathBuf::from(xdg).join("Trash"));
    } else if let Some(base) = directories::BaseDirs::new() {
        dirs.push(base.home_dir().join(".local").join("share").join("Trash"));
    }

    let uid = nix::unistd::Uid::current().as_raw();
    if let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") {
        for line in mountinfo.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if let Some(mount_raw) = fields.get(4) {
                let mount = unescape_mountinfo_path(mount_raw);
                let dot_trash_uid = mount.join(format!(".Trash-{uid}"));
                if dot_trash_uid.is_dir() {
                    dirs.push(dot_trash_uid);
                }
                let shared_trash = mount.join(".Trash").join(uid.to_string());
                if shared_trash.is_dir() {
                    dirs.push(shared_trash);
                }
            }
        }
    }
    dirs
}

#[cfg(target_os = "linux")]
fn list_linux_trash_report() -> Result<TrashScanReport, RecoveryError> {
    scan_linux_trash_roots(&discover_linux_trash_dirs())
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo_path(raw: &str) -> PathBuf {
    let decoded = raw
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\");
    PathBuf::from(decoded)
}

/// Lists FreeDesktop Trash entries inside a specific `trash_dir` (containing `info/` and `files/`).
pub fn list_linux_trash_in_dir(trash_dir: &Path) -> Result<Vec<TrashItem>, RecoveryError> {
    let info_dir = trash_dir.join("info");
    match fs::metadata(&info_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(Vec::new()),
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return Err(RecoveryError::PermissionDenied {
                path: trash_dir.to_path_buf(),
                hint: linux_trash_permission_hint(trash_dir),
            });
        }
        Err(err) => return Err(RecoveryError::Io(err)),
    }

    let dir_entries = fs::read_dir(&info_dir).map_err(|err| {
        if err.kind() == ErrorKind::PermissionDenied {
            RecoveryError::PermissionDenied {
                path: trash_dir.to_path_buf(),
                hint: linux_trash_permission_hint(trash_dir),
            }
        } else {
            RecoveryError::Io(err)
        }
    })?;

    let mut items = Vec::new();
    for entry in dir_entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let info_path = entry.path();
        if info_path.extension().and_then(|s| s.to_str()) != Some("trashinfo") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&info_path) else {
            continue;
        };
        match parse_trashinfo(&content, trash_dir, &info_path) {
            Ok(item) => items.push(item),
            Err(err) => {
                tracing::debug!(path = %info_path.display(), error = %err, "skipping invalid trashinfo");
            }
        }
    }
    Ok(items)
}

/// Parses a FreeDesktop `.trashinfo` file and resolves the corresponding entry in `files/`.
pub fn parse_trashinfo(
    content: &str,
    trash_dir: &Path,
    info_path: &Path,
) -> Result<TrashItem, RecoveryError> {
    let mut in_section = false;
    let mut raw_path: Option<String> = None;
    let mut raw_date: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_section = trimmed == "[Trash Info]";
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("Path=") {
            raw_path = Some(val.to_string());
        } else if let Some(val) = trimmed.strip_prefix("DeletionDate=") {
            raw_date = Some(val.to_string());
        }
    }

    let encoded_path = raw_path
        .ok_or_else(|| RecoveryError::InvalidFormat("missing Path= in .trashinfo".to_string()))?;
    let decoded_path_str = percent_decode_utf8(&encoded_path)?;
    if decoded_path_str.contains('\0') {
        return Err(RecoveryError::PathTraversal(
            "null byte in .trashinfo Path=".to_string(),
        ));
    }

    let decoded_path = PathBuf::from(&decoded_path_str);
    // Reject explicit traversal segments inside untrusted trashinfo metadata.
    for comp in decoded_path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(RecoveryError::PathTraversal(format!(
                "parent traversal '..' in .trashinfo Path=: {decoded_path_str}"
            )));
        }
    }

    let original_path = if decoded_path.is_absolute() {
        decoded_path
    } else {
        let base = trash_dir.parent().unwrap_or_else(|| Path::new("/"));
        base.join(decoded_path)
    };

    let stem = info_path
        .file_stem()
        .ok_or_else(|| RecoveryError::InvalidFormat("missing .trashinfo file stem".to_string()))?;
    let trash_path = trash_dir.join("files").join(stem);
    let meta = fs::symlink_metadata(&trash_path).ok();
    let is_dir = meta.as_ref().is_some_and(fs::Metadata::is_dir);
    let size_bytes = meta.as_ref().map_or(0, |m| {
        if m.is_dir() {
            dir_size_bounded(&trash_path, 4096)
        } else {
            m.len()
        }
    });

    let deleted_at = raw_date.as_deref().and_then(parse_trashinfo_date);
    let name = original_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| stem.to_string_lossy().into_owned());

    Ok(TrashItem {
        id: format!("fd:{}", info_path.display()),
        name,
        trash_path,
        metadata_path: Some(info_path.to_path_buf()),
        original_path: Some(original_path),
        deleted_at,
        size_bytes,
        is_dir,
        source_trash_dir: trash_dir.to_path_buf(),
    })
}

/// Decodes RFC-3986 `%XX` percent-encoded strings into UTF-8.
pub fn percent_decode_utf8(input: &str) -> Result<String, RecoveryError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(RecoveryError::InvalidFormat(
                    "truncated percent-encoding in .trashinfo".to_string(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                RecoveryError::InvalidFormat("invalid hex digit in .trashinfo Path=".to_string())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                RecoveryError::InvalidFormat("invalid hex digit in .trashinfo Path=".to_string())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|e| RecoveryError::InvalidFormat(format!("non-UTF-8 .trashinfo Path=: {e}")))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_trashinfo_date(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S") {
        return Local
            .from_local_datetime(&naive)
            .single()
            .or_else(|| Local.from_local_datetime(&naive).earliest())
            .map(|dt| dt.with_timezone(&Utc));
    }
    None
}

/// Parses a Windows Recycle Bin `$I` binary metadata file (v1 544-byte fixed or v2 variable
/// length). Works cross-platform on raw bytes.
///
/// Returns `(original_size_bytes, deleted_at_utc, original_path)`.
pub fn parse_windows_recycle_i(
    bytes: &[u8],
) -> Result<(u64, Option<DateTime<Utc>>, PathBuf), RecoveryError> {
    if bytes.len() < 24 {
        return Err(RecoveryError::InvalidFormat(
            "Windows $I file shorter than 24-byte header".to_string(),
        ));
    }

    let version = u64::from_le_bytes(read_arr8(bytes, 0)?);
    let size_bytes = u64::from_le_bytes(read_arr8(bytes, 8)?);
    let filetime = u64::from_le_bytes(read_arr8(bytes, 16)?);
    let deleted_at = filetime_to_utc(filetime);

    let utf16_slice = match version {
        1 => {
            if bytes.len() < 544 {
                return Err(RecoveryError::InvalidFormat(
                    "Windows $I v1 file shorter than 544 bytes".to_string(),
                ));
            }
            &bytes[24..544]
        }
        2 => {
            if bytes.len() < 28 {
                return Err(RecoveryError::InvalidFormat(
                    "Windows $I v2 file missing path length".to_string(),
                ));
            }
            let char_count = u32::from_le_bytes(read_arr4(bytes, 24)?) as usize;
            let byte_len = char_count.checked_mul(2).ok_or_else(|| {
                RecoveryError::InvalidFormat("Windows $I path length overflow".to_string())
            })?;
            let end = 28usize.checked_add(byte_len).ok_or_else(|| {
                RecoveryError::InvalidFormat("Windows $I offset overflow".to_string())
            })?;
            if end > bytes.len() {
                return Err(RecoveryError::InvalidFormat(
                    "Windows $I v2 path extends past EOF".to_string(),
                ));
            }
            &bytes[28..end]
        }
        other => {
            return Err(RecoveryError::InvalidFormat(format!(
                "unsupported Windows $I version {other}"
            )));
        }
    };

    let mut units = Vec::with_capacity(utf16_slice.len() / 2);
    for chunk in utf16_slice.as_chunks::<2>().0 {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        units.push(code);
    }

    let path_str = String::from_utf16(&units)
        .map_err(|e| RecoveryError::InvalidFormat(format!("invalid UTF-16LE in $I: {e}")))?;
    if path_str.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "empty path in Windows $I".to_string(),
        ));
    }

    Ok((size_bytes, deleted_at, PathBuf::from(path_str)))
}

/// Converts a Windows `FILETIME` (100-ns intervals since 1601-01-01 UTC) into [`DateTime<Utc>`].
#[must_use]
pub fn filetime_to_utc(filetime: u64) -> Option<DateTime<Utc>> {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if filetime < EPOCH_DIFF_100NS {
        return None;
    }
    let unix_100ns = filetime - EPOCH_DIFF_100NS;
    let secs = i64::try_from(unix_100ns / 10_000_000).ok()?;
    let nanos = u32::try_from((unix_100ns % 10_000_000) * 100).ok()?;
    DateTime::from_timestamp(secs, nanos)
}

/// Lists Windows `$I`/`$R` Recycle Bin pairs inside a specific SID directory.
pub fn list_windows_trash_in_dir(sid_dir: &Path) -> Result<Vec<TrashItem>, RecoveryError> {
    if !sid_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for entry in fs::read_dir(sid_dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        let Some(suffix) = fname_str.strip_prefix("$I") else {
            continue;
        };
        let info_path = entry.path();
        let Ok(bytes) = fs::read(&info_path) else {
            continue;
        };
        let Ok((size_bytes, deleted_at, orig_path)) = parse_windows_recycle_i(&bytes) else {
            continue;
        };
        let trash_path = sid_dir.join(format!("$R{suffix}"));
        let is_dir = fs::symlink_metadata(&trash_path)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        let orig_str = orig_path.to_string_lossy();
        let name = orig_str
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| suffix.to_string());

        items.push(TrashItem {
            id: format!("win:{}", info_path.display()),
            name,
            trash_path,
            metadata_path: Some(info_path),
            original_path: Some(orig_path),
            deleted_at,
            size_bytes,
            is_dir,
            source_trash_dir: sid_dir.to_path_buf(),
        });
    }
    Ok(items)
}

#[cfg(target_os = "windows")]
fn discover_windows_sid_dirs() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

    let mut sid_dirs = Vec::new();
    // SAFETY: `GetLogicalDrives` takes no pointers and returns a bitmask of mounted drive letters.
    let mask = unsafe { GetLogicalDrives() };
    for idx in 0..26u32 {
        if (mask & (1u32 << idx)) == 0 {
            continue;
        }
        let letter = char::from(b'A' + u8::try_from(idx).unwrap_or(0));
        let recycle_root = PathBuf::from(format!("{letter}:\\$Recycle.Bin"));
        if !recycle_root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&recycle_root) else {
            continue;
        };
        for sid in entries.flatten() {
            let path = sid.path();
            if path.is_dir() {
                sid_dirs.push(path);
            }
        }
    }
    sid_dirs
}

#[cfg(target_os = "windows")]
fn list_windows_trash() -> Result<Vec<TrashItem>, RecoveryError> {
    let mut items = Vec::new();
    for path in discover_windows_sid_dirs() {
        if let Ok(mut sub) = list_windows_trash_in_dir(&path) {
            items.append(&mut sub);
        }
    }
    items.sort_by(|a, b| b.deleted_at.cmp(&a.deleted_at).then(a.name.cmp(&b.name)));
    Ok(items)
}

/// Parses a macOS `.DS_Store` (`Bud1` Buddy Allocator + `DSDB` B-tree) binary blob and extracts
/// `ptbL` (Put Back Location) and `ptbN` (Put Back Name) metadata keyed by Trash filename.
pub fn parse_ds_store(bytes: &[u8]) -> Result<BTreeMap<String, DsStorePutBack>, RecoveryError> {
    if bytes.len() < 36 {
        return Err(RecoveryError::InvalidFormat(
            ".DS_Store shorter than 36-byte header".to_string(),
        ));
    }
    if &bytes[0..4] != b"\x00\x00\x00\x01" || &bytes[4..8] != b"Bud1" {
        return Err(RecoveryError::InvalidFormat(
            "missing Bud1 magic in .DS_Store".to_string(),
        ));
    }

    let root_off = u32::from_be_bytes(read_arr4_be(bytes, 8)?) as usize;
    let root_size = u32::from_be_bytes(read_arr4_be(bytes, 12)?) as usize;
    let root_off_dup = u32::from_be_bytes(read_arr4_be(bytes, 16)?) as usize;
    if root_off != root_off_dup {
        return Err(RecoveryError::InvalidFormat(
            ".DS_Store Bud1 root offset mismatch".to_string(),
        ));
    }

    // Buddy allocator offsets are relative to offset 4 (start of `Bud1`).
    let root_start = root_off.checked_add(4).ok_or_else(|| {
        RecoveryError::InvalidFormat(".DS_Store root offset overflow".to_string())
    })?;
    let root_end = root_start
        .checked_add(root_size)
        .ok_or_else(|| RecoveryError::InvalidFormat(".DS_Store root size overflow".to_string()))?;
    if root_end > bytes.len() || root_size < 8 {
        return Err(RecoveryError::InvalidFormat(
            ".DS_Store root block out of bounds".to_string(),
        ));
    }
    let root = &bytes[root_start..root_end];

    let num_blocks = u32::from_be_bytes(read_arr4_be(root, 0)?) as usize;
    // Skip `unknown` at offset 4..8.
    let mut blocks: Vec<(usize, usize)> = Vec::with_capacity(num_blocks.min(4096));
    let raw_addrs_end = 8usize
        .checked_add(num_blocks.saturating_mul(4))
        .ok_or_else(|| {
            RecoveryError::InvalidFormat(".DS_Store block table overflow".to_string())
        })?;
    if raw_addrs_end > root.len() {
        return Err(RecoveryError::InvalidFormat(
            ".DS_Store block address table truncated".to_string(),
        ));
    }
    for i in 0..num_blocks {
        let addr = u32::from_be_bytes(read_arr4_be(root, 8 + i * 4)?);
        if addr == 0 {
            blocks.push((0, 0));
        } else {
            let shift = addr & 0x1F;
            let blk_off = (addr & !0x1F) as usize + 4;
            let blk_len = 1usize.checked_shl(shift).unwrap_or(0);
            blocks.push((blk_off, blk_len));
        }
    }

    // Standard Buddy Allocator pads the address directory to multiples of 256 u32 entries.
    let padded_slots = if num_blocks == 0 {
        256usize
    } else {
        num_blocks.div_ceil(256) * 256
    };
    let padded_toc_off = 8usize.saturating_add(padded_slots.saturating_mul(4));
    let toc_off = if padded_toc_off + 4 <= root.len() {
        padded_toc_off
    } else {
        raw_addrs_end
    };

    if toc_off + 4 > root.len() {
        return Err(RecoveryError::InvalidFormat(
            ".DS_Store missing TOC count".to_string(),
        ));
    }
    let toc_count = u32::from_be_bytes(read_arr4_be(root, toc_off)?) as usize;
    let mut cursor = toc_off + 4;
    let mut dsdb_block_id: Option<usize> = None;

    for _ in 0..toc_count.min(256) {
        if cursor >= root.len() {
            break;
        }
        let name_len = usize::from(root[cursor]);
        cursor += 1;
        if cursor + name_len + 4 > root.len() {
            return Err(RecoveryError::InvalidFormat(
                ".DS_Store truncated TOC entry".to_string(),
            ));
        }
        let name = &root[cursor..cursor + name_len];
        cursor += name_len;
        let block_id = u32::from_be_bytes(read_arr4_be(root, cursor)?) as usize;
        cursor += 4;
        if name == b"DSDB" {
            dsdb_block_id = Some(block_id);
        }
    }

    let Some(dsdb_id) = dsdb_block_id else {
        return Ok(BTreeMap::new());
    };
    let dsdb_slice = get_bud_block(bytes, &blocks, dsdb_id)?;
    if dsdb_slice.len() < 20 {
        return Err(RecoveryError::InvalidFormat(
            ".DS_Store DSDB header shorter than 20 bytes".to_string(),
        ));
    }
    let root_node_id = u32::from_be_bytes(read_arr4_be(dsdb_slice, 0)?) as usize;
    let _tree_height = u32::from_be_bytes(read_arr4_be(dsdb_slice, 4)?);
    let _num_records = u32::from_be_bytes(read_arr4_be(dsdb_slice, 8)?);
    let num_nodes = u32::from_be_bytes(read_arr4_be(dsdb_slice, 12)?) as usize;

    let mut result: BTreeMap<String, DsStorePutBack> = BTreeMap::new();
    let mut stack = vec![root_node_id];
    let mut visited = HashSet::new();
    let max_visits = num_nodes.max(1).saturating_add(16).min(65_536);

    while let Some(node_id) = stack.pop() {
        if visited.len() >= max_visits || !visited.insert(node_id) {
            continue;
        }
        let node = get_bud_block(bytes, &blocks, node_id)?;
        if node.len() < 8 {
            continue;
        }
        let next_mode = u32::from_be_bytes(read_arr4_be(node, 0)?);
        let count = u32::from_be_bytes(read_arr4_be(node, 4)?) as usize;
        let is_internal = next_mode != 0;
        let mut pos = 8usize;

        for _ in 0..count.min(4096) {
            if is_internal {
                if pos + 4 > node.len() {
                    break;
                }
                let child_id = u32::from_be_bytes(read_arr4_be(node, pos)?) as usize;
                pos += 4;
                stack.push(child_id);
            }
            let Some((filename, struct_id, value, next_pos)) = parse_ds_record(node, pos) else {
                break;
            };
            pos = next_pos;

            if &struct_id == b"ptbL"
                && let Some(s) = value
            {
                result.entry(filename).or_default().ptb_l = Some(s);
            } else if &struct_id == b"ptbN"
                && let Some(s) = value
            {
                result.entry(filename).or_default().ptb_n = Some(s);
            }
        }

        if is_internal {
            stack.push(next_mode as usize);
        }
    }

    Ok(result)
}

fn get_bud_block<'a>(
    bytes: &'a [u8],
    blocks: &[(usize, usize)],
    block_id: usize,
) -> Result<&'a [u8], RecoveryError> {
    let &(off, len) = blocks.get(block_id).ok_or_else(|| {
        RecoveryError::InvalidFormat(format!(".DS_Store invalid block id {block_id}"))
    })?;
    let end = off.checked_add(len).ok_or_else(|| {
        RecoveryError::InvalidFormat(".DS_Store block range overflow".to_string())
    })?;
    if len == 0 || end > bytes.len() {
        return Err(RecoveryError::InvalidFormat(format!(
            ".DS_Store block {block_id} out of bounds"
        )));
    }
    Ok(&bytes[off..end])
}

fn parse_ds_record(node: &[u8], start: usize) -> Option<(String, [u8; 4], Option<String>, usize)> {
    let mut pos = start;
    let name_chars = u32::from_be_bytes(read_arr4_be(node, pos).ok()?) as usize;
    pos += 4;
    let name_bytes = name_chars.checked_mul(2)?;
    if pos + name_bytes + 8 > node.len() {
        return None;
    }
    let filename = decode_utf16be(&node[pos..pos + name_bytes])?;
    pos += name_bytes;

    let struct_id = read_arr4_be(node, pos).ok()?;
    pos += 4;
    let data_type = read_arr4_be(node, pos).ok()?;
    pos += 4;

    let (val_str, next_pos) = match &data_type {
        b"ustr" => {
            let char_len = u32::from_be_bytes(read_arr4_be(node, pos).ok()?) as usize;
            pos += 4;
            let byte_len = char_len.checked_mul(2)?;
            if pos + byte_len > node.len() {
                return None;
            }
            let s = decode_utf16be(&node[pos..pos + byte_len]);
            (s, pos + byte_len)
        }
        b"blob" => {
            let byte_len = u32::from_be_bytes(read_arr4_be(node, pos).ok()?) as usize;
            pos += 4;
            if pos + byte_len > node.len() {
                return None;
            }
            (None, pos + byte_len)
        }
        b"long" | b"shor" | b"type" => {
            if pos + 4 > node.len() {
                return None;
            }
            (None, pos + 4)
        }
        b"comp" | b"dutc" => {
            if pos + 8 > node.len() {
                return None;
            }
            (None, pos + 8)
        }
        b"bool" => {
            if pos + 1 > node.len() {
                return None;
            }
            (None, pos + 1)
        }
        _ => return None,
    };

    Some((filename, struct_id, val_str, next_pos))
}

fn decode_utf16be(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

/// Lists macOS Trash entries in `trash_dir`, enriching original paths using `.DS_Store`
/// `ptbL`/`ptbN` Finder Put-Back records when available.
pub fn list_macos_trash_in_dir(trash_dir: &Path) -> Result<Vec<TrashItem>, RecoveryError> {
    match fs::metadata(trash_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(Vec::new()),
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return Err(RecoveryError::PermissionDenied {
                path: trash_dir.to_path_buf(),
                hint: MACOS_TRASH_FDA_HINT.to_string(),
            });
        }
        Err(err) => return Err(RecoveryError::Io(err)),
    }
    let ds_store_path = trash_dir.join(".DS_Store");
    let put_backs = if ds_store_path.is_file() {
        fs::read(&ds_store_path)
            .ok()
            .and_then(|b| parse_ds_store(&b).ok())
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };

    let mut items = Vec::new();
    let dir_entries = fs::read_dir(trash_dir).map_err(|err| {
        if err.kind() == ErrorKind::PermissionDenied {
            RecoveryError::PermissionDenied {
                path: trash_dir.to_path_buf(),
                hint: MACOS_TRASH_FDA_HINT.to_string(),
            }
        } else {
            RecoveryError::Io(err)
        }
    })?;
    for entry in dir_entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy().into_owned();
        if fname_str == ".DS_Store" || fname_str == "." || fname_str == ".." {
            continue;
        }
        let trash_path = entry.path();
        let meta = fs::symlink_metadata(&trash_path).ok();
        let is_dir = meta.as_ref().is_some_and(fs::Metadata::is_dir);
        let size_bytes = meta.as_ref().map_or(0, |m| {
            if m.is_dir() {
                dir_size_bounded(&trash_path, 4096)
            } else {
                m.len()
            }
        });
        let deleted_at = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from);

        let original_path = put_backs.get(&fname_str).and_then(|pb| {
            let parent = pb.ptb_l.as_deref()?;
            let leaf = pb.ptb_n.as_deref().unwrap_or(&fname_str);
            let normalized_parent = if parent.starts_with('/') {
                PathBuf::from(parent)
            } else {
                PathBuf::from("/").join(parent)
            };
            Some(normalized_parent.join(leaf))
        });

        let display_name = put_backs
            .get(&fname_str)
            .and_then(|pb| pb.ptb_n.clone())
            .unwrap_or(fname_str);

        items.push(TrashItem {
            id: format!("macos:{}", trash_path.display()),
            name: display_name,
            trash_path,
            metadata_path: None,
            original_path,
            deleted_at,
            size_bytes,
            is_dir,
            source_trash_dir: trash_dir.to_path_buf(),
        });
    }
    Ok(items)
}

/// Scans explicit macOS Trash roots (`home_trash` such as `~/.Trash` plus `/Volumes/*/.Trashes/<uid>`),
/// returning any readable items and surfacing `PermissionDenied` on `home_trash` as a non-fatal
/// [`TrashPermissionNotice`] rather than failing the scan.
pub fn scan_macos_trash_roots(
    home_trash: Option<&Path>,
    volume_trashes: &[PathBuf],
) -> Result<TrashScanReport, RecoveryError> {
    let mut items = Vec::new();
    let mut permission_notices = Vec::new();

    if let Some(home_dir_trash) = home_trash {
        match list_macos_trash_in_dir(home_dir_trash) {
            Ok(home_items) => items.extend(home_items),
            Err(RecoveryError::PermissionDenied { path, hint }) => {
                tracing::debug!(
                    path = %path.display(),
                    "skipping macOS user Trash directory without Full Disk Access"
                );
                permission_notices.push(TrashPermissionNotice { path, hint });
            }
            Err(err) => return Err(err),
        }
    }

    for vol_trash in volume_trashes {
        match list_macos_trash_in_dir(vol_trash) {
            Ok(mut vol_items) => items.append(&mut vol_items),
            Err(RecoveryError::PermissionDenied { path, .. }) => {
                tracing::debug!(
                    path = %path.display(),
                    "skipping macOS volume trash directory without permission"
                );
            }
            Err(err) => return Err(err),
        }
    }

    items.sort_by(|a, b| b.deleted_at.cmp(&a.deleted_at).then(a.name.cmp(&b.name)));
    Ok(TrashScanReport {
        items,
        permission_notices,
    })
}

#[cfg(target_os = "macos")]
fn discover_macos_trash_dirs() -> (Option<PathBuf>, Vec<PathBuf>) {
    let home_trash = directories::BaseDirs::new().map(|base| base.home_dir().join(".Trash"));
    let uid = nix::unistd::Uid::current().as_raw();
    let mut volume_trashes = Vec::new();
    if let Ok(vols) = fs::read_dir("/Volumes") {
        for v in vols.flatten() {
            let t = v.path().join(".Trashes").join(uid.to_string());
            if t.is_dir() {
                volume_trashes.push(t);
            }
        }
    }
    (home_trash, volume_trashes)
}

#[cfg(target_os = "macos")]
fn list_macos_trash_report() -> Result<TrashScanReport, RecoveryError> {
    let (home_trash, volume_trashes) = discover_macos_trash_dirs();
    scan_macos_trash_roots(home_trash.as_deref(), &volume_trashes)
}

/// Groups Broomie `"Trash"` / `"Trashed"` audit records by `session_id` and correlates them with
/// live OS [`TrashItem`] entries for 1-Click Undo.
#[must_use]
pub fn correlate_audit_undo_sessions(
    audit_records: &[AuditDeletionRef],
    trash_items: &[TrashItem],
) -> Vec<AuditUndoSession> {
    let mut by_orig_path: HashMap<PathBuf, Vec<&TrashItem>> = HashMap::new();
    for item in trash_items {
        if let Some(orig) = &item.original_path {
            by_orig_path.entry(orig.clone()).or_default().push(item);
        }
    }

    let mut sessions_map: HashMap<String, Vec<&AuditDeletionRef>> = HashMap::new();
    for rec in audit_records {
        if rec.deletion_mode.eq_ignore_ascii_case("Trash")
            && rec.outcome.eq_ignore_ascii_case("Trashed")
        {
            sessions_map
                .entry(rec.session_id.clone())
                .or_default()
                .push(rec);
        }
    }

    let mut sessions = Vec::with_capacity(sessions_map.len());
    for (session_id, recs) in sessions_map {
        let mut cleaner_set = HashSet::new();
        let mut cleaner_ids = Vec::new();
        let mut latest_ts = recs.first().map_or(DateTime::UNIX_EPOCH, |r| r.timestamp);
        let mut matched_items = Vec::new();
        let mut used_trash_ids = HashSet::new();
        let mut unmatched_paths = Vec::new();
        let mut total_bytes = 0u64;

        for rec in recs {
            if cleaner_set.insert(rec.cleaner_id.clone()) {
                cleaner_ids.push(rec.cleaner_id.clone());
            }
            if rec.timestamp > latest_ts {
                latest_ts = rec.timestamp;
            }

            let rec_path = PathBuf::from(&rec.path);
            let mut matched: Option<&TrashItem> = None;

            if let Some(candidates) = by_orig_path.get(&rec_path) {
                matched = candidates
                    .iter()
                    .copied()
                    .find(|item| !used_trash_ids.contains(&item.id));
            }

            // Fallback match by filename + size when OS trash lacks original path (e.g. macOS without .DS_Store).
            if matched.is_none()
                && let Some(fname) = rec_path.file_name().map(|s| s.to_string_lossy())
            {
                matched = trash_items.iter().find(|item| {
                    !used_trash_ids.contains(&item.id)
                        && item.original_path.is_none()
                        && item.name == fname.as_ref()
                        && (rec.size_bytes == 0 || item.size_bytes == rec.size_bytes)
                });
            }

            if let Some(item) = matched {
                used_trash_ids.insert(item.id.clone());
                total_bytes = total_bytes.saturating_add(item.size_bytes);
                matched_items.push(item.clone());
            } else {
                unmatched_paths.push(rec.path.clone());
            }
        }

        sessions.push(AuditUndoSession {
            session_id,
            cleaner_ids,
            timestamp: latest_ts,
            matched_items,
            unmatched_paths,
            total_bytes,
        });
    }

    sessions.sort_by(|a, b| {
        b.timestamp
            .cmp(&a.timestamp)
            .then(a.session_id.cmp(&b.session_id))
    });
    sessions
}

/// Restores selected [`TrashItem`]s either back to their recorded `original_path` or into a
/// custom `dest_dir`, enforcing path traversal guards, forbidden prefix protection, and
/// no-clobber conflict resolution.
pub fn restore_trash_items(
    items: &[TrashItem],
    dest_dir: Option<&Path>,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<RecoveryExportSummary, RecoveryError> {
    let custom_dest = if let Some(dir) = dest_dir {
        Some(validate_safe_restore_target(dir, forbidden_prefixes)?)
    } else {
        None
    };

    let mut summary = RecoveryExportSummary {
        total_requested: items.len(),
        succeeded: 0,
        skipped: 0,
        failed: 0,
        bytes_written: 0,
        dry_run,
        items: Vec::with_capacity(items.len()),
    };

    for item in items {
        let result = restore_single_trash_item(
            item,
            custom_dest.as_deref(),
            conflict_policy,
            dry_run,
            forbidden_prefixes,
        );
        match result {
            Ok(entry) => {
                if entry.skipped {
                    summary.skipped += 1;
                } else {
                    summary.succeeded += 1;
                    summary.bytes_written =
                        summary.bytes_written.saturating_add(entry.bytes_written);
                }
                summary.items.push(entry);
            }
            Err(err) => {
                summary.failed += 1;
                summary.items.push(RecoveryExportItemResult {
                    candidate_id: None,
                    label: item.name.clone(),
                    source_desc: item.trash_path.display().to_string(),
                    destination: None,
                    bytes_written: 0,
                    skipped: false,
                    dry_run,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(summary)
}

fn restore_single_trash_item(
    item: &TrashItem,
    custom_dest: Option<&Path>,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<RecoveryExportItemResult, RecoveryError> {
    restore_single_trash_item_with_space(
        item,
        custom_dest,
        conflict_policy,
        dry_run,
        forbidden_prefixes,
        available_space_bytes,
    )
}

fn restore_single_trash_item_with_space<F>(
    item: &TrashItem,
    custom_dest: Option<&Path>,
    conflict_policy: ConflictPolicy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
    space_probe: F,
) -> Result<RecoveryExportItemResult, RecoveryError>
where
    F: FnOnce(&Path) -> Result<u64, RecoveryError>,
{
    let meta = fs::symlink_metadata(&item.trash_path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            RecoveryError::NotFound(format!(
                "trashed payload missing: {}",
                item.trash_path.display()
            ))
        } else {
            RecoveryError::Io(err)
        }
    })?;

    let raw_target = if let Some(dir) = custom_dest {
        dir.join(portable_name(&item.name))
    } else {
        let orig = item
            .original_path
            .as_ref()
            .ok_or_else(|| RecoveryError::UnsafeTargetPath {
                path: item.trash_path.clone(),
                reason: "trash entry has no original path; choose a custom destination folder"
                    .to_string(),
            })?;
        let safe_orig = validate_safe_restore_target(orig, forbidden_prefixes)?;
        let parent = safe_orig
            .parent()
            .ok_or_else(|| RecoveryError::UnsafeTargetPath {
                path: safe_orig.clone(),
                reason: "original path has no parent directory".to_string(),
            })?;
        let leaf = safe_orig
            .file_name()
            .map(|n| portable_name(&n.to_string_lossy()))
            .unwrap_or_else(|| portable_name(&item.name));
        parent.join(leaf)
    };

    let target = validate_safe_restore_target(&raw_target, forbidden_prefixes)?;
    let target_parent = target
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: target.clone(),
            reason: "target has no parent directory".to_string(),
        })?;
    let base_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| portable_name(&item.name));

    let bytes_est = if meta.is_dir() {
        item.size_bytes
            .max(dir_size_bounded(&item.trash_path, 4096))
    } else {
        meta.len()
    };

    if dry_run {
        let final_target = resolve_target_path(target_parent, &base_name, conflict_policy)?;
        let Some(final_target) = final_target else {
            return Ok(RecoveryExportItemResult {
                candidate_id: None,
                label: item.name.clone(),
                source_desc: item.trash_path.display().to_string(),
                destination: Some(target),
                bytes_written: 0,
                skipped: true,
                dry_run: true,
                error: None,
            });
        };
        return Ok(RecoveryExportItemResult {
            candidate_id: None,
            label: item.name.clone(),
            source_desc: item.trash_path.display().to_string(),
            destination: Some(final_target),
            bytes_written: bytes_est,
            skipped: false,
            dry_run: true,
            error: None,
        });
    }

    fs::create_dir_all(target_parent)?;

    // Attempt same-filesystem atomic no-clobber move BEFORE checking free space so zero-space
    // same-FS restores succeed even on low-free-space drives.
    if let Some(outcome) = try_move_same_fs_noclobber(
        &item.trash_path,
        target_parent,
        &base_name,
        meta.is_dir(),
        conflict_policy,
    )? {
        return finish_restore_outcome(item, outcome, bytes_est, true);
    }

    if matches!(conflict_policy, ConflictPolicy::Skip) && path_exists_nofollow(&target) {
        return finish_restore_outcome(item, MoveOutcome::Skipped(target), bytes_est, false);
    }

    if let Ok(avail) = space_probe(target_parent)
        && avail < bytes_est
    {
        return Err(RecoveryError::InsufficientSpace {
            required: bytes_est,
            available: avail,
        });
    }

    let (outcome, payload_fully_moved) = if meta.is_dir() {
        move_dir_cross_fs_noclobber(&item.trash_path, target_parent, &base_name, conflict_policy)?
    } else {
        let outcome = move_file_cross_fs_noclobber(
            &item.trash_path,
            target_parent,
            &base_name,
            conflict_policy,
        )?;
        let moved = matches!(outcome, MoveOutcome::Moved(_));
        (outcome, moved)
    };

    finish_restore_outcome(item, outcome, bytes_est, payload_fully_moved)
}

fn finish_restore_outcome(
    item: &TrashItem,
    outcome: MoveOutcome,
    bytes_est: u64,
    payload_fully_moved: bool,
) -> Result<RecoveryExportItemResult, RecoveryError> {
    match outcome {
        MoveOutcome::Skipped(existing_path) => Ok(RecoveryExportItemResult {
            candidate_id: None,
            label: item.name.clone(),
            source_desc: item.trash_path.display().to_string(),
            destination: Some(existing_path),
            bytes_written: 0,
            skipped: true,
            dry_run: false,
            error: None,
        }),
        MoveOutcome::Moved(restored_path) => {
            // Clean up corresponding metadata file (`.trashinfo` or `$I`) only if the trashed
            // payload was completely moved out of trash.
            if payload_fully_moved
                && !path_exists_nofollow(&item.trash_path)
                && let Some(meta_path) = &item.metadata_path
                && meta_path.exists()
                && let Err(err) = fs::remove_file(meta_path)
            {
                tracing::debug!(path = %meta_path.display(), error = %err, "failed to remove trash metadata");
            }
            Ok(RecoveryExportItemResult {
                candidate_id: None,
                label: item.name.clone(),
                source_desc: item.trash_path.display().to_string(),
                destination: Some(restored_path),
                bytes_written: bytes_est,
                skipped: false,
                dry_run: false,
                error: None,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MoveOutcome {
    Moved(PathBuf),
    Skipped(PathBuf),
}

enum SameFsAttempt {
    Moved,
    TargetExists,
    FallbackCrossOrCopy,
}

fn path_exists_nofollow(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == ErrorKind::NotFound)
}

fn resolve_target_path(
    parent: &Path,
    base_name: &str,
    policy: ConflictPolicy,
) -> Result<Option<PathBuf>, RecoveryError> {
    let candidate = parent.join(base_name);
    if !path_exists_nofollow(&candidate) {
        return Ok(Some(candidate));
    }
    match policy {
        ConflictPolicy::Skip => Ok(None),
        ConflictPolicy::Rename => {
            for attempt in 1..=10_000u32 {
                let alt = parent.join(numbered_filename(base_name, attempt));
                if !path_exists_nofollow(&alt) {
                    return Ok(Some(alt));
                }
            }
            Err(RecoveryError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                format!("too many existing files named {base_name}"),
            )))
        }
    }
}

fn try_move_same_fs_noclobber(
    src: &Path,
    dest_dir: &Path,
    base_name: &str,
    is_dir: bool,
    policy: ConflictPolicy,
) -> Result<Option<MoveOutcome>, RecoveryError> {
    for attempt in 0..=10_000u32 {
        let candidate = dest_dir.join(numbered_filename(base_name, attempt));
        match try_atomic_same_fs_single(src, dest_dir, &candidate, is_dir)? {
            SameFsAttempt::Moved => return Ok(Some(MoveOutcome::Moved(candidate))),
            SameFsAttempt::TargetExists => match policy {
                ConflictPolicy::Skip => return Ok(Some(MoveOutcome::Skipped(candidate))),
                ConflictPolicy::Rename => continue,
            },
            SameFsAttempt::FallbackCrossOrCopy => return Ok(None),
        }
    }

    Err(RecoveryError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        format!("too many existing files named {base_name}"),
    )))
}

fn try_atomic_same_fs_single(
    src: &Path,
    dest_dir: &Path,
    candidate: &Path,
    is_dir: bool,
) -> Result<SameFsAttempt, RecoveryError> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let _ = dest_dir;
        match nix::fcntl::renameat2(
            nix::fcntl::AT_FDCWD,
            src,
            nix::fcntl::AT_FDCWD,
            candidate,
            nix::fcntl::RenameFlags::RENAME_NOREPLACE,
        ) {
            Ok(()) => Ok(SameFsAttempt::Moved),
            Err(nix::errno::Errno::EEXIST) => Ok(SameFsAttempt::TargetExists),
            Err(nix::errno::Errno::EXDEV) => Ok(SameFsAttempt::FallbackCrossOrCopy),
            Err(
                nix::errno::Errno::ENOSYS
                | nix::errno::Errno::EINVAL
                | nix::errno::Errno::EOPNOTSUPP,
            ) => {
                if !is_dir {
                    hard_link_then_unlink(src, candidate)
                } else {
                    Ok(SameFsAttempt::FallbackCrossOrCopy)
                }
            }
            Err(err) => Err(RecoveryError::Io(std::io::Error::from_raw_os_error(
                err as i32,
            ))),
        }
    }

    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        if !is_dir {
            hard_link_then_unlink(src, candidate)
        } else if same_filesystem_dev(src, dest_dir) {
            if path_exists_nofollow(candidate) {
                return Ok(SameFsAttempt::TargetExists);
            }
            match fs::rename(src, candidate) {
                Ok(()) => Ok(SameFsAttempt::Moved),
                Err(_) if path_exists_nofollow(candidate) => Ok(SameFsAttempt::TargetExists),
                Err(_) => Ok(SameFsAttempt::FallbackCrossOrCopy),
            }
        } else {
            let _ = candidate;
            Ok(SameFsAttempt::FallbackCrossOrCopy)
        }
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn volume_serials_match(a: Option<u32>, b: Option<u32>) -> bool {
    matches!((a, b), (Some(sa), Some(sb)) if sa != 0 && sa == sb)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn ensure_trailing_backslash(path: &str) -> String {
    if path.ends_with('\\') || path.ends_with('/') {
        path.to_string()
    } else {
        format!("{path}\\")
    }
}

#[cfg(windows)]
fn windows_volume_serial_number(path: &Path) -> Option<u32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};

    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    let mut vol_buf = vec![0u16; 260];
    // SAFETY: `wide_path` is null-terminated UTF-16 and `vol_buf` has capacity 260 `u16`.
    let ok_path = unsafe {
        GetVolumePathNameW(
            wide_path.as_ptr(),
            vol_buf.as_mut_ptr(),
            u32::try_from(vol_buf.len()).unwrap_or(260),
        )
    };
    if ok_path == 0 {
        return None;
    }
    let len = vol_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(vol_buf.len());
    let vol_root = ensure_trailing_backslash(&String::from_utf16_lossy(&vol_buf[..len]));
    let mut wide_root: Vec<u16> = std::ffi::OsStr::new(&vol_root).encode_wide().collect();
    wide_root.push(0);

    let mut serial: u32 = 0;
    let mut max_comp: u32 = 0;
    let mut flags: u32 = 0;
    // SAFETY: `wide_root` is null-terminated UTF-16 and `serial`/`max_comp`/`flags` are stack out-pointers.
    let ok_info = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            &mut max_comp,
            &mut flags,
            std::ptr::null_mut(),
            0,
        )
    };
    (ok_info != 0 && serial != 0).then_some(serial)
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn same_filesystem_dev(src: &Path, dest_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(sm), Ok(dm)) = (fs::symlink_metadata(src), fs::metadata(dest_dir)) {
            return sm.dev() != 0 && sm.dev() == dm.dev();
        }
        false
    }
    #[cfg(windows)]
    {
        volume_serials_match(
            windows_volume_serial_number(src),
            windows_volume_serial_number(dest_dir),
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (src, dest_dir);
        false
    }
}

fn hard_link_then_unlink(src: &Path, candidate: &Path) -> Result<SameFsAttempt, RecoveryError> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Ok(SameFsAttempt::FallbackCrossOrCopy);
    }

    match fs::hard_link(src, candidate) {
        Ok(()) => {
            fs::remove_file(src)?;
            Ok(SameFsAttempt::Moved)
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(SameFsAttempt::TargetExists),
        Err(err) if err.kind() == ErrorKind::NotFound => Err(RecoveryError::Io(err)),
        Err(_) => Ok(SameFsAttempt::FallbackCrossOrCopy),
    }
}

fn move_file_noclobber(
    src: &Path,
    dest_dir: &Path,
    base_name: &str,
    policy: ConflictPolicy,
) -> Result<MoveOutcome, RecoveryError> {
    if let Some(outcome) = try_move_same_fs_noclobber(src, dest_dir, base_name, false, policy)? {
        return Ok(outcome);
    }
    move_file_cross_fs_noclobber(src, dest_dir, base_name, policy)
}

fn move_file_cross_fs_noclobber(
    src: &Path,
    dest_dir: &Path,
    base_name: &str,
    policy: ConflictPolicy,
) -> Result<MoveOutcome, RecoveryError> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return move_symlink_noclobber(src, dest_dir, base_name, policy);
    }

    match policy {
        ConflictPolicy::Skip => {
            let safe_name = portable_name(base_name);
            let candidate = dest_dir.join(&safe_name);
            if path_exists_nofollow(&candidate) {
                return Ok(MoveOutcome::Skipped(candidate));
            }
            fs::create_dir_all(dest_dir)?;
            let mut builder = Builder::new();
            builder.prefix(".broomie-rec-");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(std::fs::Permissions::from_mode(0o600));
            }
            let mut tmp = builder.tempfile_in(dest_dir)?;
            {
                let mut in_file = fs::File::open(src)?;
                std::io::copy(&mut in_file, tmp.as_file_mut())?;
                tmp.as_file().sync_all()?;
            }
            match tmp.persist_noclobber(&candidate) {
                Ok(_file) => {
                    fs::remove_file(src)?;
                    Ok(MoveOutcome::Moved(candidate))
                }
                Err(err) if err.error.kind() == ErrorKind::AlreadyExists => {
                    Ok(MoveOutcome::Skipped(candidate))
                }
                Err(err) => Err(RecoveryError::Io(err.error)),
            }
        }
        ConflictPolicy::Rename => {
            let copied = write_atomic_noclobber(dest_dir, base_name, |out_file| {
                let mut in_file = fs::File::open(src)?;
                std::io::copy(&mut in_file, out_file)?;
                Ok(())
            })?;
            fs::remove_file(src)?;
            Ok(MoveOutcome::Moved(copied))
        }
    }
}

fn move_symlink_noclobber(
    src: &Path,
    dest_dir: &Path,
    base_name: &str,
    policy: ConflictPolicy,
) -> Result<MoveOutcome, RecoveryError> {
    let link_target = fs::read_link(src)?;
    fs::create_dir_all(dest_dir)?;

    for attempt in 0..=10_000u32 {
        let candidate = dest_dir.join(numbered_filename(base_name, attempt));
        match create_symlink_noclobber(src, &link_target, &candidate) {
            Ok(()) => {
                fs::remove_file(src)?;
                return Ok(MoveOutcome::Moved(candidate));
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => match policy {
                ConflictPolicy::Skip => return Ok(MoveOutcome::Skipped(candidate)),
                ConflictPolicy::Rename => continue,
            },
            Err(err) => return Err(RecoveryError::Io(err)),
        }
    }

    Err(RecoveryError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        format!("too many existing symlinks named {base_name}"),
    )))
}

fn create_symlink_noclobber(
    src: &Path,
    link_target: &Path,
    candidate: &Path,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let _ = src;
        std::os::unix::fs::symlink(link_target, candidate)
    }
    #[cfg(windows)]
    {
        if fs::metadata(src).is_ok_and(|m| m.is_dir()) {
            std::os::windows::fs::symlink_dir(link_target, candidate)
        } else {
            std::os::windows::fs::symlink_file(link_target, candidate)
        }
    }
}

fn move_dir_noclobber(
    src: &Path,
    dest_dir: &Path,
    base_name: &str,
    policy: ConflictPolicy,
) -> Result<(MoveOutcome, bool), RecoveryError> {
    if let Some(outcome) = try_move_same_fs_noclobber(src, dest_dir, base_name, true, policy)? {
        let moved = matches!(outcome, MoveOutcome::Moved(_));
        return Ok((outcome, moved));
    }
    move_dir_cross_fs_noclobber(src, dest_dir, base_name, policy)
}

fn move_dir_cross_fs_noclobber(
    src: &Path,
    dest_dir: &Path,
    base_name: &str,
    policy: ConflictPolicy,
) -> Result<(MoveOutcome, bool), RecoveryError> {
    fs::create_dir_all(dest_dir)?;

    let mut target_dir: Option<PathBuf> = None;
    for attempt in 0..=10_000u32 {
        let candidate = dest_dir.join(numbered_filename(base_name, attempt));
        if path_exists_nofollow(&candidate) {
            match policy {
                ConflictPolicy::Skip => return Ok((MoveOutcome::Skipped(candidate), false)),
                ConflictPolicy::Rename => continue,
            }
        }
        match fs::create_dir(&candidate) {
            Ok(()) => {
                target_dir = Some(candidate);
                break;
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => match policy {
                ConflictPolicy::Skip => return Ok((MoveOutcome::Skipped(candidate), false)),
                ConflictPolicy::Rename => continue,
            },
            Err(err) => return Err(RecoveryError::Io(err)),
        }
    }

    let Some(final_target) = target_dir else {
        return Err(RecoveryError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            format!("too many existing directories named {base_name}"),
        )));
    };

    let all_moved = move_dir_contents_noclobber(src, &final_target, policy)?;
    let removed_src = if all_moved {
        fs::remove_dir(src).is_ok()
    } else {
        false
    };
    Ok((MoveOutcome::Moved(final_target), removed_src))
}

fn move_dir_contents_noclobber(
    src: &Path,
    dest: &Path,
    policy: ConflictPolicy,
) -> Result<bool, RecoveryError> {
    let mut all_moved = true;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let name = portable_name(&entry.file_name().to_string_lossy());
        if meta.file_type().is_symlink() {
            match move_symlink_noclobber(&path, dest, &name, policy) {
                Ok(MoveOutcome::Moved(_)) => {}
                Ok(MoveOutcome::Skipped(_)) | Err(_) => {
                    // Never discard an unmoved symlink from `src`.
                    all_moved = false;
                }
            }
        } else if meta.is_dir() {
            let (outcome, sub_removed) = move_dir_noclobber(&path, dest, &name, policy)?;
            if !matches!(outcome, MoveOutcome::Moved(_)) || !sub_removed {
                all_moved = false;
            }
        } else if meta.is_file() {
            match move_file_noclobber(&path, dest, &name, policy)? {
                MoveOutcome::Moved(_) => {}
                MoveOutcome::Skipped(_) => {
                    all_moved = false;
                }
            }
        } else {
            all_moved = false;
        }
    }
    Ok(all_moved)
}

/// Permanently empties the current OS's standard user and mountpoint Trash directories
/// (or estimates item counts and reclaimable bytes when `dry_run` is `true`).
pub fn empty_trash(dry_run: bool) -> Result<EmptyTrashSummary, RecoveryError> {
    #[cfg(target_os = "linux")]
    {
        empty_linux_trash_roots(&discover_linux_trash_dirs(), dry_run)
    }
    #[cfg(target_os = "macos")]
    {
        let (home_trash, volume_trashes) = discover_macos_trash_dirs();
        empty_macos_trash_roots(home_trash.as_deref(), &volume_trashes, dry_run)
    }
    #[cfg(target_os = "windows")]
    {
        empty_windows_trash_roots(&discover_windows_sid_dirs(), dry_run)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(EmptyTrashSummary {
            dry_run,
            ..Default::default()
        })
    }
}

/// Empties explicit FreeDesktop Trash directories (`files/`, `info/`, `expunged/`), preserving the
/// Trash root folders themselves and keeping any `.trashinfo` file whose payload failed to delete.
pub fn empty_linux_trash_roots(
    dirs: &[PathBuf],
    dry_run: bool,
) -> Result<EmptyTrashSummary, RecoveryError> {
    let mut summary = EmptyTrashSummary {
        dry_run,
        ..Default::default()
    };
    let mut seen = HashSet::new();

    for trash_dir in dirs {
        let key = fs::canonicalize(trash_dir).unwrap_or_else(|_| trash_dir.clone());
        if !seen.insert(key) {
            continue;
        }
        match validate_trash_root(trash_dir) {
            RootCheck::Missing => continue,
            RootCheck::Unsafe(msg) => {
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: trash_dir.clone(),
                    error: msg,
                });
                continue;
            }
            RootCheck::PermissionDenied(err) => {
                summary.trash_roots.push(trash_dir.clone());
                summary.permission_notices.push(TrashPermissionNotice {
                    path: trash_dir.clone(),
                    hint: linux_trash_permission_hint(trash_dir),
                });
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: trash_dir.clone(),
                    error: err.to_string(),
                });
                continue;
            }
            RootCheck::Ready => {}
        }
        summary.trash_roots.push(trash_dir.clone());

        let files_dir = trash_dir.join("files");
        let info_dir = trash_dir.join("info");
        let expunged_dir = trash_dir.join("expunged");
        let mut preserved_info_names: HashSet<OsString> = HashSet::new();

        match validate_trash_subdir(&files_dir) {
            RootCheck::Missing => {}
            RootCheck::Unsafe(msg) => {
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: files_dir.clone(),
                    error: msg,
                });
            }
            RootCheck::PermissionDenied(err) => {
                summary.permission_notices.push(TrashPermissionNotice {
                    path: trash_dir.clone(),
                    hint: linux_trash_permission_hint(trash_dir),
                });
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: files_dir.clone(),
                    error: err.to_string(),
                });
            }
            RootCheck::Ready => match fs::read_dir(&files_dir) {
                Ok(entries) => {
                    for entry in entries {
                        let entry = match entry {
                            Ok(e) => e,
                            Err(err) => {
                                summary.failed_count += 1;
                                summary.errors.push(TrashEmptyError {
                                    path: files_dir.clone(),
                                    error: err.to_string(),
                                });
                                continue;
                            }
                        };
                        let entry_path = entry.path();
                        let mut info_file_name = entry.file_name();
                        info_file_name.push(".trashinfo");

                        if dry_run {
                            summary.items_removed += 1;
                            summary.bytes_freed = summary
                                .bytes_freed
                                .saturating_add(measure_entry_unbounded_nofollow(&entry_path));
                            continue;
                        }

                        let outcome = remove_entry_measured_nofollow(&entry_path);
                        summary.bytes_freed =
                            summary.bytes_freed.saturating_add(outcome.bytes_freed);
                        if let Some(err) = outcome.error {
                            // Keep matching `.trashinfo` so the unremoved item stays visible.
                            preserved_info_names.insert(info_file_name);
                            summary.failed_count += 1;
                            summary.errors.push(TrashEmptyError {
                                path: entry_path,
                                error: err.to_string(),
                            });
                        } else {
                            summary.items_removed += 1;
                            let info_path = info_dir.join(&info_file_name);
                            if path_exists_nofollow(&info_path)
                                && let Err(err) = remove_single_non_dir_nofollow(&info_path)
                            {
                                summary.failed_count += 1;
                                summary.errors.push(TrashEmptyError {
                                    path: info_path,
                                    error: err.to_string(),
                                });
                            }
                        }
                    }
                }
                Err(err) => {
                    if err.kind() == ErrorKind::PermissionDenied {
                        summary.permission_notices.push(TrashPermissionNotice {
                            path: trash_dir.clone(),
                            hint: linux_trash_permission_hint(trash_dir),
                        });
                    }
                    summary.failed_count += 1;
                    summary.errors.push(TrashEmptyError {
                        path: files_dir.clone(),
                        error: err.to_string(),
                    });
                }
            },
        }

        // Clean any orphaned `.trashinfo` entries in `info/` whose payload is gone (keeping preserved ones).
        if !dry_run {
            match validate_trash_subdir(&info_dir) {
                RootCheck::Missing => {}
                RootCheck::Unsafe(msg) => {
                    summary.failed_count += 1;
                    summary.errors.push(TrashEmptyError {
                        path: info_dir,
                        error: msg,
                    });
                }
                RootCheck::PermissionDenied(err) => {
                    if !summary
                        .permission_notices
                        .iter()
                        .any(|n| n.path == *trash_dir)
                    {
                        summary.permission_notices.push(TrashPermissionNotice {
                            path: trash_dir.clone(),
                            hint: linux_trash_permission_hint(trash_dir),
                        });
                    }
                    summary.failed_count += 1;
                    summary.errors.push(TrashEmptyError {
                        path: info_dir,
                        error: err.to_string(),
                    });
                }
                RootCheck::Ready => match fs::read_dir(&info_dir) {
                    Ok(entries) => {
                        for entry in entries.flatten() {
                            let fname = entry.file_name();
                            if preserved_info_names.contains(&fname) {
                                continue;
                            }
                            let info_path = entry.path();
                            if let Some(stem) =
                                fname.to_str().and_then(|s| s.strip_suffix(".trashinfo"))
                                && path_exists_nofollow(&files_dir.join(stem))
                            {
                                // Preserve `.trashinfo` if its payload was NOT removed (e.g. files/ unreadable).
                                continue;
                            }
                            let outcome = remove_entry_measured_nofollow(&info_path);
                            if let Some(err) = outcome.error {
                                summary.failed_count += 1;
                                summary.errors.push(TrashEmptyError {
                                    path: info_path,
                                    error: err.to_string(),
                                });
                            }
                        }
                    }
                    Err(err) => {
                        if err.kind() == ErrorKind::PermissionDenied
                            && !summary
                                .permission_notices
                                .iter()
                                .any(|n| n.path == *trash_dir)
                        {
                            summary.permission_notices.push(TrashPermissionNotice {
                                path: trash_dir.clone(),
                                hint: linux_trash_permission_hint(trash_dir),
                            });
                        }
                        summary.failed_count += 1;
                        summary.errors.push(TrashEmptyError {
                            path: info_dir,
                            error: err.to_string(),
                        });
                    }
                },
            }
        }

        // Purge `expunged/` leftovers created by GIO/trash-cli without removing `expunged/` itself.
        if matches!(validate_trash_subdir(&expunged_dir), RootCheck::Ready)
            && let Ok(entries) = fs::read_dir(&expunged_dir)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                if dry_run {
                    summary.bytes_freed = summary
                        .bytes_freed
                        .saturating_add(measure_entry_unbounded_nofollow(&p));
                } else {
                    let outcome = remove_entry_measured_nofollow(&p);
                    summary.bytes_freed = summary.bytes_freed.saturating_add(outcome.bytes_freed);
                    if let Some(err) = outcome.error {
                        summary.failed_count += 1;
                        summary.errors.push(TrashEmptyError {
                            path: p,
                            error: err.to_string(),
                        });
                    }
                }
            }
        }
    }

    Ok(summary)
}

/// Empties explicit macOS Trash directories (`~/.Trash` and `/Volumes/*/.Trashes/<uid>`), preserving
/// the Trash directories themselves and `.localized`, and emitting a [`TrashPermissionNotice`]
/// with [`MACOS_TRASH_FDA_HINT`] when `home_trash` denies access.
pub fn empty_macos_trash_roots(
    home_trash: Option<&Path>,
    volume_trashes: &[PathBuf],
    dry_run: bool,
) -> Result<EmptyTrashSummary, RecoveryError> {
    let mut summary = EmptyTrashSummary {
        dry_run,
        ..Default::default()
    };
    let mut seen = HashSet::new();

    if let Some(home_dir_trash) = home_trash {
        let key = fs::canonicalize(home_dir_trash).unwrap_or_else(|_| home_dir_trash.to_path_buf());
        if seen.insert(key) {
            empty_single_macos_root(home_dir_trash, true, dry_run, &mut summary);
        }
    }

    for vol_trash in volume_trashes {
        let key = fs::canonicalize(vol_trash).unwrap_or_else(|_| vol_trash.clone());
        if seen.insert(key) {
            empty_single_macos_root(vol_trash, false, dry_run, &mut summary);
        }
    }

    Ok(summary)
}

fn empty_single_macos_root(
    root: &Path,
    is_home_trash: bool,
    dry_run: bool,
    summary: &mut EmptyTrashSummary,
) {
    match validate_trash_root(root) {
        RootCheck::Missing => return,
        RootCheck::Unsafe(msg) => {
            summary.failed_count += 1;
            summary.errors.push(TrashEmptyError {
                path: root.to_path_buf(),
                error: msg,
            });
            return;
        }
        RootCheck::PermissionDenied(err) => {
            summary.trash_roots.push(root.to_path_buf());
            if is_home_trash {
                summary.permission_notices.push(TrashPermissionNotice {
                    path: root.to_path_buf(),
                    hint: MACOS_TRASH_FDA_HINT.to_string(),
                });
            }
            summary.failed_count += 1;
            summary.errors.push(TrashEmptyError {
                path: root.to_path_buf(),
                error: err.to_string(),
            });
            return;
        }
        RootCheck::Ready => {}
    }

    let entries = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            summary.trash_roots.push(root.to_path_buf());
            if is_home_trash {
                summary.permission_notices.push(TrashPermissionNotice {
                    path: root.to_path_buf(),
                    hint: MACOS_TRASH_FDA_HINT.to_string(),
                });
            }
            summary.failed_count += 1;
            summary.errors.push(TrashEmptyError {
                path: root.to_path_buf(),
                error: err.to_string(),
            });
            return;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(err) => {
            summary.trash_roots.push(root.to_path_buf());
            summary.failed_count += 1;
            summary.errors.push(TrashEmptyError {
                path: root.to_path_buf(),
                error: err.to_string(),
            });
            return;
        }
    };

    summary.trash_roots.push(root.to_path_buf());
    let mut ds_store_path: Option<PathBuf> = None;
    let mut root_failed = 0usize;

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                root_failed += 1;
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: root.to_path_buf(),
                    error: err.to_string(),
                });
                continue;
            }
        };
        let fname = entry.file_name();
        let fname_lossy = fname.to_string_lossy();
        if fname_lossy == ".localized" {
            continue;
        }
        let path = entry.path();
        if fname_lossy == ".DS_Store" {
            ds_store_path = Some(path);
            continue;
        }
        if dry_run {
            summary.items_removed += 1;
            summary.bytes_freed = summary
                .bytes_freed
                .saturating_add(measure_entry_unbounded_nofollow(&path));
            continue;
        }

        let outcome = remove_entry_measured_nofollow(&path);
        summary.bytes_freed = summary.bytes_freed.saturating_add(outcome.bytes_freed);
        if let Some(err) = outcome.error {
            root_failed += 1;
            summary.failed_count += 1;
            summary.errors.push(TrashEmptyError {
                path,
                error: err.to_string(),
            });
        } else {
            summary.items_removed += 1;
        }
    }

    // Clear stale Finder Put-Back `.DS_Store` only when all user items in this Trash root succeeded.
    if !dry_run
        && root_failed == 0
        && let Some(ds_path) = ds_store_path
        && path_exists_nofollow(&ds_path)
        && let Err(err) = remove_single_non_dir_nofollow(&ds_path)
    {
        summary.failed_count += 1;
        summary.errors.push(TrashEmptyError {
            path: ds_path,
            error: err.to_string(),
        });
    }
}

/// Empties explicit Windows Recycle Bin SID directories (`$I*`/`$R*`), always preserving
/// `desktop.ini` and the SID directories themselves.
pub fn empty_windows_trash_roots(
    sid_dirs: &[PathBuf],
    dry_run: bool,
) -> Result<EmptyTrashSummary, RecoveryError> {
    let mut summary = EmptyTrashSummary {
        dry_run,
        ..Default::default()
    };
    let mut seen = HashSet::new();

    for sid_dir in sid_dirs {
        let key = fs::canonicalize(sid_dir).unwrap_or_else(|_| sid_dir.clone());
        if !seen.insert(key) {
            continue;
        }
        match validate_trash_root(sid_dir) {
            RootCheck::Missing => continue,
            RootCheck::Unsafe(msg) => {
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: sid_dir.clone(),
                    error: msg,
                });
                continue;
            }
            RootCheck::PermissionDenied(err) => {
                summary.trash_roots.push(sid_dir.clone());
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: sid_dir.clone(),
                    error: err.to_string(),
                });
                continue;
            }
            RootCheck::Ready => {}
        }

        let entries = match fs::read_dir(sid_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                summary.trash_roots.push(sid_dir.clone());
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: sid_dir.clone(),
                    error: err.to_string(),
                });
                continue;
            }
        };

        summary.trash_roots.push(sid_dir.clone());
        let mut info_files: Vec<(String, PathBuf)> = Vec::new();
        let mut payload_entries: Vec<(Option<String>, PathBuf)> = Vec::new();

        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    summary.failed_count += 1;
                    summary.errors.push(TrashEmptyError {
                        path: sid_dir.clone(),
                        error: err.to_string(),
                    });
                    continue;
                }
            };
            let fname = entry.file_name();
            let fname_str = fname.to_string_lossy();
            if fname_str.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let path = entry.path();
            if let Some(suffix) = fname_str
                .strip_prefix("$I")
                .or_else(|| fname_str.strip_prefix("$i"))
            {
                info_files.push((suffix.to_string(), path));
            } else {
                let suffix = fname_str
                    .strip_prefix("$R")
                    .or_else(|| fname_str.strip_prefix("$r"))
                    .map(str::to_string);
                payload_entries.push((suffix, path));
            }
        }

        let mut preserved_suffixes: HashSet<String> = HashSet::new();
        for (suffix_opt, payload_path) in payload_entries {
            if dry_run {
                summary.items_removed += 1;
                summary.bytes_freed = summary
                    .bytes_freed
                    .saturating_add(measure_entry_unbounded_nofollow(&payload_path));
                continue;
            }

            let outcome = remove_entry_measured_nofollow(&payload_path);
            summary.bytes_freed = summary.bytes_freed.saturating_add(outcome.bytes_freed);
            if let Some(err) = outcome.error {
                if let Some(suffix) = suffix_opt {
                    preserved_suffixes.insert(suffix);
                }
                summary.failed_count += 1;
                summary.errors.push(TrashEmptyError {
                    path: payload_path,
                    error: err.to_string(),
                });
            } else {
                summary.items_removed += 1;
            }
        }

        // Remove `$I` metadata files whose `$R` payload is removed/absent (including orphan `$I` files).
        if !dry_run {
            for (suffix, info_path) in info_files {
                if preserved_suffixes.contains(&suffix) {
                    continue;
                }
                let upper_r = sid_dir.join(format!("$R{suffix}"));
                let lower_r = sid_dir.join(format!("$r{suffix}"));
                if path_exists_nofollow(&upper_r) || path_exists_nofollow(&lower_r) {
                    continue;
                }
                let outcome = remove_entry_measured_nofollow(&info_path);
                if let Some(err) = outcome.error {
                    summary.failed_count += 1;
                    summary.errors.push(TrashEmptyError {
                        path: info_path,
                        error: err.to_string(),
                    });
                }
            }
        }
    }

    Ok(summary)
}

enum RootCheck {
    Missing,
    Ready,
    PermissionDenied(std::io::Error),
    Unsafe(String),
}

fn validate_trash_root(path: &Path) -> RootCheck {
    if is_unsafe_trash_root(path) {
        return RootCheck::Unsafe(format!(
            "refusing unsafe Trash root directory {}",
            path.display()
        ));
    }
    validate_trash_subdir(path)
}

fn validate_trash_subdir(path: &Path) -> RootCheck {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                RootCheck::Unsafe(format!(
                    "refusing symlinked Trash directory {}",
                    path.display()
                ))
            } else if !meta.is_dir() {
                RootCheck::Unsafe(format!(
                    "expected directory at Trash path {}",
                    path.display()
                ))
            } else {
                RootCheck::Ready
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => RootCheck::Missing,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => RootCheck::PermissionDenied(err),
        Err(err) => RootCheck::Unsafe(format!(
            "cannot inspect Trash directory {}: {err}",
            path.display()
        )),
    }
}

fn is_unsafe_trash_root(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.parent().is_none() || path.components().count() <= 1 {
        return true;
    }
    if let Some(base) = directories::BaseDirs::new()
        && path == base.home_dir()
    {
        return true;
    }
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str()
            && s.len() <= 3
            && s.as_bytes().get(1) == Some(&b':')
        {
            return true;
        }
    }
    false
}

struct RemoveOutcome {
    bytes_freed: u64,
    error: Option<std::io::Error>,
}

fn measure_entry_unbounded_nofollow(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_dir() {
        dir_size_bounded(path, usize::MAX)
    } else {
        meta.len()
    }
}

fn remove_single_non_dir_nofollow(path: &Path) -> Result<(), std::io::Error> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("unexpected directory at {}", path.display()),
        ));
    }
    remove_file_or_symlink_nofollow(path, meta.file_type().is_symlink())
}

fn remove_file_or_symlink_nofollow(path: &Path, is_symlink: bool) -> Result<(), std::io::Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        #[cfg(windows)]
        Err(err) if is_symlink && err.kind() == ErrorKind::PermissionDenied => {
            // Directory symlinks / junctions on Windows are removed with `remove_dir`.
            match fs::remove_dir(path) {
                Ok(()) => Ok(()),
                Err(err2) if err2.kind() == ErrorKind::NotFound => Ok(()),
                Err(_) => Err(err),
            }
        }
        #[cfg(windows)]
        Err(err) if !is_symlink && err.kind() == ErrorKind::PermissionDenied => {
            if let Ok(mut perms) = fs::symlink_metadata(path).map(|m| m.permissions())
                && perms.readonly()
            {
                // Clearing Windows `FILE_ATTRIBUTE_READONLY` immediately before unlinking.
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                if fs::set_permissions(path, perms).is_ok() {
                    return match fs::remove_file(path) {
                        Ok(()) => Ok(()),
                        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                        Err(e) => Err(e),
                    };
                }
            }
            Err(err)
        }
        Err(err) => {
            let _ = is_symlink;
            Err(err)
        }
    }
}

fn remove_entry_measured_nofollow(path: &Path) -> RemoveOutcome {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return RemoveOutcome {
                bytes_freed: 0,
                error: None,
            };
        }
        Err(err) => {
            return RemoveOutcome {
                bytes_freed: 0,
                error: Some(err),
            };
        }
    };

    if meta.file_type().is_symlink() {
        return RemoveOutcome {
            bytes_freed: 0,
            error: remove_file_or_symlink_nofollow(path, true).err(),
        };
    }

    if !meta.is_dir() {
        let len = if meta.is_file() { meta.len() } else { 0 };
        return match remove_file_or_symlink_nofollow(path, false) {
            Ok(()) => RemoveOutcome {
                bytes_freed: len,
                error: None,
            },
            Err(err) => RemoveOutcome {
                bytes_freed: 0,
                error: Some(err),
            },
        };
    }

    #[cfg(unix)]
    {
        remove_dir_tree_nofollow_unix(path)
    }
    #[cfg(not(unix))]
    {
        remove_dir_tree_nofollow_non_unix(path)
    }
}

#[cfg(unix)]
fn remove_dir_tree_nofollow_unix(root_path: &Path) -> RemoveOutcome {
    use nix::dir::Dir;
    use nix::errno::Errno;
    use nix::fcntl::{AtFlags, OFlag, openat};
    use nix::sys::stat::{FchmodatFlags, Mode, SFlag, fchmod, fchmodat, fstat, fstatat};
    use nix::unistd::{UnlinkatFlags, unlinkat};
    use std::os::fd::AsFd;
    #[cfg(target_os = "linux")]
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    fn ensure_fd_u_rwx(fd: impl AsFd) {
        if let Ok(st) = fstat(&fd) {
            let cur = Mode::from_bits_truncate(st.st_mode);
            if !cur.contains(Mode::S_IRWXU)
                && let Err(err) = fchmod(&fd, cur | Mode::S_IRWXU)
            {
                tracing::debug!(error = %err, "failed to grant u+rwx on trashed directory fd");
            }
        }
    }

    fn chmod_dir_nofollow<P: ?Sized + nix::NixPath>(
        dir_fd: std::os::fd::BorrowedFd<'_>,
        target: &P,
        mode: Mode,
    ) -> Result<(), Errno> {
        match fchmodat(dir_fd, target, mode, FchmodatFlags::NoFollowSymlink) {
            Ok(()) => Ok(()),
            Err(Errno::EOPNOTSUPP) | Err(Errno::ENOSYS) => {
                // Linux glibc < 2.39 / kernels < 6.6 reject AT_SYMLINK_NOFOLLOW in `fchmodat`.
                // Open with `O_PATH | O_NOFOLLOW` so symlinks fail cleanly with ELOOP, verify
                // `S_IFDIR`, and chmod via the pinned inode fd (`/proc/self/fd/<n>` on Linux).
                #[cfg(target_os = "linux")]
                let path_flags = OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
                #[cfg(not(target_os = "linux"))]
                let path_flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;

                let pfd = openat(dir_fd, target, path_flags, Mode::empty())?;
                let st = fstat(&pfd)?;
                if (st.st_mode & SFlag::S_IFMT.bits()) != SFlag::S_IFDIR.bits() {
                    return Err(Errno::ENOTDIR);
                }
                #[cfg(target_os = "linux")]
                {
                    let proc_fd = PathBuf::from(format!("/proc/self/fd/{}", pfd.as_raw_fd()));
                    match fchmodat(
                        nix::fcntl::AT_FDCWD,
                        &proc_fd,
                        mode,
                        FchmodatFlags::FollowSymlink,
                    ) {
                        Ok(()) => Ok(()),
                        Err(Errno::ENOENT) => {
                            fchmodat(dir_fd, target, mode, FchmodatFlags::FollowSymlink)
                        }
                        Err(e) => Err(e),
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    fchmod(&pfd, mode)
                }
            }
            Err(e) => Err(e),
        }
    }

    fn read_dir_child_names(dir: &mut Dir) -> Result<Vec<CString>, std::io::Error> {
        let mut names = Vec::new();
        for entry_res in dir.iter() {
            let entry = entry_res.map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
            let name_bytes = entry.file_name().to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            names.push(entry.file_name().to_owned());
        }
        Ok(names)
    }

    fn open_top_dir_nofollow(path: &Path) -> Result<Dir, std::io::Error> {
        let open_flags =
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        match Dir::open(path, open_flags, Mode::empty()) {
            Ok(dir) => Ok(dir),
            Err(Errno::EACCES) | Err(Errno::EPERM) => {
                // Retry after ensuring user rwx permissions without following symlinks.
                if let (Some(parent_dir), Some(base_name)) = (path.parent(), path.file_name())
                    && let Ok(c_name) = CString::new(base_name.as_bytes())
                    && let Ok(parent_fd) = Dir::open(
                        parent_dir,
                        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
                        Mode::empty(),
                    )
                {
                    let st = fstatat(
                        parent_fd.as_fd(),
                        c_name.as_c_str(),
                        AtFlags::AT_SYMLINK_NOFOLLOW,
                    )
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
                    let ifmt = st.st_mode & SFlag::S_IFMT.bits();
                    if ifmt != SFlag::S_IFDIR.bits() {
                        return Err(std::io::Error::new(
                            ErrorKind::InvalidInput,
                            format!("refusing non-directory {}", path.display()),
                        ));
                    }
                    let target_mode = Mode::from_bits_truncate(st.st_mode) | Mode::S_IRWXU;
                    chmod_dir_nofollow(parent_fd.as_fd(), c_name.as_c_str(), target_mode)
                        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
                    let fd = openat(
                        parent_fd.as_fd(),
                        c_name.as_c_str(),
                        open_flags,
                        Mode::empty(),
                    )
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
                    Dir::from_fd(fd).map_err(|e| std::io::Error::from_raw_os_error(e as i32))
                } else {
                    let st = fstatat(nix::fcntl::AT_FDCWD, path, AtFlags::AT_SYMLINK_NOFOLLOW)
                        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
                    let ifmt = st.st_mode & SFlag::S_IFMT.bits();
                    if ifmt != SFlag::S_IFDIR.bits() {
                        return Err(std::io::Error::new(
                            ErrorKind::InvalidInput,
                            format!("refusing non-directory {}", path.display()),
                        ));
                    }
                    let target_mode = Mode::from_bits_truncate(st.st_mode) | Mode::S_IRWXU;
                    chmod_dir_nofollow(nix::fcntl::AT_FDCWD, path, target_mode)
                        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
                    Dir::open(path, open_flags, Mode::empty())
                        .map_err(|e| std::io::Error::from_raw_os_error(e as i32))
                }
            }
            Err(e) => Err(std::io::Error::from_raw_os_error(e as i32)),
        }
    }

    struct DirFrame {
        dir: Dir,
        children: Vec<CString>,
        dir_name_in_parent: Option<CString>,
        had_child_error: bool,
    }

    let mut root_dir = match open_top_dir_nofollow(root_path) {
        Ok(d) => d,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return RemoveOutcome {
                bytes_freed: 0,
                error: None,
            };
        }
        Err(err) => {
            return RemoveOutcome {
                bytes_freed: 0,
                error: Some(err),
            };
        }
    };
    ensure_fd_u_rwx(&root_dir);

    let root_children = match read_dir_child_names(&mut root_dir) {
        Ok(c) => c,
        Err(err) => {
            return RemoveOutcome {
                bytes_freed: 0,
                error: Some(err),
            };
        }
    };

    let mut bytes_freed = 0u64;
    let mut first_error: Option<std::io::Error> = None;
    let mut frames = vec![DirFrame {
        dir: root_dir,
        children: root_children,
        dir_name_in_parent: None,
        had_child_error: false,
    }];

    while let Some(frame) = frames.last_mut() {
        if let Some(next_child) = frame.children.pop() {
            let Some(top) = frames.last() else {
                break;
            };
            let st = match fstatat(
                top.dir.as_fd(),
                next_child.as_c_str(),
                AtFlags::AT_SYMLINK_NOFOLLOW,
            ) {
                Ok(s) => s,
                Err(Errno::ENOENT) => continue,
                Err(e) => {
                    if let Some(cur) = frames.last_mut() {
                        cur.had_child_error = true;
                    }
                    if first_error.is_none() {
                        first_error = Some(std::io::Error::from_raw_os_error(e as i32));
                    }
                    continue;
                }
            };

            let ifmt = st.st_mode & SFlag::S_IFMT.bits();
            if ifmt == SFlag::S_IFLNK.bits() {
                if let Err(e) = unlinkat(
                    top.dir.as_fd(),
                    next_child.as_c_str(),
                    UnlinkatFlags::NoRemoveDir,
                ) && e != Errno::ENOENT
                {
                    if let Some(cur) = frames.last_mut() {
                        cur.had_child_error = true;
                    }
                    if first_error.is_none() {
                        first_error = Some(std::io::Error::from_raw_os_error(e as i32));
                    }
                }
                continue;
            }

            if ifmt == SFlag::S_IFDIR.bits() {
                let child_flags =
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
                let open_res = match openat(
                    top.dir.as_fd(),
                    next_child.as_c_str(),
                    child_flags,
                    Mode::empty(),
                ) {
                    Ok(fd) => Ok(fd),
                    Err(Errno::EACCES) | Err(Errno::EPERM) => {
                        let target_mode = Mode::from_bits_truncate(st.st_mode) | Mode::S_IRWXU;
                        if let Err(err) =
                            chmod_dir_nofollow(top.dir.as_fd(), next_child.as_c_str(), target_mode)
                        {
                            tracing::debug!(
                                error = %err,
                                "chmod_dir_nofollow u+rwx before openat failed"
                            );
                        }
                        openat(
                            top.dir.as_fd(),
                            next_child.as_c_str(),
                            child_flags,
                            Mode::empty(),
                        )
                    }
                    Err(e) => Err(e),
                };
                let child_fd = match open_res {
                    Ok(fd) => fd,
                    Err(Errno::ENOENT) => continue,
                    Err(e) => {
                        if let Some(cur) = frames.last_mut() {
                            cur.had_child_error = true;
                        }
                        if first_error.is_none() {
                            first_error = Some(std::io::Error::from_raw_os_error(e as i32));
                        }
                        continue;
                    }
                };
                ensure_fd_u_rwx(&child_fd);
                let mut child_dir = match Dir::from_fd(child_fd) {
                    Ok(d) => d,
                    Err(e) => {
                        if let Some(cur) = frames.last_mut() {
                            cur.had_child_error = true;
                        }
                        if first_error.is_none() {
                            first_error = Some(std::io::Error::from_raw_os_error(e as i32));
                        }
                        continue;
                    }
                };
                match read_dir_child_names(&mut child_dir) {
                    Ok(children) => {
                        frames.push(DirFrame {
                            dir: child_dir,
                            children,
                            dir_name_in_parent: Some(next_child),
                            had_child_error: false,
                        });
                    }
                    Err(err) => {
                        if let Some(cur) = frames.last_mut() {
                            cur.had_child_error = true;
                        }
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
                continue;
            }

            let reg_bytes = if ifmt == SFlag::S_IFREG.bits() {
                u64::try_from(st.st_size).unwrap_or(0)
            } else {
                0
            };
            match unlinkat(
                top.dir.as_fd(),
                next_child.as_c_str(),
                UnlinkatFlags::NoRemoveDir,
            ) {
                Ok(()) => {
                    bytes_freed = bytes_freed.saturating_add(reg_bytes);
                }
                Err(Errno::ENOENT) => {}
                Err(e) => {
                    if let Some(cur) = frames.last_mut() {
                        cur.had_child_error = true;
                    }
                    if first_error.is_none() {
                        first_error = Some(std::io::Error::from_raw_os_error(e as i32));
                    }
                }
            }
        } else {
            let Some(frame) = frames.pop() else {
                break;
            };
            let had_err = frame.had_child_error;
            let dir_name_opt = frame.dir_name_in_parent;
            drop(frame.dir);
            if let Some(dir_name) = dir_name_opt
                && let Some(parent) = frames.last_mut()
            {
                if had_err {
                    parent.had_child_error = true;
                    continue;
                }
                if let Err(e) = unlinkat(
                    parent.dir.as_fd(),
                    dir_name.as_c_str(),
                    UnlinkatFlags::RemoveDir,
                ) && e != Errno::ENOENT
                {
                    parent.had_child_error = true;
                    if first_error.is_none() {
                        first_error = Some(std::io::Error::from_raw_os_error(e as i32));
                    }
                }
            } else if !had_err {
                // Top-level directory frame drained; unlink via parent dir FD if possible.
                if let (Some(parent_dir), Some(base_name)) =
                    (root_path.parent(), root_path.file_name())
                    && let Ok(c_name) = CString::new(base_name.as_bytes())
                    && let Ok(parent_fd) = Dir::open(
                        parent_dir,
                        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
                        Mode::empty(),
                    )
                {
                    if let Err(e) = unlinkat(
                        parent_fd.as_fd(),
                        c_name.as_c_str(),
                        UnlinkatFlags::RemoveDir,
                    ) && e != Errno::ENOENT
                        && first_error.is_none()
                    {
                        first_error = Some(std::io::Error::from_raw_os_error(e as i32));
                    }
                } else {
                    match fs::symlink_metadata(root_path) {
                        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
                            if let Err(err) = fs::remove_dir(root_path)
                                && err.kind() != ErrorKind::NotFound
                                && first_error.is_none()
                            {
                                first_error = Some(err);
                            }
                        }
                        Ok(_) => {
                            if first_error.is_none() {
                                first_error = Some(std::io::Error::new(
                                    ErrorKind::InvalidInput,
                                    format!("refusing non-directory {}", root_path.display()),
                                ));
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {}
                        Err(err) => {
                            if first_error.is_none() {
                                first_error = Some(err);
                            }
                        }
                    }
                }
            }
        }
    }

    RemoveOutcome {
        bytes_freed,
        error: first_error,
    }
}

#[cfg(not(unix))]
fn remove_dir_tree_nofollow_non_unix(root_path: &Path) -> RemoveOutcome {
    struct Frame {
        path: PathBuf,
        children: Vec<PathBuf>,
        had_child_error: bool,
    }

    let read_children = |dir: &Path| -> Result<Vec<PathBuf>, std::io::Error> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir)? {
            out.push(entry?.path());
        }
        Ok(out)
    };

    let init_children = match read_children(root_path) {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return RemoveOutcome {
                bytes_freed: 0,
                error: None,
            };
        }
        Err(err) => {
            return RemoveOutcome {
                bytes_freed: 0,
                error: Some(err),
            };
        }
    };

    let mut bytes_freed = 0u64;
    let mut first_error: Option<std::io::Error> = None;
    let mut stack = vec![Frame {
        path: root_path.to_path_buf(),
        children: init_children,
        had_child_error: false,
    }];

    while let Some(frame) = stack.last_mut() {
        if let Some(child_path) = frame.children.pop() {
            let meta = match fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => {
                    if let Some(cur) = stack.last_mut() {
                        cur.had_child_error = true;
                    }
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                if let Err(err) = remove_file_or_symlink_nofollow(&child_path, true) {
                    if let Some(cur) = stack.last_mut() {
                        cur.had_child_error = true;
                    }
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            } else if meta.is_dir() {
                match read_children(&child_path) {
                    Ok(children) => stack.push(Frame {
                        path: child_path,
                        children,
                        had_child_error: false,
                    }),
                    Err(err) => {
                        if let Some(cur) = stack.last_mut() {
                            cur.had_child_error = true;
                        }
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            } else {
                let len = if meta.is_file() { meta.len() } else { 0 };
                match remove_file_or_symlink_nofollow(&child_path, false) {
                    Ok(()) => {
                        bytes_freed = bytes_freed.saturating_add(len);
                    }
                    Err(err) => {
                        if let Some(cur) = stack.last_mut() {
                            cur.had_child_error = true;
                        }
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
        } else {
            let Some(frame) = stack.pop() else {
                break;
            };
            if frame.had_child_error {
                if let Some(parent) = stack.last_mut() {
                    parent.had_child_error = true;
                }
                continue;
            }
            if let Err(err) = fs::remove_dir(&frame.path) {
                if err.kind() == ErrorKind::NotFound {
                    continue;
                }
                let mut retried = false;
                if err.kind() == ErrorKind::PermissionDenied
                    && let Ok(mut perms) =
                        fs::symlink_metadata(&frame.path).map(|m| m.permissions())
                    && perms.readonly()
                {
                    // Clearing Windows `FILE_ATTRIBUTE_READONLY` immediately before `remove_dir`.
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    if fs::set_permissions(&frame.path, perms).is_ok()
                        && fs::remove_dir(&frame.path).is_ok()
                    {
                        retried = true;
                    }
                }
                if !retried {
                    if let Some(parent) = stack.last_mut() {
                        parent.had_child_error = true;
                    }
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }
    }

    RemoveOutcome {
        bytes_freed,
        error: first_error,
    }
}

fn dir_size_bounded(dir: &Path, max_entries: usize) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            if seen >= max_entries {
                return total;
            }
            seen += 1;
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn read_arr4(bytes: &[u8], off: usize) -> Result<[u8; 4], RecoveryError> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| RecoveryError::InvalidFormat("unexpected EOF reading u32".to_string()))?;
    Ok([slice[0], slice[1], slice[2], slice[3]])
}

fn read_arr4_be(bytes: &[u8], off: usize) -> Result<[u8; 4], RecoveryError> {
    read_arr4(bytes, off)
}

fn read_arr8(bytes: &[u8], off: usize) -> Result<[u8; 8], RecoveryError> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or_else(|| RecoveryError::InvalidFormat("unexpected EOF reading u64".to_string()))?;
    Ok([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn same_fs_atomic_restore_succeeds_with_zero_available_space() -> TestResult {
        let tmp = TempDir::new()?;
        let trash_dir = tmp.path().join("Trash");
        let files_dir = trash_dir.join("files");
        let info_dir = trash_dir.join("info");
        fs::create_dir_all(&files_dir)?;
        fs::create_dir_all(&info_dir)?;

        let dest_dir = tmp.path().join("dest");
        fs::create_dir_all(&dest_dir)?;

        let payload_path = files_dir.join("big.bin");
        fs::write(&payload_path, vec![0xAB; 8192])?;
        let meta_path = info_dir.join("big.bin.trashinfo");
        fs::write(&meta_path, "[Trash Info]\nPath=/tmp/big.bin\n")?;

        let item = TrashItem {
            id: "test:big".to_string(),
            name: "big.bin".to_string(),
            trash_path: payload_path.clone(),
            metadata_path: Some(meta_path.clone()),
            original_path: Some(dest_dir.join("big.bin")),
            deleted_at: None,
            size_bytes: 8192,
            is_dir: false,
            source_trash_dir: trash_dir,
        };

        let res = restore_single_trash_item_with_space(
            &item,
            Some(&dest_dir),
            ConflictPolicy::Rename,
            false,
            &[],
            |_| Ok(0),
        )?;
        assert!(!res.skipped);
        assert_eq!(res.destination, Some(dest_dir.join("big.bin")));
        assert_eq!(fs::read(dest_dir.join("big.bin"))?.len(), 8192);
        assert!(!path_exists_nofollow(&payload_path));
        assert!(!meta_path.exists());
        Ok(())
    }

    #[test]
    fn cross_fs_file_skip_does_not_clobber_or_delete_source() -> TestResult {
        let tmp = TempDir::new()?;
        let src_dir = tmp.path().join("src");
        let dest_dir = tmp.path().join("dest");
        fs::create_dir_all(&src_dir)?;
        fs::create_dir_all(&dest_dir)?;

        let src_file = src_dir.join("doc.txt");
        fs::write(&src_file, b"from-trash")?;
        let existing = dest_dir.join("doc.txt");
        fs::write(&existing, b"keep-existing")?;

        let outcome =
            move_file_cross_fs_noclobber(&src_file, &dest_dir, "doc.txt", ConflictPolicy::Skip)?;
        assert_eq!(outcome, MoveOutcome::Skipped(existing.clone()));
        assert_eq!(fs::read(&existing)?, b"keep-existing");
        assert_eq!(fs::read(&src_file)?, b"from-trash");
        assert!(!dest_dir.join("doc (1).txt").exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cross_fs_dir_preserves_symlinks_and_unmoved_skip_entries() -> TestResult {
        let tmp = TempDir::new()?;
        let src_parent = tmp.path().join("trash_files");
        let dest_parent = tmp.path().join("restore_dest");
        fs::create_dir_all(&src_parent)?;
        fs::create_dir_all(&dest_parent)?;

        // Case 1: Directory containing regular file + dangling symlink moves both cleanly.
        let src_dir = src_parent.join("proj");
        fs::create_dir_all(&src_dir)?;
        fs::write(src_dir.join("readme.txt"), b"hello")?;
        std::os::unix::fs::symlink("/nonexistent/target", src_dir.join("dangling"))?;

        let (outcome, fully_removed) =
            move_dir_cross_fs_noclobber(&src_dir, &dest_parent, "proj", ConflictPolicy::Rename)?;
        assert_eq!(outcome, MoveOutcome::Moved(dest_parent.join("proj")));
        assert!(fully_removed);
        assert!(!src_dir.exists());
        assert_eq!(fs::read(dest_parent.join("proj/readme.txt"))?, b"hello");
        assert_eq!(
            fs::read_link(dest_parent.join("proj/dangling"))?,
            PathBuf::from("/nonexistent/target")
        );

        // Case 2: Two files whose portable_name collides under ConflictPolicy::Skip must NOT
        // trigger `remove_dir_all` and destroy the unmoved child in `src`.
        let collide_dir = src_parent.join("collide");
        fs::create_dir_all(&collide_dir)?;
        fs::write(collide_dir.join("a:b.txt"), b"one")?;
        fs::write(collide_dir.join("a?b.txt"), b"two")?;

        let (outcome2, fully_removed2) = move_dir_cross_fs_noclobber(
            &collide_dir,
            &dest_parent,
            "collide",
            ConflictPolicy::Skip,
        )?;
        assert_eq!(outcome2, MoveOutcome::Moved(dest_parent.join("collide")));
        assert!(!fully_removed2);
        assert!(collide_dir.is_dir());
        assert_eq!(fs::read_dir(&collide_dir)?.count(), 1);
        assert_eq!(fs::read_dir(dest_parent.join("collide"))?.count(), 1);

        Ok(())
    }

    #[test]
    fn empty_linux_trash_roots_dry_run_and_live_preserves_roots_and_skips_symlinks() -> TestResult {
        let tmp = TempDir::new()?;
        let trash_dir = tmp.path().join("Trash");
        let files_dir = trash_dir.join("files");
        let info_dir = trash_dir.join("info");
        let expunged_dir = trash_dir.join("expunged");
        fs::create_dir_all(&files_dir)?;
        fs::create_dir_all(&info_dir)?;
        fs::create_dir_all(&expunged_dir)?;

        let outside_dir = tmp.path().join("outside_secret");
        fs::create_dir_all(&outside_dir)?;
        fs::write(outside_dir.join("keep.txt"), b"must-not-delete")?;

        fs::write(files_dir.join("alpha.txt"), vec![0xAA; 1024])?;
        fs::write(
            info_dir.join("alpha.txt.trashinfo"),
            "[Trash Info]\nPath=/tmp/alpha.txt\n",
        )?;

        let nested = files_dir.join("repo");
        fs::create_dir_all(nested.join("sub"))?;
        fs::write(nested.join("sub/data.bin"), vec![0xBB; 512])?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_dir, nested.join("escape_link"))?;
        fs::write(
            info_dir.join("repo.trashinfo"),
            "[Trash Info]\nPath=/tmp/repo\n",
        )?;

        // Orphan trashinfo and leftover expunged file.
        fs::write(
            info_dir.join("orphan.txt.trashinfo"),
            "[Trash Info]\nPath=/tmp/orphan.txt\n",
        )?;
        fs::write(expunged_dir.join("stale.tmp"), vec![0xCC; 256])?;

        // Dry run measures accurately without removing anything.
        let dry = empty_linux_trash_roots(std::slice::from_ref(&trash_dir), true)?;
        assert!(dry.dry_run);
        assert_eq!(dry.items_removed, 2);
        assert_eq!(dry.bytes_freed, 1024 + 512 + 256);
        assert_eq!(dry.failed_count, 0);
        assert!(files_dir.join("alpha.txt").exists());
        assert!(info_dir.join("alpha.txt.trashinfo").exists());

        // Live purge deletes contents, leaves outside symlink target and Trash root dirs intact.
        let live = empty_linux_trash_roots(std::slice::from_ref(&trash_dir), false)?;
        assert!(!live.dry_run);
        assert_eq!(live.items_removed, 2);
        assert_eq!(live.bytes_freed, 1024 + 512 + 256);
        assert_eq!(live.failed_count, 0);
        assert!(trash_dir.is_dir());
        assert!(files_dir.is_dir());
        assert!(info_dir.is_dir());
        assert!(expunged_dir.is_dir());
        assert_eq!(fs::read_dir(&files_dir)?.count(), 0);
        assert_eq!(fs::read_dir(&info_dir)?.count(), 0);
        assert_eq!(fs::read_dir(&expunged_dir)?.count(), 0);
        assert_eq!(fs::read(outside_dir.join("keep.txt"))?, b"must-not-delete");

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn empty_linux_trash_roots_handles_readonly_dirs_and_preserves_failed_trashinfo() -> TestResult
    {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new()?;
        let trash_dir = tmp.path().join("Trash");
        let files_dir = trash_dir.join("files");
        let info_dir = trash_dir.join("info");
        fs::create_dir_all(&files_dir)?;
        fs::create_dir_all(&info_dir)?;

        // Read-only Go-style module directory inside Trash (0555).
        let ro_mod = files_dir.join("go_mod_cache");
        fs::create_dir_all(&ro_mod)?;
        fs::write(ro_mod.join("mod.go"), vec![1u8; 400])?;
        fs::set_permissions(ro_mod.join("mod.go"), fs::Permissions::from_mode(0o444))?;
        fs::set_permissions(&ro_mod, fs::Permissions::from_mode(0o555))?;
        fs::write(
            info_dir.join("go_mod_cache.trashinfo"),
            "[Trash Info]\nPath=/tmp/go_mod_cache\n",
        )?;

        let res = empty_linux_trash_roots(std::slice::from_ref(&trash_dir), false)?;
        assert_eq!(res.items_removed, 1);
        assert_eq!(res.bytes_freed, 400);
        assert_eq!(res.failed_count, 0);
        assert!(!path_exists_nofollow(&ro_mod));
        assert!(!info_dir.join("go_mod_cache.trashinfo").exists());

        // Separate Trash dir whose `files/` denies write -> `.trashinfo` must be preserved.
        // Note: only meaningful when not running as root.
        if nix::unistd::Uid::current().as_raw() != 0 {
            let locked_trash = tmp.path().join("LockedTrash");
            let locked_files = locked_trash.join("files");
            let locked_info = locked_trash.join("info");
            fs::create_dir_all(&locked_files)?;
            fs::create_dir_all(&locked_info)?;
            fs::write(locked_files.join("stuck.bin"), b"stuck")?;
            fs::write(
                locked_info.join("stuck.bin.trashinfo"),
                "[Trash Info]\nPath=/tmp/stuck.bin\n",
            )?;
            fs::set_permissions(&locked_files, fs::Permissions::from_mode(0o555))?;

            let failed = empty_linux_trash_roots(std::slice::from_ref(&locked_trash), false);
            // Restore permissions immediately before assertions so TempDir cleanup succeeds.
            fs::set_permissions(&locked_files, fs::Permissions::from_mode(0o755))?;
            let failed = failed?;
            assert_eq!(failed.failed_count, 1);
            assert_eq!(failed.items_removed, 0);
            assert!(locked_files.join("stuck.bin").exists());
            assert!(locked_info.join("stuck.bin.trashinfo").exists());
        }

        Ok(())
    }

    #[test]
    fn empty_macos_trash_roots_preserves_localized_and_emits_permission_notice() -> TestResult {
        let tmp = TempDir::new()?;
        let home_trash = tmp.path().join(".Trash");
        fs::create_dir_all(&home_trash)?;
        fs::write(home_trash.join(".localized"), b"")?;
        fs::write(home_trash.join(".DS_Store"), b"\x00\x00\x00\x01Bud1")?;
        fs::write(home_trash.join("notes.txt"), vec![9u8; 300])?;

        let vol_trash = tmp.path().join("Volumes/USB/.Trashes/501");
        fs::create_dir_all(&vol_trash)?;
        fs::write(vol_trash.join("photo.jpg"), vec![7u8; 700])?;

        let dry =
            empty_macos_trash_roots(Some(&home_trash), std::slice::from_ref(&vol_trash), true)?;
        assert_eq!(dry.items_removed, 2);
        assert_eq!(dry.bytes_freed, 1000);
        assert!(home_trash.join("notes.txt").exists());
        assert!(home_trash.join(".DS_Store").exists());

        let live =
            empty_macos_trash_roots(Some(&home_trash), std::slice::from_ref(&vol_trash), false)?;
        assert_eq!(live.items_removed, 2);
        assert_eq!(live.bytes_freed, 1000);
        assert_eq!(live.failed_count, 0);
        assert!(home_trash.is_dir());
        assert!(vol_trash.is_dir());
        assert!(home_trash.join(".localized").exists());
        assert!(!home_trash.join(".DS_Store").exists());
        assert!(!home_trash.join("notes.txt").exists());
        assert!(!vol_trash.join("photo.jpg").exists());

        #[cfg(unix)]
        if nix::unistd::Uid::current().as_raw() != 0 {
            use std::os::unix::fs::PermissionsExt;

            let denied_trash = tmp.path().join("DeniedTrash");
            fs::create_dir_all(&denied_trash)?;
            fs::write(denied_trash.join("secret.txt"), b"x")?;
            fs::set_permissions(&denied_trash, fs::Permissions::from_mode(0o000))?;

            let res = empty_macos_trash_roots(Some(&denied_trash), &[], false);
            fs::set_permissions(&denied_trash, fs::Permissions::from_mode(0o755))?;
            let res = res?;
            assert_eq!(res.failed_count, 1);
            assert_eq!(res.permission_notices.len(), 1);
            assert_eq!(res.permission_notices[0].hint, MACOS_TRASH_FDA_HINT);
        }

        Ok(())
    }

    #[test]
    fn empty_windows_trash_roots_preserves_desktop_ini_and_cleans_orphan_metadata() -> TestResult {
        let tmp = TempDir::new()?;
        let sid_dir = tmp.path().join("$Recycle.Bin").join("S-1-5-21-1001");
        fs::create_dir_all(&sid_dir)?;
        fs::write(sid_dir.join("desktop.ini"), b"[.ShellClassInfo]\n")?;
        fs::write(sid_dir.join("$IABC123"), b"meta")?;
        fs::write(sid_dir.join("$RABC123"), vec![5u8; 640])?;
        // Orphan metadata without matching $R payload.
        fs::write(sid_dir.join("$IORPHAN"), b"orphan-meta")?;

        let dry = empty_windows_trash_roots(std::slice::from_ref(&sid_dir), true)?;
        assert_eq!(dry.items_removed, 1);
        assert_eq!(dry.bytes_freed, 640);
        assert!(sid_dir.join("$RABC123").exists());
        assert!(sid_dir.join("$IABC123").exists());

        let live = empty_windows_trash_roots(std::slice::from_ref(&sid_dir), false)?;
        assert_eq!(live.items_removed, 1);
        assert_eq!(live.bytes_freed, 640);
        assert_eq!(live.failed_count, 0);
        assert!(sid_dir.is_dir());
        assert!(sid_dir.join("desktop.ini").exists());
        assert!(!sid_dir.join("$RABC123").exists());
        assert!(!sid_dir.join("$IABC123").exists());
        assert!(!sid_dir.join("$IORPHAN").exists());

        Ok(())
    }

    #[test]
    fn empty_linux_trash_roots_removes_all_siblings_after_empty_subdirs_symlinks_and_readonly_dirs()
    -> TestResult {
        let tmp = TempDir::new()?;
        let trash_dir = tmp.path().join("Trash");
        let files_dir = trash_dir.join("files");
        let info_dir = trash_dir.join("info");
        fs::create_dir_all(&files_dir)?;
        fs::create_dir_all(&info_dir)?;

        let outside_dir = tmp.path().join("outside_protected");
        fs::create_dir_all(&outside_dir)?;
        let outside_file = outside_dir.join("keep_me.txt");
        fs::write(&outside_file, b"external-intact")?;

        let complex_root = files_dir.join("complex_tree");
        fs::create_dir_all(&complex_root)?;

        // Multiple empty nested subdirectories + sibling files & sibling subdirectories.
        fs::create_dir_all(complex_root.join("00_empty_nested/deep_empty"))?;
        fs::create_dir_all(complex_root.join("zz_empty_nested/empty_leaf"))?;
        fs::write(complex_root.join("a_sibling_file.txt"), vec![0x11; 120])?;
        fs::write(complex_root.join("z_sibling_file.txt"), vec![0x22; 230])?;
        fs::create_dir_all(complex_root.join("m_sibling_dir/sub_a"))?;
        fs::create_dir_all(complex_root.join("m_sibling_dir/sub_empty"))?;
        fs::write(
            complex_root.join("m_sibling_dir/sub_a/payload.bin"),
            vec![0x33; 340],
        )?;

        // Symlinks to external file and external directory (must unlink links only).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_file, complex_root.join("b_link_to_file"))?;
            std::os::unix::fs::symlink(&outside_dir, complex_root.join("y_link_to_dir"))?;
            std::os::unix::fs::symlink(
                &outside_file,
                complex_root.join("m_sibling_dir/inner_link"),
            )?;
        }

        // Read-only nested subdirectories (including 0o000 on Unix non-root to exercise fchmodat nofollow).
        let ro_sub = complex_root.join("ro_subdir");
        fs::create_dir_all(ro_sub.join("nested_ro"))?;
        fs::write(ro_sub.join("nested_ro/locked.dat"), vec![0x44; 450])?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                ro_sub.join("nested_ro/locked.dat"),
                fs::Permissions::from_mode(0o444),
            )?;
            fs::set_permissions(ro_sub.join("nested_ro"), fs::Permissions::from_mode(0o555))?;
            fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555))?;
            if nix::unistd::Uid::current().as_raw() != 0 {
                let no_perm_sub = complex_root.join("zero_perm_subdir");
                fs::create_dir_all(no_perm_sub.join("inner"))?;
                fs::write(no_perm_sub.join("inner/hidden.bin"), vec![0x55; 60])?;
                fs::set_permissions(&no_perm_sub, fs::Permissions::from_mode(0o000))?;
            }
        }

        fs::write(
            info_dir.join("complex_tree.trashinfo"),
            "[Trash Info]\nPath=/tmp/complex_tree\n",
        )?;

        let expected_bytes = {
            #[cfg(unix)]
            if nix::unistd::Uid::current().as_raw() != 0 {
                120 + 230 + 340 + 450 + 60
            } else {
                120 + 230 + 340 + 450
            }
            #[cfg(not(unix))]
            {
                120 + 230 + 340 + 450
            }
        };

        let res = empty_linux_trash_roots(std::slice::from_ref(&trash_dir), false)?;
        assert_eq!(res.failed_count, 0, "errors: {:?}", res.errors);
        assert_eq!(res.items_removed, 1);
        assert_eq!(res.bytes_freed, expected_bytes);
        assert!(!path_exists_nofollow(&complex_root));
        assert_eq!(fs::read_dir(&files_dir)?.count(), 0);
        assert_eq!(fs::read_dir(&info_dir)?.count(), 0);
        assert_eq!(fs::read(&outside_file)?, b"external-intact");

        Ok(())
    }

    #[test]
    fn windows_volume_serial_comparison_handles_match_mismatch_and_zero() {
        assert!(volume_serials_match(Some(0xA1B2_C3D4), Some(0xA1B2_C3D4)));
        assert!(!volume_serials_match(Some(0xA1B2_C3D4), Some(0x1111_2222)));
        assert!(!volume_serials_match(Some(0), Some(0)));
        assert!(!volume_serials_match(None, Some(0xA1B2_C3D4)));
        assert_eq!(ensure_trailing_backslash(r"C:"), r"C:\");
        assert_eq!(ensure_trailing_backslash(r"C:\"), r"C:\");
    }
}
