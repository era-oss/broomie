//! Tier 1 Recovery: Cross-platform OS Trash / Recycle Bin parsing, `.DS_Store` Put-Back
//! reconstruction, Broomie audit-log 1-Click Undo correlation, and safe restore.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local, NaiveDateTime, TimeZone, Utc};
use tempfile::Builder;

use crate::model::{
    AuditDeletionRef, AuditUndoSession, ConflictPolicy, RecoveryError, RecoveryExportItemResult,
    RecoveryExportSummary, TrashItem, TrashPermissionNotice, TrashScanReport,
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
fn list_linux_trash_report() -> Result<TrashScanReport, RecoveryError> {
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

    scan_linux_trash_roots(&dirs)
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
fn list_windows_trash() -> Result<Vec<TrashItem>, RecoveryError> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

    let mut items = Vec::new();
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
            if path.is_dir()
                && let Ok(mut sub) = list_windows_trash_in_dir(&path)
            {
                items.append(&mut sub);
            }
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
fn list_macos_trash_report() -> Result<TrashScanReport, RecoveryError> {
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
    #[cfg(not(unix))]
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
}
