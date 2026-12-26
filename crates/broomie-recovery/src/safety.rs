//! Safety guardrails for path validation, filename sanitization, and atomic no-clobber writes.
//!
//! Includes `portable_name` sanitization adapted from `sudo-py-dev/reclaim` (MIT).

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

use tempfile::Builder;

use crate::model::RecoveryError;

/// Maximum filename length in UTF-8 bytes enforced by [`portable_name`].
const MAX_FILENAME_BYTES: usize = 200;

/// Maximum conflict rename suffix attempts (`stem (1).ext` .. `stem (N).ext`).
const MAX_NOCLOBBER_ATTEMPTS: u32 = 10_000;

/// Windows reserved DOS device names (case-insensitive, with or without extension).
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Returns `true` if `ch` is a Unicode bidirectional override/isolate control character
/// that can spoof filename extensions (e.g. RTLO `U+202E`).
#[must_use]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Sanitizes an untrusted filename into a portable, safe leaf filename.
///
/// - Strips control characters and Unicode Bidi overrides (`U+061C`, `U+200E..=U+200F`,
///   `U+202A..=U+202E`, `U+2066..=U+2069`).
/// - Replaces path separators and OS-reserved filename characters (`/\:*?"<>|`) with `_`.
/// - Trims trailing dots/spaces (Windows hazard) and collapses `.` / `..`.
/// - Prefixes `_` on Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..=9`,
///   `LPT1..=9`, case-insensitive, even with extensions like `CON.txt`).
/// - Truncates safely at UTF-8 char boundaries within [`MAX_FILENAME_BYTES`], preserving extension
///   when possible.
#[must_use]
pub fn portable_name(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() || is_bidi_control(ch) {
            continue;
        }
        if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            cleaned.push('_');
        } else {
            cleaned.push(ch);
        }
    }

    let trimmed = cleaned.trim().trim_end_matches(['.', ' ']).to_string();
    let mut name = if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "recovered".to_string()
    } else {
        trimmed
    };

    // Guard Windows reserved device names even if followed by an extension (e.g. `con.txt`).
    let stem_upper = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem_upper.as_str()) {
        name.insert(0, '_');
    }

    truncate_filename_utf8(&name, MAX_FILENAME_BYTES)
}

fn truncate_filename_utf8(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_string();
    }

    // Preserve a short extension if present so file associations remain intact.
    if let Some(dot_idx) = name.rfind('.') {
        let ext = &name[dot_idx..];
        let stem = &name[..dot_idx];
        if !stem.is_empty() && ext.len() < max_bytes / 2 {
            let budget = max_bytes - ext.len();
            let truncated_stem = truncate_str_boundary(stem, budget);
            if !truncated_stem.is_empty() {
                return format!("{truncated_stem}{ext}");
            }
        }
    }

    let truncated = truncate_str_boundary(name, max_bytes);
    if truncated.is_empty() {
        "recovered".to_string()
    } else {
        truncated.to_string()
    }
}

fn truncate_str_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Lexically normalizes a path while rejecting null bytes and any `..` (`ParentDir`) components.
pub fn lexical_normalize(path: &Path) -> Result<PathBuf, RecoveryError> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err(RecoveryError::PathTraversal(
            "path contains null byte".to_string(),
        ));
    }

    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(RecoveryError::PathTraversal(format!(
                    "parent traversal '..' rejected in {}",
                    path.display()
                )));
            }
            Component::Normal(seg) => {
                if seg.to_string_lossy().contains('\0') {
                    return Err(RecoveryError::PathTraversal(
                        "path segment contains null byte".to_string(),
                    ));
                }
                out.push(seg);
            }
        }
    }

    if out.as_os_str().is_empty() {
        return Err(RecoveryError::PathTraversal(
            "normalized path is empty".to_string(),
        ));
    }
    Ok(out)
}

/// Default system and credential prefixes that recovery/restore operations must never target.
#[must_use]
pub fn default_forbidden_prefixes() -> Vec<PathBuf> {
    let mut prefixes = Vec::new();

    #[cfg(unix)]
    {
        for sys_dir in [
            "/etc",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/boot",
            "/proc",
            "/sys",
            "/dev",
            "/System",
            "/Library",
            "/Applications",
        ] {
            prefixes.push(PathBuf::from(sys_dir));
        }
    }

    #[cfg(windows)]
    {
        prefixes.extend(collect_windows_forbidden_prefixes_with(|key| {
            std::env::var(key).ok()
        }));
    }

    if let Some(base) = directories::BaseDirs::new() {
        let home = base.home_dir();
        for cred in [".ssh", ".gnupg", ".aws", ".kube", ".docker"] {
            prefixes.push(home.join(cred));
        }
    }

    prefixes
}

/// Validates that `path` is a safe destination for restoring or exporting recovered files.
///
/// Rejects:
/// - `..` parent traversal and null bytes
/// - non-absolute paths
/// - symlinks on the target or intermediate path components escaping into forbidden prefixes
/// - paths inside `default_forbidden_prefixes()` or caller-supplied `forbidden_prefixes`
pub fn validate_safe_restore_target(
    path: &Path,
    forbidden_prefixes: &[PathBuf],
) -> Result<PathBuf, RecoveryError> {
    let normalized = lexical_normalize(path)?;
    if !normalized.is_absolute() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: normalized,
            reason: "restore target must be an absolute path".to_string(),
        });
    }

    let mut all_forbidden = default_forbidden_prefixes();
    all_forbidden.extend(forbidden_prefixes.iter().cloned());

    // Normalize & canonicalize forbidden prefixes where possible (e.g. /etc -> /private/etc).
    let mut resolved_forbidden = Vec::with_capacity(all_forbidden.len() * 2);
    for prefix in &all_forbidden {
        if let Ok(norm) = lexical_normalize(prefix) {
            if let Ok(canon) = std::fs::canonicalize(&norm) {
                resolved_forbidden.push(canon);
            }
            resolved_forbidden.push(norm);
        }
    }

    check_against_forbidden(&normalized, &resolved_forbidden)?;

    // Walk ancestors to detect symlink escapes and validate the canonicalized deepest ancestor.
    let mut existing_ancestor: Option<PathBuf> = None;
    let mut tail_segments: Vec<&OsStr> = Vec::new();
    let mut cursor: &Path = &normalized;

    loop {
        if let Ok(meta) = std::fs::symlink_metadata(cursor) {
            if meta.file_type().is_symlink() {
                // Verify where this symlink resolves so symlinked system dirs cannot be abused.
                match std::fs::canonicalize(cursor) {
                    Ok(canon_link) => {
                        check_against_forbidden(&canon_link, &resolved_forbidden)?;
                        existing_ancestor = Some(cursor.to_path_buf());
                        break;
                    }
                    Err(e) => {
                        // Reject unresolvable intermediate symlinks; at the exact leaf, fall back
                        // to validating its parent directory so no-clobber Skip/Rename can handle
                        // an existing dangling symlink safely.
                        if !tail_segments.is_empty() {
                            return Err(RecoveryError::UnsafeTargetPath {
                                path: normalized.clone(),
                                reason: format!("unresolvable symlink in target path: {e}"),
                            });
                        }
                    }
                }
            } else {
                existing_ancestor = Some(cursor.to_path_buf());
                break;
            }
        }

        match (cursor.file_name(), cursor.parent()) {
            (Some(name), Some(parent)) => {
                tail_segments.push(name);
                cursor = parent;
            }
            _ => break,
        }
    }

    if let Some(ancestor) = existing_ancestor {
        let canon = std::fs::canonicalize(&ancestor)?;
        let mut resolved = canon;
        for seg in tail_segments.into_iter().rev() {
            resolved.push(seg);
        }
        check_against_forbidden(&resolved, &resolved_forbidden)?;
    }

    Ok(normalized)
}

fn check_against_forbidden(path: &Path, forbidden: &[PathBuf]) -> Result<(), RecoveryError> {
    for prefix in forbidden {
        if path_starts_with(path, prefix) {
            return Err(RecoveryError::UnsafeTargetPath {
                path: path.to_path_buf(),
                reason: format!("targets protected prefix {}", prefix.display()),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WindowsPathRoot {
    Relative,
    Rooted,
    DriveAbs(u8),
    DriveRel(u8),
    Unc { server: String, share: String },
    Device,
}

/// Case-insensitive Windows path prefix check that normalizes `\\?\`, `\\.\`, and `\\?\UNC\`
/// prefixes, forward/backslash separators, `.` / `..` segments, and Unicode-aware NTFS case
/// folding.
#[must_use]
pub fn windows_path_starts_with_ci(path: &str, prefix: &str) -> bool {
    let (Some((path_root, path_parts)), Some((prefix_root, prefix_parts))) = (
        windows_path_components_ci(path),
        windows_path_components_ci(prefix),
    ) else {
        return false;
    };
    if path_root != prefix_root {
        return false;
    }
    match prefix_root {
        WindowsPathRoot::Relative | WindowsPathRoot::DriveRel(_) => {
            if prefix_parts.is_empty() {
                return path_parts.is_empty();
            }
        }
        WindowsPathRoot::Device => {
            if prefix_parts.is_empty() {
                return false;
            }
        }
        WindowsPathRoot::Unc { .. } | WindowsPathRoot::Rooted | WindowsPathRoot::DriveAbs(_) => {}
    }
    path_parts.starts_with(&prefix_parts)
}

fn windows_path_components_ci(raw: &str) -> Option<(WindowsPathRoot, Vec<String>)> {
    let unified = raw.replace('\\', "/");
    let (is_unc, is_verbatim, had_namespace_prefix, rest) = if unified
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"//?/unc/"))
    {
        (true, true, true, &unified[8..])
    } else if unified
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"//./unc/"))
    {
        (true, false, true, &unified[8..])
    } else if let Some(after) = unified.strip_prefix("//?/") {
        (false, true, true, after)
    } else if let Some(after) = unified.strip_prefix("//./") {
        (false, false, true, after)
    } else if let Some(after) = unified.strip_prefix("//") {
        (true, false, false, after)
    } else {
        (false, false, false, unified.as_str())
    };
    if rest.is_empty() {
        return None;
    }

    let (root, body) = if is_unc {
        let mut segs = rest.splitn(3, '/');
        let server = segs.next().unwrap_or("");
        let share = segs.next().unwrap_or("");
        if server.is_empty()
            || server == "."
            || server == ".."
            || share.is_empty()
            || share == "."
            || share == ".."
        {
            return None;
        }
        let remainder = segs.next().unwrap_or("");
        (
            WindowsPathRoot::Unc {
                server: server.to_lowercase(),
                share: share.to_lowercase(),
            },
            remainder,
        )
    } else if rest.len() >= 2
        && rest.as_bytes()[0].is_ascii_alphabetic()
        && rest.as_bytes()[1] == b':'
    {
        let drive = rest.as_bytes()[0].to_ascii_lowercase();
        let after_drive = &rest[2..];
        if after_drive.starts_with('/') {
            (WindowsPathRoot::DriveAbs(drive), after_drive)
        } else if had_namespace_prefix {
            (WindowsPathRoot::Device, rest)
        } else {
            (WindowsPathRoot::DriveRel(drive), after_drive)
        }
    } else if had_namespace_prefix {
        (WindowsPathRoot::Device, rest)
    } else if rest.starts_with('/') {
        (WindowsPathRoot::Rooted, rest)
    } else {
        (WindowsPathRoot::Relative, rest)
    };

    let is_relative = matches!(
        root,
        WindowsPathRoot::Relative | WindowsPathRoot::DriveRel(_)
    );
    let mut parts: Vec<String> = Vec::new();
    for seg in body.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| last != "..") {
                    parts.pop();
                } else if is_relative {
                    parts.push("..".to_string());
                }
            }
            other => {
                if is_verbatim {
                    parts.push(other.to_lowercase());
                } else {
                    let cleaned = other.trim_end_matches(['.', ' ']);
                    if cleaned.is_empty() {
                        parts.push(other.to_lowercase());
                    } else {
                        parts.push(cleaned.to_lowercase());
                    }
                }
            }
        }
    }
    if matches!(root, WindowsPathRoot::Device) && parts.is_empty() {
        return None;
    }
    Some((root, parts))
}

#[cfg_attr(windows, allow(dead_code))]
fn posix_path_components(path: &Path) -> (bool, Vec<std::ffi::OsString>) {
    let mut is_abs = false;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                is_abs = true;
                parts.push(p.as_os_str().to_os_string());
            }
            Component::RootDir => {
                is_abs = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().is_some_and(|last| last != "..") {
                    parts.pop();
                } else if !is_abs {
                    parts.push(std::ffi::OsString::from(".."));
                }
            }
            Component::Normal(seg) => {
                parts.push(seg.to_os_string());
            }
        }
    }
    (is_abs, parts)
}

#[cfg_attr(windows, allow(dead_code))]
fn posix_path_starts_with(path: &Path, prefix: &Path) -> bool {
    if path.as_os_str().is_empty() || prefix.as_os_str().is_empty() {
        return false;
    }
    let (path_abs, path_parts) = posix_path_components(path);
    let (prefix_abs, prefix_parts) = posix_path_components(prefix);
    if path_abs != prefix_abs {
        return false;
    }
    if !prefix_abs && prefix_parts.is_empty() {
        return path_parts.is_empty();
    }
    path_parts.starts_with(&prefix_parts)
}

#[cfg(windows)]
pub(crate) fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    windows_path_starts_with_ci(&path.to_string_lossy(), &prefix.to_string_lossy())
}

#[cfg(not(windows))]
pub(crate) fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    posix_path_starts_with(path, prefix)
}

/// Validates a relative path inside a snapshot or archive, rejecting absolute paths,
/// `..`, and null bytes.
pub fn validate_relative_subpath(rel_path: &Path) -> Result<PathBuf, RecoveryError> {
    if rel_path.is_absolute() {
        return Err(RecoveryError::PathTraversal(format!(
            "expected relative path, got absolute {}",
            rel_path.display()
        )));
    }
    if rel_path.as_os_str().is_empty() {
        return Ok(PathBuf::new());
    }
    let raw = rel_path.to_string_lossy();
    if raw.contains('\0') {
        return Err(RecoveryError::PathTraversal(
            "relative path contains null byte".to_string(),
        ));
    }
    let mut out = PathBuf::new();
    for component in rel_path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => out.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RecoveryError::PathTraversal(format!(
                    "disallowed component in relative path {}",
                    rel_path.display()
                )));
            }
        }
    }
    Ok(out)
}

/// Formats a numbered conflict filename (`stem (1).ext` or `name (1)`).
#[must_use]
pub fn numbered_filename(base: &str, attempt: u32) -> String {
    if attempt == 0 {
        return base.to_string();
    }
    if let Some((stem, ext)) = base.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
    {
        return format!("{stem} ({attempt}).{ext}");
    }
    format!("{base} ({attempt})")
}

/// Writes a recovered file safely via a private temporary file (`0o600` on Unix), `sync_all`,
/// and `persist_noclobber` with automatic `stem (1).ext` numbering so an existing file is NEVER
/// overwritten.
pub fn write_atomic_noclobber<F>(
    dest_dir: &Path,
    filename: &str,
    write_fn: F,
) -> Result<PathBuf, RecoveryError>
where
    F: FnOnce(&mut File) -> Result<(), RecoveryError>,
{
    let safe_dir = canonicalize_safe_restore_prefix(dest_dir)?;
    create_dir_all_nofollow(&safe_dir)?;
    let safe_name = portable_name(filename);

    let mut builder = Builder::new();
    builder.prefix(".broomie-rec-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o600));
    }

    let mut named_temp = builder.tempfile_in(&safe_dir)?;
    write_fn(named_temp.as_file_mut())?;
    named_temp.as_file().flush()?;
    named_temp.as_file().sync_all()?;

    for attempt in 0..=MAX_NOCLOBBER_ATTEMPTS {
        let candidate_name = numbered_filename(&safe_name, attempt);
        let candidate_path = safe_dir.join(&candidate_name);
        match named_temp.persist_noclobber(&candidate_path) {
            Ok(_file) => {
                sync_dir_best_effort(&safe_dir);
                return Ok(dest_dir.join(&candidate_name));
            }
            Err(err) if err.error.kind() == ErrorKind::AlreadyExists => {
                named_temp = err.file;
            }
            Err(err) => return Err(RecoveryError::Io(err.error)),
        }
    }

    Err(RecoveryError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        format!(
            "exceeded {MAX_NOCLOBBER_ATTEMPTS} no-clobber attempts for {}",
            safe_name
        ),
    )))
}

/// Atomically writes JSON or binary state to `target_path` by creating a sibling temp file,
/// flushing + syncing, and persisting over `target_path` (used for `.map` state files).
pub fn write_state_file_atomic(target_path: &Path, data: &[u8]) -> Result<(), RecoveryError> {
    let parent = target_path
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: target_path.to_path_buf(),
            reason: "state file has no parent directory".to_string(),
        })?;
    let dir_to_prepare = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let safe_parent = canonicalize_safe_restore_prefix(dir_to_prepare)?;
    create_dir_all_nofollow(&safe_parent)?;
    if let Ok(meta) = fs::symlink_metadata(target_path)
        && meta.file_type().is_symlink()
    {
        return Err(RecoveryError::UnsafeTargetPath {
            path: target_path.to_path_buf(),
            reason: "refusing to overwrite symlink state file".to_string(),
        });
    }
    let file_name = target_path
        .file_name()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: target_path.to_path_buf(),
            reason: "state file has no filename".to_string(),
        })?;
    let safe_target = safe_parent.join(file_name);

    let mut builder = Builder::new();
    builder.prefix(".broomie-map-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o600));
    }

    let mut tmp = builder.tempfile_in(&safe_parent)?;
    tmp.as_file_mut().write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&safe_target)
        .map_err(|e| RecoveryError::Io(e.error))?;
    sync_dir_best_effort(&safe_parent);
    Ok(())
}

/// Returns available free space in bytes for `path` (or its deepest existing ancestor).
pub fn available_space_bytes(path: &Path) -> Result<u64, RecoveryError> {
    let probe = find_existing_ancestor(path)
        .ok_or_else(|| RecoveryError::NotFound(path.display().to_string()))?;

    #[cfg(unix)]
    {
        let stat = nix::sys::statvfs::statvfs(&probe)
            .map_err(|e| RecoveryError::Io(std::io::Error::from_raw_os_error(e as i32)))?;
        // Use fragment size (`f_frsize`) * available blocks for unprivileged user (`f_bavail`).
        #[allow(clippy::unnecessary_cast)]
        let avail = (stat.blocks_available() as u64).saturating_mul(stat.fragment_size() as u64);
        Ok(avail)
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let mut wide: Vec<u16> = probe.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut free_bytes_available: u64 = 0;
        // SAFETY: `wide` is null-terminated UTF-16 and `free_bytes_available` is a valid out pointer.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_bytes_available,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(RecoveryError::Io(std::io::Error::last_os_error()));
        }
        Ok(free_bytes_available)
    }
}

fn find_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if std::fs::symlink_metadata(p).is_ok() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

/// Collects protected Windows system prefixes dynamically from `%SystemRoot%`, `%WINDIR%`,
/// `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramW6432%`, and `%ProgramData%` (with
/// standard `C:\...` fallbacks when environment variables are unset).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn collect_windows_forbidden_prefixes_with<F>(mut get_env: F) -> Vec<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
{
    const VARS_AND_FALLBACKS: &[(&[&str], Option<&str>)] = &[
        (&["SystemRoot", "WINDIR"], Some(r"C:\Windows")),
        (&["ProgramFiles"], Some(r"C:\Program Files")),
        (&["ProgramFiles(x86)"], Some(r"C:\Program Files (x86)")),
        (&["ProgramW6432"], None),
        (&["ProgramData"], Some(r"C:\ProgramData")),
    ];

    let mut out = Vec::new();
    let mut seen_lower = Vec::<String>::new();

    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = trimmed.to_ascii_lowercase();
        if !seen_lower.contains(&key) {
            seen_lower.push(key);
            out.push(PathBuf::from(trimmed));
        }
    };

    for &(vars, fallback) in VARS_AND_FALLBACKS {
        let mut found_any = false;
        for var in vars {
            if let Some(val) = get_env(var)
                && !val.trim().is_empty()
            {
                push_unique(&val);
                found_any = true;
            }
        }
        if !found_any && let Some(fb) = fallback {
            push_unique(fb);
        }
    }

    out
}

pub(crate) fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(f) = open_dir_readonly_nofollow(dir)
            && let Err(err) = f.sync_all()
        {
            tracing::debug!(dir = %dir.display(), error = %err, "directory sync skipped");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Opens an existing directory read-only without following symlinks (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW` on Unix).
#[cfg(unix)]
pub(crate) fn open_dir_readonly_nofollow(path: &Path) -> Result<File, RecoveryError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "target directory must be a non-symlink directory".to_string(),
        });
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        opts.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    }
    Ok(opts.open(path)?)
}

/// Opens a regular file read-only with `O_NOFOLLOW` on Unix to prevent symlink swaps.
pub(crate) fn open_readonly_nofollow(path: &Path) -> Result<File, RecoveryError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "source path must be a regular non-symlink file".to_string(),
        });
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: path.to_path_buf(),
            reason: "opened source descriptor is not a regular file".to_string(),
        });
    }
    Ok(file)
}

/// Sanitizes ONLY the terminal normal filename component via [`portable_name`] prior to
/// [`validate_safe_restore_target`], preserving traversal/prefix checks for all other path forms.
#[must_use]
pub(crate) fn sanitize_restore_target_leaf(raw_target: &Path) -> PathBuf {
    if let Some(Component::Normal(leaf)) = raw_target.components().next_back()
        && let Some(parent) = raw_target.parent()
    {
        let safe_leaf = portable_name(&leaf.to_string_lossy());
        return parent.join(safe_leaf);
    }
    raw_target.to_path_buf()
}

/// Incrementally walks/creates `target` verifying with `symlink_metadata` at every directory
/// component that no segment is a pre-existing symlink or non-directory.
pub(crate) fn create_dir_all_nofollow(target: &Path) -> Result<(), RecoveryError> {
    let mut cur = PathBuf::new();
    for comp in target.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(RecoveryError::UnsafeTargetPath {
                    path: target.to_path_buf(),
                    reason: "destination directory contains parent traversal".to_string(),
                });
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(RecoveryError::UnsafeTargetPath {
                                path: cur,
                                reason:
                                    "destination traverses a pre-existing symlink or non-directory"
                                        .to_string(),
                            });
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => match fs::create_dir(&cur) {
                        Ok(()) => {}
                        Err(race_err) if race_err.kind() == ErrorKind::AlreadyExists => {
                            let meta = fs::symlink_metadata(&cur)?;
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                return Err(RecoveryError::UnsafeTargetPath {
                                    path: cur,
                                    reason:
                                        "destination component became a symlink or non-directory"
                                            .to_string(),
                                });
                            }
                        }
                        Err(other) => return Err(other.into()),
                    },
                    Err(err) => return Err(err.into()),
                }
            }
        }
    }
    Ok(())
}

/// Resolves the deepest existing ancestor of an already-validated restore target via `canonicalize`
/// while preserving any not-yet-created trailing directory segments, so standard OS root symlinks
/// (such as macOS `/var -> /private/var`) do not trip per-component `create_dir_all_nofollow`.
pub(crate) fn canonicalize_safe_restore_prefix(path: &Path) -> Result<PathBuf, RecoveryError> {
    let mut existing = path.to_path_buf();
    let mut tail_segments = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(|n| n.to_os_string()) else {
            break;
        };
        tail_segments.push(name);
        if !existing.pop() {
            break;
        }
    }
    let mut resolved = fs::canonicalize(&existing)?;
    for seg in tail_segments.into_iter().rev() {
        resolved.push(seg);
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{path_starts_with, posix_path_starts_with, windows_path_starts_with_ci};

    #[test]
    fn windows_path_starts_with_ci_handles_multibyte_utf8_at_byte_8_without_panicking() {
        // Byte index 8 lands inside a multi-byte UTF-8 character in each case:
        // - `C:\日本語\...`: `C:\` (3B) + `日` (3B) + `本` (3B -> spans bytes 6..9)
        // - `/Users/đức/...`: `/Users/` (7B) + `đ` (2B -> spans bytes 7..9)
        // - `/home/日本語/...`: `/home/` (6B) + `日` (3B -> spans bytes 6..9)
        assert!(windows_path_starts_with_ci(
            r"C:\日本語\subdir\file.txt",
            r"c:\日本語",
        ));
        assert!(windows_path_starts_with_ci(
            r"\\?\C:\日本語\subdir\file.txt",
            r"C:\日本語",
        ));
        assert!(windows_path_starts_with_ci(
            "/Users/đức/Library/Caches/broomie",
            "/users/đức",
        ));
        assert!(windows_path_starts_with_ci(
            "/home/日本語/vault/batches/item",
            "/home/日本語",
        ));
        assert!(windows_path_starts_with_ci(
            r"\\?\UNC\Server\日本語\vault\item",
            r"\\server\日本語",
        ));
        assert!(!windows_path_starts_with_ci(
            r"C:\日本語Extra\file.txt",
            r"c:\日本語",
        ));
    }

    #[test]
    fn path_starts_with_rejects_parent_traversal_and_edge_cases() {
        // Windows `..` traversal must never pass vault containment.
        assert!(!windows_path_starts_with_ci(
            r"C:\vault\..\..\victim.txt",
            r"C:\vault",
        ));
        assert!(!windows_path_starts_with_ci(
            r"\\?\C:\vault\..\..\victim.txt",
            r"C:\vault",
        ));
        assert!(windows_path_starts_with_ci(
            r"C:\vault\sub\..\item.bin",
            r"C:\vault",
        ));
        assert!(!windows_path_starts_with_ci(r"..\vault\item.bin", r"vault",));

        // Unix/POSIX `..` traversal must never pass vault containment.
        assert!(!posix_path_starts_with(
            Path::new("/vault/../../victim.txt"),
            Path::new("/vault"),
        ));
        assert!(posix_path_starts_with(
            Path::new("/vault/sub/../item.bin"),
            Path::new("/vault"),
        ));
        assert!(!posix_path_starts_with(
            Path::new("../vault/item.bin"),
            Path::new("vault"),
        ));
        assert!(!posix_path_starts_with(
            Path::new("/foo/bar"),
            Path::new("foo"),
        ));
        assert!(!path_starts_with(
            Path::new("/vault/../../victim.txt"),
            Path::new("/vault"),
        ));

        // (a) Rooted `\foo\bar` must NOT match relative `foo` (and vice versa).
        assert!(!windows_path_starts_with_ci(r"\foo\bar", "foo"));
        assert!(!windows_path_starts_with_ci(r"foo\bar", r"\foo"));
        assert!(windows_path_starts_with_ci(r"\foo\bar", r"\foo"));
        assert!(windows_path_starts_with_ci(r"foo\bar", "foo"));

        // (b) Bare `\\` and incomplete UNC `\\server` must NOT match `\\server\share`.
        assert!(!windows_path_starts_with_ci(r"\\server\share", r"\\"));
        assert!(!windows_path_starts_with_ci(
            r"\\server\share\sub",
            r"\\server",
        ));
        assert!(!windows_path_starts_with_ci(
            r"\\server\share\sub",
            r"\\server\",
        ));
        assert!(!windows_path_starts_with_ci(
            r"\\server\share\..\..\other\share",
            r"\\other\share",
        ));
        assert!(!windows_path_starts_with_ci(
            r"\\server\share\vault\..\..\victim.txt",
            r"\\server\share\vault",
        ));

        // (c) Win32 device namespace `\\.\C:\foo` must NOT be misclassified as UNC.
        assert!(windows_path_starts_with_ci(r"\\.\C:\foo\bar", r"C:\foo"));
        assert!(!windows_path_starts_with_ci(r"\\.\C:\foo", r"\\C:\foo"));
        assert!(!windows_path_starts_with_ci(
            r"\\.\C:\foo",
            r"\\server\share",
        ));
        assert!(!windows_path_starts_with_ci(
            r"\\.\PhysicalDrive0",
            "PhysicalDrive0",
        ));
        assert!(!windows_path_starts_with_ci(r"\\.\C:\foo", r"\\.\"));

        // (d) Unicode-aware NTFS case folding (e.g. `Đ` / `đ`).
        assert!(windows_path_starts_with_ci(r"C:\Đức\file", r"c:\đức"));
        assert!(windows_path_starts_with_ci(
            r"\\?\UNC\Server\Đức\vault\item",
            r"\\server\đức",
        ));

        // Verbatim `\\?\` paths preserve trailing `.` and ` ` (distinct NTFS entry).
        assert!(!windows_path_starts_with_ci(
            r"\\?\C:\Users\Alice.",
            r"C:\Users\Alice",
        ));
        assert!(!windows_path_starts_with_ci(
            r"\\?\C:\Users\Alice.\file.txt",
            r"C:\Users\Alice",
        ));
        assert!(!windows_path_starts_with_ci(
            r"\\?\C:\Users\Alice ",
            r"C:\Users\Alice",
        ));
        assert!(windows_path_starts_with_ci(
            r"\\?\C:\Users\Alice.\file.txt",
            r"\\?\C:\Users\Alice.",
        ));

        // Bare drive-relative `C:` must not match drive-absolute `C:\Users\Alice`.
        assert!(!windows_path_starts_with_ci(r"C:\Users\Alice", "C:"));
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_noclobber_resolves_symlinked_prefix_dir() {
        use std::io::Write;

        let tmp = tempfile::tempdir().expect("tempdir");
        let real_dir = tmp.path().join("real");
        std::fs::create_dir_all(&real_dir).expect("mkdir");
        let link_dir = tmp.path().join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink");
        let target_dir = link_dir.join("sub");

        let written = super::write_atomic_noclobber(&target_dir, "out.bin", |f| {
            f.write_all(b"hello")?;
            Ok(())
        })
        .expect("write_atomic_noclobber through symlinked prefix");
        let canon_real = std::fs::canonicalize(&real_dir).expect("canon");
        assert_eq!(written, target_dir.join("out.bin"));
        assert_eq!(
            std::fs::canonicalize(&written).expect("written canon"),
            canon_real.join("sub").join("out.bin")
        );
        assert_eq!(std::fs::read(&written).expect("read"), b"hello");
    }
}
