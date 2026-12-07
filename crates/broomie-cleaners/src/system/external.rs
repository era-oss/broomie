use std::path::{Component, Path, PathBuf};

use broomie_platform::{
    collect_mount_points_under, is_container_or_vm_storage_path, is_read_only_filesystem,
    path_device_id,
};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{is_symlink_or_reparse_point, make_item_id, measure_path};
use crate::traits::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

const MAX_EXTERNAL_SCAN_DEPTH: usize = 12;

/// Scans an external drive, USB stick, or user-selected data volume `root` for cross-platform
/// OS metadata debris (`.DS_Store`, `._*`, `.Spotlight-V100`, `.Trashes`, `.fseventsd`,
/// `Thumbs.db`, `desktop.ini`).
///
/// Refuses scanning OS roots, system directories (`/`, `C:\`, `/usr`, `/etc`, `/var`,
/// `/System`, `/Windows`), and `$HOME` with [`CleanerError::InvalidTarget`]. Skips symlinks,
/// bounds recursion depth, and honors `cancel`.
pub fn scan_external_volume(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    validate_external_volume_root(root)?;

    let root_meta = std::fs::symlink_metadata(root)?;
    if is_symlink_or_reparse_point(&root_meta) {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing symlinked or reparse external volume root: {}",
            root.display()
        )));
    }
    if !root_meta.is_dir() {
        return Err(CleanerError::InvalidTarget(format!(
            "external volume root is not a directory: {}",
            root.display()
        )));
    }

    let canonical_root = std::fs::canonicalize(root)?;
    validate_external_volume_root(&canonical_root)?;

    // Ensure the root itself is readable before walking.
    let _ = std::fs::read_dir(&canonical_root)?;
    if is_read_only_filesystem(&canonical_root) {
        return Err(CleanerError::InvalidTarget(format!(
            "external volume is mounted read-only: {}",
            canonical_root.display()
        )));
    }
    let root_dev = path_device_id(&canonical_root);
    let child_mounts = collect_mount_points_under(&canonical_root);

    let mut items = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(canonical_root.clone(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };

        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }

            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if is_symlink_or_reparse_point(&meta) {
                continue;
            }
            #[cfg(unix)]
            if let Some(expected_dev) = root_dev {
                use std::os::unix::fs::MetadataExt;
                if meta.dev() != expected_dev {
                    continue;
                }
            }
            #[cfg(not(unix))]
            let _ = root_dev;
            if meta.is_dir()
                && (child_mounts.contains(&path)
                    || is_container_or_vm_storage_path(&path, None)
                    || is_read_only_filesystem(&path))
            {
                continue;
            }

            let name = entry.file_name();
            let name_str = name.to_string_lossy();

            if let Some(spec) = classify_volume_dir_debris(&name_str)
                && (meta.is_dir() || meta.is_file())
            {
                let (size_bytes, file_count) = measure_path(&path, cancel)?;
                items.push(CleanItem {
                    id: make_item_id("system.external", &path.to_string_lossy()),
                    cleaner_id: "system.external".to_string(),
                    label: spec.label.to_string(),
                    path,
                    allowed_root: Some(canonical_root.clone()),
                    size_bytes,
                    file_count,
                    category: CleanerCategory::System,
                    risk: spec.risk,
                    method: CleanMethod::FileDelete,
                    selected_by_default: spec.risk == RiskLevel::Safe,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: Some(spec.notes.to_string()),
                });
                continue;
            }

            if meta.is_file()
                && let Some(spec) = classify_volume_file_debris(&name_str)
            {
                items.push(CleanItem {
                    id: make_item_id("system.external", &path.to_string_lossy()),
                    cleaner_id: "system.external".to_string(),
                    label: spec.label.to_string(),
                    path,
                    allowed_root: Some(canonical_root.clone()),
                    size_bytes: meta.len(),
                    file_count: 1,
                    category: CleanerCategory::System,
                    risk: spec.risk,
                    method: CleanMethod::FileDelete,
                    selected_by_default: spec.risk == RiskLevel::Safe,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: Some(spec.notes.to_string()),
                });
                continue;
            }

            if meta.is_dir() && depth + 1 < MAX_EXTERNAL_SCAN_DEPTH {
                stack.push((path, depth + 1));
            }
        }
    }

    items.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(items)
}

struct DebrisSpec {
    label: &'static str,
    risk: RiskLevel,
    notes: &'static str,
}

fn classify_volume_dir_debris(name: &str) -> Option<DebrisSpec> {
    match name {
        ".Spotlight-V100" => Some(DebrisSpec {
            label: "macOS Spotlight Index (.Spotlight-V100)",
            risk: RiskLevel::Moderate,
            notes: "macOS Spotlight search index on external volume",
        }),
        ".Trashes" => Some(DebrisSpec {
            label: "macOS Volume Trash (.Trashes)",
            risk: RiskLevel::Moderate,
            notes: "macOS per-volume Trash folder containing deleted items on this volume",
        }),
        ".fseventsd" => Some(DebrisSpec {
            label: "macOS FSEvents Log (.fseventsd)",
            risk: RiskLevel::Moderate,
            notes: "macOS filesystem event log directory on external volume",
        }),
        _ => None,
    }
}

fn classify_volume_file_debris(name: &str) -> Option<DebrisSpec> {
    if name == ".DS_Store" {
        return Some(DebrisSpec {
            label: "macOS Finder Metadata (.DS_Store)",
            risk: RiskLevel::Safe,
            notes: "macOS Finder folder view metadata file",
        });
    }
    if name.starts_with("._") && name.len() > 2 {
        return Some(DebrisSpec {
            label: "macOS AppleDouble Resource Fork (._*)",
            risk: RiskLevel::Safe,
            notes: "macOS AppleDouble extended attribute sidecar file",
        });
    }
    if name.eq_ignore_ascii_case("Thumbs.db") {
        return Some(DebrisSpec {
            label: "Windows Thumbnail Cache (Thumbs.db)",
            risk: RiskLevel::Safe,
            notes: "Windows Explorer thumbnail database file",
        });
    }
    if name.eq_ignore_ascii_case("desktop.ini") {
        return Some(DebrisSpec {
            label: "Windows Folder Metadata (desktop.ini)",
            risk: RiskLevel::Safe,
            notes: "Windows folder view customization metadata file",
        });
    }
    None
}

fn validate_external_volume_root(root: &Path) -> Result<(), CleanerError> {
    #[cfg(windows)]
    {
        validate_external_volume_root_with_drive_check(root, is_allowed_windows_external_drive)
    }
    #[cfg(not(windows))]
    {
        validate_external_volume_root_with_drive_check(root, |_| true)
    }
}

fn validate_external_volume_root_with_drive_check<F>(
    root: &Path,
    allow_drive_fn: F,
) -> Result<(), CleanerError>
where
    F: FnOnce(&str) -> bool,
{
    if root.as_os_str().is_empty() {
        return Err(CleanerError::InvalidTarget(
            "external volume root cannot be empty".to_string(),
        ));
    }

    let raw_norm = root
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let lower_norm = raw_norm.to_ascii_lowercase();
    let trimmed_unc_cow: std::borrow::Cow<'_, str> = if let Some(rest) = lower_norm
        .strip_prefix("//?/unc/")
        .or_else(|| lower_norm.strip_prefix("//./unc/"))
    {
        std::borrow::Cow::Owned(format!("//{rest}"))
    } else if let Some(rest) = lower_norm
        .strip_prefix("//?/")
        .or_else(|| lower_norm.strip_prefix("//./"))
    {
        std::borrow::Cow::Borrowed(rest)
    } else {
        std::borrow::Cow::Borrowed(lower_norm.as_str())
    };
    let trimmed_unc: &str = trimmed_unc_cow.as_ref();

    // Reject `/` (raw_norm became empty after stripping trailing '/')
    if raw_norm.is_empty() || root == Path::new("/") {
        return Err(CleanerError::InvalidTarget(
            "refusing to scan filesystem root '/'".to_string(),
        ));
    }

    // Reject bare UNC roots (`\\server\share`) and non-Windows root paths (`/`), while permitting
    // non-system Windows external/removable drive roots (`E:\`, `F:\`).
    if trimmed_unc.starts_with("//") {
        let unc_parts: Vec<&str> = trimmed_unc
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if unc_parts.len() <= 2 {
            return Err(CleanerError::InvalidTarget(format!(
                "refusing to scan UNC root path '{}'",
                root.display()
            )));
        }
    }

    let b = trimmed_unc.as_bytes();
    let is_windows_drive_root = b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    if is_windows_drive_root {
        let sys_drive_prefix = windows_system_drive_prefix();
        if trimmed_unc == sys_drive_prefix {
            return Err(CleanerError::InvalidTarget(format!(
                "refusing to scan Windows system drive root '{}'",
                root.display()
            )));
        }
        if !allow_drive_fn(trimmed_unc) {
            return Err(CleanerError::InvalidTarget(format!(
                "refusing non-removable or invalid Windows drive root '{}'",
                root.display()
            )));
        }
    } else {
        if root.parent().is_none() {
            return Err(CleanerError::InvalidTarget(format!(
                "refusing to scan root path '{}'",
                root.display()
            )));
        }
        if root
            .components()
            .all(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
        {
            return Err(CleanerError::InvalidTarget(format!(
                "refusing to scan root path '{}'",
                root.display()
            )));
        }
    }

    // Reject `$HOME` and `%USERPROFILE%`.
    for env_key in ["HOME", "USERPROFILE"] {
        if let Some(home_os) = std::env::var_os(env_key)
            && !home_os.is_empty()
        {
            let home_path = PathBuf::from(&home_os);
            if root == home_path {
                return Err(CleanerError::InvalidTarget(format!(
                    "refusing to scan user home directory '{}'",
                    root.display()
                )));
            }
            if let Ok(canon_home) = std::fs::canonicalize(&home_path)
                && root == canon_home
            {
                return Err(CleanerError::InvalidTarget(format!(
                    "refusing to scan user home directory '{}'",
                    root.display()
                )));
            }
        }
    }

    // Reject OS system directories and Windows paths case-insensitively across all platforms.
    const FORBIDDEN_EXACT: &[&str] = &[
        "/usr",
        "/etc",
        "/var",
        "/private/etc",
        "/private/var",
        "/system",
        "/windows",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/home",
        "/users",
        "/applications",
        "/library",
        "/volumes",
    ];
    if FORBIDDEN_EXACT.contains(&trimmed_unc) {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing to scan protected OS directory '{}'",
            root.display()
        )));
    }

    const FORBIDDEN_PREFIXES: &[&str] = &[
        "/usr/",
        "/etc/",
        "/private/etc/",
        "/system/",
        "/windows/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/var/lib/",
        "/var/log/",
        "/var/cache/",
        "/var/db/",
        "/var/run/",
        "/var/spool/",
        "/var/empty/",
        "/private/var/lib/",
        "/private/var/log/",
        "/private/var/cache/",
        "/private/var/db/",
        "/private/var/run/",
        "/private/var/spool/",
        "/private/var/empty/",
    ];
    if FORBIDDEN_PREFIXES
        .iter()
        .any(|p| trimmed_unc.starts_with(p))
    {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing to scan protected OS subdirectory '{}'",
            root.display()
        )));
    }

    // Reject `<drive>:/Windows...`, `<drive>:/Users`, `<drive>:/Program Files...`, and `<drive>:/System...`
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'/' {
        let after_drive = &trimmed_unc[2..];
        if after_drive == "/windows"
            || after_drive.starts_with("/windows/")
            || after_drive == "/system"
            || after_drive.starts_with("/system/")
            || after_drive == "/program files"
            || after_drive.starts_with("/program files/")
            || after_drive == "/program files (x86)"
            || after_drive.starts_with("/program files (x86)/")
            || after_drive == "/users"
        {
            return Err(CleanerError::InvalidTarget(format!(
                "refusing to scan protected Windows OS directory '{}'",
                root.display()
            )));
        }
    }

    Ok(())
}

fn windows_system_drive_prefix() -> String {
    for var in ["SystemDrive", "WINDIR", "SystemRoot"] {
        if let Some(val) = std::env::var_os(var) {
            let s = val.to_string_lossy().trim().to_ascii_lowercase();
            let b = s.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                return s[..2].to_string();
            }
        }
    }
    "c:".to_string()
}

#[cfg(windows)]
fn is_allowed_windows_external_drive(drive_prefix: &str) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;

    let root_wide: Vec<u16> = format!("{drive_prefix}\\")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `root_wide` is a valid NUL-terminated UTF-16 drive root string.
    let drive_type = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    matches!(drive_type, DRIVE_REMOVABLE | DRIVE_FIXED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cln09_validate_external_volume_root_rejects_os_and_unc_allows_data_drives() {
        assert!(validate_external_volume_root(Path::new("")).is_err());
        assert!(validate_external_volume_root(Path::new("/")).is_err());
        assert!(validate_external_volume_root(Path::new("/etc")).is_err());
        assert!(validate_external_volume_root(Path::new(r"\\server")).is_err());
        assert!(validate_external_volume_root(Path::new(r"\\server\share")).is_err());
        assert!(validate_external_volume_root(Path::new(r"\\?\UNC\server\share")).is_err());
        assert!(validate_external_volume_root(Path::new(r"\\server\share\photos")).is_ok());
        assert!(validate_external_volume_root(Path::new(r"C:\Windows\System32")).is_err());

        // Non-system Windows drives & mounted macOS/Linux external volumes are valid targets.
        let system_drive = windows_system_drive_prefix();
        if system_drive != "e:" {
            assert!(
                validate_external_volume_root_with_drive_check(Path::new(r"E:\"), |d| d == "e:")
                    .is_ok()
            );
            assert!(
                validate_external_volume_root_with_drive_check(Path::new(r"Z:\"), |d| d == "e:")
                    .is_err()
            );
            assert!(validate_external_volume_root(Path::new(r"E:\Photos")).is_ok());

            #[cfg(windows)]
            {
                if is_allowed_windows_external_drive("e:") {
                    assert!(validate_external_volume_root(Path::new(r"E:\")).is_ok());
                } else {
                    assert!(validate_external_volume_root(Path::new(r"E:\")).is_err());
                }
            }
            #[cfg(not(windows))]
            assert!(validate_external_volume_root(Path::new(r"E:\")).is_ok());
        }
        let sys_drive_root = format!("{system_drive}\\");
        assert!(
            validate_external_volume_root_with_drive_check(Path::new(&sys_drive_root), |_| true)
                .is_err()
        );
        assert!(validate_external_volume_root(Path::new("/Volumes/BackupDrive")).is_ok());
    }
}
