use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use async_trait::async_trait;
use broomie_platform::{
    OsKind, PlatformProfile, StandardPaths, SupportStatus, is_cloud_placeholder,
    is_cloud_placeholder_metadata,
};
use chrono::{DateTime, Utc};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_protected_cleaner_target, is_real_dir, make_item_id,
    run_blocking_scan, serial_walk_dir,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const INSTALLER_EXTENSIONS: &[&str] = &[
    "dmg", "pkg", "mpkg", "iso", "xip", "exe", "msi", "deb", "rpm", "appimage",
];

const MAX_EOCD_TAIL_BYTES: usize = 65_557;
const MAX_CENTRAL_DIR_BYTES: usize = 2 * 1024 * 1024;
const MAX_ZIP_ENTRIES_INSPECTED: usize = 4_096;
const MIN_OLD_INSTALLER_DAYS: u64 = 7;

/// Cross-platform cleaner for downloaded installer packages, disk images, and installer ZIPs.
pub struct InstallerCleaner;

/// Returns `true` if `path` has a known installer archive/package extension (case-insensitive).
pub fn is_direct_installer_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    INSTALLER_EXTENSIONS.contains(&lower.as_str())
}

fn entry_name_looks_like_installer(raw_name: &str) -> bool {
    let norm = raw_name.trim().replace('\\', "/").to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if norm.contains(".app/") || norm.ends_with(".app") {
        return true;
    }
    let trimmed = norm.trim_end_matches('/');
    let Some((_, file_part)) = trimmed
        .rsplit_once('/')
        .map_or_else(|| Some(("", trimmed)), Some)
    else {
        return false;
    };
    let Some((_, ext)) = file_part.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "pkg" | "mpkg" | "dmg" | "msi" | "exe" | "deb" | "rpm" | "appimage"
    )
}

/// Inspects ZIP central-directory or local-file-header entries (without extracting) to detect
/// archives containing `.app/`, `.pkg`, `.dmg`, `.msi`, `.exe`, or Linux installer payloads.
pub fn zip_contains_installer(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let file_len = meta.len();
    if file_len < 30 {
        return false;
    }

    if inspect_zip_central_directory(&mut file, file_len) {
        return true;
    }

    inspect_zip_local_headers(&mut file, file_len)
}

fn inspect_zip_central_directory(file: &mut File, file_len: u64) -> bool {
    let tail_len = (file_len as usize).min(MAX_EOCD_TAIL_BYTES);
    let tail_start = file_len.saturating_sub(tail_len as u64);
    if file.seek(SeekFrom::Start(tail_start)).is_err() {
        return false;
    }
    let mut tail = vec![0u8; tail_len];
    if file.read_exact(&mut tail).is_err() {
        return false;
    }

    // Scan backward for End of Central Directory signature `PK\x05\x06`.
    let Some(eocd_pos) = tail
        .windows(4)
        .rposition(|w| w == [0x50, 0x4B, 0x05, 0x06])
        .filter(|&pos| pos + 22 <= tail.len())
    else {
        return false;
    };

    let cd_size = u32::from_le_bytes([
        tail[eocd_pos + 12],
        tail[eocd_pos + 13],
        tail[eocd_pos + 14],
        tail[eocd_pos + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        tail[eocd_pos + 16],
        tail[eocd_pos + 17],
        tail[eocd_pos + 18],
        tail[eocd_pos + 19],
    ]) as u64;

    if cd_size == 0
        || cd_size > MAX_CENTRAL_DIR_BYTES
        || cd_offset.saturating_add(cd_size as u64) > file_len
    {
        return false;
    }

    if file.seek(SeekFrom::Start(cd_offset)).is_err() {
        return false;
    }
    let mut cd_buf = vec![0u8; cd_size];
    if file.read_exact(&mut cd_buf).is_err() {
        return false;
    }

    let mut cursor = 0usize;
    let mut entries = 0usize;
    while cursor + 46 <= cd_buf.len() && entries < MAX_ZIP_ENTRIES_INSPECTED {
        if cd_buf[cursor..cursor + 4] != [0x50, 0x4B, 0x01, 0x02] {
            break;
        }
        let fname_len = u16::from_le_bytes([cd_buf[cursor + 28], cd_buf[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd_buf[cursor + 30], cd_buf[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd_buf[cursor + 32], cd_buf[cursor + 33]]) as usize;

        let name_start = cursor + 46;
        let name_end = name_start.saturating_add(fname_len);
        if name_end > cd_buf.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd_buf[name_start..name_end]);
        if entry_name_looks_like_installer(&name) {
            return true;
        }

        let next = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        if next <= cursor {
            break;
        }
        cursor = next;
        entries += 1;
    }

    false
}

fn inspect_zip_local_headers(file: &mut File, file_len: u64) -> bool {
    let mut offset = 0u64;
    let mut header = [0u8; 30];

    for _ in 0..32 {
        if offset.saturating_add(30) > file_len {
            break;
        }
        if file.seek(SeekFrom::Start(offset)).is_err() {
            break;
        }
        if file.read_exact(&mut header).is_err() {
            break;
        }
        if header[0..4] != [0x50, 0x4B, 0x03, 0x04] {
            break;
        }

        let flags = u16::from_le_bytes([header[6], header[7]]);
        let compressed_size =
            u32::from_le_bytes([header[18], header[19], header[20], header[21]]) as u64;
        let fname_len = u16::from_le_bytes([header[26], header[27]]) as usize;
        let extra_len = u16::from_le_bytes([header[28], header[29]]) as u64;

        if fname_len > 4096 || offset.saturating_add(30 + fname_len as u64) > file_len {
            break;
        }

        let mut name_buf = vec![0u8; fname_len];
        if file.read_exact(&mut name_buf).is_err() {
            break;
        }
        let name = String::from_utf8_lossy(&name_buf);
        if entry_name_looks_like_installer(&name) {
            return true;
        }

        // Data descriptor bit (bit 3) means compressed_size may be zero in local header.
        if (flags & 0x0008) != 0 && compressed_size == 0 {
            break;
        }
        let step = 30u64
            .saturating_add(fname_len as u64)
            .saturating_add(extra_len)
            .saturating_add(compressed_size);
        if step == 0 {
            break;
        }
        offset = offset.saturating_add(step);
    }

    false
}

fn installer_scan_dirs(profile: &PlatformProfile, paths: &StandardPaths) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();

    for rel in ["Downloads", "Desktop"] {
        let dir = paths.home.join(rel);
        if dir.is_dir() && seen.insert(dir.clone()) {
            dirs.push(dir);
        }
    }

    if matches!(profile.os, OsKind::MacOs { .. }) {
        let icloud_dl = paths
            .home
            .join("Library/Mobile Documents/com~apple~CloudDocs/Downloads");
        if icloud_dl.is_dir() && seen.insert(icloud_dl.clone()) {
            dirs.push(icloud_dl);
        }
    }

    dirs
}

fn file_age_days(now: DateTime<Utc>, meta: &std::fs::Metadata) -> u64 {
    let Ok(mtime) = meta.modified() else {
        return 0;
    };
    let dt: DateTime<Utc> = SystemTime::into(mtime);
    now.signed_duration_since(dt).num_days().max(0) as u64
}

#[async_trait]
impl CleanerModule for InstallerCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.installers".to_string(),
            name: "Downloaded Installers & Disk Images".to_string(),
            description:
                "Installer packages (.dmg, .pkg, .deb, .rpm, .AppImage, .exe, .msi, .iso) and installer .zip archives"
                    .to_string(),
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let profile = ctx.profile.clone();
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let scan_dirs = installer_scan_dirs(&profile, &paths);
            let now = Utc::now();
            let mut seen_files = HashSet::new();
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for scan_dir in scan_dirs {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !is_real_dir(&scan_dir) || is_excluded(&scan_dir, &excludes) {
                    continue;
                }

                for entry in serial_walk_dir(&scan_dir)
                    .min_depth(1)
                    .max_depth(2)
                    .skip_hidden(true)
                    .into_iter()
                    .flatten()
                {
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let path = entry.path();
                    if !seen_files.insert(path.clone())
                        || is_excluded(&path, &excludes)
                        || is_protected_cleaner_target(&path)
                    {
                        continue;
                    }

                    let Ok(meta) = std::fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if !meta.file_type().is_file()
                        || meta.len() == 0
                        || is_cloud_placeholder_metadata(&meta)
                        || is_cloud_placeholder(&path)
                    {
                        continue;
                    }

                    let is_zip = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
                    let is_installer_zip = is_zip && zip_contains_installer(&path);
                    if !is_direct_installer_extension(&path) && !is_installer_zip {
                        continue;
                    }

                    let age_days = file_age_days(now, &meta);
                    let size_bytes = meta.len();
                    total_files = total_files.saturating_add(1);
                    total_bytes = total_bytes.saturating_add(size_bytes);

                    let fname = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "installer".to_string());
                    let age_note = if age_days >= MIN_OLD_INSTALLER_DAYS {
                        format!("Old installer archive ({age_days}d old >= 7d)")
                    } else {
                        format!("Recent installer archive ({age_days}d old < 7d)")
                    };
                    let detail_note = if is_installer_zip {
                        format!("{age_note}; ZIP header contains installer payload")
                    } else {
                        age_note
                    };

                    items.push(CleanItem {
                        id: make_item_id("system.installers", &path.to_string_lossy()),
                        cleaner_id: "system.installers".to_string(),
                        label: format!("Installer: {fname} ({age_days}d old)"),
                        path,
                        allowed_root: Some(scan_dir.clone()),
                        size_bytes,
                        file_count: 1,
                        category: CleanerCategory::System,
                        risk: RiskLevel::Moderate,
                        method: CleanMethod::FileDelete,
                        selected_by_default: false,
                        requires_elevation: None,
                        active_pids: Vec::new(),
                        activity: None,
                        guard_process_names: Vec::new(),
                        guard_app_label: None,
                        notes: Some(detail_note),
                    });
                }
            }

            items.sort_by(|a, b| a.path.cmp(&b.path));
            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.installers", total_files, total_bytes);
        }

        Ok(items)
    }
}
