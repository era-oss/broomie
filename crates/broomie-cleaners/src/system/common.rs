use std::collections::HashSet;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{OsKind, PlatformProfile, StandardPaths, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_protected_cleaner_target, make_item_id, measure_path,
    run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Cross-platform user-level system cleaner (temp files, thumbnails, font cache).
pub struct CommonSystemCleaner;

#[derive(Debug, Clone)]
pub struct CommonCandidate {
    pub label: String,
    pub path: PathBuf,
    pub allowed_root: Option<PathBuf>,
    pub risk: RiskLevel,
    pub notes: Option<String>,
}

/// Collects pure candidate paths for [`CommonSystemCleaner`] from [`StandardPaths`].
pub fn collect_common_candidates(paths: &StandardPaths) -> Vec<CommonCandidate> {
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();

    // 1. User temp entries
    for entry_path in collect_safe_temp_entries(&paths.temp_dir) {
        if seen.insert(entry_path.clone()) {
            candidates.push(CommonCandidate {
                label: "User Temporary Files".to_string(),
                allowed_root: Some(paths.temp_dir.clone()),
                path: entry_path,
                risk: RiskLevel::Safe,
                notes: None,
            });
        }
    }

    // 2. Thumbnail caches
    for tmpl in ["$XDG_CACHE_HOME/thumbnails", "~/.cache/thumbnails"] {
        if let Some(p) = paths.expand_template(tmpl)
            && std::fs::symlink_metadata(&p).is_ok()
            && seen.insert(p.clone())
        {
            candidates.push(CommonCandidate {
                label: "Thumbnail Cache".to_string(),
                allowed_root: p.parent().map(Path::to_path_buf),
                path: p,
                risk: RiskLevel::Safe,
                notes: None,
            });
        }
    }

    // 3. Fontconfig cache
    for tmpl in ["$XDG_CACHE_HOME/fontconfig", "~/.cache/fontconfig"] {
        if let Some(p) = paths.expand_template(tmpl)
            && std::fs::symlink_metadata(&p).is_ok()
            && seen.insert(p.clone())
        {
            candidates.push(CommonCandidate {
                label: "Fontconfig Cache".to_string(),
                allowed_root: p.parent().map(Path::to_path_buf),
                path: p,
                risk: RiskLevel::Safe,
                notes: None,
            });
        }
    }

    candidates
}

fn is_shared_tmp_dir(temp_dir: &Path) -> bool {
    const SHARED_ROOTS: [&str; 4] = ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"];
    if SHARED_ROOTS.iter().any(|r| temp_dir == Path::new(r)) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(temp_dir) {
        return SHARED_ROOTS.iter().any(|r| canon == Path::new(r));
    }
    false
}

fn dir_contains_socket_or_fifo(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten().take(64) {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_socket() || ft.is_fifo() {
                return true;
            }
            if ft.is_dir()
                && let Ok(sub_entries) = std::fs::read_dir(entry.path())
            {
                for sub in sub_entries.flatten().take(32) {
                    if let Ok(sft) = sub.file_type()
                        && (sft.is_socket() || sft.is_fifo())
                    {
                        return true;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    false
}

fn collect_safe_temp_entries(temp_dir: &Path) -> Vec<PathBuf> {
    if !temp_dir.is_dir() {
        return Vec::new();
    }

    let is_shared_tmp = is_shared_tmp_dir(temp_dir);
    let Ok(entries) = std::fs::read_dir(temp_dir) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.')
            || name_str.starts_with("systemd-private-")
            || name_str.starts_with("ssh-")
            || name_str.starts_with("wayland-")
            || name_str.starts_with("dbus-")
            || name_str.starts_with("orbit-")
            || name_str.starts_with("pulse-")
            || name_str.starts_with("tmux-")
            || name_str.starts_with("gpg-")
            || name_str.starts_with("nvim")
            || name_str.starts_with("vscode-")
            || name_str.starts_with("com.apple.")
            || name_str == "TemporaryItems"
        {
            continue;
        }

        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };

        // Never pick sockets/FIFOs/devices.
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            let ft = meta.file_type();
            if ft.is_socket() || ft.is_fifo() || ft.is_block_device() || ft.is_char_device() {
                continue;
            }
        }

        if meta.is_dir() && dir_contains_socket_or_fifo(&path) {
            continue;
        }

        if is_shared_tmp {
            // On shared /tmp, only target unambiguous temporary scratch files/dirs.
            let matches_safe_tmp = name_str.starts_with("broomie-")
                || name_str.starts_with("tmp.")
                || name_str.ends_with(".tmp");
            if !matches_safe_tmp {
                continue;
            }
        }

        out.push(path);
    }

    out.sort();
    out
}

#[async_trait]
impl CleanerModule for CommonSystemCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.common".to_string(),
            name: "Common User Caches".to_string(),
            description: "User temporary files, thumbnail caches, and font cache".to_string(),
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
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
            let candidates = collect_common_candidates(&paths);
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for cand in candidates {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if is_excluded(&cand.path, &excludes) || is_protected_cleaner_target(&cand.path) {
                    continue;
                }
                let (size_bytes, file_count) = measure_path(&cand.path, &cancel_bg)?;
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }
                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                items.push(CleanItem {
                    id: make_item_id("system.common", &cand.path.to_string_lossy()),
                    cleaner_id: "system.common".to_string(),
                    label: cand.label,
                    path: cand.path,
                    allowed_root: cand.allowed_root,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::System,
                    risk: cand.risk,
                    method: CleanMethod::FileDelete,
                    selected_by_default: cand.risk == RiskLevel::Safe,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: cand.notes,
                });
            }

            for trash_item in collect_empty_trash_items(&profile, &paths, &excludes, &cancel_bg)? {
                total_files = total_files.saturating_add(trash_item.file_count);
                total_bytes = total_bytes.saturating_add(trash_item.size_bytes);
                items.push(trash_item);
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.common", total_files, total_bytes);
        }

        Ok(items)
    }
}

fn collect_empty_trash_items(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    match &profile.os {
        OsKind::Linux(_) => {
            let mut trash_roots = Vec::new();
            for tmpl in ["$XDG_DATA_HOME/Trash", "~/.local/share/Trash"] {
                if let Some(p) = paths.expand_template(tmpl) {
                    trash_roots.push(p);
                }
            }
            trash_roots.extend(paths.trash_dirs.iter().cloned());

            for trash_dir in trash_roots {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !trash_dir.is_dir()
                    || !seen.insert(trash_dir.clone())
                    || is_excluded(&trash_dir, excludes)
                {
                    continue;
                }

                let mut subdirs = Vec::new();
                let mut total_bytes = 0u64;
                let mut total_files = 0u64;
                for sub in ["files", "info", "expunged"] {
                    let sub_path = trash_dir.join(sub);
                    if sub_path.is_dir() {
                        let (b, f) = measure_path(&sub_path, cancel)?;
                        total_bytes = total_bytes.saturating_add(b);
                        total_files = total_files.saturating_add(f);
                        subdirs.push(sub_path);
                    }
                }
                if subdirs.is_empty() || (total_bytes == 0 && total_files == 0) {
                    continue;
                }

                let mut args: Vec<String> = subdirs
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                args.extend([
                    "-mindepth".to_string(),
                    "1".to_string(),
                    "-delete".to_string(),
                ]);

                items.push(CleanItem {
                    id: make_item_id(
                        "system.common",
                        &format!("empty_trash:{}", trash_dir.to_string_lossy()),
                    ),
                    cleaner_id: "system.common".to_string(),
                    label: "Empty User Trash".to_string(),
                    path: trash_dir,
                    allowed_root: None,
                    size_bytes: total_bytes,
                    file_count: total_files,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::CliCommand {
                        program: "find".to_string(),
                        args,
                    },
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(
                        "Empties FreeDesktop Trash ({files,info,expunged}) directly without moving Trash into Trash"
                            .to_string(),
                    ),
                });
            }
        }
        OsKind::MacOs { .. } => {
            let mut trash_roots = Vec::new();
            if let Some(p) = paths.expand_template("~/.Trash") {
                trash_roots.push(p);
            }
            trash_roots.extend(paths.trash_dirs.iter().cloned());

            for trash_dir in trash_roots {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !trash_dir.is_dir()
                    || !seen.insert(trash_dir.clone())
                    || is_excluded(&trash_dir, excludes)
                {
                    continue;
                }

                let has_user_entries = std::fs::read_dir(&trash_dir)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|entry| entry.file_name().to_string_lossy() != ".localized");
                if !has_user_entries {
                    continue;
                }

                let (size_bytes, file_count) = measure_path(&trash_dir, cancel)?;
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }

                items.push(CleanItem {
                    id: make_item_id(
                        "system.common",
                        &format!("empty_trash:{}", trash_dir.to_string_lossy()),
                    ),
                    cleaner_id: "system.common".to_string(),
                    label: "Empty User Trash".to_string(),
                    path: trash_dir.clone(),
                    allowed_root: None,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::CliCommand {
                        program: "find".to_string(),
                        args: vec![
                            trash_dir.to_string_lossy().into_owned(),
                            "-mindepth".to_string(),
                            "1".to_string(),
                            "-delete".to_string(),
                        ],
                    },
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(
                        "Empties ~/.Trash contents directly without moving Trash into Trash"
                            .to_string(),
                    ),
                });
            }
        }
        OsKind::Windows { .. } => {}
    }

    Ok(items)
}
