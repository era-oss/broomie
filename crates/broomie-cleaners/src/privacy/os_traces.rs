//! Cross-platform OS activity trace discovery (`F15a`).
//!
//! Discovers recent-file, jump-list, and shortcut artifacts across Linux, macOS,
//! and Windows without following symlinks, and converts cleanable traces into
//! opt-in [`CleanItem`]s (`selected_by_default: false`, [`RiskLevel::Moderate`]).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, StandardPaths, SupportStatus};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path, is_excluded, is_real_dir, make_item_id, measure_path,
    run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const CLEANER_ID: &str = "os-activity-traces";

/// Classification of discovered OS activity trace artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OsTraceKind {
    RecentFilesXbel,
    MacOsRecentItems,
    WindowsJumpLists,
    WindowsRecentDocs,
    ShellHistoryAuditNote,
}

/// Metadata describing an OS activity trace file or directory on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsTraceEntry {
    pub id: String,
    pub kind: OsTraceKind,
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub safe_to_clean: bool,
    pub note: String,
}

/// Scans standard Linux, macOS, and Windows activity trace locations under `paths`.
///
/// All paths and directory traversals strictly reject symlinks. Shell history
/// files are surfaced with `safe_to_clean = false` as informational audit notes
/// only and are never emitted as cleanable items by [`os_traces_to_clean_items`].
pub fn scan_os_activity_traces(paths: &StandardPaths) -> Vec<OsTraceEntry> {
    let mut entries = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    // 1. Linux XBEL recently-used files.
    for template in [
        "$XDG_DATA_HOME/recently-used.xbel",
        "~/.local/share/recently-used.xbel",
    ] {
        let Some(expanded) = paths.expand_template(template) else {
            continue;
        };
        if let Ok(matches) = expand_glob_path(&expanded) {
            for path in matches {
                if !seen_paths.insert(path.clone()) {
                    continue;
                }
                if let Some(size_bytes) = regular_non_symlink_file_size(&path) {
                    entries.push(OsTraceEntry {
                        id: make_item_id(CLEANER_ID, &path.to_string_lossy()),
                        kind: OsTraceKind::RecentFilesXbel,
                        name: "GTK/XDG Recently Used Files (recently-used.xbel)".to_string(),
                        path,
                        size_bytes,
                        safe_to_clean: true,
                        note:
                            "Desktop recent-files history list; safe to remove (recreated by apps)"
                                .to_string(),
                    });
                }
            }
        }
    }

    // 2. macOS SharedFileList recent items (*.sfl, *.sfl2, *.sfl3, etc.).
    if let Some(expanded) =
        paths.expand_template("~/Library/Application Support/com.apple.sharedfilelist/*.sfl*")
        && let Ok(matches) = expand_glob_path(&expanded)
    {
        for path in matches {
            if !seen_paths.insert(path.clone()) {
                continue;
            }
            if let Some(size_bytes) = regular_non_symlink_file_size(&path) {
                let file_label = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Recent Items".to_string());
                entries.push(OsTraceEntry {
                    id: make_item_id(CLEANER_ID, &path.to_string_lossy()),
                    kind: OsTraceKind::MacOsRecentItems,
                    name: format!("macOS Recent Items ({file_label})"),
                    path,
                    size_bytes,
                    safe_to_clean: true,
                    note: "macOS SharedFileList recent documents/applications/servers list"
                        .to_string(),
                });
            }
        }
    }

    // 3. Windows Jump Lists (AutomaticDestinations & CustomDestinations).
    let cancel = CancellationToken::new();
    for (template, label) in [
        (
            "%APPDATA%/Microsoft/Windows/Recent/AutomaticDestinations",
            "Windows Automatic Jump Lists",
        ),
        (
            "%APPDATA%/Microsoft/Windows/Recent/CustomDestinations",
            "Windows Custom Jump Lists",
        ),
    ] {
        let Some(expanded) = paths.expand_template(template) else {
            continue;
        };
        if let Ok(matches) = expand_glob_path(&expanded) {
            for path in matches {
                if !seen_paths.insert(path.clone()) || !is_real_dir(&path) {
                    continue;
                }
                if let Ok((size_bytes, file_count)) = measure_path(&path, &cancel)
                    && file_count > 0
                {
                    entries.push(OsTraceEntry {
                        id: make_item_id(CLEANER_ID, &path.to_string_lossy()),
                        kind: OsTraceKind::WindowsJumpLists,
                        name: label.to_string(),
                        path,
                        size_bytes,
                        safe_to_clean: true,
                        note: format!("Windows Explorer jump list store ({file_count} file(s))"),
                    });
                }
            }
        }
    }

    // 4. Windows Recent Documents shortcuts (*.lnk).
    if let Some(expanded) = paths.expand_template("%APPDATA%/Microsoft/Windows/Recent/*.lnk")
        && let Ok(matches) = expand_glob_path(&expanded)
    {
        for path in matches {
            if !seen_paths.insert(path.clone()) {
                continue;
            }
            if let Some(size_bytes) = regular_non_symlink_file_size(&path) {
                let file_label = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Recent Shortcut".to_string());
                entries.push(OsTraceEntry {
                    id: make_item_id(CLEANER_ID, &path.to_string_lossy()),
                    kind: OsTraceKind::WindowsRecentDocs,
                    name: format!("Windows Recent Shortcut ({file_label})"),
                    path,
                    size_bytes,
                    safe_to_clean: true,
                    note: "Windows Recent Documents shortcut (.lnk)".to_string(),
                });
            }
        }
    }

    // 5. Shell history audit notes (informational only; safe_to_clean = false).
    for (template, label) in [
        ("~/.bash_history", "Bash Shell History (audit note)"),
        ("~/.zsh_history", "Zsh Shell History (audit note)"),
        (
            "$XDG_DATA_HOME/fish/fish_history",
            "Fish Shell History (audit note)",
        ),
        (
            "~/.local/share/fish/fish_history",
            "Fish Shell History (audit note)",
        ),
    ] {
        let Some(expanded) = paths.expand_template(template) else {
            continue;
        };
        if let Ok(matches) = expand_glob_path(&expanded) {
            for path in matches {
                if !seen_paths.insert(path.clone()) {
                    continue;
                }
                if let Some(size_bytes) = regular_non_symlink_file_size(&path) {
                    entries.push(OsTraceEntry {
                        id: make_item_id(CLEANER_ID, &path.to_string_lossy()),
                        kind: OsTraceKind::ShellHistoryAuditNote,
                        name: label.to_string(),
                        path,
                        size_bytes,
                        safe_to_clean: false,
                        note: "Informational audit note only: shell command history is never auto-cleaned"
                            .to_string(),
                    });
                }
            }
        }
    }

    entries
}

/// Converts cleanable [`OsTraceEntry`] records into opt-in [`CleanItem`]s.
///
/// Entries with `safe_to_clean == false` or paths that resolve to symlinks are
/// excluded. All returned items use [`CleanerCategory::Privacy`],
/// [`RiskLevel::Moderate`], [`CleanMethod::FileDelete`], and
/// `selected_by_default = false`.
pub fn os_traces_to_clean_items(entries: &[OsTraceEntry]) -> Vec<CleanItem> {
    let cancel = CancellationToken::new();
    let mut items = Vec::new();

    for entry in entries {
        if !entry.safe_to_clean {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&entry.path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        let file_count = if meta.is_dir() {
            measure_path(&entry.path, &cancel)
                .map(|(_bytes, count)| count.max(1))
                .unwrap_or(1)
        } else {
            1
        };

        items.push(CleanItem {
            id: entry.id.clone(),
            cleaner_id: CLEANER_ID.to_string(),
            label: entry.name.clone(),
            path: entry.path.clone(),
            allowed_root: entry.path.parent().map(Path::to_path_buf),
            size_bytes: entry.size_bytes,
            file_count,
            category: CleanerCategory::Privacy,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some(entry.note.clone()),
        });
    }

    items
}

/// Built-in cleaner module exposing opt-in OS activity trace cleanup (GTK `recently-used.xbel`,
/// macOS shared file lists, and Windows Jump Lists).
pub struct OsTracesCleaner;

#[async_trait]
impl CleanerModule for OsTracesCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: CLEANER_ID.to_string(),
            name: "OS Activity Traces".to_string(),
            description: "Discovers desktop recent-file lists, macOS shared file lists, and Windows Jump Lists (opt-in)".to_string(),
            category: CleanerCategory::Privacy,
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

        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let entries = scan_os_activity_traces(&paths);
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let mut items = os_traces_to_clean_items(&entries);
            items.retain(|item| !is_excluded(&item.path, &excludes));
            let total_files = items
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.file_count));
            let total_bytes = items
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, CLEANER_ID, total_files, total_bytes);
        }

        Ok(items)
    }
}

fn regular_non_symlink_file_size(path: &Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    Some(crate::fs_util::allocated_regular_file_bytes(path, &meta))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn os_traces_cleaner_emits_opt_in_recent_files_item() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let xbel = tmp.path().join(".local/share/recently-used.xbel");
        std::fs::create_dir_all(xbel.parent().expect("parent")).expect("mkdir");
        std::fs::write(&xbel, vec![b'x'; 4096]).expect("write xbel");

        let profile = broomie_platform::PlatformProfile {
            os: broomie_platform::OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = broomie_platform::MockProcessBackend::default();
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };
        let cancel = CancellationToken::new();

        let items = OsTracesCleaner.scan(&ctx, &cancel).await.expect("scan");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cleaner_id, CLEANER_ID);
        assert_eq!(items[0].path, xbel);
        assert!(!items[0].selected_by_default);
        assert_eq!(items[0].risk, RiskLevel::Moderate);
    }
}
