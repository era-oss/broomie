//! Cross-platform OS activity trace discovery (`F15a`).
//!
//! Discovers recent-file, jump-list, and shortcut artifacts across Linux, macOS,
//! and Windows without following symlinks, and converts cleanable traces into
//! opt-in [`CleanItem`]s (`selected_by_default: false`, [`RiskLevel::Moderate`]).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::fs_util::{expand_glob_path, is_real_dir, make_item_id, measure_path};
use crate::traits::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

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

fn regular_non_symlink_file_size(path: &Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    Some(meta.len())
}
