use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use rusqlite::{Connection, OpenFlags};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, list_processes_blocking_safe,
    make_item_id, matching_process_pids, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

struct VacuumTargetGroup<'a> {
    label: &'a str,
    process_names: &'a [&'a str],
    templates: &'a [&'a str],
}

const VACUUM_GROUPS: &[VacuumTargetGroup<'_>] = &[
    VacuumTargetGroup {
        label: "Firefox SQLite Database",
        process_names: &["firefox", "firefox-esr", "firefox.exe", "Firefox"],
        templates: &[
            "~/.mozilla/firefox/*/places.sqlite",
            "~/.mozilla/firefox/*/favicons.sqlite",
            "~/.mozilla/firefox/*/cookies.sqlite",
            "~/.mozilla/firefox/*/formhistory.sqlite",
            "~/Library/Application Support/Firefox/Profiles/*/places.sqlite",
            "~/Library/Application Support/Firefox/Profiles/*/favicons.sqlite",
            "~/Library/Application Support/Firefox/Profiles/*/cookies.sqlite",
            "~/Library/Application Support/Firefox/Profiles/*/formhistory.sqlite",
            "%APPDATA%/Mozilla/Firefox/Profiles/*/places.sqlite",
            "%APPDATA%/Mozilla/Firefox/Profiles/*/favicons.sqlite",
            "%APPDATA%/Mozilla/Firefox/Profiles/*/cookies.sqlite",
            "%APPDATA%/Mozilla/Firefox/Profiles/*/formhistory.sqlite",
        ],
    },
    VacuumTargetGroup {
        label: "Chrome/Chromium SQLite Database",
        process_names: &[
            "chrome",
            "google-chrome",
            "chrome.exe",
            "Google Chrome",
            "chromium",
            "chromium-browser",
            "chromium.exe",
            "Chromium",
            "brave",
            "brave-browser",
            "brave.exe",
            "Brave Browser",
        ],
        templates: &[
            "$XDG_CONFIG_HOME/google-chrome/*/History",
            "$XDG_CONFIG_HOME/google-chrome/*/Cookies",
            "$XDG_CONFIG_HOME/google-chrome/*/Favicons",
            "$XDG_CONFIG_HOME/chromium/*/History",
            "$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/*/History",
            "~/Library/Application Support/Google/Chrome/*/History",
            "~/Library/Application Support/Google/Chrome/*/Favicons",
            "~/Library/Application Support/BraveSoftware/Brave-Browser/*/History",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*/History",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*/Favicons",
            "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/History",
        ],
    },
    VacuumTargetGroup {
        label: "VS Code State SQLite Database",
        process_names: &["code", "code-oss", "Code", "Code.exe"],
        templates: &[
            "$XDG_CONFIG_HOME/Code/User/globalStorage/state.vscdb",
            "~/Library/Application Support/Code/User/globalStorage/state.vscdb",
            "%APPDATA%/Code/User/globalStorage/state.vscdb",
        ],
    },
];

/// Active-process-guarded SQLite `VACUUM` cleaner for Firefox, Chrome, and VS Code databases.
pub struct SqliteVacuumCleaner;

pub(crate) fn db_and_wal_size(path: &Path) -> std::io::Result<u64> {
    let mut total = std::fs::symlink_metadata(path)?.len();
    let mut wal_os = path.as_os_str().to_os_string();
    wal_os.push("-wal");
    if let Ok(wal_meta) = std::fs::symlink_metadata(Path::new(&wal_os))
        && !wal_meta.file_type().is_symlink()
    {
        total = total.saturating_add(wal_meta.len());
    }
    Ok(total)
}

pub(crate) fn checkpoint_and_vacuum(conn: &Connection, path: &Path) -> Result<(), CleanerError> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    if busy != 0 {
        return Err(CleanerError::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            format!(
                "SQLite WAL checkpoint blocked by another connection on {}",
                path.display()
            ),
        )));
    }
    conn.execute_batch("VACUUM;")?;
    Ok(())
}

/// Compacts a SQLite database in place using `VACUUM` and returns reclaimed bytes.
pub fn execute_sqlite_vacuum(path: &Path) -> Result<u64, CleanerError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CleanerError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to vacuum symlink or non-regular file: {}",
                path.display()
            ),
        )));
    }
    if !crate::dev::agent_storage::is_valid_sqlite_file(path) {
        return Err(CleanerError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "refusing to vacuum non-SQLite file (missing SQLite format 3 header): {}",
                path.display()
            ),
        )));
    }

    let before_size = db_and_wal_size(path)?;
    {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        checkpoint_and_vacuum(&conn, path)?;
    }
    let after_size = db_and_wal_size(path)?;

    Ok(before_size.saturating_sub(after_size))
}

#[async_trait]
impl CleanerModule for SqliteVacuumCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "privacy.sqlite_vacuum".to_string(),
            name: "SQLite Database Vacuum".to_string(),
            description:
                "Reclaims free pages in Firefox, Chrome, and VS Code SQLite databases safely"
                    .to_string(),
            category: CleanerCategory::Privacy,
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

        let processes = list_processes_blocking_safe(ctx.inspector)?;
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let mut seen = HashSet::new();
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for group in VACUUM_GROUPS {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let proc_names: Vec<String> = group
                    .process_names
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                let active_pids = matching_process_pids(&processes, &proc_names);

                for template in group.templates {
                    let Some(expanded) = paths.expand_template(template) else {
                        continue;
                    };
                    for path in expand_glob_path_with_cancel(&expanded, &cancel_bg)? {
                        if cancel_bg.is_cancelled() {
                            return Err(CleanerError::Cancelled);
                        }
                        let Ok(meta) = std::fs::symlink_metadata(&path) else {
                            continue;
                        };
                        if meta.file_type().is_symlink()
                            || !meta.is_file()
                            || !seen.insert(path.clone())
                            || is_excluded(&path, &excludes)
                        {
                            continue;
                        }
                        let size_bytes = meta.len();
                        if size_bytes == 0 {
                            continue;
                        }

                        total_files += 1;
                        total_bytes = total_bytes.saturating_add(size_bytes);

                        let selected_by_default = active_pids.is_empty();
                        let notes = if active_pids.is_empty() {
                            Some(
                                "Compacts SQLite free pages via VACUUM without deleting data"
                                    .to_string(),
                            )
                        } else {
                            Some(format!(
                                "Active process guard: close running app before VACUUM (PIDs: {:?})",
                                active_pids
                            ))
                        };

                        let allowed_root = path.parent().map(PathBuf::from);
                        items.push(CleanItem {
                            id: make_item_id("privacy.sqlite_vacuum", &path.to_string_lossy()),
                            cleaner_id: "privacy.sqlite_vacuum".to_string(),
                            label: format!(
                                "{}: {}",
                                group.label,
                                path.file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default()
                            ),
                            path,
                            allowed_root,
                            size_bytes,
                            file_count: 1,
                            category: CleanerCategory::Privacy,
                            risk: RiskLevel::Safe,
                            method: CleanMethod::SqliteVacuum,
                            selected_by_default,
                            requires_elevation: None,
                            active_pids: active_pids.clone(),
                            activity: None,
                            guard_process_names: proc_names.clone(),
                            guard_app_label: Some(group.label.to_string()),
                            notes,
                        });
                    }
                }
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 {
            emit_progress(ctx, "privacy.sqlite_vacuum", total_files, total_bytes);
        }

        Ok(items)
    }
}
