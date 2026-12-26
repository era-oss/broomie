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
        label: "Google Chrome SQLite Database",
        process_names: &["chrome", "google-chrome", "chrome.exe", "Google Chrome"],
        templates: &[
            "$XDG_CONFIG_HOME/google-chrome/*/History",
            "$XDG_CONFIG_HOME/google-chrome/*/Cookies",
            "$XDG_CONFIG_HOME/google-chrome/*/Favicons",
            "~/Library/Application Support/Google/Chrome/*/History",
            "~/Library/Application Support/Google/Chrome/*/Favicons",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*/History",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*/Favicons",
        ],
    },
    VacuumTargetGroup {
        label: "Chromium SQLite Database",
        process_names: &["chromium", "chromium-browser", "chromium.exe", "Chromium"],
        templates: &["$XDG_CONFIG_HOME/chromium/*/History"],
    },
    VacuumTargetGroup {
        label: "Brave Browser SQLite Database",
        process_names: &["brave", "brave-browser", "brave.exe", "Brave Browser"],
        templates: &[
            "$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/*/History",
            "~/Library/Application Support/BraveSoftware/Brave-Browser/*/History",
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
    VacuumTargetGroup {
        label: "Safari SQLite Database",
        process_names: &[
            "Safari",
            "com.apple.WebKit.WebContent",
            "com.apple.WebKit.Networking",
        ],
        templates: &[
            "~/Library/Safari/History.db",
            "~/Library/Containers/com.apple.Safari/Data/Library/Safari/History.db",
            "~/Library/Safari/Databases/*.db",
            "~/Library/Safari/Databases/*/*.db",
            "~/Library/Containers/com.apple.Safari/Data/Library/Safari/Databases/*.db",
            "~/Library/Containers/com.apple.Safari/Data/Library/Safari/Databases/*/*.db",
            "~/Library/Safari/LocalStorage/*.localstorage",
            "~/Library/Containers/com.apple.Safari/Data/Library/Safari/LocalStorage/*.localstorage",
            "~/Library/WebKit/com.apple.Safari/WebsiteData/IndexedDB/*/*.sqlite3",
            "~/Library/WebKit/com.apple.Safari/WebsiteData/Default/*/IndexedDB/*/*.sqlite3",
            "~/Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/IndexedDB/*/*.sqlite3",
            "~/Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/Default/*/IndexedDB/*/*.sqlite3",
            "~/Library/Containers/com.apple.Safari/Data/Library/WebKit/com.apple.Safari/WebsiteData/IndexedDB/*/*.sqlite3",
        ],
    },
];

/// Active-process-guarded SQLite `VACUUM` cleaner for Firefox, Chrome, and VS Code databases.
pub struct SqliteVacuumCleaner;

pub(crate) fn verify_sqlite_path_and_sidecars_safe(path: &Path) -> Result<(), CleanerError> {
    let meta = std::fs::symlink_metadata(path)?;
    if crate::fs_util::is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        return Err(CleanerError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing SQLite operation on symlink or non-regular file: {}",
                path.display()
            ),
        )));
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar_os = path.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        let sidecar = Path::new(&sidecar_os);
        match std::fs::symlink_metadata(sidecar) {
            Ok(smeta) => {
                if crate::fs_util::is_symlink_or_reparse_point(&smeta) || !smeta.is_file() {
                    return Err(CleanerError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "refusing SQLite operation with symlink or non-regular sidecar: {}",
                            sidecar.display()
                        ),
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(CleanerError::Io(err)),
        }
    }
    Ok(())
}

pub(crate) fn query_sqlite_reclaimable_bytes(path: &Path) -> Option<u64> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    conn.busy_timeout(Duration::from_millis(200)).ok()?;
    let freelist_count: i64 = conn
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .ok()?;
    let page_size: i64 = conn
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .ok()?;
    if freelist_count <= 0 || page_size <= 0 {
        return Some(0);
    }
    Some((freelist_count as u64).saturating_mul(page_size as u64))
}

pub(crate) fn db_and_wal_size(path: &Path) -> std::io::Result<u64> {
    let mut total = std::fs::symlink_metadata(path)?.len();
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar_os = path.as_os_str().to_os_string();
        sidecar_os.push(suffix);
        if let Ok(smeta) = std::fs::symlink_metadata(Path::new(&sidecar_os))
            && !crate::fs_util::is_symlink_or_reparse_point(&smeta)
            && smeta.is_file()
        {
            total = total.saturating_add(smeta.len());
        }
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
    verify_sqlite_path_and_sidecars_safe(path)?;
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
                    let matched = match expand_glob_path_with_cancel(&expanded, &cancel_bg) {
                        Ok(paths) => paths,
                        Err(CleanerError::Io(e))
                            if e.kind() == std::io::ErrorKind::PermissionDenied =>
                        {
                            tracing::debug!(
                                path = %expanded.display(),
                                "skipping SQLite vacuum path without permission (e.g. missing macOS FDA)"
                            );
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    for path in matched {
                        if cancel_bg.is_cancelled() {
                            return Err(CleanerError::Cancelled);
                        }
                        let Ok(meta) = std::fs::symlink_metadata(&path) else {
                            continue;
                        };
                        if crate::fs_util::is_symlink_or_reparse_point(&meta)
                            || !meta.is_file()
                            || !seen.insert(path.clone())
                            || is_excluded(&path, &excludes)
                        {
                            continue;
                        }
                        if verify_sqlite_path_and_sidecars_safe(&path).is_err() {
                            continue;
                        }
                        if meta.len() < 16 {
                            continue;
                        }
                        let mut file = match std::fs::File::open(&path) {
                            Ok(f) => f,
                            Err(err) => {
                                if err.kind() == std::io::ErrorKind::PermissionDenied {
                                    tracing::debug!(
                                        path = %path.display(),
                                        "skipping unreadable SQLite DB (missing FDA/permissions)"
                                    );
                                }
                                continue;
                            }
                        };
                        let mut header = [0u8; 16];
                        if std::io::Read::read_exact(&mut file, &mut header).is_err()
                            || &header != b"SQLite format 3\0"
                        {
                            continue;
                        }
                        drop(file);
                        let Some(size_bytes) = query_sqlite_reclaimable_bytes(&path) else {
                            continue;
                        };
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

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::{MockProcessBackend, OsKind, PrivilegeLevel, StandardPaths};
    use tempfile::TempDir;

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn safari_sqlite_vacuum_discovers_history_databases_and_skips_permission_denied() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path();
        let paths = StandardPaths::for_home(home.to_path_buf());
        let cancel = CancellationToken::new();

        let safari_history = home.join("Library/Safari/History.db");
        let safari_db = home.join("Library/Safari/Databases/https_github.com_0/0001.db");
        let safari_idb = home.join(
            "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/Default/abc/IndexedDB/v1/IndexedDB.sqlite3",
        );
        for p in [&safari_history, &safari_db, &safari_idb] {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            let conn = Connection::open(p).expect("open sqlite");
            conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT);")
                .expect("create table");
            for i in 0..100 {
                conn.execute(
                    "INSERT INTO t (x) VALUES (?1)",
                    [format!("row-{i}-{}", "x".repeat(128))],
                )
                .expect("insert seed");
            }
            conn.execute("DELETE FROM t WHERE id > 1", [])
                .expect("free pages");
        }

        // Unreadable sandboxed History.db simulating missing FDA
        let denied_db =
            home.join("Library/Containers/com.apple.Safari/Data/Library/Safari/History.db");
        std::fs::create_dir_all(denied_db.parent().expect("parent")).expect("mkdir denied");
        std::fs::write(&denied_db, b"SQLite format 3\0padding").expect("write denied");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&denied_db, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 000");
        }

        let profile = PlatformProfile {
            os: OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "mac-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = MockProcessBackend::default();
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

        let items = SqliteVacuumCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("scan must succeed");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&denied_db, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 644");
        }

        assert!(items.iter().any(|i| i.path == safari_history));
        assert!(items.iter().any(|i| i.path == safari_db));
        assert!(items.iter().any(|i| i.path == safari_idb));
    }
}
