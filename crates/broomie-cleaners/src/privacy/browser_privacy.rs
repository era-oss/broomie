use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, list_processes_blocking_safe,
    make_item_id, matching_process_pids, run_blocking_scan,
};
use crate::privacy::sqlite_vacuum::{
    checkpoint_and_vacuum, db_and_wal_size, verify_sqlite_path_and_sidecars_safe,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

struct PrivacyDbSpec<'a> {
    label: &'a str,
    process_names: &'a [&'a str],
    templates: &'a [&'a str],
    tables: &'a [&'a str],
}

const PRIVACY_SPECS: &[PrivacyDbSpec<'_>] = &[
    PrivacyDbSpec {
        label: "Firefox Cookies",
        process_names: &["firefox", "firefox-esr", "firefox.exe", "Firefox"],
        templates: &[
            "~/.mozilla/firefox/*/cookies.sqlite",
            "~/Library/Application Support/Firefox/Profiles/*/cookies.sqlite",
            "%APPDATA%/Mozilla/Firefox/Profiles/*/cookies.sqlite",
        ],
        tables: &["moz_cookies"],
    },
    PrivacyDbSpec {
        label: "Firefox History",
        process_names: &["firefox", "firefox-esr", "firefox.exe", "Firefox"],
        templates: &[
            "~/.mozilla/firefox/*/places.sqlite",
            "~/Library/Application Support/Firefox/Profiles/*/places.sqlite",
            "%APPDATA%/Mozilla/Firefox/Profiles/*/places.sqlite",
        ],
        tables: &["moz_places"],
    },
    PrivacyDbSpec {
        label: "Zen Browser Cookies",
        process_names: &["zen", "zen-bin", "zen-browser", "zen.exe", "Zen Browser"],
        templates: &[
            "~/.zen/*/cookies.sqlite",
            "~/Library/Application Support/zen/Profiles/*/cookies.sqlite",
            "%APPDATA%/zen/Profiles/*/cookies.sqlite",
        ],
        tables: &["moz_cookies"],
    },
    PrivacyDbSpec {
        label: "Zen Browser History",
        process_names: &["zen", "zen-bin", "zen-browser", "zen.exe", "Zen Browser"],
        templates: &[
            "~/.zen/*/places.sqlite",
            "~/Library/Application Support/zen/Profiles/*/places.sqlite",
            "%APPDATA%/zen/Profiles/*/places.sqlite",
        ],
        tables: &["moz_places"],
    },
    PrivacyDbSpec {
        label: "Google Chrome Cookies",
        process_names: &["chrome", "google-chrome", "chrome.exe", "Google Chrome"],
        templates: &[
            "$XDG_CONFIG_HOME/google-chrome/*/Network/Cookies",
            "$XDG_CONFIG_HOME/google-chrome/*/Cookies",
            "~/Library/Application Support/Google/Chrome/*/Network/Cookies",
            "~/Library/Application Support/Google/Chrome/*/Cookies",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*/Network/Cookies",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*/Cookies",
        ],
        tables: &["cookies"],
    },
    PrivacyDbSpec {
        label: "Chromium Cookies",
        process_names: &["chromium", "chromium-browser", "chromium.exe", "Chromium"],
        templates: &[
            "$XDG_CONFIG_HOME/chromium/*/Network/Cookies",
            "$XDG_CONFIG_HOME/chromium/*/Cookies",
            "~/Library/Application Support/Chromium/*/Network/Cookies",
            "~/Library/Application Support/Chromium/*/Cookies",
            "%LOCALAPPDATA%/Chromium/User Data/*/Network/Cookies",
            "%LOCALAPPDATA%/Chromium/User Data/*/Cookies",
        ],
        tables: &["cookies"],
    },
    PrivacyDbSpec {
        label: "Brave Browser Cookies",
        process_names: &["brave", "brave-browser", "brave.exe", "Brave Browser"],
        templates: &[
            "$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/*/Network/Cookies",
            "$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/*/Cookies",
            "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Network/Cookies",
            "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Cookies",
            "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/Network/Cookies",
            "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/Cookies",
        ],
        tables: &["cookies"],
    },
    PrivacyDbSpec {
        label: "Microsoft Edge Cookies",
        process_names: &[
            "msedge",
            "microsoft-edge",
            "microsoft-edge-stable",
            "msedge.exe",
            "Microsoft Edge",
        ],
        templates: &[
            "$XDG_CONFIG_HOME/microsoft-edge/*/Network/Cookies",
            "$XDG_CONFIG_HOME/microsoft-edge/*/Cookies",
            "~/Library/Application Support/Microsoft Edge/*/Network/Cookies",
            "~/Library/Application Support/Microsoft Edge/*/Cookies",
            "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Network/Cookies",
            "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Cookies",
        ],
        tables: &["cookies"],
    },
    PrivacyDbSpec {
        label: "Vivaldi Cookies",
        process_names: &["vivaldi", "vivaldi-bin", "vivaldi.exe", "Vivaldi"],
        templates: &[
            "$XDG_CONFIG_HOME/vivaldi/*/Network/Cookies",
            "$XDG_CONFIG_HOME/vivaldi/*/Cookies",
            "~/Library/Application Support/Vivaldi/*/Network/Cookies",
            "~/Library/Application Support/Vivaldi/*/Cookies",
            "%LOCALAPPDATA%/Vivaldi/User Data/*/Network/Cookies",
            "%LOCALAPPDATA%/Vivaldi/User Data/*/Cookies",
        ],
        tables: &["cookies"],
    },
    PrivacyDbSpec {
        label: "Opera Cookies",
        process_names: &["opera", "opera.exe", "Opera"],
        templates: &[
            "$XDG_CONFIG_HOME/opera/Network/Cookies",
            "$XDG_CONFIG_HOME/opera/Cookies",
            "$XDG_CONFIG_HOME/opera/*/Network/Cookies",
            "$XDG_CONFIG_HOME/opera/*/Cookies",
            "~/Library/Application Support/com.operasoftware.Opera/Network/Cookies",
            "~/Library/Application Support/com.operasoftware.Opera/Cookies",
            "~/Library/Application Support/com.operasoftware.Opera/*/Network/Cookies",
            "~/Library/Application Support/com.operasoftware.Opera/*/Cookies",
            "%APPDATA%/Opera Software/Opera Stable/Network/Cookies",
            "%APPDATA%/Opera Software/Opera Stable/Cookies",
            "%APPDATA%/Opera Software/Opera Stable/*/Network/Cookies",
            "%APPDATA%/Opera Software/Opera Stable/*/Cookies",
        ],
        tables: &["cookies"],
    },
    PrivacyDbSpec {
        label: "Arc Cookies",
        process_names: &["Arc", "Arc.exe", "arc"],
        templates: &[
            "~/Library/Application Support/Arc/User Data/*/Network/Cookies",
            "~/Library/Application Support/Arc/User Data/*/Cookies",
            "%LOCALAPPDATA%/Arc/User Data/*/Network/Cookies",
            "%LOCALAPPDATA%/Arc/User Data/*/Cookies",
        ],
        tables: &["cookies"],
    },
    PrivacyDbSpec {
        label: "Google Chrome History",
        process_names: &["chrome", "google-chrome", "chrome.exe", "Google Chrome"],
        templates: &[
            "$XDG_CONFIG_HOME/google-chrome/*/History",
            "~/Library/Application Support/Google/Chrome/*/History",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*/History",
        ],
        tables: &["urls"],
    },
    PrivacyDbSpec {
        label: "Chromium History",
        process_names: &["chromium", "chromium-browser", "chromium.exe", "Chromium"],
        templates: &[
            "$XDG_CONFIG_HOME/chromium/*/History",
            "~/Library/Application Support/Chromium/*/History",
            "%LOCALAPPDATA%/Chromium/User Data/*/History",
        ],
        tables: &["urls"],
    },
    PrivacyDbSpec {
        label: "Brave Browser History",
        process_names: &["brave", "brave-browser", "brave.exe", "Brave Browser"],
        templates: &[
            "$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/*/History",
            "~/Library/Application Support/BraveSoftware/Brave-Browser/*/History",
            "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/History",
        ],
        tables: &["urls"],
    },
    PrivacyDbSpec {
        label: "Microsoft Edge History",
        process_names: &[
            "msedge",
            "microsoft-edge",
            "microsoft-edge-stable",
            "msedge.exe",
            "Microsoft Edge",
        ],
        templates: &[
            "$XDG_CONFIG_HOME/microsoft-edge/*/History",
            "~/Library/Application Support/Microsoft Edge/*/History",
            "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/History",
        ],
        tables: &["urls"],
    },
    PrivacyDbSpec {
        label: "Vivaldi History",
        process_names: &["vivaldi", "vivaldi-bin", "vivaldi.exe", "Vivaldi"],
        templates: &[
            "$XDG_CONFIG_HOME/vivaldi/*/History",
            "~/Library/Application Support/Vivaldi/*/History",
            "%LOCALAPPDATA%/Vivaldi/User Data/*/History",
        ],
        tables: &["urls"],
    },
    PrivacyDbSpec {
        label: "Opera History",
        process_names: &["opera", "opera.exe", "Opera"],
        templates: &[
            "$XDG_CONFIG_HOME/opera/History",
            "$XDG_CONFIG_HOME/opera/*/History",
            "~/Library/Application Support/com.operasoftware.Opera/History",
            "~/Library/Application Support/com.operasoftware.Opera/*/History",
            "%APPDATA%/Opera Software/Opera Stable/History",
            "%APPDATA%/Opera Software/Opera Stable/*/History",
        ],
        tables: &["urls"],
    },
    PrivacyDbSpec {
        label: "Arc History",
        process_names: &["Arc", "Arc.exe", "arc"],
        templates: &[
            "~/Library/Application Support/Arc/User Data/*/History",
            "%LOCALAPPDATA%/Arc/User Data/*/History",
        ],
        tables: &["urls"],
    },
    PrivacyDbSpec {
        label: "Safari History",
        process_names: &[
            "Safari",
            "com.apple.WebKit.WebContent",
            "com.apple.WebKit.Networking",
        ],
        templates: &[
            "~/Library/Safari/History.db",
            "~/Library/Containers/com.apple.Safari/Data/Library/Safari/History.db",
        ],
        tables: &["history_items"],
    },
];

const DOMAIN_COLUMNS: &[&str] = &[
    "host",
    "host_key",
    "baseDomain",
    "basedomain",
    "domain",
    "origin",
    "url",
    "origin_url",
];

/// Domain-whitelisted browser privacy cleaner emitting [`CleanMethod::SqliteDomainPrune`].
pub struct BrowserPrivacyCleaner;

/// Deletes rows from `tables` whose domain/host/URL is not in `whitelist_domains`,
/// without deleting the SQLite database file, and returns reclaimed bytes.
pub fn execute_sqlite_domain_prune(
    path: &Path,
    tables: &[String],
    whitelist_domains: &[String],
) -> Result<u64, CleanerError> {
    verify_sqlite_path_and_sidecars_safe(path)?;
    if !crate::dev::agent_storage::is_valid_sqlite_file(path) {
        return Err(CleanerError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "refusing to prune non-SQLite file (missing SQLite format 3 header): {}",
                path.display()
            ),
        )));
    }

    let before_size = db_and_wal_size(path)?;
    let normalized_wl: Vec<String> = whitelist_domains
        .iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect();

    {
        let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_secs(5))?;

        // Fail closed before starting or committing DELETE statements if another connection holds a WAL lock.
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

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        for table in tables {
            if !table_exists(&tx, table)? {
                continue;
            }
            let Some(col) = find_domain_column(&tx, table)? else {
                continue;
            };

            let is_moz_places = table.eq_ignore_ascii_case("moz_places");
            let is_chrome_urls = table.eq_ignore_ascii_case("urls");
            let is_safari_history = table.eq_ignore_ascii_case("history_items");

            let bookmarked_place_ids: HashSet<i64> =
                if is_moz_places && table_exists(&tx, "moz_bookmarks")? {
                    let mut bm_stmt =
                        tx.prepare("SELECT DISTINCT fk FROM moz_bookmarks WHERE fk IS NOT NULL")?;
                    bm_stmt
                        .query_map([], |row| row.get::<_, i64>(0))?
                        .filter_map(Result::ok)
                        .collect()
                } else {
                    HashSet::new()
                };

            let table_ident = quote_ident(table);
            let col_ident = quote_ident(&col);
            let has_id_col = table_has_column(&tx, table, "id")?;
            let select_sql = if has_id_col {
                format!("SELECT rowid, id, {col_ident} FROM {table_ident}")
            } else {
                format!("SELECT rowid, rowid, {col_ident} FROM {table_ident}")
            };

            let mut to_delete: Vec<(i64, i64)> = Vec::new();
            {
                let mut stmt = tx.prepare(&select_sql)?;
                let mut rows = stmt.query([])?;
                while let Some(row) = rows.next()? {
                    let rowid: i64 = row.get(0)?;
                    let id_val: i64 = row.get(1)?;
                    let val: Option<String> = row.get(2)?;

                    if is_moz_places {
                        if bookmarked_place_ids.contains(&id_val) {
                            continue;
                        }
                        if val.as_deref().is_some_and(is_internal_browser_url) {
                            continue;
                        }
                    }

                    let host = val.as_deref().map(extract_host).unwrap_or_default();
                    if !is_domain_whitelisted(&host, &normalized_wl) {
                        to_delete.push((rowid, id_val));
                    }
                }
            }

            if !to_delete.is_empty() {
                if is_moz_places {
                    delete_firefox_place_dependents(&tx, &to_delete)?;
                } else if is_chrome_urls {
                    delete_chrome_url_dependents(&tx, &to_delete)?;
                } else if is_safari_history {
                    delete_safari_history_dependents(&tx, &to_delete)?;
                }

                let delete_sql = format!("DELETE FROM {table_ident} WHERE rowid = ?1");
                let mut del_stmt = tx.prepare(&delete_sql)?;
                for (rowid, _) in &to_delete {
                    del_stmt.execute([rowid])?;
                }
            }

            if is_moz_places && table_exists(&tx, "moz_origins")? {
                prune_orphaned_moz_origins(&tx, &normalized_wl)?;
            }
            if is_chrome_urls {
                prune_chrome_downloads(&tx, &normalized_wl)?;
            }
        }

        tx.commit()?;
        checkpoint_and_vacuum(&conn, path)?;
    }

    let after_size = db_and_wal_size(path)?;
    Ok(before_size.saturating_sub(after_size))
}

pub(crate) fn is_internal_browser_url(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("place:")
        || lower.starts_with("about:")
        || lower.starts_with("chrome:")
        || lower.starts_with("moz-extension:")
}

pub(crate) fn table_has_column(
    conn: &Connection,
    table: &str,
    col_name: &str,
) -> Result<bool, CleanerError> {
    let table_ident = quote_ident(table);
    let pragma_sql = format!("PRAGMA table_info({table_ident})");
    let mut stmt = conn.prepare(&pragma_sql)?;
    let found = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .filter_map(Result::ok)
        .any(|c| c.eq_ignore_ascii_case(col_name));
    Ok(found)
}

fn delete_firefox_place_dependents(
    conn: &Connection,
    to_delete: &[(i64, i64)],
) -> Result<(), CleanerError> {
    for (dep_table, fk_col) in [
        ("moz_historyvisits", "place_id"),
        ("moz_inputhistory", "place_id"),
        ("moz_places_metadata", "place_id"),
        ("moz_annos", "place_id"),
        ("moz_places_extra", "place_id"),
    ] {
        if table_exists(conn, dep_table)? && table_has_column(conn, dep_table, fk_col)? {
            let sql = format!(
                "DELETE FROM {} WHERE {} = ?1",
                quote_ident(dep_table),
                quote_ident(fk_col)
            );
            let mut stmt = conn.prepare(&sql)?;
            for &(_, place_id) in to_delete {
                stmt.execute([place_id])?;
            }
        }
    }
    Ok(())
}

fn prune_orphaned_moz_origins(
    conn: &Connection,
    normalized_wl: &[String],
) -> Result<(), CleanerError> {
    if !table_has_column(conn, "moz_origins", "host")? {
        return Ok(());
    }
    let has_origin_id = table_has_column(conn, "moz_places", "origin_id")?;
    let query = if has_origin_id {
        "SELECT rowid, host FROM moz_origins WHERE id NOT IN (SELECT DISTINCT origin_id FROM moz_places WHERE origin_id IS NOT NULL)"
    } else {
        "SELECT rowid, host FROM moz_origins"
    };
    let mut rowids = Vec::new();
    {
        let mut stmt = conn.prepare(query)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let rowid: i64 = row.get(0)?;
            let host: Option<String> = row.get(1)?;
            let extracted = host.as_deref().map(extract_host).unwrap_or_default();
            if !is_domain_whitelisted(&extracted, normalized_wl) {
                rowids.push(rowid);
            }
        }
    }
    if !rowids.is_empty() {
        let mut del = conn.prepare("DELETE FROM \"moz_origins\" WHERE rowid = ?1")?;
        for rowid in rowids {
            del.execute([rowid])?;
        }
    }
    Ok(())
}

fn delete_chrome_url_dependents(
    conn: &Connection,
    to_delete: &[(i64, i64)],
) -> Result<(), CleanerError> {
    if table_exists(conn, "visits")? && table_has_column(conn, "visits", "url")? {
        if table_exists(conn, "visit_source")? && table_has_column(conn, "visit_source", "id")? {
            let mut vs_stmt = conn.prepare(
                "DELETE FROM \"visit_source\" WHERE id IN (SELECT id FROM \"visits\" WHERE url = ?1)",
            )?;
            for &(_, url_id) in to_delete {
                vs_stmt.execute([url_id])?;
            }
        }
        let mut v_stmt = conn.prepare("DELETE FROM \"visits\" WHERE url = ?1")?;
        for &(_, url_id) in to_delete {
            v_stmt.execute([url_id])?;
        }
    }
    if table_exists(conn, "keyword_search_terms")?
        && table_has_column(conn, "keyword_search_terms", "url_id")?
    {
        let mut kw_stmt = conn.prepare("DELETE FROM \"keyword_search_terms\" WHERE url_id = ?1")?;
        for &(_, url_id) in to_delete {
            kw_stmt.execute([url_id])?;
        }
    }
    Ok(())
}

fn delete_safari_history_dependents(
    conn: &Connection,
    to_delete: &[(i64, i64)],
) -> Result<(), CleanerError> {
    if table_exists(conn, "history_visits")?
        && table_has_column(conn, "history_visits", "history_item")?
    {
        let mut stmt = conn.prepare("DELETE FROM \"history_visits\" WHERE history_item = ?1")?;
        for &(_, item_id) in to_delete {
            stmt.execute([item_id])?;
        }
    }
    Ok(())
}

fn prune_chrome_downloads(conn: &Connection, normalized_wl: &[String]) -> Result<(), CleanerError> {
    let has_chains = table_exists(conn, "downloads_url_chains")?;
    let has_downloads = table_exists(conn, "downloads")?;
    if !has_chains && !has_downloads {
        return Ok(());
    }

    let mut protected_download_ids: HashSet<i64> = HashSet::new();
    let mut all_download_ids: HashSet<i64> = HashSet::new();

    if has_chains
        && table_has_column(conn, "downloads_url_chains", "url")?
        && table_has_column(conn, "downloads_url_chains", "id")?
    {
        let mut stmt = conn.prepare("SELECT id, url FROM \"downloads_url_chains\"")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let dl_id: i64 = row.get(0)?;
            let url: Option<String> = row.get(1)?;
            all_download_ids.insert(dl_id);
            let host = url.as_deref().map(extract_host).unwrap_or_default();
            if is_domain_whitelisted(&host, normalized_wl) {
                protected_download_ids.insert(dl_id);
            }
        }
    } else if has_chains {
        prune_url_column_table(conn, "downloads_url_chains", normalized_wl)?;
    }

    if has_downloads && table_has_column(conn, "downloads", "id")? {
        let mut candidate_cols = Vec::new();
        for col in ["tab_url", "tab_referrer_url", "site_url", "url"] {
            if table_has_column(conn, "downloads", col)? {
                candidate_cols.push(col);
            }
        }
        let sql = if candidate_cols.is_empty() {
            "SELECT id FROM \"downloads\"".to_string()
        } else {
            let quoted: Vec<String> = candidate_cols.iter().map(|c| quote_ident(c)).collect();
            format!("SELECT id, {} FROM \"downloads\"", quoted.join(", "))
        };
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let dl_id: i64 = row.get(0)?;
            all_download_ids.insert(dl_id);
            for col_idx in 1..=candidate_cols.len() {
                let url: Option<String> = row.get(col_idx)?;
                let host = url.as_deref().map(extract_host).unwrap_or_default();
                if is_domain_whitelisted(&host, normalized_wl) {
                    protected_download_ids.insert(dl_id);
                }
            }
        }
    }

    let delete_ids: Vec<i64> = all_download_ids
        .difference(&protected_download_ids)
        .copied()
        .collect();
    if delete_ids.is_empty() {
        return Ok(());
    }

    if has_chains && table_has_column(conn, "downloads_url_chains", "id")? {
        let mut del = conn.prepare("DELETE FROM \"downloads_url_chains\" WHERE id = ?1")?;
        for dl_id in &delete_ids {
            del.execute([dl_id])?;
        }
    }
    if table_exists(conn, "downloads_slices")?
        && table_has_column(conn, "downloads_slices", "download_id")?
    {
        let mut del = conn.prepare("DELETE FROM \"downloads_slices\" WHERE download_id = ?1")?;
        for dl_id in &delete_ids {
            del.execute([dl_id])?;
        }
    }
    if has_downloads && table_has_column(conn, "downloads", "id")? {
        let mut del = conn.prepare("DELETE FROM \"downloads\" WHERE id = ?1")?;
        for dl_id in &delete_ids {
            del.execute([dl_id])?;
        }
    }
    Ok(())
}

fn prune_url_column_table(
    conn: &Connection,
    table: &str,
    normalized_wl: &[String],
) -> Result<(), CleanerError> {
    if !table_has_column(conn, table, "url")? {
        return Ok(());
    }
    let table_ident = quote_ident(table);
    let select_sql = format!("SELECT rowid, url FROM {table_ident}");
    let mut rowids = Vec::new();
    {
        let mut stmt = conn.prepare(&select_sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let rowid: i64 = row.get(0)?;
            let url: Option<String> = row.get(1)?;
            let host = url.as_deref().map(extract_host).unwrap_or_default();
            if !is_domain_whitelisted(&host, normalized_wl) {
                rowids.push(rowid);
            }
        }
    }
    if !rowids.is_empty() {
        let delete_sql = format!("DELETE FROM {table_ident} WHERE rowid = ?1");
        let mut del = conn.prepare(&delete_sql)?;
        for rowid in rowids {
            del.execute([rowid])?;
        }
    }
    Ok(())
}

pub(crate) fn table_exists(conn: &Connection, table: &str) -> Result<bool, CleanerError> {
    let exists: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )
        .ok();
    Ok(exists.is_some())
}

fn find_domain_column(conn: &Connection, table: &str) -> Result<Option<String>, CleanerError> {
    let table_ident = quote_ident(table);
    let pragma_sql = format!("PRAGMA table_info({table_ident})");
    let mut stmt = conn.prepare(&pragma_sql)?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .filter_map(Result::ok)
        .collect();

    for candidate in DOMAIN_COLUMNS {
        if let Some(found) = cols.iter().find(|c| c.eq_ignore_ascii_case(candidate)) {
            return Ok(Some(found.clone()));
        }
    }
    Ok(None)
}

fn quote_ident(ident: &str) -> String {
    let escaped = ident.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

pub(crate) fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

pub(crate) fn extract_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let after_scheme = if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else {
        trimmed
    };
    let authority = after_scheme
        .split([
            '/', '\\', '?', '#', '"', '}', '{', ']', ',', '<', '>', ';', '`', '*',
        ])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    host.trim_matches(['.', '\'', ' ']).to_ascii_lowercase()
}

pub(crate) fn is_domain_whitelisted(host: &str, whitelist: &[String]) -> bool {
    if host.is_empty() || whitelist.is_empty() {
        return false;
    }
    whitelist
        .iter()
        .any(|wl| host == wl || host.ends_with(&format!(".{wl}")))
}

#[async_trait]
impl CleanerModule for BrowserPrivacyCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "privacy.browser".to_string(),
            name: "Browser Privacy (Domain-Whitelisted)".to_string(),
            description:
                "Prunes non-whitelisted cookies and history rows in browser SQLite databases"
                    .to_string(),
            category: CleanerCategory::Privacy,
            risk: RiskLevel::Caution,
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
        let whitelist_domains = ctx.whitelist_domains.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let mut seen = HashSet::new();
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for spec in PRIVACY_SPECS {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }

                let proc_names: Vec<String> = spec
                    .process_names
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                let active_pids = matching_process_pids(&processes, &proc_names);

                for template in spec.templates {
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
                                "skipping browser DB path without permission (e.g. missing macOS FDA)"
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
                            || verify_sqlite_path_and_sidecars_safe(&path).is_err()
                        {
                            continue;
                        }
                        if let Err(err) = std::fs::File::open(&path) {
                            if err.kind() == std::io::ErrorKind::PermissionDenied {
                                tracing::debug!(
                                    path = %path.display(),
                                    "skipping unreadable browser DB (missing FDA/permissions)"
                                );
                            }
                            continue;
                        }
                        let size_bytes = meta.len();
                        if size_bytes == 0 {
                            continue;
                        }

                        total_files += 1;
                        total_bytes = total_bytes.saturating_add(size_bytes);

                        let tables: Vec<String> =
                            spec.tables.iter().map(|t| (*t).to_string()).collect();
                        let wl = whitelist_domains.clone();
                        let notes = if active_pids.is_empty() {
                            Some(format!(
                                "Prunes non-whitelisted rows in {:?} (preserving {} whitelisted domain(s))",
                                tables,
                                wl.len()
                            ))
                        } else {
                            Some(format!(
                                "Active process guard: browser running (PIDs: {:?})",
                                active_pids
                            ))
                        };

                        let allowed_root = path.parent().map(PathBuf::from);
                        items.push(CleanItem {
                            id: make_item_id("privacy.browser", &path.to_string_lossy()),
                            cleaner_id: "privacy.browser".to_string(),
                            label: spec.label.to_string(),
                            path,
                            allowed_root,
                            size_bytes,
                            file_count: 1,
                            category: CleanerCategory::Privacy,
                            risk: RiskLevel::Caution,
                            method: CleanMethod::SqliteDomainPrune {
                                tables,
                                whitelist_domains: wl,
                            },
                            selected_by_default: false,
                            requires_elevation: None,
                            active_pids: active_pids.clone(),
                            activity: None,
                            guard_process_names: proc_names.clone(),
                            guard_app_label: Some(spec.label.to_string()),
                            notes,
                        });
                    }
                }
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 {
            emit_progress(ctx, "privacy.browser", total_files, total_bytes);
        }

        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_extraction_and_whitelist_matching() {
        assert_eq!(extract_host(".github.com"), "github.com");
        assert_eq!(
            extract_host("https://user@docs.github.com:8443/en/page?a=1#top"),
            "docs.github.com"
        );
        assert_eq!(extract_host("http://[::1]:3000/test"), "::1");
        assert_eq!(extract_host(r"https://evil.com\@github.com/a"), "evil.com");

        let wl = vec![
            normalize_domain(".github.com"),
            normalize_domain("Example.COM"),
        ];
        assert!(is_domain_whitelisted("github.com", &wl));
        assert!(is_domain_whitelisted("gist.github.com", &wl));
        assert!(is_domain_whitelisted("sub.example.com", &wl));
        assert!(!is_domain_whitelisted("evilgithub.com", &wl));
        assert!(!is_domain_whitelisted("", &wl));
    }

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn safari_history_db_scan_prune_and_permission_denied_resilience() {
        use broomie_platform::{
            MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
        };
        use tempfile::TempDir;

        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path();
        let paths = StandardPaths::for_home(home.to_path_buf());
        let cancel = CancellationToken::new();

        let safari_history = home.join("Library/Safari/History.db");
        std::fs::create_dir_all(safari_history.parent().expect("parent")).expect("mkdir");
        {
            let conn = Connection::open(&safari_history).expect("open safari history");
            conn.execute_batch(
                "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);
                 CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL);",
            )
            .expect("schema");
            conn.execute(
                "INSERT INTO history_items (id, url) VALUES (1, 'https://github.com/rust'), (2, 'https://tracker.test/ad')",
                [],
            )
            .expect("insert items");
            conn.execute(
                "INSERT INTO history_visits (id, history_item, visit_time) VALUES (10, 1, 1.0), (11, 2, 2.0)",
                [],
            )
            .expect("insert visits");
        }

        // Unreadable sandboxed Safari DB (simulates missing macOS FDA EACCES/EPERM)
        let sandbox_history =
            home.join("Library/Containers/com.apple.Safari/Data/Library/Safari/History.db");
        std::fs::create_dir_all(sandbox_history.parent().expect("parent")).expect("mkdir sandbox");
        std::fs::write(&sandbox_history, b"SQLite format 3\0").expect("write sandbox");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sandbox_history, std::fs::Permissions::from_mode(0o000))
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
        let wl = vec!["github.com".to_string()];
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &wl,
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };

        let items = BrowserPrivacyCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("scan must succeed despite EACCES");
        assert!(items.iter().any(|i| i.path == safari_history));

        // Restore permissions so TempDir cleans up cleanly
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sandbox_history, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 644");
        }

        execute_sqlite_domain_prune(&safari_history, &["history_items".to_string()], &wl)
            .expect("prune safari history");
        let check = Connection::open(&safari_history).expect("reopen");
        let urls: Vec<String> = check
            .prepare("SELECT url FROM history_items")
            .expect("prep")
            .query_map([], |r| r.get(0))
            .expect("query")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(urls, vec!["https://github.com/rust"]);
        let visit_count: i64 = check
            .query_row("SELECT COUNT(*) FROM history_visits", [], |r| r.get(0))
            .expect("count visits");
        assert_eq!(visit_count, 1);
    }
}
