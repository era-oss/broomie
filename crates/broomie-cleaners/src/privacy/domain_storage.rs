//! Per-domain browser storage inspector (`F14`).
//!
//! Read-only inspection across Chromium (`Network/Cookies`, `Cookies`, `History`, `IndexedDB`,
//! `Local Storage`, `Service Worker/CacheStorage`) and Gecko/Firefox/Zen (`cookies.sqlite`,
//! `places.sqlite`, `storage/default/*/{ls,idb}`) to help users review and allowlist login domains.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use broomie_platform::StandardPaths;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::browser::service_worker::{collect_origin_hints, extract_origin_host};
use crate::error::CleanerError;
use crate::fs_util::{expand_glob_path_with_cancel, is_real_dir, measure_path};
use crate::privacy::browser_privacy::{
    extract_host, is_domain_whitelisted, is_internal_browser_url, normalize_domain, table_exists,
    table_has_column,
};

/// Seconds between Windows/WebKit epoch (`1601-01-01`) and Unix epoch (`1970-01-01`).
const WEBKIT_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

/// Minimum future lifetime (7 days) for a cookie to be treated as long-lived.
const LONG_LIVED_COOKIE_SECS: i64 = 7 * 86_400;

/// Common authentication, productivity, and developer domains suggested for login allowlisting.
pub const SUGGESTED_LOGIN_DOMAINS: &[&str] = &[
    "github.com",
    "google.com",
    "microsoft.com",
    "apple.com",
    "gitlab.com",
    "1password.com",
    "bitwarden.com",
    "slack.com",
    "discord.com",
    "linear.app",
    "notion.so",
    "anthropic.com",
    "openai.com",
    "claude.ai",
    "chatgpt.com",
    "figma.com",
    "vercel.com",
    "cloudflare.com",
    "aws.amazon.com",
    "bitbucket.org",
    "atlassian.com",
    "okta.com",
    "auth0.com",
    "proton.me",
    "protonmail.com",
    "fastmail.com",
    "dropbox.com",
    "zoom.us",
    "live.com",
    "office.com",
    "microsoftonline.com",
];

/// Aggregated browser storage footprint and metadata for a single domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainStorageEntry {
    pub domain: String,
    pub browsers: Vec<String>,
    pub cookie_count: u64,
    pub history_count: u64,
    pub local_storage_bytes: u64,
    pub indexed_db_bytes: u64,
    pub service_worker_bytes: u64,
    pub total_bytes: u64,
    pub is_allowlisted: bool,
    pub is_suggested_login: bool,
}

#[derive(Default)]
struct DomainAcc {
    browsers: BTreeSet<String>,
    cookie_count: u64,
    history_count: u64,
    local_storage_bytes: u64,
    indexed_db_bytes: u64,
    service_worker_bytes: u64,
    has_long_lived_auth_cookie: bool,
}

#[derive(Clone, Copy)]
enum BrowserEngine {
    Chromium,
    Gecko,
}

struct BrowserProfileSpec<'a> {
    browser: &'a str,
    engine: BrowserEngine,
    profile_templates: &'a [&'a str],
}

const BROWSER_PROFILE_SPECS: &[BrowserProfileSpec<'_>] = &[
    BrowserProfileSpec {
        browser: "Chrome",
        engine: BrowserEngine::Chromium,
        profile_templates: &[
            "$XDG_CONFIG_HOME/google-chrome/*",
            "~/Library/Application Support/Google/Chrome/*",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*",
        ],
    },
    BrowserProfileSpec {
        browser: "Chromium",
        engine: BrowserEngine::Chromium,
        profile_templates: &[
            "$XDG_CONFIG_HOME/chromium/*",
            "~/Library/Application Support/Chromium/*",
            "%LOCALAPPDATA%/Chromium/User Data/*",
        ],
    },
    BrowserProfileSpec {
        browser: "Brave",
        engine: BrowserEngine::Chromium,
        profile_templates: &[
            "$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/*",
            "~/Library/Application Support/BraveSoftware/Brave-Browser/*",
            "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*",
        ],
    },
    BrowserProfileSpec {
        browser: "Edge",
        engine: BrowserEngine::Chromium,
        profile_templates: &[
            "$XDG_CONFIG_HOME/microsoft-edge/*",
            "~/Library/Application Support/Microsoft Edge/*",
            "%LOCALAPPDATA%/Microsoft/Edge/User Data/*",
        ],
    },
    BrowserProfileSpec {
        browser: "Vivaldi",
        engine: BrowserEngine::Chromium,
        profile_templates: &[
            "$XDG_CONFIG_HOME/vivaldi/*",
            "~/Library/Application Support/Vivaldi/*",
            "%LOCALAPPDATA%/Vivaldi/User Data/*",
        ],
    },
    BrowserProfileSpec {
        browser: "Opera",
        engine: BrowserEngine::Chromium,
        profile_templates: &[
            "$XDG_CONFIG_HOME/opera",
            "$XDG_CONFIG_HOME/opera/*",
            "~/Library/Application Support/com.operasoftware.Opera",
            "~/Library/Application Support/com.operasoftware.Opera/*",
            "%APPDATA%/Opera Software/Opera Stable",
            "%APPDATA%/Opera Software/Opera Stable/*",
        ],
    },
    BrowserProfileSpec {
        browser: "Arc",
        engine: BrowserEngine::Chromium,
        profile_templates: &[
            "~/Library/Application Support/Arc/User Data/*",
            "%LOCALAPPDATA%/Arc/User Data/*",
        ],
    },
    BrowserProfileSpec {
        browser: "Firefox",
        engine: BrowserEngine::Gecko,
        profile_templates: &[
            "~/.mozilla/firefox/*",
            "~/Library/Application Support/Firefox/Profiles/*",
            "%APPDATA%/Mozilla/Firefox/Profiles/*",
        ],
    },
    BrowserProfileSpec {
        browser: "Zen",
        engine: BrowserEngine::Gecko,
        profile_templates: &[
            "~/.zen/*",
            "~/Library/Application Support/zen/Profiles/*",
            "%APPDATA%/zen/Profiles/*",
        ],
    },
];

/// Inspects cookies, browsing history, LocalStorage, IndexedDB, and Service Worker caches
/// across detected browser profiles, aggregating storage per domain and flagging allowlisted
/// or suggested-login domains.
#[must_use]
pub fn inspect_browser_domain_storage(
    paths: &StandardPaths,
    allowlist: &[String],
) -> Vec<DomainStorageEntry> {
    inspect_browser_domain_storage_with_cancel(paths, allowlist, &CancellationToken::new())
        .unwrap_or_default()
}

/// Cancellation-aware variant of [`inspect_browser_domain_storage`].
pub fn inspect_browser_domain_storage_with_cancel(
    paths: &StandardPaths,
    allowlist: &[String],
    cancel: &CancellationToken,
) -> Result<Vec<DomainStorageEntry>, CleanerError> {
    let normalized_allowlist: Vec<String> = allowlist
        .iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect();

    let now_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut domains: BTreeMap<String, DomainAcc> = BTreeMap::new();
    let mut seen_profiles: HashSet<PathBuf> = HashSet::new();
    let mut seen_dbs: HashSet<PathBuf> = HashSet::new();

    for spec in BROWSER_PROFILE_SPECS {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        for template in spec.profile_templates {
            let Some(expanded) = paths.expand_template(template) else {
                continue;
            };
            let matched = expand_glob_path_with_cancel(&expanded, cancel)?;
            for profile_dir in matched {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !is_real_dir(&profile_dir) || !seen_profiles.insert(profile_dir.clone()) {
                    continue;
                }
                match spec.engine {
                    BrowserEngine::Chromium => inspect_chromium_profile(
                        spec.browser,
                        &profile_dir,
                        now_unix_secs,
                        &mut seen_dbs,
                        &mut domains,
                        cancel,
                    )?,
                    BrowserEngine::Gecko => inspect_gecko_profile(
                        spec.browser,
                        &profile_dir,
                        now_unix_secs,
                        &mut seen_dbs,
                        &mut domains,
                        cancel,
                    )?,
                }
            }
        }
    }

    let mut entries: Vec<DomainStorageEntry> = domains
        .into_iter()
        .map(|(domain, acc)| {
            let total_bytes = acc
                .local_storage_bytes
                .saturating_add(acc.indexed_db_bytes)
                .saturating_add(acc.service_worker_bytes);
            let is_allowlisted = is_domain_whitelisted(&domain, &normalized_allowlist);
            let is_suggested_login =
                acc.has_long_lived_auth_cookie || is_known_suggested_login_domain(&domain);
            DomainStorageEntry {
                domain,
                browsers: acc.browsers.into_iter().collect(),
                cookie_count: acc.cookie_count,
                history_count: acc.history_count,
                local_storage_bytes: acc.local_storage_bytes,
                indexed_db_bytes: acc.indexed_db_bytes,
                service_worker_bytes: acc.service_worker_bytes,
                total_bytes,
                is_allowlisted,
                is_suggested_login,
            }
        })
        .collect();

    entries.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| {
                (b.cookie_count + b.history_count).cmp(&(a.cookie_count + a.history_count))
            })
            .then_with(|| a.domain.cmp(&b.domain))
    });

    Ok(entries)
}

fn inspect_chromium_profile(
    browser: &str,
    profile_dir: &Path,
    now_unix_secs: i64,
    seen_dbs: &mut HashSet<PathBuf>,
    domains: &mut BTreeMap<String, DomainAcc>,
    cancel: &CancellationToken,
) -> Result<(), CleanerError> {
    // 1. Cookies (Chromium 96+ Network/Cookies AND legacy Cookies)
    for rel in ["Network/Cookies", "Cookies"] {
        let db_path = profile_dir.join(rel);
        if is_regular_non_symlink_file(&db_path) && seen_dbs.insert(db_path.clone()) {
            inspect_chromium_cookies_db(browser, &db_path, now_unix_secs, domains);
        }
    }

    // 2. History
    let history_db = profile_dir.join("History");
    if is_regular_non_symlink_file(&history_db) && seen_dbs.insert(history_db.clone()) {
        inspect_history_db(browser, &history_db, "urls", false, domains);
    }

    // 3. IndexedDB (<Profile>/IndexedDB/<origin>.indexeddb.{leveldb,blob})
    let idb_dir = profile_dir.join("IndexedDB");
    if is_real_dir(&idb_dir)
        && let Ok(entries) = std::fs::read_dir(&idb_dir)
    {
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let host = parse_chromium_storage_dir_host(&name);
            if host.is_empty() {
                continue;
            }
            let (bytes, _) = measure_path(&p, cancel)?;
            if bytes > 0 {
                let acc = domains.entry(host).or_default();
                acc.browsers.insert(browser.to_string());
                acc.indexed_db_bytes = acc.indexed_db_bytes.saturating_add(bytes);
            }
        }
    }

    // 4. Legacy per-origin Local Storage SQLite files (<Profile>/Local Storage/*.localstorage)
    let ls_dir = profile_dir.join("Local Storage");
    if is_real_dir(&ls_dir)
        && let Ok(entries) = std::fs::read_dir(&ls_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".localstorage") else {
                continue;
            };
            let host = extract_origin_host(stem);
            if !is_plausible_domain(&host) {
                continue;
            }
            let acc = domains.entry(host).or_default();
            acc.browsers.insert(browser.to_string());
            acc.local_storage_bytes = acc.local_storage_bytes.saturating_add(meta.len());
        }
    }

    // 5. Service Worker CacheStorage (<Profile>/Service Worker/CacheStorage/*)
    let sw_cs = profile_dir.join("Service Worker").join("CacheStorage");
    if is_real_dir(&sw_cs)
        && let Ok(entries) = std::fs::read_dir(&sw_cs)
    {
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let p = entry.path();
            if !is_real_dir(&p) {
                continue;
            }
            let host = resolve_cache_storage_host(&p);
            if host.is_empty() {
                continue;
            }
            let (bytes, _) = measure_path(&p, cancel)?;
            if bytes > 0 {
                let acc = domains.entry(host).or_default();
                acc.browsers.insert(browser.to_string());
                acc.service_worker_bytes = acc.service_worker_bytes.saturating_add(bytes);
            }
        }
    }

    Ok(())
}

fn inspect_gecko_profile(
    browser: &str,
    profile_dir: &Path,
    now_unix_secs: i64,
    seen_dbs: &mut HashSet<PathBuf>,
    domains: &mut BTreeMap<String, DomainAcc>,
    cancel: &CancellationToken,
) -> Result<(), CleanerError> {
    let cookies_db = profile_dir.join("cookies.sqlite");
    if is_regular_non_symlink_file(&cookies_db) && seen_dbs.insert(cookies_db.clone()) {
        inspect_gecko_cookies_db(browser, &cookies_db, now_unix_secs, domains);
    }

    let places_db = profile_dir.join("places.sqlite");
    if is_regular_non_symlink_file(&places_db) && seen_dbs.insert(places_db.clone()) {
        inspect_history_db(browser, &places_db, "moz_places", true, domains);
    }

    // Gecko origin storage: <Profile>/storage/default/<scheme+++host>/{ls,idb}
    let storage_default = profile_dir.join("storage").join("default");
    if is_real_dir(&storage_default)
        && let Ok(entries) = std::fs::read_dir(&storage_default)
    {
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let origin_dir = entry.path();
            if !is_real_dir(&origin_dir) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let host = parse_gecko_storage_origin_host(&name);
            if host.is_empty() {
                continue;
            }

            let ls_path = origin_dir.join("ls");
            if is_real_dir(&ls_path) {
                let (bytes, _) = measure_path(&ls_path, cancel)?;
                if bytes > 0 {
                    let acc = domains.entry(host.clone()).or_default();
                    acc.browsers.insert(browser.to_string());
                    acc.local_storage_bytes = acc.local_storage_bytes.saturating_add(bytes);
                }
            }

            let idb_path = origin_dir.join("idb");
            if is_real_dir(&idb_path) {
                let (bytes, _) = measure_path(&idb_path, cancel)?;
                if bytes > 0 {
                    let acc = domains.entry(host.clone()).or_default();
                    acc.browsers.insert(browser.to_string());
                    acc.indexed_db_bytes = acc.indexed_db_bytes.saturating_add(bytes);
                }
            }
        }
    }

    Ok(())
}

fn open_sqlite_readonly(path: &Path) -> Option<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    conn.busy_timeout(Duration::from_millis(200)).ok()?;
    Some(conn)
}

fn inspect_chromium_cookies_db(
    browser: &str,
    path: &Path,
    now_unix_secs: i64,
    domains: &mut BTreeMap<String, DomainAcc>,
) {
    let Some(conn) = open_sqlite_readonly(path) else {
        return;
    };
    if !table_exists(&conn, "cookies").unwrap_or(false)
        || !table_has_column(&conn, "cookies", "host_key").unwrap_or(false)
    {
        return;
    }

    let has_name = table_has_column(&conn, "cookies", "name").unwrap_or(false);
    let has_expires = table_has_column(&conn, "cookies", "expires_utc").unwrap_or(false);
    let cutoff_webkit_us = now_unix_secs
        .saturating_add(WEBKIT_TO_UNIX_EPOCH_SECS)
        .saturating_add(LONG_LIVED_COOKIE_SECS)
        .saturating_mul(1_000_000);

    let sql = match (has_name, has_expires) {
        (true, true) => "SELECT host_key, name, expires_utc FROM cookies",
        (true, false) => "SELECT host_key, name, 0 FROM cookies",
        (false, true) => "SELECT host_key, '', expires_utc FROM cookies",
        (false, false) => "SELECT host_key, '', 0 FROM cookies",
    };

    let Ok(mut stmt) = conn.prepare(sql) else {
        return;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return;
    };
    while let Ok(Some(row)) = rows.next() {
        let host_raw: Option<String> = row.get(0).ok().flatten();
        let name_raw: Option<String> = row.get(1).ok().flatten();
        let expires_utc: i64 = row.get::<_, Option<i64>>(2).ok().flatten().unwrap_or(0);

        let Some(host) = host_raw.as_deref().map(extract_host) else {
            continue;
        };
        if !is_plausible_domain(&host) {
            continue;
        }
        let acc = domains.entry(host).or_default();
        acc.browsers.insert(browser.to_string());
        acc.cookie_count = acc.cookie_count.saturating_add(1);
        if expires_utc > cutoff_webkit_us && name_raw.as_deref().is_some_and(is_auth_cookie_name) {
            acc.has_long_lived_auth_cookie = true;
        }
    }
}

fn inspect_gecko_cookies_db(
    browser: &str,
    path: &Path,
    now_unix_secs: i64,
    domains: &mut BTreeMap<String, DomainAcc>,
) {
    let Some(conn) = open_sqlite_readonly(path) else {
        return;
    };
    if !table_exists(&conn, "moz_cookies").unwrap_or(false)
        || !table_has_column(&conn, "moz_cookies", "host").unwrap_or(false)
    {
        return;
    }

    let has_name = table_has_column(&conn, "moz_cookies", "name").unwrap_or(false);
    let has_expiry = table_has_column(&conn, "moz_cookies", "expiry").unwrap_or(false);
    let cutoff_unix = now_unix_secs.saturating_add(LONG_LIVED_COOKIE_SECS);

    let sql = match (has_name, has_expiry) {
        (true, true) => "SELECT host, name, expiry FROM moz_cookies",
        (true, false) => "SELECT host, name, 0 FROM moz_cookies",
        (false, true) => "SELECT host, '', expiry FROM moz_cookies",
        (false, false) => "SELECT host, '', 0 FROM moz_cookies",
    };

    let Ok(mut stmt) = conn.prepare(sql) else {
        return;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return;
    };
    while let Ok(Some(row)) = rows.next() {
        let host_raw: Option<String> = row.get(0).ok().flatten();
        let name_raw: Option<String> = row.get(1).ok().flatten();
        let expiry: i64 = row.get::<_, Option<i64>>(2).ok().flatten().unwrap_or(0);

        let Some(host) = host_raw.as_deref().map(extract_host) else {
            continue;
        };
        if !is_plausible_domain(&host) {
            continue;
        }
        let acc = domains.entry(host).or_default();
        acc.browsers.insert(browser.to_string());
        acc.cookie_count = acc.cookie_count.saturating_add(1);
        if expiry > cutoff_unix && name_raw.as_deref().is_some_and(is_auth_cookie_name) {
            acc.has_long_lived_auth_cookie = true;
        }
    }
}

fn inspect_history_db(
    browser: &str,
    path: &Path,
    table: &str,
    skip_internal_urls: bool,
    domains: &mut BTreeMap<String, DomainAcc>,
) {
    let Some(conn) = open_sqlite_readonly(path) else {
        return;
    };
    if !table_exists(&conn, table).unwrap_or(false)
        || !table_has_column(&conn, table, "url").unwrap_or(false)
    {
        return;
    }

    let sql = format!("SELECT url FROM \"{table}\"");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return;
    };
    while let Ok(Some(row)) = rows.next() {
        let url_raw: Option<String> = row.get(0).ok().flatten();
        let Some(url) = url_raw.as_deref() else {
            continue;
        };
        if skip_internal_urls && is_internal_browser_url(url) {
            continue;
        }
        let host = extract_host(url);
        if !is_plausible_domain(&host) {
            continue;
        }
        let acc = domains.entry(host).or_default();
        acc.browsers.insert(browser.to_string());
        acc.history_count = acc.history_count.saturating_add(1);
    }
}

fn parse_chromium_storage_dir_host(dir_name: &str) -> String {
    let base = dir_name.split(".indexeddb.").next().unwrap_or(dir_name);
    let host = extract_origin_host(base);
    if is_plausible_domain(&host) {
        host
    } else {
        String::new()
    }
}

fn parse_gecko_storage_origin_host(dir_name: &str) -> String {
    let normalized = dir_name.replacen("+++", "://", 1);
    let host = extract_host(&normalized);
    if is_plausible_domain(&host) {
        host
    } else {
        String::new()
    }
}

fn resolve_cache_storage_host(origin_dir: &Path) -> String {
    let hints = collect_origin_hints(origin_dir);
    // Prefer explicit URL hints (e.g. from index.txt / origin.txt) over hashed dir names.
    for hint in hints.iter().skip(1) {
        let host = extract_origin_host(hint);
        if is_plausible_domain(&host) {
            return host;
        }
    }
    if let Some(first) = hints.first() {
        let host = extract_origin_host(first);
        if is_plausible_domain(&host) {
            return host;
        }
    }
    String::new()
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn is_plausible_domain(host: &str) -> bool {
    !host.is_empty() && (host.contains('.') || host == "localhost" || host == "::1")
}

fn is_known_suggested_login_domain(domain: &str) -> bool {
    SUGGESTED_LOGIN_DOMAINS
        .iter()
        .any(|d| domain == *d || domain.ends_with(&format!(".{d}")))
}

fn is_auth_cookie_name(cookie_name: &str) -> bool {
    let lower = cookie_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower.contains("csrf") || lower.contains("xsrf") {
        return false;
    }
    if lower.contains("session")
        || lower.contains("auth")
        || lower.contains("token")
        || lower.contains("oauth")
        || lower.contains("login")
        || lower.contains("logged_in")
        || lower.contains("remember")
        || lower == "jwt"
        || lower == "sso"
        || lower == "sid"
        || lower == "connect.sid"
    {
        return true;
    }
    lower
        .split(['_', '-', '.'])
        .any(|tok| matches!(tok, "sid" | "sso" | "jwt" | "sess" | "uid"))
}
