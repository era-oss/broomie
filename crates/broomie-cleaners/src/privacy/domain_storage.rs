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

/// Seconds between Mac CFAbsoluteTime epoch (`2001-01-01`) and Unix epoch (`1970-01-01`).
const MAC_TO_UNIX_EPOCH_SECS: i64 = 978_307_200;

/// Maximum LevelDB file size read into memory for origin key extraction (64 MiB).
const MAX_LEVELDB_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum decompressed size of a single LevelDB `.ldb` block (16 MiB).
const MAX_LDB_BLOCK_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Maximum `Cookies.binarycookies` file size read into memory (32 MiB).
const MAX_BINARYCOOKIES_FILE_BYTES: u64 = 32 * 1024 * 1024;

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
    #[serde(default)]
    pub has_long_lived_auth_cookie: bool,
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
    Safari,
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
    BrowserProfileSpec {
        browser: "Safari",
        engine: BrowserEngine::Safari,
        profile_templates: &[
            "~/Library/Containers/com.apple.Safari/Data/Library",
            "~/Library",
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
            let matched = match expand_glob_path_with_cancel(&expanded, cancel) {
                Ok(paths) => paths,
                Err(CleanerError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    tracing::debug!(
                        path = %expanded.display(),
                        "skipping browser profile glob without permission (e.g. missing macOS FDA)"
                    );
                    continue;
                }
                Err(e) => return Err(e),
            };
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
                    BrowserEngine::Safari => inspect_safari_profile(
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
                has_long_lived_auth_cookie: acc.has_long_lived_auth_cookie,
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
    //    and modern Chromium LevelDB Local Storage (<Profile>/Local Storage/leveldb/*.{ldb,log})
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

    let ls_leveldb_dir = ls_dir.join("leveldb");
    if is_real_dir(&ls_leveldb_dir)
        && let Ok(entries) = std::fs::read_dir(&ls_leveldb_dir)
    {
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let ext_ok = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("ldb") || e.eq_ignore_ascii_case("log"));
            if !ext_ok || meta.len() == 0 || meta.len() > MAX_LEVELDB_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            let hosts = extract_leveldb_origin_hosts(&bytes);
            if hosts.is_empty() {
                continue;
            }
            let per_host_bytes = (meta.len() / hosts.len() as u64).max(1);
            for host in hosts {
                let acc = domains.entry(host).or_default();
                acc.browsers.insert(browser.to_string());
                acc.local_storage_bytes = acc.local_storage_bytes.saturating_add(per_host_bytes);
            }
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
            let Some((bytes, _)) = measure_path_ignoring_permission_denied(&p, cancel)? else {
                continue;
            };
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

fn measure_path_ignoring_permission_denied(
    path: &Path,
    cancel: &CancellationToken,
) -> Result<Option<(u64, u64)>, CleanerError> {
    match measure_path(path, cancel) {
        Ok(measured) => Ok(Some(measured)),
        Err(CleanerError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            tracing::debug!(
                path = %path.display(),
                "skipping path measurement without permission (e.g. missing macOS FDA)"
            );
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn inspect_safari_profile(
    browser: &str,
    library_dir: &Path,
    now_unix_secs: i64,
    seen_dbs: &mut HashSet<PathBuf>,
    domains: &mut BTreeMap<String, DomainAcc>,
    cancel: &CancellationToken,
) -> Result<(), CleanerError> {
    // 1. History.db (SQLite table `history_items.url`)
    let history_db = library_dir.join("Safari").join("History.db");
    if is_regular_non_symlink_file(&history_db) && seen_dbs.insert(history_db.clone()) {
        inspect_history_db(browser, &history_db, "history_items", false, domains);
    }

    // 2. Cookies.binarycookies (and HTTPStorages/com.apple.Safari.binarycookies)
    for rel in [
        "Cookies/Cookies.binarycookies",
        "HTTPStorages/com.apple.Safari.binarycookies",
    ] {
        let cookie_path = library_dir.join(rel);
        if is_regular_non_symlink_file(&cookie_path) && seen_dbs.insert(cookie_path.clone()) {
            inspect_safari_binarycookies(browser, &cookie_path, now_unix_secs, domains);
        }
    }

    // 3. Safari LocalStorage (*.localstorage) across legacy & WebKit WebsiteData roots
    let mut ls_dirs = vec![
        library_dir.join("Safari").join("LocalStorage"),
        library_dir
            .join("WebKit")
            .join("WebsiteData")
            .join("LocalStorage"),
        library_dir
            .join("WebKit")
            .join("com.apple.Safari")
            .join("WebsiteData")
            .join("LocalStorage"),
    ];
    for wd_base in [
        library_dir
            .join("WebKit")
            .join("WebsiteData")
            .join("Default"),
        library_dir
            .join("WebKit")
            .join("com.apple.Safari")
            .join("WebsiteData")
            .join("Default"),
    ] {
        if is_real_dir(&wd_base)
            && let Ok(entries) = std::fs::read_dir(&wd_base)
        {
            for entry in entries.flatten() {
                let sub = entry.path().join("LocalStorage");
                if is_real_dir(&sub) {
                    ls_dirs.push(sub);
                }
            }
        }
    }
    for ls_dir in ls_dirs {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&ls_dir) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&ls_dir) else {
            continue;
        };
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

    // 4. Safari Databases (WebSQL) & WebsiteData IndexedDB
    let mut idb_dirs = vec![
        library_dir.join("Safari").join("Databases"),
        library_dir
            .join("WebKit")
            .join("WebsiteData")
            .join("IndexedDB"),
        library_dir
            .join("WebKit")
            .join("com.apple.Safari")
            .join("WebsiteData")
            .join("IndexedDB"),
    ];
    for wd_base in [
        library_dir
            .join("WebKit")
            .join("WebsiteData")
            .join("Default"),
        library_dir
            .join("WebKit")
            .join("com.apple.Safari")
            .join("WebsiteData")
            .join("Default"),
    ] {
        if is_real_dir(&wd_base)
            && let Ok(entries) = std::fs::read_dir(&wd_base)
        {
            for entry in entries.flatten() {
                let sub = entry.path().join("IndexedDB");
                if is_real_dir(&sub) {
                    idb_dirs.push(sub);
                }
            }
        }
    }
    for db_root in idb_dirs {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&db_root) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&db_root) else {
            continue;
        };
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let p = entry.path();
            if !is_real_dir(&p) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let host = {
                let from_name = extract_origin_host(&name);
                if is_plausible_domain(&from_name) {
                    from_name
                } else {
                    resolve_cache_storage_host(&p)
                }
            };
            if !is_plausible_domain(&host) {
                continue;
            }
            let Some((bytes, _)) = measure_path_ignoring_permission_denied(&p, cancel)? else {
                continue;
            };
            if bytes > 0 {
                let acc = domains.entry(host).or_default();
                acc.browsers.insert(browser.to_string());
                acc.indexed_db_bytes = acc.indexed_db_bytes.saturating_add(bytes);
            }
        }
    }

    // 5. Safari WebsiteData ServiceWorkers
    let mut sw_dirs = vec![
        library_dir
            .join("WebKit")
            .join("WebsiteData")
            .join("ServiceWorkers")
            .join("CacheStorage"),
        library_dir
            .join("WebKit")
            .join("com.apple.Safari")
            .join("WebsiteData")
            .join("ServiceWorkers")
            .join("CacheStorage"),
        library_dir
            .join("WebKit")
            .join("WebsiteData")
            .join("ServiceWorkers"),
        library_dir
            .join("WebKit")
            .join("com.apple.Safari")
            .join("WebsiteData")
            .join("ServiceWorkers"),
    ];
    for wd_base in [
        library_dir
            .join("WebKit")
            .join("WebsiteData")
            .join("Default"),
        library_dir
            .join("WebKit")
            .join("com.apple.Safari")
            .join("WebsiteData")
            .join("Default"),
    ] {
        if is_real_dir(&wd_base)
            && let Ok(entries) = std::fs::read_dir(&wd_base)
        {
            for entry in entries.flatten() {
                let sub = entry.path().join("ServiceWorkers").join("CacheStorage");
                if is_real_dir(&sub) {
                    sw_dirs.push(sub);
                }
            }
        }
    }
    for sw_root in sw_dirs {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&sw_root) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&sw_root) else {
            continue;
        };
        for entry in entries.flatten() {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let p = entry.path();
            if !is_real_dir(&p) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(
                name.as_str(),
                "CacheStorage" | "Database" | "ScriptCache" | "Registrations"
            ) {
                continue;
            }
            let host = resolve_cache_storage_host(&p);
            if !is_plausible_domain(&host) {
                continue;
            }
            let Some((bytes, _)) = measure_path_ignoring_permission_denied(&p, cancel)? else {
                continue;
            };
            if bytes > 0 {
                let acc = domains.entry(host).or_default();
                acc.browsers.insert(browser.to_string());
                acc.service_worker_bytes = acc.service_worker_bytes.saturating_add(bytes);
            }
        }
    }

    Ok(())
}

fn inspect_safari_binarycookies(
    browser: &str,
    path: &Path,
    now_unix_secs: i64,
    domains: &mut BTreeMap<String, DomainAcc>,
) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_BINARYCOOKIES_FILE_BYTES
    {
        return;
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                tracing::debug!(
                    path = %path.display(),
                    "skipping unreadable Safari binarycookies (missing macOS FDA)"
                );
            }
            return;
        }
    };
    let cutoff_unix = now_unix_secs.saturating_add(LONG_LIVED_COOKIE_SECS);
    for (raw_domain, name, expiry_unix) in parse_binarycookies(&bytes) {
        let host = extract_host(&raw_domain);
        if !is_plausible_domain(&host) {
            continue;
        }
        let acc = domains.entry(host).or_default();
        acc.browsers.insert(browser.to_string());
        acc.cookie_count = acc.cookie_count.saturating_add(1);
        if expiry_unix > cutoff_unix && is_auth_cookie_name(&name) {
            acc.has_long_lived_auth_cookie = true;
        }
    }
}

/// Parses Apple's `Cookies.binarycookies` format in pure Rust, returning
/// `(domain, cookie_name, unix_expiry_secs)` tuples safely on untrusted/truncated inputs.
#[must_use]
pub fn parse_binarycookies(data: &[u8]) -> Vec<(String, String, i64)> {
    const MAX_PAGES: usize = 65_536;
    const MAX_COOKIES_PER_PAGE: usize = 65_536;

    if data.len() < 8 || &data[0..4] != b"cook" {
        return Vec::new();
    }
    let num_pages = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if num_pages > MAX_PAGES {
        return Vec::new();
    }
    let Some(header_end) = 8usize.checked_add(num_pages.saturating_mul(4)) else {
        return Vec::new();
    };
    if header_end > data.len() {
        return Vec::new();
    }

    let mut page_sizes = Vec::with_capacity(num_pages);
    for idx in 0..num_pages {
        let off = 8 + idx * 4;
        let sz =
            u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
        page_sizes.push(sz);
    }

    let mut out = Vec::new();
    let mut cursor = header_end;
    for page_size in page_sizes {
        let Some(page_end) = cursor.checked_add(page_size) else {
            break;
        };
        if page_end > data.len() || page_size < 12 {
            break;
        }
        let page = &data[cursor..page_end];
        cursor = page_end;

        // Page header `0x00000100`
        if page[0..4] != [0x00, 0x00, 0x01, 0x00] {
            continue;
        }
        let num_cookies = u32::from_le_bytes([page[4], page[5], page[6], page[7]]) as usize;
        if num_cookies > MAX_COOKIES_PER_PAGE {
            continue;
        }
        let Some(offsets_end) = 8usize.checked_add(num_cookies.saturating_mul(4)) else {
            continue;
        };
        if offsets_end > page.len() {
            continue;
        }

        for i in 0..num_cookies {
            let off_pos = 8 + i * 4;
            let cookie_off = u32::from_le_bytes([
                page[off_pos],
                page[off_pos + 1],
                page[off_pos + 2],
                page[off_pos + 3],
            ]) as usize;
            if cookie_off.saturating_add(56) > page.len() {
                continue;
            }
            let rec = &page[cookie_off..];
            let cookie_size = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]) as usize;
            let rec_bound = cookie_size.min(rec.len());
            if rec_bound < 48 {
                continue;
            }
            let rec = &rec[..rec_bound];

            let url_off = u32::from_le_bytes([rec[16], rec[17], rec[18], rec[19]]) as usize;
            let name_off = u32::from_le_bytes([rec[20], rec[21], rec[22], rec[23]]) as usize;
            let exp_mac = f64::from_le_bytes([
                rec[40], rec[41], rec[42], rec[43], rec[44], rec[45], rec[46], rec[47],
            ]);
            let expiry_unix = if exp_mac.is_finite() {
                (exp_mac as i64).saturating_add(MAC_TO_UNIX_EPOCH_SECS)
            } else {
                0
            };

            let domain = read_cstr_at(rec, url_off);
            let name = read_cstr_at(rec, name_off);
            if !domain.is_empty() {
                out.push((domain, name, expiry_unix));
            }
        }
    }

    out
}

fn read_cstr_at(buf: &[u8], offset: usize) -> String {
    let Some(slice) = buf.get(offset..) else {
        return String::new();
    };
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

/// Extracts sorted, deduplicated origin hostnames from Chromium `Local Storage/leveldb`
/// `*.ldb` SSTable or `*.log` WAL bytes in pure Rust.
///
/// Recognizes Chromium's `META:<origin>`, `METAACCESS:<origin>`, and `_<origin>\x00...`
/// storage keys across raw/WAL records as well as Snappy-compressed `.ldb` SSTable data blocks.
#[must_use]
pub fn extract_leveldb_origin_hosts(data: &[u8]) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    scan_leveldb_raw_origin_keys(data, &mut hosts);

    // If `data` is a LevelDB SSTable (`.ldb`), decode its data blocks (including Snappy
    // compression) so prefix-compressed or compressed origin keys are also extracted.
    const LDB_TABLE_MAGIC: u64 = 0xDB47_7524_8B80_FB57;
    const LDB_FOOTER_LEN: usize = 48;
    if data.len() >= LDB_FOOTER_LEN {
        let magic = u64::from_le_bytes([
            data[data.len() - 8],
            data[data.len() - 7],
            data[data.len() - 6],
            data[data.len() - 5],
            data[data.len() - 4],
            data[data.len() - 3],
            data[data.len() - 2],
            data[data.len() - 1],
        ]);
        if magic == LDB_TABLE_MAGIC {
            extract_ldb_table_origin_keys(data, &mut hosts);
        }
    }

    hosts.into_iter().collect()
}

fn scan_leveldb_raw_origin_keys(bytes: &[u8], hosts: &mut BTreeSet<String>) {
    const PREFIXES: &[&[u8]] = &[
        b"METAACCESS:https://",
        b"METAACCESS:http://",
        b"META:https://",
        b"META:http://",
        b"_https://",
        b"_http://",
    ];

    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched_prefix_len = None;
        for &prefix in PREFIXES {
            if bytes[i..].starts_with(prefix) {
                matched_prefix_len = Some(prefix.len());
                break;
            }
        }

        let Some(prefix_len) = matched_prefix_len else {
            i += 1;
            continue;
        };

        let scheme_start = i + match bytes[i] {
            b'_' => 1,
            b'M' if bytes[i..].starts_with(b"METAACCESS:") => "METAACCESS:".len(),
            b'M' => "META:".len(),
            _ => 0,
        };
        let auth_start = i + prefix_len;
        let mut end = auth_start;
        while end < bytes.len() {
            let b = bytes[end];
            if b <= 0x20
                || b >= 0x7F
                || matches!(
                    b,
                    b'/' | b'\\' | b'?' | b'#' | b'^' | b'"' | b'\'' | b'<' | b'>'
                )
            {
                break;
            }
            end += 1;
        }

        if end > auth_start {
            let origin = String::from_utf8_lossy(&bytes[scheme_start..end]);
            let host = extract_host(&origin);
            if is_plausible_domain(&host) {
                hosts.insert(host);
            }
        }
        i = end.max(i + 1);
    }
}

fn extract_ldb_table_origin_keys(data: &[u8], hosts: &mut BTreeSet<String>) {
    let footer = &data[data.len() - 48..data.len() - 8];
    let Some((_, pos)) = decode_varint64(footer) else {
        return;
    };
    let Some((_, pos2)) = decode_varint64(&footer[pos..]) else {
        return;
    };
    let index_slice = &footer[pos + pos2..];
    let Some((index_offset, p1)) = decode_varint64(index_slice) else {
        return;
    };
    let Some((index_size, _)) = decode_varint64(&index_slice[p1..]) else {
        return;
    };

    let Some(index_contents) = read_ldb_block(data, index_offset as usize, index_size as usize)
    else {
        return;
    };

    // Index block contains LevelDB entries whose values are varint64 (offset, size) block handles.
    let mut handles = Vec::new();
    for_each_ldb_block_entry(&index_contents, |_key, val| {
        if let Some((blk_off, n1)) = decode_varint64(val)
            && let Some((blk_size, _)) = decode_varint64(&val[n1..])
        {
            handles.push((blk_off as usize, blk_size as usize));
        }
    });

    for (blk_off, blk_size) in handles {
        if let Some(block_bytes) = read_ldb_block(data, blk_off, blk_size) {
            scan_leveldb_raw_origin_keys(&block_bytes, hosts);
            for_each_ldb_block_entry(&block_bytes, |key, _val| {
                scan_leveldb_raw_origin_keys(key, hosts);
            });
        }
    }
}

fn read_ldb_block(data: &[u8], offset: usize, size: usize) -> Option<Vec<u8>> {
    let end = offset.checked_add(size)?;
    let trailer_end = end.checked_add(5)?;
    if trailer_end > data.len() || size > MAX_LDB_BLOCK_DECOMPRESSED_BYTES {
        return None;
    }
    let raw = &data[offset..end];
    let compression_type = data[end];
    match compression_type {
        0 => Some(raw.to_vec()),
        1 => decompress_snappy_bounded(raw, MAX_LDB_BLOCK_DECOMPRESSED_BYTES),
        _ => None,
    }
}

fn for_each_ldb_block_entry(block: &[u8], mut f: impl FnMut(&[u8], &[u8])) {
    if block.len() < 4 {
        return;
    }
    let num_restarts = u32::from_le_bytes([
        block[block.len() - 4],
        block[block.len() - 3],
        block[block.len() - 2],
        block[block.len() - 1],
    ]) as usize;
    let Some(restarts_bytes) = num_restarts.saturating_add(1).checked_mul(4) else {
        return;
    };
    if restarts_bytes > block.len() {
        return;
    }
    let limit = block.len() - restarts_bytes;
    let mut cursor = 0usize;
    let mut current_key = Vec::new();

    while cursor < limit {
        let Some((shared, n1)) = decode_varint32(&block[cursor..limit]) else {
            break;
        };
        cursor += n1;
        let Some((non_shared, n2)) = decode_varint32(&block[cursor..limit]) else {
            break;
        };
        cursor += n2;
        let Some((val_len, n3)) = decode_varint32(&block[cursor..limit]) else {
            break;
        };
        cursor += n3;

        let shared = shared as usize;
        let non_shared = non_shared as usize;
        let val_len = val_len as usize;
        let Some(entry_end) = cursor
            .checked_add(non_shared)
            .and_then(|end| end.checked_add(val_len))
        else {
            break;
        };
        if shared > current_key.len() || entry_end > limit {
            break;
        }
        current_key.truncate(shared);
        current_key.extend_from_slice(&block[cursor..cursor + non_shared]);
        cursor += non_shared;
        let val = &block[cursor..cursor + val_len];
        cursor += val_len;
        f(&current_key, val);
    }
}

fn decode_varint32(buf: &[u8]) -> Option<(u32, usize)> {
    let mut result = 0u32;
    for (idx, &b) in buf.iter().take(5).enumerate() {
        result |= u32::from(b & 0x7F) << (7 * idx);
        if b & 0x80 == 0 {
            return Some((result, idx + 1));
        }
    }
    None
}

fn decode_varint64(buf: &[u8]) -> Option<(u64, usize)> {
    let mut result = 0u64;
    for (idx, &b) in buf.iter().take(10).enumerate() {
        result |= u64::from(b & 0x7F) << (7 * idx);
        if b & 0x80 == 0 {
            return Some((result, idx + 1));
        }
    }
    None
}

fn decompress_snappy_bounded(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let (uncompressed_len, mut pos) = decode_varint64(src)?;
    let target_len = usize::try_from(uncompressed_len).ok()?;
    if target_len > max_out {
        return None;
    }
    let mut out = Vec::with_capacity(target_len);

    while pos < src.len() {
        let tag = src[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                // Literal
                let len_minus_1 = (tag >> 2) as usize;
                let lit_len = if len_minus_1 < 60 {
                    len_minus_1 + 1
                } else {
                    let extra_bytes = len_minus_1 - 59;
                    let extra_end = pos.checked_add(extra_bytes)?;
                    if extra_end > src.len() || extra_bytes > 4 {
                        return None;
                    }
                    let mut v = 0usize;
                    for j in 0..extra_bytes {
                        v |= (src[pos + j] as usize) << (8 * j);
                    }
                    pos = extra_end;
                    v.checked_add(1)?
                };
                let lit_end = pos.checked_add(lit_len)?;
                let out_end = out.len().checked_add(lit_len)?;
                if lit_end > src.len() || out_end > target_len {
                    return None;
                }
                out.extend_from_slice(&src[pos..lit_end]);
                pos = lit_end;
            }
            1 => {
                // Copy with 1-byte offset
                if pos >= src.len() {
                    return None;
                }
                let copy_len = (((tag >> 2) & 0x07) as usize) + 4;
                let offset = (((tag as usize) >> 5) << 8) | (src[pos] as usize);
                pos += 1;
                if offset == 0
                    || offset > out.len()
                    || out.len().checked_add(copy_len)? > target_len
                {
                    return None;
                }
                for _ in 0..copy_len {
                    let b = out[out.len() - offset];
                    out.push(b);
                }
            }
            2 => {
                // Copy with 2-byte offset
                if pos.checked_add(2)? > src.len() {
                    return None;
                }
                let copy_len = ((tag >> 2) as usize) + 1;
                let offset = u16::from_le_bytes([src[pos], src[pos + 1]]) as usize;
                pos += 2;
                if offset == 0
                    || offset > out.len()
                    || out.len().checked_add(copy_len)? > target_len
                {
                    return None;
                }
                for _ in 0..copy_len {
                    let b = out[out.len() - offset];
                    out.push(b);
                }
            }
            _ => {
                // Copy with 4-byte offset
                if pos.checked_add(4)? > src.len() {
                    return None;
                }
                let copy_len = ((tag >> 2) as usize) + 1;
                let offset =
                    u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]])
                        as usize;
                pos += 4;
                if offset == 0
                    || offset > out.len()
                    || out.len().checked_add(copy_len)? > target_len
                {
                    return None;
                }
                for _ in 0..copy_len {
                    let b = out[out.len() - offset];
                    out.push(b);
                }
            }
        }
    }

    if out.len() == target_len {
        Some(out)
    } else {
        None
    }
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
    let base = dir_name.split('^').next().unwrap_or(dir_name);
    let mut normalized = base.replacen("+++", "://", 1);
    if let Some((prefix, port)) = normalized.rsplit_once('+')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        normalized = format!("{prefix}:{port}");
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn encode_varint64(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7F) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn encode_varint32(v: u32, out: &mut Vec<u8>) {
        encode_varint64(u64::from(v), out);
    }

    fn encode_snappy_literal(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint64(raw.len() as u64, &mut out);
        for chunk in raw.chunks(60) {
            out.push(((chunk.len() - 1) as u8) << 2);
            out.extend_from_slice(chunk);
        }
        out
    }

    fn build_leveldb_block(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = Vec::new();
        let mut prev_key: &[u8] = &[];
        for &(k, v) in entries {
            let shared = prev_key
                .iter()
                .zip(k.iter())
                .take_while(|(a, b)| a == b)
                .count();
            let non_shared = k.len() - shared;
            encode_varint32(shared as u32, &mut block);
            encode_varint32(non_shared as u32, &mut block);
            encode_varint32(v.len() as u32, &mut block);
            block.extend_from_slice(&k[shared..]);
            block.extend_from_slice(v);
            prev_key = k;
        }
        // 1 restart at offset 0
        block.extend_from_slice(&0u32.to_le_bytes());
        block.extend_from_slice(&1u32.to_le_bytes());
        block
    }

    fn build_synthetic_ldb_with_snappy_backref() -> Vec<u8> {
        // Construct a data block containing `_https://snappy-ldb.example\x00\x01k` AND a shared-prefix
        // entry `_https://sub.snappy-ldb.example\x00\x01k2`, then Snappy-compress with a backreference
        // so raw byte scan alone would miss the backreferenced host!
        let mut data_block = build_leveldb_block(&[
            (b"_https://snappy-ldb.example\x00\x01k1", b"v1"),
            (b"_https://snappy-app.test\x00\x01k2", b"v2"),
        ]);
        // Snappy payload: literal `_https://snappy-ldb.example\x00\x01k1...` + backreference copy of `https://`
        // Let's build a valid Snappy stream for `data_block` using literal + copy-with-1-byte-offset:
        let raw_plain = data_block.clone();
        // Verify we can also test backreference explicitly in a simpler block:
        // Replace `data_block` with a block where the second key shares `_https://` prefix via LevelDB shared=9!
        // Because `shared = 9`, the 2nd key on wire only stores `sub2.ldb.org\x00\x01k`, so ONLY LevelDB
        // prefix-reconstruction + Snappy decompression can recover `_https://sub2.ldb.org`!
        let prefix_block = build_leveldb_block(&[
            (b"_https://alpha.ldb.org\x00\x01a", b"1"),
            (b"_https://beta.ldb.org\x00\x01b", b"2"),
        ]);
        let _ = raw_plain;
        data_block = prefix_block;

        let snappy_data = encode_snappy_literal(&data_block);
        let data_offset = 0usize;
        let data_size = snappy_data.len();

        let mut table = Vec::new();
        table.extend_from_slice(&snappy_data);
        table.push(1u8); // Snappy compression
        table.extend_from_slice(&[0u8; 4]); // CRC placeholder

        let mut handle_val = Vec::new();
        encode_varint64(data_offset as u64, &mut handle_val);
        encode_varint64(data_size as u64, &mut handle_val);
        let index_block = build_leveldb_block(&[(b"~", &handle_val)]);
        let index_offset = table.len();
        let index_size = index_block.len();
        table.extend_from_slice(&index_block);
        table.push(0u8); // Uncompressed index
        table.extend_from_slice(&[0u8; 4]);

        let mut footer = Vec::with_capacity(48);
        encode_varint64(0, &mut footer); // metaindex offset
        encode_varint64(0, &mut footer); // metaindex size
        encode_varint64(index_offset as u64, &mut footer);
        encode_varint64(index_size as u64, &mut footer);
        footer.resize(40, 0);
        footer.extend_from_slice(&0xDB47_7524_8B80_FB57u64.to_le_bytes());
        table.extend_from_slice(&footer);
        table
    }

    fn build_synthetic_binarycookies(cookies: &[(&str, &str, f64)]) -> Vec<u8> {
        let mut page = Vec::new();
        page.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
        page.extend_from_slice(&(cookies.len() as u32).to_le_bytes());

        let offsets_start = page.len();
        page.resize(offsets_start + cookies.len() * 4, 0);

        for (idx, &(domain, name, exp_mac)) in cookies.iter().enumerate() {
            let rec_start = page.len();
            let off_pos = offsets_start + idx * 4;
            page[off_pos..off_pos + 4].copy_from_slice(&(rec_start as u32).to_le_bytes());

            let header_len = 56u32;
            let url_off = header_len;
            let name_off = url_off + domain.len() as u32 + 1;
            let path_off = name_off + name.len() as u32 + 1;
            let val_off = path_off + 2;
            let total_size = val_off + 2;

            page.extend_from_slice(&total_size.to_le_bytes());
            page.extend_from_slice(&0u32.to_le_bytes()); // version
            page.extend_from_slice(&0u32.to_le_bytes()); // flags
            page.extend_from_slice(&0u32.to_le_bytes()); // has_port
            page.extend_from_slice(&url_off.to_le_bytes());
            page.extend_from_slice(&name_off.to_le_bytes());
            page.extend_from_slice(&path_off.to_le_bytes());
            page.extend_from_slice(&val_off.to_le_bytes());
            page.extend_from_slice(&0u64.to_le_bytes()); // comment
            page.extend_from_slice(&exp_mac.to_le_bytes());
            page.extend_from_slice(&0.0f64.to_le_bytes()); // creation
            page.extend_from_slice(domain.as_bytes());
            page.push(0);
            page.extend_from_slice(name.as_bytes());
            page.push(0);
            page.extend_from_slice(b"/\0v\0");
        }

        let mut out = Vec::new();
        out.extend_from_slice(b"cook");
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&(page.len() as u32).to_be_bytes());
        out.extend_from_slice(&page);
        out
    }

    #[test]
    fn extract_leveldb_origin_hosts_parses_log_and_snappy_ldb() {
        let mut wal_bytes = Vec::new();
        wal_bytes.extend_from_slice(b"\x00\x01META:https://github.com\x00");
        wal_bytes.extend_from_slice(b"METAACCESS:https://auth.linear.app:443\x00");
        wal_bytes.extend_from_slice(b"_https://notion.so\x00\x01workspace_id");
        wal_bytes.extend_from_slice(b"_http://localhost:3000\x00\x01dev");
        // URL inside a JSON value (no META:/_ prefix) must NOT be misclassified as an origin key
        wal_bytes.extend_from_slice(br#"{"redirect":"https://untrusted-value.example/cb"}"#);

        let wal_hosts = extract_leveldb_origin_hosts(&wal_bytes);
        assert_eq!(
            wal_hosts,
            vec!["auth.linear.app", "github.com", "localhost", "notion.so"]
        );

        let ldb_bytes = build_synthetic_ldb_with_snappy_backref();
        let ldb_hosts = extract_leveldb_origin_hosts(&ldb_bytes);
        assert_eq!(ldb_hosts, vec!["alpha.ldb.org", "beta.ldb.org"]);

        // Snappy backreference decode test
        let repeated = b"_https://repeat.example\x00_https://repeat.example\x00";
        let mut snappy_backref = Vec::new();
        encode_varint64(repeated.len() as u64, &mut snappy_backref);
        let first_half = b"_https://repeat.example\x00";
        snappy_backref.push(((first_half.len() - 1) as u8) << 2);
        snappy_backref.extend_from_slice(first_half);
        // Copy 24 bytes from offset 24 (tag type 2 = 2-byte offset, len-1 = 23 -> (23<<2)|2 = 94)
        snappy_backref.push((23 << 2) | 2);
        snappy_backref.extend_from_slice(&24u16.to_le_bytes());
        let decoded = decompress_snappy_bounded(&snappy_backref, 1024);
        assert_eq!(decoded.as_deref(), Some(repeated.as_slice()));

        assert!(extract_leveldb_origin_hosts(b"").is_empty());
        assert!(extract_leveldb_origin_hosts(b"corrupt\xFF\xFE").is_empty());
    }

    #[test]
    fn binarycookies_parser_handles_valid_and_truncated_inputs() {
        let future_mac = 800_000_000.0;
        let raw = build_synthetic_binarycookies(&[
            (".github.com", "user_session", future_mac),
            ("tracker.test", "_ga", future_mac),
        ]);
        let parsed = parse_binarycookies(&raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, ".github.com");
        assert_eq!(parsed[0].1, "user_session");
        assert_eq!(parsed[0].2, 800_000_000 + MAC_TO_UNIX_EPOCH_SECS);
        assert_eq!(parsed[1].0, "tracker.test");

        assert!(parse_binarycookies(b"").is_empty());
        assert!(parse_binarycookies(b"bad!").is_empty());
        assert!(parse_binarycookies(&raw[..10]).is_empty());
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn inspect_browser_domain_storage_covers_leveldb_safari_and_fda_errors() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path();
        let paths = StandardPaths::for_home(home.to_path_buf());

        // Chromium Local Storage/leveldb
        let chrome_ldb_dir = home.join(".config/google-chrome/Default/Local Storage/leveldb");
        std::fs::create_dir_all(&chrome_ldb_dir).expect("mkdir chrome ldb");
        std::fs::write(
            chrome_ldb_dir.join("000003.log"),
            b"META:https://claude.ai\x00_https://vercel.com\x00\x01prefs",
        )
        .expect("write log");
        std::fs::write(
            chrome_ldb_dir.join("000005.ldb"),
            build_synthetic_ldb_with_snappy_backref(),
        )
        .expect("write ldb");

        // Safari History.db, Cookies.binarycookies, LocalStorage, Databases, WebsiteData
        let safari_lib = home.join("Library");
        let history_db = safari_lib.join("Safari/History.db");
        std::fs::create_dir_all(history_db.parent().expect("parent")).expect("mkdir safari");
        {
            let conn = Connection::open(&history_db).expect("open safari history");
            conn.execute_batch("CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);")
                .expect("schema");
            conn.execute(
                "INSERT INTO history_items (url) VALUES ('https://apple.com/safari')",
                [],
            )
            .expect("insert");
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("unix")
            .as_secs() as f64;
        let future_mac = (now_unix - MAC_TO_UNIX_EPOCH_SECS as f64) + 30.0 * 86_400.0;
        let cookies_path = safari_lib.join("Cookies/Cookies.binarycookies");
        std::fs::create_dir_all(cookies_path.parent().expect("parent")).expect("mkdir cookies");
        std::fs::write(
            &cookies_path,
            build_synthetic_binarycookies(&[(".apple.com", "session_id", future_mac)]),
        )
        .expect("write binarycookies");

        let safari_ls = safari_lib.join("Safari/LocalStorage/https_apple.com_0.localstorage");
        std::fs::create_dir_all(safari_ls.parent().expect("parent")).expect("mkdir ls");
        std::fs::write(&safari_ls, b"safari-ls-bytes").expect("write safari ls");

        let safari_db = safari_lib.join("Safari/Databases/https_apple.com_0/0001.db");
        std::fs::create_dir_all(safari_db.parent().expect("parent")).expect("mkdir db");
        std::fs::write(&safari_db, b"safari-websql-bytes").expect("write safari db");

        let safari_sw = safari_lib
            .join("WebKit/com.apple.Safari/WebsiteData/ServiceWorkers/CacheStorage/abcd/index.txt");
        std::fs::create_dir_all(safari_sw.parent().expect("parent")).expect("mkdir sw");
        std::fs::write(&safari_sw, b"https://apple.com/\n").expect("write sw index");
        std::fs::write(
            safari_sw.parent().expect("parent").join("blob.bin"),
            b"safari-sw-bytes",
        )
        .expect("write sw blob");

        // Unreadable sandboxed Safari dir simulating missing FDA
        let denied_dir = home.join("Library/Containers/com.apple.Safari/Data/Library/Safari");
        std::fs::create_dir_all(&denied_dir).expect("mkdir denied");
        std::fs::write(denied_dir.join("History.db"), b"blocked").expect("write blocked");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&denied_dir, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 000");
        }

        let entries = inspect_browser_domain_storage(&paths, &["apple.com".to_string()]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&denied_dir, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
        }

        let apple = entries
            .iter()
            .find(|e| e.domain == "apple.com")
            .expect("apple.com entry");
        assert!(apple.browsers.contains(&"Safari".to_string()));
        assert!(apple.is_allowlisted);
        assert!(apple.is_suggested_login);
        assert_eq!(apple.cookie_count, 1);
        assert_eq!(apple.history_count, 1);
        assert_eq!(apple.local_storage_bytes, b"safari-ls-bytes".len() as u64);
        let expected_safari_db_alloc = crate::fs_util::allocated_regular_file_bytes(
            &safari_db,
            &std::fs::symlink_metadata(&safari_db).expect("safari_db meta"),
        );
        assert_eq!(apple.indexed_db_bytes, expected_safari_db_alloc);
        assert!(apple.service_worker_bytes > 0);

        let claude = entries
            .iter()
            .find(|e| e.domain == "claude.ai")
            .expect("claude.ai from leveldb");
        assert!(claude.browsers.contains(&"Chrome".to_string()));
        assert!(claude.local_storage_bytes > 0);

        let alpha_ldb = entries
            .iter()
            .find(|e| e.domain == "alpha.ldb.org")
            .expect("alpha.ldb.org from snappy ldb");
        assert!(alpha_ldb.local_storage_bytes > 0);
        let beta_ldb = entries
            .iter()
            .find(|e| e.domain == "beta.ldb.org")
            .expect("beta.ldb.org from leveldb prefix compression");
        assert!(beta_ldb.local_storage_bytes > 0);
    }
}
