use std::collections::HashSet;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    list_processes_blocking_safe, make_item_id, matching_process_pids, measure_path,
    run_blocking_scan,
};
use crate::privacy::browser_privacy::{extract_host, is_domain_whitelisted};
use crate::rule_engine::check_chromium_singleton_lock;
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Offline-critical web application domains whose Chromium Service Worker `CacheStorage`
/// directories are preserved by default.
pub const PROTECTED_SW_DOMAINS: &[&str] = &[
    "docs.google.com",
    "drive.google.com",
    "mail.google.com",
    "calendar.google.com",
    "notion.so",
    "figma.com",
    "github.com",
    "gitlab.com",
    "linear.app",
    "excalidraw.com",
    "slack.com",
    "discord.com",
    "outlook.office.com",
];

struct SwBrowserSpec<'a> {
    name: &'a str,
    process_names: &'a [&'a str],
    templates: &'a [&'a str],
}

const SW_BROWSER_SPECS: &[SwBrowserSpec<'_>] = &[
    SwBrowserSpec {
        name: "Chrome",
        process_names: &["chrome", "google-chrome", "chrome.exe", "Google Chrome"],
        templates: &[
            "$XDG_CONFIG_HOME/google-chrome/*/Service Worker/CacheStorage",
            "~/Library/Application Support/Google/Chrome/*/Service Worker/CacheStorage",
            "%LOCALAPPDATA%/Google/Chrome/User Data/*/Service Worker/CacheStorage",
        ],
    },
    SwBrowserSpec {
        name: "Chromium",
        process_names: &["chromium", "chromium-browser", "chromium.exe", "Chromium"],
        templates: &[
            "$XDG_CONFIG_HOME/chromium/*/Service Worker/CacheStorage",
            "~/Library/Application Support/Chromium/*/Service Worker/CacheStorage",
            "%LOCALAPPDATA%/Chromium/User Data/*/Service Worker/CacheStorage",
        ],
    },
    SwBrowserSpec {
        name: "Brave",
        process_names: &["brave", "brave-browser", "brave.exe", "Brave Browser"],
        templates: &[
            "$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser/*/Service Worker/CacheStorage",
            "~/Library/Application Support/BraveSoftware/Brave-Browser/*/Service Worker/CacheStorage",
            "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/Service Worker/CacheStorage",
        ],
    },
    SwBrowserSpec {
        name: "Edge",
        process_names: &[
            "msedge",
            "microsoft-edge",
            "microsoft-edge-stable",
            "msedge.exe",
            "Microsoft Edge",
        ],
        templates: &[
            "$XDG_CONFIG_HOME/microsoft-edge/*/Service Worker/CacheStorage",
            "~/Library/Application Support/Microsoft Edge/*/Service Worker/CacheStorage",
            "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Service Worker/CacheStorage",
        ],
    },
    SwBrowserSpec {
        name: "Vivaldi",
        process_names: &["vivaldi", "vivaldi-bin", "vivaldi.exe", "Vivaldi"],
        templates: &[
            "$XDG_CONFIG_HOME/vivaldi/*/Service Worker/CacheStorage",
            "~/Library/Application Support/Vivaldi/*/Service Worker/CacheStorage",
            "%LOCALAPPDATA%/Vivaldi/User Data/*/Service Worker/CacheStorage",
        ],
    },
    SwBrowserSpec {
        name: "Arc",
        process_names: &["Arc", "Arc.exe", "arc"],
        templates: &[
            "~/Library/Application Support/Arc/User Data/*/Service Worker/CacheStorage",
            "%LOCALAPPDATA%/Arc/User Data/*/Service Worker/CacheStorage",
        ],
    },
    SwBrowserSpec {
        name: "Opera",
        process_names: &["opera", "opera.exe", "Opera"],
        templates: &[
            "$XDG_CONFIG_HOME/opera/Service Worker/CacheStorage",
            "$XDG_CONFIG_HOME/opera/*/Service Worker/CacheStorage",
            "~/Library/Application Support/com.operasoftware.Opera/Service Worker/CacheStorage",
            "~/Library/Application Support/com.operasoftware.Opera/*/Service Worker/CacheStorage",
            "%APPDATA%/Opera Software/Opera Stable/Service Worker/CacheStorage",
            "%APPDATA%/Opera Software/Opera Stable/*/Service Worker/CacheStorage",
        ],
    },
    SwBrowserSpec {
        name: "Safari",
        process_names: &[
            "Safari",
            "com.apple.WebKit.WebContent",
            "com.apple.WebKit.Networking",
        ],
        templates: &[
            "~/Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/ServiceWorkers/CacheStorage",
            "~/Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/Default/*/ServiceWorkers/CacheStorage",
            "~/Library/Containers/com.apple.Safari/Data/Library/WebKit/com.apple.Safari/WebsiteData/ServiceWorkers/CacheStorage",
            "~/Library/Containers/com.apple.Safari/Data/Library/WebKit/com.apple.Safari/WebsiteData/Default/*/ServiceWorkers/CacheStorage",
            "~/Library/WebKit/com.apple.Safari/WebsiteData/ServiceWorkers/CacheStorage",
            "~/Library/WebKit/com.apple.Safari/WebsiteData/Default/*/ServiceWorkers/CacheStorage",
        ],
    },
];

/// Per-origin Chromium-family Service Worker `CacheStorage` cleaner.
///
/// Scans individual origin directories under `Service Worker/CacheStorage/*`, preserving
/// offline-critical web applications ([`PROTECTED_SW_DOMAINS`]) and user-excluded domains,
/// while never touching `Service Worker/ScriptCache`, `Service Worker/Database`, or
/// `Extension Settings`.
pub struct ServiceWorkerCacheCleaner;

/// Returns `true` if `origin_hint` resolves to a domain in [`PROTECTED_SW_DOMAINS`]
/// (exact match or subdomain).
pub fn is_protected_sw_origin(origin_hint: &str) -> bool {
    let host = extract_origin_host(origin_hint);
    if host.is_empty() {
        return false;
    }
    PROTECTED_SW_DOMAINS
        .iter()
        .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

pub(crate) fn extract_origin_host(origin_hint: &str) -> String {
    let trimmed = origin_hint.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("://") {
        return extract_host(trimmed);
    }

    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["https_", "http_", "wss_", "ws_", "chrome-extension_"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let cleaned = rest.trim_start_matches('_');
            let authority = cleaned
                .split(['/', '\\', '?', '#', ':'])
                .next()
                .unwrap_or("");
            let host_part = strip_trailing_port_suffix(authority);
            return host_part.trim_start_matches('.').to_string();
        }
    }

    extract_host(trimmed)
}

fn strip_trailing_port_suffix(authority: &str) -> &str {
    if let Some((head, tail)) = authority.rsplit_once('_')
        && !head.is_empty()
        && !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        return head.trim_end_matches('_');
    }
    authority
}

fn collect_json_strings(val: &serde_json::Value, out: &mut Vec<String>) {
    match val {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_json_strings(v, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn collect_origin_hints(origin_dir: &Path) -> Vec<String> {
    let mut hints = Vec::new();
    if let Some(name) = origin_dir.file_name() {
        hints.push(name.to_string_lossy().into_owned());
    }

    const MAX_META_BYTES: u64 = 256 * 1024;
    for meta_name in [
        "index.txt",
        "origin",
        "origin.txt",
        "metadata",
        "metadata.json",
    ] {
        let meta_path = origin_dir.join(meta_name);
        let Ok(meta) = std::fs::symlink_metadata(&meta_path) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_META_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&meta_path) else {
            continue;
        };

        if meta_name == "metadata.json"
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
        {
            collect_json_strings(&val, &mut hints);
            continue;
        }

        let is_plain_origin_file = matches!(meta_name, "origin" | "origin.txt");
        if is_plain_origin_file {
            let text = String::from_utf8_lossy(&bytes);
            for line in text.lines() {
                let line = line.trim();
                if !line.is_empty() {
                    hints.push(line.to_string());
                }
            }
        }

        // Extract ASCII URL tokens (`http://...` or `https://...`) from protobuf or text
        // metadata, splitting on JSON/protobuf printable delimiters so trailing `"}`/`*` never
        // corrupt extracted hostnames.
        for run in bytes.split(|&b| {
            !b.is_ascii_graphic()
                || matches!(
                    b,
                    b'"' | b'\''
                        | b'}'
                        | b'{'
                        | b']'
                        | b'['
                        | b','
                        | b'<'
                        | b'>'
                        | b';'
                        | b'`'
                        | b')'
                        | b'('
                        | b'*'
                )
        }) {
            if run.len() < 8 {
                continue;
            }
            let s = String::from_utf8_lossy(run);
            for scheme in ["https://", "http://"] {
                if let Some(idx) = s.find(scheme) {
                    hints.push(s[idx..].to_string());
                }
            }
        }
    }

    hints
}

fn is_user_protected_origin(
    origin_dir: &Path,
    hints: &[String],
    excludes: &[String],
    normalized_whitelist: &[String],
) -> bool {
    if is_excluded(origin_dir, excludes) {
        return true;
    }

    for hint in hints {
        let host = extract_origin_host(hint);
        if !host.is_empty() && is_domain_whitelisted(&host, normalized_whitelist) {
            return true;
        }
        for raw_ex in excludes {
            let pat = raw_ex.trim();
            if pat.is_empty() {
                continue;
            }
            if !host.is_empty() {
                let pat_host = extract_origin_host(pat);
                if !pat_host.is_empty()
                    && (host == pat_host || host.ends_with(&format!(".{pat_host}")))
                {
                    return true;
                }
            }
        }
    }

    false
}

#[async_trait]
impl CleanerModule for ServiceWorkerCacheCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "browser.service_worker".to_string(),
            name: "Browser Service Worker CacheStorage".to_string(),
            description: "Per-origin Chromium and Safari Service Worker CacheStorage cleaner protecting offline-critical web apps".to_string(),
            category: CleanerCategory::Browser,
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

        let procs = list_processes_blocking_safe(ctx.inspector)?;
        let live_pids: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let normalized_wl: Vec<String> = ctx
            .whitelist_domains
            .iter()
            .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let mut seen_cache_dirs = HashSet::new();
            let mut seen_origins = HashSet::new();
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for spec in SW_BROWSER_SPECS {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }

                let proc_names: Vec<String> =
                    spec.process_names.iter().map(|s| (*s).to_string()).collect();
                let browser_pids = matching_process_pids(&procs, &proc_names);

                for template in spec.templates {
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }
                    let Some(expanded) = paths.expand_template(template) else {
                        continue;
                    };
                    let cache_storage_dirs = match expand_glob_path_with_cancel(&expanded, &cancel_bg) {
                        Ok(dirs) => dirs,
                        Err(CleanerError::Io(e))
                            if e.kind() == std::io::ErrorKind::PermissionDenied =>
                        {
                            tracing::debug!(
                                path = %expanded.display(),
                                "skipping Service Worker CacheStorage path without permission (e.g. missing macOS FDA)"
                            );
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    for cache_storage_dir in cache_storage_dirs {
                        if cancel_bg.is_cancelled() {
                            return Err(CleanerError::Cancelled);
                        }
                        if !seen_cache_dirs.insert(cache_storage_dir.clone()) {
                            continue;
                        }
                        let Ok(cs_meta) = std::fs::symlink_metadata(&cache_storage_dir) else {
                            continue;
                        };
                        if !cs_meta.is_dir()
                            || is_protected_cleaner_target(&cache_storage_dir)
                            || is_excluded(&cache_storage_dir, &excludes)
                        {
                            continue;
                        }

                        let entries = match std::fs::read_dir(&cache_storage_dir) {
                            Ok(e) => e,
                            Err(err) => {
                                if err.kind() == std::io::ErrorKind::PermissionDenied {
                                    tracing::debug!(
                                        path = %cache_storage_dir.display(),
                                        "skipping unreadable Service Worker dir (missing FDA/permissions)"
                                    );
                                }
                                continue;
                            }
                        };
                        let mut origin_paths: Vec<PathBuf> =
                            entries.flatten().map(|e| e.path()).collect();
                        origin_paths.sort();

                        for origin_dir in origin_paths {
                            if cancel_bg.is_cancelled() {
                                return Err(CleanerError::Cancelled);
                            }
                            if !seen_origins.insert(origin_dir.clone()) {
                                continue;
                            }
                            let Ok(origin_meta) = std::fs::symlink_metadata(&origin_dir) else {
                                continue;
                            };
                            if !origin_meta.is_dir() || is_protected_cleaner_target(&origin_dir) {
                                continue;
                            }
                            let origin_label = origin_dir
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| "origin".to_string());
                            if matches!(
                                origin_label.as_str(),
                                "CacheStorage" | "Database" | "ScriptCache" | "Registrations"
                            ) {
                                continue;
                            }

                            let hints = collect_origin_hints(&origin_dir);
                            if hints.iter().any(|h| is_protected_sw_origin(h))
                                || is_user_protected_origin(
                                    &origin_dir,
                                    &hints,
                                    &excludes,
                                    &normalized_wl,
                                )
                            {
                                continue;
                            }

                            let (size_bytes, file_count) = match measure_path(&origin_dir, &cancel_bg)
                            {
                                Ok(measured) => measured,
                                Err(CleanerError::Io(e))
                                    if e.kind() == std::io::ErrorKind::PermissionDenied =>
                                {
                                    continue;
                                }
                                Err(e) => return Err(e),
                            };
                            if size_bytes == 0 && file_count == 0 {
                                continue;
                            }

                            total_files = total_files.saturating_add(file_count);
                            total_bytes = total_bytes.saturating_add(size_bytes);

                            let mut active_pids = browser_pids.clone();
                            let (lock_pids, opaque_lock) =
                                check_chromium_singleton_lock(&origin_dir, &paths, &live_pids);
                            for pid in lock_pids {
                                if !active_pids.contains(&pid) {
                                    active_pids.push(pid);
                                }
                            }
                            active_pids.sort_unstable();

                            let mut notes = format!(
                                "Clears {} Service Worker CacheStorage for '{}'; ScriptCache, Database, and Extension Settings are preserved",
                                spec.name, origin_label
                            );
                            if !active_pids.is_empty() {
                                notes.push_str(&format!(
                                    "; Active process guard: {} running process(es) detected",
                                    active_pids.len()
                                ));
                            } else if opaque_lock {
                                notes.push_str("; Active Chromium SingletonLock guard detected");
                            }

                            items.push(CleanItem {
                                id: make_item_id(
                                    "browser.service_worker",
                                    &origin_dir.to_string_lossy(),
                                ),
                                cleaner_id: "browser.service_worker".to_string(),
                                label: format!("{} Service Worker Cache ({})", spec.name, origin_label),
                                path: origin_dir,
                                allowed_root: Some(cache_storage_dir.clone()),
                                size_bytes,
                                file_count,
                                category: CleanerCategory::Browser,
                                risk: RiskLevel::Moderate,
                                method: CleanMethod::FileDelete,
                                selected_by_default: false,
                                requires_elevation: None,
                                active_pids,
                                activity: None,
                                guard_process_names: proc_names.clone(),
                                guard_app_label: Some(spec.name.to_string()),
                                notes: Some(notes),
                            });
                        }
                    }
                }
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "browser.service_worker", total_files, total_bytes);
        }

        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::{
        MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
    };
    use tempfile::TempDir;

    #[tokio::test]
    #[allow(clippy::expect_used)]
    async fn safari_service_worker_cache_storage_and_fda_graceful_fallback() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path();
        let paths = StandardPaths::for_home(home.to_path_buf());
        let cancel = CancellationToken::new();

        let sw_root = home.join(
            "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/ServiceWorkers/CacheStorage",
        );
        let ad_origin = sw_root.join("https_ads.example_0");
        let protected_origin = sw_root.join("https_github.com_0");
        let denied_dir =
            home.join("Library/WebKit/com.apple.Safari/WebsiteData/ServiceWorkers/CacheStorage");

        std::fs::create_dir_all(&ad_origin).expect("mkdir ad");
        std::fs::write(ad_origin.join("payload.bin"), b"sw-cache-data").expect("write ad");
        std::fs::create_dir_all(&protected_origin).expect("mkdir gh");
        std::fs::write(protected_origin.join("payload.bin"), b"keep-gh").expect("write gh");
        std::fs::create_dir_all(&denied_dir).expect("mkdir denied");
        std::fs::write(denied_dir.join("child"), b"blocked").expect("write denied child");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&denied_dir, std::fs::Permissions::from_mode(0o000))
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

        let items = ServiceWorkerCacheCleaner
            .scan(&ctx, &cancel)
            .await
            .expect("scan must succeed despite EACCES");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&denied_dir, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
        }

        assert!(items.iter().any(|i| i.path == ad_origin));
        assert!(!items.iter().any(|i| i.path == protected_origin));
    }
}
