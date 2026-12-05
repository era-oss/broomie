use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_analyzer::uninstaller::parse_macos_info_plist;
use broomie_analyzer::{
    AppRemnant, AppSource, InstalledApp, RemnantKind, find_app_remnants, list_installed_apps,
};
use broomie_cleaners::CleanItem;
use broomie_monitor::{SentinelCandidate, SentinelTriggerKind, send_sentinel_notification};
use broomie_platform::{PlatformProfile, StandardPaths};
use broomie_storage::{SentinelEventRecord, StorageDb};
use chrono::Utc;

use crate::error::BroomieError;
use crate::safety::{SafetyGuard, clean_item_from_remnant};

/// Handles an observed [`SentinelCandidate`] removal or trash event in strictly read-only mode.
///
/// Discovers leftover application remnants matching `candidate.app_name` (synthesizing a temporary
/// [`InstalledApp`] descriptor so discovery works even after the `.app` or `.desktop` launcher was
/// removed), optionally persists a [`SentinelEventRecord`] to `db`, and optionally sends a
/// non-destructive desktop notification prompting the user to review before cleaning.
///
/// **Safety invariant:** Never deletes, trashes, or modifies any user files.
pub fn handle_sentinel_candidate(
    paths: &StandardPaths,
    db: Option<&StorageDb>,
    candidate: &SentinelCandidate,
    send_notification: bool,
) -> Result<SentinelEventRecord, BroomieError> {
    let profile = PlatformProfile::detect();
    handle_sentinel_candidate_with_profile(&profile, paths, db, candidate, send_notification)
}

/// Platform-parameterized variant of [`handle_sentinel_candidate`] that loads installed sibling
/// applications using `profile` so shared sibling data remains protected during remnant discovery.
pub fn handle_sentinel_candidate_with_profile(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    db: Option<&StorageDb>,
    candidate: &SentinelCandidate,
    send_notification: bool,
) -> Result<SentinelEventRecord, BroomieError> {
    let synthetic_app = synthesize_installed_app(candidate);
    let trigger_canon = std::fs::canonicalize(&candidate.trigger_path)
        .unwrap_or_else(|_| candidate.trigger_path.clone());

    let mut installed = vec![synthetic_app];
    if let Ok(existing_apps) = list_installed_apps(profile, paths) {
        for app in existing_apps {
            let matches_trigger = app.install_path.as_ref().is_some_and(|p| {
                *p == candidate.trigger_path
                    || std::fs::canonicalize(p).is_ok_and(|cp| cp == trigger_canon)
            });
            if !matches_trigger {
                installed.push(app);
            }
        }
    }

    let mut discovered: Vec<AppRemnant> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for remnant in find_app_remnants(paths, &installed, Some(candidate.app_name.as_str()))? {
        if seen_paths.insert(remnant.path.clone()) {
            discovered.push(remnant);
        }
    }

    if !installed[0]
        .identifier
        .eq_ignore_ascii_case(&candidate.app_name)
    {
        for remnant in find_app_remnants(paths, &installed, Some(installed[0].identifier.as_str()))?
        {
            if seen_paths.insert(remnant.path.clone()) {
                discovered.push(remnant);
            }
        }
    }

    discovered.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let remnant_count = discovered.len() as u64;
    let remnant_bytes: u64 = discovered
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));

    let event_kind = trigger_kind_tag(candidate.trigger_kind).to_string();
    let remnant_entries: Vec<serde_json::Value> = discovered
        .iter()
        .map(|r| {
            serde_json::json!({
                "path": r.path.to_string_lossy(),
                "size_bytes": r.size_bytes,
                "kind": format!("{:?}", r.kind),
            })
        })
        .collect();
    let detail_json = serde_json::json!({
        "trigger_kind": event_kind,
        "remnants": remnant_entries,
    })
    .to_string();

    let mut record = SentinelEventRecord {
        id: None,
        captured_at: Utc::now(),
        app_name: candidate.app_name.clone(),
        trigger_path: candidate.trigger_path.to_string_lossy().into_owned(),
        event_kind,
        remnant_count,
        remnant_bytes,
        detail_json,
        acknowledged: false,
    };

    if let Some(storage) = db {
        let id = storage.record_sentinel_event(&record)?;
        record.id = Some(id);
    }

    if send_notification {
        let size_text = format_human_bytes(remnant_bytes);
        let noun = if remnant_count == 1 {
            "remnant"
        } else {
            "remnants"
        };
        let body = format!(
            "Detected removed app '{}' ({} {}, {}). Run 'broomie uninstall \"{}\" --remnants-only' to review.",
            candidate.app_name, remnant_count, noun, size_text, candidate.app_name
        );
        let _ = send_sentinel_notification("Broomie Sentinel", &body);
    }

    Ok(record)
}

pub(crate) fn sentinel_record_to_clean_items(
    event: &SentinelEventRecord,
    guard: Option<&SafetyGuard>,
) -> Vec<CleanItem> {
    let Ok(detail) = serde_json::from_str::<serde_json::Value>(&event.detail_json) else {
        return Vec::new();
    };
    let Some(entries) = detail.get("remnants").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };

    let mut items = Vec::with_capacity(entries.len());
    let mut seen = HashSet::new();
    for entry in entries {
        let Some(raw_path) = entry.get("path").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let path = PathBuf::from(raw_path);
        if raw_path.trim().is_empty() || !seen.insert(path.clone()) {
            continue;
        }
        if let Some(safety) = guard {
            if safety.is_protected_path(&path) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if safety.validate_path(&path, path.parent()).is_err() {
                continue;
            }
        }
        let size_bytes = entry
            .get("size_bytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let kind = match entry
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("Data")
        {
            "Config" => RemnantKind::Config,
            "Cache" => RemnantKind::Cache,
            "Log" => RemnantKind::Log,
            "LaunchAgent" => RemnantKind::LaunchAgent,
            _ => RemnantKind::Data,
        };
        let remnant = AppRemnant {
            app_name: event.app_name.clone(),
            path,
            size_bytes,
            kind,
        };
        items.push(clean_item_from_remnant(&remnant));
    }
    items
}

fn synthesize_installed_app(candidate: &SentinelCandidate) -> InstalledApp {
    let is_app_bundle = candidate
        .trigger_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"));

    let plist_bundle_id = if is_app_bundle {
        let plist_path = candidate.trigger_path.join("Contents/Info.plist");
        std::fs::read_to_string(&plist_path)
            .ok()
            .and_then(|content| parse_cf_bundle_identifier(&content, &candidate.trigger_path))
    } else {
        None
    };

    let identifier = plist_bundle_id.unwrap_or_else(|| {
        candidate
            .trigger_path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&candidate.app_name)
            .to_string()
    });

    let source = if is_app_bundle {
        AppSource::MacAppBundle
    } else {
        AppSource::Other
    };

    InstalledApp {
        name: candidate.app_name.clone(),
        identifier,
        version: None,
        install_path: Some(candidate.trigger_path.clone()),
        estimated_size_bytes: None,
        installed_at: None,
        source,
        icon_path: None,
    }
}

fn parse_cf_bundle_identifier(plist_content: &str, bundle_path: &Path) -> Option<String> {
    if let Some(parsed) = parse_macos_info_plist(plist_content, bundle_path) {
        let stem = bundle_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if parsed.identifier != parsed.name && parsed.identifier != stem {
            return Some(parsed.identifier);
        }
        if plist_content.contains("<key>CFBundleIdentifier</key>") {
            return Some(parsed.identifier);
        }
    }
    let key_tag = "<key>CFBundleIdentifier</key>";
    let idx = plist_content.find(key_tag)?;
    let rest = plist_content[idx + key_tag.len()..].trim_start();
    let after_open = rest.strip_prefix("<string>")?;
    let end = after_open.find("</string>")?;
    let val = after_open[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn trigger_kind_tag(kind: SentinelTriggerKind) -> &'static str {
    match kind {
        SentinelTriggerKind::AppRemoved => "app_removed",
        SentinelTriggerKind::AppTrashed => "app_trashed",
        SentinelTriggerKind::DesktopEntryRemoved => "desktop_entry_removed",
    }
}

fn format_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use broomie_platform::{OsKind, PrivilegeLevel};
    use tempfile::TempDir;

    use super::*;

    fn macos_test_profile() -> PlatformProfile {
        PlatformProfile {
            os: OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "aarch64".to_string(),
            hostname: "mac-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: Some("Aqua".to_string()),
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    fn write_file(path: &Path, data: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir parent");
        }
        std::fs::write(path, data).expect("write test file");
    }

    #[test]
    fn sentinel_extracts_cfbundle_identifier_from_trashed_app_plist() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_test_profile();

        let trashed_slack = home.join(".Trash/Slack.app");
        write_file(
            &trashed_slack.join("Contents/Info.plist"),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleDisplayName</key>
    <string>Slack</string>
    <key>CFBundleIdentifier</key>
    <string>com.tinyspeck.slackmacgap</string>
</dict>
</plist>"#,
        );

        let rev_dns_cache = home.join(".cache/com.tinyspeck.slackmacgap/Cache.db");
        let app_support = home.join("Library/Application Support/com.tinyspeck.slackmacgap/state");
        write_file(&rev_dns_cache, &[1u8; 64]);
        write_file(&app_support, &[2u8; 64]);

        let candidate = SentinelCandidate {
            app_name: "Slack".to_string(),
            trigger_path: trashed_slack,
            trigger_kind: SentinelTriggerKind::AppTrashed,
        };
        let synth = synthesize_installed_app(&candidate);
        assert_eq!(synth.identifier, "com.tinyspeck.slackmacgap");
        assert_eq!(synth.source, AppSource::MacAppBundle);

        let record =
            handle_sentinel_candidate_with_profile(&profile, &paths, None, &candidate, false)
                .expect("sentinel handle succeeds");
        assert!(
            record.detail_json.contains("com.tinyspeck.slackmacgap"),
            "expected reverse-DNS remnants to be matched via CFBundleIdentifier, got {}",
            record.detail_json
        );
        assert!(record.remnant_count >= 1);
    }

    #[test]
    fn sentinel_protects_installed_sibling_apps_from_shared_remnants() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let paths = StandardPaths::for_home(home.clone());
        let profile = macos_test_profile();

        // Installed sibling: ~/Applications/Firefox.app
        let installed_firefox = home.join("Applications/Firefox.app");
        write_file(
            &installed_firefox.join("Contents/Info.plist"),
            br#"<plist><dict>
                <key>CFBundleName</key><string>Firefox</string>
                <key>CFBundleIdentifier</key><string>org.mozilla.firefox</string>
            </dict></plist>"#,
        );

        // Trashed app: ~/.Trash/Firefox Nightly.app
        let trashed_nightly = home.join(".Trash/Firefox Nightly.app");
        write_file(
            &trashed_nightly.join("Contents/Info.plist"),
            br#"<plist><dict>
                <key>CFBundleName</key><string>Firefox Nightly</string>
                <key>CFBundleIdentifier</key><string>org.mozilla.nightly</string>
            </dict></plist>"#,
        );

        // Shared sibling data (protected because Firefox.app is still installed)
        let shared_firefox_dir = home.join(".cache/Firefox/profile.default");
        let shared_bundle_dir = home.join(".cache/org.mozilla.firefox/data.bin");
        // Channel-specific Nightly data (should be flagged)
        let nightly_only_dir = home.join(".cache/Firefox Nightly/nightly.bin");
        let nightly_bundle_dir = home.join(".cache/org.mozilla.nightly/cache.bin");
        write_file(&shared_firefox_dir, &[1u8; 32]);
        write_file(&shared_bundle_dir, &[2u8; 32]);
        write_file(&nightly_only_dir, &[3u8; 32]);
        write_file(&nightly_bundle_dir, &[4u8; 32]);

        let candidate = SentinelCandidate {
            app_name: "Firefox Nightly".to_string(),
            trigger_path: trashed_nightly,
            trigger_kind: SentinelTriggerKind::AppTrashed,
        };

        let record =
            handle_sentinel_candidate_with_profile(&profile, &paths, None, &candidate, false)
                .expect("sentinel handle succeeds");

        assert!(
            !record.detail_json.contains("org.mozilla.firefox"),
            "sibling bundle data must be protected: {}",
            record.detail_json
        );
        assert!(
            !record.detail_json.contains("/Firefox/"),
            "shared sibling Firefox dir must be protected: {}",
            record.detail_json
        );
        assert!(
            record.detail_json.contains("Firefox Nightly")
                || record.detail_json.contains("org.mozilla.nightly"),
            "expected Nightly-specific remnants to be detected: {}",
            record.detail_json
        );
    }
}
