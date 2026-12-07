//! Deep Android SDK, NDK, AVD & Gradle Distribution Inspector (`F08`).
//!
//! Inspects side-by-side Android NDK installations, Android Virtual Devices (`~/.android/avd`),
//! Gradle wrapper distributions (`~/.gradle/wrapper/dists`), Gradle caches, and Android build
//! caches without mutating filesystem state.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::{ProcessInfo, StandardPaths};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::resolve_env_override_paths;
use crate::dev::sdk_retention::{
    SdkFamily, SdkVersionedEntry, apply_keep_latest_n_retention, compare_sdk_versions,
    evaluate_sdk_process_protection,
};
use crate::error::CleanerError;
use crate::fs_util::{
    expand_glob_path_with_cancel, is_protected_cleaner_target, is_real_dir, make_item_id,
    measure_path,
};
use crate::traits::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

/// Category of Android SDK / Gradle storage artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AndroidGradleKind {
    AndroidNdk,
    AndroidAvd,
    GradleWrapperDist,
    GradleCaches,
    AndroidBuildCache,
}

/// Discovered Android NDK, AVD, or Gradle distribution/cache entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidGradleEntry {
    pub id: String,
    pub kind: AndroidGradleKind,
    pub name: String,
    pub version: Option<String>,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_superseded: bool,
    pub risk: RiskLevel,
    pub note: String,
}

/// Aggregated Android NDK, AVD, and Gradle inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidGradleInventory {
    pub entries: Vec<AndroidGradleEntry>,
    pub total_bytes: u64,
    pub ndk_versions: Vec<String>,
    pub avd_names: Vec<String>,
    pub gradle_dist_count: usize,
}

/// Scans Android NDK, AVD, and Gradle distribution/cache directories under `paths`.
pub fn scan_android_gradle_inventory(
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> AndroidGradleInventory {
    if cancel.is_cancelled() {
        return AndroidGradleInventory::default();
    }

    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    // 1. Android NDK installations side-by-side
    let mut ndk_roots = Vec::new();
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        ndk_roots.extend(resolve_env_override_paths(var, "ndk", &paths.home));
    }
    for tmpl in [
        "~/Library/Android/sdk/ndk",
        "~/Android/Sdk/ndk",
        "%LOCALAPPDATA%/Android/Sdk/ndk",
    ] {
        if let Some(p) = paths.expand_template(tmpl) {
            ndk_roots.push(p);
        }
    }

    let mut ndk_entries = Vec::new();
    for ndk_root in ndk_roots {
        if cancel.is_cancelled() {
            return AndroidGradleInventory::default();
        }
        if !is_real_dir(&ndk_root) {
            continue;
        }
        let Ok(children) = std::fs::read_dir(&ndk_root) else {
            continue;
        };
        for child in children.flatten() {
            let ver_dir = child.path();
            if !is_real_dir(&ver_dir)
                || !seen.insert(ver_dir.clone())
                || is_protected_cleaner_target(&ver_dir)
            {
                continue;
            }
            let version = ver_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".to_string());
            let Ok((size_bytes, file_count)) = measure_path(&ver_dir, cancel) else {
                continue;
            };
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            ndk_entries.push((version, ver_dir, size_bytes, file_count));
        }
    }

    ndk_entries.sort_by(|a, b| compare_version_tokens(&a.0, &b.0));
    let newest_ndk = ndk_entries.last().map(|x| x.0.clone());
    let mut ndk_versions = Vec::with_capacity(ndk_entries.len());
    for (version, ver_dir, size_bytes, file_count) in ndk_entries {
        let is_superseded = newest_ndk.as_ref().is_some_and(|newest| newest != &version);
        ndk_versions.push(version.clone());
        let note = if is_superseded {
            format!(
                "Older side-by-side Android NDK {version} (newest installed: {}); safe to remove if no project pins ndkVersion \"{version}\"",
                newest_ndk.as_deref().unwrap_or("")
            )
        } else {
            format!("Android NDK {version}")
        };
        entries.push(AndroidGradleEntry {
            id: make_item_id("dev.android_gradle", &ver_dir.to_string_lossy()),
            kind: AndroidGradleKind::AndroidNdk,
            name: format!("Android NDK {version}"),
            version: Some(version),
            path: ver_dir,
            size_bytes,
            file_count,
            is_superseded,
            risk: RiskLevel::Moderate,
            note,
        });
    }

    // 2. Android Virtual Devices (~/.android/avd/*.avd)
    let mut avd_patterns: Vec<PathBuf> =
        resolve_env_override_paths("ANDROID_USER_HOME", "avd", &paths.home);
    if let Some(p) = paths.expand_template("~/.android/avd") {
        avd_patterns.push(p);
    }

    let mut avd_names = Vec::new();
    for avd_root in avd_patterns {
        if cancel.is_cancelled() {
            return AndroidGradleInventory::default();
        }
        if !is_real_dir(&avd_root) {
            continue;
        }
        let Ok(children) = std::fs::read_dir(&avd_root) else {
            continue;
        };
        let mut avd_dirs: Vec<PathBuf> = children.flatten().map(|e| e.path()).collect();
        avd_dirs.sort();
        for avd_dir in avd_dirs {
            if !avd_dir.extension().is_some_and(|e| e == "avd") {
                continue;
            }
            if !is_real_dir(&avd_dir)
                || !seen.insert(avd_dir.clone())
                || is_protected_cleaner_target(&avd_dir)
            {
                continue;
            }
            let avd_name = avd_dir
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "avd".to_string());
            let Ok((size_bytes, file_count)) = measure_path(&avd_dir, cancel) else {
                continue;
            };
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            avd_names.push(avd_name.clone());
            entries.push(AndroidGradleEntry {
                id: make_item_id("dev.android_gradle", &avd_dir.to_string_lossy()),
                kind: AndroidGradleKind::AndroidAvd,
                name: format!("Android AVD: {avd_name}"),
                version: None,
                path: avd_dir,
                size_bytes,
                file_count,
                is_superseded: false,
                risk: RiskLevel::Caution,
                note: format!(
                    "Android emulator disk image & snapshots for '{avd_name}'; remove unused AVDs via Android Studio Device Manager or Trash"
                ),
            });
        }
    }

    // 3. Gradle wrapper distributions (~/.gradle/wrapper/dists/*)
    let mut dist_roots =
        resolve_env_override_paths("GRADLE_USER_HOME", "wrapper/dists", &paths.home);
    if let Some(p) = paths.expand_template("~/.gradle/wrapper/dists") {
        dist_roots.push(p);
    }

    let mut dist_items = Vec::new();
    for dist_root in dist_roots {
        if cancel.is_cancelled() {
            return AndroidGradleInventory::default();
        }
        if !is_real_dir(&dist_root) {
            continue;
        }
        let Ok(children) = std::fs::read_dir(&dist_root) else {
            continue;
        };
        for child in children.flatten() {
            let dist_dir = child.path();
            if !is_real_dir(&dist_dir)
                || !seen.insert(dist_dir.clone())
                || is_protected_cleaner_target(&dist_dir)
            {
                continue;
            }
            let dir_name = dist_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "gradle".to_string());
            let Ok((size_bytes, file_count)) = measure_path(&dist_dir, cancel) else {
                continue;
            };
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            let ver = extract_gradle_dist_version(&dir_name);
            dist_items.push((ver, dir_name, dist_dir, size_bytes, file_count));
        }
    }

    dist_items.sort_by(|a, b| compare_version_tokens(&a.0, &b.0));
    let newest_gradle = dist_items.last().map(|x| x.0.clone());
    let gradle_dist_count = dist_items.len();

    for (ver, dir_name, dist_dir, size_bytes, file_count) in dist_items {
        let is_superseded = newest_gradle.as_ref().is_some_and(|n| n != &ver);
        entries.push(AndroidGradleEntry {
            id: make_item_id("dev.android_gradle", &dist_dir.to_string_lossy()),
            kind: AndroidGradleKind::GradleWrapperDist,
            name: format!("Gradle Wrapper ({dir_name})"),
            version: Some(ver),
            path: dist_dir,
            size_bytes,
            file_count,
            is_superseded,
            risk: RiskLevel::Safe,
            note: if is_superseded {
                "Older Gradle wrapper distribution; re-downloaded automatically if needed"
                    .to_string()
            } else {
                "Gradle wrapper distribution cache".to_string()
            },
        });
    }

    // 4. Gradle global caches & Android build-cache
    let mut gradle_cache_dirs =
        resolve_env_override_paths("GRADLE_USER_HOME", "caches", &paths.home);
    if let Some(p) = paths.expand_template("~/.gradle/caches") {
        gradle_cache_dirs.push(p);
    }
    for cache_dir in gradle_cache_dirs {
        if cancel.is_cancelled() {
            return AndroidGradleInventory::default();
        }
        if !is_real_dir(&cache_dir)
            || !seen.insert(cache_dir.clone())
            || is_protected_cleaner_target(&cache_dir)
        {
            continue;
        }
        let Ok((size_bytes, file_count)) = measure_path(&cache_dir, cancel) else {
            continue;
        };
        if size_bytes > 0 || file_count > 0 {
            entries.push(AndroidGradleEntry {
                id: make_item_id("dev.android_gradle", &cache_dir.to_string_lossy()),
                kind: AndroidGradleKind::GradleCaches,
                name: "Gradle Global Caches".to_string(),
                version: None,
                path: cache_dir,
                size_bytes,
                file_count,
                is_superseded: false,
                risk: RiskLevel::Moderate,
                note: "Shared Gradle dependency & build transform cache".to_string(),
            });
        }
    }

    for var_sub in [
        ("ANDROID_USER_HOME", "build-cache"),
        ("ANDROID_USER_HOME", "cache"),
    ] {
        for p in resolve_env_override_paths(var_sub.0, var_sub.1, &paths.home) {
            collect_android_cache(p, cancel, &mut seen, &mut entries);
        }
    }
    for tmpl in ["~/.android/build-cache", "~/.android/cache"] {
        if let Some(expanded) = paths.expand_template(tmpl)
            && let Ok(found) = expand_glob_path_with_cancel(&expanded, cancel)
        {
            for p in found {
                collect_android_cache(p, cancel, &mut seen, &mut entries);
            }
        }
    }

    entries.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    let total_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));

    AndroidGradleInventory {
        entries,
        total_bytes,
        ndk_versions,
        avd_names,
        gradle_dist_count,
    }
}

fn collect_android_cache(
    p: PathBuf,
    cancel: &CancellationToken,
    seen: &mut HashSet<PathBuf>,
    entries: &mut Vec<AndroidGradleEntry>,
) {
    if !is_real_dir(&p) || !seen.insert(p.clone()) || is_protected_cleaner_target(&p) {
        return;
    }
    let Ok((size_bytes, file_count)) = measure_path(&p, cancel) else {
        return;
    };
    if size_bytes == 0 && file_count == 0 {
        return;
    }
    entries.push(AndroidGradleEntry {
        id: make_item_id("dev.android_gradle", &p.to_string_lossy()),
        kind: AndroidGradleKind::AndroidBuildCache,
        name: "Android Build Cache".to_string(),
        version: None,
        path: p,
        size_bytes,
        file_count,
        is_superseded: false,
        risk: RiskLevel::Safe,
        note: "Regenerable Android Gradle/SDK build cache".to_string(),
    });
}

fn extract_gradle_dist_version(dir_name: &str) -> String {
    // e.g. "gradle-8.10.2-bin" or "gradle-8.7-all" -> "8.10.2"
    let stripped = dir_name.strip_prefix("gradle-").unwrap_or(dir_name);
    for suffix in ["-bin", "-all", "-src"] {
        if let Some(v) = stripped.strip_suffix(suffix) {
            return v.to_string();
        }
    }
    stripped.to_string()
}

fn compare_version_tokens(a: &str, b: &str) -> std::cmp::Ordering {
    compare_sdk_versions(a, b)
}

/// Evaluates Keep-Latest-N SDK retention across side-by-side Android NDK installations and
/// Gradle wrapper distributions, protecting entries used by running Android Studio / Gradle
/// processes.
pub fn collect_android_gradle_retention_candidates(
    paths: &StandardPaths,
    keep_latest_n: usize,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> Result<Vec<SdkVersionedEntry>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    // 1. Android NDK side-by-side installations
    let mut ndk_roots = Vec::new();
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        ndk_roots.extend(resolve_env_override_paths(var, "ndk", &paths.home));
    }
    for tmpl in [
        "~/Library/Android/sdk/ndk",
        "~/Android/Sdk/ndk",
        "%LOCALAPPDATA%/Android/Sdk/ndk",
    ] {
        if let Some(p) = paths.expand_template(tmpl) {
            ndk_roots.push(p);
        }
    }

    for ndk_root in ndk_roots {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&ndk_root) {
            continue;
        }
        let Ok(children) = std::fs::read_dir(&ndk_root) else {
            continue;
        };
        for child in children.flatten() {
            let ver_dir = child.path();
            if !is_real_dir(&ver_dir)
                || !seen.insert(ver_dir.clone())
                || is_protected_cleaner_target(&ver_dir)
            {
                continue;
            }
            let version = ver_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".to_string());
            let (size_bytes, file_count) = measure_path(&ver_dir, cancel)?;
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            let (active_pids, is_protected_by_process, protected_reasons) =
                evaluate_sdk_process_protection(
                    processes,
                    SdkFamily::AndroidNdk,
                    "AndroidNdk",
                    &version,
                    &ver_dir,
                );
            entries.push(SdkVersionedEntry {
                id: make_item_id("dev.sdk_retention.android_ndk", &ver_dir.to_string_lossy()),
                family: SdkFamily::AndroidNdk,
                group: "AndroidNdk".to_string(),
                label: format!("Android NDK {version}"),
                version,
                allowed_root: ver_dir.parent().map(Path::to_path_buf),
                path: ver_dir,
                size_bytes,
                file_count,
                rank_newest_first: 0,
                is_latest_n_kept: false,
                is_protected_by_process,
                is_protected_by_system_link: false,
                protected_reasons,
                active_pids,
                prunable: false,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
            });
        }
    }

    // 2. Gradle wrapper distributions (~/.gradle/wrapper/dists/*)
    let mut dist_roots =
        resolve_env_override_paths("GRADLE_USER_HOME", "wrapper/dists", &paths.home);
    if let Some(p) = paths.expand_template("~/.gradle/wrapper/dists") {
        dist_roots.push(p);
    }

    for dist_root in dist_roots {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        if !is_real_dir(&dist_root) {
            continue;
        }
        let Ok(children) = std::fs::read_dir(&dist_root) else {
            continue;
        };
        for child in children.flatten() {
            let dist_dir = child.path();
            if !is_real_dir(&dist_dir)
                || !seen.insert(dist_dir.clone())
                || is_protected_cleaner_target(&dist_dir)
            {
                continue;
            }
            let dir_name = dist_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "gradle".to_string());
            let (size_bytes, file_count) = measure_path(&dist_dir, cancel)?;
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            let ver = extract_gradle_dist_version(&dir_name);
            let (active_pids, is_protected_by_process, protected_reasons) =
                evaluate_sdk_process_protection(
                    processes,
                    SdkFamily::GradleWrapperDist,
                    "GradleWrapperDist",
                    &ver,
                    &dist_dir,
                );
            entries.push(SdkVersionedEntry {
                id: make_item_id("dev.sdk_retention.gradle_dist", &dist_dir.to_string_lossy()),
                family: SdkFamily::GradleWrapperDist,
                group: "GradleWrapperDist".to_string(),
                label: format!("Gradle Wrapper ({dir_name})"),
                version: ver,
                allowed_root: dist_dir.parent().map(Path::to_path_buf),
                path: dist_dir,
                size_bytes,
                file_count,
                rank_newest_first: 0,
                is_latest_n_kept: false,
                is_protected_by_process,
                is_protected_by_system_link: false,
                protected_reasons,
                active_pids,
                prunable: false,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
            });
        }
    }

    apply_keep_latest_n_retention(&mut entries, keep_latest_n);
    Ok(entries)
}

/// Converts an [`AndroidGradleInventory`] into Trash-safe [`CleanItem`]s.
pub fn android_gradle_to_clean_items(inventory: &AndroidGradleInventory) -> Vec<CleanItem> {
    inventory
        .entries
        .iter()
        .filter(|e| !is_protected_cleaner_target(&e.path))
        .map(|e| CleanItem {
            id: e.id.clone(),
            cleaner_id: "dev.android_gradle".to_string(),
            label: e.name.clone(),
            path: e.path.clone(),
            allowed_root: e.path.parent().map(Path::to_path_buf),
            size_bytes: e.size_bytes,
            file_count: e.file_count,
            category: CleanerCategory::DevGlobal,
            risk: e.risk,
            method: CleanMethod::FileDelete,
            selected_by_default: e.risk == RiskLevel::Safe,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some(e.note.clone()),
        })
        .collect()
}
