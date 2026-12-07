//! Deep Xcode & Apple SDK Storage Inspector (`F08`).
//!
//! Inspects CoreSimulator `.dmg` runtime images, unavailable/deleted simulators,
//! SwiftUI Previews, DeviceSupport symbols, Xcode Archives, DerivedData, and
//! CoreSimulator caches without mutating filesystem state.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::{ProcessInfo, StandardPaths};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::jvm_mobile::parse_simulator_device_plist;
use crate::dev::sdk_retention::{
    SdkFamily, SdkVersionedEntry, apply_keep_latest_n_retention, evaluate_sdk_process_protection,
};
use crate::error::CleanerError;
use crate::fs_util::{
    expand_glob_path_with_cancel, is_protected_cleaner_target, is_real_dir, make_item_id,
    measure_path,
};
use crate::traits::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};

/// Category of Xcode / Apple simulator storage artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum XcodeArtifactKind {
    CoreSimulatorRuntimeDmg,
    UnavailableSimulator,
    SwiftUiPreviews,
    DeviceSupport,
    Archives,
    DerivedData,
    CoreSimulatorCaches,
}

/// Discovered Xcode / CoreSimulator artifact entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcodeArtifactEntry {
    pub id: String,
    pub kind: XcodeArtifactKind,
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub file_count: u64,
    pub is_unavailable: bool,
    pub risk: RiskLevel,
    pub note: String,
}

/// Structured inventory of Xcode and CoreSimulator storage usage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcodeInventory {
    pub entries: Vec<XcodeArtifactEntry>,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
    pub unavailable_simulator_count: usize,
    pub runtime_dmg_count: usize,
}

/// Scans standard Xcode and CoreSimulator directories under `paths` without mutating disk.
pub fn scan_xcode_inventory(paths: &StandardPaths, cancel: &CancellationToken) -> XcodeInventory {
    if cancel.is_cancelled() {
        return XcodeInventory::default();
    }

    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    // 1. CoreSimulator .dmg runtime images & Xcode runtime downloads
    for template in [
        "~/Library/Developer/CoreSimulator/Images/*.dmg",
        "~/Library/Developer/CoreSimulator/Images/Runtimes/*.dmg",
        "~/Library/Caches/com.apple.dt.Xcode/Downloads/*.dmg",
    ] {
        if cancel.is_cancelled() {
            return XcodeInventory::default();
        }
        let Some(expanded) = paths.expand_template(template) else {
            continue;
        };
        let Ok(matched) = expand_glob_path_with_cancel(&expanded, cancel) else {
            continue;
        };
        for dmg_path in matched {
            if !seen.insert(dmg_path.clone()) || is_protected_cleaner_target(&dmg_path) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&dmg_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let name = dmg_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "runtime.dmg".to_string());
            entries.push(XcodeArtifactEntry {
                id: make_item_id("dev.xcode", &dmg_path.to_string_lossy()),
                kind: XcodeArtifactKind::CoreSimulatorRuntimeDmg,
                name: name.clone(),
                path: dmg_path,
                size_bytes: meta.len(),
                file_count: 1,
                is_unavailable: false,
                risk: RiskLevel::Moderate,
                note: format!("CoreSimulator runtime disk image ({name}); remove via `xcrun simctl runtime delete` if superseded"),
            });
        }
    }

    // 2. Unavailable / deleted CoreSimulator device directories
    if let Some(devices_dir) = paths.expand_template("~/Library/Developer/CoreSimulator/Devices")
        && is_real_dir(&devices_dir)
        && let Ok(read_dir) = std::fs::read_dir(&devices_dir)
    {
        let mut dev_dirs: Vec<PathBuf> = read_dir.flatten().map(|e| e.path()).collect();
        dev_dirs.sort();
        for dev_dir in dev_dirs {
            if cancel.is_cancelled() {
                return XcodeInventory::default();
            }
            if !is_real_dir(&dev_dir)
                || !seen.insert(dev_dir.clone())
                || is_protected_cleaner_target(&dev_dir)
            {
                continue;
            }
            let plist_path = dev_dir.join("device.plist");
            let Ok(plist_meta) = std::fs::symlink_metadata(&plist_path) else {
                continue;
            };
            if plist_meta.file_type().is_symlink() || !plist_meta.is_file() {
                continue;
            }
            let Some(xml) = crate::fs_util::read_plist_as_xml_text(&plist_path, 512 * 1024) else {
                continue;
            };
            let Some(info) = parse_simulator_device_plist(&xml) else {
                continue;
            };
            let unavailable = info.is_deleted || plist_marks_unavailable(&xml);
            if !unavailable {
                continue;
            }
            let Ok((size_bytes, file_count)) = measure_path(&dev_dir, cancel) else {
                continue;
            };
            if size_bytes == 0 && file_count == 0 {
                continue;
            }

            entries.push(XcodeArtifactEntry {
                id: make_item_id("dev.xcode", &dev_dir.to_string_lossy()),
                kind: XcodeArtifactKind::UnavailableSimulator,
                name: format!("{} ({})", info.name, info.udid),
                path: dev_dir,
                size_bytes,
                file_count,
                is_unavailable: true,
                risk: RiskLevel::Safe,
                note: format!(
                    "Unavailable/deleted CoreSimulator device '{}' ({}); equivalent to `xcrun simctl delete unavailable`",
                    info.name, info.udid
                ),
            });
        }
    }

    // 3. SwiftUI Previews
    for template in [
        "~/Library/Developer/Xcode/UserData/Previews/Simulator Devices",
        "~/Library/Developer/Xcode/UserData/Previews",
    ] {
        collect_dir_entry(
            paths,
            template,
            XcodeArtifactKind::SwiftUiPreviews,
            "SwiftUI Previews Cache",
            RiskLevel::Safe,
            "Regenerable SwiftUI canvas preview simulator state",
            cancel,
            &mut seen,
            &mut entries,
        );
    }

    // 4. DeviceSupport (iOS, watchOS, tvOS, visionOS)
    for (os_label, template) in [
        ("iOS", "~/Library/Developer/Xcode/iOS DeviceSupport/*"),
        (
            "watchOS",
            "~/Library/Developer/Xcode/watchOS DeviceSupport/*",
        ),
        ("tvOS", "~/Library/Developer/Xcode/tvOS DeviceSupport/*"),
        (
            "visionOS",
            "~/Library/Developer/Xcode/visionOS DeviceSupport/*",
        ),
    ] {
        if cancel.is_cancelled() {
            return XcodeInventory::default();
        }
        let Some(expanded) = paths.expand_template(template) else {
            continue;
        };
        let Ok(matched) = expand_glob_path_with_cancel(&expanded, cancel) else {
            continue;
        };
        for dir in matched {
            if !is_real_dir(&dir) || !seen.insert(dir.clone()) || is_protected_cleaner_target(&dir)
            {
                continue;
            }
            let Ok((size_bytes, file_count)) = measure_path(&dir, cancel) else {
                continue;
            };
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            let ver = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| os_label.to_string());
            entries.push(XcodeArtifactEntry {
                id: make_item_id("dev.xcode", &dir.to_string_lossy()),
                kind: XcodeArtifactKind::DeviceSupport,
                name: format!("{os_label} DeviceSupport ({ver})"),
                path: dir,
                size_bytes,
                file_count,
                is_unavailable: false,
                risk: RiskLevel::Moderate,
                note: format!(
                    "{os_label} device debug symbols ({ver}); re-extracted automatically when connecting device"
                ),
            });
        }
    }

    // 5. Xcode Archives, DerivedData, and CoreSimulator Caches
    collect_dir_entry(
        paths,
        "~/Library/Developer/Xcode/Archives",
        XcodeArtifactKind::Archives,
        "Xcode Archives",
        RiskLevel::Caution,
        "Archived release builds & dSYMs (review before deleting)",
        cancel,
        &mut seen,
        &mut entries,
    );
    collect_dir_entry(
        paths,
        "~/Library/Developer/Xcode/DerivedData",
        XcodeArtifactKind::DerivedData,
        "Xcode DerivedData",
        RiskLevel::Safe,
        "Regenerable Xcode intermediate build products and index",
        cancel,
        &mut seen,
        &mut entries,
    );
    collect_dir_entry(
        paths,
        "~/Library/Developer/CoreSimulator/Caches",
        XcodeArtifactKind::CoreSimulatorCaches,
        "CoreSimulator Caches",
        RiskLevel::Safe,
        "Regenerable CoreSimulator dyld and asset caches",
        cancel,
        &mut seen,
        &mut entries,
    );

    entries.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
    let reclaimable_bytes = entries
        .iter()
        .filter(|e| e.risk != RiskLevel::Caution)
        .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
    let unavailable_simulator_count = entries
        .iter()
        .filter(|e| e.kind == XcodeArtifactKind::UnavailableSimulator)
        .count();
    let runtime_dmg_count = entries
        .iter()
        .filter(|e| e.kind == XcodeArtifactKind::CoreSimulatorRuntimeDmg)
        .count();

    XcodeInventory {
        entries,
        total_bytes,
        reclaimable_bytes,
        unavailable_simulator_count,
        runtime_dmg_count,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_dir_entry(
    paths: &StandardPaths,
    template: &str,
    kind: XcodeArtifactKind,
    label: &str,
    risk: RiskLevel,
    note: &str,
    cancel: &CancellationToken,
    seen: &mut HashSet<PathBuf>,
    entries: &mut Vec<XcodeArtifactEntry>,
) {
    if cancel.is_cancelled() {
        return;
    }
    let Some(dir) = paths.expand_template(template) else {
        return;
    };
    if !is_real_dir(&dir) || seen.contains(&dir) || is_protected_cleaner_target(&dir) {
        return;
    }
    // Avoid double counting if a more specific non-empty child was already recorded.
    if seen.iter().any(|p| p != &dir && p.starts_with(&dir)) {
        return;
    }
    let Ok((size_bytes, file_count)) = measure_path(&dir, cancel) else {
        return;
    };
    if size_bytes == 0 && file_count == 0 {
        return;
    }
    seen.insert(dir.clone());
    entries.push(XcodeArtifactEntry {
        id: make_item_id("dev.xcode", &dir.to_string_lossy()),
        kind,
        name: label.to_string(),
        path: dir,
        size_bytes,
        file_count,
        is_unavailable: false,
        risk,
        note: note.to_string(),
    });
}

fn extract_next_plist_scalar(after_key: &str) -> Option<(bool, String)> {
    let trimmed = after_key.trim_start();
    if trimmed.starts_with("<false/>") {
        return Some((false, String::from("false")));
    }
    if trimmed.starts_with("<true/>") {
        return Some((true, String::from("true")));
    }
    if let Some(after_open) = trimmed.strip_prefix("<string>")
        && let Some(end) = after_open.find("</string>")
    {
        return Some((true, after_open[..end].trim().to_string()));
    }
    if let Some(after_open) = trimmed.strip_prefix("<string/>") {
        let _ = after_open;
        return Some((true, String::new()));
    }
    None
}

fn find_plist_key_scalar(xml: &str, key_name: &str) -> Option<(bool, String)> {
    let mut search_from = 0usize;
    while let Some(rel) = xml[search_from..].find("<key>") {
        let start = search_from + rel + "<key>".len();
        let Some(end_rel) = xml[start..].find("</key>") else {
            break;
        };
        let found_key = xml[start..start + end_rel].trim();
        let after_key = &xml[start + end_rel + "</key>".len()..];
        if found_key.eq_ignore_ascii_case(key_name) {
            return extract_next_plist_scalar(after_key);
        }
        search_from = start + end_rel + "</key>".len();
    }
    None
}

fn plist_marks_unavailable(xml: &str) -> bool {
    if let Some((is_true, val)) = find_plist_key_scalar(xml, "isAvailable")
        && (!is_true || val.eq_ignore_ascii_case("false") || val.eq_ignore_ascii_case("no"))
    {
        return true;
    }
    if let Some((_, val)) = find_plist_key_scalar(xml, "availability") {
        let lower = val.to_ascii_lowercase();
        if lower.contains("unavailable") || lower == "no" {
            return true;
        }
    }
    if let Some((_, err_msg)) = find_plist_key_scalar(xml, "availabilityError")
        && !err_msg.trim().is_empty()
    {
        return true;
    }
    false
}

fn lookup_registered_simctl_runtime_id(dmg_path: &Path) -> Option<String> {
    let file_name = dmg_path.file_name()?.to_str()?;
    let parent = dmg_path.parent()?;
    let plist_candidates = [
        Some(parent.join("images.plist")),
        parent.parent().map(|p| p.join("images.plist")),
    ];
    for plist_path in plist_candidates.into_iter().flatten() {
        let Some(xml) = crate::fs_util::read_plist_as_xml_text(&plist_path, 2 * 1024 * 1024) else {
            continue;
        };
        let mut cursor = 0usize;
        while let Some(rel) = xml[cursor..].find("<dict>") {
            let block_start = cursor + rel;
            let Some(block_end_rel) = xml[block_start..].find("</dict>") else {
                break;
            };
            let block = &xml[block_start..block_start + block_end_rel + "</dict>".len()];
            cursor = block_start + block_end_rel + "</dict>".len();
            if !block.contains(file_name) {
                continue;
            }
            for key in ["runtimeIdentifier", "identifier", "uuid", "UDID"] {
                if let Some((_, val)) = find_plist_key_scalar(block, key)
                    && !val.trim().is_empty()
                    && !val.trim_start().starts_with('-')
                {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn xcode_guard_process_names() -> Vec<String> {
    vec![
        "Xcode".to_string(),
        "xcodebuild".to_string(),
        "Simulator".to_string(),
        "com.apple.CoreSimulator.CoreSimulatorService".to_string(),
    ]
}

/// Converts an [`XcodeInventory`] into Trash-safe [`CleanItem`]s.
pub fn xcode_inventory_to_clean_items(inventory: &XcodeInventory) -> Vec<CleanItem> {
    let guard_procs = xcode_guard_process_names();
    inventory
        .entries
        .iter()
        .filter(|e| !is_protected_cleaner_target(&e.path))
        .map(|e| {
            let (method, allowed_root) = if e.kind == XcodeArtifactKind::CoreSimulatorRuntimeDmg
                && let Some(runtime_id) = lookup_registered_simctl_runtime_id(&e.path)
            {
                (
                    CleanMethod::CliCommand {
                        program: "xcrun".to_string(),
                        args: vec![
                            "simctl".to_string(),
                            "runtime".to_string(),
                            "delete".to_string(),
                            runtime_id,
                        ],
                    },
                    None,
                )
            } else {
                (
                    CleanMethod::FileDelete,
                    e.path.parent().map(Path::to_path_buf),
                )
            };
            CleanItem {
                id: e.id.clone(),
                cleaner_id: "dev.xcode".to_string(),
                label: e.name.clone(),
                path: e.path.clone(),
                allowed_root,
                size_bytes: e.size_bytes,
                file_count: e.file_count,
                category: CleanerCategory::DevGlobal,
                risk: e.risk,
                method,
                selected_by_default: e.risk == RiskLevel::Safe,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: guard_procs.clone(),
                guard_app_label: Some("Xcode".to_string()),
                notes: Some(e.note.clone()),
            }
        })
        .collect()
}

fn extract_xcode_runtime_group_and_version(filename: &str) -> (String, String) {
    let stem = filename.strip_suffix(".dmg").unwrap_or(filename);
    let lower = stem.to_ascii_lowercase();
    let group = if lower.starts_with("ios") {
        "iOS"
    } else if lower.starts_with("watchos") {
        "watchOS"
    } else if lower.starts_with("tvos") {
        "tvOS"
    } else if lower.starts_with("visionos") {
        "visionOS"
    } else {
        "CoreSimulator"
    };
    let rest = if group != "CoreSimulator" {
        stem.get(group.len()..)
            .unwrap_or(stem)
            .trim_start_matches(['_', '-', ' '])
    } else {
        stem
    };
    let version = if rest.is_empty() {
        stem.to_string()
    } else {
        rest.replace('_', ".")
    };
    (group.to_string(), version)
}

/// Evaluates Keep-Latest-N SDK retention across Xcode CoreSimulator runtime `.dmg` images and
/// DeviceSupport symbol directories, protecting entries used by running Xcode/Simulator processes.
pub fn collect_xcode_retention_candidates(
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

    // 1. CoreSimulator runtime DMGs
    for template in [
        "~/Library/Developer/CoreSimulator/Images/*.dmg",
        "~/Library/Developer/CoreSimulator/Images/Runtimes/*.dmg",
        "~/Library/Caches/com.apple.dt.Xcode/Downloads/*.dmg",
    ] {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let Some(expanded) = paths.expand_template(template) else {
            continue;
        };
        let Ok(matched) = expand_glob_path_with_cancel(&expanded, cancel) else {
            continue;
        };
        for dmg_path in matched {
            if !seen.insert(dmg_path.clone()) || is_protected_cleaner_target(&dmg_path) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&dmg_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let name = dmg_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "runtime.dmg".to_string());
            let (group, version) = extract_xcode_runtime_group_and_version(&name);
            let (active_pids, is_protected_by_process, protected_reasons) =
                evaluate_sdk_process_protection(
                    processes,
                    SdkFamily::XcodeSimulatorRuntime,
                    &group,
                    &version,
                    &dmg_path,
                );
            let (method, allowed_root) =
                if let Some(runtime_id) = lookup_registered_simctl_runtime_id(&dmg_path) {
                    (
                        CleanMethod::CliCommand {
                            program: "xcrun".to_string(),
                            args: vec![
                                "simctl".to_string(),
                                "runtime".to_string(),
                                "delete".to_string(),
                                runtime_id,
                            ],
                        },
                        None,
                    )
                } else {
                    (
                        CleanMethod::FileDelete,
                        dmg_path.parent().map(Path::to_path_buf),
                    )
                };
            entries.push(SdkVersionedEntry {
                id: make_item_id(
                    "dev.sdk_retention.xcode_runtime",
                    &dmg_path.to_string_lossy(),
                ),
                family: SdkFamily::XcodeSimulatorRuntime,
                group,
                label: format!("Xcode Simulator Runtime: {name}"),
                version,
                allowed_root,
                path: dmg_path,
                size_bytes: meta.len(),
                file_count: 1,
                rank_newest_first: 0,
                is_latest_n_kept: false,
                is_protected_by_process,
                is_protected_by_system_link: false,
                protected_reasons,
                active_pids,
                prunable: false,
                risk: RiskLevel::Moderate,
                method,
            });
        }
    }

    // 2. DeviceSupport directories per Apple OS
    for (os_label, template) in [
        ("iOS", "~/Library/Developer/Xcode/iOS DeviceSupport/*"),
        (
            "watchOS",
            "~/Library/Developer/Xcode/watchOS DeviceSupport/*",
        ),
        ("tvOS", "~/Library/Developer/Xcode/tvOS DeviceSupport/*"),
        (
            "visionOS",
            "~/Library/Developer/Xcode/visionOS DeviceSupport/*",
        ),
    ] {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let Some(expanded) = paths.expand_template(template) else {
            continue;
        };
        let Ok(matched) = expand_glob_path_with_cancel(&expanded, cancel) else {
            continue;
        };
        for dir in matched {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            if !is_real_dir(&dir) || !seen.insert(dir.clone()) || is_protected_cleaner_target(&dir)
            {
                continue;
            }
            let (size_bytes, file_count) = measure_path(&dir, cancel)?;
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            let ver = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| os_label.to_string());
            let (active_pids, is_protected_by_process, protected_reasons) =
                evaluate_sdk_process_protection(
                    processes,
                    SdkFamily::XcodeDeviceSupport,
                    os_label,
                    &ver,
                    &dir,
                );
            entries.push(SdkVersionedEntry {
                id: make_item_id(
                    "dev.sdk_retention.xcode_devicesupport",
                    &dir.to_string_lossy(),
                ),
                family: SdkFamily::XcodeDeviceSupport,
                group: os_label.to_string(),
                label: format!("{os_label} DeviceSupport ({ver})"),
                version: ver,
                allowed_root: dir.parent().map(Path::to_path_buf),
                path: dir,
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

    apply_keep_latest_n_retention(&mut entries, keep_latest_n);
    Ok(entries)
}
