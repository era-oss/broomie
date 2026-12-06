//! Deep Xcode & Apple SDK Storage Inspector (`F08`).
//!
//! Inspects CoreSimulator `.dmg` runtime images, unavailable/deleted simulators,
//! SwiftUI Previews, DeviceSupport symbols, Xcode Archives, DerivedData, and
//! CoreSimulator caches without mutating filesystem state.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::jvm_mobile::parse_simulator_device_plist;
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
            let Ok(xml) = std::fs::read_to_string(&plist_path) else {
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
    if !is_real_dir(&dir) || !seen.insert(dir.clone()) || is_protected_cleaner_target(&dir) {
        return;
    }
    // Avoid double counting if a more specific child was already recorded.
    if seen.iter().any(|p| p != &dir && p.starts_with(&dir)) {
        return;
    }
    let Ok((size_bytes, file_count)) = measure_path(&dir, cancel) else {
        return;
    };
    if size_bytes == 0 && file_count == 0 {
        return;
    }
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

fn plist_marks_unavailable(xml: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    lower.contains("<key>availability</key>") && lower.contains("unavailable")
        || lower.contains("<key>availabilityerror</key>")
}

/// Converts an [`XcodeInventory`] into Trash-safe [`CleanItem`]s.
pub fn xcode_inventory_to_clean_items(inventory: &XcodeInventory) -> Vec<CleanItem> {
    inventory
        .entries
        .iter()
        .filter(|e| !is_protected_cleaner_target(&e.path))
        .map(|e| CleanItem {
            id: e.id.clone(),
            cleaner_id: "dev.xcode".to_string(),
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
