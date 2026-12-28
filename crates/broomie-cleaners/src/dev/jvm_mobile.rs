use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{DevToolchain, OsKind, PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, is_excluded, is_protected_cleaner_target, is_real_dir,
    list_processes_blocking_safe, make_item_id, matching_process_pids, measure_path,
    run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Parsed metadata from a macOS `CoreSimulator/Devices/<UDID>/device.plist` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatorDeviceInfo {
    pub name: String,
    pub udid: String,
    pub is_shutdown: bool,
    pub is_deleted: bool,
}

/// Parses a macOS CoreSimulator XML `device.plist` into [`SimulatorDeviceInfo`].
///
/// Checks top-level `<dict>` keys for `UDID`, `name`, `state` (`<integer>1</integer>` =
/// Shutdown, `3` = Booted), and `isDeleted` (`<true/>` / `<false/>`). Returns `None` for
/// binary plists, malformed XML, or plists missing `UDID` or `state`.
pub fn parse_simulator_device_plist(xml: &str) -> Option<SimulatorDeviceInfo> {
    let body = strip_xml_prolog_and_comments(xml);
    let dict_start = find_root_dict_body(&body)?;
    let entries = parse_top_level_dict_entries(dict_start);

    let mut name: Option<String> = None;
    let mut udid: Option<String> = None;
    let mut state: Option<i64> = None;
    let mut is_deleted = false;

    for (key, val) in entries {
        match key.as_str() {
            "name" => {
                if let PlistVal::String(s) = val {
                    name = Some(s);
                }
            }
            "UDID" | "udid" => {
                if let PlistVal::String(s) = val {
                    udid = Some(s);
                }
            }
            "state" => {
                if let PlistVal::Integer(n) = val {
                    state = Some(n);
                }
            }
            "isDeleted" => {
                if let PlistVal::Bool(b) = val {
                    is_deleted = b;
                }
            }
            _ => {}
        }
    }

    let udid = udid.filter(|u| !u.trim().is_empty())?;
    let state = state?;
    let name = name.unwrap_or_else(|| udid.clone());

    Some(SimulatorDeviceInfo {
        name,
        udid,
        is_shutdown: state == 1,
        is_deleted,
    })
}

enum PlistVal {
    String(String),
    Integer(i64),
    Bool(bool),
    Other,
}

fn strip_xml_prolog_and_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        if let Some(idx) = rest.find("<!--") {
            out.push_str(&rest[..idx]);
            let after = &rest[idx + 4..];
            if let Some(end) = after.find("-->") {
                rest = &after[end + 3..];
            } else {
                break;
            }
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

fn find_root_dict_body(xml: &str) -> Option<&str> {
    let start_tag = xml.find("<dict>")?;
    let after = &xml[start_tag + "<dict>".len()..];
    let mut depth = 1usize;
    let mut pos = 0usize;
    while pos < after.len() {
        let slice = &after[pos..];
        let next_open = slice.find("<dict>");
        let next_close = slice.find("</dict>");
        match (next_open, next_close) {
            (Some(o), Some(c)) if o < c => {
                depth += 1;
                pos += o + "<dict>".len();
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    return Some(&after[..pos + c]);
                }
                pos += c + "</dict>".len();
            }
            _ => return None,
        }
    }
    None
}

fn parse_top_level_dict_entries(dict_body: &str) -> Vec<(String, PlistVal)> {
    let mut entries = Vec::new();
    let mut rest = dict_body.trim();

    while !rest.is_empty() {
        let Some(key_start) = rest.find("<key>") else {
            break;
        };
        let after_key_open = &rest[key_start + "<key>".len()..];
        let Some(key_end) = after_key_open.find("</key>") else {
            break;
        };
        let key = decode_xml_entities(after_key_open[..key_end].trim());
        rest = after_key_open[key_end + "</key>".len()..].trim_start();

        let (val, next_rest) = parse_plist_value(rest);
        entries.push((key, val));
        rest = next_rest.trim_start();
    }

    entries
}

fn parse_plist_value(input: &str) -> (PlistVal, &str) {
    if let Some(after) = input.strip_prefix("<string>")
        && let Some(end) = after.find("</string>")
    {
        return (
            PlistVal::String(decode_xml_entities(after[..end].trim())),
            &after[end + "</string>".len()..],
        );
    }
    if input.starts_with("<string/>") || input.starts_with("<string />") {
        let close = input.find('>').unwrap_or(0) + 1;
        return (PlistVal::String(String::new()), &input[close..]);
    }
    if let Some(after) = input.strip_prefix("<integer>")
        && let Some(end) = after.find("</integer>")
    {
        let val = after[..end]
            .trim()
            .parse::<i64>()
            .map(PlistVal::Integer)
            .unwrap_or(PlistVal::Other);
        return (val, &after[end + "</integer>".len()..]);
    }
    if let Some(after) = input.strip_prefix("<true/>") {
        return (PlistVal::Bool(true), after);
    }
    if let Some(after) = input.strip_prefix("<true />") {
        return (PlistVal::Bool(true), after);
    }
    if let Some(after) = input.strip_prefix("<true></true>") {
        return (PlistVal::Bool(true), after);
    }
    if let Some(after) = input.strip_prefix("<false/>") {
        return (PlistVal::Bool(false), after);
    }
    if let Some(after) = input.strip_prefix("<false />") {
        return (PlistVal::Bool(false), after);
    }
    if let Some(after) = input.strip_prefix("<false></false>") {
        return (PlistVal::Bool(false), after);
    }

    // Skip nested <dict> or <array> or simple tags so inner keys don't leak into top-level.
    for (open, close) in [("<dict>", "</dict>"), ("<array>", "</array>")] {
        if let Some(after) = input.strip_prefix(open)
            && let Some(end) = find_matching_close(after, open, close)
        {
            return (PlistVal::Other, &after[end..]);
        }
    }

    if let Some(after_lt) = input.strip_prefix('<') {
        if let Some(gt) = after_lt.find('>') {
            let tag_header = &after_lt[..gt];
            let after_tag = &after_lt[gt + 1..];
            if tag_header.ends_with('/') {
                return (PlistVal::Other, after_tag);
            }
            let tag_name = tag_header.split_whitespace().next().unwrap_or("");
            if !tag_name.is_empty() {
                let close_tag = format!("</{tag_name}>");
                if let Some(end) = after_tag.find(&close_tag) {
                    return (PlistVal::Other, &after_tag[end + close_tag.len()..]);
                }
            }
            return (PlistVal::Other, after_tag);
        }
        return (PlistVal::Other, "");
    }
    if let Some(lt) = input.find('<') {
        return (PlistVal::Other, &input[lt..]);
    }

    (PlistVal::Other, "")
}

fn find_matching_close(after_open: &str, open: &str, close: &str) -> Option<usize> {
    let mut depth = 1usize;
    let mut pos = 0usize;
    while pos < after_open.len() {
        let slice = &after_open[pos..];
        let next_open = slice.find(open);
        let next_close = slice.find(close);
        match (next_open, next_close) {
            (Some(o), Some(c)) if o < c => {
                depth += 1;
                pos += o + open.len();
            }
            (_, Some(c)) => {
                depth -= 1;
                pos += c + close.len();
                if depth == 0 {
                    return Some(pos);
                }
            }
            _ => return None,
        }
    }
    None
}

fn decode_xml_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Global JVM and mobile development cache cleaner (Gradle, Maven, Xcode, CocoaPods, Android).
pub struct JvmMobileDevCleaner;

#[async_trait]
impl CleanerModule for JvmMobileDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.jvm_mobile".to_string(),
            name: "JVM & Mobile Build Caches".to_string(),
            description: "Gradle, Maven, Xcode DerivedData/Archives/Simulators, CocoaPods, and Android caches".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Moderate,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        let has_toolchain = profile.has_toolchain(DevToolchain::Gradle)
            || profile.has_toolchain(DevToolchain::Maven)
            || profile.has_toolchain(DevToolchain::XcodeBuild)
            || matches!(profile.os, OsKind::MacOs { .. });
        if has_toolchain {
            SupportStatus::Supported
        } else {
            // Still scan ~/.gradle, ~/.m2, ~/.android if user has them even without PATH entry.
            SupportStatus::Supported
        }
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        let jvm_android_specs = [
            DevTargetSpec {
                label: "Gradle Global Caches",
                env_overrides: &[("GRADLE_USER_HOME", "caches")],
                templates: &["~/.gradle/caches"],
                risk: RiskLevel::Moderate,
                notes: None,
            },
            DevTargetSpec {
                label: "Maven Local Repository Cache",
                env_overrides: &[],
                templates: &["~/.m2/repository"],
                risk: RiskLevel::Moderate,
                notes: Some("Clearing ~/.m2/repository requires re-downloading dependencies"),
            },
            DevTargetSpec {
                label: "Android SDK Caches",
                env_overrides: &[
                    ("ANDROID_USER_HOME", "build-cache"),
                    ("ANDROID_USER_HOME", "cache"),
                ],
                templates: &["~/.android/build-cache", "~/.android/cache"],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        let xcode_specs = [
            DevTargetSpec {
                label: "Xcode DerivedData",
                env_overrides: &[],
                templates: &["~/Library/Developer/Xcode/DerivedData"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Xcode Archives",
                env_overrides: &[],
                templates: &["~/Library/Developer/Xcode/Archives"],
                risk: RiskLevel::Caution,
                notes: Some("Contains archived release builds & dSYMs"),
            },
            DevTargetSpec {
                label: "Xcode Interface Builder Support",
                env_overrides: &[],
                templates: &["~/Library/Developer/Xcode/UserData/IB Support"],
                risk: RiskLevel::Safe,
                notes: Some("Cached Xcode Interface Builder storyboard/xib compilation state"),
            },
            DevTargetSpec {
                label: "Xcode CoreSimulator Caches",
                env_overrides: &[],
                templates: &["~/Library/Developer/CoreSimulator/Caches"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "CocoaPods Cache",
                env_overrides: &[],
                templates: &["~/Library/Caches/CocoaPods"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Swift Package Manager (SPM) Cache",
                env_overrides: &[],
                templates: &[
                    "~/Library/Caches/org.swift.swiftpm",
                    "~/Library/org.swift.swiftpm",
                    "$XDG_CACHE_HOME/org.swift.swiftpm",
                    "~/.cache/org.swift.swiftpm",
                    "~/.swiftpm/cache",
                ],
                risk: RiskLevel::Safe,
                notes: Some("SwiftPM dependency/manifest cache; Package.resolved is preserved"),
            },
        ];

        let mut items = scan_dev_targets(
            "dev.jvm_mobile",
            CleanerCategory::DevGlobal,
            &["gradle", "java", "adb", "studio", "studio64.exe"],
            &jvm_android_specs,
            ctx,
            cancel,
        )
        .await?;

        let xcode_items = scan_dev_targets(
            "dev.jvm_mobile",
            CleanerCategory::DevGlobal,
            &[
                "Xcode",
                "xcodebuild",
                "Simulator",
                "com.apple.CoreSimulator.CoreSimulatorService",
                "ibtool",
                "swift",
            ],
            &xcode_specs,
            ctx,
            cancel,
        )
        .await?;
        items.extend(xcode_items);

        let sim_items = scan_shutdown_coresimulator_leaves(ctx, cancel).await?;
        items.extend(sim_items);

        if matches!(ctx.profile.os, OsKind::MacOs { .. }) {
            let unavail_runtimes = scan_coresimulator_unavailable_runtimes(ctx, cancel).await?;
            items.extend(unavail_runtimes);
        }

        Ok(items)
    }
}

/// Parsed CoreSimulator runtime entry from `xcrun simctl runtime list -j`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatorRuntimeInfo {
    pub identifier: String,
    pub build: String,
    pub platform: String,
    pub version: String,
    pub state: String,
    pub deletable: bool,
    pub size_bytes: u64,
    pub is_unavailable: bool,
}

/// Parses `xcrun simctl runtime list -j` JSON output and returns runtimes marked unavailable/unusable.
pub fn parse_simctl_runtime_list_json(json_str: &str) -> Vec<SimulatorRuntimeInfo> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return Vec::new();
    };
    let Some(obj) = val.as_object() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (key, entry) in obj {
        let Some(map) = entry.as_object() else {
            continue;
        };
        let identifier = map
            .get("identifier")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(key.as_str())
            .trim()
            .to_string();
        if identifier.is_empty()
            || !identifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            continue;
        }
        let state = map
            .get("state")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let build = map
            .get("build")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let platform = map
            .get("platformIdentifier")
            .or_else(|| map.get("platform"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("iOS")
            .to_string();
        let version = map
            .get("version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let deletable = map
            .get("deletable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let size_bytes = map
            .get("sizeBytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let is_available = map
            .get("isAvailable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or_else(|| !state.eq_ignore_ascii_case("Unusable"));
        let is_unavailable = !is_available
            || state.eq_ignore_ascii_case("Unusable")
            || state.eq_ignore_ascii_case("Unavailable");

        if is_unavailable && deletable {
            out.push(SimulatorRuntimeInfo {
                identifier,
                build,
                platform,
                version,
                state,
                deletable,
                size_bytes,
                is_unavailable,
            });
        }
    }
    out.sort_by(|a, b| a.identifier.cmp(&b.identifier));
    out
}

/// Converts parsed unavailable CoreSimulator runtimes into executable [`CleanItem`]s using
/// `xcrun simctl runtime delete <id>` (already allowlisted by `SafetyGuard`).
pub fn build_coresimulator_unavailable_runtime_items(
    runtimes: &[SimulatorRuntimeInfo],
    sim_root: &Path,
    active_pids: &[u32],
) -> Vec<CleanItem> {
    let guard_process_names = vec![
        "Xcode".to_string(),
        "xcodebuild".to_string(),
        "Simulator".to_string(),
        "com.apple.CoreSimulator.CoreSimulatorService".to_string(),
    ];
    runtimes
        .iter()
        .filter(|rt| rt.is_unavailable && rt.deletable)
        .map(|rt| CleanItem {
            id: make_item_id("dev.jvm_mobile", &format!("simruntime:{}", rt.identifier)),
            cleaner_id: "dev.jvm_mobile".to_string(),
            label: format!(
                "Unavailable CoreSimulator Runtime ({} {} {})",
                rt.platform, rt.version, rt.build
            ),
            path: sim_root.join(&rt.identifier),
            allowed_root: None,
            size_bytes: rt.size_bytes,
            file_count: 1,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "xcrun".to_string(),
                args: vec![
                    "simctl".to_string(),
                    "runtime".to_string(),
                    "delete".to_string(),
                    rt.identifier.clone(),
                ],
            },
            selected_by_default: false,
            requires_elevation: None,
            active_pids: active_pids.to_vec(),
            activity: None,
            guard_process_names: guard_process_names.clone(),
            guard_app_label: Some("CoreSimulator".to_string()),
            notes: Some(format!(
                "Runs `xcrun simctl runtime delete {}` (state: {})",
                rt.identifier, rt.state
            )),
        })
        .collect()
}

async fn scan_coresimulator_unavailable_runtimes(
    ctx: &ScanContext<'_>,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    if !crate::fs_util::is_program_in_path("xcrun") {
        return Ok(Vec::new());
    }
    let mut cmd = tokio::process::Command::new("xcrun");
    cmd.args(["simctl", "runtime", "list", "-j"])
        .kill_on_drop(true);
    let output = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(CleanerError::Cancelled),
        res = tokio::time::timeout(std::time::Duration::from_secs(10), cmd.output()) => res,
    };
    let Ok(Ok(out)) = output else {
        return Ok(Vec::new());
    };
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let json_str = String::from_utf8_lossy(&out.stdout);
    let runtimes = parse_simctl_runtime_list_json(&json_str);
    if runtimes.is_empty() {
        return Ok(Vec::new());
    }
    let procs = list_processes_blocking_safe(ctx.inspector)?;
    let sim_proc_names: Vec<String> = [
        "xcodebuild",
        "Simulator",
        "com.apple.CoreSimulator.CoreSimulatorService",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let active_pids = matching_process_pids(&procs, &sim_proc_names);
    let sim_root = ctx
        .paths
        .expand_template("~/Library/Developer/CoreSimulator/Profiles/Runtimes")
        .unwrap_or_else(|| PathBuf::from("/Library/Developer/CoreSimulator/Images"));
    Ok(build_coresimulator_unavailable_runtime_items(
        &runtimes,
        &sim_root,
        &active_pids,
    ))
}

async fn scan_shutdown_coresimulator_leaves(
    ctx: &ScanContext<'_>,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let Some(devices_dir) = ctx
        .paths
        .expand_template("~/Library/Developer/CoreSimulator/Devices")
    else {
        return Ok(Vec::new());
    };
    if !is_real_dir(&devices_dir) {
        return Ok(Vec::new());
    }

    let procs = list_processes_blocking_safe(ctx.inspector)?;
    let sim_proc_names: Vec<String> = [
        "xcodebuild",
        "Simulator",
        "com.apple.CoreSimulator.CoreSimulatorService",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let active_pids = matching_process_pids(&procs, &sim_proc_names);

    let excludes = ctx.excludes.to_vec();
    let cancel_bg = cancel.clone();

    let (items, total_files, total_bytes) = run_blocking_scan(move || {
        let Ok(dev_meta) = std::fs::symlink_metadata(&devices_dir) else {
            return Ok((Vec::new(), 0, 0));
        };
        if dev_meta.file_type().is_symlink() || !dev_meta.is_dir() {
            return Ok((Vec::new(), 0, 0));
        }

        let Ok(entries) = std::fs::read_dir(&devices_dir) else {
            return Ok((Vec::new(), 0, 0));
        };

        let mut device_dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        device_dirs.sort();

        let mut items = Vec::new();
        let mut total_files = 0u64;
        let mut total_bytes = 0u64;

        const LEAF_SUBDIRS: &[(&str, &str)] = &[
            ("data/Library/Caches", "Caches"),
            ("data/Library/Logs", "Logs"),
            ("data/tmp", "tmp"),
        ];

        for device_dir in device_dirs {
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let Ok(d_meta) = std::fs::symlink_metadata(&device_dir) else {
                continue;
            };
            if d_meta.file_type().is_symlink() || !d_meta.is_dir() {
                continue;
            }

            let plist_path = device_dir.join("device.plist");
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
            // Strictly target ONLY Shutdown (state == 1) and non-deleted devices;
            // NEVER touch Booted (state == 3) or deleted simulators.
            if !info.is_shutdown || info.is_deleted {
                continue;
            }

            for &(rel, leaf_name) in LEAF_SUBDIRS {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let leaf_path = device_dir.join(rel);
                let Ok(leaf_meta) = std::fs::symlink_metadata(&leaf_path) else {
                    continue;
                };
                if leaf_meta.file_type().is_symlink()
                    || !leaf_meta.is_dir()
                    || is_excluded(&leaf_path, &excludes)
                    || is_protected_cleaner_target(&leaf_path)
                {
                    continue;
                }

                let (size_bytes, file_count) = measure_path(&leaf_path, &cancel_bg)?;
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }

                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                let selected_by_default = active_pids.is_empty();
                let mut notes = format!(
                    "Shutdown CoreSimulator '{}' ({}) {} directory",
                    info.name, info.udid, leaf_name
                );
                if !active_pids.is_empty() {
                    notes.push_str(&format!(
                        "; Active process guard: {} running process(es) detected",
                        active_pids.len()
                    ));
                }

                let allowed_root = leaf_path.parent().map(Path::to_path_buf);
                items.push(CleanItem {
                    id: make_item_id("dev.jvm_mobile", &leaf_path.to_string_lossy()),
                    cleaner_id: "dev.jvm_mobile".to_string(),
                    label: format!("CoreSimulator {} ({})", info.name, leaf_name),
                    path: leaf_path,
                    allowed_root,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::DevGlobal,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default,
                    requires_elevation: None,
                    active_pids: active_pids.clone(),
                    activity: None,
                    guard_process_names: sim_proc_names.clone(),
                    guard_app_label: Some("Simulator".to_string()),
                    notes: Some(notes),
                });
            }
        }

        Ok((items, total_files, total_bytes))
    })
    .await?;

    if total_files > 0 || total_bytes > 0 {
        emit_progress(ctx, "dev.jvm_mobile", total_files, total_bytes);
    }

    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simulator_device_plist_handles_non_ascii_and_malformed_tags_without_panicking() {
        // Non-ASCII character immediately before `>` outside a tag used to slice at byte 1 and panic.
        let malformed_utf8 = r#"<plist version="1.0"><dict>
            <key>extra</key>é>日本語
            <key>UDID</key><string>11111111-2222-3333-4444-555555555555</string>
            <key>name</key><string>iPhone 日本語</string>
            <key>state</key><integer>1</integer>
            <key>isDeleted</key><false/>
        </dict></plist>"#;
        let parsed = parse_simulator_device_plist(malformed_utf8)
            .expect("non-ASCII stray text before '>' should parse without panicking");
        assert_eq!(parsed.name, "iPhone 日本語");
        assert_eq!(parsed.udid, "11111111-2222-3333-4444-555555555555");
        assert!(parsed.is_shutdown);
        assert!(!parsed.is_deleted);

        // Leading `>` without `<` also must never panic.
        let leading_gt = "<plist><dict><key>k</key>><key>UDID</key><string>ABC</string><key>state</key><integer>3</integer></dict></plist>";
        let parsed2 = parse_simulator_device_plist(leading_gt)
            .expect("leading '>' without '<' should not panic");
        assert_eq!(parsed2.udid, "ABC");
        assert!(!parsed2.is_shutdown);
    }
}
