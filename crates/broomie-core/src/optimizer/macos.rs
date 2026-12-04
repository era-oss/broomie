use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use broomie_cleaners::dev::vm_compact::{
    VmGuestInstance, discover_colima_instances, discover_lima_instances, is_valid_vm_instance_name,
};
use broomie_platform::{OsKind, PlatformProfile};

use super::{
    OptimizationAction, OptimizationCategory, OptimizationRecommendation, OptimizationRisk,
    OptimizationRule, OptimizationSeverity, OptimizationSummary, OptimizeContext, PROBE_TIMEOUT,
    dir_size_bounded, format_gib, format_mib, has_in_path, probe_command_output,
};

const QUICKLOOK_THRESHOLD_BYTES: u64 = 200 * 1024 * 1024;
const MACOS_QUARANTINE_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
const MACOS_NOTIFICATION_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024;
const MACOS_COREDUET_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
const LSREGISTER_PATH: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

/// Parses `defaults read ...` boolean output on macOS (`1`/`true`/`yes` vs `0`/`false`/`no`).
pub fn parse_defaults_bool(output: &str) -> Option<bool> {
    match output.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Extracts the target executable path from an XML LaunchAgent plist (`Program` or
/// `ProgramArguments[0]`).
pub fn parse_plist_launch_program(plist_xml: &str) -> Option<String> {
    if let Some(after_prog) = find_plist_key_body(plist_xml, "Program")
        && let Some(val) = extract_first_xml_tag_value(after_prog, "string")
    {
        return Some(val);
    }
    if let Some(after_args) = find_plist_key_body(plist_xml, "ProgramArguments")
        && let Some(array_start) = after_args.find("<array>")
    {
        let array_slice = &after_args[array_start..];
        let array_end = array_slice.find("</array>").unwrap_or(array_slice.len());
        if let Some(val) = extract_first_xml_tag_value(&array_slice[..array_end], "string") {
            return Some(val);
        }
    }
    None
}

fn find_plist_key_body<'a>(xml: &'a str, key_name: &str) -> Option<&'a str> {
    let needle = format!("<key>{key_name}</key>");
    let idx = xml.find(&needle)?;
    Some(&xml[idx + needle.len()..])
}

fn extract_first_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Parses `plutil -lint` stdout/stderr output and returns paths of plist/sfl files that failed validation.
pub fn parse_plutil_lint_failures(output: &str) -> Vec<PathBuf> {
    let mut failures = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.ends_with(": OK") {
            continue;
        }
        let Some((path_part, status_part)) = line.split_once(": ") else {
            continue;
        };
        let path_str = path_part.trim();
        let status = status_part.trim();
        if path_str.is_empty() || status.eq_ignore_ascii_case("OK") {
            continue;
        }
        let path = PathBuf::from(path_str);
        if seen.insert(path.clone()) {
            failures.push(path);
        }
    }
    failures
}

fn should_preserve_spotlight_rule(entry: &str) -> bool {
    if entry.starts_with("System.") || entry.to_ascii_lowercase().starts_with("com.apple.") {
        return true;
    }
    // Preserve built-in uppercase rules (e.g. MENU_EXPRESSION, APPLICATIONS, SYSTEM_PREFS)
    // and non-bundle-ID tokens without dots.
    entry.chars().next().is_some_and(|c| c.is_ascii_uppercase()) || !entry.contains('.')
}

/// Parses `defaults read com.apple.Spotlight EnabledPreferenceRules` output and returns
/// third-party bundle IDs not present in `installed_bundle_ids`.
///
/// Always preserves `System.*`, `com.apple.*`, and uppercase-prefixed built-in Spotlight rules.
pub fn parse_spotlight_orphan_bundle_ids(
    defaults_output: &str,
    installed_bundle_ids: &[String],
) -> Vec<String> {
    let installed_lower: HashSet<String> = installed_bundle_ids
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut orphans = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in defaults_output.lines() {
        let mut token = raw_line.trim();
        if token.is_empty() || token == "(" || token == ")" || token == ");" {
            continue;
        }
        token = token.trim_end_matches(',').trim();
        if (token.starts_with('"') && token.ends_with('"') && token.len() >= 2)
            || (token.starts_with('\'') && token.ends_with('\'') && token.len() >= 2)
        {
            token = &token[1..token.len() - 1];
        }
        let cleaned = token.trim();
        if cleaned.is_empty() || should_preserve_spotlight_rule(cleaned) {
            continue;
        }
        let lower = cleaned.to_ascii_lowercase();
        if !installed_lower.contains(&lower) && seen.insert(lower) {
            orphans.push(cleaned.to_string());
        }
    }
    orphans
}

/// Finding describing an oversized macOS system database in `~/Library`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OversizedMacosDb {
    pub label: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub threshold_bytes: u64,
}

fn file_plus_wal_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_dir() {
        return dir_size_bounded(path, 3);
    }
    let mut total = meta.len();
    for suffix in ["-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        if let Ok(sidecar_meta) = std::fs::symlink_metadata(Path::new(&os)) {
            total = total.saturating_add(sidecar_meta.len());
        }
    }
    total
}

/// Inspects macOS Quarantine, NotificationCenter, and CoreDuet databases under `home`
/// and returns those exceeding safe size thresholds (`50 MiB` / `100 MiB`).
pub fn find_oversized_macos_system_dbs(home: &Path) -> Vec<OversizedMacosDb> {
    let candidates = [
        (
            "QuarantineEventsV2",
            home.join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"),
            MACOS_QUARANTINE_THRESHOLD_BYTES,
        ),
        (
            "NotificationCenter (usernoted)",
            home.join("Library/Group Containers/group.com.apple.usernoted/db2/db"),
            MACOS_NOTIFICATION_THRESHOLD_BYTES,
        ),
        (
            "NotificationCenter (legacy)",
            home.join("Library/Application Support/NotificationCenter"),
            MACOS_NOTIFICATION_THRESHOLD_BYTES,
        ),
        (
            "CoreDuet (knowledgeC.db)",
            home.join("Library/Application Support/Knowledge/knowledgeC.db"),
            MACOS_COREDUET_THRESHOLD_BYTES,
        ),
    ];

    let mut oversized = Vec::new();
    for (label, path, threshold) in candidates {
        let size = file_plus_wal_bytes(&path);
        if size > threshold {
            oversized.push(OversizedMacosDb {
                label: label.to_string(),
                path,
                size_bytes: size,
                threshold_bytes: threshold,
            });
        }
    }
    oversized
}

pub(super) struct MacosDsStoreNetworkRule;

impl OptimizationRule for MacosDsStoreNetworkRule {
    fn id(&self) -> &'static str {
        "opt.macos.dsstore_network"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("defaults") {
            return Vec::new();
        }
        let current = probe_command_output(
            "defaults",
            &[
                "read",
                "com.apple.desktopservices",
                "DSDontWriteNetworkStores",
            ],
            PROBE_TIMEOUT,
        );
        let already_enabled = current
            .as_ref()
            .is_some_and(|(ok, out, _)| *ok && parse_defaults_bool(out) == Some(true));
        if already_enabled {
            return Vec::new();
        }

        let current_val = match current {
            Some((true, out, _)) if !out.trim().is_empty() => out.trim().to_string(),
            _ => "unset".to_string(),
        };

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Disable .DS_Store Creation on Network Shares".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Finder is not configured to suppress .DS_Store files on SMB/NFS network volumes.".to_string(),
                evidence: vec![format!(
                    "defaults read com.apple.desktopservices DSDontWriteNetworkStores -> {current_val}"
                )],
                why_it_matters: "Writing hidden .DS_Store metadata files onto shared NAS/SMB folders clutters cross-platform repositories and triggers unnecessary network writes.".to_string(),
                expected_outcome: "Sets `DSDontWriteNetworkStores = true` for the current user (Finder relaunch or re-login applies it).".to_string(),
                rollback_note: Some("Revert with: defaults delete com.apple.desktopservices DSDontWriteNetworkStores".to_string()),
            },
            action: OptimizationAction::Command {
                program: "defaults".to_string(),
                args: vec![
                    "write".to_string(),
                    "com.apple.desktopservices".to_string(),
                    "DSDontWriteNetworkStores".to_string(),
                    "-bool".to_string(),
                    "true".to_string(),
                ],
                requires_elevation: None,
            },
            reversible: true,
        }]
    }
}

pub(super) struct MacosQuickLookCacheRule;

impl OptimizationRule for MacosQuickLookCacheRule {
    fn id(&self) -> &'static str {
        "opt.macos.quicklook_cache"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("qlmanage") {
            return Vec::new();
        }
        let ql_dir = ctx
            .paths
            .home
            .join("Library/Caches/com.apple.QuickLook.thumbnailcache");
        let icon_dir = ctx
            .paths
            .home
            .join("Library/Caches/com.apple.iconservices.store");
        let ql_bytes = dir_size_bounded(&ql_dir, 6);
        let icon_bytes = dir_size_bounded(&icon_dir, 6);
        let total = ql_bytes.saturating_add(icon_bytes);
        if total <= QUICKLOOK_THRESHOLD_BYTES {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Reset Oversized QuickLook Thumbnail Cache".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "QuickLook / IconServices caches have grown beyond 200 MiB.".to_string(),
                evidence: vec![
                    format!("QuickLook thumbnail cache: {}", format_mib(ql_bytes)),
                    format!("IconServices cache: {}", format_mib(icon_bytes)),
                ],
                why_it_matters: "Stale QuickLook thumbnail databases accumulate orphaned previews from deleted files and slow down Finder previews.".to_string(),
                expected_outcome: "Runs `qlmanage -r cache` to safely reset QuickLook caches; thumbnails regenerate lazily on demand.".to_string(),
                rollback_note: Some("Safe user-level cache reset; Finder regenerates previews automatically.".to_string()),
            },
            action: OptimizationAction::Command {
                program: "qlmanage".to_string(),
                args: vec!["-r".to_string(), "cache".to_string()],
                requires_elevation: None,
            },
            reversible: true,
        }]
    }
}

pub(super) struct MacosLaunchAgentsAuditRule;

impl OptimizationRule for MacosLaunchAgentsAuditRule {
    fn id(&self) -> &'static str {
        "opt.macos.launch_agents_audit"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let launch_dir = ctx.paths.home.join("Library/LaunchAgents");
        let Ok(entries) = std::fs::read_dir(&launch_dir) else {
            return Vec::new();
        };

        let mut broken = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "plist") {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(program) = parse_plist_launch_program(&content) else {
                continue;
            };
            if program.starts_with("/Volumes/") {
                continue;
            }
            if program.starts_with('/') && !Path::new(&program).exists() {
                broken.push((path, program));
            }
        }

        if broken.is_empty() {
            return Vec::new();
        }
        broken.sort_by(|a, b| a.0.cmp(&b.0));

        let evidence: Vec<String> = broken
            .iter()
            .take(8)
            .map(|(plist, prog)| format!("{} -> missing executable `{prog}`", plist.display()))
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Audit Broken User LaunchAgents".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Found {} LaunchAgent plist(s) in ~/Library/LaunchAgents pointing to missing executables.",
                    broken.len()
                ),
                evidence,
                why_it_matters: "Dangling LaunchAgents cause launchd to repeatedly attempt spawning nonexistent binaries at login or on intervals.".to_string(),
                expected_outcome: "Review the listed plist files and unload/remove any belonging to uninstalled apps.".to_string(),
                rollback_note: Some("Read-only audit; move unwanted plists to Trash rather than deleting immediately if unsure.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Inspect each listed plist file in ~/Library/LaunchAgents to confirm the parent app is uninstalled.".to_string(),
                    "Unload via `launchctl bootout gui/$(id -u) <plist_path>` before removing the plist.".to_string(),
                ],
                docs_hint: Some("Read-only audit; broomie never automatically deletes LaunchAgent plists.".to_string()),
            },
            reversible: true,
        }]
    }
}

pub(super) struct MacosCorruptPlistsRule;

impl OptimizationRule for MacosCorruptPlistsRule {
    fn id(&self) -> &'static str {
        "opt.macos.corrupt_plists"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("plutil") {
            return Vec::new();
        }
        let prefs_dir = ctx.paths.home.join("Library/Preferences");
        let sfl_dir = ctx
            .paths
            .home
            .join("Library/Application Support/com.apple.sharedfilelist");

        let mut candidates = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&prefs_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                let is_sfl = lower.contains(".sfl");
                if (lower.ends_with(".plist") && !lower.starts_with("com.apple.")) || is_sfl {
                    candidates.push(p);
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(&sfl_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.to_ascii_lowercase().contains(".sfl"))
                {
                    candidates.push(p);
                }
            }
        }
        if candidates.is_empty() {
            return Vec::new();
        }
        candidates.sort();

        let mut corrupt_paths = Vec::new();
        for chunk in candidates.chunks(64) {
            let arg_strings: Vec<String> = chunk
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let mut args: Vec<&str> = Vec::with_capacity(1 + arg_strings.len());
            args.push("-lint");
            args.extend(arg_strings.iter().map(String::as_str));
            if let Some((_, stdout, stderr)) = probe_command_output("plutil", &args, PROBE_TIMEOUT)
            {
                let combined = format!("{stdout}\n{stderr}");
                corrupt_paths.extend(parse_plutil_lint_failures(&combined));
            }
        }

        if corrupt_paths.is_empty() {
            return Vec::new();
        }
        corrupt_paths.sort();
        corrupt_paths.dedup();

        let evidence: Vec<String> = corrupt_paths
            .iter()
            .take(10)
            .map(|p| format!("Corrupt plist/sfl: {}", p.display()))
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Audit Corrupt User Preference Plists".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Found {} malformed user preference/shared-filelist file(s) failing `plutil -lint`.",
                    corrupt_paths.len()
                ),
                evidence,
                why_it_matters: "Corrupt preference plists prevent apps from saving settings, cause repeated cfprefsd errors, or trigger launch hangs.".to_string(),
                expected_outcome: "Review each listed plist and back up or reset corrupt preferences so apps regenerate clean defaults.".to_string(),
                rollback_note: Some("Read-only audit; move a corrupt plist to Trash instead of deleting directly so you can restore it if needed.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Verify individual files with `plutil -lint <path>` while the owning application is closed.".to_string(),
                    "Back up any needed settings, then move broken third-party plists to Trash (`defaults delete <domain>` or Finder) so the app recreates valid defaults.".to_string(),
                ],
                docs_hint: Some("Read-only advisory; broomie never automatically deletes user preference files.".to_string()),
            },
            reversible: true,
        }]
    }
}

pub(super) struct MacosSpotlightOrphanRulesRule;

impl OptimizationRule for MacosSpotlightOrphanRulesRule {
    fn id(&self) -> &'static str {
        "opt.macos.spotlight_orphan_rules"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("defaults") {
            return Vec::new();
        }
        let Some((ok, stdout, _)) = probe_command_output(
            "defaults",
            &["read", "com.apple.Spotlight", "EnabledPreferenceRules"],
            PROBE_TIMEOUT,
        ) else {
            return Vec::new();
        };
        if !ok || stdout.trim().is_empty() {
            return Vec::new();
        }

        let installed_ids: Vec<String> =
            match broomie_analyzer::list_installed_apps(ctx.profile, ctx.paths) {
                Ok(apps) => apps.into_iter().map(|a| a.identifier).collect(),
                Err(_) => return Vec::new(),
            };
        let orphans = parse_spotlight_orphan_bundle_ids(&stdout, &installed_ids);
        if orphans.is_empty() {
            return Vec::new();
        }

        let evidence: Vec<String> = orphans
            .iter()
            .take(10)
            .map(|id| format!("Orphaned Spotlight rule bundle ID: {id}"))
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Audit Orphaned Spotlight Search Preference Rules".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Found {} uninstalled third-party app bundle ID(s) still listed in `com.apple.Spotlight` `EnabledPreferenceRules`.",
                    orphans.len()
                ),
                evidence,
                why_it_matters: "Leftover Spotlight preference rules reference removed apps and clutter Spotlight settings.".to_string(),
                expected_outcome: "Review and prune stale third-party bundle IDs in Spotlight settings while preserving `System.*` and `com.apple.*` rules.".to_string(),
                rollback_note: Some("Read-only audit; back up `defaults read com.apple.Spotlight EnabledPreferenceRules` before editing.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Inspect `defaults read com.apple.Spotlight EnabledPreferenceRules`.".to_string(),
                    "Toggle or remove entries for uninstalled apps in System Settings -> Siri & Spotlight, or rewrite the array excluding stale third-party bundle IDs.".to_string(),
                ],
                docs_hint: Some("Read-only advisory; preserves all `System.*`, `com.apple.*`, and uppercase Spotlight rules.".to_string()),
            },
            reversible: true,
        }]
    }
}

pub(super) struct MacosSystemDbsPruneRule;

impl OptimizationRule for MacosSystemDbsPruneRule {
    fn id(&self) -> &'static str {
        "opt.macos.system_dbs_prune"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let oversized = find_oversized_macos_system_dbs(&ctx.paths.home);
        if oversized.is_empty() {
            return Vec::new();
        }

        let evidence: Vec<String> = oversized
            .iter()
            .map(|db| {
                format!(
                    "{}: {} at {} (threshold > {})",
                    db.label,
                    format_mib(db.size_bytes),
                    db.path.display(),
                    format_mib(db.threshold_bytes)
                )
            })
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Inspect Oversized macOS Quarantine / Notification / CoreDuet DBs".to_string(),
            category: OptimizationCategory::Storage,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Moderate,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Detected {} macOS system metadata database(s) exceeding safe size thresholds (>50 MiB / >100 MiB).",
                    oversized.len()
                ),
                evidence,
                why_it_matters: "QuarantineEventsV2, NotificationCenter, and CoreDuet knowledge databases grow unboundedly over years of downloads and notifications, consuming disk space and slowing LaunchServices/notification queries.".to_string(),
                expected_outcome: "Safely audit and prune old rows or reset stale NotificationCenter/Quarantine history without breaking SIP-protected system components.".to_string(),
                rollback_note: Some("Back up the database before pruning; deleting QuarantineEventsV2 clears download origin history shown in Finder Get Info.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "For QuarantineEventsV2 (`com.apple.LaunchServices.QuarantineEventsV2`): back up first, then prune old entries via `sqlite3 <db> \"DELETE FROM LSQuarantineEvent WHERE LSQuarantineTimeStamp < ...; VACUUM;\"`.".to_string(),
                    "For NotificationCenter / CoreDuet (`knowledgeC.db`): inspect growth before removing; reboot or `killall usernoted` after resetting NotificationCenter DB.".to_string(),
                ],
                docs_hint: Some("Advisory-only because system metadata databases store user download/notification history.".to_string()),
            },
            reversible: false,
        }]
    }
}

/// Builds the `macos.launchservices_rebuild` safe macOS maintenance recommendation.
pub fn build_macos_launchservices_rebuild_recommendation(
    lsregister_path: &Path,
) -> OptimizationRecommendation {
    OptimizationRecommendation {
        id: "macos.launchservices_rebuild".to_string(),
        title: "Rebuild macOS LaunchServices Database".to_string(),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Over time macOS LaunchServices accumulates duplicate 'Open With' entries and stale app handler associations from removed or updated apps.".to_string(),
            evidence: vec![format!("lsregister binary available at {}", lsregister_path.display())],
            why_it_matters: "Rebuilding the LaunchServices registry eliminates duplicate Finder 'Open With' menu items and fixes broken default app associations.".to_string(),
            expected_outcome: "Runs `lsregister -gc -r -all local,system,user` to garbage-collect stale handlers and refresh LaunchServices registrations.".to_string(),
            rollback_note: Some("Safe non-destructive maintenance; macOS automatically re-indexes installed applications.".to_string()),
        },
        action: OptimizationAction::Command {
            program: lsregister_path.to_string_lossy().into_owned(),
            args: vec![
                "-gc".to_string(),
                "-r".to_string(),
                "-all".to_string(),
                "local,system,user".to_string(),
            ],
            requires_elevation: None,
        },
        reversible: true,
    }
}

pub(super) struct MacosLaunchServicesRebuildRule;

impl OptimizationRule for MacosLaunchServicesRebuildRule {
    fn id(&self) -> &'static str {
        "macos.launchservices_rebuild"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let p = Path::new(LSREGISTER_PATH);
        if p.is_file() {
            vec![build_macos_launchservices_rebuild_recommendation(p)]
        } else {
            Vec::new()
        }
    }
}

/// Builds the `macos.quicklook_reset` safe macOS maintenance recommendation.
pub fn build_macos_quicklook_reset_recommendation() -> OptimizationRecommendation {
    OptimizationRecommendation {
        id: "macos.quicklook_reset".to_string(),
        title: "Reset QuickLook Server & Thumbnail Cache".to_string(),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "QuickLook generators and cached thumbnails can become stale or wedge Finder file previews.".to_string(),
            evidence: vec!["qlmanage is available on host".to_string()],
            why_it_matters: "Resetting the QuickLook daemon and clearing cached previews restores responsive Finder previews and clears orphaned thumbnails.".to_string(),
            expected_outcome: "Runs `qlmanage -r && qlmanage -r cache` to restart QuickLook generators and purge stale preview caches.".to_string(),
            rollback_note: Some("Safe user-level cache reset; Finder regenerates previews automatically on demand.".to_string()),
        },
        action: OptimizationAction::Command {
            program: "sh".to_string(),
            args: vec![
                "-c".to_string(),
                "qlmanage -r && qlmanage -r cache".to_string(),
            ],
            requires_elevation: None,
        },
        reversible: true,
    }
}

pub(super) struct MacosQuickLookResetRule;

impl OptimizationRule for MacosQuickLookResetRule {
    fn id(&self) -> &'static str {
        "macos.quicklook_reset"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if has_in_path("qlmanage") {
            vec![build_macos_quicklook_reset_recommendation()]
        } else {
            Vec::new()
        }
    }
}

/// Builds the `macos.font_cache_reset` safe macOS maintenance recommendation.
pub fn build_macos_font_cache_reset_recommendation() -> OptimizationRecommendation {
    OptimizationRecommendation {
        id: "macos.font_cache_reset".to_string(),
        title: "Reset User Font Cache (atsutil)".to_string(),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Corrupted or stale macOS user font caches can cause garbled glyphs or slow app launches.".to_string(),
            evidence: vec!["atsutil is available on host".to_string()],
            why_it_matters: "Clearing the user-scoped Apple Type Services font database resolves rendering glitches without requiring root privileges.".to_string(),
            expected_outcome: "Runs `atsutil databases -removeUser` so macOS regenerates clean user font caches on demand.".to_string(),
            rollback_note: Some("Safe user-level cache reset; macOS rebuilds font caches automatically.".to_string()),
        },
        action: OptimizationAction::Command {
            program: "atsutil".to_string(),
            args: vec!["databases".to_string(), "-removeUser".to_string()],
            requires_elevation: None,
        },
        reversible: true,
    }
}

pub(super) struct MacosFontCacheResetRule;

impl OptimizationRule for MacosFontCacheResetRule {
    fn id(&self) -> &'static str {
        "macos.font_cache_reset"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if has_in_path("atsutil") {
            vec![build_macos_font_cache_reset_recommendation()]
        } else {
            Vec::new()
        }
    }
}

/// Builds the `macos.spotlight_reindex_advisory` safe advisory recommendation.
pub fn build_macos_spotlight_reindex_advisory() -> OptimizationRecommendation {
    OptimizationRecommendation {
        id: "macos.spotlight_reindex_advisory".to_string(),
        title: "Spotlight Index Maintenance & Re-index Guide".to_string(),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Stale or incomplete Spotlight indexes can cause missing search results or high `mds_stores` CPU/disk overhead.".to_string(),
            evidence: vec!["macOS Spotlight metadata indexing maintenance advisory".to_string()],
            why_it_matters: "Rebuilding a corrupted Spotlight index restores accurate Finder/Alfred/Raycast search without removing user files.".to_string(),
            expected_outcome: "Provides safe manual commands to check Spotlight status (`mdutil -s /`) or trigger a controlled re-index (`sudo mdutil -E /`).".to_string(),
            rollback_note: Some("Advisory-only; re-indexing temporarily increases disk I/O and CPU while Spotlight rebuilds its metadata store.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Check Spotlight indexing status: `mdutil -s /`".to_string(),
                "To rebuild the root Spotlight index when search results are missing: `sudo mdutil -E /` (or toggle the disk in System Settings -> Siri & Spotlight -> Spotlight Privacy).".to_string(),
            ],
            docs_hint: Some("Advisory-only so Spotlight re-indexing is never triggered unexpectedly on battery or busy systems.".to_string()),
        },
        reversible: true,
    }
}

pub(super) struct MacosSpotlightReindexAdvisoryRule;

impl OptimizationRule for MacosSpotlightReindexAdvisoryRule {
    fn id(&self) -> &'static str {
        "macos.spotlight_reindex_advisory"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if has_in_path("mdutil") {
            vec![build_macos_spotlight_reindex_advisory()]
        } else {
            Vec::new()
        }
    }
}

/// Discovered Colima profile or Lima VM instance eligible for guest `fstrim -av`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosVmFstrimTarget {
    pub name: String,
    pub status: Option<String>,
    pub disk_path: Option<PathBuf>,
    pub apparent_bytes: Option<u64>,
    pub physical_bytes: Option<u64>,
}

impl From<VmGuestInstance> for MacosVmFstrimTarget {
    fn from(inst: VmGuestInstance) -> Self {
        Self {
            name: inst.name,
            status: None,
            disk_path: inst.disk_path,
            apparent_bytes: inst.apparent_bytes,
            physical_bytes: inst.physical_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmFstrimKind {
    Colima,
    Lima,
}

#[derive(Debug, Clone)]
struct ParsedVmListEntry {
    target: MacosVmFstrimTarget,
    dir: Option<PathBuf>,
}

fn parse_json_objects(output: &str) -> Vec<serde_json::Map<String, serde_json::Value>> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[')
        && let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed)
    {
        return arr
            .into_iter()
            .filter_map(|v| match v {
                serde_json::Value::Object(map) => Some(map),
                _ => None,
            })
            .collect();
    }

    let mut out = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(l) {
            out.push(map);
        }
    }
    if !out.is_empty() {
        return out;
    }

    serde_json::Deserializer::from_str(trimmed)
        .into_iter::<serde_json::Value>()
        .filter_map(Result::ok)
        .filter_map(|v| match v {
            serde_json::Value::Object(map) => Some(map),
            _ => None,
        })
        .collect()
}

fn parse_vm_list_entries(output: &str, name_keys: &[&str]) -> Vec<ParsedVmListEntry> {
    let mut by_name: BTreeMap<String, ParsedVmListEntry> = BTreeMap::new();
    for obj in parse_json_objects(output) {
        let Some(name) = name_keys
            .iter()
            .find_map(|k| obj.get(*k).and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| is_valid_vm_instance_name(s))
            .map(str::to_string)
        else {
            continue;
        };
        let status = obj
            .get("status")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let dir = obj
            .get("dir")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        by_name.entry(name.clone()).or_insert(ParsedVmListEntry {
            target: MacosVmFstrimTarget {
                name,
                status,
                disk_path: None,
                apparent_bytes: None,
                physical_bytes: None,
            },
            dir,
        });
    }
    by_name.into_values().collect()
}

/// Parses `colima list --json` output (JSON array or NDJSON) into validated [`MacosVmFstrimTarget`]s.
pub fn parse_colima_list_json(output: &str) -> Vec<MacosVmFstrimTarget> {
    parse_vm_list_entries(output, &["name", "profile"])
        .into_iter()
        .map(|e| e.target)
        .collect()
}

/// Parses `limactl list --json` output (NDJSON or JSON array) into validated [`MacosVmFstrimTarget`]s.
pub fn parse_lima_list_json(output: &str) -> Vec<MacosVmFstrimTarget> {
    parse_vm_list_entries(output, &["name"])
        .into_iter()
        .map(|e| e.target)
        .collect()
}

fn format_vm_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format_gib(bytes)
    } else {
        format_mib(bytes)
    }
}

fn build_single_vm_fstrim_recommendation(
    kind: VmFstrimKind,
    target: &MacosVmFstrimTarget,
) -> OptimizationRecommendation {
    let (id, title, runtime_label, noun, program, args, start_cmd, default_note) = match kind {
        VmFstrimKind::Colima => (
            format!("opt.storage.colima_fstrim.{}", target.name),
            format!(
                "Reclaim Unused Storage Blocks in Colima VM ({})",
                target.name
            ),
            "Colima",
            "Colima profile",
            "colima".to_string(),
            vec![
                "ssh".to_string(),
                "--profile".to_string(),
                target.name.clone(),
                "--".to_string(),
                "sudo".to_string(),
                "fstrim".to_string(),
                "-av".to_string(),
            ],
            format!("colima start --profile {}", target.name),
            "Colima configures passwordless sudo inside the guest by default",
        ),
        VmFstrimKind::Lima => (
            format!("opt.storage.lima_fstrim.{}", target.name),
            format!("Reclaim Unused Storage Blocks in Lima VM ({})", target.name),
            "Lima",
            "Lima instance",
            "limactl".to_string(),
            vec![
                "shell".to_string(),
                target.name.clone(),
                "--".to_string(),
                "sudo".to_string(),
                "fstrim".to_string(),
                "-av".to_string(),
            ],
            format!("limactl start {}", target.name),
            "Lima configures passwordless sudo inside the guest by default",
        ),
    };

    let cmd_preview = format!("{program} {}", args.join(" "));
    let mut evidence = vec![format!("{noun}: {}", target.name)];
    if let Some(status) = target.status.as_deref().filter(|s| !s.is_empty()) {
        evidence.push(format!("VM status: {status}"));
        if !status.eq_ignore_ascii_case("running") {
            evidence.push(format!(
                "VM is not running; start with `{start_cmd}` before applying"
            ));
        }
    }
    if let Some(path) = &target.disk_path {
        let size_note = match (target.physical_bytes, target.apparent_bytes) {
            (Some(phys), Some(app)) => format!(
                " (physical: {}, apparent: {})",
                format_vm_bytes(phys),
                format_vm_bytes(app)
            ),
            _ => String::new(),
        };
        evidence.push(format!("Virtual disk: {}{size_note}", path.display()));
    }
    evidence.push(format!("Guest command: {cmd_preview}"));

    OptimizationRecommendation {
        id,
        title,
        category: OptimizationCategory::Storage,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: format!(
                "{runtime_label} Linux VM `{}` uses a sparse virtual disk that retains freed guest blocks on macOS until fstrim runs inside the guest.",
                target.name
            ),
            evidence,
            why_it_matters: format!(
                "After deleting container images, build caches, or files inside the {runtime_label} VM, guest free space stays allocated on the host disk image until TRIM/discard notifies the hypervisor."
            ),
            expected_outcome: format!(
                "Runs `{cmd_preview}` to execute `sudo fstrim -av` inside the Linux guest and immediately discard unused storage blocks back to macOS APFS."
            ),
            rollback_note: Some(format!(
                "Safe and non-destructive to live VM files; requires the VM to be running ({default_note})."
            )),
        },
        action: OptimizationAction::Command {
            program,
            args,
            requires_elevation: None,
        },
        reversible: false,
    }
}

fn build_vm_fstrim_recommendations(
    kind: VmFstrimKind,
    targets: &[MacosVmFstrimTarget],
) -> Vec<OptimizationRecommendation> {
    let mut by_name: BTreeMap<String, &MacosVmFstrimTarget> = BTreeMap::new();
    for target in targets {
        if !is_valid_vm_instance_name(&target.name) {
            continue;
        }
        by_name.entry(target.name.clone()).or_insert(target);
    }
    by_name
        .into_values()
        .map(|target| build_single_vm_fstrim_recommendation(kind, target))
        .collect()
}

/// Builds actionable `opt.storage.colima_fstrim.<profile>` recommendations for validated Colima
/// profiles, rejecting any profile name with shell metacharacters, path separators, or leading `-`.
pub fn build_colima_fstrim_recommendations(
    targets: &[MacosVmFstrimTarget],
) -> Vec<OptimizationRecommendation> {
    build_vm_fstrim_recommendations(VmFstrimKind::Colima, targets)
}

/// Builds actionable `opt.storage.lima_fstrim.<instance>` recommendations for validated Lima VM
/// instances, rejecting any instance name with shell metacharacters, path separators, or leading `-`.
pub fn build_lima_fstrim_recommendations(
    targets: &[MacosVmFstrimTarget],
) -> Vec<OptimizationRecommendation> {
    build_vm_fstrim_recommendations(VmFstrimKind::Lima, targets)
}

fn inspect_vm_fstrim_targets(
    kind: VmFstrimKind,
    ctx: &OptimizeContext<'_>,
) -> Vec<MacosVmFstrimTarget> {
    let (cli_bin, discovered, name_keys) = match kind {
        VmFstrimKind::Colima => (
            "colima",
            discover_colima_instances(ctx.paths),
            ["name", "profile"].as_slice(),
        ),
        VmFstrimKind::Lima => (
            "limactl",
            discover_lima_instances(ctx.paths),
            ["name"].as_slice(),
        ),
    };
    if !has_in_path(cli_bin) {
        return Vec::new();
    }

    let mut by_name: BTreeMap<String, MacosVmFstrimTarget> = discovered
        .into_iter()
        .filter(|inst| is_valid_vm_instance_name(&inst.name))
        .map(|inst| (inst.name.clone(), MacosVmFstrimTarget::from(inst)))
        .collect();

    let is_real_home = std::env::var_os("HOME").is_some_and(|h| Path::new(&h) == ctx.paths.home);

    if let Some((true, stdout, _)) =
        probe_command_output(cli_bin, &["list", "--json"], PROBE_TIMEOUT)
    {
        for entry in parse_vm_list_entries(&stdout, name_keys) {
            if let Some(existing) = by_name.get_mut(&entry.target.name) {
                if existing.status.is_none() {
                    existing.status = entry.target.status;
                }
            } else if is_real_home
                || entry
                    .dir
                    .as_ref()
                    .is_some_and(|d| d.starts_with(&ctx.paths.home))
            {
                by_name.insert(entry.target.name.clone(), entry.target);
            }
        }
    }

    by_name.into_values().collect()
}

pub(super) struct MacosColimaFstrimRule;

impl OptimizationRule for MacosColimaFstrimRule {
    fn id(&self) -> &'static str {
        "opt.storage.colima_fstrim"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let targets = inspect_vm_fstrim_targets(VmFstrimKind::Colima, ctx);
        build_colima_fstrim_recommendations(&targets)
    }
}

pub(super) struct MacosLimaFstrimRule;

impl OptimizationRule for MacosLimaFstrimRule {
    fn id(&self) -> &'static str {
        "opt.storage.lima_fstrim"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let targets = inspect_vm_fstrim_targets(VmFstrimKind::Lima, ctx);
        build_lima_fstrim_recommendations(&targets)
    }
}
