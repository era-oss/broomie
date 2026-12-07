use std::collections::HashSet;
use std::path::Path;

use broomie_platform::StandardPaths;
use jwalk::WalkDir;

use crate::error::AnalyzerError;

#[cfg(target_os = "macos")]
use super::macos::collect_macos_bom_remnants;
use super::{
    AppRemnant, ConfigReference, InstalledApp, InstalledAppIndex, RemnantKind,
    bundle_ids_share_product_prefix, entry_size_bytes, extract_app_tokens,
    extract_channel_and_base, is_system_or_self_entry, is_system_scoped_path,
    is_target_installed_app, linux::linux_remnant_candidates, macos::macos_remnant_candidates_for,
    matches_app_filter, matches_bundle_id_dot_boundary, normalize_token,
    parent_or_self_for_app_root, strip_bundle_entry_suffix, strip_trailing_channel_from_bundle_id,
    windows::windows_remnant_candidates_for,
};

struct PrecomputedSibling {
    name_raw: String,
    name_norm: String,
    name_base: String,
    id_raw: String,
    id_norm: String,
    identifier: String,
    channels: HashSet<String>,
    dot_boundary_name: Option<String>,
}

pub(super) struct TargetSiblingContext {
    target_apps: Vec<InstalledApp>,
    target_channels: HashSet<String>,
    target_bundle_ids: Vec<String>,
    target_shared_prefixes: Vec<String>,
    siblings: Vec<PrecomputedSibling>,
    target_dot_index: InstalledAppIndex,
}

impl TargetSiblingContext {
    fn new(filter_raw: &str, filter_norm: &str, installed: &[InstalledApp]) -> Self {
        let mut target_channels: HashSet<String> = HashSet::new();
        let (filter_base, filter_ch) = extract_channel_and_base(filter_raw);
        target_channels.extend(filter_ch);

        let mut target_bundle_ids: Vec<String> = Vec::new();
        if filter_raw.contains('.') {
            target_bundle_ids.push(filter_raw.to_string());
        }

        let mut target_apps: Vec<InstalledApp> = Vec::new();
        let mut other_apps: Vec<&InstalledApp> = Vec::new();
        for app in installed {
            if is_target_installed_app(app, filter_raw, filter_norm) {
                let (_, ch) = extract_channel_and_base(&app.name);
                target_channels.extend(ch);
                let (_, ch_id) = extract_channel_and_base(&app.identifier);
                target_channels.extend(ch_id);
                if app.identifier.contains('.') {
                    target_bundle_ids.push(app.identifier.clone());
                }
                target_apps.push(app.clone());
            } else {
                other_apps.push(app);
            }
        }

        let target_shared_prefixes: Vec<String> = target_bundle_ids
            .iter()
            .filter_map(|tbid| {
                let prefix = strip_trailing_channel_from_bundle_id(tbid);
                let parts: Vec<&str> = prefix.split('.').collect();
                (parts.len() >= 2).then(|| parts[..2].join("."))
            })
            .collect();

        let mut siblings = Vec::new();
        for other in other_apps {
            let (other_name_base, other_name_ch) = extract_channel_and_base(&other.name);
            let (other_id_base, other_id_ch) = extract_channel_and_base(&other.identifier);

            let same_base_product = (!filter_base.is_empty() && filter_base == other_name_base)
                || (!filter_base.is_empty() && filter_base == other_id_base);
            let shared_bundle_prefix = target_bundle_ids
                .iter()
                .any(|tbid| bundle_ids_share_product_prefix(tbid, &other.identifier));
            if !(same_base_product || shared_bundle_prefix) {
                continue;
            }

            let mut channels = HashSet::new();
            channels.extend(other_name_ch);
            channels.extend(other_id_ch);

            let dot_boundary_name = (!other.identifier.contains('.')).then(|| other.name.clone());
            siblings.push(PrecomputedSibling {
                name_raw: other.name.to_ascii_lowercase(),
                name_norm: normalize_token(&other.name),
                name_base: other_name_base,
                id_raw: other.identifier.to_ascii_lowercase(),
                id_norm: normalize_token(&other.identifier),
                identifier: other.identifier.clone(),
                channels,
                dot_boundary_name,
            });
        }

        let target_dot_index = InstalledAppIndex::new(&target_apps);
        Self {
            target_apps,
            target_channels,
            target_bundle_ids,
            target_shared_prefixes,
            siblings,
            target_dot_index,
        }
    }
}

pub(super) fn is_protected_by_installed_sibling(
    raw_name: &str,
    dot_boundary_only: bool,
    ctx: &TargetSiblingContext,
) -> bool {
    if ctx.siblings.is_empty() {
        return false;
    }

    let (entry_base, entry_channels) = extract_channel_and_base(raw_name);

    for other in &ctx.siblings {
        let entry_has_target_only_channel = entry_channels
            .iter()
            .any(|ch| ctx.target_channels.contains(ch) && !other.channels.contains(ch));
        if entry_has_target_only_channel {
            continue;
        }

        let entry_has_other_only_channel = entry_channels
            .iter()
            .any(|ch| other.channels.contains(ch) && !ctx.target_channels.contains(ch));
        if entry_has_other_only_channel {
            return true;
        }

        let matches_other = if dot_boundary_only {
            matches_bundle_id_dot_boundary(raw_name, &other.identifier)
                || other
                    .dot_boundary_name
                    .as_deref()
                    .is_some_and(|name| matches_bundle_id_dot_boundary(raw_name, name))
        } else {
            matches_app_filter(raw_name, &other.name_raw, &other.name_norm)
                || matches_app_filter(raw_name, &other.id_raw, &other.id_norm)
                || (!other.name_base.is_empty() && entry_base == other.name_base)
        };

        if matches_other {
            // If target has a channel qualifier (e.g. `App Beta`) and entry lacks it
            // (e.g. `App`, `com.acme.app`, `group.com.acme.app`), protect the shared/sibling data.
            // Also protect if target and sibling are in different channels or share base data.
            let target_has_exclusive_channel = ctx
                .target_channels
                .iter()
                .any(|ch| !other.channels.contains(ch));
            if target_has_exclusive_channel || other.channels.is_empty() {
                return true;
            }
        }

        // Also protect shared group containers like `group.com.acme.shared` when siblings share prefix.
        if dot_boundary_only
            && ctx
                .target_shared_prefixes
                .iter()
                .any(|prefix| matches_bundle_id_dot_boundary(raw_name, prefix))
            && !ctx
                .target_bundle_ids
                .iter()
                .any(|exact| matches_bundle_id_dot_boundary(raw_name, exact))
        {
            return true;
        }
    }

    false
}

/// Returns a warning if the application is vendor-managed security, EDR, or MDM software that
/// should be removed using the vendor's official uninstaller rather than manual file deletion.
pub fn official_uninstaller_warning(
    app_name: &str,
    bundle_id: Option<&str>,
) -> Option<&'static str> {
    let name_lower = app_name.to_ascii_lowercase();
    let bid_lower = bundle_id.unwrap_or_default().to_ascii_lowercase();

    let name_words: Vec<&str> = name_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    let has_word = |w: &str| name_words.contains(&w);
    let has_phrase = |p: &str| name_lower.contains(p);
    let has_bid_prefix = |p: &str| bid_lower.starts_with(p) || bid_lower.contains(p);

    if has_phrase("crowdstrike")
        || has_bid_prefix("com.crowdstrike.")
        || (has_word("falcon") && (has_phrase("sensor") || has_bid_prefix("crowdstrike")))
    {
        return Some(
            "CrowdStrike Falcon uses tamper-protected system extensions and MDM profiles; use CrowdStrike's official uninstaller or removal token instead of manual removal.",
        );
    }
    if has_phrase("sentinelone")
        || has_phrase("sentinelagent")
        || has_bid_prefix("com.sentinelone.")
    {
        return Some(
            "SentinelOne Endpoint Protection is tamper-protected; use the SentinelOne management console or official uninstaller instead of manual removal.",
        );
    }
    if has_word("jamf")
        || has_phrase("jamfpro")
        || has_phrase("jamfconnect")
        || has_phrase("jamfprotect")
        || has_bid_prefix("com.jamf.")
    {
        return Some(
            "Jamf MDM/security software is device-managed; use Jamf Pro or the official Jamf uninstaller (`jamf removeFramework`) instead of manual removal.",
        );
    }
    if has_word("eset") || has_bid_prefix("com.eset.") {
        return Some(
            "ESET security software installs system extensions and background daemons; use ESET's official uninstaller instead of manual removal.",
        );
    }
    if has_phrase("globalprotect") || has_bid_prefix("com.paloaltonetworks.") {
        return Some(
            "Palo Alto GlobalProtect installs network extensions and launch daemons; use the official GlobalProtect installer/uninstaller instead of manual removal.",
        );
    }
    if has_phrase("cisco secure") || has_phrase("anyconnect") || has_bid_prefix("com.cisco.") {
        return Some(
            "Cisco Secure / AnyConnect installs network and endpoint extensions; use Cisco's official uninstaller instead of manual removal.",
        );
    }
    if has_phrase("malwarebytes") || has_bid_prefix("com.malwarebytes.") {
        return Some(
            "Malwarebytes runs privileged protection services; use Malwarebytes' built-in or official uninstaller instead of manual removal.",
        );
    }
    if has_phrase("little snitch")
        || has_phrase("littlesnitch")
        || has_bid_prefix("at.obdev.littlesnitch")
    {
        return Some(
            "Little Snitch uses a macOS Network Extension and system daemon; use the official Little Snitch uninstaller instead of manual removal.",
        );
    }
    if has_word("kandji") || has_bid_prefix("io.kandji.") {
        return Some(
            "Kandji MDM agent is device-managed; remove via Kandji MDM instead of manual removal.",
        );
    }
    if has_word("mosyle") || has_bid_prefix("com.mosyle.") {
        return Some(
            "Mosyle MDM agent is device-managed; remove via Mosyle MDM instead of manual removal.",
        );
    }
    if has_phrase("carbon black")
        || has_phrase("carbonblack")
        || has_bid_prefix("com.vmware.carbonblack")
        || has_bid_prefix("com.carbonblack.")
    {
        return Some(
            "Carbon Black EDR is tamper-protected; use VMware Carbon Black's official uninstaller instead of manual removal.",
        );
    }
    if has_phrase("microsoft defender")
        || has_bid_prefix("com.microsoft.wdav")
        || has_bid_prefix("com.microsoft.intune")
    {
        return Some(
            "Microsoft Defender / Intune installs privileged security extensions; use the vendor's official uninstaller or MDM removal instead of manual removal.",
        );
    }
    if has_word("sophos") || has_bid_prefix("com.sophos.") {
        return Some(
            "Sophos security software uses tamper protection and system extensions; use the official Sophos Removal Tool instead of manual removal.",
        );
    }
    if has_word("symantec") || has_bid_prefix("com.symantec.") {
        return Some(
            "Symantec Endpoint Protection installs kernel/system extensions; use Symantec's official uninstaller instead of manual removal.",
        );
    }
    if has_word("mcafee") || has_word("trellix") || has_bid_prefix("com.mcafee.") {
        return Some(
            "Trellix / McAfee security software uses privileged daemons; use the vendor's official uninstaller instead of manual removal.",
        );
    }
    if has_word("bitdefender") || has_bid_prefix("com.bitdefender.") {
        return Some(
            "Bitdefender installs privileged security services; use the official Bitdefender uninstaller instead of manual removal.",
        );
    }
    if has_word("zscaler") || has_bid_prefix("com.zscaler.") {
        return Some(
            "Zscaler Client Connector uses network extensions and enterprise policy locks; use Zscaler's official uninstaller instead of manual removal.",
        );
    }

    None
}

const CONFIG_SCAN_REL_PATHS: &[&str] = &[
    ".zshrc",
    ".bashrc",
    ".profile",
    ".config/fish/config.fish",
    ".claude/settings.json",
    ".codex/config.toml",
    ".cursor/mcp.json",
    ".gemini/settings.json",
];

const MAX_CONFIG_SCAN_BYTES: u64 = 512 * 1024;

fn contains_token_with_boundaries(haystack_lower: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let mut offset = 0;
    while let Some(pos) = haystack_lower[offset..].find(needle_lower) {
        let start = offset + pos;
        let end = start + needle_lower.len();
        let before_ok = haystack_lower[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after_ok = haystack_lower[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        let step = haystack_lower[start..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        offset = start + step;
    }
    false
}

/// Scans common shell and AI config files under `home` for references to uninstalled `app_tokens`.
///
/// Reads at most 512 KiB per file and reports only `(file, line, matched_token)` without
/// exposing raw line contents or secrets.
pub fn scan_config_references(home: &Path, app_tokens: &[String]) -> Vec<ConfigReference> {
    use std::io::Read;

    let mut clean_tokens: Vec<(String, String)> = Vec::new();
    let mut seen_lower = HashSet::new();
    for tok in app_tokens {
        let trimmed = tok.trim();
        if trimmed.len() < 2 {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen_lower.insert(lower.clone()) {
            clean_tokens.push((trimmed.to_string(), lower));
        }
    }
    if clean_tokens.is_empty() {
        return Vec::new();
    }
    // Prefer more specific (longer) tokens if multiple match on the same line.
    clean_tokens.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.1.cmp(&b.1)));

    let mut refs = Vec::new();
    for rel in CONFIG_SCAN_REL_PATHS {
        let file_path = home.join(rel);
        let Ok(sym_meta) = std::fs::symlink_metadata(&file_path) else {
            continue;
        };
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            continue;
        }
        let Ok(file) = std::fs::File::open(&file_path) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }

        let mut buf = Vec::new();
        if file
            .take(MAX_CONFIG_SCAN_BYTES)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        let content = String::from_utf8_lossy(&buf);

        for (idx, line_text) in content.lines().enumerate() {
            let line_lower = line_text.to_ascii_lowercase();
            for (orig_token, lower_token) in &clean_tokens {
                if contains_token_with_boundaries(&line_lower, lower_token) {
                    refs.push(ConfigReference {
                        file: file_path.clone(),
                        line: idx + 1,
                        matched_token: orig_token.clone(),
                    });
                    break;
                }
            }
        }
    }

    refs
}

/// Scans standard XDG, macOS `~/Library/*` (and system `/Library/LaunchDaemons`,
/// `/Library/PrivilegedHelperTools` when running against real home), and Windows `AppData/*`
/// locations under `paths` for directories/files matching `app_filter` or unmatched by `installed` apps.
pub fn find_app_remnants(
    paths: &StandardPaths,
    installed: &[InstalledApp],
    app_filter: Option<&str>,
) -> Result<Vec<AppRemnant>, AnalyzerError> {
    let mut candidates = vec![
        (
            parent_or_self_for_app_root(&paths.config_dir),
            RemnantKind::Config,
            false,
            false,
        ),
        (
            parent_or_self_for_app_root(&paths.cache_dir),
            RemnantKind::Cache,
            false,
            false,
        ),
        (
            parent_or_self_for_app_root(&paths.data_dir),
            RemnantKind::Data,
            false,
            false,
        ),
        (
            parent_or_self_for_app_root(&paths.state_dir),
            RemnantKind::Log,
            false,
            false,
        ),
    ];
    let app_filtered = app_filter.is_some();
    candidates.extend(linux_remnant_candidates(paths));
    candidates.extend(macos_remnant_candidates_for(paths, app_filtered));
    candidates.extend(windows_remnant_candidates_for(paths, app_filtered));

    let installed_index = InstalledAppIndex::new(installed);
    let filter_norm = app_filter.map(normalize_token).filter(|s| !s.is_empty());
    let filter_raw = app_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let sibling_ctx = match (&filter_norm, &filter_raw) {
        (Some(fnorm), Some(fraw)) => Some(TargetSiblingContext::new(fraw, fnorm, installed)),
        _ => None,
    };

    let mut visited_roots = HashSet::new();
    let mut visited_paths = HashSet::new();
    let mut remnants = Vec::new();

    for (root, kind, system_scoped, dot_boundary_only) in candidates {
        if !visited_roots.insert(root.clone()) || !root.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !visited_paths.insert(path.clone()) {
                continue;
            }
            let Some(raw_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if is_system_or_self_entry(raw_name) {
                continue;
            }

            if let (Some(fnorm), Some(fraw), Some(ctx)) =
                (&filter_norm, &filter_raw, sibling_ctx.as_ref())
            {
                let raw_filter = app_filter.map(str::trim).unwrap_or(fraw.as_str());
                let matched = if dot_boundary_only && raw_filter.contains('.') {
                    matches_bundle_id_dot_boundary(raw_name, raw_filter)
                        || ctx.target_dot_index.matches_dot_boundary(raw_name)
                } else if dot_boundary_only {
                    matches_bundle_id_dot_boundary(raw_name, fraw.as_str())
                        || ctx.target_dot_index.matches_dot_boundary(raw_name)
                } else {
                    matches_app_filter(raw_name, fraw.as_str(), fnorm.as_str())
                        || ctx.target_apps.iter().any(|tapp| {
                            let name_raw = tapp.name.trim().to_ascii_lowercase();
                            let name_norm = normalize_token(&tapp.name);
                            let id_raw = tapp.identifier.trim().to_ascii_lowercase();
                            let id_norm = normalize_token(&tapp.identifier);
                            (!name_norm.is_empty()
                                && matches_app_filter(raw_name, &name_raw, &name_norm))
                                || (!id_norm.is_empty()
                                    && matches_app_filter(raw_name, &id_raw, &id_norm))
                                || tapp
                                    .install_path
                                    .as_deref()
                                    .and_then(|p| p.file_stem())
                                    .and_then(|s| s.to_str())
                                    .is_some_and(|stem| {
                                        let stem_raw = stem.trim().to_ascii_lowercase();
                                        let stem_norm = normalize_token(stem);
                                        stem_raw.len() >= 3
                                            && !stem_norm.is_empty()
                                            && matches_app_filter(raw_name, &stem_raw, &stem_norm)
                                    })
                        })
                };
                if !matched {
                    continue;
                }
                if is_protected_by_installed_sibling(raw_name, dot_boundary_only, ctx) {
                    continue;
                }
            } else if super::orphans::is_orphaned_data_allowlisted(raw_name) {
                continue;
            } else if dot_boundary_only {
                if installed_index.matches_dot_boundary(raw_name) {
                    continue;
                }
            } else if extract_app_tokens(raw_name)
                .iter()
                .any(|tok| installed_index.tokens.contains(tok))
            {
                continue;
            }

            let size_bytes = entry_size_bytes(&path);
            let stripped = strip_bundle_entry_suffix(raw_name);
            let base_name = if stripped.is_empty() {
                raw_name
            } else {
                stripped
            };
            let display_name = if system_scoped || is_system_scoped_path(&path) {
                format!("[system] {base_name}")
            } else {
                base_name.to_string()
            };

            remnants.push(AppRemnant {
                app_name: display_name,
                path,
                size_bytes,
                kind,
            });
        }
    }

    #[cfg(target_os = "macos")]
    collect_macos_bom_remnants(
        paths,
        &installed_index,
        sibling_ctx.as_ref(),
        app_filter,
        filter_norm.as_deref(),
        filter_raw.as_deref(),
        &mut visited_paths,
        &mut remnants,
    );

    remnants.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(remnants)
}

fn relevant_remnant_tail_segments<'a>(segments: &'a [&'a str]) -> &'a [&'a str] {
    // Anchor after the deepest well-known app-data root so parent temp dirs
    // (e.g. `/tmp/.tmpXYZ/...` or `C:\Users\...\AppData\Local\Temp\...`)
    // never falsely trigger disposable markers like `tmp` or `temp`.
    const MARKERS: &[&str] = &[
        "application support",
        "group containers",
        "groupcontainers",
        "containers",
        "library",
        "roaming",
        "locallow",
        "local",
        "share",
        ".config",
        ".cache",
    ];
    if let Some(pos) = segments
        .iter()
        .rposition(|s| MARKERS.contains(s))
        .filter(|&pos| pos + 1 < segments.len())
    {
        return &segments[pos + 1..];
    }
    let start = segments.len().saturating_sub(2);
    &segments[start..]
}

fn path_has_disposable_marker(path_lower: &str, segments: &[&str]) -> bool {
    if path_lower.ends_with(".plist")
        || path_lower.ends_with(".savedstate")
        || path_lower.ends_with(".binarycookies")
        || path_lower.ends_with(".log")
        || path_lower.ends_with(".cache")
    {
        return true;
    }

    let tail = relevant_remnant_tail_segments(segments);
    tail.iter().any(|seg| {
        matches!(
            *seg,
            "caches"
                | "cache"
                | "code cache"
                | "gpucache"
                | "shader_cache"
                | "shadercache"
                | "logs"
                | "log"
                | "preferences"
                | "saved application state"
                | "webkit"
                | "httpstorages"
                | "cookies"
                | "crashreporter"
                | "crashpad"
                | "temp"
                | "tmp"
        ) || seg.ends_with(".savedstate")
    })
}

fn path_has_personal_user_data_marker(path_lower: &str, segments: &[&str]) -> bool {
    if segments
        .iter()
        .any(|seg| *seg == "group containers" || *seg == "groupcontainers")
    {
        return true;
    }

    // SQLite user databases, VM disk images, password/note vaults.
    const PERSONAL_EXTENSIONS: &[&str] = &[
        ".sqlite",
        ".sqlite3",
        ".db",
        ".db3",
        ".realm",
        ".kdbx",
        ".1pux",
        ".vmdk",
        ".vdi",
        ".vhd",
        ".vhdx",
        ".qcow2",
        ".qcow",
        ".qed",
        ".ova",
        ".ovf",
        ".vmwarevm",
        ".pvm",
        ".utm",
        ".parallels",
    ];
    if PERSONAL_EXTENSIONS
        .iter()
        .any(|ext| path_lower.ends_with(ext))
    {
        return true;
    }

    const PERSONAL_SEGMENTS: &[&str] = &[
        // Browser profiles
        "profiles",
        "profile",
        "user data",
        "firefox",
        "mozilla",
        "thunderbird",
        "zen",
        "librewolf",
        "waterfox",
        "google-chrome",
        "chrome",
        "chromium",
        "brave",
        "bravesoftware",
        "vivaldi",
        "arc",
        "opera",
        "safari",
        // VM storage
        "virtualbox vms",
        "vmware",
        "parallels",
        "utm",
        "qemu",
        "libvirt",
        "orbstack",
        // Game saves
        "saves",
        "savegames",
        "save_games",
        "savedgames",
        "saved games",
        "userdata",
        "worlds",
        "minecraft",
        "retroarch",
        "replays",
    ];
    segments.iter().any(|seg| PERSONAL_SEGMENTS.contains(seg))
}

/// Classifies whether an application remnant represents personal user data that should be
/// preserved under `--keep-data` (browser profiles, Group Containers, VM images, game saves,
/// SQLite user databases) vs. disposable caches, logs, preferences, or saved-state.
pub fn is_personal_user_data_remnant(path: &Path, kind: RemnantKind) -> bool {
    let path_lower = path.to_string_lossy().to_ascii_lowercase();
    let segments: Vec<&str> = path_lower
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();

    if matches!(
        kind,
        RemnantKind::Cache | RemnantKind::Log | RemnantKind::LaunchAgent
    ) {
        return false;
    }

    if path_has_disposable_marker(&path_lower, &segments) {
        return false;
    }

    if path_has_personal_user_data_marker(&path_lower, &segments) {
        return true;
    }

    // For Config (e.g. ~/.config or ~/Library/Preferences), only preserve when explicit
    // personal user data markers matched above.
    if kind == RemnantKind::Config {
        return false;
    }

    // For RemnantKind::Data on disk, also check shallow contents for SQLite DBs / VM disks / saves.
    if path.is_dir() {
        for entry in WalkDir::new(path)
            .parallelism(jwalk::Parallelism::Serial)
            .max_depth(3)
            .skip_hidden(false)
            .follow_links(false)
            .into_iter()
            .take(256)
        {
            let Ok(e) = entry else {
                continue;
            };
            let ep = e.path();
            let ep_lower = ep.to_string_lossy().to_ascii_lowercase();
            let ep_segs: Vec<&str> = ep_lower
                .split(['/', '\\'])
                .filter(|s| !s.is_empty())
                .collect();
            if path_has_personal_user_data_marker(&ep_lower, &ep_segs) {
                return true;
            }
        }
    }

    // General Application Support / ~/.local/share data directories (non-disposable) are
    // preserved under `--keep-data`.
    true
}

pub(super) fn is_protected_parent_or_personal_dir(path: &Path, paths: &StandardPaths) -> bool {
    let norm_slashes = |p: &Path| {
        p.to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_string()
    };
    let path_str = norm_slashes(path);
    let lower = path_str.to_ascii_lowercase();
    let home_str = norm_slashes(&paths.home);
    let home_lower = home_str.to_ascii_lowercase();
    let case_insensitive = cfg!(any(target_os = "windows", target_os = "macos"))
        || (lower.len() >= 2
            && lower.as_bytes()[0].is_ascii_alphabetic()
            && lower.as_bytes()[1] == b':')
        || lower.starts_with("/users/")
        || lower.starts_with("/library/");

    let same_or_parent = |child: &str, child_lower: &str, ancestor: &str, ancestor_lower: &str| {
        if case_insensitive {
            child_lower == ancestor_lower || child_lower.starts_with(&format!("{ancestor_lower}/"))
        } else {
            child == ancestor || child.starts_with(&format!("{ancestor}/"))
        }
    };

    if same_or_parent(&home_str, &home_lower, &path_str, &lower) {
        return true;
    }
    if is_system_scoped_path(path) {
        return true;
    }
    if lower.is_empty() || lower == "/" || (lower.len() == 2 && lower.ends_with(':')) {
        return true;
    }

    let protected_exact = [
        "/applications",
        "/usr",
        "/usr/local",
        "/opt",
        "/bin",
        "/sbin",
        "/etc",
        "/var",
        "/library",
        "/system",
    ];
    if protected_exact.contains(&lower.as_str()) {
        return true;
    }
    // Protect core Windows directories on any drive letter (`C:\Windows`, `D:\Program Files`, etc.).
    if lower.len() >= 3
        && lower.as_bytes()[0].is_ascii_alphabetic()
        && lower.as_bytes()[1] == b':'
        && lower.as_bytes()[2] == b'/'
    {
        let drive_rel = &lower[3..];
        if matches!(
            drive_rel,
            "program files" | "program files (x86)" | "programdata" | "windows"
        ) || drive_rel.starts_with("windows/")
        {
            return true;
        }
    }
    if broomie_platform::is_real_home_dir(&paths.home)
        && let Some(sysroot) = std::env::var_os("SystemRoot")
    {
        let sr_str = norm_slashes(Path::new(&sysroot));
        let sr_lower = sr_str.to_ascii_lowercase();
        if !sr_lower.is_empty() && (lower == sr_lower || lower.starts_with(&format!("{sr_lower}/")))
        {
            return true;
        }
    }

    let personal_subdirs = [
        "Documents",
        "Desktop",
        "Downloads",
        "Pictures",
        "Movies",
        "Music",
        "Videos",
        "OneDrive",
    ];
    for sub in personal_subdirs {
        let dir = paths.home.join(sub);
        let dir_str = norm_slashes(&dir);
        let dir_lower = dir_str.to_ascii_lowercase();
        if same_or_parent(&path_str, &lower, &dir_str, &dir_lower) {
            return true;
        }
    }

    let protected_home_roots = [
        paths.home.join("Applications"),
        paths.home.join("Library"),
        paths.home.join("AppData"),
        paths.home.join("AppData/Roaming"),
        paths.home.join("AppData/Local"),
        paths.home.join("AppData/LocalLow"),
        paths.home.join(".config"),
        paths.home.join(".cache"),
        paths.home.join(".local"),
        paths.home.join(".local/share"),
        paths.home.join(".local/state"),
    ];
    protected_home_roots.iter().any(|r| {
        let r_str = norm_slashes(r);
        if case_insensitive {
            lower == r_str.to_ascii_lowercase()
        } else {
            path_str == r_str
        }
    })
}

fn derive_forced_target_name(target_dir_or_name: &Path) -> Option<String> {
    let raw = target_dir_or_name
        .file_name()
        .and_then(|n| n.to_str())
        .or_else(|| target_dir_or_name.to_str())?
        .trim();
    if raw.is_empty() || raw == "." || raw == ".." {
        return None;
    }
    let stripped = strip_bundle_entry_suffix(raw);
    let name = if stripped.is_empty() { raw } else { stripped }.trim();
    if name.len() < 2 {
        return None;
    }
    Some(name.to_string())
}

/// Discovers remnants for a broken, partially uninstalled, or unregistered application given either
/// an installation folder/bundle path or an application name.
///
/// Matches config, cache, data, log, and LaunchAgent remnants while preserving sibling protection,
/// and includes `target_dir_or_name` itself when it exists on disk as a non-protected app target.
#[must_use]
pub fn find_forced_uninstall_remnants(
    target_dir_or_name: &Path,
    paths: &StandardPaths,
    installed: &[InstalledApp],
) -> Vec<AppRemnant> {
    let Some(app_name) = derive_forced_target_name(target_dir_or_name) else {
        return Vec::new();
    };

    let mut remnants = find_app_remnants(paths, installed, Some(&app_name)).unwrap_or_default();
    let mut seen_paths: HashSet<std::path::PathBuf> =
        remnants.iter().map(|r| r.path.clone()).collect();

    if std::fs::symlink_metadata(target_dir_or_name).is_ok_and(|m| !m.file_type().is_symlink())
        && !is_protected_parent_or_personal_dir(target_dir_or_name, paths)
        && !seen_paths.contains(target_dir_or_name)
    {
        let target_norm = normalize_token(&app_name);
        let owned_by_other_installed = installed.iter().any(|app| {
            let same_install = app
                .install_path
                .as_deref()
                .is_some_and(|p| p == target_dir_or_name);
            !same_install
                && (normalize_token(&app.name) == target_norm
                    || normalize_token(&app.identifier) == target_norm)
        });

        if !owned_by_other_installed {
            seen_paths.insert(target_dir_or_name.to_path_buf());
            remnants.push(AppRemnant {
                app_name,
                path: target_dir_or_name.to_path_buf(),
                size_bytes: entry_size_bytes(target_dir_or_name),
                kind: RemnantKind::Data,
            });
        }
    }

    remnants.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    remnants
}

fn path_overlaps_install_root(remnant_path: &Path, install_path: &Path) -> bool {
    if remnant_path == install_path
        || remnant_path.starts_with(install_path)
        || install_path.starts_with(remnant_path)
    {
        return true;
    }
    if let (Ok(r_can), Ok(i_can)) = (
        std::fs::canonicalize(remnant_path),
        std::fs::canonicalize(install_path),
    ) {
        return r_can == i_can || r_can.starts_with(&i_can) || i_can.starts_with(&r_can);
    }
    false
}

fn is_application_binary_or_bundle(path: &Path) -> bool {
    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if lower.ends_with(".app")
        || lower.ends_with(".exe")
        || lower.ends_with(".appimage")
        || lower.ends_with(".msi")
    {
        return true;
    }
    lower.starts_with("/applications/")
        || lower.starts_with("/usr/")
        || lower.starts_with("/opt/")
        || lower.contains("/program files/")
        || lower.contains("/program files (x86)/")
}

/// Finds user-level Preferences, Caches, Logs, and SavedState remnants for an app factory reset,
/// strictly excluding the application binary/bundle itself, system-scoped paths, LaunchAgents, and
/// personal documents or user databases.
#[must_use]
pub fn find_app_factory_reset_remnants(
    app: &InstalledApp,
    paths: &StandardPaths,
) -> Vec<AppRemnant> {
    let installed_slice = std::slice::from_ref(app);
    let mut candidates =
        find_app_remnants(paths, installed_slice, Some(&app.name)).unwrap_or_default();

    if !app.identifier.trim().is_empty() && !app.identifier.eq_ignore_ascii_case(&app.name) {
        let by_id =
            find_app_remnants(paths, installed_slice, Some(&app.identifier)).unwrap_or_default();
        candidates.extend(by_id);
    }

    let mut seen_paths = HashSet::new();
    let mut reset_remnants = Vec::new();
    for remnant in candidates {
        if !seen_paths.insert(remnant.path.clone()) {
            continue;
        }
        if remnant.is_system_scoped() || remnant.kind == RemnantKind::LaunchAgent {
            continue;
        }
        if is_protected_parent_or_personal_dir(&remnant.path, paths) {
            continue;
        }
        if is_application_binary_or_bundle(&remnant.path) {
            continue;
        }
        if app
            .install_path
            .as_deref()
            .is_some_and(|inst| path_overlaps_install_root(&remnant.path, inst))
        {
            continue;
        }
        if is_personal_user_data_remnant(&remnant.path, remnant.kind) {
            continue;
        }
        reset_remnants.push(remnant);
    }

    reset_remnants.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    reset_remnants
}

/// Discovers leftover config, cache, data, log, and LaunchAgent/LaunchDaemon files belonging to
/// `app` across OS locations while respecting sibling-app protections and excluding the app's own
/// primary installation path.
pub fn find_app_leftovers(
    paths: &StandardPaths,
    installed: &[InstalledApp],
    app: &InstalledApp,
) -> Result<Vec<AppRemnant>, AnalyzerError> {
    let mut effective_installed = installed.to_vec();
    if !effective_installed
        .iter()
        .any(|a| a.identifier.eq_ignore_ascii_case(&app.identifier))
    {
        effective_installed.push(app.clone());
    }

    let mut candidates = find_app_remnants(paths, &effective_installed, Some(&app.identifier))?;
    if !app.name.trim().is_empty() && !app.name.eq_ignore_ascii_case(&app.identifier) {
        candidates.extend(find_app_remnants(
            paths,
            &effective_installed,
            Some(&app.name),
        )?);
    }

    let mut seen_paths = HashSet::new();
    let mut leftovers = Vec::new();
    for remnant in candidates {
        if !seen_paths.insert(remnant.path.clone()) {
            continue;
        }
        if is_protected_parent_or_personal_dir(&remnant.path, paths) {
            continue;
        }
        if app
            .install_path
            .as_deref()
            .is_some_and(|inst| path_overlaps_install_root(&remnant.path, inst))
        {
            continue;
        }
        leftovers.push(remnant);
    }

    leftovers.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(leftovers)
}
