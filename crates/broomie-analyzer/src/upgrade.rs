//! Universal 20+ package manager upgrade planner, Sparkle appcast discovery, supply-chain
//! cooldown & pinning policy, and machine bundle export/diff.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::time::Duration;

use broomie_platform::{
    OsKind, PlatformProfile, StandardPaths, is_real_home_dir, run_command_bounded_os_with_cancel,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;
use crate::outdated::{
    OutdatedPackageMeta, OutdatedReport, binary_exists_in_path, collect_outdated_packages_with_meta,
};
use crate::uninstaller::extract_plist_string;

const BUNDLE_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const BUNDLE_PROBE_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Discovered macOS `.app` bundle advertising a Sparkle `SUFeedURL` appcast feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkleAppInfo {
    /// Human-readable application name (`CFBundleDisplayName` / `CFBundleName` / stem).
    pub app_name: String,
    /// Optional bundle identifier (`CFBundleIdentifier`).
    pub bundle_id: Option<String>,
    /// Currently installed bundle version (`CFBundleShortVersionString` / `CFBundleVersion`).
    pub current_version: String,
    /// Sparkle appcast RSS/XML feed URL (`SUFeedURL`).
    pub feed_url: String,
    /// Path to the `.app` bundle on disk.
    pub app_path: PathBuf,
}

/// SemVer bump bucket classifying the magnitude of a version upgrade.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
pub enum UpgradeSemverBucket {
    /// Bugfix / patch increment (`x.y.Z` or pre-release graduation).
    Patch,
    /// Backwards-compatible feature increment (`x.Y.z`).
    Minor,
    /// Breaking / major version increment (`X.y.z`).
    Major,
    /// Non-SemVer, CalVer, commit hash, or unparsable version pair.
    #[default]
    Unknown,
}

fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let no_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, has_prerelease) = match no_build.split_once('-') {
        Some((c, pre)) if !pre.trim().is_empty() => (c, true),
        _ => (no_build, false),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return None;
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = if parts.len() == 3 {
        parts[2].parse::<u64>().ok()?
    } else {
        0
    };
    Some((major, minor, patch, has_prerelease))
}

/// Classifies an upgrade from `current` to `latest` into [`UpgradeSemverBucket`].
#[must_use]
pub fn classify_semver_upgrade(current: &str, latest: &str) -> UpgradeSemverBucket {
    let (Some(cur), Some(lat)) = (parse_semver_triple(current), parse_semver_triple(latest)) else {
        return UpgradeSemverBucket::Unknown;
    };

    if lat.0 > cur.0 {
        UpgradeSemverBucket::Major
    } else if lat.0 < cur.0 {
        UpgradeSemverBucket::Unknown
    } else if lat.1 > cur.1 {
        UpgradeSemverBucket::Minor
    } else if lat.1 < cur.1 {
        UpgradeSemverBucket::Unknown
    } else if lat.2 > cur.2 || (lat.2 == cur.2 && cur.3 && !lat.3) {
        UpgradeSemverBucket::Patch
    } else {
        UpgradeSemverBucket::Unknown
    }
}

/// Candidate upgrade item across any supported package manager or Sparkle appcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniversalUpgradeCandidate {
    /// Manager identifier (e.g. `"brew"`, `"pacman"`, `"winget"`, `"sparkle"`).
    pub manager: String,
    /// Package or application identifier.
    pub name: String,
    /// Currently installed version.
    pub current_version: String,
    /// Latest available version.
    pub latest_version: String,
    /// Display-friendly command suggestion.
    pub update_command: String,
    /// Direct non-shell `argv` for executing the upgrade safely without shell interpolation.
    pub argv: Vec<String>,
    /// Release timestamp if available (used for supply-chain cooldown checks).
    pub released_at: Option<DateTime<Utc>>,
    /// Release notes URL if provided by the feed or manager.
    pub release_notes_url: Option<String>,
    /// Optional sanitized inline release notes excerpt (parsed from Sparkle/GitHub).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
    /// Whether executing this upgrade normally requires administrator/root elevation.
    pub requires_elevation: bool,
    /// Classified SemVer bump magnitude (`Patch`, `Minor`, `Major`, or `Unknown`).
    #[serde(default)]
    pub semver_bucket: UpgradeSemverBucket,
}

/// Policy controlling universal upgrade planning (pinning, supply-chain cooldown, filtering).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePolicy {
    /// Package names (`"ripgrep"`) or scoped specs (`"brew:ripgrep"`) excluded from upgrades.
    #[serde(default)]
    pub pinned_packages: Vec<String>,
    /// Minimum days since `released_at` required before an update becomes eligible.
    #[serde(default)]
    pub min_release_age_days: u32,
    /// Whether callers should create a pre-upgrade snapshot/checkpoint before applying updates.
    #[serde(default)]
    pub pre_upgrade_snapshot: bool,
    /// Optional allow-list of manager IDs; empty means all managers are eligible.
    #[serde(default)]
    pub included_managers: Vec<String>,
    /// Manager IDs explicitly excluded from upgrades.
    #[serde(default)]
    pub excluded_managers: Vec<String>,
    /// Per-package skipped versions (`"manager:name"` or `"name"` -> `"version"`).
    #[serde(default)]
    pub skipped_versions: BTreeMap<String, String>,
    /// When `true`, include versions listed in `skipped_versions` as eligible (`--include-skipped`).
    #[serde(default)]
    pub include_skipped: bool,
}

/// Planning decision for a [`UniversalUpgradeCandidate`] under an [`UpgradePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradeDecision {
    /// Eligible for non-interactive upgrade execution.
    Ready,
    /// Skipped because the package matches `pinned_packages`.
    SkippedPinned,
    /// Skipped because this specific `latest_version` was marked "Skip this version".
    SkippedVersion {
        /// The skipped version string.
        skipped_version: String,
    },
    /// Skipped because the release is newer than `required_days` supply-chain cooldown.
    SkippedCooldown {
        /// Age of the release in whole days.
        age_days: u64,
        /// Required cooldown age in days from policy.
        required_days: u32,
    },
    /// Skipped because the manager is filtered out by `included_managers` or `excluded_managers`.
    SkippedFiltered,
    /// Cannot be upgraded headlessly (e.g., Sparkle GUI download or requires elevation).
    ManualOnly {
        /// Reason why automated headless execution is skipped.
        reason: String,
    },
}

/// Single candidate paired with its [`UpgradeDecision`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePlanItem {
    /// Candidate package or app update.
    pub candidate: UniversalUpgradeCandidate,
    /// Policy evaluation decision.
    pub decision: UpgradeDecision,
}

/// Complete universal upgrade plan with summary counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePlan {
    /// Timestamp when the plan was generated.
    pub generated_at: DateTime<Utc>,
    /// Policy used to evaluate candidates.
    pub policy: UpgradePolicy,
    /// Package managers probed while collecting candidates.
    pub checked_managers: Vec<String>,
    /// Evaluated upgrade items.
    pub items: Vec<UpgradePlanItem>,
    /// Number of items with [`UpgradeDecision::Ready`].
    pub ready_count: usize,
    /// Number of items with [`UpgradeDecision::SkippedPinned`].
    pub skipped_pinned_count: usize,
    /// Number of items with [`UpgradeDecision::SkippedVersion`].
    #[serde(default)]
    pub skipped_version_count: usize,
    /// Number of items with [`UpgradeDecision::SkippedCooldown`].
    pub skipped_cooldown_count: usize,
    /// Number of items with [`UpgradeDecision::ManualOnly`].
    pub manual_only_count: usize,
}

/// Scans `dirs` for macOS `.app` bundles containing `Contents/Info.plist` with a Sparkle
/// `SUFeedURL` entry.
#[must_use]
pub fn discover_sparkle_apps_in_dirs(dirs: &[PathBuf]) -> Vec<SparkleAppInfo> {
    let mut apps = Vec::new();
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let app_path = entry.path();
            if app_path.extension().and_then(|e| e.to_str()) != Some("app") || !app_path.is_dir() {
                continue;
            }
            let plist_path = app_path.join("Contents").join("Info.plist");
            let Ok(plist_meta) = std::fs::symlink_metadata(&plist_path) else {
                continue;
            };
            if plist_meta.file_type().is_symlink()
                || !plist_meta.is_file()
                || plist_meta.len() > 1024 * 1024
            {
                continue;
            }
            let Ok(content) = std::fs::read_to_string(&plist_path) else {
                continue;
            };
            let Some(feed_url) = extract_plist_string(&content, "SUFeedURL")
                .and_then(|u| validate_safe_public_https_url(&u))
            else {
                continue;
            };
            let Some(current_version) =
                extract_plist_string(&content, "CFBundleShortVersionString")
                    .or_else(|| extract_plist_string(&content, "CFBundleVersion"))
            else {
                continue;
            };
            let app_name = extract_plist_string(&content, "CFBundleDisplayName")
                .or_else(|| extract_plist_string(&content, "CFBundleName"))
                .or_else(|| {
                    app_path
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                })
                .unwrap_or_default();
            if app_name.is_empty() {
                continue;
            }
            let bundle_id = extract_plist_string(&content, "CFBundleIdentifier");
            apps.push(SparkleAppInfo {
                app_name,
                bundle_id,
                current_version,
                feed_url,
                app_path,
            });
        }
    }
    apps.sort_by(|a, b| {
        a.app_name
            .to_ascii_lowercase()
            .cmp(&b.app_name.to_ascii_lowercase())
            .then_with(|| a.app_path.cmp(&b.app_path))
    });
    apps
}

pub(crate) fn validate_safe_public_https_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() <= "https://".len() || !trimmed[..8].eq_ignore_ascii_case("https://") {
        return None;
    }
    let after_scheme = &trimmed[8..];
    if trimmed.chars().any(|ch| {
        ch.is_control()
            || ch.is_whitespace()
            || matches!(ch, '"' | '\'' | '`' | '$' | '\\' | '<' | '>' | ';' | '|')
    }) {
        return None;
    }

    let authority = after_scheme.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let host_raw = if let Some(after_open) = authority.strip_prefix('[') {
        let end = after_open.find(']')?;
        let rest = &after_open[end + 1..];
        if !rest.is_empty()
            && !rest
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        {
            return None;
        }
        &after_open[..end]
    } else if let Some((h, port)) = authority.rsplit_once(':')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
    {
        h
    } else {
        authority
    };

    let host_clean = host_raw.trim_end_matches('.');
    if host_clean.is_empty() {
        return None;
    }
    let host_lower = host_clean.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return None;
    }

    let is_disallowed_ipv4 = |ip4: std::net::Ipv4Addr| -> bool {
        let o = ip4.octets();
        ip4.is_loopback()
            || ip4.is_private()
            || ip4.is_link_local()
            || ip4.is_unspecified()
            || ip4.is_broadcast()
            || ip4.is_multicast()
            || (o[0] == 100 && (64..=127).contains(&o[1]))
    };

    if let Ok(ip4) = host_clean.parse::<std::net::Ipv4Addr>()
        && is_disallowed_ipv4(ip4)
    {
        return None;
    }
    if let Ok(ip6) = host_clean.parse::<std::net::Ipv6Addr>() {
        let seg0 = ip6.segments()[0];
        let is_ula = (seg0 & 0xfe00) == 0xfc00;
        let is_ll = (seg0 & 0xffc0) == 0xfe80;
        if ip6.is_loopback()
            || ip6.is_unspecified()
            || ip6.is_multicast()
            || is_ula
            || is_ll
            || ip6.to_ipv4_mapped().is_some_and(is_disallowed_ipv4)
        {
            return None;
        }
    }

    Some(format!("https://{after_scheme}"))
}

fn unescape_xml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after = &rest[amp_idx..];
        if let Some(s) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = s;
        } else if let Some(s) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = s;
        } else if let Some(s) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = s;
        } else if let Some(s) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = s;
        } else if let Some(s) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = s;
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn extract_xml_tag_text(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start_idx = block.find(&open)?;
    let after_open_name = &block[start_idx + open.len()..];
    // Ensure we matched the exact tag name (followed by '>' or whitespace).
    let first_ch = after_open_name.chars().next()?;
    if first_ch != '>' && !first_ch.is_whitespace() {
        return None;
    }
    let gt_rel = after_open_name.find('>')?;
    let content_start = &after_open_name[gt_rel + 1..];
    let close = format!("</{tag}>");
    let end_rel = content_start.find(&close)?;
    let val = content_start[..end_rel].trim();
    if val.is_empty() {
        None
    } else {
        Some(unescape_xml(val))
    }
}

fn extract_xml_attr(tag_fragment: &str, attr_name: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{attr_name}={quote}");
        let mut search_from = 0usize;
        while let Some(rel_idx) = tag_fragment[search_from..].find(&needle) {
            let idx = search_from + rel_idx;
            let boundary_ok = idx == 0
                || tag_fragment[..idx]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace);
            if boundary_ok {
                let rest = &tag_fragment[idx + needle.len()..];
                if let Some(end) = rest.find(quote) {
                    let val = rest[..end].trim();
                    if !val.is_empty() {
                        return Some(unescape_xml(val));
                    }
                }
            }
            search_from = idx + 1;
        }
    }
    None
}

fn extract_enclosure_tag(block: &str) -> Option<&str> {
    let mut search_from = 0usize;
    while let Some(rel_idx) = block[search_from..].find("<enclosure") {
        let idx = search_from + rel_idx;
        let rest = &block[idx..];
        let next_ch = rest["<enclosure".len()..].chars().next();
        if next_ch.is_some_and(|c| c.is_whitespace() || c == '>' || c == '/') {
            let end = rest.find('>')?;
            return Some(&rest[..=end]);
        }
        search_from = idx + "<enclosure".len();
    }
    None
}

fn parse_appcast_pub_date(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc2822(raw.trim()) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw.trim()) {
        return Some(dt.with_timezone(&Utc));
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
enum VerToken<'a> {
    Num(u64),
    Text(&'a str),
}

fn tokenize_version(v: &str) -> Vec<VerToken<'_>> {
    let trimmed = v.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split('+').next().unwrap_or(trimmed);
    let mut tokens = Vec::new();
    for seg in core.split(['.', '-', '_']) {
        if seg.is_empty() {
            continue;
        }
        if let Ok(n) = seg.parse::<u64>() {
            tokens.push(VerToken::Num(n));
        } else {
            tokens.push(VerToken::Text(seg));
        }
    }
    tokens
}

fn compare_versions(a: &str, b: &str) -> Ordering {
    let ta = tokenize_version(a);
    let tb = tokenize_version(b);
    let max_len = ta.len().max(tb.len());
    for i in 0..max_len {
        match (ta.get(i), tb.get(i)) {
            (Some(VerToken::Num(na)), Some(VerToken::Num(nb))) => {
                let ord = na.cmp(nb);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(VerToken::Text(sa)), Some(VerToken::Text(sb))) => {
                let ord = sa.to_ascii_lowercase().cmp(&sb.to_ascii_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            // Numeric segment outranks pre-release text segment (e.g. 2.0.0 > 2.0.0-beta).
            (Some(VerToken::Num(_)), Some(VerToken::Text(_))) => return Ordering::Greater,
            (Some(VerToken::Text(_)), Some(VerToken::Num(_))) => return Ordering::Less,
            (Some(VerToken::Num(n)), None) => {
                if *n != 0 {
                    return Ordering::Greater;
                }
            }
            (None, Some(VerToken::Num(n))) => {
                if *n != 0 {
                    return Ordering::Less;
                }
            }
            // Having an extra pre-release text tag is lower than the bare version (e.g. 1.0-rc1 < 1.0).
            (Some(VerToken::Text(_)), None) => return Ordering::Less,
            (None, Some(VerToken::Text(_))) => return Ordering::Greater,
            (None, None) => break,
        }
    }
    Ordering::Equal
}

struct ParsedAppcastItem {
    version: String,
    released_at: Option<DateTime<Utc>>,
    release_notes_url: Option<String>,
    release_notes: Option<String>,
    download_url: String,
}

/// Sanitizes Sparkle `<description>` HTML/CDATA or GitHub release-note markdown into a compact
/// plain-text excerpt (`<= 1500` chars) safe for inline UI display.
#[must_use]
pub fn sanitize_release_notes_text(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_string();
    if let Some(inner) = s
        .strip_prefix("<![CDATA[")
        .and_then(|r| r.strip_suffix("]]>"))
    {
        s = inner.trim().to_string();
    }
    s = unescape_xml(&s);
    // Replace common block/break HTML tags with newlines, strip remaining HTML tags cleanly.
    for tag in [
        "<br>", "<br/>", "<br />", "</p>", "</li>", "</h1>", "</h2>", "</h3>", "</h4>",
    ] {
        s = s.replace(tag, "\n");
        s = s.replace(&tag.to_ascii_uppercase(), "\n");
    }
    s = s.replace("<li>", "• ").replace("<LI>", "• ");
    let mut plain = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        if ch == '<' {
            in_tag = true;
            continue;
        }
        if ch == '>' {
            in_tag = false;
            continue;
        }
        if !in_tag && !ch.is_control() || ch == '\n' {
            plain.push(ch);
        }
    }
    let lines: Vec<String> = plain
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    if lines.is_empty() {
        return None;
    }
    let joined = lines.join("\n");
    let max_chars = 1500usize;
    if joined.chars().count() <= max_chars {
        Some(joined)
    } else {
        let truncated: String = joined.chars().take(max_chars - 1).collect();
        Some(format!("{truncated}…"))
    }
}

/// Parses a GitHub Releases API JSON response (`tag_name`, `html_url`, `body`) into
/// `(tag_name, release_notes_url, sanitized_notes_excerpt)`.
#[must_use]
pub fn parse_github_release_notes_json(
    raw: &str,
) -> Option<(Option<String>, Option<String>, Option<String>)> {
    let val: serde_json::Value = serde_json::from_str(raw.trim()).ok()?;
    let obj = val.as_object()?;
    let tag = obj
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let url = obj
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .and_then(validate_safe_public_https_url);
    let body = obj
        .get("body")
        .and_then(serde_json::Value::as_str)
        .and_then(sanitize_release_notes_text);
    if tag.is_none() && url.is_none() && body.is_none() {
        None
    } else {
        Some((tag, url, body))
    }
}

/// Normalizes a package version string for per-package skip comparison (trims and drops leading `v`).
#[must_use]
pub fn normalize_version_for_skip(raw: &str) -> String {
    raw.trim().trim_start_matches(['v', 'V']).trim().to_string()
}

/// Canonical key `"manager:name"` (lowercase) used for per-package skipped versions.
#[must_use]
pub fn package_skip_key(manager: &str, name: &str) -> String {
    format!(
        "{}:{}",
        manager.trim().to_ascii_lowercase(),
        name.trim().to_ascii_lowercase()
    )
}

/// Returns `true` when `(manager, name)` has `latest_version` recorded in `skipped_versions`.
#[must_use]
pub fn is_package_version_skipped(
    skipped_versions: &BTreeMap<String, String>,
    manager: &str,
    name: &str,
    latest_version: &str,
) -> bool {
    let latest_norm = normalize_version_for_skip(latest_version);
    if latest_norm.is_empty() {
        return false;
    }
    let scoped = package_skip_key(manager, name);
    let unscoped = name.trim().to_ascii_lowercase();
    for (k, ver) in skipped_versions {
        let kl = k.trim().to_ascii_lowercase();
        if (kl == scoped || kl == unscoped)
            && normalize_version_for_skip(ver).eq_ignore_ascii_case(&latest_norm)
        {
            return true;
        }
    }
    false
}

/// Parses a Sparkle Appcast RSS/XML feed string without performing any network I/O and returns
/// the newest upgrade candidate strictly newer than `app.current_version`, if any.
#[must_use]
pub fn parse_sparkle_appcast_xml(
    app: &SparkleAppInfo,
    xml: &str,
) -> Option<UniversalUpgradeCandidate> {
    let mut best: Option<ParsedAppcastItem> = None;
    let mut cursor = xml;

    while let Some(item_start) = cursor.find("<item") {
        let after_start = &cursor[item_start..];
        let Some(next_ch) = after_start["<item".len()..].chars().next() else {
            break;
        };
        if next_ch != '>' && !next_ch.is_whitespace() {
            cursor = &after_start["<item".len()..];
            continue;
        }
        let Some(gt_pos) = after_start.find('>') else {
            break;
        };
        let Some(item_end_rel) = after_start.find("</item>") else {
            break;
        };
        if gt_pos + 1 > item_end_rel {
            break;
        }
        let block = &after_start[gt_pos + 1..item_end_rel];
        cursor = &after_start[item_end_rel + "</item>".len()..];

        let enclosure = extract_enclosure_tag(block);
        let version = extract_xml_tag_text(block, "sparkle:shortVersionString")
            .or_else(|| enclosure.and_then(|e| extract_xml_attr(e, "sparkle:shortVersionString")))
            .or_else(|| extract_xml_tag_text(block, "sparkle:version"))
            .or_else(|| enclosure.and_then(|e| extract_xml_attr(e, "sparkle:version")));

        let Some(latest_version) = version else {
            continue;
        };

        if compare_versions(&latest_version, &app.current_version) != Ordering::Greater {
            continue;
        }

        let released_at =
            extract_xml_tag_text(block, "pubDate").and_then(|d| parse_appcast_pub_date(&d));
        let release_notes_url = extract_xml_tag_text(block, "sparkle:releaseNotesLink")
            .and_then(|u| validate_safe_public_https_url(&u));
        let release_notes = extract_xml_tag_text(block, "description")
            .and_then(|d| sanitize_release_notes_text(&d));
        let raw_download_url = enclosure
            .and_then(|e| extract_xml_attr(e, "url"))
            .or_else(|| extract_xml_tag_text(block, "link"))
            .unwrap_or_else(|| app.feed_url.clone());
        let Some(download_url) = validate_safe_public_https_url(&raw_download_url) else {
            continue;
        };

        let replace = match &best {
            None => true,
            Some(cur) => compare_versions(&latest_version, &cur.version) == Ordering::Greater,
        };
        if replace {
            best = Some(ParsedAppcastItem {
                version: latest_version,
                released_at,
                release_notes_url,
                release_notes,
                download_url,
            });
        }
    }

    let item = best?;
    let semver_bucket = classify_semver_upgrade(&app.current_version, &item.version);
    Some(UniversalUpgradeCandidate {
        manager: "sparkle".to_string(),
        name: app.app_name.clone(),
        current_version: app.current_version.clone(),
        latest_version: item.version,
        update_command: format!("open -- {}", item.download_url),
        argv: Vec::new(),
        released_at: item.released_at,
        release_notes_url: item.release_notes_url,
        release_notes: item.release_notes,
        requires_elevation: false,
        semver_bucket,
    })
}

/// Validates that `name` is safe to pass directly in a non-shell `argv` without flag or shell
/// metacharacter injection.
#[must_use]
pub fn validate_safe_package_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('-')
        || name.ends_with('-')
        || name.starts_with('/')
        || name.contains("..")
        || name.contains("://")
    {
        return false;
    }
    if name.contains('@') {
        let valid_scoped =
            name.starts_with('@') && name[1..].contains('/') && !name[1..].contains('@');
        if !valid_scoped {
            return false;
        }
    }
    name.chars().all(|ch| {
        !ch.is_whitespace()
            && !ch.is_control()
            && !matches!(
                ch,
                ';' | '&'
                    | '|'
                    | '$'
                    | '`'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '"'
                    | '\''
                    | '\\'
                    | '*'
                    | '?'
                    | '!'
                    | '~'
                    | '#'
                    | '='
                    | '%'
                    | '^'
                    | ','
            )
    })
}

/// Builds a direct, shell-free `argv` for upgrading `name` with `manager`.
///
/// Returns `None` if `name` fails [`validate_safe_package_name`] or if `manager` requires manual
/// GUI/installer handling (e.g. `"sparkle"`).
#[must_use]
pub fn build_upgrade_command_argv(
    manager: &str,
    name: &str,
    update_command_hint: &str,
) -> Option<Vec<String>> {
    if !validate_safe_package_name(name) {
        return None;
    }

    let args: Vec<String> = match manager.to_ascii_lowercase().as_str() {
        "brew" => {
            if update_command_hint.contains("--cask") {
                vec![
                    "brew".into(),
                    "upgrade".into(),
                    "--cask".into(),
                    name.into(),
                ]
            } else {
                vec!["brew".into(), "upgrade".into(), name.into()]
            }
        }
        "mas" => vec!["mas".into(), "upgrade".into(), name.into()],
        "sparkle" => return None,
        "winget" => vec![
            "winget".into(),
            "upgrade".into(),
            "--id".into(),
            name.into(),
            "--silent".into(),
            "--accept-package-agreements".into(),
            "--accept-source-agreements".into(),
        ],
        "scoop" => vec!["scoop".into(), "update".into(), name.into()],
        "choco" => vec!["choco".into(), "upgrade".into(), name.into(), "-y".into()],
        "pacman" => vec![
            "pacman".into(),
            "-S".into(),
            "--noconfirm".into(),
            name.into(),
        ],
        "apt" => vec![
            "apt-get".into(),
            "install".into(),
            "--only-upgrade".into(),
            "-y".into(),
            name.into(),
        ],
        "dnf" => vec!["dnf".into(), "upgrade".into(), "-y".into(), name.into()],
        "flatpak" => vec!["flatpak".into(), "update".into(), "-y".into(), name.into()],
        "snap" => vec!["snap".into(), "refresh".into(), name.into()],
        "nix" => vec!["nix-env".into(), "-u".into(), name.into()],
        "cargo" => vec!["cargo".into(), "install-update".into(), name.into()],
        "rustup" => {
            if name.eq_ignore_ascii_case("rustup") || update_command_hint.contains("self update") {
                vec!["rustup".into(), "self".into(), "update".into()]
            } else {
                vec!["rustup".into(), "update".into(), name.into()]
            }
        }
        "uv" => {
            if update_command_hint.contains("uv tool") {
                vec!["uv".into(), "tool".into(), "upgrade".into(), name.into()]
            } else {
                vec![
                    "uv".into(),
                    "pip".into(),
                    "install".into(),
                    "--upgrade".into(),
                    name.into(),
                ]
            }
        }
        "pip" => vec![
            "pip".into(),
            "install".into(),
            "--upgrade".into(),
            name.into(),
        ],
        "pipx" => vec!["pipx".into(), "upgrade".into(), name.into()],
        "npm" => vec![
            "npm".into(),
            "install".into(),
            "-g".into(),
            format!("{name}@latest"),
        ],
        "pnpm" => vec![
            "pnpm".into(),
            "update".into(),
            "-g".into(),
            "--latest".into(),
            name.into(),
        ],
        "yarn" => vec![
            "yarn".into(),
            "global".into(),
            "upgrade".into(),
            name.into(),
        ],
        "bun" => {
            if name.eq_ignore_ascii_case("bun") && update_command_hint.contains("bun upgrade") {
                vec!["bun".into(), "upgrade".into()]
            } else {
                vec![
                    "bun".into(),
                    "update".into(),
                    "-g".into(),
                    "--latest".into(),
                    name.into(),
                ]
            }
        }
        "go" => vec!["go".into(), "install".into(), format!("{name}@latest")],
        "deno" => {
            if name.eq_ignore_ascii_case("deno") {
                vec!["deno".into(), "upgrade".into()]
            } else {
                return None;
            }
        }
        "mise" => vec!["mise".into(), "upgrade".into(), name.into()],
        "gem" => vec!["gem".into(), "update".into(), name.into()],
        "composer" => vec![
            "composer".into(),
            "global".into(),
            "update".into(),
            name.into(),
        ],
        _ => return None,
    };

    Some(args)
}

fn is_pinned(policy: &UpgradePolicy, manager: &str, name: &str) -> bool {
    let scoped = format!("{manager}:{name}");
    policy.pinned_packages.iter().any(|pin| {
        let trimmed = pin.trim();
        trimmed.eq_ignore_ascii_case(name) || trimmed.eq_ignore_ascii_case(&scoped)
    })
}

fn evaluate_candidate_decision(
    candidate: &UniversalUpgradeCandidate,
    policy: &UpgradePolicy,
    now: DateTime<Utc>,
) -> UpgradeDecision {
    if (!policy.included_managers.is_empty()
        && !policy
            .included_managers
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&candidate.manager)))
        || policy
            .excluded_managers
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&candidate.manager))
    {
        return UpgradeDecision::SkippedFiltered;
    }

    if is_pinned(policy, &candidate.manager, &candidate.name) {
        return UpgradeDecision::SkippedPinned;
    }

    if !policy.include_skipped
        && is_package_version_skipped(
            &policy.skipped_versions,
            &candidate.manager,
            &candidate.name,
            &candidate.latest_version,
        )
    {
        return UpgradeDecision::SkippedVersion {
            skipped_version: candidate.latest_version.clone(),
        };
    }

    if policy.min_release_age_days > 0 {
        let Some(released_at) = candidate.released_at else {
            return UpgradeDecision::ManualOnly {
                reason: format!(
                    "release timestamp unavailable; cannot verify {}-day cooldown",
                    policy.min_release_age_days
                ),
            };
        };
        let age_days = now
            .signed_duration_since(released_at)
            .num_days()
            .max(0)
            .cast_unsigned();
        if age_days < u64::from(policy.min_release_age_days) {
            return UpgradeDecision::SkippedCooldown {
                age_days,
                required_days: policy.min_release_age_days,
            };
        }
    }

    if candidate.manager.eq_ignore_ascii_case("sparkle") {
        return UpgradeDecision::ManualOnly {
            reason: "Sparkle app updates must be downloaded and installed via the app updater"
                .to_string(),
        };
    }

    if candidate.requires_elevation {
        return UpgradeDecision::ManualOnly {
            reason: "Requires administrator/root elevation".to_string(),
        };
    }

    if candidate.argv.is_empty() {
        return UpgradeDecision::ManualOnly {
            reason: "No safe non-interactive upgrade command available".to_string(),
        };
    }

    UpgradeDecision::Ready
}

/// Evaluates `candidates` against `policy` at timestamp `now` to produce a deterministic [`UpgradePlan`].
#[must_use]
pub fn build_upgrade_plan(
    candidates: Vec<UniversalUpgradeCandidate>,
    checked_managers: Vec<String>,
    policy: &UpgradePolicy,
    now: DateTime<Utc>,
) -> UpgradePlan {
    let mut items = Vec::with_capacity(candidates.len());
    let mut ready_count = 0usize;
    let mut skipped_pinned_count = 0usize;
    let mut skipped_version_count = 0usize;
    let mut skipped_cooldown_count = 0usize;
    let mut manual_only_count = 0usize;

    for mut candidate in candidates {
        if candidate.semver_bucket == UpgradeSemverBucket::Unknown {
            candidate.semver_bucket =
                classify_semver_upgrade(&candidate.current_version, &candidate.latest_version);
        }
        let decision = evaluate_candidate_decision(&candidate, policy, now);
        match decision {
            UpgradeDecision::Ready => ready_count += 1,
            UpgradeDecision::SkippedPinned => skipped_pinned_count += 1,
            UpgradeDecision::SkippedVersion { .. } => skipped_version_count += 1,
            UpgradeDecision::SkippedCooldown { .. } => skipped_cooldown_count += 1,
            UpgradeDecision::ManualOnly { .. } => manual_only_count += 1,
            UpgradeDecision::SkippedFiltered => {}
        }

        items.push(UpgradePlanItem {
            candidate,
            decision,
        });
    }

    UpgradePlan {
        generated_at: now,
        policy: policy.clone(),
        checked_managers,
        items,
        ready_count,
        skipped_pinned_count,
        skipped_version_count,
        skipped_cooldown_count,
        manual_only_count,
    }
}

/// Builds a policy-evaluated [`UpgradePlan`] from a pre-collected [`OutdatedReport`] and its
/// accompanying [`OutdatedPackageMeta`] map, enforcing `min_release_age_days` cooldowns whenever
/// `released_at` timestamps are known.
#[must_use]
pub fn plan_universal_upgrade_with_meta(
    report: OutdatedReport,
    meta: &BTreeMap<(String, String), OutdatedPackageMeta>,
    policy: &UpgradePolicy,
    now: DateTime<Utc>,
) -> UpgradePlan {
    let candidates = report
        .packages
        .into_iter()
        .map(|pkg| {
            let pkg_meta = meta
                .get(&(pkg.manager.clone(), pkg.name.clone()))
                .or_else(|| {
                    meta.iter()
                        .find(|((m, n), _)| {
                            m.eq_ignore_ascii_case(&pkg.manager)
                                && n.eq_ignore_ascii_case(&pkg.name)
                        })
                        .map(|(_, v)| v)
                });
            let argv = build_upgrade_command_argv(&pkg.manager, &pkg.name, &pkg.update_command)
                .unwrap_or_default();
            let requires_elevation = matches!(
                pkg.manager.to_ascii_lowercase().as_str(),
                "pacman" | "apt" | "dnf" | "snap" | "choco"
            ) || pkg.update_command.starts_with("sudo ");
            let semver_bucket = classify_semver_upgrade(&pkg.current_version, &pkg.latest_version);
            UniversalUpgradeCandidate {
                manager: pkg.manager,
                name: pkg.name,
                current_version: pkg.current_version,
                latest_version: pkg.latest_version,
                update_command: pkg.update_command,
                argv,
                released_at: pkg_meta.and_then(|m| m.released_at),
                release_notes_url: pkg_meta.and_then(|m| m.release_notes_url.clone()),
                release_notes: pkg_meta.and_then(|m| m.release_notes.clone()),
                requires_elevation,
                semver_bucket,
            }
        })
        .collect();

    build_upgrade_plan(candidates, report.checked_managers, policy, now)
}

/// Probes detected package managers in read-only mode and evaluates `policy` into an [`UpgradePlan`].
#[must_use]
pub fn plan_universal_upgrades(
    profile: &PlatformProfile,
    policy: &UpgradePolicy,
    cancel: &CancellationToken,
) -> UpgradePlan {
    let (report, meta) = collect_outdated_packages_with_meta(
        profile,
        &policy.included_managers,
        &policy.excluded_managers,
        cancel,
    );
    plan_universal_upgrade_with_meta(report, &meta, policy, Utc::now())
}

/// An installed package entry captured inside a [`MachineBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePackageEntry {
    /// Package manager identifier (e.g. `"brew"`, `"pacman"`, `"cargo"`, `"pip"`).
    pub manager: String,
    /// Package identifier.
    pub name: String,
    /// Installed version string.
    pub version: String,
}

/// Declarative snapshot of installed packages and Sparkle apps for `broomie bundle export/diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineBundle {
    /// Bundle format schema version.
    pub schema_version: u32,
    /// UTC timestamp when the bundle was exported.
    pub exported_at: DateTime<Utc>,
    /// Operating system description.
    pub os: String,
    /// CPU architecture.
    pub arch: String,
    /// Hostname.
    pub hostname: String,
    /// Package managers successfully inventoried.
    pub managers: Vec<String>,
    /// Installed packages sorted by `(manager, name)`.
    pub packages: Vec<BundlePackageEntry>,
    /// Discovered Sparkle apps from `app_dirs`.
    pub sparkle_apps: Vec<SparkleAppInfo>,
}

/// Version change between a baseline and current [`MachineBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePackageChange {
    /// Package manager identifier.
    pub manager: String,
    /// Package identifier.
    pub name: String,
    /// Version in the baseline bundle.
    pub before_version: String,
    /// Version in the current bundle.
    pub after_version: String,
}

/// Structural diff comparing two [`MachineBundle`] snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineBundleDiff {
    /// Packages present in `current` but absent from `baseline`.
    pub added: Vec<BundlePackageEntry>,
    /// Packages present in `baseline` but absent from `current`.
    pub removed: Vec<BundlePackageEntry>,
    /// Packages present in both bundles with different versions.
    pub changed: Vec<BundlePackageChange>,
    /// Count of packages present in both bundles with identical versions.
    pub unchanged_count: usize,
}

fn format_os_label(os: &OsKind) -> String {
    match os {
        OsKind::Linux(distro) => format!("linux:{distro:?}").to_ascii_lowercase(),
        OsKind::MacOs { version } => format!("macos:{version}"),
        OsKind::Windows { build } => format!("windows:{build}"),
    }
}

fn parse_two_col_installed(raw: &str, manager: &str) -> Vec<BundlePackageEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let Some(name) = cols.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = cols.next().unwrap_or("").trim().to_string();
        entries.push(BundlePackageEntry {
            manager: manager.to_string(),
            name: name.to_string(),
            version,
        });
    }
    entries
}

fn parse_pip_installed_json(raw: &str, manager: &str) -> Vec<BundlePackageEntry> {
    let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(raw.trim())
    else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|item| {
            let name = item.get("name")?.as_str()?.trim().to_string();
            let version = item
                .get("version")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default()
                .to_string();
            (!name.is_empty()).then_some(BundlePackageEntry {
                manager: manager.to_string(),
                name,
                version,
            })
        })
        .collect()
}

fn parse_npm_installed_json(raw: &str) -> Vec<BundlePackageEntry> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
        return Vec::new();
    };
    let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    deps.iter()
        .map(|(name, meta)| BundlePackageEntry {
            manager: "npm".to_string(),
            name: name.clone(),
            version: meta
                .get("version")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default()
                .to_string(),
        })
        .collect()
}

fn parse_cargo_install_list(raw: &str) -> Vec<BundlePackageEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((name, rest)) = trimmed.split_once(" v") {
            let version = rest.trim().trim_end_matches(':').trim().to_string();
            if !name.trim().is_empty() {
                entries.push(BundlePackageEntry {
                    manager: "cargo".to_string(),
                    name: name.trim().to_string(),
                    version,
                });
            }
        }
    }
    entries
}

struct BundleProbeSpec {
    id: &'static str,
    bin: &'static str,
    args: &'static [&'static str],
    parser: fn(&str) -> Vec<BundlePackageEntry>,
}

fn parse_brew_installed(raw: &str) -> Vec<BundlePackageEntry> {
    parse_two_col_installed(raw, "brew")
}
fn parse_pacman_installed(raw: &str) -> Vec<BundlePackageEntry> {
    parse_two_col_installed(raw, "pacman")
}
fn parse_apt_installed(raw: &str) -> Vec<BundlePackageEntry> {
    parse_two_col_installed(raw, "apt")
}
fn parse_dnf_installed(raw: &str) -> Vec<BundlePackageEntry> {
    parse_two_col_installed(raw, "dnf")
}
fn parse_flatpak_installed(raw: &str) -> Vec<BundlePackageEntry> {
    parse_two_col_installed(raw, "flatpak")
}
fn parse_pip_installed(raw: &str) -> Vec<BundlePackageEntry> {
    parse_pip_installed_json(raw, "pip")
}
fn parse_uv_installed(raw: &str) -> Vec<BundlePackageEntry> {
    parse_pip_installed_json(raw, "uv")
}

const BUNDLE_PROBES: &[BundleProbeSpec] = &[
    BundleProbeSpec {
        id: "brew",
        bin: "brew",
        args: &["list", "--versions"],
        parser: parse_brew_installed,
    },
    BundleProbeSpec {
        id: "pacman",
        bin: "pacman",
        args: &["-Q"],
        parser: parse_pacman_installed,
    },
    BundleProbeSpec {
        id: "apt",
        bin: "dpkg-query",
        args: &["-W", "-f=${Package}\t${Version}\n"],
        parser: parse_apt_installed,
    },
    BundleProbeSpec {
        id: "dnf",
        bin: "rpm",
        args: &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
        parser: parse_dnf_installed,
    },
    BundleProbeSpec {
        id: "flatpak",
        bin: "flatpak",
        args: &["list", "--app", "--columns=application,version"],
        parser: parse_flatpak_installed,
    },
    BundleProbeSpec {
        id: "cargo",
        bin: "cargo",
        args: &["install", "--list"],
        parser: parse_cargo_install_list,
    },
    BundleProbeSpec {
        id: "pip",
        bin: "pip",
        args: &["list", "--format=json"],
        parser: parse_pip_installed,
    },
    BundleProbeSpec {
        id: "uv",
        bin: "uv",
        args: &["pip", "list", "--format=json"],
        parser: parse_uv_installed,
    },
    BundleProbeSpec {
        id: "npm",
        bin: "npm",
        args: &["list", "-g", "--depth=0", "--json"],
        parser: parse_npm_installed_json,
    },
];

/// Exports a declarative [`MachineBundle`] of installed packages and Sparkle apps.
///
/// Uses bounded read-only local queries (no network access) and honors `cancel`.
#[must_use]
pub fn export_machine_bundle(
    profile: &PlatformProfile,
    app_dirs: &[PathBuf],
    cancel: &CancellationToken,
) -> MachineBundle {
    let os = format_os_label(&profile.os);
    let arch = profile.arch.clone();
    let hostname = profile.hostname.clone();

    if cancel.is_cancelled() {
        return MachineBundle {
            schema_version: 1,
            exported_at: Utc::now(),
            os,
            arch,
            hostname,
            managers: Vec::new(),
            packages: Vec::new(),
            sparkle_apps: Vec::new(),
        };
    }

    let sparkle_apps = discover_sparkle_apps_in_dirs(app_dirs);

    let active: Vec<&BundleProbeSpec> = BUNDLE_PROBES
        .iter()
        .filter(|spec| binary_exists_in_path(spec.bin))
        .collect();

    let results: Vec<(&'static str, Vec<BundlePackageEntry>)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(active.len());
        for spec in active {
            handles.push(s.spawn(move || {
                if cancel.is_cancelled() {
                    return None;
                }
                let os_args: Vec<&OsStr> = spec.args.iter().map(OsStr::new).collect();
                let out = run_command_bounded_os_with_cancel(
                    spec.bin,
                    &os_args,
                    &[],
                    None,
                    BUNDLE_PROBE_TIMEOUT,
                    BUNDLE_PROBE_MAX_BYTES,
                    Some(&|| cancel.is_cancelled()),
                )
                .ok()?;
                if cancel.is_cancelled() || !out.status.success() {
                    return None;
                }
                let text = String::from_utf8_lossy(&out.stdout);
                Some((spec.id, (spec.parser)(&text)))
            }));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .collect()
    });

    if cancel.is_cancelled() {
        return MachineBundle {
            schema_version: 1,
            exported_at: Utc::now(),
            os,
            arch,
            hostname,
            managers: Vec::new(),
            packages: Vec::new(),
            sparkle_apps,
        };
    }

    let mut managers_set = BTreeSet::new();
    let mut packages = Vec::new();
    for (id, entries) in results {
        managers_set.insert(id.to_string());
        packages.extend(entries);
    }
    if !sparkle_apps.is_empty() {
        managers_set.insert("sparkle".to_string());
    }

    packages.sort_by(|a, b| {
        a.manager
            .cmp(&b.manager)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.version.cmp(&b.version))
    });
    packages.dedup();

    MachineBundle {
        schema_version: 1,
        exported_at: Utc::now(),
        os,
        arch,
        hostname,
        managers: managers_set.into_iter().collect(),
        packages,
        sparkle_apps,
    }
}

/// Computes a deterministic [`MachineBundleDiff`] between `baseline` and `current`.
#[must_use]
pub fn diff_machine_bundles(
    baseline: &MachineBundle,
    current: &MachineBundle,
) -> MachineBundleDiff {
    let base_map: BTreeMap<(&str, &str), &str> = baseline
        .packages
        .iter()
        .map(|p| ((p.manager.as_str(), p.name.as_str()), p.version.as_str()))
        .collect();
    let curr_map: BTreeMap<(&str, &str), &str> = current
        .packages
        .iter()
        .map(|p| ((p.manager.as_str(), p.name.as_str()), p.version.as_str()))
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged_count = 0usize;

    for (&(manager, name), &curr_ver) in &curr_map {
        match base_map.get(&(manager, name)) {
            None => added.push(BundlePackageEntry {
                manager: manager.to_string(),
                name: name.to_string(),
                version: curr_ver.to_string(),
            }),
            Some(&base_ver) if base_ver != curr_ver => changed.push(BundlePackageChange {
                manager: manager.to_string(),
                name: name.to_string(),
                before_version: base_ver.to_string(),
                after_version: curr_ver.to_string(),
            }),
            Some(_) => unchanged_count += 1,
        }
    }

    for (&(manager, name), &base_ver) in &base_map {
        if !curr_map.contains_key(&(manager, name)) {
            removed.push(BundlePackageEntry {
                manager: manager.to_string(),
                name: name.to_string(),
                version: base_ver.to_string(),
            });
        }
    }

    MachineBundleDiff {
        added,
        removed,
        changed,
        unchanged_count,
    }
}

/// Items from an [`UpgradePlan`] partitioned by [`UpgradeSemverBucket`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemverUpgradeGroups {
    /// Patch-level updates (`x.y.Z`).
    pub patch: Vec<UpgradePlanItem>,
    /// Minor-level updates (`x.Y.z`).
    pub minor: Vec<UpgradePlanItem>,
    /// Major-level updates (`X.y.z`).
    pub major: Vec<UpgradePlanItem>,
    /// Non-SemVer / CalVer / unknown version updates.
    pub unknown: Vec<UpgradePlanItem>,
}

/// Groups items in `plan` into Patch, Minor, Major, and Unknown SemVer buckets.
#[must_use]
pub fn group_upgrade_plan_by_semver(plan: &UpgradePlan) -> SemverUpgradeGroups {
    let mut groups = SemverUpgradeGroups::default();
    for item in &plan.items {
        let bucket = match item.candidate.semver_bucket {
            UpgradeSemverBucket::Unknown => classify_semver_upgrade(
                &item.candidate.current_version,
                &item.candidate.latest_version,
            ),
            explicit => explicit,
        };
        let mut cloned = item.clone();
        cloned.candidate.semver_bucket = bucket;
        match bucket {
            UpgradeSemverBucket::Patch => groups.patch.push(cloned),
            UpgradeSemverBucket::Minor => groups.minor.push(cloned),
            UpgradeSemverBucket::Major => groups.major.push(cloned),
            UpgradeSemverBucket::Unknown => groups.unknown.push(cloned),
        }
    }
    groups
}

/// Verifies a baseline [`MachineBundle`] snapshot against the live host package inventory,
/// returning a deterministic [`MachineBundleDiff`] (`added`, `removed`, `changed`, `unchanged_count`).
pub fn verify_machine_bundle_live(
    bundle: &MachineBundle,
    profile: &PlatformProfile,
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> Result<MachineBundleDiff, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut app_dirs = Vec::new();
    let user_apps = paths.home.join("Applications");
    if user_apps.is_dir() {
        app_dirs.push(user_apps);
    }
    if is_real_home_dir(&paths.home) {
        let sys_apps = PathBuf::from("/Applications");
        if sys_apps.is_dir() {
            app_dirs.push(sys_apps);
        }
    }

    let current = export_machine_bundle(profile, &app_dirs, cancel);
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    Ok(diff_machine_bundles(bundle, &current))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn sparkle_xml_parser_hardening_cooldown_fail_closed_and_elevation_case_insensitivity() {
        // SEC-33: XML entity decode must not double-unescape `&amp;lt;` into `<`, and
        // attribute parser must respect leading whitespace boundaries (`data-url` != `url`).
        assert_eq!(unescape_xml("&amp;lt;script&amp;gt;"), "&lt;script&gt;");
        let tag = r#"<enclosure data-url="https://evil.invalid/bad.dmg" url="https://cdn.example.com/ok.dmg"/>"#;
        assert_eq!(
            extract_xml_attr(tag, "url").as_deref(),
            Some("https://cdn.example.com/ok.dmg")
        );

        let app = SparkleAppInfo {
            app_name: "Demo".into(),
            bundle_id: Some("com.example.demo".into()),
            current_version: "1.0.0".into(),
            feed_url: "https://example.com/appcast.xml".into(),
            app_path: PathBuf::from("/Applications/Demo.app"),
        };

        // SEC-05: malformed `<item ... </item>` never panics; SSRF / javascript / shell metachar URLs are rejected.
        assert!(parse_sparkle_appcast_xml(&app, "<rss><item</item>></rss>").is_none());
        let ssrf_xml = r#"<rss><channel><item>
            <enclosure url="http://127.0.0.1/evil.dmg" sparkle:shortVersionString="2.0.0"/>
        </item><item>
            <enclosure url="https://169.254.169.254/latest.dmg" sparkle:shortVersionString="2.0.0"/>
        </item><item>
            <enclosure url="https://cdn.example.com/a&quot;$(id).dmg" sparkle:shortVersionString="2.0.0"/>
        </item></channel></rss>"#;
        assert!(parse_sparkle_appcast_xml(&app, ssrf_xml).is_none());

        // SEC-13: tighter package name validation + fail-closed missing released_at cooldown.
        assert!(!validate_safe_package_name("pkg@https://evil.test/pkg.tgz"));
        assert!(!validate_safe_package_name("foo=bar"));
        assert!(!validate_safe_package_name("pkg%COMSPEC%"));
        assert!(!validate_safe_package_name("pkg-"));
        assert!(validate_safe_package_name("@scope/pkg"));

        let now = Utc::now();
        let policy = UpgradePolicy {
            min_release_age_days: 7,
            ..Default::default()
        };
        let mut meta = BTreeMap::new();
        meta.insert(
            ("BREW".into(), "wget".into()),
            OutdatedPackageMeta {
                released_at: None,
                release_notes_url: None,
                release_notes: None,
            },
        );
        let report = OutdatedReport {
            packages: vec![
                crate::outdated::OutdatedPackage {
                    manager: "BREW".into(),
                    name: "wget".into(),
                    current_version: "1.0".into(),
                    latest_version: "1.1".into(),
                    update_command: "brew upgrade wget".into(),
                },
                crate::outdated::OutdatedPackage {
                    manager: "Pacman".into(),
                    name: "htop".into(),
                    current_version: "3.0".into(),
                    latest_version: "3.1".into(),
                    update_command: "pacman -Syu".into(),
                },
            ],
            checked_managers: vec!["BREW".into(), "Pacman".into()],
            duration_ms: 1,
        };
        let plan = plan_universal_upgrade_with_meta(report, &meta, &policy, now);
        assert!(matches!(
            plan.items[0].decision,
            UpgradeDecision::ManualOnly { .. }
        ));
        // SEC-32: case-insensitive requires_elevation check on "Pacman".
        assert!(plan.items[1].candidate.requires_elevation);
    }

    #[test]
    fn sparkle_inline_release_notes_github_json_and_per_package_skip_work() {
        let app = SparkleAppInfo {
            app_name: "Demo".into(),
            bundle_id: Some("com.example.demo".into()),
            current_version: "1.0.0".into(),
            feed_url: "https://example.com/appcast.xml".into(),
            app_path: PathBuf::from("/Applications/Demo.app"),
        };
        let xml = r#"<rss><channel><item>
            <title>Version 2.1.0</title>
            <description><![CDATA[<p>Fixed <b>crash</b> on startup.</p><ul><li>Faster index</li></ul>]]></description>
            <sparkle:releaseNotesLink>https://example.com/notes/2.1.0</sparkle:releaseNotesLink>
            <enclosure url="https://cdn.example.com/demo-2.1.0.dmg" sparkle:shortVersionString="2.1.0"/>
        </item></channel></rss>"#;
        let cand = parse_sparkle_appcast_xml(&app, xml).expect("sparkle candidate");
        assert_eq!(cand.latest_version, "2.1.0");
        let notes = cand.release_notes.as_deref().expect("inline notes");
        assert!(notes.contains("Fixed crash on startup."));
        assert!(notes.contains("Faster index"));

        let gh = serde_json::json!({
            "tag_name": "v1.4.0",
            "html_url": "https://github.com/org/app/releases/tag/v1.4.0",
            "body": "## Changes\n- Added feature X"
        })
        .to_string();
        let (tag, url, body) = parse_github_release_notes_json(&gh).expect("github notes");
        assert_eq!(tag.as_deref(), Some("v1.4.0"));
        assert_eq!(
            url.as_deref(),
            Some("https://github.com/org/app/releases/tag/v1.4.0")
        );
        assert!(body.as_deref().unwrap_or("").contains("Added feature X"));

        let mut skipped = BTreeMap::new();
        skipped.insert("brew:ripgrep".to_string(), "14.2.0".to_string());
        let policy_skip = UpgradePolicy {
            skipped_versions: skipped.clone(),
            ..Default::default()
        };
        let report = OutdatedReport {
            packages: vec![crate::outdated::OutdatedPackage {
                manager: "brew".into(),
                name: "ripgrep".into(),
                current_version: "14.1.0".into(),
                latest_version: "14.2.0".into(),
                update_command: "brew upgrade ripgrep".into(),
            }],
            checked_managers: vec!["brew".into()],
            duration_ms: 1,
        };
        let plan_skipped = plan_universal_upgrade_with_meta(
            report.clone(),
            &BTreeMap::new(),
            &policy_skip,
            Utc::now(),
        );
        assert_eq!(plan_skipped.skipped_version_count, 1);
        assert_eq!(plan_skipped.ready_count, 0);
        assert!(matches!(
            plan_skipped.items[0].decision,
            UpgradeDecision::SkippedVersion { .. }
        ));

        let policy_include = UpgradePolicy {
            skipped_versions: skipped,
            include_skipped: true,
            ..Default::default()
        };
        let plan_inc =
            plan_universal_upgrade_with_meta(report, &BTreeMap::new(), &policy_include, Utc::now());
        assert_eq!(plan_inc.ready_count, 1);
    }
}
