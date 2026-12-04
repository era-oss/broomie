//! Universal 20+ package manager upgrade planner, Sparkle appcast discovery, supply-chain
//! cooldown & pinning policy, and machine bundle export/diff.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use broomie_platform::{OsKind, PlatformProfile, run_command_bounded};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::outdated::{binary_exists_in_path, collect_outdated_packages_filtered};
use crate::uninstaller::extract_plist_string;

const BUNDLE_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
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
    /// Whether executing this upgrade normally requires administrator/root elevation.
    pub requires_elevation: bool,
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
}

/// Planning decision for a [`UniversalUpgradeCandidate`] under an [`UpgradePolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradeDecision {
    /// Eligible for non-interactive upgrade execution.
    Ready,
    /// Skipped because the package matches `pinned_packages`.
    SkippedPinned,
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
            let Ok(content) = std::fs::read_to_string(&plist_path) else {
                continue;
            };
            let Some(feed_url) = extract_plist_string(&content, "SUFeedURL") else {
                continue;
            };
            if !feed_url.starts_with("https://") && !feed_url.starts_with("http://") {
                continue;
            }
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

fn unescape_xml(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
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
        if let Some(idx) = tag_fragment.find(&needle) {
            let rest = &tag_fragment[idx + needle.len()..];
            if let Some(end) = rest.find(quote) {
                let val = rest[..end].trim();
                if !val.is_empty() {
                    return Some(unescape_xml(val));
                }
            }
        }
    }
    None
}

fn extract_enclosure_tag(block: &str) -> Option<&str> {
    let idx = block.find("<enclosure")?;
    let rest = &block[idx..];
    let end = rest.find('>')?;
    Some(&rest[..=end])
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
    download_url: String,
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
        let Some(gt_pos) = after_start.find('>') else {
            break;
        };
        let Some(item_end_rel) = after_start.find("</item>") else {
            break;
        };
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
        let release_notes_url = extract_xml_tag_text(block, "sparkle:releaseNotesLink");
        let download_url = enclosure
            .and_then(|e| extract_xml_attr(e, "url"))
            .or_else(|| extract_xml_tag_text(block, "link"))
            .unwrap_or_else(|| app.feed_url.clone());

        let replace = match &best {
            None => true,
            Some(cur) => compare_versions(&latest_version, &cur.version) == Ordering::Greater,
        };
        if replace {
            best = Some(ParsedAppcastItem {
                version: latest_version,
                released_at,
                release_notes_url,
                download_url,
            });
        }
    }

    let item = best?;
    Some(UniversalUpgradeCandidate {
        manager: "sparkle".to_string(),
        name: app.app_name.clone(),
        current_version: app.current_version.clone(),
        latest_version: item.version,
        update_command: format!("open \"{}\"", item.download_url),
        argv: Vec::new(),
        released_at: item.released_at,
        release_notes_url: item.release_notes_url,
        requires_elevation: false,
    })
}

/// Validates that `name` is safe to pass directly in a non-shell `argv` without flag or shell
/// metacharacter injection.
#[must_use]
pub fn validate_safe_package_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('-') || name.starts_with('/') || name.contains("..") {
        return false;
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
                    | '"'
                    | '\''
                    | '\\'
                    | '*'
                    | '?'
                    | '!'
                    | '~'
                    | '#'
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
            "require".into(),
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

    if policy.min_release_age_days > 0
        && let Some(released_at) = candidate.released_at
    {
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
    let mut skipped_cooldown_count = 0usize;
    let mut manual_only_count = 0usize;

    for candidate in candidates {
        let decision = evaluate_candidate_decision(&candidate, policy, now);
        match decision {
            UpgradeDecision::Ready => ready_count += 1,
            UpgradeDecision::SkippedPinned => skipped_pinned_count += 1,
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
        skipped_cooldown_count,
        manual_only_count,
    }
}

/// Probes detected package managers in read-only mode and evaluates `policy` into an [`UpgradePlan`].
#[must_use]
pub fn plan_universal_upgrades(
    profile: &PlatformProfile,
    policy: &UpgradePolicy,
    cancel: &CancellationToken,
) -> UpgradePlan {
    let report = collect_outdated_packages_filtered(
        profile,
        &policy.included_managers,
        &policy.excluded_managers,
        cancel,
    );
    let candidates = report
        .packages
        .into_iter()
        .map(|pkg| {
            let argv = build_upgrade_command_argv(&pkg.manager, &pkg.name, &pkg.update_command)
                .unwrap_or_default();
            let requires_elevation = matches!(
                pkg.manager.as_str(),
                "pacman" | "apt" | "dnf" | "snap" | "choco"
            ) || pkg.update_command.starts_with("sudo ");
            UniversalUpgradeCandidate {
                manager: pkg.manager,
                name: pkg.name,
                current_version: pkg.current_version,
                latest_version: pkg.latest_version,
                update_command: pkg.update_command,
                argv,
                released_at: None,
                release_notes_url: None,
                requires_elevation,
            }
        })
        .collect();

    build_upgrade_plan(candidates, report.checked_managers, policy, Utc::now())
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
                let out = run_command_bounded(
                    spec.bin,
                    spec.args,
                    &[],
                    BUNDLE_PROBE_TIMEOUT,
                    BUNDLE_PROBE_MAX_BYTES,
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
