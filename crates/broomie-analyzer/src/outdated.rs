use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use broomie_platform::{
    PackageManager, PlatformProfile, run_command_bounded_in_dir_with_cancel,
    run_command_bounded_os_with_cancel,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

const DEFAULT_OUTDATED_CMD_TIMEOUT: Duration = Duration::from_secs(6);
const SLOW_OUTDATED_CMD_TIMEOUT: Duration = Duration::from_secs(12);
const QUICK_CMD_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_OUTDATED_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_GO_BINARIES: usize = 24;
const MAX_GO_LOOKUP_MODULES: usize = 16;
const GO_LIST_BATCH_SIZE: usize = 8;
const GO_FALLBACK_CONCURRENCY: usize = 4;
const MAX_PIPX_VENVS: usize = 16;
const PIPX_PROBE_CONCURRENCY: usize = 4;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MAX_SPARKLE_APPS: usize = 24;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SPARKLE_PROBE_CONCURRENCY: usize = 4;

fn manager_probe_timeout(manager_id: &str) -> Duration {
    match manager_id {
        "brew" | "winget" | "dnf" => SLOW_OUTDATED_CMD_TIMEOUT,
        "npm" | "pip" => DEFAULT_OUTDATED_CMD_TIMEOUT,
        _ => DEFAULT_OUTDATED_CMD_TIMEOUT,
    }
}

/// Canonical identifiers for all 25+ supported package managers in [`collect_outdated_packages`]
/// and universal upgrade planning.
pub const SUPPORTED_UPGRADE_MANAGERS: &[&str] = &[
    "brew", "mas", "sparkle", "winget", "scoop", "choco", "pacman", "apt", "dnf", "flatpak",
    "snap", "nix", "cargo", "rustup", "uv", "pip", "pipx", "npm", "pnpm", "yarn", "bun", "go",
    "deno", "mise", "gem", "composer",
];

/// An outdated application or tool package detected from a system or runtime package manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutdatedPackage {
    /// Package manager identifier (e.g. `"brew"`, `"pacman"`, `"flatpak"`, `"winget"`, `"mise"`).
    pub manager: String,
    /// Package or tool identifier.
    pub name: String,
    /// Currently installed version (may be empty if the manager omits it in update listings).
    pub current_version: String,
    /// Latest available version.
    pub latest_version: String,
    /// Read-only suggestion of the command to update this package.
    pub update_command: String,
}

/// Aggregated read-only outdated package report across detected package managers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutdatedReport {
    /// Detected outdated packages across all checked managers.
    pub packages: Vec<OutdatedPackage>,
    /// Managers that were successfully queried.
    pub checked_managers: Vec<String>,
    /// Total wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// Optional release metadata associated with an [`OutdatedPackage`] (keyed by `(manager, name)`).
///
/// Kept as an additive sidecar type so existing [`OutdatedPackage`] and [`OutdatedReport`]
/// struct literals remain 100% backward compatible.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutdatedPackageMeta {
    /// Release timestamp if available from the package manager or Sparkle appcast feed.
    pub released_at: Option<DateTime<Utc>>,
    /// Release notes URL if provided by the package manager or Sparkle appcast feed.
    pub release_notes_url: Option<String>,
    /// Optional sanitized inline release notes excerpt parsed from the feed/API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
}

fn extract_brew_installed_version(entry: &serde_json::Value) -> String {
    if let Some(arr) = entry.get("installed_versions").and_then(|v| v.as_array()) {
        for item in arr.iter().rev() {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return s.to_string();
            }
        }
    }
    if let Some(s) = entry
        .get("installed_versions")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return s.to_string();
    }
    if let Some(s) = entry
        .get("installed_version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return s.to_string();
    }
    String::new()
}

/// Parses `brew outdated --json=v2` output into [`OutdatedPackage`] entries.
pub fn parse_brew_outdated_json(raw: &str) -> Vec<OutdatedPackage> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };

    let mut packages = Vec::new();

    if let Some(formulae) = val.get("formulae").and_then(|v| v.as_array()) {
        for item in formulae {
            let Some(name) = item
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let latest = item
                .get("current_version")
                .or_else(|| item.get("latest_version"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default()
                .to_string();
            if latest.is_empty() {
                continue;
            }
            let current = extract_brew_installed_version(item);
            packages.push(OutdatedPackage {
                manager: "brew".to_string(),
                name: name.to_string(),
                current_version: current,
                latest_version: latest,
                update_command: format!("brew upgrade {name}"),
            });
        }
    }

    if let Some(casks) = val.get("casks").and_then(|v| v.as_array()) {
        for item in casks {
            let Some(name) = item
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let latest = item
                .get("current_version")
                .or_else(|| item.get("latest_version"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default()
                .to_string();
            if latest.is_empty() {
                continue;
            }
            let current = extract_brew_installed_version(item);
            packages.push(OutdatedPackage {
                manager: "brew".to_string(),
                name: name.to_string(),
                current_version: current,
                latest_version: latest,
                update_command: format!("brew upgrade --cask {name}"),
            });
        }
    }

    packages
}

/// Parses `pacman -Qu` output (`<pkg> <current> -> <latest>`) into [`OutdatedPackage`] entries.
pub fn parse_pacman_qu(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("::") || trimmed.starts_with('#') {
            continue;
        }
        let Some((left, right)) = trimmed.split_once("->") else {
            continue;
        };
        let mut left_parts = left.split_whitespace();
        let Some(name) = left_parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(current) = left_parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(latest) = right.split_whitespace().next().filter(|s| !s.is_empty()) else {
            continue;
        };

        packages.push(OutdatedPackage {
            manager: "pacman".to_string(),
            name: name.to_string(),
            current_version: current.to_string(),
            latest_version: latest.to_string(),
            update_command: "sudo pacman -Syu".to_string(),
        });
    }
    packages
}

/// Parses `flatpak remote-ls --updates --columns=application,version` output into [`OutdatedPackage`] entries.
pub fn parse_flatpak_updates(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = if trimmed.contains('\t') {
            trimmed
                .split('\t')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            trimmed.split_whitespace().collect()
        };
        if cols.len() < 2 {
            continue;
        }

        let first_lower = cols[0].to_ascii_lowercase();
        if matches!(
            first_lower.as_str(),
            "application" | "application id" | "name"
        ) {
            continue;
        }

        let name = cols[0];
        let (current_version, latest_version) = if cols.len() >= 3 {
            (cols[1].to_string(), cols[2].to_string())
        } else {
            (String::new(), cols[1].to_string())
        };

        if latest_version.is_empty() {
            continue;
        }

        packages.push(OutdatedPackage {
            manager: "flatpak".to_string(),
            name: name.to_string(),
            current_version,
            latest_version,
            update_command: format!("flatpak update {name}"),
        });
    }
    packages
}

fn split_multi_spaces(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut current = String::new();
    let mut space_run = 0usize;

    for ch in line.chars() {
        if ch == ' ' {
            space_run += 1;
        } else {
            if space_run >= 2 {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    cols.push(trimmed.to_string());
                }
                current.clear();
            } else if space_run == 1 && !current.is_empty() {
                current.push(' ');
            }
            space_run = 0;
            current.push(ch);
        }
    }

    let trimmed = current.trim();
    if !trimmed.is_empty() {
        cols.push(trimmed.to_string());
    }
    cols
}

fn parse_winget_row_fallback(line: &str) -> Option<(String, String, String, String)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 {
        return None;
    }

    let mut end = tokens.len();
    if let Some(&last) = tokens.last()
        && matches!(
            last.to_ascii_lowercase().as_str(),
            "winget" | "msstore" | "local"
        )
    {
        end -= 1;
    }
    if end < 4 {
        return None;
    }

    let latest = tokens[end - 1].to_string();
    let (current, id_idx) = if end >= 5 && tokens[end - 3] == "<" {
        (format!("< {}", tokens[end - 2]), end - 4)
    } else {
        (tokens[end - 2].to_string(), end - 3)
    };
    if id_idx == 0 {
        return None;
    }
    let id = tokens[id_idx].to_string();
    let display_name = tokens[..id_idx].join(" ");
    Some((display_name, id, current, latest))
}

struct WingetHeaderCols {
    id_col: usize,
    version_col: usize,
    available_col: usize,
    source_col: Option<usize>,
}

fn find_winget_header_cols(header: &str) -> Option<WingetHeaderCols> {
    let mut tokens: Vec<(usize, String)> = Vec::new();
    let mut in_word = false;
    let mut word_start = 0usize;
    let mut word = String::new();

    for (char_idx, ch) in header.chars().enumerate() {
        if ch.is_whitespace() {
            if in_word {
                tokens.push((word_start, word.to_ascii_lowercase()));
                word.clear();
                in_word = false;
            }
        } else {
            if !in_word {
                word_start = char_idx;
                in_word = true;
            }
            word.push(ch);
        }
    }
    if in_word {
        tokens.push((word_start, word.to_ascii_lowercase()));
    }

    let name_pos = tokens.iter().position(|(_, w)| w == "name")?;
    let id_pos = tokens
        .iter()
        .skip(name_pos + 1)
        .position(|(_, w)| w == "id")
        .map(|rel| name_pos + 1 + rel)?;
    let ver_pos = tokens
        .iter()
        .skip(id_pos + 1)
        .position(|(_, w)| w == "version")
        .map(|rel| id_pos + 1 + rel)?;
    let avail_pos = tokens
        .iter()
        .skip(ver_pos + 1)
        .position(|(_, w)| w == "available")
        .map(|rel| ver_pos + 1 + rel)?;
    let source_col = tokens
        .iter()
        .skip(avail_pos + 1)
        .find(|(_, w)| w == "source")
        .map(|(col, _)| *col);

    Some(WingetHeaderCols {
        id_col: tokens[id_pos].0,
        version_col: tokens[ver_pos].0,
        available_col: tokens[avail_pos].0,
        source_col,
    })
}

fn slice_winget_row_by_char_cols(
    line: &str,
    cols: &WingetHeaderCols,
) -> Option<(String, String, String, String)> {
    let chars: Vec<char> = line.chars().collect();
    if chars.len() <= cols.available_col {
        return None;
    }

    let mut boundaries = vec![cols.id_col, cols.version_col, cols.available_col];
    let avail_end = match cols.source_col {
        Some(sc) if sc < chars.len() => {
            boundaries.push(sc);
            sc
        }
        _ => chars.len(),
    };

    // Only trust fixed char-column slicing when each boundary falls on whitespace rather than
    // splitting inside a token shifted by wide CJK/emoji characters or oversized fields.
    for &b in &boundaries {
        if b == 0 || b >= chars.len() {
            return None;
        }
        if !chars[b - 1].is_whitespace() && !chars[b].is_whitespace() {
            return None;
        }
    }

    let name: String = chars[..cols.id_col].iter().collect();
    let id: String = chars[cols.id_col..cols.version_col].iter().collect();
    let current: String = chars[cols.version_col..cols.available_col].iter().collect();
    let latest: String = chars[cols.available_col..avail_end].iter().collect();

    let name = name.trim().to_string();
    let id = id.trim().to_string();
    let current = current.trim().to_string();
    let latest = latest.trim().to_string();

    if id.is_empty()
        || id.chars().any(char::is_whitespace)
        || current.is_empty()
        || latest.is_empty()
    {
        return None;
    }

    Some((name, id, current, latest))
}

fn is_known_winget_source(token: &str) -> bool {
    matches!(
        token.to_ascii_lowercase().as_str(),
        "winget" | "msstore" | "local"
    )
}

/// Parses `winget upgrade --accept-source-agreements` table output into [`OutdatedPackage`] entries.
pub fn parse_winget_upgrade(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    let mut header_cols: Option<WingetHeaderCols> = None;
    let mut last_pre_separator_cols: Option<usize> = None;
    let mut past_separator = false;

    for raw_line in raw.lines() {
        let untrimmed = raw_line.rsplit('\r').next().unwrap_or(raw_line).trim_end();
        let segment = untrimmed.trim_start();
        if segment.is_empty() {
            continue;
        }

        // Ignore spinner frames.
        if matches!(segment, "-" | "\\" | "|" | "/") {
            continue;
        }

        let lower = segment.to_ascii_lowercase();
        if header_cols.is_none()
            && !past_separator
            && let Some(cols) = find_winget_header_cols(untrimmed)
        {
            header_cols = Some(cols);
            continue;
        }

        if segment.len() >= 10 && segment.chars().all(|c| c == '-') {
            past_separator = true;
            continue;
        }

        if !past_separator {
            let hdr_cols = split_multi_spaces(segment);
            if hdr_cols.len() >= 4 {
                last_pre_separator_cols = Some(hdr_cols.len());
            }
            continue;
        }

        if lower.ends_with("upgrades available.")
            || lower.ends_with("upgrade available.")
            || lower.contains("have version numbers that cannot be determined")
            || lower.starts_with("the following packages")
            || lower.starts_with("no applicable upgrade")
            || lower.starts_with("no installed package")
        {
            continue;
        }

        let saw_source_col = header_cols.as_ref().is_some_and(|c| c.source_col.is_some())
            || last_pre_separator_cols.is_some_and(|n| n >= 5);
        let parsed = header_cols
            .as_ref()
            .and_then(|cols| slice_winget_row_by_char_cols(untrimmed, cols))
            .or_else(|| {
                let mut cols = split_multi_spaces(segment);
                if cols.len() >= 5
                    && (saw_source_col || cols.last().is_some_and(|s| is_known_winget_source(s)))
                {
                    cols.pop();
                } else if cols.len() == 4
                    && (cols.last().is_some_and(|s| is_known_winget_source(s))
                        || (saw_source_col && segment.split_whitespace().count() >= 5))
                {
                    // `Name` and `Id` were separated by only one space while `Source` stayed
                    // in `cols[3]`; let the right-anchored fallback separate `Name` and `Id`.
                    return parse_winget_row_fallback(segment);
                }
                if cols.len() >= 4 {
                    let n = cols.len();
                    let display_name = cols[..n - 3].join(" ");
                    Some((
                        display_name,
                        cols[n - 3].clone(),
                        cols[n - 2].clone(),
                        cols[n - 1].clone(),
                    ))
                } else {
                    parse_winget_row_fallback(segment)
                }
            });

        let Some((display_name, id, current_version, latest_version)) = parsed else {
            continue;
        };

        let pkg_name = if id.is_empty() { display_name } else { id };
        if pkg_name.is_empty() || latest_version.is_empty() {
            continue;
        }

        packages.push(OutdatedPackage {
            manager: "winget".to_string(),
            name: pkg_name.clone(),
            current_version,
            latest_version,
            update_command: format!("winget upgrade --id {pkg_name}"),
        });
    }

    packages
}

fn parse_mise_entry(
    fallback_name: Option<&str>,
    val: &serde_json::Value,
) -> Option<OutdatedPackage> {
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .or(fallback_name)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let current = val
        .get("current")
        .or_else(|| val.get("current_version"))
        .or_else(|| val.get("installed"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let latest = val
        .get("latest")
        .or_else(|| val.get("latest_version"))
        .or_else(|| val.get("available"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    Some(OutdatedPackage {
        manager: "mise".to_string(),
        name: name.to_string(),
        current_version: current.to_string(),
        latest_version: latest.to_string(),
        update_command: format!("mise upgrade {name}"),
    })
}

/// Parses `mise outdated --json` output into [`OutdatedPackage`] entries.
pub fn parse_mise_outdated_json(raw: &str) -> Vec<OutdatedPackage> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };

    let mut packages = Vec::new();
    match val {
        serde_json::Value::Object(map) => {
            for (key, entry) in map {
                if let Some(pkg) = parse_mise_entry(Some(&key), &entry) {
                    packages.push(pkg);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for entry in arr {
                if let Some(pkg) = parse_mise_entry(None, &entry) {
                    packages.push(pkg);
                }
            }
        }
        _ => {}
    }

    packages
}

/// Parses `mas outdated` output (`<id> <name> (<current> -> <latest>)`) into [`OutdatedPackage`] entries.
pub fn parse_mas_outdated(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((prefix, paren_inner)) = trimmed.rsplit_once('(') else {
            continue;
        };
        let Some(versions_part) = paren_inner.strip_suffix(')') else {
            continue;
        };
        let Some((cur_raw, lat_raw)) = versions_part.split_once("->") else {
            continue;
        };
        let current_version = cur_raw.trim().to_string();
        let latest_version = lat_raw.trim().to_string();
        if latest_version.is_empty() {
            continue;
        }
        let mut prefix_parts = prefix.split_whitespace();
        let Some(id) = prefix_parts.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let name = if id.chars().all(|c| c.is_ascii_digit()) {
            id.to_string()
        } else {
            prefix.trim().to_string()
        };
        packages.push(OutdatedPackage {
            manager: "mas".to_string(),
            name: name.clone(),
            current_version,
            latest_version,
            update_command: format!("mas upgrade {name}"),
        });
    }
    packages
}

/// Parses `scoop status` output into [`OutdatedPackage`] entries.
pub fn parse_scoop_status(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    let mut past_separator = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Scoop is up to date") {
            continue;
        }
        // Modern line format: `* git: 2.44.0 -> 2.45.0` or `git: 2.44.0 -> 2.45.0`
        let bullet_stripped = trimmed.strip_prefix('*').map(str::trim).unwrap_or(trimmed);
        if let Some((pkg_part, arrow_part)) = bullet_stripped.split_once(':')
            && let Some((cur, lat)) = arrow_part.split_once("->")
        {
            let name = pkg_part.trim();
            let current_version = cur.trim();
            let latest_version = lat.trim();
            if !name.is_empty() && !latest_version.is_empty() {
                packages.push(OutdatedPackage {
                    manager: "scoop".to_string(),
                    name: name.to_string(),
                    current_version: current_version.to_string(),
                    latest_version: latest_version.to_string(),
                    update_command: format!("scoop update {name}"),
                });
            }
            continue;
        }

        if trimmed.starts_with("Name ") && trimmed.contains("Latest Version") {
            continue;
        }
        if trimmed.starts_with("----") {
            past_separator = true;
            continue;
        }
        if !past_separator {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let name = cols[0];
        let current_version = cols[1];
        let latest_version = cols[2];
        if name.is_empty() || latest_version.is_empty() || current_version == latest_version {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "scoop".to_string(),
            name: name.to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            update_command: format!("scoop update {name}"),
        });
    }
    packages
}

/// Parses `choco outdated -r` (`<name>|<current>|<available>|<pinned>`) output.
pub fn parse_choco_outdated(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.contains('|') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let name = parts[0];
        let current_version = parts[1];
        let latest_version = parts[2];
        let pinned = parts.get(3).is_some_and(|p| p.eq_ignore_ascii_case("true"));
        if pinned
            || name.is_empty()
            || latest_version.is_empty()
            || current_version == latest_version
        {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "choco".to_string(),
            name: name.to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            update_command: format!("choco upgrade {name} -y"),
        });
    }
    packages
}

/// Parses `apt list --upgradable` output into [`OutdatedPackage`] entries.
pub fn parse_apt_upgradable(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Listing...")
            || trimmed.starts_with("WARNING:")
        {
            continue;
        }
        let Some((pkg_part, rest)) = trimmed.split_once('/') else {
            continue;
        };
        let name = pkg_part.trim();
        if name.is_empty() {
            continue;
        }
        let mut cols = rest.split_whitespace();
        let _suite = cols.next();
        let Some(latest_version) = cols.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let current_version = trimmed
            .split_once("[upgradable from:")
            .and_then(|(_, after)| after.split(']').next())
            .map(str::trim)
            .unwrap_or_default()
            .to_string();

        packages.push(OutdatedPackage {
            manager: "apt".to_string(),
            name: name.to_string(),
            current_version,
            latest_version: latest_version.to_string(),
            update_command: format!("sudo apt-get install --only-upgrade -y {name}"),
        });
    }
    packages
}

/// Parses `dnf check-update -q` output into [`OutdatedPackage`] entries.
pub fn parse_dnf_check_update(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Last metadata")
            || trimmed.starts_with("Obsoleting")
            || trimmed.starts_with("Security:")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let raw_name = cols[0];
        let latest_version = cols[1];
        let name = match raw_name.rsplit_once('.') {
            Some((
                base,
                "x86_64" | "aarch64" | "i686" | "noarch" | "armv7hl" | "s390x" | "ppc64le" | "src",
            )) => base,
            _ => raw_name,
        };
        if name.is_empty() || latest_version.is_empty() {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "dnf".to_string(),
            name: name.to_string(),
            current_version: String::new(),
            latest_version: latest_version.to_string(),
            update_command: format!("sudo dnf upgrade -y {name}"),
        });
    }
    packages
}

/// Parses `snap refresh --list` output into [`OutdatedPackage`] entries.
pub fn parse_snap_refresh_list(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("All snaps up to date") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        if cols[0].eq_ignore_ascii_case("name") && cols[1].eq_ignore_ascii_case("version") {
            continue;
        }
        let name = cols[0];
        let latest_version = cols[1];
        packages.push(OutdatedPackage {
            manager: "snap".to_string(),
            name: name.to_string(),
            current_version: String::new(),
            latest_version: latest_version.to_string(),
            update_command: format!("sudo snap refresh {name}"),
        });
    }
    packages
}

fn split_nix_drv_name_version(drv: &str) -> Option<(String, String)> {
    let bytes = drv.as_bytes();
    for idx in (1..bytes.len()).rev() {
        if bytes[idx - 1] == b'-' && bytes[idx].is_ascii_digit() {
            let name = &drv[..idx - 1];
            let ver = &drv[idx..];
            if !name.is_empty() && !ver.is_empty() {
                return Some((name.to_string(), ver.to_string()));
            }
        }
    }
    None
}

/// Parses `nix-env -u --dry-run` output (`upgrading '<old>' to '<new>'`) into [`OutdatedPackage`] entries.
pub fn parse_nix_env_dry_run(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(after_upgrading) = trimmed.strip_prefix("upgrading ") else {
            continue;
        };
        let Some((old_raw, new_raw)) = after_upgrading.split_once(" to ") else {
            continue;
        };
        let old_drv = old_raw.trim().trim_matches(['\'', '"']);
        let new_drv = new_raw.trim().trim_matches(['\'', '"']);
        let Some((name, current_version)) = split_nix_drv_name_version(old_drv) else {
            continue;
        };
        let latest_version = split_nix_drv_name_version(new_drv)
            .map(|(_, v)| v)
            .unwrap_or_else(|| new_drv.to_string());
        packages.push(OutdatedPackage {
            manager: "nix".to_string(),
            name: name.clone(),
            current_version,
            latest_version,
            update_command: format!("nix-env -u {name}"),
        });
    }
    packages
}

/// Parses `cargo install-update --list` output into [`OutdatedPackage`] entries.
pub fn parse_cargo_install_update(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Package ")
            || trimmed.starts_with("---")
            || trimmed.starts_with("The following")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let needs_update = cols[cols.len() - 1];
        if !needs_update.eq_ignore_ascii_case("yes") {
            continue;
        }
        let name = cols[0];
        let current_version = cols[1];
        let latest_version = cols[2];
        if name.is_empty() || latest_version.is_empty() {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "cargo".to_string(),
            name: name.to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            update_command: format!("cargo install-update {name}"),
        });
    }
    packages
}

/// Parses `rustup check` output into [`OutdatedPackage`] entries.
pub fn parse_rustup_check(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for raw_line in raw.lines() {
        let trimmed = raw_line.rsplit('\r').next().unwrap_or(raw_line).trim();
        let lower = trimmed.to_ascii_lowercase();
        let Some(marker_pos) = lower.find(" - update available") else {
            continue;
        };
        let toolchain = trimmed[..marker_pos].trim();
        let after_marker = trimmed[marker_pos + " - update available".len()..].trim_start();
        let Some(rest) = after_marker.strip_prefix(':') else {
            continue;
        };
        let Some((cur_part, lat_part)) = rest.split_once("->") else {
            continue;
        };
        let name = toolchain.trim();
        let current_version = cur_part.split_whitespace().next().unwrap_or("").trim();
        let latest_version = lat_part.split_whitespace().next().unwrap_or("").trim();
        if name.is_empty() || latest_version.is_empty() || current_version == latest_version {
            continue;
        }
        let update_command = if name.eq_ignore_ascii_case("rustup") {
            "rustup self update".to_string()
        } else {
            format!("rustup update {name}")
        };
        packages.push(OutdatedPackage {
            manager: "rustup".to_string(),
            name: name.to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            update_command,
        });
    }
    packages
}

fn parse_py_pip_outdated_json(raw: &str, manager: &str, cmd_prefix: &str) -> Vec<OutdatedPackage> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return Vec::new();
    };
    let mut packages = Vec::new();
    for item in arr {
        let Some(name) = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let current_version = item
            .get("version")
            .or_else(|| item.get("current_version"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or_default()
            .to_string();
        let latest_version = item
            .get("latest_version")
            .or_else(|| item.get("latest"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or_default()
            .to_string();
        if latest_version.is_empty() || latest_version == current_version {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: manager.to_string(),
            name: name.to_string(),
            current_version,
            latest_version,
            update_command: format!("{cmd_prefix} {name}"),
        });
    }
    packages
}

/// Parses `uv pip list --outdated --format=json` output into [`OutdatedPackage`] entries.
pub fn parse_uv_outdated_json(raw: &str) -> Vec<OutdatedPackage> {
    parse_py_pip_outdated_json(raw, "uv", "uv pip install --upgrade")
}

/// Parses `uv tool list --outdated` output into [`OutdatedPackage`] entries.
pub fn parse_uv_tool_outdated(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        if line.starts_with(char::is_whitespace) || line.starts_with('-') {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((left, bracket_part)) = trimmed.split_once("[latest:") else {
            continue;
        };
        let Some(latest_raw) = bracket_part.split(']').next() else {
            continue;
        };
        let latest_version = latest_raw.trim().trim_start_matches(['v', 'V']);
        let mut parts = left.split_whitespace();
        let Some(name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let current_version = parts
            .next()
            .map(|v| v.trim().trim_start_matches(['v', 'V']))
            .unwrap_or_default();
        if latest_version.is_empty() || latest_version == current_version {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "uv".to_string(),
            name: name.to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            update_command: format!("uv tool upgrade {name}"),
        });
    }
    packages
}

/// Parses `pip list --outdated --format=json` output into [`OutdatedPackage`] entries.
pub fn parse_pip_outdated_json(raw: &str) -> Vec<OutdatedPackage> {
    parse_py_pip_outdated_json(raw, "pip", "pip install --upgrade")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PipxInstalledVenv {
    venv_name: String,
    package_name: String,
    current_version: String,
}

fn normalize_pep503_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_dash = false;
        }
    }
    out
}

fn extract_pipx_package_name(venv_name: &str, main_pkg: &serde_json::Value) -> String {
    main_pkg
        .get("package")
        .or_else(|| main_pkg.get("package_name"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(venv_name)
        .to_string()
}

fn parse_pipx_installed_venvs(raw: &str) -> Vec<PipxInstalledVenv> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let Some(venvs) = val.get("venvs").and_then(|v| v.as_object()) else {
        return Vec::new();
    };

    let mut installed = Vec::new();
    for (venv_name, venv) in venvs {
        if venv_name.trim().is_empty() {
            continue;
        }
        let main_pkg = venv
            .get("metadata")
            .and_then(|m| m.get("main_package"))
            .unwrap_or(venv);
        let package_name = extract_pipx_package_name(venv_name, main_pkg);
        let current_version = main_pkg
            .get("package_version")
            .or_else(|| main_pkg.get("version"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or_default()
            .to_string();
        installed.push(PipxInstalledVenv {
            venv_name: venv_name.clone(),
            package_name,
            current_version,
        });
    }
    installed
}

/// Parses `pipx list --json` output into [`OutdatedPackage`] entries when outdated metadata is present.
///
/// Note: upstream `pipx list --json` only emits installed venv metadata (`metadata.main_package`)
/// without remote `latest_version` fields; [`probe_pipx_outdated`] inspects each venv with
/// `pipx runpip <venv> list --outdated --format=json` when `latest_version` is absent.
pub fn parse_pipx_list_json(raw: &str) -> Vec<OutdatedPackage> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let mut packages = Vec::new();
    if let Some(venvs) = val.get("venvs").and_then(|v| v.as_object()) {
        for (name, venv) in venvs {
            let main_pkg = venv
                .get("metadata")
                .and_then(|m| m.get("main_package"))
                .unwrap_or(venv);
            let pkg_name = extract_pipx_package_name(name, main_pkg);
            let display_name = if name.is_empty() { &pkg_name } else { name };
            let current = main_pkg
                .get("package_version")
                .or_else(|| main_pkg.get("version"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default();
            let latest = main_pkg
                .get("latest_version")
                .or_else(|| main_pkg.get("available"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default();
            if !display_name.is_empty() && !latest.is_empty() && latest != current {
                packages.push(OutdatedPackage {
                    manager: "pipx".to_string(),
                    name: display_name.to_string(),
                    current_version: current.to_string(),
                    latest_version: latest.to_string(),
                    update_command: format!("pipx upgrade {display_name}"),
                });
            }
        }
    }
    if let Some(outdated) = val.get("outdated").and_then(|v| v.as_array()) {
        for item in outdated {
            let Some(name) = item
                .get("name")
                .or_else(|| item.get("package"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let current = item
                .get("current")
                .or_else(|| item.get("package_version"))
                .or_else(|| item.get("version"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default();
            let latest = item
                .get("latest_version")
                .or_else(|| item.get("latest"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or_default();
            if !latest.is_empty() && latest != current {
                packages.push(OutdatedPackage {
                    manager: "pipx".to_string(),
                    name: name.to_string(),
                    current_version: current.to_string(),
                    latest_version: latest.to_string(),
                    update_command: format!("pipx upgrade {name}"),
                });
            }
        }
    }
    packages
}

fn parse_js_outdated_map_or_array(
    raw: &str,
    manager: &str,
    cmd_builder: fn(&str) -> String,
) -> Vec<OutdatedPackage> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let mut packages = Vec::new();
    match val {
        serde_json::Value::Object(map) => {
            for (name, entry) in map {
                let current = entry
                    .get("current")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                let latest = entry
                    .get("latest")
                    .or_else(|| entry.get("wanted"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                if !name.is_empty() && !latest.is_empty() && current != latest {
                    packages.push(OutdatedPackage {
                        manager: manager.to_string(),
                        name: name.clone(),
                        current_version: current.to_string(),
                        latest_version: latest.to_string(),
                        update_command: cmd_builder(&name),
                    });
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for entry in arr {
                let Some(name) = entry
                    .get("name")
                    .or_else(|| entry.get("packageName"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let current = entry
                    .get("current")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                let latest = entry
                    .get("latest")
                    .or_else(|| entry.get("wanted"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                if !latest.is_empty() && current != latest {
                    packages.push(OutdatedPackage {
                        manager: manager.to_string(),
                        name: name.to_string(),
                        current_version: current.to_string(),
                        latest_version: latest.to_string(),
                        update_command: cmd_builder(name),
                    });
                }
            }
        }
        _ => {}
    }
    packages
}

/// Parses `npm outdated -g --json` output into [`OutdatedPackage`] entries.
pub fn parse_npm_outdated_json(raw: &str) -> Vec<OutdatedPackage> {
    parse_js_outdated_map_or_array(raw, "npm", |name| format!("npm install -g {name}@latest"))
}

/// Parses `pnpm outdated -g --format json` output into [`OutdatedPackage`] entries.
pub fn parse_pnpm_outdated_json(raw: &str) -> Vec<OutdatedPackage> {
    parse_js_outdated_map_or_array(raw, "pnpm", |name| format!("pnpm update -g {name}"))
}

/// Parses `bun outdated -g` table output (both Unicode box-drawing `│` and ASCII `|` tables)
/// into [`OutdatedPackage`] entries.
pub fn parse_bun_outdated(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for raw_line in raw.lines() {
        let segment = raw_line.rsplit('\r').next().unwrap_or(raw_line).trim();
        let Some(table_start) = segment.find(['│', '|']) else {
            continue;
        };
        let table_slice = &segment[table_start..];
        let cols: Vec<&str> = table_slice
            .split(['│', '|'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if cols.len() < 4 {
            continue;
        }
        let is_border = cols[0].chars().all(|c| {
            matches!(
                c,
                '-' | '─' | '=' | '┼' | '┬' | '┴' | '├' | '┤' | '┌' | '┐' | '└' | '┘'
            )
        });
        if cols[0].eq_ignore_ascii_case("package") || is_border {
            continue;
        }
        let name = cols[0];
        let current_version = cols[1];
        let latest_version = cols[cols.len() - 1];
        if name.is_empty() || latest_version.is_empty() || current_version == latest_version {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "bun".to_string(),
            name: name.to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            update_command: format!("bun update -g --latest {name}"),
        });
    }
    packages
}

/// Parses Yarn Classic `yarn outdated --json` NDJSON or text table output into [`OutdatedPackage`]
/// entries while cleanly ignoring Yarn Berry error messages.
pub fn parse_yarn_outdated(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Usage Error:")
            || trimmed.contains("'yarn global' commands have been removed")
        {
            continue;
        }
        if trimmed.starts_with('{')
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            if val.get("type").and_then(|v| v.as_str()) == Some("table")
                && let Some(data) = val.get("data")
                && let Some(body) = data.get("body").and_then(|v| v.as_array())
            {
                let head = data.get("head").and_then(|v| v.as_array());
                let find_col = |needle: &str, default_idx: usize| -> usize {
                    head.and_then(|cols| {
                        cols.iter().position(|c| {
                            c.as_str()
                                .is_some_and(|s| s.trim().eq_ignore_ascii_case(needle))
                        })
                    })
                    .unwrap_or(default_idx)
                };
                let name_idx = find_col("package", 0);
                let cur_idx = find_col("current", 1);
                let lat_idx = find_col("latest", 3);

                for row in body {
                    let Some(cells) = row.as_array() else {
                        continue;
                    };
                    let name = cells
                        .get(name_idx)
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or_default();
                    let current_version = cells
                        .get(cur_idx)
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or_default();
                    let latest_version = cells
                        .get(lat_idx)
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or_default();
                    if name.is_empty()
                        || latest_version.is_empty()
                        || current_version == latest_version
                    {
                        continue;
                    }
                    packages.push(OutdatedPackage {
                        manager: "yarn".to_string(),
                        name: name.to_string(),
                        current_version: current_version.to_string(),
                        latest_version: latest_version.to_string(),
                        update_command: format!("yarn global upgrade {name}"),
                    });
                }
            }
            continue;
        }

        // Plain-text Yarn Classic table fallback:
        // `Package  Current  Wanted  Latest  Package Type  URL`
        let cols: Vec<&str> = if trimmed.contains('|') {
            trimmed
                .split('|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            trimmed.split_whitespace().collect()
        };
        if cols.len() < 4 {
            continue;
        }
        if cols[0].eq_ignore_ascii_case("package")
            || cols[0].eq_ignore_ascii_case("info")
            || cols[0].eq_ignore_ascii_case("warning")
            || cols[0].eq_ignore_ascii_case("error")
            || cols[0].chars().all(|c| c == '-' || c == '=')
        {
            continue;
        }
        let name = cols[0];
        let current_version = cols[1];
        let latest_version = cols[3];
        if !name.is_empty()
            && !latest_version.is_empty()
            && current_version != latest_version
            && (current_version
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit())
                || current_version.starts_with('v'))
        {
            packages.push(OutdatedPackage {
                manager: "yarn".to_string(),
                name: name.to_string(),
                current_version: current_version.to_string(),
                latest_version: latest_version.to_string(),
                update_command: format!("yarn global upgrade {name}"),
            });
        }
    }
    packages
}

/// Embedded module metadata extracted from a compiled Go binary via `go version -m`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoBinaryModule {
    /// Main package import path used for `go install <pkg_path>@latest`.
    pub pkg_path: String,
    /// Root Go module path used for `go list -m <mod_path>@latest`.
    pub mod_path: String,
    /// Currently embedded module version (e.g. `v1.6.0`).
    pub current_version: String,
}

/// Parses `go version -m` text output into deduplicated [`GoBinaryModule`] records, skipping
/// unversioned `(devel)` builds.
pub fn parse_go_version_m(raw: &str) -> Vec<GoBinaryModule> {
    let mut entries = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut cur_pkg = String::new();
    let mut cur_mod = String::new();
    let mut cur_ver = String::new();

    let mut flush_current =
        |pkg: &mut String, mod_p: &mut String, ver: &mut String, out: &mut Vec<GoBinaryModule>| {
            if !pkg.is_empty()
                && !mod_p.is_empty()
                && !ver.is_empty()
                && ver != "(devel)"
                && seen_paths.insert(pkg.clone())
            {
                out.push(GoBinaryModule {
                    pkg_path: std::mem::take(pkg),
                    mod_path: std::mem::take(mod_p),
                    current_version: std::mem::take(ver),
                });
            } else {
                pkg.clear();
                mod_p.clear();
                ver.clear();
            }
        };

    for line in raw.lines() {
        if !line.starts_with(char::is_whitespace) {
            flush_current(&mut cur_pkg, &mut cur_mod, &mut cur_ver, &mut entries);
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 && cols[0] == "path" {
            cur_pkg = cols[1].trim().to_string();
        } else if cols.len() >= 3 && cols[0] == "mod" {
            cur_mod = cols[1].trim().to_string();
            cur_ver = cols[2].trim().to_string();
        }
    }
    flush_current(&mut cur_pkg, &mut cur_mod, &mut cur_ver, &mut entries);
    entries
}

/// Constructs a Go [`OutdatedPackage`] entry when `latest_version` differs from
/// `bin.current_version`.
#[must_use]
pub fn build_go_outdated_package(
    bin: &GoBinaryModule,
    latest_version: &str,
) -> Option<OutdatedPackage> {
    let latest = latest_version.trim();
    if latest.is_empty() || latest == "(devel)" || latest == bin.current_version {
        return None;
    }
    Some(OutdatedPackage {
        manager: "go".to_string(),
        name: bin.pkg_path.clone(),
        current_version: bin.current_version.clone(),
        latest_version: latest.to_string(),
        update_command: format!("go install {}@latest", bin.pkg_path),
    })
}

/// Parses `deno upgrade --dry-run` output into [`OutdatedPackage`] entries.
pub fn parse_deno_upgrade_dry_run(raw: &str) -> Vec<OutdatedPackage> {
    let mut current = String::new();
    let mut latest = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some((_, rest)) = trimmed.split_once("->") {
            let left_ver = trimmed
                .split("->")
                .next()
                .and_then(|l| l.split_whitespace().last())
                .map(|v| v.trim().trim_start_matches('v'))
                .unwrap_or_default();
            let right_ver = rest
                .split_whitespace()
                .next()
                .map(|v| v.trim().trim_start_matches('v'))
                .unwrap_or_default();
            if !right_ver.is_empty() {
                current = left_ver.to_string();
                latest = right_ver.to_string();
                break;
            }
        }
        if lower.contains("local deno version")
            && let Some(ver) = trimmed
                .split_whitespace()
                .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))
        {
            current = ver.trim_start_matches('v').to_string();
        }
        if (lower.contains("found latest version") || lower.contains("newer version is available"))
            && let Some(ver) = trimmed.split_whitespace().last()
        {
            let cleaned = ver.trim().trim_end_matches('.').trim_start_matches('v');
            if cleaned.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                latest = cleaned.to_string();
            }
        }
    }
    if latest.is_empty() || latest == current {
        return Vec::new();
    }
    vec![OutdatedPackage {
        manager: "deno".to_string(),
        name: "deno".to_string(),
        current_version: current,
        latest_version: latest,
        update_command: "deno upgrade".to_string(),
    }]
}

/// Parses `gem outdated` output (`<name> (<current> < <latest>)`) into [`OutdatedPackage`] entries.
pub fn parse_gem_outdated(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name_part, paren_inner)) = trimmed.rsplit_once('(') else {
            continue;
        };
        let Some(versions_part) = paren_inner.strip_suffix(')') else {
            continue;
        };
        let Some((cur, lat)) = versions_part.split_once('<') else {
            continue;
        };
        let name = name_part.trim();
        let current_version = cur.trim();
        let latest_version = lat.trim();
        if name.is_empty() || latest_version.is_empty() {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "gem".to_string(),
            name: name.to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            update_command: format!("gem update {name}"),
        });
    }
    packages
}

/// Parses `composer global outdated --format=json` output into [`OutdatedPackage`] entries.
pub fn parse_composer_outdated_json(raw: &str) -> Vec<OutdatedPackage> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let items = val
        .get("installed")
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array());
    let Some(arr) = items else {
        return Vec::new();
    };
    let mut packages = Vec::new();
    for item in arr {
        let Some(name) = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let current = item
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or_default();
        let latest = item
            .get("latest")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or_default();
        if latest.is_empty() || latest == current {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "composer".to_string(),
            name: name.to_string(),
            current_version: current.to_string(),
            latest_version: latest.to_string(),
            update_command: format!("composer global update {name}"),
        });
    }
    packages
}

/// Extracts `(app_name, current_version, feed_url)` from a macOS XML `Info.plist` containing a
/// Sparkle `SUFeedURL` entry.
pub fn parse_sparkle_info_plist(raw: &str, app_path: &Path) -> Option<(String, String, String)> {
    let raw_feed = crate::uninstaller::extract_plist_string(raw, "SUFeedURL")?;
    let feed_url = crate::upgrade::validate_safe_public_https_url(&raw_feed)?;
    let version = crate::uninstaller::extract_plist_string(raw, "CFBundleShortVersionString")
        .or_else(|| crate::uninstaller::extract_plist_string(raw, "CFBundleVersion"))?;
    let name = crate::uninstaller::extract_plist_string(raw, "CFBundleDisplayName")
        .or_else(|| crate::uninstaller::extract_plist_string(raw, "CFBundleName"))
        .or_else(|| {
            app_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
        })?;
    Some((name, version, feed_url))
}

pub(crate) fn binary_exists_in_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    #[cfg(target_os = "windows")]
    let pathext: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    for dir in std::env::split_paths(&path_var) {
        let candidate: PathBuf = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
        #[cfg(target_os = "windows")]
        {
            for ext in &pathext {
                let ext_candidate: PathBuf = dir.join(format!("{bin}{ext}"));
                if ext_candidate.is_file() {
                    return true;
                }
            }
        }
    }
    false
}

struct CommandCapture {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_read_only_bounded_in_dir(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<CommandCapture> {
    if cancel.is_cancelled() {
        return None;
    }
    let should_cancel = || cancel.is_cancelled();
    let out = run_command_bounded_in_dir_with_cancel(
        program,
        args,
        &[],
        cwd,
        timeout,
        MAX_OUTDATED_STDOUT_BYTES,
        Some(&should_cancel),
    )
    .ok()?;
    if cancel.is_cancelled() {
        return None;
    }
    Some(CommandCapture {
        exit_code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

struct ManagerProbeSpec {
    id: &'static str,
    bin: &'static str,
    args: &'static [&'static str],
    accept_exit_codes: &'static [i32],
    combine_stderr: bool,
    parser: fn(&str) -> Vec<OutdatedPackage>,
}

const MANAGER_PROBES: &[ManagerProbeSpec] = &[
    ManagerProbeSpec {
        id: "brew",
        bin: "brew",
        args: &["outdated", "--json=v2"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_brew_outdated_json,
    },
    ManagerProbeSpec {
        id: "mas",
        bin: "mas",
        args: &["outdated"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_mas_outdated,
    },
    ManagerProbeSpec {
        id: "winget",
        bin: "winget",
        args: &["upgrade", "--accept-source-agreements"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_winget_upgrade,
    },
    ManagerProbeSpec {
        id: "scoop",
        bin: "scoop",
        args: &["status"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_scoop_status,
    },
    ManagerProbeSpec {
        id: "choco",
        bin: "choco",
        args: &["outdated", "-r"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_choco_outdated,
    },
    ManagerProbeSpec {
        id: "pacman",
        bin: "pacman",
        args: &["-Qu"],
        accept_exit_codes: &[0, 1],
        combine_stderr: false,
        parser: parse_pacman_qu,
    },
    ManagerProbeSpec {
        id: "apt",
        bin: "apt",
        args: &["list", "--upgradable"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_apt_upgradable,
    },
    ManagerProbeSpec {
        id: "dnf",
        bin: "dnf",
        args: &["check-update", "-q"],
        accept_exit_codes: &[0, 100],
        combine_stderr: false,
        parser: parse_dnf_check_update,
    },
    ManagerProbeSpec {
        id: "flatpak",
        bin: "flatpak",
        args: &["remote-ls", "--updates", "--columns=application,version"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_flatpak_updates,
    },
    ManagerProbeSpec {
        id: "snap",
        bin: "snap",
        args: &["refresh", "--list"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_snap_refresh_list,
    },
    ManagerProbeSpec {
        id: "nix",
        bin: "nix-env",
        args: &["-u", "--dry-run"],
        accept_exit_codes: &[0],
        combine_stderr: true,
        parser: parse_nix_env_dry_run,
    },
    ManagerProbeSpec {
        id: "cargo",
        bin: "cargo-install-update",
        args: &["install-update", "--list"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_cargo_install_update,
    },
    ManagerProbeSpec {
        id: "rustup",
        bin: "rustup",
        args: &["check"],
        accept_exit_codes: &[0, 100],
        combine_stderr: false,
        parser: parse_rustup_check,
    },
    ManagerProbeSpec {
        id: "uv",
        bin: "uv",
        args: &["tool", "list", "--outdated"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_uv_tool_outdated,
    },
    ManagerProbeSpec {
        id: "pip",
        bin: "pip",
        args: &["list", "--outdated", "--format=json"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_pip_outdated_json,
    },
    ManagerProbeSpec {
        id: "npm",
        bin: "npm",
        args: &["outdated", "-g", "--json"],
        accept_exit_codes: &[0, 1],
        combine_stderr: false,
        parser: parse_npm_outdated_json,
    },
    ManagerProbeSpec {
        id: "pnpm",
        bin: "pnpm",
        args: &["outdated", "-g", "--format", "json"],
        accept_exit_codes: &[0, 1],
        combine_stderr: false,
        parser: parse_pnpm_outdated_json,
    },
    ManagerProbeSpec {
        id: "bun",
        bin: "bun",
        args: &["outdated", "-g", "--no-progress"],
        accept_exit_codes: &[0, 1],
        combine_stderr: false,
        parser: parse_bun_outdated,
    },
    ManagerProbeSpec {
        id: "deno",
        bin: "deno",
        args: &["upgrade", "--dry-run"],
        accept_exit_codes: &[0],
        combine_stderr: true,
        parser: parse_deno_upgrade_dry_run,
    },
    ManagerProbeSpec {
        id: "mise",
        bin: "mise",
        args: &["outdated", "--json"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_mise_outdated_json,
    },
    ManagerProbeSpec {
        id: "gem",
        bin: "gem",
        args: &["outdated"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_gem_outdated,
    },
    ManagerProbeSpec {
        id: "composer",
        bin: "composer",
        args: &["global", "outdated", "--format=json"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_composer_outdated_json,
    },
];

fn probe_yarn_global_outdated(cancel: &CancellationToken) -> Option<Vec<OutdatedPackage>> {
    if cancel.is_cancelled() || !binary_exists_in_path("yarn") {
        return None;
    }
    let ver_cap =
        run_read_only_bounded_in_dir("yarn", &["--version"], None, QUICK_CMD_TIMEOUT, cancel)?;
    if ver_cap.exit_code != Some(0) {
        return None;
    }
    let major = ver_cap
        .stdout
        .trim()
        .trim_start_matches(['v', 'V'])
        .split('.')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    // Yarn Berry (2+) removed `yarn global`; skip cleanly without failing.
    if major >= 2 {
        return Some(Vec::new());
    }

    let dir_cap =
        run_read_only_bounded_in_dir("yarn", &["global", "dir"], None, QUICK_CMD_TIMEOUT, cancel)?;
    if dir_cap.exit_code != Some(0) {
        return Some(Vec::new());
    }
    let global_dir = PathBuf::from(dir_cap.stdout.trim());
    if !global_dir.is_dir() || !global_dir.join("package.json").is_file() {
        return Some(Vec::new());
    }

    let out_cap = run_read_only_bounded_in_dir(
        "yarn",
        &["outdated", "--json"],
        Some(&global_dir),
        manager_probe_timeout("yarn"),
        cancel,
    )?;
    if !matches!(out_cap.exit_code, Some(0 | 1)) {
        return None;
    }
    Some(parse_yarn_outdated(&out_cap.stdout))
}

fn match_pipx_outdated_for_venv(
    venv: &PipxInstalledVenv,
    pip_outdated: &[OutdatedPackage],
) -> Option<OutdatedPackage> {
    let target_norm = normalize_pep503_name(&venv.package_name);
    let fallback_norm = normalize_pep503_name(&venv.venv_name);
    let found = pip_outdated.iter().find(|pkg| {
        let pkg_norm = normalize_pep503_name(&pkg.name);
        pkg_norm == target_norm || pkg_norm == fallback_norm
    })?;
    let current = if venv.current_version.is_empty() {
        found.current_version.clone()
    } else {
        venv.current_version.clone()
    };
    if found.latest_version.is_empty() || found.latest_version == current {
        return None;
    }
    Some(OutdatedPackage {
        manager: "pipx".to_string(),
        name: venv.venv_name.clone(),
        current_version: current,
        latest_version: found.latest_version.clone(),
        update_command: format!("pipx upgrade {}", venv.venv_name),
    })
}

fn probe_pipx_outdated(cancel: &CancellationToken) -> Option<Vec<OutdatedPackage>> {
    if cancel.is_cancelled() || !binary_exists_in_path("pipx") {
        return None;
    }
    let list_cap = run_read_only_bounded_in_dir(
        "pipx",
        &["list", "--json"],
        None,
        manager_probe_timeout("pipx"),
        cancel,
    )?;
    if list_cap.exit_code != Some(0) {
        return None;
    }
    let pre_parsed = parse_pipx_list_json(&list_cap.stdout);
    if !pre_parsed.is_empty() {
        return Some(pre_parsed);
    }

    let venvs: Vec<PipxInstalledVenv> = parse_pipx_installed_venvs(&list_cap.stdout)
        .into_iter()
        .take(MAX_PIPX_VENVS)
        .collect();
    if venvs.is_empty() {
        return Some(Vec::new());
    }

    let mut packages = Vec::new();
    for chunk in venvs.chunks(PIPX_PROBE_CONCURRENCY) {
        if cancel.is_cancelled() {
            return None;
        }
        let batch: Vec<Option<OutdatedPackage>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(chunk.len());
            for venv in chunk {
                handles.push(s.spawn(move || {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    let cap = run_read_only_bounded_in_dir(
                        "pipx",
                        &[
                            "runpip",
                            &venv.venv_name,
                            "list",
                            "--outdated",
                            "--format=json",
                        ],
                        None,
                        manager_probe_timeout("pipx"),
                        cancel,
                    )?;
                    if cap.exit_code != Some(0) {
                        return None;
                    }
                    let pip_outdated = parse_pip_outdated_json(&cap.stdout);
                    match_pipx_outdated_for_venv(venv, &pip_outdated)
                }));
            }
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });
        packages.extend(batch.into_iter().flatten());
    }

    Some(packages)
}

fn resolve_go_bin_dirs(cancel: &CancellationToken) -> Option<Vec<PathBuf>> {
    let cap = run_read_only_bounded_in_dir(
        "go",
        &["env", "GOBIN", "GOPATH"],
        None,
        QUICK_CMD_TIMEOUT,
        cancel,
    )?;
    if cap.exit_code != Some(0) {
        return None;
    }
    let mut dirs = Vec::new();
    let mut lines = cap.stdout.lines();
    if let Some(gobin) = lines.next().map(str::trim).filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(gobin));
    }
    if let Some(gopath) = lines.next().map(str::trim).filter(|s| !s.is_empty()) {
        for base in std::env::split_paths(gopath) {
            dirs.push(base.join("bin"));
        }
    }
    if let Some(gobin) = std::env::var_os("GOBIN").filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(gobin));
    }
    if let Some(gopath) = std::env::var_os("GOPATH").filter(|s| !s.is_empty()) {
        for base in std::env::split_paths(&gopath) {
            dirs.push(base.join("bin"));
        }
    }
    let mut deduped = Vec::new();
    for d in dirs {
        if d.is_dir() && !deduped.contains(&d) {
            deduped.push(d);
        }
    }
    Some(deduped)
}

fn collect_go_bin_files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if files.len() >= MAX_GO_BINARIES {
                return files;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            if path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with('.'))
            {
                continue;
            }
            files.push(path);
        }
    }
    files
}

fn probe_go_outdated(cancel: &CancellationToken) -> Option<Vec<OutdatedPackage>> {
    if cancel.is_cancelled() || !binary_exists_in_path("go") {
        return None;
    }
    let bin_dirs = resolve_go_bin_dirs(cancel)?;
    let bin_files = collect_go_bin_files(&bin_dirs);
    if bin_files.is_empty() {
        return Some(Vec::new());
    }

    let mut os_args: Vec<&OsStr> = Vec::with_capacity(bin_files.len() + 2);
    os_args.push(OsStr::new("version"));
    os_args.push(OsStr::new("-m"));
    for f in &bin_files {
        os_args.push(f.as_os_str());
    }
    let should_cancel = || cancel.is_cancelled();
    let ver_out = run_command_bounded_os_with_cancel(
        "go",
        &os_args,
        &[],
        None,
        manager_probe_timeout("go"),
        MAX_OUTDATED_STDOUT_BYTES,
        Some(&should_cancel),
    )
    .ok()?;
    if cancel.is_cancelled() || (!ver_out.status.success() && ver_out.stdout.is_empty()) {
        return None;
    }

    let raw_m = String::from_utf8_lossy(&ver_out.stdout);
    let modules: Vec<GoBinaryModule> = parse_go_version_m(&raw_m)
        .into_iter()
        .take(MAX_GO_LOOKUP_MODULES)
        .collect();
    if modules.is_empty() {
        return Some(Vec::new());
    }

    let unique_mods: Vec<String> = modules
        .iter()
        .map(|m| m.mod_path.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let go_timeout = manager_probe_timeout("go");
    let mut latest_by_mod: BTreeMap<String, String> = BTreeMap::new();
    let mut fallback_mods: Vec<String> = Vec::new();

    for batch in unique_mods.chunks(GO_LIST_BATCH_SIZE) {
        if cancel.is_cancelled() {
            return None;
        }
        let targets: Vec<String> = batch.iter().map(|m| format!("{m}@latest")).collect();
        let mut args: Vec<&str> = Vec::with_capacity(5 + targets.len());
        args.push("list");
        args.push("-m");
        args.push("-e");
        args.push("-f");
        args.push("{{.Path}}\t{{.Version}}\t{{if .Error}}{{.Error.Err}}{{end}}");
        args.push("--");
        for t in &targets {
            args.push(t.as_str());
        }

        if let Some(cap) = run_read_only_bounded_in_dir("go", &args, None, go_timeout, cancel)
            && cap.exit_code == Some(0)
        {
            let parsed = parse_go_list_batch_output(&cap.stdout);
            if !parsed.is_empty() {
                latest_by_mod.extend(parsed);
                continue;
            }
        }
        if cancel.is_cancelled() {
            return None;
        }
        fallback_mods.extend(batch.iter().cloned());
    }

    for chunk in fallback_mods.chunks(GO_FALLBACK_CONCURRENCY) {
        if cancel.is_cancelled() {
            return None;
        }
        let chunk_map: BTreeMap<String, String> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(chunk.len());
            for mod_path in chunk {
                handles.push(s.spawn(move || {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    let target = format!("{mod_path}@latest");
                    let cap = run_read_only_bounded_in_dir(
                        "go",
                        &["list", "-m", "-f", "{{.Version}}", "--", &target],
                        None,
                        go_timeout,
                        cancel,
                    )?;
                    if cap.exit_code != Some(0) {
                        return None;
                    }
                    let latest = cap.stdout.lines().next().map(str::trim).unwrap_or_default();
                    if latest.is_empty() {
                        None
                    } else {
                        Some((mod_path.clone(), latest.to_string()))
                    }
                }));
            }
            handles
                .into_iter()
                .filter_map(|h| h.join().ok().flatten())
                .collect()
        });
        latest_by_mod.extend(chunk_map);
    }

    let packages = modules
        .iter()
        .filter_map(|bin| {
            let latest = latest_by_mod.get(&bin.mod_path)?;
            build_go_outdated_package(bin, latest)
        })
        .collect();
    Some(packages)
}

fn should_probe_manager(profile: &PlatformProfile, spec: &ManagerProbeSpec) -> bool {
    let detected = match spec.id {
        "brew" => profile.has_pkg_manager(PackageManager::Brew),
        "winget" => profile.has_pkg_manager(PackageManager::Winget),
        "scoop" => profile.has_pkg_manager(PackageManager::Scoop),
        "choco" => profile.has_pkg_manager(PackageManager::Choco),
        "pacman" => profile.has_pkg_manager(PackageManager::Pacman),
        "apt" => profile.has_pkg_manager(PackageManager::Apt),
        "dnf" => profile.has_pkg_manager(PackageManager::Dnf),
        "flatpak" => profile.has_pkg_manager(PackageManager::Flatpak),
        "snap" => profile.has_pkg_manager(PackageManager::Snap),
        "nix" => profile.has_pkg_manager(PackageManager::Nix),
        _ => false,
    };
    detected || binary_exists_in_path(spec.bin)
}

fn manager_selected_by_filter(
    manager_id: &str,
    included_managers: &[String],
    excluded_managers: &[String],
) -> bool {
    let included_ok = included_managers.is_empty()
        || included_managers
            .iter()
            .any(|m| m.eq_ignore_ascii_case(manager_id));
    let excluded = excluded_managers
        .iter()
        .any(|m| m.eq_ignore_ascii_case(manager_id));
    included_ok && !excluded
}

/// Parses batched `go list -m -e -f '{{.Path}}\t{{.Version}}\t{{if .Error}}{{.Error.Err}}{{end}}'` output.
pub(crate) fn parse_go_list_batch_output(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.splitn(3, '\t');
        let Some(mod_path) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(version) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let error_col = cols.next().map(str::trim).unwrap_or_default();
        if !error_col.is_empty() {
            continue;
        }
        map.insert(mod_path.to_string(), version.to_string());
    }
    map
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn collect_sparkle_outdated_with_fetcher<F>(
    apps: &[crate::upgrade::SparkleAppInfo],
    cancel: &CancellationToken,
    fetch_xml: F,
) -> (
    Vec<OutdatedPackage>,
    BTreeMap<(String, String), OutdatedPackageMeta>,
)
where
    F: Fn(&str) -> Option<String> + Sync,
{
    let mut packages = Vec::new();
    let mut meta = BTreeMap::new();
    if apps.is_empty() || cancel.is_cancelled() {
        return (packages, meta);
    }

    let capped = &apps[..apps.len().min(MAX_SPARKLE_APPS)];
    for chunk in capped.chunks(SPARKLE_PROBE_CONCURRENCY) {
        if cancel.is_cancelled() {
            break;
        }
        let candidates: Vec<Option<crate::upgrade::UniversalUpgradeCandidate>> =
            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(chunk.len());
                for app in chunk {
                    let fetch_ref = &fetch_xml;
                    handles.push(s.spawn(move || {
                        if cancel.is_cancelled() {
                            return None;
                        }
                        let xml = fetch_ref(&app.feed_url)?;
                        if cancel.is_cancelled() {
                            return None;
                        }
                        crate::upgrade::parse_sparkle_appcast_xml(app, &xml)
                    }));
                }
                handles.into_iter().filter_map(|h| h.join().ok()).collect()
            });

        for cand in candidates.into_iter().flatten() {
            meta.insert(
                ("sparkle".to_string(), cand.name.clone()),
                OutdatedPackageMeta {
                    released_at: cand.released_at,
                    release_notes_url: cand.release_notes_url,
                    release_notes: cand.release_notes,
                },
            );
            packages.push(OutdatedPackage {
                manager: "sparkle".to_string(),
                name: cand.name,
                current_version: cand.current_version,
                latest_version: cand.latest_version,
                update_command: cand.update_command,
            });
        }
    }

    (packages, meta)
}

#[cfg(target_os = "macos")]
fn default_macos_sparkle_app_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let sys_apps = PathBuf::from("/Applications");
    if sys_apps.is_dir() {
        dirs.push(sys_apps);
    }
    if let Some(home) = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| broomie_platform::is_real_home_dir(h))
    {
        let user_apps = home.join("Applications");
        if user_apps.is_dir() {
            dirs.push(user_apps);
        }
    }
    dirs
}

#[cfg(target_os = "macos")]
type SparkleOutdatedBatch = (
    Vec<OutdatedPackage>,
    BTreeMap<(String, String), OutdatedPackageMeta>,
);

#[cfg(target_os = "macos")]
fn probe_macos_sparkle_outdated(cancel: &CancellationToken) -> Option<SparkleOutdatedBatch> {
    if cancel.is_cancelled() {
        return None;
    }
    let app_dirs = default_macos_sparkle_app_dirs();
    if app_dirs.is_empty() {
        return None;
    }
    let apps = crate::upgrade::discover_sparkle_apps_in_dirs(&app_dirs);
    if apps.is_empty() {
        return None;
    }

    let timeout = manager_probe_timeout("sparkle");
    let (packages, meta) = collect_sparkle_outdated_with_fetcher(&apps, cancel, |feed_url| {
        let safe_url = crate::upgrade::validate_safe_public_https_url(feed_url)?;
        let cap = run_read_only_bounded_in_dir(
            "curl",
            &[
                "-fsSL",
                "--globoff",
                "--max-time",
                "6",
                "--connect-timeout",
                "3",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                "3",
                "--",
                &safe_url,
            ],
            None,
            timeout,
            cancel,
        )?;
        if cap.exit_code == Some(0) {
            Some(cap.stdout)
        } else {
            None
        }
    });
    if cancel.is_cancelled() {
        return None;
    }
    Some((packages, meta))
}

/// Strictly read-only outdated package collector across 20+ detected package managers.
///
/// Probes detected managers in parallel with per-manager timeouts (honoring `cancel` immediately)
/// and gracefully skips missing, offline, or failing managers without failing the whole report.
pub fn collect_outdated_packages(
    profile: &PlatformProfile,
    cancel: &CancellationToken,
) -> OutdatedReport {
    collect_outdated_packages_filtered(profile, &[], &[], cancel)
}

/// Policy-filtered variant of [`collect_outdated_packages`] that only probes managers matching
/// `included_managers` (when non-empty) and not excluded by `excluded_managers`.
pub fn collect_outdated_packages_filtered(
    profile: &PlatformProfile,
    included_managers: &[String],
    excluded_managers: &[String],
    cancel: &CancellationToken,
) -> OutdatedReport {
    collect_outdated_packages_with_meta(profile, included_managers, excluded_managers, cancel).0
}

/// Policy-filtered variant of [`collect_outdated_packages`] returning both [`OutdatedReport`] and
/// per-package [`OutdatedPackageMeta`] (`released_at`, `release_notes_url`) keyed by
/// `(manager, package_name)`.
pub fn collect_outdated_packages_with_meta(
    profile: &PlatformProfile,
    included_managers: &[String],
    excluded_managers: &[String],
    cancel: &CancellationToken,
) -> (
    OutdatedReport,
    BTreeMap<(String, String), OutdatedPackageMeta>,
) {
    let started = Instant::now();
    let mut packages = Vec::new();
    let mut checked_managers = Vec::new();
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut meta: BTreeMap<(String, String), OutdatedPackageMeta> = BTreeMap::new();

    if cancel.is_cancelled() {
        return (
            OutdatedReport {
                packages,
                checked_managers,
                duration_ms: 0,
            },
            meta,
        );
    }

    let active_specs: Vec<&ManagerProbeSpec> = MANAGER_PROBES
        .iter()
        .filter(|spec| {
            manager_selected_by_filter(spec.id, included_managers, excluded_managers)
                && should_probe_manager(profile, spec)
        })
        .collect();
    let probe_pipx = manager_selected_by_filter("pipx", included_managers, excluded_managers)
        && binary_exists_in_path("pipx");
    let probe_yarn = manager_selected_by_filter("yarn", included_managers, excluded_managers)
        && binary_exists_in_path("yarn");
    let probe_go = manager_selected_by_filter("go", included_managers, excluded_managers)
        && binary_exists_in_path("go");

    let mut probe_results: Vec<(&'static str, Vec<OutdatedPackage>)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(active_specs.len() + 3);
        for spec in active_specs {
            handles.push(s.spawn(move || {
                if cancel.is_cancelled() {
                    return None;
                }
                let timeout = manager_probe_timeout(spec.id);
                let cap = run_read_only_bounded_in_dir(spec.bin, spec.args, None, timeout, cancel)?;
                let code = cap.exit_code?;
                if !spec.accept_exit_codes.contains(&code) {
                    return None;
                }
                // `pacman -Qu` exits 1 with empty stdout when up to date, and exits 1 with error
                // output if lock/db failed; only count empty stdout for exit 1 on pacman.
                if spec.id == "pacman" && code == 1 && !cap.stdout.trim().is_empty() {
                    return None;
                }
                let raw = if spec.combine_stderr {
                    format!("{}\n{}", cap.stdout, cap.stderr)
                } else {
                    cap.stdout
                };
                let mut parsed = (spec.parser)(&raw);
                // When inside an active Python virtualenv, also collect `uv pip` outdated packages.
                if spec.id == "uv"
                    && std::env::var_os("VIRTUAL_ENV").is_some()
                    && let Some(pip_cap) = run_read_only_bounded_in_dir(
                        "uv",
                        &["pip", "list", "--outdated", "--format=json"],
                        None,
                        timeout,
                        cancel,
                    )
                    && pip_cap.exit_code == Some(0)
                {
                    for pkg in parse_uv_outdated_json(&pip_cap.stdout) {
                        if !parsed
                            .iter()
                            .any(|existing| existing.name.eq_ignore_ascii_case(&pkg.name))
                        {
                            parsed.push(pkg);
                        }
                    }
                }
                Some((spec.id, parsed))
            }));
        }
        if probe_pipx {
            handles.push(s.spawn(move || probe_pipx_outdated(cancel).map(|pkgs| ("pipx", pkgs))));
        }
        if probe_yarn {
            handles.push(
                s.spawn(move || probe_yarn_global_outdated(cancel).map(|pkgs| ("yarn", pkgs))),
            );
        }
        if probe_go {
            handles.push(s.spawn(move || probe_go_outdated(cancel).map(|pkgs| ("go", pkgs))));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .collect()
    });
    probe_results.retain(|(_, _)| !cancel.is_cancelled());

    if cancel.is_cancelled() {
        return (
            OutdatedReport {
                packages: Vec::new(),
                checked_managers: Vec::new(),
                duration_ms: 0,
            },
            BTreeMap::new(),
        );
    }

    for (manager_id, parsed) in probe_results {
        checked_managers.push(manager_id.to_string());
        packages.extend(parsed);
    }

    #[cfg(target_os = "macos")]
    if !cancel.is_cancelled()
        && manager_selected_by_filter("sparkle", included_managers, excluded_managers)
        && let Some((sparkle_pkgs, sparkle_meta)) = probe_macos_sparkle_outdated(cancel)
    {
        checked_managers.push("sparkle".to_string());
        packages.extend(sparkle_pkgs);
        meta.extend(sparkle_meta);
    }

    checked_managers.sort();
    checked_managers.dedup();

    packages.sort_by(|a, b| {
        a.manager.cmp(&b.manager).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });

    let duration_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

    (
        OutdatedReport {
            packages,
            checked_managers,
            duration_ms,
        },
        meta,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manager_selected_by_filter_respects_include_and_exclude_case_insensitively() {
        let empty: Vec<String> = Vec::new();
        assert!(manager_selected_by_filter("cargo", &empty, &empty));

        let only_cargo = vec!["Cargo".to_string()];
        assert!(manager_selected_by_filter("cargo", &only_cargo, &empty));
        assert!(!manager_selected_by_filter("pip", &only_cargo, &empty));

        let excl_cargo = vec!["CARGO".to_string()];
        assert!(!manager_selected_by_filter(
            "cargo",
            &only_cargo,
            &excl_cargo
        ));
        assert!(manager_selected_by_filter("pip", &empty, &excl_cargo));
    }

    #[test]
    fn pipx_installed_venv_metadata_and_pep503_matching_work_without_latest_version() {
        let real_pipx_json = r#"{
            "pipx_spec_version": "0.1",
            "venvs": {
                "ansible-core": {
                    "metadata": {
                        "main_package": {
                            "package": "ansible_core",
                            "package_or_url": "ansible-core",
                            "package_version": "2.16.0"
                        }
                    }
                },
                "ruff": {
                    "metadata": {
                        "main_package": {
                            "package": "ruff",
                            "package_version": "0.5.0"
                        }
                    }
                }
            }
        }"#;
        assert!(parse_pipx_list_json(real_pipx_json).is_empty());

        let venvs = parse_pipx_installed_venvs(real_pipx_json);
        assert_eq!(venvs.len(), 2);

        let ansible = venvs
            .iter()
            .find(|v| v.venv_name == "ansible-core")
            .expect("ansible-core venv");
        assert_eq!(ansible.package_name, "ansible_core");
        assert_eq!(ansible.current_version, "2.16.0");

        let pip_outdated = parse_pip_outdated_json(
            r#"[{"name":"ansible-core","version":"2.16.0","latest_version":"2.17.1"}]"#,
        );
        let matched = match_pipx_outdated_for_venv(ansible, &pip_outdated)
            .expect("PEP 503 matching should match ansible_core with ansible-core");
        assert_eq!(matched.manager, "pipx");
        assert_eq!(matched.name, "ansible-core");
        assert_eq!(matched.current_version, "2.16.0");
        assert_eq!(matched.latest_version, "2.17.1");
        assert_eq!(matched.update_command, "pipx upgrade ansible-core");
    }

    #[test]
    fn composer_outdated_and_go_batch_and_manager_timeouts_are_accurate() {
        let composer = parse_composer_outdated_json(
            r#"{"installed":[{"name":"laravel/installer","version":"v5.7.0","latest":"v5.8.1"}]}"#,
        );
        assert_eq!(composer.len(), 1);
        assert_eq!(
            composer[0].update_command,
            "composer global update laravel/installer"
        );

        let batch = "\
github.com/cli/cli/v2\tv2.62.0\t\n\
example.com/private/pkg\t\tmodule example.com/private/pkg: reading failed\n\
golang.org/x/tools\tv0.27.0\t\n";
        let parsed = parse_go_list_batch_output(batch);
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed.get("github.com/cli/cli/v2").map(String::as_str),
            Some("v2.62.0")
        );
        assert!(!parsed.contains_key("example.com/private/pkg"));

        assert_eq!(manager_probe_timeout("brew"), Duration::from_secs(12));
        assert_eq!(manager_probe_timeout("winget"), Duration::from_secs(12));
        assert_eq!(manager_probe_timeout("dnf"), Duration::from_secs(12));
        assert_eq!(manager_probe_timeout("npm"), Duration::from_secs(6));
        assert_eq!(manager_probe_timeout("pip"), Duration::from_secs(6));
    }

    #[test]
    fn sparkle_fetcher_populates_outdated_package_meta_and_enforces_cooldown() {
        use chrono::Duration as ChronoDuration;

        let apps = vec![
            crate::upgrade::SparkleAppInfo {
                app_name: "RecentApp".to_string(),
                bundle_id: Some("com.example.recent".to_string()),
                current_version: "1.0.0".to_string(),
                feed_url: "https://example.com/recent.xml".to_string(),
                app_path: PathBuf::from("/Applications/RecentApp.app"),
            },
            crate::upgrade::SparkleAppInfo {
                app_name: "MatureApp".to_string(),
                bundle_id: Some("com.example.mature".to_string()),
                current_version: "2.0.0".to_string(),
                feed_url: "https://example.com/mature.xml".to_string(),
                app_path: PathBuf::from("/Applications/MatureApp.app"),
            },
        ];

        let recent_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel><item>
    <pubDate>Thu, 03 Dec 2026 12:00:00 +0000</pubDate>
    <sparkle:releaseNotesLink>https://example.com/notes/1.1.0</sparkle:releaseNotesLink>
    <enclosure url="https://example.com/RecentApp-1.1.0.dmg" sparkle:shortVersionString="1.1.0"/>
  </item></channel>
</rss>"#;
        let mature_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel><item>
    <pubDate>Mon, 02 Nov 2026 12:00:00 +0000</pubDate>
    <sparkle:releaseNotesLink>https://example.com/notes/2.1.0</sparkle:releaseNotesLink>
    <enclosure url="https://example.com/MatureApp-2.1.0.dmg" sparkle:shortVersionString="2.1.0"/>
  </item></channel>
</rss>"#;

        let cancel = CancellationToken::new();
        let (pkgs, mut meta) = collect_sparkle_outdated_with_fetcher(&apps, &cancel, |url| {
            if url.contains("recent") {
                Some(recent_xml.to_string())
            } else {
                Some(mature_xml.to_string())
            }
        });
        assert_eq!(pkgs.len(), 2);
        assert_eq!(meta.len(), 2);
        assert_eq!(
            meta.get(&("sparkle".to_string(), "RecentApp".to_string()))
                .and_then(|m| m.release_notes_url.as_deref()),
            Some("https://example.com/notes/1.1.0")
        );

        // Also include an npm package with sidecar release metadata to test Ready vs SkippedCooldown.
        let now = DateTime::parse_from_rfc3339("2026-12-04T12:00:00Z")
            .expect("valid timestamp")
            .with_timezone(&Utc);
        let mut all_pkgs = pkgs;
        all_pkgs.push(OutdatedPackage {
            manager: "npm".to_string(),
            name: "typescript".to_string(),
            current_version: "5.4.5".to_string(),
            latest_version: "5.5.2".to_string(),
            update_command: "npm install -g typescript@latest".to_string(),
        });
        meta.insert(
            ("npm".to_string(), "typescript".to_string()),
            OutdatedPackageMeta {
                released_at: Some(now - ChronoDuration::days(2)),
                release_notes_url: None,
                release_notes: None,
            },
        );

        let report = OutdatedReport {
            packages: all_pkgs,
            checked_managers: vec!["npm".to_string(), "sparkle".to_string()],
            duration_ms: 10,
        };
        let policy = crate::upgrade::UpgradePolicy {
            min_release_age_days: 7,
            ..Default::default()
        };
        let plan = crate::upgrade::plan_universal_upgrade_with_meta(report, &meta, &policy, now);
        assert_eq!(plan.skipped_cooldown_count, 2); // RecentApp (1d) + typescript (2d)
        assert_eq!(plan.manual_only_count, 1); // MatureApp (32d -> past cooldown -> ManualOnly for sparkle)
    }

    #[cfg(unix)]
    #[test]
    fn run_read_only_bounded_kills_subprocess_immediately_on_cancel() {
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            cancel_bg.cancel();
        });
        let started = Instant::now();
        let cap = run_read_only_bounded_in_dir(
            "sh",
            &["-c", "sleep 10"],
            None,
            Duration::from_secs(10),
            &cancel,
        );
        assert!(cap.is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn sparkle_url_validation_and_localized_winget_header_handling() {
        // SEC-26: local/insecure Sparkle feed URLs are rejected before probe.
        let insecure_plist = "<plist><dict><key>CFBundleName</key><string>Bad</string><key>CFBundleShortVersionString</key><string>1.0</string><key>SUFeedURL</key><string>http://127.0.0.1/feed.xml</string></dict></plist>";
        assert!(
            parse_sparkle_info_plist(insecure_plist, Path::new("/Applications/Bad.app")).is_none()
        );

        // SEC-36: localized German winget table with 5 multi-space columns drops localized Source column.
        let de_winget = "\
Name                        Paket-ID                     Version       Verfügbar     Quelle
---------------------------------------------------------------------------------------------------
Demo Tool                   Vendor.DemoTool              1.0.0         1.1.0         customsrc
";
        let pkgs = parse_winget_upgrade(de_winget);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "Vendor.DemoTool");
        assert_eq!(pkgs[0].current_version, "1.0.0");
        assert_eq!(pkgs[0].latest_version, "1.1.0");
    }
}
