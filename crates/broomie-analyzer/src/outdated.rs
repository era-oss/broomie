use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use broomie_platform::{PackageManager, PlatformProfile, run_command_bounded};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

const OUTDATED_CMD_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_OUTDATED_STDOUT_BYTES: usize = 2 * 1024 * 1024;

/// Canonical identifiers for all 20+ supported package managers in [`collect_outdated_packages`]
/// and universal upgrade planning.
pub const SUPPORTED_UPGRADE_MANAGERS: &[&str] = &[
    "brew", "mas", "sparkle", "winget", "scoop", "choco", "pacman", "apt", "dnf", "flatpak",
    "snap", "nix", "cargo", "rustup", "uv", "pip", "pipx", "npm", "pnpm", "bun", "mise", "gem",
    "composer",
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

        let saw_source_col = header_cols.as_ref().is_some_and(|c| c.source_col.is_some());
        let parsed = header_cols
            .as_ref()
            .and_then(|cols| slice_winget_row_by_char_cols(untrimmed, cols))
            .or_else(|| {
                let mut cols = split_multi_spaces(segment);
                if cols.len() >= 5
                    && (saw_source_col || cols.last().is_some_and(|s| is_known_winget_source(s)))
                {
                    cols.pop();
                } else if cols.len() == 4 && cols.last().is_some_and(|s| is_known_winget_source(s))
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
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((toolchain, rest)) = trimmed.split_once(" - Update available :") else {
            continue;
        };
        let Some((cur_part, lat_part)) = rest.split_once("->") else {
            continue;
        };
        let name = toolchain.trim();
        let current_version = cur_part.split_whitespace().next().unwrap_or("").trim();
        let latest_version = lat_part.split_whitespace().next().unwrap_or("").trim();
        if name.is_empty() || latest_version.is_empty() {
            continue;
        }
        packages.push(OutdatedPackage {
            manager: "rustup".to_string(),
            name: name.to_string(),
            current_version: current_version.to_string(),
            latest_version: latest_version.to_string(),
            update_command: format!("rustup update {name}"),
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

/// Parses `pip list --outdated --format=json` output into [`OutdatedPackage`] entries.
pub fn parse_pip_outdated_json(raw: &str) -> Vec<OutdatedPackage> {
    parse_py_pip_outdated_json(raw, "pip", "pip install --upgrade")
}

/// Parses `pipx list --json` output into [`OutdatedPackage`] entries when outdated metadata is present.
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
            if !name.is_empty() && !latest.is_empty() && latest != current {
                packages.push(OutdatedPackage {
                    manager: "pipx".to_string(),
                    name: name.clone(),
                    current_version: current.to_string(),
                    latest_version: latest.to_string(),
                    update_command: format!("pipx upgrade {name}"),
                });
            }
        }
    }
    if let Some(outdated) = val.get("outdated").and_then(|v| v.as_array()) {
        for item in outdated {
            let Some(name) = item
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let current = item
                .get("current")
                .or_else(|| item.get("package_version"))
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

/// Parses `bun outdated` table output into [`OutdatedPackage`] entries.
pub fn parse_bun_outdated(raw: &str) -> Vec<OutdatedPackage> {
    let mut packages = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.contains('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if cols.len() < 4 {
            continue;
        }
        if cols[0].eq_ignore_ascii_case("package") || cols[0].chars().all(|c| c == '-') {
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
            update_command: format!("bun update {name}"),
        });
    }
    packages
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
            update_command: format!("composer global require {name}"),
        });
    }
    packages
}

/// Extracts `(app_name, current_version, feed_url)` from a macOS XML `Info.plist` containing a
/// Sparkle `SUFeedURL` entry.
pub fn parse_sparkle_info_plist(raw: &str, app_path: &Path) -> Option<(String, String, String)> {
    let feed_url = crate::uninstaller::extract_plist_string(raw, "SUFeedURL")?;
    if !feed_url.starts_with("https://") && !feed_url.starts_with("http://") {
        return None;
    }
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
    for dir in std::env::split_paths(&path_var) {
        let candidate: PathBuf = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
        #[cfg(target_os = "windows")]
        {
            let exe_candidate: PathBuf = dir.join(format!("{bin}.exe"));
            if exe_candidate.is_file() {
                return true;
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

fn run_read_only_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<CommandCapture> {
    if cancel.is_cancelled() {
        return None;
    }
    let out = run_command_bounded(program, args, &[], timeout, MAX_OUTDATED_STDOUT_BYTES).ok()?;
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
        args: &["pip", "list", "--outdated", "--format=json"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_uv_outdated_json,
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
        id: "pipx",
        bin: "pipx",
        args: &["list", "--json"],
        accept_exit_codes: &[0],
        combine_stderr: false,
        parser: parse_pipx_list_json,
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
        args: &["outdated"],
        accept_exit_codes: &[0, 1],
        combine_stderr: false,
        parser: parse_bun_outdated,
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

/// Strictly read-only outdated package collector across 20+ detected package managers.
///
/// Probes detected managers in parallel with a bounded 4-second timeout (honoring `cancel`) and
/// gracefully skips missing, offline, or failing managers without failing the whole report.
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
    let started = Instant::now();
    let mut packages = Vec::new();
    let mut checked_managers = Vec::new();

    if cancel.is_cancelled() {
        return OutdatedReport {
            packages,
            checked_managers,
            duration_ms: 0,
        };
    }

    let active_specs: Vec<&ManagerProbeSpec> = MANAGER_PROBES
        .iter()
        .filter(|spec| {
            manager_selected_by_filter(spec.id, included_managers, excluded_managers)
                && should_probe_manager(profile, spec)
        })
        .collect();

    let probe_results: Vec<(&'static str, Vec<OutdatedPackage>)> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(active_specs.len());
        for spec in active_specs {
            handles.push(s.spawn(move || {
                if cancel.is_cancelled() {
                    return None;
                }
                let cap = run_read_only_bounded(spec.bin, spec.args, OUTDATED_CMD_TIMEOUT, cancel)?;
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
                Some((spec.id, (spec.parser)(&raw)))
            }));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .collect()
    });

    if cancel.is_cancelled() {
        return OutdatedReport {
            packages: Vec::new(),
            checked_managers: Vec::new(),
            duration_ms: 0,
        };
    }

    for (manager_id, parsed) in probe_results {
        checked_managers.push(manager_id.to_string());
        packages.extend(parsed);
    }

    #[cfg(target_os = "macos")]
    if !cancel.is_cancelled()
        && manager_selected_by_filter("sparkle", included_managers, excluded_managers)
        && Path::new("/Applications").is_dir()
    {
        checked_managers.push("sparkle".to_string());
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

    OutdatedReport {
        packages,
        checked_managers,
        duration_ms,
    }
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
}
