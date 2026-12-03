use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use broomie_platform::{PackageManager, PlatformProfile};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

const OUTDATED_CMD_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_OUTDATED_STDOUT_BYTES: u64 = 2 * 1024 * 1024;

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

fn binary_exists_in_path(bin: &str) -> bool {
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

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        drop(stdout.take(MAX_OUTDATED_STDOUT_BYTES).read_to_end(&mut buf));
        buf
    });

    let cleanup_child = |child: &mut std::process::Child,
                         reader: std::thread::JoinHandle<Vec<u8>>| {
        drop(child.kill());
        drop(child.wait());
        drop(reader.join());
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        if cancel.is_cancelled() {
            cleanup_child(&mut child, reader);
            return None;
        }

        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    cleanup_child(&mut child, reader);
                    tracing::debug!(program, "outdated command timed out");
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                cleanup_child(&mut child, reader);
                return None;
            }
        }
    };

    let bytes = reader.join().ok()?;
    Some(CommandCapture {
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&bytes).into_owned(),
    })
}

/// Strictly read-only outdated package collector across detected package managers.
///
/// Runs bounded (8s timeout, honoring `cancel`) read-only queries for detected managers
/// (`brew`, `pacman`, `flatpak`, `winget`, `mise`) and gracefully skips missing, offline,
/// or failing managers without failing the whole report.
pub fn collect_outdated_packages(
    profile: &PlatformProfile,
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

    if profile.has_pkg_manager(PackageManager::Brew)
        && !cancel.is_cancelled()
        && let Some(cap) = run_read_only_bounded(
            "brew",
            &["outdated", "--json=v2"],
            OUTDATED_CMD_TIMEOUT,
            cancel,
        )
        && cap.exit_code == Some(0)
    {
        checked_managers.push("brew".to_string());
        packages.extend(parse_brew_outdated_json(&cap.stdout));
    }

    if profile.has_pkg_manager(PackageManager::Pacman)
        && !cancel.is_cancelled()
        && let Some(cap) = run_read_only_bounded("pacman", &["-Qu"], OUTDATED_CMD_TIMEOUT, cancel)
    {
        // `pacman -Qu` exits 0 when updates are available and exits 1 with empty stdout when up to date.
        if cap.exit_code == Some(0) || (cap.exit_code == Some(1) && cap.stdout.trim().is_empty()) {
            checked_managers.push("pacman".to_string());
            packages.extend(parse_pacman_qu(&cap.stdout));
        }
    }

    if profile.has_pkg_manager(PackageManager::Flatpak)
        && !cancel.is_cancelled()
        && let Some(cap) = run_read_only_bounded(
            "flatpak",
            &["remote-ls", "--updates", "--columns=application,version"],
            OUTDATED_CMD_TIMEOUT,
            cancel,
        )
        && cap.exit_code == Some(0)
    {
        checked_managers.push("flatpak".to_string());
        packages.extend(parse_flatpak_updates(&cap.stdout));
    }

    if profile.has_pkg_manager(PackageManager::Winget)
        && !cancel.is_cancelled()
        && let Some(cap) = run_read_only_bounded(
            "winget",
            &["upgrade", "--accept-source-agreements"],
            OUTDATED_CMD_TIMEOUT,
            cancel,
        )
        && cap.exit_code == Some(0)
    {
        checked_managers.push("winget".to_string());
        packages.extend(parse_winget_upgrade(&cap.stdout));
    }

    if binary_exists_in_path("mise")
        && !cancel.is_cancelled()
        && let Some(cap) = run_read_only_bounded(
            "mise",
            &["outdated", "--json"],
            OUTDATED_CMD_TIMEOUT,
            cancel,
        )
        && cap.exit_code == Some(0)
    {
        checked_managers.push("mise".to_string());
        packages.extend(parse_mise_outdated_json(&cap.stdout));
    }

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
