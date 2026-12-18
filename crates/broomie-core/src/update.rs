//! Read-only self-update check engine (GitHub Releases, cargo-dist target mapping,
//! SemVer comparison, and pure-Rust FIPS 180-4 SHA-256 verification).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "macos", test))]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::process::Stdio;
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;

use broomie_platform::{OsKind, PlatformProfile, StandardPaths};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::BroomieError;

/// Default GitHub repository slug used for Broomie release update checks.
pub const DEFAULT_UPDATE_REPO: &str = "era-oss/broomie";

/// Minimum interval between automatic GitHub Releases update checks (12 hours = max 2 checks/day).
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 12 * 60 * 60;

/// Environment variable that disables non-forced update checks when set to a truthy value (`1`, `true`, `yes`).
pub const BROOMIE_NO_UPDATE_CHECK_ENV: &str = "BROOMIE_NO_UPDATE_CHECK";

const UPDATE_CHECK_CACHE_FILENAME: &str = "update_check_cache.json";
const MAX_NOTES_EXCERPT_CHARS: usize = 4096;
#[cfg(feature = "http-client")]
const GITHUB_API_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(feature = "http-client")]
const GITHUB_API_MAX_BYTES: usize = 4 * 1024 * 1024;
#[cfg(feature = "self-update")]
const UPDATE_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_UPDATE_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Allowlisted GitHub Releases & CDN hostnames permitted on every update API or download hop.
pub const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
];

/// Update stream selected by user configuration or CLI release discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpdateChannel {
    /// Official non-prerelease GitHub Releases (`/releases/latest`).
    #[default]
    Stable,
    /// Pre-release and stable releases discovered via `/releases?per_page=10`.
    Beta,
}

/// Release artifact package target for dual CLI + GUI self-update matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpdatePackage {
    #[default]
    Cli,
    Gui,
}

impl UpdatePackage {
    /// Returns the archive filename prefix used in dual-package GitHub releases.
    pub fn archive_prefix(self) -> &'static str {
        match self {
            Self::Cli => "broomie-cli-",
            Self::Gui => "broomie-gui-",
        }
    }

    /// Returns the executable binary stem expected inside the release archive.
    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Cli => "broomie",
            Self::Gui => "broomie-gui",
        }
    }
}

/// Packaging format of the currently running executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstallPackaging {
    StandaloneBinary,
    PackagedBundle,
}

/// Detects whether `exe_path` is running inside a packaged desktop bundle (`.app`,
/// Linux AppImage, or Windows MSI / Program Files install) or as a standalone binary.
pub fn detect_install_packaging(exe_path: &Path, profile: &PlatformProfile) -> InstallPackaging {
    let appimage_env = std::env::var_os("APPIMAGE").map(|v| v.to_string_lossy().into_owned());
    detect_install_packaging_with(exe_path, profile, appimage_env.as_deref())
}

/// Testable variant of [`detect_install_packaging`] accepting an explicit `APPIMAGE` value.
pub fn detect_install_packaging_with(
    exe_path: &Path,
    profile: &PlatformProfile,
    appimage_env: Option<&str>,
) -> InstallPackaging {
    match &profile.os {
        OsKind::MacOs { .. } => {
            let in_app_bundle = exe_path.components().any(|c| {
                c.as_os_str()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(".app")
            });
            if in_app_bundle {
                InstallPackaging::PackagedBundle
            } else {
                InstallPackaging::StandaloneBinary
            }
        }
        OsKind::Linux(_) => {
            if appimage_env.is_some_and(|v| !v.trim().is_empty()) {
                InstallPackaging::PackagedBundle
            } else {
                InstallPackaging::StandaloneBinary
            }
        }
        OsKind::Windows { .. } => {
            let norm = exe_path
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase();
            let trimmed = norm.strip_prefix("//?/").unwrap_or(&norm);
            let is_program_files_path = |s: &str| -> bool {
                let after_drive = if s.as_bytes().get(1).is_some_and(|&b| b == b':') {
                    &s[2..]
                } else {
                    s
                };
                after_drive.starts_with("/program files/")
                    || after_drive.starts_with("/program files (x86)/")
            };
            let matches_env_pf = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
                .iter()
                .filter_map(std::env::var_os)
                .map(|v| {
                    v.to_string_lossy()
                        .replace('\\', "/")
                        .trim_end_matches('/')
                        .to_ascii_lowercase()
                })
                .filter(|p| !p.is_empty())
                .any(|pf| trimmed == pf || trimmed.starts_with(&format!("{pf}/")));
            if is_program_files_path(trimmed) || matches_env_pf {
                InstallPackaging::PackagedBundle
            } else {
                InstallPackaging::StandaloneBinary
            }
        }
    }
}

/// A single downloadable asset attached to a GitHub release.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub size: Option<u64>,
}

/// Result of checking a GitHub repository's latest release against the running version.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub sha256_url: Option<String>,
    pub notes_excerpt: Option<String>,
    #[serde(default)]
    pub checked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub from_cache: bool,
    #[serde(default)]
    pub next_check_at: Option<DateTime<Utc>>,
    /// Every asset published on the release (used to pick desktop bundles such as `.dmg`,
    /// `.AppImage`, or `.msi` for packaged auto-updates).
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
    /// HTTP `ETag` returned by GitHub Releases API for conditional `If-None-Match` caching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

/// Alias for [`UpdateCheckResult`].
pub type UpdateCheckInfo = UpdateCheckResult;

/// Result returned after verifying, extracting, and atomically installing a self-update.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpdateApplyResult {
    pub previous_version: String,
    pub new_version: String,
    pub binary_path: PathBuf,
    pub sha256_verified: String,
    pub backup_path: Option<PathBuf>,
    /// Install strategy used for this update (binary swap, `.app` bundle swap, AppImage, MSI, ...).
    #[serde(default)]
    pub method: crate::update_install::UpdateMethod,
    /// `true` when Broomie must be restarted to run the new version.
    #[serde(default)]
    pub restart_required: bool,
    /// Executable or `.app` bundle to relaunch once the current process exits.
    #[serde(default)]
    pub relaunch_path: Option<PathBuf>,
    /// Verified installer (e.g. Windows `.msi`) that must run after the current process exits.
    #[serde(default)]
    pub pending_installer: Option<PathBuf>,
    /// macOS code-signing outcome recorded during bundle or standalone binary swap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_signing_outcome: Option<crate::macos_signing::UpdateSigningOutcome>,
    /// User-facing guidance when a one-time macOS TCC permission re-confirmation is needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcc_regrant_hint: Option<String>,
}

/// Strips a single leading `v` or `V` prefix and outer whitespace from a version string.
pub fn strip_v_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
}

struct ParsedSemver<'a> {
    triple: (u64, u64, u64),
    prerelease: Option<&'a str>,
}

fn split_semver_parts(raw: &str) -> Option<ParsedSemver<'_>> {
    let without_v = strip_v_prefix(raw);
    let without_build = without_v.split('+').next().unwrap_or(without_v);
    let (core, prerelease) = match without_build.split_once('-') {
        Some((core, pre)) => {
            let pre_trimmed = pre.trim();
            (core, (!pre_trimmed.is_empty()).then_some(pre_trimmed))
        }
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    if major_s.is_empty() || minor_s.is_empty() || patch_s.is_empty() {
        return None;
    }

    let major = major_s.parse::<u64>().ok()?;
    let minor = minor_s.parse::<u64>().ok()?;
    let patch = patch_s.parse::<u64>().ok()?;
    Some(ParsedSemver {
        triple: (major, minor, patch),
        prerelease,
    })
}

fn compare_prerelease_ident(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(na), Ok(nb)) => na.cmp(&nb),
        // Per SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric.
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    }
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(pa), Some(pb)) => {
            let mut ia = pa.split('.');
            let mut ib = pb.split('.');
            loop {
                match (ia.next(), ib.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(sa), Some(sb)) => {
                        let ord = compare_prerelease_ident(sa, sb);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

/// Parses a SemVer `major.minor.patch` triple from `raw`, stripping a leading `v`/`V`
/// and ignoring any `-prerelease` or `+build` suffix.
pub fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    split_semver_parts(raw).map(|p| p.triple)
}

/// Returns `true` if `latest` represents a strictly newer SemVer version than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some(cur) = split_semver_parts(current) else {
        return false;
    };
    let Some(lat) = split_semver_parts(latest) else {
        return false;
    };

    match lat.triple.cmp(&cur.triple) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => compare_prerelease(lat.prerelease, cur.prerelease) == Ordering::Greater,
    }
}

/// Maps the detected [`PlatformProfile`] OS and CPU architecture to a `cargo-dist` target triple.
///
/// Explicitly matches `x86_64`/`amd64`/`x64` vs `aarch64`/`arm64`, returning `None` for
/// unsupported CPU architectures rather than silently falling back to `x86_64`.
pub fn host_dist_target_triple(profile: &PlatformProfile) -> Option<&'static str> {
    let is_arm64 = match profile.arch.to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" => false,
        "aarch64" | "arm64" => true,
        _ => return None,
    };

    Some(match &profile.os {
        OsKind::Linux(_) => {
            if is_arm64 {
                "aarch64-unknown-linux-gnu"
            } else {
                "x86_64-unknown-linux-gnu"
            }
        }
        OsKind::MacOs { .. } => {
            if is_arm64 {
                "aarch64-apple-darwin"
            } else {
                "x86_64-apple-darwin"
            }
        }
        OsKind::Windows { .. } => {
            if is_arm64 {
                "aarch64-pc-windows-msvc"
            } else {
                "x86_64-pc-windows-msvc"
            }
        }
    })
}

fn is_checksum_or_signature_asset(name_lower: &str) -> bool {
    name_lower.ends_with(".sha256")
        || name_lower.ends_with(".sha256sum")
        || name_lower.ends_with(".sha512")
        || name_lower.ends_with(".sig")
        || name_lower.ends_with(".minisig")
        || name_lower.ends_with(".asc")
        || name_lower.ends_with(".cosign.bundle")
        || name_lower.ends_with(".pub")
        || name_lower.ends_with(".sbom.json")
        || name_lower.ends_with(".spdx.json")
        || name_lower.ends_with(".cdx.json")
}

fn is_archive_asset(name_lower: &str) -> bool {
    name_lower.ends_with(".tar.xz")
        || name_lower.ends_with(".txz")
        || name_lower.ends_with(".tar.gz")
        || name_lower.ends_with(".tgz")
        || name_lower.ends_with(".tar")
        || name_lower.ends_with(".zip")
}

fn is_installer_script(name_lower: &str) -> bool {
    name_lower.ends_with(".sh") || name_lower.ends_with(".ps1")
}

fn is_desktop_bundle_asset(name_lower: &str) -> bool {
    name_lower.ends_with(".dmg")
        || name_lower.ends_with(".appimage")
        || name_lower.ends_with(".msi")
        || name_lower.ends_with(".pkg")
        || name_lower.ends_with(".deb")
        || name_lower.ends_with(".rpm")
}

fn matches_package_prefix(
    name_lower: &str,
    package: UpdatePackage,
    allow_legacy_cli: bool,
) -> bool {
    match package {
        UpdatePackage::Cli => {
            if name_lower.starts_with("broomie-cli-") {
                true
            } else if allow_legacy_cli {
                name_lower.starts_with("broomie-")
                    && !name_lower.starts_with("broomie-gui-")
                    && !name_lower.starts_with("broomie-cli-")
            } else {
                false
            }
        }
        UpdatePackage::Gui => name_lower.starts_with("broomie-gui-"),
    }
}

fn is_target_package_sha256_asset(
    name: &str,
    target_triple: &str,
    package: UpdatePackage,
    allow_legacy_cli: bool,
) -> bool {
    let lower = name.to_ascii_lowercase();
    let base_lower = if let Some(stripped) = lower.strip_suffix(".sha256") {
        stripped
    } else if let Some(stripped) = lower.strip_suffix(".sha256sum") {
        stripped
    } else {
        return false;
    };

    if is_installer_script(base_lower) || is_desktop_bundle_asset(base_lower) {
        return false;
    }

    matches_package_prefix(&lower, package, allow_legacy_cli)
        && name.contains(target_triple)
        && is_archive_asset(base_lower)
}
fn is_manifest_checksum_name(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "sha256sum.txt"
            | "sha256sums.txt"
            | "sha256sums"
            | "checksums.txt"
            | "sha256.txt"
            | "sha256.sum"
    )
}

fn strip_release_install_boilerplate(raw: &str) -> &str {
    let mut offset = 0usize;
    let mut last_non_empty: Option<(usize, &str)> = None;
    for segment in raw.split_inclusive('\n') {
        let line_start = offset;
        offset += segment.len();
        let trimmed = segment.trim_end_matches(['\r', '\n']).trim();
        if trimmed.starts_with("## Desktop GUI Installation") {
            let cut = match last_non_empty {
                Some((hr_start, "---" | "***" | "___")) => hr_start,
                _ => line_start,
            };
            return raw[..cut].trim();
        }
        if !trimmed.is_empty() {
            last_non_empty = Some((line_start, trimmed));
        }
    }
    raw.trim()
}

fn excerpt_release_notes(body: Option<&str>) -> Option<String> {
    let trimmed = strip_release_install_boilerplate(body?);
    if trimmed.is_empty() {
        return None;
    }
    let char_count = trimmed.chars().count();
    if char_count <= MAX_NOTES_EXCERPT_CHARS {
        return Some(trimmed.to_string());
    }
    let mut prefix: String = trimmed.chars().take(MAX_NOTES_EXCERPT_CHARS).collect();
    // Prefer truncating at a line boundary so Markdown formatting (links, bold, fences) isn't split mid-token.
    if let Some(last_nl) = prefix.rfind('\n')
        && last_nl >= prefix.len() / 2
    {
        prefix.truncate(last_nl);
    }
    let trimmed_end = prefix.trim_end();
    Some(format!("{trimmed_end}\n\n..."))
}

/// Parses GitHub Releases JSON (single release object or releases array) honoring `channel`
/// (`Stable` filters out `draft`/`prerelease`; `Beta` picks the highest SemVer non-draft release).
pub fn parse_github_releases_json_for_channel(
    raw: &str,
    current_version: &str,
    target_triple: &str,
    package: UpdatePackage,
    channel: UpdateChannel,
) -> Result<UpdateCheckResult, BroomieError> {
    let val: serde_json::Value = serde_json::from_str(raw.trim())
        .map_err(|e| BroomieError::Other(format!("failed to parse GitHub release JSON: {e}")))?;
    match val {
        serde_json::Value::Object(ref obj) => {
            if obj.get("draft").and_then(serde_json::Value::as_bool) == Some(true) {
                return Err(BroomieError::Other(
                    "GitHub release is marked as draft".to_string(),
                ));
            }
            if channel == UpdateChannel::Stable
                && obj.get("prerelease").and_then(serde_json::Value::as_bool) == Some(true)
            {
                return Err(BroomieError::Other(
                    "GitHub release is a prerelease and update_channel is Stable".to_string(),
                ));
            }
            parse_github_release_json_for_package(raw, current_version, target_triple, package)
        }
        serde_json::Value::Array(items) => {
            let mut best: Option<UpdateCheckResult> = None;
            for item in items {
                if item.get("draft").and_then(serde_json::Value::as_bool) == Some(true) {
                    continue;
                }
                if channel == UpdateChannel::Stable
                    && item.get("prerelease").and_then(serde_json::Value::as_bool) == Some(true)
                {
                    continue;
                }
                let entry_raw = item.to_string();
                let Ok(parsed) = parse_github_release_json_for_package(
                    &entry_raw,
                    current_version,
                    target_triple,
                    package,
                ) else {
                    continue;
                };
                let replace = match &best {
                    None => true,
                    Some(prev) => is_newer_version(&prev.latest_version, &parsed.latest_version),
                };
                if replace {
                    best = Some(parsed);
                }
            }
            best.ok_or_else(|| {
                BroomieError::Other(format!(
                    "no matching non-draft GitHub releases found for {channel:?} channel"
                ))
            })
        }
        _ => Err(BroomieError::Other(
            "expected JSON object or array from GitHub Releases API".to_string(),
        )),
    }
}

/// Parses a GitHub Releases API JSON payload (`/repos/{owner}/{repo}/releases/latest`)
/// into an [`UpdateCheckResult`] matched against `target_triple` for the CLI package.
pub fn parse_github_release_json(
    raw: &str,
    current_version: &str,
    target_triple: &str,
) -> Result<UpdateCheckResult, BroomieError> {
    parse_github_release_json_for_package(raw, current_version, target_triple, UpdatePackage::Cli)
}

/// Parses a GitHub Releases API JSON payload into an [`UpdateCheckResult`] matched against
/// `target_triple` and `package` (`broomie-cli-` for [`UpdatePackage::Cli`] with legacy
/// single-package fallback, or strictly `broomie-gui-` for [`UpdatePackage::Gui`]).
pub fn parse_github_release_json_for_package(
    raw: &str,
    current_version: &str,
    target_triple: &str,
    package: UpdatePackage,
) -> Result<UpdateCheckResult, BroomieError> {
    let val: serde_json::Value = serde_json::from_str(raw.trim())
        .map_err(|e| BroomieError::Other(format!("failed to parse GitHub release JSON: {e}")))?;

    let raw_tag = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BroomieError::Other("GitHub release JSON missing non-empty `tag_name`".to_string())
        })?;

    let latest_version = strip_v_prefix(raw_tag).to_string();
    let update_available = is_newer_version(current_version, &latest_version);

    let release_url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or_default()
        .to_string();

    let notes_excerpt = excerpt_release_notes(val.get("body").and_then(|v| v.as_str()));

    let mut assets: Vec<(&str, &str)> = Vec::new();
    let mut all_assets: Vec<ReleaseAsset> = Vec::new();
    if let Some(arr) = val.get("assets").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(name) = item
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(url) = item
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            assets.push((name, url));
            all_assets.push(ReleaseAsset {
                name: name.to_string(),
                url: url.to_string(),
                size: item.get("size").and_then(serde_json::Value::as_u64),
            });
        }
    }

    let has_cli_prefixed_assets = assets
        .iter()
        .any(|(name, _)| name.to_ascii_lowercase().starts_with("broomie-cli-"));
    let allow_legacy_cli = package == UpdatePackage::Cli && !has_cli_prefixed_assets;

    // Prefer archive assets (.tar.xz, .tar.gz, .zip, ...) matching package + target triple,
    // then non-script/non-bundle/non-checksum assets matching package + target triple.
    let selected_asset = assets
        .iter()
        .find(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            matches_package_prefix(&lower, package, allow_legacy_cli)
                && name.contains(target_triple)
                && is_archive_asset(&lower)
        })
        .or_else(|| {
            assets.iter().find(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                matches_package_prefix(&lower, package, allow_legacy_cli)
                    && name.contains(target_triple)
                    && !is_checksum_or_signature_asset(&lower)
                    && !is_installer_script(&lower)
                    && !is_desktop_bundle_asset(&lower)
            })
        })
        .copied();

    let asset_name = selected_asset.map(|(n, _)| n.to_string());
    let asset_url = selected_asset.map(|(_, u)| u.to_string());

    let pick_checksum = |require_minisig: bool| -> Option<String> {
        let sig_ok = |name: &str| {
            !require_minisig || crate::update_sig::has_matching_minisig_asset(&all_assets, name)
        };
        selected_asset
            .and_then(|(chosen_name, _)| {
                let expected_sha = format!("{chosen_name}.sha256");
                let expected_shasum = format!("{chosen_name}.sha256sum");
                assets
                    .iter()
                    .find(|(name, _)| {
                        (*name == expected_sha || *name == expected_shasum) && sig_ok(name)
                    })
                    .map(|(_, url)| (*url).to_string())
            })
            .or_else(|| {
                selected_asset.and_then(|_| {
                    assets
                        .iter()
                        .find(|(name, _)| {
                            is_target_package_sha256_asset(
                                name,
                                target_triple,
                                package,
                                allow_legacy_cli,
                            ) && sig_ok(name)
                        })
                        .map(|(_, url)| (*url).to_string())
                })
            })
            .or_else(|| {
                assets
                    .iter()
                    .find(|(name, _)| {
                        is_manifest_checksum_name(&name.to_ascii_lowercase()) && sig_ok(name)
                    })
                    .map(|(_, url)| (*url).to_string())
            })
    };

    let sha256_url = pick_checksum(true).or_else(|| pick_checksum(false));

    Ok(UpdateCheckResult {
        current_version: strip_v_prefix(current_version).to_string(),
        latest_version,
        update_available,
        release_url,
        asset_name,
        asset_url,
        sha256_url,
        notes_excerpt,
        checked_at: None,
        from_cache: false,
        next_check_at: None,
        assets: all_assets,
        etag: None,
    })
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn filename_matches(candidate: &str, asset_name: &str) -> bool {
    let cleaned = candidate.trim().trim_start_matches('*');
    if cleaned == asset_name {
        return true;
    }
    let basename = cleaned.rsplit(['/', '\\']).next().unwrap_or(cleaned);
    basename == asset_name
}

/// Parses a SHA-256 checksum document (either a single bare digest, `<hex>  <filename>`,
/// `<hex> *<filename>`, or `SHA256 (<filename>) = <hex>`) for `asset_name`.
pub fn parse_sha256_checksum(raw: &str, asset_name: &str) -> Option<String> {
    let non_empty_lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    if non_empty_lines.is_empty() {
        return None;
    }

    for line in &non_empty_lines {
        // BSD style: `SHA256 (asset_name) = <64-hex>`
        if let Some(rest) = line
            .strip_prefix("SHA256 (")
            .or_else(|| line.strip_prefix("sha256 ("))
            && let Some((name_part, hash_part)) = rest.split_once(") =")
        {
            let hash = hash_part.trim();
            if filename_matches(name_part, asset_name) && is_sha256_hex(hash) {
                return Some(hash.to_ascii_lowercase());
            }
        }

        // Standard style: `<64-hex>  [*]<filename>`
        let mut parts = line.split_whitespace();
        if let Some(first) = parts.next()
            && is_sha256_hex(first)
            && let Some(second) = parts.next()
            && filename_matches(second, asset_name)
        {
            return Some(first.to_ascii_lowercase());
        }
    }

    // Bare single-digest file (e.g. `foo.tar.xz.sha256` containing only the 64-hex digest).
    if non_empty_lines.len() == 1 {
        let mut parts = non_empty_lines[0].split_whitespace();
        if let Some(only) = parts.next()
            && parts.next().is_none()
            && is_sha256_hex(only)
        {
            return Some(only.to_ascii_lowercase());
        }
    }

    None
}

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

#[rustfmt::skip]
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
    0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
    0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
    0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
    0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
    0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
    0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
    0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Incremental (streaming) FIPS 180-4 SHA-256 hasher used to verify large downloads
/// without buffering the whole payload in memory.
#[derive(Clone)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    /// Creates a new hasher in the SHA-256 initial state.
    pub fn new() -> Self {
        Self {
            state: SHA256_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Feeds `data` into the running digest.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress_block(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            compress_block(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    /// Finalizes the digest and returns it as lowercase hex.
    pub fn finalize_hex(self) -> String {
        const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
        let mut state = self.state;
        let mut final_block = [0u8; 64];
        final_block[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        final_block[self.buf_len] = 0x80;

        if self.buf_len >= 56 {
            compress_block(&mut state, &final_block);
            final_block = [0u8; 64];
        }

        let bit_len = self.total_len.wrapping_mul(8);
        final_block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        compress_block(&mut state, &final_block);

        let mut out = String::with_capacity(64);
        for word in state {
            for byte in word.to_be_bytes() {
                out.push(HEX_LOWER[usize::from(byte >> 4)] as char);
                out.push(HEX_LOWER[usize::from(byte & 0x0f)] as char);
            }
        }
        out
    }
}

/// Computes the lowercase hex-encoded FIPS 180-4 SHA-256 digest of `data` in pure Rust.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(data);
    hasher.finalize_hex()
}

/// Constant-time-style, case-insensitive comparison of a computed hex digest against an
/// expected 64-char SHA-256 hex digest. Returns `false` for malformed `expected_hex`.
pub fn sha256_hex_matches(actual_hex: &str, expected_hex: &str) -> bool {
    let expected = expected_hex.trim().as_bytes();
    let actual = actual_hex.trim().as_bytes();
    if expected.len() != 64
        || actual.len() != 64
        || !expected.iter().all(u8::is_ascii_hexdigit)
        || !actual.iter().all(u8::is_ascii_hexdigit)
    {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in actual.iter().zip(expected.iter()) {
        diff |= a.to_ascii_lowercase() ^ b.to_ascii_lowercase();
    }
    diff == 0
}

/// Verifies `data` against `expected_hex` using constant-time-style case-insensitive hex equality.
pub fn verify_sha256_bytes(data: &[u8], expected_hex: &str) -> bool {
    sha256_hex_matches(&sha256_hex(data), expected_hex)
}

fn validate_github_repo_slug(repo: &str) -> Result<&str, BroomieError> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(BroomieError::Other(format!(
            "invalid GitHub repo slug `{repo}`: expected `owner/repo`"
        )));
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.contains("..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        return Err(BroomieError::Other(format!(
            "invalid GitHub repo slug `{repo}`: expected `owner/repo`"
        )));
    }
    Ok(trimmed)
}

/// Outcome of an HTTP conditional GitHub Releases check (`If-None-Match`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionalReleaseFetch {
    /// GitHub returned `304 Not Modified`; reuse cached payload without burning API quota.
    NotModified { etag: Option<String> },
    /// GitHub returned `200 OK` with a fresh release payload.
    Fresh { result: Box<UpdateCheckResult> },
}

#[derive(Debug, Default)]
struct HttpResponseHeaders {
    etag: Option<String>,
    ratelimit_remaining: Option<u64>,
    ratelimit_reset_epoch: Option<i64>,
    retry_after_secs: Option<u64>,
}

fn parse_last_http_headers(raw_headers: &str) -> HttpResponseHeaders {
    let mut parsed = HttpResponseHeaders::default();
    for line in raw_headers.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.to_ascii_uppercase().starts_with("HTTP/") {
            parsed = HttpResponseHeaders::default();
            continue;
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match key.as_str() {
            "etag" if !val.is_empty() => parsed.etag = Some(val.to_string()),
            "x-ratelimit-remaining" => {
                parsed.ratelimit_remaining = val.parse::<u64>().ok();
            }
            "x-ratelimit-reset" => {
                parsed.ratelimit_reset_epoch = val.parse::<i64>().ok();
            }
            "retry-after" => {
                parsed.retry_after_secs = val.parse::<u64>().ok();
            }
            _ => {}
        }
    }
    parsed
}

fn format_rate_limit_wait(
    reset_epoch: Option<i64>,
    retry_after_secs: Option<u64>,
    now: DateTime<Utc>,
) -> String {
    let wait_secs = retry_after_secs
        .filter(|s| *s > 0)
        .or_else(|| reset_epoch.map(|ep| (ep - now.timestamp()).max(1) as u64));
    match wait_secs {
        Some(secs) if secs < 60 => format!("in {secs} sec"),
        Some(secs) => format!("in {} min", secs.div_ceil(60)),
        None => "later".to_string(),
    }
}

fn sanitize_etag_header(etag: Option<&str>) -> Option<String> {
    etag.map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .map(ToString::to_string)
}

/// Parses HTTP status code, headers, and body returned by the HTTP client into
/// [`ConditionalReleaseFetch`].
pub fn interpret_github_http_response(
    status_code: u16,
    raw_headers: &str,
    body: &str,
    current_version: &str,
    target_triple: &str,
    package: UpdatePackage,
    prior_etag: Option<&str>,
    now: DateTime<Utc>,
) -> Result<ConditionalReleaseFetch, BroomieError> {
    interpret_github_http_response_for_channel(
        status_code,
        raw_headers,
        body,
        current_version,
        target_triple,
        package,
        UpdateChannel::Stable,
        prior_etag,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn interpret_github_http_response_for_channel(
    status_code: u16,
    raw_headers: &str,
    body: &str,
    current_version: &str,
    target_triple: &str,
    package: UpdatePackage,
    channel: UpdateChannel,
    prior_etag: Option<&str>,
    now: DateTime<Utc>,
) -> Result<ConditionalReleaseFetch, BroomieError> {
    let headers = parse_last_http_headers(raw_headers);
    match status_code {
        304 => Ok(ConditionalReleaseFetch::NotModified {
            etag: headers.etag.or_else(|| sanitize_etag_header(prior_etag)),
        }),
        200..=299 => {
            let mut result = parse_github_releases_json_for_channel(
                body,
                current_version,
                target_triple,
                package,
                channel,
            )?;
            result.etag = headers.etag;
            Ok(ConditionalReleaseFetch::Fresh {
                result: Box::new(result),
            })
        }
        403 | 429 => {
            let is_rate_limited = status_code == 429
                || headers.ratelimit_remaining == Some(0)
                || body.to_ascii_lowercase().contains("rate limit");
            if is_rate_limited {
                let wait = format_rate_limit_wait(
                    headers.ratelimit_reset_epoch,
                    headers.retry_after_secs,
                    now,
                );
                tracing::warn!(
                    http_status = status_code,
                    target_triple,
                    ?package,
                    etag_hit = false,
                    error_code = "UPDATE_RATE_LIMIT",
                    %wait,
                    "GitHub release check rate-limited"
                );
                return Err(BroomieError::Other(format!(
                    "GitHub release check rate-limited; try again {wait}"
                )));
            }
            tracing::warn!(
                http_status = status_code,
                target_triple,
                ?package,
                etag_hit = false,
                error_code = "UPDATE_CHECK",
                "GitHub release check returned error HTTP status"
            );
            Err(BroomieError::CommandFailed {
                program: "http".to_string(),
                reason: format!("GitHub release check returned HTTP {status_code}"),
            })
        }
        other => {
            tracing::warn!(
                http_status = other,
                target_triple,
                ?package,
                etag_hit = false,
                error_code = "UPDATE_CHECK",
                "GitHub release check returned error HTTP status"
            );
            Err(BroomieError::CommandFailed {
                program: "http".to_string(),
                reason: format!("GitHub release check returned HTTP {other}"),
            })
        }
    }
}

#[cfg(feature = "http-client")]
fn format_http_headers(headers: &[(String, String)]) -> String {
    let mut out = String::from("HTTP/1.1 200 OK\r\n");
    for (k, v) in headers {
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    out
}

#[cfg(feature = "http-client")]
fn map_http_err(err: broomie_platform::http::HttpClientError) -> BroomieError {
    match err {
        broomie_platform::http::HttpClientError::Cancelled => BroomieError::Cancelled,
        broomie_platform::http::HttpClientError::Io(io_err) => BroomieError::Io(io_err),
        other => BroomieError::CommandFailed {
            program: "http".to_string(),
            reason: other.to_string(),
        },
    }
}

#[cfg(feature = "http-client")]
fn map_release_check_http_err(err: broomie_platform::http::HttpClientError) -> BroomieError {
    use broomie_platform::http::HttpClientError;
    use std::io::ErrorKind;

    let unavailable = match &err {
        HttpClientError::DnsResolutionFailed(_) => true,
        HttpClientError::Io(source) => matches!(
            source.kind(),
            ErrorKind::NetworkDown | ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable
        ),
        _ => false,
    };
    if unavailable {
        BroomieError::UpdateCheckUnavailable(err.to_string())
    } else {
        map_http_err(err)
    }
}

#[cfg(feature = "http-client")]
fn run_http_conditional_github_api(
    url: &str,
    if_none_match: Option<&str>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<(u16, String, String), BroomieError> {
    let mut headers = vec![
        (
            "Accept".to_string(),
            "application/vnd.github+json".to_string(),
        ),
        ("X-GitHub-Api-Version".to_string(), "2022-11-28".to_string()),
    ];
    if let Some(etag) = sanitize_etag_header(if_none_match) {
        headers.push(("If-None-Match".to_string(), etag));
    } else {
        headers.push(("Cache-Control".to_string(), "no-cache".to_string()));
    }

    let mut opts = broomie_platform::http::HttpRequestOptions::get(url);
    opts.headers = headers;
    opts.timeout = timeout.min(Duration::from_secs(15));
    opts.connect_timeout = Some(Duration::from_secs(10));
    opts.max_response_bytes = GITHUB_API_MAX_BYTES as u64;
    opts.max_redirects = 5;
    opts.https_only = true;
    opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
    opts.allowed_redirect_hosts = Some(
        ALLOWED_UPDATE_HOSTS
            .iter()
            .map(|h| (*h).to_string())
            .collect(),
    );
    opts.user_agent = Some("broomie".to_string());

    let resp =
        broomie_platform::http::execute(&opts, cancel).map_err(map_release_check_http_err)?;
    let raw_headers = format_http_headers(&resp.headers);
    let body = String::from_utf8_lossy(&resp.body).into_owned();
    Ok((resp.status, raw_headers, body))
}

#[cfg(not(feature = "http-client"))]
fn run_http_conditional_github_api(
    _url: &str,
    _if_none_match: Option<&str>,
    _timeout: Duration,
    _cancel: &CancellationToken,
) -> Result<(u16, String, String), BroomieError> {
    Err(BroomieError::Other(
        "http-client feature is disabled in read-only build".to_string(),
    ))
}

/// Opt-in read-only fetch of public HTTPS release notes (GitHub API JSON, Sparkle XML, or plain/HTML),
/// invoked strictly on explicit user interaction (zero startup network calls).
#[cfg(feature = "http-client")]
pub(crate) fn fetch_public_release_notes_text(
    url: &str,
    cancel: &CancellationToken,
) -> Result<Option<String>, BroomieError> {
    validate_https_url(url, "release notes")?;
    let mut opts = broomie_platform::http::HttpRequestOptions::get(url);
    opts.timeout = Duration::from_secs(10);
    opts.connect_timeout = Some(Duration::from_secs(5));
    opts.max_response_bytes = 512 * 1024;
    opts.max_redirects = 3;
    opts.https_only = true;
    opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
    opts.user_agent = Some("broomie".to_string());
    let resp =
        broomie_platform::http::execute(&opts, cancel).map_err(map_release_check_http_err)?;
    if resp.status >= 400 {
        return Err(BroomieError::CommandFailed {
            program: "http".to_string(),
            reason: format!("release notes endpoint returned HTTP {}", resp.status),
        });
    }
    let body = String::from_utf8_lossy(&resp.body);
    if let Some((_, _, Some(gh_body))) = broomie_analyzer::parse_github_release_notes_json(&body) {
        return Ok(Some(gh_body));
    }
    Ok(broomie_analyzer::sanitize_release_notes_text(&body))
}

#[cfg(not(feature = "http-client"))]
pub(crate) fn fetch_public_release_notes_text(
    url: &str,
    _cancel: &CancellationToken,
) -> Result<Option<String>, BroomieError> {
    validate_https_url(url, "release notes")?;
    Err(BroomieError::Other(
        "http-client feature is disabled in read-only build".to_string(),
    ))
}

fn fetch_github_release_conditional_for_channel(
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
    package: UpdatePackage,
    channel: UpdateChannel,
    if_none_match: Option<&str>,
    cancel: &CancellationToken,
) -> Result<ConditionalReleaseFetch, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    let slug = validate_github_repo_slug(repo)?;
    let url = match channel {
        UpdateChannel::Stable => format!("https://api.github.com/repos/{slug}/releases/latest"),
        UpdateChannel::Beta => format!("https://api.github.com/repos/{slug}/releases?per_page=10"),
    };
    validate_https_url(&url, "release API")?;
    let triple = host_dist_target_triple(profile).ok_or_else(|| {
        BroomieError::Other(format!(
            "unsupported CPU architecture `{}` for self-update release artifacts",
            profile.arch
        ))
    })?;
    #[cfg(feature = "http-client")]
    let (http_code, raw_headers, body) =
        match run_http_conditional_github_api(&url, if_none_match, GITHUB_API_TIMEOUT, cancel) {
            Ok(res) => res,
            Err(BroomieError::Cancelled) => return Err(BroomieError::Cancelled),
            Err(err @ BroomieError::UpdateCheckUnavailable(_)) => {
                tracing::debug!(
                    target_triple = triple,
                    ?package,
                    %err,
                    "GitHub release check unavailable"
                );
                return Err(err);
            }
            Err(err) => {
                let os_errno = if let BroomieError::Io(io_err) = &err {
                    io_err.raw_os_error()
                } else {
                    None
                };
                tracing::warn!(
                    target_triple = triple,
                    ?package,
                    os_errno,
                    error_code = "UPDATE_CHECK",
                    %err,
                    "GitHub release check transport failed"
                );
                return Err(err);
            }
        };
    #[cfg(not(feature = "http-client"))]
    let (http_code, raw_headers, body) =
        run_http_conditional_github_api(&url, if_none_match, Duration::from_secs(20), cancel)?;
    interpret_github_http_response_for_channel(
        http_code,
        &raw_headers,
        &body,
        current_version,
        triple,
        package,
        channel,
        if_none_match,
        Utc::now(),
    )
}

/// Strictly read-only GitHub Releases latest-version check using pure-Rust `broomie_platform::http`
/// targeting [`UpdatePackage::Cli`] on [`UpdateChannel::Stable`].
pub fn check_github_release(
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
) -> Result<UpdateCheckResult, BroomieError> {
    check_github_release_for_package(repo, current_version, profile, UpdatePackage::Cli)
}

/// Strictly read-only GitHub Releases latest-version check for `package` (`Cli` or `Gui`)
/// on [`UpdateChannel::Stable`].
pub fn check_github_release_for_package(
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
    package: UpdatePackage,
) -> Result<UpdateCheckResult, BroomieError> {
    check_github_release_for_channel(
        repo,
        current_version,
        profile,
        package,
        UpdateChannel::Stable,
    )
}

/// Strictly read-only GitHub Releases check for `(package, channel)`.
pub fn check_github_release_for_channel(
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
    package: UpdatePackage,
    channel: UpdateChannel,
) -> Result<UpdateCheckResult, BroomieError> {
    match fetch_github_release_conditional_for_channel(
        repo,
        current_version,
        profile,
        package,
        channel,
        None,
        &CancellationToken::new(),
    )? {
        ConditionalReleaseFetch::Fresh { result } => Ok(*result),
        ConditionalReleaseFetch::NotModified { .. } => Err(BroomieError::Other(
            "unexpected HTTP 304 without If-None-Match header".to_string(),
        )),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct UpdateCheckCacheStore {
    #[serde(default)]
    entries: BTreeMap<String, UpdateCheckResult>,
}

fn cache_entry_key_for_channel(
    package: UpdatePackage,
    repo: &str,
    channel: UpdateChannel,
) -> String {
    let pkg = match package {
        UpdatePackage::Cli => "cli",
        UpdatePackage::Gui => "gui",
    };
    match channel {
        UpdateChannel::Stable => format!("{pkg}:{}", repo.trim()),
        UpdateChannel::Beta => format!("{pkg}:{}:beta", repo.trim()),
    }
}

fn is_env_truthy(var_name: &str) -> bool {
    std::env::var(var_name).ok().is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

/// Returns the persistent JSON cache path for rate-limited GitHub release update checks.
pub fn update_check_cache_path(paths: &StandardPaths) -> PathBuf {
    paths.state_dir.join(UPDATE_CHECK_CACHE_FILENAME)
}

fn load_cached_update_entry_any_age_for_channel(
    paths: &StandardPaths,
    repo: &str,
    package: UpdatePackage,
    channel: UpdateChannel,
) -> Option<UpdateCheckResult> {
    let cache_path = update_check_cache_path(paths);
    let raw = std::fs::read_to_string(&cache_path).ok()?;
    let store: UpdateCheckCacheStore = serde_json::from_str(&raw).ok()?;
    let key = cache_entry_key_for_channel(package, repo, channel);
    store.entries.get(&key).cloned()
}

/// Loads a cached [`UpdateCheckResult`] for `(package, repo)` if it is fresher than
/// [`UPDATE_CHECK_INTERVAL_SECS`] (12 hours) relative to `now` and matches `current_version`.
pub fn load_cached_update_check(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    package: UpdatePackage,
    now: DateTime<Utc>,
) -> Option<UpdateCheckResult> {
    load_cached_update_check_for_channel(
        paths,
        repo,
        current_version,
        package,
        UpdateChannel::Stable,
        now,
    )
}

fn load_cached_update_check_for_channel(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    package: UpdatePackage,
    channel: UpdateChannel,
    now: DateTime<Utc>,
) -> Option<UpdateCheckResult> {
    let mut entry = load_cached_update_entry_any_age_for_channel(paths, repo, package, channel)?;

    if strip_v_prefix(&entry.current_version) != strip_v_prefix(current_version) {
        return None;
    }

    let checked_at = entry.checked_at?;
    let interval = ChronoDuration::seconds(UPDATE_CHECK_INTERVAL_SECS as i64);
    let age = now.signed_duration_since(checked_at);
    if age < ChronoDuration::zero() || age >= interval {
        return None;
    }

    entry.from_cache = true;
    entry.next_check_at = Some(checked_at + interval);
    Some(entry)
}

/// Atomically persists an [`UpdateCheckResult`] for `(package, repo)` into
/// `paths.state_dir/update_check_cache.json`, preserving entries for other packages/repos.
pub fn save_cached_update_check(
    paths: &StandardPaths,
    repo: &str,
    package: UpdatePackage,
    result: &UpdateCheckResult,
) -> Result<(), BroomieError> {
    save_cached_update_check_for_channel(paths, repo, package, UpdateChannel::Stable, result)
}

fn save_cached_update_check_for_channel(
    paths: &StandardPaths,
    repo: &str,
    package: UpdatePackage,
    channel: UpdateChannel,
    result: &UpdateCheckResult,
) -> Result<(), BroomieError> {
    let cache_path = update_check_cache_path(paths);
    let parent = cache_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let mut store = match std::fs::read_to_string(&cache_path) {
        Ok(raw) => serde_json::from_str::<UpdateCheckCacheStore>(&raw).unwrap_or_default(),
        Err(_) => UpdateCheckCacheStore::default(),
    };

    let key = cache_entry_key_for_channel(package, repo, channel);
    store.entries.insert(key, result.clone());

    let serialized = serde_json::to_vec_pretty(&store)
        .map_err(|e| BroomieError::Other(format!("failed to serialize update check cache: {e}")))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(&serialized)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&cache_path).map_err(|e| e.error)?;
    Ok(())
}

/// Checks GitHub Releases for `package` with 12-hour persistent caching, conditional `ETag`
/// (`If-None-Match` -> `304 Not Modified` refreshes TTL with 0 API quota burn), and
/// `BROOMIE_NO_UPDATE_CHECK` opt-out support. Pass `force = true` to bypass the 12h TTL.
pub fn check_github_release_cached(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
    package: UpdatePackage,
    force: bool,
) -> Result<UpdateCheckResult, BroomieError> {
    check_github_release_cached_for_channel(
        paths,
        repo,
        current_version,
        profile,
        package,
        UpdateChannel::Stable,
        force,
    )
}

/// Channel-aware variant of [`check_github_release_cached`].
pub fn check_github_release_cached_for_channel(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
    package: UpdatePackage,
    channel: UpdateChannel,
    force: bool,
) -> Result<UpdateCheckResult, BroomieError> {
    check_github_release_cached_for_channel_cancellable(
        paths,
        repo,
        current_version,
        profile,
        package,
        channel,
        force,
        &CancellationToken::new(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_github_release_cached_for_channel_cancellable(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    profile: &PlatformProfile,
    package: UpdatePackage,
    channel: UpdateChannel,
    force: bool,
    cancel: &CancellationToken,
) -> Result<UpdateCheckResult, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    let no_update_check = is_env_truthy(BROOMIE_NO_UPDATE_CHECK_ENV);
    check_github_release_cached_conditional_with_channel(
        paths,
        repo,
        current_version,
        package,
        channel,
        force,
        no_update_check,
        Utc::now(),
        |prior_etag| {
            fetch_github_release_conditional_for_channel(
                repo,
                current_version,
                profile,
                package,
                channel,
                prior_etag,
                cancel,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn check_github_release_cached_conditional_with<F>(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    package: UpdatePackage,
    force: bool,
    no_update_check: bool,
    now: DateTime<Utc>,
    fetch_fn: F,
) -> Result<UpdateCheckResult, BroomieError>
where
    F: FnOnce(Option<&str>) -> Result<ConditionalReleaseFetch, BroomieError>,
{
    check_github_release_cached_conditional_with_channel(
        paths,
        repo,
        current_version,
        package,
        UpdateChannel::Stable,
        force,
        no_update_check,
        now,
        fetch_fn,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_github_release_cached_conditional_with_channel<F>(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    package: UpdatePackage,
    channel: UpdateChannel,
    force: bool,
    no_update_check: bool,
    now: DateTime<Utc>,
    fetch_fn: F,
) -> Result<UpdateCheckResult, BroomieError>
where
    F: FnOnce(Option<&str>) -> Result<ConditionalReleaseFetch, BroomieError>,
{
    if !force {
        if let Some(cached) = load_cached_update_check_for_channel(
            paths,
            repo,
            current_version,
            package,
            channel,
            now,
        ) {
            return Ok(cached);
        }

        if no_update_check {
            let ver = strip_v_prefix(current_version).to_string();
            return Ok(UpdateCheckResult {
                current_version: ver.clone(),
                latest_version: ver,
                update_available: false,
                release_url: format!("https://github.com/{}/releases", repo.trim()),
                asset_name: None,
                asset_url: None,
                sha256_url: None,
                notes_excerpt: None,
                checked_at: None,
                from_cache: false,
                next_check_at: None,
                assets: Vec::new(),
                etag: None,
            });
        }
    }

    let prior_entry = load_cached_update_entry_any_age_for_channel(paths, repo, package, channel);
    let prior_etag = prior_entry
        .as_ref()
        .and_then(|e| sanitize_etag_header(e.etag.as_deref()));

    let interval = ChronoDuration::seconds(UPDATE_CHECK_INTERVAL_SECS as i64);
    let mut etag_hit = false;
    let mut result = match fetch_fn(prior_etag.as_deref())? {
        ConditionalReleaseFetch::Fresh { result } => *result,
        ConditionalReleaseFetch::NotModified { etag } => {
            etag_hit = true;
            let mut reused = prior_entry.ok_or_else(|| {
                BroomieError::Other(
                    "GitHub returned HTTP 304 Not Modified without a prior cached entry"
                        .to_string(),
                )
            })?;
            reused.current_version = strip_v_prefix(current_version).to_string();
            reused.update_available = is_newer_version(current_version, &reused.latest_version);
            if etag.is_some() {
                reused.etag = etag;
            }
            reused
        }
    };

    result.checked_at = Some(now);
    result.from_cache = false;
    result.next_check_at = Some(now + interval);

    if let Err(err) = save_cached_update_check_for_channel(paths, repo, package, channel, &result) {
        let os_errno = if let BroomieError::Io(ref io_err) = err {
            io_err.raw_os_error()
        } else {
            None
        };
        tracing::warn!(
            %err,
            repo,
            ?package,
            etag_hit,
            os_errno,
            error_code = "UPDATE_CACHE",
            "failed to persist update check cache"
        );
    }

    Ok(result)
}

#[allow(dead_code, clippy::too_many_arguments)]
fn check_github_release_cached_with<F>(
    paths: &StandardPaths,
    repo: &str,
    current_version: &str,
    package: UpdatePackage,
    force: bool,
    no_update_check: bool,
    now: DateTime<Utc>,
    fetch_fn: F,
) -> Result<UpdateCheckResult, BroomieError>
where
    F: FnOnce() -> Result<UpdateCheckResult, BroomieError>,
{
    check_github_release_cached_conditional_with(
        paths,
        repo,
        current_version,
        package,
        force,
        no_update_check,
        now,
        |_prior_etag| {
            fetch_fn().map(|result| ConditionalReleaseFetch::Fresh {
                result: Box::new(result),
            })
        },
    )
}

pub(crate) fn validate_https_url(url: &str, label: &str) -> Result<(), BroomieError> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BroomieError::Other(format!(
            "invalid or non-HTTPS {label} URL"
        )));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(BroomieError::Other(format!(
            "invalid or non-HTTPS {label} URL"
        )));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return Err(BroomieError::Other(format!(
            "invalid {label} URL authority"
        )));
    }
    let host_lower = authority.to_ascii_lowercase();
    if !ALLOWED_UPDATE_HOSTS.contains(&host_lower.as_str()) {
        return Err(BroomieError::Other(format!(
            "refusing {label} URL host `{host_lower}` outside GitHub allowlist"
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn run_bounded_binary_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, BroomieError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| BroomieError::CommandFailed {
            program: program.to_string(),
            reason: e.to_string(),
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let started = Instant::now();

    let (status, stdout_bytes, stderr_bytes, overflowed) = std::thread::scope(|scope| {
        let out_handle = scope.spawn(move || read_bounded_bytes(stdout_pipe, max_bytes));
        let err_handle = scope.spawn(move || read_bounded_bytes(stderr_pipe, 64 * 1024));

        let wait_res = loop {
            if started.elapsed() >= timeout {
                if let Err(err) = child.kill() {
                    tracing::debug!(%err, program, "failed killing timed-out update child");
                }
                if let Err(err) = child.wait() {
                    tracing::debug!(%err, program, "failed reaping timed-out update child");
                }
                break Err(BroomieError::CommandFailed {
                    program: program.to_string(),
                    reason: format!("timed out after {}s", timeout.as_secs()),
                });
            }
            match child.try_wait() {
                Ok(Some(st)) => break Ok(st),
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(e) => {
                    break Err(BroomieError::CommandFailed {
                        program: program.to_string(),
                        reason: e.to_string(),
                    });
                }
            }
        };

        let (out, over) = out_handle.join().unwrap_or_default();
        let (err, _) = err_handle.join().unwrap_or_default();
        (wait_res, out, err, over)
    });

    let status = status?;
    if overflowed {
        return Err(BroomieError::CommandFailed {
            program: program.to_string(),
            reason: format!("output exceeded {max_bytes} byte limit"),
        });
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(BroomieError::CommandFailed {
            program: program.to_string(),
            reason: if stderr.is_empty() {
                format!("exited with status {status}")
            } else {
                stderr
            },
        });
    }
    Ok(stdout_bytes)
}

#[cfg(target_os = "macos")]
pub(crate) fn read_bounded_bytes(pipe: Option<impl Read>, max_bytes: usize) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > max_bytes {
                    return (buf, true);
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, false)
}

fn has_unsafe_archive_path(entry_path: &str) -> bool {
    if entry_path.chars().any(char::is_control) {
        return true;
    }
    let trimmed = entry_path.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.starts_with('-')
    {
        return true;
    }
    if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        return true;
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    Path::new(trimmed).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn entry_matches_binary_name(entry_path: &str, expected_bin_name: &str) -> bool {
    let trimmed = entry_path.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return false;
    }
    let file_name = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    file_name == expected_bin_name || file_name == format!("{expected_bin_name}.exe")
}

/// Validates and extracts `expected_bin_name` in-process using pure-Rust decoders from a
/// release archive (`.tar.gz`, `.tgz`, `.tar.xz`, `.txz`, `.tar`, `.zip`) or raw binary payload,
/// rejecting `..` traversal, absolute/control/leading-`-` paths, symlinks/hardlinks, and zip bombs.
pub fn extract_binary_from_archive_bytes(
    archive_bytes: &[u8],
    asset_name: &str,
    expected_bin_name: &str,
) -> Result<Vec<u8>, BroomieError> {
    if archive_bytes.is_empty() {
        return Err(BroomieError::Other(
            "downloaded update payload is empty".to_string(),
        ));
    }

    let lower = asset_name.trim().to_ascii_lowercase();
    if lower.ends_with(".tar.zst") {
        return Err(BroomieError::Other(format!(
            "unsupported archive format for `{asset_name}`"
        )));
    }
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let decoder = flate2::read::MultiGzDecoder::new(archive_bytes);
        return extract_tar_binary(decoder, asset_name, expected_bin_name);
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        let decoder = lzma_rust2::XzReader::new(archive_bytes, true);
        return extract_tar_binary(decoder, asset_name, expected_bin_name);
    }
    if lower.ends_with(".tar") {
        return extract_tar_binary(
            std::io::Cursor::new(archive_bytes),
            asset_name,
            expected_bin_name,
        );
    }
    if lower.ends_with(".zip") {
        return extract_zip_binary(archive_bytes, asset_name, expected_bin_name);
    }

    Ok(archive_bytes.to_vec())
}

/// Validates and streams `expected_bin_name` directly from an on-disk release archive
/// (`.tar.gz`, `.tgz`, `.tar.xz`, `.txz`, `.tar`, `.zip`) or raw binary file into `dest_path`
/// without loading the archive or extracted binary into RAM.
pub(crate) fn extract_binary_from_archive_file_to_path(
    archive_path: &Path,
    asset_name: &str,
    expected_bin_name: &str,
    dest_path: &Path,
) -> Result<(), BroomieError> {
    let meta = std::fs::symlink_metadata(archive_path)?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return Err(BroomieError::Other(
            "downloaded update payload is empty".to_string(),
        ));
    }

    let lower = asset_name.trim().to_ascii_lowercase();
    if lower.ends_with(".tar.zst") {
        return Err(BroomieError::Other(format!(
            "unsupported archive format for `{asset_name}`"
        )));
    }
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let file = std::io::BufReader::new(std::fs::File::open(archive_path)?);
        let decoder = flate2::read::MultiGzDecoder::new(file);
        return extract_tar_binary_to_path(decoder, asset_name, expected_bin_name, dest_path);
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        let file = std::io::BufReader::new(std::fs::File::open(archive_path)?);
        let decoder = lzma_rust2::XzReader::new(file, true);
        return extract_tar_binary_to_path(decoder, asset_name, expected_bin_name, dest_path);
    }
    if lower.ends_with(".tar") {
        let file = std::io::BufReader::new(std::fs::File::open(archive_path)?);
        return extract_tar_binary_to_path(file, asset_name, expected_bin_name, dest_path);
    }
    if lower.ends_with(".zip") {
        let file = std::fs::File::open(archive_path)?;
        return extract_zip_binary_reader_to_path(file, asset_name, expected_bin_name, dest_path);
    }

    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    if meta.len() > max_bytes {
        return Err(BroomieError::Other(format!(
            "extracted binary `{asset_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }
    let src = std::fs::File::open(archive_path)?;
    copy_bounded_entry_to_path(src, asset_name, asset_name, dest_path)
}

fn copy_bounded_entry_to_path<R: Read>(
    reader: R,
    entry_label: &str,
    asset_name: &str,
    dest_path: &Path,
) -> Result<(), BroomieError> {
    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    let mut out = std::fs::File::create(dest_path)?;
    let mut limited = reader.take(max_bytes + 1);
    let copied = match std::io::copy(&mut limited, &mut out) {
        Ok(n) => n,
        Err(e) => {
            drop(out);
            drop(std::fs::remove_file(dest_path));
            return Err(BroomieError::Other(format!(
                "failed to extract `{entry_label}` from `{asset_name}`: {e}"
            )));
        }
    };
    if copied > max_bytes {
        drop(out);
        drop(std::fs::remove_file(dest_path));
        return Err(BroomieError::Other(format!(
            "extracted binary `{entry_label}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }
    if copied == 0 {
        drop(out);
        drop(std::fs::remove_file(dest_path));
        return Err(BroomieError::Other(format!(
            "extracted binary `{entry_label}` is empty"
        )));
    }
    out.flush()?;
    Ok(())
}

fn extract_tar_binary_to_path<R: Read>(
    reader: R,
    asset_name: &str,
    expected_bin_name: &str,
    dest_path: &Path,
) -> Result<(), BroomieError> {
    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    let limited = reader.take(max_bytes + 1);
    let mut archive = tar::Archive::new(limited);
    let mut extracted = false;

    let scan_res: Result<(), BroomieError> = (|| {
        let entries = archive.entries().map_err(|e| {
            BroomieError::Other(format!("failed to read tar archive `{asset_name}`: {e}"))
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                BroomieError::Other(format!(
                    "failed to read tar entry in `{asset_name}` (or archive exceeded {MAX_UPDATE_ARCHIVE_BYTES} byte limit): {e}"
                ))
            })?;
            let path_str = entry
                .path()
                .map_err(|e| {
                    BroomieError::Other(format!(
                        "invalid path in update archive `{asset_name}`: {e}"
                    ))
                })?
                .to_string_lossy()
                .into_owned();
            if has_unsafe_archive_path(&path_str) {
                return Err(BroomieError::Other(format!(
                    "refusing update archive with unsafe path entry `{path_str}`"
                )));
            }
            let entry_type = entry.header().entry_type();
            if entry_type.is_symlink() || entry_type.is_hard_link() {
                return Err(BroomieError::Other(format!(
                    "refusing update archive containing link entry `{path_str}`"
                )));
            }
            if !extracted
                && entry_type.is_file()
                && entry_matches_binary_name(&path_str, expected_bin_name)
            {
                copy_bounded_entry_to_path(entry, &path_str, asset_name, dest_path)?;
                extracted = true;
            }
        }
        Ok(())
    })();

    if let Err(err) = scan_res {
        drop(std::fs::remove_file(dest_path));
        return Err(err);
    }

    if archive.into_inner().limit() == 0 {
        drop(std::fs::remove_file(dest_path));
        return Err(BroomieError::Other(format!(
            "decompressed update archive `{asset_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }

    if !extracted {
        return Err(BroomieError::NotFound(format!(
            "binary `{expected_bin_name}` not found in archive `{asset_name}`"
        )));
    }
    Ok(())
}

fn extract_zip_binary_reader_to_path<R: Read + std::io::Seek>(
    reader: R,
    asset_name: &str,
    expected_bin_name: &str,
    dest_path: &Path,
) -> Result<(), BroomieError> {
    let mut archive = zip::ZipArchive::new(reader).map_err(|e| {
        BroomieError::Other(format!("failed to open zip archive `{asset_name}`: {e}"))
    })?;
    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    let mut matched_index: Option<usize> = None;

    for idx in 0..archive.len() {
        let file = archive.by_index(idx).map_err(|e| {
            BroomieError::Other(format!("failed to read zip entry in `{asset_name}`: {e}"))
        })?;
        let name = file
            .name()
            .map_err(|e| {
                BroomieError::Other(format!("invalid zip entry name in `{asset_name}`: {e}"))
            })?
            .into_owned();
        if has_unsafe_archive_path(&name) {
            return Err(BroomieError::Other(format!(
                "refusing zip archive with unsafe path entry `{name}`"
            )));
        }
        if file.is_symlink() {
            return Err(BroomieError::Other(format!(
                "refusing zip archive containing symlink entry `{name}`"
            )));
        }
        if matched_index.is_none()
            && file.is_file()
            && entry_matches_binary_name(&name, expected_bin_name)
        {
            matched_index = Some(idx);
        }
    }

    let target_idx = matched_index.ok_or_else(|| {
        BroomieError::NotFound(format!(
            "binary `{expected_bin_name}` not found in archive `{asset_name}`"
        ))
    })?;

    let file = archive.by_index(target_idx).map_err(|e| {
        BroomieError::Other(format!("failed to read zip entry in `{asset_name}`: {e}"))
    })?;
    let target_name = file
        .name()
        .map_err(|e| BroomieError::Other(format!("invalid zip entry name in `{asset_name}`: {e}")))?
        .into_owned();
    if file.size() > max_bytes {
        return Err(BroomieError::Other(format!(
            "extracted binary `{target_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }
    copy_bounded_entry_to_path(file, &target_name, asset_name, dest_path)
}

fn extract_tar_binary<R: Read>(
    reader: R,
    asset_name: &str,
    expected_bin_name: &str,
) -> Result<Vec<u8>, BroomieError> {
    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    let limited = reader.take(max_bytes + 1);
    let mut archive = tar::Archive::new(limited);
    let mut extracted: Option<Vec<u8>> = None;

    {
        let entries = archive.entries().map_err(|e| {
            BroomieError::Other(format!("failed to read tar archive `{asset_name}`: {e}"))
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                BroomieError::Other(format!(
                    "failed to read tar entry in `{asset_name}` (or archive exceeded {MAX_UPDATE_ARCHIVE_BYTES} byte limit): {e}"
                ))
            })?;
            let path_str = entry
                .path()
                .map_err(|e| {
                    BroomieError::Other(format!(
                        "invalid path in update archive `{asset_name}`: {e}"
                    ))
                })?
                .to_string_lossy()
                .into_owned();
            if has_unsafe_archive_path(&path_str) {
                return Err(BroomieError::Other(format!(
                    "refusing update archive with unsafe path entry `{path_str}`"
                )));
            }
            let entry_type = entry.header().entry_type();
            if entry_type.is_symlink() || entry_type.is_hard_link() {
                return Err(BroomieError::Other(format!(
                    "refusing update archive containing link entry `{path_str}`"
                )));
            }
            if extracted.is_none()
                && entry_type.is_file()
                && entry_matches_binary_name(&path_str, expected_bin_name)
            {
                let mut buf = Vec::new();
                entry
                    .take(max_bytes + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| {
                        BroomieError::Other(format!(
                            "failed to extract `{path_str}` from `{asset_name}`: {e}"
                        ))
                    })?;
                if buf.len() > MAX_UPDATE_ARCHIVE_BYTES {
                    return Err(BroomieError::Other(format!(
                        "extracted binary `{path_str}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
                    )));
                }
                if buf.is_empty() {
                    return Err(BroomieError::Other(format!(
                        "extracted binary `{path_str}` is empty"
                    )));
                }
                extracted = Some(buf);
            }
        }
    }

    if archive.into_inner().limit() == 0 {
        return Err(BroomieError::Other(format!(
            "decompressed update archive `{asset_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }

    extracted.ok_or_else(|| {
        BroomieError::NotFound(format!(
            "binary `{expected_bin_name}` not found in archive `{asset_name}`"
        ))
    })
}

fn extract_zip_binary(
    archive_bytes: &[u8],
    asset_name: &str,
    expected_bin_name: &str,
) -> Result<Vec<u8>, BroomieError> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(archive_bytes)).map_err(|e| {
        BroomieError::Other(format!("failed to open zip archive `{asset_name}`: {e}"))
    })?;
    let max_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
    let mut matched_index: Option<usize> = None;

    for idx in 0..archive.len() {
        let file = archive.by_index(idx).map_err(|e| {
            BroomieError::Other(format!("failed to read zip entry in `{asset_name}`: {e}"))
        })?;
        let name = file
            .name()
            .map_err(|e| {
                BroomieError::Other(format!("invalid zip entry name in `{asset_name}`: {e}"))
            })?
            .into_owned();
        if has_unsafe_archive_path(&name) {
            return Err(BroomieError::Other(format!(
                "refusing zip archive with unsafe path entry `{name}`"
            )));
        }
        if file.is_symlink() {
            return Err(BroomieError::Other(format!(
                "refusing zip archive containing symlink entry `{name}`"
            )));
        }
        if matched_index.is_none()
            && file.is_file()
            && entry_matches_binary_name(&name, expected_bin_name)
        {
            matched_index = Some(idx);
        }
    }

    let target_idx = matched_index.ok_or_else(|| {
        BroomieError::NotFound(format!(
            "binary `{expected_bin_name}` not found in archive `{asset_name}`"
        ))
    })?;

    let file = archive.by_index(target_idx).map_err(|e| {
        BroomieError::Other(format!("failed to read zip entry in `{asset_name}`: {e}"))
    })?;
    let target_name = file
        .name()
        .map_err(|e| BroomieError::Other(format!("invalid zip entry name in `{asset_name}`: {e}")))?
        .into_owned();
    if file.size() > max_bytes {
        return Err(BroomieError::Other(format!(
            "extracted binary `{target_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            BroomieError::Other(format!(
                "failed to extract `{target_name}` from `{asset_name}`: {e}"
            ))
        })?;
    if buf.len() > MAX_UPDATE_ARCHIVE_BYTES {
        return Err(BroomieError::Other(format!(
            "extracted binary `{target_name}` exceeds {MAX_UPDATE_ARCHIVE_BYTES} byte limit"
        )));
    }
    if buf.is_empty() {
        return Err(BroomieError::Other(format!(
            "extracted binary `{target_name}` is empty"
        )));
    }
    Ok(buf)
}

pub(crate) fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Atomically replaces `current_exe` with `new_binary_bytes` using `<exe>.old` backup and
/// randomized `tempfile::NamedTempFile` staging, rolling back cleanly on swap failure.
pub fn atomic_swap_binary_with_rollback(
    new_binary_bytes: &[u8],
    current_exe: &Path,
) -> Result<Option<PathBuf>, BroomieError> {
    atomic_swap_binary_with_rename_fn(new_binary_bytes, current_exe, |src, dst| {
        std::fs::rename(src, dst)
    })
}

/// Atomically replaces `current_exe` with the contents of the already-verified file at
/// `new_file` (e.g. a SHA-256-verified AppImage), using the same `<exe>.old` backup,
/// randomized sibling staging, `0o755` permission clamping, and rollback as
/// [`atomic_swap_binary_with_rollback`].
pub fn atomic_swap_file_from_path(
    new_file: &Path,
    current_exe: &Path,
) -> Result<Option<PathBuf>, BroomieError> {
    let meta = std::fs::symlink_metadata(new_file)?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return Err(BroomieError::Other(format!(
            "staged update payload `{}` is not a non-empty regular file",
            new_file.display()
        )));
    }
    atomic_swap_with_writer(
        current_exe,
        |out| {
            let mut src = std::fs::File::open(new_file)?;
            std::io::copy(&mut src, out)?;
            Ok(())
        },
        |src, dst| std::fs::rename(src, dst),
    )
}

fn atomic_swap_binary_with_rename_fn<F>(
    new_binary_bytes: &[u8],
    current_exe: &Path,
    rename_fn: F,
) -> Result<Option<PathBuf>, BroomieError>
where
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    if new_binary_bytes.is_empty() {
        return Err(BroomieError::Other(
            "cannot install empty binary payload".to_string(),
        ));
    }
    atomic_swap_with_writer(
        current_exe,
        |out| out.write_all(new_binary_bytes),
        rename_fn,
    )
}

fn atomic_swap_with_writer<W, F>(
    current_exe: &Path,
    write_payload: W,
    mut rename_fn: F,
) -> Result<Option<PathBuf>, BroomieError>
where
    W: FnOnce(&mut std::fs::File) -> std::io::Result<()>,
    F: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    let orig_meta = std::fs::symlink_metadata(current_exe)?;
    if orig_meta.file_type().is_symlink() {
        return Err(BroomieError::Other(format!(
            "refusing to replace symlinked executable `{}`",
            current_exe.display()
        )));
    }
    if !orig_meta.file_type().is_file() {
        return Err(BroomieError::Other(format!(
            "target executable `{}` is not a regular file",
            current_exe.display()
        )));
    }

    let parent = current_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let backup_path = append_path_suffix(current_exe, ".old");

    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    write_payload(staged.as_file_mut())?;
    staged.as_file().sync_all()?;
    let staged_path = staged.into_temp_path();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = (orig_meta.permissions().mode() & 0o755) | 0o755;
        std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        if let Err(err) = std::fs::set_permissions(&staged_path, orig_meta.permissions()) {
            tracing::debug!(%err, path = %staged_path.display(), "failed preserving staged binary permissions");
        }
    }

    if std::fs::symlink_metadata(&backup_path).is_ok()
        && let Err(err) = std::fs::remove_file(&backup_path)
    {
        tracing::debug!(%err, path = %backup_path.display(), "failed removing stale .old backup");
    }

    #[cfg(unix)]
    {
        if std::fs::hard_link(current_exe, &backup_path).is_err() {
            std::fs::copy(current_exe, &backup_path)?;
        }

        if let Err(err) = rename_fn(&staged_path, current_exe) {
            if let Err(rm_err) = std::fs::remove_file(&backup_path) {
                tracing::debug!(%rm_err, path = %backup_path.display(), "failed removing .old backup after failed swap");
            }
            return Err(BroomieError::Other(format!(
                "failed to swap new binary into {} (rolled back from {}): {err}",
                current_exe.display(),
                backup_path.display()
            )));
        }

        if let Err(err) = staged_path.keep() {
            tracing::debug!(%err, "failed keeping renamed staged binary path");
        }
        Ok(Some(backup_path))
    }

    #[cfg(not(unix))]
    {
        std::fs::rename(current_exe, &backup_path)?;

        if let Err(err) = rename_fn(&staged_path, current_exe) {
            if let Err(rb_err) = std::fs::rename(&backup_path, current_exe) {
                tracing::error!(%rb_err, path = %current_exe.display(), "rollback from .old binary failed");
            }
            return Err(BroomieError::Other(format!(
                "failed to swap new binary into {} (rolled back from {}): {err}",
                current_exe.display(),
                backup_path.display()
            )));
        }

        if let Err(err) = staged_path.keep() {
            tracing::debug!(%err, "failed keeping renamed staged binary path");
        }
        Ok(Some(backup_path))
    }
}

/// Downloads, SHA-256-verifies, extracts, and atomically installs an update described by `info`
/// onto `current_exe` for [`UpdatePackage::Cli`].
///
/// **Fail-closed:** Refuses if `update_available` is `false`, `asset_url` or `sha256_url` is
/// missing, HTTPS download fails, checksum manifest lacks a digest for the asset, SHA-256
/// verification fails, or archive extraction encounters path traversal.
pub fn apply_github_release_update(
    info: &UpdateCheckResult,
    current_exe: &Path,
) -> Result<UpdateApplyResult, BroomieError> {
    apply_github_release_update_for_package(info, current_exe, UpdatePackage::Cli)
}

/// Package-aware variant of [`apply_github_release_update`].
///
/// Refuses self-swapping packaged desktop bundles (`.app`, AppImage, or Windows MSI/Program Files
/// installations), directing users to download the updated bundle from `info.release_url`.
pub fn apply_github_release_update_for_package(
    info: &UpdateCheckResult,
    current_exe: &Path,
    package: UpdatePackage,
) -> Result<UpdateApplyResult, BroomieError> {
    if !info.update_available {
        return Err(BroomieError::Other(format!(
            "no update available (current={}, latest={})",
            info.current_version, info.latest_version
        )));
    }

    let host_profile = PlatformProfile::detect();
    if detect_install_packaging(current_exe, &host_profile) == InstallPackaging::PackagedBundle {
        return Err(BroomieError::Other(format!(
            "self-update binary swap is disabled for packaged bundles; download the latest release bundle from {}",
            info.release_url
        )));
    }

    let asset_url = info
        .asset_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BroomieError::Other(
                "update check result missing `asset_url`; refusing unverified update".to_string(),
            )
        })?;
    let sha256_url = info
        .sha256_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            BroomieError::Other(
                "update check result missing `sha256_url`; refusing unverified update".to_string(),
            )
        })?;

    validate_https_url(asset_url, "asset")?;
    validate_https_url(sha256_url, "sha256")?;

    let asset_name = info
        .asset_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| asset_url.rsplit('/').next().filter(|s| !s.is_empty()))
        .ok_or_else(|| BroomieError::Other("update check result missing asset name".to_string()))?;

    #[cfg(not(feature = "self-update"))]
    {
        let _ = (&asset_name, &asset_url, &sha256_url, &package);
        Err(BroomieError::Other(
            "self-update feature is disabled in read-only build".to_string(),
        ))
    }

    #[cfg(feature = "self-update")]
    {
        let cancel = tokio_util::sync::CancellationToken::new();

        let mut sha_opts = broomie_platform::http::HttpRequestOptions::get(sha256_url);
        sha_opts.timeout = Duration::from_secs(30);
        sha_opts.connect_timeout = Some(Duration::from_secs(10));
        sha_opts.max_response_bytes = 1024 * 1024;
        sha_opts.max_redirects = 5;
        sha_opts.https_only = true;
        sha_opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
        sha_opts.user_agent = Some("broomie".to_string());

        let checksum_resp =
            broomie_platform::http::execute(&sha_opts, &cancel).map_err(map_http_err)?;
        if !(200..300).contains(&checksum_resp.status) {
            return Err(BroomieError::CommandFailed {
                program: "http".to_string(),
                reason: format!("checksum fetch returned HTTP {}", checksum_resp.status),
            });
        }
        let checksum_text = String::from_utf8_lossy(&checksum_resp.body);
        let expected_sha256 = parse_sha256_checksum(&checksum_text, asset_name).ok_or_else(|| {
        BroomieError::Other(format!(
            "checksum document at `{sha256_url}` did not contain a valid SHA-256 digest for `{asset_name}`"
        ))
    })?;

        let mut asset_opts = broomie_platform::http::HttpRequestOptions::get(asset_url);
        asset_opts.timeout = UPDATE_DOWNLOAD_TIMEOUT;
        asset_opts.connect_timeout = Some(Duration::from_secs(15));
        asset_opts.max_response_bytes = MAX_UPDATE_ARCHIVE_BYTES as u64;
        asset_opts.max_redirects = 5;
        asset_opts.https_only = true;
        asset_opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
        asset_opts.user_agent = Some("broomie".to_string());

        let archive_resp =
            broomie_platform::http::execute(&asset_opts, &cancel).map_err(map_http_err)?;
        if !(200..300).contains(&archive_resp.status) {
            return Err(BroomieError::CommandFailed {
                program: "http".to_string(),
                reason: format!("archive download returned HTTP {}", archive_resp.status),
            });
        }
        let archive_bytes = archive_resp.body;

        if !verify_sha256_bytes(&archive_bytes, &expected_sha256) {
            let actual = sha256_hex(&archive_bytes);
            return Err(BroomieError::Other(format!(
                "SHA-256 verification failed for `{asset_name}`: expected {expected_sha256}, got {actual}"
            )));
        }

        let expected_bin = package.binary_name();
        let binary_bytes =
            extract_binary_from_archive_bytes(&archive_bytes, asset_name, expected_bin)?;
        drop(archive_bytes);
        let (staged_bytes, macos_signing_outcome, tcc_regrant_hint) =
            crate::update_install::prepare_standalone_binary_for_swap(
                binary_bytes,
                current_exe,
                expected_bin,
            )?;
        let backup_path = atomic_swap_binary_with_rollback(&staged_bytes, current_exe)?;

        Ok(UpdateApplyResult {
            previous_version: info.current_version.clone(),
            new_version: info.latest_version.clone(),
            binary_path: current_exe.to_path_buf(),
            sha256_verified: expected_sha256,
            backup_path,
            method: crate::update_install::UpdateMethod::BinarySwap,
            restart_required: true,
            relaunch_path: Some(current_exe.to_path_buf()),
            pending_installer: None,
            macos_signing_outcome,
            tcc_regrant_hint,
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel};

    use super::*;

    fn profile_for(os: OsKind, arch: &str) -> PlatformProfile {
        PlatformProfile {
            os,
            arch: arch.to_string(),
            hostname: "test-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    #[test]
    fn parse_semver_triple_handles_prefixes_and_suffixes() {
        assert_eq!(parse_semver_triple("0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver_triple("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(
            parse_semver_triple(" V2.10.4-rc.1+build.9 "),
            Some((2, 10, 4))
        );
        assert_eq!(parse_semver_triple("1.2"), None);
        assert_eq!(parse_semver_triple("1.2.3.4"), None);
        assert_eq!(parse_semver_triple("v1.a.3"), None);
        assert_eq!(parse_semver_triple(""), None);
    }

    #[test]
    fn is_newer_version_compares_numeric_and_prerelease() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0"));
        assert!(is_newer_version("0.2.0-alpha.1", "0.2.0-alpha.2"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.2.0", "0.2.0-rc.1"));
        assert!(!is_newer_version("invalid", "0.2.0"));
    }

    #[test]
    fn host_dist_target_triple_maps_all_supported_platforms_and_rejects_unknown_arch() {
        assert_eq!(
            host_dist_target_triple(&profile_for(OsKind::Linux(LinuxDistro::Arch), "x86_64")),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(OsKind::Linux(LinuxDistro::Arch), "amd64")),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(OsKind::Linux(LinuxDistro::Arch), "x64")),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(OsKind::Linux(LinuxDistro::Ubuntu), "aarch64")),
            Some("aarch64-unknown-linux-gnu")
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(
                OsKind::MacOs {
                    version: "15.2".to_string()
                },
                "aarch64"
            )),
            Some("aarch64-apple-darwin")
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(
                OsKind::MacOs {
                    version: "15.2".to_string()
                },
                "x86_64"
            )),
            Some("x86_64-apple-darwin")
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(
                OsKind::Windows {
                    build: "26100".to_string()
                },
                "x86_64"
            )),
            Some("x86_64-pc-windows-msvc")
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(
                OsKind::Windows {
                    build: "26100".to_string()
                },
                "arm64"
            )),
            Some("aarch64-pc-windows-msvc")
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(OsKind::Linux(LinuxDistro::Arch), "riscv64")),
            None
        );
        assert_eq!(
            host_dist_target_triple(&profile_for(OsKind::Linux(LinuxDistro::Arch), "i686")),
            None
        );
    }

    #[test]
    fn sha256_hex_matches_nist_vectors_and_verifies() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        assert!(verify_sha256_bytes(
            b"abc",
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        ));
        assert!(!verify_sha256_bytes(
            b"abc",
            "0000000000000000000000000000000000000000000000000000000000000000"
        ));
        assert!(!verify_sha256_bytes(b"abc", "not-hex"));
    }

    #[test]
    fn parse_sha256_checksum_handles_single_and_multi_entry_formats() {
        let bare = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
        assert_eq!(
            parse_sha256_checksum(bare, "broomie.tar.xz").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );

        let multi = "\
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  broomie-aarch64-apple-darwin.tar.xz
BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD *dist/broomie-x86_64-unknown-linux-gnu.tar.xz
";
        assert_eq!(
            parse_sha256_checksum(multi, "broomie-x86_64-unknown-linux-gnu.tar.xz").as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(parse_sha256_checksum(multi, "missing.tar.xz"), None);

        let bsd = "SHA256 (broomie-x86_64-pc-windows-msvc.zip) = 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        assert_eq!(
            parse_sha256_checksum(bsd, "broomie-x86_64-pc-windows-msvc.zip").as_deref(),
            Some("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    #[test]
    fn parse_github_release_json_matches_target_asset_and_sha256() {
        let json = r###"{
            "tag_name": "v0.3.0",
            "html_url": "https://github.com/era-oss/broomie/releases/tag/v0.3.0",
            "body": "## Highlights\n- Hardware health\n- Self-update check",
            "assets": [
                {
                    "name": "broomie-installer.sh",
                    "browser_download_url": "https://example.invalid/broomie-installer.sh"
                },
                {
                    "name": "broomie-x86_64-unknown-linux-gnu.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz"
                },
                {
                    "name": "broomie-x86_64-unknown-linux-gnu.tar.xz.sha256",
                    "browser_download_url": "https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz.sha256"
                },
                {
                    "name": "broomie-aarch64-apple-darwin.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-aarch64-apple-darwin.tar.xz"
                }
            ]
        }"###;

        let res = parse_github_release_json(json, "0.2.0", "x86_64-unknown-linux-gnu")
            .expect("should parse release json");
        assert_eq!(res.current_version, "0.2.0");
        assert_eq!(res.latest_version, "0.3.0");
        assert!(res.update_available);
        assert_eq!(
            res.asset_name.as_deref(),
            Some("broomie-x86_64-unknown-linux-gnu.tar.xz")
        );
        assert_eq!(
            res.sha256_url.as_deref(),
            Some("https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz.sha256")
        );
        assert!(
            res.notes_excerpt
                .as_deref()
                .is_some_and(|n| n.contains("Hardware health"))
        );
    }

    #[test]
    fn validate_github_repo_slug_rejects_malformed_inputs() {
        assert!(validate_github_repo_slug("era-oss/broomie").is_ok());
        assert!(validate_github_repo_slug("bad").is_err());
        assert!(validate_github_repo_slug("../etc/passwd").is_err());
        assert!(validate_github_repo_slug("a/b/c").is_err());
    }

    #[test]
    fn sha256_asset_matching_never_picks_unrelated_installer_sh_sha256() {
        let json = r###"{
            "tag_name": "v0.5.0",
            "html_url": "https://github.com/era-oss/broomie/releases/tag/v0.5.0",
            "assets": [
                {
                    "name": "broomie-x86_64-unknown-linux-gnu.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz"
                },
                {
                    "name": "broomie-x86_64-unknown-linux-gnu-installer.sh.sha256",
                    "browser_download_url": "https://example.invalid/broomie-x86_64-unknown-linux-gnu-installer.sh.sha256"
                },
                {
                    "name": "other-x86_64-unknown-linux-gnu.sha256",
                    "browser_download_url": "https://example.invalid/other-x86_64-unknown-linux-gnu.sha256"
                }
            ]
        }"###;

        let res = parse_github_release_json(json, "0.4.0", "x86_64-unknown-linux-gnu")
            .expect("should parse release");
        assert!(
            res.sha256_url.is_none(),
            "must NOT match installer.sh.sha256 or unrelated asset: {:?}",
            res.sha256_url
        );
    }

    #[test]
    fn apply_github_release_update_fails_closed_when_urls_missing_or_update_not_available() {
        let exe = PathBuf::from("/tmp/broomie-nonexistent-test-bin");
        let no_update = UpdateCheckResult {
            current_version: "0.5.0".to_string(),
            latest_version: "0.5.0".to_string(),
            update_available: false,
            release_url: "https://example.invalid".to_string(),
            asset_name: Some("broomie.tar.gz".to_string()),
            asset_url: Some("https://example.invalid/broomie.tar.gz".to_string()),
            sha256_url: Some("https://example.invalid/broomie.tar.gz.sha256".to_string()),
            notes_excerpt: None,
            ..UpdateCheckResult::default()
        };
        assert!(apply_github_release_update(&no_update, &exe).is_err());

        let missing_sha = UpdateCheckResult {
            update_available: true,
            sha256_url: None,
            ..no_update.clone()
        };
        assert!(apply_github_release_update(&missing_sha, &exe).is_err());

        let missing_asset = UpdateCheckResult {
            update_available: true,
            asset_url: None,
            ..no_update
        };
        assert!(apply_github_release_update(&missing_asset, &exe).is_err());
    }

    #[test]
    fn extract_binary_from_archive_bytes_supports_tar_gz_and_rejects_traversal() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let src_dir = tmp.path().join("pkg");
        std::fs::create_dir_all(&src_dir).expect("mkdir");
        let bin_src = src_dir.join("broomie");
        std::fs::write(&bin_src, b"ELF_FAKE_BROOMIE_V2").expect("write fake bin");

        let archive_path = tmp.path().join("broomie.tar.gz");
        let status = Command::new("tar")
            .args([
                "-czf",
                &archive_path.to_string_lossy(),
                "-C",
                &src_dir.to_string_lossy(),
                "broomie",
            ])
            .status()
            .expect("run tar");
        assert!(status.success());

        let bytes = std::fs::read(&archive_path).expect("read tar.gz");
        let extracted = extract_binary_from_archive_bytes(&bytes, "broomie.tar.gz", "broomie")
            .expect("extract broomie from tar.gz");
        assert_eq!(extracted, b"ELF_FAKE_BROOMIE_V2");

        // Direct raw binary bytes also work.
        let direct = extract_binary_from_archive_bytes(b"RAW_BIN_V2", "broomie", "broomie")
            .expect("direct binary");
        assert_eq!(direct, b"RAW_BIN_V2");

        // Path traversal check helper rejects `..`, absolute paths, control chars, and leading `-`.
        assert!(has_unsafe_archive_path("../broomie"));
        assert!(has_unsafe_archive_path("foo/../../broomie"));
        assert!(has_unsafe_archive_path("/usr/bin/broomie"));
        assert!(has_unsafe_archive_path("-rf"));
        assert!(has_unsafe_archive_path("foo\nbar"));
        assert!(has_unsafe_archive_path("C:\\evil\\broomie"));
        assert!(!has_unsafe_archive_path("./broomie-dist/broomie"));
    }

    #[test]
    fn pure_rust_extract_supports_tar_xz_tar_and_zip_and_rejects_symlinks_and_host_spoof() {
        // 1. Build a raw .tar in memory.
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let payload = b"ELF_TAR_V3";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "dist/broomie", &payload[..])
                .expect("append tar");
            builder.finish().expect("finish tar");
        }
        assert_eq!(
            extract_binary_from_archive_bytes(&tar_buf, "broomie.tar", "broomie")
                .expect("extract .tar"),
            b"ELF_TAR_V3"
        );

        // 2. Compress that tar with pure-Rust XZ (`lzma-rust2`).
        let mut xz_buf = Vec::new();
        {
            let mut xz = lzma_rust2::XzWriter::new(&mut xz_buf, lzma_rust2::XzOptions::default())
                .expect("xz writer");
            xz.write_all(&tar_buf).expect("write xz");
            xz.finish().expect("finish xz");
        }
        assert_eq!(
            extract_binary_from_archive_bytes(&xz_buf, "broomie.tar.xz", "broomie")
                .expect("extract .tar.xz"),
            b"ELF_TAR_V3"
        );

        // 3. Reject tar archive containing a symlink entry even alongside a valid binary.
        let mut sym_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut sym_tar);
            let payload = b"ELF_TAR_V3";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "broomie", &payload[..])
                .expect("append bin");

            let mut sym_hdr = tar::Header::new_gnu();
            sym_hdr.set_entry_type(tar::EntryType::Symlink);
            sym_hdr.set_size(0);
            sym_hdr.set_mode(0o777);
            sym_hdr.set_link_name("/etc/passwd").expect("set link name");
            sym_hdr.set_cksum();
            builder
                .append_data(&mut sym_hdr, "evil_link", &[][..])
                .expect("append symlink");
            builder.finish().expect("finish sym tar");
        }
        let sym_err = extract_binary_from_archive_bytes(&sym_tar, "sym.tar", "broomie")
            .expect_err("symlink entry in tar must be rejected");
        assert!(sym_err.to_string().contains("link entry"));

        // 4. Build and extract a pure-Rust .zip archive.
        let mut zip_cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut zip_cursor);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer
                .start_file("pkg/broomie.exe", options)
                .expect("start zip file");
            writer.write_all(b"PE_ZIP_V4").expect("write zip file");
            writer.finish().expect("finish zip");
        }
        let zip_bytes = zip_cursor.into_inner();
        assert_eq!(
            extract_binary_from_archive_bytes(&zip_bytes, "broomie.zip", "broomie")
                .expect("extract .zip"),
            b"PE_ZIP_V4"
        );

        // 5. Reject symlink entry inside zip archive.
        let mut sym_zip_cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut sym_zip_cursor);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
                .unix_permissions(0o120_777);
            writer
                .add_symlink("evil_sym", "/etc/passwd", options)
                .expect("add zip symlink");
            writer.finish().expect("finish sym zip");
        }
        let sym_zip_err =
            extract_binary_from_archive_bytes(&sym_zip_cursor.into_inner(), "sym.zip", "broomie")
                .expect_err("zip symlink must be rejected");
        assert!(sym_zip_err.to_string().contains("symlink"));

        // 6. Validate GitHub HTTPS host allowlist.
        for ok in [
            "https://api.github.com/repos/era-oss/broomie/releases/latest",
            "https://github.com/era-oss/broomie/releases/download/v0.2.0/broomie.tar.xz",
            "https://objects.githubusercontent.com/github-production-release-asset/123",
            "https://release-assets.githubusercontent.com/assets/123",
            "https://codeload.github.com/era-oss/broomie/tar.gz/v0.2.0",
        ] {
            validate_https_url(ok, "test").expect("allowed github host");
        }
        for bad in [
            "http://github.com/era-oss/broomie",
            "https://example.invalid/broomie.tar.gz",
            "https://github.com@evil.com/broomie.tar.gz",
            "https://github.com:8443/era-oss/broomie",
            "https://evil.github.com.attacker.tld/a",
        ] {
            assert!(
                validate_https_url(bad, "test").is_err(),
                "expected URL rejection for {bad}"
            );
        }
    }

    #[test]
    fn core14_streaming_archive_extraction_to_path_handles_tar_gz_zip_and_raw() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // 1. Streaming .tar.gz extraction.
        let tar_gz_path = tmp.path().join("broomie.tar.gz");
        {
            let file = std::fs::File::create(&tar_gz_path).expect("create tar.gz");
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);
            let payload = b"STREAMED_ELF_BINARY_V1";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "broomie-v2/broomie", &payload[..])
                .expect("append tar entry");
            builder
                .into_inner()
                .expect("finish tar")
                .finish()
                .expect("finish gz");
        }
        let dest_tar = tmp.path().join("out_tar");
        extract_binary_from_archive_file_to_path(
            &tar_gz_path,
            "broomie.tar.gz",
            "broomie",
            &dest_tar,
        )
        .expect("stream extract tar.gz");
        assert_eq!(
            std::fs::read(&dest_tar).expect("read tar out"),
            b"STREAMED_ELF_BINARY_V1"
        );

        // 2. Streaming .zip extraction.
        let zip_path = tmp.path().join("broomie.zip");
        {
            let file = std::fs::File::create(&zip_path).expect("create zip");
            let mut writer = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer
                .start_file("pkg/broomie.exe", opts)
                .expect("start zip");
            writer.write_all(b"STREAMED_ZIP_PE_V2").expect("write zip");
            writer.finish().expect("finish zip");
        }
        let dest_zip = tmp.path().join("out_zip");
        extract_binary_from_archive_file_to_path(&zip_path, "broomie.zip", "broomie", &dest_zip)
            .expect("stream extract zip");
        assert_eq!(
            std::fs::read(&dest_zip).expect("read zip out"),
            b"STREAMED_ZIP_PE_V2"
        );

        // 3. Raw binary file streaming copy.
        let raw_path = tmp.path().join("broomie");
        std::fs::write(&raw_path, b"STREAMED_RAW_V3").expect("write raw");
        let dest_raw = tmp.path().join("out_raw");
        extract_binary_from_archive_file_to_path(&raw_path, "broomie", "broomie", &dest_raw)
            .expect("stream extract raw");
        assert_eq!(
            std::fs::read(&dest_raw).expect("read raw out"),
            b"STREAMED_RAW_V3"
        );
    }

    #[test]
    fn atomic_swap_binary_with_rollback_swaps_and_rolls_back_on_error() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let exe = tmp.path().join("broomie");
        std::fs::write(&exe, b"OLD_BINARY_V1").expect("write old");

        // Simulate failure during final rename -> must rollback `exe` from `.old` and remove `.new`.
        let err = atomic_swap_binary_with_rename_fn(b"NEW_BINARY_V2", &exe, |_src, _dst| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated swap failure",
            ))
        })
        .expect_err("simulated swap failure must return Err");
        assert!(err.to_string().contains("rolled back"));
        assert_eq!(
            std::fs::read(&exe).expect("read restored"),
            b"OLD_BINARY_V1"
        );
        assert!(!append_path_suffix(&exe, ".new").exists());
        assert!(!append_path_suffix(&exe, ".old").exists());

        // Successful swap leaves `<exe>.old` backup and writes `NEW_BINARY_V2` to `exe`.
        let backup = atomic_swap_binary_with_rollback(b"NEW_BINARY_V2", &exe)
            .expect("swap succeeds")
            .expect("backup path returned");
        assert_eq!(backup, append_path_suffix(&exe, ".old"));
        assert_eq!(std::fs::read(&exe).expect("read new"), b"NEW_BINARY_V2");
        assert_eq!(
            std::fs::read(&backup).expect("read backup"),
            b"OLD_BINARY_V1"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            // Even if existing binary had 0o777, swapped binary permissions are clamped to 0o755.
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o777))
                .expect("chmod 0o777");
            atomic_swap_binary_with_rollback(b"NEW_BINARY_V3", &exe).expect("swap v3");
            let mode = std::fs::symlink_metadata(&exe)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);

            // Symlinked current_exe must be refused.
            let link_exe = tmp.path().join("broomie-link");
            symlink(&exe, &link_exe).expect("symlink exe");
            let sym_err = atomic_swap_binary_with_rollback(b"NEW_BINARY_V4", &link_exe)
                .expect_err("symlinked exe swap must fail");
            assert!(sym_err.to_string().contains("symlinked"));
        }
    }

    #[test]
    fn dual_package_release_json_separates_cli_gui_and_desktop_bundles() {
        let json = r###"{
            "tag_name": "v0.6.0",
            "html_url": "https://github.com/era-oss/broomie/releases/tag/v0.6.0",
            "body": "Dual CLI + GUI release",
            "assets": [
                {
                    "name": "broomie-cli-installer.sh",
                    "browser_download_url": "https://example.invalid/broomie-cli-installer.sh"
                },
                {
                    "name": "broomie-gui-installer.sh",
                    "browser_download_url": "https://example.invalid/broomie-gui-installer.sh"
                },
                {
                    "name": "broomie-cli-x86_64-unknown-linux-gnu.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-cli-x86_64-unknown-linux-gnu.tar.xz"
                },
                {
                    "name": "broomie-cli-x86_64-unknown-linux-gnu.tar.xz.sha256",
                    "browser_download_url": "https://example.invalid/broomie-cli-x86_64-unknown-linux-gnu.tar.xz.sha256"
                },
                {
                    "name": "broomie-gui-x86_64-unknown-linux-gnu.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-gui-x86_64-unknown-linux-gnu.tar.xz"
                },
                {
                    "name": "broomie-gui-x86_64-unknown-linux-gnu.tar.xz.sha256",
                    "browser_download_url": "https://example.invalid/broomie-gui-x86_64-unknown-linux-gnu.tar.xz.sha256"
                },
                {
                    "name": "broomie-gui-v0.6.0-x86_64-unknown-linux-gnu.AppImage",
                    "browser_download_url": "https://example.invalid/broomie-gui-v0.6.0-x86_64-unknown-linux-gnu.AppImage"
                },
                {
                    "name": "broomie-gui-v0.6.0-x86_64-unknown-linux-gnu.AppImage.sha256",
                    "browser_download_url": "https://example.invalid/broomie-gui-v0.6.0-x86_64-unknown-linux-gnu.AppImage.sha256"
                },
                {
                    "name": "broomie-gui-v0.6.0-aarch64-apple-darwin.dmg",
                    "browser_download_url": "https://example.invalid/broomie-gui-v0.6.0-aarch64-apple-darwin.dmg"
                },
                {
                    "name": "broomie-gui-v0.6.0-aarch64-apple-darwin.dmg.sha256",
                    "browser_download_url": "https://example.invalid/broomie-gui-v0.6.0-aarch64-apple-darwin.dmg.sha256"
                },
                {
                    "name": "broomie-gui-x86_64-pc-windows-msvc.msi",
                    "browser_download_url": "https://example.invalid/broomie-gui-x86_64-pc-windows-msvc.msi"
                },
                {
                    "name": "broomie-gui-x86_64-pc-windows-msvc.msi.sha256",
                    "browser_download_url": "https://example.invalid/broomie-gui-x86_64-pc-windows-msvc.msi.sha256"
                },
                {
                    "name": "broomie-cli-x86_64-pc-windows-msvc.zip",
                    "browser_download_url": "https://example.invalid/broomie-cli-x86_64-pc-windows-msvc.zip"
                },
                {
                    "name": "broomie-cli-x86_64-pc-windows-msvc.zip.sha256",
                    "browser_download_url": "https://example.invalid/broomie-cli-x86_64-pc-windows-msvc.zip.sha256"
                },
                {
                    "name": "broomie-gui-x86_64-pc-windows-msvc.zip",
                    "browser_download_url": "https://example.invalid/broomie-gui-x86_64-pc-windows-msvc.zip"
                },
                {
                    "name": "broomie-gui-x86_64-pc-windows-msvc.zip.sha256",
                    "browser_download_url": "https://example.invalid/broomie-gui-x86_64-pc-windows-msvc.zip.sha256"
                }
            ]
        }"###;

        let cli_linux = parse_github_release_json_for_package(
            json,
            "0.5.0",
            "x86_64-unknown-linux-gnu",
            UpdatePackage::Cli,
        )
        .expect("parse cli linux");
        assert_eq!(
            cli_linux.asset_name.as_deref(),
            Some("broomie-cli-x86_64-unknown-linux-gnu.tar.xz")
        );
        assert_eq!(
            cli_linux.sha256_url.as_deref(),
            Some("https://example.invalid/broomie-cli-x86_64-unknown-linux-gnu.tar.xz.sha256")
        );

        let gui_linux = parse_github_release_json_for_package(
            json,
            "0.5.0",
            "x86_64-unknown-linux-gnu",
            UpdatePackage::Gui,
        )
        .expect("parse gui linux");
        assert_eq!(
            gui_linux.asset_name.as_deref(),
            Some("broomie-gui-x86_64-unknown-linux-gnu.tar.xz")
        );
        assert_eq!(
            gui_linux.sha256_url.as_deref(),
            Some("https://example.invalid/broomie-gui-x86_64-unknown-linux-gnu.tar.xz.sha256")
        );

        // macOS DMG must NOT be chosen when no GUI tar.xz exists for aarch64-apple-darwin.
        let gui_mac_dmg_only = parse_github_release_json_for_package(
            json,
            "0.5.0",
            "aarch64-apple-darwin",
            UpdatePackage::Gui,
        )
        .expect("parse gui mac dmg-only");
        assert!(gui_mac_dmg_only.asset_name.is_none());
        assert!(gui_mac_dmg_only.sha256_url.is_none());

        // Windows must pick .zip over .msi and match exact package prefix.
        let gui_win = parse_github_release_json_for_package(
            json,
            "0.5.0",
            "x86_64-pc-windows-msvc",
            UpdatePackage::Gui,
        )
        .expect("parse gui windows");
        assert_eq!(
            gui_win.asset_name.as_deref(),
            Some("broomie-gui-x86_64-pc-windows-msvc.zip")
        );
        assert_eq!(
            gui_win.sha256_url.as_deref(),
            Some("https://example.invalid/broomie-gui-x86_64-pc-windows-msvc.zip.sha256")
        );

        let cli_win = parse_github_release_json(json, "0.5.0", "x86_64-pc-windows-msvc")
            .expect("parse cli windows via default helper");
        assert_eq!(
            cli_win.asset_name.as_deref(),
            Some("broomie-cli-x86_64-pc-windows-msvc.zip")
        );
        assert_eq!(
            cli_win.sha256_url.as_deref(),
            Some("https://example.invalid/broomie-cli-x86_64-pc-windows-msvc.zip.sha256")
        );
    }

    #[test]
    fn dual_package_checksum_never_crosses_cli_and_gui_or_bundles() {
        let json = r###"{
            "tag_name": "v0.6.0",
            "html_url": "https://github.com/era-oss/broomie/releases/tag/v0.6.0",
            "assets": [
                {
                    "name": "broomie-cli-x86_64-unknown-linux-gnu.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-cli-x86_64-unknown-linux-gnu.tar.xz"
                },
                {
                    "name": "broomie-gui-x86_64-unknown-linux-gnu.tar.xz.sha256",
                    "browser_download_url": "https://example.invalid/broomie-gui-x86_64-unknown-linux-gnu.tar.xz.sha256"
                },
                {
                    "name": "broomie-gui-v0.6.0-x86_64-unknown-linux-gnu.AppImage.sha256",
                    "browser_download_url": "https://example.invalid/broomie-gui-v0.6.0-x86_64-unknown-linux-gnu.AppImage.sha256"
                }
            ]
        }"###;

        let cli = parse_github_release_json_for_package(
            json,
            "0.5.0",
            "x86_64-unknown-linux-gnu",
            UpdatePackage::Cli,
        )
        .expect("parse cli");
        assert_eq!(
            cli.asset_name.as_deref(),
            Some("broomie-cli-x86_64-unknown-linux-gnu.tar.xz")
        );
        assert!(
            cli.sha256_url.is_none(),
            "CLI must NOT pick GUI or AppImage sha256: {:?}",
            cli.sha256_url
        );
    }

    #[test]
    fn detect_install_packaging_identifies_macos_app_linux_appimage_and_windows_msi() {
        let mac = profile_for(
            OsKind::MacOs {
                version: "15.2".to_string(),
            },
            "aarch64",
        );
        assert_eq!(
            detect_install_packaging_with(
                Path::new("/Applications/Broomie.app/Contents/MacOS/broomie-gui"),
                &mac,
                None
            ),
            InstallPackaging::PackagedBundle
        );
        assert_eq!(
            detect_install_packaging_with(Path::new("/usr/local/bin/broomie-gui"), &mac, None),
            InstallPackaging::StandaloneBinary
        );

        let linux = profile_for(OsKind::Linux(LinuxDistro::Arch), "x86_64");
        assert_eq!(
            detect_install_packaging_with(
                Path::new("/tmp/.mount_Broomie/usr/bin/broomie-gui"),
                &linux,
                Some("/home/user/Applications/Broomie.AppImage")
            ),
            InstallPackaging::PackagedBundle
        );
        assert_eq!(
            detect_install_packaging_with(Path::new("/usr/bin/broomie-gui"), &linux, None),
            InstallPackaging::StandaloneBinary
        );

        let win = profile_for(
            OsKind::Windows {
                build: "26100".to_string(),
            },
            "x86_64",
        );
        assert_eq!(
            detect_install_packaging_with(
                Path::new(r"C:\Program Files\Broomie\broomie-gui.exe"),
                &win,
                None
            ),
            InstallPackaging::PackagedBundle
        );
        assert_eq!(
            detect_install_packaging_with(
                Path::new(r"C:\Users\alice\.cargo\bin\broomie-gui.exe"),
                &win,
                None
            ),
            InstallPackaging::StandaloneBinary
        );
    }

    fn test_paths(root: &Path) -> StandardPaths {
        StandardPaths {
            home: root.to_path_buf(),
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            cache_dir: root.join("cache"),
            state_dir: root.join("state"),
            temp_dir: root.join("tmp"),
            trash_dirs: Vec::new(),
        }
    }

    fn sample_live_result(current: &str, latest: &str, pkg_label: &str) -> UpdateCheckResult {
        UpdateCheckResult {
            current_version: current.to_string(),
            latest_version: latest.to_string(),
            update_available: is_newer_version(current, latest),
            release_url: format!("https://github.com/era-oss/broomie/releases/tag/v{latest}"),
            asset_name: Some(format!(
                "broomie-{pkg_label}-x86_64-unknown-linux-gnu.tar.xz"
            )),
            asset_url: Some(format!(
                "https://example.invalid/broomie-{pkg_label}-v{latest}.tar.xz"
            )),
            sha256_url: Some(format!(
                "https://example.invalid/broomie-{pkg_label}-v{latest}.tar.xz.sha256"
            )),
            notes_excerpt: Some(format!("Release {latest} for {pkg_label}")),
            ..UpdateCheckResult::default()
        }
    }

    #[test]
    fn cancelled_release_check_stops_before_fetch_or_validation() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let profile = profile_for(
            OsKind::MacOs {
                version: "15.2".to_string(),
            },
            "aarch64",
        );
        let cancel = CancellationToken::new();
        cancel.cancel();
        let result = check_github_release_cached_for_channel_cancellable(
            &paths,
            "invalid repo slug",
            "0.1.1",
            &profile,
            UpdatePackage::Gui,
            UpdateChannel::Stable,
            true,
            &cancel,
        );
        assert!(matches!(result, Err(BroomieError::Cancelled)));
        assert!(!update_check_cache_path(&paths).exists());
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn offline_release_check_does_not_replace_cached_release_or_report_no_update() {
        use broomie_platform::http::HttpClientError;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let now = Utc::now();
        let check = |force, fetch: fn() -> Result<UpdateCheckResult, BroomieError>| {
            check_github_release_cached_with(
                &paths,
                DEFAULT_UPDATE_REPO,
                "0.1.1",
                UpdatePackage::Gui,
                force,
                false,
                now,
                fetch,
            )
        };
        // An unavailable check is an error, not a successful up-to-date reply or a cache entry.
        let dns = || {
            Err(map_release_check_http_err(
                HttpClientError::DnsResolutionFailed("offline".into()),
            ))
        };
        assert!(matches!(
            check(false, dns),
            Err(BroomieError::UpdateCheckUnavailable(_))
        ));
        assert!(!update_check_cache_path(&paths).exists());

        let mut known = sample_live_result("0.1.1", "0.2.0", "gui");
        known.checked_at = Some(now);
        save_cached_update_check(&paths, DEFAULT_UPDATE_REPO, UpdatePackage::Gui, &known)
            .expect("seed cache");
        assert!(matches!(
            check(true, dns),
            Err(BroomieError::UpdateCheckUnavailable(_))
        ));
        let cached = check(false, || panic!("fresh cache should avoid the network"))
            .expect("existing cache survives a failed forced check");
        assert!(cached.update_available);
        assert_eq!(cached.latest_version, "0.2.0");
        assert_eq!(cached.checked_at, known.checked_at);
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn only_release_check_connectivity_failures_are_unavailable() {
        use broomie_platform::http::HttpClientError;

        let offline = HttpClientError::Io(std::io::ErrorKind::NetworkUnreachable.into());
        assert!(matches!(
            map_release_check_http_err(offline),
            BroomieError::UpdateCheckUnavailable(_)
        ));
        let tls = HttpClientError::Tls("invalid certificate".into());
        assert!(matches!(
            map_release_check_http_err(tls),
            BroomieError::CommandFailed { .. }
        ));
        let download_dns = HttpClientError::DnsResolutionFailed("offline".into());
        assert!(matches!(
            map_http_err(download_dns),
            BroomieError::CommandFailed { .. }
        ));
    }

    #[test]
    fn update_check_cache_hit_within_12h_skips_network() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let t0 = DateTime::parse_from_rfc3339("2026-12-03T00:00:00Z")
            .expect("t0")
            .with_timezone(&Utc);

        let mut fetch_calls = 0usize;
        let first = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Cli,
            false,
            false,
            t0,
            || {
                fetch_calls += 1;
                Ok(sample_live_result("0.1.1", "0.2.0", "cli"))
            },
        )
        .expect("first check");
        assert_eq!(fetch_calls, 1);
        assert!(!first.from_cache);
        assert_eq!(first.checked_at, Some(t0));
        assert_eq!(
            first.next_check_at,
            Some(t0 + ChronoDuration::seconds(UPDATE_CHECK_INTERVAL_SECS as i64))
        );
        assert!(update_check_cache_path(&paths).exists());

        // 11h 59m later -> still fresh, must NOT call fetch_fn.
        let t_within = t0 + ChronoDuration::hours(11) + ChronoDuration::minutes(59);
        let second = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Cli,
            false,
            false,
            t_within,
            || panic!("network fetch must NOT run on fresh <12h cache hit"),
        )
        .expect("cached check");
        assert!(second.from_cache);
        assert_eq!(second.latest_version, "0.2.0");
        assert!(second.update_available);
        assert_eq!(second.checked_at, Some(t0));
        assert_eq!(
            second.next_check_at,
            Some(t0 + ChronoDuration::seconds(UPDATE_CHECK_INTERVAL_SECS as i64))
        );
    }

    #[test]
    fn update_check_cache_miss_after_12h_refreshes_cache() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let t0 = DateTime::parse_from_rfc3339("2026-12-03T00:00:00Z")
            .expect("t0")
            .with_timezone(&Utc);

        let first = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            false,
            false,
            t0,
            || Ok(sample_live_result("0.1.1", "0.2.0", "gui")),
        )
        .expect("first check");
        assert!(!first.from_cache);

        // Exactly 12h + 1s later -> expired!
        let t_expired = t0 + ChronoDuration::seconds(UPDATE_CHECK_INTERVAL_SECS as i64 + 1);
        assert!(
            load_cached_update_check(
                &paths,
                DEFAULT_UPDATE_REPO,
                "0.1.1",
                UpdatePackage::Gui,
                t_expired
            )
            .is_none()
        );

        let mut fetch_calls = 0usize;
        let refreshed = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            false,
            false,
            t_expired,
            || {
                fetch_calls += 1;
                Ok(sample_live_result("0.1.1", "0.3.0", "gui"))
            },
        )
        .expect("refreshed check");
        assert_eq!(fetch_calls, 1);
        assert!(!refreshed.from_cache);
        assert_eq!(refreshed.latest_version, "0.3.0");
        assert_eq!(refreshed.checked_at, Some(t_expired));
    }

    #[test]
    fn update_check_cache_invalidated_on_version_change() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let t0 = DateTime::parse_from_rfc3339("2026-12-03T00:00:00Z")
            .expect("t0")
            .with_timezone(&Utc);

        let _ = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Cli,
            false,
            false,
            t0,
            || Ok(sample_live_result("0.1.1", "0.2.0", "cli")),
        )
        .expect("initial check");

        // Running binary upgraded to 0.2.0 5 minutes later -> stale 0.1.1 cache must miss!
        let t1 = t0 + ChronoDuration::minutes(5);
        assert!(
            load_cached_update_check(&paths, DEFAULT_UPDATE_REPO, "0.2.0", UpdatePackage::Cli, t1)
                .is_none()
        );

        let mut fetch_calls = 0usize;
        let after_upgrade = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.2.0",
            UpdatePackage::Cli,
            false,
            false,
            t1,
            || {
                fetch_calls += 1;
                Ok(sample_live_result("0.2.0", "0.2.0", "cli"))
            },
        )
        .expect("post-upgrade check");
        assert_eq!(fetch_calls, 1);
        assert!(!after_upgrade.from_cache);
        assert!(!after_upgrade.update_available);
        assert_eq!(after_upgrade.current_version, "0.2.0");
    }

    #[test]
    fn update_check_cache_separates_cli_and_gui_entries() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let t0 = DateTime::parse_from_rfc3339("2026-12-03T00:00:00Z")
            .expect("t0")
            .with_timezone(&Utc);

        let _ = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Cli,
            false,
            false,
            t0,
            || Ok(sample_live_result("0.1.1", "0.2.0", "cli")),
        )
        .expect("cli check");

        let t1 = t0 + ChronoDuration::minutes(1);
        // Gui entry is still absent -> must not return Cli entry!
        assert!(
            load_cached_update_check(&paths, DEFAULT_UPDATE_REPO, "0.1.1", UpdatePackage::Gui, t1)
                .is_none()
        );

        let gui = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            false,
            false,
            t1,
            || Ok(sample_live_result("0.1.1", "0.2.1", "gui")),
        )
        .expect("gui check");
        assert_eq!(gui.latest_version, "0.2.1");
        assert_eq!(
            gui.asset_name.as_deref(),
            Some("broomie-gui-x86_64-unknown-linux-gnu.tar.xz")
        );

        // Both Cli and Gui cached entries coexist cleanly on disk.
        let t2 = t0 + ChronoDuration::minutes(2);
        let cli_cached =
            load_cached_update_check(&paths, DEFAULT_UPDATE_REPO, "0.1.1", UpdatePackage::Cli, t2)
                .expect("cli cached");
        let gui_cached =
            load_cached_update_check(&paths, DEFAULT_UPDATE_REPO, "0.1.1", UpdatePackage::Gui, t2)
                .expect("gui cached");
        assert_eq!(cli_cached.latest_version, "0.2.0");
        assert_eq!(gui_cached.latest_version, "0.2.1");
        assert!(cli_cached.from_cache);
        assert!(gui_cached.from_cache);
    }

    #[test]
    fn update_check_force_true_bypasses_fresh_cache_and_no_update_env() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let t0 = DateTime::parse_from_rfc3339("2026-12-03T00:00:00Z")
            .expect("t0")
            .with_timezone(&Utc);

        let _ = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            false,
            false,
            t0,
            || Ok(sample_live_result("0.1.1", "0.2.0", "gui")),
        )
        .expect("seed cache");

        // When not forced and no_update_check=true, fresh cache still hits; without cache, skipped cleanly.
        let t1 = t0 + ChronoDuration::minutes(10);
        let mut fetch_calls = 0usize;
        let forced = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            true,
            true,
            t1,
            || {
                fetch_calls += 1;
                Ok(sample_live_result("0.1.1", "0.2.5", "gui"))
            },
        )
        .expect("forced check");
        assert_eq!(fetch_calls, 1);
        assert!(!forced.from_cache);
        assert_eq!(forced.latest_version, "0.2.5");
        assert_eq!(forced.checked_at, Some(t1));

        // Subsequent non-forced check sees the newly forced value from cache.
        let cached_after = load_cached_update_check(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            t1 + ChronoDuration::minutes(1),
        )
        .expect("cached after force");
        assert_eq!(cached_after.latest_version, "0.2.5");
        assert!(cached_after.from_cache);

        // Non-forced with no_update_check=true and empty cache skips network cleanly.
        let skipped = check_github_release_cached_with(
            &paths,
            "other-org/other-repo",
            "0.1.1",
            UpdatePackage::Cli,
            false,
            true,
            t1,
            || panic!("must not hit network when BROOMIE_NO_UPDATE_CHECK is active"),
        )
        .expect("skipped check");
        assert!(!skipped.update_available);
        assert!(!skipped.from_cache);
        assert!(skipped.checked_at.is_none());
    }

    #[test]
    fn update_check_result_deserializes_legacy_json_and_handles_corrupt_cache() {
        let legacy_json = r#"{
            "current_version": "0.1.1",
            "latest_version": "0.2.0",
            "update_available": true,
            "release_url": "https://github.com/era-oss/broomie/releases/tag/v0.2.0",
            "asset_name": null,
            "asset_url": null,
            "sha256_url": null,
            "notes_excerpt": null
        }"#;
        let parsed: UpdateCheckResult =
            serde_json::from_str(legacy_json).expect("legacy UpdateCheckResult JSON must parse");
        assert_eq!(parsed.checked_at, None);
        assert!(!parsed.from_cache);
        assert_eq!(parsed.next_check_at, None);

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        std::fs::create_dir_all(&paths.state_dir).expect("mkdir state");
        std::fs::write(update_check_cache_path(&paths), "{not valid json").expect("write corrupt");

        let t0 = Utc::now();
        assert!(
            load_cached_update_check(&paths, DEFAULT_UPDATE_REPO, "0.1.1", UpdatePackage::Cli, t0)
                .is_none()
        );
        let recovered = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Cli,
            false,
            false,
            t0,
            || Ok(sample_live_result("0.1.1", "0.2.0", "cli")),
        )
        .expect("recovers from corrupt cache");
        assert_eq!(recovered.latest_version, "0.2.0");
        assert!(
            load_cached_update_check(
                &paths,
                DEFAULT_UPDATE_REPO,
                "0.1.1",
                UpdatePackage::Cli,
                t0 + ChronoDuration::seconds(10)
            )
            .is_some()
        );
    }

    #[test]
    fn parse_github_release_json_matches_cargo_dist_sha256_sum_manifest() {
        let json = r###"{
            "tag_name": "v0.7.0",
            "html_url": "https://github.com/era-oss/broomie/releases/tag/v0.7.0",
            "assets": [
                {
                    "name": "broomie-cli-x86_64-unknown-linux-gnu.tar.xz",
                    "browser_download_url": "https://example.invalid/broomie-cli-x86_64-unknown-linux-gnu.tar.xz"
                },
                {
                    "name": "sha256.sum",
                    "browser_download_url": "https://example.invalid/sha256.sum"
                }
            ]
        }"###;

        let res = parse_github_release_json(json, "0.6.0", "x86_64-unknown-linux-gnu")
            .expect("should parse release json");
        assert!(is_manifest_checksum_name("sha256.sum"));
        assert_eq!(
            res.sha256_url.as_deref(),
            Some("https://example.invalid/sha256.sum")
        );
    }

    #[test]
    fn forced_recheck_bypasses_stale_up_to_date_cache_after_new_release() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let t0 = Utc::now();

        // Simulate startup auto-check on v0.3.2 before v0.4.0 is published -> cached "up to date".
        let initial = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.3.2",
            UpdatePackage::Gui,
            false,
            false,
            t0,
            || Ok(sample_live_result("0.3.2", "0.3.2", "gui")),
        )
        .expect("initial check");
        assert!(!initial.update_available);
        assert!(!initial.from_cache);

        // 3 hours later v0.4.0 is released on GitHub:
        // - Non-forced background check still uses 12h cache
        let t1 = t0 + ChronoDuration::hours(3);
        let cached = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.3.2",
            UpdatePackage::Gui,
            false,
            false,
            t1,
            || panic!("background check must stay cached within 12h"),
        )
        .expect("cached check");
        assert!(cached.from_cache);
        assert!(!cached.update_available);

        // - Manual Check for Updates (`force: true`) hits GitHub live and detects v0.4.0 immediately,
        //   updating disk cache so subsequent views also see v0.4.0.
        let forced = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.3.2",
            UpdatePackage::Gui,
            true,
            false,
            t1,
            || Ok(sample_live_result("0.3.2", "0.4.0", "gui")),
        )
        .expect("forced live recheck");
        assert!(!forced.from_cache);
        assert!(forced.update_available);
        assert_eq!(forced.latest_version, "0.4.0");

        let after_force = check_github_release_cached_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.3.2",
            UpdatePackage::Gui,
            false,
            false,
            t1 + ChronoDuration::seconds(30),
            || panic!("post-force cache must now hold v0.4.0"),
        )
        .expect("post-force cached");
        assert!(after_force.from_cache);
        assert!(after_force.update_available);
        assert_eq!(after_force.latest_version, "0.4.0");
    }

    #[test]
    fn release_notes_excerpt_preserves_markdown_changelog_and_truncates_on_line_boundary() {
        let md = "## What's Changed\n\n- **feat**: Auto-update ([#123](https://github.com/era-oss/broomie/pull/123))\n- *fix*: Rollback\n";
        let kept = excerpt_release_notes(Some(md)).expect("non-empty");
        assert_eq!(kept, md.trim());

        let long_line = "- **feat**: Item with `[link](https://example.test)` and `code`";
        let mut long_md = String::from("## Changelog\n");
        for _ in 0..120 {
            long_md.push_str(long_line);
            long_md.push('\n');
        }
        let truncated = excerpt_release_notes(Some(&long_md)).expect("truncated");
        assert!(truncated.ends_with("\n\n..."));
        assert!(truncated.chars().count() <= MAX_NOTES_EXCERPT_CHARS + 5);
        // Must not chop mid-line inside `[link](...)`.
        let before_dots = truncated.trim_end_matches("\n\n...");
        let last_line = before_dots.lines().last().unwrap_or("");
        assert_eq!(last_line, long_line);
    }

    #[test]
    fn release_notes_excerpt_strips_desktop_gui_install_boilerplate() {
        let with_boilerplate = "\
## What's Changed

- **feat**: Conditional ETag caching
- **fix**: macOS TCC signing continuity

---

## Desktop GUI Installation & Verification Notes

This release provides separate packages for the **CLI/TUI (`broomie-cli`)**...
```sh
xattr -dr com.apple.quarantine /Applications/Broomie.app
```";
        let cleaned = excerpt_release_notes(Some(with_boilerplate)).expect("cleaned");
        assert!(cleaned.contains("Conditional ETag caching"));
        assert!(!cleaned.contains("Desktop GUI Installation"));
        assert!(!cleaned.contains("xattr -dr"));
        assert!(!cleaned.ends_with("---"));

        let only_boilerplate = "## Desktop GUI Installation & Verification Notes\nSome docs";
        assert_eq!(excerpt_release_notes(Some(only_boilerplate)), None);
    }

    #[test]
    fn conditional_etag_304_refreshes_cache_and_403_rate_limit_preserves_cache() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = test_paths(tmp.path());
        let t0 = Utc::now();

        let mut initial_live = sample_live_result("0.1.1", "0.2.0", "gui");
        initial_live.etag = Some("W/\"etag-v020\"".to_string());

        let first = check_github_release_cached_conditional_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            false,
            false,
            t0,
            |etag| {
                assert_eq!(etag, None);
                Ok(ConditionalReleaseFetch::Fresh {
                    result: Box::new(initial_live.clone()),
                })
            },
        )
        .expect("seed cache with etag");
        assert_eq!(first.etag.as_deref(), Some("W/\"etag-v020\""));
        assert!(first.update_available);

        // After 13 hours (TTL expired), GitHub returns 304 Not Modified -> TTL refreshed with 0 API quota burn!
        let t1 = t0 + ChronoDuration::hours(13);
        let refreshed = check_github_release_cached_conditional_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            false,
            false,
            t1,
            |etag| {
                assert_eq!(etag, Some("W/\"etag-v020\""));
                Ok(ConditionalReleaseFetch::NotModified {
                    etag: Some("\"etag-v020-new\"".to_string()),
                })
            },
        )
        .expect("304 Not Modified refreshes cache");
        assert!(!refreshed.from_cache);
        assert_eq!(refreshed.latest_version, "0.2.0");
        assert!(refreshed.update_available);
        assert_eq!(refreshed.checked_at, Some(t1));
        assert_eq!(refreshed.etag.as_deref(), Some("\"etag-v020-new\""));

        // Cached entry is now fresh again at t1 + 5 minutes.
        let hit = load_cached_update_check(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            t1 + ChronoDuration::minutes(5),
        )
        .expect("304 refreshed cache TTL");
        assert!(hit.from_cache);
        assert_eq!(hit.etag.as_deref(), Some("\"etag-v020-new\""));

        // When rate limited (403 with x-ratelimit-remaining: 0), returns friendly wait message AND preserves prior cache!
        let reset_ts = (t1 + ChronoDuration::minutes(12)).timestamp();
        let headers = format!(
            "HTTP/2 403\r\nx-ratelimit-remaining: 0\r\nx-ratelimit-reset: {reset_ts}\r\n\r\n"
        );
        let rl_err = check_github_release_cached_conditional_with(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            true,
            false,
            t1,
            |_etag| {
                interpret_github_http_response(
                    403,
                    &headers,
                    "API rate limit exceeded",
                    "0.1.1",
                    "aarch64-apple-darwin",
                    UpdatePackage::Gui,
                    None,
                    t1,
                )
            },
        )
        .expect_err("rate limit returns friendly error");
        let rl_msg = rl_err.to_string();
        assert!(rl_msg.contains("rate-limited"), "{rl_msg}");
        assert!(rl_msg.contains("12 min"), "{rl_msg}");

        // Prior cache entry must still be intact after rate-limit failure.
        let still_cached = load_cached_update_check(
            &paths,
            DEFAULT_UPDATE_REPO,
            "0.1.1",
            UpdatePackage::Gui,
            t1 + ChronoDuration::minutes(6),
        )
        .expect("cache preserved on rate limit");
        assert_eq!(still_cached.latest_version, "0.2.0");

        // HTTP 429 with retry-after formats seconds wait cleanly.
        let err_429 = interpret_github_http_response(
            429,
            "HTTP/2 429\r\nretry-after: 45\r\n",
            "",
            "0.1.1",
            "aarch64-apple-darwin",
            UpdatePackage::Gui,
            None,
            t1,
        )
        .expect_err("429 error");
        assert!(err_429.to_string().contains("45 sec"));
    }

    #[test]
    fn parse_github_release_prefers_minisigned_sha256_sum_over_unsigned_per_asset_sha256() {
        let json = r###"{
            "tag_name": "v1.2.3",
            "html_url": "https://github.com/era-oss/broomie/releases/tag/v1.2.3",
            "assets": [
                {
                    "name": "broomie-cli-aarch64-apple-darwin.tar.xz",
                    "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.2.3/broomie-cli-aarch64-apple-darwin.tar.xz"
                },
                {
                    "name": "broomie-cli-aarch64-apple-darwin.tar.xz.sha256",
                    "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.2.3/broomie-cli-aarch64-apple-darwin.tar.xz.sha256"
                },
                {
                    "name": "broomie-gui-aarch64-apple-darwin.tar.xz",
                    "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.2.3/broomie-gui-aarch64-apple-darwin.tar.xz"
                },
                {
                    "name": "broomie-gui-aarch64-apple-darwin.tar.xz.sha256",
                    "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.2.3/broomie-gui-aarch64-apple-darwin.tar.xz.sha256"
                },
                {
                    "name": "sha256.sum",
                    "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.2.3/sha256.sum"
                },
                {
                    "name": "sha256.sum.minisig",
                    "browser_download_url": "https://github.com/era-oss/broomie/releases/download/v1.2.3/sha256.sum.minisig"
                }
            ]
        }"###;

        for pkg in [UpdatePackage::Cli, UpdatePackage::Gui] {
            let res =
                parse_github_release_json_for_package(json, "1.2.1", "aarch64-apple-darwin", pkg)
                    .expect("parse signed release");
            assert_eq!(
                res.sha256_url.as_deref(),
                Some("https://github.com/era-oss/broomie/releases/download/v1.2.3/sha256.sum"),
                "must prefer signed sha256.sum over unsigned per-asset .sha256 for {pkg:?}"
            );
        }
    }

    #[test]
    fn update_apply_result_deserializes_legacy_json_without_signing_fields() {
        let legacy_json = r#"{
            "previous_version": "0.9.0",
            "new_version": "1.0.0",
            "binary_path": "/Applications/Broomie.app/Contents/MacOS/broomie-gui",
            "sha256_verified": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "backup_path": null
        }"#;
        let parsed: UpdateApplyResult =
            serde_json::from_str(legacy_json).expect("legacy UpdateApplyResult must deserialize");
        assert_eq!(parsed.macos_signing_outcome, None);
        assert_eq!(parsed.tcc_regrant_hint, None);
    }
}
