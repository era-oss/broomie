use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

use broomie_platform::{OsKind, StandardPaths, is_cloud_placeholder_metadata, is_real_home_dir};
use serde::{Deserialize, Serialize};

use crate::error::AnalyzerError;

use super::{
    AppRemnant, AppSource, InstalledApp, RemnantKind, entry_size_bytes, extract_app_tokens,
    is_system_or_self_entry, is_system_scoped_path, matches_bundle_id_dot_boundary,
    normalize_token,
};

const EMBEDDED_APP_BLUEPRINTS_TOML: &str =
    include_str!("../../../../rules/data/app_blueprints.toml");
/// File name of the opt-in Homebrew Cask `zap` blueprint pack under `<data_dir>/data/`.
pub const HOMEBREW_CASK_ZAP_PACK_FILENAME: &str = "homebrew_cask_zap_blueprints.toml";
const MAX_BLUEPRINT_OVERRIDE_BYTES: u64 = 4 * 1024 * 1024;

/// Curated application blueprint describing known bundle IDs, package names, and per-OS
/// configuration/cache/data locations for Uninstaller 2.0 leftover discovery and scoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppBlueprintEntry {
    /// Deterministic unique slug identifier (e.g. `"vscode"`, `"firefox"`).
    pub id: String,
    /// Human-readable application display name.
    pub name: String,
    /// Known macOS/Flatpak bundle identifiers or Windows product GUIDs/package family names.
    #[serde(default)]
    pub bundle_ids: Vec<String>,
    /// Known OS package manager names (`brew`, `apt`, `pacman`, `dnf`, `winget`, `choco`, `scoop`).
    #[serde(default)]
    pub package_names: Vec<String>,
    /// Template paths on Linux (supporting `~/...` and trailing-segment `*` wildcards).
    #[serde(default)]
    pub paths_linux: Vec<String>,
    /// Template paths on macOS (supporting `~/...` and `/Library/...` for real home).
    #[serde(default)]
    pub paths_macos: Vec<String>,
    /// Template paths on Windows (supporting `%APPDATA%`, `%LOCALAPPDATA%`, `%USERPROFILE%`, etc.).
    #[serde(default)]
    pub paths_windows: Vec<String>,
    /// Optional operator note.
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct BlueprintFileDoc {
    #[serde(default, rename = "app")]
    apps: Vec<AppBlueprintEntry>,
}

/// Catalog of curated application blueprints loaded from embedded `rules/data/app_blueprints.toml`
/// plus optional user overrides under `paths.config_dir.join("data/app_blueprints.toml")`.
#[derive(Debug, Clone, Default)]
pub struct AppBlueprintCatalog {
    entries: Vec<AppBlueprintEntry>,
}

impl AppBlueprintCatalog {
    /// Parses the embedded curated blueprint catalog.
    pub fn embedded() -> Result<Self, AnalyzerError> {
        Self::embedded_plus_override(None)
    }

    /// Loads the embedded curated blueprint catalog and merges an optional user override TOML file.
    ///
    /// Override entries with matching `id` replace the embedded entry; new `id`s are appended.
    pub fn embedded_plus_override(override_path: Option<&Path>) -> Result<Self, AnalyzerError> {
        Self::embedded_plus_layers(None, override_path)
    }

    /// Loads embedded blueprints, then an optional opt-in pack (e.g. Homebrew Cask `zap`
    /// blueprints), then an optional user override TOML file (highest precedence).
    pub fn embedded_plus_layers(
        pack_path: Option<&Path>,
        override_path: Option<&Path>,
    ) -> Result<Self, AnalyzerError> {
        let embedded: BlueprintFileDoc = toml::from_str(EMBEDDED_APP_BLUEPRINTS_TOML)
            .map_err(|e| AnalyzerError::ParseError(format!("embedded app_blueprints.toml: {e}")))?;

        let mut by_id: BTreeMap<String, AppBlueprintEntry> = BTreeMap::new();
        for entry in embedded.apps {
            if !entry.id.trim().is_empty() {
                by_id.insert(entry.id.clone(), entry);
            }
        }

        let merge_layer = |by_id: &mut BTreeMap<String, AppBlueprintEntry>,
                           path: &Path,
                           label: &str,
                           strict: bool|
         -> Result<(), AnalyzerError> {
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return Ok(());
            };
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || is_cloud_placeholder_metadata(&meta)
                || meta.len() > MAX_BLUEPRINT_OVERRIDE_BYTES
            {
                return Ok(());
            }
            let content = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(e) if strict => return Err(e.into()),
                Err(_) => return Ok(()),
            };
            let doc: BlueprintFileDoc = match toml::from_str(&content) {
                Ok(d) => d,
                Err(e) if strict => {
                    return Err(AnalyzerError::ParseError(format!(
                        "{label} ({}): {e}",
                        path.display()
                    )));
                }
                Err(_) => return Ok(()),
            };
            for entry in doc.apps {
                if !entry.id.trim().is_empty() {
                    by_id.insert(entry.id.clone(), entry);
                }
            }
            Ok(())
        };

        if let Some(path) = pack_path {
            merge_layer(&mut by_id, path, "homebrew_cask_zap_blueprints.toml", false)?;
        }
        if let Some(path) = override_path {
            merge_layer(&mut by_id, path, "override app_blueprints.toml", true)?;
        }

        Ok(Self {
            entries: by_id.into_values().collect(),
        })
    }

    /// Loads the embedded catalog merged with the opt-in Homebrew Cask `zap` blueprint pack
    /// (`<data_dir>/data/homebrew_cask_zap_blueprints.toml`) and
    /// `<config_dir>/data/app_blueprints.toml`.
    pub fn for_paths(paths: &StandardPaths) -> Result<Self, AnalyzerError> {
        let pack_path = paths
            .data_dir
            .join("data")
            .join(HOMEBREW_CASK_ZAP_PACK_FILENAME);
        let override_path = paths.config_dir.join("data").join("app_blueprints.toml");
        Self::embedded_plus_layers(Some(&pack_path), Some(&override_path))
    }

    /// Total number of blueprint entries in the catalog.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the catalog has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns all blueprint entries sorted by `id`.
    #[must_use]
    pub fn entries(&self) -> &[AppBlueprintEntry] {
        &self.entries
    }

    /// Finds blueprint entries matching `query` by ID, display name, bundle ID, or package name.
    #[must_use]
    pub fn find_matches(&self, query: &str) -> Vec<&AppBlueprintEntry> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let q_lower = trimmed.to_ascii_lowercase();
        let q_norm = normalize_token(trimmed);

        self.entries
            .iter()
            .filter(|entry| entry_matches_query(entry, trimmed, &q_lower, &q_norm))
            .collect()
    }

    /// Finds blueprint entries corresponding to an [`InstalledApp`].
    #[must_use]
    pub fn find_for_app(&self, app: &InstalledApp) -> Vec<&AppBlueprintEntry> {
        let id_trimmed = app.identifier.trim();
        let id_lower = id_trimmed.to_ascii_lowercase();
        let id_norm = normalize_token(id_trimmed);

        let name_trimmed = app.name.trim();
        let name_lower = name_trimmed.to_ascii_lowercase();
        let name_norm = normalize_token(name_trimmed);

        self.entries
            .iter()
            .filter(|entry| {
                (!id_trimmed.is_empty()
                    && entry_matches_query(entry, id_trimmed, &id_lower, &id_norm))
                    || (!name_trimmed.is_empty()
                        && entry_matches_query(entry, name_trimmed, &name_lower, &name_norm))
            })
            .collect()
    }

    /// Returns the matching blueprint if `identifier` is an exact case-insensitive match for
    /// one of the blueprint's qualified dotted `bundle_ids` or Windows MSI `{GUID}`s.
    #[must_use]
    pub fn match_exact_bundle_id_or_guid(&self, identifier: &str) -> Option<&AppBlueprintEntry> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        let guid = super::windows::extract_msi_guid(trimmed).map(|g| g.to_ascii_lowercase());

        self.entries.iter().find(|entry| {
            entry.bundle_ids.iter().any(|bid| {
                let bid_trimmed = bid.trim();
                if !is_qualified_bundle_id_or_guid(bid_trimmed) {
                    return false;
                }
                let bid_lower = bid_trimmed.to_ascii_lowercase();
                bid_lower == lower
                    || guid.as_deref() == Some(bid_lower.as_str())
                    || matches_bundle_id_dot_boundary(trimmed, bid_trimmed)
            })
        })
    }

    /// Resolves on-disk blueprint template paths for `entry` under `paths` and optional `os`.
    #[must_use]
    pub fn resolve_existing_paths(
        &self,
        entry: &AppBlueprintEntry,
        paths: &StandardPaths,
        os: Option<&OsKind>,
    ) -> Vec<(PathBuf, RemnantKind)> {
        let templates = templates_for_os_or_host(entry, os);
        resolve_templates_on_disk(&templates, paths)
    }
}

fn is_qualified_bundle_id_or_guid(bid: &str) -> bool {
    let trimmed = bid.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return super::windows::extract_msi_guid(trimmed).is_some();
    }
    let mut segs = trimmed.split('.').filter(|s| !s.is_empty());
    segs.next().is_some() && segs.next().is_some()
}

fn entry_matches_query(
    entry: &AppBlueprintEntry,
    query_raw: &str,
    query_lower: &str,
    query_norm: &str,
) -> bool {
    if entry.id.eq_ignore_ascii_case(query_raw) || entry.name.eq_ignore_ascii_case(query_raw) {
        return true;
    }
    if !query_norm.is_empty()
        && query_norm.len() >= 3
        && (normalize_token(&entry.name) == query_norm || normalize_token(&entry.id) == query_norm)
    {
        return true;
    }
    if entry.bundle_ids.iter().any(|bid| {
        let bid_trimmed = bid.trim();
        !bid_trimmed.is_empty()
            && (bid_trimmed.eq_ignore_ascii_case(query_raw)
                || (is_qualified_bundle_id_or_guid(bid_trimmed)
                    && query_raw.contains('.')
                    && matches_bundle_id_dot_boundary(query_raw, bid_trimmed)))
    }) {
        return true;
    }
    if entry
        .package_names
        .iter()
        .any(|pkg| pkg.to_ascii_lowercase() == query_lower)
    {
        return true;
    }
    false
}

fn templates_for_os_or_host<'a>(entry: &'a AppBlueprintEntry, os: Option<&OsKind>) -> Vec<&'a str> {
    match os {
        Some(OsKind::Linux(_)) => entry.paths_linux.iter().map(String::as_str).collect(),
        Some(OsKind::MacOs { .. }) => entry.paths_macos.iter().map(String::as_str).collect(),
        Some(OsKind::Windows { .. }) => entry.paths_windows.iter().map(String::as_str).collect(),
        None => {
            // Merge host OS templates; also include macOS/Windows templates if home has those roots
            // (handled safely because non-existent paths are filtered out and home-isolated).
            let mut out = Vec::new();
            out.extend(entry.paths_linux.iter().map(String::as_str));
            out.extend(entry.paths_macos.iter().map(String::as_str));
            out.extend(entry.paths_windows.iter().map(String::as_str));
            out
        }
    }
}

fn templates_for_app<'a>(entry: &'a AppBlueprintEntry, app: &InstalledApp) -> Vec<&'a str> {
    match app.source {
        AppSource::MacAppBundle | AppSource::Brew => {
            let mut out: Vec<&str> = entry.paths_macos.iter().map(String::as_str).collect();
            if app.source == AppSource::Brew {
                out.extend(entry.paths_linux.iter().map(String::as_str));
            }
            out
        }
        AppSource::WindowsUninstall => entry.paths_windows.iter().map(String::as_str).collect(),
        AppSource::Pacman | AppSource::Apt | AppSource::Dnf | AppSource::Flatpak => {
            entry.paths_linux.iter().map(String::as_str).collect()
        }
        AppSource::Other => templates_for_os_or_host(entry, None),
    }
}

fn has_parent_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

/// Expands a blueprint path template relative to `paths` without leaking host system roots
/// when operating on a synthetic/isolated `StandardPaths::for_home(...)`.
#[must_use]
pub fn expand_blueprint_template(template: &str, paths: &StandardPaths) -> Option<PathBuf> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return None;
    }
    let real_home = is_real_home_dir(&paths.home);
    let normalized = trimmed.replace('\\', "/");

    let resolved = if let Some(rel) = normalized.strip_prefix("~/") {
        // Respect custom XDG config/cache/data roots when running on synthetic StandardPaths
        if let Some(sub) = rel.strip_prefix(".config/") {
            let cfg_root = super::parent_or_self_for_app_root(&paths.config_dir);
            let candidate = cfg_root.join(sub);
            if candidate.exists() || !paths.home.join(".config").exists() {
                candidate
            } else {
                paths.home.join(rel)
            }
        } else if let Some(sub) = rel.strip_prefix(".cache/") {
            let cache_root = super::parent_or_self_for_app_root(&paths.cache_dir);
            let candidate = cache_root.join(sub);
            if candidate.exists() || !paths.home.join(".cache").exists() {
                candidate
            } else {
                paths.home.join(rel)
            }
        } else if let Some(sub) = rel.strip_prefix(".local/share/") {
            let data_root = super::parent_or_self_for_app_root(&paths.data_dir);
            let candidate = data_root.join(sub);
            if candidate.exists() || !paths.home.join(".local/share").exists() {
                candidate
            } else {
                paths.home.join(rel)
            }
        } else {
            paths.home.join(rel)
        }
    } else if let Some((var_name, rel)) = normalized
        .strip_prefix('%')
        .and_then(|rest| rest.split_once("%/"))
    {
        if rel.is_empty() {
            return None;
        }
        let non_empty_env = |key: &str| {
            std::env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        match var_name.to_ascii_lowercase().as_str() {
            "appdata" => {
                let base = if real_home {
                    non_empty_env("APPDATA").unwrap_or_else(|| paths.home.join("AppData/Roaming"))
                } else {
                    paths.home.join("AppData/Roaming")
                };
                base.join(rel)
            }
            "localappdata" => {
                let base = if real_home {
                    non_empty_env("LOCALAPPDATA")
                        .unwrap_or_else(|| paths.home.join("AppData/Local"))
                } else {
                    paths.home.join("AppData/Local")
                };
                base.join(rel)
            }
            "userprofile" => {
                let base = if real_home {
                    non_empty_env("USERPROFILE").unwrap_or_else(|| paths.home.clone())
                } else {
                    paths.home.clone()
                };
                base.join(rel)
            }
            "programdata" => {
                if !real_home {
                    return None;
                }
                non_empty_env("ProgramData")
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
                    .join(rel)
            }
            "programfiles" => {
                if !real_home {
                    return None;
                }
                non_empty_env("ProgramFiles")
                    .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
                    .join(rel)
            }
            "programfiles(x86)" => {
                if !real_home {
                    return None;
                }
                non_empty_env("ProgramFiles(x86)")
                    .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"))
                    .join(rel)
            }
            "systemdrive" => {
                if !real_home {
                    return None;
                }
                let raw = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
                let trimmed = raw.trim().trim_end_matches(['\\', '/']);
                if trimmed.is_empty() {
                    return None;
                }
                PathBuf::from(format!("{trimmed}/")).join(rel)
            }
            _ => return None,
        }
    } else if normalized.starts_with('/') {
        if !real_home {
            return None;
        }
        PathBuf::from(&normalized)
    } else {
        return None;
    };

    if has_parent_traversal(&resolved) {
        return None;
    }
    Some(resolved)
}

fn match_simple_wildcard(pattern: &str, candidate: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let c = candidate.to_ascii_lowercase();
    if let Some((prefix, suffix)) = p.split_once('*') {
        if suffix.contains('*') {
            return false;
        }
        c.len() >= prefix.len() + suffix.len() && c.starts_with(prefix) && c.ends_with(suffix)
    } else {
        p == c
    }
}

fn resolve_templates_on_disk(
    templates: &[&str],
    paths: &StandardPaths,
) -> Vec<(PathBuf, RemnantKind)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for &tpl in templates {
        let Some(expanded) = expand_blueprint_template(tpl, paths) else {
            continue;
        };
        let raw_str = expanded.to_string_lossy();
        if raw_str.contains('*') {
            let Some(file_pat) = expanded.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(parent) = expanded.parent() else {
                continue;
            };
            // Only expand a wildcard in the final path component.
            if parent.to_string_lossy().contains('*') || !parent.is_dir() {
                continue;
            }
            if let Ok(rd) = std::fs::read_dir(parent) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if let Some(name) = p.file_name().and_then(|n| n.to_str())
                        && match_simple_wildcard(file_pat, name)
                        && std::fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink())
                        && seen.insert(p.clone())
                    {
                        let kind = classify_remnant_kind(&p);
                        out.push((p, kind));
                    }
                }
            }
        } else if std::fs::symlink_metadata(&expanded).is_ok_and(|m| !m.file_type().is_symlink())
            && seen.insert(expanded.clone())
        {
            let kind = classify_remnant_kind(&expanded);
            out.push((expanded, kind));
        }
    }

    out
}

/// Classifies the [`RemnantKind`] of a resolved blueprint path.
#[must_use]
pub fn classify_remnant_kind(path: &Path) -> RemnantKind {
    let lower = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if lower.contains("/launchagents/")
        || lower.contains("/launchdaemons/")
        || lower.contains("/autostart/")
        || lower.contains("/systemd/user/")
    {
        return RemnantKind::LaunchAgent;
    }
    if lower.contains("/caches/")
        || lower.contains("/.cache/")
        || lower.contains("/cache/")
        || lower.contains("/webkit/")
        || lower.contains("/httpstorages/")
    {
        return RemnantKind::Cache;
    }
    if lower.contains("/logs/")
        || lower.contains("/saved application state/")
        || lower.contains("/.local/state/")
        || lower.ends_with(".log")
    {
        return RemnantKind::Log;
    }
    if lower.contains("/preferences/")
        || lower.contains("/.config/")
        || lower.contains("/appdata/roaming/")
        || lower.ends_with(".plist")
    {
        return RemnantKind::Config;
    }
    RemnantKind::Data
}

fn is_protected_blueprint_path(path: &Path, paths: &StandardPaths) -> bool {
    if super::remnants::is_protected_parent_or_personal_dir(path, paths) {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && (is_system_or_self_entry(name) || super::orphans::is_orphaned_data_allowlisted(name))
    {
        return true;
    }

    let home_norm = paths
        .home
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let path_norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if path_norm.is_empty()
        || path_norm == "/"
        || (path_norm.len() == 2 && path_norm.ends_with(':'))
    {
        return true;
    }

    if let Some(rel) = path_norm
        .strip_prefix(&home_norm)
        .and_then(|s| s.strip_prefix('/'))
    {
        const CREDENTIAL_AND_TOOLCHAIN_REL_DENYLIST: &[&str] = &[
            ".aws",
            ".kube",
            ".docker",
            ".ssh",
            ".gnupg",
            ".azure",
            ".pyenv",
            ".nvm",
            ".conda",
            ".continuum",
            ".vim",
            ".viminfo",
            "vimfiles",
            ".config/gcloud",
            ".config/gh",
            ".config/nvim",
            "appdata/roaming/gcloud",
            "appdata/roaming/github cli",
            "appdata/roaming/nvm",
            "appdata/local/nvim",
            "appdata/local/nvim-data",
        ];
        if CREDENTIAL_AND_TOOLCHAIN_REL_DENYLIST
            .iter()
            .any(|deny| rel == *deny || rel.starts_with(&format!("{deny}/")))
        {
            return true;
        }
    }

    false
}

fn normalize_path_key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn cli_binary_candidates(entry: &AppBlueprintEntry) -> Vec<&str> {
    let mut bins: Vec<&str> = entry
        .package_names
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && !s.contains([' ', '/', '\\']))
        .collect();
    match entry.id.as_str() {
        "aws-cli" => bins.push("aws"),
        "gcloud-cli" => bins.push("gcloud"),
        "azure-cli" => bins.push("az"),
        "gh-cli" => bins.push("gh"),
        "kind-k8s" => {
            bins.push("kind");
            bins.push("kubectl");
        }
        "docker-desktop" => bins.push("docker"),
        "neovim-lazy" => bins.push("nvim"),
        "vim-editor" => bins.push("vim"),
        "pyenv" => bins.push("pyenv"),
        "nvm" => bins.push("nvm"),
        "conda" => bins.push("conda"),
        _ => {}
    }
    bins
}

fn blueprint_cli_installed_in_path(
    entry: &AppBlueprintEntry,
    cli_cache: &mut std::collections::HashMap<String, bool>,
) -> bool {
    for bin in cli_binary_candidates(entry) {
        let found = *cli_cache
            .entry(bin.to_string())
            .or_insert_with(|| broomie_platform::find_executable_in_enriched_path(bin).is_some());
        if found {
            return true;
        }
    }
    false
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

fn blueprint_owned_by_other_installed(
    entry: &AppBlueprintEntry,
    target_app: Option<&InstalledApp>,
    installed: &[InstalledApp],
) -> bool {
    for other in installed {
        if let Some(target) = target_app
            && (other.identifier.eq_ignore_ascii_case(&target.identifier)
                || other.name.eq_ignore_ascii_case(&target.name))
        {
            continue;
        }
        let other_id_lower = other.identifier.trim().to_ascii_lowercase();
        let other_name_lower = other.name.trim().to_ascii_lowercase();
        let other_id_norm = normalize_token(&other.identifier);
        let other_name_norm = normalize_token(&other.name);
        if entry_matches_query(entry, &other.identifier, &other_id_lower, &other_id_norm)
            || entry_matches_query(entry, &other.name, &other_name_lower, &other_name_norm)
        {
            return true;
        }
    }
    false
}

/// Discovers existing on-disk blueprint remnants for `app` without duplicating paths already in `existing`.
pub(super) fn discover_blueprint_remnants_for_app(
    catalog: &AppBlueprintCatalog,
    paths: &StandardPaths,
    installed: &[InstalledApp],
    app: &InstalledApp,
    existing_paths: &HashSet<PathBuf>,
) -> Vec<AppRemnant> {
    let mut out = Vec::new();
    let mut seen = existing_paths.clone();

    for entry in catalog.find_for_app(app) {
        if blueprint_owned_by_other_installed(entry, Some(app), installed) {
            continue;
        }
        let templates = templates_for_app(entry, app);
        for (path, kind) in resolve_templates_on_disk(&templates, paths) {
            if !seen.insert(path.clone()) {
                continue;
            }
            if is_protected_blueprint_path(&path, paths) {
                continue;
            }
            if app
                .install_path
                .as_deref()
                .is_some_and(|inst| path_overlaps_install_root(&path, inst))
            {
                continue;
            }
            let size_bytes = entry_size_bytes(&path);
            let app_name = if is_system_scoped_path(&path) {
                format!("[system] {}", entry.name)
            } else {
                entry.name.clone()
            };
            out.push(AppRemnant {
                app_name,
                path,
                size_bytes,
                kind,
            });
        }
    }

    out
}

fn current_host_os_kind() -> OsKind {
    #[cfg(target_os = "macos")]
    {
        OsKind::MacOs {
            version: String::new(),
        }
    }
    #[cfg(windows)]
    {
        OsKind::Windows {
            build: String::new(),
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        OsKind::Linux(broomie_platform::LinuxDistro::Other(String::new()))
    }
}

/// Discovers existing on-disk blueprint remnants for an optional `app_filter`, skipping any
/// blueprint whose app is still present in `installed` (or whose shared path is owned by a sibling
/// installed blueprint or active `PATH` CLI tool).
pub(super) fn discover_blueprint_remnants_for_filter(
    catalog: &AppBlueprintCatalog,
    paths: &StandardPaths,
    installed: &[InstalledApp],
    app_filter: Option<&str>,
    existing_paths: &HashSet<PathBuf>,
) -> Vec<AppRemnant> {
    let mut out = Vec::new();
    let mut seen = existing_paths.clone();
    // On synthetic test homes allow cross-OS fixtures; on real user homes restrict to host OS.
    let host_os_filter = is_real_home_dir(&paths.home).then(current_host_os_kind);
    let mut cli_cache: std::collections::HashMap<String, bool> = std::collections::HashMap::new();

    // Map each expanded template path to every catalog entry claiming it so sibling blueprints
    // (e.g. `betterbird` vs `thunderbird`) cannot surface shared folders owned by an installed peer.
    let mut path_claims: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    for (idx, bp) in catalog.entries().iter().enumerate() {
        for tpl in templates_for_os_or_host(bp, host_os_filter.as_ref()) {
            if let Some(expanded) = expand_blueprint_template(tpl, paths) {
                path_claims
                    .entry(normalize_path_key(&expanded))
                    .or_default()
                    .push(idx);
            }
        }
    }

    let matching_entries: Vec<&AppBlueprintEntry> =
        match app_filter.map(str::trim).filter(|s| !s.is_empty()) {
            Some(filter) => catalog.find_matches(filter),
            None => catalog.entries().iter().collect(),
        };

    for entry in matching_entries {
        if app_filter.is_some() {
            // When filtering for a specific target app, still respect other installed siblings.
            let target_tokens: HashSet<String> = extract_app_tokens(&entry.name)
                .into_iter()
                .chain(extract_app_tokens(&entry.id))
                .collect();
            let other_installed_match = installed.iter().any(|app| {
                let is_same = entry.id.eq_ignore_ascii_case(&app.identifier)
                    || entry.name.eq_ignore_ascii_case(&app.name)
                    || entry
                        .bundle_ids
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(&app.identifier))
                    || entry
                        .package_names
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(&app.identifier));
                !is_same
                    && extract_app_tokens(&app.name)
                        .iter()
                        .any(|tok| target_tokens.contains(tok))
            });
            if other_installed_match {
                continue;
            }
        } else if blueprint_owned_by_other_installed(entry, None, installed)
            || blueprint_cli_installed_in_path(entry, &mut cli_cache)
        {
            continue;
        }

        let templates = templates_for_os_or_host(entry, host_os_filter.as_ref());
        for (path, kind) in resolve_templates_on_disk(&templates, paths) {
            if !seen.insert(path.clone()) {
                continue;
            }
            if is_protected_blueprint_path(&path, paths) {
                continue;
            }
            let norm_key = normalize_path_key(&path);
            let shared_with_active_peer = path_claims.get(&norm_key).is_some_and(|owners| {
                owners.iter().any(|&idx| {
                    let owner = &catalog.entries()[idx];
                    owner.id != entry.id
                        && (blueprint_owned_by_other_installed(owner, None, installed)
                            || (app_filter.is_none()
                                && blueprint_cli_installed_in_path(owner, &mut cli_cache)))
                })
            });
            if shared_with_active_peer {
                continue;
            }
            let size_bytes = entry_size_bytes(&path);
            let app_name = if is_system_scoped_path(&path) {
                format!("[system] {}", entry.name)
            } else {
                entry.name.clone()
            };
            out.push(AppRemnant {
                app_name,
                path,
                size_bytes,
                kind,
            });
        }
    }

    out
}
