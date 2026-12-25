//! Homebrew Cask `zap` Blueprint Importer / Compiler.
//!
//! Converts Homebrew Cask JSON (`formulae.brew.sh/api/cask.json` format) `zap` `trash:` / `rmdir:`
//! stanzas into validated Broomie [`AppBlueprintEntry`] definitions persisted as an opt-in
//! downloadable pack (`<data_dir>/data/homebrew_cask_zap_blueprints.toml`) so embedded `rules/`
//! remains strictly `< 2 MiB`.
//!
//! Every candidate path is strictly validated against Broomie's [`SafetyGuard`],
//! `is_protected_cleaner_target`, traversal/interpolation bans, and app-subfolder specificity
//! rules (`$HOME`, `~`, broad globs like `~/Library/*`, and personal/credential directories are
//! rejected).

use std::collections::BTreeSet;
use std::path::Path;

use broomie_analyzer::{AppBlueprintEntry, expand_blueprint_template};
use broomie_cleaners::fs_util::is_protected_cleaner_target;
use broomie_platform::{PrivilegeLevel, StandardPaths};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::BroomieError;
use crate::safety::SafetyGuard;

const MAX_CASK_JSON_ITEMS: usize = 25_000;

/// A single rejected path from a Homebrew Cask `zap` stanza with the safety reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomebrewZapRejectedPath {
    pub cask_token: String,
    pub raw_path: String,
    pub reason: String,
}

/// Output of compiling Homebrew Cask JSON `zap` stanzas into validated Broomie blueprints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomebrewZapCompileReport {
    pub casks_seen: usize,
    pub blueprints: Vec<AppBlueprintEntry>,
    pub rejected_paths: Vec<HomebrewZapRejectedPath>,
    pub skipped_casks: usize,
    pub generated_toml: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct BlueprintTomlDoc {
    #[serde(default, rename = "app")]
    apps: Vec<AppBlueprintEntry>,
}

/// Validates and normalizes a single Homebrew Cask `zap` `trash:` / `rmdir:` path template
/// against [`SafetyGuard`], `is_protected_cleaner_target`, and app-subfolder specificity rules.
pub fn validate_homebrew_zap_path(
    raw: &str,
    guard: &SafetyGuard,
    paths: &StandardPaths,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty zap path".to_string());
    }
    if trimmed.contains('\0') {
        return Err("NUL byte in zap path".to_string());
    }
    for forbidden in ["$(", "`", "&&", "||", ";", "|", ">", "<", "#{"] {
        if trimmed.contains(forbidden) {
            return Err(format!(
                "unresolved shell/Ruby interpolation or command token '{forbidden}'"
            ));
        }
    }

    let mut norm = trimmed.replace('\\', "/");
    if let Some(rest) = norm.strip_prefix("${HOME}/") {
        norm = format!("~/{rest}");
    } else if let Some(rest) = norm.strip_prefix("$HOME/") {
        norm = format!("~/{rest}");
    } else if norm == "$HOME" || norm == "${HOME}" || norm == "~" || norm == "~/" {
        return Err("broad $HOME / ~ target is strictly forbidden".to_string());
    }

    // Reject path traversal segments anywhere in the template.
    if norm
        .split('/')
        .any(|seg| seg == "." || seg == ".." || seg.contains(".."))
    {
        return Err("path traversal segment '.' or '..' is forbidden".to_string());
    }

    // Must be anchored under `~/` or an allowed macOS `/Library/...` or `/Users/Shared/...` subtree.
    let segs: Vec<&str> = if let Some(rel) = norm.strip_prefix("~/") {
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return Err("empty relative path under ~/".to_string());
        }
        validate_user_relative_segments(&parts, trimmed)?;
        parts
    } else if norm.starts_with('/') {
        validate_system_zap_segments(&norm, trimmed)?;
        norm.split('/').filter(|s| !s.is_empty()).collect()
    } else {
        return Err("unanchored relative zap path is forbidden".to_string());
    };

    // Wildcards are permitted ONLY in the final path component and must carry at least 3 literal
    // non-wildcard characters so `*`, `*.*`, `*.plist`, etc. are never emitted.
    if segs.len() > 1 && segs[..segs.len() - 1].iter().any(|s| contains_glob(s)) {
        return Err("wildcard in non-final directory segment is forbidden".to_string());
    }
    if let Some(last) = segs.last()
        && contains_glob(last)
    {
        let literals = last.chars().filter(|c| !matches!(c, '*' | '?')).count();
        if literals < 3 || last.starts_with("*.") {
            return Err("overly broad wildcard pattern in leaf segment is forbidden".to_string());
        }
    }

    // Check against SafetyGuard and cleaner target protections on an expanded synthetic path.
    let synthetic_str = norm.replace('*', "sample_app").replace('?', "x");
    let candidate_path = expand_blueprint_template(&synthetic_str, paths)
        .ok_or_else(|| format!("cannot expand zap path '{trimmed}' within safe blueprint roots"))?;
    if guard.is_protected_path(&candidate_path) {
        return Err("rejected by SafetyGuard protected-path policy".to_string());
    }
    if is_protected_cleaner_target(&candidate_path) {
        return Err("rejected by cleaner protected-target policy".to_string());
    }
    if !norm.starts_with("~/") && is_protected_cleaner_target(Path::new(&synthetic_str)) {
        return Err("rejected by system protected-target policy".to_string());
    }

    Ok(norm)
}

fn contains_glob(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[') || s.contains('{')
}

fn validate_user_relative_segments(parts: &[&str], raw: &str) -> Result<(), String> {
    let first = parts[0].to_ascii_lowercase();
    const FORBIDDEN_PERSONAL: &[&str] = &[
        "documents",
        "desktop",
        "downloads",
        "pictures",
        "movies",
        "music",
        "public",
        "applications",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".azure",
        ".docker",
        ".git",
        ".env",
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_history",
        ".zsh_history",
        "dropbox",
        "onedrive",
        "icloud drive",
    ];
    if FORBIDDEN_PERSONAL.contains(&first.as_str()) {
        return Err(format!(
            "zap target '{raw}' points inside protected personal/credential folder '{}'",
            parts[0]
        ));
    }

    if first == "library" {
        if parts.len() < 3 {
            return Err(format!(
                "zap target '{raw}' under ~/Library must specify a concrete app subfolder"
            ));
        }
        let lib_sub = parts[1].to_ascii_lowercase();
        const ALLOWED_LIBRARY_BUCKETS: &[&str] = &[
            "application support",
            "caches",
            "preferences",
            "logs",
            "saved application state",
            "containers",
            "group containers",
            "httpstorages",
            "webkit",
            "application scripts",
            "launchagents",
        ];
        if !ALLOWED_LIBRARY_BUCKETS.contains(&lib_sub.as_str()) {
            return Err(format!(
                "zap target '{raw}' uses disallowed ~/Library subfolder '{}'",
                parts[1]
            ));
        }
        if contains_glob(parts[1]) || contains_glob(parts[2]) {
            // Allow specific bundle-prefixed wildcard leaf (e.g. Preferences/com.acme.*.plist)
            // only if there are >= 8 literal chars and no bare `*`.
            if parts.len() == 3 {
                let leaf = parts[2];
                let literals = leaf.chars().filter(|c| !matches!(c, '*' | '?')).count();
                if literals < 8 || !leaf.contains('.') {
                    return Err(format!(
                        "zap target '{raw}' wildcard under ~/Library/{} is too broad",
                        parts[1]
                    ));
                }
            } else {
                return Err(format!(
                    "zap target '{raw}' contains wildcard in app directory under ~/Library"
                ));
            }
        }
        if matches!(
            parts[2].to_ascii_lowercase().as_str(),
            "apple" | "com.apple" | "google" | "microsoft" | "mozilla" | "adobe"
        ) && parts.len() == 3
        {
            return Err(format!(
                "zap target '{raw}' targets an entire vendor folder rather than an app subfolder"
            ));
        }
        return Ok(());
    }

    if matches!(first.as_str(), ".config" | ".cache" | ".local") {
        let min_len = if first == ".local" { 3 } else { 2 };
        if parts.len() < min_len || parts[..min_len].iter().any(|p| contains_glob(p)) {
            return Err(format!(
                "zap target '{raw}' under ~/{} must specify a concrete app directory",
                parts[0]
            ));
        }
        return Ok(());
    }

    // Any other dotfile/folder directly in `~` must be app-specific and have no glob on component 0.
    if contains_glob(parts[0]) {
        return Err(format!(
            "zap target '{raw}' has top-level wildcard beneath user home"
        ));
    }
    Ok(())
}

fn validate_system_zap_segments(norm: &str, raw: &str) -> Result<(), String> {
    let lower = norm.to_ascii_lowercase();
    const ALLOWED_PREFIXES: &[&str] = &[
        "/library/application support/",
        "/library/caches/",
        "/library/preferences/",
        "/library/logs/",
        "/library/launchagents/",
        "/library/launchdaemons/",
        "/library/privilegedhelpertools/",
        "/users/shared/",
    ];
    let Some(matched_prefix) = ALLOWED_PREFIXES.iter().find(|p| lower.starts_with(*p)) else {
        return Err(format!(
            "system zap path '{raw}' is outside allowed macOS /Library app-support roots"
        ));
    };
    let rest = &norm[matched_prefix.len()..];
    let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() || contains_glob(segs[0]) {
        return Err(format!(
            "system zap path '{raw}' lacks a concrete vendor/app target"
        ));
    }
    if segs[0].to_ascii_lowercase().starts_with("com.apple.") {
        return Err(format!(
            "system zap path '{raw}' targets Apple-owned system identifier"
        ));
    }
    Ok(())
}

fn extract_string_list(val: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(v) = val else {
        return out;
    };
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    out.push(s.to_string());
                } else if let Some(sub_arr) = item.as_array() {
                    for sub in sub_arr {
                        if let Some(s) = sub.as_str() {
                            out.push(s.to_string());
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

fn collect_zap_paths_from_cask(cask: &Value) -> Vec<String> {
    let mut raw_paths = Vec::new();
    let Some(zap_val) = cask.get("zap") else {
        return raw_paths;
    };
    let stanzas: Vec<&Value> = match zap_val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![zap_val],
        _ => Vec::new(),
    };
    for stanza in stanzas {
        let Some(obj) = stanza.as_object() else {
            continue;
        };
        for key in ["trash", "rmdir"] {
            raw_paths.extend(extract_string_list(obj.get(key)));
        }
    }
    raw_paths
}

fn collect_bundle_ids_from_cask(cask: &Value) -> Vec<String> {
    let mut ids = BTreeSet::new();
    if let Some(bids) = cask.get("bundle_id").and_then(Value::as_str)
        && !bids.trim().is_empty()
    {
        ids.insert(bids.trim().to_string());
    }
    if let Some(artifacts) = cask.get("artifacts").and_then(Value::as_array) {
        for art in artifacts {
            if let Some(obj) = art.as_object()
                && let Some(uninstall) = obj.get("uninstall").and_then(Value::as_array)
            {
                for u in uninstall {
                    if let Some(uobj) = u.as_object() {
                        for k in ["quit", "pkgutil", "launchctl"] {
                            for val in extract_string_list(uobj.get(k)) {
                                if val.contains('.') && !val.contains('*') && !val.contains(' ') {
                                    ids.insert(val);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    ids.into_iter().collect()
}

fn sanitize_cask_id(token: &str) -> String {
    let slug: String = token
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "cask-app".to_string()
    } else {
        format!("brew-cask-{trimmed}")
    }
}

/// Compiles Homebrew Cask JSON (`formulae.brew.sh/api/cask.json` format) `zap` `trash:` /
/// `rmdir:` stanzas into strictly validated Broomie [`AppBlueprintEntry`] blueprints.
pub fn compile_homebrew_casks_json(
    json_str: &str,
    paths: &StandardPaths,
) -> Result<HomebrewZapCompileReport, BroomieError> {
    let root: Value = serde_json::from_str(json_str)
        .map_err(|e| BroomieError::Other(format!("invalid Homebrew Cask JSON: {e}")))?;

    let casks: Vec<&Value> = match &root {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(obj) => {
            if let Some(Value::Array(arr)) = obj.get("casks") {
                arr.iter().collect()
            } else {
                vec![&root]
            }
        }
        _ => {
            return Err(BroomieError::Other(
                "Homebrew Cask JSON must be an array of casks or a cask object".to_string(),
            ));
        }
    };
    if casks.len() > MAX_CASK_JSON_ITEMS {
        return Err(BroomieError::Other(format!(
            "Homebrew Cask JSON exceeds max {MAX_CASK_JSON_ITEMS} casks"
        )));
    }

    let guard = SafetyGuard::new(paths, PrivilegeLevel::User);
    let mut report = HomebrewZapCompileReport {
        casks_seen: casks.len(),
        ..Default::default()
    };
    let mut used_ids = BTreeSet::new();

    for cask in casks {
        let token = cask
            .get("token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
        if token.is_empty() {
            report.skipped_casks += 1;
            continue;
        }
        let raw_paths = collect_zap_paths_from_cask(cask);
        if raw_paths.is_empty() {
            report.skipped_casks += 1;
            continue;
        }

        let mut safe_macos_paths = Vec::new();
        for raw in raw_paths {
            match validate_homebrew_zap_path(&raw, &guard, paths) {
                Ok(norm) => {
                    if !safe_macos_paths.contains(&norm) {
                        safe_macos_paths.push(norm);
                    }
                }
                Err(reason) => {
                    report.rejected_paths.push(HomebrewZapRejectedPath {
                        cask_token: token.to_string(),
                        raw_path: raw,
                        reason,
                    });
                }
            }
        }

        if safe_macos_paths.is_empty() {
            report.skipped_casks += 1;
            continue;
        }

        let display_name = cask
            .get("name")
            .and_then(|n| match n {
                Value::Array(arr) => arr.first().and_then(Value::as_str),
                Value::String(s) => Some(s.as_str()),
                _ => None,
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(token)
            .to_string();

        let base_id = sanitize_cask_id(token);
        let id = if used_ids.insert(base_id.clone()) {
            base_id
        } else {
            let digest = blake3::hash(token.as_bytes()).to_hex();
            let mut candidate = format!("{base_id}-{}", &digest[..8]);
            let mut suffix = 2usize;
            while !used_ids.insert(candidate.clone()) {
                candidate = format!("{base_id}-{}-{suffix}", &digest[..8]);
                suffix += 1;
            }
            candidate
        };

        report.blueprints.push(AppBlueprintEntry {
            id,
            name: display_name,
            bundle_ids: collect_bundle_ids_from_cask(cask),
            package_names: vec![token.to_string()],
            paths_linux: Vec::new(),
            paths_macos: safe_macos_paths,
            paths_windows: Vec::new(),
            notes: Some(format!("Compiled from Homebrew Cask `{token}` zap stanza.")),
        });
    }

    report.generated_toml = serialize_blueprints_toml(&report.blueprints)?;
    Ok(report)
}

/// Validates a pre-compiled `[[app]]` TOML pack through [`SafetyGuard`] and
/// [`validate_homebrew_zap_path`] so untrusted or tampered packs cannot inject broad paths.
pub fn validate_homebrew_zap_blueprints_toml(
    toml_str: &str,
    paths: &StandardPaths,
) -> Result<Vec<AppBlueprintEntry>, BroomieError> {
    let doc: BlueprintTomlDoc = toml::from_str(toml_str)
        .map_err(|e| BroomieError::Other(format!("invalid Homebrew zap blueprint TOML: {e}")))?;
    if doc.apps.is_empty() {
        return Err(BroomieError::Other(
            "Homebrew zap blueprint pack contains zero [[app]] entries".to_string(),
        ));
    }
    let guard = SafetyGuard::new(paths, PrivilegeLevel::User);
    for entry in &doc.apps {
        if entry.id.trim().is_empty() || entry.name.trim().is_empty() {
            return Err(BroomieError::Other(
                "blueprint entry id and name cannot be empty".to_string(),
            ));
        }
        for p in &entry.paths_macos {
            validate_homebrew_zap_path(p, &guard, paths).map_err(|reason| {
                BroomieError::Other(format!(
                    "blueprint '{}' unsafe macOS path '{p}': {reason}",
                    entry.id
                ))
            })?;
        }
        for p in &entry.paths_linux {
            validate_linux_zap_path(p, &guard, paths).map_err(|reason| {
                BroomieError::Other(format!(
                    "blueprint '{}' unsafe Linux path '{p}': {reason}",
                    entry.id
                ))
            })?;
        }
        for p in &entry.paths_windows {
            validate_windows_zap_path(p, &guard, paths).map_err(|reason| {
                BroomieError::Other(format!(
                    "blueprint '{}' unsafe Windows path '{p}': {reason}",
                    entry.id
                ))
            })?;
        }
    }
    Ok(doc.apps)
}

fn validate_zap_path_common(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty zap path".to_string());
    }
    if trimmed.contains('\0') {
        return Err("NUL byte in zap path".to_string());
    }
    for forbidden in ["$(", "`", "&&", "||", ";", "|", ">", "<", "#{"] {
        if trimmed.contains(forbidden) {
            return Err(format!(
                "unresolved shell/Ruby interpolation or command token '{forbidden}'"
            ));
        }
    }
    let mut norm = trimmed.replace('\\', "/");
    if let Some(rest) = norm.strip_prefix("${HOME}/") {
        norm = format!("~/{rest}");
    } else if let Some(rest) = norm.strip_prefix("$HOME/") {
        norm = format!("~/{rest}");
    } else if norm == "$HOME" || norm == "${HOME}" || norm == "~" || norm == "~/" {
        return Err("broad $HOME / ~ target is strictly forbidden".to_string());
    }
    if norm
        .split('/')
        .any(|seg| seg == "." || seg == ".." || seg.contains(".."))
    {
        return Err("path traversal segment '.' or '..' is forbidden".to_string());
    }
    Ok(norm)
}

/// Validates a Linux blueprint path without applying macOS `/Library/...` rules.
pub fn validate_linux_zap_path(
    raw: &str,
    guard: &SafetyGuard,
    paths: &StandardPaths,
) -> Result<String, String> {
    let norm = validate_zap_path_common(raw)?;
    let segs: Vec<&str> = if let Some(rel) = norm.strip_prefix("~/") {
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return Err("empty relative path under ~/".to_string());
        }
        if parts[0].eq_ignore_ascii_case("library") {
            return Err("macOS ~/Library path is invalid in paths_linux".to_string());
        }
        validate_user_relative_segments(&parts, raw)?;
        parts
    } else if norm.starts_with('/') {
        let lower = norm.to_ascii_lowercase();
        const ALLOWED_LINUX_PREFIXES: &[&str] =
            &["/opt/", "/var/cache/", "/var/lib/", "/usr/share/"];
        let Some(matched_prefix) = ALLOWED_LINUX_PREFIXES
            .iter()
            .find(|p| lower.starts_with(*p))
        else {
            return Err(format!(
                "system Linux path '{raw}' is outside allowed Linux app-support roots"
            ));
        };
        let rest = &norm[matched_prefix.len()..];
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() || contains_glob(parts[0]) {
            return Err(format!(
                "system Linux path '{raw}' lacks a concrete app directory"
            ));
        }
        parts
    } else {
        return Err("unanchored relative Linux path is forbidden".to_string());
    };

    if segs.len() > 1 && segs[..segs.len() - 1].iter().any(|s| contains_glob(s)) {
        return Err("wildcard in non-final directory segment is forbidden".to_string());
    }
    if let Some(last) = segs.last()
        && contains_glob(last)
    {
        let literals = last.chars().filter(|c| !matches!(c, '*' | '?')).count();
        if literals < 3 || last.starts_with("*.") {
            return Err("overly broad wildcard pattern in leaf segment is forbidden".to_string());
        }
    }

    let synthetic_str = norm.replace('*', "sample_app").replace('?', "x");
    let candidate_path = expand_blueprint_template(&synthetic_str, paths)
        .ok_or_else(|| format!("cannot expand Linux path '{raw}' within safe blueprint roots"))?;
    if guard.is_protected_path(&candidate_path) {
        return Err("rejected by SafetyGuard protected-path policy".to_string());
    }
    if is_protected_cleaner_target(&candidate_path) {
        return Err("rejected by cleaner protected-target policy".to_string());
    }
    Ok(norm)
}

/// Validates a Windows blueprint path (purely lexical so it enforces identically on POSIX/Windows).
pub fn validate_windows_zap_path(
    raw: &str,
    _guard: &SafetyGuard,
    _paths: &StandardPaths,
) -> Result<String, String> {
    let norm = validate_zap_path_common(raw)?;
    let lower = norm.to_ascii_lowercase();
    const ALLOWED_WIN_PREFIXES: &[&str] = &[
        "%localappdata%/",
        "%appdata%/",
        "%programdata%/",
        "%userprofile%/",
        "~/",
    ];
    let Some(matched_prefix) = ALLOWED_WIN_PREFIXES.iter().find(|p| lower.starts_with(*p)) else {
        return Err(format!(
            "Windows path '{raw}' must start with %LOCALAPPDATA%, %APPDATA%, %PROGRAMDATA%, %USERPROFILE%, or ~/"
        ));
    };
    let rest = &norm[matched_prefix.len()..];
    let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() || contains_glob(parts[0]) {
        return Err(format!(
            "Windows path '{raw}' lacks a concrete app directory"
        ));
    }
    let first = parts[0].to_ascii_lowercase();
    if matches!(
        first.as_str(),
        "documents"
            | "desktop"
            | "downloads"
            | "pictures"
            | "videos"
            | "music"
            | "appdata"
            | ".ssh"
            | ".gnupg"
            | ".aws"
            | ".kube"
            | ".azure"
            | ".docker"
            | ".env"
            | ".git"
            | "ssh"
    ) {
        return Err(format!(
            "Windows path '{raw}' points inside protected personal/credential folder '{}'",
            parts[0]
        ));
    }
    let rest_lower = rest.to_ascii_lowercase();
    const FORBIDDEN_WIN_SUBPATHS: &[&str] = &[
        "microsoft/credentials",
        "microsoft/protect",
        "microsoft/vault",
        "microsoft/windows/start menu/programs/startup",
        "microsoft/crypto",
        "ssh/",
    ];
    if FORBIDDEN_WIN_SUBPATHS
        .iter()
        .any(|needle| rest_lower.starts_with(needle) || rest_lower.contains(&format!("/{needle}")))
    {
        return Err(format!(
            "Windows path '{raw}' points inside protected Windows credential/startup store"
        ));
    }
    if parts.len() > 1 && parts[..parts.len() - 1].iter().any(|s| contains_glob(s)) {
        return Err("wildcard in non-final directory segment is forbidden".to_string());
    }
    if let Some(last) = parts.last()
        && contains_glob(last)
    {
        let literals = last.chars().filter(|c| !matches!(c, '*' | '?')).count();
        if literals < 3 || last.starts_with("*.") {
            return Err("overly broad wildcard pattern in leaf segment is forbidden".to_string());
        }
    }
    Ok(norm)
}

/// Serializes validated [`AppBlueprintEntry`] items into Broomie `[[app]]` TOML.
pub fn serialize_blueprints_toml(entries: &[AppBlueprintEntry]) -> Result<String, BroomieError> {
    let doc = BlueprintTomlDoc {
        apps: entries.to_vec(),
    };
    let body = toml::to_string_pretty(&doc)
        .map_err(|e| BroomieError::Other(format!("failed serializing blueprint TOML: {e}")))?;
    Ok(format!(
        "# Opt-in Homebrew Cask zap Blueprint Pack (validated via Broomie SafetyGuard)\n{body}"
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn homebrew_zap_compiler_accepts_safe_paths_and_rejects_home_and_broad_globs() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let cask_json = serde_json::json!([
            {
                "token": "raycast",
                "name": ["Raycast"],
                "artifacts": [{
                    "uninstall": [{
                        "quit": "com.raycast.macos",
                        "launchctl": "com.raycast.macos.helper"
                    }]
                }],
                "zap": {
                    "trash": [
                        "~/Library/Application Support/com.raycast.macos",
                        "~/Library/Caches/com.raycast.macos",
                        "~/Library/Preferences/com.raycast.macos.plist",
                        "$HOME",
                        "~/Library/*",
                        "~/Documents",
                        "~/.ssh",
                        "/etc/passwd",
                        "~/Library/Caches/com.raycast.$(whoami)",
                        "~/Library/../.ssh/id_ed25519"
                    ],
                    "rmdir": "~/Library/Logs/Raycast"
                }
            },
            {
                "token": "unsafe-only",
                "name": ["Unsafe Only"],
                "zap": {
                    "trash": ["~", "/*", "~/Desktop/*"]
                }
            }
        ])
        .to_string();

        let report = compile_homebrew_casks_json(&cask_json, &paths).unwrap();
        assert_eq!(report.casks_seen, 2);
        assert_eq!(report.skipped_casks, 1);
        assert_eq!(report.blueprints.len(), 1);
        let bp = &report.blueprints[0];
        assert_eq!(bp.id, "brew-cask-raycast");
        assert_eq!(bp.name, "Raycast");
        assert_eq!(
            bp.paths_macos,
            vec![
                "~/Library/Application Support/com.raycast.macos",
                "~/Library/Caches/com.raycast.macos",
                "~/Library/Preferences/com.raycast.macos.plist",
                "~/Library/Logs/Raycast",
            ]
        );
        assert!(bp.bundle_ids.contains(&"com.raycast.macos".to_string()));
        assert_eq!(report.rejected_paths.len(), 10);

        // Generated TOML passes strict re-validation.
        let parsed = validate_homebrew_zap_blueprints_toml(&report.generated_toml, &paths).unwrap();
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn validate_homebrew_zap_blueprints_toml_rejects_tampered_unsafe_path() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let bad_toml = r#"
[[app]]
id = "evil-cask"
name = "Evil"
paths_macos = ["~/Library/*"]
"#;
        assert!(validate_homebrew_zap_blueprints_toml(bad_toml, &paths).is_err());
    }

    #[test]
    fn windows_zap_blocks_credentials_dotfiles_and_appdata_escalation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let guard = SafetyGuard::new(&paths, broomie_platform::PrivilegeLevel::User);
        for bad in [
            "%USERPROFILE%\\.aws\\credentials",
            "%USERPROFILE%\\.kube\\config",
            "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Protect",
            "%APPDATA%\\Microsoft\\Credentials",
            "%LOCALAPPDATA%\\Microsoft\\Vault",
            "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\evil.lnk",
            "%PROGRAMDATA%\\ssh\\ssh_host_rsa_key",
        ] {
            assert!(
                validate_windows_zap_path(bad, &guard, &paths).is_err(),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn validate_linux_and_windows_blueprint_paths_use_os_specific_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let good_toml = r#"
[[app]]
id = "cross-app"
name = "Cross App"
paths_linux = ["~/.config/cross-app", "~/.cache/cross-app"]
paths_windows = ['%APPDATA%\CrossApp', '%LOCALAPPDATA%\CrossApp\Cache']
"#;
        let parsed = validate_homebrew_zap_blueprints_toml(good_toml, &paths).unwrap();
        assert_eq!(parsed.len(), 1);

        let bad_linux_macos_prefix = r#"
[[app]]
id = "bad-linux"
name = "Bad Linux"
paths_linux = ["/Library/Application Support/Foo"]
"#;
        assert!(validate_homebrew_zap_blueprints_toml(bad_linux_macos_prefix, &paths).is_err());

        let bad_windows_personal = r#"
[[app]]
id = "bad-win"
name = "Bad Win"
paths_windows = ['%USERPROFILE%\Documents\Secret']
"#;
        assert!(validate_homebrew_zap_blueprints_toml(bad_windows_personal, &paths).is_err());

        let bad_windows_broad = r#"
[[app]]
id = "bad-win-broad"
name = "Bad Win Broad"
paths_windows = ['%APPDATA%\*']
"#;
        assert!(validate_homebrew_zap_blueprints_toml(bad_windows_broad, &paths).is_err());
    }

    #[test]
    fn compile_homebrew_casks_json_disambiguates_slug_collisions_deterministically() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let cask_json = serde_json::json!([
            {
                "token": "my.app",
                "name": ["My App Dot"],
                "zap": { "trash": ["~/Library/Caches/com.example.mydot"] }
            },
            {
                "token": "my/app",
                "name": ["My App Slash"],
                "zap": { "trash": ["~/Library/Caches/com.example.myslash"] }
            }
        ])
        .to_string();

        let report = compile_homebrew_casks_json(&cask_json, &paths).unwrap();
        assert_eq!(report.blueprints.len(), 2);
        assert_ne!(report.blueprints[0].id, report.blueprints[1].id);
        let report2 = compile_homebrew_casks_json(&cask_json, &paths).unwrap();
        assert_eq!(report.blueprints[0].id, report2.blueprints[0].id);
        assert_eq!(report.blueprints[1].id, report2.blueprints[1].id);
    }
}
