//! Secret-free Policy-as-Code (`policy.toml`) and sandboxed per-repo `.broomie.toml` loader,
//! validator, and diff engine (`M4`).
//!
//! Guarantees:
//! - Rejects any secret/token/API-key/credential fields fail-closed across both `policy.toml` and
//!   `.broomie.toml`.
//! - Confines `.broomie.toml` paths and globs strictly inside canonical `repo_root` (rejecting
//!   absolute paths, `..`, environment/tilde expansions, symlinks escaping `repo_root`, `HighRisk`
//!   overrides, or system-wide mutations).
//! - Produces structured [`PolicyValidationReport`] and [`PolicyDiffReport`] against active
//!   [`BroomieConfig`] settings.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use broomie_cleaners::{CleanerCategory, RiskLevel};
use serde::{Deserialize, Serialize};

use crate::config::BroomieConfig;
use crate::error::BroomieError;

/// Current supported schema version for `policy.toml` and `.broomie.toml`.
pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted policy TOML size (`1 MiB`).
pub const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;

const FORBIDDEN_SECRET_KEY_SUBSTRINGS: &[&str] = &[
    "secret",
    "token",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "private_key",
    "credential",
    "bearer",
    "auth_header",
    "webhook",
    "signing_key",
    "virustotal",
    "byok",
];

const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Scope of a Policy-as-Code file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScope {
    /// Machine/fleet-wide `policy.toml`.
    Machine,
    /// Sandboxed repository-local `.broomie.toml`.
    Repo,
}

/// Machine/fleet-wide secret-free `policy.toml` schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachinePolicyFile {
    /// Schema version (must equal [`POLICY_SCHEMA_VERSION`]).
    #[serde(default = "default_policy_version")]
    pub version: u32,
    /// Maximum risk level permitted for automated or policy-governed cleanups.
    #[serde(default = "default_risk_safe")]
    pub risk_ceiling: RiskLevel,
    /// Categories explicitly allowed (`empty` = allow all categories not in `deny_categories`).
    #[serde(default)]
    pub allow_categories: Vec<CleanerCategory>,
    /// Categories explicitly denied (takes precedence over `allow_categories`).
    #[serde(default)]
    pub deny_categories: Vec<CleanerCategory>,
    /// Minimum retention age in days (maps to `idle_days` / stale thresholds).
    #[serde(default)]
    pub min_age_days: Option<u64>,
    /// Number of latest active SDK generations/versions to retain.
    #[serde(default)]
    pub keep_latest_sdk_count: Option<usize>,
    /// Exclusion globs/patterns merged into `excludes`.
    #[serde(default)]
    pub excludes: Vec<String>,
    /// Hard maximum bytes reclaimed per run (`None` = unbounded).
    #[serde(default)]
    pub max_reclaim_bytes_per_run: Option<u64>,
    /// Convenience GiB form of `max_reclaim_bytes_per_run` (mutually exclusive with bytes).
    #[serde(default)]
    pub max_reclaim_gb_per_run: Option<f64>,
    /// Optional scoped path patterns permitted by this machine policy.
    #[serde(default)]
    pub allowed_paths: Vec<String>,
}

impl Default for MachinePolicyFile {
    fn default() -> Self {
        Self {
            version: POLICY_SCHEMA_VERSION,
            risk_ceiling: RiskLevel::Safe,
            allow_categories: Vec::new(),
            deny_categories: Vec::new(),
            min_age_days: None,
            keep_latest_sdk_count: None,
            excludes: Vec::new(),
            max_reclaim_bytes_per_run: None,
            max_reclaim_gb_per_run: None,
            allowed_paths: Vec::new(),
        }
    }
}

/// Sandboxed per-repository `.broomie.toml` schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoPolicyFile {
    /// Schema version (must equal [`POLICY_SCHEMA_VERSION`]).
    #[serde(default = "default_policy_version")]
    pub version: u32,
    /// Maximum risk level permitted inside the repository sandbox (never `HighRisk`).
    #[serde(default = "default_risk_safe")]
    pub risk_ceiling: RiskLevel,
    /// Allowed cleaner categories inside the repository sandbox.
    #[serde(default)]
    pub allow_categories: Vec<CleanerCategory>,
    /// Denied cleaner categories inside the repository sandbox.
    #[serde(default)]
    pub deny_categories: Vec<CleanerCategory>,
    /// Relative target paths/globs confined strictly inside `repo_root`.
    #[serde(default)]
    pub clean_paths: Vec<String>,
    /// Relative exclusion globs confined strictly inside `repo_root`.
    #[serde(default)]
    pub excludes: Vec<String>,
    /// Minimum retention age in days before cleaning repo artifacts.
    #[serde(default)]
    pub min_age_days: Option<u64>,
    /// Hard maximum bytes reclaimed per run inside this repository.
    #[serde(default)]
    pub max_reclaim_bytes_per_run: Option<u64>,
    /// Convenience GiB form of `max_reclaim_bytes_per_run`.
    #[serde(default)]
    pub max_reclaim_gb_per_run: Option<f64>,
}

impl Default for RepoPolicyFile {
    fn default() -> Self {
        Self {
            version: POLICY_SCHEMA_VERSION,
            risk_ceiling: RiskLevel::Safe,
            allow_categories: Vec::new(),
            deny_categories: Vec::new(),
            clean_paths: Vec::new(),
            excludes: Vec::new(),
            min_age_days: None,
            max_reclaim_bytes_per_run: None,
            max_reclaim_gb_per_run: None,
        }
    }
}

/// Validated, canonicalized per-repo sandboxed policy ready for execution or inspection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxedRepoPolicy {
    /// Canonical repository root path.
    pub repo_root: PathBuf,
    /// Path to the loaded `.broomie.toml` file.
    pub policy_path: PathBuf,
    /// Parsed repository policy definition.
    pub policy: RepoPolicyFile,
    /// Resolved concrete/glob target paths confined inside `repo_root`.
    pub resolved_clean_paths: Vec<PathBuf>,
    /// Resolved exclusion patterns confined inside `repo_root`.
    pub resolved_excludes: Vec<String>,
    /// Effective byte cap per run.
    pub effective_max_reclaim_bytes: Option<u64>,
}

/// Normalized summary of effective rules extracted from a validated policy file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEffectiveSummary {
    pub version: u32,
    pub risk_ceiling: RiskLevel,
    pub allow_categories: Vec<CleanerCategory>,
    pub deny_categories: Vec<CleanerCategory>,
    pub effective_categories: Vec<CleanerCategory>,
    pub min_age_days: Option<u64>,
    pub keep_latest_sdk_count: Option<usize>,
    pub excludes: Vec<String>,
    pub max_reclaim_bytes_per_run: Option<u64>,
    pub scoped_paths: Vec<String>,
}

/// Structured validation result returned by [`validate_policy_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyValidationReport {
    pub valid: bool,
    pub scope: PolicyScope,
    pub path: PathBuf,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub effective: Option<PolicyEffectiveSummary>,
}

/// Single effective configuration difference returned by [`diff_policy_against_active`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiffEntry {
    pub field: String,
    pub current_value: String,
    pub proposed_value: String,
}

/// Structured policy diff against the active [`BroomieConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiffReport {
    pub path: PathBuf,
    pub scope: PolicyScope,
    pub has_changes: bool,
    pub changes: Vec<PolicyDiffEntry>,
    pub validation: PolicyValidationReport,
}

const fn default_policy_version() -> u32 {
    POLICY_SCHEMA_VERSION
}

const fn default_risk_safe() -> RiskLevel {
    RiskLevel::Safe
}

const ALL_CATEGORIES: [CleanerCategory; 10] = [
    CleanerCategory::System,
    CleanerCategory::Browser,
    CleanerCategory::App,
    CleanerCategory::DevGlobal,
    CleanerCategory::DevProject,
    CleanerCategory::Privacy,
    CleanerCategory::AiAgent,
    CleanerCategory::Remnant,
    CleanerCategory::Duplicate,
    CleanerCategory::Disk,
];

fn read_bounded_non_symlink_toml(path: &Path) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect policy file '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink policy file '{}'", path.display()));
    }
    if !meta.is_file() {
        return Err(format!(
            "policy path '{}' is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_POLICY_FILE_BYTES {
        return Err(format!(
            "policy file '{}' exceeds max size ({} > {MAX_POLICY_FILE_BYTES} bytes)",
            path.display(),
            meta.len()
        ));
    }
    std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read policy file '{}': {e}", path.display()))
}

fn scan_toml_for_secrets_and_high_risk(val: &toml::Value, prefix: &str, errors: &mut Vec<String>) {
    match val {
        toml::Value::Table(tbl) => {
            for (k, v) in tbl {
                let key_path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_SECRET_KEY_SUBSTRINGS
                    .iter()
                    .any(|bad| lower.contains(bad))
                {
                    errors.push(format!(
                        "policy files must be secret-free: forbidden field '{key_path}'"
                    ));
                }
                if (lower == "risk" || lower == "risk_ceiling")
                    && let Some(s) = v.as_str()
                    && s.eq_ignore_ascii_case("highrisk")
                {
                    errors.push(format!(
                        "forbidden risk override '{s}' in '{key_path}' (max allowed is Caution)"
                    ));
                }
                if matches!(
                    lower.as_str(),
                    "system_wide" | "allow_system_mutations" | "allow_outside_repo"
                ) && v.as_bool() == Some(true)
                {
                    errors.push(format!(
                        "forbidden system-wide override '{key_path} = true' rejected"
                    ));
                }
                scan_toml_for_secrets_and_high_risk(v, &key_path, errors);
            }
        }
        toml::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let item_path = format!("{prefix}[{idx}]");
                scan_toml_for_secrets_and_high_risk(item, &item_path, errors);
            }
        }
        _ => {}
    }
}

fn resolve_reclaim_cap(
    bytes: Option<u64>,
    gb: Option<f64>,
    errors: &mut Vec<String>,
) -> Option<u64> {
    if bytes.is_some() && gb.is_some() {
        errors.push(
            "specify at most one of 'max_reclaim_bytes_per_run' or 'max_reclaim_gb_per_run'"
                .to_string(),
        );
        return bytes;
    }
    if let Some(g) = gb {
        if !g.is_finite() || g <= 0.0 {
            errors.push(format!(
                "invalid 'max_reclaim_gb_per_run' ({g}): must be finite and > 0"
            ));
            return None;
        }
        let scaled = (g * BYTES_PER_GIB).round();
        if !scaled.is_finite() || scaled > u64::MAX as f64 {
            errors.push("max_reclaim_gb_per_run overflows u64 byte limit".to_string());
            return None;
        }
        return Some(scaled as u64);
    }
    if bytes == Some(0) {
        errors.push("max_reclaim_bytes_per_run must be > 0 when set".to_string());
    }
    bytes
}

fn compute_effective_categories(
    allow: &[CleanerCategory],
    deny: &[CleanerCategory],
    warnings: &mut Vec<String>,
) -> Vec<CleanerCategory> {
    let deny_set: BTreeSet<String> = deny.iter().map(|c| format!("{c:?}")).collect();
    let allow_set: BTreeSet<String> = allow.iter().map(|c| format!("{c:?}")).collect();
    for a in allow {
        if deny_set.contains(&format!("{a:?}")) {
            warnings.push(format!(
                "category '{a:?}' appears in both allow_categories and deny_categories; deny wins"
            ));
        }
    }
    ALL_CATEGORIES
        .into_iter()
        .filter(|cat| {
            let key = format!("{cat:?}");
            let allowed = allow_set.is_empty() || allow_set.contains(&key);
            allowed && !deny_set.contains(&key)
        })
        .collect()
}

fn has_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[') || s.contains('{')
}

fn validate_repo_confined_pattern(
    canon_repo_root: &Path,
    raw: &str,
    field: &str,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} contains an empty path/glob entry"));
    }
    if trimmed.contains('\0') || trimmed.chars().any(|c| c.is_control()) {
        return Err(format!(
            "{field} entry '{trimmed}' contains forbidden control/NUL characters"
        ));
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.starts_with('~')
        || trimmed.contains('$')
        || trimmed.contains('%')
    {
        return Err(format!(
            "{field} entry '{trimmed}' must be relative to repo_root (absolute/home/env paths rejected)"
        ));
    }
    // Reject Windows drive-qualified or UNC paths even on Unix hosts.
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "{field} entry '{trimmed}' must not contain a Windows drive prefix"
        ));
    }
    if trimmed.contains('\\') {
        return Err(format!(
            "{field} entry '{trimmed}' must use forward slashes relative to repo_root"
        ));
    }

    let rel = Path::new(trimmed);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "{field} entry '{trimmed}' escapes repo_root via traversal or root component"
                ));
            }
        }
    }

    // Split static prefix before the first glob metacharacter and ensure no symlink along
    // the existing prefix escapes `canon_repo_root`.
    let static_prefix = if has_glob_meta(trimmed) {
        let mut prefix_parts = Vec::new();
        for seg in trimmed.split('/') {
            if has_glob_meta(seg) {
                break;
            }
            if !seg.is_empty() && seg != "." {
                prefix_parts.push(seg);
            }
        }
        prefix_parts.join("/")
    } else {
        trimmed.to_string()
    };

    let joined_prefix = if static_prefix.is_empty() {
        canon_repo_root.to_path_buf()
    } else {
        canon_repo_root.join(&static_prefix)
    };

    // Walk components from repo_root checking any existing component for symlink escape.
    let mut probe = canon_repo_root.to_path_buf();
    if !static_prefix.is_empty() {
        for seg in Path::new(&static_prefix).components() {
            if let Component::Normal(part) = seg {
                probe.push(part);
                if let Ok(meta) = std::fs::symlink_metadata(&probe) {
                    if meta.file_type().is_symlink() {
                        let resolved = std::fs::canonicalize(&probe).map_err(|e| {
                            format!(
                                "{field} symlink '{}' cannot be resolved safely: {e}",
                                probe.display()
                            )
                        })?;
                        if !resolved.starts_with(canon_repo_root) {
                            return Err(format!(
                                "{field} symlink '{}' escapes repo_root '{}'",
                                probe.display(),
                                canon_repo_root.display()
                            ));
                        }
                    }
                } else {
                    break;
                }
            }
        }
    }

    if joined_prefix.exists() {
        let resolved = std::fs::canonicalize(&joined_prefix).map_err(|e| {
            format!(
                "{field} path '{}' cannot be canonicalized: {e}",
                joined_prefix.display()
            )
        })?;
        if !resolved.starts_with(canon_repo_root) {
            return Err(format!(
                "{field} path '{}' escapes repo_root '{}'",
                resolved.display(),
                canon_repo_root.display()
            ));
        }
    }

    Ok(canon_repo_root.join(rel))
}

/// Loads and validates a sandboxed `.broomie.toml` inside `repo_root`.
///
/// Rejects symlinks escaping `repo_root`, absolute paths, `..` traversal, secret fields,
/// `HighRisk` overrides, and system-wide categories/mutations.
pub fn load_repo_policy(repo_root: &Path) -> Result<SandboxedRepoPolicy, BroomieError> {
    load_repo_policy_from_file(repo_root, &repo_root.join(".broomie.toml"))
}

/// Loads and validates a sandboxed per-repo policy file at `policy_path` anchored to `repo_root`.
pub fn load_repo_policy_from_file(
    repo_root: &Path,
    policy_path: &Path,
) -> Result<SandboxedRepoPolicy, BroomieError> {
    let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
        BroomieError::Other(format!(
            "failed to canonicalize repo_root '{}': {e}",
            repo_root.display()
        ))
    })?;
    if !canon_root.is_dir() {
        return Err(BroomieError::Other(format!(
            "repo_root '{}' is not a directory",
            canon_root.display()
        )));
    }
    let canon_policy = std::fs::canonicalize(policy_path).map_err(|e| {
        BroomieError::Other(format!(
            "failed to locate repo policy '{}': {e}",
            policy_path.display()
        ))
    })?;
    if !canon_policy.starts_with(&canon_root) {
        return Err(BroomieError::Other(format!(
            "repo policy '{}' must reside inside canonical repo_root '{}'",
            canon_policy.display(),
            canon_root.display()
        )));
    }

    let raw = read_bounded_non_symlink_toml(policy_path).map_err(BroomieError::Other)?;
    let val: toml::Value = toml::from_str(&raw)
        .map_err(|e| BroomieError::Other(format!("invalid .broomie.toml TOML: {e}")))?;
    let mut errors = Vec::new();
    scan_toml_for_secrets_and_high_risk(&val, "", &mut errors);
    if !errors.is_empty() {
        return Err(BroomieError::Other(errors.join("; ")));
    }

    let policy: RepoPolicyFile = toml::from_str(&raw)
        .map_err(|e| BroomieError::Other(format!("invalid .broomie.toml schema: {e}")))?;
    if policy.version != POLICY_SCHEMA_VERSION {
        return Err(BroomieError::Other(format!(
            "unsupported .broomie.toml version {} (expected {POLICY_SCHEMA_VERSION})",
            policy.version
        )));
    }
    let system_wide_cats: Vec<_> = policy
        .allow_categories
        .iter()
        .filter(|c| {
            matches!(
                c,
                CleanerCategory::System
                    | CleanerCategory::Browser
                    | CleanerCategory::App
                    | CleanerCategory::Privacy
                    | CleanerCategory::Remnant
                    | CleanerCategory::Disk
            )
        })
        .collect();
    if !system_wide_cats.is_empty() {
        return Err(BroomieError::Other(format!(
            ".broomie.toml cannot enable system-wide categories {system_wide_cats:?}"
        )));
    }

    let effective_max_reclaim_bytes = resolve_reclaim_cap(
        policy.max_reclaim_bytes_per_run,
        policy.max_reclaim_gb_per_run,
        &mut errors,
    );
    if !errors.is_empty() {
        return Err(BroomieError::Other(errors.join("; ")));
    }

    let mut resolved_clean_paths = Vec::with_capacity(policy.clean_paths.len());
    for entry in &policy.clean_paths {
        let resolved = validate_repo_confined_pattern(&canon_root, entry, "clean_paths")
            .map_err(BroomieError::Other)?;
        resolved_clean_paths.push(resolved);
    }

    let mut resolved_excludes = Vec::with_capacity(policy.excludes.len());
    for entry in &policy.excludes {
        let resolved = validate_repo_confined_pattern(&canon_root, entry, "excludes")
            .map_err(BroomieError::Other)?;
        resolved_excludes.push(resolved.to_string_lossy().into_owned());
    }

    Ok(SandboxedRepoPolicy {
        repo_root: canon_root,
        policy_path: canon_policy,
        policy,
        resolved_clean_paths,
        resolved_excludes,
        effective_max_reclaim_bytes,
    })
}

/// Validates either a machine `policy.toml` (`repo_root == None`) or a sandboxed `.broomie.toml`
/// (`repo_root == Some(root)` or filename `.broomie.toml`).
#[must_use]
pub fn validate_policy_file(path: &Path, repo_root: Option<&Path>) -> PolicyValidationReport {
    let is_repo_scope =
        repo_root.is_some() || path.file_name().and_then(|n| n.to_str()) == Some(".broomie.toml");
    let scope = if is_repo_scope {
        PolicyScope::Repo
    } else {
        PolicyScope::Machine
    };

    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if scope == PolicyScope::Repo {
        let root_buf = repo_root
            .map(Path::to_path_buf)
            .or_else(|| path.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        match load_repo_policy_from_file(&root_buf, path) {
            Ok(sandboxed) => {
                let effective_categories = compute_effective_categories(
                    &sandboxed.policy.allow_categories,
                    &sandboxed.policy.deny_categories,
                    &mut warnings,
                );
                if sandboxed.policy.clean_paths.is_empty() {
                    warnings.push(
                        "repo policy defines no explicit clean_paths; only repo-scoped DevProject/AiAgent cleaners apply"
                            .to_string(),
                    );
                }
                let effective = PolicyEffectiveSummary {
                    version: sandboxed.policy.version,
                    risk_ceiling: sandboxed.policy.risk_ceiling,
                    allow_categories: sandboxed.policy.allow_categories,
                    deny_categories: sandboxed.policy.deny_categories,
                    effective_categories,
                    min_age_days: sandboxed.policy.min_age_days,
                    keep_latest_sdk_count: None,
                    excludes: sandboxed.resolved_excludes,
                    max_reclaim_bytes_per_run: sandboxed.effective_max_reclaim_bytes,
                    scoped_paths: sandboxed
                        .resolved_clean_paths
                        .into_iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect(),
                };
                return PolicyValidationReport {
                    valid: true,
                    scope,
                    path: path.to_path_buf(),
                    errors,
                    warnings,
                    effective: Some(effective),
                };
            }
            Err(err) => {
                errors.push(err.to_string());
                return PolicyValidationReport {
                    valid: false,
                    scope,
                    path: path.to_path_buf(),
                    errors,
                    warnings,
                    effective: None,
                };
            }
        }
    }

    let raw = match read_bounded_non_symlink_toml(path) {
        Ok(s) => s,
        Err(err) => {
            errors.push(err);
            return PolicyValidationReport {
                valid: false,
                scope,
                path: path.to_path_buf(),
                errors,
                warnings,
                effective: None,
            };
        }
    };
    let val: toml::Value = match toml::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            errors.push(format!("invalid policy TOML: {err}"));
            return PolicyValidationReport {
                valid: false,
                scope,
                path: path.to_path_buf(),
                errors,
                warnings,
                effective: None,
            };
        }
    };
    scan_toml_for_secrets_and_high_risk(&val, "", &mut errors);

    let parsed: Result<MachinePolicyFile, _> = toml::from_str(&raw);
    let policy = match parsed {
        Ok(p) => p,
        Err(err) => {
            errors.push(format!("invalid policy.toml schema: {err}"));
            return PolicyValidationReport {
                valid: false,
                scope,
                path: path.to_path_buf(),
                errors,
                warnings,
                effective: None,
            };
        }
    };
    if policy.version != POLICY_SCHEMA_VERSION {
        errors.push(format!(
            "unsupported policy.toml version {} (expected {POLICY_SCHEMA_VERSION})",
            policy.version
        ));
    }
    if let Some(0) = policy.keep_latest_sdk_count {
        errors.push("keep_latest_sdk_count must be >= 1 when specified".to_string());
    }
    for excl in &policy.excludes {
        if excl.trim().is_empty() || excl.contains('\0') {
            errors.push("excludes contains empty or NUL entry".to_string());
        }
    }
    for ap in &policy.allowed_paths {
        if ap.trim().is_empty() || ap.contains('\0') {
            errors.push("allowed_paths contains empty or NUL entry".to_string());
        } else if ap.contains("..") {
            errors.push(format!(
                "allowed_paths entry '{ap}' cannot contain '..' traversal"
            ));
        }
    }
    let max_bytes = resolve_reclaim_cap(
        policy.max_reclaim_bytes_per_run,
        policy.max_reclaim_gb_per_run,
        &mut errors,
    );
    let effective_categories = compute_effective_categories(
        &policy.allow_categories,
        &policy.deny_categories,
        &mut warnings,
    );
    if effective_categories.is_empty() {
        warnings.push("effective category allowlist is empty; no categories will run".to_string());
    }
    if policy.risk_ceiling == RiskLevel::Caution {
        warnings.push(
            "risk_ceiling = \"Caution\" enables higher-impact caches; verify excludes before automation"
                .to_string(),
        );
    }

    let valid = errors.is_empty();
    let effective = valid.then_some(PolicyEffectiveSummary {
        version: policy.version,
        risk_ceiling: policy.risk_ceiling,
        allow_categories: policy.allow_categories,
        deny_categories: policy.deny_categories,
        effective_categories,
        min_age_days: policy.min_age_days,
        keep_latest_sdk_count: policy.keep_latest_sdk_count,
        excludes: policy.excludes,
        max_reclaim_bytes_per_run: max_bytes,
        scoped_paths: policy.allowed_paths,
    });

    PolicyValidationReport {
        valid,
        scope,
        path: path.to_path_buf(),
        errors,
        warnings,
        effective,
    }
}

/// Computes a structured diff between a `policy.toml` / `.broomie.toml` file and `active_config`.
pub fn diff_policy_against_active(
    path: &Path,
    repo_root: Option<&Path>,
    active_config: &BroomieConfig,
) -> Result<PolicyDiffReport, BroomieError> {
    let validation = validate_policy_file(path, repo_root);
    if !validation.valid {
        return Err(BroomieError::Other(format!(
            "policy validation failed for '{}': {}",
            path.display(),
            validation.errors.join("; ")
        )));
    }
    let effective = validation
        .effective
        .as_ref()
        .ok_or_else(|| BroomieError::Other("missing effective policy summary".to_string()))?;

    let mut changes = Vec::new();
    let current_risk = match active_config.default_profile {
        crate::config::ScanProfile::Quick => RiskLevel::Safe,
        crate::config::ScanProfile::Dev => RiskLevel::Moderate,
        crate::config::ScanProfile::Deep => RiskLevel::Caution,
    };
    if current_risk != effective.risk_ceiling {
        changes.push(PolicyDiffEntry {
            field: "risk_ceiling".to_string(),
            current_value: format!("{current_risk:?}"),
            proposed_value: format!("{:?}", effective.risk_ceiling),
        });
    }
    if let Some(min_age) = effective.min_age_days
        && min_age != active_config.idle_days
    {
        changes.push(PolicyDiffEntry {
            field: "min_age_days".to_string(),
            current_value: active_config.idle_days.to_string(),
            proposed_value: min_age.to_string(),
        });
    }
    if let Some(keep_n) = effective.keep_latest_sdk_count
        && keep_n != active_config.keep_latest_sdk_count
    {
        changes.push(PolicyDiffEntry {
            field: "keep_latest_sdk_count".to_string(),
            current_value: active_config.keep_latest_sdk_count.to_string(),
            proposed_value: keep_n.to_string(),
        });
    }
    if effective.excludes != active_config.excludes {
        changes.push(PolicyDiffEntry {
            field: "excludes".to_string(),
            current_value: format!("{:?}", active_config.excludes),
            proposed_value: format!("{:?}", effective.excludes),
        });
    }
    if !effective.allow_categories.is_empty() || !effective.deny_categories.is_empty() {
        let cur_cats: Vec<String> = ALL_CATEGORIES.iter().map(|c| format!("{c:?}")).collect();
        let new_cats: Vec<String> = effective
            .effective_categories
            .iter()
            .map(|c| format!("{c:?}"))
            .collect();
        if cur_cats != new_cats {
            changes.push(PolicyDiffEntry {
                field: "effective_categories".to_string(),
                current_value: cur_cats.join(", "),
                proposed_value: new_cats.join(", "),
            });
        }
    }
    if let Some(cap) = effective.max_reclaim_bytes_per_run {
        changes.push(PolicyDiffEntry {
            field: "max_reclaim_bytes_per_run".to_string(),
            current_value: "unbounded".to_string(),
            proposed_value: cap.to_string(),
        });
    }
    if !effective.scoped_paths.is_empty() {
        changes.push(PolicyDiffEntry {
            field: "scoped_paths".to_string(),
            current_value: "unscoped".to_string(),
            proposed_value: effective.scoped_paths.join(", "),
        });
    }

    Ok(PolicyDiffReport {
        path: path.to_path_buf(),
        scope: validation.scope,
        has_changes: !changes.is_empty(),
        changes,
        validation,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn machine_policy_rejects_secrets_and_high_risk_fail_closed() {
        let tmp = TempDir::new().unwrap();
        let secret_policy = tmp.path().join("policy_secret.toml");
        std::fs::write(
            &secret_policy,
            "version = 1\nrisk_ceiling = \"Safe\"\napi_token = \"ghp_secret123\"\n",
        )
        .unwrap();
        let rep = validate_policy_file(&secret_policy, None);
        assert!(!rep.valid);
        assert!(rep.errors.iter().any(|e| e.contains("secret-free")));

        let hr_policy = tmp.path().join("policy_hr.toml");
        std::fs::write(&hr_policy, "version = 1\nrisk_ceiling = \"HighRisk\"\n").unwrap();
        let rep_hr = validate_policy_file(&hr_policy, None);
        assert!(!rep_hr.valid);
    }

    #[test]
    fn repo_policy_confines_paths_inside_repo_root_and_rejects_escapes() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(repo.join("target")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let policy_path = repo.join(".broomie.toml");
        std::fs::write(
            &policy_path,
            r#"
version = 1
risk_ceiling = "Safe"
allow_categories = ["DevProject"]
clean_paths = ["target", "dist/**"]
excludes = ["target/keep/**"]
min_age_days = 7
max_reclaim_gb_per_run = 2.0
"#,
        )
        .unwrap();

        let loaded = load_repo_policy(&repo).expect("valid sandboxed repo policy");
        assert_eq!(loaded.resolved_clean_paths.len(), 2);
        assert_eq!(
            loaded.effective_max_reclaim_bytes,
            Some(2 * 1024 * 1024 * 1024)
        );

        // Traversal rejection
        std::fs::write(
            &policy_path,
            "version = 1\nclean_paths = [\"../outside\"]\n",
        )
        .unwrap();
        assert!(load_repo_policy(&repo).is_err());

        // Absolute path rejection
        std::fs::write(&policy_path, "version = 1\nclean_paths = [\"/etc\"]\n").unwrap();
        assert!(load_repo_policy(&repo).is_err());

        // Symlink escape rejection
        #[cfg(unix)]
        {
            let link = repo.join("escape_link");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            std::fs::write(
                &policy_path,
                "version = 1\nclean_paths = [\"escape_link/sub\"]\n",
            )
            .unwrap();
            assert!(load_repo_policy(&repo).is_err());
        }
    }

    #[test]
    fn diff_policy_against_active_reports_effective_deltas() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("policy.toml");
        std::fs::write(
            &p,
            r#"
version = 1
risk_ceiling = "Moderate"
deny_categories = ["Privacy"]
min_age_days = 30
keep_latest_sdk_count = 3
excludes = ["~/.cache/keep"]
max_reclaim_bytes_per_run = 1048576
"#,
        )
        .unwrap();
        let active = BroomieConfig::default();
        let diff = diff_policy_against_active(&p, None, &active).unwrap();
        assert!(diff.has_changes);
        assert!(diff.changes.iter().any(|c| c.field == "risk_ceiling"));
        assert!(diff.changes.iter().any(|c| c.field == "min_age_days"));
        assert!(
            diff.changes
                .iter()
                .any(|c| c.field == "effective_categories")
        );
    }
}
