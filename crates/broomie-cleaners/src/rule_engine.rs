use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use broomie_platform::{OsKind, PlatformProfile, StandardPaths, SupportStatus};
use globset::{Glob, GlobMatcher, GlobSet, GlobSetBuilder};
use include_dir::{Dir, include_dir};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel_and_cache, has_glob_meta, is_excluded,
    is_protected_cleaner_target, is_symlink_or_reparse_point, list_processes_blocking_safe,
    make_item_id, matching_process_pids, measure_dir_if_safe_for_clean, run_blocking_scan,
    run_walk_with_serial_fallback, shared_protected_scan_context,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

fn is_false(b: &bool) -> bool {
    !*b
}

static BROWSER_RULES_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../rules/browsers");
static APP_RULES_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../rules/apps");
static AGENT_RULES_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../rules/agents");

/// Declarative TOML rule definition for browser, app, or agent cache cleaners.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleDefinition {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: CleanerCategory,
    pub risk: RiskLevel,
    #[serde(default)]
    pub os: Vec<String>,
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub targets: Vec<RuleTarget>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detect_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect_os: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detect_registry: Vec<String>,
}

/// Individual cleanable target group within a [`RuleDefinition`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleTarget {
    pub label: String,
    #[serde(default)]
    pub paths: Vec<String>,
    pub risk: Option<RiskLevel>,
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excludes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_names: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub files_only: bool,
}

impl RuleDefinition {
    /// Parses and validates a rule definition from TOML text.
    pub fn from_toml_str(content: &str) -> Result<Self, CleanerError> {
        let rule: Self = toml::from_str(content)?;
        if rule.id.trim().is_empty() {
            return Err(CleanerError::InvalidRule("rule id cannot be empty".into()));
        }
        if rule.name.trim().is_empty() {
            return Err(CleanerError::InvalidRule(format!(
                "rule '{}' name cannot be empty",
                rule.id
            )));
        }
        Ok(rule)
    }

    fn matches_os(&self, profile: &PlatformProfile) -> bool {
        if self.os.is_empty() {
            return true;
        }
        let host = match &profile.os {
            OsKind::Linux(_) => "linux",
            OsKind::MacOs { .. } => "macos",
            OsKind::Windows { .. } => "windows",
        };
        self.os.iter().any(|o| o.eq_ignore_ascii_case(host))
    }
}

/// Returns `true` for non-cleaner metadata TOML files (e.g. `broomie-monitor` /
/// `broomie-analyzer` / `broomie-core` datasets) placed under `rules/` or user rules directories.
fn is_non_cleaner_metadata_toml(path: &Path) -> bool {
    if matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some(
            "signatures.toml"
                | "pricing.toml"
                | "mcp_poisoning.toml"
                | "app_blueprints.toml"
                | "explainer.toml"
                | "pup_signatures.toml"
                | "triggers.toml"
                | "carving_rules.toml"
        )
    ) {
        return true;
    }

    let mut comps = path.components().peekable();
    while let Some(comp) = comps.next() {
        if let Component::Normal(seg) = comp
            && seg == "rules"
            && let Some(Component::Normal(next)) = comps.peek()
            && *next == "data"
        {
            return true;
        }
    }
    false
}

fn collect_embedded_rule_files<'a>(dir: &'a Dir<'a>, out: &mut Vec<&'a include_dir::File<'a>>) {
    for file in dir.files() {
        if file.path().extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        if file
            .path()
            .components()
            .any(|c| matches!(c, Component::Normal(s) if s == "data"))
            || is_non_cleaner_metadata_toml(file.path())
        {
            continue;
        }
        out.push(file);
    }
    for sub in dir.dirs() {
        if sub.path().file_name().and_then(|n| n.to_str()) == Some("data") {
            continue;
        }
        collect_embedded_rule_files(sub, out);
    }
}

/// Loads all built-in embedded rules (`rules/browsers/*`, `rules/apps/*`, `rules/agents/*`)
/// and merges user overrides/custom rules from `paths.broomie_user_rules_dir()`.
pub fn load_rules(paths: &StandardPaths) -> Result<Vec<RuleDefinition>, CleanerError> {
    let mut by_id: BTreeMap<String, RuleDefinition> = BTreeMap::new();

    for dir in [&BROWSER_RULES_DIR, &APP_RULES_DIR, &AGENT_RULES_DIR] {
        let mut files = Vec::new();
        collect_embedded_rule_files(dir, &mut files);
        files.sort_by_key(|f| f.path());
        for file in files {
            let content = file.contents_utf8().ok_or_else(|| {
                CleanerError::InvalidRule(format!(
                    "embedded rule {} is not valid UTF-8",
                    file.path().display()
                ))
            })?;
            let rule = RuleDefinition::from_toml_str(content)?;
            by_id.insert(rule.id.clone(), rule);
        }
    }

    load_installed_winapp2_rules(paths, &mut by_id);

    let user_dir = paths.broomie_user_rules_dir();
    if std::fs::symlink_metadata(&user_dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
        let mut user_files = collect_user_rule_toml_files(&user_dir)?;
        user_files.sort();

        for path in user_files {
            let content = match std::fs::read_to_string(&path) {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "skipping unreadable user rule TOML file"
                    );
                    continue;
                }
            };
            let mut rule = match RuleDefinition::from_toml_str(&content) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "skipping malformed user rule TOML file"
                    );
                    continue;
                }
            };
            let is_empty_override = rule.targets.is_empty() && by_id.contains_key(&rule.id);
            if is_empty_override {
                rule.disabled = true;
            }
            if let Err(reason) = crate::cleanerml::lint_rule_definition(&rule) {
                tracing::warn!(
                    rule_id = %rule.id,
                    path = %path.display(),
                    reason = %reason,
                    "skipping unsafe user rule that failed static safety linting"
                );
                continue;
            }
            crate::cleanerml::apply_high_blast_radius_downgrade(&mut rule);
            tracing::debug!(rule_id = %rule.id, path = %path.display(), "loaded user rule override");
            by_id.insert(rule.id.clone(), rule);
        }
    }

    Ok(by_id.into_values().collect())
}

const MAX_WINAPP2_PACK_BYTES: u64 = 32 * 1024 * 1024;

fn load_installed_winapp2_rules(
    paths: &StandardPaths,
    by_id: &mut BTreeMap<String, RuleDefinition>,
) {
    let winapp2_path = paths.data_dir.join("data").join("Winapp2.ini");
    let Ok(meta) = std::fs::symlink_metadata(&winapp2_path) else {
        return;
    };
    if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        tracing::warn!(
            path = %winapp2_path.display(),
            "skipping Winapp2.ini pack because path is a symlink, reparse point, or non-file"
        );
        return;
    }
    if meta.len() > MAX_WINAPP2_PACK_BYTES {
        tracing::warn!(
            path = %winapp2_path.display(),
            size_bytes = meta.len(),
            max_bytes = MAX_WINAPP2_PACK_BYTES,
            "skipping oversized Winapp2.ini pack"
        );
        return;
    }
    let ini_content = match std::fs::read_to_string(&winapp2_path) {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(
                path = %winapp2_path.display(),
                error = %err,
                "skipping unreadable Winapp2.ini pack"
            );
            return;
        }
    };

    let report = crate::winapp2::transpile_winapp2_ini("Winapp2.ini", &ini_content);
    if report.skipped_regkeys_count > 0 {
        tracing::debug!(
            skipped_regkeys = report.skipped_regkeys_count,
            "ignored Winapp2 RegKey# entries to preserve Broomie's zero-registry-key invariant"
        );
    }

    for mut rule in report.imported_rules {
        if by_id.contains_key(&rule.id) {
            tracing::debug!(
                rule_id = %rule.id,
                "skipping Winapp2 rule that collides with a built-in rule id"
            );
            continue;
        }
        if let Err(reason) = crate::cleanerml::lint_rule_definition(&rule) {
            tracing::warn!(
                rule_id = %rule.id,
                reason = %reason,
                "skipping Winapp2 rule that failed static safety linting"
            );
            continue;
        }
        crate::cleanerml::apply_high_blast_radius_downgrade(&mut rule);
        by_id.insert(rule.id.clone(), rule);
    }
}

fn collect_user_rule_toml_files(root: &Path) -> Result<Vec<PathBuf>, CleanerError> {
    let mut files = Vec::new();
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return Ok(files);
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Ok(files);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) == Some("data") {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("toml") {
                if is_non_cleaner_metadata_toml(&path) {
                    continue;
                }
                files.push(path);
            }
        }
    }
    Ok(files)
}

fn is_safe_expanded_rule_path(raw_template: &str, expanded: &Path) -> bool {
    let normalized = raw_template.trim().replace('\\', "/");
    if normalized.split('/').any(|seg| seg == "..") {
        return false;
    }
    if !expanded.is_absolute() {
        return false;
    }
    !expanded
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

struct PrecompiledRuleGlobs {
    rule: RuleDefinition,
    #[allow(dead_code)]
    glob_set: GlobSet,
    segment_matchers: HashMap<String, GlobMatcher>,
}

impl PrecompiledRuleGlobs {
    fn compile(rule: RuleDefinition) -> Self {
        let mut set_builder = GlobSetBuilder::new();
        let mut segment_matchers = HashMap::new();

        for target in &rule.targets {
            for template in &target.paths {
                let norm = template.trim().replace('\\', "/");
                if has_glob_meta(&norm)
                    && let Ok(glob) = Glob::new(&norm)
                {
                    set_builder.add(glob);
                }
                for seg in norm.split('/') {
                    if !seg.is_empty()
                        && has_glob_meta(seg)
                        && !segment_matchers.contains_key(seg)
                        && let Ok(glob) = Glob::new(seg)
                    {
                        segment_matchers.insert(seg.to_string(), glob.compile_matcher());
                    }
                }
            }
        }

        let glob_set = set_builder.build().unwrap_or_else(|_| GlobSet::empty());
        Self {
            rule,
            glob_set,
            segment_matchers,
        }
    }
}

/// [`CleanerModule`] backed by a declarative [`RuleDefinition`].
pub struct RuleCleaner {
    compiled: Arc<PrecompiledRuleGlobs>,
}

impl RuleCleaner {
    /// Creates a new rule-driven cleaner module, precompiling its glob matchers.
    pub fn new(rule: RuleDefinition) -> Self {
        Self {
            compiled: Arc::new(PrecompiledRuleGlobs::compile(rule)),
        }
    }

    /// Returns the underlying rule definition.
    pub fn rule(&self) -> &RuleDefinition {
        &self.compiled.rule
    }
}

#[async_trait]
impl CleanerModule for RuleCleaner {
    fn is_rule_cleaner(&self) -> bool {
        true
    }

    fn meta(&self) -> CleanerMeta {
        let rule = &self.compiled.rule;
        CleanerMeta {
            id: rule.id.clone(),
            name: rule.name.clone(),
            description: rule.description.clone(),
            category: rule.category,
            risk: rule.risk,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        let rule = &self.compiled.rule;
        if rule.disabled {
            return SupportStatus::Unavailable {
                reason: "Disabled by user rule".to_string(),
            };
        }
        if !rule.matches_os(profile) {
            return SupportStatus::Unavailable {
                reason: format!("Rule '{}' targets {:?}", rule.id, rule.os),
            };
        }
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let rule_ref = &self.compiled.rule;
        if let Some(detect_os) = rule_ref.detect_os.as_deref()
            && !matches_winapp2_detect_os(detect_os, ctx.profile)
        {
            return Ok(Vec::new());
        }

        let need_procs = !rule_ref.process_names.is_empty()
            || rule_ref.targets.iter().any(|t| !t.process_names.is_empty())
            || rule_ref.category == CleanerCategory::Browser;
        let (all_procs, live_pids): (Vec<broomie_platform::ProcessInfo>, HashSet<u32>) =
            if !need_procs {
                (Vec::new(), HashSet::new())
            } else {
                let procs = list_processes_blocking_safe(ctx.inspector)?;
                let live = procs.iter().map(|p| p.pid).collect();
                (procs, live)
            };

        let compiled = Arc::clone(&self.compiled);
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let rule = &compiled.rule;
            if !rule_detect_gates_satisfied(rule, &paths, &cancel_bg)? {
                return Ok((Vec::new(), 0, 0));
            }
            let protected_ctx = shared_protected_scan_context(&paths);
            let mut seen_paths: Vec<PathBuf> = Vec::new();
            let mut items = Vec::new();
            let mut total_files: u64 = 0;
            let mut total_bytes: u64 = 0;

            for target in &rule.targets {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }

                let effective_proc_names: &[String] = if target.process_names.is_empty() {
                    &rule.process_names
                } else {
                    &target.process_names
                };
                let target_active_pids = if effective_proc_names.is_empty() {
                    Vec::new()
                } else {
                    matching_process_pids(&all_procs, effective_proc_names)
                };

                let target_risk = target.risk.unwrap_or(rule.risk);
                let mut target_excludes = excludes.clone();
                for raw_ex in &target.excludes {
                    if let Some(expanded_ex) = expand_rule_template(&paths, raw_ex) {
                        target_excludes.push(expanded_ex.to_string_lossy().into_owned());
                    } else if !raw_ex.trim().is_empty() {
                        target_excludes.push(raw_ex.trim().to_string());
                    }
                }

                for template in &target.paths {
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }

                    let Some(expanded) = expand_rule_template(&paths, template) else {
                        continue;
                    };
                    if !is_safe_expanded_rule_path(template, &expanded) {
                        tracing::warn!(
                            rule_id = %rule.id,
                            template = %template,
                            "skipping unsafe relative or parent-traversal rule path"
                        );
                        continue;
                    }
                    let mut matched_paths = match expand_glob_path_with_cancel_and_cache(
                        &expanded,
                        &cancel_bg,
                        Some(&compiled.segment_matchers),
                    ) {
                        Ok(paths) => paths,
                        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                        Err(CleanerError::Glob(err)) => {
                            tracing::warn!(
                                rule_id = %rule.id,
                                template = %template,
                                error = %err,
                                "skipping rule target with invalid glob pattern"
                            );
                            continue;
                        }
                        Err(err) => return Err(err),
                    };
                    matched_paths.sort();

                    for matched in matched_paths {
                        if cancel_bg.is_cancelled() {
                            return Err(CleanerError::Cancelled);
                        }
                        if target.files_only {
                            let Ok(meta) = std::fs::symlink_metadata(&matched) else {
                                continue;
                            };
                            if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                                continue;
                            }
                        }
                        if is_excluded(&matched, &target_excludes) {
                            continue;
                        }

                        let candidate_paths = if target_excludes.is_empty() {
                            vec![matched]
                        } else {
                            expand_dir_honoring_excludes(&matched, &target_excludes, &cancel_bg)?
                        };

                        for path in candidate_paths {
                            if cancel_bg.is_cancelled() {
                                return Err(CleanerError::Cancelled);
                            }
                            if seen_paths
                                .iter()
                                .any(|s| path == *s || path.starts_with(s) || s.starts_with(&path))
                            {
                                continue;
                            }
                            if is_excluded(&path, &target_excludes)
                                || is_protected_cleaner_target(&path)
                                || is_shared_temp_entry_unowned(&path)
                            {
                                continue;
                            }
                            if rule.category == CleanerCategory::Browser
                                && std::fs::symlink_metadata(path.join("SingletonLock")).is_ok()
                            {
                                tracing::debug!(
                                    rule_id = %rule.id,
                                    path = %path.display(),
                                    "skipping directory directly containing Chromium SingletonLock"
                                );
                                continue;
                            }

                            let Some((size_bytes, file_count)) =
                                measure_dir_if_safe_for_clean(&path, &protected_ctx, &cancel_bg)?
                            else {
                                continue;
                            };
                            if size_bytes == 0 && file_count == 0 {
                                continue;
                            }

                            seen_paths.push(path.clone());
                            total_files = total_files.saturating_add(file_count);
                            total_bytes = total_bytes.saturating_add(size_bytes);

                            let mut item_active_pids = target_active_pids.clone();
                            let mut singleton_lock_guard = false;
                            if rule.category == CleanerCategory::Browser {
                                let (lock_pids, opaque_lock) =
                                    check_chromium_singleton_lock(&path, &paths, &live_pids);
                                for pid in lock_pids {
                                    if !item_active_pids.contains(&pid) {
                                        item_active_pids.push(pid);
                                    }
                                }
                                item_active_pids.sort_unstable();
                                singleton_lock_guard = opaque_lock;
                            }

                            let selected_by_default = item_active_pids.is_empty()
                                && !singleton_lock_guard
                                && target_risk == RiskLevel::Safe;
                            let mut notes = target.notes.clone();
                            if !item_active_pids.is_empty() {
                                let guard_note = format!(
                                    "Active process guard: {} running process(es) detected",
                                    item_active_pids.len()
                                );
                                notes = Some(match notes {
                                    Some(existing) => format!("{existing}; {guard_note}"),
                                    None => guard_note,
                                });
                            } else if singleton_lock_guard {
                                let lock_note = "Active Chromium SingletonLock guard detected";
                                notes = Some(match notes {
                                    Some(existing) => format!("{existing}; {lock_note}"),
                                    None => lock_note.to_string(),
                                });
                            }

                            let suffix = path.to_string_lossy();
                            let allowed_root = path.parent().map(PathBuf::from);
                            items.push(CleanItem {
                                id: make_item_id(&rule.id, &suffix),
                                cleaner_id: rule.id.clone(),
                                label: target.label.clone(),
                                path,
                                allowed_root,
                                size_bytes,
                                file_count,
                                category: rule.category,
                                risk: target_risk,
                                method: CleanMethod::FileDelete,
                                selected_by_default,
                                requires_elevation: None,
                                active_pids: item_active_pids,
                                activity: None,
                                guard_process_names: effective_proc_names.to_vec(),
                                guard_app_label: Some(rule.name.clone()),
                                notes,
                            });
                        }
                    }
                }
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, &self.compiled.rule.id, total_files, total_bytes);
        }

        Ok(items)
    }
}

pub(crate) fn check_chromium_singleton_lock(
    target_path: &Path,
    paths: &StandardPaths,
    live_pids: &HashSet<u32>,
) -> (Vec<u32>, bool) {
    let mut probe_dirs: Vec<PathBuf> = Vec::new();

    // Check up to 4 ancestor directories of `target_path` (stopping before $HOME).
    let mut cur = target_path.parent();
    for _ in 0..4 {
        let Some(dir) = cur else {
            break;
        };
        if dir == paths.home || dir.parent().is_none() {
            break;
        }
        probe_dirs.push(dir.to_path_buf());
        cur = dir.parent();
    }

    // If `target_path` is in `$XDG_CACHE_HOME/<browser>/...`, also check the matching
    // `$XDG_CONFIG_HOME/<browser>/SingletonLock` directory on Linux.
    if let (Some(cache_root), Some(config_root)) = (
        paths.expand_template("$XDG_CACHE_HOME"),
        paths.expand_template("$XDG_CONFIG_HOME"),
    ) && let Ok(rel) = target_path.strip_prefix(&cache_root)
    {
        let mapped = config_root.join(rel);
        let mut mcur = mapped.parent();
        for _ in 0..4 {
            let Some(dir) = mcur else {
                break;
            };
            if dir == config_root || dir == paths.home {
                break;
            }
            probe_dirs.push(dir.to_path_buf());
            mcur = dir.parent();
        }
    }

    let mut matched_pids = Vec::new();
    let mut opaque_lock = false;

    for dir in probe_dirs {
        let lock_path = dir.join("SingletonLock");
        if std::fs::symlink_metadata(&lock_path).is_err() {
            continue;
        }
        match std::fs::read_link(&lock_path) {
            Ok(link_target) => {
                let text = link_target.to_string_lossy();
                if let Some((_, pid_str)) = text.rsplit_once('-')
                    && let Ok(pid) = pid_str.trim().parse::<u32>()
                {
                    if live_pids.contains(&pid) && !matched_pids.contains(&pid) {
                        matched_pids.push(pid);
                    }
                } else {
                    opaque_lock = true;
                }
            }
            Err(_) => {
                opaque_lock = true;
            }
        }
    }

    (matched_pids, opaque_lock)
}

const WINDOWS_SYSTEM_PREFIX_SPECS: &[(&str, &[&str], &str)] = &[
    ("%PROGRAMDATA%", &["ProgramData"], "ProgramData"),
    ("%PROGRAMFILES%", &["ProgramFiles"], "Program Files"),
    (
        "%PROGRAMFILES(X86)%",
        &["ProgramFiles(x86)"],
        "Program Files (x86)",
    ),
    ("%WINDIR%", &["WINDIR", "SystemRoot"], "Windows"),
];

fn expand_windows_system_rule_template_with_lookup(
    paths: &StandardPaths,
    template: &str,
    windows_mode: bool,
    env_lookup: &dyn Fn(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return None;
    }
    let norm = trimmed.replace('\\', "/");
    let upper = norm.to_ascii_uppercase();

    for &(token, env_keys, default_subdir) in WINDOWS_SYSTEM_PREFIX_SPECS {
        let with_slash = format!("{token}/");
        if upper == token || upper.starts_with(&with_slash) {
            if !windows_mode {
                return None;
            }
            let base = env_keys
                .iter()
                .find_map(|key| env_lookup(key).filter(|v| !v.is_empty()))
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let sys_drive = env_lookup("SystemDrive")
                        .map(|v| v.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "C:".to_string());
                    PathBuf::from(format!(
                        "{}\\{default_subdir}",
                        sys_drive.trim_end_matches(['\\', '/'])
                    ))
                });
            let rest = &norm[token.len()..];
            let replaced = format!("{}{rest}", base.to_string_lossy().replace('\\', "/"));
            return paths.expand_template(&replaced);
        }
    }

    paths.expand_template(trimmed)
}

fn expand_rule_template(paths: &StandardPaths, template: &str) -> Option<PathBuf> {
    expand_windows_system_rule_template_with_lookup(paths, template, cfg!(windows), &|key| {
        std::env::var_os(key)
    })
}

fn dir_has_excluded_descendant(
    dir: &Path,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<bool, CleanerError> {
    run_walk_with_serial_fallback(dir, |walker| {
        for entry_res in walker {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(err) => {
                    if err.is_busy() {
                        return Err(CleanerError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            err.to_string(),
                        )));
                    }
                    // Fail closed: if any child cannot be traversed, do not emit the parent directory blindly.
                    return Ok(true);
                }
            };
            if entry.depth() == 0 {
                continue;
            }
            if is_excluded(&entry.path(), excludes) {
                return Ok(true);
            }
        }
        Ok(false)
    })
}

fn expand_dir_honoring_excludes(
    path: &Path,
    excludes: &[String],
    cancel: &CancellationToken,
) -> Result<Vec<PathBuf>, CleanerError> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(Vec::new());
    };
    if is_symlink_or_reparse_point(&meta) {
        return Ok(Vec::new());
    }
    if !meta.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !dir_has_excluded_descendant(path, excludes, cancel)? {
        return Ok(vec![path.to_path_buf()]);
    }

    let mut safe_targets = Vec::new();
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            if is_excluded(&child, excludes) {
                continue;
            }
            let Ok(cmeta) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            if is_symlink_or_reparse_point(&cmeta) {
                continue;
            }
            if cmeta.is_dir() {
                if dir_has_excluded_descendant(&child, excludes, cancel)? {
                    stack.push(child);
                } else {
                    safe_targets.push(child);
                }
            } else if cmeta.is_file() {
                safe_targets.push(child);
            }
        }
    }
    safe_targets.sort();
    Ok(safe_targets)
}

fn is_shared_temp_entry_unowned(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Some(parent) = path.parent() else {
            return false;
        };
        let norm_parent = crate::fs_util::normalize_lexical_path(parent);
        let is_shared_temp = matches!(
            norm_parent.to_string_lossy().as_ref(),
            "/tmp" | "/var/tmp" | "/private/tmp" | "/private/var/tmp"
        );
        if !is_shared_temp {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return true;
        };
        if meta.file_type().is_symlink() {
            return true;
        }
        meta.uid() != nix::unistd::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn parse_winapp2_ver_pair(raw: &str) -> Option<(u32, u32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('.');
    let maj: u32 = parts.next()?.parse().ok()?;
    let min: u32 = parts.next().unwrap_or("0").parse().ok()?;
    Some((maj, min))
}

fn windows_host_version_pair(build: &str) -> (u32, u32) {
    let trimmed = build.trim();
    let dots: Vec<&str> = trimmed.split('.').collect();
    if dots.len() >= 3
        && let (Ok(maj), Ok(min), Ok(bld)) = (
            dots[0].parse::<u32>(),
            dots[1].parse::<u32>(),
            dots[2].parse::<u32>(),
        )
    {
        if maj == 10 && bld >= 22_000 {
            return (11, 0);
        }
        return (maj, min);
    }
    if let Ok(bld) = trimmed.parse::<u32>() {
        if bld >= 22_000 {
            return (11, 0);
        }
        if bld >= 10_240 {
            return (10, 0);
        }
        if bld >= 9600 {
            return (6, 3);
        }
        if bld >= 9200 {
            return (6, 2);
        }
        if bld >= 7600 {
            return (6, 1);
        }
        if bld >= 6000 {
            return (6, 0);
        }
        return (5, 1);
    }
    if let Some(pair) = parse_winapp2_ver_pair(trimmed) {
        return pair;
    }
    (10, 0)
}

fn matches_winapp2_detect_os(spec: &str, profile: &PlatformProfile) -> bool {
    let OsKind::Windows { build } = &profile.os else {
        return false;
    };
    let host_ver = windows_host_version_pair(build);
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return true;
    }
    let (min_raw, max_raw) = trimmed.split_once('|').unwrap_or((trimmed, ""));
    if !min_raw.trim().is_empty() {
        let Some(min_ver) = parse_winapp2_ver_pair(min_raw) else {
            return false;
        };
        if host_ver < min_ver {
            return false;
        }
    }
    if !max_raw.trim().is_empty() {
        let Some(max_ver) = parse_winapp2_ver_pair(max_raw) else {
            return false;
        };
        if host_ver > max_ver {
            return false;
        }
    }
    true
}

fn rule_detect_gates_satisfied(
    rule: &RuleDefinition,
    paths: &StandardPaths,
    cancel: &CancellationToken,
) -> Result<bool, CleanerError> {
    if rule.detect_files.is_empty() && rule.detect_registry.is_empty() {
        return Ok(true);
    }
    for df in &rule.detect_files {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let Some(expanded) = expand_rule_template(paths, df) else {
            continue;
        };
        if !is_safe_expanded_rule_path(df, &expanded) {
            continue;
        }
        if !crate::fs_util::expand_glob_path_with_cancel(&expanded, cancel)?.is_empty() {
            return Ok(true);
        }
    }
    #[cfg(windows)]
    for reg_key in &rule.detect_registry {
        if windows_registry_key_exists(reg_key) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(windows)]
fn windows_registry_key_exists(raw_key: &str) -> bool {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ,
        RegCloseKey, RegOpenKeyExW,
    };

    let trimmed = raw_key.trim();
    let Some((hive_str, subkey)) = trimmed.split_once('\\') else {
        return false;
    };
    let hkey: HKEY = match hive_str.to_ascii_uppercase().as_str() {
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCR" | "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        _ => return false,
    };
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut opened: HKEY = std::ptr::null_mut();
    // SAFETY: `hkey` is a valid predefined Windows registry root constant, `wide` is
    // NUL-terminated UTF-16, and `opened` is a valid stack pointer closed immediately on success.
    let rc = unsafe { RegOpenKeyExW(hkey, wide.as_ptr(), 0, KEY_READ, &mut opened) };
    if rc == 0 {
        // SAFETY: `opened` was returned by `RegOpenKeyExW` with status `ERROR_SUCCESS` (0).
        unsafe {
            RegCloseKey(opened);
        }
        true
    } else {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::winapp2::verify_and_install_winapp2_pack;
    use broomie_platform::sha256_hex;

    #[test]
    fn load_rules_skips_malformed_user_toml_without_aborting_valid_or_builtin_rules() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let user_dir = paths.broomie_user_rules_dir();
        std::fs::create_dir_all(&user_dir).expect("mkdir user rules");

        std::fs::write(user_dir.join("00_corrupt.toml"), "id = [not valid toml")
            .expect("write corrupt rule");
        std::fs::write(
            user_dir.join("01_valid.toml"),
            r#"
id = "custom.valid_test"
name = "Valid Custom Test"
description = "Valid user rule alongside malformed TOML"
category = "App"
risk = "Safe"

[[targets]]
label = "Custom Cache"
paths = ["~/.cache/custom-valid-test"]
"#,
        )
        .expect("write valid rule");

        let rules = load_rules(&paths).expect("load_rules must survive malformed user TOML");
        assert!(rules.iter().any(|r| r.id == "custom.valid_test"));
        assert!(rules.len() > 40, "built-in rules must still be loaded");
    }

    #[test]
    fn load_rules_loads_installed_winapp2_pack_while_preserving_zero_regkeys_and_user_overrides() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let ini = r#"
[SampleWinapp2App *]
LangSecRef=3021
FileKey1=%LocalAppData%\SampleWinapp2App\Cache|*.tmp
RegKey1=HKCU\Software\SampleWinapp2App\Recent
"#;
        let sha = sha256_hex(ini.as_bytes());
        let installed_report = verify_and_install_winapp2_pack(&paths, ini, Some(&sha), false)
            .expect("install winapp2 pack");
        assert_eq!(installed_report.skipped_regkeys_count, 1);

        let rules = load_rules(&paths).expect("load_rules with Winapp2.ini");
        let winapp_rule = rules
            .iter()
            .find(|r| r.name == "SampleWinapp2App")
            .expect("installed Winapp2 rule must be returned by load_rules");
        assert!(
            winapp_rule.targets.iter().all(|t| !t
                .paths
                .iter()
                .any(|p| p.contains("HKCU") || p.contains("Software"))),
            "Winapp2 RegKey# entries must never be materialized into rule targets"
        );

        // User TOML override with empty targets disables the Winapp2 rule cleanly.
        let user_dir = paths.broomie_user_rules_dir();
        std::fs::create_dir_all(&user_dir).expect("mkdir user rules");
        std::fs::write(
            user_dir.join("disable_winapp.toml"),
            format!(
                "id = \"{}\"\nname = \"SampleWinapp2App\"\ndescription = \"Disable sample rule\"\ncategory = \"App\"\nrisk = \"Safe\"\n",
                winapp_rule.id
            ),
        )
        .expect("write override");
        let overridden = load_rules(&paths).expect("load_rules with override");
        let disabled_rule = overridden
            .iter()
            .find(|r| r.id == winapp_rule.id)
            .expect("overridden winapp2 rule present");
        assert!(disabled_rule.disabled);
    }

    #[test]
    fn expand_rule_template_handles_programfiles_x86_and_windir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());

        let env_lookup = |key: &str| -> Option<OsString> {
            match key {
                "ProgramFiles" => Some(OsString::from(r"D:\Apps")),
                "ProgramFiles(x86)" => Some(OsString::from(r"D:\Apps32")),
                "WINDIR" => Some(OsString::from(r"D:\WinOS")),
                _ => None,
            }
        };

        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%PROGRAMFILES%\Vendor\Cache",
                true,
                &env_lookup
            ),
            Some(PathBuf::from("D:/Apps/Vendor/Cache"))
        );
        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%ProgramFiles(x86)%\Legacy\logs",
                true,
                &env_lookup
            ),
            Some(PathBuf::from("D:/Apps32/Legacy/logs"))
        );
        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%WinDir%\Temp",
                true,
                &env_lookup
            ),
            Some(PathBuf::from("D:/WinOS/Temp"))
        );

        // Fallback via SystemDrive when ProgramFiles/WINDIR env vars are absent.
        let fallback_env = |key: &str| -> Option<OsString> {
            (key == "SystemDrive").then(|| OsString::from("E:"))
        };
        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%PROGRAMFILES%\Foo",
                true,
                &fallback_env
            ),
            Some(PathBuf::from("E:/Program Files/Foo"))
        );
        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%PROGRAMFILES(X86)%\Bar",
                true,
                &fallback_env
            ),
            Some(PathBuf::from("E:/Program Files (x86)/Bar"))
        );
        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%WINDIR%\Logs",
                true,
                &fallback_env
            ),
            Some(PathBuf::from("E:/Windows/Logs"))
        );

        // Non-Windows platforms refuse Windows-only system environment prefixes.
        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%PROGRAMFILES%\Vendor\Cache",
                false,
                &env_lookup
            ),
            None
        );
        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%PROGRAMFILES(X86)%\Legacy\logs",
                false,
                &env_lookup
            ),
            None
        );
        assert_eq!(
            expand_windows_system_rule_template_with_lookup(
                &paths,
                r"%WINDIR%\Temp",
                false,
                &env_lookup
            ),
            None
        );
    }
}
