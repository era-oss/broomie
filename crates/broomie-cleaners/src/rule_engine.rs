use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{OsKind, PlatformProfile, StandardPaths, SupportStatus};
use include_dir::{Dir, include_dir};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    list_processes_blocking_safe, make_item_id, matching_process_pids, measure_path,
    run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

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
}

/// Individual cleanable target group within a [`RuleDefinition`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTarget {
    pub label: String,
    #[serde(default)]
    pub paths: Vec<String>,
    pub risk: Option<RiskLevel>,
    pub notes: Option<String>,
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

/// Loads all built-in embedded rules (`rules/browsers/*`, `rules/apps/*`, `rules/agents/*`)
/// and merges user overrides/custom rules from `paths.broomie_user_rules_dir()`.
pub fn load_rules(paths: &StandardPaths) -> Result<Vec<RuleDefinition>, CleanerError> {
    let mut by_id: BTreeMap<String, RuleDefinition> = BTreeMap::new();

    for dir in [&BROWSER_RULES_DIR, &APP_RULES_DIR, &AGENT_RULES_DIR] {
        let mut files: Vec<_> = dir.files().collect();
        files.sort_by_key(|f| f.path());
        for file in files {
            if file.path().extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            // `signatures.toml` (at rules/ or rules/agents/) belongs to broomie-monitor.
            if file.path().file_name().and_then(|n| n.to_str()) == Some("signatures.toml") {
                continue;
            }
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

    let user_dir = paths.broomie_user_rules_dir();
    if std::fs::symlink_metadata(&user_dir).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
    {
        let mut user_files = collect_user_rule_toml_files(&user_dir)?;
        user_files.sort();

        for path in user_files {
            let content = std::fs::read_to_string(&path)?;
            let rule = RuleDefinition::from_toml_str(&content)?;
            tracing::debug!(rule_id = %rule.id, path = %path.display(), "loaded user rule override");
            by_id.insert(rule.id.clone(), rule);
        }
    }

    Ok(by_id.into_values().collect())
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
                stack.push(path);
            } else if meta.is_file() && path.extension().and_then(|e| e.to_str()) == Some("toml") {
                // `signatures.toml` (at rules/ or rules/agents/) belongs to broomie-monitor.
                if path.file_name().and_then(|n| n.to_str()) == Some("signatures.toml") {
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

/// [`CleanerModule`] backed by a declarative [`RuleDefinition`].
pub struct RuleCleaner {
    rule: RuleDefinition,
}

impl RuleCleaner {
    /// Creates a new rule-driven cleaner module.
    pub fn new(rule: RuleDefinition) -> Self {
        Self { rule }
    }

    /// Returns the underlying rule definition.
    pub fn rule(&self) -> &RuleDefinition {
        &self.rule
    }
}

#[async_trait]
impl CleanerModule for RuleCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: self.rule.id.clone(),
            name: self.rule.name.clone(),
            description: self.rule.description.clone(),
            category: self.rule.category,
            risk: self.rule.risk,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        if self.rule.disabled {
            return SupportStatus::Unavailable {
                reason: "Disabled by user rule".to_string(),
            };
        }
        if !self.rule.matches_os(profile) {
            return SupportStatus::Unavailable {
                reason: format!("Rule '{}' targets {:?}", self.rule.id, self.rule.os),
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

        let need_procs =
            !self.rule.process_names.is_empty() || self.rule.category == CleanerCategory::Browser;
        let (active_pids, live_pids): (Vec<u32>, HashSet<u32>) = if !need_procs {
            (Vec::new(), HashSet::new())
        } else {
            let procs = list_processes_blocking_safe(ctx.inspector)?;
            let matched = matching_process_pids(&procs, &self.rule.process_names);
            let live = procs.into_iter().map(|p| p.pid).collect();
            (matched, live)
        };

        let rule = self.rule.clone();
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let mut seen_paths = HashSet::new();
            let mut items = Vec::new();
            let mut total_files: u64 = 0;
            let mut total_bytes: u64 = 0;

            for target in &rule.targets {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }

                let target_risk = target.risk.unwrap_or(rule.risk);

                for template in &target.paths {
                    if cancel_bg.is_cancelled() {
                        return Err(CleanerError::Cancelled);
                    }

                    let Some(expanded) = paths.expand_template(template) else {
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
                    let matched_paths = match expand_glob_path_with_cancel(&expanded, &cancel_bg) {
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

                    for path in matched_paths {
                        if cancel_bg.is_cancelled() {
                            return Err(CleanerError::Cancelled);
                        }
                        if !seen_paths.insert(path.clone()) {
                            continue;
                        }
                        if is_excluded(&path, &excludes) || is_protected_cleaner_target(&path) {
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

                        let (size_bytes, file_count) = measure_path(&path, &cancel_bg)?;
                        if size_bytes == 0 && file_count == 0 {
                            continue;
                        }

                        total_files = total_files.saturating_add(file_count);
                        total_bytes = total_bytes.saturating_add(size_bytes);

                        let mut item_active_pids = active_pids.clone();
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
                            guard_process_names: rule.process_names.clone(),
                            guard_app_label: Some(rule.name.clone()),
                            notes,
                        });
                    }
                }
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, &self.rule.id, total_files, total_bytes);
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
