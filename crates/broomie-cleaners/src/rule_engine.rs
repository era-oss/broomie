use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{OsKind, PlatformProfile, StandardPaths, SupportStatus};
use include_dir::{Dir, include_dir};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, list_processes_blocking_safe,
    make_item_id, matching_process_pids, measure_path, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

static BROWSER_RULES_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../rules/browsers");
static APP_RULES_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../rules/apps");
static AGENT_CACHES_TOML: &str = include_str!("../../../rules/agents/caches.toml");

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

/// Loads all built-in embedded rules (`rules/browsers/*`, `rules/apps/*`, `rules/agents/caches.toml`)
/// and merges user overrides/custom rules from `paths.broomie_user_rules_dir()`.
pub fn load_rules(paths: &StandardPaths) -> Result<Vec<RuleDefinition>, CleanerError> {
    let mut by_id: BTreeMap<String, RuleDefinition> = BTreeMap::new();

    for dir in [&BROWSER_RULES_DIR, &APP_RULES_DIR] {
        let mut files: Vec<_> = dir.files().collect();
        files.sort_by_key(|f| f.path());
        for file in files {
            if file.path().extension().and_then(|e| e.to_str()) != Some("toml") {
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

    let agent_caches = RuleDefinition::from_toml_str(AGENT_CACHES_TOML)?;
    by_id.insert(agent_caches.id.clone(), agent_caches);

    let user_dir = paths.broomie_user_rules_dir();
    if user_dir.is_dir() {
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
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("toml") {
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

        let active_pids = if self.rule.process_names.is_empty() {
            Vec::new()
        } else {
            let procs = list_processes_blocking_safe(ctx.inspector)?;
            matching_process_pids(&procs, &self.rule.process_names)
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
                        if is_excluded(&path, &excludes) {
                            continue;
                        }

                        let (size_bytes, file_count) = measure_path(&path, &cancel_bg)?;
                        if size_bytes == 0 && file_count == 0 {
                            continue;
                        }

                        total_files = total_files.saturating_add(file_count);
                        total_bytes = total_bytes.saturating_add(size_bytes);

                        let selected_by_default =
                            active_pids.is_empty() && target_risk == RiskLevel::Safe;
                        let mut notes = target.notes.clone();
                        if !active_pids.is_empty() {
                            let guard_note = format!(
                                "Active process guard: {} running process(es) detected",
                                active_pids.len()
                            );
                            notes = Some(match notes {
                                Some(existing) => format!("{existing}; {guard_note}"),
                                None => guard_note,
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
                            active_pids: active_pids.clone(),
                            activity: None,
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
