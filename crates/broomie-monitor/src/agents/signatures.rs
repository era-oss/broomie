use std::borrow::Cow;
use std::path::Path;

use broomie_platform::{ProcessInfo, StandardPaths};
use serde::{Deserialize, Serialize};

use crate::error::MonitorError;

const EMBEDDED_SIGNATURES_TOML: &str = include_str!("../../../../rules/agents/signatures.toml");

/// Functional role of an identified coding-agent or helper process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRole {
    /// Primary AI coding agent harness (e.g. `claude`, `codex`, `opencode`, `gemini`, `cursor`).
    Harness,
    /// Model Context Protocol server spawned by or serving an agent.
    McpServer,
    /// Headless browser or browser automation driver (e.g. Playwright, Chromium headless).
    HeadlessBrowser,
    /// Language Server Protocol daemon (e.g. `rust-analyzer`, `tsserver`, `gopls`).
    Lsp,
    /// Local development server spawned during agent workflows.
    DevServer,
    /// Auxiliary helper, sandbox wrapper, or PTY child process.
    Helper,
}

/// Signature rule matching a coding agent harness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessSignature {
    /// Stable harness identifier (e.g. `"claude"`, `"codex"`).
    pub id: String,
    /// Human-readable harness name.
    pub name: String,
    /// Executable or process names matched case-insensitively.
    #[serde(default)]
    pub process_names: Vec<String>,
    /// Substring patterns matched case-insensitively against command line arguments.
    #[serde(default)]
    pub cmd_patterns: Vec<String>,
}

/// Signature rule matching a coding agent helper process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperSignature {
    /// Stable helper rule identifier.
    pub id: String,
    /// Assigned [`AgentRole`].
    pub role: AgentRole,
    /// Executable or process names matched case-insensitively.
    #[serde(default)]
    pub process_names: Vec<String>,
    /// Substring patterns matched case-insensitively against command line arguments.
    #[serde(default)]
    pub cmd_patterns: Vec<String>,
    /// Optional default harness association when orphaned from parent.
    #[serde(default)]
    pub parent_harness_hint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SignaturesFile {
    #[serde(default)]
    harnesses: Vec<HarnessSignature>,
    #[serde(default)]
    helpers: Vec<HelperSignature>,
}

#[derive(Debug, Clone)]
enum CompiledCmdPattern {
    Whitespace(String),
    Flag {
        exact: String,
        eq_prefix: String,
    },
    PathOrPkg {
        pat: String,
        end_slash: String,
        mid_slash: String,
    },
    Plain {
        pat: String,
        node_modules: String,
        bin_dir: String,
    },
}

impl CompiledCmdPattern {
    fn compile(raw: &str) -> Option<Self> {
        let pat = raw.trim().to_ascii_lowercase();
        if pat.is_empty() {
            return None;
        }
        if pat.contains(char::is_whitespace) {
            return Some(Self::Whitespace(pat));
        }
        if pat.starts_with("--") {
            let eq_prefix = format!("{pat}=");
            return Some(Self::Flag {
                exact: pat,
                eq_prefix,
            });
        }
        if pat.starts_with('@') || pat.contains('/') {
            let trimmed = pat.trim_end_matches('/');
            return Some(Self::PathOrPkg {
                end_slash: format!("/{trimmed}"),
                mid_slash: format!("/{trimmed}/"),
                pat,
            });
        }
        Some(Self::Plain {
            node_modules: format!("/node_modules/{pat}/"),
            bin_dir: format!("/{pat}/bin/"),
            pat,
        })
    }

    fn needs_joined_cmd(&self) -> bool {
        matches!(self, Self::Whitespace(_))
    }

    fn matches(&self, cmd_lower: &[String], cmd_joined: Option<&str>) -> bool {
        match self {
            Self::Whitespace(pat) => cmd_joined
                .is_some_and(|joined| contains_with_token_boundaries(joined, pat.as_str())),
            Self::Flag { exact, eq_prefix } => cmd_lower
                .iter()
                .any(|arg| arg == exact || arg.starts_with(eq_prefix.as_str())),
            Self::PathOrPkg {
                pat,
                end_slash,
                mid_slash,
            } => cmd_lower.iter().any(|arg| {
                if arg == pat {
                    return true;
                }
                let normalized = normalize_slashes(arg);
                if basename_matches(normalized.as_ref(), pat) {
                    return true;
                }
                normalized.ends_with(end_slash.as_str()) || normalized.contains(mid_slash.as_str())
            }),
            Self::Plain {
                pat,
                node_modules,
                bin_dir,
            } => cmd_lower.iter().any(|arg| {
                if arg == pat {
                    return true;
                }
                let normalized = normalize_slashes(arg);
                if basename_matches(normalized.as_ref(), pat) {
                    return true;
                }
                normalized.contains(node_modules.as_str()) || normalized.contains(bin_dir.as_str())
            }),
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledHarnessRule {
    id: String,
    proc_names: Vec<String>,
    cmd_patterns: Vec<CompiledCmdPattern>,
    sandbox_proc_patterns: Vec<CompiledCmdPattern>,
    has_whitespace_pattern: bool,
}

#[derive(Debug, Clone)]
struct CompiledHelperRule {
    harness_id: String,
    role: AgentRole,
    proc_names: Vec<String>,
    cmd_patterns: Vec<CompiledCmdPattern>,
    has_whitespace_pattern: bool,
}

/// Loaded coding-agent harness and helper signature database.
#[derive(Debug, Clone)]
pub struct AgentSignatures {
    harnesses: Vec<HarnessSignature>,
    helpers: Vec<HelperSignature>,
    compiled_harnesses: Vec<CompiledHarnessRule>,
    compiled_helpers: Vec<CompiledHelperRule>,
}

impl Default for AgentSignatures {
    fn default() -> Self {
        Self::from_toml_str(EMBEDDED_SIGNATURES_TOML).unwrap_or(Self {
            harnesses: Vec::new(),
            helpers: Vec::new(),
            compiled_harnesses: Vec::new(),
            compiled_helpers: Vec::new(),
        })
    }
}

fn compile_proc_names(raw_names: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_names.len());
    for rn in raw_names {
        let lower = rn.to_ascii_lowercase();
        if !lower.is_empty() && !out.contains(&lower) {
            out.push(lower.clone());
        }
        if let Some(stripped) = lower.strip_suffix(".exe")
            && !stripped.is_empty()
        {
            let stripped_owned = stripped.to_string();
            if !out.contains(&stripped_owned) {
                out.push(stripped_owned);
            }
        }
    }
    out
}

fn compile_harness(h: &HarnessSignature) -> CompiledHarnessRule {
    let cmd_patterns: Vec<CompiledCmdPattern> = h
        .cmd_patterns
        .iter()
        .filter_map(|p| CompiledCmdPattern::compile(p))
        .collect();
    let has_whitespace_pattern = cmd_patterns
        .iter()
        .any(CompiledCmdPattern::needs_joined_cmd);
    let sandbox_proc_patterns = h
        .process_names
        .iter()
        .filter(|p| p.trim().len() >= 3)
        .filter_map(|p| CompiledCmdPattern::compile(p))
        .collect();
    CompiledHarnessRule {
        id: h.id.clone(),
        proc_names: compile_proc_names(&h.process_names),
        cmd_patterns,
        sandbox_proc_patterns,
        has_whitespace_pattern,
    }
}

fn compile_helper(h: &HelperSignature) -> CompiledHelperRule {
    let cmd_patterns: Vec<CompiledCmdPattern> = h
        .cmd_patterns
        .iter()
        .filter_map(|p| CompiledCmdPattern::compile(p))
        .collect();
    let has_whitespace_pattern = cmd_patterns
        .iter()
        .any(CompiledCmdPattern::needs_joined_cmd);
    CompiledHelperRule {
        harness_id: h
            .parent_harness_hint
            .clone()
            .unwrap_or_else(|| h.id.clone()),
        role: h.role,
        proc_names: compile_proc_names(&h.process_names),
        cmd_patterns,
        has_whitespace_pattern,
    }
}

impl AgentSignatures {
    /// Loads embedded `rules/agents/signatures.toml` and merges any user override files
    /// from `paths.broomie_user_rules_dir().join("agents/signatures.toml")` (and
    /// `paths.broomie_user_rules_dir().join("signatures.toml")` if present).
    pub fn load(paths: &StandardPaths) -> Result<Self, MonitorError> {
        let mut base = Self::from_toml_str(EMBEDDED_SIGNATURES_TOML)?;

        let user_rules = paths.broomie_user_rules_dir();
        let candidates = [
            user_rules.join("agents").join("signatures.toml"),
            user_rules.join("signatures.toml"),
        ];

        for candidate in candidates {
            if candidate.is_file() {
                let content = std::fs::read_to_string(&candidate)?;
                let overrides = Self::from_toml_str(&content)?;
                base.merge(overrides);
                tracing::debug!(path = %candidate.display(), "merged user agent signatures");
            }
        }

        Ok(base)
    }

    /// Parses signature definitions from a TOML string.
    pub fn from_toml_str(content: &str) -> Result<Self, MonitorError> {
        let parsed: SignaturesFile = toml::from_str(content)?;
        let compiled_harnesses = parsed.harnesses.iter().map(compile_harness).collect();
        let compiled_helpers = parsed.helpers.iter().map(compile_helper).collect();
        Ok(Self {
            harnesses: parsed.harnesses,
            helpers: parsed.helpers,
            compiled_harnesses,
            compiled_helpers,
        })
    }

    /// Merges `other` into `self`, replacing entries with matching `id` and appending new ones.
    pub fn merge(&mut self, other: Self) {
        for h in other.harnesses {
            let compiled = compile_harness(&h);
            if let Some(idx) = self.harnesses.iter().position(|e| e.id == h.id) {
                self.harnesses[idx] = h;
                self.compiled_harnesses[idx] = compiled;
            } else {
                self.harnesses.push(h);
                self.compiled_harnesses.push(compiled);
            }
        }
        for helper in other.helpers {
            let compiled = compile_helper(&helper);
            if let Some(idx) = self.helpers.iter().position(|e| e.id == helper.id) {
                self.helpers[idx] = helper;
                self.compiled_helpers[idx] = compiled;
            } else {
                self.helpers.push(helper);
                self.compiled_helpers.push(compiled);
            }
        }
    }

    /// Returns all configured harness signatures.
    pub fn harnesses(&self) -> &[HarnessSignature] {
        &self.harnesses
    }

    /// Returns all configured helper signatures.
    pub fn helpers(&self) -> &[HelperSignature] {
        &self.helpers
    }

    /// Attempts to classify a [`ProcessInfo`] directly via harness and helper signatures.
    ///
    /// Returns `Some((harness_id, AgentRole))` when matched directly.
    pub fn match_process(&self, proc: &ProcessInfo) -> Option<(String, AgentRole)> {
        let names = candidate_names(proc);
        let cmd_lower: Vec<String> = proc
            .cmd
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let allow_cmd = !cmd_lower.is_empty() && !is_non_agent_inspection_tool(&names);
        let mut cmd_joined_cache: Option<String> = None;

        for harness in &self.compiled_harnesses {
            if matches_compiled_rule(
                &names,
                &cmd_lower,
                allow_cmd,
                &mut cmd_joined_cache,
                &harness.proc_names,
                &harness.cmd_patterns,
                harness.has_whitespace_pattern,
            ) {
                return Some((harness.id.clone(), AgentRole::Harness));
            }
        }

        for helper in &self.compiled_helpers {
            if matches_compiled_rule(
                &names,
                &cmd_lower,
                allow_cmd,
                &mut cmd_joined_cache,
                &helper.proc_names,
                &helper.cmd_patterns,
                helper.has_whitespace_pattern,
            ) {
                return Some((helper.harness_id.clone(), helper.role));
            }
        }

        // Generic OS sandbox wrappers (bwrap, bubblewrap, sandbox-exec) are only matched
        // globally when their command line shows explicit coding-agent provenance; otherwise
        // they are included only when descended from a matched coding-agent harness.
        if is_generic_sandbox_binary(&names)
            && let Some(harness_id) =
                self.match_sandbox_agent_provenance(&cmd_lower, &mut cmd_joined_cache)
        {
            return Some((harness_id, AgentRole::Helper));
        }

        None
    }

    fn match_sandbox_agent_provenance(
        &self,
        cmd_lower: &[String],
        cmd_joined_cache: &mut Option<String>,
    ) -> Option<String> {
        if cmd_lower.is_empty() {
            return None;
        }
        let joined = cmd_joined_cache
            .get_or_insert_with(|| cmd_lower.join(" "))
            .as_str();
        for harness in &self.compiled_harnesses {
            if harness
                .cmd_patterns
                .iter()
                .any(|pat| pat.matches(cmd_lower, Some(joined)))
            {
                return Some(harness.id.clone());
            }
            if harness
                .sandbox_proc_patterns
                .iter()
                .any(|pat| pat.matches(cmd_lower, Some(joined)))
            {
                return Some(harness.id.clone());
            }
        }
        const SANDBOX_AGENT_MARKERS: &[&str] = &[
            "claude_",
            "codex_",
            "opencode_",
            "gemini_",
            "antigravity_",
            "cursor_agent",
            "orca_",
            "/.claude/",
            "/.codex/",
            "/.opencode/",
            "/.cursor/",
            "/.gemini/",
            "agent-helper",
        ];
        if SANDBOX_AGENT_MARKERS
            .iter()
            .any(|marker| joined.contains(marker))
        {
            return Some("agent.helper".to_string());
        }
        None
    }
}

fn is_generic_sandbox_binary(proc_names: &[String]) -> bool {
    proc_names
        .iter()
        .any(|n| matches!(n.as_str(), "bwrap" | "bubblewrap" | "sandbox-exec"))
}

fn candidate_names(proc: &ProcessInfo) -> Vec<String> {
    let mut out = Vec::new();
    push_normalized_name(&mut out, &proc.name);

    if let Some(ref exe) = proc.exe
        && let Some(file_name) = exe.file_name().and_then(|s| s.to_str())
    {
        push_normalized_name(&mut out, file_name);
    }

    if let Some(arg0) = proc.cmd.first()
        && let Some(file_name) = Path::new(arg0).file_name().and_then(|s| s.to_str())
    {
        push_normalized_name(&mut out, file_name);
    }

    out
}

fn push_normalized_name(out: &mut Vec<String>, raw: &str) {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return;
    }
    if !out.contains(&lower) {
        out.push(lower.clone());
    }
    if let Some(stripped) = lower.strip_suffix(".exe")
        && !stripped.is_empty()
    {
        let owned = stripped.to_string();
        if !out.contains(&owned) {
            out.push(owned);
        }
    }
}

fn matches_compiled_rule(
    proc_names: &[String],
    cmd_lower: &[String],
    allow_cmd: bool,
    cmd_joined_cache: &mut Option<String>,
    rule_names: &[String],
    rule_cmd_patterns: &[CompiledCmdPattern],
    has_whitespace_pattern: bool,
) -> bool {
    if rule_names
        .iter()
        .any(|rn| proc_names.iter().any(|proc_name| proc_name == rn))
    {
        return true;
    }

    if allow_cmd && !rule_cmd_patterns.is_empty() {
        let joined = if has_whitespace_pattern {
            Some(
                cmd_joined_cache
                    .get_or_insert_with(|| cmd_lower.join(" "))
                    .as_str(),
            )
        } else {
            None
        };
        if rule_cmd_patterns
            .iter()
            .any(|pat| pat.matches(cmd_lower, joined))
        {
            return true;
        }
    }

    false
}

fn is_non_agent_inspection_tool(proc_names: &[String]) -> bool {
    proc_names.iter().any(|n| {
        matches!(
            n.as_str(),
            "vim"
                | "nvim"
                | "vi"
                | "nano"
                | "emacs"
                | "rg"
                | "grep"
                | "ag"
                | "cat"
                | "less"
                | "head"
                | "tail"
                | "sed"
                | "awk"
                | "bat"
                | "ls"
                | "find"
                | "fd"
                | "git"
        )
    })
}

fn normalize_slashes(arg: &str) -> Cow<'_, str> {
    if arg.contains('\\') {
        Cow::Owned(arg.replace('\\', "/"))
    } else {
        Cow::Borrowed(arg)
    }
}

fn basename_matches(normalized_arg: &str, pat: &str) -> bool {
    if let Some(base) = normalized_arg.rsplit('/').next() {
        let base_no_ext = strip_script_ext(base);
        return base == pat || base_no_ext == pat;
    }
    false
}

fn strip_script_ext(name: &str) -> &str {
    for ext in [".exe", ".js", ".mjs", ".cjs", ".py", ".sh", ".cmd", ".bat"] {
        if let Some(stripped) = name.strip_suffix(ext) {
            return stripped;
        }
    }
    name
}

fn contains_with_token_boundaries(haystack: &str, needle: &str) -> bool {
    let mut offset = 0;
    while let Some(idx) = haystack[offset..].find(needle) {
        let start = offset + idx;
        let end = start + needle.len();
        let left_ok = start == 0 || haystack.as_bytes()[start - 1].is_ascii_whitespace();
        let right_ok = end == haystack.len()
            || haystack.as_bytes()[end].is_ascii_whitespace()
            || haystack.as_bytes()[end] == b'='
            || needle.ends_with("--");
        if left_ok && right_ok {
            return true;
        }
        offset = haystack[start..]
            .chars()
            .next()
            .map_or(haystack.len(), |c| start + c.len_utf8());
    }
    false
}
