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
    /// Agent Client Protocol adapter bridging an editor and a coding agent (e.g. `claude-code-acp`).
    AcpAdapter,
    /// Agent sandbox or microVM runtime (e.g. `srt`, `openhands-runtime`, `cowork_vm_node`).
    SandboxRuntime,
    /// Persistent background agent daemon or gateway (e.g. `openclaw-gateway`, `goosed`).
    AgentDaemon,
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
    /// Substring path markers used to attribute detached helpers to coding agents.
    #[serde(default)]
    pub path_markers: Vec<String>,
    /// Whether this harness runs as a persistent background daemon rather than an interactive session.
    #[serde(default)]
    pub is_persistent_daemon: bool,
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

    fn matches(&self, cmd_lower: &[NormalizedCmdArg], cmd_joined: Option<&str>) -> bool {
        match self {
            Self::Whitespace(pat) => cmd_joined
                .is_some_and(|joined| contains_with_token_boundaries(joined, pat.as_str())),
            Self::Flag { exact, eq_prefix } => cmd_lower
                .iter()
                .any(|arg| arg.lower == *exact || arg.lower.starts_with(eq_prefix.as_str())),
            Self::PathOrPkg {
                pat,
                end_slash,
                mid_slash,
            } => cmd_lower.iter().any(|arg| {
                if arg.lower == *pat {
                    return true;
                }
                let normalized = arg.as_slash_normalized();
                if basename_matches(normalized, pat) {
                    return true;
                }
                normalized.ends_with(end_slash.as_str()) || normalized.contains(mid_slash.as_str())
            }),
            Self::Plain {
                pat,
                node_modules,
                bin_dir,
            } => cmd_lower.iter().any(|arg| {
                if arg.lower == *pat {
                    return true;
                }
                let normalized = arg.as_slash_normalized();
                if basename_matches(normalized, pat) {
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
    is_persistent_daemon: bool,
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
    compiled_path_markers: Vec<String>,
    compiled_cmd_markers: Vec<String>,
}

impl Default for AgentSignatures {
    fn default() -> Self {
        Self::from_toml_str(EMBEDDED_SIGNATURES_TOML).unwrap_or(Self {
            harnesses: Vec::new(),
            helpers: Vec::new(),
            compiled_harnesses: Vec::new(),
            compiled_helpers: Vec::new(),
            compiled_path_markers: Vec::new(),
            compiled_cmd_markers: Vec::new(),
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
        is_persistent_daemon: h.is_persistent_daemon,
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
        let (compiled_path_markers, compiled_cmd_markers) =
            compile_attribution_markers(&parsed.harnesses, &parsed.helpers);
        Ok(Self {
            harnesses: parsed.harnesses,
            helpers: parsed.helpers,
            compiled_harnesses,
            compiled_helpers,
            compiled_path_markers,
            compiled_cmd_markers,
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
        let (path_markers, cmd_markers) =
            compile_attribution_markers(&self.harnesses, &self.helpers);
        self.compiled_path_markers = path_markers;
        self.compiled_cmd_markers = cmd_markers;
    }

    /// Returns all configured harness signatures.
    pub fn harnesses(&self) -> &[HarnessSignature] {
        &self.harnesses
    }

    /// Returns all configured helper signatures.
    pub fn helpers(&self) -> &[HelperSignature] {
        &self.helpers
    }

    /// Returns compiled path attribution markers derived from all harness signatures.
    pub fn path_markers(&self) -> &[String] {
        &self.compiled_path_markers
    }

    /// Returns compiled command attribution markers derived from harness and helper signatures.
    pub fn cmd_markers(&self) -> &[String] {
        &self.compiled_cmd_markers
    }

    /// Returns `true` if `harness_id` is configured as a persistent background daemon.
    pub fn is_persistent_daemon(&self, harness_id: &str) -> bool {
        self.compiled_harnesses
            .iter()
            .any(|h| h.id == harness_id && h.is_persistent_daemon)
    }

    /// Attempts to classify a [`ProcessInfo`] directly via harness and helper signatures.
    ///
    /// Returns `Some((harness_id, AgentRole))` when matched directly.
    pub fn match_process(&self, proc: &ProcessInfo) -> Option<(String, AgentRole)> {
        let names = candidate_names(proc);
        let allow_cmd = !proc.cmd.is_empty() && !is_non_agent_inspection_tool(&names);
        let mut cmd_lower_cache: Option<Vec<NormalizedCmdArg>> = None;
        let mut cmd_joined_cache: Option<String> = None;

        // Specialized agent helper roles (ACP adapters, persistent agent daemons, and dedicated
        // sandbox runtimes) must match before generic parent harnesses so e.g. `openclaw-gateway`
        // or `claude-code-acp` is never swallowed by `openclaw` or `claude`.
        for helper in self.compiled_helpers.iter().filter(|h| {
            matches!(
                h.role,
                AgentRole::AcpAdapter | AgentRole::AgentDaemon | AgentRole::SandboxRuntime
            )
        }) {
            if matches_compiled_rule(
                &names,
                proc,
                &mut cmd_lower_cache,
                allow_cmd,
                &mut cmd_joined_cache,
                &helper.proc_names,
                &helper.cmd_patterns,
                helper.has_whitespace_pattern,
            ) {
                return Some((helper.harness_id.clone(), helper.role));
            }
        }

        for harness in &self.compiled_harnesses {
            if matches_compiled_rule(
                &names,
                proc,
                &mut cmd_lower_cache,
                allow_cmd,
                &mut cmd_joined_cache,
                &harness.proc_names,
                &harness.cmd_patterns,
                harness.has_whitespace_pattern,
            ) {
                return Some((harness.id.clone(), AgentRole::Harness));
            }
        }

        for helper in self.compiled_helpers.iter().filter(|h| {
            !matches!(
                h.role,
                AgentRole::AcpAdapter | AgentRole::AgentDaemon | AgentRole::SandboxRuntime
            )
        }) {
            if matches_compiled_rule(
                &names,
                proc,
                &mut cmd_lower_cache,
                allow_cmd,
                &mut cmd_joined_cache,
                &helper.proc_names,
                &helper.cmd_patterns,
                helper.has_whitespace_pattern,
            ) {
                return Some((helper.harness_id.clone(), helper.role));
            }
        }

        if is_mcp_binary_name(&names) {
            return Some(("mcp.server".to_string(), AgentRole::McpServer));
        }

        // Generic OS sandbox wrappers (bwrap, bubblewrap, sandbox-exec) are only matched
        // globally when their command line shows explicit coding-agent provenance; otherwise
        // they are included only when descended from a matched coding-agent harness.
        if is_generic_sandbox_binary(&names) && !proc.cmd.is_empty() {
            let cmd_lower = ensure_cmd_lower(proc, &mut cmd_lower_cache);
            if let Some(harness_id) =
                self.match_sandbox_agent_provenance(cmd_lower, &mut cmd_joined_cache)
            {
                return Some((harness_id, AgentRole::Helper));
            }
        }

        None
    }

    fn match_sandbox_agent_provenance(
        &self,
        cmd_lower: &[NormalizedCmdArg],
        cmd_joined_cache: &mut Option<String>,
    ) -> Option<String> {
        if cmd_lower.is_empty() {
            return None;
        }
        let joined = cmd_joined_cache
            .get_or_insert_with(|| join_cmd_lower(cmd_lower))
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
        let joined_norm = normalize_slashes(joined);
        if self
            .compiled_path_markers
            .iter()
            .any(|marker| joined_norm.contains(marker))
            || self
                .compiled_cmd_markers
                .iter()
                .any(|marker| joined_norm.contains(marker))
        {
            return Some("agent.helper".to_string());
        }
        None
    }
}

fn compile_attribution_markers(
    harnesses: &[HarnessSignature],
    helpers: &[HelperSignature],
) -> (Vec<String>, Vec<String>) {
    let mut path_markers = Vec::new();
    let mut cmd_markers = Vec::new();

    for harness in harnesses {
        for raw in &harness.path_markers {
            push_normalized_marker(&mut path_markers, raw);
        }
        for raw in &harness.cmd_patterns {
            let trimmed = raw.trim();
            if trimmed.len() >= 5 {
                push_normalized_marker(&mut cmd_markers, trimmed);
            }
        }
        let id_lower = harness.id.trim().to_ascii_lowercase();
        if id_lower.len() >= 3 {
            push_normalized_marker(&mut cmd_markers, &format!("{id_lower}_"));
        }
    }

    for helper in helpers {
        if matches!(
            helper.role,
            AgentRole::Helper
                | AgentRole::AcpAdapter
                | AgentRole::AgentDaemon
                | AgentRole::SandboxRuntime
        ) {
            for raw in &helper.cmd_patterns {
                let trimmed = raw.trim();
                if trimmed.len() >= 5 {
                    push_normalized_marker(&mut cmd_markers, trimmed);
                }
            }
        }
    }

    push_normalized_marker(&mut cmd_markers, "cursor_agent");
    push_normalized_marker(&mut cmd_markers, "agent-helper");

    (path_markers, cmd_markers)
}

fn push_normalized_marker(out: &mut Vec<String>, raw: &str) {
    let norm = raw.trim().replace('\\', "/").to_ascii_lowercase();
    if !norm.is_empty() && !out.contains(&norm) {
        out.push(norm);
    }
}

fn is_mcp_binary_name(proc_names: &[String]) -> bool {
    proc_names.iter().any(|name| {
        let base = strip_script_ext(name);
        base.starts_with("mcp-") || base.ends_with("-mcp")
    })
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

struct NormalizedCmdArg {
    lower: String,
    slash_norm: Option<String>,
}

impl NormalizedCmdArg {
    fn new(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        let slash_norm = if lower.contains('\\') {
            Some(lower.replace('\\', "/"))
        } else {
            None
        };
        Some(Self { lower, slash_norm })
    }

    fn as_slash_normalized(&self) -> &str {
        self.slash_norm.as_deref().unwrap_or(&self.lower)
    }
}

fn ensure_cmd_lower<'a>(
    proc: &ProcessInfo,
    cache: &'a mut Option<Vec<NormalizedCmdArg>>,
) -> &'a [NormalizedCmdArg] {
    cache.get_or_insert_with(|| {
        proc.cmd
            .iter()
            .filter_map(|s| NormalizedCmdArg::new(s))
            .collect()
    })
}

fn join_cmd_lower(cmd_lower: &[NormalizedCmdArg]) -> String {
    let total_len: usize = cmd_lower.iter().map(|a| a.lower.len() + 1).sum();
    let mut joined = String::with_capacity(total_len);
    for (idx, arg) in cmd_lower.iter().enumerate() {
        if idx > 0 {
            joined.push(' ');
        }
        joined.push_str(&arg.lower);
    }
    joined
}

#[allow(clippy::too_many_arguments)]
fn matches_compiled_rule(
    proc_names: &[String],
    proc: &ProcessInfo,
    cmd_lower_cache: &mut Option<Vec<NormalizedCmdArg>>,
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
        let cmd_lower = ensure_cmd_lower(proc, cmd_lower_cache);
        if cmd_lower.is_empty() {
            return false;
        }
        let joined = if has_whitespace_pattern {
            Some(
                cmd_joined_cache
                    .get_or_insert_with(|| join_cmd_lower(cmd_lower))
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
                | "sh"
                | "bash"
                | "zsh"
                | "fish"
                | "dash"
                | "ksh"
                | "pwsh"
                | "cmd"
                | "ps"
                | "top"
                | "htop"
                | "btop"
                | "pgrep"
                | "pkill"
                | "lsof"
                | "cargo"
                | "rustc"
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
