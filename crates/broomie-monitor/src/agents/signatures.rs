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

/// Loaded coding-agent harness and helper signature database.
#[derive(Debug, Clone)]
pub struct AgentSignatures {
    harnesses: Vec<HarnessSignature>,
    helpers: Vec<HelperSignature>,
}

impl Default for AgentSignatures {
    fn default() -> Self {
        Self::from_toml_str(EMBEDDED_SIGNATURES_TOML).unwrap_or(Self {
            harnesses: Vec::new(),
            helpers: Vec::new(),
        })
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
        Ok(Self {
            harnesses: parsed.harnesses,
            helpers: parsed.helpers,
        })
    }

    /// Merges `other` into `self`, replacing entries with matching `id` and appending new ones.
    pub fn merge(&mut self, other: Self) {
        for h in other.harnesses {
            if let Some(existing) = self.harnesses.iter_mut().find(|e| e.id == h.id) {
                *existing = h;
            } else {
                self.harnesses.push(h);
            }
        }
        for helper in other.helpers {
            if let Some(existing) = self.helpers.iter_mut().find(|e| e.id == helper.id) {
                *existing = helper;
            } else {
                self.helpers.push(helper);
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

        for harness in &self.harnesses {
            if matches_rule(
                &names,
                &cmd_lower,
                &harness.process_names,
                &harness.cmd_patterns,
            ) {
                return Some((harness.id.clone(), AgentRole::Harness));
            }
        }

        for helper in &self.helpers {
            if matches_rule(
                &names,
                &cmd_lower,
                &helper.process_names,
                &helper.cmd_patterns,
            ) {
                let harness_id = helper
                    .parent_harness_hint
                    .clone()
                    .unwrap_or_else(|| helper.id.clone());
                return Some((harness_id, helper.role));
            }
        }

        // Generic OS sandbox wrappers (bwrap, bubblewrap, sandbox-exec) are only matched
        // globally when their command line shows explicit coding-agent provenance; otherwise
        // they are included only when descended from a matched coding-agent harness.
        if is_generic_sandbox_binary(&names)
            && let Some(harness_id) = self.match_sandbox_agent_provenance(&cmd_lower)
        {
            return Some((harness_id, AgentRole::Helper));
        }

        None
    }

    fn match_sandbox_agent_provenance(&self, cmd_lower: &[String]) -> Option<String> {
        if cmd_lower.is_empty() {
            return None;
        }
        let cmd_joined = cmd_lower.join(" ");
        for harness in &self.harnesses {
            if matches_rule(&[], cmd_lower, &[], &harness.cmd_patterns) {
                return Some(harness.id.clone());
            }
            for pname in &harness.process_names {
                let p_lower = pname.trim().to_ascii_lowercase();
                if p_lower.len() >= 3 && matches_cmd_pattern(cmd_lower, &cmd_joined, &p_lower) {
                    return Some(harness.id.clone());
                }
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
            .any(|marker| cmd_joined.contains(marker))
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

fn matches_rule(
    proc_names: &[String],
    cmd_lower: &[String],
    rule_names: &[String],
    rule_cmd_patterns: &[String],
) -> bool {
    for rn in rule_names {
        let rn_lower = rn.to_ascii_lowercase();
        let rn_stripped = rn_lower.strip_suffix(".exe").unwrap_or(&rn_lower);
        if proc_names
            .iter()
            .any(|proc_name| proc_name == &rn_lower || proc_name == rn_stripped)
        {
            return true;
        }
    }

    if !cmd_lower.is_empty() && !is_non_agent_inspection_tool(proc_names) {
        let cmd_joined = cmd_lower.join(" ");
        for pat in rule_cmd_patterns {
            let pat_lower = pat.trim().to_ascii_lowercase();
            if !pat_lower.is_empty() && matches_cmd_pattern(cmd_lower, &cmd_joined, &pat_lower) {
                return true;
            }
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

fn matches_cmd_pattern(cmd_lower: &[String], cmd_joined: &str, pat: &str) -> bool {
    if pat.contains(char::is_whitespace) {
        return contains_with_token_boundaries(cmd_joined, pat);
    }

    if pat.starts_with("--") {
        return cmd_lower
            .iter()
            .any(|arg| arg == pat || arg.starts_with(&format!("{pat}=")));
    }

    cmd_lower.iter().any(|arg| arg_matches_pattern(arg, pat))
}

fn arg_matches_pattern(arg: &str, pat: &str) -> bool {
    if arg == pat {
        return true;
    }

    // Match path basenames (e.g. `/usr/bin/rust-analyzer` or `C:\...\mcp-server.exe`).
    let normalized = arg.replace('\\', "/");
    if let Some(base) = normalized.rsplit('/').next() {
        let base_no_ext = strip_script_ext(base);
        if base == pat || base_no_ext == pat {
            return true;
        }
    }

    // Match scoped/unscoped package directories (e.g. `node_modules/@openai/codex/bin/codex.js`).
    if pat.starts_with('@') || pat.contains('/') {
        let trimmed = pat.trim_end_matches('/');
        if normalized.ends_with(&format!("/{trimmed}"))
            || normalized.contains(&format!("/{trimmed}/"))
        {
            return true;
        }
    } else if normalized.contains(&format!("/node_modules/{pat}/"))
        || normalized.contains(&format!("/{pat}/bin/"))
    {
        return true;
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
