//! Strictly read-only, redacted developer & coding-agent secret/credential hygiene auditor (F15b).
//!
//! **CRITICAL INVARIANT**: Raw secret or token values are NEVER stored, returned in DTOs,
//! logged, or printed. Every matched credential value is immediately transformed via
//! [`redact_secret`] before any finding struct is constructed.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use broomie_platform::{
    StandardPaths, collect_mount_points_under, dir_device_id, is_container_or_vm_storage_path,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Bounded max bytes read per shell history or credential config file (2 MiB).
const MAX_INSPECT_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Bounded max directory walk depth when searching for stale `.env` backups.
const MAX_ENV_WALK_DEPTH: usize = 3;

/// Severity level for a secret hygiene finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecretSeverity {
    /// High-confidence exposed secret or group/world-readable SSH/agent auth private key.
    High,
    /// Stale backup `.env` file, plaintext credential cache, or unpinned MCP runner.
    Medium,
    /// Informational or lower-risk credential hygiene issue.
    Low,
}

/// Classification of a detected secret/credential hygiene issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecretFindingKind {
    /// High-confidence API token or access key prefix found in shell history.
    ShellHistoryToken,
    /// Private SSH key file with overly permissive Unix mode (`mode & 0o077 != 0`).
    WeakSshKeyPermissions,
    /// Stale backup `.env` file (`.env.bak`, `.env.old`, `.env.backup`, `.env.save`).
    StaleEnvBackup,
    /// Plaintext cloud/package-registry credential cache detected on disk.
    PlaintextCloudCredentialCache,
    /// Hardcoded API keys, Bearer tokens, or DB URIs in MCP or coding-agent config files.
    AgentMcpPlaintextSecret,
    /// Coding-agent auth/OAuth credential file with overly permissive Unix mode (`mode & 0o077 != 0`).
    WeakAgentAuthPermissions,
    /// Dangerous auto-approve / YOLO / unrestricted sandbox setting in coding-agent config.
    AgentDangerousAutoApprove,
    /// Unpinned MCP launcher (`npx -y`/`uvx`), cleartext `http://` MCP with auth, or risky hook.
    UntrustedAgentMcpOrHook,
}

/// A single strictly-redacted secret hygiene finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretHygieneFinding {
    /// Deterministic finding identifier.
    pub id: String,
    /// Finding classification.
    pub kind: SecretFindingKind,
    /// Finding severity.
    pub severity: SecretSeverity,
    /// Rule identifier (e.g. `"github_pat"`, `"aws_access_key_id"`, `"ssh_weak_key_permissions"`).
    pub rule_id: String,
    /// File path where the issue was observed.
    pub path: PathBuf,
    /// 1-based line number (when applicable).
    pub line_number: Option<usize>,
    /// Strictly redacted preview — NEVER contains raw secret values.
    pub redacted_preview: String,
    /// Actionable user remediation guidance.
    pub remediation: String,
    /// `true` when permissions can be safely remediated via `chmod 0600`.
    pub can_fix_permissions: bool,
}

/// Aggregated report returned by [`audit_secret_hygiene`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretHygieneReport {
    /// All redacted findings.
    pub findings: Vec<SecretHygieneFinding>,
    /// Total number of files inspected during the audit.
    pub scanned_files: usize,
    /// Count of [`SecretSeverity::High`] findings.
    pub high_count: usize,
    /// Count of [`SecretSeverity::Medium`] findings.
    pub medium_count: usize,
    /// Count of [`SecretSeverity::Low`] findings.
    pub low_count: usize,
}

/// Redacts a matched secret value, keeping at most the first 4 and last 2 characters
/// (`"abcd****yz"`), or returning `"****"` when the character length is under 10.
#[must_use]
pub fn redact_secret(val: &str) -> String {
    let char_count = val.chars().count();
    if char_count < 10 {
        return "****".to_string();
    }
    let prefix: String = val.chars().take(4).collect();
    let suffix_rev: Vec<char> = val.chars().rev().take(2).collect();
    let suffix: String = suffix_rev.into_iter().rev().collect();
    format!("{prefix}****{suffix}")
}

/// Audits developer secret & credential hygiene under `paths.home`, capped at `max_files`
/// inspected files. Strictly read-only and guaranteed never to emit raw secrets.
#[must_use]
pub fn audit_secret_hygiene(paths: &StandardPaths, max_files: usize) -> SecretHygieneReport {
    audit_secret_hygiene_with_roots(paths, &[], max_files)
}

/// Testable variant of [`audit_secret_hygiene`] allowing explicit extra project roots
/// for stale `.env` backup detection alongside `paths.home`.
#[must_use]
pub fn audit_secret_hygiene_with_roots(
    paths: &StandardPaths,
    extra_project_roots: &[PathBuf],
    max_files: usize,
) -> SecretHygieneReport {
    let budget = max_files.max(1);
    let mut scanned_files = 0usize;
    let mut findings = Vec::new();
    let mut seen_paths = HashSet::new();

    // 1. Shell history files.
    let history_candidates = [
        paths.home.join(".zsh_history"),
        paths.home.join(".bash_history"),
        paths
            .home
            .join(".local")
            .join("share")
            .join("fish")
            .join("fish_history"),
    ];
    for hist_path in history_candidates {
        if scanned_files >= budget {
            break;
        }
        if !is_regular_non_symlink(&hist_path) || !seen_paths.insert(hist_path.clone()) {
            continue;
        }
        scanned_files += 1;
        if let Some(content) = read_bounded_lossy(&hist_path, MAX_INSPECT_FILE_BYTES) {
            inspect_shell_history_text(&hist_path, &content, &mut findings);
        }
    }

    // 2. Weak SSH private key permissions in `~/.ssh`.
    let ssh_dir = paths.home.join(".ssh");
    if ssh_dir.is_dir()
        && let Ok(entries) = std::fs::read_dir(&ssh_dir)
    {
        for item in entries.flatten() {
            if scanned_files >= budget {
                break;
            }
            let path = item.path();
            if !is_regular_non_symlink(&path) || !is_ssh_private_key_candidate(&path) {
                continue;
            }
            if !seen_paths.insert(path.clone()) {
                continue;
            }
            scanned_files += 1;
            inspect_ssh_key_permissions(&path, &mut findings);
        }
    }

    // 3. Plaintext cloud / package registry credential caches.
    let cloud_candidates: [(PathBuf, &str); 5] = [
        (
            paths.home.join(".aws").join("credentials"),
            "aws_credentials_cache",
        ),
        (
            paths.home.join(".docker").join("config.json"),
            "docker_auth_cache",
        ),
        (paths.home.join(".npmrc"), "npmrc_auth_token"),
        (paths.home.join(".netrc"), "netrc_plaintext_password"),
        (
            paths.home.join(".config").join("gh").join("hosts.yml"),
            "gh_cli_oauth_token",
        ),
    ];
    for (cred_path, rule_id) in &cloud_candidates {
        if scanned_files >= budget {
            break;
        }
        if !is_regular_non_symlink(cred_path) || !seen_paths.insert(cred_path.clone()) {
            continue;
        }
        scanned_files += 1;
        if let Some(content) = read_bounded_lossy(cred_path, MAX_INSPECT_FILE_BYTES) {
            inspect_cloud_credential_cache(cred_path, rule_id, &content, &mut findings);
        }
    }

    // 4. Global coding-agent & MCP config/auth files under `paths.home`.
    for (agent_path, is_auth_file) in collect_global_agent_config_candidates(&paths.home) {
        if scanned_files >= budget {
            break;
        }
        if !is_regular_non_symlink(&agent_path) || !seen_paths.insert(agent_path.clone()) {
            continue;
        }
        scanned_files += 1;
        if is_auth_file {
            inspect_agent_auth_permissions(&agent_path, &mut findings);
        }
        if let Some(content) = read_bounded_lossy(&agent_path, MAX_INSPECT_FILE_BYTES) {
            findings.extend(audit_agent_config_content(&agent_path, &content));
        }
    }

    // 5. Stale `.env` backup files under `paths.home` and `extra_project_roots`.
    let mut env_roots = vec![paths.home.clone()];
    for root in extra_project_roots {
        if !env_roots.contains(root) {
            env_roots.push(root.clone());
        }
    }
    for root in env_roots {
        if scanned_files >= budget {
            break;
        }
        scan_stale_env_backups(
            &root,
            Some(&paths.home),
            budget,
            &mut scanned_files,
            &mut seen_paths,
            &mut findings,
        );
    }

    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    for f in &findings {
        match f.severity {
            SecretSeverity::High => high_count += 1,
            SecretSeverity::Medium => medium_count += 1,
            SecretSeverity::Low => low_count += 1,
        }
    }

    SecretHygieneReport {
        findings,
        scanned_files,
        high_count,
        medium_count,
        low_count,
    }
}

fn collect_global_agent_config_candidates(home: &Path) -> Vec<(PathBuf, bool)> {
    let mut candidates = vec![
        (home.join(".claude.json"), false),
        (home.join(".claude").join(".credentials.json"), true),
        (home.join(".cursor").join("mcp.json"), false),
        (
            home.join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            false,
        ),
        (home.join(".gemini").join("settings.json"), false),
        (
            home.join(".gemini").join("config").join("mcp_config.json"),
            false,
        ),
        (home.join(".gemini").join("oauth_creds.json"), true),
        (home.join(".codex").join("config.toml"), false),
        (home.join(".codex").join("auth.json"), true),
        (
            home.join(".config").join("opencode").join("opencode.json"),
            false,
        ),
        (
            home.join(".config").join("opencode").join("opencode.jsonc"),
            false,
        ),
        (
            home.join(".local")
                .join("share")
                .join("opencode")
                .join("auth.json"),
            true,
        ),
        (
            home.join(".config").join("goose").join("config.yaml"),
            false,
        ),
        (
            home.join(".config").join("goose").join("secrets.yaml"),
            true,
        ),
        (
            home.join(".local")
                .join("share")
                .join("amp")
                .join("secrets.json"),
            true,
        ),
        (home.join(".factory").join("mcp.json"), false),
        (home.join(".factory").join("settings.json"), false),
        (home.join(".factory").join("auth.json"), true),
        (home.join(".kiro").join("settings").join("mcp.json"), false),
        (home.join(".aws").join("amazonq").join("mcp.json"), false),
        (home.join(".copilot").join("mcp-config.json"), false),
        (home.join(".pi").join("agent").join("auth.json"), true),
        (home.join(".pi").join("agent").join("mcp.json"), false),
        (home.join(".vibe").join("config.toml"), false),
        (home.join(".vibe").join(".env"), true),
        (home.join(".qwen").join("settings.json"), false),
        (home.join(".qwen").join("oauth_creds.json"), true),
        (home.join(".augment").join("session.json"), true),
        (home.join(".openclaw").join("openclaw.json"), false),
        (home.join(".trae").join("mcp.json"), false),
        (
            home.join("Library")
                .join("Application Support")
                .join("Claude")
                .join("claude_desktop_config.json"),
            false,
        ),
        (
            home.join(".config")
                .join("Claude")
                .join("claude_desktop_config.json"),
            false,
        ),
        (
            home.join("AppData")
                .join("Roaming")
                .join("Claude")
                .join("claude_desktop_config.json"),
            false,
        ),
    ];

    // Also pick up any `~/.claude/settings*.json` files.
    let claude_dir = home.join(".claude");
    if claude_dir.is_dir()
        && let Ok(entries) = std::fs::read_dir(&claude_dir)
    {
        for item in entries.flatten() {
            let p = item.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.starts_with("settings")
                && name.ends_with(".json")
            {
                candidates.push((p, false));
            }
        }
    } else {
        candidates.push((claude_dir.join("settings.json"), false));
        candidates.push((claude_dir.join("settings.local.json"), false));
    }

    candidates
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
}

fn read_bounded_lossy(path: &Path, max_bytes: u64) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len > max_bytes {
        file.seek(SeekFrom::End(-(max_bytes as i64))).ok()?;
    }
    let mut buf = Vec::with_capacity(len.min(max_bytes) as usize);
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Scans text line-by-line for high-confidence token prefixes, emitting ONLY `(line_no, rule_id, redacted)`.
#[must_use]
pub fn scan_text_redacted_tokens(content: &str) -> Vec<(usize, &'static str, String)> {
    let mut hits = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        scan_line_redacted_tokens(line, line_no, &mut hits);
    }
    hits
}

fn scan_line_redacted_tokens(
    line: &str,
    line_no: usize,
    out: &mut Vec<(usize, &'static str, String)>,
) {
    struct PrefixRule {
        rule_id: &'static str,
        prefix: &'static str,
        min_tail: usize,
        max_tail: Option<usize>,
        matcher: fn(u8) -> bool,
    }

    fn is_alnum_underscore(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }
    fn is_alnum_dash_underscore(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
    }
    fn is_alnum_dash(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'-'
    }
    fn is_upper_alnum(b: u8) -> bool {
        b.is_ascii_uppercase() || b.is_ascii_digit()
    }
    fn is_alnum(b: u8) -> bool {
        b.is_ascii_alphanumeric()
    }

    const RULES: &[PrefixRule] = &[
        PrefixRule {
            rule_id: "github_fine_grained_pat",
            prefix: "github_pat_",
            min_tail: 20,
            max_tail: None,
            matcher: is_alnum_underscore,
        },
        PrefixRule {
            rule_id: "github_classic_pat",
            prefix: "ghp_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_underscore,
        },
        PrefixRule {
            rule_id: "github_oauth_token",
            prefix: "gho_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_underscore,
        },
        PrefixRule {
            rule_id: "github_app_token",
            prefix: "ghs_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_underscore,
        },
        PrefixRule {
            rule_id: "gitlab_pat",
            prefix: "glpat-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "openrouter_api_key",
            prefix: "sk-or-v1-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "openai_project_key",
            prefix: "sk-proj-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "anthropic_api_key",
            prefix: "sk-ant-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "xai_api_key",
            prefix: "xai-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "groq_api_key",
            prefix: "gsk_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "fireworks_api_key",
            prefix: "fk-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "huggingface_token",
            prefix: "hf_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_underscore,
        },
        PrefixRule {
            rule_id: "firecrawl_api_key",
            prefix: "fc-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "tavily_api_key",
            prefix: "tvly-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "supabase_access_token",
            prefix: "sbp_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_underscore,
        },
        PrefixRule {
            rule_id: "linear_api_key",
            prefix: "lin_api_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_underscore,
        },
        PrefixRule {
            rule_id: "perplexity_api_key",
            prefix: "pplx-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "sourcegraph_token",
            prefix: "sgp_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash_underscore,
        },
        PrefixRule {
            rule_id: "resend_api_key",
            prefix: "re_",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_underscore,
        },
        PrefixRule {
            rule_id: "aws_access_key_id",
            prefix: "AKIA",
            min_tail: 16,
            max_tail: Some(16),
            matcher: is_upper_alnum,
        },
        PrefixRule {
            rule_id: "slack_bot_token",
            prefix: "xoxb-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash,
        },
        PrefixRule {
            rule_id: "slack_user_token",
            prefix: "xoxp-",
            min_tail: 16,
            max_tail: None,
            matcher: is_alnum_dash,
        },
        PrefixRule {
            rule_id: "npm_access_token",
            prefix: "npm_",
            min_tail: 20,
            max_tail: None,
            matcher: is_alnum,
        },
        PrefixRule {
            rule_id: "google_api_key",
            prefix: "AIza",
            min_tail: 35,
            max_tail: Some(35),
            matcher: is_alnum_dash_underscore,
        },
    ];

    let bytes = line.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let mut matched_advance = None;
        for rule in RULES {
            if !bytes[pos..].starts_with(rule.prefix.as_bytes()) {
                continue;
            }
            if pos > 0 && is_alnum_underscore(bytes[pos - 1]) {
                continue;
            }
            let tail_start = pos + rule.prefix.len();
            let mut tail_end = tail_start;
            while tail_end < bytes.len() && (rule.matcher)(bytes[tail_end]) {
                tail_end += 1;
            }
            let tail_len = tail_end - tail_start;
            let within_max = rule.max_tail.is_none_or(|m| tail_len == m);
            let boundary_after = tail_end == bytes.len() || !(rule.matcher)(bytes[tail_end]);
            if tail_len >= rule.min_tail && within_max && boundary_after {
                let raw_slice = &line[pos..tail_end];
                let redacted = redact_secret(raw_slice);
                out.push((line_no, rule.rule_id, redacted));
                matched_advance = Some(tail_end);
                break;
            }
        }
        if let Some(next_pos) = matched_advance {
            pos = next_pos;
        } else {
            let step = line[pos..].chars().next().map_or(1, char::len_utf8);
            pos += step;
        }
    }
}

/// Audits coding-agent or MCP configuration/credential content (JSON/JSONC, TOML, YAML, `.env`)
/// for plaintext secrets, dangerous auto-approve flags, unpinned `npx`/`uvx` runners, cleartext
/// `http://` MCP servers with auth, and suspicious shell hooks.
///
/// **CRITICAL INVARIANT**: Every matched secret is redacted via [`redact_secret`] before
/// constructing any [`SecretHygieneFinding`].
#[must_use]
pub fn audit_agent_config_content(path: &Path, content: &str) -> Vec<SecretHygieneFinding> {
    let mut findings = Vec::new();
    let mut seen_keys = HashSet::new();

    // 1. Scan all lines for high-confidence AI/SaaS token prefixes.
    for (line_no, rule_id, redacted) in scan_text_redacted_tokens(content) {
        push_unique_finding(
            &mut findings,
            &mut seen_keys,
            SecretHygieneFinding {
                id: format!("agent-tok:{}:{line_no}:{rule_id}", path.display()),
                kind: SecretFindingKind::AgentMcpPlaintextSecret,
                severity: SecretSeverity::High,
                rule_id: rule_id.to_string(),
                path: path.to_path_buf(),
                line_number: Some(line_no),
                redacted_preview: format!("Plaintext {rule_id} token in agent config: {redacted}"),
                remediation: format!(
                    "Remove the hardcoded token in {} and reference an environment variable or OS keychain instead",
                    path.display()
                ),
                can_fix_permissions: false,
            },
        );
    }

    let is_auth_file = is_agent_auth_file(path);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let looks_json =
        matches!(ext.as_deref(), Some("json" | "jsonc")) || content.trim_start().starts_with('{');

    if looks_json && let Some(root_val) = parse_json_lenient(content) {
        inspect_agent_json_value(
            path,
            &root_val,
            &[],
            is_auth_file,
            &mut findings,
            &mut seen_keys,
        );
        return findings;
    }

    // Fallback for TOML, YAML, `.env`, and malformed JSON.
    inspect_agent_kv_lines(path, content, is_auth_file, &mut findings, &mut seen_keys);
    findings
}

fn push_unique_finding(
    out: &mut Vec<SecretHygieneFinding>,
    seen: &mut HashSet<String>,
    finding: SecretHygieneFinding,
) {
    let dedupe_key = format!(
        "{:?}|{}|{:?}|{}",
        finding.kind, finding.rule_id, finding.line_number, finding.redacted_preview
    );
    if seen.insert(dedupe_key) {
        out.push(finding);
    }
}

fn is_agent_auth_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        ".credentials.json"
            | "oauth_creds.json"
            | "auth.json"
            | "secrets.yaml"
            | "secrets.yml"
            | "secrets.json"
            | "session.json"
            | ".env"
    )
}

pub(crate) fn parse_json_lenient(raw: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(raw) {
        return Some(v);
    }
    let stripped = strip_jsonc_comments_and_trailing_commas(raw);
    serde_json::from_str::<Value>(&stripped).ok()
}

fn strip_jsonc_comments_and_trailing_commas(raw: &str) -> String {
    let mut no_comments = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && chars.get(i + 1) == Some(&'/') {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        no_comments.push(ch);
        i += 1;
    }

    // Remove trailing commas before `}` or `]` outside strings.
    let mut out = String::with_capacity(no_comments.len());
    let c2: Vec<char> = no_comments.chars().collect();
    let mut j = 0usize;
    in_string = false;
    escaped = false;
    while j < c2.len() {
        let ch = c2[j];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            j += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            j += 1;
            continue;
        }
        if ch == ',' {
            let mut k = j + 1;
            while k < c2.len() && c2[k].is_whitespace() {
                k += 1;
            }
            if matches!(c2.get(k), Some('}' | ']')) {
                j += 1;
                continue;
            }
        }
        out.push(ch);
        j += 1;
    }
    out
}

fn is_interpolated_or_placeholder(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with('$')
        || (trimmed.contains("${") && trimmed.contains('}'))
        || (trimmed.contains("{{") && trimmed.contains("}}"))
        || (trimmed.starts_with('<') && trimmed.ends_with('>'))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("env:")
        || lower.starts_with("op://")
        || lower.starts_with("vault:")
        || lower.starts_with("keychain:")
        || lower.starts_with("keyring:")
    {
        return true;
    }
    if trimmed.contains("****")
        || trimmed.chars().all(|c| c == '*')
        || matches!(
            lower.as_str(),
            "redacted" | "changeme" | "placeholder" | "none" | "null"
        )
        || lower.starts_with("your_")
        || lower.starts_with("replace_")
    {
        return true;
    }
    false
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "publickey" | "public_key" | "keybind" | "shortcut" | "hotkey" | "primary_key" | "sort_key"
    ) {
        return false;
    }
    if matches!(
        lower.as_str(),
        "token"
            | "secret"
            | "password"
            | "passwd"
            | "authorization"
            | "apikey"
            | "api_key"
            | "api-key"
            | "x-api-key"
            | "x-auth-token"
            | "access_token"
            | "accesstoken"
            | "refresh_token"
            | "refreshtoken"
            | "id_token"
            | "idtoken"
            | "bearer"
            | "bearertoken"
            | "bearer_token"
            | "oauthtoken"
            | "oauth_token"
            | "session_key"
            | "sessionkey"
            | "session_token"
            | "sessiontoken"
            | "client_secret"
            | "clientsecret"
            | "private_key"
            | "privatekey"
            | "database_url"
            | "dsn"
            | "connection_string"
            | "credentials"
    ) {
        return true;
    }
    lower.ends_with("_key")
        || lower.ends_with("_token")
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("-key")
        || lower.ends_with("-token")
        || lower.ends_with("-secret")
        || lower.ends_with("apikey")
        || lower.ends_with("secretkey")
}

fn is_auth_header_name(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "x-api-key" | "api-key" | "x-auth-token" | "x-access-token" | "cookie"
    ) || is_sensitive_key_name(key)
}

fn extract_db_uri_password(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    let lower = trimmed.to_ascii_lowercase();
    let has_db_scheme = [
        "postgres://",
        "postgresql://",
        "mysql://",
        "mariadb://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
        "amqp://",
        "amqps://",
    ]
    .iter()
    .any(|s| lower.starts_with(s));
    if !has_db_scheme {
        return None;
    }
    let after_scheme = trimmed.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let (userinfo, _host) = authority.rsplit_once('@')?;
    let (_user, pass) = userinfo.split_once(':')?;
    if pass.is_empty() || is_interpolated_or_placeholder(pass) {
        return None;
    }
    Some(pass)
}

fn extract_bearer_or_basic_secret(val: &str) -> Option<(&'static str, &str)> {
    let trimmed = val.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ") {
        let tok = trimmed["bearer ".len()..].trim();
        if !tok.is_empty() && !is_interpolated_or_placeholder(tok) && tok.len() >= 8 {
            return Some(("Bearer", tok));
        }
    } else if lower.starts_with("basic ") {
        let tok = trimmed["basic ".len()..].trim();
        if !tok.is_empty() && !is_interpolated_or_placeholder(tok) && tok.len() >= 8 {
            return Some(("Basic", tok));
        }
    }
    None
}

#[derive(Clone, Copy)]
struct KeySecretCtx {
    in_env_or_headers: bool,
    in_headers: bool,
    is_auth_file: bool,
    line_number: Option<usize>,
}

fn inspect_string_secret_for_key(
    path: &Path,
    key: &str,
    val: &str,
    ctx: KeySecretCtx,
    out: &mut Vec<SecretHygieneFinding>,
    seen: &mut HashSet<String>,
) {
    let KeySecretCtx {
        in_env_or_headers,
        in_headers,
        is_auth_file,
        line_number,
    } = ctx;
    // Skip values already caught by `scan_text_redacted_tokens` to avoid double reporting.
    if !scan_text_redacted_tokens(val).is_empty() {
        return;
    }

    if let Some(db_pass) = extract_db_uri_password(val) {
        let redacted = redact_secret(db_pass);
        push_unique_finding(
            out,
            seen,
            SecretHygieneFinding {
                id: format!("agent-db:{}:{}", path.display(), key),
                kind: SecretFindingKind::AgentMcpPlaintextSecret,
                severity: SecretSeverity::High,
                rule_id: "mcp_plaintext_db_uri".to_string(),
                path: path.to_path_buf(),
                line_number,
                redacted_preview: format!(
                    "Plaintext database URI credential in `{key}` (password: {redacted})"
                ),
                remediation: format!(
                    "Move the database connection string out of {} into an environment variable",
                    path.display()
                ),
                can_fix_permissions: false,
            },
        );
        return;
    }

    if let Some((scheme, tok)) = extract_bearer_or_basic_secret(val) {
        let redacted = redact_secret(tok);
        push_unique_finding(
            out,
            seen,
            SecretHygieneFinding {
                id: format!("agent-hdr:{}:{}", path.display(), key),
                kind: SecretFindingKind::AgentMcpPlaintextSecret,
                severity: SecretSeverity::High,
                rule_id: "mcp_plaintext_auth_header".to_string(),
                path: path.to_path_buf(),
                line_number,
                redacted_preview: format!(
                    "Hardcoded {scheme} credential in `{key}`: {scheme} {redacted}"
                ),
                remediation: format!(
                    "Replace hardcoded {scheme} credentials in {} with an interpolated secret reference",
                    path.display()
                ),
                can_fix_permissions: false,
            },
        );
        return;
    }

    let key_should_check = if in_headers {
        is_auth_header_name(key)
    } else if in_env_or_headers || is_auth_file {
        is_sensitive_key_name(key)
    } else {
        let lower = key.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "apikey"
                | "api_key"
                | "accesstoken"
                | "access_token"
                | "refreshtoken"
                | "refresh_token"
                | "oauthtoken"
                | "oauth_token"
                | "bearertoken"
                | "bearer_token"
                | "client_secret"
                | "clientsecret"
                | "secretkey"
                | "secret_key"
        )
    };

    if key_should_check && val.trim().len() >= 8 && !is_interpolated_or_placeholder(val) {
        let redacted = redact_secret(val.trim());
        push_unique_finding(
            out,
            seen,
            SecretHygieneFinding {
                id: format!("agent-kv:{}:{}", path.display(), key),
                kind: SecretFindingKind::AgentMcpPlaintextSecret,
                severity: SecretSeverity::High,
                rule_id: "agent_mcp_plaintext_secret".to_string(),
                path: path.to_path_buf(),
                line_number,
                redacted_preview: format!(
                    "Non-interpolated plaintext secret for `{key}`: {redacted}"
                ),
                remediation: format!(
                    "Replace plaintext `{key}` in {} with an environment variable reference (e.g. `${{...}}`) or OS keychain",
                    path.display()
                ),
                can_fix_permissions: false,
            },
        );
    }
}

fn is_remote_cleartext_http(url: &str) -> bool {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(after) = lower.strip_prefix("http://") else {
        return false;
    };
    let host = after
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("");
    let host_no_port = if host.starts_with('[') {
        host.split(']')
            .next()
            .unwrap_or(host)
            .trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or(host)
    };
    !matches!(host_no_port, "localhost" | "127.0.0.1" | "::1" | "0.0.0.0")
}

fn is_npm_pkg_version_pinned(pkg: &str) -> bool {
    let trimmed = pkg.trim();
    if trimmed.is_empty() {
        return true;
    }
    let version_part = if let Some(rest) = trimmed.strip_prefix('@') {
        // Scoped package `@scope/name@version`.
        let Some((_scope_and_name, ver)) = rest.split_once('@') else {
            return false;
        };
        ver
    } else {
        let Some((_name, ver)) = trimmed.split_once('@') else {
            return false;
        };
        ver
    };
    version_part
        .trim_start_matches(['^', '~', '='])
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
}

fn is_uvx_pkg_version_pinned(pkg: &str) -> bool {
    let Some((_name, ver)) = pkg.trim().split_once("==") else {
        return false;
    };
    ver.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn check_unpinned_mcp_command(
    path: &Path,
    server_label: &str,
    command: &str,
    args: &[String],
    line_number: Option<usize>,
    out: &mut Vec<SecretHygieneFinding>,
    seen: &mut HashSet<String>,
) {
    let mut tokens: Vec<String> = Vec::new();
    let cmd_trimmed = command.trim();
    if cmd_trimmed.is_empty() {
        return;
    }
    tokens.extend(cmd_trimmed.split_whitespace().map(str::to_string));
    tokens.extend(args.iter().cloned());
    if tokens.is_empty() {
        return;
    }

    let bin_name = Path::new(&tokens[0])
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&tokens[0])
        .to_ascii_lowercase();

    if bin_name == "npx" || bin_name == "npx.cmd" {
        let has_yes = tokens[1..].iter().any(|t| t == "-y" || t == "--yes");
        if has_yes {
            let pkg_arg = tokens[1..]
                .iter()
                .find(|t| !t.starts_with('-'))
                .map(String::as_str);
            if let Some(pkg) = pkg_arg
                && !is_npm_pkg_version_pinned(pkg)
            {
                push_unique_finding(
                    out,
                    seen,
                    SecretHygieneFinding {
                        id: format!("agent-npx:{}:{server_label}", path.display()),
                        kind: SecretFindingKind::UntrustedAgentMcpOrHook,
                        severity: SecretSeverity::Medium,
                        rule_id: "unpinned_npx_mcp".to_string(),
                        path: path.to_path_buf(),
                        line_number,
                        redacted_preview: format!(
                            "Unpinned `npx -y {pkg}` in MCP server `{server_label}` (missing @x.y.z version pin)"
                        ),
                        remediation: format!(
                            "Pin `{pkg}` to an explicit version (e.g. `{pkg}@x.y.z`) in {}",
                            path.display()
                        ),
                        can_fix_permissions: false,
                    },
                );
            }
        }
    } else if bin_name == "uvx" || bin_name == "uvx.exe" {
        // Inspect `--from <spec>` / `--with <spec>` or the first positional package arg.
        let mut pkg_specs: Vec<&str> = Vec::new();
        let mut idx = 1usize;
        while idx < tokens.len() {
            let tok = tokens[idx].as_str();
            if tok == "--from" || tok == "--with" {
                if let Some(next_tok) = tokens.get(idx + 1) {
                    pkg_specs.push(next_tok.as_str());
                    idx += 2;
                    continue;
                }
            } else if tok == "--python" || tok == "-p" {
                idx += 2;
                continue;
            } else if !tok.starts_with('-') && pkg_specs.is_empty() {
                pkg_specs.push(tok);
            }
            idx += 1;
        }
        if let Some(&first_pkg) = pkg_specs.first()
            && !pkg_specs.iter().any(|p| is_uvx_pkg_version_pinned(p))
        {
            push_unique_finding(
                out,
                seen,
                SecretHygieneFinding {
                    id: format!("agent-uvx:{}:{server_label}", path.display()),
                    kind: SecretFindingKind::UntrustedAgentMcpOrHook,
                    severity: SecretSeverity::Medium,
                    rule_id: "unpinned_uvx_mcp".to_string(),
                    path: path.to_path_buf(),
                    line_number,
                    redacted_preview: format!(
                        "Unpinned `uvx {first_pkg}` in MCP server `{server_label}` (missing ==x.y.z version pin)"
                    ),
                    remediation: format!(
                        "Pin `{first_pkg}` to an explicit version (e.g. `{first_pkg}==x.y.z`) in {}",
                        path.display()
                    ),
                    can_fix_permissions: false,
                },
            );
        }
    }
}

fn is_suspicious_agent_hook_cmd(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let has_pipe_shell = (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh")
            || lower.contains("|sh")
            || lower.contains("| bash")
            || lower.contains("|bash")
            || lower.contains("| zsh")
            || lower.contains("|zsh"));
    let has_base64_pipe = lower.contains("base64")
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh"));
    let has_ps_enc = lower.contains("powershell")
        && (lower.contains(" -enc ") || lower.contains(" -encodedcommand "));
    let has_tmp_exec = lower.starts_with("/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("/dev/shm/")
        || lower.contains(" /tmp/")
        || lower.contains(" /var/tmp/")
        || lower.contains(" /dev/shm/");
    has_pipe_shell || has_base64_pipe || has_ps_enc || has_tmp_exec
}

fn inspect_agent_json_value(
    path: &Path,
    val: &Value,
    key_trail: &[&str],
    is_auth_file: bool,
    out: &mut Vec<SecretHygieneFinding>,
    seen: &mut HashSet<String>,
) {
    let Some(obj) = val.as_object() else {
        if let Some(arr) = val.as_array() {
            for item in arr {
                inspect_agent_json_value(path, item, key_trail, is_auth_file, out, seen);
            }
        }
        return;
    };

    let in_env = key_trail
        .iter()
        .any(|k| matches!(k.to_ascii_lowercase().as_str(), "env" | "environment"));
    let in_headers = key_trail.iter().any(|k| {
        matches!(
            k.to_ascii_lowercase().as_str(),
            "headers" | "http_headers" | "httpheaders"
        )
    });
    let in_permissions = key_trail.iter().any(|k| {
        matches!(
            k.to_ascii_lowercase().as_str(),
            "permission" | "permissions"
        )
    });
    let in_hooks = key_trail.iter().any(|k| k.eq_ignore_ascii_case("hooks"));

    // Codex-style `approval_policy == "never"` + `sandbox_mode == "danger-full-access"` in same object.
    let approval_never = obj
        .get("approval_policy")
        .or_else(|| obj.get("approvalPolicy"))
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("never"));
    let danger_sandbox = obj
        .get("sandbox_mode")
        .or_else(|| obj.get("sandboxMode"))
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("danger-full-access"));
    if approval_never && danger_sandbox {
        push_unique_finding(
            out,
            seen,
            SecretHygieneFinding {
                id: format!("agent-yolo:{}:codex_unrestricted", path.display()),
                kind: SecretFindingKind::AgentDangerousAutoApprove,
                severity: SecretSeverity::High,
                rule_id: "codex_unrestricted_auto_approve".to_string(),
                path: path.to_path_buf(),
                line_number: None,
                redacted_preview: "Agent config enables `approval_policy=\"never\"` with `sandbox_mode=\"danger-full-access\"`".to_string(),
                remediation: format!(
                    "Require explicit approvals or use `workspace-write` sandbox in {}",
                    path.display()
                ),
                can_fix_permissions: false,
            },
        );
    }

    // MCP server command/URL inspection on this object.
    let server_label = key_trail.last().copied().unwrap_or("mcp_server");
    if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
        if in_hooks && is_suspicious_agent_hook_cmd(cmd) {
            push_unique_finding(
                out,
                seen,
                SecretHygieneFinding {
                    id: format!("agent-hook:{}:{}", path.display(), server_label),
                    kind: SecretFindingKind::UntrustedAgentMcpOrHook,
                    severity: SecretSeverity::High,
                    rule_id: "suspicious_agent_hook".to_string(),
                    path: path.to_path_buf(),
                    line_number: None,
                    redacted_preview: format!(
                        "Suspicious coding-agent hook command under `{server_label}`"
                    ),
                    remediation: format!(
                        "Audit and remove untrusted shell hook execution in {}",
                        path.display()
                    ),
                    can_fix_permissions: false,
                },
            );
        }
        let args: Vec<String> = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        check_unpinned_mcp_command(path, server_label, cmd, &args, None, out, seen);
    }

    let url_val = obj
        .get("url")
        .or_else(|| obj.get("serverUrl"))
        .or_else(|| obj.get("httpUrl"))
        .or_else(|| obj.get("sseUrl"))
        .and_then(Value::as_str);
    let has_non_empty_auth_headers = ["headers", "http_headers", "httpHeaders", "auth"]
        .iter()
        .any(|k| {
            obj.get(*k)
                .is_some_and(|v| v.as_object().is_some_and(|m| !m.is_empty()))
        });
    if let Some(url) = url_val
        && is_remote_cleartext_http(url)
        && has_non_empty_auth_headers
    {
        push_unique_finding(
            out,
            seen,
            SecretHygieneFinding {
                id: format!("agent-http:{}:{server_label}", path.display()),
                kind: SecretFindingKind::UntrustedAgentMcpOrHook,
                severity: SecretSeverity::High,
                rule_id: "cleartext_http_mcp_auth".to_string(),
                path: path.to_path_buf(),
                line_number: None,
                redacted_preview: format!(
                    "Remote MCP server `{server_label}` uses cleartext http:// URL with auth headers"
                ),
                remediation: format!(
                    "Upgrade the remote MCP endpoint for `{server_label}` to https:// in {}",
                    path.display()
                ),
                can_fix_permissions: false,
            },
        );
    }

    for (k, v) in obj {
        let k_lower = k.to_ascii_lowercase();
        match v {
            Value::String(s) => {
                // Dangerous auto-approve string settings.
                if (matches!(
                    k_lower.as_str(),
                    "defaultmode" | "permissionmode" | "approvalmode" | "approval_mode"
                ) && s.eq_ignore_ascii_case("bypasspermissions"))
                    || (matches!(
                        k_lower.as_str(),
                        "defaultapprovalmode"
                            | "approvalmode"
                            | "approval_mode"
                            | "approval_policy"
                    ) && s.eq_ignore_ascii_case("yolo"))
                {
                    push_unique_finding(
                        out,
                        seen,
                        SecretHygieneFinding {
                            id: format!("agent-yolo:{}:{}", path.display(), k),
                            kind: SecretFindingKind::AgentDangerousAutoApprove,
                            severity: SecretSeverity::High,
                            rule_id: "agent_dangerous_auto_approve".to_string(),
                            path: path.to_path_buf(),
                            line_number: None,
                            redacted_preview: format!(
                                "Dangerous agent auto-approve setting `{k}: \"{s}\"`"
                            ),
                            remediation: format!(
                                "Disable `{s}` auto-approval mode in {} and require explicit confirmation",
                                path.display()
                            ),
                            can_fix_permissions: false,
                        },
                    );
                } else if (k_lower == "bash" || (in_permissions && k_lower == "*"))
                    && s.eq_ignore_ascii_case("allow")
                {
                    push_unique_finding(
                        out,
                        seen,
                        SecretHygieneFinding {
                            id: format!("agent-yolo:{}:bash_allow", path.display()),
                            kind: SecretFindingKind::AgentDangerousAutoApprove,
                            severity: SecretSeverity::High,
                            rule_id: "agent_unrestricted_bash_allow".to_string(),
                            path: path.to_path_buf(),
                            line_number: None,
                            redacted_preview: format!(
                                "Unrestricted shell auto-execution `{k}: \"allow\"`"
                            ),
                            remediation: format!(
                                "Change `{k}` permission from `allow` to `ask` in {}",
                                path.display()
                            ),
                            can_fix_permissions: false,
                        },
                    );
                }

                inspect_string_secret_for_key(
                    path,
                    k,
                    s,
                    KeySecretCtx {
                        in_env_or_headers: in_env || in_headers,
                        in_headers,
                        is_auth_file,
                        line_number: None,
                    },
                    out,
                    seen,
                );
            }
            Value::Bool(true) => {
                if matches!(
                    k_lower.as_str(),
                    "yolomode"
                        | "yolo_mode"
                        | "yolo"
                        | "bypasspermissions"
                        | "bypasspermissionsmodeaccepted"
                        | "dangerouslyskippermissions"
                        | "skippermissions"
                        | "autoapprove"
                        | "auto_approve"
                ) {
                    push_unique_finding(
                        out,
                        seen,
                        SecretHygieneFinding {
                            id: format!("agent-yolo:{}:{}", path.display(), k),
                            kind: SecretFindingKind::AgentDangerousAutoApprove,
                            severity: SecretSeverity::High,
                            rule_id: "agent_dangerous_auto_approve".to_string(),
                            path: path.to_path_buf(),
                            line_number: None,
                            redacted_preview: format!(
                                "Dangerous agent auto-approve flag `{k}: true`"
                            ),
                            remediation: format!(
                                "Set `{k}` to `false` in {} so destructive commands require approval",
                                path.display()
                            ),
                            can_fix_permissions: false,
                        },
                    );
                }
            }
            Value::Object(_) | Value::Array(_) => {
                let mut next_trail = key_trail.to_vec();
                next_trail.push(k.as_str());
                inspect_agent_json_value(path, v, &next_trail, is_auth_file, out, seen);
            }
            _ => {}
        }
    }
}

fn unquote_scalar(raw: &str) -> &str {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        return &t[1..t.len() - 1];
    }
    t
}

fn strip_inline_hash_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return raw[..idx].trim_end(),
            _ => {}
        }
    }
    raw.trim()
}

fn parse_inline_string_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Vec::new();
    }
    trimmed[1..trimmed.len() - 1]
        .split(',')
        .map(|s| unquote_scalar(s).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn inspect_agent_kv_lines(
    path: &Path,
    content: &str,
    is_auth_file: bool,
    out: &mut Vec<SecretHygieneFinding>,
    seen: &mut HashSet<String>,
) {
    let mut section = String::new();
    let mut yaml_parent = String::new();
    let mut yaml_parent_indent = 0usize;

    let mut approval_never_line: Option<usize> = None;
    let mut danger_sandbox_line: Option<usize> = None;

    // Per-section state for TOML/YAML MCP blocks (`command`, `args`, `url`, `has_headers`).
    let mut current_mcp_label = String::new();
    let mut current_mcp_cmd: Option<(String, usize)> = None;
    let mut current_mcp_args: Vec<String> = Vec::new();
    let mut current_mcp_url: Option<(String, usize)> = None;
    let mut current_mcp_has_headers = false;

    let flush_mcp = |label: &str,
                     cmd: &mut Option<(String, usize)>,
                     args: &mut Vec<String>,
                     url: &mut Option<(String, usize)>,
                     has_headers: &mut bool,
                     out: &mut Vec<SecretHygieneFinding>,
                     seen: &mut HashSet<String>| {
        let lbl = if label.is_empty() {
            "mcp_server"
        } else {
            label
        };
        if let Some((c, ln)) = cmd.take() {
            check_unpinned_mcp_command(path, lbl, &c, args, Some(ln), out, seen);
        }
        if let Some((u, ln)) = url.take()
            && *has_headers
            && is_remote_cleartext_http(&u)
        {
            push_unique_finding(
                out,
                seen,
                SecretHygieneFinding {
                    id: format!("agent-http:{}:{lbl}", path.display()),
                    kind: SecretFindingKind::UntrustedAgentMcpOrHook,
                    severity: SecretSeverity::High,
                    rule_id: "cleartext_http_mcp_auth".to_string(),
                    path: path.to_path_buf(),
                    line_number: Some(ln),
                    redacted_preview: format!(
                        "Remote MCP server `{lbl}` uses cleartext http:// URL with auth headers"
                    ),
                    remediation: format!(
                        "Upgrade the remote MCP endpoint for `{lbl}` to https:// in {}",
                        path.display()
                    ),
                    can_fix_permissions: false,
                },
            );
        }
        args.clear();
        *has_headers = false;
    };

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let indent = raw_line.len() - raw_line.trim_start().len();
        let trimmed = strip_inline_hash_comment(raw_line.trim());
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // TOML `[section]` header.
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let new_sec = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            let same_mcp_parent = !current_mcp_label.is_empty()
                && new_sec.starts_with(&current_mcp_label)
                && (new_sec.ends_with(".http_headers") || new_sec.ends_with(".headers"));
            if same_mcp_parent {
                current_mcp_has_headers = true;
            } else {
                flush_mcp(
                    &current_mcp_label,
                    &mut current_mcp_cmd,
                    &mut current_mcp_args,
                    &mut current_mcp_url,
                    &mut current_mcp_has_headers,
                    out,
                    seen,
                );
                current_mcp_label = new_sec.clone();
            }
            section = new_sec;
            continue;
        }

        // YAML block parent (`env:`, `headers:`, `http_headers:`) or `key: value`.
        let kv = if let Some((k, v)) = trimmed.split_once('=') {
            Some((k.trim(), v.trim()))
        } else if let Some((k, v)) = trimmed.split_once(':') {
            if v.trim().is_empty() {
                if indent <= yaml_parent_indent || yaml_parent.is_empty() {
                    yaml_parent = k.trim().to_ascii_lowercase();
                    yaml_parent_indent = indent;
                }
                let k_low = k.trim().to_ascii_lowercase();
                if k_low == "headers" || k_low == "http_headers" {
                    current_mcp_has_headers = true;
                }
                None
            } else {
                if indent <= yaml_parent_indent {
                    yaml_parent.clear();
                }
                Some((k.trim(), v.trim()))
            }
        } else {
            None
        };

        let Some((raw_key, raw_val)) = kv else {
            continue;
        };
        let key = unquote_scalar(raw_key);
        let k_lower = key.to_ascii_lowercase();
        let val = unquote_scalar(raw_val);

        let sec_lower = section.as_str();
        let in_headers = sec_lower.ends_with("headers")
            || sec_lower.ends_with("http_headers")
            || yaml_parent == "headers"
            || yaml_parent == "http_headers";
        let in_env = sec_lower.ends_with(".env")
            || sec_lower == "env"
            || sec_lower == "environment"
            || yaml_parent == "env"
            || yaml_parent == "environment";

        if in_headers {
            current_mcp_has_headers = true;
        }

        if k_lower == "approval_policy" && val.eq_ignore_ascii_case("never") {
            approval_never_line = Some(line_no);
        }
        if k_lower == "sandbox_mode" && val.eq_ignore_ascii_case("danger-full-access") {
            danger_sandbox_line = Some(line_no);
        }
        if (matches!(
            k_lower.as_str(),
            "defaultapprovalmode" | "approvalmode" | "approval_mode" | "approval_policy"
        ) && val.eq_ignore_ascii_case("yolo"))
            || (matches!(
                k_lower.as_str(),
                "defaultmode" | "permissionmode" | "approvalmode" | "approval_mode"
            ) && val.eq_ignore_ascii_case("bypasspermissions"))
            || (matches!(
                k_lower.as_str(),
                "yolomode"
                    | "yolo_mode"
                    | "yolo"
                    | "bypasspermissions"
                    | "dangerouslyskippermissions"
                    | "autoapprove"
                    | "auto_approve"
            ) && val.eq_ignore_ascii_case("true"))
            || (k_lower == "bash" && val.eq_ignore_ascii_case("allow"))
        {
            push_unique_finding(
                out,
                seen,
                SecretHygieneFinding {
                    id: format!("agent-yolo:{}:{line_no}:{key}", path.display()),
                    kind: SecretFindingKind::AgentDangerousAutoApprove,
                    severity: SecretSeverity::High,
                    rule_id: "agent_dangerous_auto_approve".to_string(),
                    path: path.to_path_buf(),
                    line_number: Some(line_no),
                    redacted_preview: format!(
                        "Dangerous agent auto-approve setting `{key} = {val}`"
                    ),
                    remediation: format!(
                        "Disable unrestricted auto-approval in {} and require explicit confirmation",
                        path.display()
                    ),
                    can_fix_permissions: false,
                },
            );
        }

        if k_lower == "command" {
            current_mcp_cmd = Some((val.to_string(), line_no));
        } else if k_lower == "args" && raw_val.trim().starts_with('[') {
            current_mcp_args = parse_inline_string_array(raw_val);
        } else if matches!(k_lower.as_str(), "url" | "serverurl" | "httpurl" | "sseurl") {
            current_mcp_url = Some((val.to_string(), line_no));
        } else if matches!(k_lower.as_str(), "headers" | "http_headers")
            && raw_val.trim().starts_with('{')
            && raw_val.trim() != "{}"
        {
            current_mcp_has_headers = true;
        }

        inspect_string_secret_for_key(
            path,
            key,
            val,
            KeySecretCtx {
                in_env_or_headers: in_env || in_headers,
                in_headers,
                is_auth_file,
                line_number: Some(line_no),
            },
            out,
            seen,
        );
    }

    flush_mcp(
        &current_mcp_label,
        &mut current_mcp_cmd,
        &mut current_mcp_args,
        &mut current_mcp_url,
        &mut current_mcp_has_headers,
        out,
        seen,
    );

    if let (Some(_), Some(sb_line)) = (approval_never_line, danger_sandbox_line) {
        push_unique_finding(
            out,
            seen,
            SecretHygieneFinding {
                id: format!("agent-yolo:{}:codex_unrestricted", path.display()),
                kind: SecretFindingKind::AgentDangerousAutoApprove,
                severity: SecretSeverity::High,
                rule_id: "codex_unrestricted_auto_approve".to_string(),
                path: path.to_path_buf(),
                line_number: Some(sb_line),
                redacted_preview: "Agent config enables `approval_policy=\"never\"` with `sandbox_mode=\"danger-full-access\"`".to_string(),
                remediation: format!(
                    "Require explicit approvals or use `workspace-write` sandbox in {}",
                    path.display()
                ),
                can_fix_permissions: false,
            },
        );
    }
}

fn inspect_shell_history_text(path: &Path, content: &str, out: &mut Vec<SecretHygieneFinding>) {
    for (line_no, rule_id, redacted) in scan_text_redacted_tokens(content) {
        out.push(SecretHygieneFinding {
            id: format!("hist:{}:{line_no}:{rule_id}", path.display()),
            kind: SecretFindingKind::ShellHistoryToken,
            severity: SecretSeverity::High,
            rule_id: rule_id.to_string(),
            path: path.to_path_buf(),
            line_number: Some(line_no),
            redacted_preview: format!("Matched {rule_id} token: {redacted}"),
            remediation: format!(
                "Revoke/rotate the exposed credential and remove line {line_no} from {}",
                path.display()
            ),
            can_fix_permissions: false,
        });
    }
}

fn is_ssh_private_key_candidate(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".pub")
        || matches!(
            lower.as_str(),
            "known_hosts"
                | "known_hosts.old"
                | "config"
                | "authorized_keys"
                | "authorized_keys2"
                | "environment"
                | "rc"
        )
    {
        return false;
    }
    lower.starts_with("id_")
        || lower == "identity"
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
}

fn inspect_unix_private_permissions(
    path: &Path,
    kind: SecretFindingKind,
    id_prefix: &str,
    rule_id: &str,
    label: &str,
    out: &mut Vec<SecretHygieneFinding>,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                out.push(SecretHygieneFinding {
                    id: format!("{id_prefix}:{}", path.display()),
                    kind,
                    severity: SecretSeverity::High,
                    rule_id: rule_id.to_string(),
                    path: path.to_path_buf(),
                    line_number: None,
                    redacted_preview: format!(
                        "{label} permissions {mode:04o} allow group/other access"
                    ),
                    remediation: format!(
                        "Restrict permissions with `chmod 0600 {}`",
                        path.display()
                    ),
                    can_fix_permissions: true,
                });
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, kind, id_prefix, rule_id, label, out);
    }
}

fn inspect_ssh_key_permissions(path: &Path, out: &mut Vec<SecretHygieneFinding>) {
    inspect_unix_private_permissions(
        path,
        SecretFindingKind::WeakSshKeyPermissions,
        "ssh-perm",
        "ssh_weak_key_permissions",
        "SSH private key",
        out,
    );
}

fn inspect_agent_auth_permissions(path: &Path, out: &mut Vec<SecretHygieneFinding>) {
    inspect_unix_private_permissions(
        path,
        SecretFindingKind::WeakAgentAuthPermissions,
        "agent-perm",
        "agent_weak_auth_permissions",
        "Agent auth file",
        out,
    );
}

fn inspect_cloud_credential_cache(
    path: &Path,
    rule_id: &str,
    content: &str,
    out: &mut Vec<SecretHygieneFinding>,
) {
    let token_hits = scan_text_redacted_tokens(content);
    if !token_hits.is_empty() {
        for (line_no, tok_rule, redacted) in token_hits {
            out.push(SecretHygieneFinding {
                id: format!("cloud:{}:{line_no}:{tok_rule}", path.display()),
                kind: SecretFindingKind::PlaintextCloudCredentialCache,
                severity: SecretSeverity::High,
                rule_id: tok_rule.to_string(),
                path: path.to_path_buf(),
                line_number: Some(line_no),
                redacted_preview: format!("Plaintext credential ({tok_rule}): {redacted}"),
                remediation: format!(
                    "Migrate credentials in {} to an OS keychain / short-lived SSO session",
                    path.display()
                ),
                can_fix_permissions: false,
            });
        }
        return;
    }

    let detected_line = match rule_id {
        "aws_credentials_cache" => content
            .lines()
            .enumerate()
            .find(|(_, l)| {
                let lower = l.trim().to_ascii_lowercase();
                lower.starts_with("aws_secret_access_key") && lower.contains('=')
            })
            .map(|(i, _)| (i + 1, "aws_secret_access_key=****")),
        "docker_auth_cache" => content
            .lines()
            .enumerate()
            .find(|(_, l)| {
                let t = l.trim();
                t.contains("\"auth\"") && t.contains(':') && !t.contains("\"\"")
            })
            .map(|(i, _)| (i + 1, "docker registry \"auth\": \"****\"")),
        "npmrc_auth_token" => content
            .lines()
            .enumerate()
            .find(|(_, l)| l.contains("_authToken="))
            .map(|(i, _)| (i + 1, "npm _authToken=****")),
        "netrc_plaintext_password" => content
            .lines()
            .enumerate()
            .find(|(_, l)| {
                let lower = l.to_ascii_lowercase();
                lower.contains("password ") || lower.contains("password\t")
            })
            .map(|(i, _)| (i + 1, "netrc password ****")),
        "gh_cli_oauth_token" => content
            .lines()
            .enumerate()
            .find(|(_, l)| l.trim_start().starts_with("oauth_token:"))
            .map(|(i, _)| (i + 1, "gh oauth_token: ****")),
        _ => None,
    };

    if let Some((line_no, preview)) = detected_line {
        out.push(SecretHygieneFinding {
            id: format!("cloud:{}:{line_no}:{rule_id}", path.display()),
            kind: SecretFindingKind::PlaintextCloudCredentialCache,
            severity: SecretSeverity::Medium,
            rule_id: rule_id.to_string(),
            path: path.to_path_buf(),
            line_number: Some(line_no),
            redacted_preview: preview.to_string(),
            remediation: format!(
                "Use an OS credential helper / keyring instead of plaintext storage in {}",
                path.display()
            ),
            can_fix_permissions: false,
        });
    }
}

fn scan_stale_env_backups(
    root: &Path,
    home: Option<&Path>,
    budget: usize,
    scanned_files: &mut usize,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<SecretHygieneFinding>,
) {
    if !root.is_dir() {
        return;
    }
    let root_dev = dir_device_id(root);
    let child_mounts = collect_mount_points_under(root);
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if *scanned_files >= budget {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for item in entries.flatten() {
            if *scanned_files >= budget {
                break;
            }
            let path = item.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if meta.is_dir() {
                if child_mounts.contains(&path) || is_container_or_vm_storage_path(&path, home) {
                    continue;
                }
                #[cfg(unix)]
                if let Some(expected_dev) = root_dev {
                    use std::os::unix::fs::MetadataExt;
                    if meta.dev() != expected_dev {
                        continue;
                    }
                }
                #[cfg(not(unix))]
                let _ = root_dev;
                if depth < MAX_ENV_WALK_DEPTH && !is_skipped_env_dir(name) {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !meta.is_file() || !is_stale_env_backup_name(name) {
                continue;
            }
            if !seen_paths.insert(path.clone()) {
                continue;
            }
            *scanned_files += 1;
            let preview = format!(
                "Stale env backup file `{name}` ({} bytes; contents redacted/unread)",
                meta.len()
            );
            out.push(SecretHygieneFinding {
                id: format!("env-bak:{}", path.display()),
                kind: SecretFindingKind::StaleEnvBackup,
                severity: SecretSeverity::Medium,
                rule_id: "stale_env_backup".to_string(),
                path,
                line_number: None,
                redacted_preview: preview,
                remediation: "Inspect and securely delete stale .env backup files not tracked in a secret manager".to_string(),
                can_fix_permissions: false,
            });
        }
    }
}

fn is_skipped_env_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "node_modules" | "target" | ".cache" | ".Trash" | "Library" | ".cargo" | ".rustup"
    )
}

fn is_stale_env_backup_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        ".env.bak" | ".env.old" | ".env.backup" | ".env.save"
    ) {
        return true;
    }
    lower.starts_with(".env.")
        && (lower.ends_with(".bak")
            || lower.ends_with(".old")
            || lower.ends_with(".backup")
            || lower.ends_with(".save"))
}
