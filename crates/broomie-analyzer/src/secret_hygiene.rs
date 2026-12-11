//! Strictly read-only, redacted developer & coding-agent secret/credential hygiene auditor (F15b).
//!
//! **CRITICAL INVARIANT**: Raw secret or token values are NEVER stored, returned in DTOs,
//! logged, or printed. Every matched credential value is immediately transformed via
//! [`redact_secret`] before any finding struct is constructed.

use std::collections::HashSet;
use std::fs::File;
#[cfg(feature = "http-client")]
use std::io;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
#[cfg(feature = "http-client")]
use std::time::Duration;

use aho_corasick::{AhoCorasick, MatchKind};
#[cfg(feature = "http-client")]
use broomie_platform::http::{HttpClientError, HttpRequestOptions, SsrfPolicy, stream_to_writer};
use broomie_platform::{
    StandardPaths, collect_mount_points_under, dir_device_id, is_container_or_vm_storage_path,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "http-client")]
use tokio_util::sync::CancellationToken;
#[cfg(feature = "http-client")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::error::AnalyzerError;

/// Bounded max bytes read per shell history or credential config file (2 MiB).
const MAX_INSPECT_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Bounded max directory walk depth when searching for stale `.env` backups.
const MAX_ENV_WALK_DEPTH: usize = 3;
#[cfg(feature = "http-client")]
const LIVE_SECRET_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(feature = "http-client")]
const LIVE_SECRET_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(feature = "http-client")]
const LIVE_SECRET_MAX_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;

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
    let link_meta = std::fs::symlink_metadata(path).ok()?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if len > max_bytes {
        file.seek(SeekFrom::End(-(max_bytes as i64))).ok()?;
    }
    let mut buf = Vec::with_capacity(len.min(max_bytes) as usize);
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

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

const PREFIX_RULES: &[PrefixRule] = &[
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

static PREFIX_PREFILTER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    let patterns: Vec<&str> = PREFIX_RULES.iter().map(|r| r.prefix).collect();
    AhoCorasick::builder()
        .match_kind(MatchKind::Standard)
        .build(patterns)
        .unwrap_or_else(|_| AhoCorasick::new(["ghp_"]).unwrap_or_else(|_| unreachable!()))
});

/// Minimum BPE/Shannon token efficiency score (bits/char) required for generic/unstructured
/// secret candidates. Structured provider prefixes (`ghp_`, `sk-ant-`, `AKIA`, etc.) are exempt
/// from Shannon entropy rejection while still rejecting explicit placeholders and repeated chars.
pub const MIN_GENERIC_SECRET_EFFICIENCY_SCORE: f64 = 3.3;

/// Computes a BPE/Shannon token-efficiency score (bits per character adjusted for repetition and
/// character-set diversity) for a candidate secret string `s`.
///
/// Higher scores indicate dense, high-entropy random tokens (`~3.5..=6.0`); repetitive or
/// placeholder strings (`"000000000000"`, `"xxxxxxxxxxxx"`, `"abababababab"`) score near `0.0..=1.5`.
#[must_use]
pub fn token_efficiency_score(s: &str) -> f64 {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return 0.0;
    }
    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut freq = [0usize; 256];
    let mut unique = 0usize;
    let mut max_run = 1usize;
    let mut cur_run = 1usize;
    let mut prev: Option<u8> = None;

    for &b in bytes {
        if freq[b as usize] == 0 {
            unique += 1;
        }
        freq[b as usize] += 1;
        if prev == Some(b) {
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 1;
        }
        prev = Some(b);
    }

    if unique <= 1 {
        return 0.0;
    }

    let len_f = len as f64;
    let mut shannon = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len_f;
            shannon -= p * p.log2();
        }
    }

    if unique <= 2 {
        return shannon.min(1.2);
    }

    // Penalize long runs of a single repeated character (e.g. `abc0000000000000`).
    let mut score = shannon;
    if max_run >= 4 {
        let excess = (max_run - 3).min(8) as i32;
        score *= 0.65_f64.powi(excess);
    }

    // Penalize short periodic repetitions (period 2..=4 covering >= 75% of the string).
    if len >= 8 {
        for period in 2..=4 {
            let matches = bytes
                .iter()
                .enumerate()
                .filter(|(i, b)| **b == bytes[i % period])
                .count();
            if matches * 4 >= len * 3 {
                score *= 0.45;
                break;
            }
        }
    }

    score
}

fn is_structured_token_placeholder(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    let mut freq = [0usize; 256];
    let mut unique = 0usize;
    let mut max_run = 1usize;
    let mut cur_run = 1usize;
    let mut prev: Option<u8> = None;
    for &b in bytes {
        if freq[b as usize] == 0 {
            unique += 1;
        }
        freq[b as usize] += 1;
        if prev == Some(b) {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 1;
        }
        prev = Some(b);
    }
    if unique <= 2 || max_run >= 8 {
        return true;
    }

    let lower = tail.to_ascii_lowercase();
    lower.starts_with("example")
        || lower.contains("example_")
        || lower.contains("_example")
        || lower.contains("your_key")
        || lower.contains("your_token")
        || lower.contains("replace_me")
        || lower.contains("placeholder")
        || lower.contains("changeme")
        || lower.contains("dummy_key")
        || lower.contains("dummy_token")
        || lower.contains("fake_token")
}

/// Scans text line-by-line using a `LazyLock<AhoCorasick>` prefix prefilter for high-confidence
/// token prefixes, emitting ONLY `(line_no, rule_id, redacted)`.
#[must_use]
pub fn scan_text_redacted_tokens(content: &str) -> Vec<(usize, &'static str, String)> {
    let mut hits = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        scan_line_redacted_tokens(line, line_no, &mut hits, None);
    }
    hits
}

fn scan_line_redacted_tokens(
    line: &str,
    line_no: usize,
    out: &mut Vec<(usize, &'static str, String)>,
    mut raw_capture: Option<&mut Vec<(&'static str, Zeroizing<String>)>>,
) {
    let bytes = line.as_bytes();
    let mut min_next_pos = 0usize;

    for mat in PREFIX_PREFILTER.find_overlapping_iter(line) {
        let pos = mat.start();
        if pos < min_next_pos {
            continue;
        }
        if pos > 0 && is_alnum_underscore(bytes[pos - 1]) {
            continue;
        }
        let rule = &PREFIX_RULES[mat.pattern().as_usize()];
        let tail_start = pos + rule.prefix.len();
        let mut tail_end = tail_start;
        while tail_end < bytes.len() && (rule.matcher)(bytes[tail_end]) {
            tail_end += 1;
        }
        let tail_len = tail_end - tail_start;
        let within_max = rule.max_tail.is_none_or(|m| tail_len == m);
        let boundary_after = tail_end == bytes.len() || !(rule.matcher)(bytes[tail_end]);
        if tail_len >= rule.min_tail && within_max && boundary_after {
            let tail = &line[tail_start..tail_end];
            if is_structured_token_placeholder(tail) {
                continue;
            }
            let raw_slice = &line[pos..tail_end];
            let redacted = redact_secret(raw_slice);
            out.push((line_no, rule.rule_id, redacted));
            if let Some(ref mut raw_out) = raw_capture {
                raw_out.push((rule.rule_id, Zeroizing::new(raw_slice.to_string())));
            }
            min_next_pos = tail_end;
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
            "redacted" | "changeme" | "placeholder" | "none" | "null" | "example"
        )
        || lower.starts_with("your_")
        || lower.starts_with("replace_")
        || lower.contains("your_key")
        || lower.contains("your_token")
        || lower.contains("replace_me")
        || lower.contains("example_key")
        || lower.contains("example_token")
        || lower == "example"
    {
        return true;
    }
    if token_efficiency_score(trimmed) < MIN_GENERIC_SECRET_EFFICIENCY_SCORE {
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
    !matches!(host_no_port, "localhost" | "127.0.0.1" | "::1")
}

fn is_exact_semver_pin_str(ver: &str) -> bool {
    let trimmed = ver.trim().trim_start_matches(['=', 'v', 'V']);
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('*')
        || trimmed.contains('x')
        || trimmed.contains('X')
        || trimmed.starts_with('^')
        || trimmed.starts_with('~')
        || trimmed.starts_with('>')
        || trimmed.starts_with('<')
        || trimmed.eq_ignore_ascii_case("latest")
        || trimmed.eq_ignore_ascii_case("next")
        || trimmed.eq_ignore_ascii_case("canary")
    {
        return false;
    }
    let core = trimmed.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_npm_pkg_version_pinned(pkg: &str) -> bool {
    let trimmed = pkg.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains("://") {
        return false;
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
    is_exact_semver_pin_str(version_part)
}

fn is_uvx_pkg_version_pinned(pkg: &str) -> bool {
    let trimmed = pkg.trim();
    if trimmed.contains("://") {
        return false;
    }
    let Some((_name, ver)) = trimmed.split_once("==") else {
        return false;
    };
    is_exact_semver_pin_str(ver)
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

    if matches!(bin_name.as_str(), "npx" | "npx.cmd" | "pnpx" | "bunx") {
        let has_yes = tokens[1..].iter().any(|t| t == "-y" || t == "--yes");
        let mut pkg_specs: Vec<&str> = Vec::new();
        let mut idx = 1usize;
        while idx < tokens.len() {
            let tok = tokens[idx].as_str();
            if matches!(tok, "-p" | "--package") {
                if let Some(next_tok) = tokens.get(idx + 1) {
                    pkg_specs.push(next_tok.as_str());
                }
                idx += 2;
                continue;
            }
            if let Some(spec) = tok
                .strip_prefix("--package=")
                .or_else(|| tok.strip_prefix("-p="))
            {
                pkg_specs.push(spec);
                idx += 1;
                continue;
            }
            if tok == "--" {
                if let Some(next_tok) = tokens.get(idx + 1) {
                    pkg_specs.push(next_tok.as_str());
                }
                break;
            }
            if !tok.starts_with('-') && pkg_specs.is_empty() {
                pkg_specs.push(tok);
                break;
            }
            idx += 1;
        }
        if let Some(pkg) = pkg_specs
            .into_iter()
            .find(|p| !is_npm_pkg_version_pinned(p))
            && (has_yes || pkg.contains('@') || matches!(bin_name.as_str(), "pnpx" | "bunx"))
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
                        "Unpinned `{bin_name} -y {pkg}` in MCP server `{server_label}` (missing @x.y.z version pin)"
                    ),
                    remediation: format!(
                        "Pin `{pkg}` to an explicit version (e.g. `{pkg}@x.y.z`) in {}",
                        path.display()
                    ),
                    can_fix_permissions: false,
                },
            );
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
            } else if let Some(spec) = tok
                .strip_prefix("--from=")
                .or_else(|| tok.strip_prefix("--with="))
            {
                pkg_specs.push(spec);
                idx += 1;
                continue;
            } else if tok == "--python" || tok == "-p" {
                idx += 2;
                continue;
            } else if !tok.starts_with('-') && pkg_specs.is_empty() {
                pkg_specs.push(tok);
            }
            idx += 1;
        }
        if let Some(&first_pkg) = pkg_specs.first()
            && !pkg_specs.iter().all(|p| is_uvx_pkg_version_pinned(p))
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
    if crate::dropper_detect::is_shell_dropper_command(cmd) {
        return true;
    }
    let lower = cmd.to_ascii_lowercase();
    lower.starts_with("/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("/dev/shm/")
        || lower.contains(" /tmp/")
        || lower.contains(" /var/tmp/")
        || lower.contains(" /dev/shm/")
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
        || lower.ends_with(".csr")
        || lower.ends_with(".crt")
        || lower.ends_with(".cer")
        || lower.ends_with(".der")
        || lower.starts_with("known_hosts")
        || lower.starts_with("authorized_keys")
        || lower.starts_with("config.")
        || matches!(
            lower.as_str(),
            "config" | "authorized_principals" | "environment" | "rc"
        )
    {
        return false;
    }
    lower.starts_with("id_")
        || lower == "identity"
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".ppk")
}

/// Weak Windows DACL entry detected on a sensitive SSH key or agent auth file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsWeakDaclEntry {
    /// Formatted SID string (e.g. `"S-1-1-0"`, `"S-1-5-32-545"`).
    pub sid_string: String,
    /// Human-readable principal label (`"Everyone"`, `"BUILTIN\\Users"`, `"Authenticated Users"`).
    pub account_label: &'static str,
    /// Granted `ACCESS_MASK` bitmask.
    pub access_mask: u32,
}

/// Pure-Rust parser for a Windows binary `ACL` (`PACL`) buffer, flagging `ACCESS_ALLOWED_ACE`
/// entries granting access to `Everyone` (`S-1-1-0`), `BUILTIN\Users` (`S-1-5-32-545`), or
/// `Authenticated Users` (`S-1-5-11`).
#[must_use]
pub fn inspect_windows_dacl_bytes(acl_bytes: &[u8]) -> Vec<WindowsWeakDaclEntry> {
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;

    if acl_bytes.len() < 8 {
        return Vec::new();
    }
    let acl_size = usize::from(u16::from_le_bytes([acl_bytes[2], acl_bytes[3]]));
    let ace_count = usize::from(u16::from_le_bytes([acl_bytes[4], acl_bytes[5]]));
    let effective_len = acl_size.min(acl_bytes.len());
    if effective_len < 8 {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let mut denied_by_sid: std::collections::HashMap<String, u32> =
        std::collections::HashMap::new();
    let mut offset = 8usize;

    for _ in 0..ace_count {
        if offset.checked_add(8).is_none_or(|end| end > effective_len) {
            break;
        }
        let ace_type = acl_bytes[offset];
        let ace_flags = acl_bytes[offset + 1];
        let ace_size = usize::from(u16::from_le_bytes([
            acl_bytes[offset + 2],
            acl_bytes[offset + 3],
        ]));
        if ace_size < 8 {
            break;
        }
        let Some(ace_end) = offset.checked_add(ace_size) else {
            break;
        };
        if ace_end > effective_len {
            break;
        }

        if (ace_flags & INHERIT_ONLY_ACE_FLAG) == 0 && offset + 8 + 8 <= ace_end {
            let mask = u32::from_le_bytes([
                acl_bytes[offset + 4],
                acl_bytes[offset + 5],
                acl_bytes[offset + 6],
                acl_bytes[offset + 7],
            ]);
            let sid_bytes = &acl_bytes[offset + 8..ace_end];
            if let Some(sid_string) = format_windows_binary_sid(sid_bytes) {
                if ace_type == ACCESS_DENIED_ACE_TYPE {
                    *denied_by_sid.entry(sid_string).or_insert(0) |= mask;
                } else if ace_type == ACCESS_ALLOWED_ACE_TYPE {
                    let denied = denied_by_sid.get(&sid_string).copied().unwrap_or(0);
                    let effective_mask = mask & !denied;
                    if effective_mask != 0 {
                        let label = match sid_string.as_str() {
                            "S-1-1-0" => Some("Everyone"),
                            "S-1-5-32-545" => Some(r"BUILTIN\Users"),
                            "S-1-5-11" => Some("Authenticated Users"),
                            _ => None,
                        };
                        if let Some(account_label) = label {
                            findings.push(WindowsWeakDaclEntry {
                                sid_string,
                                account_label,
                                access_mask: effective_mask,
                            });
                        }
                    }
                }
            }
        }

        offset = ace_end;
    }

    findings
}

fn format_windows_binary_sid(sid: &[u8]) -> Option<String> {
    if sid.len() < 8 {
        return None;
    }
    let revision = sid[0];
    let sub_count = usize::from(sid[1]);
    let needed = 8usize.checked_add(sub_count.checked_mul(4)?)?;
    if sid.len() < needed {
        return None;
    }
    let id_auth = u64::from_be_bytes([0, 0, sid[2], sid[3], sid[4], sid[5], sid[6], sid[7]]);
    let mut out = format!("S-{revision}-{id_auth}");
    for i in 0..sub_count {
        let base = 8 + i * 4;
        let sub = u32::from_le_bytes([sid[base], sid[base + 1], sid[base + 2], sid[base + 3]]);
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Some(out)
}

#[cfg(target_os = "windows")]
fn query_windows_weak_dacl(path: &Path) -> Vec<WindowsWeakDaclEntry> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    // SAFETY: `wide` is NUL-terminated UTF-16; `dacl_ptr` and `sd_ptr` receive kernel-allocated
    // security descriptor pointers freed with `LocalFree` immediately below.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut dacl_ptr,
            std::ptr::null_mut(),
            &raw mut sd_ptr,
        )
    };

    let weak = if rc == ERROR_SUCCESS && !dacl_ptr.is_null() {
        // SAFETY: `GetNamedSecurityInfoW` succeeded and returned a valid non-null `PACL` inside
        // `sd_ptr`; we read `AclSize` (at least 8 bytes) before freeing `sd_ptr`.
        let acl_size = usize::from(unsafe { (*dacl_ptr).AclSize });
        if (8..=65_536).contains(&acl_size) {
            // SAFETY: `dacl_ptr` points to `acl_size` contiguous readable bytes inside `sd_ptr`.
            let bytes = unsafe { std::slice::from_raw_parts(dacl_ptr.cast::<u8>(), acl_size) };
            inspect_windows_dacl_bytes(bytes)
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    if !sd_ptr.is_null() {
        // SAFETY: `sd_ptr` was allocated by `GetNamedSecurityInfoW` and must be freed via `LocalFree`.
        unsafe {
            LocalFree(sd_ptr);
        }
    }

    weak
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
    #[cfg(target_os = "windows")]
    {
        if !is_regular_non_symlink(path) {
            return;
        }
        let weak = query_windows_weak_dacl(path);
        if !weak.is_empty() {
            let principals: Vec<&str> = weak.iter().map(|w| w.account_label).collect();
            out.push(SecretHygieneFinding {
                id: format!("{id_prefix}:{}", path.display()),
                kind,
                severity: SecretSeverity::High,
                rule_id: rule_id.to_string(),
                path: path.to_path_buf(),
                line_number: None,
                redacted_preview: format!(
                    "{label} Windows DACL grants access to {}",
                    principals.join(", ")
                ),
                remediation: format!(
                    "Restrict NTFS ACLs with `icacls \"{}\" /inheritance:r /grant:r \"%USERNAME%:R\"`",
                    path.display()
                ),
                can_fix_permissions: false,
            });
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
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

// ---------------------------------------------------------------------------
// Secret Hygiene 2.0: CEL-Style Filter Expressions & Opt-In Live Verification
// ---------------------------------------------------------------------------

/// Options for [`audit_secret_hygiene_with_options`] and [`audit_secret_hygiene_advanced`].
///
/// `verify_live` defaults strictly to `false` (zero outbound network calls unless explicitly enabled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAuditOptions {
    pub max_files: usize,
    #[serde(default)]
    pub cel_filter: Option<String>,
    /// Opt-in live token verification via pure-Rust HTTPS (`false` strictly by default).
    #[serde(default)]
    pub verify_live: bool,
}

impl Default for SecretAuditOptions {
    fn default() -> Self {
        Self {
            max_files: 500,
            cel_filter: None,
            verify_live: false,
        }
    }
}

/// Outcome of opt-in live verification for a detected token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LiveVerificationStatus {
    Active,
    RevokedOrInvalid,
    UnsupportedRule,
    NetworkOrTimeoutError,
    SkippedDisabled,
}

/// Strictly redacted result of an opt-in live token verification check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSecretVerificationResult {
    pub rule_id: String,
    pub redacted_preview: String,
    pub status: LiveVerificationStatus,
    pub http_status: Option<u16>,
    pub detail: String,
}

/// Extended report returned by [`audit_secret_hygiene_advanced`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretHygieneAdvancedReport {
    pub report: SecretHygieneReport,
    pub live_verifications: Vec<LiveSecretVerificationResult>,
}

/// Parsed CEL-style boolean predicate expression for filtering [`SecretHygieneFinding`] values.
///
/// Supports `&&`, `||`, `!`, parentheses `(...)`, equality/comparison (`==`, `!=`, `<`, `<=`, `>`,
/// `>=`), and string methods `.contains('...')`, `.startsWith('...')`, `.endsWith('...')` on
/// fields `severity`, `kind`, `rule_id`, `path`, `id`, `redacted_preview`/`preview`,
/// `remediation`, `can_fix_permissions`, and `line_number`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFilterExpr {
    root: CelNode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CelNode {
    And(Box<CelNode>, Box<CelNode>),
    Or(Box<CelNode>, Box<CelNode>),
    Not(Box<CelNode>),
    Compare {
        field: CelField,
        op: CelCmpOp,
        rhs: CelLiteral,
    },
    StringMethod {
        field: CelField,
        method: CelStringMethod,
        arg: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CelField {
    Severity,
    Kind,
    RuleId,
    Path,
    Id,
    RedactedPreview,
    Remediation,
    CanFixPermissions,
    LineNumber,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CelCmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CelStringMethod {
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CelLiteral {
    Str(String),
    Bool(bool),
    Int(i64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CelToken {
    And,
    Or,
    Not,
    LParen,
    RParen,
    Dot,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Ident(String),
    Str(String),
    Int(i64),
}

impl SecretFilterExpr {
    /// Parses a CEL-style predicate expression (e.g.
    /// `severity == 'High' && (path.contains('cursor') || rule_id != 'stale_env_backup')`).
    pub fn parse(expr: &str) -> Result<Self, AnalyzerError> {
        let tokens = tokenize_cel(expr)?;
        if tokens.is_empty() {
            return Err(AnalyzerError::ParseError(
                "secret filter expression cannot be empty".to_string(),
            ));
        }
        let mut parser = CelParser {
            tokens: &tokens,
            pos: 0,
        };
        let root = parser.parse_or()?;
        if parser.pos < parser.tokens.len() {
            return Err(AnalyzerError::ParseError(format!(
                "unexpected trailing token in secret filter expression at token #{}",
                parser.pos + 1
            )));
        }
        Ok(Self { root })
    }

    /// Evaluates whether `finding` satisfies this CEL-style filter expression.
    #[must_use]
    pub fn matches(&self, finding: &SecretHygieneFinding) -> bool {
        eval_cel_node(&self.root, finding)
    }

    /// Returns a filtered clone of `report` with counts recomputed over matching findings.
    #[must_use]
    pub fn apply(&self, report: &SecretHygieneReport) -> SecretHygieneReport {
        let findings: Vec<SecretHygieneFinding> = report
            .findings
            .iter()
            .filter(|f| self.matches(f))
            .cloned()
            .collect();
        let (high_count, medium_count, low_count) = count_severities(&findings);
        SecretHygieneReport {
            findings,
            scanned_files: report.scanned_files,
            high_count,
            medium_count,
            low_count,
        }
    }
}

fn count_severities(findings: &[SecretHygieneFinding]) -> (usize, usize, usize) {
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    for f in findings {
        match f.severity {
            SecretSeverity::High => high += 1,
            SecretSeverity::Medium => med += 1,
            SecretSeverity::Low => low += 1,
        }
    }
    (high, med, low)
}

fn tokenize_cel(input: &str) -> Result<Vec<CelToken>, AnalyzerError> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '(' => {
                tokens.push(CelToken::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(CelToken::RParen);
                i += 1;
            }
            '.' => {
                tokens.push(CelToken::Dot);
                i += 1;
            }
            '&' if chars.get(i + 1) == Some(&'&') => {
                tokens.push(CelToken::And);
                i += 2;
            }
            '|' if chars.get(i + 1) == Some(&'|') => {
                tokens.push(CelToken::Or);
                i += 2;
            }
            '=' if chars.get(i + 1) == Some(&'=') => {
                tokens.push(CelToken::Eq);
                i += 2;
            }
            '!' if chars.get(i + 1) == Some(&'=') => {
                tokens.push(CelToken::Ne);
                i += 2;
            }
            '!' => {
                tokens.push(CelToken::Not);
                i += 1;
            }
            '>' if chars.get(i + 1) == Some(&'=') => {
                tokens.push(CelToken::Ge);
                i += 2;
            }
            '>' => {
                tokens.push(CelToken::Gt);
                i += 1;
            }
            '<' if chars.get(i + 1) == Some(&'=') => {
                tokens.push(CelToken::Le);
                i += 2;
            }
            '<' => {
                tokens.push(CelToken::Lt);
                i += 1;
            }
            '\'' | '"' => {
                let quote = ch;
                i += 1;
                let mut lit = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let c = chars[i];
                    if c == '\\' {
                        i += 1;
                        if i < chars.len() {
                            lit.push(chars[i]);
                            i += 1;
                        }
                    } else if c == quote {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        lit.push(c);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(AnalyzerError::ParseError(
                        "unterminated string literal in secret filter expression".to_string(),
                    ));
                }
                tokens.push(CelToken::Str(lit));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                let s: String = chars[start..i].iter().collect();
                let n = s.parse::<i64>().map_err(|_| {
                    AnalyzerError::ParseError(format!("invalid integer literal `{s}`"))
                })?;
                tokens.push(CelToken::Int(n));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                tokens.push(CelToken::Ident(ident));
            }
            other => {
                return Err(AnalyzerError::ParseError(format!(
                    "unexpected character `{other}` in secret filter expression"
                )));
            }
        }
    }
    Ok(tokens)
}

struct CelParser<'a> {
    tokens: &'a [CelToken],
    pos: usize,
}

impl<'a> CelParser<'a> {
    fn peek(&self) -> Option<&'a CelToken> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a CelToken> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn parse_or(&mut self) -> Result<CelNode, AnalyzerError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(CelToken::Or)) {
            self.next();
            let rhs = self.parse_and()?;
            lhs = CelNode::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<CelNode, AnalyzerError> {
        let mut lhs = self.parse_unary()?;
        while matches!(self.peek(), Some(CelToken::And)) {
            self.next();
            let rhs = self.parse_unary()?;
            lhs = CelNode::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<CelNode, AnalyzerError> {
        if matches!(self.peek(), Some(CelToken::Not)) {
            self.next();
            let inner = self.parse_unary()?;
            return Ok(CelNode::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<CelNode, AnalyzerError> {
        match self.next() {
            Some(CelToken::LParen) => {
                let inner = self.parse_or()?;
                match self.next() {
                    Some(CelToken::RParen) => Ok(inner),
                    _ => Err(AnalyzerError::ParseError(
                        "expected closing `)` in secret filter expression".to_string(),
                    )),
                }
            }
            Some(CelToken::Ident(field_name)) => {
                let field = parse_cel_field(field_name)?;
                match self.peek() {
                    Some(CelToken::Dot) => {
                        self.next();
                        let Some(CelToken::Ident(method_name)) = self.next() else {
                            return Err(AnalyzerError::ParseError(
                                "expected method name after `.`".to_string(),
                            ));
                        };
                        let method = match method_name.as_str() {
                            "contains" => CelStringMethod::Contains,
                            "startsWith" | "starts_with" => CelStringMethod::StartsWith,
                            "endsWith" | "ends_with" => CelStringMethod::EndsWith,
                            other => {
                                return Err(AnalyzerError::ParseError(format!(
                                    "unsupported CEL method `{other}`"
                                )));
                            }
                        };
                        if !matches!(self.next(), Some(CelToken::LParen)) {
                            return Err(AnalyzerError::ParseError(
                                "expected `(` after method name".to_string(),
                            ));
                        }
                        let arg = match self.next() {
                            Some(CelToken::Str(s)) => s.clone(),
                            _ => {
                                return Err(AnalyzerError::ParseError(
                                    "expected string literal argument to string method".to_string(),
                                ));
                            }
                        };
                        if !matches!(self.next(), Some(CelToken::RParen)) {
                            return Err(AnalyzerError::ParseError(
                                "expected `)` after method argument".to_string(),
                            ));
                        }
                        Ok(CelNode::StringMethod { field, method, arg })
                    }
                    Some(
                        CelToken::Eq
                        | CelToken::Ne
                        | CelToken::Gt
                        | CelToken::Ge
                        | CelToken::Lt
                        | CelToken::Le,
                    ) => {
                        let op = match self.next() {
                            Some(CelToken::Eq) => CelCmpOp::Eq,
                            Some(CelToken::Ne) => CelCmpOp::Ne,
                            Some(CelToken::Gt) => CelCmpOp::Gt,
                            Some(CelToken::Ge) => CelCmpOp::Ge,
                            Some(CelToken::Lt) => CelCmpOp::Lt,
                            Some(CelToken::Le) => CelCmpOp::Le,
                            _ => unreachable!(),
                        };
                        let rhs = match self.next() {
                            Some(CelToken::Str(s)) => CelLiteral::Str(s.clone()),
                            Some(CelToken::Int(n)) => CelLiteral::Int(*n),
                            Some(CelToken::Ident(id)) if id == "true" => CelLiteral::Bool(true),
                            Some(CelToken::Ident(id)) if id == "false" => CelLiteral::Bool(false),
                            _ => {
                                return Err(AnalyzerError::ParseError(format!(
                                    "expected literal value on right-hand side of `{field_name}`"
                                )));
                            }
                        };
                        Ok(CelNode::Compare { field, op, rhs })
                    }
                    _ if field == CelField::CanFixPermissions => Ok(CelNode::Compare {
                        field,
                        op: CelCmpOp::Eq,
                        rhs: CelLiteral::Bool(true),
                    }),
                    _ => Err(AnalyzerError::ParseError(format!(
                        "expected comparison operator or method after field `{field_name}`"
                    ))),
                }
            }
            _ => Err(AnalyzerError::ParseError(
                "expected field predicate or `(` in secret filter expression".to_string(),
            )),
        }
    }
}

fn parse_cel_field(name: &str) -> Result<CelField, AnalyzerError> {
    match name {
        "severity" => Ok(CelField::Severity),
        "kind" => Ok(CelField::Kind),
        "rule_id" => Ok(CelField::RuleId),
        "path" => Ok(CelField::Path),
        "id" => Ok(CelField::Id),
        "redacted_preview" | "preview" => Ok(CelField::RedactedPreview),
        "remediation" => Ok(CelField::Remediation),
        "can_fix_permissions" => Ok(CelField::CanFixPermissions),
        "line_number" => Ok(CelField::LineNumber),
        other => Err(AnalyzerError::ParseError(format!(
            "unknown field `{other}` in secret filter expression"
        ))),
    }
}

fn finding_field_str<'a>(
    field: CelField,
    f: &'a SecretHygieneFinding,
) -> std::borrow::Cow<'a, str> {
    match field {
        CelField::Severity => std::borrow::Cow::Borrowed(match f.severity {
            SecretSeverity::High => "High",
            SecretSeverity::Medium => "Medium",
            SecretSeverity::Low => "Low",
        }),
        CelField::Kind => std::borrow::Cow::Borrowed(match f.kind {
            SecretFindingKind::ShellHistoryToken => "ShellHistoryToken",
            SecretFindingKind::WeakSshKeyPermissions => "WeakSshKeyPermissions",
            SecretFindingKind::StaleEnvBackup => "StaleEnvBackup",
            SecretFindingKind::PlaintextCloudCredentialCache => "PlaintextCloudCredentialCache",
            SecretFindingKind::AgentMcpPlaintextSecret => "AgentMcpPlaintextSecret",
            SecretFindingKind::WeakAgentAuthPermissions => "WeakAgentAuthPermissions",
            SecretFindingKind::AgentDangerousAutoApprove => "AgentDangerousAutoApprove",
            SecretFindingKind::UntrustedAgentMcpOrHook => "UntrustedAgentMcpOrHook",
        }),
        CelField::RuleId => std::borrow::Cow::Borrowed(&f.rule_id),
        CelField::Path => std::borrow::Cow::Owned(f.path.to_string_lossy().replace('\\', "/")),
        CelField::Id => std::borrow::Cow::Borrowed(&f.id),
        CelField::RedactedPreview => std::borrow::Cow::Borrowed(&f.redacted_preview),
        CelField::Remediation => std::borrow::Cow::Borrowed(&f.remediation),
        CelField::CanFixPermissions => std::borrow::Cow::Borrowed(if f.can_fix_permissions {
            "true"
        } else {
            "false"
        }),
        CelField::LineNumber => match f.line_number {
            Some(n) => std::borrow::Cow::Owned(n.to_string()),
            None => std::borrow::Cow::Borrowed(""),
        },
    }
}

fn eval_cel_node(node: &CelNode, finding: &SecretHygieneFinding) -> bool {
    match node {
        CelNode::And(a, b) => eval_cel_node(a, finding) && eval_cel_node(b, finding),
        CelNode::Or(a, b) => eval_cel_node(a, finding) || eval_cel_node(b, finding),
        CelNode::Not(inner) => !eval_cel_node(inner, finding),
        CelNode::StringMethod { field, method, arg } => {
            let val = finding_field_str(*field, finding);
            let val_low = val.to_ascii_lowercase();
            let arg_low = arg.to_ascii_lowercase();
            match method {
                CelStringMethod::Contains => val_low.contains(&arg_low),
                CelStringMethod::StartsWith => val_low.starts_with(&arg_low),
                CelStringMethod::EndsWith => val_low.ends_with(&arg_low),
            }
        }
        CelNode::Compare { field, op, rhs } => match (field, rhs) {
            (CelField::CanFixPermissions, CelLiteral::Bool(b)) => match op {
                CelCmpOp::Eq => finding.can_fix_permissions == *b,
                CelCmpOp::Ne => finding.can_fix_permissions != *b,
                _ => false,
            },
            (CelField::LineNumber, CelLiteral::Int(n)) => {
                let Some(line) = finding.line_number.map(|v| v as i64) else {
                    return false;
                };
                match op {
                    CelCmpOp::Eq => line == *n,
                    CelCmpOp::Ne => line != *n,
                    CelCmpOp::Gt => line > *n,
                    CelCmpOp::Ge => line >= *n,
                    CelCmpOp::Lt => line < *n,
                    CelCmpOp::Le => line <= *n,
                }
            }
            (_, CelLiteral::Str(s)) => {
                let lhs = finding_field_str(*field, finding);
                let eq = if matches!(field, CelField::Severity | CelField::Kind) {
                    lhs.eq_ignore_ascii_case(s)
                } else {
                    lhs.as_ref() == s.as_str()
                };
                match op {
                    CelCmpOp::Eq => eq,
                    CelCmpOp::Ne => !eq,
                    _ => false,
                }
            }
            _ => false,
        },
    }
}

#[cfg(feature = "http-client")]
struct LiveSecretEndpointSpec {
    url: &'static str,
    headers: Vec<(&'static str, Zeroizing<String>)>,
    user_agent: Option<&'static str>,
}

#[cfg(feature = "http-client")]
fn build_live_secret_http_options(
    rule_id: &str,
    raw_token: &str,
) -> Result<HttpRequestOptions, LiveSecretVerificationResult> {
    let redacted_preview = redact_secret(raw_token);
    if raw_token.is_empty()
        || raw_token
            .bytes()
            .any(|b| !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\')
    {
        return Err(LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::UnsupportedRule,
            http_status: None,
            detail: "token contains unsafe control, non-ASCII, or quote/escape characters"
                .to_string(),
        });
    }

    let endpoint_spec: Option<LiveSecretEndpointSpec> = match rule_id {
        "github_classic_pat"
        | "github_fine_grained_pat"
        | "github_oauth_token"
        | "github_app_token" => Some(LiveSecretEndpointSpec {
            url: "https://api.github.com/user",
            headers: vec![(
                "Authorization",
                Zeroizing::new(format!("Bearer {raw_token}")),
            )],
            user_agent: Some("broomie-secret-audit"),
        }),
        "anthropic_api_key" => Some(LiveSecretEndpointSpec {
            url: "https://api.anthropic.com/v1/models",
            headers: vec![
                ("x-api-key", Zeroizing::new(raw_token.to_string())),
                (
                    "anthropic-version",
                    Zeroizing::new("2023-06-01".to_string()),
                ),
            ],
            user_agent: None,
        }),
        "openai_project_key" => Some(LiveSecretEndpointSpec {
            url: "https://api.openai.com/v1/models",
            headers: vec![(
                "Authorization",
                Zeroizing::new(format!("Bearer {raw_token}")),
            )],
            user_agent: None,
        }),
        "openrouter_api_key" => Some(LiveSecretEndpointSpec {
            url: "https://openrouter.ai/api/v1/auth/key",
            headers: vec![(
                "Authorization",
                Zeroizing::new(format!("Bearer {raw_token}")),
            )],
            user_agent: None,
        }),
        "gitlab_pat" => Some(LiveSecretEndpointSpec {
            url: "https://gitlab.com/api/v4/user",
            headers: vec![("PRIVATE-TOKEN", Zeroizing::new(raw_token.to_string()))],
            user_agent: None,
        }),
        "huggingface_token" => Some(LiveSecretEndpointSpec {
            url: "https://huggingface.co/api/whoami-v2",
            headers: vec![(
                "Authorization",
                Zeroizing::new(format!("Bearer {raw_token}")),
            )],
            user_agent: None,
        }),
        "slack_bot_token" | "slack_user_token" => Some(LiveSecretEndpointSpec {
            url: "https://slack.com/api/auth.test",
            headers: vec![(
                "Authorization",
                Zeroizing::new(format!("Bearer {raw_token}")),
            )],
            user_agent: None,
        }),
        _ => None,
    };

    let Some(spec) = endpoint_spec else {
        return Err(LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::UnsupportedRule,
            http_status: None,
            detail: format!("live verification is not implemented for rule `{rule_id}`"),
        });
    };

    let mut opts = HttpRequestOptions::get(spec.url);
    opts.headers = spec
        .headers
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    opts.timeout = LIVE_SECRET_HTTP_TIMEOUT;
    opts.connect_timeout = Some(LIVE_SECRET_CONNECT_TIMEOUT);
    opts.max_response_bytes = LIVE_SECRET_MAX_RESPONSE_BYTES;
    opts.max_redirects = 0;
    opts.https_only = true;
    opts.ssrf_policy = SsrfPolicy::public_only();
    opts.user_agent = spec.user_agent.map(str::to_string);
    Ok(opts)
}

#[cfg(feature = "http-client")]
fn execute_live_secret_http_probe(
    rule_id: &str,
    redacted_preview: String,
    mut opts: HttpRequestOptions,
    cancel: &CancellationToken,
) -> LiveSecretVerificationResult {
    let mut sink = io::sink();
    let probe_result = stream_to_writer(&opts, &mut sink, cancel);
    for (_, mut value) in opts.headers.drain(..) {
        value.zeroize();
    }

    match probe_result {
        Ok(summary) => LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::Active,
            http_status: Some(summary.status),
            detail: format!("HTTP {} (credential appears active)", summary.status),
        },
        Err(HttpClientError::HttpStatus {
            status: code @ (401 | 403),
            ..
        }) => LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::RevokedOrInvalid,
            http_status: Some(code),
            detail: format!("HTTP {code} (revoked or invalid)"),
        },
        Err(HttpClientError::HttpStatus { status, .. }) => LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::NetworkOrTimeoutError,
            http_status: Some(status),
            detail: format!("HTTP {status} (inconclusive live probe)"),
        },
        Err(HttpClientError::Timeout(_)) => LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::NetworkOrTimeoutError,
            http_status: None,
            detail: "live verification request timed out".to_string(),
        },
        Err(HttpClientError::SsrfBlocked { .. }) => LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::NetworkOrTimeoutError,
            http_status: None,
            detail: "live verification blocked by SSRF policy".to_string(),
        },
        Err(HttpClientError::Cancelled) => LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::NetworkOrTimeoutError,
            http_status: None,
            detail: "live verification cancelled".to_string(),
        },
        Err(_) => LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::NetworkOrTimeoutError,
            http_status: None,
            detail: "network error or timeout during live probe".to_string(),
        },
    }
}

/// Verifies a single raw token via pure-Rust SSRF-protected streaming HTTPS
/// (`broomie_platform::http`).
///
/// Never logs or includes `raw_token` in the returned [`LiveSecretVerificationResult`].
pub fn verify_live_secret(rule_id: &str, raw_token: &str) -> LiveSecretVerificationResult {
    let redacted_preview = redact_secret(raw_token);
    #[cfg(feature = "http-client")]
    {
        let opts = match build_live_secret_http_options(rule_id, raw_token) {
            Ok(opts) => opts,
            Err(err_res) => return err_res,
        };
        execute_live_secret_http_probe(rule_id, redacted_preview, opts, &CancellationToken::new())
    }
    #[cfg(not(feature = "http-client"))]
    {
        LiveSecretVerificationResult {
            rule_id: rule_id.to_string(),
            redacted_preview,
            status: LiveVerificationStatus::UnsupportedRule,
            http_status: None,
            detail: "live HTTP verification is disabled when compiled without `http-client`"
                .to_string(),
        }
    }
}

/// Backwards-compatible alias for [`verify_live_secret`].
///
/// Uses the pure-Rust `broomie_platform::http` streaming HTTPS client (no `curl` subprocess).
pub fn verify_live_secret_curl(rule_id: &str, raw_token: &str) -> LiveSecretVerificationResult {
    verify_live_secret(rule_id, raw_token)
}

/// Audits developer secret hygiene with CEL-style filtering and optional `verify_live`
/// (`false` strictly by default), returning a [`SecretHygieneReport`].
pub fn audit_secret_hygiene_with_options(
    paths: &StandardPaths,
    extra_project_roots: &[PathBuf],
    options: &SecretAuditOptions,
) -> Result<SecretHygieneReport, AnalyzerError> {
    Ok(audit_secret_hygiene_advanced(paths, extra_project_roots, options)?.report)
}

/// Advanced Secret Hygiene 2.0 audit supporting [`SecretFilterExpr`] filtering and strictly
/// opt-in `verify_live` via pure-Rust SSRF-protected HTTPS.
pub fn audit_secret_hygiene_advanced(
    paths: &StandardPaths,
    extra_project_roots: &[PathBuf],
    options: &SecretAuditOptions,
) -> Result<SecretHygieneAdvancedReport, AnalyzerError> {
    let filter_expr = match options.cel_filter.as_deref() {
        Some(expr) if !expr.trim().is_empty() => Some(SecretFilterExpr::parse(expr)?),
        _ => None,
    };

    let mut report = audit_secret_hygiene_with_roots(paths, extra_project_roots, options.max_files);
    if let Some(ref expr) = filter_expr {
        report = expr.apply(&report);
    }

    let mut live_verifications = Vec::new();
    if options.verify_live {
        // Re-scan only the files present in the filtered findings to verify structured tokens
        // transiently in RAM without ever retaining raw secrets in DTOs.
        let mut candidate_paths: Vec<PathBuf> = report
            .findings
            .iter()
            .filter(|f| {
                matches!(
                    f.kind,
                    SecretFindingKind::ShellHistoryToken
                        | SecretFindingKind::AgentMcpPlaintextSecret
                        | SecretFindingKind::PlaintextCloudCredentialCache
                )
            })
            .map(|f| f.path.clone())
            .collect();
        candidate_paths.sort();
        candidate_paths.dedup();

        let mut seen_redacted = HashSet::new();
        for p in candidate_paths {
            if !is_regular_non_symlink(&p) {
                continue;
            }
            let Some(content) = read_bounded_lossy(&p, MAX_INSPECT_FILE_BYTES) else {
                continue;
            };
            let mut raw_tokens: Vec<(&'static str, Zeroizing<String>)> = Vec::new();
            let mut dummy_out = Vec::new();
            for (idx, line) in content.lines().enumerate() {
                scan_line_redacted_tokens(line, idx + 1, &mut dummy_out, Some(&mut raw_tokens));
            }
            for (rule_id, tok) in raw_tokens {
                let red = redact_secret(tok.as_str());
                if !seen_redacted.insert((rule_id, red)) {
                    continue;
                }
                let res = verify_live_secret(rule_id, tok.as_str());
                live_verifications.push(res);
            }
        }
    }

    Ok(SecretHygieneAdvancedReport {
        report,
        live_verifications,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ace(mask: u32, id_auth: u8, subs: &[u32]) -> Vec<u8> {
        let ace_size = 8 + 8 + subs.len() * 4;
        let mut ace = vec![0u8; ace_size];
        ace[0] = 0; // ACCESS_ALLOWED_ACE_TYPE
        ace[2..4].copy_from_slice(&(ace_size as u16).to_le_bytes());
        ace[4..8].copy_from_slice(&mask.to_le_bytes());
        ace[8] = 1; // SID revision 1
        ace[9] = subs.len() as u8;
        ace[15] = id_auth;
        for (idx, sub) in subs.iter().enumerate() {
            let off = 16 + idx * 4;
            ace[off..off + 4].copy_from_slice(&sub.to_le_bytes());
        }
        ace
    }

    #[test]
    fn windows_dacl_parser_flags_everyone_and_builtin_users() {
        let ace_system = make_ace(0x001F_01FF, 5, &[18]); // S-1-5-18 (SYSTEM) - safe
        let ace_everyone = make_ace(0x0012_0089, 1, &[0]); // S-1-1-0 (Everyone) - weak
        let ace_users = make_ace(0x0012_0089, 5, &[32, 545]); // S-1-5-32-545 (BUILTIN\Users) - weak

        let total_size = 8 + ace_system.len() + ace_everyone.len() + ace_users.len();
        let mut acl = vec![0u8; 8];
        acl[0] = 2; // ACL_REVISION
        acl[2..4].copy_from_slice(&(total_size as u16).to_le_bytes());
        acl[4..6].copy_from_slice(&3u16.to_le_bytes());
        acl.extend_from_slice(&ace_system);
        acl.extend_from_slice(&ace_everyone);
        acl.extend_from_slice(&ace_users);

        let weak = inspect_windows_dacl_bytes(&acl);
        assert_eq!(weak.len(), 2);
        assert_eq!(weak[0].sid_string, "S-1-1-0");
        assert_eq!(weak[0].account_label, "Everyone");
        assert_eq!(weak[1].sid_string, "S-1-5-32-545");
        assert_eq!(weak[1].account_label, r"BUILTIN\Users");
    }

    #[test]
    fn secret_hygiene_curl_backslash_dacl_deny_inherit_ssh_nonkeys_and_pinning() {
        // SEC-19: backslash inside raw_token rejected cleanly against curl `-K -` quote escape.
        let escaped =
            verify_live_secret_curl("github_classic_pat", "ghp_abc\\\"\nurl=\"http://evil\"");
        assert_eq!(escaped.status, LiveVerificationStatus::UnsupportedRule);

        // SEC-20: INHERIT_ONLY_ACE and explicit ACCESS_DENIED_ACE suppress weak DACL false positives.
        let mut deny_everyone = make_ace(0x001F_01FF, 1, &[0]);
        deny_everyone[0] = 1; // ACCESS_DENIED_ACE_TYPE
        let allow_everyone = make_ace(0x0012_0089, 1, &[0]);
        let mut inherit_only_users = make_ace(0x0012_0089, 5, &[32, 545]);
        inherit_only_users[1] = 0x08; // INHERIT_ONLY_ACE
        let total = 8 + deny_everyone.len() + allow_everyone.len() + inherit_only_users.len();
        let mut acl = vec![
            2,
            0,
            (total as u16).to_le_bytes()[0],
            (total as u16).to_le_bytes()[1],
            3,
            0,
            0,
            0,
        ];
        acl.extend_from_slice(&deny_everyone);
        acl.extend_from_slice(&allow_everyone);
        acl.extend_from_slice(&inherit_only_users);
        assert!(inspect_windows_dacl_bytes(&acl).is_empty());

        // SEC-21: known_hosts*, authorized_keys*, *.csr/*.crt not flagged as private keys.
        assert!(!is_ssh_private_key_candidate(Path::new(
            "/home/u/.ssh/known_hosts.bak"
        )));
        assert!(!is_ssh_private_key_candidate(Path::new(
            "/home/u/.ssh/id_ed25519.pub"
        )));
        assert!(!is_ssh_private_key_candidate(Path::new(
            "/home/u/.ssh/client.crt"
        )));
        assert!(is_ssh_private_key_candidate(Path::new(
            "/home/u/.ssh/id_ed25519"
        )));

        // SEC-29: caret npm ranges and partial uvx `--with` specs fail closed.
        assert!(!is_npm_pkg_version_pinned("pkg@^1.2.3"));
        assert!(!is_npm_pkg_version_pinned("pkg@~1.2.3"));
        assert!(is_npm_pkg_version_pinned("@scope/pkg@1.2.3"));
        assert!(!is_uvx_pkg_version_pinned("pkg"));
        assert!(is_remote_cleartext_http("http://0.0.0.0:8080/mcp"));
        assert!(!is_remote_cleartext_http("http://127.0.0.1:8080/mcp"));
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn live_secret_http_options_enforce_https_ssrf_redirects_and_all_supported_rules() {
        let cases = [
            (
                "github_classic_pat",
                "ghp_1234567890abcdef",
                "https://api.github.com/user",
                "Authorization",
                "Bearer ghp_1234567890abcdef",
                Some("broomie-secret-audit"),
            ),
            (
                "github_fine_grained_pat",
                "github_pat_abc123",
                "https://api.github.com/user",
                "Authorization",
                "Bearer github_pat_abc123",
                Some("broomie-secret-audit"),
            ),
            (
                "github_oauth_token",
                "gho_abc123",
                "https://api.github.com/user",
                "Authorization",
                "Bearer gho_abc123",
                Some("broomie-secret-audit"),
            ),
            (
                "github_app_token",
                "ghs_abc123",
                "https://api.github.com/user",
                "Authorization",
                "Bearer ghs_abc123",
                Some("broomie-secret-audit"),
            ),
            (
                "anthropic_api_key",
                "sk-ant-api03-test",
                "https://api.anthropic.com/v1/models",
                "x-api-key",
                "sk-ant-api03-test",
                None,
            ),
            (
                "openai_project_key",
                "sk-proj-test",
                "https://api.openai.com/v1/models",
                "Authorization",
                "Bearer sk-proj-test",
                None,
            ),
            (
                "openrouter_api_key",
                "sk-or-v1-test",
                "https://openrouter.ai/api/v1/auth/key",
                "Authorization",
                "Bearer sk-or-v1-test",
                None,
            ),
            (
                "gitlab_pat",
                "glpat-test",
                "https://gitlab.com/api/v4/user",
                "PRIVATE-TOKEN",
                "glpat-test",
                None,
            ),
            (
                "huggingface_token",
                "hf_test123",
                "https://huggingface.co/api/whoami-v2",
                "Authorization",
                "Bearer hf_test123",
                None,
            ),
            (
                "slack_bot_token",
                "xoxb-test",
                "https://slack.com/api/auth.test",
                "Authorization",
                "Bearer xoxb-test",
                None,
            ),
            (
                "slack_user_token",
                "xoxp-test",
                "https://slack.com/api/auth.test",
                "Authorization",
                "Bearer xoxp-test",
                None,
            ),
        ];

        for (rule_id, token, expected_url, hdr_name, hdr_val, expected_ua) in cases {
            let Ok(opts) = build_live_secret_http_options(rule_id, token) else {
                panic!("expected valid HTTP options for {rule_id}");
            };
            assert_eq!(opts.url, expected_url);
            assert!(opts.https_only);
            assert_eq!(opts.max_redirects, 0);
            assert_eq!(opts.ssrf_policy, SsrfPolicy::public_only());
            assert_eq!(opts.timeout, LIVE_SECRET_HTTP_TIMEOUT);
            assert_eq!(opts.connect_timeout, Some(LIVE_SECRET_CONNECT_TIMEOUT));
            assert_eq!(opts.max_response_bytes, LIVE_SECRET_MAX_RESPONSE_BYTES);
            assert_eq!(opts.user_agent.as_deref(), expected_ua);
            assert!(
                opts.headers
                    .iter()
                    .any(|(k, v)| k == hdr_name && v == hdr_val),
                "missing expected auth header `{hdr_name}` for {rule_id}"
            );
        }

        let unknown = verify_live_secret("unknown_rule", "tok_1234567890");
        assert_eq!(unknown.status, LiveVerificationStatus::UnsupportedRule);
        assert!(!unknown.detail.contains("tok_1234567890"));

        let empty = verify_live_secret("github_classic_pat", "");
        assert_eq!(empty.status, LiveVerificationStatus::UnsupportedRule);
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn live_secret_http_probe_blocks_ssrf_streams_statuses_and_enforces_limits() {
        use broomie_platform::http::IpCidr;
        use std::io::{BufRead, BufReader, Write};
        use std::net::{IpAddr, TcpListener};

        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind loopback");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };

        // 1. Default SsrfPolicy::public_only() blocks loopback before connect.
        let mut ssrf_opts = HttpRequestOptions::get(format!("http://{addr}/user"));
        ssrf_opts.https_only = false;
        ssrf_opts.ssrf_policy = SsrfPolicy::public_only();
        let ssrf_res = execute_live_secret_http_probe(
            "github_classic_pat",
            "ghp_...cdef".to_string(),
            ssrf_opts,
            &CancellationToken::new(),
        );
        assert_eq!(
            ssrf_res.status,
            LiveVerificationStatus::NetworkOrTimeoutError
        );
        assert_eq!(ssrf_res.http_status, None);
        assert!(ssrf_res.detail.contains("SSRF"));

        // 2. Local loopback test server verifying 200, 401, 403, 302 (no redirect), and size cap.
        let handle = std::thread::spawn(move || {
            for idx in 0..5 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = BufReader::new(cloned);
                let mut header_lines = Vec::new();
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    header_lines.push(line.clone());
                    line.clear();
                }
                assert!(
                    header_lines.iter().any(|h| h
                        .to_ascii_lowercase()
                        .contains("authorization: bearer ghp_supersecret")),
                    "expected bearer header on request {idx}: {header_lines:?}"
                );
                let resp = match idx {
                    0 => b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"ok\":true}".to_vec(),
                    1 => b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope".to_vec(),
                    2 => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\nConnection: close\r\n\r\nforb".to_vec(),
                    3 => format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes(),
                    _ => b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n".to_vec(),
                };
                drop(stream.write_all(&resp));
                drop(stream.flush());
            }
        });

        let cidr = match addr.ip() {
            IpAddr::V4(v4) => match IpCidr::new_v4(v4, 32) {
                Ok(c) => c,
                Err(e) => panic!("cidr: {e}"),
            },
            IpAddr::V6(v6) => match IpCidr::new_v6(v6, 128) {
                Ok(c) => c,
                Err(e) => panic!("cidr: {e}"),
            },
        };
        let make_local_opts = |max_bytes: u64| {
            let mut opts = HttpRequestOptions::get(format!("http://{addr}/user"));
            opts.https_only = false;
            opts.max_redirects = 0;
            opts.max_response_bytes = max_bytes;
            opts.ssrf_policy = SsrfPolicy::with_allowed_private_cidrs(vec![cidr]);
            opts.headers = vec![(
                "Authorization".to_string(),
                "Bearer ghp_supersecret_token_never_leaked".to_string(),
            )];
            opts
        };

        let active = execute_live_secret_http_probe(
            "github_classic_pat",
            "ghp_...aked".to_string(),
            make_local_opts(1024),
            &CancellationToken::new(),
        );
        assert_eq!(active.status, LiveVerificationStatus::Active);
        assert_eq!(active.http_status, Some(200));
        assert!(!active.detail.contains("supersecret"));

        let rev_401 = execute_live_secret_http_probe(
            "github_classic_pat",
            "ghp_...aked".to_string(),
            make_local_opts(1024),
            &CancellationToken::new(),
        );
        assert_eq!(rev_401.status, LiveVerificationStatus::RevokedOrInvalid);
        assert_eq!(rev_401.http_status, Some(401));

        let rev_403 = execute_live_secret_http_probe(
            "github_classic_pat",
            "ghp_...aked".to_string(),
            make_local_opts(1024),
            &CancellationToken::new(),
        );
        assert_eq!(rev_403.status, LiveVerificationStatus::RevokedOrInvalid);
        assert_eq!(rev_403.http_status, Some(403));

        // 302 redirect is NOT followed when max_redirects == 0.
        let redir = execute_live_secret_http_probe(
            "github_classic_pat",
            "ghp_...aked".to_string(),
            make_local_opts(1024),
            &CancellationToken::new(),
        );
        assert_eq!(redir.status, LiveVerificationStatus::NetworkOrTimeoutError);
        assert_eq!(redir.http_status, Some(302));

        // Over-limit 200 response triggers ResponseTooLarge -> NetworkOrTimeoutError.
        let too_big = execute_live_secret_http_probe(
            "github_classic_pat",
            "ghp_...aked".to_string(),
            make_local_opts(256),
            &CancellationToken::new(),
        );
        assert_eq!(
            too_big.status,
            LiveVerificationStatus::NetworkOrTimeoutError
        );
        assert_eq!(too_big.http_status, None);

        drop(handle.join());
    }
}
