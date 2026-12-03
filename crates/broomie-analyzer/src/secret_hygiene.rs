//! Strictly read-only, redacted developer secret & credential hygiene auditor (F15b).
//!
//! **CRITICAL INVARIANT**: Raw secret or token values are NEVER stored, returned in DTOs,
//! logged, or printed. Every matched credential value is immediately transformed via
//! [`redact_secret`] before any finding struct is constructed.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use serde::{Deserialize, Serialize};

/// Bounded max bytes read per shell history or credential config file (2 MiB).
const MAX_INSPECT_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Bounded max directory walk depth when searching for stale `.env` backups.
const MAX_ENV_WALK_DEPTH: usize = 3;

/// Severity level for a secret hygiene finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecretSeverity {
    /// High-confidence exposed secret or group/world-readable SSH private key.
    High,
    /// Stale backup `.env` file or plaintext credential cache.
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

    // 4. Stale `.env` backup files under `paths.home` and `extra_project_roots`.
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
            rule_id: "gitlab_pat",
            prefix: "glpat-",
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

fn inspect_ssh_key_permissions(path: &Path, out: &mut Vec<SecretHygieneFinding>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                out.push(SecretHygieneFinding {
                    id: format!("ssh-perm:{}", path.display()),
                    kind: SecretFindingKind::WeakSshKeyPermissions,
                    severity: SecretSeverity::High,
                    rule_id: "ssh_weak_key_permissions".to_string(),
                    path: path.to_path_buf(),
                    line_number: None,
                    redacted_preview: format!(
                        "SSH private key permissions {mode:04o} allow group/other access"
                    ),
                    remediation: format!(
                        "Restrict key permissions with `chmod 0600 {}`",
                        path.display()
                    ),
                    can_fix_permissions: true,
                });
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, out);
    }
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
    budget: usize,
    scanned_files: &mut usize,
    seen_paths: &mut HashSet<PathBuf>,
    out: &mut Vec<SecretHygieneFinding>,
) {
    if !root.is_dir() {
        return;
    }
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
