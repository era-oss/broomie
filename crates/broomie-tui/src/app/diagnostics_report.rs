use std::path::{Path, PathBuf};

use broomie_core::platform::{LinuxDistro, OsKind, PlatformProfile, StandardPaths};
use broomie_core::{DiagnosticEntry, DiagnosticOrigin, format_bug_report};
use chrono::{DateTime, Utc};

use super::state::{LogFilter, LogSessionFilter};

/// Maximum number of saved diagnostic report files retained in `<log_dir>/reports`.
pub const MAX_SAVED_DIAGNOSTIC_REPORTS: usize = 30;

const TOKEN_PREFIX_MIN_LEN: [(&str, usize); 11] = [
    ("ghp_", 6),
    ("gho_", 6),
    ("ghu_", 6),
    ("ghs_", 6),
    ("ghr_", 6),
    ("github_pat_", 6),
    ("sk-", 16),
    ("xoxb-", 6),
    ("xoxp-", 6),
    ("xoxa-", 6),
    ("AIza", 6),
];

const SECRET_KV_KEYS: [&str; 25] = [
    "virustotal_api_key",
    "aws_secret_access_key",
    "aws_session_token",
    "access_token",
    "refresh_token",
    "auth_token",
    "oauth_token",
    "client_secret",
    "client-secret",
    "private_key",
    "private-key",
    "private key",
    "secret_key",
    "secret-key",
    "api_key",
    "api-key",
    "apikey",
    "x-apikey",
    "x-api-key",
    "authorization",
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
];

fn contains_token_prefix(line: &str, prefix: &str, min_len: usize) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(prefix) {
        let idx = start + rel;
        let boundary_ok = idx == 0
            || !matches!(
                bytes[idx - 1],
                b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'-'
            );
        let after = &line[idx + prefix.len()..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            .count();
        if boundary_ok && token_len >= min_len {
            return true;
        }
        start = idx + prefix.len();
    }
    false
}

fn contains_bearer_token(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find("bearer ") {
        let idx = start + rel;
        start = idx + "bearer ".len();
        let boundary_ok = idx == 0
            || !matches!(
                bytes[idx - 1],
                b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'/' | b'\\'
            );
        if !boundary_ok {
            continue;
        }
        let rest = lower[start..].trim_start_matches([' ', '\t']);
        let tok_end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '>')
            })
            .unwrap_or(rest.len());
        let tok = &rest[..tok_end];
        if tok.len() >= 8
            && (tok.len() >= 20
                || tok.bytes().any(|b| {
                    b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'+' | b'/' | b'=' | b'-')
                }))
        {
            return true;
        }
    }
    false
}

fn contains_secret_kv_assignment(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for key in SECRET_KV_KEYS {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(key) {
            let idx = search_from + rel;
            search_from = idx + key.len();

            let mut pos = idx + key.len();
            let quoted_key = if idx > 0
                && matches!(bytes[idx - 1], b'"' | b'\'')
                && pos < bytes.len()
                && bytes[pos] == bytes[idx - 1]
            {
                pos += 1;
                true
            } else {
                false
            };

            while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            let Some(&sep) = bytes.get(pos) else {
                continue;
            };
            if !matches!(sep, b'=' | b':') {
                continue;
            }
            pos += 1;

            while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            if pos >= bytes.len() {
                continue;
            }

            let boundary_ok = if quoted_key {
                let q_idx = idx - 1;
                q_idx == 0 || !matches!(bytes[q_idx - 1], b'/' | b'\\')
            } else if sep == b'=' {
                let mut ident_start = idx;
                while ident_start > 0
                    && matches!(
                        bytes[ident_start - 1],
                        b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'
                    )
                {
                    ident_start -= 1;
                }
                ident_start == 0 || !matches!(bytes[ident_start - 1], b'/' | b'\\')
            } else {
                idx == 0
                    || !matches!(
                        bytes[idx - 1],
                        b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'/' | b'\\'
                    )
            };
            if boundary_ok {
                return true;
            }
        }
    }
    false
}

fn contains_url_credentials(line: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find("://") {
        let auth_start = search_from + rel + 3;
        let rest = &line[auth_start..];
        let auth_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some((userinfo, _host)) = authority.rsplit_once('@')
            && userinfo.contains(':')
        {
            return true;
        }
        search_from = auth_start;
    }
    false
}

fn line_has_sensitive_secret(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("-----begin ") && lower.contains("private key") {
        return true;
    }
    if contains_secret_kv_assignment(&lower) || contains_bearer_token(&lower) {
        return true;
    }
    if contains_url_credentials(line) {
        return true;
    }
    TOKEN_PREFIX_MIN_LEN
        .iter()
        .any(|(p, min_len)| contains_token_prefix(line, p, *min_len))
}

fn redact_home_segments(line: &str) -> String {
    let mut s = line.to_string();
    let prefixes: [(&str, bool); 4] = [
        ("/Users/", false),
        ("/home/", false),
        ("c:\\users\\", true),
        ("c:/users/", true),
    ];
    for (prefix, case_insensitive) in prefixes {
        let mut search_from = 0;
        while search_from < s.len() {
            let hay = if case_insensitive {
                s[search_from..].to_ascii_lowercase()
            } else {
                s[search_from..].to_string()
            };
            let Some(rel) = hay.find(prefix) else {
                break;
            };
            let start = search_from + rel + prefix.len();
            if s[start..].starts_with("<user>") {
                search_from = start + "<user>".len();
                continue;
            }
            let end_rel = s[start..]
                .char_indices()
                .find(|&(_, ch)| {
                    ch.is_whitespace()
                        || matches!(
                            ch,
                            '/' | '\\' | ':' | ';' | ',' | '"' | '\'' | ')' | ']' | '>' | '`'
                        )
                })
                .map(|(idx, _)| idx)
                .unwrap_or(s.len() - start);
            let end = start + end_rel;
            if end > start {
                s.replace_range(start..end, "<user>");
                search_from = start + "<user>".len();
            } else {
                search_from = start;
            }
        }
    }
    s
}

/// Redacts home-directory usernames and lines containing credentials, API keys, or tokens
/// before copying diagnostic reports to the clipboard.
pub fn redact_diagnostic_text(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let redacted_line = redact_home_segments(line);
        if line_has_sensitive_secret(&redacted_line) {
            out.push_str("[REDACTED SECRET LINE]");
        } else {
            out.push_str(&redacted_line);
        }
        out.push('\n');
    }
    out
}

fn format_os_for_report(os: &OsKind) -> String {
    match os {
        OsKind::Linux(distro) => match distro {
            LinuxDistro::Arch => "Linux (Arch)".to_string(),
            LinuxDistro::Omarchy => "Linux (Omarchy)".to_string(),
            LinuxDistro::Debian => "Linux (Debian)".to_string(),
            LinuxDistro::Ubuntu => "Linux (Ubuntu)".to_string(),
            LinuxDistro::Fedora => "Linux (Fedora)".to_string(),
            LinuxDistro::NixOs => "Linux (NixOS)".to_string(),
            LinuxDistro::OpenSuse => "Linux (openSUSE)".to_string(),
            LinuxDistro::Alpine => "Linux (Alpine)".to_string(),
            LinuxDistro::Other(name) => format!("Linux ({name})"),
        },
        OsKind::MacOs { version } => format!("macOS {version}"),
        OsKind::Windows { build } => format!("Windows {build}"),
    }
}

/// Formats a single [`DiagnosticEntry`] as a redacted Markdown Diagnostic Report matching
/// `broomie-gui` (`## Broomie Diagnostic Report`).
pub fn format_selected_diagnostic_report(
    entry: &DiagnosticEntry,
    profile: &PlatformProfile,
) -> String {
    let raw = format_bug_report(entry, profile);
    redact_diagnostic_text(&raw)
}

/// Formats all visible/filtered [`DiagnosticEntry`] records as a multi-entry redacted
/// Markdown Diagnostic Report.
pub fn format_filtered_diagnostic_report(
    entries: &[&DiagnosticEntry],
    profile: &PlatformProfile,
    severity_filter: LogFilter,
    session_filter: LogSessionFilter,
    search_query: &str,
) -> String {
    let mut env_flags = Vec::new();
    if profile.is_wsl {
        env_flags.push("WSL");
    }
    if profile.is_container {
        env_flags.push("Container");
    }
    let env_suffix = if env_flags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", env_flags.join(", "))
    };

    let live_count = entries.iter().filter(|e| !e.is_persisted_history()).count();
    let history_count = entries.len().saturating_sub(live_count);
    let entry_word = if entries.len() == 1 {
        "entry"
    } else {
        "entries"
    };

    let severity_label = match severity_filter {
        LogFilter::All => "All",
        LogFilter::Errors => "Errors",
        LogFilter::Warnings => "Warnings",
    };
    let session_label = match session_filter {
        LogSessionFilter::All => "All Sessions",
        LogSessionFilter::CurrentSession => "Current session",
        LogSessionFilter::History => "History (broomie.log)",
    };
    let trimmed_search = search_query.trim();
    let filters_line = if trimmed_search.is_empty() {
        format!("Severity={severity_label}, Session={session_label}")
    } else {
        format!("Severity={severity_label}, Session={session_label}, Search=\"{trimmed_search}\"")
    };

    let mut out = format!(
        "## Broomie Diagnostic Report ({} {entry_word})\n\n\
         - **Broomie Version**: {}\n\
         - **Session**: {live_count} current session, {history_count} persisted broomie.log\n\
         - **OS / Arch**: {} / {}{}\n\
         - **Privilege**: {:?}\n\
         - **Filters**: {}\n\
         - **Entries**: {}\n",
        entries.len(),
        env!("CARGO_PKG_VERSION"),
        format_os_for_report(&profile.os),
        profile.arch,
        env_suffix,
        profile.privilege,
        filters_line,
        entries.len(),
    );

    for (idx, entry) in entries.iter().enumerate() {
        let origin_line = match entry.origin {
            DiagnosticOrigin::Live => "- **Session**: Current session",
            DiagnosticOrigin::PersistedFile => {
                "- **Origin**: Persisted broomie.log (previous session)"
            }
        };
        out.push_str(&format!(
            "\n---\n\n\
             ### Entry {} — [{}] `{}`\n\n\
             {}\n\
             - **Timestamp**: {}\n\
             - **Severity**: {}\n\
             - **Source**: `{}`\n\n\
             #### Message\n\n{}\n",
            idx + 1,
            entry.level,
            entry.source,
            origin_line,
            entry.timestamp.to_rfc3339(),
            entry.level,
            entry.source,
            entry.message,
        ));
        if let Some(detail) = &entry.detail
            && !detail.trim().is_empty()
        {
            out.push_str("\n#### Details\n\n```text\n");
            out.push_str(detail);
            if !detail.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("```\n");
        }
    }

    redact_diagnostic_text(&out)
}

/// Parses a copied report header to distinguish single-entry (`Some(None)`) from multi-entry
/// (`Some(Some(count))`) diagnostic reports. Returns `None` if `text` is not a diagnostic report.
pub(crate) fn parse_diagnostic_report_count(text: &str) -> Option<Option<usize>> {
    if !text.starts_with("## Broomie Diagnostic Report") {
        return None;
    }
    if let Some(rest) = text.strip_prefix("## Broomie Diagnostic Report (")
        && let Some(count_str) = rest.split_whitespace().next()
        && let Ok(count) = count_str.parse::<usize>()
    {
        return Some(Some(count));
    }
    Some(None)
}

/// Returns the diagnostic report directory under the configured log directory (`<log_dir>/reports`).
#[must_use]
pub fn diagnostic_reports_dir(paths: &StandardPaths) -> PathBuf {
    paths
        .broomie_log_file()
        .parent()
        .map_or_else(|| paths.state_dir.clone(), Path::to_path_buf)
        .join("reports")
}

/// Saves a redacted Markdown diagnostic report to `<reports_dir>/diagnostic-report-<YYYYMMDD-HHMMSS>.md`
/// and prunes older report files so at most [`MAX_SAVED_DIAGNOSTIC_REPORTS`] (30) remain.
pub fn save_diagnostic_report_to_dir(
    reports_dir: &Path,
    report: &str,
    now: DateTime<Utc>,
) -> std::io::Result<PathBuf> {
    use std::io::Write as _;

    std::fs::create_dir_all(reports_dir)?;
    let base_stem = format!("diagnostic-report-{}", now.format("%Y%m%d-%H%M%S"));
    let mut suffix = 0usize;
    let candidate = loop {
        let path = if suffix == 0 {
            reports_dir.join(format!("{base_stem}.md"))
        } else {
            reports_dir.join(format!("{base_stem}-{suffix:02}.md"))
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut file) => {
                file.write_all(report.as_bytes())?;
                file.flush()?;
                break path;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                suffix = suffix.saturating_add(1);
                if suffix > 9999 {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    };

    prune_old_diagnostic_reports(reports_dir, MAX_SAVED_DIAGNOSTIC_REPORTS);
    Ok(candidate)
}

fn prune_old_diagnostic_reports(reports_dir: &Path, max_keep: usize) {
    let Ok(entries) = std::fs::read_dir(reports_dir) else {
        return;
    };
    let mut report_files: Vec<(std::time::SystemTime, String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name_os = entry.file_name();
            let name = name_os.to_str()?.to_string();
            if !name.starts_with("diagnostic-report-") || !name.ends_with(".md") {
                return None;
            }
            let path = entry.path();
            let meta = entry.metadata().ok()?;
            if !meta.is_file() {
                return None;
            }
            let modified = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            Some((modified, name, path))
        })
        .collect();

    if report_files.len() <= max_keep {
        return;
    }

    // Sort newest-first (by mtime, then filename) so excess oldest files are removed cleanly.
    report_files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, _, stale_path) in report_files.into_iter().skip(max_keep) {
        if let Err(err) = std::fs::remove_file(&stale_path) {
            tracing::debug!(%err, path = %stale_path.display(), "failed pruning stale diagnostic report");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::redact_diagnostic_text;

    #[test]
    fn preserves_benign_diagnostic_messages_while_redacting_real_secrets() {
        let benign = [
            "Authentication failed: wrong password",
            "Failed to open /etc/passwd: Permission denied",
            "Read /etc/passwd",
            "ssh: invalid private key format in /Users/alice/.ssh/id_ed25519",
            "VirusTotal lookup disabled: configure `virustotal_api_key` in BroomieConfig",
            "configured `virustotal_api_key`: empty value",
            "Mirror selected: sk-mirror-eu (latency 12ms)",
            "Missing bearer token in diagnostic probe",
            "sudo: wrong_password: 3 incorrect attempts",
        ];
        for line in benign {
            let redacted = redact_diagnostic_text(line);
            assert!(
                !redacted.contains("[REDACTED SECRET LINE]"),
                "benign line was falsely redacted: `{line}` -> `{redacted}`"
            );
        }
        let path_redacted = redact_diagnostic_text(
            "ssh: invalid private key format in /Users/alice/.ssh/id_ed25519",
        );
        assert!(path_redacted.contains("/Users/<user>/.ssh/id_ed25519"));
        assert!(!path_redacted.contains("alice"));

        let secrets = [
            "password=hunter2",
            "password: super secret pass",
            "\"password\": \"hunter2\"",
            "DB_PASSWORD=hunter2",
            "api_key=vt_secret_123",
            "x-api-key: vt_secret_123",
            "Authorization: Bearer topsecret",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
            "ghp_1234567890abcdef",
            "sk-1234567890abcdef",
            "sk-proj-1234567890abcdef",
            "xoxb-1234567890",
            "AIzaSyDummyKey1234567890",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "https://alice:toppass@proxy.internal:8080/api",
        ];
        for line in secrets {
            let redacted = redact_diagnostic_text(line);
            assert_eq!(
                redacted.trim_end(),
                "[REDACTED SECRET LINE]",
                "secret line was NOT redacted: `{line}` -> `{redacted}`"
            );
        }
    }
}
