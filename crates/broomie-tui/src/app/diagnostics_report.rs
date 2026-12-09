use std::path::{Path, PathBuf};

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    DiagnosticEntry, DiagnosticEnvironment, Language, format_bug_report_with_env,
    format_bundle_report,
};
use chrono::{DateTime, Utc};

use crate::i18n::{tr, tr_fmt};

use super::state::{LogFilter, LogSessionFilter};

/// Maximum number of saved diagnostic report files retained in `<log_dir>/reports`.
pub const MAX_SAVED_DIAGNOSTIC_REPORTS: usize = broomie_core::MAX_SAVED_DIAGNOSTIC_REPORTS;

/// Redacts home-directory usernames and lines containing credentials, API keys, or tokens
/// before copying or saving diagnostic reports.
#[must_use]
pub fn redact_diagnostic_text(raw: &str) -> String {
    broomie_core::redact_diagnostic_text(raw, true)
}

/// Formats a single [`DiagnosticEntry`] as a redacted Markdown Diagnostic Report.
#[must_use]
pub fn format_selected_diagnostic_report(
    entry: &DiagnosticEntry,
    profile: &PlatformProfile,
) -> String {
    format_selected_diagnostic_report_with_env(entry, profile, None)
}

/// Formats a single [`DiagnosticEntry`] with runtime [`DiagnosticEnvironment`] context as a
/// redacted Markdown Diagnostic Report.
#[must_use]
pub fn format_selected_diagnostic_report_with_env(
    entry: &DiagnosticEntry,
    profile: &PlatformProfile,
    env: Option<&DiagnosticEnvironment>,
) -> String {
    let raw = format_bug_report_with_env(entry, profile, env);
    redact_diagnostic_text(&raw)
}

fn format_filter_summary(
    severity_filter: LogFilter,
    session_filter: LogSessionFilter,
    search_query: &str,
    lang: Language,
) -> String {
    let severity_label = match severity_filter {
        LogFilter::All => tr(lang, "logs.filter_all"),
        LogFilter::Errors => tr(lang, "logs.filter_errors"),
        LogFilter::Warnings => tr(lang, "logs.filter_warnings"),
    };
    let session_label = match session_filter {
        LogSessionFilter::All => tr(lang, "gui.logs.session_all"),
        LogSessionFilter::CurrentSession => tr(lang, "gui.logs.session_live"),
        LogSessionFilter::History => tr(lang, "gui.logs.session_history"),
    };
    let trimmed_search = search_query.trim();
    if trimmed_search.is_empty() {
        tr_fmt(
            lang,
            "tui_m.diag_filter_summary",
            &[("severity", severity_label), ("session", session_label)],
        )
    } else {
        tr_fmt(
            lang,
            "tui_m.diag_filter_summary_search",
            &[
                ("severity", severity_label),
                ("session", session_label),
                ("search", trimmed_search),
            ],
        )
    }
}

/// Formats all visible/filtered [`DiagnosticEntry`] records as a multi-entry redacted
/// Markdown Diagnostic Report.
#[must_use]
pub fn format_filtered_diagnostic_report(
    entries: &[&DiagnosticEntry],
    profile: &PlatformProfile,
    severity_filter: LogFilter,
    session_filter: LogSessionFilter,
    search_query: &str,
) -> String {
    format_filtered_diagnostic_report_with_env_for(
        entries,
        profile,
        None,
        severity_filter,
        session_filter,
        search_query,
        Language::En,
    )
}

/// Formats all visible/filtered [`DiagnosticEntry`] records with runtime [`DiagnosticEnvironment`]
/// context as a multi-entry redacted Markdown Diagnostic Report.
#[must_use]
pub fn format_filtered_diagnostic_report_with_env(
    entries: &[&DiagnosticEntry],
    profile: &PlatformProfile,
    env: Option<&DiagnosticEnvironment>,
    severity_filter: LogFilter,
    session_filter: LogSessionFilter,
    search_query: &str,
) -> String {
    format_filtered_diagnostic_report_with_env_for(
        entries,
        profile,
        env,
        severity_filter,
        session_filter,
        search_query,
        Language::En,
    )
}

/// Formats all visible/filtered [`DiagnosticEntry`] records with localized filter metadata for `lang`.
#[must_use]
pub fn format_filtered_diagnostic_report_with_env_for(
    entries: &[&DiagnosticEntry],
    profile: &PlatformProfile,
    env: Option<&DiagnosticEnvironment>,
    severity_filter: LogFilter,
    session_filter: LogSessionFilter,
    search_query: &str,
    lang: Language,
) -> String {
    let filter_summary = format_filter_summary(severity_filter, session_filter, search_query, lang);
    let raw = format_bundle_report(entries, profile, env, Some(&filter_summary));
    redact_diagnostic_text(&raw)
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
    broomie_core::diagnostic_reports_dir(paths)
}

/// Saves a redacted Markdown diagnostic report to `<reports_dir>/diagnostic-report-<YYYYMMDD-HHMMSS>.md`
/// and prunes older report files so at most [`MAX_SAVED_DIAGNOSTIC_REPORTS`] (30) remain.
pub fn save_diagnostic_report_to_dir(
    reports_dir: &Path,
    report: &str,
    now: DateTime<Utc>,
) -> std::io::Result<PathBuf> {
    broomie_core::save_diagnostic_report_to_dir(reports_dir, report, now)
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
