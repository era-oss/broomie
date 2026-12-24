use std::io::Write;

use broomie_core::BroomieError;
use broomie_i18n::{Language, detect_system_language, tr, tr_fmt, tr_plural, tr_plural_fmt};
use miette::IntoDiagnostic;
use serde::Serialize;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

tokio::task_local! {
    /// Active UI/CLI output language for the current CLI command invocation.
    pub static CLI_LANG: Language;
}

/// Returns the active [`Language`] for the current CLI task (defaults to [`Language::En`]).
#[must_use]
pub fn current_cli_lang() -> Language {
    CLI_LANG.try_with(|l| *l).unwrap_or(Language::En)
}

/// Looks up a localized CLI string for [`current_cli_lang`].
#[must_use]
pub fn cli_tr(key: &str) -> &'static str {
    tr(current_cli_lang(), key)
}

/// Formats a localized CLI template for [`current_cli_lang`].
#[must_use]
pub fn cli_tr_fmt(key: &str, args: &[(&str, &str)]) -> String {
    tr_fmt(current_cli_lang(), key, args)
}

/// Looks up a pluralized localized CLI string for [`current_cli_lang`].
#[must_use]
pub fn cli_tr_plural(key: &str, count: usize) -> &'static str {
    tr_plural(current_cli_lang(), key, count)
}

/// Formats a pluralized localized CLI template for [`current_cli_lang`].
#[must_use]
pub fn cli_tr_plural_fmt(key: &str, count: usize, args: &[(&str, &str)]) -> String {
    tr_plural_fmt(current_cli_lang(), key, count, args)
}

fn is_c_or_posix_locale(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let first = trimmed.split(':').next().unwrap_or("").trim();
    let base = first.split(['.', '@']).next().unwrap_or("").trim();
    base.eq_ignore_ascii_case("c") || base.eq_ignore_ascii_case("posix")
}

/// Resolves the effective CLI output language from `--lang`, `BROOMIE_LANG`, `LC_ALL`,
/// optional loaded config language, `LC_MESSAGES` / `LANG`, and OS locale detection.
///
/// `LC_ALL=C` / `POSIX` (including `C.UTF-8`) enforces a script-safe [`Language::En`] default.
#[must_use]
pub fn resolve_cli_language_from_env<F>(
    cli_lang: Option<Language>,
    config_lang: Option<Language>,
    mut get_var: F,
    os_fallback: Language,
) -> Language
where
    F: FnMut(&str) -> Option<String>,
{
    if let Some(lang) = cli_lang {
        return lang;
    }
    if let Some(raw) = get_var("BROOMIE_LANG") {
        if is_c_or_posix_locale(&raw) {
            return Language::En;
        }
        if let Some(lang) = Language::from_code(&raw) {
            return lang;
        }
    }
    if let Some(raw) = get_var("LC_ALL")
        && !raw.trim().is_empty()
    {
        if is_c_or_posix_locale(&raw) {
            return Language::En;
        }
        if let Some(lang) = Language::from_code(&raw) {
            return lang;
        }
    }
    if let Some(lang) = config_lang {
        return lang;
    }
    for key in ["LC_MESSAGES", "LANG"] {
        if let Some(raw) = get_var(key)
            && !raw.trim().is_empty()
        {
            if is_c_or_posix_locale(&raw) {
                return Language::En;
            }
            if let Some(lang) = Language::from_code(&raw) {
                return lang;
            }
        }
    }
    os_fallback
}

/// Returns `true` when `cli_lang` and high-priority env vars (`BROOMIE_LANG`, `LC_ALL`)
/// do not already determine the CLI language, so `config_lang` from disk would be consulted.
#[must_use]
pub fn cli_lang_needs_config(cli_lang: Option<Language>) -> bool {
    if cli_lang.is_some() {
        return false;
    }
    if let Ok(raw) = std::env::var("BROOMIE_LANG")
        && (is_c_or_posix_locale(&raw) || Language::from_code(&raw).is_some())
    {
        return false;
    }
    if let Ok(raw) = std::env::var("LC_ALL")
        && !raw.trim().is_empty()
        && (is_c_or_posix_locale(&raw) || Language::from_code(&raw).is_some())
    {
        return false;
    }
    true
}

/// Resolves the effective CLI output language using the process environment and OS locale.
#[must_use]
pub fn resolve_cli_language(cli_lang: Option<Language>, config_lang: Option<Language>) -> Language {
    resolve_cli_language_from_env(
        cli_lang,
        config_lang,
        |k| std::env::var(k).ok(),
        detect_system_language(),
    )
}

/// Semantic CLI process exit codes aligned with machine-readable automation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CliExitCode {
    #[allow(dead_code)]
    Success = 0,
    Runtime = 1,
    Usage = 2,
    Findings = 3,
    Cancelled = 4,
    NotFound = 5,
}

impl CliExitCode {
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Typed CLI error carrying a semantic exit code and machine-readable error code.
#[derive(Debug)]
pub struct CliExitError {
    pub message: String,
    pub code: &'static str,
    pub exit_code: CliExitCode,
}

impl CliExitError {
    #[must_use]
    pub fn usage(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code,
            exit_code: CliExitCode::Usage,
        }
    }

    #[must_use]
    pub fn findings(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code,
            exit_code: CliExitCode::Findings,
        }
    }

    #[must_use]
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: "cancelled",
            exit_code: CliExitCode::Cancelled,
        }
    }

    #[must_use]
    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code,
            exit_code: CliExitCode::NotFound,
        }
    }
}

impl std::fmt::Display for CliExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliExitError {}

impl miette::Diagnostic for CliExitError {}

/// Structured JSON error envelope emitted when `--json` is active and a command fails.
#[derive(Debug, Clone, Serialize)]
pub struct CliJsonErrorEnvelope {
    pub error: String,
    pub code: &'static str,
    pub exit_code: i32,
}

/// Global CLI runtime flags promoted from top-level options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CliRuntimeOptions {
    pub json: bool,
    pub quiet: bool,
    pub verbose: u8,
    pub no_color: bool,
    pub lang: Language,
}

/// Returns `true` when ANSI color output should be suppressed via `--no-color` or `NO_COLOR`.
#[must_use]
pub fn effective_no_color(cli_no_color: bool) -> bool {
    cli_no_color || std::env::var_os("NO_COLOR").is_some_and(|val| !val.is_empty())
}

/// Maps any CLI [`miette::Report`] into its semantic exit code, machine error code, and message.
pub fn classify_error_report(report: &miette::Report) -> (CliExitCode, &'static str, String) {
    if let Some(cli_err) = report.downcast_ref::<CliExitError>() {
        return (cli_err.exit_code, cli_err.code, cli_err.message.clone());
    }
    if let Some(core_err) = report.downcast_ref::<BroomieError>() {
        let (exit_code, code) = match core_err {
            BroomieError::Cancelled => (CliExitCode::Cancelled, "cancelled"),
            BroomieError::NotFound(_) => (CliExitCode::NotFound, "not_found"),
            BroomieError::ElevationAuthFailed(_) => (CliExitCode::Runtime, "elevation_auth_failed"),
            BroomieError::SafetyViolation(_) => (CliExitCode::Runtime, "safety_violation"),
            BroomieError::DaemonBusy { .. } => (CliExitCode::Runtime, "daemon_busy"),
            BroomieError::DaemonBuildMismatch { .. } => {
                (CliExitCode::Runtime, "daemon_build_mismatch")
            }
            BroomieError::ReadOnly(_) => (CliExitCode::Runtime, "read_only"),
            _ => (CliExitCode::Runtime, "runtime_error"),
        };
        return (exit_code, code, core_err.to_string());
    }

    let msg = report.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("aborted by user")
        || lower.contains("authentication cancelled")
        || lower == "operation cancelled"
        || lower.contains("đã bị người dùng hủy")
        || lower.contains("đã hủy xác thực")
        || lower == "đã hủy thao tác"
    {
        return (CliExitCode::Cancelled, "cancelled", msg);
    }
    if lower.contains("requires -y or --dry-run")
        || lower.contains("requires `--locks")
        || lower.contains("--password-stdin requires -y/--yes")
        || lower.contains("khi thiếu -y hoặc --dry-run")
        || lower.contains("khi dùng `broomie monitor`")
        || lower.contains("--password-stdin cần -y/--yes")
    {
        return (CliExitCode::Usage, "usage_error", msg);
    }
    if (lower.contains("not found") || lower.contains("không tìm thấy"))
        && !lower.contains("ffmpeg")
    {
        return (CliExitCode::NotFound, "not_found", msg);
    }
    (CliExitCode::Runtime, "runtime_error", msg)
}

/// Writes the structured JSON error envelope as a compact JSON line.
pub fn write_json_error_envelope(
    out: &mut dyn Write,
    exit_code: CliExitCode,
    code: &'static str,
    message: &str,
) -> std::io::Result<()> {
    let envelope = CliJsonErrorEnvelope {
        error: message.to_string(),
        code,
        exit_code: exit_code.as_i32(),
    };
    let line = serde_json::to_string(&envelope).unwrap_or_else(|_| {
        format!(
            "{{\"error\":\"failed to serialize error\",\"code\":\"{code}\",\"exit_code\":{}}}",
            exit_code.as_i32()
        )
    });
    writeln!(out, "{line}")?;
    out.flush()
}

/// Formats a byte count into human-readable binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`, `PiB`)
/// using [`broomie_i18n::format_bytes`] for the active CLI language.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    broomie_i18n::format_bytes(current_cli_lang(), bytes)
}

/// Formats an integer with locale-appropriate grouping for the active CLI language.
#[must_use]
pub fn format_number<N: broomie_i18n::LocaleInteger>(n: N) -> String {
    broomie_i18n::format_number(current_cli_lang(), n)
}

/// Formats a duration in seconds as a concise human-readable string.
pub fn format_age_secs(secs: u64) -> String {
    if secs < 60 {
        cli_tr_fmt("cli.common.age_secs", &[("secs", &secs.to_string())])
    } else if secs < 3600 {
        cli_tr_fmt(
            "cli.common.age_mins",
            &[
                ("mins", &(secs / 60).to_string()),
                ("secs", &(secs % 60).to_string()),
            ],
        )
    } else if secs < 86_400 {
        cli_tr_fmt(
            "cli.common.age_hours",
            &[
                ("hours", &(secs / 3600).to_string()),
                ("mins", &((secs % 3600) / 60).to_string()),
            ],
        )
    } else {
        cli_tr_fmt(
            "cli.common.age_days",
            &[
                ("days", &(secs / 86_400).to_string()),
                ("hours", &((secs % 86_400) / 3600).to_string()),
            ],
        )
    }
}

/// Serializes `value` as pretty-printed JSON and writes a trailing newline to `out`.
pub fn write_json<T: Serialize>(out: &mut dyn Write, value: &T) -> miette::Result<()> {
    let mut writer = std::io::BufWriter::new(&mut *out);
    serde_json::to_writer_pretty(&mut writer, value).into_diagnostic()?;
    writeln!(writer).into_diagnostic()?;
    writer.flush().into_diagnostic()?;
    Ok(())
}

/// Serializes `value` as a single compact JSON line (NDJSON) and flushes `out`.
pub fn write_json_line<T: Serialize>(out: &mut dyn Write, value: &T) -> miette::Result<()> {
    let json = serde_json::to_string(value).into_diagnostic()?;
    writeln!(out, "{json}").into_diagnostic()?;
    out.flush().into_diagnostic()?;
    Ok(())
}

/// Truncates a string to at most `max_width` terminal display columns, appending `'…'` if shortened.
pub fn truncate(s: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if s.width() <= max_width {
        return s.to_string();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let budget = max_width - 1;
    let mut out = String::with_capacity(s.len().min(max_width * 4));
    let mut used = 0usize;
    for ch in s.chars() {
        let w = ch.width().unwrap_or(0);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

/// Truncates `s` to `width` display columns and pads with trailing spaces to exactly `width` columns.
pub fn pad_display(s: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let full_w = s.width();
    if full_w <= width {
        let pad = width - full_w;
        let mut out = String::with_capacity(s.len() + pad);
        out.push_str(s);
        out.extend(std::iter::repeat_n(' ', pad));
        return out;
    }
    if width == 1 {
        return "…".to_string();
    }
    let budget = width - 1;
    let mut out = String::with_capacity(width.saturating_mul(2));
    let mut used = 0usize;
    for ch in s.chars() {
        let w = ch.width().unwrap_or(0);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    used += 1;
    if used < width {
        out.extend(std::iter::repeat_n(' ', width - used));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{pad_display, truncate};
    use unicode_width::UnicodeWidthStr;

    #[test]
    fn truncate_and_pad_respect_vietnamese_cjk_and_emoji_widths() {
        assert_eq!(truncate("hello", 0), "");
        assert_eq!(truncate("hello", 1), "…");
        assert_eq!(truncate("dọn dẹp rác", 5), "dọn …");

        // Decomposed Vietnamese combining marks (zero-width)
        let nfd = "do\u{0323}n de\u{0323}p";
        assert_eq!(nfd.width(), 7);
        assert_eq!(truncate(nfd, 7), nfd);
        let trunc_nfd = truncate(nfd, 4);
        assert_eq!(trunc_nfd, "do\u{0323}n…");
        assert!(trunc_nfd.width() <= 4);

        // CJK wide characters (2 display columns each)
        let cjk = "日本語テスト";
        assert_eq!(truncate(cjk, 5), "日本…");
        assert_eq!(truncate(cjk, 2), "…");
        let padded_cjk = pad_display(cjk, 8);
        assert_eq!(padded_cjk.width(), 8);

        // Emoji wide char
        let emoji = "🧹broomie";
        let trunc_emoji = truncate(emoji, 4);
        assert_eq!(trunc_emoji, "🧹b…");
        assert!(trunc_emoji.width() <= 4);
        assert_eq!(pad_display("🧹", 5).width(), 5);
    }

    #[test]
    fn resolve_cli_language_respects_precedence_and_c_locale_safety() {
        use super::{Language, resolve_cli_language_from_env};

        // Explicit --lang flag overrides everything
        assert_eq!(
            resolve_cli_language_from_env(
                Some(Language::Vi),
                Some(Language::En),
                |k| match k {
                    "BROOMIE_LANG" => Some("en".to_string()),
                    "LC_ALL" => Some("C".to_string()),
                    _ => None,
                },
                Language::En,
            ),
            Language::Vi
        );

        // BROOMIE_LANG overrides LC_ALL and config_lang
        assert_eq!(
            resolve_cli_language_from_env(
                None,
                Some(Language::En),
                |k| match k {
                    "BROOMIE_LANG" => Some("vi".to_string()),
                    "LC_ALL" => Some("C".to_string()),
                    _ => None,
                },
                Language::En,
            ),
            Language::Vi
        );

        // LC_ALL=C forces English even when config.toml or LANG is Vietnamese
        assert_eq!(
            resolve_cli_language_from_env(
                None,
                Some(Language::Vi),
                |k| match k {
                    "LC_ALL" => Some("C".to_string()),
                    "LANG" => Some("vi_VN.UTF-8".to_string()),
                    _ => None,
                },
                Language::Vi,
            ),
            Language::En
        );
        assert_eq!(
            resolve_cli_language_from_env(
                None,
                Some(Language::Vi),
                |k| match k {
                    "LC_ALL" => Some("C.UTF-8".to_string()),
                    _ => None,
                },
                Language::Vi,
            ),
            Language::En
        );

        // Explicit config_lang wins over host LANG when BROOMIE_LANG/LC_ALL unset
        assert_eq!(
            resolve_cli_language_from_env(
                None,
                Some(Language::Vi),
                |k| match k {
                    "LANG" => Some("en_US.UTF-8".to_string()),
                    _ => None,
                },
                Language::En,
            ),
            Language::Vi
        );

        // When config_lang is None, LC_MESSAGES/LANG and OS fallback apply
        assert_eq!(
            resolve_cli_language_from_env(
                None,
                None,
                |k| match k {
                    "LANG" => Some("vi_VN.UTF-8".to_string()),
                    _ => None,
                },
                Language::En,
            ),
            Language::Vi
        );
    }
}
