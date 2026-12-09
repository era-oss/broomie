use std::io::Write;

use broomie_core::BroomieError;
use miette::IntoDiagnostic;
use serde::Serialize;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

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
    {
        return (CliExitCode::Cancelled, "cancelled", msg);
    }
    if lower.contains("requires -y or --dry-run")
        || lower.contains("requires `--locks")
        || lower.contains("--password-stdin requires -y/--yes")
    {
        return (CliExitCode::Usage, "usage_error", msg);
    }
    if lower.contains("not found") && !lower.contains("ffmpeg") {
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

/// Formats a byte count into human-readable binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.1} {}", UNITS[idx])
}

/// Formats a duration in seconds as a concise human-readable string.
pub fn format_age_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d{}h", secs / 86_400, (secs % 86_400) / 3600)
    }
}

/// Serializes `value` as pretty-printed JSON and writes a trailing newline to `out`.
pub fn write_json<T: Serialize>(out: &mut dyn Write, value: &T) -> miette::Result<()> {
    let json = serde_json::to_string_pretty(value).into_diagnostic()?;
    writeln!(out, "{json}").into_diagnostic()?;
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
    let mut out = String::new();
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
    let trimmed = truncate(s, width);
    let w = trimmed.width();
    if w >= width {
        trimmed
    } else {
        format!("{trimmed}{}", " ".repeat(width - w))
    }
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
}
