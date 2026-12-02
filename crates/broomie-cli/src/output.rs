use std::io::Write;

use miette::IntoDiagnostic;
use serde::Serialize;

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

/// Truncates a string to at most `max_chars` characters, appending an ellipsis if truncated.
pub fn truncate(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}
