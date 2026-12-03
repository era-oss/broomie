use std::io::Write;

use miette::IntoDiagnostic;
use serde::Serialize;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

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
