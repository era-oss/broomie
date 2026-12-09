//! Shared English (`En`) and Vietnamese (`Vi`) localization strings, pluralization,
//! and locale-aware formatters for `broomie` CLI, TUI, and GUI.

pub mod format;
pub mod plural;
pub mod tables;

pub use broomie_platform::{Language, detect_system_language};
pub use format::{
    LocaleInteger, format_bytes, format_compact_bytes, format_date, format_datetime,
    format_datetime_secs, format_decimal, format_number, format_rate, format_signed_bytes,
    format_signed_i128_bytes, format_time,
};
pub use plural::{
    PluralCategory, PluralEntry, plural_category, resolve_plural_translation, tr_plural,
    tr_plural_args, tr_plural_fmt,
};
pub use tables::{ALL_KEYS, ALL_PLURAL_KEYS};

/// Resolves a localized string given optional English and Vietnamese candidates.
///
/// When `lang` is [`Language::Vi`] and the Vietnamese candidate is absent or blank,
/// this falls back to the English candidate rather than returning `"Không rõ"` or `"Unknown"`.
/// `"Unknown"` / `"Không rõ"` are only returned when no translation exists at all.
#[must_use]
pub fn resolve_translation(
    lang: Language,
    en: Option<&'static str>,
    vi: Option<&'static str>,
) -> &'static str {
    match lang {
        Language::En => en.filter(|s| !s.trim().is_empty()).unwrap_or("Unknown"),
        Language::Vi => vi
            .filter(|s| !s.trim().is_empty())
            .or_else(|| en.filter(|s| !s.trim().is_empty()))
            .unwrap_or("Không rõ"),
    }
}

/// Lightweight key-based localization lookup supporting English (`En`) and Vietnamese (`Vi`).
///
/// Registered keys with a missing Vietnamese translation fall back to their English string.
/// Completely unregistered keys return `"Unknown"` (EN) or `"Không rõ"` (VI).
#[must_use]
pub fn tr(lang: Language, key: &str) -> &'static str {
    resolve_translation(
        lang,
        tables::lookup(Language::En, key),
        tables::lookup(lang, key),
    )
}

/// Returns `true` if `key` is registered in `broomie-i18n` (either standard or plural tables).
#[must_use]
pub fn has_key(key: &str) -> bool {
    tables::lookup(Language::En, key).is_some() || tables::lookup_plural(key).is_some()
}

pub(crate) fn substitute_fmt(tmpl: &str, args: &[(&str, &str)]) -> String {
    if args.is_empty() || !tmpl.contains('{') {
        return tmpl.to_string();
    }
    let mut out = String::with_capacity(tmpl.len() + 16);
    let mut rest = tmpl;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 1..];
        if let Some(end) = after_open.find('}') {
            let name = &after_open[..end];
            if let Some((_, val)) = args.iter().find(|(k, _)| *k == name) {
                out.push_str(val);
                rest = &after_open[end + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

pub(crate) fn substitute_args(tmpl: &str, args: &[&str]) -> String {
    if args.is_empty() || !tmpl.contains('{') {
        return tmpl.to_string();
    }
    let mut out = String::with_capacity(tmpl.len() + 16);
    let mut rest = tmpl;
    let mut next_pos = 0usize;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 1..];
        if let Some(end) = after_open.find('}') {
            let inside = &after_open[..end];
            if inside.is_empty() {
                if let Some(val) = args.get(next_pos) {
                    out.push_str(val);
                    next_pos += 1;
                    rest = &after_open[end + 1..];
                    continue;
                }
            } else if let Ok(idx) = inside.parse::<usize>()
                && let Some(val) = args.get(idx)
            {
                out.push_str(val);
                rest = &after_open[end + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

/// Looks up a localized template via [`tr`] and substitutes `{name}` named placeholders.
#[must_use]
pub fn tr_fmt(lang: Language, key: &str, args: &[(&str, &str)]) -> String {
    substitute_fmt(tr(lang, key), args)
}

/// Looks up a localized template via [`tr`] and substitutes `{0}`, `{1}`, ... or sequential `{}` placeholders.
#[must_use]
pub fn tr_args(lang: Language, key: &str, args: &[&str]) -> String {
    substitute_args(tr(lang, key), args)
}

/// Selects between runtime English and Vietnamese strings, falling back to `en` if `vi` is blank.
#[must_use]
pub fn tr_pick<'a>(lang: Language, en: &'a str, vi: &'a str) -> &'a str {
    match lang {
        Language::En => en,
        Language::Vi => {
            if vi.trim().is_empty() {
                en
            } else {
                vi
            }
        }
    }
}

/// Cycles to the next UI [`Language`].
#[must_use]
pub fn next_language(current: Language) -> Language {
    current.next()
}

/// Human-readable label for a [`Language`].
#[must_use]
pub fn language_name(lang: Language) -> &'static str {
    lang.display_name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_translation_falls_back_to_en_for_missing_vi() {
        assert_eq!(
            resolve_translation(Language::Vi, Some("English Fallback"), None),
            "English Fallback"
        );
        assert_eq!(
            resolve_translation(Language::Vi, Some("English Fallback"), Some("   ")),
            "English Fallback"
        );
        assert_eq!(resolve_translation(Language::Vi, None, None), "Không rõ");
        assert_eq!(
            resolve_translation(Language::En, None, Some("Chỉ có VI")),
            "Unknown"
        );
    }

    #[test]
    fn tr_fmt_and_tr_args_substitute_placeholders() {
        assert_eq!(
            tr_fmt(
                Language::En,
                "cleaner.trash_pending_notice",
                &[("size", "2.5 GB")]
            ),
            "Items moved to OS Trash still use 2.5 GB of disk space until Trash is emptied."
        );
        assert_eq!(
            tr_args(Language::En, "gui.charts.time_days_ago", &["5"]),
            "{days}d ago"
        );
        assert_eq!(
            tr_fmt(Language::Vi, "gui.charts.time_days_ago", &[("days", "5")]),
            "5 ngày trước"
        );
        assert_eq!(tr_pick(Language::En, "Hello", "Xin chào"), "Hello");
        assert_eq!(tr_pick(Language::Vi, "Hello", ""), "Hello");
        assert_eq!(tr_pick(Language::Vi, "Hello", "Xin chào"), "Xin chào");
        assert!(has_key("nav.hub.overview"));
        assert!(!has_key("__nonexistent_key__"));
    }

    #[test]
    fn locale_formatters_work_for_en_and_vi() {
        use chrono::TimeZone;

        assert_eq!(format_number(Language::En, 1_234_567u64), "1,234,567");
        assert_eq!(format_number(Language::Vi, 1_234_567u64), "1.234.567");
        assert_eq!(format_number(Language::Vi, -42_000i64), "-42.000");

        assert_eq!(format_decimal(Language::En, 1234.5, 2), "1,234.50");
        assert_eq!(format_decimal(Language::Vi, 1234.5, 2), "1.234,50");

        assert_eq!(format_bytes(Language::En, 512), "512 B");
        assert_eq!(format_bytes(Language::En, 1000), "1,000 B");
        assert_eq!(format_bytes(Language::Vi, 1000), "1.000 B");
        assert_eq!(format_bytes(Language::En, 42 * 1024 * 1024), "42.0 MiB");
        assert_eq!(format_bytes(Language::Vi, 42 * 1024 * 1024), "42.0 MiB");

        let dt = chrono::Utc
            .with_ymd_and_hms(2026, 12, 9, 15, 24, 5)
            .unwrap();
        assert_eq!(format_datetime(Language::En, dt), "2026-12-09 15:24 UTC");
        assert_eq!(format_datetime(Language::Vi, dt), "09/12/2026 15:24 UTC");
        assert_eq!(format_date(Language::En, dt), "2026-12-09");
        assert_eq!(format_date(Language::Vi, dt), "09/12/2026");
    }
}
