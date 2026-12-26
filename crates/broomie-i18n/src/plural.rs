//! Plural-aware localization lookup and formatting (`tr_plural`, `tr_plural_fmt`, `tr_plural_args`).

use broomie_platform::Language;

use crate::format::format_number;
use crate::{locales, tables};
use crate::{substitute_args, substitute_fmt, unknown_sentinel};

/// CLDR-aligned plural category for countable UI messages.
///
/// Designed for clean expansion to additional languages in future releases
/// (e.g., French `0 | 1 -> One`, Slavic `One | Few | Many | Other`, CJK `Other`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PluralCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

/// Classifies `count` into its [`PluralCategory`] for `lang` (CLDR rules).
#[must_use]
pub const fn plural_category(lang: Language, count: u64) -> PluralCategory {
    match lang {
        Language::En | Language::De | Language::Es => {
            if count == 1 {
                PluralCategory::One
            } else {
                PluralCategory::Other
            }
        }
        Language::Fr => {
            if count <= 1 {
                PluralCategory::One
            } else {
                PluralCategory::Other
            }
        }
        Language::Vi | Language::Ja | Language::ZhCn => PluralCategory::Other,
    }
}

/// Entry describing singular/plural forms for a registered pluralization key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PluralEntry {
    pub en_one: &'static str,
    pub en_other: &'static str,
    pub vi: Option<&'static str>,
}

/// Resolves a pluralized translation given English singular/plural candidates and optional Vietnamese.
///
/// Missing or blank localized strings fall back to the appropriate English singular/plural form,
/// never returning an unknown sentinel unless no English text exists at all.
#[must_use]
pub fn resolve_plural_translation(
    lang: Language,
    count: usize,
    en_one: Option<&'static str>,
    en_other: Option<&'static str>,
    vi: Option<&'static str>,
) -> &'static str {
    let cat = plural_category(lang, count as u64);
    let en_pick = match cat {
        PluralCategory::One => en_one
            .filter(|s| !s.trim().is_empty())
            .or_else(|| en_other.filter(|s| !s.trim().is_empty())),
        _ => en_other
            .filter(|s| !s.trim().is_empty())
            .or_else(|| en_one.filter(|s| !s.trim().is_empty())),
    };
    match lang {
        Language::En => en_pick.unwrap_or(unknown_sentinel(lang)),
        Language::Vi => vi
            .filter(|s| !s.trim().is_empty())
            .or(en_pick)
            .unwrap_or(unknown_sentinel(lang)),
        Language::Ja | Language::ZhCn | Language::De | Language::Fr | Language::Es => {
            en_pick.unwrap_or(unknown_sentinel(lang))
        }
    }
}

/// Looks up a pluralized static localization string for `key` and `count`.
///
/// Unregistered keys return the language-specific unknown sentinel.
#[must_use]
pub fn tr_plural(lang: Language, key: &str, count: usize) -> &'static str {
    if let Some((one, other)) = locales::lookup_plural(lang, key) {
        let cat = plural_category(lang, count as u64);
        let picked = match cat {
            PluralCategory::One => (!one.trim().is_empty())
                .then_some(one)
                .or_else(|| (!other.trim().is_empty()).then_some(other)),
            _ => (!other.trim().is_empty())
                .then_some(other)
                .or_else(|| (!one.trim().is_empty()).then_some(one)),
        };
        if let Some(text) = picked {
            return text;
        }
    }
    match tables::lookup_plural(key) {
        Some(entry) => resolve_plural_translation(
            lang,
            count,
            Some(entry.en_one),
            Some(entry.en_other),
            entry.vi,
        ),
        None => resolve_plural_translation(lang, count, None, None, None),
    }
}

/// Looks up a pluralized template via [`tr_plural`] and substitutes `{name}` placeholders.
///
/// If the template references `{count}` and `"count"` is not explicitly supplied in `args`,
/// `{count}` is automatically formatted with [`format_number`].
#[must_use]
pub fn tr_plural_fmt(lang: Language, key: &str, count: usize, args: &[(&str, &str)]) -> String {
    let tmpl = tr_plural(lang, key, count);
    let has_explicit_count = args.iter().any(|(k, _)| *k == "count");
    if !has_explicit_count && tmpl.contains("{count}") {
        let count_str = format_number(lang, count);
        let mut combined = Vec::with_capacity(args.len() + 1);
        combined.extend_from_slice(args);
        combined.push(("count", count_str.as_str()));
        substitute_fmt(tmpl, &combined)
    } else {
        substitute_fmt(tmpl, args)
    }
}

fn format_plural_args(lang: Language, tmpl: &str, count: usize, args: &[&str]) -> String {
    if tmpl.contains("{count}") {
        let count_str = format_number(lang, count);
        let with_count = tmpl.replace("{count}", &count_str);
        substitute_args(&with_count, args)
    } else {
        substitute_args(tmpl, args)
    }
}

/// Looks up a pluralized template via [`tr_plural`] and substitutes `{0}`, `{1}`, ... or sequential `{}`
/// placeholders (plus `{count}` via [`format_number`] when present).
///
/// `{count}` is substituted *before* positional arguments so user-supplied arguments containing
/// literal `"{count}"` are never rewritten.
#[must_use]
pub fn tr_plural_args(lang: Language, key: &str, count: usize, args: &[&str]) -> String {
    let tmpl = tr_plural(lang, key, count);
    format_plural_args(lang, tmpl, count, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tr_plural_args_does_not_rewrite_literal_count_in_user_args() {
        assert_eq!(
            format_plural_args(
                Language::En,
                "{count} items in {0}",
                3,
                &["dir_{count}_literal"]
            ),
            "3 items in dir_{count}_literal"
        );
        assert_eq!(
            format_plural_args(Language::En, "{0}: {count}", 2, &["{count}"]),
            "{count}: 2"
        );
        assert_eq!(
            format_plural_args(Language::En, "{count} files ({})", 5, &["{count}.txt"]),
            "5 files ({count}.txt)"
        );
    }
}
