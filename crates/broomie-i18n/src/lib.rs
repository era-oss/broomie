//! Shared localization strings across 7 languages (`en`, `vi`, `ja`, `zh-CN`, `de`, `fr`, `es`),
//! CLDR pluralization, and locale-aware formatters for `broomie` CLI, TUI, and GUI.

pub mod format;
pub mod locales;
pub mod plural;
pub mod tables;

use broomie_platform::permissions::PermissionId;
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

pub(crate) const fn unknown_sentinel(lang: Language) -> &'static str {
    match lang {
        Language::En => "Unknown",
        Language::Vi => "Không rõ",
        Language::Ja => "不明",
        Language::ZhCn => "未知",
        Language::De => "Unbekannt",
        Language::Fr => "Inconnu",
        Language::Es => "Desconocido",
    }
}

/// Resolves a localized string given optional English and target-language candidates.
///
/// When `lang` is not [`Language::En`] and the localized candidate is absent or blank,
/// this falls back to the English candidate rather than returning an unknown sentinel.
/// The localized unknown sentinel is only returned when no translation exists at all.
#[must_use]
pub fn resolve_translation(
    lang: Language,
    en: Option<&'static str>,
    localized: Option<&'static str>,
) -> &'static str {
    match lang {
        Language::En => en
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(unknown_sentinel(lang)),
        Language::Vi
        | Language::Ja
        | Language::ZhCn
        | Language::De
        | Language::Fr
        | Language::Es => localized
            .filter(|s| !s.trim().is_empty())
            .or_else(|| en.filter(|s| !s.trim().is_empty()))
            .unwrap_or(unknown_sentinel(lang)),
    }
}

/// Lightweight key-based localization lookup across all 7 supported languages.
///
/// Registered keys without a localized entry in `lang` fall back to their English string.
/// Completely unregistered keys return the language-specific unknown sentinel.
#[must_use]
pub fn tr(lang: Language, key: &str) -> &'static str {
    match lang {
        Language::En => tables::lookup(Language::En, key)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(unknown_sentinel(Language::En)),
        Language::Vi => match tables::lookup_en_vi(key) {
            Some((en, vi)) => resolve_translation(Language::Vi, Some(en), vi),
            None => unknown_sentinel(Language::Vi),
        },
        Language::Ja | Language::ZhCn | Language::De | Language::Fr | Language::Es => {
            if let Some(localized) = locales::lookup(lang, key).filter(|s| !s.trim().is_empty()) {
                return localized;
            }
            tables::lookup(Language::En, key)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(unknown_sentinel(lang))
        }
    }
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

pub(crate) fn substitute_fmt_cow<'a>(
    tmpl: &'a str,
    args: &[(&str, &str)],
) -> std::borrow::Cow<'a, str> {
    if args.is_empty() || !tmpl.contains('{') {
        return std::borrow::Cow::Borrowed(tmpl);
    }
    std::borrow::Cow::Owned(substitute_fmt(tmpl, args))
}

pub(crate) fn substitute_args_cow<'a>(tmpl: &'a str, args: &[&str]) -> std::borrow::Cow<'a, str> {
    if args.is_empty() || !tmpl.contains('{') {
        return std::borrow::Cow::Borrowed(tmpl);
    }
    std::borrow::Cow::Owned(substitute_args(tmpl, args))
}

/// Looks up a localized template via [`tr`] and substitutes `{name}` named placeholders,
/// borrowing `&'static str` without heap allocation when no substitution is needed.
#[must_use]
pub fn tr_fmt_cow(
    lang: Language,
    key: &str,
    args: &[(&str, &str)],
) -> std::borrow::Cow<'static, str> {
    substitute_fmt_cow(tr(lang, key), args)
}

/// Looks up a localized template via [`tr`] and substitutes `{0}`, `{1}`, ... or sequential `{}`
/// placeholders, borrowing `&'static str` without heap allocation when no substitution is needed.
#[must_use]
pub fn tr_args_cow(lang: Language, key: &str, args: &[&str]) -> std::borrow::Cow<'static, str> {
    substitute_args_cow(tr(lang, key), args)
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

/// Selects between runtime English and Vietnamese strings, falling back to `en` if blank or another language.
#[must_use]
pub fn tr_pick<'a>(lang: Language, en: &'a str, vi: &'a str) -> &'a str {
    lang.pick(en, vi)
}

/// Standard-table key holding the localized title for a system permission.
#[must_use]
pub const fn permission_title_key(id: PermissionId) -> &'static str {
    match id {
        PermissionId::FullDiskAccess => "permissions.full_disk_access.title",
        PermissionId::UserFolders => "permissions.user_folders.title",
        PermissionId::AppManagement => "permissions.app_management.title",
        PermissionId::RemovableVolumes => "permissions.removable_volumes.title",
        PermissionId::Automation => "permissions.automation.title",
        PermissionId::Accessibility => "permissions.accessibility.title",
        PermissionId::TouchIdSudo => "permissions.touchid_sudo.title",
        PermissionId::CodeSigning => "permissions.code_signing.title",
        PermissionId::HelperService => "permissions.helper_service.title",
        PermissionId::AdminElevation => "permissions.admin_elevation.title",
        PermissionId::WindowsBackupPrivilege => "permissions.windows_backup_privilege.title",
        PermissionId::WindowsRawDiskAccess => "permissions.windows_raw_disk_access.title",
    }
}

/// Standard-table key holding the localized explanation for a system permission.
#[must_use]
pub const fn permission_description_key(id: PermissionId) -> &'static str {
    match id {
        PermissionId::FullDiskAccess => "permissions.full_disk_access.description",
        PermissionId::UserFolders => "permissions.user_folders.description",
        PermissionId::AppManagement => "permissions.app_management.description",
        PermissionId::RemovableVolumes => "permissions.removable_volumes.description",
        PermissionId::Automation => "permissions.automation.description",
        PermissionId::Accessibility => "permissions.accessibility.description",
        PermissionId::TouchIdSudo => "permissions.touchid_sudo.description",
        PermissionId::CodeSigning => "permissions.code_signing.description",
        PermissionId::HelperService => "permissions.helper_service.description",
        PermissionId::AdminElevation => "permissions.admin_elevation.description",
        PermissionId::WindowsBackupPrivilege => "permissions.windows_backup_privilege.description",
        PermissionId::WindowsRawDiskAccess => "permissions.windows_raw_disk_access.description",
    }
}

/// Localized display title for a system permission row in any supported language.
#[must_use]
pub fn permission_title(lang: Language, id: PermissionId) -> &'static str {
    tr(lang, permission_title_key(id))
}

/// Localized explanation of why Broomie needs a system permission, in any supported language.
#[must_use]
pub fn permission_description(lang: Language, id: PermissionId) -> &'static str {
    tr(lang, permission_description_key(id))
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
        assert!(matches!(
            tr_fmt_cow(Language::En, "nav.section.overview", &[]),
            std::borrow::Cow::Borrowed(_)
        ));
        assert!(matches!(
            tr_args_cow(Language::En, "nav.section.overview", &["ignored"]),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(
            tr_fmt_cow(
                Language::En,
                "cleaner.trash_pending_notice",
                &[("size", "2.5 GB")]
            )
            .as_ref(),
            "Items moved to OS Trash still use 2.5 GB of disk space until Trash is emptied."
        );
        assert!(has_key("nav.section.overview"));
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

        assert_eq!(format_number(Language::Fr, 1_234_567u64), "1 234 567");
        assert_eq!(format_number(Language::En, 0u64), "0");
        assert_eq!(
            format_number(Language::En, u128::MAX),
            "340,282,366,920,938,463,463,374,607,431,768,211,455"
        );
        assert_eq!(format_decimal(Language::En, f64::NAN, 2), "0");
        assert_eq!(format_decimal(Language::En, -0.001, 2), "0.00");
        assert_eq!(format_signed_bytes(Language::En, 0), "0 B");
        assert_eq!(format_signed_bytes(Language::En, -1000), "-1,000 B");
        assert_eq!(format_signed_bytes(Language::Vi, 1000), "+1.000 B");
        assert_eq!(format_rate(Language::En, 1000.0), "1,000 B/s");
        assert_eq!(format_rate(Language::En, -5.0), "0 B/s");
    }

    #[test]
    fn tr_lookup_covers_all_languages_and_unknown_sentinel() {
        for lang in Language::ALL {
            assert_eq!(
                tr(lang, "__definitely_missing_key__"),
                unknown_sentinel(lang)
            );
            let resolved = tr(lang, "nav.section.overview");
            assert!(!resolved.trim().is_empty());
            assert_ne!(resolved, unknown_sentinel(lang));
        }
        // Single-pass Vi lookup matches En fallback when Vi is missing and Vi when present.
        assert_eq!(
            tables::lookup_en_vi("nav.section.overview"),
            Some((
                tables::lookup(Language::En, "nav.section.overview").unwrap(),
                tables::lookup(Language::Vi, "nav.section.overview")
            ))
        );
        assert_eq!(tables::lookup_en_vi("__definitely_missing_key__"), None);
    }
}
