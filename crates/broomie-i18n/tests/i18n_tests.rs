use std::collections::HashSet;

use broomie_core::Language;
use broomie_i18n::{ALL_KEYS, language_name, next_language, tr};

#[test]
fn all_keys_are_unique_and_have_non_empty_en_and_vi_translations() {
    assert!(!ALL_KEYS.is_empty(), "ALL_KEYS must not be empty");

    let mut seen = HashSet::with_capacity(ALL_KEYS.len());
    for &key in ALL_KEYS {
        assert!(
            seen.insert(key),
            "duplicate localization key found in ALL_KEYS: {key}"
        );

        let en = tr(Language::En, key);
        assert!(
            !en.trim().is_empty(),
            "EN translation is empty for key: {key}"
        );
        if key != "monitor.smart_unknown" {
            assert_ne!(en, "Unknown", "EN translation returned fallback for: {key}");
        }

        let vi = tr(Language::Vi, key);
        assert!(
            !vi.trim().is_empty(),
            "VI translation is empty for key: {key}"
        );
        assert_ne!(
            vi, "Unknown",
            "VI translation returned EN fallback for: {key}"
        );
        if key != "monitor.smart_unknown" {
            assert_ne!(
                vi, "Không rõ",
                "VI translation returned fallback for: {key}"
            );
        }
    }
}

#[test]
fn language_helpers_and_unknown_fallback_work() {
    assert_eq!(next_language(Language::En), Language::Vi);
    assert_eq!(next_language(Language::Vi), Language::En);

    assert_eq!(language_name(Language::En), "English (EN)");
    assert_eq!(language_name(Language::Vi), "Tiếng Việt (VI)");

    assert_eq!(tr(Language::En, "__nonexistent_key__"), "Unknown");
    assert_eq!(tr(Language::Vi, "__nonexistent_key__"), "Không rõ");
}
