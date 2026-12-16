//! Declarative table macros for modular domain localization tables.
//!
//! Structured so future languages (M5) can be added cleanly as optional per-entry
//! fields or per-locale modules without turning `lib.rs` into a monolith.

#[macro_export]
#[doc(hidden)]
macro_rules! i18n_opt_str {
    ($val:literal) => {
        Some($val)
    };
    () => {
        None
    };
}

/// Declares a domain translation table module exporting `KEYS` and `lookup(lang, key)`.
#[macro_export]
macro_rules! i18n_table {
    (
        $( $key:literal => { en: $en:literal $(, vi: $vi:literal )? } ),* $(,)?
    ) => {
        /// All keys declared in this domain table.
        pub const KEYS: &[&str] = &[ $( $key ),* ];

        /// Looks up a localized string for `lang` and `key` in this domain table.
        #[must_use]
        pub fn lookup(lang: broomie_platform::Language, key: &str) -> Option<&'static str> {
            match lang {
                broomie_platform::Language::En => lookup_en(key),
                broomie_platform::Language::Vi => lookup_vi(key),
                broomie_platform::Language::Ja
                | broomie_platform::Language::ZhCn
                | broomie_platform::Language::De
                | broomie_platform::Language::Fr
                | broomie_platform::Language::Es => {
                    lookup_en(key).and_then(|_| $crate::locales::lookup(lang, key))
                }
            }
        }

        #[must_use]
        pub fn lookup_en(key: &str) -> Option<&'static str> {
            lookup_en_vi(key).map(|(en, _)| en)
        }

        #[must_use]
        pub fn lookup_vi(key: &str) -> Option<&'static str> {
            lookup_en_vi(key).and_then(|(_, vi)| vi)
        }

        #[must_use]
        pub fn lookup_en_vi(key: &str) -> Option<(&'static str, Option<&'static str>)> {
            match key {
                $( $key => Some(($en, $crate::i18n_opt_str!( $($vi)? ))), )*
                _ => None,
            }
        }
    };
}

/// Declares a domain pluralization table exporting `PLURAL_KEYS` and `lookup_plural(key)`.
#[macro_export]
macro_rules! i18n_plural_table {
    (
        $( $key:literal => { one: $one:literal, other: $other:literal $(, vi: $vi:literal )? } ),* $(,)?
    ) => {
        /// All pluralization keys declared in this domain table.
        pub const PLURAL_KEYS: &[&str] = &[ $( $key ),* ];

        /// Looks up a [`PluralEntry`](crate::plural::PluralEntry) in this domain table.
        #[must_use]
        pub fn lookup_plural(key: &str) -> Option<$crate::plural::PluralEntry> {
            match key {
                $(
                    $key => Some($crate::plural::PluralEntry {
                        en_one: $one,
                        en_other: $other,
                        vi: $crate::i18n_opt_str!( $($vi)? ),
                    }),
                )*
                _ => None,
            }
        }
    };
}
