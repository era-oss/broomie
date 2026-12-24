//! Compile-time embedded locale TSV store for `ja`, `zh-CN`, `de`, `fr`, and `es`.
//!
//! Each `.tsv` file stores `key\tvalue` rows (with literal `\n` escaped as `\\n`).
//! Single-line values slice directly into the `include_str!` static buffer with
//! zero heap allocation; only entries containing `\n` allocate once via `Box::leak`
//! inside a `OnceLock` sorted table searched via binary search (zero SipHash overhead
//! and compact contiguous memory layout).

use std::sync::OnceLock;

use broomie_platform::Language;

static JA_STD: &str = include_str!("../locales/ja.tsv");
static ZH_CN_STD: &str = include_str!("../locales/zh_cn.tsv");
static DE_STD: &str = include_str!("../locales/de.tsv");
static FR_STD: &str = include_str!("../locales/fr.tsv");
static ES_STD: &str = include_str!("../locales/es.tsv");

static JA_PLURAL: &str = include_str!("../locales/ja_plural.tsv");
static ZH_CN_PLURAL: &str = include_str!("../locales/zh_cn_plural.tsv");
static DE_PLURAL: &str = include_str!("../locales/de_plural.tsv");
static FR_PLURAL: &str = include_str!("../locales/fr_plural.tsv");
static ES_PLURAL: &str = include_str!("../locales/es_plural.tsv");

type StdMap = Box<[(&'static str, &'static str)]>;
type PluralMap = Box<[(&'static str, (&'static str, &'static str))]>;

static JA_STD_MAP: OnceLock<StdMap> = OnceLock::new();
static ZH_CN_STD_MAP: OnceLock<StdMap> = OnceLock::new();
static DE_STD_MAP: OnceLock<StdMap> = OnceLock::new();
static FR_STD_MAP: OnceLock<StdMap> = OnceLock::new();
static ES_STD_MAP: OnceLock<StdMap> = OnceLock::new();

static JA_PLURAL_MAP: OnceLock<PluralMap> = OnceLock::new();
static ZH_CN_PLURAL_MAP: OnceLock<PluralMap> = OnceLock::new();
static DE_PLURAL_MAP: OnceLock<PluralMap> = OnceLock::new();
static FR_PLURAL_MAP: OnceLock<PluralMap> = OnceLock::new();
static ES_PLURAL_MAP: OnceLock<PluralMap> = OnceLock::new();

#[inline]
fn unescape_value(raw: &'static str) -> &'static str {
    if !raw.contains("\\n") {
        raw
    } else {
        Box::leak(raw.replace("\\n", "\n").into_boxed_str())
    }
}

fn parse_std_tsv(src: &'static str) -> StdMap {
    let approx_rows = src.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1;
    let mut entries = Vec::with_capacity(approx_rows);
    for raw_line in src.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = line.split_once('\t') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || raw_val.trim().is_empty() {
            continue;
        }
        entries.push((key, unescape_value(raw_val)));
    }
    entries.sort_by_key(|&(k, _)| k);
    entries.dedup_by_key(|(k, _)| *k);
    entries.into_boxed_slice()
}

fn parse_plural_tsv(src: &'static str) -> PluralMap {
    let approx_rows = src.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1;
    let mut entries = Vec::with_capacity(approx_rows);
    for raw_line in src.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = line.split_once('\t') else {
            continue;
        };
        let Some((raw_one, raw_other)) = rest.split_once('\t') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || (raw_one.trim().is_empty() && raw_other.trim().is_empty()) {
            continue;
        }
        entries.push((key, (unescape_value(raw_one), unescape_value(raw_other))));
    }
    entries.sort_by_key(|&(k, _)| k);
    entries.dedup_by_key(|(k, _)| *k);
    entries.into_boxed_slice()
}

/// Looks up a standard translation for `key` in `Ja | ZhCn | De | Fr | Es`.
#[must_use]
pub fn lookup(lang: Language, key: &str) -> Option<&'static str> {
    let map = match lang {
        Language::Ja => JA_STD_MAP.get_or_init(|| parse_std_tsv(JA_STD)),
        Language::ZhCn => ZH_CN_STD_MAP.get_or_init(|| parse_std_tsv(ZH_CN_STD)),
        Language::De => DE_STD_MAP.get_or_init(|| parse_std_tsv(DE_STD)),
        Language::Fr => FR_STD_MAP.get_or_init(|| parse_std_tsv(FR_STD)),
        Language::Es => ES_STD_MAP.get_or_init(|| parse_std_tsv(ES_STD)),
        Language::En | Language::Vi => return None,
    };
    map.binary_search_by_key(&key, |&(k, _)| k)
        .ok()
        .map(|idx| map[idx].1)
}

/// Looks up `(one, other)` plural templates for `key` in `Ja | ZhCn | De | Fr | Es`.
#[must_use]
pub fn lookup_plural(lang: Language, key: &str) -> Option<(&'static str, &'static str)> {
    let map = match lang {
        Language::Ja => JA_PLURAL_MAP.get_or_init(|| parse_plural_tsv(JA_PLURAL)),
        Language::ZhCn => ZH_CN_PLURAL_MAP.get_or_init(|| parse_plural_tsv(ZH_CN_PLURAL)),
        Language::De => DE_PLURAL_MAP.get_or_init(|| parse_plural_tsv(DE_PLURAL)),
        Language::Fr => FR_PLURAL_MAP.get_or_init(|| parse_plural_tsv(FR_PLURAL)),
        Language::Es => ES_PLURAL_MAP.get_or_init(|| parse_plural_tsv(ES_PLURAL)),
        Language::En | Language::Vi => return None,
    };
    map.binary_search_by_key(&key, |&(k, _)| k)
        .ok()
        .map(|idx| map[idx].1)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::{ALL_KEYS, ALL_PLURAL_KEYS, tables};

    /// All 5 TSV locale packs (`ja`, `zh-CN`, `de`, `fr`, `es`) must have 100% key parity.
    const REQUIRE_FULL_5LANG_COVERAGE: bool = true;

    const STD_SOURCES: [(Language, &str, &str); 5] = [
        (Language::Ja, "ja.tsv", JA_STD),
        (Language::ZhCn, "zh_cn.tsv", ZH_CN_STD),
        (Language::De, "de.tsv", DE_STD),
        (Language::Fr, "fr.tsv", FR_STD),
        (Language::Es, "es.tsv", ES_STD),
    ];

    const PLURAL_SOURCES: [(Language, &str, &str); 5] = [
        (Language::Ja, "ja_plural.tsv", JA_PLURAL),
        (Language::ZhCn, "zh_cn_plural.tsv", ZH_CN_PLURAL),
        (Language::De, "de_plural.tsv", DE_PLURAL),
        (Language::Fr, "fr_plural.tsv", FR_PLURAL),
        (Language::Es, "es_plural.tsv", ES_PLURAL),
    ];

    fn extract_placeholders(tmpl: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = tmpl;
        while let Some(start) = rest.find('{') {
            let after = &rest[start + 1..];
            if let Some(end) = after.find('}') {
                let inside = &after[..end];
                if !inside.contains('{') {
                    out.push(inside);
                    rest = &after[end + 1..];
                    continue;
                }
            }
            rest = after;
        }
        out.sort_unstable();
        out
    }

    #[test]
    fn locale_tsv_parser_zero_alloc_single_line_and_unescapes_multiline() {
        let sample: &'static str =
            "# comment\nkey.single\thello world\r\nkey.multi\tline1\\nline2\n";
        let parsed = parse_std_tsv(sample);
        let single = parsed
            .binary_search_by_key(&"key.single", |&(k, _)| k)
            .ok()
            .map(|i| parsed[i].1);
        assert_eq!(single, Some("hello world"));
        // Single-line entry slices directly into `sample` without heap allocation.
        let single_ptr = single.map_or(0, |s| s.as_ptr() as usize);
        let sample_start = sample.as_ptr() as usize;
        let sample_end = sample_start + sample.len();
        assert!(single_ptr >= sample_start && single_ptr < sample_end);
        let multi = parsed
            .binary_search_by_key(&"key.multi", |&(k, _)| k)
            .ok()
            .map(|i| parsed[i].1);
        assert_eq!(multi, Some("line1\nline2"));

        let plural_sample: &'static str = "p.items\t{count} item\t{count} items\\nextra\n";
        let plural_parsed = parse_plural_tsv(plural_sample);
        let p_items = plural_parsed
            .binary_search_by_key(&"p.items", |&(k, _)| k)
            .ok()
            .map(|i| plural_parsed[i].1);
        assert_eq!(p_items, Some(("{count} item", "{count} items\nextra")));
    }

    #[test]
    fn embedded_locale_tsvs_have_valid_keys_no_duplicates_and_placeholder_parity() {
        let std_keys: HashSet<&str> = ALL_KEYS.iter().copied().collect();
        let plural_keys: HashSet<&str> = ALL_PLURAL_KEYS.iter().copied().collect();

        for (lang, name, src) in STD_SOURCES {
            let mut seen = HashSet::new();
            for (idx, raw_line) in src.split('\n').enumerate() {
                let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
                if line.trim().is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some((key, val)) = line.split_once('\t') else {
                    panic!(
                        "{name}:{}: malformed standard TSV row (expected key\\tvalue)",
                        idx + 1
                    );
                };
                assert!(
                    !val.contains('\t'),
                    "{name}:{}: unexpected extra tab in value for key {key:?}",
                    idx + 1
                );
                assert!(
                    std_keys.contains(key),
                    "{name}:{}: unknown standard key {key:?}",
                    idx + 1
                );
                assert!(
                    seen.insert(key),
                    "{name}:{}: duplicate key {key:?}",
                    idx + 1
                );
                let unescaped = unescape_value(val);
                let en = tables::lookup(Language::En, key).expect("key exists in En");
                assert_eq!(
                    extract_placeholders(en),
                    extract_placeholders(unescaped),
                    "{name}:{}: placeholder mismatch for {key:?} (lang={lang:?})\nEN: {en:?}\nTR: {unescaped:?}",
                    idx + 1
                );
            }
            if REQUIRE_FULL_5LANG_COVERAGE {
                for &key in ALL_KEYS {
                    assert!(
                        lookup(lang, key).is_some(),
                        "{name}: missing translation for standard key {key:?}"
                    );
                }
            }
        }

        for (lang, name, src) in PLURAL_SOURCES {
            let mut seen = HashSet::new();
            for (idx, raw_line) in src.split('\n').enumerate() {
                let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
                if line.trim().is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some((key, rest)) = line.split_once('\t') else {
                    panic!(
                        "{name}:{}: malformed plural TSV row (expected key\\tone\\tother)",
                        idx + 1
                    );
                };
                let Some((one, other)) = rest.split_once('\t') else {
                    panic!(
                        "{name}:{}: malformed plural TSV row (missing second tab)",
                        idx + 1
                    );
                };
                assert!(
                    !other.contains('\t'),
                    "{name}:{}: unexpected extra tab in plural row for {key:?}",
                    idx + 1
                );
                assert!(
                    plural_keys.contains(key),
                    "{name}:{}: unknown plural key {key:?}",
                    idx + 1
                );
                assert!(
                    seen.insert(key),
                    "{name}:{}: duplicate plural key {key:?}",
                    idx + 1
                );
                let entry = tables::lookup_plural(key).expect("plural key exists");
                let en_non_count: Vec<&str> = extract_placeholders(entry.en_other)
                    .into_iter()
                    .filter(|p| *p != "count")
                    .collect();
                for (form_name, raw_form) in [("one", one), ("other", other)] {
                    let unescaped = unescape_value(raw_form);
                    let form_non_count: Vec<&str> = extract_placeholders(unescaped)
                        .into_iter()
                        .filter(|p| *p != "count")
                        .collect();
                    assert_eq!(
                        en_non_count,
                        form_non_count,
                        "{name}:{}: non-{{count}} placeholder mismatch in {form_name} for {key:?} (lang={lang:?})",
                        idx + 1
                    );
                }
            }
            if REQUIRE_FULL_5LANG_COVERAGE {
                for &key in ALL_PLURAL_KEYS {
                    assert!(
                        lookup_plural(lang, key).is_some(),
                        "{name}: missing plural translation for key {key:?}"
                    );
                }
            }
        }
    }
}
