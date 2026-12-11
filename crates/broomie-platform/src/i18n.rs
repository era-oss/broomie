//! Shared UI localization language enum and OS/environment locale detection.

use std::fmt;

use serde::{Deserialize, Serialize};

/// User interface localization language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Language {
    #[default]
    En,
    Vi,
    Ja,
    ZhCn,
    De,
    Fr,
    Es,
}

impl Language {
    /// All supported UI languages in canonical toggle order.
    pub const ALL: [Self; 7] = [
        Self::En,
        Self::Vi,
        Self::Ja,
        Self::ZhCn,
        Self::De,
        Self::Fr,
        Self::Es,
    ];

    /// Short BCP-47 / ISO 639-1 language code (`"en"`, `"vi"`, `"ja"`, `"zh-CN"`, `"de"`, `"fr"`, `"es"`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Vi => "vi",
            Self::Ja => "ja",
            Self::ZhCn => "zh-CN",
            Self::De => "de",
            Self::Fr => "fr",
            Self::Es => "es",
        }
    }

    /// Alias for [`Language::code`].
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        self.code()
    }

    /// Parses a locale/language tag (e.g., `"en"`, `"vi"`, `"ja_JP.UTF-8"`, `"zh-CN"`, `"de"`, `"fr"`, `"es"`) into a [`Language`].
    ///
    /// Accepts POSIX `LANGUAGE`-style colon-separated preference lists, returning
    /// the first candidate that maps to a supported language. Candidates with an
    /// unknown or unsupported primary subtag (and `"C"`/`"POSIX"`) are skipped, so
    /// `"ko_KR:de"` resolves to [`Language::De`]; `None` is returned only when no
    /// candidate matches or `raw` is empty.
    #[must_use]
    pub fn from_code(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Handle POSIX `LANGUAGE`-style colon-separated preference lists if supplied.
        for candidate in trimmed.split(':') {
            let base = candidate
                .trim()
                .split(['.', '@'])
                .next()
                .unwrap_or("")
                .trim();
            if base.is_empty() {
                continue;
            }
            let normalized = base.to_ascii_lowercase();
            let primary = normalized.split(['-', '_']).next().unwrap_or("");
            match normalized.as_str() {
                "zh-cn" | "zh_cn" | "zh-hans" | "zh_hans" => return Some(Self::ZhCn),
                _ => {}
            }
            match primary {
                "en" | "english" => return Some(Self::En),
                "vi" | "vie" | "vietnamese" => return Some(Self::Vi),
                "ja" | "jpn" | "japanese" => return Some(Self::Ja),
                "zh" | "zho" | "chi" | "chinese" => return Some(Self::ZhCn),
                "de" | "deu" | "ger" | "german" => return Some(Self::De),
                "fr" | "fra" | "fre" | "french" => return Some(Self::Fr),
                "es" | "spa" | "spanish" => return Some(Self::Es),
                // Unknown/unsupported primary subtags (including "c"/"posix") are
                // skipped so a later candidate in a POSIX `LANGUAGE` list can match.
                _ => continue,
            }
        }
        None
    }

    /// Cycles to the next UI [`Language`].
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::En => Self::Vi,
            Self::Vi => Self::Ja,
            Self::Ja => Self::ZhCn,
            Self::ZhCn => Self::De,
            Self::De => Self::Fr,
            Self::Fr => Self::Es,
            Self::Es => Self::En,
        }
    }

    /// Human-readable native display label for this [`Language`].
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::En => "English",
            Self::Vi => "Tiếng Việt",
            Self::Ja => "日本語",
            Self::ZhCn => "简体中文",
            Self::De => "Deutsch",
            Self::Fr => "Français",
            Self::Es => "Español",
        }
    }

    /// Selects `en` or `vi`, falling back to `en` for other languages or when `vi` is blank.
    #[must_use]
    pub fn pick<'a>(self, en: &'a str, vi: &'a str) -> &'a str {
        match self {
            Self::Vi => {
                if vi.trim().is_empty() {
                    en
                } else {
                    vi
                }
            }
            Self::En | Self::Ja | Self::ZhCn | Self::De | Self::Fr | Self::Es => en,
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Detects a [`Language`] from an environment-lookup function checking
/// `BROOMIE_LANG`, `LC_ALL`, `LC_MESSAGES`, and `LANG` in precedence order.
#[must_use]
pub fn detect_language_from_env<F>(mut get_var: F) -> Option<Language>
where
    F: FnMut(&str) -> Option<String>,
{
    for key in ["BROOMIE_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(raw) = get_var(key)
            && let Some(lang) = Language::from_code(&raw)
        {
            return Some(lang);
        }
    }
    None
}

/// Auto-detects the host system UI [`Language`] from environment variables
/// (`BROOMIE_LANG`, `LC_ALL`, `LC_MESSAGES`, `LANG`) and native OS locale APIs
/// on macOS/Windows, defaulting to [`Language::En`].
#[must_use]
pub fn detect_system_language() -> Language {
    if let Some(lang) = detect_language_from_env(|key| std::env::var(key).ok()) {
        return lang;
    }

    #[cfg(target_os = "macos")]
    if let Some(lang) = detect_macos_preferred_language() {
        return lang;
    }

    #[cfg(target_os = "windows")]
    if let Some(lang) = detect_windows_preferred_language() {
        return lang;
    }

    Language::En
}

#[cfg(target_os = "macos")]
fn detect_macos_preferred_language() -> Option<Language> {
    use std::ffi::{CStr, c_char, c_int, c_void};

    const RTLD_LAZY: c_int = 0x1;
    const RTLD_LOCAL: c_int = 0x4;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    type CfLocaleCopyPreferredLanguagesFn = unsafe extern "C" fn() -> *const c_void;
    type CfArrayGetCountFn = unsafe extern "C" fn(*const c_void) -> isize;
    type CfArrayGetValueAtIndexFn = unsafe extern "C" fn(*const c_void, isize) -> *const c_void;
    type CfStringGetCStringFn = unsafe extern "C" fn(*const c_void, *mut c_char, isize, u32) -> u8;
    type CfReleaseFn = unsafe extern "C" fn(*const c_void);

    let cf_handle = [
        c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
        c"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
    ]
    .into_iter()
    .find_map(|path: &CStr| {
        // SAFETY: `path` is a static NUL-terminated framework path.
        let h = unsafe { dlopen(path.as_ptr(), RTLD_LAZY | RTLD_LOCAL) };
        (!h.is_null()).then_some(h)
    })?;

    let result = (|| {
        // SAFETY: `cf_handle` is a valid `dlopen` handle and symbol names are static NUL-terminated.
        let copy_langs_ptr =
            unsafe { dlsym(cf_handle, c"CFLocaleCopyPreferredLanguages".as_ptr()) };
        // SAFETY: Same valid `cf_handle`.
        let array_count_ptr = unsafe { dlsym(cf_handle, c"CFArrayGetCount".as_ptr()) };
        // SAFETY: Same valid `cf_handle`.
        let array_get_ptr = unsafe { dlsym(cf_handle, c"CFArrayGetValueAtIndex".as_ptr()) };
        // SAFETY: Same valid `cf_handle`.
        let str_get_c_ptr = unsafe { dlsym(cf_handle, c"CFStringGetCString".as_ptr()) };
        // SAFETY: Same valid `cf_handle`.
        let release_ptr = unsafe { dlsym(cf_handle, c"CFRelease".as_ptr()) };

        if copy_langs_ptr.is_null()
            || array_count_ptr.is_null()
            || array_get_ptr.is_null()
            || str_get_c_ptr.is_null()
            || release_ptr.is_null()
        {
            return None;
        }

        // SAFETY: Symbols match CoreFoundation C ABI signatures.
        let copy_langs: CfLocaleCopyPreferredLanguagesFn =
            unsafe { std::mem::transmute(copy_langs_ptr) };
        // SAFETY: Symbol matches `CFArrayGetCount`.
        let array_count: CfArrayGetCountFn = unsafe { std::mem::transmute(array_count_ptr) };
        // SAFETY: Symbol matches `CFArrayGetValueAtIndex`.
        let array_get: CfArrayGetValueAtIndexFn = unsafe { std::mem::transmute(array_get_ptr) };
        // SAFETY: Symbol matches `CFStringGetCString`.
        let str_get_c: CfStringGetCStringFn = unsafe { std::mem::transmute(str_get_c_ptr) };
        // SAFETY: Symbol matches `CFRelease`.
        let cf_release: CfReleaseFn = unsafe { std::mem::transmute(release_ptr) };

        // SAFETY: `CFLocaleCopyPreferredLanguages` returns an owned `CFArrayRef` or null.
        let langs = unsafe { copy_langs() };
        if langs.is_null() {
            return None;
        }

        // SAFETY: `langs` is a valid non-null `CFArrayRef`.
        let count = unsafe { array_count(langs) };
        let mut detected = None;
        for idx in 0..count {
            // SAFETY: `0 <= idx < count` on valid `CFArrayRef`.
            let item = unsafe { array_get(langs, idx) };
            if item.is_null() {
                continue;
            }
            let mut buf = [0u8; 64];
            // SAFETY: `item` is a `CFStringRef` inside `langs` and `buf` is writable for `buf.len()`.
            let ok = unsafe {
                str_get_c(
                    item,
                    buf.as_mut_ptr().cast(),
                    buf.len() as isize,
                    K_CF_STRING_ENCODING_UTF8,
                )
            };
            if ok != 0 {
                let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                let raw = String::from_utf8_lossy(&buf[..len]);
                if let Some(lang) = Language::from_code(&raw) {
                    detected = Some(lang);
                    break;
                }
            }
        }
        // SAFETY: `langs` was created by `CFLocaleCopyPreferredLanguages` and must be released.
        unsafe { cf_release(langs) };
        detected
    })();

    // SAFETY: `cf_handle` was opened via `dlopen`.
    unsafe {
        dlclose(cf_handle);
    }
    result
}

#[cfg(target_os = "windows")]
fn detect_windows_preferred_language() -> Option<Language> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    const LOCALE_NAME_MAX_LENGTH: usize = 85;
    type FnGetLocaleName = unsafe extern "system" fn(*mut u16, i32) -> i32;

    let dll_name: Vec<u16> = std::ffi::OsStr::new("kernel32.dll\0")
        .encode_wide()
        .collect();
    // SAFETY: `dll_name` is a NUL-terminated UTF-16 DLL name; System32-only prevents DLL planting.
    let kernel32 = unsafe {
        LoadLibraryExW(
            dll_name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if kernel32.is_null() {
        return None;
    }

    let mut result = None;
    for sym in [c"GetUserDefaultLocaleName", c"GetSystemDefaultLocaleName"] {
        // SAFETY: `kernel32` is valid and `sym` is a static NUL-terminated ASCII name.
        if let Some(raw_fn) = unsafe { GetProcAddress(kernel32, sym.as_ptr().cast()) } {
            // SAFETY: Signature matches Win32 `GetUserDefaultLocaleName` / `GetSystemDefaultLocaleName`.
            let get_locale: FnGetLocaleName = unsafe { std::mem::transmute(raw_fn) };
            let mut buf = [0u16; LOCALE_NAME_MAX_LENGTH];
            // SAFETY: `buf` has capacity `LOCALE_NAME_MAX_LENGTH` UTF-16 code units.
            let written = unsafe { get_locale(buf.as_mut_ptr(), buf.len() as i32) };
            if written > 0 {
                let len = buf
                    .iter()
                    .take(written as usize)
                    .position(|&c| c == 0)
                    .unwrap_or((written as usize).min(buf.len()));
                let locale = String::from_utf16_lossy(&buf[..len]);
                if let Some(lang) = Language::from_code(&locale) {
                    result = Some(lang);
                    break;
                }
            }
        }
    }

    // SAFETY: `kernel32` was opened by `LoadLibraryExW` and must be freed.
    unsafe {
        FreeLibrary(kernel32);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_code_roundtrip_next_and_display_name() {
        assert_eq!(Language::default(), Language::En);
        assert_eq!(
            Language::ALL,
            [
                Language::En,
                Language::Vi,
                Language::Ja,
                Language::ZhCn,
                Language::De,
                Language::Fr,
                Language::Es,
            ]
        );
        assert_eq!(Language::En.code(), "en");
        assert_eq!(Language::Vi.code(), "vi");
        assert_eq!(Language::Ja.code(), "ja");
        assert_eq!(Language::ZhCn.code(), "zh-CN");
        assert_eq!(Language::ZhCn.as_code(), "zh-CN");
        assert_eq!(Language::De.code(), "de");
        assert_eq!(Language::Fr.code(), "fr");
        assert_eq!(Language::Es.code(), "es");
        assert_eq!(Language::En.next(), Language::Vi);
        assert_eq!(Language::Vi.next(), Language::Ja);
        assert_eq!(Language::Ja.next(), Language::ZhCn);
        assert_eq!(Language::ZhCn.next(), Language::De);
        assert_eq!(Language::De.next(), Language::Fr);
        assert_eq!(Language::Fr.next(), Language::Es);
        assert_eq!(Language::Es.next(), Language::En);
        assert_eq!(Language::En.display_name(), "English");
        assert_eq!(Language::Vi.display_name(), "Tiếng Việt");
        assert_eq!(Language::Ja.display_name(), "日本語");
        assert_eq!(Language::ZhCn.display_name(), "简体中文");
        assert_eq!(Language::De.display_name(), "Deutsch");
        assert_eq!(Language::Fr.display_name(), "Français");
        assert_eq!(Language::Es.display_name(), "Español");
        assert_eq!(Language::En.to_string(), "en");
        assert_eq!(Language::Vi.to_string(), "vi");
        assert_eq!(Language::ZhCn.to_string(), "zh-CN");
        assert_eq!(Language::En.pick("Hello", "Xin chào"), "Hello");
        assert_eq!(Language::Vi.pick("Hello", ""), "Hello");
        assert_eq!(Language::Vi.pick("Hello", "Xin chào"), "Xin chào");

        for (raw, expected) in [
            ("en", Some(Language::En)),
            ("EN-US", Some(Language::En)),
            ("en_GB.UTF-8", Some(Language::En)),
            ("vi", Some(Language::Vi)),
            ("vi-VN", Some(Language::Vi)),
            ("vi_VN.UTF-8", Some(Language::Vi)),
            ("vi_VN@euro", Some(Language::Vi)),
            ("C.UTF-8:vi_VN", Some(Language::Vi)),
            ("ja", Some(Language::Ja)),
            ("ja_JP.UTF-8", Some(Language::Ja)),
            ("zh", Some(Language::ZhCn)),
            ("zh-cn", Some(Language::ZhCn)),
            ("zh_CN", Some(Language::ZhCn)),
            ("zh_CN.UTF-8", Some(Language::ZhCn)),
            ("de", Some(Language::De)),
            ("de_DE.UTF-8", Some(Language::De)),
            ("fr", Some(Language::Fr)),
            ("fr_FR", Some(Language::Fr)),
            ("es", Some(Language::Es)),
            ("es_ES.UTF-8", Some(Language::Es)),
            ("C", None),
            ("POSIX", None),
            ("ko_KR", None),
            ("ko_KR:de", Some(Language::De)),
            ("de:ko_KR", Some(Language::De)),
            ("", None),
        ] {
            assert_eq!(Language::from_code(raw), expected, "from_code({raw:?})");
        }
    }

    #[test]
    fn language_serde_json_matches_variant_names() {
        assert_eq!(
            serde_json::to_string(&Language::En).expect("ser en"),
            "\"En\""
        );
        assert_eq!(
            serde_json::to_string(&Language::Vi).expect("ser vi"),
            "\"Vi\""
        );
        assert_eq!(
            serde_json::to_string(&Language::ZhCn).expect("ser zh-cn"),
            "\"ZhCn\""
        );
        assert_eq!(
            serde_json::from_str::<Language>("\"En\"").expect("de en"),
            Language::En
        );
        assert_eq!(
            serde_json::from_str::<Language>("\"Vi\"").expect("de vi"),
            Language::Vi
        );
        assert_eq!(
            serde_json::from_str::<Language>("\"Ja\"").expect("de ja"),
            Language::Ja
        );
    }

    #[test]
    fn detect_language_from_env_respects_precedence_and_c_fallback() {
        let broomie_wins = detect_language_from_env(|k| match k {
            "BROOMIE_LANG" => Some("vi".to_string()),
            "LC_ALL" => Some("en_US.UTF-8".to_string()),
            _ => None,
        });
        assert_eq!(broomie_wins, Some(Language::Vi));

        let c_falls_through = detect_language_from_env(|k| match k {
            "LC_ALL" => Some("C.UTF-8".to_string()),
            "LANG" => Some("vi_VN.UTF-8".to_string()),
            _ => None,
        });
        assert_eq!(c_falls_through, Some(Language::Vi));

        let ja_detected = detect_language_from_env(|k| match k {
            "LANG" => Some("ja_JP.UTF-8".to_string()),
            _ => None,
        });
        assert_eq!(ja_detected, Some(Language::Ja));

        let unsupported_returns_none = detect_language_from_env(|k| match k {
            "LANG" => Some("ko_KR.UTF-8".to_string()),
            _ => None,
        });
        assert_eq!(unsupported_returns_none, None);
    }
}
