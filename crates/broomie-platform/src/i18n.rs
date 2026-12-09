//! Shared UI localization language enum and OS/environment locale detection.

use std::fmt;

use serde::{Deserialize, Serialize};

/// User interface localization language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Language {
    #[default]
    En,
    Vi,
}

impl Language {
    /// All supported UI languages in canonical toggle order.
    pub const ALL: [Self; 2] = [Self::En, Self::Vi];

    /// Short ISO 639-1 language code (`"en"` or `"vi"`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Vi => "vi",
        }
    }

    /// Parses a locale/language tag (e.g., `"en"`, `"vi"`, `"vi_VN.UTF-8"`, `"en-US"`) into a [`Language`].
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
            let primary = base
                .split(['-', '_'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            match primary.as_str() {
                "en" | "english" => return Some(Self::En),
                "vi" | "vie" | "vietnamese" => return Some(Self::Vi),
                "c" | "posix" => continue,
                _ => return None,
            }
        }
        None
    }

    /// Cycles to the next UI [`Language`].
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::En => Self::Vi,
            Self::Vi => Self::En,
        }
    }

    /// Human-readable display label for this [`Language`].
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::En => "English (EN)",
            Self::Vi => "Tiếng Việt (VI)",
        }
    }

    /// Selects `en` or `vi`, falling back to `en` when `vi` is blank.
    #[must_use]
    pub fn pick<'a>(self, en: &'a str, vi: &'a str) -> &'a str {
        match self {
            Self::En => en,
            Self::Vi => {
                if vi.trim().is_empty() {
                    en
                } else {
                    vi
                }
            }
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
        assert_eq!(Language::ALL, [Language::En, Language::Vi]);
        assert_eq!(Language::En.code(), "en");
        assert_eq!(Language::Vi.code(), "vi");
        assert_eq!(Language::En.next(), Language::Vi);
        assert_eq!(Language::Vi.next(), Language::En);
        assert_eq!(Language::En.display_name(), "English (EN)");
        assert_eq!(Language::Vi.display_name(), "Tiếng Việt (VI)");
        assert_eq!(Language::En.to_string(), "en");
        assert_eq!(Language::Vi.to_string(), "vi");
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
            ("C", None),
            ("POSIX", None),
            ("fr_FR", None),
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
            serde_json::from_str::<Language>("\"En\"").expect("de en"),
            Language::En
        );
        assert_eq!(
            serde_json::from_str::<Language>("\"Vi\"").expect("de vi"),
            Language::Vi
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

        let unsupported_returns_none = detect_language_from_env(|k| match k {
            "LANG" => Some("ja_JP.UTF-8".to_string()),
            _ => None,
        });
        assert_eq!(unsupported_returns_none, None);
    }
}
