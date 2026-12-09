//! Unified locale-aware byte, number, and date/time formatting helpers.

use broomie_platform::Language;
use chrono::{DateTime, Utc};

mod sealed {
    pub trait Sealed {}
}

/// Integer types accepted by [`format_number`].
pub trait LocaleInteger: sealed::Sealed + Copy {
    /// Returns `(is_negative, magnitude)`.
    fn into_sign_and_mag(self) -> (bool, u128);
}

macro_rules! impl_unsigned_locale_int {
    ($($ty:ty),* $(,)?) => {
        $(
            impl sealed::Sealed for $ty {}
            impl LocaleInteger for $ty {
                fn into_sign_and_mag(self) -> (bool, u128) {
                    (false, u128::from(self))
                }
            }
        )*
    };
}

macro_rules! impl_signed_locale_int {
    ($($ty:ty),* $(,)?) => {
        $(
            impl sealed::Sealed for $ty {}
            impl LocaleInteger for $ty {
                fn into_sign_and_mag(self) -> (bool, u128) {
                    let v = i128::from(self);
                    (v < 0, v.unsigned_abs())
                }
            }
        )*
    };
}

impl_unsigned_locale_int!(u8, u16, u32, u64, u128);
impl_signed_locale_int!(i8, i16, i32, i64, i128);

impl sealed::Sealed for usize {}
impl LocaleInteger for usize {
    fn into_sign_and_mag(self) -> (bool, u128) {
        (false, self as u128)
    }
}

impl sealed::Sealed for isize {}
impl LocaleInteger for isize {
    fn into_sign_and_mag(self) -> (bool, u128) {
        (self < 0, self.unsigned_abs() as u128)
    }
}

const fn thousands_separator(lang: Language) -> char {
    match lang {
        Language::En | Language::Ja | Language::ZhCn => ',',
        Language::Vi | Language::De | Language::Es => '.',
        Language::Fr => ' ',
    }
}

const fn decimal_separator(lang: Language) -> char {
    match lang {
        Language::En | Language::Ja | Language::ZhCn => '.',
        Language::Vi | Language::De | Language::Fr | Language::Es => ',',
    }
}

fn group_integer_digits(digits: &str, sep: char) -> String {
    if digits.len() <= 3 {
        return digits.to_string();
    }
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    let rem = digits.len() % 3;
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (idx == rem || (idx > rem && (idx - rem).is_multiple_of(3))) {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}

/// Formats an integer with locale-appropriate thousands separators.
///
/// - English (`En`): `1,234,567`
/// - Vietnamese (`Vi`): `1.234.567`
#[must_use]
pub fn format_number<N: LocaleInteger>(lang: Language, n: N) -> String {
    let (neg, mag) = n.into_sign_and_mag();
    let grouped = group_integer_digits(&mag.to_string(), thousands_separator(lang));
    if neg { format!("-{grouped}") } else { grouped }
}

/// Formats a floating-point number with `decimals` fractional digits and locale-aware separators.
///
/// - English (`En`): `1,234.56`
/// - Vietnamese (`Vi`): `1.234,56`
#[must_use]
pub fn format_decimal(lang: Language, value: f64, decimals: usize) -> String {
    if !value.is_finite() {
        return "0".to_string();
    }
    let neg = value.is_sign_negative() && value != 0.0;
    let formatted = format!("{:.decimals$}", value.abs());
    let (int_part, frac_part) = match formatted.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (formatted.as_str(), None),
    };
    let grouped = group_integer_digits(int_part, thousands_separator(lang));
    let is_zero = int_part.bytes().all(|b| b == b'0')
        && frac_part.is_none_or(|f| f.bytes().all(|b| b == b'0'));
    let mut out = String::with_capacity(grouped.len() + decimals + 2);
    if neg && !is_zero {
        out.push('-');
    }
    out.push_str(&grouped);
    if let Some(frac) = frac_part
        && !frac.is_empty()
    {
        out.push(decimal_separator(lang));
        out.push_str(frac);
    }
    out
}

/// Formats a byte count into human-readable binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`, `PiB`)
/// with locale-aware integer grouping on raw bytes (`< 1024 B`).
#[must_use]
pub fn format_bytes(lang: Language, bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    const PIB: f64 = TIB * 1024.0;

    if bytes < 1024 {
        return format!("{} B", format_number(lang, bytes));
    }
    let val = bytes as f64;
    if val >= PIB {
        format!("{:.2} PiB", val / PIB)
    } else if val >= TIB {
        format!("{:.2} TiB", val / TIB)
    } else if val >= GIB {
        format!("{:.2} GiB", val / GIB)
    } else if val >= MIB {
        format!("{:.1} MiB", val / MIB)
    } else {
        format!("{:.1} KiB", val / KIB)
    }
}

/// Formats a signed 64-bit byte delta with explicit `+` / `-` sign prefix.
#[must_use]
pub fn format_signed_bytes(lang: Language, delta: i64) -> String {
    if delta < 0 {
        format!("-{}", format_bytes(lang, delta.unsigned_abs()))
    } else if delta > 0 {
        format!("+{}", format_bytes(lang, delta.unsigned_abs()))
    } else {
        "0 B".to_string()
    }
}

/// Formats a signed 128-bit byte delta with explicit `+` / `-` sign prefix.
#[must_use]
pub fn format_signed_i128_bytes(lang: Language, delta: i128) -> String {
    if delta < 0 {
        let mag = u64::try_from(delta.unsigned_abs()).unwrap_or(u64::MAX);
        format!("-{}", format_bytes(lang, mag))
    } else if delta > 0 {
        let mag = u64::try_from(delta.unsigned_abs()).unwrap_or(u64::MAX);
        format!("+{}", format_bytes(lang, mag))
    } else {
        "0 B".to_string()
    }
}

/// Formats a byte rate per second into human-readable units.
#[must_use]
pub fn format_rate(lang: Language, bytes_per_sec: f64) -> String {
    let clamped = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    format!("{}/s", format_bytes(lang, clamped as u64))
}

/// Formats a byte count compactly for dense telemetry pills and rail badges (`4.2G`, `512M`).
#[must_use]
pub fn format_compact_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1}T", b / TIB)
    } else if b >= GIB {
        format!("{:.1}G", b / GIB)
    } else if b >= MIB {
        format!("{:.0}M", b / MIB)
    } else if b >= KIB {
        format!("{:.0}K", b / KIB)
    } else {
        format!("{bytes}B")
    }
}

/// Formats a UTC timestamp with locale-aware date ordering (`YYYY-MM-DD HH:MM UTC` for EN/JA/ZH-CN,
/// `DD/MM/YYYY HH:MM UTC` for VI/FR/ES, `DD.MM.YYYY HH:MM UTC` for DE).
#[must_use]
pub fn format_datetime(lang: Language, dt: DateTime<Utc>) -> String {
    match lang {
        Language::En | Language::Ja | Language::ZhCn => dt.format("%Y-%m-%d %H:%M UTC").to_string(),
        Language::Vi | Language::Fr | Language::Es => dt.format("%d/%m/%Y %H:%M UTC").to_string(),
        Language::De => dt.format("%d.%m.%Y %H:%M UTC").to_string(),
    }
}

/// Formats a UTC timestamp including seconds (`YYYY-MM-DD HH:MM:SS UTC` for EN/JA/ZH-CN,
/// `DD/MM/YYYY HH:MM:SS UTC` for VI/FR/ES, `DD.MM.YYYY HH:MM:SS UTC` for DE).
#[must_use]
pub fn format_datetime_secs(lang: Language, dt: DateTime<Utc>) -> String {
    match lang {
        Language::En | Language::Ja | Language::ZhCn => {
            dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
        }
        Language::Vi | Language::Fr | Language::Es => {
            dt.format("%d/%m/%Y %H:%M:%S UTC").to_string()
        }
        Language::De => dt.format("%d.%m.%Y %H:%M:%S UTC").to_string(),
    }
}

/// Formats a UTC timestamp as a locale-aware calendar date (`YYYY-MM-DD` for EN/JA/ZH-CN,
/// `DD/MM/YYYY` for VI/FR/ES, `DD.MM.YYYY` for DE).
#[must_use]
pub fn format_date(lang: Language, dt: DateTime<Utc>) -> String {
    match lang {
        Language::En | Language::Ja | Language::ZhCn => dt.format("%Y-%m-%d").to_string(),
        Language::Vi | Language::Fr | Language::Es => dt.format("%d/%m/%Y").to_string(),
        Language::De => dt.format("%d.%m.%Y").to_string(),
    }
}

/// Formats a UTC timestamp as `HH:MM:SS`.
#[must_use]
pub fn format_time(dt: DateTime<Utc>) -> String {
    dt.format("%H:%M:%S").to_string()
}
