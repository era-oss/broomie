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

fn push_grouped_digits(out: &mut String, digits: &str, sep: char) {
    if digits.len() <= 3 {
        out.push_str(digits);
        return;
    }
    let bytes = digits.as_bytes();
    let rem = bytes.len() % 3;
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (idx == rem || (idx > rem && (idx - rem).is_multiple_of(3))) {
            out.push(sep);
        }
        out.push(b as char);
    }
}

fn u128_to_stack_buf(mut mag: u128, buf: &mut [u8; 40]) -> &str {
    if mag == 0 {
        buf[39] = b'0';
        return std::str::from_utf8(&buf[39..]).unwrap_or("0");
    }
    let mut pos = 40usize;
    while mag > 0 {
        pos -= 1;
        buf[pos] = b'0' + (mag % 10) as u8;
        mag /= 10;
    }
    std::str::from_utf8(&buf[pos..40]).unwrap_or("0")
}

fn push_formatted_number(out: &mut String, lang: Language, neg: bool, mag: u128) {
    let mut buf = [0u8; 40];
    let digits = u128_to_stack_buf(mag, &mut buf);
    out.reserve(usize::from(neg) + digits.len() + digits.len() / 3);
    if neg {
        out.push('-');
    }
    push_grouped_digits(out, digits, thousands_separator(lang));
}

struct StackFmtBuf {
    buf: [u8; 128],
    len: usize,
}

impl std::fmt::Write for StackFmtBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

/// Formats an integer with locale-appropriate thousands separators.
///
/// - English (`En`): `1,234,567`
/// - Vietnamese (`Vi`): `1.234.567`
#[must_use]
pub fn format_number<N: LocaleInteger>(lang: Language, n: N) -> String {
    let (neg, mag) = n.into_sign_and_mag();
    let mut out = String::new();
    push_formatted_number(&mut out, lang, neg, mag);
    out
}

/// Formats a floating-point number with `decimals` fractional digits and locale-aware separators.
///
/// - English (`En`): `1,234.56`
/// - Vietnamese (`Vi`): `1.234,56`
#[must_use]
pub fn format_decimal(lang: Language, value: f64, decimals: usize) -> String {
    use std::fmt::Write;
    if !value.is_finite() {
        return "0".to_string();
    }
    let neg = value.is_sign_negative() && value != 0.0;
    let abs_val = value.abs();
    let mut stack = StackFmtBuf {
        buf: [0u8; 128],
        len: 0,
    };
    let heap_fallback;
    let formatted = if write!(stack, "{abs_val:.decimals$}").is_ok()
        && let Ok(s) = std::str::from_utf8(&stack.buf[..stack.len])
    {
        s
    } else {
        heap_fallback = format!("{abs_val:.decimals$}");
        heap_fallback.as_str()
    };
    let (int_part, frac_part) = match formatted.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (formatted, None),
    };
    let is_zero = int_part.bytes().all(|b| b == b'0')
        && frac_part.is_none_or(|f| f.bytes().all(|b| b == b'0'));
    let mut out = String::with_capacity(int_part.len() + int_part.len() / 3 + decimals + 2);
    if neg && !is_zero {
        out.push('-');
    }
    push_grouped_digits(&mut out, int_part, thousands_separator(lang));
    if let Some(frac) = frac_part
        && !frac.is_empty()
    {
        out.push(decimal_separator(lang));
        out.push_str(frac);
    }
    out
}

fn push_bytes(out: &mut String, lang: Language, bytes: u64) {
    use std::fmt::Write;
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    const PIB: f64 = TIB * 1024.0;

    if bytes < 1024 {
        push_formatted_number(out, lang, false, u128::from(bytes));
        out.push_str(" B");
        return;
    }
    let val = bytes as f64;
    if val >= PIB {
        if write!(out, "{:.2} PiB", val / PIB).is_err() {}
    } else if val >= TIB {
        if write!(out, "{:.2} TiB", val / TIB).is_err() {}
    } else if val >= GIB {
        if write!(out, "{:.2} GiB", val / GIB).is_err() {}
    } else if val >= MIB {
        if write!(out, "{:.1} MiB", val / MIB).is_err() {}
    } else if write!(out, "{:.1} KiB", val / KIB).is_err() {
    }
}

/// Formats a byte count into human-readable binary IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`, `PiB`)
/// with locale-aware integer grouping on raw bytes (`< 1024 B`).
#[must_use]
pub fn format_bytes(lang: Language, bytes: u64) -> String {
    let mut out = String::with_capacity(16);
    push_bytes(&mut out, lang, bytes);
    out
}

/// Formats a signed 64-bit byte delta with explicit `+` / `-` sign prefix.
#[must_use]
pub fn format_signed_bytes(lang: Language, delta: i64) -> String {
    if delta == 0 {
        return "0 B".to_string();
    }
    let mut out = String::with_capacity(16);
    out.push(if delta < 0 { '-' } else { '+' });
    push_bytes(&mut out, lang, delta.unsigned_abs());
    out
}

/// Formats a signed 128-bit byte delta with explicit `+` / `-` sign prefix.
#[must_use]
pub fn format_signed_i128_bytes(lang: Language, delta: i128) -> String {
    if delta == 0 {
        return "0 B".to_string();
    }
    let mut out = String::with_capacity(16);
    out.push(if delta < 0 { '-' } else { '+' });
    let mag = u64::try_from(delta.unsigned_abs()).unwrap_or(u64::MAX);
    push_bytes(&mut out, lang, mag);
    out
}

/// Formats a byte rate per second into human-readable units.
#[must_use]
pub fn format_rate(lang: Language, bytes_per_sec: f64) -> String {
    let clamped = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    let mut out = String::with_capacity(18);
    push_bytes(&mut out, lang, clamped as u64);
    out.push_str("/s");
    out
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
