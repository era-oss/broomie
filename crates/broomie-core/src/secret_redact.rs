//! Streaming pure-Rust secret output redactor for `broomie secret-run --redact-output`.
//!
//! Uses `aho-corasick` (`LeftmostLongest`) and `zeroize` with a sliding tail-overlap buffer
//! so secrets split across arbitrary read chunk boundaries (raw, Base64, and URL-encoded
//! variants) are always replaced with `[REDACTED]` without corrupting UTF-8 or binary/JSON-RPC
//! output.

use std::io::{self, Read, Write};

use aho_corasick::{AhoCorasick, MatchKind};
use zeroize::{Zeroize, Zeroizing};

/// Replacement marker emitted whenever a secret needle matches in an output stream.
pub const REDACTED_TOKEN: &[u8] = b"[REDACTED]";

/// Minimum byte length for a secret (or derived encoding needle) to be redacted.
///
/// Filtering out `< 4`-byte strings prevents false-positive corruption on short tokens.
pub const MIN_REDACT_NEEDLE_BYTES: usize = 4;

const BASE64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Compiled multi-pattern secret redactor shared across stdout/stderr stream tasks.
#[derive(Clone, Debug)]
pub struct SecretRedactor {
    matcher: Option<AhoCorasick>,
    max_needle_len: usize,
}

impl SecretRedactor {
    /// Builds a redactor from one or more [`Zeroizing<String>`] secret values.
    ///
    /// Generates raw, Base64 (standard/URL-safe, padded/unpadded), and URL-encoded
    /// (uppercase/lowercase hex and `+` space) needles while ignoring any needle
    /// shorter than [`MIN_REDACT_NEEDLE_BYTES`].
    #[must_use]
    pub fn from_secrets<'a>(secrets: impl IntoIterator<Item = &'a Zeroizing<String>>) -> Self {
        let mut needles: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for secret in secrets {
            collect_secret_needles(secret.as_bytes(), &mut needles);
        }

        if needles.is_empty() {
            return Self {
                matcher: None,
                max_needle_len: 0,
            };
        }

        let max_needle_len = needles.iter().map(|n| n.len()).max().unwrap_or(0);
        let matcher = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(needles.iter().map(|n| n.as_slice()))
            .ok();

        drop(needles);
        Self {
            matcher,
            max_needle_len,
        }
    }

    /// Returns `true` if at least one secret needle (`>= 4` bytes) is active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.matcher.is_some()
    }

    /// Creates a stateful streaming redactor backed by this compiled matcher.
    #[must_use]
    pub fn stream(&self) -> StreamingSecretRedactor<'_> {
        StreamingSecretRedactor {
            redactor: self,
            buf: Zeroizing::new(Vec::with_capacity(self.max_needle_len.saturating_mul(2))),
        }
    }

    /// Redacts a complete byte slice in one pass.
    #[must_use]
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        if self.matcher.is_none() {
            return input.to_vec();
        }
        let mut out = Vec::with_capacity(input.len());
        let mut stream = self.stream();
        drop(stream.write_chunk(input, &mut out));
        drop(stream.finish(&mut out));
        out
    }

    /// Redacts a complete UTF-8 string in one pass.
    #[must_use]
    pub fn redact_str(&self, input: &str) -> String {
        String::from_utf8_lossy(&self.redact_bytes(input.as_bytes())).into_owned()
    }
}

/// Stateful streaming redactor using a sliding tail-overlap buffer.
pub struct StreamingSecretRedactor<'a> {
    redactor: &'a SecretRedactor,
    buf: Zeroizing<Vec<u8>>,
}

impl Drop for StreamingSecretRedactor<'_> {
    fn drop(&mut self) {
        self.buf.as_mut_slice().zeroize();
    }
}

impl StreamingSecretRedactor<'_> {
    /// Feeds an arbitrary chunk of bytes and writes any safely finalized output to `out`.
    pub fn write_chunk<W: Write + ?Sized>(&mut self, chunk: &[u8], out: &mut W) -> io::Result<()> {
        if self.redactor.matcher.is_none() {
            if !chunk.is_empty() {
                out.write_all(chunk)?;
            }
            return Ok(());
        }
        if chunk.is_empty() {
            return Ok(());
        }
        self.buf.extend_from_slice(chunk);
        self.drain_safe(false, out)
    }

    /// Flushes all remaining buffered tail bytes, redacting any final match, and flushes `out`.
    pub fn finish<W: Write + ?Sized>(&mut self, out: &mut W) -> io::Result<()> {
        self.drain_safe(true, out)?;
        out.flush()
    }

    fn drain_safe<W: Write + ?Sized>(&mut self, flush_all: bool, out: &mut W) -> io::Result<()> {
        let Some(ac) = self.redactor.matcher.as_ref() else {
            if !self.buf.is_empty() {
                out.write_all(&self.buf)?;
                self.buf.as_mut_slice().zeroize();
                self.buf.clear();
            }
            return Ok(());
        };
        if self.buf.is_empty() {
            return Ok(());
        }

        let overlap = self.redactor.max_needle_len.saturating_sub(1);
        let safe_end = if flush_all {
            self.buf.len()
        } else {
            self.buf.len().saturating_sub(overlap)
        };

        let mut pos = 0usize;
        for m in ac.find_iter(self.buf.as_slice()) {
            if !flush_all && m.start() >= safe_end {
                break;
            }
            if m.start() > pos {
                out.write_all(&self.buf[pos..m.start()])?;
            }
            out.write_all(REDACTED_TOKEN)?;
            pos = m.end();
        }

        if flush_all {
            if pos < self.buf.len() {
                out.write_all(&self.buf[pos..])?;
            }
            self.buf.as_mut_slice().zeroize();
            self.buf.clear();
        } else {
            if pos < safe_end {
                out.write_all(&self.buf[pos..safe_end])?;
                pos = safe_end;
            }
            if pos > 0 {
                let rem = self.buf.len().saturating_sub(pos);
                self.buf.copy_within(pos.., 0);
                self.buf[rem..].zeroize();
                self.buf.truncate(rem);
            }
        }

        Ok(())
    }
}

/// Streams all bytes from `reader` through `redactor` into `writer`, flushing per read chunk.
pub fn copy_redacted_stream<R: Read, W: Write>(
    redactor: &SecretRedactor,
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    let mut stream = redactor.stream();
    let mut buf = Zeroizing::new(vec![0u8; 8192]);
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        stream.write_chunk(&buf[..n], &mut writer)?;
        writer.flush()?;
    }
    buf.as_mut_slice().zeroize();
    stream.finish(&mut writer)
}

fn push_unique_needle(needles: &mut Vec<Zeroizing<Vec<u8>>>, candidate: Zeroizing<Vec<u8>>) {
    if candidate.len() < MIN_REDACT_NEEDLE_BYTES {
        return;
    }
    if !needles
        .iter()
        .any(|existing| existing.as_slice() == candidate.as_slice())
    {
        needles.push(candidate);
    }
}

fn collect_secret_needles(raw: &[u8], needles: &mut Vec<Zeroizing<Vec<u8>>>) {
    if raw.len() < MIN_REDACT_NEEDLE_BYTES {
        return;
    }
    push_unique_needle(needles, Zeroizing::new(raw.to_vec()));

    // Standard Base64 (padded and unpadded) + URL-safe Base64 (padded and unpadded).
    let b64_std = encode_base64(raw, BASE64_STD, true);
    let b64_std_nopad = encode_base64(raw, BASE64_STD, false);
    let b64_url = encode_base64(raw, BASE64_URL, true);
    let b64_url_nopad = encode_base64(raw, BASE64_URL, false);
    push_unique_needle(needles, b64_std);
    push_unique_needle(needles, b64_std_nopad);
    push_unique_needle(needles, b64_url);
    push_unique_needle(needles, b64_url_nopad);

    // URL-encoded variants (RFC 3986 uppercase/lowercase hex, plus '+' space form).
    push_unique_needle(needles, encode_url(raw, true, false));
    push_unique_needle(needles, encode_url(raw, false, false));
    if raw.contains(&b' ') {
        push_unique_needle(needles, encode_url(raw, true, true));
        push_unique_needle(needles, encode_url(raw, false, true));
    }
}

fn encode_base64(input: &[u8], alphabet: &[u8; 64], pad: bool) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len().div_ceil(3) * 4));
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = ((u32::from(c[0])) << 16) | ((u32::from(c[1])) << 8) | u32::from(c[2]);
        out.push(alphabet[((n >> 18) & 0x3f) as usize]);
        out.push(alphabet[((n >> 12) & 0x3f) as usize]);
        out.push(alphabet[((n >> 6) & 0x3f) as usize]);
        out.push(alphabet[(n & 0x3f) as usize]);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(alphabet[((n >> 18) & 0x3f) as usize]);
            out.push(alphabet[((n >> 12) & 0x3f) as usize]);
            if pad {
                out.push(b'=');
                out.push(b'=');
            }
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(alphabet[((n >> 18) & 0x3f) as usize]);
            out.push(alphabet[((n >> 12) & 0x3f) as usize]);
            out.push(alphabet[((n >> 6) & 0x3f) as usize]);
            if pad {
                out.push(b'=');
            }
        }
        _ => {}
    }
    out
}

fn is_url_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn encode_url(input: &[u8], uppercase: bool, space_as_plus: bool) -> Zeroizing<Vec<u8>> {
    let hex = if uppercase { HEX_UPPER } else { HEX_LOWER };
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() * 3));
    for &b in input {
        if is_url_unreserved(b) {
            out.push(b);
        } else if space_as_plus && b == b' ' {
            out.push(b'+');
        } else {
            out.push(b'%');
            out.push(hex[(b >> 4) as usize]);
            out.push(hex[(b & 0x0f) as usize]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_raw_base64_and_url_encoded_across_arbitrary_chunk_boundaries() {
        let secret = Zeroizing::new("sk_live_a+b/c=d 99!".to_string());
        let redactor = SecretRedactor::from_secrets([&secret]);
        assert!(redactor.is_active());

        let b64 =
            String::from_utf8(encode_base64(secret.as_bytes(), BASE64_STD, true).to_vec()).unwrap();
        let b64_url_nopad =
            String::from_utf8(encode_base64(secret.as_bytes(), BASE64_URL, false).to_vec())
                .unwrap();
        let url_upper =
            String::from_utf8(encode_url(secret.as_bytes(), true, false).to_vec()).unwrap();
        let url_lower =
            String::from_utf8(encode_url(secret.as_bytes(), false, true).to_vec()).unwrap();

        let payload = format!(
            "{{\"raw\":\"{raw}\",\"b64\":\"{b64}\",\"b64u\":\"{b64_url_nopad}\",\"url\":\"{url_upper}\",\"url_plus\":\"{url_lower}\",\"ok\":\"hello\"}}\n",
            raw = secret.as_str()
        );

        // Test every possible fixed chunk size from 1 byte up to 32 bytes.
        for chunk_size in 1..=32 {
            let mut out = Vec::new();
            let mut stream = redactor.stream();
            for chunk in payload.as_bytes().chunks(chunk_size) {
                stream.write_chunk(chunk, &mut out).expect("write chunk");
            }
            stream.finish(&mut out).expect("finish");
            let rendered = String::from_utf8(out).expect("utf8 output");
            assert_eq!(
                rendered,
                "{\"raw\":\"[REDACTED]\",\"b64\":\"[REDACTED]\",\"b64u\":\"[REDACTED]\",\"url\":\"[REDACTED]\",\"url_plus\":\"[REDACTED]\",\"ok\":\"hello\"}\n",
                "failed at chunk_size={chunk_size}"
            );
        }
    }

    #[test]
    fn filters_trivially_short_secrets_below_four_chars() {
        let short = Zeroizing::new("abc".to_string());
        let empty = Zeroizing::new(String::new());
        let redactor = SecretRedactor::from_secrets([&short, &empty]);
        assert!(!redactor.is_active());

        let text = "abc xyz 123";
        assert_eq!(redactor.redact_str(text), text);
    }

    #[test]
    fn copy_redacted_stream_handles_split_secrets_and_longest_match() {
        let short_secret = Zeroizing::new("ABCD".to_string());
        let long_secret = Zeroizing::new("ABCDEF".to_string());
        let redactor = SecretRedactor::from_secrets([&short_secret, &long_secret]);

        let input = b"prefix ABCDEF mid ABCD suffix";
        let mut out = Vec::new();
        let mut stream = redactor.stream();
        // Split right inside "ABCDEF" before "EF" arrives.
        stream.write_chunk(&input[..10], &mut out).expect("chunk 1");
        stream.write_chunk(&input[10..], &mut out).expect("chunk 2");
        stream.finish(&mut out).expect("finish");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "prefix [REDACTED] mid [REDACTED] suffix"
        );
    }
}
