//! Independent-offset candidate preview loader (image PNG thumbnails, text snippets, hex dumps).
//!
//! Adapted from `sudo-py-dev/reclaim` (`preview.rs`) under the MIT License.

use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};

use image::{ImageError, ImageFormat, ImageReader, Limits};

use crate::drives::partition::format_hex_dump;
use crate::io_engine::{ReadAt, read_extents_with_cap};
use crate::model::{
    Extent, MediaCategory, PreviewKind, PreviewPayload, RecoveryCandidate, RecoveryError,
};

/// Strict 32 MiB cap for preview reads so malformed/huge candidates cannot OOM the process.
pub const MAX_PREVIEW_BYTES: usize = 32 * 1024 * 1024;

/// Maximum thumbnail edge dimension in pixels.
pub const MAX_THUMBNAIL_DIM: u32 = 320;

/// Maximum UTF-8 text preview length (8 KiB).
pub const MAX_TEXT_PREVIEW_BYTES: usize = 8 * 1024;

/// Maximum hex dump byte span (4 KiB).
pub const MAX_HEX_PREVIEW_BYTES: usize = 4 * 1024;

/// Initial prefix size probed for raster image headers before committing to a full read.
const IMAGE_HEADER_PROBE_BYTES: usize = 64 * 1024;

/// Maximum pixel dimension allowed for preview image decoding.
const MAX_IMAGE_DIM: u32 = 32_768;

/// Maximum decoded allocation budget (128 MiB) enforced via [`image::Limits`].
const MAX_IMAGE_DECODE_ALLOC_BYTES: u64 = 128 * 1024 * 1024;

fn strict_image_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_IMAGE_DECODE_ALLOC_BYTES);
    limits
}

/// Generates an in-memory preview for `candidate` using independent-offset [`ReadAt`] reads
/// (without mutating any active scanner cursor).
///
/// Reads only the minimal needed prefix first (8 KiB for text/hex, or image header bytes with
/// `image::Limits` dimension check before decoding) instead of unconditionally reading 32 MiB.
pub fn preview_candidate(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
) -> Result<PreviewPayload, RecoveryError> {
    let logical_size = candidate
        .resident_data
        .as_ref()
        .map_or(candidate.size_bytes, |d| d.len() as u64);
    let oversized_for_image = logical_size > MAX_PREVIEW_BYTES as u64;

    let prefix = if candidate.category == MediaCategory::Image && !oversized_for_image {
        let (probe, _) = read_candidate_prefix(reader, candidate, IMAGE_HEADER_PROBE_BYTES)?;
        if probe.is_empty() {
            return Ok(empty_preview(candidate.id));
        }
        if let Some(payload) =
            try_render_image_thumbnail_header_first(reader, candidate, logical_size, &probe)?
        {
            return Ok(payload);
        }
        probe
    } else {
        let (pref, _) = read_candidate_prefix(reader, candidate, MAX_TEXT_PREVIEW_BYTES + 1)?;
        if pref.is_empty() {
            return Ok(empty_preview(candidate.id));
        }
        pref
    };

    // Extract printable UTF-8 snippet for Document/Text or ASCII-heavy payloads.
    let text_sample_len = prefix.len().min(MAX_TEXT_PREVIEW_BYTES);
    if is_mostly_printable_text(&prefix[..text_sample_len]) {
        let text = String::from_utf8_lossy(&prefix[..text_sample_len]).into_owned();
        return Ok(PreviewPayload {
            candidate_id: candidate.id,
            kind: PreviewKind::TextSnippet,
            data: prefix[..text_sample_len].to_vec(),
            text: Some(text),
            width: None,
            height: None,
            truncated: prefix.len() > MAX_TEXT_PREVIEW_BYTES || oversized_for_image,
            note: None,
        });
    }

    // Fallback: formatted hex + ASCII dump up to 4 KiB.
    let hex_len = prefix.len().min(MAX_HEX_PREVIEW_BYTES);
    let dump = format_hex_dump(&prefix[..hex_len], candidate.offset);
    Ok(PreviewPayload {
        candidate_id: candidate.id,
        kind: PreviewKind::HexDump,
        data: prefix[..hex_len].to_vec(),
        text: Some(dump),
        width: None,
        height: None,
        truncated: prefix.len() > MAX_HEX_PREVIEW_BYTES || oversized_for_image,
        note: None,
    })
}

fn empty_preview(candidate_id: u64) -> PreviewPayload {
    PreviewPayload {
        candidate_id,
        kind: PreviewKind::Unsupported,
        data: Vec::new(),
        text: None,
        width: None,
        height: None,
        truncated: false,
        note: Some("Candidate payload is empty or unreadable".to_string()),
    }
}

fn read_candidate_prefix(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    cap: usize,
) -> Result<(Vec<u8>, bool), RecoveryError> {
    if let Some(ref inline) = candidate.resident_data {
        let take = inline.len().min(cap);
        Ok((inline[..take].to_vec(), inline.len() > cap))
    } else {
        read_extents_with_cap(reader, &candidate.extents, candidate.size_bytes, cap)
    }
}

fn try_render_image_thumbnail_header_first(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    logical_size: u64,
    probe: &[u8],
) -> Result<Option<PreviewPayload>, RecoveryError> {
    let Ok(guessed) = ImageReader::new(Cursor::new(probe)).with_guessed_format() else {
        return Ok(None);
    };
    let Some(fmt) = guessed.format() else {
        return Ok(None);
    };

    let mut dim_reader = guessed;
    dim_reader.limits(strict_image_limits());
    let dims = match dim_reader.into_dimensions() {
        Ok(d) => d,
        Err(ImageError::IoError(ref io_err))
            if io_err.kind() == std::io::ErrorKind::UnexpectedEof
                && candidate.resident_data.is_none()
                && logical_size > probe.len() as u64 =>
        {
            let stream = ExtentStream::new(reader, &candidate.extents, logical_size);
            let mut stream_reader = ImageReader::with_format(BufReader::new(stream), fmt);
            stream_reader.limits(strict_image_limits());
            match stream_reader.into_dimensions() {
                Ok(d) => d,
                Err(_) => return Ok(None),
            }
        }
        Err(_) => return Ok(None),
    };

    let (w, h) = dims;
    let decoded_bytes = u64::from(w).saturating_mul(u64::from(h)).saturating_mul(4);
    if w == 0
        || h == 0
        || w > MAX_IMAGE_DIM
        || h > MAX_IMAGE_DIM
        || decoded_bytes > MAX_IMAGE_DECODE_ALLOC_BYTES
    {
        return Ok(None);
    }

    if logical_size <= probe.len() as u64 {
        return Ok(decode_thumbnail_from_bytes(candidate.id, probe, fmt));
    }

    let (full_bytes, truncated) = read_candidate_prefix(reader, candidate, MAX_PREVIEW_BYTES)?;
    if truncated || full_bytes.is_empty() {
        return Ok(None);
    }
    Ok(decode_thumbnail_from_bytes(candidate.id, &full_bytes, fmt))
}

fn decode_thumbnail_from_bytes(
    candidate_id: u64,
    bytes: &[u8],
    fmt: ImageFormat,
) -> Option<PreviewPayload> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), fmt);
    reader.limits(strict_image_limits());
    let img = reader.decode().ok()?;
    let w = img.width();
    let h = img.height();
    if w == 0 || h == 0 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM {
        return None;
    }

    let thumb = if w > MAX_THUMBNAIL_DIM || h > MAX_THUMBNAIL_DIM {
        img.thumbnail(MAX_THUMBNAIL_DIM, MAX_THUMBNAIL_DIM)
    } else {
        img
    };

    let tw = thumb.width();
    let th = thumb.height();
    let mut png_bytes = Cursor::new(Vec::new());
    thumb.write_to(&mut png_bytes, ImageFormat::Png).ok()?;

    Some(PreviewPayload {
        candidate_id,
        kind: PreviewKind::ImageThumbnailPng,
        data: png_bytes.into_inner(),
        text: None,
        width: Some(tw),
        height: Some(th),
        truncated: false,
        note: None,
    })
}

/// Bounded `Read + Seek` adapter over candidate extents used when image dimension headers span
/// beyond the initial 64 KiB probe (e.g., TIFF IFD0 at high offset).
struct ExtentStream<'a> {
    reader: &'a dyn ReadAt,
    extents: &'a [Extent],
    total_len: u64,
    pos: u64,
}

impl<'a> ExtentStream<'a> {
    fn new(reader: &'a dyn ReadAt, extents: &'a [Extent], logical_size: u64) -> Self {
        let sum_extents = extents
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.length));
        let total_len = logical_size.min(sum_extents).min(MAX_PREVIEW_BYTES as u64);
        Self {
            reader,
            extents,
            total_len,
            pos: 0,
        }
    }
}

impl Read for ExtentStream<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.total_len || out.is_empty() {
            return Ok(0);
        }
        let mut cursor = 0u64;
        for ext in self.extents {
            let ext_end = cursor.saturating_add(ext.length);
            if self.pos < ext_end {
                let in_ext = self.pos - cursor;
                let avail_in_ext = ext.length - in_ext;
                let avail_total = self.total_len - self.pos;
                let step = usize::try_from(avail_in_ext.min(avail_total).min(out.len() as u64))
                    .unwrap_or(out.len());
                if step == 0 {
                    return Ok(0);
                }
                if ext.is_sparse() {
                    out[..step].fill(0);
                    self.pos = self.pos.saturating_add(step as u64);
                    return Ok(step);
                }
                let got = self
                    .reader
                    .read_exact_or_eof(ext.offset.saturating_add(in_ext), &mut out[..step])?;
                self.pos = self.pos.saturating_add(got as u64);
                return Ok(got);
            }
            cursor = ext_end;
        }
        Ok(0)
    }
}

impl Seek for ExtentStream<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(s) => s as i128,
            SeekFrom::End(e) => (self.total_len as i128).saturating_add(i128::from(e)),
            SeekFrom::Current(c) => (self.pos as i128).saturating_add(i128::from(c)),
        };
        if next < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before start of stream",
            ));
        }
        self.pos = u64::try_from(next).unwrap_or(u64::MAX).min(self.total_len);
        Ok(self.pos)
    }
}

fn is_mostly_printable_text(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    if sample.contains(&0) {
        return false;
    }
    let Ok(s) = std::str::from_utf8(sample) else {
        return false;
    };
    let total = s.chars().count().max(1);
    let printable = s
        .chars()
        .filter(|&c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    printable * 100 >= total * 85
}
