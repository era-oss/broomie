//! Independent-offset candidate preview loader (image PNG thumbnails, text snippets, hex dumps).
//!
//! Adapted from `sudo-py-dev/reclaim` (`preview.rs`) under the MIT License.

use std::io::Cursor;

use image::ImageFormat;

use crate::drives::partition::format_hex_dump;
use crate::io_engine::{ReadAt, read_extents_with_cap};
use crate::model::{MediaCategory, PreviewKind, PreviewPayload, RecoveryCandidate, RecoveryError};

/// Strict 32 MiB cap for preview reads so malformed/huge candidates cannot OOM the process.
pub const MAX_PREVIEW_BYTES: usize = 32 * 1024 * 1024;

/// Maximum thumbnail edge dimension in pixels.
pub const MAX_THUMBNAIL_DIM: u32 = 320;

/// Maximum UTF-8 text preview length (8 KiB).
pub const MAX_TEXT_PREVIEW_BYTES: usize = 8 * 1024;

/// Maximum hex dump byte span (4 KiB).
pub const MAX_HEX_PREVIEW_BYTES: usize = 4 * 1024;

/// Generates an in-memory preview for `candidate` using independent-offset [`ReadAt`] reads
/// (without mutating any active scanner cursor).
pub fn preview_candidate(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
) -> Result<PreviewPayload, RecoveryError> {
    let (bytes, truncated) = if let Some(ref inline) = candidate.resident_data {
        let cap = inline.len().min(MAX_PREVIEW_BYTES);
        (inline[..cap].to_vec(), inline.len() > MAX_PREVIEW_BYTES)
    } else {
        read_extents_with_cap(
            reader,
            &candidate.extents,
            candidate.size_bytes,
            MAX_PREVIEW_BYTES,
        )?
    };

    if bytes.is_empty() {
        return Ok(PreviewPayload {
            candidate_id: candidate.id,
            kind: PreviewKind::Unsupported,
            data: Vec::new(),
            text: None,
            width: None,
            height: None,
            truncated: false,
            note: Some("Candidate payload is empty or unreadable".to_string()),
        });
    }

    // Attempt raster image thumbnail decoding for Image candidates.
    if candidate.category == MediaCategory::Image
        && !truncated
        && let Some(payload) = try_render_image_thumbnail(candidate.id, &bytes)
    {
        return Ok(payload);
    }

    // Extract printable UTF-8 snippet for Document/Text or ASCII-heavy payloads.
    if is_mostly_printable_text(&bytes[..bytes.len().min(MAX_TEXT_PREVIEW_BYTES)]) {
        let text_len = bytes.len().min(MAX_TEXT_PREVIEW_BYTES);
        let text = String::from_utf8_lossy(&bytes[..text_len]).into_owned();
        return Ok(PreviewPayload {
            candidate_id: candidate.id,
            kind: PreviewKind::TextSnippet,
            data: bytes[..text_len].to_vec(),
            text: Some(text),
            width: None,
            height: None,
            truncated: bytes.len() > MAX_TEXT_PREVIEW_BYTES || truncated,
            note: None,
        });
    }

    // Fallback: formatted hex + ASCII dump up to 4 KiB.
    let hex_len = bytes.len().min(MAX_HEX_PREVIEW_BYTES);
    let dump = format_hex_dump(&bytes[..hex_len], candidate.offset);
    Ok(PreviewPayload {
        candidate_id: candidate.id,
        kind: PreviewKind::HexDump,
        data: bytes[..hex_len].to_vec(),
        text: Some(dump),
        width: None,
        height: None,
        truncated: bytes.len() > MAX_HEX_PREVIEW_BYTES || truncated,
        note: None,
    })
}

fn try_render_image_thumbnail(candidate_id: u64, bytes: &[u8]) -> Option<PreviewPayload> {
    let img = image::load_from_memory(bytes).ok()?;
    let w = img.width();
    let h = img.height();
    if w == 0 || h == 0 || w > 32_768 || h > 32_768 {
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
