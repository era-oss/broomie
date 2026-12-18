//! Independent-offset zero-write candidate preview loader.
//!
//! Adapted from `sudo-py-dev/reclaim` (`preview.rs`) under the MIT License and expanded with
//! pure-Rust strictly read-only extractors for:
//! - Raster image thumbnails + EXIF metadata (JPEG/PNG/WEBP/GIF/BMP/TIFF)
//! - Camera RAW embedded JPEG previews (`CR3`/`CR2`/`NEF`/`ARW`/`DNG` TIFF & ISOBMFF parsers)
//! - Archive & OOXML directory listings + text snippets (`ZIP`/`TAR`/`.docx`/`.xlsx`/`.pptx`)
//! - PDF version, page count, metadata, and `BT..ET` / `FlateDecode` text summaries
//! - SQLite 3 schema + bounded sample rows (pure-Rust B-tree reader, zero `rusqlite`)
//! - Audio/Video codec & container metadata (`MP4`/`MOV`/`MKV`/`WebM`/`MP3`/`FLAC`/`WAV`/`AVI`/`OGG`)

use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};

use flate2::read::{DeflateDecoder, ZlibDecoder};
use image::{ImageError, ImageFormat, ImageReader, Limits};

use crate::drives::partition::format_hex_dump;
use crate::io_engine::{ReadAt, read_extents_with_cap};
use crate::model::{
    Extent, MediaCategory, PreviewKind, PreviewPayload, RecoveryCandidate, RecoveryError,
};
use crate::sqlite_salvage::preview_sqlite_reader;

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

/// Maximum inflated XML/PDF stream bytes during preview extraction (256 KiB).
const MAX_PREVIEW_INFLATE_BYTES: u64 = 256 * 1024;

fn strict_image_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_IMAGE_DECODE_ALLOC_BYTES);
    limits
}

/// Generates an in-memory preview for `candidate` using independent-offset [`ReadAt`] reads
/// (without mutating any active scanner cursor, safe for Live On-the-Fly Preview while a Deep
/// Scan is actively running).
pub fn preview_candidate(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
) -> Result<PreviewPayload, RecoveryError> {
    let logical_size = candidate
        .resident_data
        .as_ref()
        .map_or(candidate.size_bytes, |d| d.len() as u64);
    let oversized_for_image = logical_size > MAX_PREVIEW_BYTES as u64;

    let ext_lower = candidate.extension.to_ascii_lowercase();
    let is_raw_ext = matches!(
        ext_lower.as_str(),
        "cr3" | "cr2" | "nef" | "arw" | "dng" | "raf" | "orf" | "rw2" | "pef" | "srw"
    );

    let prefix = if (candidate.category == MediaCategory::Image || is_raw_ext)
        && !oversized_for_image
    {
        let (probe, _) = read_candidate_prefix(reader, candidate, IMAGE_HEADER_PROBE_BYTES)?;
        if probe.is_empty() {
            return Ok(empty_preview(candidate.id));
        }

        // 1. Camera RAW embedded JPEG preview (`CR3`/`NEF`/`ARW`/`DNG`/`CR2`)
        if is_camera_raw_probe(&probe, &ext_lower)
            && let Some(payload) = try_preview_camera_raw(reader, candidate, logical_size, &probe)?
        {
            return Ok(payload);
        }

        // 2. Standard raster image thumbnail + EXIF note
        if let Some(mut payload) =
            try_render_image_thumbnail_header_first(reader, candidate, logical_size, &probe)?
        {
            if let Some(exif_summary) = extract_exif_summary(&probe) {
                payload.note = Some(exif_summary);
            }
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

    // 3. Pure-Rust read-only SQLite 3 schema + bounded sample rows
    if prefix.len() >= 16 && &prefix[..16] == b"SQLite format 3\0" {
        let cand_reader = CandidateReadAt::new(reader, candidate, logical_size);
        if let Some(summary) = preview_sqlite_reader(&cand_reader, 10, 5) {
            let text = format_sqlite_preview(&summary);
            return Ok(PreviewPayload {
                candidate_id: candidate.id,
                kind: PreviewKind::TextSnippet,
                data: text.as_bytes().to_vec(),
                text: Some(text),
                width: None,
                height: None,
                truncated: logical_size > MAX_PREVIEW_BYTES as u64,
                note: Some(format!(
                    "SQLite 3 (page {}B, {} pages, {})",
                    summary.page_size, summary.page_count, summary.encoding
                )),
            });
        }
    }

    // 4. ZIP / OOXML (`.docx`, `.xlsx`, `.pptx`) directory listing & text preview
    if prefix.len() >= 4
        && (&prefix[..4] == b"PK\x03\x04" || &prefix[..4] == b"PK\x05\x06")
        && let Some(payload) = try_preview_zip_or_ooxml(reader, candidate, logical_size, &prefix)?
    {
        return Ok(payload);
    }

    // 5. TAR archive directory entry listing (`ustar` at offset 257)
    if prefix.len() >= 263
        && &prefix[257..262] == b"ustar"
        && let Some(payload) = try_preview_tar(reader, candidate, logical_size, &prefix)?
    {
        return Ok(payload);
    }

    // 6. PDF version, page count, Info metadata, and extracted text summary
    if prefix.starts_with(b"%PDF-")
        && let Some(payload) = try_preview_pdf(reader, candidate, logical_size, &prefix)?
    {
        return Ok(payload);
    }

    // 7. Audio / Video container & codec metadata (`MP4`/`MOV`/`MKV`/`MP3`/`FLAC`/`WAV`/`AVI`/`OGG`)
    if let Some(av_text) = try_extract_av_metadata(reader, candidate, logical_size, &prefix)? {
        return Ok(PreviewPayload {
            candidate_id: candidate.id,
            kind: PreviewKind::TextSnippet,
            data: av_text.as_bytes().to_vec(),
            text: Some(av_text),
            width: None,
            height: None,
            truncated: logical_size > prefix.len() as u64,
            note: Some("Media container & codec metadata".to_string()),
        });
    }

    // 8. Extract printable UTF-8 snippet for Document/Text or ASCII-heavy payloads.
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

    // 9. Fallback: formatted hex + ASCII dump up to 4 KiB.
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
    } else if candidate.kind.starts_with("Btrfs Compressed") {
        crate::fs_meta::btrfs_meta::read_btrfs_candidate_prefix(reader, candidate, cap)
    } else {
        read_extents_with_cap(reader, &candidate.extents, candidate.size_bytes, cap)
    }
}

/// Bounded [`ReadAt`] wrapper over a single [`RecoveryCandidate`]'s extents or resident data.
struct CandidateReadAt<'a> {
    reader: &'a dyn ReadAt,
    candidate: &'a RecoveryCandidate,
    logical_len: u64,
}

impl<'a> CandidateReadAt<'a> {
    fn new(reader: &'a dyn ReadAt, candidate: &'a RecoveryCandidate, logical_len: u64) -> Self {
        Self {
            reader,
            candidate,
            logical_len: logical_len.min(MAX_PREVIEW_BYTES as u64),
        }
    }
}

impl ReadAt for CandidateReadAt<'_> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.logical_len || buf.is_empty() {
            return Ok(0);
        }
        if let Some(ref inline) = self.candidate.resident_data {
            let start = usize::try_from(offset).unwrap_or(inline.len());
            if start >= inline.len() {
                return Ok(0);
            }
            let take = (inline.len() - start).min(buf.len());
            buf[..take].copy_from_slice(&inline[start..start + take]);
            return Ok(take);
        }
        let mut stream = ExtentStream::new(self.reader, &self.candidate.extents, self.logical_len);
        stream.seek(SeekFrom::Start(offset))?;
        stream.read(buf)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.logical_len)
    }
}

// ===========================================================================
// 1. Camera RAW Embedded JPEG Preview (`CR3`/`CR2`/`NEF`/`ARW`/`DNG`) & EXIF
// ===========================================================================

fn is_camera_raw_probe(probe: &[u8], ext_lower: &str) -> bool {
    if matches!(
        ext_lower,
        "cr3" | "cr2" | "nef" | "arw" | "dng" | "orf" | "rw2" | "pef" | "srw"
    ) {
        return true;
    }
    // Canon CR3 ISOBMFF (`ftypcrx `)
    if probe.len() >= 12 && &probe[4..8] == b"ftyp" && &probe[8..12] == b"crx " {
        return true;
    }
    // Canon CR2 (`II*\0` + `CR\x02\0`)
    if probe.len() >= 12 && &probe[0..4] == b"II\x2A\x00" && &probe[8..10] == b"CR" {
        return true;
    }
    false
}

fn try_preview_camera_raw(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    logical_size: u64,
    probe: &[u8],
) -> Result<Option<PreviewPayload>, RecoveryError> {
    let cap =
        usize::try_from(logical_size.min(MAX_PREVIEW_BYTES as u64)).unwrap_or(MAX_PREVIEW_BYTES);
    let data_owned;
    let bytes: &[u8] = if logical_size <= probe.len() as u64 {
        probe
    } else {
        let (full, _) = read_candidate_prefix(reader, candidate, cap)?;
        data_owned = full;
        &data_owned
    };

    // Case A: Canon CR3 ISOBMFF (`ftypcrx `)
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" && &bytes[8..12] == b"crx " {
        if let Some(jpeg) = extract_cr3_embedded_jpeg(bytes)
            && let Some(mut payload) =
                decode_thumbnail_from_bytes(candidate.id, jpeg, ImageFormat::Jpeg)
        {
            let exif = extract_exif_summary(jpeg)
                .map(|e| format!("Camera RAW (CR3) • {e}"))
                .unwrap_or_else(|| "Camera RAW (CR3) embedded JPEG preview".to_string());
            payload.note = Some(exif);
            return Ok(Some(payload));
        }
        return Ok(None);
    }

    // Case B: TIFF-based RAW (`NEF`, `ARW`, `DNG`, `CR2`, `PEF`, `SRW`)
    if bytes.len() >= 16 && (&bytes[0..4] == b"II\x2A\x00" || &bytes[0..4] == b"MM\x00\x2A") {
        let exif = parse_tiff_exif_summary(bytes);
        if let Some(jpeg) = extract_tiff_embedded_jpeg(bytes)
            && let Some(mut payload) =
                decode_thumbnail_from_bytes(candidate.id, jpeg, ImageFormat::Jpeg)
        {
            payload.note = Some(match exif {
                Some(e) => format!("Camera RAW embedded JPEG • {e}"),
                None => "Camera RAW embedded JPEG preview".to_string(),
            });
            return Ok(Some(payload));
        }
    }

    Ok(None)
}

fn extract_cr3_embedded_jpeg(bytes: &[u8]) -> Option<&[u8]> {
    // Walk ISOBMFF boxes recursively looking for `prvw` / `THMB` or embedded JPEG SOI..EOI.
    let mut best: Option<&[u8]> = None;
    let mut pos = 0usize;
    while pos + 8 <= bytes.len() {
        let sz32 = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let fourcc = &bytes[pos + 4..pos + 8];
        let (box_len, hdr_len) = if sz32 == 1 && pos + 16 <= bytes.len() {
            let sz64 = u64::from_be_bytes([
                bytes[pos + 8],
                bytes[pos + 9],
                bytes[pos + 10],
                bytes[pos + 11],
                bytes[pos + 12],
                bytes[pos + 13],
                bytes[pos + 14],
                bytes[pos + 15],
            ]);
            (usize::try_from(sz64).unwrap_or(0), 16usize)
        } else if sz32 == 0 {
            (bytes.len() - pos, 8usize)
        } else {
            (sz32, 8usize)
        };
        if box_len < hdr_len || pos + box_len > bytes.len() {
            break;
        }
        let payload = &bytes[pos + hdr_len..pos + box_len];
        if matches!(fourcc, b"uuid" | b"moov" | b"prvw" | b"THMB" | b"mdat")
            && let Some(jpg) = find_largest_jpeg_slice(payload)
            && best.is_none_or(|b| jpg.len() > b.len())
        {
            best = Some(jpg);
        }
        pos += box_len;
    }
    best
}

fn find_largest_jpeg_slice(buf: &[u8]) -> Option<&[u8]> {
    let mut best: Option<&[u8]> = None;
    let mut pos = 0usize;
    while pos + 4 < buf.len() {
        let Some(rel) = memchr::memchr(0xFF, &buf[pos..]) else {
            break;
        };
        let i = pos + rel;
        if i + 3 < buf.len() && buf[i + 1] == 0xD8 && buf[i + 2] == 0xFF {
            // Find matching EOI (`FF D9`)
            let mut j = i + 2;
            let mut end_eoi = None;
            while j + 1 < buf.len() {
                if let Some(erel) = memchr::memchr(0xFF, &buf[j..]) {
                    let k = j + erel;
                    if k + 1 < buf.len() && buf[k + 1] == 0xD9 {
                        end_eoi = Some(k + 2);
                        break;
                    }
                    j = k + 1;
                } else {
                    break;
                }
            }
            if let Some(end) = end_eoi {
                let slice = &buf[i..end];
                if slice.len() >= 128 && best.is_none_or(|b| slice.len() > b.len()) {
                    best = Some(slice);
                }
                pos = end;
                continue;
            }
        }
        pos = i + 1;
    }
    best
}

fn tiff_u16(b: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

fn tiff_u32(b: &[u8], off: usize, le: bool) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn extract_tiff_embedded_jpeg(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 8 {
        return None;
    }
    let le = match &bytes[0..4] {
        b"II\x2A\x00" => true,
        b"MM\x00\x2A" => false,
        _ => return None,
    };
    let first_ifd = tiff_u32(bytes, 4, le)? as usize;
    let mut stack = vec![first_ifd];
    let mut visited = std::collections::HashSet::new();
    let mut best: Option<&[u8]> = None;

    while let Some(ifd_off) = stack.pop() {
        if ifd_off == 0
            || ifd_off + 2 > bytes.len()
            || !visited.insert(ifd_off)
            || visited.len() > 32
        {
            continue;
        }
        let count = usize::from(tiff_u16(bytes, ifd_off, le)?).min(512);
        let mut jpeg_off: Option<usize> = None;
        let mut jpeg_len: Option<usize> = None;
        let mut strip_off: Option<usize> = None;
        let mut strip_len: Option<usize> = None;

        for i in 0..count {
            let e = ifd_off + 2 + i * 12;
            if e + 12 > bytes.len() {
                break;
            }
            let tag = tiff_u16(bytes, e, le)?;
            let typ = tiff_u16(bytes, e + 2, le)?;
            let cnt = tiff_u32(bytes, e + 4, le)? as usize;
            let val = tiff_u32(bytes, e + 8, le)? as usize;
            match tag {
                0x0201 => jpeg_off = Some(val),              // JPEGInterchangeFormat
                0x0202 => jpeg_len = Some(val),              // JPEGInterchangeFormatLength
                0x0111 if cnt == 1 => strip_off = Some(val), // StripOffsets
                0x0117 if cnt == 1 => strip_len = Some(val), // StripByteCounts
                0x014A => {
                    // SubIFDs
                    if cnt == 1 {
                        stack.push(val);
                    } else if (typ == 4 || typ == 13) && val + cnt.min(16) * 4 <= bytes.len() {
                        for k in 0..cnt.min(16) {
                            if let Some(sub) = tiff_u32(bytes, val + k * 4, le) {
                                stack.push(sub as usize);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        for (o_opt, l_opt) in [(jpeg_off, jpeg_len), (strip_off, strip_len)] {
            if let (Some(o), Some(l)) = (o_opt, l_opt)
                && l >= 128
                && o.checked_add(l).is_some_and(|end| end <= bytes.len())
            {
                let cand = &bytes[o..o + l];
                if cand.starts_with(&[0xFF, 0xD8]) && best.is_none_or(|b| cand.len() > b.len()) {
                    best = Some(cand);
                }
            }
        }

        // Follow next IFD chain
        let next_pos = ifd_off + 2 + count * 12;
        if let Some(next_ifd) = tiff_u32(bytes, next_pos, le)
            && next_ifd != 0
        {
            stack.push(next_ifd as usize);
        }
    }
    best
}

fn extract_exif_summary(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xD8]) {
        // Scan JPEG APP1 (`FF E1`) for `Exif\0\0`
        let mut pos = 2usize;
        while pos + 4 <= bytes.len() {
            if bytes[pos] != 0xFF {
                break;
            }
            let marker = bytes[pos + 1];
            if marker == 0xDA || marker == 0xD9 {
                break;
            }
            let seg_len = usize::from(u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]));
            if seg_len < 2 || pos + 2 + seg_len > bytes.len() {
                break;
            }
            if marker == 0xE1 && seg_len > 8 && &bytes[pos + 4..pos + 10] == b"Exif\0\0" {
                return parse_tiff_exif_summary(&bytes[pos + 10..pos + 2 + seg_len]);
            }
            pos += 2 + seg_len;
        }
        return None;
    }
    parse_tiff_exif_summary(bytes)
}

fn parse_tiff_exif_summary(tiff: &[u8]) -> Option<String> {
    if tiff.len() < 8 {
        return None;
    }
    let le = match &tiff[0..4] {
        b"II\x2A\x00" => true,
        b"MM\x00\x2A" => false,
        _ => return None,
    };
    let ifd0 = tiff_u32(tiff, 4, le)? as usize;
    if ifd0 + 2 > tiff.len() {
        return None;
    }
    let count = usize::from(tiff_u16(tiff, ifd0, le)?).min(256);
    let mut make: Option<String> = None;
    let mut model: Option<String> = None;
    let mut datetime: Option<String> = None;

    let read_ascii = |cnt: usize, val_off: usize, entry_val_pos: usize| -> Option<String> {
        if cnt == 0 || cnt > 128 {
            return None;
        }
        let slice = if cnt <= 4 {
            tiff.get(entry_val_pos..entry_val_pos + cnt)?
        } else {
            tiff.get(val_off..val_off.checked_add(cnt)?)?
        };
        let trimmed = slice.split(|&b| b == 0).next().unwrap_or(slice);
        let s = String::from_utf8_lossy(trimmed).trim().to_string();
        (!s.is_empty()).then_some(s)
    };

    for i in 0..count {
        let e = ifd0 + 2 + i * 12;
        if e + 12 > tiff.len() {
            break;
        }
        let tag = tiff_u16(tiff, e, le)?;
        let typ = tiff_u16(tiff, e + 2, le)?;
        let cnt = tiff_u32(tiff, e + 4, le)? as usize;
        let val = tiff_u32(tiff, e + 8, le)? as usize;
        if typ == 2 {
            match tag {
                0x010F => make = read_ascii(cnt, val, e + 8),
                0x0110 => model = read_ascii(cnt, val, e + 8),
                0x0132 => datetime = read_ascii(cnt, val, e + 8),
                _ => {}
            }
        }
    }

    let mut parts = Vec::new();
    match (make, model) {
        (Some(mk), Some(md)) => {
            if md
                .to_ascii_lowercase()
                .starts_with(&mk.to_ascii_lowercase())
            {
                parts.push(md);
            } else {
                parts.push(format!("{mk} {md}"));
            }
        }
        (Some(mk), None) => parts.push(mk),
        (None, Some(md)) => parts.push(md),
        (None, None) => {}
    }
    if let Some(dt) = datetime {
        parts.push(dt);
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("EXIF: {}", parts.join(" • ")))
    }
}

// ===========================================================================
// 2. Archive & OOXML Preview (`ZIP` / `DOCX` / `XLSX` / `PPTX` / `TAR`)
// ===========================================================================

fn try_preview_zip_or_ooxml(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    logical_size: u64,
    prefix: &[u8],
) -> Result<Option<PreviewPayload>, RecoveryError> {
    let read_cap = usize::try_from(logical_size.min(512 * 1024)).unwrap_or(512 * 1024);
    let buf_owned;
    let data: &[u8] = if logical_size <= prefix.len() as u64 {
        prefix
    } else {
        let (full, _) = read_candidate_prefix(reader, candidate, read_cap)?;
        buf_owned = full;
        &buf_owned
    };

    let entries = parse_zip_entries(data);
    if entries.is_empty() {
        return Ok(None);
    }

    let ooxml_kind = if entries.iter().any(|e| e.name == "word/document.xml") {
        Some(("OOXML Word Document (.docx)", "word/document.xml"))
    } else if entries.iter().any(|e| e.name == "xl/workbook.xml") {
        Some(("OOXML Excel Workbook (.xlsx)", "xl/sharedStrings.xml"))
    } else if entries.iter().any(|e| e.name == "ppt/presentation.xml") {
        Some(("OOXML PowerPoint (.pptx)", "ppt/slides/slide1.xml"))
    } else {
        None
    };

    let mut out = String::new();
    if let Some((label, xml_target)) = ooxml_kind {
        out.push_str(&format!("{label} ({} entries)\n", entries.len()));
        if let Some(snippet) = extract_zip_xml_text(data, xml_target)
            && !snippet.is_empty()
        {
            out.push_str("--- Document Text Preview ---\n");
            out.push_str(&snippet);
            out.push_str("\n\n");
        }
    } else {
        out.push_str(&format!("ZIP Archive ({} entries)\n", entries.len()));
    }

    out.push_str("--- Archive Entries ---\n");
    for e in entries.iter().take(60) {
        out.push_str(&format!(
            "  {} ({} B -> {} B)\n",
            e.name, e.comp_size, e.uncomp_size
        ));
    }
    if entries.len() > 60 {
        out.push_str(&format!("  ... +{} more entries\n", entries.len() - 60));
    }

    Ok(Some(PreviewPayload {
        candidate_id: candidate.id,
        kind: PreviewKind::TextSnippet,
        data: out.as_bytes().to_vec(),
        text: Some(out),
        width: None,
        height: None,
        truncated: logical_size > data.len() as u64,
        note: Some(
            ooxml_kind
                .map(|(l, _)| l.to_string())
                .unwrap_or_else(|| format!("ZIP archive ({} entries)", entries.len())),
        ),
    }))
}

struct ZipEntryMeta {
    name: String,
    method: u16,
    comp_size: u32,
    uncomp_size: u32,
    local_data_offset: Option<usize>,
}

fn parse_zip_entries(data: &[u8]) -> Vec<ZipEntryMeta> {
    let mut entries = Vec::new();
    // 1. Prefer Central Directory via EOCD (`PK\x05\x06`) when present in `data`.
    if data.len() >= 22 {
        let search_start = data.len().saturating_sub(65_557);
        let mut eocd = None;
        for i in (search_start..=data.len() - 22).rev() {
            if &data[i..i + 4] == b"PK\x05\x06" {
                eocd = Some(i);
                break;
            }
        }
        if let Some(eocd_off) = eocd {
            let cd_size = u32::from_le_bytes([
                data[eocd_off + 12],
                data[eocd_off + 13],
                data[eocd_off + 14],
                data[eocd_off + 15],
            ]) as usize;
            let cd_off = u32::from_le_bytes([
                data[eocd_off + 16],
                data[eocd_off + 17],
                data[eocd_off + 18],
                data[eocd_off + 19],
            ]) as usize;
            let mut pos = cd_off;
            let cd_end = cd_off.saturating_add(cd_size).min(data.len());
            while pos + 46 <= cd_end && &data[pos..pos + 4] == b"PK\x01\x02" && entries.len() < 200
            {
                let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
                let comp_size = u32::from_le_bytes([
                    data[pos + 20],
                    data[pos + 21],
                    data[pos + 22],
                    data[pos + 23],
                ]);
                let uncomp_size = u32::from_le_bytes([
                    data[pos + 24],
                    data[pos + 25],
                    data[pos + 26],
                    data[pos + 27],
                ]);
                let nlen = usize::from(u16::from_le_bytes([data[pos + 28], data[pos + 29]]));
                let elen = usize::from(u16::from_le_bytes([data[pos + 30], data[pos + 31]]));
                let comment_len = usize::from(u16::from_le_bytes([data[pos + 32], data[pos + 33]]));
                let lfh_off = u32::from_le_bytes([
                    data[pos + 42],
                    data[pos + 43],
                    data[pos + 44],
                    data[pos + 45],
                ]) as usize;
                if pos + 46 + nlen > cd_end {
                    break;
                }
                let name = String::from_utf8_lossy(&data[pos + 46..pos + 46 + nlen]).into_owned();
                let local_data_offset = if lfh_off + 30 <= data.len()
                    && &data[lfh_off..lfh_off + 4] == b"PK\x03\x04"
                {
                    let ln =
                        usize::from(u16::from_le_bytes([data[lfh_off + 26], data[lfh_off + 27]]));
                    let le =
                        usize::from(u16::from_le_bytes([data[lfh_off + 28], data[lfh_off + 29]]));
                    Some(lfh_off + 30 + ln + le)
                } else {
                    None
                };
                entries.push(ZipEntryMeta {
                    name,
                    method,
                    comp_size,
                    uncomp_size,
                    local_data_offset,
                });
                pos += 46 + nlen + elen + comment_len;
            }
            if !entries.is_empty() {
                return entries;
            }
        }
    }

    // 2. Fallback: walk Local File Headers (`PK\x03\x04`) when EOCD is truncated/out of window.
    let mut pos = 0usize;
    while pos + 30 <= data.len() && &data[pos..pos + 4] == b"PK\x03\x04" && entries.len() < 200 {
        let method = u16::from_le_bytes([data[pos + 8], data[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            data[pos + 18],
            data[pos + 19],
            data[pos + 20],
            data[pos + 21],
        ]);
        let uncomp_size = u32::from_le_bytes([
            data[pos + 22],
            data[pos + 23],
            data[pos + 24],
            data[pos + 25],
        ]);
        let nlen = usize::from(u16::from_le_bytes([data[pos + 26], data[pos + 27]]));
        let elen = usize::from(u16::from_le_bytes([data[pos + 28], data[pos + 29]]));
        if pos + 30 + nlen > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[pos + 30..pos + 30 + nlen]).into_owned();
        let data_off = pos + 30 + nlen + elen;
        entries.push(ZipEntryMeta {
            name,
            method,
            comp_size,
            uncomp_size,
            local_data_offset: Some(data_off),
        });
        let step = 30usize
            .saturating_add(nlen)
            .saturating_add(elen)
            .saturating_add(comp_size as usize);
        if step == 0 || pos + step <= pos {
            break;
        }
        pos += step;
    }
    entries
}

fn extract_zip_xml_text(data: &[u8], target_entry: &str) -> Option<String> {
    let entries = parse_zip_entries(data);
    let entry = entries.into_iter().find(|e| e.name == target_entry)?;
    let off = entry.local_data_offset?;
    let comp_len = entry.comp_size as usize;
    let slice = if comp_len > 0 && off.checked_add(comp_len).is_some_and(|e| e <= data.len()) {
        &data[off..off + comp_len]
    } else if off < data.len() {
        &data[off..]
    } else {
        return None;
    };

    let raw_xml = match entry.method {
        0 => slice[..slice.len().min(MAX_PREVIEW_INFLATE_BYTES as usize)].to_vec(),
        8 => {
            let mut dec = Vec::new();
            let inflater = DeflateDecoder::new(slice);
            let _read = inflater
                .take(MAX_PREVIEW_INFLATE_BYTES)
                .read_to_end(&mut dec)
                .unwrap_or(0);
            dec
        }
        _ => return None,
    };

    let xml_str = String::from_utf8_lossy(&raw_xml);
    let mut text_out = String::new();
    let mut in_tag = false;
    let mut last_was_space = true;
    for ch in xml_str.chars() {
        if text_out.len() >= 2048 {
            break;
        }
        match ch {
            '<' => {
                in_tag = true;
                if !last_was_space {
                    text_out.push(' ');
                    last_was_space = true;
                }
            }
            '>' => in_tag = false,
            _ if !in_tag => {
                if ch.is_whitespace() {
                    if !last_was_space {
                        text_out.push(' ');
                        last_was_space = true;
                    }
                } else if !ch.is_control() {
                    text_out.push(ch);
                    last_was_space = false;
                }
            }
            _ => {}
        }
    }
    let trimmed = text_out.trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn try_preview_tar(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    logical_size: u64,
    prefix: &[u8],
) -> Result<Option<PreviewPayload>, RecoveryError> {
    let read_cap = usize::try_from(logical_size.min(512 * 1024)).unwrap_or(512 * 1024);
    let buf_owned;
    let data: &[u8] = if logical_size <= prefix.len() as u64 {
        prefix
    } else {
        let (full, _) = read_candidate_prefix(reader, candidate, read_cap)?;
        buf_owned = full;
        &buf_owned
    };

    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 512 <= data.len() && entries.len() < 120 {
        let hdr = &data[pos..pos + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if &hdr[257..262] != b"ustar" {
            break;
        }
        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&hdr[..name_end]).trim().to_string();
        let size_str = std::str::from_utf8(&hdr[124..136])
            .unwrap_or("0")
            .trim_matches(|c: char| c == '\0' || c.is_whitespace());
        let size = u64::from_str_radix(size_str, 8).unwrap_or(0);
        if !name.is_empty() {
            entries.push((name, size));
        }
        let padded = size.div_ceil(512).saturating_mul(512);
        let next = pos
            .saturating_add(512)
            .saturating_add(usize::try_from(padded).unwrap_or(usize::MAX));
        if next <= pos || next > data.len() {
            break;
        }
        pos = next;
    }

    if entries.is_empty() {
        return Ok(None);
    }

    let mut out = format!("TAR Archive ({} entries shown)\n", entries.len());
    for (name, sz) in &entries {
        out.push_str(&format!("  {name} ({sz} B)\n"));
    }
    Ok(Some(PreviewPayload {
        candidate_id: candidate.id,
        kind: PreviewKind::TextSnippet,
        data: out.as_bytes().to_vec(),
        text: Some(out),
        width: None,
        height: None,
        truncated: logical_size > data.len() as u64,
        note: Some(format!("TAR archive ({} entries)", entries.len())),
    }))
}

// ===========================================================================
// 3. PDF Text & Page/Metadata Summary
// ===========================================================================

fn try_preview_pdf(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    logical_size: u64,
    prefix: &[u8],
) -> Result<Option<PreviewPayload>, RecoveryError> {
    // Keep large-file read footprint strictly <= 16 KiB (respecting header-first preview bounds),
    // while reading small PDFs (<= 128 KiB) completely for rich metadata & FlateDecode text.
    let buf_owned;
    let data: &[u8] = if logical_size <= 128 * 1024 && logical_size > prefix.len() as u64 {
        let (full, _) = read_candidate_prefix(reader, candidate, 128 * 1024)?;
        buf_owned = full;
        &buf_owned
    } else {
        prefix
    };

    let version_line = data
        .split(|&b| b == b'\n' || b == b'\r')
        .next()
        .map(|l| String::from_utf8_lossy(l).trim().to_string())
        .unwrap_or_else(|| "%PDF-1.4".to_string());

    let lossy = String::from_utf8_lossy(data);
    let page_count = lossy
        .matches("/Type /Page")
        .count()
        .saturating_sub(lossy.matches("/Type /Pages").count());

    let extract_pdf_meta = |key: &str| -> Option<String> {
        let needle = format!("/{key}");
        let idx = lossy.find(&needle)?;
        let rest = lossy[idx + needle.len()..].trim_start();
        if let Some(after_paren) = rest.strip_prefix('(') {
            let end = after_paren.find(')')?;
            let val = after_paren[..end].trim();
            (!val.is_empty()).then(|| val.chars().take(120).collect())
        } else {
            None
        }
    };

    let title = extract_pdf_meta("Title");
    let author = extract_pdf_meta("Author");
    let creator = extract_pdf_meta("Creator");

    // Extract text from uncompressed BT..ET blocks and bounded FlateDecode streams.
    let mut extracted_text = extract_pdf_bt_text(&lossy);
    if extracted_text.is_empty() {
        extracted_text = extract_pdf_flate_text(data);
    }

    let has_rich =
        page_count > 0 || title.is_some() || author.is_some() || !extracted_text.is_empty();
    if !has_rich {
        // Fall through to standard printable text preview for minimal/synthetic PDF headers.
        return Ok(None);
    }

    let mut out = format!("{version_line}\n");
    if page_count > 0 {
        out.push_str(&format!("Pages: ~{page_count}\n"));
    }
    if let Some(t) = title {
        out.push_str(&format!("Title: {t}\n"));
    }
    if let Some(a) = author {
        out.push_str(&format!("Author: {a}\n"));
    }
    if let Some(c) = creator {
        out.push_str(&format!("Creator: {c}\n"));
    }
    if !extracted_text.is_empty() {
        out.push_str("--- Text Snippet ---\n");
        out.push_str(&extracted_text);
        out.push('\n');
    }

    Ok(Some(PreviewPayload {
        candidate_id: candidate.id,
        kind: PreviewKind::TextSnippet,
        data: out.as_bytes().to_vec(),
        text: Some(out),
        width: None,
        height: None,
        truncated: logical_size > data.len() as u64,
        note: Some(format!(
            "PDF summary ({}{})",
            version_line,
            if page_count > 0 {
                format!(", ~{page_count} pages")
            } else {
                String::new()
            }
        )),
    }))
}

fn extract_pdf_bt_text(src: &str) -> String {
    let mut out = String::new();
    let mut rest = src;
    while let Some(bt) = rest.find("BT") {
        let after = &rest[bt + 2..];
        let Some(et) = after.find("ET") else {
            break;
        };
        let block = &after[..et];
        let mut chars = block.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '(' {
                let mut depth = 1usize;
                let mut escaped = false;
                let mut chunk = String::new();
                for c in chars.by_ref() {
                    if escaped {
                        chunk.push(c);
                        escaped = false;
                        continue;
                    }
                    if c == '\\' {
                        escaped = true;
                        continue;
                    }
                    if c == '(' {
                        depth += 1;
                        chunk.push(c);
                    } else if c == ')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                        chunk.push(c);
                    } else if !c.is_control() || c == ' ' {
                        chunk.push(c);
                    }
                }
                let t = chunk.trim();
                if !t.is_empty() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(t);
                    if out.len() >= 2048 {
                        return out;
                    }
                }
            }
        }
        rest = &after[et + 2..];
    }
    out
}

fn extract_pdf_flate_text(data: &[u8]) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    while pos + 10 < data.len() && out.len() < 1024 {
        let Some(rel) = find_bytes(&data[pos..], b"stream") else {
            break;
        };
        let mut s_start = pos + rel + 6;
        if s_start < data.len() && data[s_start] == b'\r' {
            s_start += 1;
        }
        if s_start < data.len() && data[s_start] == b'\n' {
            s_start += 1;
        }
        let Some(end_rel) = find_bytes(&data[s_start..], b"endstream") else {
            break;
        };
        let stream_bytes = &data[s_start..s_start + end_rel];
        if stream_bytes.len() >= 2 && stream_bytes[0] == 0x78 {
            let mut dec = Vec::new();
            let z = ZlibDecoder::new(stream_bytes);
            if z.take(MAX_PREVIEW_INFLATE_BYTES)
                .read_to_end(&mut dec)
                .is_ok()
            {
                let txt = extract_pdf_bt_text(&String::from_utf8_lossy(&dec));
                if !txt.is_empty() {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(&txt);
                }
            }
        }
        pos = s_start + end_rel + 9;
    }
    out
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let mut start = 0usize;
    while let Some(rel) = memchr::memchr(needle[0], &haystack[start..]) {
        let i = start + rel;
        if i + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        start = i + 1;
    }
    None
}

// ===========================================================================
// 4. SQLite Formatted Preview
// ===========================================================================

fn format_sqlite_preview(summary: &crate::sqlite_salvage::SqlitePreviewSummary) -> String {
    let mut out = format!(
        "SQLite 3 Database (page_size={} B, pages={}, encoding={})\n",
        summary.page_size, summary.page_count, summary.encoding
    );
    for (name, sql_opt, rows) in &summary.tables {
        out.push_str(&format!("\nTable: {name}\n"));
        if let Some(sql) = sql_opt {
            out.push_str(&format!("  Schema: {sql}\n"));
        }
        if rows.is_empty() {
            out.push_str("  (no sample rows)\n");
        } else {
            for r in rows {
                out.push_str(&format!("  {r}\n"));
            }
        }
    }
    out
}

// ===========================================================================
// 5. Audio / Video Codec & Container Metadata Extractor
// ===========================================================================

fn try_extract_av_metadata(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    logical_size: u64,
    prefix: &[u8],
) -> Result<Option<String>, RecoveryError> {
    // MP4 / MOV / M4V (`ftyp`)
    if prefix.len() >= 16 && &prefix[4..8] == b"ftyp" && &prefix[8..12] != b"crx " {
        let read_cap = usize::try_from(logical_size.min(256 * 1024)).unwrap_or(256 * 1024);
        let owned;
        let data = if logical_size <= prefix.len() as u64 {
            prefix
        } else {
            let (full, _) = read_candidate_prefix(reader, candidate, read_cap)?;
            owned = full;
            &owned
        };
        return Ok(Some(format_mp4_metadata(data)));
    }

    // FLAC (`fLaC`)
    if prefix.len() >= 42 && &prefix[0..4] == b"fLaC" {
        let btype = prefix[4] & 0x7F;
        if btype == 0 {
            let sr = (u32::from(prefix[18]) << 12)
                | (u32::from(prefix[19]) << 4)
                | (u32::from(prefix[20]) >> 4);
            let ch = ((prefix[20] >> 1) & 0x07) + 1;
            let bps = (((prefix[20] & 0x01) << 4) | (prefix[21] >> 4)) + 1;
            let samples = (u64::from(prefix[21] & 0x0F) << 32)
                | (u64::from(prefix[22]) << 24)
                | (u64::from(prefix[23]) << 16)
                | (u64::from(prefix[24]) << 8)
                | u64::from(prefix[25]);
            let dur = if sr > 0 { samples / u64::from(sr) } else { 0 };
            return Ok(Some(format!(
                "FLAC Audio\nSample Rate: {sr} Hz\nChannels: {ch}\nBit Depth: {bps}-bit\nDuration: ~{dur}s ({samples} samples)"
            )));
        }
    }

    // MP3 ID3v2 (`ID3`)
    if prefix.len() >= 10 && &prefix[0..3] == b"ID3" {
        let ver_maj = prefix[3];
        let ver_min = prefix[4];
        let mut lines = vec![format!("MP3 Audio (ID3v2.{ver_maj}.{ver_min})")];
        let mut pos = 10usize;
        while pos + 10 <= prefix.len() && lines.len() < 12 {
            let fid = &prefix[pos..pos + 4];
            if !fid
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                break;
            }
            let fsz = if ver_maj >= 4 {
                ((usize::from(prefix[pos + 4] & 0x7F)) << 21)
                    | ((usize::from(prefix[pos + 5] & 0x7F)) << 14)
                    | ((usize::from(prefix[pos + 6] & 0x7F)) << 7)
                    | usize::from(prefix[pos + 7] & 0x7F)
            } else {
                u32::from_be_bytes([
                    prefix[pos + 4],
                    prefix[pos + 5],
                    prefix[pos + 6],
                    prefix[pos + 7],
                ]) as usize
            };
            if fsz == 0 || pos + 10 + fsz > prefix.len() {
                break;
            }
            let label = match fid {
                b"TIT2" => Some("Title"),
                b"TPE1" => Some("Artist"),
                b"TALB" => Some("Album"),
                b"TYER" | b"TDRC" => Some("Year"),
                _ => None,
            };
            if let Some(lbl) = label {
                let raw = &prefix[pos + 10..pos + 10 + fsz];
                if let Some(txt) = decode_id3_text_frame(raw) {
                    lines.push(format!("{lbl}: {txt}"));
                }
            }
            pos += 10 + fsz;
        }
        return Ok(Some(lines.join("\n")));
    }

    // WAV / AVI (`RIFF....WAVE` or `RIFF....AVI `)
    if prefix.len() >= 44 && &prefix[0..4] == b"RIFF" {
        if &prefix[8..12] == b"WAVE" && &prefix[12..16] == b"fmt " {
            let fmt_tag = u16::from_le_bytes([prefix[20], prefix[21]]);
            let ch = u16::from_le_bytes([prefix[22], prefix[23]]);
            let sr = u32::from_le_bytes([prefix[24], prefix[25], prefix[26], prefix[27]]);
            let bps = u16::from_le_bytes([prefix[34], prefix[35]]);
            let codec = match fmt_tag {
                1 => "PCM",
                3 => "IEEE Float",
                _ => "Compressed",
            };
            return Ok(Some(format!(
                "WAV Audio (RIFF WAVE)\nCodec: {codec} (0x{fmt_tag:04X})\nSample Rate: {sr} Hz\nChannels: {ch}\nBit Depth: {bps}-bit"
            )));
        }
        if &prefix[8..12] == b"AVI "
            && let Some(avih) = find_bytes(prefix, b"avih")
            && avih + 48 <= prefix.len()
        {
            let us_per_frame = u32::from_le_bytes([
                prefix[avih + 8],
                prefix[avih + 9],
                prefix[avih + 10],
                prefix[avih + 11],
            ]);
            let frames = u32::from_le_bytes([
                prefix[avih + 24],
                prefix[avih + 25],
                prefix[avih + 26],
                prefix[avih + 27],
            ]);
            let width = u32::from_le_bytes([
                prefix[avih + 40],
                prefix[avih + 41],
                prefix[avih + 42],
                prefix[avih + 43],
            ]);
            let height = u32::from_le_bytes([
                prefix[avih + 44],
                prefix[avih + 45],
                prefix[avih + 46],
                prefix[avih + 47],
            ]);
            let fps = 1_000_000u32.checked_div(us_per_frame).unwrap_or(0);
            return Ok(Some(format!(
                "AVI Video Container\nResolution: {width}×{height}\nFrames: {frames} (~{fps} fps)"
            )));
        }
    }

    // OGG (`OggS` Opus / Vorbis)
    if prefix.len() >= 48 && &prefix[0..4] == b"OggS" {
        if let Some(op) = find_bytes(prefix, b"OpusHead")
            && op + 19 <= prefix.len()
        {
            let ch = prefix[op + 9];
            let sr = u32::from_le_bytes([
                prefix[op + 12],
                prefix[op + 13],
                prefix[op + 14],
                prefix[op + 15],
            ]);
            return Ok(Some(format!(
                "Ogg Opus Audio\nChannels: {ch}\nInput Sample Rate: {sr} Hz"
            )));
        }
        if let Some(vb) = find_bytes(prefix, b"\x01vorbis")
            && vb + 24 <= prefix.len()
        {
            let ch = prefix[vb + 11];
            let sr = u32::from_le_bytes([
                prefix[vb + 12],
                prefix[vb + 13],
                prefix[vb + 14],
                prefix[vb + 15],
            ]);
            return Ok(Some(format!(
                "Ogg Vorbis Audio\nChannels: {ch}\nSample Rate: {sr} Hz"
            )));
        }
    }

    // MKV / WebM (EBML `\x1A\x45\xDF\xA3`)
    if prefix.len() >= 32 && &prefix[0..4] == b"\x1A\x45\xDF\xA3" {
        let container = if find_bytes(prefix, b"webm").is_some() {
            "WebM Video"
        } else {
            "Matroska (MKV) Video"
        };
        let mut codecs = Vec::new();
        for tag in [
            "V_MPEG4/ISO/AVC",
            "V_MPEGH/ISO/HEVC",
            "V_VP9",
            "V_AV1",
            "A_OPUS",
            "A_AAC",
            "A_VORBIS",
            "A_FLAC",
        ] {
            if find_bytes(prefix, tag.as_bytes()).is_some() {
                codecs.push(tag);
            }
        }
        let codec_line = if codecs.is_empty() {
            "Detected EBML container".to_string()
        } else {
            format!("Codecs: {}", codecs.join(", "))
        };
        return Ok(Some(format!("{container}\n{codec_line}")));
    }

    Ok(None)
}

fn format_mp4_metadata(data: &[u8]) -> String {
    let major = String::from_utf8_lossy(&data[8..12]).into_owned();
    let mut lines = vec![format!("ISOBMFF / MP4 Container (major brand: {major})")];
    if let Some(mvhd) = find_bytes(data, b"mvhd")
        && mvhd + 24 <= data.len()
    {
        let ver = data[mvhd + 4];
        let (ts, dur) = if ver == 1 && mvhd + 36 <= data.len() {
            let ts = u32::from_be_bytes([
                data[mvhd + 24],
                data[mvhd + 25],
                data[mvhd + 26],
                data[mvhd + 27],
            ]);
            let dur = u64::from_be_bytes([
                data[mvhd + 28],
                data[mvhd + 29],
                data[mvhd + 30],
                data[mvhd + 31],
                data[mvhd + 32],
                data[mvhd + 33],
                data[mvhd + 34],
                data[mvhd + 35],
            ]);
            (ts, dur)
        } else {
            let ts = u32::from_be_bytes([
                data[mvhd + 16],
                data[mvhd + 17],
                data[mvhd + 18],
                data[mvhd + 19],
            ]);
            let dur = u64::from(u32::from_be_bytes([
                data[mvhd + 20],
                data[mvhd + 21],
                data[mvhd + 22],
                data[mvhd + 23],
            ]));
            (ts, dur)
        };
        if ts > 0 {
            let secs = (dur as f64) / f64::from(ts);
            lines.push(format!("Duration: {secs:.2}s (timescale {ts})"));
        }
    }
    let mut codecs = Vec::new();
    for (fourcc, label) in [
        (b"avc1", "H.264/AVC (avc1)"),
        (b"hvc1", "H.265/HEVC (hvc1)"),
        (b"hev1", "H.265/HEVC (hev1)"),
        (b"av01", "AV1 (av01)"),
        (b"vp09", "VP9 (vp09)"),
        (b"mp4a", "AAC Audio (mp4a)"),
        (b"alac", "ALAC Audio (alac)"),
        (b"Opus", "Opus Audio (Opus)"),
    ] {
        if find_bytes(data, fourcc).is_some() {
            codecs.push(label);
        }
    }
    if !codecs.is_empty() {
        lines.push(format!("Codecs: {}", codecs.join(", ")));
    }
    lines.join("\n")
}

fn decode_id3_text_frame(raw: &[u8]) -> Option<String> {
    if raw.len() < 2 {
        return None;
    }
    let enc = raw[0];
    let body = &raw[1..];
    let s = match enc {
        0 | 3 => String::from_utf8_lossy(body)
            .trim_matches('\0')
            .trim()
            .to_string(),
        1 | 2 => {
            let (le, slice) = if body.starts_with(&[0xFF, 0xFE]) {
                (true, &body[2..])
            } else if body.starts_with(&[0xFE, 0xFF]) {
                (false, &body[2..])
            } else {
                (enc == 1, body)
            };
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| {
                    if le {
                        u16::from_le_bytes([c[0], c[1]])
                    } else {
                        u16::from_be_bytes([c[0], c[1]])
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
                .trim_matches('\0')
                .trim()
                .to_string()
        }
        _ => return None,
    };
    (!s.is_empty()).then_some(s)
}

// ===========================================================================
// Standard Raster Image Thumbnail Decoder & ExtentStream
// ===========================================================================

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_engine::MemorySource;
    use crate::model::{Recoverability, RecoveryTier, RecoveryTimestamps, ValidationLevel};
    use crate::sqlite_salvage::{
        SalvagedSqliteRow, SalvagedSqliteTable, SqliteRowSource, SqliteSalvageReport, SqliteValue,
        build_salvaged_sqlite_bytes,
    };
    use image::{ImageBuffer, Rgb};
    use std::path::PathBuf;

    fn make_cand(
        id: u64,
        ext: &str,
        cat: MediaCategory,
        bytes: Vec<u8>,
    ) -> (MemorySource, RecoveryCandidate) {
        let len = bytes.len() as u64;
        let mem = MemorySource::new(bytes);
        let cand = RecoveryCandidate {
            id,
            tier: RecoveryTier::RawCarving,
            kind: ext.to_uppercase(),
            category: cat,
            extension: ext.to_string(),
            original_name: Some(format!("sample.{ext}")),
            virtual_path: None,
            offset: 0,
            extents: vec![Extent {
                offset: 0,
                length: len,
            }],
            size_bytes: len,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        };
        (mem, cand)
    }

    fn make_tiny_jpeg() -> Vec<u8> {
        let img: ImageBuffer<Rgb<u8>, Vec<u8>> =
            ImageBuffer::from_pixel(16, 16, Rgb([20, 120, 220]));
        let mut cur = Cursor::new(Vec::new());
        img.write_to(&mut cur, ImageFormat::Jpeg)
            .expect("encode tiny jpeg");
        cur.into_inner()
    }

    #[test]
    fn rich_preview_camera_raw_ooxml_tar_pdf_sqlite_and_av()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Camera RAW (CR3 ISOBMFF + DNG TIFF embedded JPEG)
        let jpg = make_tiny_jpeg();
        let mut cr3 = Vec::new();
        cr3.extend_from_slice(&16u32.to_be_bytes());
        cr3.extend_from_slice(b"ftypcrx \x00\x00\x00\x01");
        let prvw_sz = (8 + jpg.len()) as u32;
        cr3.extend_from_slice(&prvw_sz.to_be_bytes());
        cr3.extend_from_slice(b"prvw");
        cr3.extend_from_slice(&jpg);
        let (m, c) = make_cand(1, "cr3", MediaCategory::Image, cr3);
        let p = preview_candidate(&m, &c)?;
        assert_eq!(p.kind, PreviewKind::ImageThumbnailPng);
        assert!(p.note.as_deref().is_some_and(|n| n.contains("CR3")));

        // DNG TIFF with IFD0 Make="Leica", JPEGInterchangeFormat pointing to embedded JPEG
        let mut dng = vec![0u8; 256 + jpg.len()];
        dng[0..4].copy_from_slice(b"II\x2A\x00");
        dng[4..8].copy_from_slice(&8u32.to_le_bytes());
        dng[8..10].copy_from_slice(&3u16.to_le_bytes()); // 3 entries
        // Tag 0x010F Make = "Leica\0" at offset 128
        dng[10..12].copy_from_slice(&0x010Fu16.to_le_bytes());
        dng[12..14].copy_from_slice(&2u16.to_le_bytes());
        dng[14..18].copy_from_slice(&6u32.to_le_bytes());
        dng[18..22].copy_from_slice(&128u32.to_le_bytes());
        dng[128..134].copy_from_slice(b"Leica\0");
        // Tag 0x0201 JPEGInterchangeFormat = 256
        dng[22..24].copy_from_slice(&0x0201u16.to_le_bytes());
        dng[24..26].copy_from_slice(&4u16.to_le_bytes());
        dng[26..30].copy_from_slice(&1u32.to_le_bytes());
        dng[30..34].copy_from_slice(&256u32.to_le_bytes());
        // Tag 0x0202 JPEGInterchangeFormatLength = jpg.len()
        dng[34..36].copy_from_slice(&0x0202u16.to_le_bytes());
        dng[36..38].copy_from_slice(&4u16.to_le_bytes());
        dng[38..42].copy_from_slice(&1u32.to_le_bytes());
        dng[42..46].copy_from_slice(&(jpg.len() as u32).to_le_bytes());
        dng[256..256 + jpg.len()].copy_from_slice(&jpg);
        let (m, c) = make_cand(2, "dng", MediaCategory::Image, dng);
        let p = preview_candidate(&m, &c)?;
        assert_eq!(p.kind, PreviewKind::ImageThumbnailPng);
        assert!(p.note.as_deref().is_some_and(|n| n.contains("Leica")));

        // 2. OOXML `.docx` ZIP with stored `word/document.xml`
        let xml = b"<w:document><w:body><w:p><w:t>Quarterly Recovery Report</w:t></w:p></w:body></w:document>";
        let name = b"word/document.xml";
        let mut zip = Vec::new();
        zip.extend_from_slice(
            b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        );
        zip.extend_from_slice(&(xml.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(xml.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name);
        zip.extend_from_slice(xml);
        let (m, c) = make_cand(3, "docx", MediaCategory::Document, zip);
        let p = preview_candidate(&m, &c)?;
        assert_eq!(p.kind, PreviewKind::TextSnippet);
        assert!(
            p.text
                .as_deref()
                .is_some_and(|t| t.contains("Quarterly Recovery Report"))
        );

        // 3. TAR archive
        let mut tar = vec![0u8; 1024];
        tar[0..10].copy_from_slice(b"readme.txt");
        tar[124..135].copy_from_slice(b"00000000010");
        tar[257..263].copy_from_slice(b"ustar\0");
        let (m, c) = make_cand(4, "tar", MediaCategory::Archive, tar);
        let p = preview_candidate(&m, &c)?;
        assert_eq!(p.kind, PreviewKind::TextSnippet);
        assert!(p.text.as_deref().is_some_and(|t| t.contains("readme.txt")));

        // 4. PDF metadata + BT..ET text
        let pdf = b"%PDF-1.6\n<< /Title (Recovery Manual) /Author (Broomie) >>\n<< /Type /Page >>\nBT (Zero-write forensic preview) Tj ET\n%%EOF".to_vec();
        let (m, c) = make_cand(5, "pdf", MediaCategory::Document, pdf);
        let p = preview_candidate(&m, &c)?;
        assert_eq!(p.kind, PreviewKind::TextSnippet);
        let txt = p.text.as_deref().unwrap_or("");
        assert!(txt.contains("Recovery Manual") && txt.contains("Zero-write forensic preview"));

        // 5. SQLite 3 schema + sample row (pure-Rust read-only!)
        let sq_rep = SqliteSalvageReport {
            source_path: PathBuf::from("test.db"),
            output_path: None,
            output_format: None,
            page_size: 4096,
            total_pages: 2,
            header_valid: true,
            wal_frames_parsed: 0,
            shm_mx_frame: None,
            freelist_pages_scanned: 0,
            live_rows: 1,
            wal_rows: 0,
            freelist_rows: 0,
            orphan_rows: 0,
            tables: vec![SalvagedSqliteTable {
                name: "accounts".to_string(),
                create_sql: Some("CREATE TABLE accounts (id INTEGER, email TEXT)".to_string()),
                root_page: 2,
                rows: vec![SalvagedSqliteRow {
                    rowid: 1,
                    values: vec![
                        SqliteValue::Integer(1),
                        SqliteValue::Text("alice@example.org".to_string()),
                    ],
                    source: SqliteRowSource::LiveBtree,
                    page_number: 2,
                }],
            }],
            warnings: Vec::new(),
        };
        let sq_bytes = build_salvaged_sqlite_bytes(&sq_rep)?;
        let (m, c) = make_cand(6, "sqlite", MediaCategory::Database, sq_bytes);
        let p = preview_candidate(&m, &c)?;
        assert_eq!(p.kind, PreviewKind::TextSnippet);
        let txt = p.text.as_deref().unwrap_or("");
        assert!(txt.contains("accounts") && txt.contains("alice@example.org"));

        // 6. MP4 codec metadata
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&20u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypmp42\x00\x00\x00\x00isom");
        mp4.extend_from_slice(b"avc1mp4a");
        let (m, c) = make_cand(7, "mp4", MediaCategory::Video, mp4);
        let p = preview_candidate(&m, &c)?;
        assert_eq!(p.kind, PreviewKind::TextSnippet);
        assert!(p.text.as_deref().is_some_and(|t| t.contains("H.264/AVC")));
        Ok(())
    }
}
