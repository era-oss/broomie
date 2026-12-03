//! Structural container & magic-byte validators for Tier 4 file carving.
//!
//! Adapted from `sudo-py-dev/reclaim` (`validation.rs`, `zip.rs`, `formats/*`, `large/*`) under
//! the MIT License, extended with MP4/MOV, ZIP64, HEIF/HEIC, and Camera RAW (CR2/NEF/ARW/DNG).

use std::io::Read;

use flate2::read::DeflateDecoder;

use crate::carver::formats::{FormatId, FormatSpec};
use crate::io_engine::ReadAt;
use crate::model::{MediaCategory, ValidationLevel};

/// Streaming / bounded validation state returned by structural validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateEnd {
    /// Candidate header looks valid so far, but needs more bytes (up to EOF/window growth).
    More,
    /// Candidate failed structural validation (false positive or corrupted container).
    Invalid,
    /// Candidate terminated cleanly at exact byte length `u64`.
    Complete(u64),
}

/// Complete outcome from validating a candidate at a disk offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationOutcome {
    /// Boundary determination.
    pub end: CandidateEnd,
    /// Confidence level.
    pub level: ValidationLevel,
    /// Refined extension (e.g. `"wav"` / `"webp"` / `"heic"` / `"cr2"`).
    pub extension: &'static str,
    /// Refined kind label.
    pub kind: &'static str,
    /// Refined media category.
    pub category: MediaCategory,
}

impl ValidationOutcome {
    const fn invalid(spec: FormatSpec) -> Self {
        Self {
            end: CandidateEnd::Invalid,
            level: ValidationLevel::Unverified,
            extension: spec.extension,
            kind: spec.name,
            category: spec.category,
        }
    }

    const fn more(spec: FormatSpec) -> Self {
        Self {
            end: CandidateEnd::More,
            level: ValidationLevel::Unverified,
            extension: spec.extension,
            kind: spec.name,
            category: spec.category,
        }
    }
}

/// Maximum in-memory probe window for container parsing (64 MiB).
pub const MAX_PROBE_BYTES: u64 = 64 * 1024 * 1024;

/// Validates a candidate starting at `start_offset` on `reader` (bounded by `area_end`).
pub fn validate_candidate(
    reader: &dyn ReadAt,
    format: FormatId,
    start_offset: u64,
    area_end: u64,
    max_file_size: u64,
) -> ValidationOutcome {
    let spec = FormatSpec::for_id(format);
    let avail = area_end.saturating_sub(start_offset).min(max_file_size);
    if avail < spec.min_size {
        return ValidationOutcome::invalid(spec);
    }

    let head_len = usize::try_from(avail.min(8 * 1024 * 1024)).unwrap_or(8 * 1024 * 1024);
    let mut buf = vec![0u8; head_len];
    let n = reader
        .read_exact_or_eof(start_offset, &mut buf)
        .unwrap_or(0);
    if n < spec.min_size as usize {
        return ValidationOutcome::invalid(spec);
    }
    let data = &buf[..n];

    match format {
        FormatId::Png => validate_png(data, spec),
        FormatId::Jpeg => validate_jpeg(data, spec),
        FormatId::Gif => validate_gif(data, spec),
        FormatId::Riff => validate_riff(reader, start_offset, data, avail, spec),
        FormatId::Bmp => validate_bmp(data, avail, spec),
        FormatId::IsoBmff => validate_isobmff(reader, start_offset, data, avail, spec),
        FormatId::TiffRaw => validate_tiff_raw(reader, start_offset, data, avail, spec),
        FormatId::Pdf => validate_pdf(data, spec),
        FormatId::Zip => validate_zip(reader, start_offset, data, avail, spec),
        FormatId::Gzip => validate_gzip(data, spec),
        FormatId::Tar => validate_tar(reader, start_offset, data, avail, spec),
        FormatId::SevenZip => validate_7z(data, avail, spec),
        FormatId::Ebml => validate_ebml(reader, start_offset, data, avail, spec),
        FormatId::Ogg => validate_ogg(data, spec),
        FormatId::Sqlite => validate_sqlite(data, avail, spec),
    }
}

fn validate_png(data: &[u8], spec: FormatSpec) -> ValidationOutcome {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") || data.len() < 33 {
        return ValidationOutcome::invalid(spec);
    }
    let mut pos = 8usize;
    let mut saw_ihdr = false;
    while pos + 12 <= data.len() {
        let len =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let ctype = &data[pos + 4..pos + 8];
        if !saw_ihdr {
            if ctype != b"IHDR" || len != 13 {
                return ValidationOutcome::invalid(spec);
            }
            saw_ihdr = true;
        }
        let Some(data_end) = pos.checked_add(8).and_then(|p| p.checked_add(len)) else {
            return ValidationOutcome::invalid(spec);
        };
        let Some(crc_end) = data_end.checked_add(4) else {
            return ValidationOutcome::invalid(spec);
        };
        if crc_end > data.len() {
            return ValidationOutcome::more(spec);
        }

        let expected_crc = u32::from_be_bytes([
            data[data_end],
            data[data_end + 1],
            data[data_end + 2],
            data[data_end + 3],
        ]);
        let actual_crc = crc32fast::hash(&data[pos + 4..data_end]);
        if actual_crc != expected_crc {
            return ValidationOutcome::invalid(spec);
        }

        if ctype == b"IHDR" {
            let w =
                u32::from_be_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]]);
            let h = u32::from_be_bytes([
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]);
            if w == 0 || h == 0 || w > 65_535 || h > 65_535 {
                return ValidationOutcome::invalid(spec);
            }
        }

        pos = crc_end;
        if ctype == b"IEND" {
            return ValidationOutcome {
                end: CandidateEnd::Complete(pos as u64),
                level: ValidationLevel::Validated,
                extension: spec.extension,
                kind: spec.name,
                category: spec.category,
            };
        }
    }
    ValidationOutcome::more(spec)
}

fn validate_jpeg(data: &[u8], spec: FormatSpec) -> ValidationOutcome {
    if !data.starts_with(b"\xFF\xD8\xFF") || data.len() < 16 {
        return ValidationOutcome::invalid(spec);
    }
    // Marker byte after FF D8 FF must be plausible (APP0..APP15, DQT, SOF, etc.).
    if data[3] < 0xC0 {
        return ValidationOutcome::invalid(spec);
    }

    let mut pos = 2usize;
    let mut saw_sof = false;
    let mut saw_sos = false;

    while pos + 1 < data.len() {
        if data[pos] != 0xFF {
            if saw_sos {
                pos += 1;
                continue;
            }
            return ValidationOutcome::invalid(spec);
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            return ValidationOutcome::more(spec);
        }
        let marker = data[pos];
        pos += 1;

        if marker == 0x00 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if marker == 0xD9 {
            if saw_sos || saw_sof {
                return ValidationOutcome {
                    end: CandidateEnd::Complete(pos as u64),
                    level: ValidationLevel::Validated,
                    extension: spec.extension,
                    kind: spec.name,
                    category: spec.category,
                };
            }
            return ValidationOutcome::invalid(spec);
        }
        if marker == 0x01 || marker == 0xD8 {
            continue;
        }

        if pos + 2 > data.len() {
            return ValidationOutcome::more(spec);
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            if pos + seg_len > data.len() {
                return ValidationOutcome::more(spec);
            }
            return ValidationOutcome::invalid(spec);
        }
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            saw_sof = true;
        }
        pos += seg_len;

        if marker == 0xDA {
            saw_sos = true;
            // Scan entropy-coded stream skipping `FF 00` byte stuffing and RST0..RST7 until `FF D9`.
            while pos + 1 < data.len() {
                if data[pos] == 0xFF {
                    let next = data[pos + 1];
                    if next == 0x00 || (0xD0..=0xD7).contains(&next) || next == 0xFF {
                        pos += if next == 0xFF { 1 } else { 2 };
                        continue;
                    }
                    if next == 0xD9 {
                        return ValidationOutcome {
                            end: CandidateEnd::Complete((pos + 2) as u64),
                            level: ValidationLevel::Validated,
                            extension: spec.extension,
                            kind: spec.name,
                            category: spec.category,
                        };
                    }
                    // Another marker (e.g. progressive SOS/DHT).
                    break;
                }
                pos += 1;
            }
            if pos + 1 >= data.len() {
                return ValidationOutcome::more(spec);
            }
        }
    }

    ValidationOutcome::more(spec)
}

fn validate_gif(data: &[u8], spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 14 || (!data.starts_with(b"GIF87a") && !data.starts_with(b"GIF89a")) {
        return ValidationOutcome::invalid(spec);
    }
    let w = u16::from_le_bytes([data[6], data[7]]);
    let h = u16::from_le_bytes([data[8], data[9]]);
    if w == 0 || h == 0 {
        return ValidationOutcome::invalid(spec);
    }
    let packed = data[10];
    let mut pos = 13usize;
    if (packed & 0x80) != 0 {
        let gct_size = 3usize * (1usize << ((packed & 0x07) + 1));
        pos += gct_size;
    }
    if pos >= data.len() {
        return ValidationOutcome::more(spec);
    }

    while pos < data.len() {
        match data[pos] {
            0x3B => {
                return ValidationOutcome {
                    end: CandidateEnd::Complete((pos + 1) as u64),
                    level: ValidationLevel::Validated,
                    extension: spec.extension,
                    kind: spec.name,
                    category: spec.category,
                };
            }
            0x21 => {
                // Extension block: skip sub-blocks until 0-length terminator.
                if pos + 2 >= data.len() {
                    return ValidationOutcome::more(spec);
                }
                pos += 2;
                while pos < data.len() {
                    let sub_len = usize::from(data[pos]);
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    pos += sub_len;
                }
            }
            0x2C => {
                // Image descriptor: 10 bytes + optional LCT + LZW min code + sub-blocks.
                if pos + 11 >= data.len() {
                    return ValidationOutcome::more(spec);
                }
                let lct_packed = data[pos + 9];
                pos += 10;
                if (lct_packed & 0x80) != 0 {
                    pos += 3usize * (1usize << ((lct_packed & 0x07) + 1));
                }
                if pos >= data.len() {
                    return ValidationOutcome::more(spec);
                }
                pos += 1; // LZW minimum code size
                while pos < data.len() {
                    let sub_len = usize::from(data[pos]);
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    pos += sub_len;
                }
            }
            _ => return ValidationOutcome::invalid(spec),
        }
    }

    ValidationOutcome::more(spec)
}

fn validate_riff(
    _reader: &dyn ReadAt,
    _start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if data.len() < 16 || &data[0..4] != b"RIFF" {
        return ValidationOutcome::invalid(spec);
    }
    let riff_size = u64::from(u32::from_le_bytes([data[4], data[5], data[6], data[7]]));
    let total_size = riff_size.saturating_add(8);
    if total_size < 20 || total_size > avail {
        return ValidationOutcome::invalid(spec);
    }

    let form = &data[8..12];
    match form {
        b"WEBP" => {
            let chunk_id = &data[12..16];
            if !matches!(chunk_id, b"VP8 " | b"VP8L" | b"VP8X") {
                return ValidationOutcome::invalid(spec);
            }
            ValidationOutcome {
                end: CandidateEnd::Complete(total_size),
                level: ValidationLevel::Validated,
                extension: "webp",
                kind: "WebP Image",
                category: MediaCategory::Image,
            }
        }
        b"WAVE" => {
            if !has_riff_subchunk(data, b"fmt ") {
                return ValidationOutcome::invalid(spec);
            }
            ValidationOutcome {
                end: CandidateEnd::Complete(total_size),
                level: ValidationLevel::Validated,
                extension: "wav",
                kind: "WAV Audio",
                category: MediaCategory::Audio,
            }
        }
        b"AVI " => {
            if !has_riff_subchunk(data, b"hdrl") {
                return ValidationOutcome::invalid(spec);
            }
            ValidationOutcome {
                end: CandidateEnd::Complete(total_size),
                level: ValidationLevel::Validated,
                extension: "avi",
                kind: "AVI Video",
                category: MediaCategory::Video,
            }
        }
        _ => ValidationOutcome::invalid(spec),
    }
}

fn has_riff_subchunk(data: &[u8], target: &[u8; 4]) -> bool {
    let mut pos = 12usize;
    while pos + 8 <= data.len() {
        let id = &data[pos..pos + 4];
        if id == target {
            return true;
        }
        let sz = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        let padded = sz.saturating_add(sz & 1);
        let Some(next) = pos.checked_add(8).and_then(|p| p.checked_add(padded)) else {
            break;
        };
        if next <= pos {
            break;
        }
        pos = next;
    }
    false
}

fn validate_bmp(data: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 54 || &data[0..2] != b"BM" {
        return ValidationOutcome::invalid(spec);
    }
    let file_size = u64::from(u32::from_le_bytes([data[2], data[3], data[4], data[5]]));
    let pix_off = u64::from(u32::from_le_bytes([data[10], data[11], data[12], data[13]]));
    let dib_size = u32::from_le_bytes([data[14], data[15], data[16], data[17]]);
    if file_size < 54 || file_size > avail || pix_off < 26 || pix_off >= file_size {
        return ValidationOutcome::invalid(spec);
    }
    if !matches!(dib_size, 12 | 40 | 52 | 56 | 108 | 124) {
        return ValidationOutcome::invalid(spec);
    }
    let width = i32::from_le_bytes([data[18], data[19], data[20], data[21]]);
    let height = i32::from_le_bytes([data[22], data[23], data[24], data[25]]).abs();
    if width <= 0 || height <= 0 || width > 32768 || height > 32768 {
        return ValidationOutcome::invalid(spec);
    }

    ValidationOutcome {
        end: CandidateEnd::Complete(file_size),
        level: ValidationLevel::Validated,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

fn validate_isobmff(
    reader: &dyn ReadAt,
    start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if data.len() < 16 || &data[4..8] != b"ftyp" {
        return ValidationOutcome::invalid(spec);
    }
    let ftyp_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if !(16..=256).contains(&ftyp_size) || ftyp_size > data.len() {
        return ValidationOutcome::invalid(spec);
    }

    let major_brand = &data[8..12];
    let is_heif = matches!(
        major_brand,
        b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1" | b"avif"
    );
    let is_mov = major_brand == b"qt  ";
    let is_mp4 = matches!(
        major_brand,
        b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" | b"M4V " | b"M4A " | b"dash"
    );
    if !is_heif && !is_mov && !is_mp4 {
        return ValidationOutcome::invalid(spec);
    }

    // Walk top-level ISO BMFF boxes using seek-based reads so large MP4/MOV files work cleanly.
    let mut pos: u64 = 0;
    let mut box_count = 0usize;
    let mut saw_moov_or_meta = false;
    let mut saw_mdat = false;
    let mut box_hdr = [0u8; 16];

    while pos + 8 <= avail && box_count < 512 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut box_hdr)
            .unwrap_or(0);
        if got < 8 {
            break;
        }
        let sz32 = u32::from_be_bytes([box_hdr[0], box_hdr[1], box_hdr[2], box_hdr[3]]);
        let btype = &box_hdr[4..8];

        let box_len = if sz32 == 1 {
            if got < 16 {
                break;
            }
            u64::from_be_bytes([
                box_hdr[8],
                box_hdr[9],
                box_hdr[10],
                box_hdr[11],
                box_hdr[12],
                box_hdr[13],
                box_hdr[14],
                box_hdr[15],
            ])
        } else if sz32 == 0 {
            avail - pos
        } else {
            u64::from(sz32)
        };

        if box_len < 8 || pos.saturating_add(box_len) > avail {
            break;
        }
        if !is_known_bmff_box(btype) {
            break;
        }

        if btype == b"moov" || btype == b"meta" {
            saw_moov_or_meta = true;
        } else if btype == b"mdat" {
            saw_mdat = true;
        }

        pos = pos.saturating_add(box_len);
        box_count += 1;
        if sz32 == 0 {
            break;
        }
    }

    if pos <= u64::from(ftyp_size as u32) || (!saw_moov_or_meta && !saw_mdat) {
        return ValidationOutcome::invalid(spec);
    }

    let (ext, kind, category) = if is_heif {
        ("heic", "HEIF / HEIC Image", MediaCategory::Image)
    } else if is_mov {
        ("mov", "QuickTime MOV Video", MediaCategory::Video)
    } else if major_brand == b"M4A " {
        ("m4a", "MPEG-4 Audio", MediaCategory::Audio)
    } else {
        ("mp4", "MP4 Video", MediaCategory::Video)
    };

    ValidationOutcome {
        end: CandidateEnd::Complete(pos),
        level: if saw_moov_or_meta {
            ValidationLevel::Validated
        } else {
            ValidationLevel::Heuristic
        },
        extension: ext,
        kind,
        category,
    }
}

fn is_known_bmff_box(b: &[u8]) -> bool {
    matches!(
        b,
        b"ftyp"
            | b"moov"
            | b"mdat"
            | b"free"
            | b"skip"
            | b"wide"
            | b"meta"
            | b"uuid"
            | b"udta"
            | b"moof"
            | b"mfra"
            | b"pdin"
            | b"sidx"
    )
}

fn validate_tiff_raw(
    _reader: &dyn ReadAt,
    _start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if data.len() < 16 {
        return ValidationOutcome::invalid(spec);
    }
    let little = if &data[0..4] == b"II\x2A\x00" {
        true
    } else if &data[0..4] == b"MM\x00\x2A" {
        false
    } else {
        return ValidationOutcome::invalid(spec);
    };

    let read_u16 = |b: &[u8], o: usize| -> u16 {
        if little {
            u16::from_le_bytes([b[o], b[o + 1]])
        } else {
            u16::from_be_bytes([b[o], b[o + 1]])
        }
    };
    let read_u32 = |b: &[u8], o: usize| -> u32 {
        if little {
            u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
        } else {
            u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
        }
    };

    let is_cr2 = little && data.len() >= 12 && &data[8..12] == b"CR\x02\x00";
    let ifd0_off = read_u32(data, 4) as usize;
    if ifd0_off < 8 || ifd0_off + 2 > data.len() {
        return ValidationOutcome::invalid(spec);
    }

    let entry_count = read_u16(data, ifd0_off) as usize;
    if entry_count == 0 || entry_count > 512 || ifd0_off + 2 + entry_count * 12 > data.len() {
        return ValidationOutcome::invalid(spec);
    }

    let mut max_end = (ifd0_off + 2 + entry_count * 12 + 4) as u64;
    let mut is_dng = false;
    let mut strip_offsets: Vec<u64> = Vec::new();
    let mut strip_counts: Vec<u64> = Vec::new();
    let mut make_hint: Option<&'static str> = None;

    for i in 0..entry_count {
        let eoff = ifd0_off + 2 + i * 12;
        let tag = read_u16(data, eoff);
        let typ = read_u16(data, eoff + 2);
        let count = read_u32(data, eoff + 4) as u64;
        let val_or_off = read_u32(data, eoff + 8);

        if tag == 0xC612 {
            // DNGVersion tag
            is_dng = true;
        }
        let type_size = match typ {
            1 | 2 | 6 | 7 => 1u64,
            3 | 8 => 2,
            4 | 9 | 11 => 4,
            5 | 10 | 12 => 8,
            _ => 0,
        };
        let byte_len = count.saturating_mul(type_size);
        if byte_len > 4 {
            let ext_end = u64::from(val_or_off).saturating_add(byte_len);
            if ext_end <= avail {
                max_end = max_end.max(ext_end);
            }
            if tag == 0x010F && (val_or_off as usize) + (count as usize) <= data.len() {
                let make = String::from_utf8_lossy(
                    &data[val_or_off as usize..(val_or_off as usize + count as usize)],
                );
                let upper = make.to_ascii_uppercase();
                if upper.contains("NIKON") {
                    make_hint = Some("nef");
                } else if upper.contains("SONY") {
                    make_hint = Some("arw");
                } else if upper.contains("CANON") && is_cr2 {
                    make_hint = Some("cr2");
                }
            }
        }

        if tag == 0x0111 || tag == 0x0144 {
            if byte_len <= 4 {
                strip_offsets.push(u64::from(val_or_off));
            }
        } else if (tag == 0x0117 || tag == 0x0145) && byte_len <= 4 {
            strip_counts.push(u64::from(val_or_off));
        }
    }

    for (off, len) in strip_offsets.iter().zip(strip_counts.iter()) {
        let end = off.saturating_add(*len);
        if end <= avail {
            max_end = max_end.max(end);
        }
    }

    // Also include CR2 raw slice offset if present at header+12.
    if is_cr2 && data.len() >= 16 {
        let raw_ifd_off = u64::from(read_u32(data, 12));
        if raw_ifd_off > 0 && raw_ifd_off < avail {
            max_end = max_end.max(raw_ifd_off.saturating_add(64));
        }
    }

    let (ext, kind) = if is_cr2 {
        ("cr2", "Canon CR2 RAW Image")
    } else if is_dng {
        ("dng", "Adobe DNG RAW Image")
    } else if make_hint == Some("nef") {
        ("nef", "Nikon NEF RAW Image")
    } else if make_hint == Some("arw") {
        ("arw", "Sony ARW RAW Image")
    } else {
        ("tif", "TIFF Image")
    };

    ValidationOutcome {
        end: CandidateEnd::Complete(max_end.min(avail)),
        level: ValidationLevel::Validated,
        extension: ext,
        kind,
        category: MediaCategory::Image,
    }
}

fn validate_pdf(data: &[u8], spec: FormatSpec) -> ValidationOutcome {
    if !data.starts_with(b"%PDF-1.") && !data.starts_with(b"%PDF-2.") {
        return ValidationOutcome::invalid(spec);
    }
    // Find last `%%EOF` in bounded window before another distinct file header or end.
    let needle = b"%%EOF";
    let mut last_eof: Option<usize> = None;
    let mut i = 8usize;
    while i + needle.len() <= data.len() {
        if &data[i..i + needle.len()] == needle {
            let mut end = i + needle.len();
            if data.get(end) == Some(&b'\r') {
                end += 1;
            }
            if data.get(end) == Some(&b'\n') {
                end += 1;
            }
            last_eof = Some(end);
            // Stop after `%%EOF` if followed by non-PDF zero padding or next signature.
            if let Some(rest) = data.get(end..end + 16)
                && (rest.iter().all(|&b| b == 0) || rest.starts_with(b"%PDF-"))
            {
                break;
            }
        }
        i += 1;
    }

    if let Some(end) = last_eof {
        ValidationOutcome {
            end: CandidateEnd::Complete(end as u64),
            level: ValidationLevel::Validated,
            extension: spec.extension,
            kind: spec.name,
            category: spec.category,
        }
    } else {
        ValidationOutcome::more(spec)
    }
}

fn validate_zip(
    reader: &dyn ReadAt,
    start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if data.len() < 30 || &data[0..4] != b"PK\x03\x04" {
        return ValidationOutcome::invalid(spec);
    }
    let name_len = u16::from_le_bytes([data[26], data[27]]) as usize;
    if name_len == 0 || name_len > 1024 || 30 + name_len > data.len() {
        return ValidationOutcome::invalid(spec);
    }

    // Search forward for EOCD `PK\x05\x06` (bounded to 64 MiB).
    let scan_cap = avail.min(MAX_PROBE_BYTES);
    let probe_len = usize::try_from(scan_cap).unwrap_or(8 * 1024 * 1024);
    let owned;
    let hay: &[u8] = if data.len() >= probe_len {
        data
    } else {
        let mut big = vec![0u8; probe_len];
        let got = reader
            .read_exact_or_eof(start_offset, &mut big)
            .unwrap_or(0);
        big.truncate(got);
        owned = big;
        &owned
    };

    let mut pos = 30usize;
    while pos + 22 <= hay.len() {
        if &hay[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([hay[pos + 20], hay[pos + 21]]) as usize;
            let eocd_end = pos + 22 + comment_len;
            if eocd_end <= hay.len() {
                // Verify CD offset or ZIP64 locator `PK\x06\x07` right before EOCD.
                let has_zip64_loc = pos >= 20 && &hay[pos - 20..pos - 16] == b"PK\x06\x07";
                let cd_off = u32::from_le_bytes([
                    hay[pos + 16],
                    hay[pos + 17],
                    hay[pos + 18],
                    hay[pos + 19],
                ]) as usize;
                let cd_valid = (cd_off < pos && hay.get(cd_off..cd_off + 4) == Some(b"PK\x01\x02"))
                    || (cd_off == 0xFFFF_FFFF && has_zip64_loc);
                if cd_valid {
                    return ValidationOutcome {
                        end: CandidateEnd::Complete(eocd_end as u64),
                        level: ValidationLevel::Validated,
                        extension: spec.extension,
                        kind: if has_zip64_loc {
                            "ZIP64 Archive"
                        } else {
                            "ZIP Archive"
                        },
                        category: spec.category,
                    };
                }
            }
        }
        pos += 1;
    }

    ValidationOutcome::invalid(spec)
}

fn validate_gzip(data: &[u8], spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 18 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 0x08 {
        return ValidationOutcome::invalid(spec);
    }
    let flags = data[3];
    if (flags & 0xE0) != 0 {
        return ValidationOutcome::invalid(spec);
    }

    let mut pos = 10usize;
    if (flags & 0x04) != 0 {
        if pos + 2 > data.len() {
            return ValidationOutcome::more(spec);
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + xlen;
    }
    if (flags & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flags & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flags & 0x02) != 0 {
        pos += 2;
    }
    if pos >= data.len() {
        return ValidationOutcome::more(spec);
    }

    // Decompress raw DEFLATE stream bounded to 64 MiB output to find exact stream end and check CRC32/ISIZE.
    let mut decoder = DeflateDecoder::new(&data[pos..]);
    let mut hasher = crc32fast::Hasher::new();
    let mut out_total: u64 = 0;
    let mut scratch = [0u8; 8192];
    loop {
        match decoder.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&scratch[..n]);
                out_total = out_total.saturating_add(n as u64);
                if out_total > 64 * 1024 * 1024 {
                    return ValidationOutcome::invalid(spec);
                }
            }
            Err(_) => return ValidationOutcome::invalid(spec),
        }
    }

    let consumed = usize::try_from(decoder.total_in()).unwrap_or(0);
    let trailer_pos = pos.saturating_add(consumed);
    if trailer_pos + 8 > data.len() {
        return ValidationOutcome::invalid(spec);
    }

    let expected_crc = u32::from_le_bytes([
        data[trailer_pos],
        data[trailer_pos + 1],
        data[trailer_pos + 2],
        data[trailer_pos + 3],
    ]);
    let expected_isize = u32::from_le_bytes([
        data[trailer_pos + 4],
        data[trailer_pos + 5],
        data[trailer_pos + 6],
        data[trailer_pos + 7],
    ]);
    let actual_crc = hasher.finalize();
    let actual_isize = (out_total & 0xFFFF_FFFF) as u32;

    if actual_crc != expected_crc || actual_isize != expected_isize {
        return ValidationOutcome::invalid(spec);
    }

    ValidationOutcome {
        end: CandidateEnd::Complete((trailer_pos + 8) as u64),
        level: ValidationLevel::Validated,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

fn validate_tar(
    reader: &dyn ReadAt,
    start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if data.len() < 512 || &data[257..262] != b"ustar" {
        return ValidationOutcome::invalid(spec);
    }
    if !verify_tar_header_checksum(&data[0..512]) {
        return ValidationOutcome::invalid(spec);
    }

    let mut pos: u64 = 0;
    let mut hdr = [0u8; 512];
    let mut members = 0usize;
    let mut zero_blocks = 0u8;

    while pos + 512 <= avail && members < 100_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got < 512 {
            break;
        }
        if hdr.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            pos += 512;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;
        if &hdr[257..262] != b"ustar" || !verify_tar_header_checksum(&hdr) {
            break;
        }
        let size = parse_tar_octal(&hdr[124..136]).unwrap_or(0);
        let padded = size.div_ceil(512).saturating_mul(512);
        pos = pos.saturating_add(512).saturating_add(padded);
        members += 1;
    }

    if members == 0 || pos > avail {
        return ValidationOutcome::invalid(spec);
    }

    ValidationOutcome {
        end: CandidateEnd::Complete(pos.min(avail)),
        level: ValidationLevel::Validated,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

fn verify_tar_header_checksum(hdr: &[u8]) -> bool {
    let Some(expected) = parse_tar_octal(&hdr[148..156]) else {
        return false;
    };
    let mut sum: u64 = 0;
    for (idx, &b) in hdr[0..512].iter().enumerate() {
        sum += if (148..156).contains(&idx) {
            u64::from(b' ')
        } else {
            u64::from(b)
        };
    }
    sum == expected
}

fn parse_tar_octal(slice: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(slice).ok()?;
    let trimmed = s.trim_matches(|c: char| c == '\0' || c == ' ');
    if trimmed.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(trimmed, 8).ok()
}

fn validate_7z(data: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 32 || &data[0..6] != b"\x37\x7A\xBC\xAF\x27\x1C" {
        return ValidationOutcome::invalid(spec);
    }
    let start_hdr_crc = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if crc32fast::hash(&data[12..32]) != start_hdr_crc {
        return ValidationOutcome::invalid(spec);
    }
    let next_off = u64::from_le_bytes([
        data[12], data[13], data[14], data[15], data[16], data[17], data[18], data[19],
    ]);
    let next_size = u64::from_le_bytes([
        data[20], data[21], data[22], data[23], data[24], data[25], data[26], data[27],
    ]);
    let Some(total) = 32u64
        .checked_add(next_off)
        .and_then(|v| v.checked_add(next_size))
    else {
        return ValidationOutcome::invalid(spec);
    };
    if total > avail {
        return ValidationOutcome::invalid(spec);
    }

    ValidationOutcome {
        end: CandidateEnd::Complete(total),
        level: ValidationLevel::Validated,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

fn validate_ebml(
    _reader: &dyn ReadAt,
    _start_offset: u64,
    data: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if data.len() < 32 || &data[0..4] != b"\x1A\x45\xDF\xA3" {
        return ValidationOutcome::invalid(spec);
    }
    let Some((ebml_size, hdr_off)) = parse_ebml_vint(&data[4..]) else {
        return ValidationOutcome::invalid(spec);
    };
    let ebml_end = 4usize
        .saturating_add(hdr_off)
        .saturating_add(ebml_size as usize);
    if ebml_end + 8 > data.len() {
        return ValidationOutcome::invalid(spec);
    }
    let hdr_bytes = &data[4..ebml_end];
    let is_webm = hdr_bytes.windows(4).any(|w| w == b"webm");
    let is_mkv = hdr_bytes.windows(8).any(|w| w == b"matroska");
    if !is_webm && !is_mkv {
        return ValidationOutcome::invalid(spec);
    }

    // Expect Segment element `18 53 80 67` immediately after EBML header.
    if data.get(ebml_end..ebml_end + 4) != Some(&[0x18, 0x53, 0x80, 0x67]) {
        return ValidationOutcome::invalid(spec);
    }
    let Some((seg_size, seg_hdr_len)) = parse_ebml_vint(&data[ebml_end + 4..]) else {
        return ValidationOutcome::invalid(spec);
    };
    let total = (ebml_end + 4 + seg_hdr_len) as u64 + seg_size;
    if total > avail {
        return ValidationOutcome::invalid(spec);
    }

    let (ext, kind) = if is_webm {
        ("webm", "WebM Video")
    } else {
        ("mkv", "Matroska Video")
    };
    ValidationOutcome {
        end: CandidateEnd::Complete(total),
        level: ValidationLevel::Validated,
        extension: ext,
        kind,
        category: MediaCategory::Video,
    }
}

fn parse_ebml_vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 8 || bytes.len() < len {
        return None;
    }
    let mask = if len == 8 { 0 } else { (1u8 << (8 - len)) - 1 };
    let mut val = u64::from(first & mask);
    for &b in &bytes[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn validate_ogg(data: &[u8], spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 28 || &data[0..4] != b"OggS" || data[4] != 0 {
        return ValidationOutcome::invalid(spec);
    }

    let mut pos = 0usize;
    let mut pages = 0usize;
    while pos + 27 <= data.len() {
        if &data[pos..pos + 4] != b"OggS" || data[pos + 4] != 0 {
            break;
        }
        let seg_count = usize::from(data[pos + 26]);
        let hdr_len = 27 + seg_count;
        if pos + hdr_len > data.len() {
            break;
        }
        let payload_len: usize = data[pos + 27..pos + hdr_len]
            .iter()
            .map(|&b| usize::from(b))
            .sum();
        let page_end = pos + hdr_len + payload_len;
        if page_end > data.len() {
            break;
        }

        // Verify Ogg unreflected CRC32 (bytes 22..26 zeroed).
        let expected_crc = u32::from_le_bytes([
            data[pos + 22],
            data[pos + 23],
            data[pos + 24],
            data[pos + 25],
        ]);
        let actual_crc = ogg_crc32(&data[pos..page_end], 22);
        if actual_crc != expected_crc {
            if pages == 0 {
                return ValidationOutcome::invalid(spec);
            }
            break;
        }
        pages += 1;
        let header_type = data[pos + 5];
        pos = page_end;
        // EOS flag = 0x04
        if (header_type & 0x04) != 0 {
            return ValidationOutcome {
                end: CandidateEnd::Complete(pos as u64),
                level: ValidationLevel::Validated,
                extension: spec.extension,
                kind: spec.name,
                category: spec.category,
            };
        }
    }

    if pages > 0 {
        ValidationOutcome {
            end: CandidateEnd::Complete(pos as u64),
            level: ValidationLevel::Heuristic,
            extension: spec.extension,
            kind: spec.name,
            category: spec.category,
        }
    } else {
        ValidationOutcome::invalid(spec)
    }
}

fn ogg_crc32(page: &[u8], zero_off: usize) -> u32 {
    let mut crc = 0u32;
    for (idx, &raw) in page.iter().enumerate() {
        let b = if (zero_off..zero_off + 4).contains(&idx) {
            0
        } else {
            raw
        };
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn validate_sqlite(data: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if data.len() < 100 || !data.starts_with(b"SQLite format 3\0") {
        return ValidationOutcome::invalid(spec);
    }
    let raw_page_size = u16::from_be_bytes([data[16], data[17]]);
    let page_size: u64 = if raw_page_size == 1 {
        65_536
    } else {
        u64::from(raw_page_size)
    };
    if page_size < 512 || !page_size.is_power_of_two() || page_size > 65_536 {
        return ValidationOutcome::invalid(spec);
    }
    let page_count = u64::from(u32::from_be_bytes([data[28], data[29], data[30], data[31]]));
    if page_count == 0 {
        return ValidationOutcome::invalid(spec);
    }
    let total = page_size.saturating_mul(page_count);
    if total > avail {
        return ValidationOutcome::invalid(spec);
    }
    // Page 1 B-tree interior/leaf table header starts at byte 100 (`0x05` or `0x0D` typical).
    let btree_type = data[100];
    let level = if matches!(btree_type, 0x02 | 0x05 | 0x0A | 0x0D) {
        ValidationLevel::Validated
    } else {
        ValidationLevel::Heuristic
    };

    ValidationOutcome {
        end: CandidateEnd::Complete(total),
        level,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}
