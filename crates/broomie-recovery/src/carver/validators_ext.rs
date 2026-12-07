//! Extended structural validators for v0.6.0 carving formats (Documents, Graphics/RAW/CAD,
//! Audio/Video, Archives/Disk/Dev/Crypto).

use memchr::memmem;
use tokio_util::sync::CancellationToken;

use crate::carver::formats::FormatSpec;
use crate::carver::validation::{BufferedReadAt, CandidateEnd, ValidationOutcome};
use crate::io_engine::ReadAt;
use crate::model::{MediaCategory, ValidationLevel};

const MAX_EXT_PROBE: u64 = 16 * 1024 * 1024;

fn read_prefix_buf(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    cap: u64,
    scratch: &mut Vec<u8>,
) -> usize {
    let want = usize::try_from(avail.min(cap)).unwrap_or(usize::MAX);
    if initial.len() >= want {
        scratch.clear();
        scratch.extend_from_slice(&initial[..want]);
        return want;
    }
    scratch.resize(want, 0);
    let got = reader
        .read_exact_or_eof(start_offset, &mut scratch[..want])
        .unwrap_or(0);
    scratch.truncate(got);
    got
}

const fn ok_outcome(
    len: u64,
    level: ValidationLevel,
    extension: &'static str,
    kind: &'static str,
    category: MediaCategory,
) -> ValidationOutcome {
    ValidationOutcome {
        end: CandidateEnd::Complete(len),
        level,
        extension,
        kind,
        category,
    }
}

const fn invalid(spec: FormatSpec) -> ValidationOutcome {
    ValidationOutcome {
        end: CandidateEnd::Invalid,
        level: ValidationLevel::Unverified,
        extension: spec.extension,
        kind: spec.name,
        category: spec.category,
    }
}

// ---------------------------------------------------------------------------
// Documents / Office / Mail
// ---------------------------------------------------------------------------

pub(super) fn validate_rtf(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if !initial.starts_with(b"{\\rtf") {
        return invalid(spec);
    }
    let len = read_prefix_buf(reader, start_offset, initial, avail, MAX_EXT_PROBE, scratch);
    let data = &scratch[..len];
    if !data.starts_with(b"{\\rtf") {
        return invalid(spec);
    }

    let mut depth = 0i32;
    let mut i = 0usize;
    while i < data.len() {
        if (i & 4095) == 0 && cancel.is_cancelled() {
            return invalid(spec);
        }
        match data[i] {
            b'\\' => {
                // Skip escaped character (`\{`, `\}`, `\\`) or `\binN` binary run.
                if data.get(i + 1..i + 4) == Some(b"bin") {
                    i += 4;
                    continue;
                }
                i += 2;
                continue;
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    let end = (i + 1) as u64;
                    if end >= spec.min_size {
                        return ok_outcome(
                            end,
                            ValidationLevel::Validated,
                            spec.extension,
                            spec.name,
                            spec.category,
                        );
                    }
                    return invalid(spec);
                }
                if depth < 0 {
                    return invalid(spec);
                }
            }
            _ => {}
        }
        i += 1;
    }

    invalid(spec)
}

pub(super) fn validate_chm(initial: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if initial.len() < 96 || !initial.starts_with(b"ITSF") {
        return invalid(spec);
    }
    let version = u32::from_le_bytes([initial[4], initial[5], initial[6], initial[7]]);
    let hdr_len = u32::from_le_bytes([initial[8], initial[9], initial[10], initial[11]]);
    if !(2..=3).contains(&version) || !(84..=128).contains(&hdr_len) {
        return invalid(spec);
    }
    let dir_off = u64::from_le_bytes([
        initial[0x38],
        initial[0x39],
        initial[0x3A],
        initial[0x3B],
        initial[0x3C],
        initial[0x3D],
        initial[0x3E],
        initial[0x3F],
    ]);
    let dir_len = u64::from_le_bytes([
        initial[0x40],
        initial[0x41],
        initial[0x42],
        initial[0x43],
        initial[0x44],
        initial[0x45],
        initial[0x46],
        initial[0x47],
    ]);
    let end = dir_off.saturating_add(dir_len);
    if dir_off < u64::from(hdr_len) || dir_len == 0 || end > avail {
        return invalid(spec);
    }
    ok_outcome(
        end,
        ValidationLevel::Heuristic,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_eml(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    let valid_start = initial.starts_with(b"From: ")
        || initial.starts_with(b"Return-Path: ")
        || initial.starts_with(b"Delivered-To: ")
        || initial.starts_with(b"MIME-Version: ");
    if !valid_start {
        return invalid(spec);
    }
    let len = read_prefix_buf(reader, start_offset, initial, avail, 256 * 1024, scratch);
    let data = &scratch[..len];

    let header_end = memmem::find(data, b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| memmem::find(data, b"\n\n").map(|p| p + 2));
    let Some(hdr_end) = header_end else {
        return invalid(spec);
    };
    if hdr_end > 32 * 1024 {
        return invalid(spec);
    }
    let Ok(hdr_str) = std::str::from_utf8(&data[..hdr_end]) else {
        return invalid(spec);
    };
    let mut matched_headers = 0usize;
    for line in hdr_str.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("from:")
            || lower.starts_with("to:")
            || lower.starts_with("subject:")
            || lower.starts_with("date:")
            || lower.starts_with("message-id:")
            || lower.starts_with("mime-version:")
            || lower.starts_with("return-path:")
            || lower.starts_with("content-type:")
        {
            matched_headers += 1;
        }
    }
    if matched_headers < 2 {
        return invalid(spec);
    }

    // Bound text body until null padding or non-text binary control run.
    let mut end = hdr_end;
    while end < data.len() {
        let b = data[end];
        if b == 0 {
            break;
        }
        if b < 0x09 || (b > 0x0D && b < 0x20) {
            break;
        }
        end += 1;
    }
    if (end as u64) < spec.min_size {
        return invalid(spec);
    }
    ok_outcome(
        end as u64,
        ValidationLevel::Heuristic,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_pst(initial: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if initial.len() < 512 || &initial[0..4] != b"!BDN" || &initial[8..10] != b"SM" {
        return invalid(spec);
    }
    let w_ver = u16::from_le_bytes([initial[10], initial[11]]);
    let file_size = if w_ver >= 23 {
        u64::from_le_bytes([
            initial[0xB8],
            initial[0xB9],
            initial[0xBA],
            initial[0xBB],
            initial[0xBC],
            initial[0xBD],
            initial[0xBE],
            initial[0xBF],
        ])
    } else if matches!(w_ver, 14 | 15) {
        u64::from(u32::from_le_bytes([
            initial[0xA8],
            initial[0xA9],
            initial[0xAA],
            initial[0xAB],
        ]))
    } else {
        return invalid(spec);
    };
    if file_size < 512 || file_size > avail {
        return invalid(spec);
    }
    ok_outcome(
        file_size,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_djvu(initial: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if initial.len() < 16 || &initial[0..8] != b"AT&TFORM" {
        return invalid(spec);
    }
    if !matches!(&initial[12..16], b"DJVU" | b"DJVM" | b"PM44" | b"BM44") {
        return invalid(spec);
    }
    let chunk_size = u64::from(u32::from_be_bytes([
        initial[8],
        initial[9],
        initial[10],
        initial[11],
    ]));
    let total = chunk_size.saturating_add(12);
    if total < 24 || total > avail {
        return invalid(spec);
    }
    ok_outcome(
        total,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_postscript(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    if !initial.starts_with(b"%!PS-Adobe-") {
        return invalid(spec);
    }
    let len = read_prefix_buf(reader, start_offset, initial, avail, MAX_EXT_PROBE, scratch);
    let data = &scratch[..len];
    if let Some(pos) = memmem::find(data, b"%%EOF") {
        let mut end = pos + 5;
        if data.get(end) == Some(&b'\r') {
            end += 1;
        }
        if data.get(end) == Some(&b'\n') {
            end += 1;
        }
        return ok_outcome(
            end as u64,
            ValidationLevel::Validated,
            spec.extension,
            spec.name,
            spec.category,
        );
    }
    invalid(spec)
}

// ---------------------------------------------------------------------------
// Graphics / RAW / CAD
// ---------------------------------------------------------------------------

pub(super) fn validate_psd(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    if initial.len() < 34 || &initial[0..4] != b"8BPS" {
        return invalid(spec);
    }
    let version = u16::from_be_bytes([initial[4], initial[5]]);
    if !matches!(version, 1 | 2) || initial[6..12] != [0; 6] {
        return invalid(spec);
    }
    let channels = u16::from_be_bytes([initial[12], initial[13]]);
    let height = u32::from_be_bytes([initial[14], initial[15], initial[16], initial[17]]);
    let width = u32::from_be_bytes([initial[18], initial[19], initial[20], initial[21]]);
    let depth = u16::from_be_bytes([initial[22], initial[23]]);
    let mode = u16::from_be_bytes([initial[24], initial[25]]);
    if channels == 0
        || channels > 56
        || height == 0
        || width == 0
        || height > 300_000
        || width > 300_000
        || !matches!(depth, 1 | 8 | 16 | 32)
        || mode > 9
    {
        return invalid(spec);
    }

    let len = read_prefix_buf(reader, start_offset, initial, avail, 1024 * 1024, scratch);
    let data = &scratch[..len];
    let mut pos = 26u64;
    for sec in 0..3 {
        let Ok(p) = usize::try_from(pos) else {
            return invalid(spec);
        };
        let sec_len = if sec == 2 && version == 2 {
            if p + 8 > data.len() {
                return invalid(spec);
            }
            pos += 8;
            u64::from_be_bytes([
                data[p],
                data[p + 1],
                data[p + 2],
                data[p + 3],
                data[p + 4],
                data[p + 5],
                data[p + 6],
                data[p + 7],
            ])
        } else {
            if p + 4 > data.len() {
                return invalid(spec);
            }
            pos += 4;
            u64::from(u32::from_be_bytes([
                data[p],
                data[p + 1],
                data[p + 2],
                data[p + 3],
            ]))
        };
        pos = pos.saturating_add(sec_len);
        if pos > avail {
            return invalid(spec);
        }
    }

    let end = if let Ok(p) = usize::try_from(pos)
        && p + 2 <= data.len()
        && u16::from_be_bytes([data[p], data[p + 1]]) == 0
    {
        let raw_pixels = u64::from(width)
            .saturating_mul(u64::from(height))
            .saturating_mul(u64::from(channels))
            .saturating_mul(u64::from(depth))
            / 8;
        pos.saturating_add(2).saturating_add(raw_pixels).min(avail)
    } else {
        scan_bounded_payload_end(reader, start_offset, pos, avail)
    };

    ok_outcome(
        end,
        ValidationLevel::Heuristic,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_ico(initial: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if initial.len() < 22 || &initial[0..4] != b"\x00\x00\x01\x00" {
        return invalid(spec);
    }
    let count = u16::from_le_bytes([initial[4], initial[5]]) as usize;
    if count == 0 || count > 64 {
        return invalid(spec);
    }
    let dir_end = 6 + count * 16;
    if dir_end > initial.len() {
        return invalid(spec);
    }
    let mut max_end = dir_end as u64;
    for i in 0..count {
        let e = 6 + i * 16;
        let bytes_in_res = u64::from(u32::from_le_bytes([
            initial[e + 8],
            initial[e + 9],
            initial[e + 10],
            initial[e + 11],
        ]));
        let img_off = u64::from(u32::from_le_bytes([
            initial[e + 12],
            initial[e + 13],
            initial[e + 14],
            initial[e + 15],
        ]));
        if bytes_in_res == 0 || img_off < dir_end as u64 {
            return invalid(spec);
        }
        let end = img_off.saturating_add(bytes_in_res);
        if end > avail {
            return invalid(spec);
        }
        max_end = max_end.max(end);
    }
    ok_outcome(
        max_end,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_svg(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    if !initial.starts_with(b"<svg") && !initial.starts_with(b"<?xml") {
        return invalid(spec);
    }
    let len = read_prefix_buf(
        reader,
        start_offset,
        initial,
        avail,
        4 * 1024 * 1024,
        scratch,
    );
    let data = &scratch[..len];
    if memmem::find(data, b"<svg").is_some()
        && let Some(end_pos) = memmem::find(data, b"</svg>")
    {
        return ok_outcome(
            (end_pos + 6) as u64,
            ValidationLevel::Validated,
            spec.extension,
            spec.name,
            spec.category,
        );
    }
    invalid(spec)
}

pub(super) fn validate_raf(initial: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if initial.len() < 128 || !initial.starts_with(b"FUJIFILMCCD-RAW ") {
        return invalid(spec);
    }
    let jpg_off = u64::from(u32::from_be_bytes([
        initial[84],
        initial[85],
        initial[86],
        initial[87],
    ]));
    let jpg_len = u64::from(u32::from_be_bytes([
        initial[88],
        initial[89],
        initial[90],
        initial[91],
    ]));
    let cfa_off = u64::from(u32::from_be_bytes([
        initial[100],
        initial[101],
        initial[102],
        initial[103],
    ]));
    let cfa_len = u64::from(u32::from_be_bytes([
        initial[104],
        initial[105],
        initial[106],
        initial[107],
    ]));
    let max_end = jpg_off
        .saturating_add(jpg_len)
        .max(cfa_off.saturating_add(cfa_len));
    if max_end < 128 || max_end > avail {
        return invalid(spec);
    }
    ok_outcome(
        max_end,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_exr(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    if initial.len() < 16 || &initial[0..4] != b"\x76\x2F\x31\x01" || initial[4] != 2 {
        return invalid(spec);
    }
    let len = read_prefix_buf(reader, start_offset, initial, avail, 1024 * 1024, scratch);
    let data = &scratch[..len];
    let mut pos = 8usize;
    let mut attrs = 0usize;
    while pos < data.len() && attrs < 256 {
        if data[pos] == 0 {
            pos += 1;
            let end = scan_bounded_payload_end(reader, start_offset, pos as u64, avail);
            return ok_outcome(
                end,
                ValidationLevel::Heuristic,
                spec.extension,
                spec.name,
                spec.category,
            );
        }
        let Some(name_end) = data[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        pos += name_end + 1;
        let Some(type_end) = data.get(pos..).and_then(|s| s.iter().position(|&b| b == 0)) else {
            break;
        };
        pos += type_end + 1;
        if pos + 4 > data.len() {
            break;
        }
        let val_len =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos = pos.saturating_add(4).saturating_add(val_len);
        attrs += 1;
    }
    invalid(spec)
}

pub(super) fn validate_jxl(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 20 || &initial[0..12] != b"\x00\x00\x00\x0CJXL \x0D\x0A\x87\x0A" {
        return invalid(spec);
    }
    let mut pos = 12u64;
    let mut hdr = [0u8; 8];
    let mut boxes = 0usize;
    while pos + 8 <= avail && boxes < 256 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got < 8 {
            break;
        }
        let sz32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let box_len = if sz32 == 0 {
            avail - pos
        } else {
            u64::from(sz32)
        };
        if box_len < 8 || pos.saturating_add(box_len) > avail {
            break;
        }
        pos += box_len;
        boxes += 1;
        if sz32 == 0 {
            break;
        }
    }
    if boxes == 0 {
        return invalid(spec);
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_blend(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 12 || !initial.starts_with(b"BLENDER") {
        return invalid(spec);
    }
    let ptr_size = match initial[7] {
        b'_' => 4u64,
        b'-' => 8u64,
        _ => return invalid(spec),
    };
    let little = match initial[8] {
        b'v' => true,
        b'V' => false,
        _ => return invalid(spec),
    };
    if !initial[9..12].iter().all(u8::is_ascii_digit) {
        return invalid(spec);
    }

    let bhead_len = 12 + ptr_size;
    let mut pos = 12u64;
    let mut hdr = [0u8; 24];
    let mut blocks = 0usize;
    while pos.saturating_add(bhead_len) <= avail && blocks < 100_000 {
        let got = reader
            .read_exact_or_eof(
                start_offset.saturating_add(pos),
                &mut hdr[..bhead_len as usize],
            )
            .unwrap_or(0);
        if got < bhead_len as usize {
            break;
        }
        let code = &hdr[0..4];
        let size = if little {
            u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]])
        } else {
            u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]])
        };
        let next = pos
            .saturating_add(bhead_len)
            .saturating_add(u64::from(size));
        if next > avail {
            break;
        }
        pos = next;
        blocks += 1;
        if code == b"ENDB" {
            return ok_outcome(
                pos,
                ValidationLevel::Validated,
                spec.extension,
                spec.name,
                spec.category,
            );
        }
    }
    invalid(spec)
}

pub(super) fn validate_stl(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    if !initial.starts_with(b"solid ") {
        return invalid(spec);
    }
    let len = read_prefix_buf(
        reader,
        start_offset,
        initial,
        avail,
        4 * 1024 * 1024,
        scratch,
    );
    let data = &scratch[..len];
    if memmem::find(data, b"facet normal").is_none() {
        return invalid(spec);
    }
    if let Some(pos) = memmem::find(data, b"endsolid") {
        let mut end = pos + 8;
        while end < data.len() && data[end] != b'\n' && data[end] != 0 {
            end += 1;
        }
        if data.get(end) == Some(&b'\n') {
            end += 1;
        }
        return ok_outcome(
            end as u64,
            ValidationLevel::Validated,
            spec.extension,
            spec.name,
            spec.category,
        );
    }
    invalid(spec)
}

pub(super) fn validate_fbx(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    const MAGIC: &[u8] = b"Kaydara FBX Binary  \x00\x1A\x00";
    if initial.len() < 27 || !initial.starts_with(MAGIC) {
        return invalid(spec);
    }
    let version = u32::from_le_bytes([initial[23], initial[24], initial[25], initial[26]]);
    if !(6000..=10000).contains(&version) {
        return invalid(spec);
    }
    let end = scan_bounded_payload_end(reader, start_offset, 27, avail);
    ok_outcome(
        end,
        ValidationLevel::Heuristic,
        spec.extension,
        spec.name,
        spec.category,
    )
}

// ---------------------------------------------------------------------------
// Audio / Video
// ---------------------------------------------------------------------------

pub(super) fn validate_flac(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    cancel: &CancellationToken,
) -> ValidationOutcome {
    if initial.len() < 42 || &initial[0..4] != b"fLaC" {
        return invalid(spec);
    }
    let first_type = initial[4] & 0x7F;
    let first_len =
        ((initial[5] as usize) << 16) | ((initial[6] as usize) << 8) | (initial[7] as usize);
    if first_type != 0 || first_len != 34 {
        return invalid(spec);
    }
    // Check sample rate (20 bits at offset 18..21) != 0.
    let sample_rate = (u32::from(initial[18]) << 12)
        | (u32::from(initial[19]) << 4)
        | (u32::from(initial[20]) >> 4);
    if sample_rate == 0 {
        return invalid(spec);
    }

    let mut pos = 4u64;
    let mut hdr = [0u8; 4];
    let mut blocks = 0usize;
    loop {
        if cancel.is_cancelled() || blocks > 256 {
            return invalid(spec);
        }
        if pos.saturating_add(4) > avail {
            return invalid(spec);
        }
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got < 4 {
            return invalid(spec);
        }
        let is_last = (hdr[0] & 0x80) != 0;
        let btype = hdr[0] & 0x7F;
        let blen = u64::from(((hdr[1] as u32) << 16) | ((hdr[2] as u32) << 8) | (hdr[3] as u32));
        if btype == 127 || pos.saturating_add(4).saturating_add(blen) > avail {
            return invalid(spec);
        }
        pos += 4 + blen;
        blocks += 1;
        if is_last {
            break;
        }
    }

    let end = scan_bounded_payload_end_buf(reader, start_offset, pos, avail);
    ok_outcome(
        end,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_mp3(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 10 || &initial[0..3] != b"ID3" {
        return invalid(spec);
    }
    let major = initial[3];
    if !(2..=4).contains(&major) {
        return invalid(spec);
    }
    if initial[6..10].iter().any(|&b| (b & 0x80) != 0) {
        return invalid(spec);
    }
    let tag_size = (u64::from(initial[6]) << 21)
        | (u64::from(initial[7]) << 14)
        | (u64::from(initial[8]) << 7)
        | u64::from(initial[9]);
    let footer = if (initial[5] & 0x10) != 0 { 10 } else { 0 };
    let mut pos = 10u64.saturating_add(tag_size).saturating_add(footer);
    if pos >= avail {
        return invalid(spec);
    }

    let mut hdr = [0u8; 4];
    let mut frames = 0usize;
    while pos.saturating_add(4) <= avail && frames < 100_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got < 4 {
            break;
        }
        let Some(frame_len) = mpeg_audio_frame_len(&hdr) else {
            break;
        };
        if pos.saturating_add(frame_len) > avail {
            break;
        }
        pos += frame_len;
        frames += 1;
    }

    if frames == 0 {
        return invalid(spec);
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

fn mpeg_audio_frame_len(hdr: &[u8; 4]) -> Option<u64> {
    if hdr[0] != 0xFF || (hdr[1] & 0xE0) != 0xE0 {
        return None;
    }
    let version_id = (hdr[1] >> 3) & 0x03;
    let layer = (hdr[1] >> 1) & 0x03;
    let bitrate_idx = (hdr[2] >> 4) & 0x0F;
    let sample_idx = (hdr[2] >> 2) & 0x03;
    let padding = u64::from((hdr[2] >> 1) & 0x01);
    if version_id == 1 || layer == 0 || bitrate_idx == 0 || bitrate_idx == 15 || sample_idx == 3 {
        return None;
    }
    // MPEG-1 Layer III table (kbps) for standard MP3; fallback for MPEG-2/Layer II.
    const V1_L3_BITRATES: [u64; 16] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
    ];
    const V2_L3_BITRATES: [u64; 16] = [
        0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
    ];
    const V1_RATES: [u64; 3] = [44_100, 48_000, 32_000];
    let base_rate = V1_RATES[sample_idx as usize];
    let sample_rate = match version_id {
        3 => base_rate,
        2 => base_rate / 2,
        0 => base_rate / 4,
        _ => return None,
    };
    let kbps = if version_id == 3 {
        V1_L3_BITRATES[bitrate_idx as usize]
    } else {
        V2_L3_BITRATES[bitrate_idx as usize]
    };
    if kbps == 0 {
        return None;
    }
    let coeff = if version_id == 3 && layer == 1 {
        144
    } else {
        72
    };
    let len = (coeff * kbps * 1000) / sample_rate + padding;
    (len >= 4).then_some(len)
}

pub(super) fn validate_aac(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    let mut pos = 0u64;
    let mut frames = 0usize;
    let mut hdr = [0u8; 7];
    while pos.saturating_add(7) <= avail && frames < 100_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got < 7 {
            break;
        }
        let Some(flen) = adts_frame_len(&hdr) else {
            break;
        };
        if pos.saturating_add(flen) > avail {
            break;
        }
        pos += flen;
        frames += 1;
    }
    if frames < 2 {
        return invalid(spec);
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn adts_frame_len(hdr: &[u8]) -> Option<u64> {
    if hdr.len() < 7 || hdr[0] != 0xFF || (hdr[1] & 0xF6) != 0xF0 {
        return None;
    }
    let sr_idx = (hdr[2] >> 2) & 0x0F;
    if sr_idx >= 13 {
        return None;
    }
    let frame_len =
        (u64::from(hdr[3] & 0x03) << 11) | (u64::from(hdr[4]) << 3) | (u64::from(hdr[5]) >> 5);
    (frame_len >= 7).then_some(frame_len)
}

pub(super) fn validate_aiff(initial: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if initial.len() < 12 || &initial[0..4] != b"FORM" {
        return invalid(spec);
    }
    if !matches!(&initial[8..12], b"AIFF" | b"AIFC") {
        return invalid(spec);
    }
    let size = u64::from(u32::from_be_bytes([
        initial[4], initial[5], initial[6], initial[7],
    ]));
    let total = size.saturating_add(8);
    if total < 20 || total > avail {
        return invalid(spec);
    }
    ok_outcome(
        total,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_midi(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 14 || &initial[0..8] != b"MThd\x00\x00\x00\x06" {
        return invalid(spec);
    }
    let fmt = u16::from_be_bytes([initial[8], initial[9]]);
    let tracks = u16::from_be_bytes([initial[10], initial[11]]);
    if fmt > 2 || tracks == 0 {
        return invalid(spec);
    }
    let mut pos = 14u64;
    let mut hdr = [0u8; 8];
    for _ in 0..tracks {
        if pos.saturating_add(8) > avail {
            return invalid(spec);
        }
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got < 8 || &hdr[0..4] != b"MTrk" {
            return invalid(spec);
        }
        let tlen = u64::from(u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
        pos = pos.saturating_add(8).saturating_add(tlen);
        if pos > avail {
            return invalid(spec);
        }
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_asf(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    const ASF_HEADER_GUID: [u8; 16] = [
        0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE,
        0x6C,
    ];
    const ASF_FILE_PROPS_GUID: [u8; 16] = [
        0xA1, 0xDC, 0xAB, 0x8C, 0x47, 0xA9, 0xCF, 0x11, 0x8E, 0xE4, 0x00, 0xC0, 0x0C, 0x20, 0x53,
        0x65,
    ];
    const ASF_VIDEO_MEDIA: [u8; 16] = [
        0xC0, 0xEF, 0x19, 0xBC, 0x4D, 0x5B, 0xCF, 0x11, 0xA8, 0xFD, 0x00, 0x80, 0x5F, 0x5C, 0x44,
        0x2B,
    ];
    const ASF_AUDIO_MEDIA: [u8; 16] = [
        0x40, 0x9E, 0x69, 0xF8, 0x4D, 0x5B, 0xCF, 0x11, 0xA8, 0xFD, 0x00, 0x80, 0x5F, 0x5C, 0x44,
        0x2B,
    ];

    if initial.len() < 30 || initial[0..16] != ASF_HEADER_GUID {
        return invalid(spec);
    }
    let hdr_size = u64::from_le_bytes([
        initial[16],
        initial[17],
        initial[18],
        initial[19],
        initial[20],
        initial[21],
        initial[22],
        initial[23],
    ]);
    if hdr_size < 30 || hdr_size > avail || hdr_size > 1024 * 1024 {
        return invalid(spec);
    }
    let len = read_prefix_buf(reader, start_offset, initial, avail, hdr_size, scratch);
    let data = &scratch[..len];
    let mut file_size: Option<u64> = None;
    let mut has_video = false;
    let mut has_audio = false;

    let mut pos = 30usize;
    let mut objects_walked = 0usize;
    while pos + 24 <= data.len() && objects_walked < 10_000 {
        objects_walked += 1;
        let obj_size_u64 = u64::from_le_bytes([
            data[pos + 16],
            data[pos + 17],
            data[pos + 18],
            data[pos + 19],
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]);
        let Ok(obj_size) = usize::try_from(obj_size_u64) else {
            break;
        };
        if obj_size < 24 {
            break;
        }
        let Some(next_pos) = pos.checked_add(obj_size) else {
            break;
        };
        if next_pos > data.len() {
            break;
        }
        if data[pos..pos + 16] == ASF_FILE_PROPS_GUID && obj_size >= 48 {
            let fsz = u64::from_le_bytes([
                data[pos + 40],
                data[pos + 41],
                data[pos + 42],
                data[pos + 43],
                data[pos + 44],
                data[pos + 45],
                data[pos + 46],
                data[pos + 47],
            ]);
            file_size = Some(fsz);
        } else if obj_size >= 40 {
            if data[pos + 24..pos + 40] == ASF_VIDEO_MEDIA {
                has_video = true;
            } else if data[pos + 24..pos + 40] == ASF_AUDIO_MEDIA {
                has_audio = true;
            }
        }
        pos = next_pos;
    }

    let total = file_size.unwrap_or(avail);
    if total < hdr_size || total > avail {
        return invalid(spec);
    }
    let (ext, kind, cat) = if has_video {
        ("wmv", "Windows Media Video", MediaCategory::Video)
    } else if has_audio {
        ("wma", "Windows Media Audio", MediaCategory::Audio)
    } else {
        ("asf", "ASF Media Container", MediaCategory::Video)
    };
    ok_outcome(total, ValidationLevel::Validated, ext, kind, cat)
}

pub(super) fn validate_flv(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 13 || &initial[0..4] != b"FLV\x01" || (initial[4] & 0xFA) != 0 {
        return invalid(spec);
    }
    let data_off = u64::from(u32::from_be_bytes([
        initial[5], initial[6], initial[7], initial[8],
    ]));
    if data_off < 9 || data_off.saturating_add(4) > avail {
        return invalid(spec);
    }
    let mut pos = data_off.saturating_add(4);
    let mut tag_hdr = [0u8; 11];
    let mut tags = 0usize;
    while pos.saturating_add(11) <= avail && tags < 200_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut tag_hdr)
            .unwrap_or(0);
        if got < 11 {
            break;
        }
        let tag_type = tag_hdr[0] & 0x1F;
        if !matches!(tag_type, 8 | 9 | 18) {
            break;
        }
        let dsize = u64::from(
            ((tag_hdr[1] as u32) << 16) | ((tag_hdr[2] as u32) << 8) | (tag_hdr[3] as u32),
        );
        let next = pos
            .saturating_add(11)
            .saturating_add(dsize)
            .saturating_add(4);
        if next > avail {
            break;
        }
        pos = next;
        tags += 1;
    }
    if tags == 0 {
        return invalid(spec);
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_mts(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    let mut pos = 0u64;
    let mut packets = 0usize;
    let mut pkt = [0u8; 8];
    while pos.saturating_add(192) <= avail && packets < 500_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut pkt)
            .unwrap_or(0);
        if got < 8 || pkt[4] != 0x47 {
            break;
        }
        pos += 192;
        packets += 1;
    }
    if packets < 4 {
        return invalid(spec);
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

// ---------------------------------------------------------------------------
// Archives / Disk / Dev / Crypto
// ---------------------------------------------------------------------------

pub(super) fn validate_rar4(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 14 || &initial[0..7] != b"Rar!\x1A\x07\x00" {
        return invalid(spec);
    }
    let mut pos = 7u64;
    let mut hdr = [0u8; 11];
    let mut blocks = 0usize;
    while pos.saturating_add(7) <= avail && blocks < 100_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0);
        if got < 7 {
            break;
        }
        let htype = hdr[2];
        let hflags = u16::from_le_bytes([hdr[3], hdr[4]]);
        let hsize = u64::from(u16::from_le_bytes([hdr[5], hdr[6]]));
        if hsize < 7 {
            break;
        }
        let add_size = if (hflags & 0x8000) != 0 || htype == 0x74 {
            if got < 11 {
                break;
            }
            u64::from(u32::from_le_bytes([hdr[7], hdr[8], hdr[9], hdr[10]]))
        } else {
            0
        };
        let next = pos.saturating_add(hsize).saturating_add(add_size);
        if next > avail {
            break;
        }
        pos = next;
        blocks += 1;
        if htype == 0x7B {
            return ok_outcome(
                pos,
                ValidationLevel::Validated,
                spec.extension,
                spec.name,
                spec.category,
            );
        }
    }
    invalid(spec)
}

pub(super) fn validate_rar5(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 16 || &initial[0..8] != b"Rar!\x1A\x07\x01\x00" {
        return invalid(spec);
    }
    let mut pos = 8u64;
    let mut buf = [0u8; 64];
    let mut blocks = 0usize;
    while pos.saturating_add(7) <= avail && blocks < 100_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut buf)
            .unwrap_or(0);
        if got < 7 {
            break;
        }
        let Some((hdr_size, v1)) = read_rar5_vint(&buf[4..got]) else {
            break;
        };
        if hdr_size == 0 || pos.saturating_add(4 + v1 as u64 + hdr_size) > avail {
            break;
        }
        let mut cursor = 4 + v1;
        let Some((htype, v2)) = read_rar5_vint(&buf[cursor..got]) else {
            break;
        };
        cursor += v2;
        let Some((hflags, v3)) = read_rar5_vint(&buf[cursor..got]) else {
            break;
        };
        cursor += v3;
        if (hflags & 0x0001) != 0 {
            let Some((_extra_sz, v4)) = read_rar5_vint(&buf[cursor..got]) else {
                break;
            };
            cursor += v4;
        }
        let data_size = if (hflags & 0x0002) != 0 {
            let Some((ds, _)) = read_rar5_vint(&buf[cursor..got]) else {
                break;
            };
            ds
        } else {
            0
        };
        let next = pos
            .saturating_add(4)
            .saturating_add(v1 as u64)
            .saturating_add(hdr_size)
            .saturating_add(data_size);
        if next > avail {
            break;
        }
        pos = next;
        blocks += 1;
        if htype == 5 {
            return ok_outcome(
                pos,
                ValidationLevel::Validated,
                spec.extension,
                spec.name,
                spec.category,
            );
        }
    }
    invalid(spec)
}

fn read_rar5_vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (idx, &b) in bytes.iter().take(10).enumerate() {
        val |= u64::from(b & 0x7F) << (idx * 7);
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
    }
    None
}

pub(super) fn validate_zstd(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 10 || &initial[0..4] != b"\x28\xB5\x2F\xFD" {
        return invalid(spec);
    }
    let fhd = initial[4];
    if (fhd & 0x08) != 0 {
        return invalid(spec);
    }
    let fcs_flag = fhd >> 6;
    let single_seg = (fhd & 0x20) != 0;
    let has_checksum = (fhd & 0x04) != 0;
    let dict_flag = fhd & 0x03;

    let mut pos = 5u64;
    if !single_seg {
        pos += 1;
    }
    pos += match dict_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    pos += match fcs_flag {
        0 => u64::from(single_seg),
        1 => 2,
        2 => 4,
        _ => 8,
    };

    let mut bhdr = [0u8; 3];
    let mut blocks = 0usize;
    while pos.saturating_add(3) <= avail && blocks < 200_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut bhdr)
            .unwrap_or(0);
        if got < 3 {
            return invalid(spec);
        }
        let raw = u32::from_le_bytes([bhdr[0], bhdr[1], bhdr[2], 0]);
        let last_block = (raw & 1) != 0;
        let btype = (raw >> 1) & 3;
        let bsize = u64::from(raw >> 3);
        if btype == 3 {
            return invalid(spec);
        }
        let disk_payload = if btype == 1 { 1 } else { bsize };
        let next = pos.saturating_add(3).saturating_add(disk_payload);
        if next > avail {
            return invalid(spec);
        }
        pos = next;
        blocks += 1;
        if last_block {
            if has_checksum {
                pos = pos.saturating_add(4);
                if pos > avail {
                    return invalid(spec);
                }
            }
            return ok_outcome(
                pos,
                ValidationLevel::Validated,
                spec.extension,
                spec.name,
                spec.category,
            );
        }
    }
    invalid(spec)
}

pub(super) fn validate_xz(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    if initial.len() < 24 || &initial[0..6] != b"\xFD7zXZ\x00" || initial[6] != 0 {
        return invalid(spec);
    }
    let expected_crc = u32::from_le_bytes([initial[8], initial[9], initial[10], initial[11]]);
    if crc32fast::hash(&initial[6..8]) != expected_crc {
        return invalid(spec);
    }

    let len = read_prefix_buf(reader, start_offset, initial, avail, MAX_EXT_PROBE, scratch);
    let data = &scratch[..len];
    let mut i = 12usize;
    while i + 12 <= data.len() {
        if &data[i + 10..i + 12] == b"YZ" && data[i + 8] == 0 {
            let fcrc = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            if crc32fast::hash(&data[i + 4..i + 10]) == fcrc {
                return ok_outcome(
                    (i + 12) as u64,
                    ValidationLevel::Validated,
                    spec.extension,
                    spec.name,
                    spec.category,
                );
            }
        }
        i += 4;
    }
    invalid(spec)
}

pub(super) fn validate_bz2(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    if initial.len() < 14
        || &initial[0..3] != b"BZh"
        || !(b'1'..=b'9').contains(&initial[3])
        || &initial[4..10] != b"\x31\x41\x59\x26\x53\x59"
    {
        return invalid(spec);
    }
    let len = read_prefix_buf(reader, start_offset, initial, avail, MAX_EXT_PROBE, scratch);
    let data = &scratch[..len];
    let eos = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
    if let Some(pos) = memmem::find(&data[10..], &eos) {
        let end = (10 + pos + 10).min(data.len()) as u64;
        return ok_outcome(
            end,
            ValidationLevel::Validated,
            spec.extension,
            spec.name,
            spec.category,
        );
    }
    invalid(spec)
}

pub(super) fn validate_lz4(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 11 || &initial[0..4] != b"\x04\x22\x4D\x18" {
        return invalid(spec);
    }
    let flg = initial[4];
    if (flg >> 6) != 1 || (flg & 0x02) != 0 {
        return invalid(spec);
    }
    let has_csize = (flg & 0x08) != 0;
    let has_dict = (flg & 0x01) != 0;
    let has_content_checksum = (flg & 0x04) != 0;
    let has_block_checksum = (flg & 0x10) != 0;

    let mut pos = 6u64;
    if has_csize {
        pos += 8;
    }
    if has_dict {
        pos += 4;
    }
    pos += 1; // Header checksum byte (HC)
    if pos + 4 > avail {
        return invalid(spec);
    }

    let mut bhdr = [0u8; 4];
    let mut blocks = 0usize;
    while pos.saturating_add(4) <= avail && blocks < 200_000 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut bhdr)
            .unwrap_or(0);
        if got < 4 {
            return invalid(spec);
        }
        let raw = u32::from_le_bytes(bhdr);
        pos += 4;
        if raw == 0 {
            if has_content_checksum {
                pos = pos.saturating_add(4);
                if pos > avail {
                    return invalid(spec);
                }
            }
            return ok_outcome(
                pos,
                ValidationLevel::Validated,
                spec.extension,
                spec.name,
                spec.category,
            );
        }
        let bsize = u64::from(raw & 0x7FFF_FFFF);
        let step = bsize.saturating_add(if has_block_checksum { 4 } else { 0 });
        if pos.saturating_add(step) > avail {
            return invalid(spec);
        }
        pos = pos.saturating_add(step);
        blocks += 1;
    }
    invalid(spec)
}

pub(super) fn validate_cab(initial: &[u8], avail: u64, spec: FormatSpec) -> ValidationOutcome {
    if initial.len() < 36 || &initial[0..8] != b"MSCF\x00\x00\x00\x00" {
        return invalid(spec);
    }
    let cb_cabinet = u64::from(u32::from_le_bytes([
        initial[8],
        initial[9],
        initial[10],
        initial[11],
    ]));
    let c_folders = u16::from_le_bytes([initial[26], initial[27]]);
    let c_files = u16::from_le_bytes([initial[28], initial[29]]);
    if cb_cabinet < 36 || cb_cabinet > avail || c_folders == 0 || c_files == 0 {
        return invalid(spec);
    }
    ok_outcome(
        cb_cabinet,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_iso9660(
    reader: &dyn ReadAt,
    start_offset: u64,
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if avail < 0x8000 + 2048 {
        return invalid(spec);
    }
    let mut pvd = [0u8; 256];
    let got = reader
        .read_exact_or_eof(start_offset.saturating_add(0x8000), &mut pvd)
        .unwrap_or(0);
    if got < 256 || pvd[0] != 1 || &pvd[1..6] != b"CD001" || pvd[6] != 1 {
        return invalid(spec);
    }
    let vol_blocks = u64::from(u32::from_le_bytes([pvd[80], pvd[81], pvd[82], pvd[83]]));
    let blk_size = u64::from(u16::from_le_bytes([pvd[128], pvd[129]]));
    if vol_blocks == 0 || !blk_size.is_power_of_two() || blk_size < 512 {
        return invalid(spec);
    }
    let total = vol_blocks.saturating_mul(blk_size);
    if total > avail {
        return invalid(spec);
    }
    ok_outcome(
        total,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_dmg(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 28 || &initial[0..6] != b"xar!\x00\x1C" {
        return invalid(spec);
    }
    let version = u16::from_be_bytes([initial[6], initial[7]]);
    let toc_comp = u64::from_be_bytes([
        initial[8],
        initial[9],
        initial[10],
        initial[11],
        initial[12],
        initial[13],
        initial[14],
        initial[15],
    ]);
    if version != 1 || toc_comp == 0 || 28u64.saturating_add(toc_comp) > avail {
        return invalid(spec);
    }
    let end = scan_bounded_payload_end(reader, start_offset, 28u64.saturating_add(toc_comp), avail);
    ok_outcome(
        end,
        ValidationLevel::Heuristic,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_vhdx(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 16 || &initial[0..8] != b"vhdxfile" || avail < spec.min_size {
        return invalid(spec);
    }
    let end = scan_bounded_payload_end(reader, start_offset, spec.min_size, avail);
    ok_outcome(
        end,
        ValidationLevel::Heuristic,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_qcow2(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 104 || &initial[0..4] != b"QFI\xFB" {
        return invalid(spec);
    }
    let version = u32::from_be_bytes([initial[4], initial[5], initial[6], initial[7]]);
    let cluster_bits = u32::from_be_bytes([initial[20], initial[21], initial[22], initial[23]]);
    if !matches!(version, 2 | 3) || !(9..=21).contains(&cluster_bits) {
        return invalid(spec);
    }
    let l1_size = u64::from(u32::from_be_bytes([
        initial[36],
        initial[37],
        initial[38],
        initial[39],
    ]));
    let l1_off = u64::from_be_bytes([
        initial[40],
        initial[41],
        initial[42],
        initial[43],
        initial[44],
        initial[45],
        initial[46],
        initial[47],
    ]);
    let ref_off = u64::from_be_bytes([
        initial[48],
        initial[49],
        initial[50],
        initial[51],
        initial[52],
        initial[53],
        initial[54],
        initial[55],
    ]);
    let min_end = l1_off
        .saturating_add(l1_size.saturating_mul(8))
        .max(ref_off.saturating_add(8));
    if min_end > avail {
        return invalid(spec);
    }
    let end = scan_bounded_payload_end(reader, start_offset, min_end.max(104), avail);
    ok_outcome(
        end,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_elf(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 64 || &initial[0..4] != b"\x7FELF" {
        return invalid(spec);
    }
    let class = initial[4];
    let data_enc = initial[5];
    if !matches!(class, 1 | 2) || !matches!(data_enc, 1 | 2) || initial[6] != 1 {
        return invalid(spec);
    }
    let little = data_enc == 1;
    let r_u16 = |b: &[u8]| -> u16 {
        if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        }
    };
    let r_u32 = |b: &[u8]| -> u32 {
        if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let r_u64 = |b: &[u8]| -> u64 {
        if little {
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        } else {
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
    };

    let (phoff, shoff, phentsize, phnum, shentsize, shnum) = if class == 1 {
        (
            u64::from(r_u32(&initial[28..32])),
            u64::from(r_u32(&initial[32..36])),
            u64::from(r_u16(&initial[42..44])),
            u64::from(r_u16(&initial[44..46])),
            u64::from(r_u16(&initial[46..48])),
            u64::from(r_u16(&initial[48..50])),
        )
    } else {
        (
            r_u64(&initial[32..40]),
            r_u64(&initial[40..48]),
            u64::from(r_u16(&initial[54..56])),
            u64::from(r_u16(&initial[56..58])),
            u64::from(r_u16(&initial[58..60])),
            u64::from(r_u16(&initial[60..62])),
        )
    };

    let mut max_end = if class == 1 { 52u64 } else { 64u64 };
    if phnum > 0 && phoff > 0 {
        max_end = max_end.max(phoff.saturating_add(phnum.saturating_mul(phentsize)));
    }
    if shnum > 0 && shoff > 0 {
        max_end = max_end.max(shoff.saturating_add(shnum.saturating_mul(shentsize)));
    }

    // Walk section headers to include PROGBITS / payload end when present.
    if shnum > 0 && shnum <= 256 && shentsize >= 40 && shoff > 0 {
        let mut sh = [0u8; 64];
        let step = shentsize.min(64) as usize;
        for idx in 0..shnum {
            let off = shoff.saturating_add(idx.saturating_mul(shentsize));
            if off.saturating_add(step as u64) > avail {
                break;
            }
            if reader
                .read_exact_or_eof(start_offset.saturating_add(off), &mut sh[..step])
                .unwrap_or(0)
                == step
            {
                let sh_type = r_u32(&sh[4..8]);
                if sh_type != 8 {
                    // Not SHT_NOBITS
                    let (f_off, f_sz) = if class == 1 {
                        (u64::from(r_u32(&sh[16..20])), u64::from(r_u32(&sh[20..24])))
                    } else if step >= 40 {
                        (r_u64(&sh[24..32]), r_u64(&sh[32..40]))
                    } else {
                        (0, 0)
                    };
                    let end = f_off.saturating_add(f_sz);
                    if end <= avail {
                        max_end = max_end.max(end);
                    }
                }
            }
        }
    }

    if max_end > avail {
        return invalid(spec);
    }
    ok_outcome(
        max_end,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_pe(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 64 || &initial[0..2] != b"MZ" {
        return invalid(spec);
    }
    let pe_off = u64::from(u32::from_le_bytes([
        initial[60],
        initial[61],
        initial[62],
        initial[63],
    ]));
    if !(64..=4096).contains(&pe_off) || pe_off.saturating_add(24) > avail {
        return invalid(spec);
    }
    let mut coff = [0u8; 24];
    if reader
        .read_exact_or_eof(start_offset.saturating_add(pe_off), &mut coff)
        .unwrap_or(0)
        < 24
        || &coff[0..4] != b"PE\0\0"
    {
        return invalid(spec);
    }
    let num_sections = u64::from(u16::from_le_bytes([coff[6], coff[7]]));
    let opt_size = u64::from(u16::from_le_bytes([coff[20], coff[21]]));
    if num_sections == 0 || num_sections > 96 {
        return invalid(spec);
    }
    let sec_table = pe_off.saturating_add(24).saturating_add(opt_size);
    let mut max_end = sec_table.saturating_add(num_sections.saturating_mul(40));
    if max_end > avail {
        return invalid(spec);
    }
    let mut sec = [0u8; 40];
    for idx in 0..num_sections {
        let off = sec_table.saturating_add(idx * 40);
        if reader
            .read_exact_or_eof(start_offset.saturating_add(off), &mut sec)
            .unwrap_or(0)
            < 40
        {
            return invalid(spec);
        }
        let raw_size = u64::from(u32::from_le_bytes([sec[16], sec[17], sec[18], sec[19]]));
        let raw_ptr = u64::from(u32::from_le_bytes([sec[20], sec[21], sec[22], sec[23]]));
        if raw_size > 0 {
            let end = raw_ptr.saturating_add(raw_size);
            if end > avail {
                return invalid(spec);
            }
            max_end = max_end.max(end);
        }
    }
    ok_outcome(
        max_end,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_macho(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 32 {
        return invalid(spec);
    }
    let magic = &initial[0..4];
    if magic == b"\xCA\xFE\xBA\xBE" {
        let nfat = u64::from(u32::from_be_bytes([
            initial[4], initial[5], initial[6], initial[7],
        ]));
        if nfat == 0 || nfat > 16 || 8 + nfat * 20 > avail {
            return invalid(spec);
        }
        let mut max_end = 8 + nfat * 20;
        let mut arch = [0u8; 20];
        for i in 0..nfat {
            if reader
                .read_exact_or_eof(start_offset + 8 + i * 20, &mut arch)
                .unwrap_or(0)
                < 20
            {
                return invalid(spec);
            }
            let off = u64::from(u32::from_be_bytes([arch[8], arch[9], arch[10], arch[11]]));
            let sz = u64::from(u32::from_be_bytes([arch[12], arch[13], arch[14], arch[15]]));
            let end = off.saturating_add(sz);
            if end > avail {
                return invalid(spec);
            }
            max_end = max_end.max(end);
        }
        return ok_outcome(
            max_end,
            ValidationLevel::Validated,
            spec.extension,
            spec.name,
            spec.category,
        );
    }

    let (is_64, little) = match magic {
        b"\xFE\xED\xFA\xCE" => (false, false),
        b"\xCE\xFA\xED\xFE" => (false, true),
        b"\xFE\xED\xFA\xCF" => (true, false),
        b"\xCF\xFA\xED\xFE" => (true, true),
        _ => return invalid(spec),
    };
    let r_u32 = |b: &[u8]| -> u32 {
        if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let r_u64 = |b: &[u8]| -> u64 {
        if little {
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        } else {
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
    };

    let ncmds = r_u32(&initial[16..20]);
    let sizeofcmds = u64::from(r_u32(&initial[20..24]));
    let hdr_len = if is_64 { 32u64 } else { 28u64 };
    if ncmds == 0 || ncmds > 512 || hdr_len.saturating_add(sizeofcmds) > avail {
        return invalid(spec);
    }

    let mut pos = hdr_len;
    let mut max_end = hdr_len.saturating_add(sizeofcmds);
    let mut lc = [0u8; 64];
    for _ in 0..ncmds {
        if pos.saturating_add(8) > avail {
            return invalid(spec);
        }
        if reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut lc[..8])
            .unwrap_or(0)
            < 8
        {
            return invalid(spec);
        }
        let cmd = r_u32(&lc[0..4]);
        let cmdsize = u64::from(r_u32(&lc[4..8]));
        if cmdsize < 8 || pos.saturating_add(cmdsize) > avail {
            return invalid(spec);
        }
        if cmd == 0x1 && cmdsize >= 48 {
            // LC_SEGMENT
            if reader
                .read_exact_or_eof(start_offset.saturating_add(pos), &mut lc[..48])
                .unwrap_or(0)
                == 48
            {
                let foff = u64::from(r_u32(&lc[32..36]));
                let fsz = u64::from(r_u32(&lc[36..40]));
                max_end = max_end.max(foff.saturating_add(fsz));
            }
        } else if cmd == 0x19 && cmdsize >= 64 {
            // LC_SEGMENT_64
            if reader
                .read_exact_or_eof(start_offset.saturating_add(pos), &mut lc[..64])
                .unwrap_or(0)
                == 64
            {
                let foff = r_u64(&lc[40..48]);
                let fsz = r_u64(&lc[48..56]);
                max_end = max_end.max(foff.saturating_add(fsz));
            }
        }
        pos += cmdsize;
    }

    if max_end > avail {
        return invalid(spec);
    }
    ok_outcome(
        max_end,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_wasm(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 8 || &initial[0..8] != b"\x00asm\x01\x00\x00\x00" {
        return invalid(spec);
    }
    let mut pos = 8u64;
    let mut buf = [0u8; 8];
    let mut sections = 0usize;
    while pos < avail && sections < 1024 {
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut buf)
            .unwrap_or(0);
        if got < 2 {
            break;
        }
        let sec_id = buf[0];
        if sec_id > 12 {
            break;
        }
        let Some((sec_len, leb_len)) = decode_uleb128(&buf[1..got]) else {
            break;
        };
        let next = pos
            .saturating_add(1)
            .saturating_add(leb_len as u64)
            .saturating_add(sec_len);
        if next > avail {
            break;
        }
        pos = next;
        sections += 1;
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

fn decode_uleb128(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (idx, &b) in bytes.iter().take(5).enumerate() {
        val |= u64::from(b & 0x7F) << (idx * 7);
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
    }
    None
}

pub(super) fn validate_parquet(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
    scratch: &mut Vec<u8>,
) -> ValidationOutcome {
    if initial.len() < 12 || &initial[0..4] != b"PAR1" {
        return invalid(spec);
    }
    let len = read_prefix_buf(reader, start_offset, initial, avail, MAX_EXT_PROBE, scratch);
    let data = &scratch[..len];
    for rel_i in memmem::find_iter(&data[8..], b"PAR1") {
        let i = 8 + rel_i;
        let meta_len =
            u32::from_le_bytes([data[i - 4], data[i - 3], data[i - 2], data[i - 1]]) as usize;
        if meta_len > 0 && meta_len <= i - 8 {
            return ok_outcome(
                (i + 4) as u64,
                ValidationLevel::Validated,
                spec.extension,
                spec.name,
                spec.category,
            );
        }
    }
    invalid(spec)
}

pub(super) fn validate_pcap(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 24 {
        return invalid(spec);
    }
    let little = match &initial[0..4] {
        b"\xD4\xC3\xB2\xA1" | b"\x4D\x3C\xB2\xA1" => true,
        b"\xA1\xB2\xC3\xD4" | b"\xA1\xB2\x3C\x4D" => false,
        _ => return invalid(spec),
    };
    let r_u16 = |b: &[u8]| -> u16 {
        if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        }
    };
    let r_u32 = |b: &[u8]| -> u32 {
        if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let major = r_u16(&initial[4..6]);
    let minor = r_u16(&initial[6..8]);
    let snaplen = r_u32(&initial[16..20]);
    if major != 2 || minor != 4 || snaplen == 0 {
        return invalid(spec);
    }

    let mut pos = 24u64;
    let mut rec = [0u8; 16];
    let mut pkts = 0usize;
    while pos.saturating_add(16) <= avail && pkts < 200_000 {
        if reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut rec)
            .unwrap_or(0)
            < 16
        {
            break;
        }
        let incl = u64::from(r_u32(&rec[8..12]));
        let orig = u64::from(r_u32(&rec[12..16]));
        if incl == 0 || incl > u64::from(snaplen) || incl > orig || pos + 16 + incl > avail {
            break;
        }
        pos += 16 + incl;
        pkts += 1;
    }
    if pkts == 0 {
        return invalid(spec);
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_pcapng(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 28 || &initial[0..4] != b"\x0A\x0D\x0D\x0A" {
        return invalid(spec);
    }
    let little = match &initial[8..12] {
        b"\x4D\x3C\x2B\x1A" => true,
        b"\x1A\x2B\x3C\x4D" => false,
        _ => return invalid(spec),
    };
    let r_u32 = |b: &[u8]| -> u32 {
        if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let mut pos = 0u64;
    let mut hdr = [0u8; 8];
    let mut trl = [0u8; 4];
    let mut blocks = 0usize;
    while pos.saturating_add(12) <= avail && blocks < 200_000 {
        if reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut hdr)
            .unwrap_or(0)
            < 8
        {
            break;
        }
        let blen = u64::from(r_u32(&hdr[4..8]));
        if blen < 12 || (blen & 3) != 0 || pos.saturating_add(blen) > avail {
            break;
        }
        if reader
            .read_exact_or_eof(start_offset.saturating_add(pos + blen - 4), &mut trl)
            .unwrap_or(0)
            < 4
            || u64::from(r_u32(&trl)) != blen
        {
            break;
        }
        pos += blen;
        blocks += 1;
    }
    if blocks == 0 {
        return invalid(spec);
    }
    ok_outcome(
        pos,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

pub(super) fn validate_kdbx(
    reader: &dyn ReadAt,
    start_offset: u64,
    initial: &[u8],
    avail: u64,
    spec: FormatSpec,
) -> ValidationOutcome {
    if initial.len() < 16 || &initial[0..8] != b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5" {
        return invalid(spec);
    }
    let version_major = u16::from_le_bytes([initial[10], initial[11]]);
    if !matches!(version_major, 3 | 4) {
        return invalid(spec);
    }
    let mut pos = 12usize;
    let mut saw_end = false;
    let mut fields = 0usize;
    while pos < initial.len() && fields < 64 {
        let fid = initial[pos];
        pos += 1;
        let flen = if version_major >= 4 {
            if pos + 4 > initial.len() {
                break;
            }
            let l = u32::from_le_bytes([
                initial[pos],
                initial[pos + 1],
                initial[pos + 2],
                initial[pos + 3],
            ]) as usize;
            pos += 4;
            l
        } else {
            if pos + 2 > initial.len() {
                break;
            }
            let l = u16::from_le_bytes([initial[pos], initial[pos + 1]]) as usize;
            pos += 2;
            l
        };
        if pos.saturating_add(flen) > initial.len() {
            break;
        }
        pos += flen;
        fields += 1;
        if fid == 0 {
            saw_end = true;
            break;
        }
    }
    if !saw_end {
        return invalid(spec);
    }
    let end = scan_bounded_payload_end(reader, start_offset, pos as u64, avail);
    ok_outcome(
        end,
        ValidationLevel::Validated,
        spec.extension,
        spec.name,
        spec.category,
    )
}

fn scan_bounded_payload_end_buf(
    reader: &mut BufferedReadAt<'_, '_>,
    start_offset: u64,
    payload_start: u64,
    avail: u64,
) -> u64 {
    let limit = avail.min(MAX_EXT_PROBE);
    if payload_start >= limit {
        return payload_start.min(avail);
    }
    let mut pos = payload_start;
    let mut buf = [0u8; 4096];
    let mut zero_run = 0usize;
    let mut last_nonzero = payload_start;
    while pos < limit {
        let step = usize::try_from((limit - pos).min(buf.len() as u64)).unwrap_or(buf.len());
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut buf[..step])
            .unwrap_or(0);
        if got == 0 {
            break;
        }
        for (idx, &b) in buf[..got].iter().enumerate() {
            if b == 0 {
                zero_run += 1;
                if zero_run >= 64 {
                    return last_nonzero.max(payload_start);
                }
            } else {
                zero_run = 0;
                last_nonzero = pos.saturating_add(idx as u64).saturating_add(1);
            }
        }
        pos = pos.saturating_add(got as u64);
    }
    last_nonzero.max(payload_start).min(avail)
}

/// Scans forward from `payload_start` up to `avail` (capped by `MAX_EXT_PROBE`), stopping at a
/// 64-byte zero-padding boundary so formats without explicit EOF footers do not swallow subsequent
/// files on a disk image.
fn scan_bounded_payload_end(
    reader: &dyn ReadAt,
    start_offset: u64,
    payload_start: u64,
    avail: u64,
) -> u64 {
    let limit = avail.min(MAX_EXT_PROBE);
    if payload_start >= limit {
        return payload_start.min(avail);
    }
    let mut pos = payload_start;
    let mut buf = [0u8; 4096];
    let mut zero_run = 0usize;
    let mut last_nonzero = payload_start;
    while pos < limit {
        let step = usize::try_from((limit - pos).min(buf.len() as u64)).unwrap_or(buf.len());
        let got = reader
            .read_exact_or_eof(start_offset.saturating_add(pos), &mut buf[..step])
            .unwrap_or(0);
        if got == 0 {
            break;
        }
        for (idx, &b) in buf[..got].iter().enumerate() {
            if b == 0 {
                zero_run += 1;
                if zero_run >= 64 {
                    return last_nonzero.max(payload_start);
                }
            } else {
                zero_run = 0;
                last_nonzero = pos.saturating_add(idx as u64).saturating_add(1);
            }
        }
        pos = pos.saturating_add(got as u64);
    }
    last_nonzero.max(payload_start).min(avail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carver::FormatId;
    use crate::io_engine::MemorySource;
    use tokio_util::sync::CancellationToken;

    #[test]
    fn rec16_validate_asf_huge_object_size_fails_without_overflow_or_loop() {
        let spec = FormatSpec::for_id(FormatId::Asf);
        let mut asf = vec![0u8; 64];
        asf[0..16].copy_from_slice(&[
            0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62,
            0xCE, 0x6C,
        ]);
        // Craft header_size = 64 valid, first child object at 30 with obj_size = u64::MAX - 10.
        asf[16..24].copy_from_slice(&64u64.to_le_bytes());
        asf[30 + 16..30 + 24].copy_from_slice(&(u64::MAX - 10).to_le_bytes());
        let reader = MemorySource::new(asf.clone());
        let mut scratch = vec![0u8; 4096];
        let out = validate_asf(&reader, 0, &asf, asf.len() as u64, spec, &mut scratch);
        assert_eq!(out.end, CandidateEnd::Complete(64));
    }

    #[test]
    fn rec25_validate_lz4_block_checksum_and_rtf_bin() {
        let lz4_spec = FormatSpec::for_id(FormatId::Lz4);
        // Magic 0x184D2204, FLG=0x50 (version 01 + B.Indep=0 + B.Checksum=0x10), BD=0x40, HC=0,
        // Block1: size=5 (uncompressed/compressed), 5 bytes payload + 4-byte block checksum, EndMark=0.
        let mut lz4 = Vec::new();
        lz4.extend_from_slice(b"\x04\x22\x4D\x18");
        lz4.push(0x50); // FLG: version=1, B.Checksum=1
        lz4.push(0x40); // BD
        lz4.push(0x00); // HC
        lz4.extend_from_slice(&5u32.to_le_bytes());
        lz4.extend_from_slice(b"hello");
        lz4.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // 4-byte per-block checksum
        lz4.extend_from_slice(&0u32.to_le_bytes()); // EndMark
        let reader = MemorySource::new(lz4.clone());
        let mut io_buf = vec![0u8; 4096];
        let mut buffered = BufferedReadAt::new(&reader, 0, &lz4, &mut io_buf);
        let res = validate_lz4(&mut buffered, 0, &lz4, lz4.len() as u64, lz4_spec);
        assert_eq!(res.end, CandidateEnd::Complete(lz4.len() as u64));

        // RTF with \bin followed by padding checks `\bin` parsing cleanly.
        let rtf_spec = FormatSpec::for_id(FormatId::Rtf);
        let mut rtf = Vec::from(br"{\rtf1\ansi\bin3 ");
        // Append padding so end >= rtf_spec.min_size.
        rtf.extend_from_slice(&vec![b'a'; 512]);
        rtf.push(b'}');
        let rtf_reader = MemorySource::new(rtf.clone());
        let mut scratch = vec![0u8; 4096];
        let rtf_res = validate_rtf(
            &rtf_reader,
            0,
            &rtf,
            rtf.len() as u64,
            rtf_spec,
            &mut scratch,
            &CancellationToken::new(),
        );
        assert_eq!(rtf_res.end, CandidateEnd::Complete(rtf.len() as u64));
    }
}
