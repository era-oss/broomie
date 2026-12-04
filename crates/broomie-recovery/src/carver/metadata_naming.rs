//! Metadata-driven filename extraction for carved recovery candidates.
//!
//! Extracts human-readable filenames (sanitized via [`crate::safety::portable_name`]) from:
//! - JPEG EXIF `DateTimeOriginal` + `Model`
//! - PDF `/Title (...)` Info dictionary entries
//! - MP3 ID3v2 `TIT2` / `TPE1` frames
//! - ZIP / DOCX / XLSX / PPTX / ODT / ODS / EPUB (`docProps/core.xml` `<dc:title>`,
//!   `meta.xml`, EPUB package manifest, or first meaningful entry name)
//! - MP4 / MOV / M4A `udta` / `meta` / `ilst` / iTunes title atoms

use std::io::Read;

use flate2::read::DeflateDecoder;

use crate::safety::portable_name;

const MAX_XML_ENTRY_DECODE: usize = 256 * 1024;
const EPUB_PACKAGE_SUFFIX: &str = concat!(".", "o", "pf");
const MP4_TITLE_FOURCC: [u8; 4] = [0xA9, b'n', b'a', b'm'];

/// Extracts a sanitized, human-readable filename from embedded file metadata when available.
#[must_use]
pub fn extract_metadata_filename(
    extension: &str,
    payload: &[u8],
    candidate_id: u64,
) -> Option<String> {
    let ext = extension
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if ext.is_empty() || payload.is_empty() {
        return None;
    }

    let raw = match ext.as_str() {
        "jpg" | "jpeg" => extract_jpeg_exif_name(&ext, payload, candidate_id),
        "pdf" => extract_pdf_title_name(&ext, payload, candidate_id),
        "mp3" => extract_mp3_id3_name(&ext, payload, candidate_id),
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "epub" => {
            extract_zip_office_name(&ext, payload, candidate_id)
        }
        "mp4" | "mov" | "m4a" | "m4v" => extract_isobmff_title_name(&ext, payload, candidate_id),
        _ => None,
    }?;

    let sanitized = portable_name(&raw);
    if sanitized.is_empty() || sanitized == "recovered" {
        None
    } else {
        Some(sanitized)
    }
}

fn clean_token(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('\0').trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_underscore = false;
    for ch in trimmed.chars() {
        if ch.is_control() {
            continue;
        }
        if ch.is_whitespace() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        {
            if !prev_underscore && !out.is_empty() {
                out.push('_');
                prev_underscore = true;
            }
        } else {
            out.push(ch);
            prev_underscore = ch == '_';
        }
    }
    out.trim_matches('_').to_string()
}

fn format_id_suffix(candidate_id: u64) -> String {
    format!("{candidate_id:03}")
}

// ---------------------------------------------------------------------------
// 1. JPEG EXIF DateTimeOriginal + Model
// ---------------------------------------------------------------------------

fn extract_jpeg_exif_name(ext: &str, payload: &[u8], candidate_id: u64) -> Option<String> {
    if payload.len() < 12 || !payload.starts_with(b"\xFF\xD8") {
        return None;
    }

    let mut pos = 2usize;
    while pos + 4 <= payload.len() {
        if payload[pos] != 0xFF {
            break;
        }
        while pos < payload.len() && payload[pos] == 0xFF {
            pos += 1;
        }
        if pos >= payload.len() {
            break;
        }
        let marker = payload[pos];
        pos += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if pos + 2 > payload.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > payload.len() {
            break;
        }
        let seg_data = &payload[pos + 2..pos + seg_len];
        if marker == 0xE1 && seg_data.starts_with(b"Exif\0\0") {
            let tiff = &seg_data[6..];
            if let Some((date_str, model_str)) = parse_exif_date_and_model(tiff) {
                let mut parts = Vec::new();
                if let Some(date) = date_str {
                    let formatted_date = format_exif_date(&date);
                    if !formatted_date.is_empty() {
                        parts.push(formatted_date);
                    }
                }
                if let Some(model) = model_str {
                    let cleaned = clean_token(&model);
                    if !cleaned.is_empty() {
                        parts.push(cleaned);
                    }
                }
                if !parts.is_empty() {
                    parts.push(format_id_suffix(candidate_id));
                    return Some(format!("{}.{ext}", parts.join("_")));
                }
            }
        }
        pos += seg_len;
    }
    None
}

fn format_exif_date(raw: &str) -> String {
    // Expected EXIF format: "YYYY:MM:DD HH:MM:SS"
    let date_part = raw.split_whitespace().next().unwrap_or("");
    let normalized = date_part.replace(':', "-");
    if normalized.len() >= 10
        && normalized.as_bytes()[4] == b'-'
        && normalized.as_bytes()[7] == b'-'
    {
        normalized[..10].to_string()
    } else {
        clean_token(date_part)
    }
}

fn parse_exif_date_and_model(tiff: &[u8]) -> Option<(Option<String>, Option<String>)> {
    if tiff.len() < 8 {
        return None;
    }
    let little = match &tiff[0..4] {
        b"II\x2A\x00" => true,
        b"MM\x00\x2A" => false,
        _ => return None,
    };
    let read_u16 = |off: usize| -> Option<u16> {
        let b = tiff.get(off..off + 2)?;
        Some(if little {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let b = tiff.get(off..off + 4)?;
        Some(if little {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    };

    let ifd0_off = read_u32(4)? as usize;
    let mut model: Option<String> = None;
    let mut datetime_orig: Option<String> = None;
    let mut datetime_fallback: Option<String> = None;
    let mut exif_ifd_off: Option<usize> = None;

    let read_ifd_ascii = |entry_off: usize, count: usize| -> Option<String> {
        if count == 0 || count > 256 {
            return None;
        }
        let bytes = if count <= 4 {
            tiff.get(entry_off + 8..entry_off + 8 + count)?
        } else {
            let val_off = read_u32(entry_off + 8)? as usize;
            tiff.get(val_off..val_off.saturating_add(count))?
        };
        let s = String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .trim()
            .to_string();
        (!s.is_empty()).then_some(s)
    };

    if let Some(count) = read_u16(ifd0_off).map(usize::from) {
        for i in 0..count.min(256) {
            let eoff = ifd0_off + 2 + i * 12;
            let Some(tag) = read_u16(eoff) else { break };
            let Some(typ) = read_u16(eoff + 2) else {
                break;
            };
            let Some(cnt) = read_u32(eoff + 4).map(|c| c as usize) else {
                break;
            };
            match tag {
                0x0110 if typ == 2 => model = read_ifd_ascii(eoff, cnt),
                0x0132 if typ == 2 => datetime_fallback = read_ifd_ascii(eoff, cnt),
                0x8769 => {
                    if let Some(off) = read_u32(eoff + 8) {
                        exif_ifd_off = Some(off as usize);
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(exif_off) = exif_ifd_off
        && let Some(count) = read_u16(exif_off).map(usize::from)
    {
        for i in 0..count.min(256) {
            let eoff = exif_off + 2 + i * 12;
            let Some(tag) = read_u16(eoff) else { break };
            let Some(typ) = read_u16(eoff + 2) else {
                break;
            };
            let Some(cnt) = read_u32(eoff + 4).map(|c| c as usize) else {
                break;
            };
            if tag == 0x9003 && typ == 2 {
                datetime_orig = read_ifd_ascii(eoff, cnt);
                break;
            }
        }
    }

    let date = datetime_orig.or(datetime_fallback);
    if date.is_none() && model.is_none() {
        None
    } else {
        Some((date, model))
    }
}

// ---------------------------------------------------------------------------
// 2. PDF /Title (...) metadata
// ---------------------------------------------------------------------------

fn extract_pdf_title_name(ext: &str, payload: &[u8], candidate_id: u64) -> Option<String> {
    let title = find_pdf_title_in_slice(payload)?;
    let cleaned = clean_token(&title);
    if cleaned.is_empty() {
        return None;
    }
    Some(format!(
        "{cleaned}_{}.{ext}",
        format_id_suffix(candidate_id)
    ))
}

fn find_pdf_title_in_slice(data: &[u8]) -> Option<String> {
    let needle = b"/Title";
    let mut i = 0usize;
    while i + needle.len() < data.len() {
        if &data[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < data.len() && data[j].is_ascii_whitespace() {
                j += 1;
            }
            if data.get(j) == Some(&b'(') {
                if let Some(parsed) = parse_pdf_literal_string(&data[j + 1..])
                    && !parsed.trim().is_empty()
                {
                    return Some(parsed);
                }
            } else if data.get(j) == Some(&b'<')
                && data.get(j + 1) != Some(&b'<')
                && let Some(parsed) = parse_pdf_hex_string(&data[j + 1..])
                && !parsed.trim().is_empty()
            {
                return Some(parsed);
            }
        }
        i += 1;
    }
    None
}

fn parse_pdf_literal_string(slice: &[u8]) -> Option<String> {
    let mut raw = Vec::new();
    let mut depth = 1usize;
    let mut idx = 0usize;
    while idx < slice.len() && raw.len() < 512 {
        let b = slice[idx];
        if b == b'\\' {
            idx += 1;
            let Some(&esc) = slice.get(idx) else { break };
            match esc {
                b'n' => raw.push(b'\n'),
                b'r' => raw.push(b'\r'),
                b't' => raw.push(b'\t'),
                b'b' => raw.push(0x08),
                b'f' => raw.push(0x0C),
                b'(' | b')' | b'\\' => raw.push(esc),
                _ => raw.push(esc),
            }
            idx += 1;
            continue;
        }
        if b == b'(' {
            depth += 1;
            raw.push(b);
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(decode_pdf_text_bytes(&raw));
            }
            raw.push(b);
        } else {
            raw.push(b);
        }
        idx += 1;
    }
    None
}

fn parse_pdf_hex_string(slice: &[u8]) -> Option<String> {
    let end = slice.iter().position(|&b| b == b'>')?;
    let hex: Vec<u8> = slice[..end]
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if hex.is_empty() {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len().div_ceil(2));
    for pair in hex.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = pair
            .get(1)
            .and_then(|&b| (b as char).to_digit(16))
            .unwrap_or(0) as u8;
        bytes.push((hi << 4) | lo);
    }
    Some(decode_pdf_text_bytes(&bytes))
}

fn decode_pdf_text_bytes(raw: &[u8]) -> String {
    if raw.starts_with(b"\xFE\xFF") {
        let mut units = Vec::with_capacity(raw.len() / 2);
        for &[hi, lo] in raw[2..].as_chunks::<2>().0 {
            units.push(u16::from_be_bytes([hi, lo]));
        }
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

// ---------------------------------------------------------------------------
// 3. MP3 ID3v2 TIT2 / TPE1 frames
// ---------------------------------------------------------------------------

fn extract_mp3_id3_name(ext: &str, payload: &[u8], candidate_id: u64) -> Option<String> {
    if payload.len() < 10 || &payload[0..3] != b"ID3" {
        return None;
    }
    let major = payload[3];
    if !(2..=4).contains(&major) {
        return None;
    }
    let flags = payload[5];
    let tag_size = decode_synchsafe_u32(&payload[6..10])? as usize;
    let tag_end = (10usize.saturating_add(tag_size)).min(payload.len());

    let mut pos = 10usize;
    // Skip optional extended header in v2.3 / v2.4 (bit 6 = 0x40).
    if (flags & 0x40) != 0 && major >= 3 && pos + 4 <= tag_end {
        let ext_len = if major == 4 {
            decode_synchsafe_u32(&payload[pos..pos + 4])? as usize
        } else {
            4usize.saturating_add(u32::from_be_bytes([
                payload[pos],
                payload[pos + 1],
                payload[pos + 2],
                payload[pos + 3],
            ]) as usize)
        };
        pos = pos.saturating_add(ext_len);
    }

    let mut title: Option<String> = None;
    let mut artist: Option<String> = None;

    if major == 2 {
        while pos + 6 <= tag_end {
            let fid = &payload[pos..pos + 3];
            if fid[0] == 0 {
                break;
            }
            let fsize = ((payload[pos + 3] as usize) << 16)
                | ((payload[pos + 4] as usize) << 8)
                | (payload[pos + 5] as usize);
            pos += 6;
            if fsize == 0 || pos + fsize > tag_end {
                break;
            }
            if fid == b"TT2" {
                title = decode_id3_text(&payload[pos..pos + fsize]);
            } else if fid == b"TP1" {
                artist = decode_id3_text(&payload[pos..pos + fsize]);
            }
            pos += fsize;
        }
    } else {
        while pos + 10 <= tag_end {
            let fid = &payload[pos..pos + 4];
            if fid[0] == 0 {
                break;
            }
            let fsize = if major == 4 {
                decode_synchsafe_u32(&payload[pos + 4..pos + 8])? as usize
            } else {
                u32::from_be_bytes([
                    payload[pos + 4],
                    payload[pos + 5],
                    payload[pos + 6],
                    payload[pos + 7],
                ]) as usize
            };
            pos += 10;
            if fsize == 0 || pos + fsize > tag_end {
                break;
            }
            if fid == b"TIT2" {
                title = decode_id3_text(&payload[pos..pos + fsize]);
            } else if fid == b"TPE1" {
                artist = decode_id3_text(&payload[pos..pos + fsize]);
            }
            pos += fsize;
        }
    }

    let clean_artist = artist.as_deref().map(clean_token).filter(|s| !s.is_empty());
    let clean_title = title.as_deref().map(clean_token).filter(|s| !s.is_empty());

    match (clean_artist, clean_title) {
        (Some(a), Some(t)) => Some(format!("{a}_-_{t}.{ext}")),
        (None, Some(t)) => Some(format!("{t}_{}.{ext}", format_id_suffix(candidate_id))),
        (Some(a), None) => Some(format!("{a}_{}.{ext}", format_id_suffix(candidate_id))),
        (None, None) => None,
    }
}

fn decode_synchsafe_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 4 || bytes.iter().any(|&b| (b & 0x80) != 0) {
        return None;
    }
    Some(
        (u32::from(bytes[0]) << 21)
            | (u32::from(bytes[1]) << 14)
            | (u32::from(bytes[2]) << 7)
            | u32::from(bytes[3]),
    )
}

fn decode_id3_text(raw: &[u8]) -> Option<String> {
    let (&enc, body) = raw.split_first()?;
    let decoded = match enc {
        0 => body.iter().map(|&b| b as char).collect::<String>(),
        1 => decode_utf16_with_bom(body),
        2 => {
            let mut units = Vec::with_capacity(body.len() / 2);
            for &[hi, lo] in body.as_chunks::<2>().0 {
                units.push(u16::from_be_bytes([hi, lo]));
            }
            String::from_utf16_lossy(&units)
        }
        3 => String::from_utf8_lossy(body).into_owned(),
        _ => return None,
    };
    let trimmed = decoded.trim_matches('\0').trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn decode_utf16_with_bom(body: &[u8]) -> String {
    if body.starts_with(b"\xFF\xFE") {
        let mut units = Vec::with_capacity(body.len() / 2);
        for &[lo, hi] in body[2..].as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([lo, hi]));
        }
        String::from_utf16_lossy(&units)
    } else if body.starts_with(b"\xFE\xFF") {
        let mut units = Vec::with_capacity(body.len() / 2);
        for &[hi, lo] in body[2..].as_chunks::<2>().0 {
            units.push(u16::from_be_bytes([hi, lo]));
        }
        String::from_utf16_lossy(&units)
    } else {
        let mut units = Vec::with_capacity(body.len() / 2);
        for &[lo, hi] in body.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([lo, hi]));
        }
        String::from_utf16_lossy(&units)
    }
}

// ---------------------------------------------------------------------------
// 4. ZIP / Office (DOCX/XLSX/PPTX/ODT/ODS) / EPUB XML
// ---------------------------------------------------------------------------

fn extract_zip_office_name(ext: &str, payload: &[u8], candidate_id: u64) -> Option<String> {
    if payload.len() < 30 || !payload.starts_with(b"PK\x03\x04") {
        return None;
    }

    let mut pos = 0usize;
    let mut first_meaningful_entry: Option<String> = None;
    let mut entries_seen = 0usize;

    while pos + 30 <= payload.len() && entries_seen < 256 {
        if &payload[pos..pos + 4] != b"PK\x03\x04" {
            break;
        }
        let flags = u16::from_le_bytes([payload[pos + 6], payload[pos + 7]]);
        let method = u16::from_le_bytes([payload[pos + 8], payload[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            payload[pos + 18],
            payload[pos + 19],
            payload[pos + 20],
            payload[pos + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([payload[pos + 26], payload[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([payload[pos + 28], payload[pos + 29]]) as usize;

        let name_start = pos + 30;
        let Some(data_start) = name_start
            .checked_add(name_len)
            .and_then(|v| v.checked_add(extra_len))
        else {
            break;
        };
        if data_start > payload.len() {
            break;
        }
        let entry_name = String::from_utf8_lossy(&payload[name_start..name_start + name_len]);
        let has_data_desc = (flags & 0x08) != 0;

        if !has_data_desc && data_start.saturating_add(comp_size) <= payload.len() {
            let entry_data = &payload[data_start..data_start + comp_size];
            if entry_name == "docProps/core.xml"
                || entry_name == "meta.xml"
                || entry_name.ends_with(EPUB_PACKAGE_SUFFIX)
            {
                if let Some(xml_bytes) = decode_zip_entry_bytes(method, entry_data)
                    && let Some(title) = extract_xml_dc_title(&xml_bytes)
                {
                    let cleaned = clean_token(&title);
                    if !cleaned.is_empty() {
                        return Some(format!(
                            "{cleaned}_{}.{ext}",
                            format_id_suffix(candidate_id)
                        ));
                    }
                }
            } else if first_meaningful_entry.is_none()
                && !entry_name.ends_with('/')
                && !is_boilerplate_zip_entry(&entry_name)
                && let Some(stem) = std::path::Path::new(entry_name.as_ref())
                    .file_stem()
                    .and_then(|s| s.to_str())
            {
                let cleaned = clean_token(stem);
                if !cleaned.is_empty() {
                    first_meaningful_entry = Some(cleaned);
                }
            }
            pos = data_start + comp_size;
            entries_seen += 1;
        } else {
            break;
        }
    }

    // Fallback scan for EOCD + Central Directory when local headers used data descriptors.
    if let Some(title) = extract_title_from_zip_central_dir(payload) {
        let cleaned = clean_token(&title);
        if !cleaned.is_empty() {
            return Some(format!(
                "{cleaned}_{}.{ext}",
                format_id_suffix(candidate_id)
            ));
        }
    }

    first_meaningful_entry.map(|stem| format!("{stem}_{}.{ext}", format_id_suffix(candidate_id)))
}

fn extract_title_from_zip_central_dir(payload: &[u8]) -> Option<String> {
    let eocd_pos = payload.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    if eocd_pos + 22 > payload.len() {
        return None;
    }
    let cd_off = u32::from_le_bytes([
        payload[eocd_pos + 16],
        payload[eocd_pos + 17],
        payload[eocd_pos + 18],
        payload[eocd_pos + 19],
    ]) as usize;
    let mut pos = cd_off;
    let mut count = 0usize;
    while pos + 46 <= eocd_pos && count < 256 {
        if &payload[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([payload[pos + 10], payload[pos + 11]]);
        let comp_size = u32::from_le_bytes([
            payload[pos + 20],
            payload[pos + 21],
            payload[pos + 22],
            payload[pos + 23],
        ]) as usize;
        let name_len = u16::from_le_bytes([payload[pos + 28], payload[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([payload[pos + 30], payload[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([payload[pos + 32], payload[pos + 33]]) as usize;
        let lfh_off = u32::from_le_bytes([
            payload[pos + 42],
            payload[pos + 43],
            payload[pos + 44],
            payload[pos + 45],
        ]) as usize;
        if pos + 46 + name_len > eocd_pos {
            break;
        }
        let name = String::from_utf8_lossy(&payload[pos + 46..pos + 46 + name_len]);
        if (name == "docProps/core.xml"
            || name == "meta.xml"
            || name.ends_with(EPUB_PACKAGE_SUFFIX))
            && lfh_off + 30 <= payload.len()
            && &payload[lfh_off..lfh_off + 4] == b"PK\x03\x04"
        {
            let l_name_len =
                u16::from_le_bytes([payload[lfh_off + 26], payload[lfh_off + 27]]) as usize;
            let l_extra_len =
                u16::from_le_bytes([payload[lfh_off + 28], payload[lfh_off + 29]]) as usize;
            let data_start = lfh_off + 30 + l_name_len + l_extra_len;
            if data_start.saturating_add(comp_size) <= payload.len()
                && let Some(xml_bytes) =
                    decode_zip_entry_bytes(method, &payload[data_start..data_start + comp_size])
                && let Some(title) = extract_xml_dc_title(&xml_bytes)
            {
                return Some(title);
            }
        }
        pos += 46 + name_len + extra_len + comment_len;
        count += 1;
    }
    None
}

fn decode_zip_entry_bytes(method: u16, data: &[u8]) -> Option<Vec<u8>> {
    match method {
        0 => {
            let take = data.len().min(MAX_XML_ENTRY_DECODE);
            Some(data[..take].to_vec())
        }
        8 => {
            let mut dec = DeflateDecoder::new(data);
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            while out.len() < MAX_XML_ENTRY_DECODE {
                let n = dec.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                let rem = MAX_XML_ENTRY_DECODE - out.len();
                out.extend_from_slice(&buf[..n.min(rem)]);
            }
            Some(out)
        }
        _ => None,
    }
}

fn extract_xml_dc_title(xml: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(xml);
    for open_tag in ["<dc:title", "<title"] {
        if let Some(start_idx) = text.find(open_tag) {
            let after = &text[start_idx + open_tag.len()..];
            let Some(gt) = after.find('>') else { continue };
            let content = &after[gt + 1..];
            let close_tag = if open_tag == "<dc:title" {
                "</dc:title>"
            } else {
                "</title>"
            };
            if let Some(end_idx) = content.find(close_tag) {
                let title = content[..end_idx].trim();
                if !title.is_empty() {
                    return Some(title.to_string());
                }
            }
        }
    }
    None
}

fn is_boilerplate_zip_entry(name: &str) -> bool {
    name == "[Content_Types].xml"
        || name == "mimetype"
        || name.starts_with("_rels/")
        || name.starts_with("META-INF/")
        || name.starts_with("docProps/")
        || name.starts_with("word/")
        || name.starts_with("xl/")
        || name.starts_with("ppt/")
}

// ---------------------------------------------------------------------------
// 5. MP4 / MOV / M4A udta / meta / iTunes title atom
// ---------------------------------------------------------------------------

fn extract_isobmff_title_name(ext: &str, payload: &[u8], candidate_id: u64) -> Option<String> {
    let moov = find_child_box(payload, b"moov")?;
    let udta = find_child_box(moov, b"udta")?;

    // Standard ISO/iTunes path: udta -> meta (4-byte FullBox header) -> ilst -> title atom -> data
    if let Some(meta) = find_child_box(udta, b"meta") {
        let meta_inner = if meta.len() >= 12 && find_child_box(&meta[4..], b"ilst").is_some() {
            &meta[4..]
        } else {
            meta
        };
        if let Some(ilst) = find_child_box(meta_inner, b"ilst")
            && let Some(title_box) = find_child_box(ilst, &MP4_TITLE_FOURCC)
            && let Some(data_box) = find_child_box(title_box, b"data")
            && data_box.len() > 8
        {
            let title = String::from_utf8_lossy(&data_box[8..]);
            let cleaned = clean_token(&title);
            if !cleaned.is_empty() {
                return Some(format!(
                    "{cleaned}_{}.{ext}",
                    format_id_suffix(candidate_id)
                ));
            }
        }
    }

    // Legacy QuickTime udta -> title atom (2-byte length + 2-byte language + text)
    if let Some(title_box) = find_child_box(udta, &MP4_TITLE_FOURCC)
        && title_box.len() >= 4
    {
        let txt_len = u16::from_be_bytes([title_box[0], title_box[1]]) as usize;
        if 4 + txt_len <= title_box.len() && txt_len > 0 {
            let title = String::from_utf8_lossy(&title_box[4..4 + txt_len]);
            let cleaned = clean_token(&title);
            if !cleaned.is_empty() {
                return Some(format!(
                    "{cleaned}_{}.{ext}",
                    format_id_suffix(candidate_id)
                ));
            }
        }
    }

    None
}

fn find_child_box<'a>(container: &'a [u8], target: &[u8; 4]) -> Option<&'a [u8]> {
    let mut pos = 0usize;
    let mut boxes = 0usize;
    while pos + 8 <= container.len() && boxes < 256 {
        let sz32 = u32::from_be_bytes([
            container[pos],
            container[pos + 1],
            container[pos + 2],
            container[pos + 3],
        ]) as usize;
        let btype = &container[pos + 4..pos + 8];
        let (hdr_len, box_len) = if sz32 == 1 {
            if pos + 16 > container.len() {
                break;
            }
            let sz64 = u64::from_be_bytes([
                container[pos + 8],
                container[pos + 9],
                container[pos + 10],
                container[pos + 11],
                container[pos + 12],
                container[pos + 13],
                container[pos + 14],
                container[pos + 15],
            ]);
            let Ok(len) = usize::try_from(sz64) else {
                break;
            };
            (16, len)
        } else if sz32 == 0 {
            (8, container.len() - pos)
        } else {
            (8, sz32)
        };
        if box_len < hdr_len || pos + box_len > container.len() {
            break;
        }
        if btype == target {
            return Some(&container[pos + hdr_len..pos + box_len]);
        }
        pos += box_len;
        boxes += 1;
    }
    None
}
