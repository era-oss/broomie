//! Interactive Read-Only Hex & Structure Inspector (`O_RDONLY`).
//!
//! Provides:
//! - Jump-to-offset bounded hex/ASCII inspection (`<= 64 KiB` window)
//! - Bounded hex-pattern and ASCII/UTF-8 search across raw sources
//! - Byte-entropy sparkline (`0.0..=8.0` bits/byte) to spot encrypted/compressed vs zeroed/TRIMmed extents
//! - Structural decode overlays for MBR, GPT, NTFS MFT records, ext4 inodes/superblocks,
//!   ZIP headers, MP4/ISOBMFF boxes, and SQLite 3 headers

use serde::{Deserialize, Serialize};

use crate::drives::partition::format_hex_dump;
use crate::io_engine::ReadAt;
use crate::model::RecoveryError;

/// Maximum hex window read size (64 KiB).
pub const MAX_HEX_WINDOW_BYTES: usize = 64 * 1024;

/// Maximum scan span for a single bounded hex/ASCII search (64 MiB).
pub const MAX_HEX_SEARCH_SPAN_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum search hits returned per search call.
pub const MAX_HEX_SEARCH_HITS: usize = 256;

/// Entropy classification for a disk/file region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntropyClass {
    /// All zero bytes or `< 0.1` bits/byte (unallocated, sparse, or SSD TRIMmed).
    ZeroedTrimmed,
    /// Low-entropy structured metadata (`0.1..3.5` bits/byte).
    LowStructured,
    /// Typical UTF-8 text, source code, or CSV (`3.5..6.0` bits/byte).
    TextOrCode,
    /// Compressed archive or media payload (`6.0..7.5` bits/byte).
    CompressedOrMedia,
    /// Near-uniform high entropy (`>= 7.5` bits/byte): encrypted container or CSPRNG data.
    EncryptedOrRandom,
}

impl EntropyClass {
    /// Short human-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ZeroedTrimmed => "Zeroed/TRIM",
            Self::LowStructured => "Structured",
            Self::TextOrCode => "Text/Code",
            Self::CompressedOrMedia => "Compressed/Media",
            Self::EncryptedOrRandom => "Encrypted/Random",
        }
    }
}

/// Single bin in a byte-entropy sparkline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyBin {
    /// Start byte offset in source.
    pub offset: u64,
    /// Logical span length covered by this bin.
    pub length: u64,
    /// Shannon entropy in bits/byte (`0.0..=8.0`).
    pub shannon_entropy: f32,
    /// Classification derived from `shannon_entropy`.
    pub classification: EntropyClass,
}

/// A single decoded field inside a [`StructureOverlay`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureField {
    /// Field name.
    pub name: String,
    /// Absolute byte offset in source.
    pub offset: u64,
    /// Byte length of this field.
    pub length: usize,
    /// Decoded value string.
    pub value: String,
}

/// Decoded binary structure overlay detected at or inside the inspected hex window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureOverlay {
    /// Absolute starting byte offset of the structure.
    pub offset: u64,
    /// Byte length of the decoded header/record.
    pub length: usize,
    /// Format label (e.g. `"MBR"`, `"GPT Header"`, `"NTFS MFT Record"`, `"ext4 Inode"`, `"ZIP Header"`, `"MP4 Box"`, `"SQLite Header"`).
    pub format: String,
    /// Concise 1-line summary.
    pub summary: String,
    /// Decoded fields.
    pub fields: Vec<StructureField>,
}

/// Complete read-only inspection snapshot for a hex window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HexWindow {
    /// Total length of the inspected source.
    pub source_len: u64,
    /// Requested start offset.
    pub offset: u64,
    /// Raw bytes read.
    pub bytes: Vec<u8>,
    /// Formatted hex + ASCII dump.
    pub formatted_dump: String,
    /// Byte-entropy sparkline bins across the window (or sampled source).
    pub entropy_bins: Vec<EntropyBin>,
    /// Unicode sparkline bar (e.g. `"▁▁▃▅▇██▇"`).
    pub entropy_sparkline: String,
    /// Decoded structural overlays found in this window.
    pub overlays: Vec<StructureOverlay>,
}

/// Query specification for bounded hex or ASCII search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HexSearchQuery {
    /// Exact raw byte sequence (parsed from hex string like `"50 4B 03 04"`).
    HexBytes(Vec<u8>),
    /// ASCII / UTF-8 substring search.
    Ascii {
        text: String,
        case_insensitive: bool,
    },
}

/// A single hit returned by [`search_hex_or_ascii`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexSearchHit {
    /// Absolute byte offset of the match in the source.
    pub offset: u64,
    /// Matched byte length.
    pub length: usize,
    /// Short printable/hex context around the match.
    pub preview: String,
}

/// Computes Shannon entropy (`0.0..=8.0` bits/byte) for `bytes`.
#[must_use]
pub fn shannon_entropy_bytes(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[usize::from(b)] += 1;
    }
    let total = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = (c as f64) / total;
            h -= p * p.log2();
        }
    }
    (h as f32).clamp(0.0, 8.0)
}

/// Classifies a Shannon entropy value (`0.0..=8.0`).
#[must_use]
pub fn classify_entropy(entropy: f32) -> EntropyClass {
    if entropy < 0.1 {
        EntropyClass::ZeroedTrimmed
    } else if entropy < 3.5 {
        EntropyClass::LowStructured
    } else if entropy < 6.0 {
        EntropyClass::TextOrCode
    } else if entropy < 7.5 {
        EntropyClass::CompressedOrMedia
    } else {
        EntropyClass::EncryptedOrRandom
    }
}

/// Renders a compact Unicode block sparkline (`▁▂▃▄▅▆▇█`) from [`EntropyBin`]s.
#[must_use]
pub fn format_entropy_sparkline(bins: &[EntropyBin]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let mut out = String::with_capacity(bins.len() * 3);
    for b in bins {
        let idx = ((b.shannon_entropy / 8.0) * 7.0).round().clamp(0.0, 7.0) as usize;
        out.push(BARS[idx]);
    }
    out
}

/// Computes a bounded `num_bins` (`1..=64`) byte-entropy sparkline across `[start_offset, start_offset + span_bytes)`.
///
/// Samples up to 4 KiB per bin so even multi-terabyte block devices return in milliseconds.
pub fn compute_entropy_sparkline(
    reader: &dyn ReadAt,
    start_offset: u64,
    span_bytes: u64,
    num_bins: usize,
) -> Result<Vec<EntropyBin>, RecoveryError> {
    let total_len = reader.len()?;
    if start_offset >= total_len || span_bytes == 0 {
        return Ok(Vec::new());
    }
    let eff_span = span_bytes.min(total_len - start_offset);
    let bins_n = num_bins
        .clamp(1, 64)
        .min(usize::try_from(eff_span).unwrap_or(64));
    let bin_len = (eff_span / bins_n as u64).max(1);
    let sample_cap = usize::try_from(bin_len.min(4096)).unwrap_or(4096);
    let mut buf = vec![0u8; sample_cap];
    let mut out = Vec::with_capacity(bins_n);

    for i in 0..bins_n {
        let off = start_offset.saturating_add((i as u64).saturating_mul(bin_len));
        let rem = start_offset.saturating_add(eff_span).saturating_sub(off);
        let len = if i + 1 == bins_n {
            rem
        } else {
            bin_len.min(rem)
        };
        let read_n = usize::try_from(len.min(sample_cap as u64)).unwrap_or(sample_cap);
        let got = reader.read_exact_or_eof(off, &mut buf[..read_n])?;
        let ent = shannon_entropy_bytes(&buf[..got]);
        out.push(EntropyBin {
            offset: off,
            length: len,
            shannon_entropy: ent,
            classification: classify_entropy(ent),
        });
    }
    Ok(out)
}

/// Reads a bounded hex window at `offset`, computes its entropy sparkline, and decodes any
/// recognized binary structures (MBR, GPT, NTFS MFT, ext4 inode/superblock, ZIP, MP4, SQLite).
pub fn inspect_hex_window(
    reader: &dyn ReadAt,
    offset: u64,
    window_len: usize,
) -> Result<HexWindow, RecoveryError> {
    let source_len = reader.len()?;
    let capped_len = window_len.clamp(16, MAX_HEX_WINDOW_BYTES);
    let mut bytes = vec![0u8; capped_len];
    let got = if offset < source_len {
        reader.read_exact_or_eof(offset, &mut bytes)?
    } else {
        0
    };
    bytes.truncate(got);

    let formatted_dump = format_hex_dump(&bytes, offset);
    let overlays = decode_structure_overlays(&bytes, offset);

    // Compute 32-bin entropy sparkline over the inspected window (or whole file if larger).
    let spark_bins = if bytes.len() >= 64 {
        let count = 32usize.min(bytes.len() / 2).max(1);
        let chunk_sz = (bytes.len() / count).max(1);
        let mut bins = Vec::with_capacity(count);
        for i in 0..count {
            let s = i * chunk_sz;
            let e = if i + 1 == count {
                bytes.len()
            } else {
                (s + chunk_sz).min(bytes.len())
            };
            let ent = shannon_entropy_bytes(&bytes[s..e]);
            bins.push(EntropyBin {
                offset: offset.saturating_add(s as u64),
                length: (e - s) as u64,
                shannon_entropy: ent,
                classification: classify_entropy(ent),
            });
        }
        bins
    } else if !bytes.is_empty() {
        let ent = shannon_entropy_bytes(&bytes);
        vec![EntropyBin {
            offset,
            length: bytes.len() as u64,
            shannon_entropy: ent,
            classification: classify_entropy(ent),
        }]
    } else {
        Vec::new()
    };

    let entropy_sparkline = format_entropy_sparkline(&spark_bins);
    Ok(HexWindow {
        source_len,
        offset,
        bytes,
        formatted_dump,
        entropy_bins: spark_bins,
        entropy_sparkline,
        overlays,
    })
}

/// Parses a hex byte pattern string such as `"50 4B 03 04"`, `"0x504b0304"`, or `"ff:d8:ff"`.
pub fn parse_hex_pattern(raw: &str) -> Result<Vec<u8>, RecoveryError> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | ':' | '-' | '_'))
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) || cleaned.len() > 512 {
        return Err(RecoveryError::InvalidFormat(
            "hex pattern must be a non-empty even-length hex byte sequence (<= 256 bytes)"
                .to_string(),
        ));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for chunk in cleaned.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| RecoveryError::InvalidFormat("non-ASCII hex pattern".to_string()))?;
        let byte = u8::from_str_radix(s, 16)
            .map_err(|_| RecoveryError::InvalidFormat(format!("invalid hex byte '{s}'")))?;
        out.push(byte);
    }
    Ok(out)
}

/// Performs a bounded read-only hex or ASCII search over `reader` starting at `start_offset`.
pub fn search_hex_or_ascii(
    reader: &dyn ReadAt,
    query: &HexSearchQuery,
    start_offset: u64,
    max_scan_bytes: u64,
    max_hits: usize,
) -> Result<Vec<HexSearchHit>, RecoveryError> {
    let total = reader.len()?;
    if start_offset >= total {
        return Ok(Vec::new());
    }
    let (needle, case_insensitive) = match query {
        HexSearchQuery::HexBytes(b) => (b.clone(), false),
        HexSearchQuery::Ascii {
            text,
            case_insensitive,
        } => {
            if *case_insensitive {
                (text.to_ascii_lowercase().into_bytes(), true)
            } else {
                (text.as_bytes().to_vec(), false)
            }
        }
    };
    if needle.is_empty() || needle.len() > 256 {
        return Err(RecoveryError::InvalidFormat(
            "search query must be 1..=256 bytes".to_string(),
        ));
    }

    let limit_hits = max_hits.clamp(1, MAX_HEX_SEARCH_HITS);
    let scan_end = start_offset
        .saturating_add(max_scan_bytes.min(MAX_HEX_SEARCH_SPAN_BYTES))
        .min(total);
    let chunk_sz = 256 * 1024usize;
    let overlap = needle.len().saturating_sub(1);
    let mut buf = vec![0u8; chunk_sz];
    let mut hits = Vec::new();
    let mut cursor = start_offset;

    while cursor < scan_end && hits.len() < limit_hits {
        let want = usize::try_from((scan_end - cursor).min(chunk_sz as u64)).unwrap_or(chunk_sz);
        let got = reader.read_exact_or_eof(cursor, &mut buf[..want])?;
        if got < needle.len() {
            break;
        }
        let hay = &buf[..got];
        let mut pos = 0usize;
        while pos + needle.len() <= got && hits.len() < limit_hits {
            let matched = if case_insensitive {
                hay[pos..pos + needle.len()]
                    .iter()
                    .zip(needle.iter())
                    .all(|(&a, &b)| a.to_ascii_lowercase() == b)
            } else if let Some(rel) = memchr::memchr(needle[0], &hay[pos..]) {
                pos += rel;
                if pos + needle.len() > got {
                    break;
                }
                &hay[pos..pos + needle.len()] == needle.as_slice()
            } else {
                break;
            };

            if matched {
                let ctx_start = pos.saturating_sub(8);
                let ctx_end = (pos + needle.len() + 16).min(got);
                let preview: String = hay[ctx_start..ctx_end]
                    .iter()
                    .map(|&b| {
                        if (0x20..=0x7E).contains(&b) {
                            char::from(b)
                        } else {
                            '.'
                        }
                    })
                    .collect();
                hits.push(HexSearchHit {
                    offset: cursor.saturating_add(pos as u64),
                    length: needle.len(),
                    preview,
                });
                pos += needle.len();
            } else {
                pos += 1;
            }
        }

        if cursor + got as u64 >= scan_end {
            break;
        }
        cursor = cursor.saturating_add((got.saturating_sub(overlap)).max(1) as u64);
    }

    Ok(hits)
}

/// Decodes recognized binary structure headers at the start of `bytes` (and key embedded offsets).
#[must_use]
pub fn decode_structure_overlays(bytes: &[u8], base_offset: u64) -> Vec<StructureOverlay> {
    let mut overlays = Vec::new();
    if bytes.is_empty() {
        return overlays;
    }

    if let Some(ov) = try_decode_sqlite(bytes, base_offset) {
        overlays.push(ov);
    }
    if let Some(ov) = try_decode_gpt(bytes, base_offset) {
        overlays.push(ov);
    }
    // Check GPT at +512 when inspecting LBA 0 with a >= 1024B window.
    if bytes.len() >= 1024
        && let Some(ov) = try_decode_gpt(&bytes[512..], base_offset.saturating_add(512))
    {
        overlays.push(ov);
    }
    if let Some(ov) = try_decode_mbr(bytes, base_offset) {
        overlays.push(ov);
    }
    if let Some(ov) = try_decode_ntfs_mft(bytes, base_offset) {
        overlays.push(ov);
    }
    if let Some(ov) = try_decode_zip(bytes, base_offset) {
        overlays.push(ov);
    }
    if let Some(ov) = try_decode_mp4(bytes, base_offset) {
        overlays.push(ov);
    }
    if let Some(ov) = try_decode_ext4_superblock(bytes, base_offset) {
        overlays.push(ov);
    } else if let Some(ov) = try_decode_ext4_inode(bytes, base_offset) {
        overlays.push(ov);
    }

    overlays
}

fn try_decode_mbr(b: &[u8], base: u64) -> Option<StructureOverlay> {
    if b.len() < 512 || b[510] != 0x55 || b[511] != 0xAA {
        return None;
    }
    // Avoid misclassifying NTFS/FAT VBRs as MBR when they have OEM boot jumps + no valid MBR table.
    let mut fields = Vec::new();
    let mut active_parts = 0usize;
    for i in 0..4 {
        let e = 446 + i * 16;
        let status = b[e];
        let ptype = b[e + 4];
        let lba_start = u32::from_le_bytes([b[e + 8], b[e + 9], b[e + 10], b[e + 11]]);
        let sectors = u32::from_le_bytes([b[e + 12], b[e + 13], b[e + 14], b[e + 15]]);
        if ptype != 0 && sectors > 0 {
            active_parts += 1;
            fields.push(StructureField {
                name: format!("Partition {}", i + 1),
                offset: base + e as u64,
                length: 16,
                value: format!(
                    "type=0x{ptype:02X}, boot={}, LBA={lba_start}, sectors={sectors}",
                    if status == 0x80 { "yes" } else { "no" }
                ),
            });
        }
    }
    if active_parts == 0 {
        return None;
    }
    let disk_sig = u32::from_le_bytes([b[440], b[441], b[442], b[443]]);
    fields.insert(
        0,
        StructureField {
            name: "Disk Signature".to_string(),
            offset: base + 440,
            length: 4,
            value: format!("0x{disk_sig:08X}"),
        },
    );
    Some(StructureOverlay {
        offset: base,
        length: 512,
        format: "MBR".to_string(),
        summary: format!("Master Boot Record ({active_parts} partition entries, sig 0x55AA)"),
        fields,
    })
}

fn try_decode_gpt(b: &[u8], base: u64) -> Option<StructureOverlay> {
    if b.len() < 92 || &b[0..8] != b"EFI PART" {
        return None;
    }
    let rev = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    let hdr_sz = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
    let crc = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
    let cur_lba = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
    let bak_lba = u64::from_le_bytes([b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39]]);
    let first_lba = u64::from_le_bytes([b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47]]);
    let last_lba = u64::from_le_bytes([b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55]]);
    let num_entries = u32::from_le_bytes([b[80], b[81], b[82], b[83]]);
    let entry_sz = u32::from_le_bytes([b[84], b[85], b[86], b[87]]);
    Some(StructureOverlay {
        offset: base,
        length: (hdr_sz as usize).clamp(92, 512),
        format: "GPT Header".to_string(),
        summary: format!(
            "EFI PART rev 0x{rev:08X}, {num_entries}×{entry_sz}B entries, usable LBA {first_lba}..{last_lba}"
        ),
        fields: vec![
            StructureField {
                name: "Signature".to_string(),
                offset: base,
                length: 8,
                value: "EFI PART".to_string(),
            },
            StructureField {
                name: "Header CRC32".to_string(),
                offset: base + 16,
                length: 4,
                value: format!("0x{crc:08X}"),
            },
            StructureField {
                name: "Current / Backup LBA".to_string(),
                offset: base + 24,
                length: 16,
                value: format!("{cur_lba} / {bak_lba}"),
            },
            StructureField {
                name: "Partition Entries".to_string(),
                offset: base + 80,
                length: 8,
                value: format!("{num_entries} entries × {entry_sz} bytes"),
            },
        ],
    })
}

fn try_decode_ntfs_mft(b: &[u8], base: u64) -> Option<StructureOverlay> {
    if b.len() < 48 || (&b[0..4] != b"FILE" && &b[0..4] != b"BAAD") {
        return None;
    }
    let usa_off = u16::from_le_bytes([b[4], b[5]]);
    let seq = u16::from_le_bytes([b[16], b[17]]);
    let links = u16::from_le_bytes([b[18], b[19]]);
    let first_attr = u16::from_le_bytes([b[20], b[21]]);
    let flags = u16::from_le_bytes([b[22], b[23]]);
    let used_sz = u32::from_le_bytes([b[24], b[25], b[26], b[27]]);
    let alloc_sz = u32::from_le_bytes([b[28], b[29], b[30], b[31]]);
    if !(42..=1024).contains(&first_attr) || !(512..=4096).contains(&alloc_sz) {
        return None;
    }
    let in_use = (flags & 0x01) != 0;
    let is_dir = (flags & 0x02) != 0;
    let mut fields = vec![
        StructureField {
            name: "Magic".to_string(),
            offset: base,
            length: 4,
            value: String::from_utf8_lossy(&b[0..4]).into_owned(),
        },
        StructureField {
            name: "Flags".to_string(),
            offset: base + 22,
            length: 2,
            value: format!(
                "0x{flags:04X} ({}, {})",
                if in_use { "in-use" } else { "deleted" },
                if is_dir { "directory" } else { "file" }
            ),
        },
        StructureField {
            name: "Sequence / Links / USA".to_string(),
            offset: base + 16,
            length: 4,
            value: format!("seq={seq}, links={links}, usa_off={usa_off}"),
        },
        StructureField {
            name: "Record Size".to_string(),
            offset: base + 24,
            length: 8,
            value: format!("used={used_sz}B / alloc={alloc_sz}B"),
        },
    ];

    // Walk MFT attributes inside the buffer
    let mut apos = usize::from(first_attr);
    let mut attr_names = Vec::new();
    while apos + 8 <= b.len().min(alloc_sz as usize) {
        let atype = u32::from_le_bytes([b[apos], b[apos + 1], b[apos + 2], b[apos + 3]]);
        if atype == 0xFFFF_FFFF {
            break;
        }
        let alen =
            u32::from_le_bytes([b[apos + 4], b[apos + 5], b[apos + 6], b[apos + 7]]) as usize;
        if alen < 8 || apos + alen > b.len() {
            break;
        }
        let aname = match atype {
            0x10 => "$STANDARD_INFORMATION",
            0x20 => "$ATTRIBUTE_LIST",
            0x30 => "$FILE_NAME",
            0x80 => "$DATA",
            0x90 => "$INDEX_ROOT",
            0xA0 => "$INDEX_ALLOCATION",
            0xB0 => "$BITMAP",
            _ => "$ATTR",
        };
        attr_names.push(format!("{aname}(0x{atype:02X}, {alen}B)"));
        apos += alen;
    }
    if !attr_names.is_empty() {
        fields.push(StructureField {
            name: "Attributes".to_string(),
            offset: base + u64::from(first_attr),
            length: apos.saturating_sub(usize::from(first_attr)),
            value: attr_names.join(", "),
        });
    }

    Some(StructureOverlay {
        offset: base,
        length: (alloc_sz as usize).min(b.len()),
        format: "NTFS MFT Record".to_string(),
        summary: format!(
            "NTFS MFT ({}, {}, {} attrs)",
            if in_use { "in-use" } else { "deleted" },
            if is_dir { "dir" } else { "file" },
            attr_names.len()
        ),
        fields,
    })
}

fn try_decode_ext4_superblock(b: &[u8], base: u64) -> Option<StructureOverlay> {
    // ext2/3/4 superblock sits either at +0 (when offset == 1024) or at +1024 (when offset == 0).
    let sb_rel = if b.len() >= 1024 + 0x60 && b[1024 + 0x38] == 0x53 && b[1024 + 0x39] == 0xEF {
        1024usize
    } else if b.len() >= 0x60 && b[0x38] == 0x53 && b[0x39] == 0xEF {
        0usize
    } else {
        return None;
    };
    let sb = &b[sb_rel..];
    let inodes = u32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
    let blocks = u32::from_le_bytes([sb[4], sb[5], sb[6], sb[7]]);
    let log_bs = u32::from_le_bytes([sb[24], sb[25], sb[26], sb[27]]);
    if log_bs > 6 || inodes == 0 || blocks == 0 {
        return None;
    }
    let block_size = 1024u32 << log_bs;
    let abs = base.saturating_add(sb_rel as u64);
    Some(StructureOverlay {
        offset: abs,
        length: 1024.min(sb.len()),
        format: "ext4 Superblock".to_string(),
        summary: format!(
            "ext2/3/4 Superblock (magic 0xEF53, block={block_size}B, blocks={blocks})"
        ),
        fields: vec![
            StructureField {
                name: "Inodes / Blocks".to_string(),
                offset: abs,
                length: 8,
                value: format!("{inodes} inodes, {blocks} blocks"),
            },
            StructureField {
                name: "Block Size".to_string(),
                offset: abs + 24,
                length: 4,
                value: format!("{block_size} bytes"),
            },
        ],
    })
}

fn try_decode_ext4_inode(b: &[u8], base: u64) -> Option<StructureOverlay> {
    if b.len() < 128 {
        return None;
    }
    let mode = u16::from_le_bytes([b[0], b[1]]);
    let ft = mode & 0xF000;
    if !matches!(ft, 0x8000 | 0x4000 | 0xA000) {
        return None;
    }
    // Require ext4 extent tree header magic `0xF30A` at inode+40 (`i_block[0]`) + EXT4_EXTENTS_FL (0x80000)
    let flags = u32::from_le_bytes([b[32], b[33], b[34], b[35]]);
    let ext_magic = u16::from_le_bytes([b[40], b[41]]);
    if (flags & 0x80000) == 0 || ext_magic != 0xF30A {
        return None;
    }
    let uid = u16::from_le_bytes([b[2], b[3]]);
    let size_lo = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    let size_hi = u32::from_le_bytes([b[108], b[109], b[110], b[111]]);
    let size = (u64::from(size_hi) << 32) | u64::from(size_lo);
    let links = u16::from_le_bytes([b[26], b[27]]);
    let eh_entries = u16::from_le_bytes([b[42], b[43]]);
    let eh_depth = u16::from_le_bytes([b[46], b[47]]);
    let kind = match ft {
        0x8000 => "regular file",
        0x4000 => "directory",
        _ => "symlink",
    };
    Some(StructureOverlay {
        offset: base,
        length: 256.min(b.len()),
        format: "ext4 Inode".to_string(),
        summary: format!(
            "ext4 Inode ({kind}, mode 0o{mode:04o}, size={size}B, {eh_entries} extents depth {eh_depth})"
        ),
        fields: vec![
            StructureField {
                name: "Mode / UID / Links".to_string(),
                offset: base,
                length: 4,
                value: format!("0o{mode:04o} ({kind}), uid={uid}, links={links}"),
            },
            StructureField {
                name: "Size".to_string(),
                offset: base + 4,
                length: 4,
                value: format!("{size} bytes"),
            },
            StructureField {
                name: "Extent Tree".to_string(),
                offset: base + 40,
                length: 12,
                value: format!("magic=0xF30A, entries={eh_entries}, depth={eh_depth}"),
            },
        ],
    })
}

fn try_decode_zip(b: &[u8], base: u64) -> Option<StructureOverlay> {
    if b.len() < 30 || &b[0..4] != b"PK\x03\x04" {
        return None;
    }
    let method = u16::from_le_bytes([b[8], b[9]]);
    let crc = u32::from_le_bytes([b[14], b[15], b[16], b[17]]);
    let comp = u32::from_le_bytes([b[18], b[19], b[20], b[21]]);
    let uncomp = u32::from_le_bytes([b[22], b[23], b[24], b[25]]);
    let name_len = usize::from(u16::from_le_bytes([b[26], b[27]]));
    let extra_len = usize::from(u16::from_le_bytes([b[28], b[29]]));
    let name = if 30 + name_len <= b.len() {
        String::from_utf8_lossy(&b[30..30 + name_len]).into_owned()
    } else {
        "<truncated>".to_string()
    };
    let method_str = match method {
        0 => "Store",
        8 => "Deflate",
        _ => "Other",
    };
    Some(StructureOverlay {
        offset: base,
        length: (30 + name_len + extra_len).min(b.len()),
        format: "ZIP Header".to_string(),
        summary: format!("ZIP Local File Header '{name}' ({method_str}, {comp} -> {uncomp} B)"),
        fields: vec![
            StructureField {
                name: "Entry Name".to_string(),
                offset: base + 30,
                length: name_len,
                value: name,
            },
            StructureField {
                name: "Compression / CRC32".to_string(),
                offset: base + 8,
                length: 10,
                value: format!("{method_str} ({method}), CRC32=0x{crc:08X}"),
            },
            StructureField {
                name: "Sizes".to_string(),
                offset: base + 18,
                length: 8,
                value: format!("compressed={comp}B, uncompressed={uncomp}B"),
            },
        ],
    })
}

fn try_decode_mp4(b: &[u8], base: u64) -> Option<StructureOverlay> {
    if b.len() < 16 {
        return None;
    }
    let box_sz = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let fourcc = &b[4..8];
    if fourcc != b"ftyp" || !(16..=1024).contains(&box_sz) {
        return None;
    }
    let major = String::from_utf8_lossy(&b[8..12]).into_owned();
    let minor = u32::from_be_bytes([b[12], b[13], b[14], b[15]]);
    let mut brands = Vec::new();
    let end = (box_sz as usize).min(b.len());
    let mut p = 16usize;
    while p + 4 <= end && brands.len() < 12 {
        brands.push(String::from_utf8_lossy(&b[p..p + 4]).into_owned());
        p += 4;
    }
    Some(StructureOverlay {
        offset: base,
        length: end,
        format: "MP4 Header".to_string(),
        summary: format!("ISOBMFF ftyp box: major='{major}' minor={minor} ({box_sz}B)"),
        fields: vec![
            StructureField {
                name: "Major Brand".to_string(),
                offset: base + 8,
                length: 4,
                value: major,
            },
            StructureField {
                name: "Compatible Brands".to_string(),
                offset: base + 16,
                length: end.saturating_sub(16),
                value: brands.join(", "),
            },
        ],
    })
}

fn try_decode_sqlite(b: &[u8], base: u64) -> Option<StructureOverlay> {
    if b.len() < 100 || &b[0..16] != b"SQLite format 3\0" {
        return None;
    }
    let raw_ps = u16::from_be_bytes([b[16], b[17]]);
    let page_size = if raw_ps == 1 {
        65536u32
    } else {
        u32::from(raw_ps)
    };
    let write_ver = b[18];
    let read_ver = b[19];
    let pages = u32::from_be_bytes([b[28], b[29], b[30], b[31]]);
    let freelist_trunk = u32::from_be_bytes([b[32], b[33], b[34], b[35]]);
    let freelist_cnt = u32::from_be_bytes([b[36], b[37], b[38], b[39]]);
    let encoding = match u32::from_be_bytes([b[56], b[57], b[58], b[59]]) {
        2 => "UTF-16le",
        3 => "UTF-16be",
        _ => "UTF-8",
    };
    Some(StructureOverlay {
        offset: base,
        length: 100,
        format: "SQLite Header".to_string(),
        summary: format!(
            "SQLite 3 DB (page={page_size}B, pages={pages}, freelist={freelist_cnt}, {encoding})"
        ),
        fields: vec![
            StructureField {
                name: "Page Size / Count".to_string(),
                offset: base + 16,
                length: 2,
                value: format!("{page_size} bytes × {pages} pages"),
            },
            StructureField {
                name: "Journal Mode".to_string(),
                offset: base + 18,
                length: 2,
                value: if write_ver == 2 || read_ver == 2 {
                    "WAL (v2)".to_string()
                } else {
                    "Rollback (v1)".to_string()
                },
            },
            StructureField {
                name: "Freelist".to_string(),
                offset: base + 32,
                length: 8,
                value: format!("trunk={freelist_trunk}, pages={freelist_cnt}"),
            },
            StructureField {
                name: "Encoding".to_string(),
                offset: base + 56,
                length: 4,
                value: encoding.to_string(),
            },
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_engine::MemorySource;

    #[test]
    fn hex_inspector_entropy_search_and_structural_overlays() -> Result<(), RecoveryError> {
        let mut img = vec![0u8; 4096];
        // Put MBR at 0 + GPT at 512 + SQLite at 1024 + ZIP at 1536 + MP4 at 2048 + NTFS MFT at 2560 + ext4 inode at 3072
        img[446 + 4] = 0xEE;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&2048u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xAA;

        img[512..520].copy_from_slice(b"EFI PART");
        img[512 + 12..512 + 16].copy_from_slice(&92u32.to_le_bytes());
        img[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        img[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());

        img[1024..1040].copy_from_slice(b"SQLite format 3\0");
        img[1024 + 16..1024 + 18].copy_from_slice(&4096u16.to_be_bytes());
        img[1024 + 28..1024 + 32].copy_from_slice(&10u32.to_be_bytes());

        img[1536..1540].copy_from_slice(b"PK\x03\x04");
        img[1536 + 26..1536 + 28].copy_from_slice(&8u16.to_le_bytes());
        img[1536 + 30..1536 + 38].copy_from_slice(b"note.txt");

        img[2048..2052].copy_from_slice(&20u32.to_be_bytes());
        img[2052..2068].copy_from_slice(b"ftypisom\x00\x00\x02\x00mp41");

        img[2560..2564].copy_from_slice(b"FILE");
        img[2560 + 20..2560 + 22].copy_from_slice(&48u16.to_le_bytes());
        img[2560 + 22..2560 + 24].copy_from_slice(&1u16.to_le_bytes());
        img[2560 + 28..2560 + 32].copy_from_slice(&1024u32.to_le_bytes());

        img[3072..3074].copy_from_slice(&0o100644u16.to_le_bytes());
        img[3072 + 32..3072 + 36].copy_from_slice(&0x80000u32.to_le_bytes());
        img[3072 + 40..3072 + 42].copy_from_slice(&0xF30Au16.to_le_bytes());

        // High-entropy block at 3584..4096
        for (i, b) in img[3584..4096].iter_mut().enumerate() {
            *b = ((i * 73 + 19) & 0xFF) as u8;
        }

        let src = MemorySource::new(img);
        let w0 = inspect_hex_window(&src, 0, 1024)?;
        assert!(w0.overlays.iter().any(|o| o.format == "MBR"));
        assert!(w0.overlays.iter().any(|o| o.format == "GPT Header"));

        assert_eq!(
            inspect_hex_window(&src, 1024, 512)?.overlays[0].format,
            "SQLite Header"
        );
        assert_eq!(
            inspect_hex_window(&src, 1536, 512)?.overlays[0].format,
            "ZIP Header"
        );
        assert_eq!(
            inspect_hex_window(&src, 2048, 512)?.overlays[0].format,
            "MP4 Header"
        );
        assert_eq!(
            inspect_hex_window(&src, 2560, 512)?.overlays[0].format,
            "NTFS MFT Record"
        );
        assert_eq!(
            inspect_hex_window(&src, 3072, 512)?.overlays[0].format,
            "ext4 Inode"
        );

        // Search hex & ASCII
        let pat = parse_hex_pattern("50 4B 03 04")?;
        let hits = search_hex_or_ascii(&src, &HexSearchQuery::HexBytes(pat), 0, 4096, 10)?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].offset, 1536);

        let ahits = search_hex_or_ascii(
            &src,
            &HexSearchQuery::Ascii {
                text: "NOTE.TXT".to_string(),
                case_insensitive: true,
            },
            0,
            4096,
            10,
        )?;
        assert_eq!(ahits.len(), 1);
        assert_eq!(ahits[0].offset, 1566);

        // Sparkline distinguishes high entropy tail from zeroed regions
        let spark = compute_entropy_sparkline(&src, 0, 4096, 8)?;
        assert_eq!(spark.len(), 8);
        assert_eq!(spark[7].classification, EntropyClass::EncryptedOrRandom);
        Ok(())
    }
}
