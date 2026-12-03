//! Pure-Rust lossless file metadata inspector and scrubber (`F15a`).
//!
//! Supports:
//! - JPEG (`FF D8`): strips `APP1` (EXIF/XMP), non-ICC `APP2`, `APP3..=APP13`,
//!   non-Adobe `APP14`, `APP15`, and `COM` segments while preserving `APP0`,
//!   `APP2` `ICC_PROFILE`, `APP14` `Adobe`, `SOF*`, `DHT`, `DQT`, `DRI`, and
//!   `SOS` + entropy-coded image stream + `EOI` byte-for-byte.
//! - PNG (`89 50 4E 47 0D 0A 1A 0A`): strips `eXIf`, `tEXt`, `iTXt`, `zTXt`, and
//!   `tIME` ancillary chunks while preserving critical (`IHDR`, `PLTE`, `IDAT`,
//!   `IEND`) and color/transparency (`tRNS`, `gAMA`, `cHRM`, `sRGB`, `iCCP`,
//!   `pHYs`) chunks byte-for-byte.
//! - WebP (`RIFF....WEBP`): strips `EXIF` and `XMP ` chunks, clears `VP8X`
//!   EXIF (`0x08`) and XMP (`0x04`) flags, and updates the RIFF container size.
//! - PDF (`%PDF-`): inspects `/Author`, `/Creator`, `/Producer`, `/Title`,
//!   `/Subject`, `/Keywords`, `/CreationDate`, `/ModDate`, and `<x:xmpmeta>`
//!   packets, blanking values in-place with ASCII spaces so `xref` byte
//!   offsets remain intact.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::CleanerError;

const JPEG_SOI: [u8; 2] = [0xFF, 0xD8];
const PNG_SIG: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

const VP8X_FLAG_EXIF: u8 = 0x08;
const VP8X_FLAG_XMP: u8 = 0x04;

const PDF_INFO_KEYS: &[&str] = &[
    "/Author",
    "/Creator",
    "/Producer",
    "/Title",
    "/Subject",
    "/Keywords",
    "/CreationDate",
    "/ModDate",
];

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Detected container format for metadata inspection and scrubbing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MetadataFormat {
    Jpeg,
    Png,
    WebP,
    Pdf,
    Unknown,
}

/// A single metadata finding discovered during inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataFinding {
    pub key: String,
    pub summary: String,
    pub sensitive: bool,
}

/// Inspection summary for a file's embedded metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataReport {
    pub path: PathBuf,
    pub format: MetadataFormat,
    pub findings: Vec<MetadataFinding>,
    pub has_gps: bool,
    pub removable_bytes: u64,
    pub supported_for_scrub: bool,
}

/// Result of inspecting and optionally scrubbing embedded file metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataScrubResult {
    pub path: PathBuf,
    pub format: MetadataFormat,
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub chunks_removed: usize,
    pub dry_run: bool,
    pub scrubbed: bool,
    pub note: String,
}

struct ProcessedDocument {
    format: MetadataFormat,
    findings: Vec<MetadataFinding>,
    has_gps: bool,
    removable_bytes: u64,
    chunks_removed: usize,
    supported_for_scrub: bool,
    scrubbed_bytes: Option<Vec<u8>>,
    note: String,
}

/// Inspects embedded metadata in a regular non-symlink file without modifying it.
pub fn inspect_file_metadata(path: &Path) -> Result<FileMetadataReport, CleanerError> {
    let (_meta, data) = read_regular_file(path)?;
    let processed = process_bytes(&data, false)?;
    Ok(FileMetadataReport {
        path: path.to_path_buf(),
        format: processed.format,
        findings: processed.findings,
        has_gps: processed.has_gps,
        removable_bytes: processed.removable_bytes,
        supported_for_scrub: processed.supported_for_scrub,
    })
}

/// Losslessly scrubs embedded metadata from a regular non-symlink file.
///
/// When `dry_run` is `true`, no filesystem writes occur and `scrubbed` is `false`,
/// while `bytes_after` and `chunks_removed` reflect what scrubbing would do.
pub fn scrub_file_metadata(
    path: &Path,
    dry_run: bool,
) -> Result<MetadataScrubResult, CleanerError> {
    let (orig_meta, data) = read_regular_file(path)?;
    let bytes_before = data.len() as u64;
    let processed = process_bytes(&data, true)?;

    if !processed.supported_for_scrub {
        return Ok(MetadataScrubResult {
            path: path.to_path_buf(),
            format: processed.format,
            bytes_before,
            bytes_after: bytes_before,
            chunks_removed: 0,
            dry_run,
            scrubbed: false,
            note: processed.note,
        });
    }

    let Some(output) = processed.scrubbed_bytes else {
        return Ok(MetadataScrubResult {
            path: path.to_path_buf(),
            format: processed.format,
            bytes_before,
            bytes_after: bytes_before,
            chunks_removed: 0,
            dry_run,
            scrubbed: false,
            note: processed.note,
        });
    };

    let bytes_after = output.len() as u64;
    if processed.chunks_removed == 0 {
        return Ok(MetadataScrubResult {
            path: path.to_path_buf(),
            format: processed.format,
            bytes_before,
            bytes_after: bytes_before,
            chunks_removed: 0,
            dry_run,
            scrubbed: false,
            note: "No removable metadata found".to_string(),
        });
    }

    if dry_run {
        return Ok(MetadataScrubResult {
            path: path.to_path_buf(),
            format: processed.format,
            bytes_before,
            bytes_after,
            chunks_removed: processed.chunks_removed,
            dry_run: true,
            scrubbed: false,
            note: format!(
                "Dry-run: would remove {} metadata item(s) ({})",
                processed.chunks_removed, processed.note
            ),
        });
    }

    atomic_write_preserving_permissions(path, &output, &orig_meta)?;

    Ok(MetadataScrubResult {
        path: path.to_path_buf(),
        format: processed.format,
        bytes_before,
        bytes_after,
        chunks_removed: processed.chunks_removed,
        dry_run: false,
        scrubbed: true,
        note: processed.note,
    })
}

fn read_regular_file(path: &Path) -> Result<(fs::Metadata, Vec<u8>), CleanerError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing to inspect or scrub symlink: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(CleanerError::InvalidTarget(format!(
            "target is not a regular file: {}",
            path.display()
        )));
    }
    let data = fs::read(path)?;
    Ok((meta, data))
}

fn detect_format(data: &[u8]) -> MetadataFormat {
    if data.starts_with(&JPEG_SOI) {
        MetadataFormat::Jpeg
    } else if data.starts_with(&PNG_SIG) {
        MetadataFormat::Png
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        MetadataFormat::WebP
    } else if data.starts_with(b"%PDF-") {
        MetadataFormat::Pdf
    } else {
        MetadataFormat::Unknown
    }
}

fn process_bytes(data: &[u8], build_output: bool) -> Result<ProcessedDocument, CleanerError> {
    match detect_format(data) {
        MetadataFormat::Jpeg => process_jpeg(data, build_output),
        MetadataFormat::Png => process_png(data, build_output),
        MetadataFormat::WebP => process_webp(data, build_output),
        MetadataFormat::Pdf => process_pdf(data, build_output),
        MetadataFormat::Unknown => Ok(ProcessedDocument {
            format: MetadataFormat::Unknown,
            findings: Vec::new(),
            has_gps: false,
            removable_bytes: 0,
            chunks_removed: 0,
            supported_for_scrub: false,
            scrubbed_bytes: None,
            note: "Unsupported file format for metadata scrubbing".to_string(),
        }),
    }
}

fn process_jpeg(data: &[u8], build_output: bool) -> Result<ProcessedDocument, CleanerError> {
    if !data.starts_with(&JPEG_SOI) {
        return Err(CleanerError::InvalidTarget(
            "invalid JPEG signature".to_string(),
        ));
    }

    let mut out = if build_output {
        let mut buf = Vec::with_capacity(data.len());
        buf.extend_from_slice(&JPEG_SOI);
        Some(buf)
    } else {
        None
    };

    let mut findings = Vec::new();
    let mut has_gps = false;
    let mut removable_bytes = 0u64;
    let mut chunks_removed = 0usize;

    let mut pos = 2usize;
    while pos < data.len() {
        if data[pos] != 0xFF {
            return Err(CleanerError::InvalidTarget(format!(
                "invalid JPEG marker alignment at offset {pos}"
            )));
        }

        // Skip optional 0xFF fill bytes preceding a marker.
        while pos + 1 < data.len() && data[pos + 1] == 0xFF {
            pos += 1;
        }
        if pos + 1 >= data.len() {
            return Err(CleanerError::InvalidTarget(
                "truncated JPEG marker".to_string(),
            ));
        }

        let marker = data[pos + 1];
        if marker == 0x00 {
            return Err(CleanerError::InvalidTarget(format!(
                "unexpected stuffed byte outside entropy stream at offset {pos}"
            )));
        }

        // EOI (0xD9) or SOS (0xDA): preserve SOS + entropy stream + EOI byte-for-byte.
        if marker == 0xD9 {
            if let Some(buf) = out.as_mut() {
                buf.extend_from_slice(&data[pos..]);
            }
            break;
        }
        if marker == 0xDA {
            if let Some(buf) = out.as_mut() {
                buf.extend_from_slice(&data[pos..]);
            }
            break;
        }

        // Standalone markers without length field (TEM, RST0..RST7, SOI).
        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            if let Some(buf) = out.as_mut() {
                buf.extend_from_slice(&data[pos..pos + 2]);
            }
            pos += 2;
            continue;
        }

        if pos + 4 > data.len() {
            return Err(CleanerError::InvalidTarget(
                "truncated JPEG marker length".to_string(),
            ));
        }
        let seg_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        if seg_len < 2 || pos + 2 + seg_len > data.len() {
            return Err(CleanerError::InvalidTarget(format!(
                "invalid JPEG segment length {seg_len} at offset {pos}"
            )));
        }

        let total_seg_len = 2 + seg_len;
        let payload = &data[pos + 4..pos + total_seg_len];

        let strip = match marker {
            0xE1 => {
                inspect_jpeg_app1(payload, &mut findings, &mut has_gps);
                true
            }
            0xE2 => {
                if payload.starts_with(b"ICC_PROFILE\0") {
                    false
                } else {
                    findings.push(MetadataFinding {
                        key: "JPEG APP2".to_string(),
                        summary: format!("Non-ICC APP2 segment ({} bytes)", payload.len()),
                        sensitive: false,
                    });
                    true
                }
            }
            0xE3..=0xED | 0xEF => {
                let app_num = marker - 0xE0;
                let sensitive = matches!(app_num, 12 | 13);
                findings.push(MetadataFinding {
                    key: format!("JPEG APP{app_num}"),
                    summary: describe_jpeg_app(app_num, payload),
                    sensitive,
                });
                true
            }
            0xEE => {
                if payload.starts_with(b"Adobe") {
                    false
                } else {
                    findings.push(MetadataFinding {
                        key: "JPEG APP14".to_string(),
                        summary: format!("Non-Adobe APP14 segment ({} bytes)", payload.len()),
                        sensitive: false,
                    });
                    true
                }
            }
            0xFE => {
                let text = sanitize_preview(&String::from_utf8_lossy(payload), 80);
                findings.push(MetadataFinding {
                    key: "JPEG COM".to_string(),
                    summary: if text.is_empty() {
                        format!("Comment segment ({} bytes)", payload.len())
                    } else {
                        format!("Comment: {text}")
                    },
                    sensitive: true,
                });
                true
            }
            _ => false,
        };

        if strip {
            chunks_removed += 1;
            removable_bytes = removable_bytes.saturating_add(total_seg_len as u64);
        } else if let Some(buf) = out.as_mut() {
            buf.extend_from_slice(&data[pos..pos + total_seg_len]);
        }

        pos += total_seg_len;
    }

    Ok(ProcessedDocument {
        format: MetadataFormat::Jpeg,
        findings,
        has_gps,
        removable_bytes,
        chunks_removed,
        supported_for_scrub: true,
        scrubbed_bytes: out,
        note: format!("Removed {chunks_removed} JPEG metadata segment(s)"),
    })
}

fn describe_jpeg_app(app_num: u8, payload: &[u8]) -> String {
    if app_num == 13 && payload.starts_with(b"Photoshop 3.0\0") {
        format!("Photoshop / IPTC IRB metadata ({} bytes)", payload.len())
    } else if app_num == 12 {
        format!("Picture Info / Ducky metadata ({} bytes)", payload.len())
    } else {
        format!("APP{app_num} metadata segment ({} bytes)", payload.len())
    }
}

fn inspect_jpeg_app1(payload: &[u8], findings: &mut Vec<MetadataFinding>, has_gps: &mut bool) {
    if let Some(tiff) = payload.strip_prefix(b"Exif\0\0") {
        let mut parsed_any = false;
        parse_tiff_exif(tiff, "EXIF", findings, has_gps, &mut parsed_any);
        if !parsed_any {
            findings.push(MetadataFinding {
                key: "JPEG APP1/EXIF".to_string(),
                summary: format!("EXIF segment ({} bytes)", payload.len()),
                sensitive: true,
            });
        }
    } else if let Some(xmp_raw) = payload.strip_prefix(b"http://ns.adobe.com/xap/1.0/\0") {
        let xmp_text = String::from_utf8_lossy(xmp_raw);
        let xmp_has_gps = text_mentions_gps(&xmp_text);
        if xmp_has_gps {
            *has_gps = true;
        }
        findings.push(MetadataFinding {
            key: "JPEG APP1/XMP".to_string(),
            summary: if xmp_has_gps {
                format!("XMP packet with GPS tags ({} bytes)", xmp_raw.len())
            } else {
                format!("XMP packet ({} bytes)", xmp_raw.len())
            },
            sensitive: true,
        });
    } else {
        findings.push(MetadataFinding {
            key: "JPEG APP1".to_string(),
            summary: format!("APP1 metadata segment ({} bytes)", payload.len()),
            sensitive: true,
        });
    }
}

fn process_png(data: &[u8], build_output: bool) -> Result<ProcessedDocument, CleanerError> {
    if !data.starts_with(&PNG_SIG) {
        return Err(CleanerError::InvalidTarget(
            "invalid PNG signature".to_string(),
        ));
    }

    let mut out = if build_output {
        let mut buf = Vec::with_capacity(data.len());
        buf.extend_from_slice(&PNG_SIG);
        Some(buf)
    } else {
        None
    };

    let mut findings = Vec::new();
    let mut has_gps = false;
    let mut removable_bytes = 0u64;
    let mut chunks_removed = 0usize;
    let mut seen_ihdr = false;
    let mut seen_iend = false;

    let mut pos = PNG_SIG.len();
    while pos < data.len() {
        if pos + 12 > data.len() {
            return Err(CleanerError::InvalidTarget(
                "truncated PNG chunk header".to_string(),
            ));
        }
        let chunk_len =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let chunk_type = &data[pos + 4..pos + 8];
        let Some(total_len) = 12usize.checked_add(chunk_len) else {
            return Err(CleanerError::InvalidTarget(
                "PNG chunk length overflow".to_string(),
            ));
        };
        if pos + total_len > data.len() {
            return Err(CleanerError::InvalidTarget(format!(
                "truncated PNG chunk at offset {pos}"
            )));
        }

        let payload = &data[pos + 8..pos + 8 + chunk_len];
        let chunk_bytes = &data[pos..pos + total_len];

        if chunk_type == b"IHDR" {
            seen_ihdr = true;
        } else if chunk_type == b"IEND" {
            seen_iend = true;
        }

        let strip = match chunk_type {
            b"eXIf" => {
                let mut parsed_any = false;
                let tiff = payload.strip_prefix(b"Exif\0\0").unwrap_or(payload);
                parse_tiff_exif(
                    tiff,
                    "PNG eXIf",
                    &mut findings,
                    &mut has_gps,
                    &mut parsed_any,
                );
                if !parsed_any {
                    findings.push(MetadataFinding {
                        key: "PNG eXIf".to_string(),
                        summary: format!("EXIF chunk ({chunk_len} bytes)"),
                        sensitive: true,
                    });
                }
                true
            }
            b"tEXt" => {
                inspect_png_text(payload, &mut findings, &mut has_gps);
                true
            }
            b"iTXt" => {
                inspect_png_itxt(payload, &mut findings, &mut has_gps);
                true
            }
            b"zTXt" => {
                let kw = split_nul_keyword(payload);
                findings.push(MetadataFinding {
                    key: format!("PNG zTXt:{kw}"),
                    summary: format!("Compressed text chunk '{kw}' ({chunk_len} bytes)"),
                    sensitive: true,
                });
                true
            }
            b"tIME" => {
                let summary = if payload.len() == 7 {
                    let year = u16::from_be_bytes([payload[0], payload[1]]);
                    format!(
                        "Timestamp {:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
                        year, payload[2], payload[3], payload[4], payload[5], payload[6]
                    )
                } else {
                    format!("Timestamp chunk ({chunk_len} bytes)")
                };
                findings.push(MetadataFinding {
                    key: "PNG tIME".to_string(),
                    summary,
                    sensitive: true,
                });
                true
            }
            _ => false,
        };

        if strip {
            chunks_removed += 1;
            removable_bytes = removable_bytes.saturating_add(total_len as u64);
        } else if let Some(buf) = out.as_mut() {
            buf.extend_from_slice(chunk_bytes);
        }

        pos += total_len;
        if seen_iend {
            break;
        }
    }

    if !seen_ihdr || !seen_iend {
        return Err(CleanerError::InvalidTarget(
            "invalid PNG structure (missing IHDR or IEND)".to_string(),
        ));
    }

    Ok(ProcessedDocument {
        format: MetadataFormat::Png,
        findings,
        has_gps,
        removable_bytes,
        chunks_removed,
        supported_for_scrub: true,
        scrubbed_bytes: out,
        note: format!("Removed {chunks_removed} PNG ancillary metadata chunk(s)"),
    })
}

fn split_nul_keyword(payload: &[u8]) -> String {
    let nul = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    let kw = sanitize_preview(&String::from_utf8_lossy(&payload[..nul]), 40);
    if kw.is_empty() {
        "unnamed".to_string()
    } else {
        kw
    }
}

fn inspect_png_text(payload: &[u8], findings: &mut Vec<MetadataFinding>, has_gps: &mut bool) {
    let nul = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    let kw = sanitize_preview(&String::from_utf8_lossy(&payload[..nul]), 40);
    let val_bytes = payload.get(nul + 1..).unwrap_or(&[]);
    let val_str = String::from_utf8_lossy(val_bytes);
    if text_mentions_gps(&val_str) {
        *has_gps = true;
    }
    let preview = sanitize_preview(&val_str, 80);
    findings.push(MetadataFinding {
        key: format!("PNG tEXt:{}", if kw.is_empty() { "unnamed" } else { &kw }),
        summary: if preview.is_empty() {
            format!("Text chunk ({} bytes)", payload.len())
        } else {
            preview
        },
        sensitive: true,
    });
}

fn inspect_png_itxt(payload: &[u8], findings: &mut Vec<MetadataFinding>, has_gps: &mut bool) {
    let nul1 = payload
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(payload.len());
    let kw = sanitize_preview(&String::from_utf8_lossy(&payload[..nul1]), 40);
    let rest = payload.get(nul1 + 1..).unwrap_or(&[]);
    // iTXt layout after keyword\0: compression_flag(1), compression_method(1), lang\0, trans_kw\0, text
    let summary = if rest.len() >= 2 && rest[0] == 0 {
        let mut cursor = &rest[2..];
        if let Some(p) = cursor.iter().position(|&b| b == 0) {
            cursor = cursor.get(p + 1..).unwrap_or(&[]);
            if let Some(p2) = cursor.iter().position(|&b| b == 0) {
                let text_bytes = cursor.get(p2 + 1..).unwrap_or(&[]);
                let text = String::from_utf8_lossy(text_bytes);
                if text_mentions_gps(&text) {
                    *has_gps = true;
                }
                let preview = sanitize_preview(&text, 80);
                if preview.is_empty() {
                    format!("International text chunk ({} bytes)", payload.len())
                } else {
                    preview
                }
            } else {
                format!("International text chunk ({} bytes)", payload.len())
            }
        } else {
            format!("International text chunk ({} bytes)", payload.len())
        }
    } else {
        format!("International text chunk ({} bytes)", payload.len())
    };
    findings.push(MetadataFinding {
        key: format!("PNG iTXt:{}", if kw.is_empty() { "unnamed" } else { &kw }),
        summary,
        sensitive: true,
    });
}

fn process_webp(data: &[u8], build_output: bool) -> Result<ProcessedDocument, CleanerError> {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return Err(CleanerError::InvalidTarget(
            "invalid WebP RIFF header".to_string(),
        ));
    }

    let mut out = if build_output {
        let mut buf = Vec::with_capacity(data.len());
        buf.extend_from_slice(&data[0..12]);
        Some(buf)
    } else {
        None
    };

    let mut findings = Vec::new();
    let mut has_gps = false;
    let mut removable_bytes = 0u64;
    let mut chunks_removed = 0usize;
    let mut vp8x_flag_offset: Option<usize> = None;

    let mut pos = 12usize;
    while pos < data.len() {
        if pos + 8 > data.len() {
            return Err(CleanerError::InvalidTarget(
                "truncated WebP RIFF chunk header".to_string(),
            ));
        }
        let fourcc = &data[pos..pos + 4];
        let chunk_size =
            u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                as usize;
        if pos + 8 + chunk_size > data.len() {
            return Err(CleanerError::InvalidTarget(format!(
                "truncated WebP chunk at offset {pos}"
            )));
        }
        let pad = chunk_size % 2;
        let consumed = if pad == 1 && pos + 8 + chunk_size < data.len() {
            8 + chunk_size + 1
        } else {
            8 + chunk_size
        };

        let payload = &data[pos + 8..pos + 8 + chunk_size];

        match fourcc {
            b"EXIF" => {
                let mut parsed_any = false;
                let tiff = payload.strip_prefix(b"Exif\0\0").unwrap_or(payload);
                parse_tiff_exif(
                    tiff,
                    "WebP EXIF",
                    &mut findings,
                    &mut has_gps,
                    &mut parsed_any,
                );
                if !parsed_any {
                    findings.push(MetadataFinding {
                        key: "WebP EXIF".to_string(),
                        summary: format!("EXIF chunk ({chunk_size} bytes)"),
                        sensitive: true,
                    });
                }
                chunks_removed += 1;
                removable_bytes = removable_bytes.saturating_add(consumed as u64);
            }
            b"XMP " => {
                let xmp_text = String::from_utf8_lossy(payload);
                let xmp_has_gps = text_mentions_gps(&xmp_text);
                if xmp_has_gps {
                    has_gps = true;
                }
                findings.push(MetadataFinding {
                    key: "WebP XMP".to_string(),
                    summary: if xmp_has_gps {
                        format!("XMP chunk with GPS tags ({chunk_size} bytes)")
                    } else {
                        format!("XMP chunk ({chunk_size} bytes)")
                    },
                    sensitive: true,
                });
                chunks_removed += 1;
                removable_bytes = removable_bytes.saturating_add(consumed as u64);
            }
            _ => {
                if let Some(buf) = out.as_mut() {
                    if fourcc == b"VP8X" && !payload.is_empty() {
                        vp8x_flag_offset = Some(buf.len() + 8);
                    }
                    buf.extend_from_slice(fourcc);
                    buf.extend_from_slice(&(chunk_size as u32).to_le_bytes());
                    buf.extend_from_slice(payload);
                    if pad == 1 {
                        buf.push(0);
                    }
                }
            }
        }

        pos += consumed;
    }

    if let Some(buf) = out.as_mut() {
        if let Some(flag_idx) = vp8x_flag_offset {
            buf[flag_idx] &= !(VP8X_FLAG_EXIF | VP8X_FLAG_XMP);
        }
        let riff_size = u32::try_from(buf.len().saturating_sub(8)).map_err(|_| {
            CleanerError::InvalidTarget("WebP output exceeds 4 GiB RIFF limit".to_string())
        })?;
        buf[4..8].copy_from_slice(&riff_size.to_le_bytes());
    }

    Ok(ProcessedDocument {
        format: MetadataFormat::WebP,
        findings,
        has_gps,
        removable_bytes,
        chunks_removed,
        supported_for_scrub: true,
        scrubbed_bytes: out,
        note: format!("Removed {chunks_removed} WebP metadata chunk(s) and updated RIFF/VP8X"),
    })
}

fn process_pdf(data: &[u8], build_output: bool) -> Result<ProcessedDocument, CleanerError> {
    if !data.starts_with(b"%PDF-") {
        return Err(CleanerError::InvalidTarget(
            "invalid PDF signature".to_string(),
        ));
    }

    let mut out = if build_output {
        Some(data.to_vec())
    } else {
        None
    };

    let mut findings = Vec::new();
    let mut has_gps = false;
    let mut removable_bytes = 0u64;
    let mut chunks_removed = 0usize;

    // 1. Inspect and blank-in-place standard /Info dictionary string values.
    for &key in PDF_INFO_KEYS {
        let key_bytes = key.as_bytes();
        let mut search_from = 0usize;
        while let Some(rel) = find_subslice(&data[search_from..], key_bytes) {
            let key_start = search_from + rel;
            let after_key = key_start + key_bytes.len();
            search_from = after_key;

            // Ensure key is a complete PDF Name token.
            let next_byte = data.get(after_key).copied().unwrap_or(0);
            if !is_pdf_whitespace(next_byte) && next_byte != b'(' && next_byte != b'<' {
                continue;
            }

            let mut val_idx = after_key;
            while val_idx < data.len() && is_pdf_whitespace(data[val_idx]) {
                val_idx += 1;
            }
            if val_idx >= data.len() {
                break;
            }

            if data[val_idx] == b'(' {
                if let Some(close_idx) = parse_pdf_literal_string(data, val_idx) {
                    let inner = &data[val_idx + 1..close_idx];
                    let decoded = decode_pdf_literal_text(inner);
                    let preview = sanitize_preview(&decoded, 80);
                    if !preview.is_empty() {
                        findings.push(MetadataFinding {
                            key: format!("PDF {key}"),
                            summary: preview,
                            sensitive: true,
                        });
                        if let Some(buf) = out.as_mut() {
                            buf[val_idx + 1..close_idx].fill(b' ');
                        }
                        chunks_removed += 1;
                        removable_bytes = removable_bytes.saturating_add(inner.len() as u64);
                    }
                    search_from = close_idx + 1;
                }
            } else if data[val_idx] == b'<'
                && data.get(val_idx + 1) != Some(&b'<')
                && let Some(close_idx) = parse_pdf_hex_string(data, val_idx)
            {
                let inner = &data[val_idx + 1..close_idx];
                let decoded = decode_pdf_hex_text(inner);
                let preview = sanitize_preview(&decoded, 80);
                if !preview.is_empty() {
                    findings.push(MetadataFinding {
                        key: format!("PDF {key}"),
                        summary: preview,
                        sensitive: true,
                    });
                    if let Some(buf) = out.as_mut() {
                        buf[val_idx + 1..close_idx].fill(b' ');
                    }
                    chunks_removed += 1;
                    removable_bytes = removable_bytes.saturating_add(inner.len() as u64);
                }
                search_from = close_idx + 1;
            }
        }
    }

    // 2. Inspect and blank-in-place XMP <x:xmpmeta ...>...</x:xmpmeta> packets.
    let mut xmp_from = 0usize;
    while let Some(rel_start) = find_subslice(&data[xmp_from..], b"<x:xmpmeta") {
        let start = xmp_from + rel_start;
        let Some(rel_end) = find_subslice(&data[start..], b"</x:xmpmeta>") else {
            break;
        };
        let end = start + rel_end + b"</x:xmpmeta>".len();
        let packet = &data[start..end];
        let xmp_text = String::from_utf8_lossy(packet);
        let xmp_has_gps = text_mentions_gps(&xmp_text);
        if xmp_has_gps {
            has_gps = true;
        }
        findings.push(MetadataFinding {
            key: "PDF XMP".to_string(),
            summary: if xmp_has_gps {
                format!("XMP metadata packet with GPS tags ({} bytes)", packet.len())
            } else {
                format!("XMP metadata packet ({} bytes)", packet.len())
            },
            sensitive: true,
        });
        if let Some(buf) = out.as_mut() {
            buf[start..end].fill(b' ');
        }
        chunks_removed += 1;
        removable_bytes = removable_bytes.saturating_add(packet.len() as u64);
        xmp_from = end;
    }

    Ok(ProcessedDocument {
        format: MetadataFormat::Pdf,
        findings,
        has_gps,
        removable_bytes,
        chunks_removed,
        supported_for_scrub: true,
        scrubbed_bytes: out,
        note: format!(
            "Blanked {chunks_removed} PDF metadata item(s) in-place (xref offsets preserved)"
        ),
    })
}

fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0x0C)
}

fn parse_pdf_literal_string(data: &[u8], open_idx: usize) -> Option<usize> {
    const MAX_LEN: usize = 64 * 1024;
    let limit = data.len().min(open_idx.saturating_add(MAX_LEN));
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    while i < limit {
        match data[i] {
            b'\\' => {
                i = i.saturating_add(2);
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_pdf_hex_string(data: &[u8], open_idx: usize) -> Option<usize> {
    const MAX_LEN: usize = 64 * 1024;
    let limit = data.len().min(open_idx.saturating_add(MAX_LEN));
    let mut i = open_idx + 1;
    while i < limit {
        let b = data[i];
        if b == b'>' {
            return Some(i);
        }
        if !b.is_ascii_hexdigit() && !is_pdf_whitespace(b) {
            return None;
        }
        i += 1;
    }
    None
}

fn decode_pdf_literal_text(raw: &[u8]) -> String {
    if raw.starts_with(&[0xFE, 0xFF]) {
        let mut units = Vec::with_capacity((raw.len() - 2) / 2);
        let mut i = 2;
        while i + 1 < raw.len() {
            units.push(u16::from_be_bytes([raw[i], raw[i + 1]]));
            i += 2;
        }
        return String::from_utf16_lossy(&units);
    }

    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            match raw[i + 1] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                other => out.push(other),
            }
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_pdf_hex_text(raw: &[u8]) -> String {
    let hex_digits: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| b.is_ascii_hexdigit())
        .collect();
    let mut bytes = Vec::with_capacity(hex_digits.len().div_ceil(2));
    let mut i = 0;
    while i < hex_digits.len() {
        let hi = hex_nibble(hex_digits[i]);
        let lo = if i + 1 < hex_digits.len() {
            hex_nibble(hex_digits[i + 1])
        } else {
            0
        };
        bytes.push((hi << 4) | lo);
        i += 2;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        let mut j = 2;
        while j + 1 < bytes.len() {
            units.push(u16::from_be_bytes([bytes[j], bytes[j + 1]]));
            j += 2;
        }
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_tiff_exif(
    tiff: &[u8],
    prefix: &str,
    findings: &mut Vec<MetadataFinding>,
    has_gps: &mut bool,
    parsed_any: &mut bool,
) {
    if tiff.len() < 8 {
        return;
    }
    let le = match &tiff[0..4] {
        b"II\x2A\x00" => true,
        b"MM\x00\x2A" => false,
        _ => return,
    };

    let ifd0_off = read_u32(tiff, 4, le) as usize;
    parse_ifd(
        tiff,
        ifd0_off,
        prefix,
        IfdKind::Primary,
        findings,
        has_gps,
        parsed_any,
        0,
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IfdKind {
    Primary,
    ExifSub,
}

#[allow(clippy::too_many_arguments)]
fn parse_ifd(
    tiff: &[u8],
    offset: usize,
    prefix: &str,
    kind: IfdKind,
    findings: &mut Vec<MetadataFinding>,
    has_gps: &mut bool,
    parsed_any: &mut bool,
    depth: u8,
) {
    if depth > 2 || offset + 2 > tiff.len() {
        return;
    }
    let count = (read_u16(tiff, offset, is_tiff_le(tiff)) as usize).min(256);
    let le = is_tiff_le(tiff);
    let entries_end = offset + 2 + count * 12;
    if entries_end > tiff.len() {
        return;
    }

    for i in 0..count {
        let entry_off = offset + 2 + i * 12;
        let tag = read_u16(tiff, entry_off, le);
        let field_type = read_u16(tiff, entry_off + 2, le);
        let val_count = read_u32(tiff, entry_off + 4, le);

        const IFD_TEXT_TAGS: &[(IfdKind, u16, &str)] = &[
            (IfdKind::Primary, 0x010F, "Make"),
            (IfdKind::Primary, 0x0110, "Model"),
            (IfdKind::Primary, 0x0131, "Software"),
            (IfdKind::Primary, 0x0132, "DateTime"),
            (IfdKind::Primary, 0x013B, "Artist"),
            (IfdKind::Primary, 0x8298, "Copyright"),
            (IfdKind::ExifSub, 0x9003, "DateTimeOriginal"),
            (IfdKind::ExifSub, 0xA430, "CameraOwnerName"),
            (IfdKind::ExifSub, 0xA431, "BodySerialNumber"),
            (IfdKind::ExifSub, 0xA434, "LensModel"),
        ];

        match (kind, tag) {
            (IfdKind::Primary, 0x8825) => {
                *has_gps = true;
                *parsed_any = true;
                let gps_off = read_u32(tiff, entry_off + 8, le) as usize;
                let gps_count = count_ifd_entries(tiff, gps_off, le);
                let summary = if gps_count > 0 {
                    format!("GPS IFD present ({gps_count} tag(s))")
                } else {
                    "GPS IFD pointer present".to_string()
                };
                findings.push(MetadataFinding {
                    key: format!("{prefix}:GPS"),
                    summary,
                    sensitive: true,
                });
            }
            (IfdKind::Primary, 0x8769) => {
                let exif_off = read_u32(tiff, entry_off + 8, le) as usize;
                parse_ifd(
                    tiff,
                    exif_off,
                    prefix,
                    IfdKind::ExifSub,
                    findings,
                    has_gps,
                    parsed_any,
                    depth + 1,
                );
            }
            _ => {
                if let Some((_, _, label)) = IFD_TEXT_TAGS
                    .iter()
                    .find(|(k, t, _)| *k == kind && *t == tag)
                {
                    push_tiff_ascii(
                        tiff,
                        entry_off,
                        field_type,
                        val_count,
                        le,
                        format!("{prefix}:{label}"),
                        findings,
                        parsed_any,
                    );
                }
            }
        }
    }
}

fn is_tiff_le(tiff: &[u8]) -> bool {
    tiff.starts_with(b"II")
}

fn count_ifd_entries(tiff: &[u8], offset: usize, le: bool) -> usize {
    if offset + 2 > tiff.len() {
        return 0;
    }
    let count = read_u16(tiff, offset, le) as usize;
    if offset + 2 + count * 12 <= tiff.len() {
        count
    } else {
        0
    }
}

#[allow(clippy::too_many_arguments)]
fn push_tiff_ascii(
    tiff: &[u8],
    entry_off: usize,
    field_type: u16,
    val_count: u32,
    le: bool,
    key: String,
    findings: &mut Vec<MetadataFinding>,
    parsed_any: &mut bool,
) {
    if field_type != 2 || val_count == 0 {
        return;
    }
    let count = (val_count as usize).min(256);
    let raw = if val_count <= 4 {
        &tiff[entry_off + 8..entry_off + 8 + count]
    } else {
        let data_off = read_u32(tiff, entry_off + 8, le) as usize;
        if data_off.saturating_add(count) > tiff.len() {
            return;
        }
        &tiff[data_off..data_off + count]
    };
    let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
    let preview = sanitize_preview(&String::from_utf8_lossy(trimmed), 80);
    if !preview.is_empty() {
        *parsed_any = true;
        findings.push(MetadataFinding {
            key,
            summary: preview,
            sensitive: true,
        });
    }
}

fn read_u16(buf: &[u8], off: usize, le: bool) -> u16 {
    let b = [buf[off], buf[off + 1]];
    if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

fn read_u32(buf: &[u8], off: usize, le: bool) -> u32 {
    let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
    if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

fn text_mentions_gps(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("gpslatitude")
        || lower.contains("gpslongitude")
        || lower.contains("gpsaltitude")
        || lower.contains("exif:gps")
}

fn sanitize_preview(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let truncated: String = trimmed.chars().take(max_chars).collect();
        format!("{truncated}...")
    }
}

struct TempPathGuard(Option<PathBuf>);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && let Err(err) = fs::remove_file(&path)
        {
            tracing::debug!(path = %path.display(), error = %err, "failed to clean up temp scrub file");
        }
    }
}

fn atomic_write_preserving_permissions(
    path: &Path,
    bytes: &[u8],
    orig_meta: &fs::Metadata,
) -> Result<(), CleanerError> {
    // Re-verify target is still not a symlink right before replacement.
    let current_meta = fs::symlink_metadata(path)?;
    if current_meta.file_type().is_symlink() {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing to overwrite symlink: {}",
            path.display()
        )));
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    let mut created: Option<(PathBuf, fs::File)> = None;
    for _ in 0..32 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".broomie-scrub-{pid}-{nanos:x}-{seq}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(CleanerError::Io(err)),
        }
    }

    let (tmp_path, mut tmp_file) = created.ok_or_else(|| {
        CleanerError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique sibling temporary file",
        ))
    })?;
    let mut guard = TempPathGuard(Some(tmp_path.clone()));

    tmp_file.write_all(bytes)?;
    tmp_file.sync_all()?;
    drop(tmp_file);

    fs::set_permissions(&tmp_path, orig_meta.permissions())?;
    fs::rename(&tmp_path, path)?;
    guard.0 = None;

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent)
        && let Err(err) = dir.sync_all()
    {
        tracing::trace!(dir = %parent.display(), error = %err, "parent dir sync_all skipped");
    }

    Ok(())
}
