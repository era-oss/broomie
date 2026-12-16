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
//! - PDF (`%PDF-`): structurally parses `startxref`, `xref` tables, PDF 1.5+
//!   `/Type /XRef` / `/XRefStm` cross-reference streams (`FlateDecode`), and
//!   `/ObjStm` object streams to inspect and scrub `/Info` dictionary keys and
//!   `/Root` `/Metadata` XMP streams via valid PDF incremental updates without
//!   touching compressed page content streams.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};

use crate::error::CleanerError;

const JPEG_SOI: [u8; 2] = [0xFF, 0xD8];
const PNG_SIG: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
const MAX_METADATA_SCRUB_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAGIC_HEADER_PROBE_BYTES: usize = 16;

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
    let (_meta, data) = match read_regular_file_if_supported(path)? {
        RegularFileRead::Supported { meta, data } => (meta, data),
        RegularFileRead::Unsupported { .. } => {
            return Ok(FileMetadataReport {
                path: path.to_path_buf(),
                format: MetadataFormat::Unknown,
                findings: Vec::new(),
                has_gps: false,
                removable_bytes: 0,
                supported_for_scrub: false,
            });
        }
    };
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
    let (orig_meta, data) = match read_regular_file_if_supported(path)? {
        RegularFileRead::Supported { meta, data } => (meta, data),
        RegularFileRead::Unsupported { bytes_len } => {
            return Ok(MetadataScrubResult {
                path: path.to_path_buf(),
                format: MetadataFormat::Unknown,
                bytes_before: bytes_len,
                bytes_after: bytes_len,
                chunks_removed: 0,
                dry_run,
                scrubbed: false,
                note: "Unsupported file format for metadata scrubbing".to_string(),
            });
        }
    };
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

enum RegularFileRead {
    Supported { meta: fs::Metadata, data: Vec<u8> },
    Unsupported { bytes_len: u64 },
}

fn open_regular_file_nofollow(path: &Path) -> Result<(fs::File, fs::Metadata), CleanerError> {
    let lmeta = fs::symlink_metadata(path)?;
    if crate::fs_util::is_symlink_or_reparse_point(&lmeta) {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing to inspect or scrub symlink: {}",
            path.display()
        )));
    }
    if !lmeta.is_file() {
        return Err(CleanerError::InvalidTarget(format!(
            "target is not a regular file: {}",
            path.display()
        )));
    }

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
        opts.open(path).map_err(|err| {
            if err.raw_os_error() == Some(nix::errno::Errno::ELOOP as i32) {
                CleanerError::InvalidTarget(format!(
                    "refusing to inspect or scrub symlink: {}",
                    path.display()
                ))
            } else {
                CleanerError::Io(err)
            }
        })?
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new().read(true).open(path)?;

    let fmeta = file.metadata()?;
    if crate::fs_util::is_symlink_or_reparse_point(&fmeta) {
        return Err(CleanerError::InvalidTarget(format!(
            "refusing to inspect or scrub symlink: {}",
            path.display()
        )));
    }
    if !fmeta.is_file() {
        return Err(CleanerError::InvalidTarget(format!(
            "target is not a regular file: {}",
            path.display()
        )));
    }
    Ok((file, fmeta))
}

fn read_regular_file_if_supported(path: &Path) -> Result<RegularFileRead, CleanerError> {
    let (mut file, meta) = open_regular_file_nofollow(path)?;

    let mut header = [0u8; MAGIC_HEADER_PROBE_BYTES];
    let mut head_len = 0usize;
    while head_len < header.len() {
        match file.read(&mut header[head_len..]) {
            Ok(0) => break,
            Ok(n) => head_len += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(CleanerError::Io(err)),
        }
    }

    if detect_format(&header[..head_len]) == MetadataFormat::Unknown {
        return Ok(RegularFileRead::Unsupported {
            bytes_len: meta.len(),
        });
    }

    if meta.len() > MAX_METADATA_SCRUB_FILE_BYTES {
        return Err(CleanerError::InvalidTarget(format!(
            "target exceeds maximum metadata scrub size ({MAX_METADATA_SCRUB_FILE_BYTES} bytes): {}",
            path.display()
        )));
    }

    let reserve = usize::try_from(meta.len())
        .unwrap_or(0)
        .min(MAX_METADATA_SCRUB_FILE_BYTES as usize)
        .max(head_len);
    let mut data = Vec::with_capacity(reserve);
    data.extend_from_slice(&header[..head_len]);
    let remaining_cap = MAX_METADATA_SCRUB_FILE_BYTES - head_len as u64;
    file.take(remaining_cap.saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_METADATA_SCRUB_FILE_BYTES {
        return Err(CleanerError::InvalidTarget(format!(
            "target exceeds maximum metadata scrub size ({MAX_METADATA_SCRUB_FILE_BYTES} bytes): {}",
            path.display()
        )));
    }
    Ok(RegularFileRead::Supported { meta, data })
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
        let Some(end_off) = pos.checked_add(total_len) else {
            return Err(CleanerError::InvalidTarget(
                "PNG chunk offset overflow".to_string(),
            ));
        };
        if end_off > data.len() {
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
        let Some(header_end) = pos.checked_add(8) else {
            return Err(CleanerError::InvalidTarget(
                "WebP chunk header offset overflow".to_string(),
            ));
        };
        let Some(chunk_end) = header_end.checked_add(chunk_size) else {
            return Err(CleanerError::InvalidTarget(
                "WebP chunk size overflow".to_string(),
            ));
        };
        if chunk_end > data.len() {
            return Err(CleanerError::InvalidTarget(format!(
                "truncated WebP chunk at offset {pos}"
            )));
        }
        let pad = chunk_size % 2;
        let consumed = if pad == 1 && chunk_end < data.len() {
            8usize
                .checked_add(chunk_size)
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| CleanerError::InvalidTarget("WebP chunk offset overflow".into()))?
        } else {
            8usize
                .checked_add(chunk_size)
                .ok_or_else(|| CleanerError::InvalidTarget("WebP chunk offset overflow".into()))?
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

    let parsed = parse_pdf_document(data)?;
    if pdf_dict_get(&parsed.trailer, "/Encrypt").is_some_and(|v| !matches!(v, PdfValue::Null)) {
        return Ok(ProcessedDocument {
            format: MetadataFormat::Pdf,
            findings: Vec::new(),
            has_gps: false,
            removable_bytes: 0,
            chunks_removed: 0,
            supported_for_scrub: false,
            scrubbed_bytes: None,
            note: "Encrypted PDF metadata scrubbing is not supported".to_string(),
        });
    }

    let mut findings = Vec::new();
    let mut has_gps = false;
    let mut removable_bytes = 0u64;
    let mut chunks_removed = 0usize;
    let mut direct_blank_spans: Vec<Range<usize>> = Vec::new();

    // 1. Resolve /Info dictionary from trailer and inspect sensitive keys only inside /Info.
    let info_ref = match pdf_dict_get(&parsed.trailer, "/Info") {
        Some(PdfValue::Ref(num, obj_gen)) => Some((*num, *obj_gen)),
        _ => None,
    };
    let mut updated_info: Option<((u32, u16), PdfDict)> = None;
    let mut extra_cleared_strings: Vec<(u32, u16)> = Vec::new();
    let mut dirty_objstms: HashSet<u32> = HashSet::new();

    if let Some((info_num, info_gen)) = info_ref {
        if let Some(PdfXrefEntry::Compressed { obj_stm_num, .. }) = parsed.xref.get(&info_num) {
            dirty_objstms.insert(*obj_stm_num);
        }
        if let Some(resolved) = parsed.resolve_object(info_num)?
            && let PdfValue::Dict(entries) = resolved.value
        {
            let mut kept_entries = Vec::with_capacity(entries.len());
            let mut info_modified = false;

            for (key, val) in entries {
                if PDF_INFO_KEYS.contains(&key.as_str()) {
                    let mut ref_chain = HashSet::new();
                    let decoded_info = resolve_pdf_info_string_value(
                        &parsed,
                        &val,
                        &mut ref_chain,
                        0,
                        &mut dirty_objstms,
                    )?;
                    if let Some((decoded, span, raw_len, leaf_ref)) = decoded_info {
                        let preview = sanitize_preview(&decoded, 80);
                        if !preview.is_empty() {
                            findings.push(MetadataFinding {
                                key: format!("PDF {key}"),
                                summary: preview,
                                sensitive: true,
                            });
                            if let Some(r) = span {
                                removable_bytes =
                                    removable_bytes.saturating_add((r.end - r.start) as u64);
                                direct_blank_spans.push(r);
                            } else {
                                removable_bytes = removable_bytes.saturating_add(raw_len as u64);
                            }
                            if let Some(indirect_leaf) = leaf_ref
                                && !extra_cleared_strings.contains(&indirect_leaf)
                            {
                                extra_cleared_strings.push(indirect_leaf);
                            }
                            chunks_removed += 1;
                            info_modified = true;
                            continue;
                        }
                    }
                }
                kept_entries.push((key, val));
            }

            if info_modified {
                updated_info = Some(((info_num, info_gen), kept_entries));
            }
        }
    }

    // 2. Resolve /Root catalog -> /Metadata XMP stream reference.
    let root_ref = match pdf_dict_get(&parsed.trailer, "/Root") {
        Some(PdfValue::Ref(num, obj_gen)) => Some((*num, *obj_gen)),
        _ => None,
    };
    let mut updated_root: Option<((u32, u16), PdfDict)> = None;
    let mut cleared_metadata_ref: Option<(u32, u16)> = None;

    if let Some((root_num, root_gen)) = root_ref
        && let Some(resolved_root) = parsed.resolve_object(root_num)?
        && let PdfValue::Dict(root_entries) = resolved_root.value
        && let Some(PdfValue::Ref(meta_num, meta_gen)) =
            pdf_dict_get(&root_entries, "/Metadata").cloned()
    {
        if let Some(resolved_meta) = parsed.resolve_object(meta_num)?
            && let Some(stream_range) = resolved_meta.stream_range
            && let PdfValue::Dict(meta_dict) = &resolved_meta.value
        {
            let raw_stream = &data[stream_range.clone()];
            let decoded_xmp = decode_pdf_stream(meta_dict, raw_stream)?;
            if decoded_xmp.iter().any(|b| !is_pdf_whitespace(*b)) {
                let xmp_text = String::from_utf8_lossy(&decoded_xmp);
                let xmp_has_gps = text_mentions_gps(&xmp_text);
                if xmp_has_gps {
                    has_gps = true;
                }
                findings.push(MetadataFinding {
                    key: "PDF XMP".to_string(),
                    summary: if xmp_has_gps {
                        format!(
                            "XMP metadata packet with GPS tags ({} bytes)",
                            decoded_xmp.len()
                        )
                    } else {
                        format!("XMP metadata packet ({} bytes)", decoded_xmp.len())
                    },
                    sensitive: true,
                });
                chunks_removed += 1;
                removable_bytes = removable_bytes.saturating_add(raw_stream.len() as u64);
                direct_blank_spans.push(stream_range);
                cleared_metadata_ref = Some((meta_num, meta_gen));

                let kept_root: Vec<(String, PdfValue)> = root_entries
                    .into_iter()
                    .filter(|(k, _)| k != "/Metadata")
                    .collect();
                updated_root = Some(((root_num, root_gen), kept_root));
            }
        } else {
            // /Metadata points to a non-stream or missing object; still clean dangling key if needed.
            let kept_root: Vec<(String, PdfValue)> = root_entries
                .into_iter()
                .filter(|(k, _)| k != "/Metadata")
                .collect();
            updated_root = Some(((root_num, root_gen), kept_root));
        }
    }

    let out = if build_output && chunks_removed > 0 {
        let mut superseded_ids: HashSet<u32> = HashSet::new();
        if let Some(((num, _), _)) = &updated_info {
            superseded_ids.insert(*num);
        }
        if let Some(((num, _), _)) = &updated_root {
            superseded_ids.insert(*num);
        }
        if let Some((num, _)) = cleared_metadata_ref {
            superseded_ids.insert(num);
        }
        for &(num, _) in &extra_cleared_strings {
            superseded_ids.insert(num);
        }

        let mut promoted_objects: Vec<(u32, u16, PdfValue)> = Vec::new();
        let mut cleared_objstm_refs: Vec<(u32, u16)> = Vec::new();
        if !dirty_objstms.is_empty() {
            let mut sorted_stms: Vec<u32> = dirty_objstms.into_iter().collect();
            sorted_stms.sort_unstable();
            for stm_num in sorted_stms {
                let Some(PdfXrefEntry::InUse { obj_gen, .. }) = parsed.xref.get(&stm_num).copied()
                else {
                    continue;
                };
                let Some(stm_obj) = parsed.resolve_object(stm_num)? else {
                    continue;
                };
                let (PdfValue::Dict(stm_dict), Some(stm_range)) =
                    (stm_obj.value, stm_obj.stream_range)
                else {
                    continue;
                };
                let stm_bytes = decode_pdf_stream(&stm_dict, &data[stm_range.clone()])?;
                for (entry_num, entry_val) in
                    parsed.extract_objstm_entries(stm_num, &stm_dict, &stm_bytes)?
                {
                    if superseded_ids.insert(entry_num) {
                        promoted_objects.push((entry_num, 0, entry_val));
                    }
                }
                direct_blank_spans.push(stm_range);
                cleared_objstm_refs.push((stm_num, obj_gen));
            }
        }

        let mut buf = data.to_vec();
        // Blank superseded direct /Info string bytes, direct /Metadata stream bytes, and dirty
        // /ObjStm compressed stream bytes in-place (preserving existing byte offsets for /Prev
        // xref validity while ensuring no PII remains readable in earlier PDF revisions).
        for span in direct_blank_spans {
            if span.end <= buf.len() && span.start <= span.end {
                buf[span].fill(b' ');
            }
        }
        append_pdf_incremental_update(
            &mut buf,
            &parsed,
            updated_info.as_ref(),
            updated_root.as_ref(),
            cleared_metadata_ref,
            &extra_cleared_strings,
            &promoted_objects,
            &cleared_objstm_refs,
        )?;
        Some(buf)
    } else if build_output {
        Some(data.to_vec())
    } else {
        None
    };

    Ok(ProcessedDocument {
        format: MetadataFormat::Pdf,
        findings,
        has_gps,
        removable_bytes,
        chunks_removed,
        supported_for_scrub: true,
        scrubbed_bytes: out,
        note: format!(
            "Structurally scrubbed {chunks_removed} PDF metadata item(s) via incremental update (content streams untouched)"
        ),
    })
}

const PDF_MAX_DECOMPRESS_BYTES: u64 = 32 * 1024 * 1024;
const PDF_MAX_XREF_DEPTH: usize = 64;

type PdfDict = Vec<(String, PdfValue)>;

#[derive(Debug, Clone)]
enum PdfValue {
    Null,
    Bool(bool),
    Int(i64),
    Real(String),
    Name(String),
    LiteralString {
        decoded: Vec<u8>,
        raw_inner_span: Option<Range<usize>>,
    },
    HexString {
        decoded: Vec<u8>,
        raw_inner_span: Option<Range<usize>>,
    },
    Array(Vec<PdfValue>),
    Dict(Vec<(String, PdfValue)>),
    Ref(u32, u16),
}

#[derive(Debug, Clone)]
struct PdfResolvedObject {
    value: PdfValue,
    stream_range: Option<Range<usize>>,
}

#[derive(Debug, Clone, Copy)]
enum PdfXrefEntry {
    Free,
    InUse { offset: usize, obj_gen: u16 },
    Compressed { obj_stm_num: u32, index: usize },
}

struct PdfParsedDocument<'a> {
    data: &'a [u8],
    xref: BTreeMap<u32, PdfXrefEntry>,
    trailer: Vec<(String, PdfValue)>,
    prev_startxref: usize,
    latest_is_xref_stream: bool,
    max_obj_num: u32,
}

impl<'a> PdfParsedDocument<'a> {
    fn resolve_object(&self, obj_num: u32) -> Result<Option<PdfResolvedObject>, CleanerError> {
        let mut visiting = HashSet::new();
        self.resolve_object_with_depth(obj_num, &mut visiting, 0)
    }

    fn resolve_object_with_depth(
        &self,
        obj_num: u32,
        visiting: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<Option<PdfResolvedObject>, CleanerError> {
        const MAX_PDF_OBJ_DEPTH: usize = 32;
        if depth >= MAX_PDF_OBJ_DEPTH || !visiting.insert(obj_num) {
            return Err(CleanerError::InvalidTarget(format!(
                "cyclic or excessively nested PDF object reference {obj_num}"
            )));
        }
        let result = self.resolve_object_inner(obj_num, visiting, depth);
        visiting.remove(&obj_num);
        result
    }

    fn resolve_object_inner(
        &self,
        obj_num: u32,
        visiting: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<Option<PdfResolvedObject>, CleanerError> {
        let Some(entry) = self.xref.get(&obj_num).copied() else {
            return Ok(None);
        };
        match entry {
            PdfXrefEntry::Free => Ok(None),
            PdfXrefEntry::InUse { offset, obj_gen } => {
                if offset >= self.data.len() {
                    return Err(CleanerError::InvalidTarget(format!(
                        "PDF object {obj_num} offset out of bounds"
                    )));
                }
                let parsed = parse_indirect_object_at(
                    self.data,
                    offset,
                    Some(&|len_obj| self.resolve_length_ref(len_obj)),
                )?;
                if parsed.obj_num != obj_num || parsed.obj_gen != obj_gen {
                    return Err(CleanerError::InvalidTarget(format!(
                        "PDF xref object header mismatch: expected {obj_num} {obj_gen}, found {} {}",
                        parsed.obj_num, parsed.obj_gen
                    )));
                }
                Ok(Some(PdfResolvedObject {
                    value: parsed.value,
                    stream_range: parsed.stream_range,
                }))
            }
            PdfXrefEntry::Compressed { obj_stm_num, index } => {
                let Some(stm_obj) =
                    self.resolve_object_with_depth(obj_stm_num, visiting, depth + 1)?
                else {
                    return Ok(None);
                };
                let (PdfValue::Dict(stm_dict), Some(stm_range)) =
                    (stm_obj.value, stm_obj.stream_range)
                else {
                    return Ok(None);
                };
                let stm_bytes = decode_pdf_stream(&stm_dict, &self.data[stm_range])?;
                let count = match pdf_dict_get(&stm_dict, "/N") {
                    Some(PdfValue::Int(n)) if *n >= 0 => (*n as usize).min(100_000),
                    _ => return Ok(None),
                };
                let first = match pdf_dict_get(&stm_dict, "/First") {
                    Some(PdfValue::Int(n)) if *n >= 0 => *n as usize,
                    _ => return Ok(None),
                };
                if first > stm_bytes.len() || index >= count {
                    return Ok(None);
                }

                let mut header_pos = 0usize;
                let mut target_rel_offset = None;
                for idx in 0..count {
                    let Some((num_val, next_pos)) = parse_pdf_int_token(&stm_bytes, header_pos)
                    else {
                        break;
                    };
                    let Some((off_val, next_pos2)) = parse_pdf_int_token(&stm_bytes, next_pos)
                    else {
                        break;
                    };
                    header_pos = next_pos2;
                    if idx == index && num_val == i64::from(obj_num) && off_val >= 0 {
                        target_rel_offset = Some(off_val as usize);
                        break;
                    }
                }
                let Some(rel_off) = target_rel_offset else {
                    return Ok(None);
                };
                let Some(abs_off) = first.checked_add(rel_off) else {
                    return Ok(None);
                };
                if abs_off >= stm_bytes.len() {
                    return Ok(None);
                }
                let (val, _) = parse_pdf_value(&stm_bytes, abs_off, false)?;
                Ok(Some(PdfResolvedObject {
                    value: val,
                    stream_range: None,
                }))
            }
        }
    }

    fn extract_objstm_entries(
        &self,
        expected_stm_num: u32,
        stm_dict: &[(String, PdfValue)],
        stm_bytes: &[u8],
    ) -> Result<Vec<(u32, PdfValue)>, CleanerError> {
        let count = match pdf_dict_get(stm_dict, "/N") {
            Some(PdfValue::Int(n)) if *n >= 0 => (*n as usize).min(100_000),
            _ => return Ok(Vec::new()),
        };
        let first = match pdf_dict_get(stm_dict, "/First") {
            Some(PdfValue::Int(n)) if *n >= 0 => *n as usize,
            _ => return Ok(Vec::new()),
        };
        if first > stm_bytes.len() {
            return Ok(Vec::new());
        }
        let mut header_pos = 0usize;
        let mut out = Vec::new();
        for _ in 0..count {
            let Some((num_val, next_pos)) = parse_pdf_int_token(stm_bytes, header_pos) else {
                break;
            };
            let Some((off_val, next_pos2)) = parse_pdf_int_token(stm_bytes, next_pos) else {
                break;
            };
            header_pos = next_pos2;
            let Ok(entry_num) = u32::try_from(num_val) else {
                continue;
            };
            let Ok(rel_off) = usize::try_from(off_val) else {
                continue;
            };
            if !matches!(
                self.xref.get(&entry_num),
                Some(PdfXrefEntry::Compressed { obj_stm_num, .. }) if *obj_stm_num == expected_stm_num
            ) {
                continue;
            }
            let Some(abs_off) = first.checked_add(rel_off) else {
                continue;
            };
            if abs_off >= stm_bytes.len() {
                continue;
            }
            let (val, _) = parse_pdf_value(stm_bytes, abs_off, false)?;
            out.push((entry_num, val));
        }
        Ok(out)
    }

    fn resolve_length_ref(&self, obj_num: u32) -> Option<usize> {
        let Some(PdfXrefEntry::InUse { offset, .. }) = self.xref.get(&obj_num).copied() else {
            return None;
        };
        let parsed = parse_indirect_object_at(self.data, offset, None).ok()?;
        match parsed.value {
            PdfValue::Int(n) if n >= 0 => Some(n as usize),
            _ => None,
        }
    }
}

type InfoResolvedString = (String, Option<Range<usize>>, usize, Option<(u32, u16)>);

fn resolve_pdf_info_string_value(
    parsed: &PdfParsedDocument<'_>,
    val: &PdfValue,
    visiting: &mut HashSet<u32>,
    depth: usize,
    dirty_objstms: &mut HashSet<u32>,
) -> Result<Option<InfoResolvedString>, CleanerError> {
    const MAX_INFO_REF_DEPTH: usize = 8;
    match val {
        PdfValue::LiteralString {
            decoded,
            raw_inner_span,
        }
        | PdfValue::HexString {
            decoded,
            raw_inner_span,
        } => Ok(Some((
            decode_pdf_bytes_text(decoded),
            raw_inner_span.clone(),
            decoded.len(),
            None,
        ))),
        PdfValue::Ref(obj_num, obj_gen) => {
            if depth >= MAX_INFO_REF_DEPTH || !visiting.insert(*obj_num) {
                return Err(CleanerError::InvalidTarget(format!(
                    "cyclic or deeply nested PDF /Info indirect reference {obj_num}"
                )));
            }
            if let Some(PdfXrefEntry::Compressed { obj_stm_num, .. }) = parsed.xref.get(obj_num) {
                dirty_objstms.insert(*obj_stm_num);
            }
            let resolved = parsed.resolve_object(*obj_num)?;
            let out = if let Some(resolved_obj) = resolved {
                match resolved_obj.value {
                    PdfValue::LiteralString {
                        decoded,
                        raw_inner_span,
                    }
                    | PdfValue::HexString {
                        decoded,
                        raw_inner_span,
                    } => Some((
                        decode_pdf_bytes_text(&decoded),
                        raw_inner_span,
                        decoded.len(),
                        Some((*obj_num, *obj_gen)),
                    )),
                    other_val @ PdfValue::Ref(_, _) => resolve_pdf_info_string_value(
                        parsed,
                        &other_val,
                        visiting,
                        depth + 1,
                        dirty_objstms,
                    )?,
                    _ => None,
                }
            } else {
                None
            };
            visiting.remove(obj_num);
            Ok(out)
        }
        _ => Ok(None),
    }
}

fn parse_pdf_document(data: &[u8]) -> Result<PdfParsedDocument<'_>, CleanerError> {
    let startxref_off = find_last_startxref(data).ok_or_else(|| {
        CleanerError::InvalidTarget("PDF missing valid startxref trailer offset".to_string())
    })?;
    if startxref_off >= data.len() {
        return Err(CleanerError::InvalidTarget(
            "PDF startxref offset points past EOF".to_string(),
        ));
    }

    let mut xref: BTreeMap<u32, PdfXrefEntry> = BTreeMap::new();
    let mut visited: HashSet<usize> = HashSet::new();
    let mut first_trailer: Option<Vec<(String, PdfValue)>> = None;
    let mut latest_is_xref_stream = false;
    let mut queue: Vec<(usize, bool)> = vec![(startxref_off, false)];
    let mut steps = 0usize;

    while let Some((off, is_xref_stm_same_rev)) = queue.pop() {
        steps += 1;
        if steps > PDF_MAX_XREF_DEPTH {
            return Err(CleanerError::InvalidTarget(
                "PDF xref /Prev chain exceeded maximum depth".to_string(),
            ));
        }
        if !visited.insert(off) {
            continue;
        }
        let pos = skip_pdf_ws_and_comments(data, off);
        if pos >= data.len() {
            return Err(CleanerError::InvalidTarget(
                "PDF xref offset past EOF".to_string(),
            ));
        }

        if data[pos..].starts_with(b"xref")
            && data.get(pos + 4).is_some_and(|b| is_pdf_whitespace(*b))
        {
            let (trailer_dict, xref_stm_off, prev_off) =
                parse_traditional_xref_section(data, pos + 4, &mut xref)?;
            if first_trailer.is_none() {
                first_trailer = Some(trailer_dict);
                latest_is_xref_stream = false;
            }
            if let Some(prev) = prev_off {
                queue.push((prev, false));
            }
            if let Some(stm) = xref_stm_off {
                queue.push((stm, true));
            }
        } else {
            let parsed_obj = parse_indirect_object_at(data, pos, None)?;
            let Some(stm_range) = parsed_obj.stream_range else {
                return Err(CleanerError::InvalidTarget(
                    "PDF cross-reference stream object has no stream payload".to_string(),
                ));
            };
            let PdfValue::Dict(trailer_dict) = parsed_obj.value else {
                return Err(CleanerError::InvalidTarget(
                    "PDF cross-reference stream object missing dictionary".to_string(),
                ));
            };
            if !matches!(
                pdf_dict_get(&trailer_dict, "/Type"),
                Some(PdfValue::Name(t)) if t == "/XRef"
            ) {
                return Err(CleanerError::InvalidTarget(
                    "PDF startxref object is not /Type /XRef".to_string(),
                ));
            }

            let decoded = decode_pdf_stream(&trailer_dict, &data[stm_range])?;
            parse_xref_stream_entries(&trailer_dict, &decoded, is_xref_stm_same_rev, &mut xref)?;

            if first_trailer.is_none() {
                latest_is_xref_stream = true;
                let prev_off = extract_positive_int(&trailer_dict, "/Prev");
                first_trailer = Some(trailer_dict);
                if let Some(prev) = prev_off {
                    queue.push((prev, false));
                }
            } else if let Some(prev) = extract_positive_int(&trailer_dict, "/Prev") {
                queue.push((prev, false));
            }
        }
    }

    let trailer = first_trailer
        .ok_or_else(|| CleanerError::InvalidTarget("PDF missing trailer dictionary".to_string()))?;
    let trailer_size = extract_positive_int(&trailer, "/Size")
        .and_then(|s| u32::try_from(s).ok())
        .unwrap_or(0);
    let max_xref_obj = xref.keys().next_back().copied().map_or(0, |k| k + 1);
    let max_obj_num = trailer_size.max(max_xref_obj);

    Ok(PdfParsedDocument {
        data,
        xref,
        trailer,
        prev_startxref: startxref_off,
        latest_is_xref_stream,
        max_obj_num,
    })
}

fn find_last_startxref(data: &[u8]) -> Option<usize> {
    let tail_start = data.len().saturating_sub(4096);
    let tail = &data[tail_start..];
    let needle = b"startxref";
    let mut pos = tail.len();
    while pos >= needle.len() {
        let search_slice = &tail[..pos];
        let rel = search_slice
            .windows(needle.len())
            .rposition(|w| w == needle)?;
        let abs = tail_start + rel;
        let before_ok = abs == 0 || is_pdf_whitespace(data[abs - 1]);
        let after = abs + needle.len();
        let after_ok = data.get(after).is_some_and(|b| is_pdf_whitespace(*b));
        if before_ok && after_ok {
            let num_start = skip_pdf_ws_and_comments(data, after);
            let mut num_end = num_start;
            while num_end < data.len() && data[num_end].is_ascii_digit() {
                num_end += 1;
            }
            if num_end > num_start
                && let Ok(s) = std::str::from_utf8(&data[num_start..num_end])
                && let Ok(off) = s.parse::<usize>()
            {
                return Some(off);
            }
        }
        pos = rel + needle.len() - 1;
    }
    None
}

fn parse_traditional_xref_section(
    data: &[u8],
    mut pos: usize,
    xref: &mut BTreeMap<u32, PdfXrefEntry>,
) -> Result<(PdfDict, Option<usize>, Option<usize>), CleanerError> {
    loop {
        pos = skip_pdf_ws_and_comments(data, pos);
        if pos >= data.len() {
            return Err(CleanerError::InvalidTarget(
                "truncated PDF xref table before trailer".to_string(),
            ));
        }
        if data[pos..].starts_with(b"trailer")
            && data
                .get(pos + 7)
                .is_some_and(|b| is_pdf_whitespace(*b) || *b == b'<')
        {
            pos += 7;
            break;
        }
        let Some((start_num_i64, after_start)) = parse_pdf_int_token(data, pos) else {
            return Err(CleanerError::InvalidTarget(
                "invalid PDF xref subsection header".to_string(),
            ));
        };
        let Some((count_i64, after_count)) = parse_pdf_int_token(data, after_start) else {
            return Err(CleanerError::InvalidTarget(
                "invalid PDF xref subsection count".to_string(),
            ));
        };
        if start_num_i64 < 0 || count_i64 < 0 {
            return Err(CleanerError::InvalidTarget(
                "negative PDF xref subsection range".to_string(),
            ));
        }
        let start_num = start_num_i64 as u32;
        let count = count_i64 as u32;
        pos = after_count;

        for idx in 0..count {
            let Some((off_i64, p1)) = parse_pdf_int_token(data, pos) else {
                return Err(CleanerError::InvalidTarget(
                    "invalid PDF xref entry offset".to_string(),
                ));
            };
            let Some((gen_i64, p2)) = parse_pdf_int_token(data, p1) else {
                return Err(CleanerError::InvalidTarget(
                    "invalid PDF xref entry generation".to_string(),
                ));
            };
            let p_flag = skip_pdf_ws_and_comments(data, p2);
            let Some(&flag) = data.get(p_flag) else {
                return Err(CleanerError::InvalidTarget(
                    "truncated PDF xref entry flag".to_string(),
                ));
            };
            let obj_num = start_num.saturating_add(idx);
            let entry = match flag {
                b'n' if off_i64 >= 0 && gen_i64 >= 0 => PdfXrefEntry::InUse {
                    offset: off_i64 as usize,
                    obj_gen: gen_i64 as u16,
                },
                b'f' => PdfXrefEntry::Free,
                _ => {
                    return Err(CleanerError::InvalidTarget(
                        "invalid PDF xref entry type flag".to_string(),
                    ));
                }
            };
            xref.entry(obj_num).or_insert(entry);
            pos = p_flag + 1;
        }
    }

    let (trailer_val, _) = parse_pdf_value(data, pos, true)?;
    let PdfValue::Dict(trailer_dict) = trailer_val else {
        return Err(CleanerError::InvalidTarget(
            "PDF trailer is not a dictionary".to_string(),
        ));
    };
    let xref_stm = extract_positive_int(&trailer_dict, "/XRefStm");
    let prev = extract_positive_int(&trailer_dict, "/Prev");
    Ok((trailer_dict, xref_stm, prev))
}

fn parse_xref_stream_entries(
    dict: &[(String, PdfValue)],
    decoded: &[u8],
    allow_overwrite_free: bool,
    xref: &mut BTreeMap<u32, PdfXrefEntry>,
) -> Result<(), CleanerError> {
    let Some(PdfValue::Array(w_arr)) = pdf_dict_get(dict, "/W") else {
        return Err(CleanerError::InvalidTarget(
            "PDF /XRef stream missing /W array".to_string(),
        ));
    };
    if w_arr.len() != 3 {
        return Err(CleanerError::InvalidTarget(
            "PDF /XRef stream /W must have 3 elements".to_string(),
        ));
    }
    let w = [
        as_non_neg_usize(&w_arr[0])?,
        as_non_neg_usize(&w_arr[1])?,
        as_non_neg_usize(&w_arr[2])?,
    ];
    let entry_len = w[0].saturating_add(w[1]).saturating_add(w[2]);
    if entry_len == 0 || w.iter().any(|&x| x > 8) {
        return Err(CleanerError::InvalidTarget(
            "invalid PDF /XRef /W field widths".to_string(),
        ));
    }

    let size = extract_positive_int(dict, "/Size").unwrap_or(0) as u32;
    let index_pairs: Vec<(u32, u32)> = match pdf_dict_get(dict, "/Index") {
        Some(PdfValue::Array(arr)) if arr.len() >= 2 && arr.len().is_multiple_of(2) => {
            let mut pairs = Vec::with_capacity(arr.len() / 2);
            for chunk in arr.as_chunks::<2>().0 {
                let s = as_non_neg_usize(&chunk[0])? as u32;
                let c = as_non_neg_usize(&chunk[1])? as u32;
                pairs.push((s, c));
            }
            pairs
        }
        _ => vec![(0, size)],
    };

    let mut pos = 0usize;
    for (start_obj, count) in index_pairs {
        for idx in 0..count {
            if pos + entry_len > decoded.len() {
                break;
            }
            let f0 = if w[0] == 0 {
                1u64
            } else {
                read_be_uint(&decoded[pos..pos + w[0]])
            };
            let f1 = read_be_uint(&decoded[pos + w[0]..pos + w[0] + w[1]]);
            let f2 = read_be_uint(&decoded[pos + w[0] + w[1]..pos + entry_len]);
            pos += entry_len;

            let obj_num = start_obj.saturating_add(idx);
            let entry = match f0 {
                0 => PdfXrefEntry::Free,
                1 => PdfXrefEntry::InUse {
                    offset: f1 as usize,
                    obj_gen: f2 as u16,
                },
                2 => PdfXrefEntry::Compressed {
                    obj_stm_num: f1 as u32,
                    index: f2 as usize,
                },
                _ => continue,
            };
            match xref.get(&obj_num) {
                None => {
                    xref.insert(obj_num, entry);
                }
                Some(PdfXrefEntry::Free)
                    if allow_overwrite_free && !matches!(entry, PdfXrefEntry::Free) =>
                {
                    xref.insert(obj_num, entry);
                }
                _ => {}
            }
        }
    }

    Ok(())
}

fn read_be_uint(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | u64::from(b);
    }
    v
}

fn as_non_neg_usize(val: &PdfValue) -> Result<usize, CleanerError> {
    match val {
        PdfValue::Int(n) if *n >= 0 => Ok(*n as usize),
        _ => Err(CleanerError::InvalidTarget(
            "expected non-negative PDF integer".to_string(),
        )),
    }
}

fn extract_positive_int(dict: &[(String, PdfValue)], key: &str) -> Option<usize> {
    match pdf_dict_get(dict, key) {
        Some(PdfValue::Int(n)) if *n >= 0 => Some(*n as usize),
        _ => None,
    }
}

fn pdf_dict_get<'a>(dict: &'a [(String, PdfValue)], key: &str) -> Option<&'a PdfValue> {
    dict.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

struct ParsedIndirectObj {
    obj_num: u32,
    obj_gen: u16,
    value: PdfValue,
    stream_range: Option<Range<usize>>,
}

fn parse_indirect_object_at(
    data: &[u8],
    offset: usize,
    length_resolver: Option<&dyn Fn(u32) -> Option<usize>>,
) -> Result<ParsedIndirectObj, CleanerError> {
    let Some((num_i64, p1)) = parse_pdf_int_token(data, offset) else {
        return Err(CleanerError::InvalidTarget(
            "invalid PDF indirect object number".to_string(),
        ));
    };
    let Some((gen_i64, p2)) = parse_pdf_int_token(data, p1) else {
        return Err(CleanerError::InvalidTarget(
            "invalid PDF indirect object generation".to_string(),
        ));
    };
    if num_i64 < 0 || gen_i64 < 0 {
        return Err(CleanerError::InvalidTarget(
            "negative PDF object header".to_string(),
        ));
    }
    let p_obj = skip_pdf_ws_and_comments(data, p2);
    if !data[p_obj..].starts_with(b"obj")
        || data
            .get(p_obj + 3)
            .is_some_and(|b| !is_pdf_whitespace(*b) && !is_pdf_delimiter(*b))
    {
        return Err(CleanerError::InvalidTarget(
            "missing 'obj' keyword at PDF xref offset".to_string(),
        ));
    }

    let (value, after_val) = parse_pdf_value(data, p_obj + 3, true)?;
    let p_kw = skip_pdf_ws_and_comments(data, after_val);

    let stream_range = if data[p_kw..].starts_with(b"stream")
        && data
            .get(p_kw + 6)
            .is_some_and(|b| matches!(*b, b'\r' | b'\n'))
    {
        let mut stm_start = p_kw + 6;
        if data.get(stm_start) == Some(&b'\r') && data.get(stm_start + 1) == Some(&b'\n') {
            stm_start += 2;
        } else {
            stm_start += 1;
        }
        let explicit_len = if let PdfValue::Dict(ref d) = value {
            match pdf_dict_get(d, "/Length") {
                Some(PdfValue::Int(n)) if *n >= 0 => Some(*n as usize),
                Some(PdfValue::Ref(len_obj, _)) => length_resolver.and_then(|f| f(*len_obj)),
                _ => None,
            }
        } else {
            None
        };

        let stm_end = if let Some(len) = explicit_len {
            let Some(cand_end) = stm_start.checked_add(len) else {
                return Err(CleanerError::InvalidTarget(
                    "PDF stream /Length overflows file offset".to_string(),
                ));
            };
            if cand_end > data.len() {
                return Err(CleanerError::InvalidTarget(
                    "PDF stream /Length exceeds file length".to_string(),
                ));
            }
            let after_len = skip_pdf_ws_and_comments(data, cand_end);
            let valid_endstream = data[after_len..].starts_with(b"endstream")
                && data
                    .get(after_len + b"endstream".len())
                    .is_none_or(|&b| is_pdf_whitespace(b) || is_pdf_delimiter(b));
            if !valid_endstream {
                return Err(CleanerError::InvalidTarget(
                    "PDF stream /Length does not align with endstream marker".to_string(),
                ));
            }
            cand_end
        } else if let Some(rel_end) = find_endstream_offset(&data[stm_start..]) {
            stm_start + rel_end
        } else {
            return Err(CleanerError::InvalidTarget(
                "unterminated PDF stream object".to_string(),
            ));
        };
        Some(stm_start..stm_end)
    } else {
        None
    };

    Ok(ParsedIndirectObj {
        obj_num: num_i64 as u32,
        obj_gen: gen_i64 as u16,
        value,
        stream_range,
    })
}

fn find_endstream_offset(slice: &[u8]) -> Option<usize> {
    let needle = b"endstream";
    let mut from = 0usize;
    while let Some(rel) = slice[from..]
        .windows(needle.len())
        .position(|w| w == needle)
    {
        let idx = from + rel;
        let before_ok = idx == 0 || is_pdf_whitespace(slice[idx - 1]);
        let after = idx + needle.len();
        let after_ok = after >= slice.len() || is_pdf_whitespace(slice[after]);
        if before_ok && after_ok {
            let trimmed = if idx >= 2 && &slice[idx - 2..idx] == b"\r\n" {
                idx - 2
            } else if idx >= 1 && (slice[idx - 1] == b'\n' || slice[idx - 1] == b'\r') {
                idx - 1
            } else {
                idx
            };
            return Some(trimmed);
        }
        from = idx + needle.len();
    }
    None
}

fn decode_pdf_stream(
    dict: &[(String, PdfValue)],
    raw_bytes: &[u8],
) -> Result<Vec<u8>, CleanerError> {
    let is_flate = match pdf_dict_get(dict, "/Filter") {
        None | Some(PdfValue::Null) => false,
        Some(PdfValue::Name(n)) if n == "/FlateDecode" || n == "/Fl" => true,
        Some(PdfValue::Array(arr)) if arr.is_empty() => false,
        Some(PdfValue::Array(arr))
            if arr.len() == 1
                && matches!(&arr[0], PdfValue::Name(n) if n == "/FlateDecode" || n == "/Fl") =>
        {
            true
        }
        Some(other) => {
            return Err(CleanerError::InvalidTarget(format!(
                "unsupported PDF stream filter: {other:?}"
            )));
        }
    };

    let decoded = if is_flate {
        let mut dec = ZlibDecoder::new(raw_bytes).take(PDF_MAX_DECOMPRESS_BYTES + 1);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).map_err(|e| {
            CleanerError::InvalidTarget(format!("invalid PDF FlateDecode stream: {e}"))
        })?;
        if out.len() as u64 > PDF_MAX_DECOMPRESS_BYTES {
            return Err(CleanerError::InvalidTarget(
                "PDF FlateDecode stream exceeds maximum size".to_string(),
            ));
        }
        out
    } else {
        raw_bytes.to_vec()
    };

    let parms = match pdf_dict_get(dict, "/DecodeParms") {
        Some(PdfValue::Dict(d)) => Some(d),
        Some(PdfValue::Array(arr)) => arr.first().and_then(|v| match v {
            PdfValue::Dict(d) => Some(d),
            _ => None,
        }),
        _ => None,
    };
    if let Some(pdict) = parms {
        let predictor = extract_positive_int(pdict, "/Predictor").unwrap_or(1);
        match predictor {
            1 => {}
            10..=15 => {
                let columns = extract_positive_int(pdict, "/Columns").unwrap_or(1);
                let colors = extract_positive_int(pdict, "/Colors").unwrap_or(1);
                let bpc = extract_positive_int(pdict, "/BitsPerComponent").unwrap_or(8);
                return unfilter_png_predictor(&decoded, columns, colors, bpc);
            }
            other => {
                return Err(CleanerError::InvalidTarget(format!(
                    "unsupported PDF /DecodeParms /Predictor {other}"
                )));
            }
        }
    }

    Ok(decoded)
}

fn unfilter_png_predictor(
    data: &[u8],
    columns: usize,
    colors: usize,
    bpc: usize,
) -> Result<Vec<u8>, CleanerError> {
    let bits_per_pixel = colors.checked_mul(bpc).ok_or_else(|| {
        CleanerError::InvalidTarget("PDF PNG predictor pixel bit width overflow".to_string())
    })?;
    let bpp = bits_per_pixel.div_ceil(8).max(1);
    let total_bits = columns.checked_mul(bits_per_pixel).ok_or_else(|| {
        CleanerError::InvalidTarget("PDF PNG predictor row bit width overflow".to_string())
    })?;
    let row_bytes = total_bits.div_ceil(8);
    let stride = row_bytes.checked_add(1).ok_or_else(|| {
        CleanerError::InvalidTarget("PDF PNG predictor stride overflow".to_string())
    })?;
    if data.is_empty()
        || row_bytes == 0
        || stride > data.len()
        || !data.len().is_multiple_of(stride)
    {
        return Err(CleanerError::InvalidTarget(
            "invalid PNG predictor row size in PDF stream".to_string(),
        ));
    }

    let mut out = Vec::with_capacity((data.len() / stride) * row_bytes);
    let mut prev_row = vec![0u8; row_bytes];

    for row in data.chunks_exact(stride) {
        let filter = row[0];
        let src = &row[1..];
        let mut cur = vec![0u8; row_bytes];
        for i in 0..row_bytes {
            let x = src[i];
            let left = if i >= bpp { cur[i - bpp] } else { 0 };
            let up = prev_row[i];
            let up_left = if i >= bpp { prev_row[i - bpp] } else { 0 };
            cur[i] = match filter {
                0 => x,
                1 => x.wrapping_add(left),
                2 => x.wrapping_add(up),
                3 => {
                    let avg = ((u16::from(left) + u16::from(up)) / 2) as u8;
                    x.wrapping_add(avg)
                }
                4 => x.wrapping_add(paeth_predictor(left, up, up_left)),
                other => {
                    return Err(CleanerError::InvalidTarget(format!(
                        "unsupported PNG predictor filter {other} in PDF stream"
                    )));
                }
            };
        }
        out.extend_from_slice(&cur);
        prev_row = cur;
    }

    Ok(out)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = i32::from(a);
    let b = i32::from(b);
    let c = i32::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

#[allow(clippy::too_many_arguments)]
fn append_pdf_incremental_update(
    buf: &mut Vec<u8>,
    parsed: &PdfParsedDocument<'_>,
    updated_info: Option<&((u32, u16), PdfDict)>,
    updated_root: Option<&((u32, u16), PdfDict)>,
    cleared_metadata_ref: Option<(u32, u16)>,
    extra_cleared_strings: &[(u32, u16)],
    promoted_objects: &[(u32, u16, PdfValue)],
    cleared_objstm_refs: &[(u32, u16)],
) -> Result<(), CleanerError> {
    if !buf.ends_with(b"\n") {
        buf.push(b'\n');
    }

    let mut updated_objects: Vec<(u32, u16, usize)> = Vec::new();
    let mut max_obj = parsed.max_obj_num;

    if let Some(((num, obj_gen), entries)) = updated_info {
        let off = buf.len();
        buf.extend_from_slice(format!("{num} {obj_gen} obj\n").as_bytes());
        write_pdf_dict(buf, entries);
        buf.extend_from_slice(b"\nendobj\n");
        updated_objects.push((*num, *obj_gen, off));
        max_obj = max_obj.max(*num + 1);
    }

    if let Some(((num, obj_gen), entries)) = updated_root {
        let off = buf.len();
        buf.extend_from_slice(format!("{num} {obj_gen} obj\n").as_bytes());
        write_pdf_dict(buf, entries);
        buf.extend_from_slice(b"\nendobj\n");
        updated_objects.push((*num, *obj_gen, off));
        max_obj = max_obj.max(*num + 1);
    }

    if let Some((num, obj_gen)) = cleared_metadata_ref {
        let off = buf.len();
        buf.extend_from_slice(
            format!(
                "{num} {obj_gen} obj\n<< /Type /Metadata /Subtype /XML /Length 0 >>\nstream\n\nendstream\nendobj\n"
            )
            .as_bytes(),
        );
        updated_objects.push((num, obj_gen, off));
        max_obj = max_obj.max(num + 1);
    }

    for &(num, obj_gen) in extra_cleared_strings {
        let off = buf.len();
        buf.extend_from_slice(format!("{num} {obj_gen} obj\n()\nendobj\n").as_bytes());
        updated_objects.push((num, obj_gen, off));
        max_obj = max_obj.max(num + 1);
    }

    for (num, obj_gen, val) in promoted_objects {
        let off = buf.len();
        buf.extend_from_slice(format!("{num} {obj_gen} obj\n").as_bytes());
        write_pdf_value(buf, val);
        buf.extend_from_slice(b"\nendobj\n");
        updated_objects.push((*num, *obj_gen, off));
        max_obj = max_obj.max(*num + 1);
    }

    for &(num, obj_gen) in cleared_objstm_refs {
        let off = buf.len();
        buf.extend_from_slice(
            format!(
                "{num} {obj_gen} obj\n<< /Type /ObjStm /N 0 /First 0 /Length 0 >>\nstream\n\nendstream\nendobj\n"
            )
            .as_bytes(),
        );
        updated_objects.push((num, obj_gen, off));
        max_obj = max_obj.max(num + 1);
    }

    updated_objects.sort_by_key(|(num, _, _)| *num);

    // Build updated trailer keys (preserving /Root, /Info if non-empty, /ID, etc.; updating /Size and /Prev).
    let mut new_trailer: Vec<(String, PdfValue)> = Vec::new();
    for (k, v) in &parsed.trailer {
        if matches!(
            k.as_str(),
            "/Size"
                | "/Prev"
                | "/XRefStm"
                | "/Type"
                | "/W"
                | "/Index"
                | "/Length"
                | "/Filter"
                | "/DecodeParms"
        ) {
            continue;
        }
        if k == "/Info"
            && let Some((_, info_entries)) = updated_info
            && info_entries.is_empty()
        {
            continue;
        }
        new_trailer.push((k.clone(), v.clone()));
    }
    new_trailer.push((
        "/Prev".to_string(),
        PdfValue::Int(parsed.prev_startxref as i64),
    ));

    if !parsed.latest_is_xref_stream {
        new_trailer.push(("/Size".to_string(), PdfValue::Int(i64::from(max_obj))));
        let new_xref_off = buf.len();
        buf.extend_from_slice(b"xref\n");
        for &(num, obj_gen, off) in &updated_objects {
            buf.extend_from_slice(format!("{num} 1\n{off:010} {obj_gen:05} n \n").as_bytes());
        }
        buf.extend_from_slice(b"trailer\n");
        write_pdf_dict(buf, &new_trailer);
        buf.extend_from_slice(format!("\nstartxref\n{new_xref_off}\n%%EOF\n").as_bytes());
    } else {
        let xref_stm_num = max_obj;
        let final_size = xref_stm_num + 1;
        let xref_stm_off = buf.len();
        updated_objects.push((xref_stm_num, 0, xref_stm_off));
        updated_objects.sort_by_key(|(num, _, _)| *num);

        let max_off = updated_objects
            .iter()
            .map(|(_, _, off)| *off)
            .max()
            .unwrap_or(0);
        let use_u64_offsets = max_off > u32::MAX as usize;
        let off_field_width = if use_u64_offsets { 8 } else { 4 };
        let entry_bytes = 1 + off_field_width + 2;

        let mut index_arr = Vec::with_capacity(updated_objects.len() * 2);
        let mut stm_bytes = Vec::with_capacity(updated_objects.len() * entry_bytes);
        for &(num, obj_gen, off) in &updated_objects {
            index_arr.push(PdfValue::Int(i64::from(num)));
            index_arr.push(PdfValue::Int(1));
            stm_bytes.push(1u8);
            if use_u64_offsets {
                stm_bytes.extend_from_slice(&(off as u64).to_be_bytes());
            } else {
                stm_bytes.extend_from_slice(&(off as u32).to_be_bytes());
            }
            stm_bytes.extend_from_slice(&obj_gen.to_be_bytes());
        }

        new_trailer.push(("/Type".to_string(), PdfValue::Name("/XRef".to_string())));
        new_trailer.push(("/Size".to_string(), PdfValue::Int(i64::from(final_size))));
        new_trailer.push((
            "/W".to_string(),
            PdfValue::Array(vec![
                PdfValue::Int(1),
                PdfValue::Int(off_field_width as i64),
                PdfValue::Int(2),
            ]),
        ));
        new_trailer.push(("/Index".to_string(), PdfValue::Array(index_arr)));
        new_trailer.push(("/Length".to_string(), PdfValue::Int(stm_bytes.len() as i64)));

        buf.extend_from_slice(format!("{xref_stm_num} 0 obj\n").as_bytes());
        write_pdf_dict(buf, &new_trailer);
        buf.extend_from_slice(b"\nstream\n");
        buf.extend_from_slice(&stm_bytes);
        buf.extend_from_slice(
            format!("\nendstream\nendobj\nstartxref\n{xref_stm_off}\n%%EOF\n").as_bytes(),
        );
    }

    Ok(())
}

fn write_pdf_dict(buf: &mut Vec<u8>, entries: &[(String, PdfValue)]) {
    buf.extend_from_slice(b"<<");
    for (k, v) in entries {
        buf.push(b' ');
        buf.extend_from_slice(k.as_bytes());
        buf.push(b' ');
        write_pdf_value(buf, v);
    }
    buf.extend_from_slice(b" >>");
}

fn write_pdf_value(buf: &mut Vec<u8>, val: &PdfValue) {
    match val {
        PdfValue::Null => buf.extend_from_slice(b"null"),
        PdfValue::Bool(true) => buf.extend_from_slice(b"true"),
        PdfValue::Bool(false) => buf.extend_from_slice(b"false"),
        PdfValue::Int(n) => buf.extend_from_slice(n.to_string().as_bytes()),
        PdfValue::Real(r) => buf.extend_from_slice(r.as_bytes()),
        PdfValue::Name(n) => buf.extend_from_slice(n.as_bytes()),
        PdfValue::LiteralString { decoded, .. } => {
            buf.push(b'(');
            for &b in decoded {
                match b {
                    b'\\' | b'(' | b')' => {
                        buf.push(b'\\');
                        buf.push(b);
                    }
                    b'\n' => buf.extend_from_slice(b"\\n"),
                    b'\r' => buf.extend_from_slice(b"\\r"),
                    b'\t' => buf.extend_from_slice(b"\\t"),
                    _ => buf.push(b),
                }
            }
            buf.push(b')');
        }
        PdfValue::HexString { decoded, .. } => {
            buf.push(b'<');
            for &b in decoded {
                buf.extend_from_slice(format!("{b:02X}").as_bytes());
            }
            buf.push(b'>');
        }
        PdfValue::Array(arr) => {
            buf.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    buf.push(b' ');
                }
                write_pdf_value(buf, item);
            }
            buf.push(b']');
        }
        PdfValue::Dict(entries) => write_pdf_dict(buf, entries),
        PdfValue::Ref(num, obj_gen) => {
            buf.extend_from_slice(format!("{num} {obj_gen} R").as_bytes())
        }
    }
}

fn skip_pdf_ws_and_comments(data: &[u8], mut pos: usize) -> usize {
    while pos < data.len() {
        let b = data[pos];
        if is_pdf_whitespace(b) {
            pos += 1;
        } else if b == b'%' {
            while pos < data.len() && data[pos] != b'\n' && data[pos] != b'\r' {
                pos += 1;
            }
        } else {
            break;
        }
    }
    pos
}

fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0x0C)
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn parse_pdf_int_token(data: &[u8], pos: usize) -> Option<(i64, usize)> {
    let start = skip_pdf_ws_and_comments(data, pos);
    if start >= data.len() {
        return None;
    }
    let mut end = start;
    if matches!(data[end], b'+' | b'-') {
        end += 1;
    }
    let digits_start = end;
    while end < data.len() && data[end].is_ascii_digit() {
        end += 1;
    }
    if end == digits_start {
        return None;
    }
    if data
        .get(end)
        .is_some_and(|b| !is_pdf_whitespace(*b) && !is_pdf_delimiter(*b))
    {
        return None;
    }
    let s = std::str::from_utf8(&data[start..end]).ok()?;
    let val = s.parse::<i64>().ok()?;
    Some((val, end))
}

fn parse_pdf_value(
    data: &[u8],
    pos: usize,
    track_spans: bool,
) -> Result<(PdfValue, usize), CleanerError> {
    parse_pdf_value_depth(data, pos, track_spans, 0)
}

fn parse_pdf_value_depth(
    data: &[u8],
    pos: usize,
    track_spans: bool,
    depth: usize,
) -> Result<(PdfValue, usize), CleanerError> {
    if depth > 64 {
        return Err(CleanerError::InvalidTarget(
            "PDF object nesting depth exceeded".to_string(),
        ));
    }
    let i = skip_pdf_ws_and_comments(data, pos);
    if i >= data.len() {
        return Err(CleanerError::InvalidTarget(
            "unexpected EOF while parsing PDF object".to_string(),
        ));
    }

    match data[i] {
        b'(' => {
            let close = parse_pdf_literal_string(data, i).ok_or_else(|| {
                CleanerError::InvalidTarget("unterminated PDF literal string".to_string())
            })?;
            let inner = &data[i + 1..close];
            let decoded = unescape_pdf_literal_bytes(inner);
            let span = track_spans.then_some(i + 1..close);
            Ok((
                PdfValue::LiteralString {
                    decoded,
                    raw_inner_span: span,
                },
                close + 1,
            ))
        }
        b'<' if data.get(i + 1) == Some(&b'<') => {
            let mut cur = i + 2;
            let mut entries = Vec::new();
            loop {
                cur = skip_pdf_ws_and_comments(data, cur);
                if cur + 1 < data.len() && &data[cur..cur + 2] == b">>" {
                    cur += 2;
                    break;
                }
                if cur >= data.len() {
                    return Err(CleanerError::InvalidTarget(
                        "unterminated PDF dictionary".to_string(),
                    ));
                }
                let (key_val, next_pos) = parse_pdf_value_depth(data, cur, track_spans, depth + 1)?;
                let PdfValue::Name(key) = key_val else {
                    return Err(CleanerError::InvalidTarget(
                        "PDF dictionary key must be a Name".to_string(),
                    ));
                };
                let (val, after_val) =
                    parse_pdf_value_depth(data, next_pos, track_spans, depth + 1)?;
                entries.push((key, val));
                cur = after_val;
            }
            Ok((PdfValue::Dict(entries), cur))
        }
        b'<' => {
            let close = parse_pdf_hex_string(data, i).ok_or_else(|| {
                CleanerError::InvalidTarget("unterminated PDF hex string".to_string())
            })?;
            let inner = &data[i + 1..close];
            let decoded = decode_pdf_hex_bytes(inner);
            let span = track_spans.then_some(i + 1..close);
            Ok((
                PdfValue::HexString {
                    decoded,
                    raw_inner_span: span,
                },
                close + 1,
            ))
        }
        b'[' => {
            let mut cur = i + 1;
            let mut items = Vec::new();
            loop {
                cur = skip_pdf_ws_and_comments(data, cur);
                if cur >= data.len() {
                    return Err(CleanerError::InvalidTarget(
                        "unterminated PDF array".to_string(),
                    ));
                }
                if data[cur] == b']' {
                    cur += 1;
                    break;
                }
                let (item, next_pos) = parse_pdf_value_depth(data, cur, track_spans, depth + 1)?;
                items.push(item);
                cur = next_pos;
            }
            Ok((PdfValue::Array(items), cur))
        }
        b'/' => {
            let mut end = i + 1;
            while end < data.len() && !is_pdf_whitespace(data[end]) && !is_pdf_delimiter(data[end])
            {
                end += 1;
            }
            let name = String::from_utf8_lossy(&data[i..end]).into_owned();
            Ok((PdfValue::Name(name), end))
        }
        _ => {
            let mut end = i;
            while end < data.len() && !is_pdf_whitespace(data[end]) && !is_pdf_delimiter(data[end])
            {
                end += 1;
            }
            let tok = std::str::from_utf8(&data[i..end])
                .map_err(|_| CleanerError::InvalidTarget("non-UTF8 PDF token".to_string()))?;
            match tok {
                "null" => Ok((PdfValue::Null, end)),
                "true" => Ok((PdfValue::Bool(true), end)),
                "false" => Ok((PdfValue::Bool(false), end)),
                _ => {
                    if let Ok(num) = tok.parse::<i64>() {
                        // Look ahead for indirect reference `num gen R`
                        if num >= 0
                            && let Some((gen_i64, after_gen)) = parse_pdf_int_token(data, end)
                            && gen_i64 >= 0
                        {
                            let p_r = skip_pdf_ws_and_comments(data, after_gen);
                            if data.get(p_r) == Some(&b'R')
                                && data
                                    .get(p_r + 1)
                                    .is_none_or(|b| is_pdf_whitespace(*b) || is_pdf_delimiter(*b))
                            {
                                return Ok((PdfValue::Ref(num as u32, gen_i64 as u16), p_r + 1));
                            }
                        }
                        Ok((PdfValue::Int(num), end))
                    } else if tok.parse::<f64>().is_ok() {
                        Ok((PdfValue::Real(tok.to_string()), end))
                    } else {
                        Err(CleanerError::InvalidTarget(format!(
                            "unexpected PDF token '{tok}'"
                        )))
                    }
                }
            }
        }
    }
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

fn unescape_pdf_literal_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            match raw[i + 1] {
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'b' => {
                    out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    out.push(0x0C);
                    i += 2;
                }
                b'\r' => {
                    if raw.get(i + 2) == Some(&b'\n') {
                        i += 3;
                    } else {
                        i += 2;
                    }
                }
                b'\n' => {
                    i += 2;
                }
                b'0'..=b'7' => {
                    let mut oct = raw[i + 1] - b'0';
                    let mut consumed = 2;
                    for k in 2..=3 {
                        if let Some(&d) = raw.get(i + k)
                            && (b'0'..=b'7').contains(&d)
                        {
                            oct = oct.wrapping_mul(8).wrapping_add(d - b'0');
                            consumed += 1;
                        } else {
                            break;
                        }
                    }
                    out.push(oct);
                    i += consumed;
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn decode_pdf_hex_bytes(raw: &[u8]) -> Vec<u8> {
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
    bytes
}

fn decode_pdf_bytes_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        let mut j = 2;
        while j + 1 < bytes.len() {
            units.push(u16::from_be_bytes([bytes[j], bytes[j + 1]]));
            j += 2;
        }
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        let mut j = 2;
        while j + 1 < bytes.len() {
            units.push(u16::from_le_bytes([bytes[j], bytes[j + 1]]));
            j += 2;
        }
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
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
    if depth > 2 || offset.checked_add(2).is_none_or(|end| end > tiff.len()) {
        return;
    }
    let count = (read_u16(tiff, offset, is_tiff_le(tiff)) as usize).min(256);
    let le = is_tiff_le(tiff);
    let Some(entries_end) = offset
        .checked_add(2)
        .and_then(|start| count.checked_mul(12).and_then(|sz| start.checked_add(sz)))
    else {
        return;
    };
    if entries_end > tiff.len() {
        return;
    }

    for i in 0..count {
        let Some(entry_off) = offset.checked_add(2 + i * 12) else {
            break;
        };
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
    if offset.checked_add(2).is_none_or(|end| end > tiff.len()) {
        return 0;
    }
    let count = read_u16(tiff, offset, le) as usize;
    if offset
        .checked_add(2)
        .and_then(|start| count.checked_mul(12).and_then(|sz| start.checked_add(sz)))
        .is_some_and(|end| end <= tiff.len())
    {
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
    if crate::fs_util::is_symlink_or_reparse_point(&current_meta) {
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

    #[cfg(not(windows))]
    {
        fs::set_permissions(&tmp_path, orig_meta.permissions())?;
        fs::rename(&tmp_path, path)?;
    }
    #[cfg(windows)]
    {
        let orig_perms = orig_meta.permissions();
        let was_readonly = orig_perms.readonly();
        if was_readonly {
            let mut rw_perms = orig_perms.clone();
            // Windows has no Unix mode bits (`PermissionsExt`); clearing `FILE_ATTRIBUTE_READONLY`
            // requires `set_readonly(false)` before replacing the target file.
            #[allow(clippy::permissions_set_readonly_false)]
            rw_perms.set_readonly(false);
            fs::set_permissions(path, rw_perms)?;
        }
        if let Err(err) = fs::rename(&tmp_path, path) {
            if was_readonly && let Err(perm_err) = fs::set_permissions(path, orig_perms) {
                tracing::debug!(
                    path = %path.display(),
                    error = %perm_err,
                    "failed restoring read-only permissions after rename error"
                );
            }
            return Err(CleanerError::Io(err));
        }
        fs::set_permissions(path, orig_perms)?;
    }
    guard.0 = None;

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent)
        && let Err(err) = dir.sync_all()
    {
        tracing::trace!(dir = %parent.display(), error = %err, "parent dir sync_all skipped");
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Seek;

    #[test]
    fn metadata_scrub_rejects_oversized_files_and_skips_reading_unknown_formats() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Unknown binary file (even sparse 300 MiB) must return Unknown after 16-byte probe without OOM.
        let big_unknown = tmp.path().join("blob.mp4");
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&big_unknown)
                .unwrap();
            f.write_all(b"0000ftypisom0000").unwrap();
            f.seek(std::io::SeekFrom::Start(
                MAX_METADATA_SCRUB_FILE_BYTES + 1024,
            ))
            .unwrap();
            f.write_all(&[0]).unwrap();
        }
        let report = inspect_file_metadata(&big_unknown).unwrap();
        assert_eq!(report.format, MetadataFormat::Unknown);
        assert!(!report.supported_for_scrub);
        let scrub = scrub_file_metadata(&big_unknown, false).unwrap();
        assert_eq!(scrub.format, MetadataFormat::Unknown);
        assert!(!scrub.scrubbed);

        // 2. Supported JPEG magic header exceeding MAX_METADATA_SCRUB_FILE_BYTES must fail bounded check.
        let big_jpg = tmp.path().join("huge.jpg");
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&big_jpg)
                .unwrap();
            f.write_all(&[0xFF, 0xD8, 0xFF, 0xE0]).unwrap();
            f.seek(std::io::SeekFrom::Start(
                MAX_METADATA_SCRUB_FILE_BYTES + 1024,
            ))
            .unwrap();
            f.write_all(&[0xD9]).unwrap();
        }
        assert!(inspect_file_metadata(&big_jpg).is_err());
        assert!(scrub_file_metadata(&big_jpg, false).is_err());
    }
}
