//! Tier 4 Recovery: Unused-space & full-raw streaming file carver, structural validation,
//! deduplication, and safe Different-Volume candidate exporter.
//!
//! Adapted from `sudo-py-dev/reclaim` (`lib.rs`, `detection.rs`) under the MIT License.

pub mod formats;
pub mod metadata_naming;
pub mod validation;
mod validators_ext;

use std::collections::HashSet;
use std::path::Path;

use tokio_util::sync::CancellationToken;

pub use crate::carver::formats::{
    FormatId, FormatSpec, signature_bucket, supported_carving_format_count,
    supported_carving_formats,
};
pub use crate::carver::metadata_naming::extract_metadata_filename;
use crate::carver::validation::{CandidateEnd, ValidationScratch, validate_candidate_in_window};
use crate::drives::check_destination;
use crate::fs_meta::{FreeExtentMap, compute_recoverability};
use crate::io_engine::{ReadAt, ResilientReader, stream_extents_to_writer};
use crate::model::{
    ConflictPolicy, DestinationCheck, Extent, Recoverability, RecoveryCandidate, RecoveryError,
    RecoveryExportItemResult, RecoveryExportSummary, RecoveryScanConfig, RecoveryScanProgress,
    RecoveryTier, RecoveryTimestamps, ScanCategories, ScanMode,
};
use crate::safety::{
    available_space_bytes, portable_name, validate_safe_restore_target, write_atomic_noclobber,
};

const CARVE_WINDOW_BYTES: usize = 1024 * 1024;
const CARVE_OVERLAP_BYTES: usize = 512;

/// Output returned by [`carve_source`].
pub struct CarveOutput {
    /// Carved candidates discovered across scanned ranges.
    pub candidates: Vec<RecoveryCandidate>,
    /// Total source bytes scanned by the carver.
    pub bytes_scanned: u64,
    /// Unreadable bad-sector ranges encountered during carving.
    pub bad_ranges: Vec<Extent>,
    /// `true` if cancelled via `CancellationToken`.
    pub cancelled: bool,
}

/// Streams unused extents (or full raw source in `ScanMode::FullRaw`) looking for file headers,
/// running structural validators, and deduplicating against Tier 3 metadata offsets.
#[allow(clippy::too_many_arguments)]
pub fn carve_source<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    free_map: Option<&FreeExtentMap>,
    existing_offsets: &HashSet<u64>,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
    mut on_progress: P,
    mut on_candidate: C,
) -> Result<CarveOutput, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    let total_source_bytes = reader.len()?;
    let ranges: Vec<Extent> = match config.mode {
        ScanMode::UnusedOnly => match free_map {
            Some(map) => map.free_ranges.clone(),
            None => {
                // Fail-closed: never fall back silently to full-raw scanning in UnusedOnly mode.
                return Ok(CarveOutput {
                    candidates: Vec::new(),
                    bytes_scanned: 0,
                    bad_ranges: Vec::new(),
                    cancelled: false,
                });
            }
        },
        ScanMode::FullRaw => {
            if total_source_bytes == 0 {
                Vec::new()
            } else {
                vec![Extent {
                    offset: 0,
                    length: total_source_bytes,
                }]
            }
        }
    };

    let target_total_bytes: u64 = ranges
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.length));
    let max_file_size = config.max_file_size.unwrap_or(u64::MAX);

    let mut resilient = ResilientReader::new(reader, sector_size)?;
    let mut candidates = Vec::new();
    let mut seen_starts = existing_offsets.clone();
    let mut bytes_scanned = 0u64;
    let mut buf = vec![0u8; CARVE_WINDOW_BYTES];
    let mut val_scratch = ValidationScratch::default();
    let mut cancelled = false;
    let mut reached_cap = false;

    for area in ranges {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        if reached_cap
            || config
                .max_candidates
                .is_some_and(|cap| candidates.len() >= cap)
        {
            break;
        }

        let area_end = area.offset.saturating_add(area.length);
        let mut cursor = area.offset;
        let mut jump_to: u64 = 0;

        while cursor < area_end {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            if config
                .max_candidates
                .is_some_and(|cap| candidates.len() >= cap)
            {
                reached_cap = true;
                break;
            }

            let step = usize::try_from((area_end - cursor).min(CARVE_WINDOW_BYTES as u64))
                .unwrap_or(CARVE_WINDOW_BYTES);
            let (read_n, _had_err) = resilient.read_span(cursor, &mut buf[..step], area_end)?;
            if read_n == 0 {
                break;
            }

            let window = &buf[..read_n];
            let mut idx = 0usize;
            while idx < read_n {
                if (idx & 4095) == 0 && cancel.is_cancelled() {
                    cancelled = true;
                    break;
                }
                let abs_pos = cursor.saturating_add(idx as u64);
                if abs_pos < jump_to {
                    idx = usize::try_from((jump_to - cursor).min(read_n as u64)).unwrap_or(read_n);
                    continue;
                }

                let hits = signature_bucket(window[idx]);
                if hits.is_empty() {
                    idx += 1;
                    continue;
                }

                let mut matched_end: Option<u64> = None;
                for hit in hits {
                    if idx < hit.start_backtrack {
                        continue;
                    }
                    if !quick_magic_match(hit.format, window, idx, hit.start_backtrack) {
                        continue;
                    }
                    let cand_start = abs_pos - (hit.start_backtrack as u64);
                    if seen_starts.contains(&cand_start) {
                        continue;
                    }
                    let spec = FormatSpec::for_id(hit.format);
                    if !category_possibly_enabled(&config.categories, hit.format, spec) {
                        continue;
                    }

                    let start_in_win = idx - hit.start_backtrack;
                    let outcome = validate_candidate_in_window(
                        reader,
                        hit.format,
                        cand_start,
                        area_end,
                        max_file_size.min(spec.max_size),
                        &window[start_in_win..],
                        &mut val_scratch,
                        cancel,
                    );
                    if cancel.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    if !config.categories.contains(outcome.category) {
                        continue;
                    }

                    if let CandidateEnd::Complete(len) = outcome.end {
                        if len < spec.min_size || resilient.overlaps_bad_range(cand_start, len) {
                            continue;
                        }
                        let extents = vec![Extent {
                            offset: cand_start,
                            length: len,
                        }];
                        let recoverability = if let Some(fm) = free_map {
                            compute_recoverability(&extents, Some(fm), reader, None)
                        } else {
                            Recoverability::Unverified
                        };

                        let id = *next_candidate_id;
                        *next_candidate_id += 1;
                        seen_starts.insert(cand_start);

                        let original_name = try_extract_candidate_name(
                            reader,
                            cand_start,
                            len,
                            outcome.extension,
                            &window[start_in_win..],
                            id,
                        );

                        let candidate = RecoveryCandidate {
                            id,
                            tier: RecoveryTier::RawCarving,
                            kind: outcome.kind.to_string(),
                            category: outcome.category,
                            extension: outcome.extension.to_string(),
                            original_name,
                            virtual_path: None,
                            offset: cand_start,
                            extents,
                            size_bytes: len,
                            validation: outcome.level,
                            recoverability,
                            timestamps: RecoveryTimestamps::default(),
                            resident_data: None,
                        };
                        on_candidate(&candidate);
                        candidates.push(candidate);
                        matched_end = Some(cand_start.saturating_add(len));
                        break;
                    }
                }

                if cancelled {
                    break;
                }

                if let Some(end_off) = matched_end {
                    jump_to = end_off;
                    if config
                        .max_candidates
                        .is_some_and(|cap| candidates.len() >= cap)
                    {
                        reached_cap = true;
                        break;
                    }
                    idx = usize::try_from((end_off.saturating_sub(cursor)).min(read_n as u64))
                        .unwrap_or(read_n);
                } else {
                    idx += 1;
                }
            }

            if cancelled || reached_cap {
                bytes_scanned = bytes_scanned.saturating_add(idx as u64);
                break;
            }

            let window_end = cursor.saturating_add(read_n as u64);
            let advance = if jump_to > window_end {
                let next_cursor = jump_to.min(area_end);
                next_cursor.saturating_sub(cursor)
            } else if window_end >= area_end {
                read_n as u64
            } else {
                (read_n.saturating_sub(CARVE_OVERLAP_BYTES)).max(1) as u64
            };
            bytes_scanned = bytes_scanned.saturating_add(advance);
            cursor = cursor.saturating_add(advance);

            on_progress(RecoveryScanProgress {
                phase: "carving".to_string(),
                bytes_scanned,
                total_bytes: target_total_bytes,
                candidates_found: candidates.len(),
                bad_sector_ranges: resilient.bad_range_count(),
            });
        }
    }

    Ok(CarveOutput {
        candidates,
        bytes_scanned,
        bad_ranges: resilient.bad_extents(),
        cancelled,
    })
}

fn quick_magic_match(format: FormatId, window: &[u8], idx: usize, backtrack: usize) -> bool {
    let start = idx - backtrack;
    match format {
        FormatId::Png => window.get(start..start + 8) == Some(b"\x89PNG\r\n\x1a\n"),
        FormatId::Jpeg => window.get(start..start + 3) == Some(b"\xFF\xD8\xFF"),
        FormatId::Gif => {
            window.get(start..start + 6) == Some(b"GIF87a")
                || window.get(start..start + 6) == Some(b"GIF89a")
        }
        FormatId::Riff => {
            window.get(start..start + 4) == Some(b"RIFF")
                && matches!(
                    window.get(start + 8..start + 12),
                    Some(b"WEBP" | b"WAVE" | b"AVI ")
                )
        }
        FormatId::Bmp => window.get(start..start + 2) == Some(b"BM"),
        FormatId::IsoBmff => window.get(idx..idx + 4) == Some(b"ftyp"),
        FormatId::TiffRaw => {
            matches!(
                window.get(start..start + 4),
                Some(b"II\x2A\x00" | b"MM\x00\x2A" | b"IIRO" | b"IIRS" | b"IIU\x00")
            )
        }
        FormatId::Pdf => {
            window.get(start..start + 7) == Some(b"%PDF-1.")
                || window.get(start..start + 7) == Some(b"%PDF-2.")
        }
        FormatId::Zip => window.get(start..start + 4) == Some(b"PK\x03\x04"),
        FormatId::Gzip => window.get(start..start + 3) == Some(b"\x1F\x8B\x08"),
        FormatId::Tar => window.get(idx..idx + 5) == Some(b"ustar"),
        FormatId::SevenZip => window.get(start..start + 6) == Some(b"\x37\x7A\xBC\xAF\x27\x1C"),
        FormatId::Ebml => window.get(start..start + 4) == Some(b"\x1A\x45\xDF\xA3"),
        FormatId::Ogg => window.get(start..start + 4) == Some(b"OggS"),
        FormatId::Sqlite => window.get(start..start + 16) == Some(b"SQLite format 3\0"),
        FormatId::Rtf => window.get(start..start + 5) == Some(b"{\\rtf"),
        FormatId::Chm => window.get(start..start + 4) == Some(b"ITSF"),
        FormatId::Eml => {
            window.get(start..start + 6) == Some(b"From: ")
                || window.get(start..start + 13) == Some(b"Return-Path: ")
                || window.get(start..start + 14) == Some(b"Delivered-To: ")
                || window.get(start..start + 14) == Some(b"MIME-Version: ")
        }
        FormatId::Pst => {
            window.get(start..start + 4) == Some(b"!BDN")
                && window.get(start + 8..start + 10) == Some(b"SM")
        }
        FormatId::Djvu => window.get(start..start + 8) == Some(b"AT&TFORM"),
        FormatId::PostScript => window.get(start..start + 11) == Some(b"%!PS-Adobe-"),
        FormatId::Psd => window.get(start..start + 4) == Some(b"8BPS"),
        FormatId::Ico => {
            window.get(start..start + 4) == Some(b"\x00\x00\x01\x00")
                && window
                    .get(start + 4..start + 6)
                    .is_some_and(|c| (1..=64).contains(&u16::from_le_bytes([c[0], c[1]])))
        }
        FormatId::Svg => {
            window.get(start..start + 4) == Some(b"<svg")
                || window.get(start..start + 5) == Some(b"<?xml")
        }
        FormatId::Raf => window.get(start..start + 16) == Some(b"FUJIFILMCCD-RAW "),
        FormatId::Exr => window.get(start..start + 4) == Some(b"\x76\x2F\x31\x01"),
        FormatId::Jxl => {
            window.get(start..start + 12) == Some(b"\x00\x00\x00\x0CJXL \x0D\x0A\x87\x0A")
        }
        FormatId::Blend => window.get(start..start + 7) == Some(b"BLENDER"),
        FormatId::Stl => window.get(start..start + 6) == Some(b"solid "),
        FormatId::Fbx => window.get(start..start + 23) == Some(b"Kaydara FBX Binary  \x00\x1A\x00"),
        FormatId::Flac => window.get(start..start + 4) == Some(b"fLaC"),
        FormatId::Mp3 => window.get(start..start + 3) == Some(b"ID3"),
        FormatId::Aac => {
            if let Some(hdr) = window.get(start..start + 7)
                && let Some(flen) = validators_ext::adts_frame_len(hdr)
            {
                let next_off = start.saturating_add(flen as usize);
                window
                    .get(next_off..next_off + 7)
                    .is_some_and(|nh| validators_ext::adts_frame_len(nh).is_some())
            } else {
                false
            }
        }
        FormatId::Aiff => {
            window.get(start..start + 4) == Some(b"FORM")
                && matches!(window.get(start + 8..start + 12), Some(b"AIFF" | b"AIFC"))
        }
        FormatId::Midi => window.get(start..start + 8) == Some(b"MThd\x00\x00\x00\x06"),
        FormatId::Asf => {
            window.get(start..start + 16)
                == Some(&[
                    0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00,
                    0x62, 0xCE, 0x6C,
                ])
        }
        FormatId::Flv => window.get(start..start + 4) == Some(b"FLV\x01"),
        FormatId::Mts => {
            window.get(idx) == Some(&0x47)
                && window.get(idx + 192) == Some(&0x47)
                && window.get(idx + 384) == Some(&0x47)
        }
        FormatId::Rar => window.get(start..start + 7) == Some(b"Rar!\x1A\x07\x00"),
        FormatId::Rar5 => window.get(start..start + 8) == Some(b"Rar!\x1A\x07\x01\x00"),
        FormatId::Zstd => window.get(start..start + 4) == Some(b"\x28\xB5\x2F\xFD"),
        FormatId::Xz => window.get(start..start + 6) == Some(b"\xFD7zXZ\x00"),
        FormatId::Bz2 => {
            window.get(start..start + 3) == Some(b"BZh")
                && window.get(start + 4..start + 10) == Some(b"\x31\x41\x59\x26\x53\x59")
        }
        FormatId::Lz4 => window.get(start..start + 4) == Some(b"\x04\x22\x4D\x18"),
        FormatId::Cab => window.get(start..start + 8) == Some(b"MSCF\x00\x00\x00\x00"),
        FormatId::Iso9660 => window.get(idx..idx + 6) == Some(b"CD001\x01"),
        FormatId::Dmg => window.get(start..start + 6) == Some(b"xar!\x00\x1C"),
        FormatId::Vhdx => window.get(start..start + 8) == Some(b"vhdxfile"),
        FormatId::Qcow2 => window.get(start..start + 4) == Some(b"QFI\xFB"),
        FormatId::Elf => window.get(start..start + 4) == Some(b"\x7FELF"),
        FormatId::Pe => {
            window.get(start..start + 2) == Some(b"MZ")
                && window.get(start + 60..start + 64).is_some_and(|off_b| {
                    let off = u32::from_le_bytes([off_b[0], off_b[1], off_b[2], off_b[3]]);
                    (64..=4096).contains(&off)
                })
        }
        FormatId::MachO => matches!(
            window.get(start..start + 4),
            Some(
                b"\xFE\xED\xFA\xCE"
                    | b"\xCE\xFA\xED\xFE"
                    | b"\xFE\xED\xFA\xCF"
                    | b"\xCF\xFA\xED\xFE"
                    | b"\xCA\xFE\xBA\xBE"
            )
        ),
        FormatId::Wasm => window.get(start..start + 8) == Some(b"\x00asm\x01\x00\x00\x00"),
        FormatId::Parquet => window.get(start..start + 4) == Some(b"PAR1"),
        FormatId::Pcap => matches!(
            window.get(start..start + 4),
            Some(
                b"\xD4\xC3\xB2\xA1"
                    | b"\xA1\xB2\xC3\xD4"
                    | b"\x4D\x3C\xB2\xA1"
                    | b"\xA1\xB2\x3C\x4D"
            )
        ),
        FormatId::PcapNg => {
            window.get(start..start + 4) == Some(b"\x0A\x0D\x0D\x0A")
                && matches!(
                    window.get(start + 8..start + 12),
                    Some(b"\x4D\x3C\x2B\x1A" | b"\x1A\x2B\x3C\x4D")
                )
        }
        FormatId::Kdbx => window.get(start..start + 8) == Some(b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5"),
    }
}

fn try_extract_candidate_name(
    reader: &dyn ReadAt,
    cand_start: u64,
    len: u64,
    extension: &str,
    window_slice: &[u8],
    candidate_id: u64,
) -> Option<String> {
    if !matches!(
        extension,
        "jpg"
            | "jpeg"
            | "pdf"
            | "mp3"
            | "zip"
            | "docx"
            | "xlsx"
            | "pptx"
            | "odt"
            | "ods"
            | "epub"
            | "mp4"
            | "mov"
            | "m4a"
            | "m4v"
    ) {
        return None;
    }
    const MAX_META_READ: u64 = 4 * 1024 * 1024;
    let take = usize::try_from(len.min(MAX_META_READ)).unwrap_or(4 * 1024 * 1024);
    if window_slice.len() >= take {
        return extract_metadata_filename(extension, &window_slice[..take], candidate_id);
    }
    let mut buf = vec![0u8; take];
    let got = reader.read_exact_or_eof(cand_start, &mut buf).ok()?;
    extract_metadata_filename(extension, &buf[..got], candidate_id)
}

fn category_possibly_enabled(cats: &ScanCategories, format: FormatId, spec: FormatSpec) -> bool {
    match format {
        FormatId::Riff | FormatId::IsoBmff => {
            cats.contains(crate::model::MediaCategory::Image)
                || cats.contains(crate::model::MediaCategory::Audio)
                || cats.contains(crate::model::MediaCategory::Video)
        }
        FormatId::Zip => {
            cats.contains(crate::model::MediaCategory::Archive)
                || cats.contains(crate::model::MediaCategory::Document)
        }
        FormatId::Asf => {
            cats.contains(crate::model::MediaCategory::Audio)
                || cats.contains(crate::model::MediaCategory::Video)
        }
        _ => cats.contains(spec.category),
    }
}

/// Exports selected [`RecoveryCandidate`] items to `dest_dir`.
///
/// Enforces:
/// - `validate_safe_restore_target` (blocks system/credential prefixes and traversal)
/// - `check_destination` (`SameDrive` is always rejected; `Unknown` requires
///   `allow_unknown_destination == true`)
/// - `portable_name` sanitization
/// - `write_atomic_noclobber` (`0o600` temp file + `fsync` + `persist_noclobber`)
pub fn export_candidates(
    reader: &dyn ReadAt,
    source_path: &Path,
    candidates: &[RecoveryCandidate],
    dest_dir: &Path,
    conflict_policy: ConflictPolicy,
    allow_unknown_destination: bool,
    dry_run: bool,
    forbidden_prefixes: &[std::path::PathBuf],
) -> Result<RecoveryExportSummary, RecoveryError> {
    let safe_dest = validate_safe_restore_target(dest_dir, forbidden_prefixes)?;

    match check_destination(source_path, &safe_dest) {
        DestinationCheck::Separate => {}
        DestinationCheck::SameDrive { reason } => {
            return Err(RecoveryError::SameDriveDestination {
                source_path: source_path.to_path_buf(),
                dest: safe_dest,
                reason,
            });
        }
        DestinationCheck::Unknown { reason } => {
            if !allow_unknown_destination {
                return Err(RecoveryError::UnknownDestination {
                    source_path: source_path.to_path_buf(),
                    dest: safe_dest,
                    reason,
                });
            }
        }
    }

    let total_needed: u64 = candidates
        .iter()
        .try_fold(0u64, |acc, c| acc.checked_add(c.size_bytes))
        .unwrap_or(u64::MAX);
    if !dry_run {
        std::fs::create_dir_all(&safe_dest)?;
        if let Ok(avail) = available_space_bytes(&safe_dest)
            && avail < total_needed
        {
            return Err(RecoveryError::InsufficientSpace {
                required: total_needed,
                available: avail,
            });
        }
    }

    let mut summary = RecoveryExportSummary {
        total_requested: candidates.len(),
        succeeded: 0,
        skipped: 0,
        failed: 0,
        bytes_written: 0,
        dry_run,
        items: Vec::with_capacity(candidates.len()),
    };

    for cand in candidates {
        let base_name = candidate_filename(cand);
        let planned_path = safe_dest.join(&base_name);

        if matches!(conflict_policy, ConflictPolicy::Skip) && planned_path.exists() {
            summary.skipped += 1;
            summary.items.push(RecoveryExportItemResult {
                candidate_id: Some(cand.id),
                label: base_name,
                source_desc: format!("offset:0x{:x}", cand.offset),
                destination: Some(planned_path),
                bytes_written: 0,
                skipped: true,
                dry_run,
                error: None,
            });
            continue;
        }

        if dry_run {
            summary.succeeded += 1;
            summary.bytes_written = summary.bytes_written.saturating_add(cand.size_bytes);
            summary.items.push(RecoveryExportItemResult {
                candidate_id: Some(cand.id),
                label: base_name,
                source_desc: format!("offset:0x{:x}", cand.offset),
                destination: Some(planned_path),
                bytes_written: cand.size_bytes,
                skipped: false,
                dry_run: true,
                error: None,
            });
            continue;
        }

        let mut actual_written = 0u64;
        let write_res = write_atomic_noclobber(&safe_dest, &base_name, |out| {
            use std::io::Write;
            if let Some(ref inline) = cand.resident_data {
                out.write_all(inline)?;
                actual_written = inline.len() as u64;
                return Ok(());
            }
            actual_written = stream_extents_to_writer(reader, &cand.extents, cand.size_bytes, out)?;
            Ok(())
        });

        match write_res {
            Ok(written_path) if actual_written < cand.size_bytes => {
                summary.failed += 1;
                summary.bytes_written = summary.bytes_written.saturating_add(actual_written);
                summary.items.push(RecoveryExportItemResult {
                    candidate_id: Some(cand.id),
                    label: base_name,
                    source_desc: format!("offset:0x{:x}", cand.offset),
                    destination: Some(written_path),
                    bytes_written: actual_written,
                    skipped: false,
                    dry_run: false,
                    error: Some(format!(
                        "truncated read: wrote {actual_written} of {} bytes",
                        cand.size_bytes
                    )),
                });
            }
            Ok(written_path) => {
                summary.succeeded += 1;
                summary.bytes_written = summary.bytes_written.saturating_add(actual_written);
                summary.items.push(RecoveryExportItemResult {
                    candidate_id: Some(cand.id),
                    label: base_name,
                    source_desc: format!("offset:0x{:x}", cand.offset),
                    destination: Some(written_path),
                    bytes_written: actual_written,
                    skipped: false,
                    dry_run: false,
                    error: None,
                });
            }
            Err(err) => {
                summary.failed += 1;
                summary.items.push(RecoveryExportItemResult {
                    candidate_id: Some(cand.id),
                    label: base_name,
                    source_desc: format!("offset:0x{:x}", cand.offset),
                    destination: None,
                    bytes_written: 0,
                    skipped: false,
                    dry_run: false,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(summary)
}

fn candidate_filename(cand: &RecoveryCandidate) -> String {
    if let Some(ref orig) = cand.original_name {
        return portable_name(orig);
    }
    let ext = if cand.extension.is_empty() {
        "bin"
    } else {
        cand.extension.as_str()
    };
    portable_name(&format!("recovered_{:06}_{:x}.{ext}", cand.id, cand.offset))
}
