//! Pure-Rust `untrunc`-style MP4 / MOV `moov` atom repair (Milestone v0.6.0, Feature F19).
//!
//! Reconstructs a missing `moov` box for truncated/power-loss MP4/MOV recordings using a valid
//! reference file from the same camera/encoder, without invoking external `ffmpeg`/`untrunc`
//! binaries and without ever mutating `broken_path` or `reference_path`.

use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::{MdatStrategy, RecoveryError};
use crate::safety::{
    lexical_normalize, open_readonly_nofollow, portable_name, sanitize_restore_target_leaf,
    validate_safe_restore_target, write_atomic_noclobber,
};

const MAX_INMEM_MP4_REPAIR_BYTES: u64 = 64 * 1024 * 1024;

/// Parsed ISO Base Media File Format (ISOBMFF) box header summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4AtomInfo {
    /// Four-character box type code (e.g. `ftyp`, `mdat`, `moov`).
    pub fourcc: [u8; 4],
    /// Byte offset from the start of the inspected slice.
    pub offset: u64,
    /// Total box size in bytes (including box header).
    pub size: u64,
}

/// Codec and timing template extracted from a single `trak` inside a reference `moov` atom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mp4TrackTemplate {
    /// Reference track ID (`tkhd.track_id`, or 1-based ordinal fallback).
    pub track_id: u32,
    /// Media handler FourCC (`b"vide"`, `b"soun"`, etc. from `hdlr`).
    pub handler_type: [u8; 4],
    /// Media timescale in ticks per second (from `mdhd`).
    pub timescale: u32,
    /// Inner payload of the reference `stsd` box (version/flags + entry count + sample entries).
    pub stsd_payload: Vec<u8>,
    /// Default sample duration in `timescale` units (from `stts`).
    pub sample_duration_default: u32,
}

/// Detailed report produced by [`repair_mp4_bytes`] / [`repair_mp4_file`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mp4RepairReport {
    /// Input truncated/broken recording path.
    pub broken_path: PathBuf,
    /// Healthy reference recording path.
    pub reference_path: PathBuf,
    /// Repaired output MP4/MOV path.
    pub output_path: PathBuf,
    /// Number of track templates extracted from the reference `moov`.
    pub reference_tracks: usize,
    /// Byte offset of `mdat` inside the repaired output.
    pub mdat_offset: u64,
    /// Total byte size of the `mdat` box in the repaired output.
    pub mdat_size: u64,
    /// Count of reconstructed video NALU samples.
    pub reconstructed_video_samples: usize,
    /// Count of reconstructed audio samples.
    pub reconstructed_audio_samples: usize,
    /// Estimated reconstructed playback duration in seconds.
    pub estimated_duration_secs: f64,
    /// Total bytes written to `output_path` (or planned in `dry_run`).
    pub bytes_written: u64,
    /// `true` when executed in dry-run mode without writing files.
    pub dry_run: bool,
    /// Informational notes about reconstruction assumptions or fallbacks.
    pub notes: Vec<String>,
    /// Net A/V drift compensated between video and audio tracks in milliseconds.
    #[serde(default)]
    pub drift_compensated_ms: i64,
    /// Scanning strategy used to reconstruct `mdat` samples.
    #[serde(default)]
    pub strategy_used: MdatStrategy,
}

/// Parses sequential ISOBMFF boxes in `data`, supporting 32-bit sizes, 64-bit `largesize` boxes
/// (`size == 1`), and `size == 0` EOF boxes.
#[must_use]
pub fn parse_isobmff_atoms(data: &[u8]) -> Vec<Mp4AtomInfo> {
    let mut atoms = Vec::new();
    let mut pos = 0usize;
    let total = data.len();

    while pos + 8 <= total {
        let size32 = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let fourcc = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];

        let (hdr_len, box_size) = if size32 == 1 {
            if pos + 16 > total {
                break;
            }
            let large = u64::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]);
            (16u64, large)
        } else if size32 == 0 {
            (8u64, (total - pos) as u64)
        } else {
            (8u64, u64::from(size32))
        };

        if box_size < hdr_len {
            break;
        }

        let remaining = (total - pos) as u64;
        if box_size > remaining {
            // Gracefully clamp a truncated `mdat` box in power-loss recordings.
            if &fourcc == b"mdat" {
                atoms.push(Mp4AtomInfo {
                    fourcc,
                    offset: pos as u64,
                    size: remaining,
                });
            }
            break;
        }

        atoms.push(Mp4AtomInfo {
            fourcc,
            offset: pos as u64,
            size: box_size,
        });

        let Ok(step) = usize::try_from(box_size) else {
            break;
        };
        pos = pos.saturating_add(step);
        if size32 == 0 {
            break;
        }
    }

    atoms
}

fn atom_header_len(data: &[u8], atom: &Mp4AtomInfo) -> usize {
    let off = atom.offset as usize;
    if off + 4 <= data.len()
        && u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) == 1
    {
        16
    } else {
        8
    }
}

fn atom_payload<'a>(data: &'a [u8], atom: &Mp4AtomInfo) -> &'a [u8] {
    let off = atom.offset as usize;
    let hdr = atom_header_len(data, atom);
    let start = off.saturating_add(hdr);
    let end = off
        .saturating_add(usize::try_from(atom.size).unwrap_or(usize::MAX))
        .min(data.len());
    if start <= end { &data[start..end] } else { &[] }
}

fn find_atom<'a>(data: &'a [u8], fourcc: &[u8; 4]) -> Option<(Mp4AtomInfo, &'a [u8])> {
    parse_isobmff_atoms(data)
        .into_iter()
        .find(|a| &a.fourcc == fourcc)
        .map(|a| (a, atom_payload(data, &a)))
}

/// Extracts track codec/timing templates from `moov -> trak -> mdia -> (mdhd, hdlr, minf/stbl/stsd/stts)`
/// in `reference_bytes`.
pub fn extract_reference_moov_templates(
    reference_bytes: &[u8],
) -> Result<Vec<Mp4TrackTemplate>, RecoveryError> {
    let (_moov_info, moov_payload) = find_atom(reference_bytes, b"moov")
        .ok_or_else(|| RecoveryError::InvalidFormat("reference MP4 lacks a moov atom".into()))?;

    let mut templates = Vec::new();
    let mut fallback_track_id = 1u32;

    for atom in parse_isobmff_atoms(moov_payload) {
        if &atom.fourcc != b"trak" {
            continue;
        }
        let trak_data = atom_payload(moov_payload, &atom);
        let track_id = find_atom(trak_data, b"tkhd")
            .and_then(|(_, tkhd)| parse_tkhd_track_id(tkhd))
            .unwrap_or(fallback_track_id);
        fallback_track_id = fallback_track_id.saturating_add(1);

        let Some((_, mdia_data)) = find_atom(trak_data, b"mdia") else {
            continue;
        };
        let timescale = find_atom(mdia_data, b"mdhd")
            .and_then(|(_, mdhd)| parse_mdhd_timescale(mdhd))
            .unwrap_or(90_000);
        let handler_type = find_atom(mdia_data, b"hdlr")
            .and_then(|(_, hdlr)| parse_hdlr_type(hdlr))
            .unwrap_or(*b"vide");

        let Some((_, minf_data)) = find_atom(mdia_data, b"minf") else {
            continue;
        };
        let Some((_, stbl_data)) = find_atom(minf_data, b"stbl") else {
            continue;
        };
        let Some((_, stsd_payload)) = find_atom(stbl_data, b"stsd") else {
            continue;
        };
        if stsd_payload.len() < 8 {
            continue;
        }

        let default_dur = find_atom(stbl_data, b"stts")
            .and_then(|(_, stts)| parse_stts_default_delta(stts))
            .unwrap_or(if &handler_type == b"soun" { 1024 } else { 3000 });

        templates.push(Mp4TrackTemplate {
            track_id,
            handler_type,
            timescale: timescale.max(1),
            stsd_payload: stsd_payload.to_vec(),
            sample_duration_default: default_dur.max(1),
        });
    }

    if templates.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "reference moov contains no usable trak/stsd templates".into(),
        ));
    }

    Ok(templates)
}

fn parse_tkhd_track_id(tkhd: &[u8]) -> Option<u32> {
    let version = *tkhd.first()?;
    let off = if version == 1 { 20 } else { 12 };
    let b = tkhd.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn parse_mdhd_timescale(mdhd: &[u8]) -> Option<u32> {
    let version = *mdhd.first()?;
    let off = if version == 1 { 20 } else { 12 };
    let b = mdhd.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn parse_hdlr_type(hdlr: &[u8]) -> Option<[u8; 4]> {
    let b = hdlr.get(8..12)?;
    Some([b[0], b[1], b[2], b[3]])
}

fn parse_stts_default_delta(stts: &[u8]) -> Option<u32> {
    let count = u32::from_be_bytes([*stts.get(4)?, *stts.get(5)?, *stts.get(6)?, *stts.get(7)?]);
    if count == 0 {
        return None;
    }
    let delta = u32::from_be_bytes([
        *stts.get(12)?,
        *stts.get(13)?,
        *stts.get(14)?,
        *stts.get(15)?,
    ]);
    Some(delta)
}

/// Walks 4-byte length-prefixed AVCC/HVCC NAL unit frames inside `mdat_payload`, validating
/// plausible NAL unit headers and boundaries, returning `(absolute_offset, sample_size)` where
/// `sample_size` includes the 4-byte length prefix.
#[must_use]
pub fn scan_mdat_nalu_samples(mdat_payload: &[u8], mdat_data_offset: u64) -> Vec<(u64, u32)> {
    let mut samples = Vec::new();
    let mut pos = 0usize;
    let total = mdat_payload.len();

    while pos + 5 <= total {
        let Some(nal_len) = valid_nalu_at(mdat_payload, pos) else {
            break;
        };
        let sample_size = 4usize.saturating_add(nal_len);
        let Ok(sz_u32) = u32::try_from(sample_size) else {
            break;
        };
        samples.push((mdat_data_offset.saturating_add(pos as u64), sz_u32));
        pos = pos.saturating_add(sample_size);
    }

    // If offset 0 did not start with an AVCC NALU (e.g. leading metadata/audio bytes), scan for a
    // clean chain of at least 2 consecutive valid NALUs.
    if samples.is_empty() && total >= 10 {
        let mut probe = 1usize;
        while probe + 5 <= total {
            if let Some(len1) = valid_nalu_at(mdat_payload, probe) {
                let next = probe + 4 + len1;
                if next == total || valid_nalu_at(mdat_payload, next).is_some() {
                    let mut p = probe;
                    while p + 5 <= total {
                        let Some(nl) = valid_nalu_at(mdat_payload, p) else {
                            break;
                        };
                        let sample_size = 4usize.saturating_add(nl);
                        if let Ok(sz_u32) = u32::try_from(sample_size) {
                            samples.push((mdat_data_offset.saturating_add(p as u64), sz_u32));
                        }
                        p = p.saturating_add(sample_size);
                    }
                    break;
                }
            }
            probe += 1;
        }
    }

    samples
}

fn valid_nalu_at(data: &[u8], pos: usize) -> Option<usize> {
    if pos + 5 > data.len() {
        return None;
    }
    let nal_len =
        u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
    if nal_len == 0 || nal_len > 32 * 1024 * 1024 {
        return None;
    }
    if pos + 4 + nal_len > data.len() {
        return None;
    }
    let nal_hdr = data[pos + 4];
    // Both AVC (H.264) and HEVC (H.265) mandate forbidden_zero_bit == 0.
    if (nal_hdr & 0x80) != 0 {
        return None;
    }
    let avc_type = nal_hdr & 0x1F;
    let is_avc = (1..=23).contains(&avc_type);
    let hevc_type = (nal_hdr >> 1) & 0x3F;
    let is_hevc =
        nal_len >= 2 && hevc_type <= 40 && data.get(pos + 5).is_some_and(|&b| (b & 0x07) >= 1);
    if !is_avc && !is_hevc {
        return None;
    }
    Some(nal_len)
}

/// Reconstructs a broken MP4/MOV byte stream (missing `moov`) using track templates from
/// `reference_bytes`, returning `(repaired_bytes, report)`.
pub fn repair_mp4_bytes(
    broken_bytes: &[u8],
    reference_bytes: &[u8],
) -> Result<(Vec<u8>, Mp4RepairReport), RecoveryError> {
    let templates = extract_reference_moov_templates(reference_bytes)?;
    let broken_atoms = parse_isobmff_atoms(broken_bytes);

    let mdat_atom = broken_atoms
        .iter()
        .find(|a| &a.fourcc == b"mdat")
        .copied()
        .ok_or_else(|| RecoveryError::InvalidFormat("broken MP4 contains no mdat atom".into()))?;
    let mdat_payload = atom_payload(broken_bytes, &mdat_atom);

    let ftyp_bytes: Vec<u8> = if let Some(ftyp) = broken_atoms.iter().find(|a| &a.fourcc == b"ftyp")
    {
        let start = ftyp.offset as usize;
        let end = start
            .saturating_add(ftyp.size as usize)
            .min(broken_bytes.len());
        broken_bytes[start..end].to_vec()
    } else if let Some((ref_ftyp, _)) = find_atom(reference_bytes, b"ftyp") {
        let start = ref_ftyp.offset as usize;
        let end = start
            .saturating_add(ref_ftyp.size as usize)
            .min(reference_bytes.len());
        reference_bytes[start..end].to_vec()
    } else {
        build_default_ftyp()
    };

    let new_mdat_offset = ftyp_bytes.len() as u64;
    let use_large_mdat = (mdat_payload.len() as u64).saturating_add(8) > u64::from(u32::MAX);
    let new_mdat_hdr_len = if use_large_mdat { 16u64 } else { 8u64 };
    let new_mdat_size = new_mdat_hdr_len.saturating_add(mdat_payload.len() as u64);
    let new_mdat_data_offset = new_mdat_offset.saturating_add(new_mdat_hdr_len);

    let video_samples = scan_mdat_nalu_samples(mdat_payload, new_mdat_data_offset);
    let mut notes = Vec::new();
    let has_video_track = templates.iter().any(|t| &t.handler_type == b"vide");
    let video_codec = templates
        .iter()
        .find(|t| &t.handler_type == b"vide")
        .map(detect_video_codec_from_stsd)
        .unwrap_or(VideoCodecKind::Unknown);
    let mut reconstructed_video_samples = 0usize;
    let mut reconstructed_audio_samples = 0usize;

    let audio_fallback_samples: Vec<(u64, u32)> = if !has_video_track && !mdat_payload.is_empty() {
        let sz = u32::try_from(mdat_payload.len()).unwrap_or(u32::MAX);
        notes.push("audio-only reference template: wrapped mdat payload as single chunk".into());
        vec![(new_mdat_data_offset, sz)]
    } else {
        Vec::new()
    };

    if has_video_track && video_samples.is_empty() && !mdat_payload.is_empty() {
        notes.push("no AVCC/HVCC length-prefixed NALU frames detected inside mdat".into());
    }

    let movie_timescale = 1000u32;
    let mut max_movie_duration = 0u64;
    let mut max_duration_secs = 0.0f64;
    let mut max_track_id = 0u32;
    let mut trak_boxes = Vec::with_capacity(templates.len());
    let mut assigned_video = false;
    let mut assigned_audio = false;

    for tmpl in &templates {
        max_track_id = max_track_id.max(tmpl.track_id);
        let track_samples: &[(u64, u32)] = if &tmpl.handler_type == b"vide" && !assigned_video {
            assigned_video = true;
            reconstructed_video_samples = video_samples.len();
            &video_samples
        } else if &tmpl.handler_type == b"soun" && !assigned_audio && !has_video_track {
            assigned_audio = true;
            reconstructed_audio_samples = audio_fallback_samples.len();
            &audio_fallback_samples
        } else {
            &[]
        };

        let media_duration =
            (track_samples.len() as u64).saturating_mul(u64::from(tmpl.sample_duration_default));
        let movie_duration = if tmpl.timescale > 0 {
            media_duration.saturating_mul(u64::from(movie_timescale)) / u64::from(tmpl.timescale)
        } else {
            0
        };
        max_movie_duration = max_movie_duration.max(movie_duration);
        if tmpl.timescale > 0 {
            let secs = media_duration as f64 / f64::from(tmpl.timescale);
            if secs > max_duration_secs {
                max_duration_secs = secs;
            }
        }

        let sync_indices = if &tmpl.handler_type == b"vide" {
            collect_idr_sample_indices(
                broken_bytes,
                mdat_atom,
                new_mdat_data_offset,
                track_samples,
                video_codec,
            )
        } else {
            Vec::new()
        };

        trak_boxes.push(build_trak_box(
            tmpl,
            movie_duration,
            media_duration,
            track_samples,
            &sync_indices,
        ));
    }

    let mut moov_body = build_mvhd_box(
        movie_timescale,
        max_movie_duration,
        max_track_id.saturating_add(1),
    );
    for trak in trak_boxes {
        moov_body.extend_from_slice(&trak);
    }
    let moov_box = make_box(b"moov", &moov_body);

    let mut out = Vec::with_capacity(ftyp_bytes.len() + new_mdat_size as usize + moov_box.len());
    out.extend_from_slice(&ftyp_bytes);
    if use_large_mdat {
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(b"mdat");
        out.extend_from_slice(&new_mdat_size.to_be_bytes());
    } else {
        out.extend_from_slice(&(new_mdat_size as u32).to_be_bytes());
        out.extend_from_slice(b"mdat");
    }
    out.extend_from_slice(mdat_payload);
    out.extend_from_slice(&moov_box);

    let bytes_written = out.len() as u64;
    let report = Mp4RepairReport {
        broken_path: PathBuf::new(),
        reference_path: PathBuf::new(),
        output_path: PathBuf::new(),
        reference_tracks: templates.len(),
        mdat_offset: new_mdat_offset,
        mdat_size: new_mdat_size,
        reconstructed_video_samples,
        reconstructed_audio_samples,
        estimated_duration_secs: max_duration_secs,
        bytes_written,
        dry_run: false,
        notes,
        drift_compensated_ms: 0,
        strategy_used: MdatStrategy::StrictSequential,
    };

    Ok((out, report))
}

fn collect_idr_sample_indices(
    broken_bytes: &[u8],
    mdat_atom: Mp4AtomInfo,
    new_mdat_data_offset: u64,
    samples: &[(u64, u32)],
    video_codec: VideoCodecKind,
) -> Vec<u32> {
    let mdat_payload = atom_payload(broken_bytes, &mdat_atom);
    let mut idrs = Vec::new();
    for (idx, &(abs_off, _sz)) in samples.iter().enumerate() {
        let rel = abs_off.saturating_sub(new_mdat_data_offset) as usize;
        if let Some(&nal_hdr) = mdat_payload.get(rel + 4) {
            let is_idr = match video_codec {
                VideoCodecKind::Avc => (nal_hdr & 0x1F) == 5,
                VideoCodecKind::Hevc => (16..=21).contains(&((nal_hdr >> 1) & 0x3F)),
                VideoCodecKind::Unknown => {
                    (nal_hdr & 0x1F) == 5 || (16..=21).contains(&((nal_hdr >> 1) & 0x3F))
                }
            };
            if is_idr {
                idrs.push((idx + 1) as u32);
            }
        }
    }
    idrs
}

/// Repairs a truncated MP4/MOV file at `broken_path` using `reference_path`, writing the repaired
/// file atomically (no-clobber) to `output_path`.
///
/// Strictly non-destructive: never mutates `broken_path` or `reference_path`, and validates
/// `output_path` via [`validate_safe_restore_target`].
pub fn repair_mp4_file(
    broken_path: &Path,
    reference_path: &Path,
    output_path: &Path,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<Mp4RepairReport, RecoveryError> {
    let sanitized_output = sanitize_restore_target_leaf(output_path);
    let safe_output = validate_safe_restore_target(&sanitized_output, forbidden_prefixes)?;
    if paths_collide(broken_path, &safe_output) || paths_collide(reference_path, &safe_output) {
        return Err(RecoveryError::UnsafeTargetPath {
            path: safe_output,
            reason: "repair output path must not overwrite broken or reference MP4 input"
                .to_string(),
        });
    }

    let mut broken_file = open_readonly_nofollow(broken_path)?;
    let broken_meta = broken_file.metadata()?;
    let mut ref_file = open_readonly_nofollow(reference_path)?;
    let ref_meta = ref_file.metadata()?;

    // Enforce bounded in-RAM loading and transparently stream larger MP4 inputs.
    if broken_meta.len() > MAX_INMEM_MP4_REPAIR_BYTES || ref_meta.len() > MAX_INMEM_MP4_REPAIR_BYTES
    {
        return repair_mp4_streaming(
            broken_path,
            reference_path,
            &safe_output,
            MdatStrategy::StrictSequential,
            dry_run,
            forbidden_prefixes,
        );
    }

    let mut broken_bytes = Vec::with_capacity(broken_meta.len() as usize);
    std::io::Read::by_ref(&mut broken_file)
        .take(MAX_INMEM_MP4_REPAIR_BYTES + 1)
        .read_to_end(&mut broken_bytes)?;
    let mut reference_bytes = Vec::with_capacity(ref_meta.len() as usize);
    std::io::Read::by_ref(&mut ref_file)
        .take(MAX_INMEM_MP4_REPAIR_BYTES + 1)
        .read_to_end(&mut reference_bytes)?;
    let (repaired_bytes, mut report) = repair_mp4_bytes(&broken_bytes, &reference_bytes)?;

    report.broken_path = broken_path.to_path_buf();
    report.reference_path = reference_path.to_path_buf();
    report.dry_run = dry_run;

    if dry_run {
        report.output_path = safe_output;
        report.bytes_written = repaired_bytes.len() as u64;
        return Ok(report);
    }

    let dest_dir = safe_output
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_output.clone(),
            reason: "repair output path has no parent directory".to_string(),
        })?;
    let safe_name = safe_output
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_output.clone(),
            reason: "repair output path has no filename".to_string(),
        })?;

    let written_path = write_atomic_noclobber(dest_dir, &safe_name, |out| {
        out.write_all(&repaired_bytes)?;
        Ok(())
    })?;

    report.output_path = written_path;
    report.bytes_written = repaired_bytes.len() as u64;
    Ok(report)
}

fn paths_collide(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b))
        && ca == cb
    {
        return true;
    }
    match (lexical_normalize(a), lexical_normalize(b)) {
        (Ok(na), Ok(nb)) => na == nb,
        _ => a == b,
    }
}

fn make_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 8usize.saturating_add(payload.len());
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn make_full_box(fourcc: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + body.len());
    payload.push(version);
    payload.push(((flags >> 16) & 0xFF) as u8);
    payload.push(((flags >> 8) & 0xFF) as u8);
    payload.push((flags & 0xFF) as u8);
    payload.extend_from_slice(body);
    make_box(fourcc, &payload)
}

fn build_default_ftyp() -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(b"isom");
    body.extend_from_slice(&512u32.to_be_bytes());
    body.extend_from_slice(b"isom");
    body.extend_from_slice(b"avc1");
    make_box(b"ftyp", &body)
}

fn build_mvhd_box(timescale: u32, duration: u64, next_track_id: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&timescale.to_be_bytes());
    body.extend_from_slice(&(duration.min(u64::from(u32::MAX)) as u32).to_be_bytes());
    body.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // rate = 1.0
    body.extend_from_slice(&0x0100u16.to_be_bytes()); // volume = 1.0
    body.extend_from_slice(&[0u8; 10]); // reserved
    // Unity matrix (9 * i32)
    for val in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        body.extend_from_slice(&val.to_be_bytes());
    }
    body.extend_from_slice(&[0u8; 24]); // pre_defined
    body.extend_from_slice(&next_track_id.max(2).to_be_bytes());
    make_full_box(b"mvhd", 0, 0, &body)
}

fn build_trak_box(
    tmpl: &Mp4TrackTemplate,
    movie_duration: u64,
    media_duration: u64,
    samples: &[(u64, u32)],
    sync_indices: &[u32],
) -> Vec<u8> {
    let (width, height) = if &tmpl.handler_type == b"vide" {
        extract_visual_dimensions(&tmpl.stsd_payload).unwrap_or((1920, 1080))
    } else {
        (0, 0)
    };
    let tkhd = build_tkhd_box(
        tmpl.track_id,
        movie_duration,
        width,
        height,
        &tmpl.handler_type,
    );
    let mdhd = build_mdhd_box(tmpl.timescale, media_duration);
    let hdlr = build_hdlr_box(&tmpl.handler_type);

    let media_hdr = match &tmpl.handler_type {
        b"vide" => make_full_box(b"vmhd", 0, 1, &[0u8; 8]),
        b"soun" => make_full_box(b"smhd", 0, 0, &[0u8; 4]),
        _ => make_full_box(b"nmhd", 0, 0, &[]),
    };
    let url_box = make_full_box(b"url ", 0, 1, &[]);
    let mut dref_body = Vec::with_capacity(4 + url_box.len());
    dref_body.extend_from_slice(&1u32.to_be_bytes());
    dref_body.extend_from_slice(&url_box);
    let dref = make_full_box(b"dref", 0, 0, &dref_body);
    let dinf = make_box(b"dinf", &dref);

    let stsd = make_box(b"stsd", &tmpl.stsd_payload);
    let stts = build_stts_box(samples.len() as u32, tmpl.sample_duration_default);
    let stsc = build_stsc_box(samples.len());
    let stsz = build_stsz_box(samples);
    let stco = build_chunk_offset_box(samples);

    let mut stbl_body =
        Vec::with_capacity(stsd.len() + stts.len() + stsc.len() + stsz.len() + stco.len());
    stbl_body.extend_from_slice(&stsd);
    stbl_body.extend_from_slice(&stts);
    stbl_body.extend_from_slice(&stsc);
    stbl_body.extend_from_slice(&stsz);
    stbl_body.extend_from_slice(&stco);
    if !sync_indices.is_empty() {
        stbl_body.extend_from_slice(&build_stss_box(sync_indices));
    }
    let stbl = make_box(b"stbl", &stbl_body);

    let mut minf_body = Vec::with_capacity(media_hdr.len() + dinf.len() + stbl.len());
    minf_body.extend_from_slice(&media_hdr);
    minf_body.extend_from_slice(&dinf);
    minf_body.extend_from_slice(&stbl);
    let minf = make_box(b"minf", &minf_body);

    let mut mdia_body = Vec::with_capacity(mdhd.len() + hdlr.len() + minf.len());
    mdia_body.extend_from_slice(&mdhd);
    mdia_body.extend_from_slice(&hdlr);
    mdia_body.extend_from_slice(&minf);
    let mdia = make_box(b"mdia", &mdia_body);

    let mut trak_body = Vec::with_capacity(tkhd.len() + mdia.len());
    trak_body.extend_from_slice(&tkhd);
    trak_body.extend_from_slice(&mdia);
    make_box(b"trak", &trak_body)
}

fn extract_visual_dimensions(stsd_payload: &[u8]) -> Option<(u16, u16)> {
    // stsd_payload: 4B version/flags + 4B entry_count + SampleEntry (visual width/height at +24/+26)
    let entry = stsd_payload.get(8..)?;
    if entry.len() < 36 {
        return None;
    }
    let w = u16::from_be_bytes([entry[32], entry[33]]);
    let h = u16::from_be_bytes([entry[34], entry[35]]);
    if w > 0 && h > 0 { Some((w, h)) } else { None }
}

fn build_tkhd_box(
    track_id: u32,
    duration: u64,
    width: u16,
    height: u16,
    handler_type: &[u8; 4],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(80);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&track_id.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes()); // reserved
    body.extend_from_slice(&(duration.min(u64::from(u32::MAX)) as u32).to_be_bytes());
    body.extend_from_slice(&[0u8; 8]); // reserved
    body.extend_from_slice(&0u16.to_be_bytes()); // layer
    body.extend_from_slice(&0u16.to_be_bytes()); // alternate_group
    let vol: u16 = if handler_type == b"soun" { 0x0100 } else { 0 };
    body.extend_from_slice(&vol.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // reserved
    for val in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        body.extend_from_slice(&val.to_be_bytes());
    }
    body.extend_from_slice(&(u32::from(width) << 16).to_be_bytes());
    body.extend_from_slice(&(u32::from(height) << 16).to_be_bytes());
    make_full_box(b"tkhd", 0, 0x0000_0007, &body)
}

fn build_mdhd_box(timescale: u32, duration: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(&0u32.to_be_bytes()); // creation_time
    body.extend_from_slice(&0u32.to_be_bytes()); // modification_time
    body.extend_from_slice(&timescale.to_be_bytes());
    body.extend_from_slice(&(duration.min(u64::from(u32::MAX)) as u32).to_be_bytes());
    body.extend_from_slice(&0x55C4u16.to_be_bytes()); // "und"
    body.extend_from_slice(&0u16.to_be_bytes());
    make_full_box(b"mdhd", 0, 0, &body)
}

fn build_hdlr_box(handler_type: &[u8; 4]) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
    body.extend_from_slice(handler_type);
    body.extend_from_slice(&[0u8; 12]); // reserved
    body.extend_from_slice(b"BroomieHandler\0");
    make_full_box(b"hdlr", 0, 0, &body)
}

fn build_stts_box(sample_count: u32, delta: u32) -> Vec<u8> {
    if sample_count == 0 {
        return make_full_box(b"stts", 0, 0, &0u32.to_be_bytes());
    }
    let mut body = Vec::with_capacity(12);
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&sample_count.to_be_bytes());
    body.extend_from_slice(&delta.to_be_bytes());
    make_full_box(b"stts", 0, 0, &body)
}

fn build_stsc_box(sample_count: usize) -> Vec<u8> {
    if sample_count == 0 {
        return make_full_box(b"stsc", 0, 0, &0u32.to_be_bytes());
    }
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&1u32.to_be_bytes());
    body.extend_from_slice(&1u32.to_be_bytes()); // first_chunk
    body.extend_from_slice(&1u32.to_be_bytes()); // samples_per_chunk
    body.extend_from_slice(&1u32.to_be_bytes()); // sample_description_index
    make_full_box(b"stsc", 0, 0, &body)
}

fn build_stsz_box(samples: &[(u64, u32)]) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + samples.len() * 4);
    body.extend_from_slice(&0u32.to_be_bytes()); // variable sample_size
    body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
    for &(_off, sz) in samples {
        body.extend_from_slice(&sz.to_be_bytes());
    }
    make_full_box(b"stsz", 0, 0, &body)
}

fn build_chunk_offset_box(samples: &[(u64, u32)]) -> Vec<u8> {
    let needs_co64 = samples.iter().any(|&(off, _)| off > u64::from(u32::MAX));
    if needs_co64 {
        let mut body = Vec::with_capacity(4 + samples.len() * 8);
        body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
        for &(off, _) in samples {
            body.extend_from_slice(&off.to_be_bytes());
        }
        make_full_box(b"co64", 0, 0, &body)
    } else {
        let mut body = Vec::with_capacity(4 + samples.len() * 4);
        body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
        for &(off, _) in samples {
            body.extend_from_slice(&(off as u32).to_be_bytes());
        }
        make_full_box(b"stco", 0, 0, &body)
    }
}

fn build_stss_box(sync_indices: &[u32]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + sync_indices.len() * 4);
    body.extend_from_slice(&(sync_indices.len() as u32).to_be_bytes());
    for &idx in sync_indices {
        body.extend_from_slice(&idx.to_be_bytes());
    }
    make_full_box(b"stss", 0, 0, &body)
}

fn build_stts_entries_box(entries: &[(u32, u32)]) -> Vec<u8> {
    if entries.is_empty() {
        return make_full_box(b"stts", 0, 0, &0u32.to_be_bytes());
    }
    let mut body = Vec::with_capacity(4 + entries.len() * 8);
    body.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for &(count, delta) in entries {
        body.extend_from_slice(&count.to_be_bytes());
        body.extend_from_slice(&delta.to_be_bytes());
    }
    make_full_box(b"stts", 0, 0, &body)
}

fn build_edts_box(segment_duration_movie: u64) -> Vec<u8> {
    let mut elst_body = Vec::with_capacity(16);
    elst_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
    elst_body
        .extend_from_slice(&(segment_duration_movie.min(u64::from(u32::MAX)) as u32).to_be_bytes());
    elst_body.extend_from_slice(&0i32.to_be_bytes()); // media_time = 0
    elst_body.extend_from_slice(&1i16.to_be_bytes()); // media_rate_integer = 1
    elst_body.extend_from_slice(&0i16.to_be_bytes()); // media_rate_fraction = 0
    let elst = make_full_box(b"elst", 0, 0, &elst_body);
    make_box(b"edts", &elst)
}

#[allow(clippy::too_many_arguments)]
fn build_trak_box_with_stts(
    tmpl: &Mp4TrackTemplate,
    movie_duration: u64,
    media_duration: u64,
    samples: &[(u64, u32)],
    sync_indices: &[u32],
    stts_entries: &[(u32, u32)],
    include_edts: bool,
) -> Vec<u8> {
    let (width, height) = if &tmpl.handler_type == b"vide" {
        extract_visual_dimensions(&tmpl.stsd_payload).unwrap_or((1920, 1080))
    } else {
        (0, 0)
    };
    let tkhd = build_tkhd_box(
        tmpl.track_id,
        movie_duration,
        width,
        height,
        &tmpl.handler_type,
    );
    let mdhd = build_mdhd_box(tmpl.timescale, media_duration);
    let hdlr = build_hdlr_box(&tmpl.handler_type);

    let media_hdr = match &tmpl.handler_type {
        b"vide" => make_full_box(b"vmhd", 0, 1, &[0u8; 8]),
        b"soun" => make_full_box(b"smhd", 0, 0, &[0u8; 4]),
        _ => make_full_box(b"nmhd", 0, 0, &[]),
    };
    let url_box = make_full_box(b"url ", 0, 1, &[]);
    let mut dref_body = Vec::with_capacity(4 + url_box.len());
    dref_body.extend_from_slice(&1u32.to_be_bytes());
    dref_body.extend_from_slice(&url_box);
    let dref = make_full_box(b"dref", 0, 0, &dref_body);
    let dinf = make_box(b"dinf", &dref);

    let stsd = make_box(b"stsd", &tmpl.stsd_payload);
    let stts = build_stts_entries_box(stts_entries);
    let stsc = build_stsc_box(samples.len());
    let stsz = build_stsz_box(samples);
    let stco = build_chunk_offset_box(samples);

    let mut stbl_body =
        Vec::with_capacity(stsd.len() + stts.len() + stsc.len() + stsz.len() + stco.len());
    stbl_body.extend_from_slice(&stsd);
    stbl_body.extend_from_slice(&stts);
    stbl_body.extend_from_slice(&stsc);
    stbl_body.extend_from_slice(&stsz);
    stbl_body.extend_from_slice(&stco);
    if !sync_indices.is_empty() {
        stbl_body.extend_from_slice(&build_stss_box(sync_indices));
    }
    let stbl = make_box(b"stbl", &stbl_body);

    let mut minf_body = Vec::with_capacity(media_hdr.len() + dinf.len() + stbl.len());
    minf_body.extend_from_slice(&media_hdr);
    minf_body.extend_from_slice(&dinf);
    minf_body.extend_from_slice(&stbl);
    let minf = make_box(b"minf", &minf_body);

    let mut mdia_body = Vec::with_capacity(mdhd.len() + hdlr.len() + minf.len());
    mdia_body.extend_from_slice(&mdhd);
    mdia_body.extend_from_slice(&hdlr);
    mdia_body.extend_from_slice(&minf);
    let mdia = make_box(b"mdia", &mdia_body);

    let edts = if include_edts {
        build_edts_box(movie_duration)
    } else {
        Vec::new()
    };

    let mut trak_body = Vec::with_capacity(tkhd.len() + edts.len() + mdia.len());
    trak_body.extend_from_slice(&tkhd);
    if !edts.is_empty() {
        trak_body.extend_from_slice(&edts);
    }
    trak_body.extend_from_slice(&mdia);
    make_box(b"trak", &trak_body)
}

const STREAM_WINDOW_BYTES: usize = 2 * 1024 * 1024;
const STREAM_OVERLAP_BYTES: usize = 64 * 1024;
const MAX_REF_MOOV_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
enum AudioCodecKind {
    Aac { sample_rate: u32, channels: u8 },
    Pcm { bytes_per_frame: usize },
    None,
}

fn detect_audio_codec_from_stsd(tmpl: &Mp4TrackTemplate) -> AudioCodecKind {
    // stsd payload: 4B version/flags + 4B entry_count + SampleEntry (4B size + 4B fourcc + ...)
    let Some(entry) = tmpl.stsd_payload.get(8..) else {
        return AudioCodecKind::None;
    };
    if entry.len() < 36 {
        return AudioCodecKind::None;
    }
    let fourcc = &entry[4..8];
    let channels = u16::from_be_bytes([entry[24], entry[25]]).clamp(1, 8) as u8;
    let sample_size_bits = u16::from_be_bytes([entry[26], entry[27]]);
    let sample_rate_hi = u16::from_be_bytes([entry[32], entry[33]]);

    if fourcc == b"mp4a" {
        let (asc_sr, asc_ch) = parse_esds_audio_specific_config(entry)
            .unwrap_or((u32::from(sample_rate_hi).max(44_100), channels));
        return AudioCodecKind::Aac {
            sample_rate: asc_sr,
            channels: asc_ch,
        };
    }

    if matches!(
        fourcc,
        b"lpcm" | b"sowt" | b"twos" | b"in24" | b"in32" | b"fl32" | b"fl64" | b"raw "
    ) {
        let bps = usize::from((sample_size_bits / 8).max(1));
        let frame_bytes = usize::from(channels)
            .saturating_mul(bps)
            .saturating_mul(tmpl.sample_duration_default.max(1) as usize);
        if frame_bytes > 0 && frame_bytes <= 65_536 {
            return AudioCodecKind::Pcm {
                bytes_per_frame: frame_bytes,
            };
        }
    }

    AudioCodecKind::None
}

fn parse_esds_audio_specific_config(sample_entry: &[u8]) -> Option<(u32, u8)> {
    const AAC_SAMPLE_RATES: [u32; 13] = [
        96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025,
        8_000, 7_350,
    ];
    let pos = sample_entry.windows(4).position(|w| w == b"esds")?;
    let esds_payload = sample_entry.get(pos + 4..)?;
    // Walk inside esds for DecoderSpecificInfo tag `0x05`.
    for i in 4..esds_payload.len().saturating_sub(3) {
        if esds_payload[i] == 0x05 {
            let mut j = i + 1;
            while j < esds_payload.len() && (esds_payload[j] & 0x80) != 0 {
                j += 1;
            }
            j += 1;
            if let (Some(&b0), Some(&b1)) = (esds_payload.get(j), esds_payload.get(j + 1)) {
                let freq_idx = (((b0 & 0x07) << 1) | ((b1 & 0x80) >> 7)) as usize;
                let ch_cfg = (b1 >> 3) & 0x0F;
                if let Some(&sr) = AAC_SAMPLE_RATES.get(freq_idx)
                    && (1..=8).contains(&ch_cfg)
                {
                    return Some((sr, ch_cfg));
                }
            }
        }
    }
    None
}

fn scan_top_level_atoms_file(
    file: &mut File,
    file_len: u64,
) -> Result<Vec<Mp4AtomInfo>, RecoveryError> {
    let mut atoms = Vec::new();
    let mut pos = 0u64;
    let mut hdr = [0u8; 16];

    while pos + 8 <= file_len {
        file.seek(SeekFrom::Start(pos))?;
        let to_read = usize::try_from((file_len - pos).min(16)).unwrap_or(16);
        file.read_exact(&mut hdr[..to_read])?;

        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let fourcc = [hdr[4], hdr[5], hdr[6], hdr[7]];
        let (hdr_len, box_size) = if size32 == 1 {
            if to_read < 16 {
                break;
            }
            let large = u64::from_be_bytes([
                hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
            ]);
            (16u64, large)
        } else if size32 == 0 {
            (8u64, file_len - pos)
        } else {
            (8u64, u64::from(size32))
        };

        if box_size < hdr_len {
            break;
        }
        let remaining = file_len - pos;
        if box_size > remaining {
            if &fourcc == b"mdat" {
                atoms.push(Mp4AtomInfo {
                    fourcc,
                    offset: pos,
                    size: remaining,
                });
            }
            break;
        }
        atoms.push(Mp4AtomInfo {
            fourcc,
            offset: pos,
            size: box_size,
        });
        pos = pos.saturating_add(box_size);
        if size32 == 0 {
            break;
        }
    }
    Ok(atoms)
}

fn read_atom_bytes(
    file: &mut File,
    atom: &Mp4AtomInfo,
    max_bytes: u64,
) -> Result<Vec<u8>, RecoveryError> {
    if atom.size > max_bytes {
        return Err(RecoveryError::InvalidFormat(format!(
            "ISOBMFF box {:?} ({} bytes) exceeds safety bound ({max_bytes} bytes)",
            std::str::from_utf8(&atom.fourcc).unwrap_or("????"),
            atom.size
        )));
    }
    let len = usize::try_from(atom.size)
        .map_err(|_| RecoveryError::InvalidFormat("ISOBMFF box too large for memory".into()))?;
    let mut buf = vec![0u8; len];
    file.seek(SeekFrom::Start(atom.offset))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn atom_header_len_file(file: &mut File, atom: &Mp4AtomInfo) -> Result<u64, RecoveryError> {
    let mut hdr = [0u8; 4];
    file.seek(SeekFrom::Start(atom.offset))?;
    file.read_exact(&mut hdr)?;
    Ok(if u32::from_be_bytes(hdr) == 1 { 16 } else { 8 })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VideoCodecKind {
    Avc,
    Hevc,
    Unknown,
}

fn detect_video_codec_from_stsd(tmpl: &Mp4TrackTemplate) -> VideoCodecKind {
    let Some(entry) = tmpl.stsd_payload.get(8..) else {
        return VideoCodecKind::Unknown;
    };
    if entry.len() >= 8 {
        let fourcc = &entry[4..8];
        if matches!(fourcc, b"avc1" | b"avc2" | b"avc3" | b"avc4") {
            return VideoCodecKind::Avc;
        }
        if matches!(fourcc, b"hvc1" | b"hev1" | b"dvh1" | b"dvhe") {
            return VideoCodecKind::Hevc;
        }
    }
    if tmpl.stsd_payload.windows(4).any(|w| w == b"avcC") {
        VideoCodecKind::Avc
    } else if tmpl.stsd_payload.windows(4).any(|w| w == b"hvcC") {
        VideoCodecKind::Hevc
    } else {
        VideoCodecKind::Unknown
    }
}

fn detect_video_nalu_info(
    data: &[u8],
    pos: usize,
    video_codec: VideoCodecKind,
) -> Option<(usize, bool)> {
    let nal_len = valid_nalu_at(data, pos)?;
    let nal_hdr = data[pos + 4];
    let avc_type = nal_hdr & 0x1F;
    let hevc_type = (nal_hdr >> 1) & 0x3F;
    let is_hevc_idr = nal_len >= 2
        && (16..=21).contains(&hevc_type)
        && data.get(pos + 5).is_some_and(|&b| (b & 0x07) >= 1);
    let is_idr = match video_codec {
        VideoCodecKind::Avc => {
            if !(1..=23).contains(&avc_type) {
                return None;
            }
            avc_type == 5
        }
        VideoCodecKind::Hevc => {
            if nal_len < 2 || hevc_type > 40 || !data.get(pos + 5).is_some_and(|&b| (b & 0x07) >= 1)
            {
                return None;
            }
            is_hevc_idr
        }
        VideoCodecKind::Unknown => avc_type == 5 || is_hevc_idr,
    };
    Some((nal_len, is_idr))
}

fn adts_frame_at_with_hdr(data: &[u8], pos: usize) -> Option<(usize, usize)> {
    let frame_len = valid_adts_frame_at(data, pos)?;
    let hdr_len = if (data[pos + 1] & 0x01) == 0 { 9 } else { 7 };
    if frame_len <= hdr_len {
        return None;
    }
    Some((frame_len, hdr_len))
}

fn valid_adts_frame_at(data: &[u8], pos: usize) -> Option<usize> {
    if pos + 7 > data.len() {
        return None;
    }
    if data[pos] != 0xFF || (data[pos + 1] & 0xF6) != 0xF0 {
        return None;
    }
    let freq_idx = (data[pos + 2] >> 2) & 0x0F;
    if freq_idx >= 13 {
        return None;
    }
    let frame_len = (((data[pos + 3] & 0x03) as usize) << 11)
        | ((data[pos + 4] as usize) << 3)
        | (((data[pos + 5] & 0xE0) as usize) >> 5);
    if !(7..=8192).contains(&frame_len) || pos + frame_len > data.len() {
        return None;
    }
    Some(frame_len)
}

fn has_plausible_audio_entropy(slice: &[u8]) -> bool {
    if slice.len() < 16 {
        return false;
    }
    if slice.starts_with(b"GPMF")
        || slice.starts_with(b"djmd")
        || slice.starts_with(b"DEVC")
        || slice.starts_with(b"STRM")
        || slice.starts_with(b"free")
        || slice.starts_with(b"skip")
    {
        return false;
    }
    let first = slice[0];
    if slice.iter().all(|&b| b == first) {
        return false;
    }
    // Require at least 4 distinct byte values in the first 64 bytes to reject zero/constant padding.
    let probe = &slice[..slice.len().min(64)];
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for &b in probe {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
            if distinct >= 4 {
                return true;
            }
        }
    }
    false
}

fn is_video_chain_at(
    data: &[u8],
    pos: usize,
    video_codec: VideoCodecKind,
    is_last_window: bool,
) -> bool {
    let Some((len1, _)) = detect_video_nalu_info(data, pos, video_codec) else {
        return false;
    };
    let next = pos + 4 + len1;
    if next == data.len() && is_last_window {
        return true;
    }
    detect_video_nalu_info(data, next, video_codec).is_some()
}

fn is_av_sync_at(
    data: &[u8],
    pos: usize,
    video_codec: VideoCodecKind,
    audio_codec: AudioCodecKind,
    is_last_window: bool,
    depth: u8,
) -> bool {
    let Some((len1, _)) = detect_video_nalu_info(data, pos, video_codec) else {
        return false;
    };
    let next = pos + 4 + len1;
    if next == data.len() && is_last_window {
        return true;
    }
    if detect_video_nalu_info(data, next, video_codec).is_some() {
        return true;
    }
    if let Some(adts_len) = valid_adts_frame_at(data, next) {
        let after_adts = next + adts_len;
        if (after_adts == data.len() && is_last_window)
            || valid_adts_frame_at(data, after_adts).is_some()
            || detect_video_nalu_info(data, after_adts, video_codec).is_some()
        {
            return true;
        }
    }
    if let AudioCodecKind::Pcm { bytes_per_frame } = audio_codec
        && bytes_per_frame > 0
        && next + bytes_per_frame <= data.len()
        && ((next + bytes_per_frame == data.len() && is_last_window)
            || detect_video_nalu_info(data, next + bytes_per_frame, video_codec).is_some())
    {
        return true;
    }
    if depth == 0
        && let AudioCodecKind::Aac {
            sample_rate,
            channels,
        } = audio_codec
        && (8_000..=96_000).contains(&sample_rate)
        && (1..=8).contains(&channels)
        && next + 16 <= data.len()
        && ((data[next] >> 5) & 0x07) <= 6
    {
        let min_off = next + 16;
        let max_off = (next + 4096).min(data.len());
        for probe in min_off..max_off {
            if is_av_sync_at(data, probe, video_codec, audio_codec, is_last_window, 1)
                && has_plausible_audio_entropy(&data[next..probe])
            {
                return true;
            }
        }
        if is_last_window && data.len() - next <= 4096 && has_plausible_audio_entropy(&data[next..])
        {
            return true;
        }
    }
    false
}

fn probe_raw_aac_frame_len(
    data: &[u8],
    pos: usize,
    video_codec: VideoCodecKind,
    audio_codec: AudioCodecKind,
    is_last_window: bool,
) -> Option<usize> {
    let AudioCodecKind::Aac {
        sample_rate,
        channels,
    } = audio_codec
    else {
        return None;
    };
    if !(8_000..=96_000).contains(&sample_rate) || !(1..=8).contains(&channels) {
        return None;
    }
    if pos + 16 > data.len() {
        return None;
    }
    let id_syn_ele = (data[pos] >> 5) & 0x07;
    if id_syn_ele > 6 {
        return None;
    }
    // Look ahead for the next synchronized video NALU or ADTS frame within 16..=4096 bytes.
    let min_off = pos + 16;
    let max_off = (pos + 4096).min(data.len());
    let mut probe = min_off;
    while probe < max_off {
        if is_av_sync_at(data, probe, video_codec, audio_codec, is_last_window, 1)
            || valid_adts_frame_at(data, probe).is_some()
        {
            let flen = probe - pos;
            if has_plausible_audio_entropy(&data[pos..probe]) {
                return Some(flen);
            }
            return None;
        }
        probe += 1;
    }
    if is_last_window && data.len() - pos <= 4096 && has_plausible_audio_entropy(&data[pos..]) {
        return Some(data.len() - pos);
    }
    None
}

fn is_resync_point(
    data: &[u8],
    pos: usize,
    video_codec: VideoCodecKind,
    audio_codec: AudioCodecKind,
    is_last_window: bool,
) -> bool {
    if is_av_sync_at(data, pos, video_codec, audio_codec, is_last_window, 0) {
        return true;
    }
    if let Some(flen) = valid_adts_frame_at(data, pos) {
        let next = pos + flen;
        if (next == data.len() && is_last_window)
            || valid_adts_frame_at(data, next).is_some()
            || is_video_chain_at(data, next, video_codec, is_last_window)
        {
            return true;
        }
    }
    if matches!(audio_codec, AudioCodecKind::Pcm { bytes_per_frame } if bytes_per_frame > 0)
        && let AudioCodecKind::Pcm { bytes_per_frame } = audio_codec
        && pos + bytes_per_frame <= data.len()
        && is_video_chain_at(data, pos + bytes_per_frame, video_codec, is_last_window)
    {
        return true;
    }
    false
}

/// Streams `broken_path` in bounded 2 MiB sliding windows with 64 KiB overlap (never loading
/// multi-GiB recordings into RAM), reconstructs independent `vide` and `soun` tracks with
/// `MdatStrategy` demuxing/resync and A/V drift compensation, and writes the repaired MP4/MOV
/// atomically (no-clobber) to `output_path`.
///
/// Strictly read-only on `broken_path` and `reference_path`.
pub fn repair_mp4_streaming(
    broken_path: &Path,
    reference_path: &Path,
    output_path: &Path,
    strategy: MdatStrategy,
    dry_run: bool,
    forbidden_prefixes: &[PathBuf],
) -> Result<Mp4RepairReport, RecoveryError> {
    let sanitized_output = sanitize_restore_target_leaf(output_path);
    let safe_output = validate_safe_restore_target(&sanitized_output, forbidden_prefixes)?;
    if paths_collide(broken_path, &safe_output) || paths_collide(reference_path, &safe_output) {
        return Err(RecoveryError::UnsafeTargetPath {
            path: safe_output,
            reason: "repair output path must not overwrite broken or reference MP4 input"
                .to_string(),
        });
    }

    // Read only bounded ftyp/moov boxes from reference_path (`O_NOFOLLOW` on Unix).
    let mut ref_file = open_readonly_nofollow(reference_path)?;
    let ref_len = ref_file.metadata()?.len();
    let ref_atoms = scan_top_level_atoms_file(&mut ref_file, ref_len)?;
    let ref_moov = ref_atoms
        .iter()
        .find(|a| &a.fourcc == b"moov")
        .copied()
        .ok_or_else(|| RecoveryError::InvalidFormat("reference MP4 lacks a moov atom".into()))?;
    let ref_moov_bytes = read_atom_bytes(&mut ref_file, &ref_moov, MAX_REF_MOOV_BYTES)?;
    let templates = extract_reference_moov_templates(&ref_moov_bytes)?;
    let ref_ftyp_bytes = if let Some(ref_ftyp) = ref_atoms.iter().find(|a| &a.fourcc == b"ftyp") {
        read_atom_bytes(&mut ref_file, ref_ftyp, 4096)?
    } else {
        build_default_ftyp()
    };

    // Inspect top-level structure of broken_path strictly read-only (`O_NOFOLLOW` on Unix).
    let mut broken_file = open_readonly_nofollow(broken_path)?;
    let broken_len = broken_file.metadata()?.len();
    let broken_atoms = scan_top_level_atoms_file(&mut broken_file, broken_len)?;

    let ftyp_bytes = if let Some(ftyp) = broken_atoms.iter().find(|a| &a.fourcc == b"ftyp") {
        if ftyp.size <= 4096 {
            read_atom_bytes(&mut broken_file, ftyp, 4096)?
        } else {
            ref_ftyp_bytes
        }
    } else {
        ref_ftyp_bytes
    };

    let (src_mdat_data_offset, mdat_payload_len) =
        if let Some(mdat) = broken_atoms.iter().find(|a| &a.fourcc == b"mdat") {
            let hdr_len = atom_header_len_file(&mut broken_file, mdat)?;
            (
                mdat.offset.saturating_add(hdr_len),
                mdat.size.saturating_sub(hdr_len),
            )
        } else if strategy == MdatStrategy::MdatHeaderlessRecovery {
            let start = broken_atoms
                .iter()
                .find(|a| &a.fourcc == b"ftyp")
                .map_or(0, |f| f.offset.saturating_add(f.size));
            (start, broken_len.saturating_sub(start))
        } else {
            return Err(RecoveryError::InvalidFormat(
                "broken MP4 contains no mdat atom".into(),
            ));
        };

    let new_mdat_offset = ftyp_bytes.len() as u64;
    let use_large_mdat = mdat_payload_len.saturating_add(8) > u64::from(u32::MAX);
    let new_mdat_hdr_len = if use_large_mdat { 16u64 } else { 8u64 };
    let new_mdat_size = new_mdat_hdr_len.saturating_add(mdat_payload_len);
    let new_mdat_data_offset = new_mdat_offset.saturating_add(new_mdat_hdr_len);

    let has_video_track = templates.iter().any(|t| &t.handler_type == b"vide");
    let video_codec = templates
        .iter()
        .find(|t| &t.handler_type == b"vide")
        .map(detect_video_codec_from_stsd)
        .unwrap_or(VideoCodecKind::Unknown);
    let soun_template = templates.iter().find(|t| &t.handler_type == b"soun");
    let audio_codec = soun_template
        .map(detect_audio_codec_from_stsd)
        .unwrap_or(AudioCodecKind::None);
    let allow_raw_aac = matches!(audio_codec, AudioCodecKind::Aac { .. });

    let mut video_samples: Vec<(u64, u32)> = Vec::new();
    let mut video_sync_indices: Vec<u32> = Vec::new();
    let mut audio_samples: Vec<(u64, u32)> = Vec::new();
    let mut notes = Vec::new();

    if strategy == MdatStrategy::MdatHeaderlessRecovery
        && !broken_atoms.iter().any(|a| &a.fourcc == b"mdat")
    {
        notes.push("headerless mdat recovery mode: scanned raw payload without mdat box".into());
    }

    // Stream mdat in bounded 2 MiB sliding windows with 64 KiB overlap.
    let mut win_buf = vec![0u8; STREAM_WINDOW_BYTES];
    let mut win_rel = 0u64;
    let mut consumed_rel = 0u64;
    let mut synchronized = false;

    while win_rel < mdat_payload_len {
        let rem = mdat_payload_len - win_rel;
        let to_read =
            usize::try_from(rem.min(STREAM_WINDOW_BYTES as u64)).unwrap_or(STREAM_WINDOW_BYTES);
        broken_file.seek(SeekFrom::Start(
            src_mdat_data_offset.saturating_add(win_rel),
        ))?;
        broken_file.read_exact(&mut win_buf[..to_read])?;

        let window = &win_buf[..to_read];
        let is_last_window = win_rel.saturating_add(to_read as u64) >= mdat_payload_len;
        let safe_limit = if is_last_window {
            to_read
        } else {
            to_read.saturating_sub(STREAM_OVERLAP_BYTES).max(1)
        };

        let mut pos = usize::try_from(consumed_rel.saturating_sub(win_rel)).unwrap_or(0);
        match strategy {
            MdatStrategy::StrictSequential => {
                while pos < safe_limit && pos + 5 <= to_read {
                    if let Some((nal_len, is_idr)) =
                        detect_video_nalu_info(window, pos, video_codec)
                    {
                        let sample_size = 4usize.saturating_add(nal_len);
                        if let Ok(sz_u32) = u32::try_from(sample_size) {
                            let abs_rel = win_rel.saturating_add(pos as u64);
                            video_samples
                                .push((new_mdat_data_offset.saturating_add(abs_rel), sz_u32));
                            if is_idr {
                                video_sync_indices.push(video_samples.len() as u32);
                            }
                            pos += sample_size;
                            continue;
                        }
                    }
                    if !is_last_window && pos > 0 {
                        let raw_len = u32::from_be_bytes([
                            window[pos],
                            window[pos + 1],
                            window[pos + 2],
                            window[pos + 3],
                        ]) as usize;
                        let h0 = window[pos + 4];
                        if raw_len > 0
                            && raw_len <= STREAM_WINDOW_BYTES.saturating_sub(64)
                            && pos + 4 + raw_len > to_read
                            && (h0 & 0x80) == 0
                        {
                            // Genuine NALU straddling window boundary; re-window at `pos`.
                            break;
                        }
                    }
                    if !is_last_window || (video_samples.is_empty() && pos + 1 < to_read) {
                        pos += 1;
                    } else {
                        break;
                    }
                }
                if is_last_window {
                    break;
                }
            }
            MdatStrategy::InterleavedAvScan | MdatStrategy::MdatHeaderlessRecovery => {
                while pos < safe_limit {
                    if has_video_track
                        && let Some((nal_len, is_idr)) =
                            detect_video_nalu_info(window, pos, video_codec)
                        && (synchronized
                            || is_av_sync_at(
                                window,
                                pos,
                                video_codec,
                                audio_codec,
                                is_last_window,
                                0,
                            ))
                    {
                        let sample_size = 4usize.saturating_add(nal_len);
                        if let Ok(sz_u32) = u32::try_from(sample_size) {
                            let abs_rel = win_rel.saturating_add(pos as u64);
                            video_samples
                                .push((new_mdat_data_offset.saturating_add(abs_rel), sz_u32));
                            if is_idr {
                                video_sync_indices.push(video_samples.len() as u32);
                            }
                            synchronized = true;
                            pos += sample_size;
                            continue;
                        }
                    }

                    if soun_template.is_some()
                        && let Some((adts_len, adts_hdr_len)) = adts_frame_at_with_hdr(window, pos)
                    {
                        let next_pos = pos + adts_len;
                        let next_ok = (next_pos == to_read && is_last_window)
                            || valid_adts_frame_at(window, next_pos).is_some()
                            || (has_video_track
                                && detect_video_nalu_info(window, next_pos, video_codec).is_some());
                        if synchronized || next_ok {
                            // Strip 7- or 9-byte ADTS header so ISO BMFF `mp4a` indexes raw AAC payload.
                            let abs_rel = win_rel.saturating_add(pos as u64);
                            let raw_off = new_mdat_data_offset
                                .saturating_add(abs_rel)
                                .saturating_add(adts_hdr_len as u64);
                            let raw_len = (adts_len - adts_hdr_len) as u32;
                            audio_samples.push((raw_off, raw_len));
                            synchronized = true;
                            pos = next_pos;
                            continue;
                        }
                    }

                    if soun_template.is_some()
                        && let AudioCodecKind::Pcm { bytes_per_frame } = audio_codec
                        && bytes_per_frame > 0
                        && pos + bytes_per_frame <= to_read
                        && (synchronized
                            || (has_video_track
                                && is_video_chain_at(
                                    window,
                                    pos + bytes_per_frame,
                                    video_codec,
                                    is_last_window,
                                )))
                    {
                        let abs_rel = win_rel.saturating_add(pos as u64);
                        audio_samples.push((
                            new_mdat_data_offset.saturating_add(abs_rel),
                            bytes_per_frame as u32,
                        ));
                        synchronized = true;
                        pos += bytes_per_frame;
                        continue;
                    }

                    if soun_template.is_some()
                        && allow_raw_aac
                        && synchronized
                        && let Some(aac_len) = probe_raw_aac_frame_len(
                            window,
                            pos,
                            video_codec,
                            audio_codec,
                            is_last_window,
                        )
                    {
                        let abs_rel = win_rel.saturating_add(pos as u64);
                        audio_samples
                            .push((new_mdat_data_offset.saturating_add(abs_rel), aac_len as u32));
                        pos += aac_len;
                        continue;
                    }

                    // If an un-finished NALU header sits near `safe_limit` and extends beyond `to_read`,
                    // pause and shift the sliding window to start at `pos`.
                    if !is_last_window && pos > 0 && pos + 5 <= to_read {
                        let nal_len = u32::from_be_bytes([
                            window[pos],
                            window[pos + 1],
                            window[pos + 2],
                            window[pos + 3],
                        ]) as usize;
                        if nal_len > 0
                            && nal_len <= STREAM_WINDOW_BYTES
                            && (window[pos + 4] & 0x80) == 0
                            && pos + 4 + nal_len > to_read
                        {
                            break;
                        }
                    }

                    // Gap / telemetry / padding resync loop (never breaks early).
                    synchronized = false;
                    pos += 1;
                    while pos < safe_limit {
                        if is_resync_point(window, pos, video_codec, audio_codec, is_last_window) {
                            break;
                        }
                        pos += 1;
                    }
                }
            }
        }

        consumed_rel = win_rel.saturating_add(pos as u64);
        if is_last_window && consumed_rel >= mdat_payload_len {
            break;
        }
        if is_last_window {
            // Finished trailing bytes in final window.
            break;
        }
        let next_win = consumed_rel.max(win_rel.saturating_add(1));
        if next_win <= win_rel {
            break;
        }
        win_rel = next_win;
    }

    if !has_video_track && audio_samples.is_empty() && mdat_payload_len > 0 {
        let sz = u32::try_from(mdat_payload_len).unwrap_or(u32::MAX);
        notes.push("audio-only reference template: wrapped mdat payload as single chunk".into());
        audio_samples.push((new_mdat_data_offset, sz));
    }
    if has_video_track && video_samples.is_empty() && mdat_payload_len > 0 {
        notes.push("no AVCC/HVCC length-prefixed NALU frames detected inside mdat".into());
    }

    // Compute track durations & A/V drift compensation.
    let movie_timescale = 1000u32;
    let vide_tmpl = templates.iter().find(|t| &t.handler_type == b"vide");
    let raw_video_media_dur = vide_tmpl.map_or(0, |v| {
        (video_samples.len() as u64).saturating_mul(u64::from(v.sample_duration_default))
    });
    let raw_video_movie_dur = vide_tmpl.map_or(0, |v| {
        raw_video_media_dur.saturating_mul(u64::from(movie_timescale))
            / u64::from(v.timescale.max(1))
    });
    let raw_audio_media_dur = soun_template.map_or(0, |a| {
        (audio_samples.len() as u64).saturating_mul(u64::from(a.sample_duration_default))
    });
    let raw_audio_movie_dur = soun_template.map_or(0, |a| {
        raw_audio_media_dur.saturating_mul(u64::from(movie_timescale))
            / u64::from(a.timescale.max(1))
    });

    struct AdjustedAudioStts {
        entries: Vec<(u32, u32)>,
        media_duration: u64,
        movie_duration: u64,
    }

    let mut drift_compensated_ms = 0i64;
    let mut adjusted_audio_stts: Option<AdjustedAudioStts> = None;
    if let (Some(v_tmpl), Some(a_tmpl)) = (vide_tmpl, soun_template)
        && !video_samples.is_empty()
        && !audio_samples.is_empty()
    {
        let frame_ms = ((u64::from(v_tmpl.sample_duration_default) * u64::from(movie_timescale))
            / u64::from(v_tmpl.timescale.max(1)))
        .max(1);
        let diff_ms = raw_video_movie_dur as i64 - raw_audio_movie_dur as i64;
        if diff_ms.unsigned_abs() > frame_ms {
            let target_audio_media_dur = (raw_video_movie_dur
                .saturating_mul(u64::from(a_tmpl.timescale.max(1))))
                / u64::from(movie_timescale);
            let count = audio_samples.len() as u64;
            let base_delta = (target_audio_media_dur / count).max(1);
            let rem = target_audio_media_dur.saturating_sub(base_delta.saturating_mul(count));
            let mut stts_entries = Vec::new();
            if rem == 0 || count == 1 {
                stts_entries.push((
                    audio_samples.len() as u32,
                    u32::try_from(base_delta.saturating_add(rem)).unwrap_or(u32::MAX),
                ));
            } else {
                stts_entries.push((
                    (audio_samples.len() - 1) as u32,
                    u32::try_from(base_delta).unwrap_or(u32::MAX),
                ));
                stts_entries.push((
                    1u32,
                    u32::try_from(base_delta.saturating_add(rem)).unwrap_or(u32::MAX),
                ));
            }
            let new_media_dur = stts_entries.iter().fold(0u64, |acc, &(c, d)| {
                acc.saturating_add(u64::from(c) * u64::from(d))
            });
            let new_movie_dur = new_media_dur.saturating_mul(u64::from(movie_timescale))
                / u64::from(a_tmpl.timescale.max(1));
            drift_compensated_ms = diff_ms;
            adjusted_audio_stts = Some(AdjustedAudioStts {
                entries: stts_entries,
                media_duration: new_media_dur,
                movie_duration: new_movie_dur,
            });
            notes.push(format!(
                "compensated A/V drift by {drift_compensated_ms} ms via soun stts + edts"
            ));
        }
    }

    let mut max_movie_duration = 0u64;
    let mut max_duration_secs = 0.0f64;
    let mut max_track_id = 0u32;
    let mut trak_boxes = Vec::with_capacity(templates.len());
    let mut assigned_video = false;
    let mut assigned_audio = false;
    let mut reconstructed_video_samples = 0usize;
    let mut reconstructed_audio_samples = 0usize;

    for tmpl in &templates {
        max_track_id = max_track_id.max(tmpl.track_id);
        let is_vide = &tmpl.handler_type == b"vide" && !assigned_video;
        let is_soun = &tmpl.handler_type == b"soun" && !assigned_audio;

        let track_samples: &[(u64, u32)] = if is_vide {
            assigned_video = true;
            reconstructed_video_samples = video_samples.len();
            &video_samples
        } else if is_soun {
            assigned_audio = true;
            reconstructed_audio_samples = audio_samples.len();
            &audio_samples
        } else {
            &[]
        };

        let (stts_entries, media_duration, movie_duration, include_edts) =
            if is_soun && let Some(ref adj) = adjusted_audio_stts {
                (
                    adj.entries.clone(),
                    adj.media_duration,
                    adj.movie_duration,
                    true,
                )
            } else {
                let mdur = (track_samples.len() as u64)
                    .saturating_mul(u64::from(tmpl.sample_duration_default));
                let mvdur = if tmpl.timescale > 0 {
                    mdur.saturating_mul(u64::from(movie_timescale)) / u64::from(tmpl.timescale)
                } else {
                    0
                };
                let stts = if track_samples.is_empty() {
                    Vec::new()
                } else {
                    vec![(track_samples.len() as u32, tmpl.sample_duration_default)]
                };
                (stts, mdur, mvdur, false)
            };

        max_movie_duration = max_movie_duration.max(movie_duration);
        if tmpl.timescale > 0 {
            let secs = media_duration as f64 / f64::from(tmpl.timescale);
            if secs > max_duration_secs {
                max_duration_secs = secs;
            }
        }

        let syncs: &[u32] = if is_vide { &video_sync_indices } else { &[] };
        trak_boxes.push(build_trak_box_with_stts(
            tmpl,
            movie_duration,
            media_duration,
            track_samples,
            syncs,
            &stts_entries,
            include_edts,
        ));
    }

    let mut moov_body = build_mvhd_box(
        movie_timescale,
        max_movie_duration,
        max_track_id.saturating_add(1),
    );
    for trak in trak_boxes {
        moov_body.extend_from_slice(&trak);
    }
    let moov_box = make_box(b"moov", &moov_body);

    let total_out_bytes = (ftyp_bytes.len() as u64)
        .saturating_add(new_mdat_size)
        .saturating_add(moov_box.len() as u64);

    if dry_run {
        return Ok(Mp4RepairReport {
            broken_path: broken_path.to_path_buf(),
            reference_path: reference_path.to_path_buf(),
            output_path: safe_output,
            reference_tracks: templates.len(),
            mdat_offset: new_mdat_offset,
            mdat_size: new_mdat_size,
            reconstructed_video_samples,
            reconstructed_audio_samples,
            estimated_duration_secs: max_duration_secs,
            bytes_written: total_out_bytes,
            dry_run: true,
            notes,
            drift_compensated_ms,
            strategy_used: strategy,
        });
    }

    let dest_dir = safe_output
        .parent()
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_output.clone(),
            reason: "repair output path has no parent directory".to_string(),
        })?;
    let raw_name = safe_output
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_output.clone(),
            reason: "repair output path has no filename".to_string(),
        })?;
    let safe_name = portable_name(raw_name);

    let written_path = write_atomic_noclobber(dest_dir, &safe_name, |out| {
        let mut writer = BufWriter::with_capacity(256 * 1024, out);
        writer.write_all(&ftyp_bytes)?;
        if use_large_mdat {
            writer.write_all(&1u32.to_be_bytes())?;
            writer.write_all(b"mdat")?;
            writer.write_all(&new_mdat_size.to_be_bytes())?;
        } else {
            writer.write_all(&(new_mdat_size as u32).to_be_bytes())?;
            writer.write_all(b"mdat")?;
        }

        // Stream mdat payload in bounded 2 MiB chunks without holding broken_path in RAM.
        broken_file.seek(SeekFrom::Start(src_mdat_data_offset))?;
        let mut copy_rem = mdat_payload_len;
        while copy_rem > 0 {
            let step = usize::try_from(copy_rem.min(STREAM_WINDOW_BYTES as u64))
                .unwrap_or(STREAM_WINDOW_BYTES);
            broken_file.read_exact(&mut win_buf[..step])?;
            writer.write_all(&win_buf[..step])?;
            copy_rem -= step as u64;
        }

        writer.write_all(&moov_box)?;
        writer.flush()?;
        Ok(())
    })?;

    Ok(Mp4RepairReport {
        broken_path: broken_path.to_path_buf(),
        reference_path: reference_path.to_path_buf(),
        output_path: written_path,
        reference_tracks: templates.len(),
        mdat_offset: new_mdat_offset,
        mdat_size: new_mdat_size,
        reconstructed_video_samples,
        reconstructed_audio_samples,
        estimated_duration_secs: max_duration_secs,
        bytes_written: total_out_bytes,
        dry_run: false,
        notes,
        drift_compensated_ms,
        strategy_used: strategy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rec14_avc_pframe_0x21_not_misclassified_as_hevc_idr_and_adts_stripped()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. AVC P-frame byte 0x21 has ((0x21 >> 1) & 0x3F) == 16 (HEVC BLA_W_LP),
        //    so when track stsd says `avc1`, detect_video_nalu_info & collect_idr_sample_indices
        //    MUST NOT mark it as an IDR keyframe!
        let mut avc_mdat = Vec::new();
        // Sample 1: AVC IDR (0x65)
        avc_mdat.extend_from_slice(&4u32.to_be_bytes());
        avc_mdat.extend_from_slice(&[0x65, 0x88, 0x01, 0x02]);
        // Sample 2: AVC P-frame with nal_ref_idc=1, type=1 (`0x21`) and second byte `0x01`
        avc_mdat.extend_from_slice(&4u32.to_be_bytes());
        avc_mdat.extend_from_slice(&[0x21, 0x01, 0x03, 0x04]);

        let info1 = detect_video_nalu_info(&avc_mdat, 0, VideoCodecKind::Avc);
        assert_eq!(info1, Some((4, true)));
        let info2 = detect_video_nalu_info(&avc_mdat, 8, VideoCodecKind::Avc);
        assert_eq!(info2, Some((4, false)));

        // 2. Streaming repair with StrictSequential over corrupt prefix + ADTS frame with CRC
        //    must finish immediately (no 1B/2MiB hang) and strip 7-byte ADTS headers on mp4a.
        let mut adts_payload = Vec::new();
        let frame_len = 24usize;
        // 7-byte ADTS header (protection_absent=1 -> 7B) + 17B AAC payload
        adts_payload.extend_from_slice(&[
            0xFF,
            0xF1,
            0x50,
            0x80,
            ((frame_len & 0x7F) << 3) as u8,
            0x1F,
            0xFC,
        ]);
        // Wait: 13-bit frame_len in bytes 3..6: b3[1..0]=0, b4=len>>3 (3), b5[7..5]=len&7 (0)
        adts_payload[3] = 0x80;
        adts_payload[4] = (frame_len >> 3) as u8;
        adts_payload[5] = (((frame_len & 0x07) << 5) as u8) | 0x1F;
        adts_payload.resize(frame_len, 0x5A);
        let two_adts = [adts_payload.clone(), adts_payload].concat();
        assert_eq!(adts_frame_at_with_hdr(&two_adts, 0), Some((frame_len, 7)));

        // StrictSequential with corrupt bytes in > 2 MiB file completes cleanly in < 1s.
        let tmp = tempfile::tempdir()?;
        let mut avc1_entry = vec![0u8; 86];
        avc1_entry[0..4].copy_from_slice(&86u32.to_be_bytes());
        avc1_entry[4..8].copy_from_slice(b"avc1");
        let mut stsd = Vec::new();
        stsd.extend_from_slice(&0u32.to_be_bytes());
        stsd.extend_from_slice(&1u32.to_be_bytes());
        stsd.extend_from_slice(&avc1_entry);
        let hdlr = [vec![0u8; 8], b"vide".to_vec(), vec![0u8; 12]].concat();
        let mdhd = [
            vec![0u8; 12],
            30_000u32.to_be_bytes().to_vec(),
            vec![0u8; 8],
        ]
        .concat();
        let stts = [
            0u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1u32.to_be_bytes(),
            1000u32.to_be_bytes(),
        ]
        .concat();
        let stbl = make_box(
            b"stbl",
            &[make_box(b"stsd", &stsd), make_box(b"stts", &stts)].concat(),
        );
        let mdia = make_box(
            b"mdia",
            &[
                make_box(b"mdhd", &mdhd),
                make_box(b"hdlr", &hdlr),
                make_box(b"minf", &stbl),
            ]
            .concat(),
        );
        let moov = make_box(b"moov", &make_box(b"trak", &mdia));
        let ref_mp4 = [make_box(b"ftyp", b"isom\0\0\0\0"), moov].concat();

        let mut broken_mdat = vec![0xFFu8; STREAM_WINDOW_BYTES + 4096];
        // Write two valid AVC NALUs near the tail.
        let tail = broken_mdat.len() - 16;
        broken_mdat[tail..tail + 4].copy_from_slice(&4u32.to_be_bytes());
        broken_mdat[tail + 4..tail + 8].copy_from_slice(&[0x65, 0x88, 0x01, 0x02]);
        broken_mdat[tail + 8..tail + 12].copy_from_slice(&4u32.to_be_bytes());
        broken_mdat[tail + 12..tail + 16].copy_from_slice(&[0x21, 0x01, 0x03, 0x04]);

        let broken_mp4 = [
            make_box(b"ftyp", b"isom\0\0\0\0"),
            make_box(b"mdat", &broken_mdat),
        ]
        .concat();
        let ref_path = tmp.path().join("ref.mp4");
        let broken_path = tmp.path().join("broken.mp4");
        let out_path = tmp.path().join("out.mp4");
        fs::write(&ref_path, &ref_mp4)?;
        fs::write(&broken_path, &broken_mp4)?;

        let rep = repair_mp4_streaming(
            &broken_path,
            &ref_path,
            &out_path,
            MdatStrategy::StrictSequential,
            true,
            &[],
        )?;
        assert!(rep.reconstructed_video_samples >= 2);
        Ok(())
    }
}
