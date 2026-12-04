//! Pure-Rust `untrunc`-style MP4 / MOV `moov` atom repair (Milestone v0.6.0, Feature F19).
//!
//! Reconstructs a missing `moov` box for truncated/power-loss MP4/MOV recordings using a valid
//! reference file from the same camera/encoder, without invoking external `ffmpeg`/`untrunc`
//! binaries and without ever mutating `broken_path` or `reference_path`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::RecoveryError;
use crate::safety::{
    lexical_normalize, portable_name, validate_safe_restore_target, write_atomic_noclobber,
};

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
            collect_idr_sample_indices(broken_bytes, mdat_atom, new_mdat_data_offset, track_samples)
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
    };

    Ok((out, report))
}

fn collect_idr_sample_indices(
    broken_bytes: &[u8],
    mdat_atom: Mp4AtomInfo,
    new_mdat_data_offset: u64,
    samples: &[(u64, u32)],
) -> Vec<u32> {
    let mdat_payload = atom_payload(broken_bytes, &mdat_atom);
    let mut idrs = Vec::new();
    for (idx, &(abs_off, _sz)) in samples.iter().enumerate() {
        let rel = abs_off.saturating_sub(new_mdat_data_offset) as usize;
        if let Some(&nal_hdr) = mdat_payload.get(rel + 4)
            && (nal_hdr & 0x1F) == 5
        {
            idrs.push((idx + 1) as u32);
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
    let safe_output = validate_safe_restore_target(output_path, forbidden_prefixes)?;
    if paths_collide(broken_path, &safe_output) || paths_collide(reference_path, &safe_output) {
        return Err(RecoveryError::UnsafeTargetPath {
            path: safe_output,
            reason: "repair output path must not overwrite broken or reference MP4 input"
                .to_string(),
        });
    }

    let broken_meta = fs::symlink_metadata(broken_path)?;
    if broken_meta.file_type().is_symlink() || !broken_meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: broken_path.to_path_buf(),
            reason: "broken MP4 input must be a regular non-symlink file".to_string(),
        });
    }
    let ref_meta = fs::symlink_metadata(reference_path)?;
    if ref_meta.file_type().is_symlink() || !ref_meta.is_file() {
        return Err(RecoveryError::UnsafeTargetPath {
            path: reference_path.to_path_buf(),
            reason: "reference MP4 input must be a regular non-symlink file".to_string(),
        });
    }

    let broken_bytes = fs::read(broken_path)?;
    let reference_bytes = fs::read(reference_path)?;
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
    let raw_name = safe_output
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| RecoveryError::UnsafeTargetPath {
            path: safe_output.clone(),
            reason: "repair output path has no filename".to_string(),
        })?;
    let safe_name = portable_name(raw_name);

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
