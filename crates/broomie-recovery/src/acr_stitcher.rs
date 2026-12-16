//! Reference-free Action Camera Recovery (ACR) video stitcher (`Stage C` of Milestone 5 `v0.14.0`).
//!
//! Reassembles fragmented, non-contiguous MP4/MOV camera recordings (GoPro / DJI / Sony /
//! Insta360) **without requiring a healthy reference file**:
//! - Streams [`ReadAt`] (or [`FreeExtentMap`] unallocated extents) in bounded 2 MiB sliding
//!   windows with 64 KiB overlap.
//! - Detects `ftyp` headers, orphaned `mdat` GOP clusters, AVC (`H.264`: `SPS`/`PPS`/`IDR`/`P`)
//!   and HEVC (`H.265`: `VPS`/`SPS`/`PPS`/`IDR`/`P`) NALUs (both 4-byte length-prefixed and
//!   Annex-B), AAC ADTS audio frames, and GoPro `GPMF` / DJI `djmd` telemetry packets.
//! - Parses `SPS` / `PPS` / `VPS` directly from the video bitstream to synthesize ISO 14496-15
//!   `avcC` / `hvcC` `stsd` boxes and `mp4a` / `esds` audio `stsd` boxes.
//! - Separates low-resolution `LRV` proxy streams unless `options.include_lrv_proxy == true`.
//! - Chains non-contiguous GOP clusters into valid `ftyp + mdat + moov` (`mvhd`/`trak`/`mdia`/
//!   `minf`/`stbl` with `stco`/`co64`, `stss`, `stts`, `stsc`, `stsz`) and writes atomically via
//!   [`write_atomic_noclobber`] after destination validation (`0` bytes written to source!).

use std::collections::VecDeque;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use memchr::memchr;
use tokio_util::sync::CancellationToken;

use crate::drives::check_destination;
use crate::fs_meta::FreeExtentMap;
use crate::io_engine::{ReadAt, SourceFile};
use crate::model::{AcrStitchOptions, AcrStitchReport, DestinationCheck, Extent, RecoveryError};
use crate::safety::{portable_name, validate_safe_restore_target, write_atomic_noclobber};

const STREAM_WINDOW_BYTES: usize = 2 * 1024 * 1024;
const STREAM_OVERLAP_BYTES: usize = 64 * 1024;
const MAX_NALU_BYTES: usize = 16 * 1024 * 1024;
const AAC_SAMPLE_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000,
    7_350,
];

/// Supported camera video elementary codec discovered during reference-free scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcrVideoCodec {
    /// H.264 / AVC.
    Avc,
    /// H.265 / HEVC.
    Hevc,
}

/// Decoded H.264 Sequence Parameter Set (SPS) metadata extracted from raw bitstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAvcSps {
    /// `profile_idc` (e.g. `66` Baseline, `77` Main, `100` High).
    pub profile_idc: u8,
    /// `constraint_set` flags byte.
    pub profile_compat: u8,
    /// `level_idc` (e.g. `40` for Level 4.0).
    pub level_idc: u8,
    /// Decoded frame width in pixels.
    pub width: u32,
    /// Decoded frame height in pixels.
    pub height: u32,
    /// Optional VUI-derived frame rate (FPS).
    pub fps: Option<u32>,
}

/// Decoded H.265 / HEVC Sequence Parameter Set (SPS) metadata extracted from raw bitstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHevcSps {
    /// `general_profile_space` (2 bits).
    pub general_profile_space: u8,
    /// `general_tier_flag` (1 bit).
    pub general_tier_flag: u8,
    /// `general_profile_idc` (5 bits).
    pub general_profile_idc: u8,
    /// `general_profile_compatibility_flags` (4 bytes).
    pub general_profile_compat: [u8; 4],
    /// `general_constraint_indicator_flags` (6 bytes).
    pub general_constraint_flags: [u8; 6],
    /// `general_level_idc`.
    pub general_level_idc: u8,
    /// `chroma_format_idc`.
    pub chroma_format_idc: u8,
    /// `bit_depth_luma_minus8`.
    pub bit_depth_luma_minus8: u8,
    /// `bit_depth_chroma_minus8`.
    pub bit_depth_chroma_minus8: u8,
    /// Decoded picture width in luma samples.
    pub width: u32,
    /// Decoded picture height in luma samples.
    pub height: u32,
}

#[derive(Debug, Clone)]
struct VideoSampleRef {
    /// Offset on source of the raw NALU payload (excluding length prefix or start code).
    payload_offset: u64,
    /// Length in bytes of the raw NALU payload.
    payload_len: u32,
    /// `true` if this sample is an IDR/IRAP keyframe.
    is_idr: bool,
}

#[derive(Debug, Clone)]
struct AudioSampleRef {
    /// Offset on source of the raw AAC access unit payload (after ADTS header).
    payload_offset: u64,
    /// Length in bytes of the raw AAC payload.
    payload_len: u32,
    /// MPEG-4 Audio Object Type (`2` for AAC-LC).
    aot: u8,
    /// ADTS sampling frequency index (`0..13`).
    freq_idx: u8,
    /// Channel count (`1..=8`).
    channels: u8,
}

#[derive(Debug, Clone)]
struct GopCluster {
    start_offset: u64,
    end_offset: u64,
    codec: AcrVideoCodec,
    sps_nalu: Option<Vec<u8>>,
    pps_nalu: Option<Vec<u8>>,
    vps_nalu: Option<Vec<u8>>,
    dimensions: Option<(u32, u32)>,
    fps_hint: Option<u32>,
    video_samples: Vec<VideoSampleRef>,
    audio_samples: Vec<AudioSampleRef>,
    is_lrv_hint: bool,
}

#[derive(Debug, Clone)]
struct StitchedStream {
    codec: AcrVideoCodec,
    width: u32,
    height: u32,
    fps: u32,
    sps_nalu: Vec<u8>,
    pps_nalu: Vec<u8>,
    vps_nalu: Option<Vec<u8>>,
    video_samples: Vec<VideoSampleRef>,
    audio_samples: Vec<AudioSampleRef>,
    cluster_count: usize,
    last_end_offset: u64,
    is_lrv_hint: bool,
}

// ---------------------------------------------------------------------------
// Public Entry Points
// ---------------------------------------------------------------------------

/// Scans a camera storage device or disk image at `source_path` strictly read-only (`O_RDONLY`)
/// and stitches fragmented non-contiguous camera video/audio GOP clusters into playable MP4
/// file(s) inside `output_dir` without requiring a reference MP4.
pub fn stitch_camera_video_acr(
    source_path: &Path,
    output_dir: &Path,
    options: &AcrStitchOptions,
    forbidden_prefixes: &[PathBuf],
) -> Result<AcrStitchReport, RecoveryError> {
    stitch_camera_video_acr_with_cancel(
        source_path,
        output_dir,
        options,
        forbidden_prefixes,
        &CancellationToken::new(),
    )
}

/// Cancellable variant of [`stitch_camera_video_acr`].
pub fn stitch_camera_video_acr_with_cancel(
    source_path: &Path,
    output_dir: &Path,
    options: &AcrStitchOptions,
    forbidden_prefixes: &[PathBuf],
    cancel: &CancellationToken,
) -> Result<AcrStitchReport, RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }
    let source = SourceFile::open(source_path)?;
    stitch_camera_video_acr_from_reader_with_cancel(
        &source,
        source_path,
        output_dir,
        None,
        options,
        forbidden_prefixes,
        cancel,
    )
}

/// Scans `reader` (optionally restricted to unallocated extents in `free_map`) strictly read-only
/// and stitches fragmented non-contiguous camera video/audio GOP clusters into playable MP4
/// file(s) inside `output_dir` without requiring a reference MP4.
pub fn stitch_camera_video_acr_from_reader(
    reader: &dyn ReadAt,
    source_path: &Path,
    output_dir: &Path,
    free_map: Option<&FreeExtentMap>,
    options: &AcrStitchOptions,
    forbidden_prefixes: &[PathBuf],
) -> Result<AcrStitchReport, RecoveryError> {
    stitch_camera_video_acr_from_reader_with_cancel(
        reader,
        source_path,
        output_dir,
        free_map,
        options,
        forbidden_prefixes,
        &CancellationToken::new(),
    )
}

/// Cancellable variant of [`stitch_camera_video_acr_from_reader`].
pub fn stitch_camera_video_acr_from_reader_with_cancel(
    reader: &dyn ReadAt,
    source_path: &Path,
    output_dir: &Path,
    free_map: Option<&FreeExtentMap>,
    options: &AcrStitchOptions,
    forbidden_prefixes: &[PathBuf],
    cancel: &CancellationToken,
) -> Result<AcrStitchReport, RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }
    let safe_dest = validate_safe_restore_target(output_dir, forbidden_prefixes)?;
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
            if !options.allow_unknown_destination {
                return Err(RecoveryError::UnknownDestination {
                    source_path: source_path.to_path_buf(),
                    dest: safe_dest,
                    reason,
                });
            }
        }
    }

    let total_bytes = reader.len()?;
    let ranges: Vec<Extent> = if let Some(fm) = free_map {
        fm.free_ranges
            .iter()
            .copied()
            .filter(|e| !e.is_sparse() && e.length > 0 && e.offset < total_bytes)
            .map(|e| Extent {
                offset: e.offset,
                length: e.length.min(total_bytes - e.offset),
            })
            .collect()
    } else if total_bytes > 0 {
        vec![Extent {
            offset: 0,
            length: total_bytes,
        }]
    } else {
        Vec::new()
    };

    let mut telemetry_packets_found = 0usize;
    let mut clusters = Vec::new();
    for range in ranges {
        scan_extent_for_gop_clusters_with_cancel(
            reader,
            range,
            options.min_gop_frames.max(1),
            &mut telemetry_packets_found,
            &mut clusters,
            cancel,
        )?;
    }

    let streams = chain_clusters_into_streams(clusters, options);
    let max_pixels = streams
        .iter()
        .map(|s| u64::from(s.width).saturating_mul(u64::from(s.height)))
        .max()
        .unwrap_or(0);

    let mut notes = Vec::new();
    if streams.is_empty() {
        notes.push(
            "no complete camera GOP stream with decodable SPS/PPS bitstream headers found"
                .to_string(),
        );
        return Ok(AcrStitchReport {
            source_path: source_path.to_path_buf(),
            output_dir: safe_dest,
            output_files: Vec::new(),
            video_frames_stitched: 0,
            audio_frames_stitched: 0,
            telemetry_packets_found,
            gop_clusters_linked: 0,
            lrv_proxies_skipped: 0,
            bytes_written: 0,
            dry_run: options.dry_run,
            notes,
        });
    }

    if !options.dry_run {
        fs::create_dir_all(&safe_dest)?;
    }

    let mut output_files = Vec::new();
    let mut video_frames_stitched = 0usize;
    let mut audio_frames_stitched = 0usize;
    let mut gop_clusters_linked = 0usize;
    let mut lrv_proxies_skipped = 0usize;
    let mut bytes_written = 0u64;
    let mut main_idx = 0usize;
    let mut lrv_idx = 0usize;

    for stream in &streams {
        let pixels = u64::from(stream.width).saturating_mul(u64::from(stream.height));
        let is_lrv = stream.is_lrv_hint
            || (max_pixels >= 1280 * 720 && pixels <= 854 * 480 && pixels < max_pixels);

        if is_lrv && !options.include_lrv_proxy {
            lrv_proxies_skipped += 1;
            continue;
        }

        let filename = if is_lrv {
            lrv_idx += 1;
            portable_name(&format!("camera_lrv_{lrv_idx:03}.mp4"))
        } else {
            main_idx += 1;
            portable_name(&format!("camera_stitched_{main_idx:03}.mp4"))
        };

        let (written_path, file_bytes) =
            write_stitched_stream_mp4(reader, &safe_dest, &filename, stream, options.dry_run)?;

        output_files.push(written_path);
        video_frames_stitched += stream.video_samples.len();
        audio_frames_stitched += stream.audio_samples.len();
        gop_clusters_linked += stream.cluster_count;
        bytes_written = bytes_written.saturating_add(file_bytes);
    }

    if lrv_proxies_skipped > 0 {
        notes.push(format!(
            "separated and skipped {lrv_proxies_skipped} low-resolution LRV proxy stream(s)"
        ));
    }
    if telemetry_packets_found > 0 {
        notes.push(format!(
            "detected and bypassed {telemetry_packets_found} camera telemetry packet(s) (GPMF/djmd)"
        ));
    }

    Ok(AcrStitchReport {
        source_path: source_path.to_path_buf(),
        output_dir: safe_dest,
        output_files,
        video_frames_stitched,
        audio_frames_stitched,
        telemetry_packets_found,
        gop_clusters_linked,
        lrv_proxies_skipped,
        bytes_written,
        dry_run: options.dry_run,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Bitstream SPS / PPS Parsers & Synthesized avcC / hvcC / mp4a Boxes
// ---------------------------------------------------------------------------

fn remove_emulation_prevention(nalu: &[u8]) -> Vec<u8> {
    let mut rbsp = Vec::with_capacity(nalu.len());
    let mut i = 0usize;
    while i < nalu.len() {
        if i + 2 < nalu.len() && nalu[i] == 0 && nalu[i + 1] == 0 && nalu[i + 2] == 3 {
            rbsp.push(0);
            rbsp.push(0);
            i += 3;
        } else {
            rbsp.push(nalu[i]);
            i += 1;
        }
    }
    rbsp
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn bits_left(&self) -> usize {
        self.bytes
            .len()
            .saturating_mul(8)
            .saturating_sub(self.bit_pos)
    }

    fn read_bit(&mut self) -> Option<u32> {
        if self.bits_left() == 0 {
            return None;
        }
        let byte_idx = self.bit_pos / 8;
        let bit_idx = 7 - (self.bit_pos % 8);
        self.bit_pos += 1;
        Some(u32::from((self.bytes[byte_idx] >> bit_idx) & 1))
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        if count > 32 || self.bits_left() < count {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..count {
            val = (val << 1) | self.read_bit()?;
        }
        Some(val)
    }

    fn skip_bits(&mut self, count: usize) -> Option<()> {
        if self.bits_left() < count {
            return None;
        }
        self.bit_pos += count;
        Some(())
    }

    fn read_ue(&mut self) -> Option<u32> {
        let mut leading_zeros = 0usize;
        while leading_zeros < 32 {
            let b = self.read_bit()?;
            if b == 1 {
                break;
            }
            leading_zeros += 1;
        }
        if leading_zeros >= 32 {
            return None;
        }
        if leading_zeros == 0 {
            return Some(0);
        }
        let suffix = self.read_bits(leading_zeros)?;
        Some(((1u32 << leading_zeros) - 1).saturating_add(suffix))
    }

    fn read_se(&mut self) -> Option<i32> {
        let code = self.read_ue()?;
        let val = code.div_ceil(2) as i32;
        if code.is_multiple_of(2) {
            Some(-val)
        } else {
            Some(val)
        }
    }
}

/// Parses an H.264/AVC SPS NALU (starting with the 1-byte NALU header `nal_type == 7`) directly
/// from the bitstream without a reference file.
#[must_use]
pub fn parse_avc_sps(nalu: &[u8]) -> Option<ParsedAvcSps> {
    if nalu.len() < 4 || (nalu[0] & 0x80) != 0 || (nalu[0] & 0x1F) != 7 {
        return None;
    }
    let rbsp = remove_emulation_prevention(&nalu[1..]);
    let mut br = BitReader::new(&rbsp);
    let profile_idc = br.read_bits(8)? as u8;
    let profile_compat = br.read_bits(8)? as u8;
    let level_idc = br.read_bits(8)? as u8;
    let _sps_id = br.read_ue()?;

    let mut chroma_format_idc = 1u32;
    if matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        chroma_format_idc = br.read_ue()?;
        if chroma_format_idc == 3 {
            let _sep = br.read_bit()?;
        }
        let _bit_depth_luma_minus8 = br.read_ue()?;
        let _bit_depth_chroma_minus8 = br.read_ue()?;
        let _qpprime = br.read_bit()?;
        let seq_scaling = br.read_bit()?;
        if seq_scaling == 1 {
            let list_count = if chroma_format_idc != 3 { 8 } else { 12 };
            for i in 0..list_count {
                if br.read_bit()? == 1 {
                    let size = if i < 6 { 16 } else { 64 };
                    let mut last_scale = 8i32;
                    let mut next_scale = 8i32;
                    for _ in 0..size {
                        if next_scale != 0 {
                            let delta = br.read_se()?;
                            next_scale =
                                (i64::from(last_scale) + i64::from(delta)).rem_euclid(256) as i32;
                        }
                        last_scale = if next_scale == 0 {
                            last_scale
                        } else {
                            next_scale
                        };
                    }
                }
            }
        }
    }

    let _log2_max_frame_num_minus4 = br.read_ue()?;
    let pic_order_cnt_type = br.read_ue()?;
    if pic_order_cnt_type == 0 {
        let _log2_max_poc_lsb_minus4 = br.read_ue()?;
    } else if pic_order_cnt_type == 1 {
        let _delta_always_zero = br.read_bit()?;
        let _offset_non_ref = br.read_se()?;
        let _offset_top_bot = br.read_se()?;
        let cycle_len = br.read_ue()?.min(256);
        for _ in 0..cycle_len {
            let _ = br.read_se()?;
        }
    }

    let _max_num_ref_frames = br.read_ue()?;
    let _gaps_allowed = br.read_bit()?;
    let pic_width_in_mbs_minus1 = br.read_ue()?;
    let pic_height_in_map_units_minus1 = br.read_ue()?;
    let frame_mbs_only_flag = br.read_bit()?;
    if frame_mbs_only_flag == 0 {
        let _mb_adaptive = br.read_bit()?;
    }
    let _direct_8x8 = br.read_bit()?;
    let frame_cropping_flag = br.read_bit()?;
    let (crop_l, crop_r, crop_t, crop_b) = if frame_cropping_flag == 1 {
        (br.read_ue()?, br.read_ue()?, br.read_ue()?, br.read_ue()?)
    } else {
        (0, 0, 0, 0)
    };

    let (crop_unit_x, crop_unit_y) = match chroma_format_idc {
        0 => (1u32, 2 - frame_mbs_only_flag),
        1 => (2u32, 2 * (2 - frame_mbs_only_flag)),
        2 => (2u32, 2 - frame_mbs_only_flag),
        _ => (1u32, 2 - frame_mbs_only_flag),
    };

    let raw_w = pic_width_in_mbs_minus1.saturating_add(1).saturating_mul(16);
    let raw_h = (2 - frame_mbs_only_flag)
        .saturating_mul(pic_height_in_map_units_minus1.saturating_add(1))
        .saturating_mul(16);
    let width = raw_w.checked_sub(crop_unit_x.saturating_mul(crop_l.saturating_add(crop_r)))?;
    let height = raw_h.checked_sub(crop_unit_y.saturating_mul(crop_t.saturating_add(crop_b)))?;

    if !(64..=16_384).contains(&width) || !(64..=16_384).contains(&height) {
        return None;
    }

    let mut fps = None;
    if br.read_bit() == Some(1) {
        // vui_parameters_present_flag
        if br.read_bit() == Some(1) && br.read_bits(8) == Some(255) {
            let _ = br.skip_bits(32);
        }
        if br.read_bit() == Some(1) {
            let _ = br.read_bit();
        }
        if br.read_bit() == Some(1) {
            let _ = br.skip_bits(4);
            if br.read_bit() == Some(1) {
                let _ = br.skip_bits(24);
            }
        }
        if br.read_bit() == Some(1) {
            let _ = br.read_ue();
            let _ = br.read_ue();
        }
        if br.read_bit() == Some(1) {
            // timing_info_present_flag
            if let (Some(num_units), Some(time_scale)) = (br.read_bits(32), br.read_bits(32))
                && num_units > 0
                && time_scale > 0
            {
                let est = time_scale / (2u32.saturating_mul(num_units).max(1));
                if (1..=240).contains(&est) {
                    fps = Some(est);
                }
            }
        }
    }

    Some(ParsedAvcSps {
        profile_idc,
        profile_compat,
        level_idc,
        width,
        height,
        fps,
    })
}

/// Parses an H.265/HEVC SPS NALU (starting with 2-byte NALU header, `nal_type == 33`) directly
/// from the bitstream without a reference file.
#[must_use]
pub fn parse_hevc_sps(nalu: &[u8]) -> Option<ParsedHevcSps> {
    if nalu.len() < 16 || (nalu[0] & 0x80) != 0 || ((nalu[0] >> 1) & 0x3F) != 33 {
        return None;
    }
    let rbsp = remove_emulation_prevention(&nalu[2..]);
    let mut br = BitReader::new(&rbsp);

    let _vps_id = br.read_bits(4)?;
    let max_sub_layers_minus1 = br.read_bits(3)?;
    let _temporal_nesting = br.read_bit()?;

    // profile_tier_level(1, max_sub_layers_minus1)
    let general_profile_space = br.read_bits(2)? as u8;
    let general_tier_flag = br.read_bit()? as u8;
    let general_profile_idc = br.read_bits(5)? as u8;
    let mut general_profile_compat = [0u8; 4];
    for b in &mut general_profile_compat {
        *b = br.read_bits(8)? as u8;
    }
    let mut general_constraint_flags = [0u8; 6];
    for b in &mut general_constraint_flags {
        *b = br.read_bits(8)? as u8;
    }
    let general_level_idc = br.read_bits(8)? as u8;

    let mut sub_profile = [0u32; 8];
    let mut sub_level = [0u32; 8];
    let sub_layers = (max_sub_layers_minus1 as usize).min(7);
    for i in 0..sub_layers {
        sub_profile[i] = br.read_bit()?;
        sub_level[i] = br.read_bit()?;
    }
    if max_sub_layers_minus1 > 0 {
        for _ in sub_layers..8 {
            br.skip_bits(2)?;
        }
    }
    for i in 0..sub_layers {
        if sub_profile[i] == 1 {
            br.skip_bits(88)?;
        }
        if sub_level[i] == 1 {
            br.skip_bits(8)?;
        }
    }

    let _sps_id = br.read_ue()?;
    let chroma_format_idc = br.read_ue()? as u8;
    if chroma_format_idc == 3 {
        let _ = br.read_bit()?;
    }
    let pic_width = br.read_ue()?;
    let pic_height = br.read_ue()?;
    let conf_window = br.read_bit()?;
    let (cw_l, cw_r, cw_t, cw_b) = if conf_window == 1 {
        (br.read_ue()?, br.read_ue()?, br.read_ue()?, br.read_ue()?)
    } else {
        (0, 0, 0, 0)
    };
    let bit_depth_luma_minus8 = br.read_ue()? as u8;
    let bit_depth_chroma_minus8 = br.read_ue()? as u8;

    let (sub_w, sub_h) = match chroma_format_idc {
        1 => (2u32, 2u32),
        2 => (2u32, 1u32),
        _ => (1u32, 1u32),
    };
    let width = pic_width.checked_sub(sub_w.saturating_mul(cw_l.saturating_add(cw_r)))?;
    let height = pic_height.checked_sub(sub_h.saturating_mul(cw_t.saturating_add(cw_b)))?;
    if !(64..=16_384).contains(&width) || !(64..=16_384).contains(&height) {
        return None;
    }

    Some(ParsedHevcSps {
        general_profile_space,
        general_tier_flag,
        general_profile_idc,
        general_profile_compat,
        general_constraint_flags,
        general_level_idc,
        chroma_format_idc,
        bit_depth_luma_minus8,
        bit_depth_chroma_minus8,
        width,
        height,
    })
}

/// Synthesizes an ISO 14496-15 `stsd` box payload containing an `avc1` + `avcC` sample entry
/// directly from raw `sps_nalu` and `pps_nalu` bitstream bytes (no reference file required).
pub fn synthesize_avcc_stsd_payload(
    sps_nalu: &[u8],
    pps_nalu: &[u8],
    width: u16,
    height: u16,
) -> Result<Vec<u8>, RecoveryError> {
    if sps_nalu.len() < 4 || pps_nalu.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "cannot synthesize avcC from truncated SPS/PPS".to_string(),
        ));
    }
    let sps_len = u16::try_from(sps_nalu.len()).map_err(|_| {
        RecoveryError::InvalidFormat(format!(
            "SPS NALU length {} exceeds avcC u16 limit",
            sps_nalu.len()
        ))
    })?;
    let pps_len = u16::try_from(pps_nalu.len()).map_err(|_| {
        RecoveryError::InvalidFormat(format!(
            "PPS NALU length {} exceeds avcC u16 limit",
            pps_nalu.len()
        ))
    })?;
    let mut avcc_body = Vec::with_capacity(16 + sps_nalu.len() + pps_nalu.len());
    avcc_body.push(1); // configurationVersion
    avcc_body.push(sps_nalu[1]); // AVCProfileIndication
    avcc_body.push(sps_nalu[2]); // profile_compatibility
    avcc_body.push(sps_nalu[3]); // AVCLevelIndication
    avcc_body.push(0xFF); // 4-byte NALU lengthSizeMinusOne = 3
    avcc_body.push(0xE1); // 1 SPS
    avcc_body.extend_from_slice(&sps_len.to_be_bytes());
    avcc_body.extend_from_slice(sps_nalu);
    avcc_body.push(1); // 1 PPS
    avcc_body.extend_from_slice(&pps_len.to_be_bytes());
    avcc_body.extend_from_slice(pps_nalu);
    let avcc_box = make_box(b"avcC", &avcc_body);

    let avc1_box = build_visual_sample_entry(b"avc1", width, height, &avcc_box);
    let mut stsd_payload = Vec::with_capacity(8 + avc1_box.len());
    stsd_payload.extend_from_slice(&0u32.to_be_bytes()); // version + flags
    stsd_payload.extend_from_slice(&1u32.to_be_bytes()); // entry_count
    stsd_payload.extend_from_slice(&avc1_box);
    Ok(stsd_payload)
}

/// Synthesizes an ISO 14496-15 `stsd` box payload containing an `hvc1` + `hvcC` sample entry
/// directly from raw `vps_nalu`/`sps_nalu`/`pps_nalu` bitstream bytes.
pub fn synthesize_hvcc_stsd_payload(
    vps_nalu: Option<&[u8]>,
    sps_nalu: &[u8],
    pps_nalu: &[u8],
    parsed_sps: &ParsedHevcSps,
) -> Result<Vec<u8>, RecoveryError> {
    if sps_nalu.len() < 4 || pps_nalu.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "cannot synthesize hvcC from truncated HEVC SPS/PPS".to_string(),
        ));
    }

    let mut arrays: Vec<(u8, &[u8])> = Vec::new();
    if let Some(vps) = vps_nalu {
        arrays.push((32, vps));
    }
    arrays.push((33, sps_nalu));
    arrays.push((34, pps_nalu));

    let mut hvcc_body = Vec::with_capacity(32 + sps_nalu.len() + pps_nalu.len());
    hvcc_body.push(1); // configurationVersion
    hvcc_body.push(
        ((parsed_sps.general_profile_space & 0x03) << 6)
            | ((parsed_sps.general_tier_flag & 0x01) << 5)
            | (parsed_sps.general_profile_idc & 0x1F),
    );
    hvcc_body.extend_from_slice(&parsed_sps.general_profile_compat);
    hvcc_body.extend_from_slice(&parsed_sps.general_constraint_flags);
    hvcc_body.push(parsed_sps.general_level_idc);
    hvcc_body.extend_from_slice(&0xF000u16.to_be_bytes()); // min_spatial_segmentation_idc
    hvcc_body.push(0xFC); // parallelismType
    hvcc_body.push(0xFC | (parsed_sps.chroma_format_idc & 0x03));
    hvcc_body.push(0xF8 | (parsed_sps.bit_depth_luma_minus8 & 0x07));
    hvcc_body.push(0xF8 | (parsed_sps.bit_depth_chroma_minus8 & 0x07));
    hvcc_body.extend_from_slice(&0u16.to_be_bytes()); // avgFrameRate
    hvcc_body.push(0x0F); // constantFrameRate=0, numTemporalLayers=1, temporalIdNested=1, lengthSizeMinusOne=3
    hvcc_body.push(arrays.len() as u8);

    for (nal_type, bytes) in arrays {
        let len_u16 = u16::try_from(bytes.len()).map_err(|_| {
            RecoveryError::InvalidFormat(format!(
                "HEVC parameter set NALU (type {nal_type}) length {} exceeds hvcC u16 limit",
                bytes.len()
            ))
        })?;
        hvcc_body.push(0x80 | (nal_type & 0x3F)); // array_completeness = 1
        hvcc_body.extend_from_slice(&1u16.to_be_bytes()); // numNalus = 1
        hvcc_body.extend_from_slice(&len_u16.to_be_bytes());
        hvcc_body.extend_from_slice(bytes);
    }

    let hvcc_box = make_box(b"hvcC", &hvcc_body);
    let hvc1_box = build_visual_sample_entry(
        b"hvc1",
        parsed_sps.width.min(u32::from(u16::MAX)) as u16,
        parsed_sps.height.min(u32::from(u16::MAX)) as u16,
        &hvcc_box,
    );
    let mut stsd_payload = Vec::with_capacity(8 + hvc1_box.len());
    stsd_payload.extend_from_slice(&0u32.to_be_bytes());
    stsd_payload.extend_from_slice(&1u32.to_be_bytes());
    stsd_payload.extend_from_slice(&hvc1_box);
    Ok(stsd_payload)
}

fn build_visual_sample_entry(
    fourcc: &[u8; 4],
    width: u16,
    height: u16,
    codec_config_box: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(78 + codec_config_box.len());
    body.extend_from_slice(&[0u8; 6]); // reserved
    body.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index = 1
    body.extend_from_slice(&[0u8; 16]); // pre_defined + reserved
    body.extend_from_slice(&width.to_be_bytes());
    body.extend_from_slice(&height.to_be_bytes());
    body.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horizresolution = 72 dpi
    body.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vertresolution = 72 dpi
    body.extend_from_slice(&0u32.to_be_bytes()); // reserved
    body.extend_from_slice(&1u16.to_be_bytes()); // frame_count = 1
    body.extend_from_slice(&[0u8; 32]); // compressorname
    body.extend_from_slice(&0x0018u16.to_be_bytes()); // depth = 24
    body.extend_from_slice(&(-1i16).to_be_bytes()); // pre_defined = -1
    body.extend_from_slice(codec_config_box);
    make_box(fourcc, &body)
}

/// Synthesizes an `mp4a` + `esds` `stsd` payload directly from AAC ADTS stream parameters.
#[must_use]
pub fn synthesize_mp4a_stsd_payload(aot: u8, freq_idx: u8, channels: u8) -> Vec<u8> {
    let sample_rate = AAC_SAMPLE_RATES
        .get(usize::from(freq_idx))
        .copied()
        .unwrap_or(48_000);
    let asc_0 = ((aot & 0x1F) << 3) | ((freq_idx >> 1) & 0x07);
    let asc_1 = ((freq_idx & 0x01) << 7) | ((channels & 0x0F) << 3);

    // ESDS descriptor tree: ES_Descriptor (0x03) -> DecoderConfigDescriptor (0x04) -> AudioSpecificConfig (0x05)
    let dec_spec = [0x05, 0x02, asc_0, asc_1];
    let mut dec_cfg = vec![
        0x04,
        13 + dec_spec.len() as u8,
        0x40, // MPEG-4 Audio
        0x15, // streamType = audio (5 << 2 | 1)
        0x00,
        0x18,
        0x00, // bufferSizeDB
        0x00,
        0x01,
        0xF4,
        0x00, // maxBitrate
        0x00,
        0x01,
        0xF4,
        0x00, // avgBitrate
    ];
    dec_cfg.extend_from_slice(&dec_spec);
    let sl_cfg = [0x06, 0x01, 0x02];
    let mut es_desc = vec![
        0x03,
        (3 + dec_cfg.len() + sl_cfg.len()) as u8,
        0x00,
        0x02, // ES_ID
        0x00, // flags
    ];
    es_desc.extend_from_slice(&dec_cfg);
    es_desc.extend_from_slice(&sl_cfg);
    let esds_box = make_full_box(b"esds", 0, 0, &es_desc);

    let mut mp4a_body = Vec::with_capacity(28 + esds_box.len());
    mp4a_body.extend_from_slice(&[0u8; 6]); // reserved
    mp4a_body.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    mp4a_body.extend_from_slice(&[0u8; 8]); // reserved
    mp4a_body.extend_from_slice(&(u16::from(channels.clamp(1, 8))).to_be_bytes());
    mp4a_body.extend_from_slice(&16u16.to_be_bytes()); // sampleSize = 16
    mp4a_body.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    mp4a_body.extend_from_slice(&0u16.to_be_bytes()); // reserved
    mp4a_body.extend_from_slice(&(sample_rate.min(65535) << 16).to_be_bytes());
    mp4a_body.extend_from_slice(&esds_box);
    let mp4a_box = make_box(b"mp4a", &mp4a_body);

    let mut stsd_payload = Vec::with_capacity(8 + mp4a_box.len());
    stsd_payload.extend_from_slice(&0u32.to_be_bytes());
    stsd_payload.extend_from_slice(&1u32.to_be_bytes());
    stsd_payload.extend_from_slice(&mp4a_box);
    stsd_payload
}

// ---------------------------------------------------------------------------
// Streaming GOP Cluster Scanner (2 MiB sliding windows with 64 KiB overlap)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
enum DetectedNaluKind {
    AvcSps,
    AvcPps,
    AvcIdr,
    AvcNonIdr,
    AvcAux,
    HevcVps,
    HevcSps,
    HevcPps,
    HevcIdr,
    HevcNonIdr,
    HevcAux,
}

#[derive(Debug, Clone, Copy)]
struct DetectedNalu {
    codec: AcrVideoCodec,
    kind: DetectedNaluKind,
    /// Offset of payload relative to window start.
    payload_rel: usize,
    payload_len: usize,
    /// Total bytes consumed from `pos` to end of NALU.
    total_step: usize,
}

fn probe_nalu_at(
    data: &[u8],
    pos: usize,
    codec_hint: Option<AcrVideoCodec>,
) -> Option<DetectedNalu> {
    if pos + 5 > data.len() {
        return None;
    }

    // 1. Check 4-byte Annex-B start code (`00 00 00 01`) first.
    if data[pos..].starts_with(&[0, 0, 0, 1]) {
        return probe_annexb_nalu_at(data, pos, 4, codec_hint);
    }

    // 2. Check 4-byte BE length-prefixed AVCC/HVCC NALU (before 3-byte `[0, 0, 1]` Annex-B
    //    so valid 256..=511 byte AVCC NALUs `0x000001xx` are never misread as 3-byte Annex-B).
    let nal_len =
        u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
    if (2..=MAX_NALU_BYTES).contains(&nal_len) && pos + 4 + nal_len <= data.len() {
        let payload = &data[pos + 4..pos + 4 + nal_len];
        if let Some(detected) = classify_nalu_payload(payload, pos + 4, 4 + nal_len, codec_hint) {
            return Some(detected);
        }
    }

    // 3. Fallback to 3-byte Annex-B start code (`00 00 01`).
    if data[pos..].starts_with(&[0, 0, 1]) {
        return probe_annexb_nalu_at(data, pos, 3, codec_hint);
    }

    None
}

fn probe_annexb_nalu_at(
    data: &[u8],
    pos: usize,
    sc_len: usize,
    codec_hint: Option<AcrVideoCodec>,
) -> Option<DetectedNalu> {
    let p_start = pos + sc_len;
    if p_start >= data.len() {
        return None;
    }
    let search_end = (p_start + MAX_NALU_BYTES).min(data.len());
    let mut end = search_end;
    let mut scan = p_start + 1;
    while scan + 3 <= search_end {
        if data[scan] == 0
            && data[scan + 1] == 0
            && (data[scan + 2] == 1
                || (scan + 3 < search_end && data[scan + 2] == 0 && data[scan + 3] == 1))
        {
            end = scan;
            break;
        }
        scan += 1;
    }
    let payload = &data[p_start..end];
    classify_nalu_payload(payload, p_start, sc_len + payload.len(), codec_hint)
}

#[inline]
const fn is_hevc_layer0_hdr(payload: &[u8]) -> bool {
    payload.len() >= 2
        && (payload[0] & 0x01) == 0
        && (payload[1] & 0xF8) == 0
        && (payload[1] & 0x07) >= 1
}

fn classify_nalu_payload(
    payload: &[u8],
    payload_rel: usize,
    total_step: usize,
    codec_hint: Option<AcrVideoCodec>,
) -> Option<DetectedNalu> {
    if payload.is_empty() {
        return None;
    }
    let b0 = payload[0];
    if (b0 & 0x80) != 0 {
        return None;
    }

    let check_hevc = |allow_unvalidated: bool| -> Option<DetectedNalu> {
        if !is_hevc_layer0_hdr(payload) {
            return None;
        }
        let hevc_type = (b0 >> 1) & 0x3F;
        if hevc_type == 33 && parse_hevc_sps(payload).is_some() {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Hevc,
                kind: DetectedNaluKind::HevcSps,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if allow_unvalidated && hevc_type == 32 && (4..=256).contains(&payload.len()) {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Hevc,
                kind: DetectedNaluKind::HevcVps,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if allow_unvalidated && hevc_type == 34 && (4..=256).contains(&payload.len()) {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Hevc,
                kind: DetectedNaluKind::HevcPps,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if payload.len() >= 4 && (16..=21).contains(&hevc_type) {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Hevc,
                kind: DetectedNaluKind::HevcIdr,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if allow_unvalidated && payload.len() >= 4 && hevc_type <= 9 {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Hevc,
                kind: DetectedNaluKind::HevcNonIdr,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if allow_unvalidated && matches!(hevc_type, 35 | 39 | 40) {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Hevc,
                kind: DetectedNaluKind::HevcAux,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        None
    };

    let check_avc = || -> Option<DetectedNalu> {
        let avc_type = b0 & 0x1F;
        if avc_type == 7 && parse_avc_sps(payload).is_some() {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Avc,
                kind: DetectedNaluKind::AvcSps,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if avc_type == 8 && (2..=1024).contains(&payload.len()) {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Avc,
                kind: DetectedNaluKind::AvcPps,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if avc_type == 5 && payload.len() >= 4 {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Avc,
                kind: DetectedNaluKind::AvcIdr,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if (1..=4).contains(&avc_type) && payload.len() >= 4 {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Avc,
                kind: DetectedNaluKind::AvcNonIdr,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        if matches!(avc_type, 6 | 9) {
            return Some(DetectedNalu {
                codec: AcrVideoCodec::Avc,
                kind: DetectedNaluKind::AvcAux,
                payload_rel,
                payload_len: payload.len(),
                total_step,
            });
        }
        None
    };

    match codec_hint {
        Some(AcrVideoCodec::Avc) => check_avc(),
        Some(AcrVideoCodec::Hevc) => check_hevc(true),
        None => {
            // Check validated SPS first (HEVC SPS / AVC SPS), then AVC, then HEVC layer-0.
            if is_hevc_layer0_hdr(payload)
                && ((b0 >> 1) & 0x3F) == 33
                && parse_hevc_sps(payload).is_some()
            {
                return check_hevc(false);
            }
            if (b0 & 0x1F) == 7 && parse_avc_sps(payload).is_some() {
                return check_avc();
            }
            if is_hevc_layer0_hdr(payload) && matches!((b0 >> 1) & 0x3F, 32 | 16..=21) {
                return check_hevc(true);
            }
            check_avc().or_else(|| check_hevc(true))
        }
    }
}

fn probe_adts_frame(data: &[u8], pos: usize) -> Option<(usize, usize, u8, u8, u8)> {
    if pos + 7 > data.len() {
        return None;
    }
    if data[pos] != 0xFF || (data[pos + 1] & 0xF6) != 0xF0 {
        return None;
    }
    let crc_absent = (data[pos + 1] & 0x01) != 0;
    let hdr_len = if crc_absent { 7usize } else { 9usize };
    let profile = (data[pos + 2] >> 6) & 0x03;
    let freq_idx = (data[pos + 2] >> 2) & 0x0F;
    if freq_idx >= 13 {
        return None;
    }
    let ch_cfg = ((data[pos + 2] & 0x01) << 2) | ((data[pos + 3] >> 6) & 0x03);
    if !(1..=8).contains(&ch_cfg) {
        return None;
    }
    let frame_len = (((data[pos + 3] & 0x03) as usize) << 11)
        | ((data[pos + 4] as usize) << 3)
        | (((data[pos + 5] & 0xE0) as usize) >> 5);
    if frame_len <= hdr_len || frame_len > 8192 || pos + frame_len > data.len() {
        return None;
    }
    let aot = profile.saturating_add(1);
    Some((hdr_len, frame_len, aot, freq_idx, ch_cfg))
}

fn is_telemetry_packet_at(data: &[u8], pos: usize) -> Option<usize> {
    if pos + 8 > data.len() {
        return None;
    }
    let tag = &data[pos..pos + 4];
    if matches!(tag, b"GPMF" | b"DEVC" | b"STRM" | b"djmd" | b"dbgi") {
        // Handle length-prefixed/tagged test or KLV telemetry packets cleanly without skipping over
        // subsequent video/audio NALUs.
        return Some(8);
    }
    None
}

fn is_cluster_start(data: &[u8], pos: usize, min_gop_frames: usize) -> Option<AcrVideoCodec> {
    let first = probe_nalu_at(data, pos, None)?;
    match first.kind {
        DetectedNaluKind::AvcSps | DetectedNaluKind::HevcSps | DetectedNaluKind::HevcVps => {
            // Confirm at least one following NALU of the same codec (PPS / SPS / IDR / slice).
            let next = pos + first.total_step;
            if probe_nalu_at(data, next, Some(first.codec)).is_some() || min_gop_frames <= 1 {
                return Some(first.codec);
            }
            None
        }
        DetectedNaluKind::AvcIdr | DetectedNaluKind::HevcIdr => {
            let next = pos + first.total_step;
            if probe_nalu_at(data, next, Some(first.codec)).is_some()
                || probe_adts_frame(data, next).is_some()
                || is_telemetry_packet_at(data, next).is_some()
                || min_gop_frames <= 1
            {
                return Some(first.codec);
            }
            None
        }
        _ => None,
    }
}

static IDLE_TAG_AC: LazyLock<AhoCorasick> = LazyLock::new(|| {
    const IDLE_TAG_PATTERNS: [&[u8; 4]; 10] = [
        b"ftyp", // 0: box only
        b"mdat", // 1: box only
        b"free", // 2: box only
        b"skip", // 3: box only
        b"moov", // 4: box only
        b"GPMF", // 5: box + telemetry
        b"djmd", // 6: box + telemetry
        b"dbgi", // 7: box + telemetry
        b"DEVC", // 8: telemetry only
        b"STRM", // 9: telemetry only
    ];
    #[allow(clippy::expect_used)]
    AhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostFirst)
        .prefilter(true)
        .build(IDLE_TAG_PATTERNS)
        .expect("ACR idle tag automaton compiles")
});

/// Tracks upcoming ISOBMFF box and camera telemetry anchor positions in a scan window.
struct IdleTagCursor {
    search_from: usize,
    next_box: Option<usize>,
    pending_tels: VecDeque<usize>,
}

impl IdleTagCursor {
    fn new(start: usize) -> Self {
        Self {
            search_from: start,
            next_box: None,
            pending_tels: VecDeque::new(),
        }
    }

    fn reset(&mut self, start: usize) {
        self.search_from = start;
        self.next_box = None;
        self.pending_tels.clear();
    }

    fn next_at_or_after(&mut self, window: &[u8], pos: usize, got: usize) -> Option<usize> {
        if self.next_box.is_some_and(|b| b < pos) {
            self.next_box = None;
        }
        while self.pending_tels.front().is_some_and(|&t| t < pos) {
            self.pending_tels.pop_front();
        }
        while self.next_box.is_none() && self.search_from < got {
            let from = self.search_from.max(pos);
            if from >= got {
                self.search_from = got;
                break;
            }
            let Some(mat) = IDLE_TAG_AC.find(&window[from..got]) else {
                self.search_from = got;
                break;
            };
            let m = from + mat.start();
            let pat = mat.pattern().as_usize();
            self.search_from = m + 1;
            let is_box = pat < 8;
            let is_tel = pat >= 5;
            if is_box && m >= 4 && m - 4 >= pos {
                self.next_box = Some(m - 4);
            }
            if is_tel && m >= pos {
                self.pending_tels.push_back(m);
            }
        }
        match (self.next_box, self.pending_tels.front().copied()) {
            (Some(b), Some(t)) => Some(b.min(t)),
            (b, t) => b.or(t),
        }
    }
}

#[inline]
fn find_non_zero(slice: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 8 <= slice.len() {
        if u64::from_ne_bytes([
            slice[i],
            slice[i + 1],
            slice[i + 2],
            slice[i + 3],
            slice[i + 4],
            slice[i + 5],
            slice[i + 6],
            slice[i + 7],
        ]) != 0
        {
            break;
        }
        i += 8;
    }
    while i < slice.len() {
        if slice[i] != 0 {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Finds the next offset `>= cur` (strictly below `safe_limit`) that could start an Annex-B
/// (`00 00 01` / `00 00 00 01`) or length-prefixed NALU (`<= STREAM_WINDOW_BYTES - 4`),
/// skipping zero-filled runs in bulk.
fn next_nalu_anchor(window: &[u8], mut cur: usize, safe_limit: usize, got: usize) -> Option<usize> {
    let nalu_limit = safe_limit.min(got.saturating_sub(4));
    while cur < nalu_limit {
        let rel = memchr(0x00, &window[cur..nalu_limit])?;
        let z = cur + rel;
        if window[z + 1] == 0 && window[z + 2] == 0 && window[z + 3] == 0 {
            let nz_rel = find_non_zero(&window[z + 4..got])?;
            let cand = (z + 4 + nz_rel) - 3;
            if cand >= nalu_limit {
                return None;
            }
            return Some(cand);
        }
        if window[z + 1] <= 0x1F {
            return Some(z);
        }
        cur = z + 1;
    }
    None
}

#[cfg(test)]
fn scan_extent_for_gop_clusters(
    reader: &dyn ReadAt,
    extent: Extent,
    min_gop_frames: usize,
    telemetry_packets_found: &mut usize,
    clusters: &mut Vec<GopCluster>,
) -> Result<(), RecoveryError> {
    scan_extent_for_gop_clusters_with_cancel(
        reader,
        extent,
        min_gop_frames,
        telemetry_packets_found,
        clusters,
        &CancellationToken::new(),
    )
}

fn scan_extent_for_gop_clusters_with_cancel(
    reader: &dyn ReadAt,
    extent: Extent,
    min_gop_frames: usize,
    telemetry_packets_found: &mut usize,
    clusters: &mut Vec<GopCluster>,
    cancel: &CancellationToken,
) -> Result<(), RecoveryError> {
    let end_abs = extent.offset.saturating_add(extent.length);
    let mut win_start = extent.offset;
    let mut consumed_abs = extent.offset;
    let mut win_buf = vec![0u8; STREAM_WINDOW_BYTES];
    let mut active_lrv_hint = false;
    let mut active_cluster: Option<GopCluster> = None;
    let mut tag_cursor = IdleTagCursor::new(0);

    while win_start < end_abs {
        if cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        }
        let rem = end_abs - win_start;
        let to_read =
            usize::try_from(rem.min(STREAM_WINDOW_BYTES as u64)).unwrap_or(STREAM_WINDOW_BYTES);
        let got = reader.read_exact_or_eof(win_start, &mut win_buf[..to_read])?;
        if got == 0 {
            break;
        }
        let window = &win_buf[..got];
        let is_last_window = win_start.saturating_add(got as u64) >= end_abs;
        let safe_limit = if is_last_window {
            got
        } else {
            got.saturating_sub(STREAM_OVERLAP_BYTES).max(1)
        };

        let mut pos = usize::try_from(consumed_abs.saturating_sub(win_start)).unwrap_or(0);
        tag_cursor.reset(pos);
        while pos < safe_limit {
            if active_cluster.is_none() {
                if cancel.is_cancelled() {
                    return Err(RecoveryError::Cancelled);
                }
                let nalu_cand = next_nalu_anchor(window, pos, safe_limit, got);
                let tag_cand = tag_cursor.next_at_or_after(window, pos, got);
                let next_pos = match (nalu_cand, tag_cand) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                match next_pos {
                    Some(np) if np < safe_limit => {
                        pos = np;
                    }
                    _ => {
                        pos = safe_limit;
                        break;
                    }
                }
            }
            let outer_start_pos = pos;

            if active_cluster.is_none() {
                // Check ISOBMFF ftyp / mdat / skip / free boxes when scanning between clusters.
                if pos + 8 <= got {
                    let fourcc = &window[pos + 4..pos + 8];
                    if fourcc == b"ftyp" {
                        let bsz = u32::from_be_bytes([
                            window[pos],
                            window[pos + 1],
                            window[pos + 2],
                            window[pos + 3],
                        ]) as usize;
                        if (8..=4096).contains(&bsz) && pos + bsz <= got {
                            let ftyp_slice = &window[pos..pos + bsz];
                            active_lrv_hint =
                                ftyp_slice.windows(3).any(|w| w == b"LRV" || w == b"lrv");
                            pos += bsz;
                            continue;
                        }
                    } else if fourcc == b"mdat" {
                        let bsz = u32::from_be_bytes([
                            window[pos],
                            window[pos + 1],
                            window[pos + 2],
                            window[pos + 3],
                        ]);
                        let hdr = if bsz == 1 { 16 } else { 8 };
                        if pos + hdr <= got {
                            pos += hdr;
                            continue;
                        }
                    } else if matches!(fourcc, b"free" | b"skip" | b"moov") {
                        let bsz = u32::from_be_bytes([
                            window[pos],
                            window[pos + 1],
                            window[pos + 2],
                            window[pos + 3],
                        ]) as usize;
                        if (8..=STREAM_WINDOW_BYTES).contains(&bsz) && pos + bsz <= got {
                            pos += bsz;
                            continue;
                        }
                    } else if matches!(fourcc, b"GPMF" | b"djmd" | b"dbgi") {
                        let bsz = u32::from_be_bytes([
                            window[pos],
                            window[pos + 1],
                            window[pos + 2],
                            window[pos + 3],
                        ]) as usize;
                        if (8..=65_536).contains(&bsz) && pos + bsz <= got {
                            *telemetry_packets_found += 1;
                            pos += bsz;
                            continue;
                        }
                    }
                }

                if let Some(tel_step) = is_telemetry_packet_at(window, pos) {
                    *telemetry_packets_found += 1;
                    pos += tel_step;
                    continue;
                }

                // Pause at window boundary only if a valid NALU header genuinely straddles `got`.
                if !is_last_window && looks_like_straddling_nalu(window, pos, got, None) {
                    break;
                }

                if let Some(start_codec) = is_cluster_start(window, pos, min_gop_frames) {
                    let cluster_start_abs = win_start.saturating_add(pos as u64);
                    active_cluster = Some(GopCluster {
                        start_offset: cluster_start_abs,
                        end_offset: cluster_start_abs,
                        codec: start_codec,
                        sps_nalu: None,
                        pps_nalu: None,
                        vps_nalu: None,
                        dimensions: None,
                        fps_hint: None,
                        video_samples: Vec::new(),
                        audio_samples: Vec::new(),
                        is_lrv_hint: active_lrv_hint,
                    });
                    active_lrv_hint = false;
                } else {
                    pos += 1;
                    continue;
                }
            }

            // Consume inside `active_cluster` (which may have carried across a window boundary).
            let mut straddle_pause = false;
            let mut cluster_finished = false;
            if let Some(cluster) = active_cluster.as_mut() {
                let cluster_entry_pos = pos;
                let expected_codec = Some(cluster.codec);
                let mut cluster_iters = 0u32;
                while pos < safe_limit {
                    if (cluster_iters & 1023) == 0 && cancel.is_cancelled() {
                        return Err(RecoveryError::Cancelled);
                    }
                    cluster_iters = cluster_iters.wrapping_add(1);
                    let inner_start_pos = pos;
                    if !is_last_window
                        && looks_like_straddling_nalu(window, pos, got, expected_codec)
                    {
                        straddle_pause = true;
                        break;
                    }

                    if pos + 8 <= got
                        && matches!(
                            &window[pos + 4..pos + 8],
                            b"ftyp" | b"moov" | b"mdat" | b"free" | b"skip"
                        )
                    {
                        let bsz = u32::from_be_bytes([
                            window[pos],
                            window[pos + 1],
                            window[pos + 2],
                            window[pos + 3],
                        ]) as usize;
                        if (8..=STREAM_WINDOW_BYTES).contains(&bsz) {
                            cluster_finished = true;
                            break;
                        }
                    }

                    if pos + 8 <= got
                        && matches!(&window[pos + 4..pos + 8], b"GPMF" | b"djmd" | b"dbgi")
                    {
                        let bsz = u32::from_be_bytes([
                            window[pos],
                            window[pos + 1],
                            window[pos + 2],
                            window[pos + 3],
                        ]) as usize;
                        if (8..=65_536).contains(&bsz) && pos + bsz <= got {
                            *telemetry_packets_found += 1;
                            pos += bsz;
                            cluster.end_offset = win_start.saturating_add(pos as u64);
                            continue;
                        }
                    }

                    if let Some(nalu) = probe_nalu_at(window, pos, Some(cluster.codec)) {
                        if nalu.codec != cluster.codec {
                            cluster_finished = true;
                            break;
                        }
                        let payload =
                            &window[nalu.payload_rel..nalu.payload_rel + nalu.payload_len];
                        let abs_off = win_start.saturating_add(nalu.payload_rel as u64);
                        let plen = u32::try_from(nalu.payload_len).unwrap_or(u32::MAX);

                        match nalu.kind {
                            DetectedNaluKind::AvcSps => {
                                if cluster.sps_nalu.is_none()
                                    && let Some(parsed) = parse_avc_sps(payload)
                                {
                                    cluster.sps_nalu = Some(payload.to_vec());
                                    cluster.dimensions = Some((parsed.width, parsed.height));
                                    cluster.fps_hint = parsed.fps;
                                } else if cluster.sps_nalu.is_some()
                                    && !cluster.video_samples.is_empty()
                                    && let Some(parsed) = parse_avc_sps(payload)
                                    && cluster.dimensions != Some((parsed.width, parsed.height))
                                {
                                    cluster_finished = true;
                                    break;
                                }
                            }
                            DetectedNaluKind::AvcPps => {
                                if cluster.pps_nalu.is_none() {
                                    cluster.pps_nalu = Some(payload.to_vec());
                                }
                            }
                            DetectedNaluKind::AvcIdr => {
                                cluster.video_samples.push(VideoSampleRef {
                                    payload_offset: abs_off,
                                    payload_len: plen,
                                    is_idr: true,
                                });
                            }
                            DetectedNaluKind::AvcNonIdr => {
                                cluster.video_samples.push(VideoSampleRef {
                                    payload_offset: abs_off,
                                    payload_len: plen,
                                    is_idr: false,
                                });
                            }
                            DetectedNaluKind::HevcVps => {
                                if cluster.vps_nalu.is_none() {
                                    cluster.vps_nalu = Some(payload.to_vec());
                                }
                            }
                            DetectedNaluKind::HevcSps => {
                                if cluster.sps_nalu.is_none()
                                    && let Some(parsed) = parse_hevc_sps(payload)
                                {
                                    cluster.sps_nalu = Some(payload.to_vec());
                                    cluster.dimensions = Some((parsed.width, parsed.height));
                                } else if cluster.sps_nalu.is_some()
                                    && !cluster.video_samples.is_empty()
                                    && let Some(parsed) = parse_hevc_sps(payload)
                                    && cluster.dimensions != Some((parsed.width, parsed.height))
                                {
                                    cluster_finished = true;
                                    break;
                                }
                            }
                            DetectedNaluKind::HevcPps => {
                                if cluster.pps_nalu.is_none() {
                                    cluster.pps_nalu = Some(payload.to_vec());
                                }
                            }
                            DetectedNaluKind::HevcIdr => {
                                cluster.video_samples.push(VideoSampleRef {
                                    payload_offset: abs_off,
                                    payload_len: plen,
                                    is_idr: true,
                                });
                            }
                            DetectedNaluKind::HevcNonIdr => {
                                cluster.video_samples.push(VideoSampleRef {
                                    payload_offset: abs_off,
                                    payload_len: plen,
                                    is_idr: false,
                                });
                            }
                            DetectedNaluKind::AvcAux | DetectedNaluKind::HevcAux => {}
                        }
                        pos += nalu.total_step;
                        cluster.end_offset = win_start.saturating_add(pos as u64);
                        continue;
                    }

                    if let Some((hdr_len, frame_len, aot, freq_idx, ch_cfg)) =
                        probe_adts_frame(window, pos)
                    {
                        let raw_off = win_start.saturating_add((pos + hdr_len) as u64);
                        let raw_len = (frame_len - hdr_len) as u32;
                        cluster.audio_samples.push(AudioSampleRef {
                            payload_offset: raw_off,
                            payload_len: raw_len,
                            aot,
                            freq_idx,
                            channels: ch_cfg,
                        });
                        pos += frame_len;
                        cluster.end_offset = win_start.saturating_add(pos as u64);
                        continue;
                    }

                    if let Some(tel_step) = is_telemetry_packet_at(window, pos) {
                        *telemetry_packets_found += 1;
                        pos += tel_step;
                        let mut skip = 0usize;
                        let mut found_resume = false;
                        while skip < 512 && pos + skip < safe_limit {
                            if pos + skip + 8 <= got
                                && matches!(
                                    &window[pos + skip + 4..pos + skip + 8],
                                    b"ftyp" | b"moov" | b"free" | b"skip"
                                )
                            {
                                break;
                            }
                            if probe_nalu_at(window, pos + skip, Some(cluster.codec)).is_some()
                                || probe_adts_frame(window, pos + skip).is_some()
                                || is_telemetry_packet_at(window, pos + skip).is_some()
                            {
                                found_resume = true;
                                break;
                            }
                            skip += 1;
                        }
                        if found_resume {
                            pos += skip;
                        }
                        cluster.end_offset = win_start.saturating_add(pos as u64);
                        continue;
                    }

                    // Allow <= 16 zero padding bytes inside a GOP cluster if followed by NALU/ADTS.
                    let mut z = 0usize;
                    while z < 16 && pos + z < got && window[pos + z] == 0 {
                        z += 1;
                    }
                    if z > 0
                        && pos + z < safe_limit
                        && (probe_nalu_at(window, pos + z, Some(cluster.codec)).is_some()
                            || probe_adts_frame(window, pos + z).is_some())
                    {
                        pos += z;
                        continue;
                    }

                    cluster_finished = true;
                    if pos == inner_start_pos && pos == cluster_entry_pos {
                        pos += 1;
                    }
                    break;
                }
            }

            if (cluster_finished || (is_last_window && pos >= safe_limit))
                && let Some(cl) = active_cluster.take()
                && cl.video_samples.len() >= min_gop_frames
            {
                clusters.push(cl);
            }
            if straddle_pause {
                break;
            }
            if pos == outer_start_pos {
                pos += 1;
            }
        }

        let next_consumed = win_start.saturating_add(pos.max(1) as u64);
        debug_assert!(next_consumed > win_start);
        consumed_abs = next_consumed;
        if is_last_window {
            break;
        }
        win_start = consumed_abs;
    }

    if let Some(cl) = active_cluster.take()
        && cl.video_samples.len() >= min_gop_frames
    {
        clusters.push(cl);
    }

    Ok(())
}

fn nalu_header_looks_valid(
    payload_prefix: &[u8],
    expected_codec: Option<AcrVideoCodec>,
    known_len: Option<usize>,
) -> bool {
    if payload_prefix.is_empty() {
        return false;
    }
    let b0 = payload_prefix[0];
    if (b0 & 0x80) != 0 {
        return false;
    }

    let check_avc = || -> bool {
        let avc_type = b0 & 0x1F;
        match avc_type {
            5 => known_len.is_none_or(|n| n >= 4) && ((b0 >> 5) & 3) != 0,
            7 => known_len.is_none_or(|n| n <= 1024),
            1..=4 => expected_codec == Some(AcrVideoCodec::Avc) && known_len.is_none_or(|n| n >= 4),
            8 => {
                expected_codec == Some(AcrVideoCodec::Avc)
                    && known_len.is_none_or(|n| (2..=1024).contains(&n))
            }
            6 | 9 => expected_codec == Some(AcrVideoCodec::Avc),
            _ => false,
        }
    };

    let check_hevc = || -> bool {
        if !is_hevc_layer0_hdr(payload_prefix) {
            return false;
        }
        let hevc_type = (b0 >> 1) & 0x3F;
        match hevc_type {
            16..=21 => known_len.is_none_or(|n| n >= 4),
            33 => known_len.is_none_or(|n| n <= 1024),
            32 => known_len.is_none_or(|n| (4..=256).contains(&n)),
            34 => {
                expected_codec == Some(AcrVideoCodec::Hevc)
                    && known_len.is_none_or(|n| (4..=256).contains(&n))
            }
            0..=9 => {
                expected_codec == Some(AcrVideoCodec::Hevc) && known_len.is_none_or(|n| n >= 4)
            }
            35 | 39 | 40 => expected_codec == Some(AcrVideoCodec::Hevc),
            _ => false,
        }
    };

    match expected_codec {
        Some(AcrVideoCodec::Avc) => check_avc(),
        Some(AcrVideoCodec::Hevc) => check_hevc(),
        None => check_avc() || check_hevc(),
    }
}

fn has_annexb_start_code(data: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0
            && data[i + 1] == 0
            && (data[i + 2] == 1 || (i + 3 < data.len() && data[i + 2] == 0 && data[i + 3] == 1))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn looks_like_straddling_nalu(
    window: &[u8],
    pos: usize,
    got: usize,
    expected_codec: Option<AcrVideoCodec>,
) -> bool {
    if pos == 0 || pos + 6 > got || got > window.len() {
        return false;
    }

    let sc_len = if window[pos..got].starts_with(&[0, 0, 0, 1]) {
        4
    } else if window[pos..got].starts_with(&[0, 0, 1]) {
        3
    } else {
        0
    };
    if sc_len != 0 {
        let p_start = pos + sc_len;
        if nalu_header_looks_valid(&window[p_start..got], expected_codec, None)
            && got.saturating_sub(p_start) < STREAM_WINDOW_BYTES
            && !has_annexb_start_code(&window[p_start + 1..got])
        {
            return true;
        }
    }

    let nal_len = u32::from_be_bytes([
        window[pos],
        window[pos + 1],
        window[pos + 2],
        window[pos + 3],
    ]) as usize;
    (2..=STREAM_WINDOW_BYTES - 4).contains(&nal_len)
        && pos + 4 + nal_len > got
        && nalu_header_looks_valid(&window[pos + 4..got], expected_codec, Some(nal_len))
}

fn chain_clusters_into_streams(
    clusters: Vec<GopCluster>,
    options: &AcrStitchOptions,
) -> Vec<StitchedStream> {
    let mut streams: Vec<StitchedStream> = Vec::new();
    let default_fps = options.default_fps.max(1);

    for cl in clusters {
        let gap_ok = |last_end: u64, next_start: u64| -> bool {
            next_start.saturating_sub(last_end) <= options.max_gap_bytes
        };

        let target_idx = if let Some((w, h)) = cl.dimensions {
            streams.iter().rposition(|s| {
                s.codec == cl.codec
                    && s.width == w
                    && s.height == h
                    && gap_ok(s.last_end_offset, cl.start_offset)
            })
        } else {
            // Cluster without inline SPS/PPS (e.g. non-contiguous continuation GOP): prefer the
            // most recent non-LRV high-resolution stream of the same codec within `max_gap_bytes`.
            streams
                .iter()
                .rposition(|s| {
                    s.codec == cl.codec
                        && !s.is_lrv_hint
                        && gap_ok(s.last_end_offset, cl.start_offset)
                })
                .or_else(|| {
                    streams.iter().rposition(|s| {
                        s.codec == cl.codec && gap_ok(s.last_end_offset, cl.start_offset)
                    })
                })
        };

        if let Some(idx) = target_idx {
            let s = &mut streams[idx];
            if s.sps_nalu.is_empty()
                && let Some(sps) = cl.sps_nalu
            {
                s.sps_nalu = sps;
            }
            if s.pps_nalu.is_empty()
                && let Some(pps) = cl.pps_nalu
            {
                s.pps_nalu = pps;
            }
            if s.vps_nalu.is_none() {
                s.vps_nalu = cl.vps_nalu;
            }
            s.video_samples.extend(cl.video_samples);
            s.audio_samples.extend(cl.audio_samples);
            s.cluster_count += 1;
            s.last_end_offset = cl.end_offset;
            s.is_lrv_hint |= cl.is_lrv_hint;
        } else if let (Some(sps), Some(pps), Some((w, h))) =
            (cl.sps_nalu, cl.pps_nalu, cl.dimensions)
        {
            streams.push(StitchedStream {
                codec: cl.codec,
                width: w,
                height: h,
                fps: cl.fps_hint.unwrap_or(default_fps),
                sps_nalu: sps,
                pps_nalu: pps,
                vps_nalu: cl.vps_nalu,
                video_samples: cl.video_samples,
                audio_samples: cl.audio_samples,
                cluster_count: 1,
                last_end_offset: cl.end_offset,
                is_lrv_hint: cl.is_lrv_hint,
            });
        }
    }

    streams
}

// ---------------------------------------------------------------------------
// MP4 Output Writer (Streaming mdat + Synthesized moov)
// ---------------------------------------------------------------------------

fn write_stitched_stream_mp4(
    reader: &dyn ReadAt,
    dest_dir: &Path,
    filename: &str,
    stream: &StitchedStream,
    dry_run: bool,
) -> Result<(PathBuf, u64), RecoveryError> {
    let ftyp = build_acr_ftyp(stream.codec);

    let mut mdat_payload_len = 0u64;
    for vs in &stream.video_samples {
        mdat_payload_len = mdat_payload_len
            .saturating_add(4)
            .saturating_add(u64::from(vs.payload_len));
    }
    for aus in &stream.audio_samples {
        mdat_payload_len = mdat_payload_len.saturating_add(u64::from(aus.payload_len));
    }

    let use_large_mdat = mdat_payload_len.saturating_add(8) > u64::from(u32::MAX);
    let mdat_hdr_len = if use_large_mdat { 16u64 } else { 8u64 };
    let mdat_total_size = mdat_hdr_len.saturating_add(mdat_payload_len);
    let mdat_data_start = (ftyp.len() as u64).saturating_add(mdat_hdr_len);

    // Compute exact sample offsets in output `mdat`.
    let mut cursor = mdat_data_start;
    let mut vide_entries = Vec::with_capacity(stream.video_samples.len());
    let mut vide_sync = Vec::new();
    for (idx, vs) in stream.video_samples.iter().enumerate() {
        let sample_sz = 4u32.saturating_add(vs.payload_len);
        vide_entries.push((cursor, sample_sz));
        if vs.is_idr {
            vide_sync.push((idx + 1) as u32);
        }
        cursor = cursor.saturating_add(u64::from(sample_sz));
    }

    let mut soun_entries = Vec::with_capacity(stream.audio_samples.len());
    for aus in &stream.audio_samples {
        soun_entries.push((cursor, aus.payload_len));
        cursor = cursor.saturating_add(u64::from(aus.payload_len));
    }

    let vide_stsd_payload = match stream.codec {
        AcrVideoCodec::Avc => synthesize_avcc_stsd_payload(
            &stream.sps_nalu,
            &stream.pps_nalu,
            stream.width.min(u32::from(u16::MAX)) as u16,
            stream.height.min(u32::from(u16::MAX)) as u16,
        )?,
        AcrVideoCodec::Hevc => {
            let parsed = parse_hevc_sps(&stream.sps_nalu).ok_or_else(|| {
                RecoveryError::InvalidFormat("invalid HEVC SPS during hvcC synthesis".to_string())
            })?;
            synthesize_hvcc_stsd_payload(
                stream.vps_nalu.as_deref(),
                &stream.sps_nalu,
                &stream.pps_nalu,
                &parsed,
            )?
        }
    };

    let movie_timescale = 1000u32;
    let vide_timescale = 90_000u32;
    let vide_delta = (vide_timescale / stream.fps.max(1)).max(1);
    let vide_media_dur = (vide_entries.len() as u64).saturating_mul(u64::from(vide_delta));
    let vide_movie_dur =
        vide_media_dur.saturating_mul(u64::from(movie_timescale)) / u64::from(vide_timescale);

    let vide_trak = build_trak(
        1,
        b"vide",
        vide_timescale,
        vide_movie_dur,
        vide_media_dur,
        stream.width.min(u32::from(u16::MAX)) as u16,
        stream.height.min(u32::from(u16::MAX)) as u16,
        &vide_stsd_payload,
        &vide_entries,
        vide_delta,
        &vide_sync,
    );

    let mut moov_children = Vec::new();
    let mut max_movie_dur = vide_movie_dur;
    let mut next_track_id = 2u32;

    moov_children.extend_from_slice(&vide_trak);

    if let Some(first_au) = stream.audio_samples.first() {
        let sr = AAC_SAMPLE_RATES
            .get(usize::from(first_au.freq_idx))
            .copied()
            .unwrap_or(48_000);
        let soun_delta = 1024u32;
        let soun_media_dur = (soun_entries.len() as u64).saturating_mul(u64::from(soun_delta));
        let soun_movie_dur =
            soun_media_dur.saturating_mul(u64::from(movie_timescale)) / u64::from(sr.max(1));
        max_movie_dur = max_movie_dur.max(soun_movie_dur);
        let soun_stsd_payload =
            synthesize_mp4a_stsd_payload(first_au.aot, first_au.freq_idx, first_au.channels);
        let soun_trak = build_trak(
            2,
            b"soun",
            sr,
            soun_movie_dur,
            soun_media_dur,
            0,
            0,
            &soun_stsd_payload,
            &soun_entries,
            soun_delta,
            &[],
        );
        moov_children.extend_from_slice(&soun_trak);
        next_track_id = 3;
    }

    let mvhd = build_mvhd_box(movie_timescale, max_movie_dur, next_track_id);
    let mut moov_body = Vec::with_capacity(mvhd.len() + moov_children.len());
    moov_body.extend_from_slice(&mvhd);
    moov_body.extend_from_slice(&moov_children);
    let moov = make_box(b"moov", &moov_body);

    let total_out_bytes = (ftyp.len() as u64)
        .saturating_add(mdat_total_size)
        .saturating_add(moov.len() as u64);

    if dry_run {
        return Ok((dest_dir.join(filename), total_out_bytes));
    }

    let written_path = write_atomic_noclobber(dest_dir, filename, |file| {
        let mut w = BufWriter::with_capacity(1024 * 1024, file);
        w.write_all(&ftyp)?;
        if use_large_mdat {
            w.write_all(&1u32.to_be_bytes())?;
            w.write_all(b"mdat")?;
            w.write_all(&mdat_total_size.to_be_bytes())?;
        } else {
            w.write_all(&(mdat_total_size as u32).to_be_bytes())?;
            w.write_all(b"mdat")?;
        }

        let mut scratch = vec![0u8; 256 * 1024];
        for vs in &stream.video_samples {
            w.write_all(&vs.payload_len.to_be_bytes())?;
            stream_slice_to_writer(
                reader,
                vs.payload_offset,
                u64::from(vs.payload_len),
                &mut scratch,
                &mut w,
            )?;
        }
        for aus in &stream.audio_samples {
            stream_slice_to_writer(
                reader,
                aus.payload_offset,
                u64::from(aus.payload_len),
                &mut scratch,
                &mut w,
            )?;
        }
        w.write_all(&moov)?;
        w.flush()?;
        Ok(())
    })?;

    Ok((written_path, total_out_bytes))
}

fn stream_slice_to_writer<W: Write>(
    reader: &dyn ReadAt,
    offset: u64,
    len: u64,
    scratch: &mut [u8],
    out: &mut W,
) -> std::io::Result<()> {
    let mut done = 0u64;
    while done < len {
        let step = usize::try_from((len - done).min(scratch.len() as u64)).unwrap_or(scratch.len());
        let got = reader.read_exact_or_eof(offset.saturating_add(done), &mut scratch[..step])?;
        if got < step {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading ACR sample payload from source",
            ));
        }
        out.write_all(&scratch[..got])?;
        done = done.saturating_add(got as u64);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ISOBMFF Box Builders
// ---------------------------------------------------------------------------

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

fn build_acr_ftyp(codec: AcrVideoCodec) -> Vec<u8> {
    let mut body = Vec::with_capacity(20);
    body.extend_from_slice(b"mp42");
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(b"mp42");
    body.extend_from_slice(b"isom");
    match codec {
        AcrVideoCodec::Avc => body.extend_from_slice(b"avc1"),
        AcrVideoCodec::Hevc => body.extend_from_slice(b"hvc1"),
    }
    make_box(b"ftyp", &body)
}

fn build_mvhd_box(timescale: u32, duration: u64, next_track_id: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(96);
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&timescale.to_be_bytes());
    body.extend_from_slice(&(duration.min(u64::from(u32::MAX)) as u32).to_be_bytes());
    body.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    body.extend_from_slice(&0x0100u16.to_be_bytes());
    body.extend_from_slice(&[0u8; 10]);
    for val in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        body.extend_from_slice(&val.to_be_bytes());
    }
    body.extend_from_slice(&[0u8; 24]);
    body.extend_from_slice(&next_track_id.max(2).to_be_bytes());
    make_full_box(b"mvhd", 0, 0, &body)
}

#[allow(clippy::too_many_arguments)]
fn build_trak(
    track_id: u32,
    handler: &[u8; 4],
    timescale: u32,
    movie_duration: u64,
    media_duration: u64,
    width: u16,
    height: u16,
    stsd_payload: &[u8],
    samples: &[(u64, u32)],
    sample_delta: u32,
    sync_indices: &[u32],
) -> Vec<u8> {
    let mut tkhd_body = Vec::with_capacity(80);
    tkhd_body.extend_from_slice(&0u32.to_be_bytes());
    tkhd_body.extend_from_slice(&0u32.to_be_bytes());
    tkhd_body.extend_from_slice(&track_id.to_be_bytes());
    tkhd_body.extend_from_slice(&0u32.to_be_bytes());
    tkhd_body.extend_from_slice(&(movie_duration.min(u64::from(u32::MAX)) as u32).to_be_bytes());
    tkhd_body.extend_from_slice(&[0u8; 8]);
    tkhd_body.extend_from_slice(&0u16.to_be_bytes());
    tkhd_body.extend_from_slice(&0u16.to_be_bytes());
    let vol: u16 = if handler == b"soun" { 0x0100 } else { 0 };
    tkhd_body.extend_from_slice(&vol.to_be_bytes());
    tkhd_body.extend_from_slice(&0u16.to_be_bytes());
    for val in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        tkhd_body.extend_from_slice(&val.to_be_bytes());
    }
    tkhd_body.extend_from_slice(&(u32::from(width) << 16).to_be_bytes());
    tkhd_body.extend_from_slice(&(u32::from(height) << 16).to_be_bytes());
    let tkhd = make_full_box(b"tkhd", 0, 0x0000_0007, &tkhd_body);

    let mut mdhd_body = Vec::with_capacity(20);
    mdhd_body.extend_from_slice(&0u32.to_be_bytes());
    mdhd_body.extend_from_slice(&0u32.to_be_bytes());
    mdhd_body.extend_from_slice(&timescale.to_be_bytes());
    mdhd_body.extend_from_slice(&(media_duration.min(u64::from(u32::MAX)) as u32).to_be_bytes());
    mdhd_body.extend_from_slice(&0x55C4u16.to_be_bytes());
    mdhd_body.extend_from_slice(&0u16.to_be_bytes());
    let mdhd = make_full_box(b"mdhd", 0, 0, &mdhd_body);

    let mut hdlr_body = Vec::with_capacity(36);
    hdlr_body.extend_from_slice(&0u32.to_be_bytes());
    hdlr_body.extend_from_slice(handler);
    hdlr_body.extend_from_slice(&[0u8; 12]);
    hdlr_body.extend_from_slice(b"BroomieAcrHandler\0");
    let hdlr = make_full_box(b"hdlr", 0, 0, &hdlr_body);

    let media_hdr = match handler {
        b"vide" => make_full_box(b"vmhd", 0, 1, &[0u8; 8]),
        b"soun" => make_full_box(b"smhd", 0, 0, &[0u8; 4]),
        _ => make_full_box(b"nmhd", 0, 0, &[]),
    };
    let url = make_full_box(b"url ", 0, 1, &[]);
    let mut dref_body = Vec::with_capacity(4 + url.len());
    dref_body.extend_from_slice(&1u32.to_be_bytes());
    dref_body.extend_from_slice(&url);
    let dref = make_full_box(b"dref", 0, 0, &dref_body);
    let dinf = make_box(b"dinf", &dref);

    let stsd = make_box(b"stsd", stsd_payload);
    let stts = if samples.is_empty() {
        make_full_box(b"stts", 0, 0, &0u32.to_be_bytes())
    } else {
        let mut b = Vec::with_capacity(12);
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&(samples.len() as u32).to_be_bytes());
        b.extend_from_slice(&sample_delta.to_be_bytes());
        make_full_box(b"stts", 0, 0, &b)
    };
    let stsc = if samples.is_empty() {
        make_full_box(b"stsc", 0, 0, &0u32.to_be_bytes())
    } else {
        let mut b = Vec::with_capacity(16);
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        make_full_box(b"stsc", 0, 0, &b)
    };
    let mut stsz_body = Vec::with_capacity(8 + samples.len() * 4);
    stsz_body.extend_from_slice(&0u32.to_be_bytes());
    stsz_body.extend_from_slice(&(samples.len() as u32).to_be_bytes());
    for &(_, sz) in samples {
        stsz_body.extend_from_slice(&sz.to_be_bytes());
    }
    let stsz = make_full_box(b"stsz", 0, 0, &stsz_body);

    let needs_co64 = samples.iter().any(|&(off, _)| off > u64::from(u32::MAX));
    let chunk_off = if needs_co64 {
        let mut b = Vec::with_capacity(4 + samples.len() * 8);
        b.extend_from_slice(&(samples.len() as u32).to_be_bytes());
        for &(off, _) in samples {
            b.extend_from_slice(&off.to_be_bytes());
        }
        make_full_box(b"co64", 0, 0, &b)
    } else {
        let mut b = Vec::with_capacity(4 + samples.len() * 4);
        b.extend_from_slice(&(samples.len() as u32).to_be_bytes());
        for &(off, _) in samples {
            b.extend_from_slice(&(off as u32).to_be_bytes());
        }
        make_full_box(b"stco", 0, 0, &b)
    };

    let mut stbl_body =
        Vec::with_capacity(stsd.len() + stts.len() + stsc.len() + stsz.len() + chunk_off.len());
    stbl_body.extend_from_slice(&stsd);
    stbl_body.extend_from_slice(&stts);
    stbl_body.extend_from_slice(&stsc);
    stbl_body.extend_from_slice(&stsz);
    stbl_body.extend_from_slice(&chunk_off);
    if !sync_indices.is_empty() {
        let mut b = Vec::with_capacity(4 + sync_indices.len() * 4);
        b.extend_from_slice(&(sync_indices.len() as u32).to_be_bytes());
        for &idx in sync_indices {
            b.extend_from_slice(&idx.to_be_bytes());
        }
        stbl_body.extend_from_slice(&make_full_box(b"stss", 0, 0, &b));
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

#[cfg(test)]
mod tests {
    use super::*;

    struct BitWriter {
        bytes: Vec<u8>,
        cur_byte: u8,
        bits_used: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur_byte: 0,
                bits_used: 0,
            }
        }

        fn write_bit(&mut self, bit: u32) {
            self.cur_byte = (self.cur_byte << 1) | ((bit & 1) as u8);
            self.bits_used += 1;
            if self.bits_used == 8 {
                self.bytes.push(self.cur_byte);
                self.cur_byte = 0;
                self.bits_used = 0;
            }
        }

        fn write_bits(&mut self, val: u32, count: usize) {
            for i in (0..count).rev() {
                self.write_bit((val >> i) & 1);
            }
        }

        fn write_ue(&mut self, val: u32) {
            let code = val + 1;
            let bits = 32 - code.leading_zeros() as usize;
            for _ in 0..(bits - 1) {
                self.write_bit(0);
            }
            self.write_bits(code, bits);
        }

        fn finish(mut self) -> Vec<u8> {
            if self.bits_used > 0 {
                self.cur_byte <<= 8 - self.bits_used;
                self.bytes.push(self.cur_byte);
            }
            self.bytes
        }
    }

    fn build_avc_sps(width: u32, height: u32) -> Vec<u8> {
        let mut bw = BitWriter::new();
        bw.write_bits(100, 8); // High profile
        bw.write_bits(0x00, 8);
        bw.write_bits(40, 8); // Level 4.0
        bw.write_ue(0); // sps_id
        bw.write_ue(1); // chroma_format_idc = 1 (4:2:0)
        bw.write_ue(0); // bit_depth_luma_minus8
        bw.write_ue(0); // bit_depth_chroma_minus8
        bw.write_bit(0); // qpprime
        bw.write_bit(0); // seq_scaling_matrix_present_flag
        bw.write_ue(0); // log2_max_frame_num_minus4
        bw.write_ue(0); // pic_order_cnt_type
        bw.write_ue(0); // log2_max_pic_order_cnt_lsb_minus4
        bw.write_ue(2); // max_num_ref_frames
        bw.write_bit(0); // gaps
        let mb_w = width.div_ceil(16);
        let mb_h = height.div_ceil(16);
        bw.write_ue(mb_w - 1);
        bw.write_ue(mb_h - 1);
        bw.write_bit(1); // frame_mbs_only_flag
        bw.write_bit(1); // direct_8x8
        let crop_r = (mb_w * 16 - width) / 2;
        let crop_b = (mb_h * 16 - height) / 2;
        if crop_r > 0 || crop_b > 0 {
            bw.write_bit(1);
            bw.write_ue(0);
            bw.write_ue(crop_r);
            bw.write_ue(0);
            bw.write_ue(crop_b);
        } else {
            bw.write_bit(0);
        }
        bw.write_bit(0); // vui_parameters_present_flag
        let mut nalu = vec![0x67];
        nalu.extend_from_slice(&bw.finish());
        nalu
    }

    #[test]
    fn avc_sps_bitstream_parser_and_avcc_synthesis() -> Result<(), RecoveryError> {
        let sps_1080 = build_avc_sps(1920, 1080);
        let parsed = parse_avc_sps(&sps_1080).ok_or_else(|| {
            RecoveryError::InvalidFormat("failed to parse 1080p AVC SPS".to_string())
        })?;
        assert_eq!(parsed.profile_idc, 100);
        assert_eq!(parsed.level_idc, 40);
        assert_eq!(parsed.width, 1920);
        assert_eq!(parsed.height, 1080);

        let sps_640 = build_avc_sps(640, 360);
        let parsed_lrv = parse_avc_sps(&sps_640).ok_or_else(|| {
            RecoveryError::InvalidFormat("failed to parse 640x360 AVC SPS".to_string())
        })?;
        assert_eq!((parsed_lrv.width, parsed_lrv.height), (640, 360));

        let pps = vec![0x68, 0xEB, 0xE3, 0xCB, 0x22, 0xC0];
        let stsd = synthesize_avcc_stsd_payload(&sps_1080, &pps, 1920, 1080)?;
        assert!(stsd.windows(4).any(|w| w == b"avc1"));
        assert!(stsd.windows(4).any(|w| w == b"avcC"));
        Ok(())
    }

    #[test]
    fn acr_lrv_separation_and_multi_gop_chaining() -> Result<(), RecoveryError> {
        use crate::io_engine::MemorySource;
        let sps_1080 = build_avc_sps(1920, 1080);
        let pps_1080 = vec![0x68, 0xEE, 0x3C, 0x80, 0x11];
        let mut bw = BitWriter::new();
        bw.write_bits(100, 8);
        bw.write_bits(0x00, 8);
        bw.write_bits(40, 8);
        bw.write_ue(0);
        bw.write_ue(1);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_bit(0);
        bw.write_bit(0);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_ue(2);
        bw.write_bit(0);
        let mb_w = 640u32.div_ceil(16);
        let mb_h = 360u32.div_ceil(16);
        bw.write_ue(mb_w - 1);
        bw.write_ue(mb_h - 1);
        bw.write_bit(1);
        bw.write_bit(1);
        bw.write_bit(1);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_ue(0);
        bw.write_ue(4);
        bw.write_bit(1);
        bw.write_bit(0);
        bw.write_bit(0);
        bw.write_bit(0);
        bw.write_bit(0);
        bw.write_bit(1);
        bw.write_bits(1, 32);
        bw.write_bits(60, 32);
        let mut sps_lrv = vec![0x67];
        sps_lrv.extend_from_slice(&bw.finish());
        let pps_lrv = vec![0x68, 0xCE, 0x38, 0x80];

        let mut disk = vec![0u8; 4096];
        let push_n = |d: &mut Vec<u8>, p: &[u8]| {
            d.extend_from_slice(&(p.len() as u32).to_be_bytes());
            d.extend_from_slice(p);
        };
        push_n(&mut disk, &sps_1080);
        push_n(&mut disk, &pps_1080);
        push_n(&mut disk, &[0x65, 0x11, 0x22, 0x33, 0x44]);
        push_n(&mut disk, &[0x41, 0x11, 0x22, 0x33, 0x44]);
        disk.extend_from_slice(b"GPMF\x00\x00\x00\x18");
        disk.extend_from_slice(&[0u8; 4096]);
        disk.extend_from_slice(&make_box(b"ftyp", b"LRV \x00\x00\x00\x00isom"));
        push_n(&mut disk, &sps_lrv);
        push_n(&mut disk, &pps_lrv);
        push_n(&mut disk, &[0x65, 0x44, 0x55, 0x66, 0x77]);
        push_n(&mut disk, &[0x41, 0x44, 0x55, 0x66, 0x77]);
        disk.extend_from_slice(b"djmd\x00\x00\x00\x10");
        disk.extend_from_slice(&[0u8; 8192]);
        push_n(&mut disk, &[0x65, 0x77, 0x88, 0x99, 0xAA]);
        push_n(&mut disk, &[0x41, 0x77, 0x88, 0x99, 0xAA]);

        let mem = MemorySource::new(disk);
        let mut tel = 0usize;
        let mut clusters = Vec::new();
        scan_extent_for_gop_clusters(
            &mem,
            Extent {
                offset: 0,
                length: mem.len()?,
            },
            2,
            &mut tel,
            &mut clusters,
        )?;
        assert_eq!(clusters.len(), 3, "clusters={clusters:?}");
        assert_eq!(
            clusters[1].dimensions,
            Some((640, 360)),
            "clusters={clusters:?}"
        );
        assert!(clusters[1].is_lrv_hint);

        let streams = chain_clusters_into_streams(clusters, &AcrStitchOptions::default());
        assert_eq!(streams.len(), 2, "streams={streams:?}");
        Ok(())
    }

    #[test]
    fn hevc_sps_bitstream_parser_and_hvcc_synthesis() -> Result<(), RecoveryError> {
        let mut bw = BitWriter::new();
        bw.write_bits(0, 4); // vps_id
        bw.write_bits(0, 3); // max_sub_layers_minus1
        bw.write_bit(1); // temporal_id_nesting_flag
        // profile_tier_level (12 bytes = 96 bits): Main profile, level 120 (4.0)
        bw.write_bits(0, 2);
        bw.write_bit(0);
        bw.write_bits(1, 5);
        bw.write_bits(0x6000_0000, 32);
        bw.write_bits(0, 32);
        bw.write_bits(0, 16);
        bw.write_bits(120, 8);
        bw.write_ue(0); // sps_seq_parameter_set_id
        bw.write_ue(1); // chroma_format_idc = 1 (4:2:0)
        bw.write_ue(3840); // pic_width_in_luma_samples
        bw.write_ue(2160); // pic_height_in_luma_samples
        bw.write_bit(0); // conformance_window_flag
        bw.write_ue(0); // bit_depth_luma_minus8
        bw.write_ue(0); // bit_depth_chroma_minus8

        let mut sps_nalu = vec![0x42, 0x01]; // nal_type = 33, layer_id = 0, tid = 1
        sps_nalu.extend_from_slice(&bw.finish());
        let parsed = parse_hevc_sps(&sps_nalu).ok_or_else(|| {
            RecoveryError::InvalidFormat("failed to parse 4K HEVC SPS".to_string())
        })?;
        assert_eq!((parsed.width, parsed.height), (3840, 2160));
        assert_eq!(parsed.general_profile_idc, 1);

        let vps = vec![0x40, 0x01, 0x0C, 0x01];
        let pps = vec![0x44, 0x01, 0xC1, 0x72];
        let stsd = synthesize_hvcc_stsd_payload(Some(&vps), &sps_nalu, &pps, &parsed)?;
        assert!(stsd.windows(4).any(|w| w == b"hvc1"));
        assert!(stsd.windows(4).any(|w| w == b"hvcC"));
        Ok(())
    }

    #[test]
    fn rec15_stsd_bounds_scaling_list_overflow_and_random_window_scan() -> Result<(), RecoveryError>
    {
        let huge_sps = vec![0x67u8; usize::from(u16::MAX) + 1];
        let small_pps = vec![0x68u8, 0xCE, 0x3C, 0x80];
        assert!(synthesize_avcc_stsd_payload(&huge_sps, &small_pps, 1920, 1080).is_err());

        let valid_hevc_sps = vec![0x42u8, 0x01, 0x01, 0x01, 0x60];
        let valid_hevc_vps = vec![0x40u8, 0x01, 0x0C, 0x01];
        let mut parsed_hevc = ParsedHevcSps {
            width: 1920,
            height: 1080,
            general_profile_space: 0,
            general_tier_flag: 0,
            general_profile_idc: 1,
            general_profile_compat: [0x60, 0x00, 0x00, 0x00],
            general_constraint_flags: [0; 6],
            general_level_idc: 120,
            chroma_format_idc: 1,
            bit_depth_luma_minus8: 0,
            bit_depth_chroma_minus8: 0,
        };
        assert!(
            synthesize_hvcc_stsd_payload(
                Some(&valid_hevc_vps),
                &huge_sps,
                &small_pps,
                &parsed_hevc
            )
            .is_err()
        );
        parsed_hevc.chroma_format_idc = 1;
        assert!(
            synthesize_hvcc_stsd_payload(
                Some(&huge_sps),
                &valid_hevc_sps,
                &small_pps,
                &parsed_hevc
            )
            .is_err()
        );

        // AVC High profile SPS with scaling list containing large negative/overflowing delta_scale.
        let mut bw = BitWriter::new();
        bw.write_bits(100, 8); // profile_idc = High
        bw.write_bits(0, 8); // compat
        bw.write_bits(40, 8); // level 4.0
        bw.write_ue(0); // sps_id
        bw.write_ue(1); // chroma_format_idc
        bw.write_ue(0); // bit_depth_luma_minus8
        bw.write_ue(0); // bit_depth_chroma_minus8
        bw.write_bit(0); // qpprime_y_zero_transform_bypass_flag
        bw.write_bit(1); // seq_scaling_matrix_present_flag
        bw.write_bit(1); // first scaling list present
        for _ in 0..16 {
            // se(-128) = ue(255); ensures delta_scale signed arithmetic never panics.
            bw.write_ue(255);
        }
        let mut high_sps = vec![0x67u8];
        high_sps.extend_from_slice(&bw.finish());
        drop(parse_avc_sps(&high_sps));

        // Pseudo-random multi-window buffer (~3 MiB) containing arbitrary length prefixes must
        // complete linearly without panics or stalling on `looks_like_straddling_nalu`.
        let mut buf = vec![0u8; 3 * 1024 * 1024];
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        for chunk in buf.as_chunks_mut::<8>().0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        // Inject one byte-level false-positive straddling pattern right before overlap.
        let inject = STREAM_WINDOW_BYTES - STREAM_OVERLAP_BYTES - 128;
        buf[inject..inject + 5].copy_from_slice(&[0x00, 0x05, 0x00, 0x00, 0x65]);
        let reader = crate::io_engine::MemorySource::new(buf.clone());
        let mut telemetry = 0usize;
        let mut clusters = Vec::new();
        scan_extent_for_gop_clusters(
            &reader,
            Extent {
                offset: 0,
                length: buf.len() as u64,
            },
            2,
            &mut telemetry,
            &mut clusters,
        )?;
        Ok(())
    }

    #[test]
    fn eng5_zero_fill_fast_skip_parity_and_cancellation() -> Result<(), RecoveryError> {
        use crate::io_engine::MemorySource;

        let sps = build_avc_sps(1920, 1080);
        let pps = vec![0x68, 0xEE, 0x3C, 0x80, 0x11];

        // 1. Multi-window extent with 2.2 MiB of zero-fill, Annex-B cluster, overlapping
        //    `djmd`/`dbgi` telemetry tags, `ftyp` LRV hint, and length-prefixed cluster.
        let mut disk = vec![0u8; 2 * 1024 * 1024 + 256 * 1024];
        let mut off = 2 * 1024 * 1024 + 1024;
        // 4-byte Annex-B cluster right after 2+ MiB of zeros.
        for nalu in [
            sps.as_slice(),
            pps.as_slice(),
            &[0x65, 0x11, 0x22, 0x33, 0x44],
            &[0x41, 0x11, 0x22, 0x33, 0x44],
        ] {
            disk[off..off + 4].copy_from_slice(&[0, 0, 0, 1]);
            off += 4;
            disk[off..off + nalu.len()].copy_from_slice(nalu);
            off += nalu.len();
        }
        // Terminate the Annex-B stream cleanly before padding/telemetry.
        disk[off..off + 5].copy_from_slice(&[0, 0, 0, 1, 0x80]);
        off += 8;
        // Padding + non-zero 0x00 0x25 noise + overlapping djmd/dbgi telemetry.
        disk[off..off + 4].copy_from_slice(&[0x00, 0x25, 0x00, 0x30]);
        off += 16;
        disk[off..off + 11].copy_from_slice(b"djmd\x00\x00\x00\x10\xAA\xBB\xCC");
        off += 16;
        // `ftyp` LRV box + 3-byte Annex-B cluster.
        let lrv_box = make_box(b"ftyp", b"LRV \x00\x00\x00\x00isom");
        disk[off..off + lrv_box.len()].copy_from_slice(&lrv_box);
        off += lrv_box.len();
        for nalu in [
            sps.as_slice(),
            pps.as_slice(),
            &[0x65, 0x55, 0x66, 0x77, 0x88],
            &[0x41, 0x55, 0x66, 0x77, 0x88],
        ] {
            disk[off..off + 3].copy_from_slice(&[0, 0, 1]);
            off += 3;
            disk[off..off + nalu.len()].copy_from_slice(nalu);
            off += nalu.len();
        }
        let _ = off;

        let mem = MemorySource::new(disk.clone());
        let mut tel = 0usize;
        let mut clusters = Vec::new();
        scan_extent_for_gop_clusters(
            &mem,
            Extent {
                offset: 0,
                length: disk.len() as u64,
            },
            2,
            &mut tel,
            &mut clusters,
        )?;
        assert_eq!(clusters.len(), 2, "expected 2 clusters across zero-fill");
        assert!(!clusters[0].is_lrv_hint);
        assert!(clusters[1].is_lrv_hint);
        assert_eq!(tel, 1);

        // 2. Parity test: verify anchor finder never misses any match found by naive pos += 1.
        let mut mixed = vec![0u8; 4096];
        for (i, b) in mixed.iter_mut().enumerate() {
            *b = ((i * 37 + 13) & 0xFF) as u8;
        }
        mixed[64..72].copy_from_slice(b"GPMF\x00\x00\x00\x08");
        mixed[128..139].copy_from_slice(b"djmdjmd\x00\x00\x00\x08");
        mixed[160..168].copy_from_slice(&[0, 0, 0, 0, b'm', b'd', b'a', b't']);
        mixed[200..210].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0x65, 0x11]);
        mixed[256..266].copy_from_slice(&[0, 0, 1, 0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40]);
        let mut naive_hits = Vec::new();
        let got = mixed.len();
        let safe_limit = got;
        for p in 0..safe_limit {
            let is_box = p + 8 <= got
                && matches!(
                    &mixed[p + 4..p + 8],
                    b"ftyp" | b"mdat" | b"free" | b"skip" | b"moov" | b"GPMF" | b"djmd" | b"dbgi"
                );
            let is_tel = is_telemetry_packet_at(&mixed, p).is_some();
            let is_straddle = looks_like_straddling_nalu(&mixed, p, got, None);
            let is_nalu = probe_nalu_at(&mixed, p, None).is_some();
            if is_box || is_tel || is_straddle || is_nalu {
                naive_hits.push(p);
            }
        }
        let mut anchor_hits = Vec::new();
        let mut cur = 0usize;
        let mut tag_cursor = IdleTagCursor::new(0);
        while cur < safe_limit {
            let nalu_cand = next_nalu_anchor(&mixed, cur, safe_limit, got);
            let tag_cand = tag_cursor.next_at_or_after(&mixed, cur, got);
            let next_pos = match (nalu_cand, tag_cand) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let Some(np) = next_pos else { break };
            if np >= safe_limit {
                break;
            }
            anchor_hits.push(np);
            cur = np + 1;
        }
        for h in naive_hits {
            assert!(
                anchor_hits.contains(&h),
                "anchor scanner missed naive hit at {h}"
            );
        }

        // 3. Cancellation check on scan_extent_for_gop_clusters_with_cancel and public wrapper.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut tel_c = 0usize;
        let mut cl_c = Vec::new();
        let res = scan_extent_for_gop_clusters_with_cancel(
            &mem,
            Extent {
                offset: 0,
                length: disk.len() as u64,
            },
            2,
            &mut tel_c,
            &mut cl_c,
            &cancel,
        );
        assert!(matches!(res, Err(RecoveryError::Cancelled)));

        let tmp_out = tempfile::tempdir()?;
        let res2 = stitch_camera_video_acr_from_reader_with_cancel(
            &mem,
            Path::new("/nonexistent/acr.img"),
            tmp_out.path(),
            None,
            &AcrStitchOptions {
                allow_unknown_destination: true,
                ..AcrStitchOptions::default()
            },
            &[],
            &cancel,
        );
        assert!(matches!(res2, Err(RecoveryError::Cancelled)));

        Ok(())
    }
}
