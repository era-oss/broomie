//! Tier 4 Recovery: Unused-space & full-raw streaming file carver, structural validation,
//! deduplication, and safe Different-Volume candidate exporter.
//!
//! Adapted from `sudo-py-dev/reclaim` (`lib.rs`, `detection.rs`) under the MIT License.

pub mod external_rules;
pub mod formats;
pub mod metadata_naming;
pub mod validation;
mod validators_ext;

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::{LazyLock, mpsc};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind, Span, packed};
use memchr::memchr_iter;
use tokio_util::sync::CancellationToken;

pub use crate::carver::external_rules::{
    CompiledExternalRule, EMBEDDED_CARVING_RULES_TOML, ExternalCarvingMatcher,
    MAX_EXTERNAL_HEADER_OFFSET, load_external_carving_rules, loaded_external_carving_rule_count,
    parse_external_carving_rules,
};
use crate::carver::external_rules::{default_external_matcher, validate_external_candidate};

pub use crate::carver::formats::{
    FormatId, FormatSpec, signature_bucket, supported_carving_format_count,
    supported_carving_formats,
};
pub use crate::carver::metadata_naming::extract_metadata_filename;
use crate::carver::validation::{
    CandidateEnd, ValidationScratch, try_validate_bifragment_extents, validate_candidate_in_window,
};
use crate::drives::check_destination;
use crate::fs_meta::{FreeExtentMap, compute_recoverability};
use crate::io_engine::{
    AlignedBounceBuffer, ReadAt, ResilientReader, stream_extents_to_writer_with_buf,
};
use crate::model::{
    ConflictPolicy, DestinationCheck, Extent, MediaCategory, Recoverability, RecoveryCandidate,
    RecoveryError, RecoveryExportItemResult, RecoveryExportSummary, RecoveryScanConfig,
    RecoveryScanProgress, RecoveryTier, RecoveryTimestamps, ScanCategories, ScanMode,
    ValidationLevel,
};
use crate::safety::{
    available_space_bytes, canonicalize_safe_restore_prefix, create_dir_all_nofollow,
    portable_name, validate_safe_restore_target, write_atomic_noclobber,
};

pub const CARVE_WINDOW_BYTES: usize = 8 * 1024 * 1024;
pub const CARVE_OVERLAP_BYTES: usize = 65_536;

/// Additional options controlling Tier 4 file carving behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarveOptions {
    /// When `true`, disables sector/cluster alignment filtering so headers at arbitrary byte
    /// offsets (e.g., shifted partitions or unaligned raw dumps) are scanned and validated.
    pub unaligned_mode: bool,
    /// When `true`, attempts bi-fragment continuation recovery across free-extent boundaries
    /// for fragmented JPEG, MP4 (`IsoBmff`), and PDF files.
    pub bi_fragment_recovery: bool,
}

impl Default for CarveOptions {
    fn default() -> Self {
        Self {
            unaligned_mode: false,
            bi_fragment_recovery: true,
        }
    }
}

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
    on_progress: P,
    on_candidate: C,
) -> Result<CarveOutput, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    carve_source_from_offset(
        reader,
        sector_size,
        config,
        free_map,
        existing_offsets,
        next_candidate_id,
        0,
        cancel,
        on_progress,
        on_candidate,
    )
}

/// Resumable variant of [`carve_source`] that skips extents and offsets strictly below
/// `start_offset`.
#[allow(clippy::too_many_arguments)]
pub fn carve_source_from_offset<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    free_map: Option<&FreeExtentMap>,
    existing_offsets: &HashSet<u64>,
    next_candidate_id: &mut u64,
    start_offset: u64,
    cancel: &CancellationToken,
    on_progress: P,
    on_candidate: C,
) -> Result<CarveOutput, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    carve_source_with_options(
        reader,
        sector_size,
        config,
        free_map,
        existing_offsets,
        next_candidate_id,
        start_offset,
        CarveOptions::default(),
        cancel,
        on_progress,
        on_candidate,
    )
}

/// Resumable carving entry point with explicit [`CarveOptions`] (including opt-in
/// `unaligned_mode` for shifted/non-sector-aligned partitions and `bi_fragment_recovery`).
#[allow(clippy::too_many_arguments)]
pub fn carve_source_with_options<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    free_map: Option<&FreeExtentMap>,
    existing_offsets: &HashSet<u64>,
    next_candidate_id: &mut u64,
    start_offset: u64,
    options: CarveOptions,
    cancel: &CancellationToken,
    on_progress: P,
    on_candidate: C,
) -> Result<CarveOutput, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    carve_source_with_prefilter(
        reader,
        sector_size,
        config,
        free_map,
        existing_offsets,
        next_candidate_id,
        start_offset,
        options,
        default_external_matcher(),
        &DEFAULT_COMBINED_PREFILTER,
        cancel,
        on_progress,
        on_candidate,
    )
}

/// Convenience wrapper enabling unaligned byte-offset header scanning mode (`unaligned_mode =
/// true`) for shifted partitions and raw images.
#[allow(clippy::too_many_arguments)]
pub fn carve_source_unaligned<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    free_map: Option<&FreeExtentMap>,
    existing_offsets: &HashSet<u64>,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
    on_progress: P,
    on_candidate: C,
) -> Result<CarveOutput, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    carve_source_with_options(
        reader,
        sector_size,
        config,
        free_map,
        existing_offsets,
        next_candidate_id,
        0,
        CarveOptions {
            unaligned_mode: true,
            bi_fragment_recovery: true,
        },
        cancel,
        on_progress,
        on_candidate,
    )
}

/// Resumable carving entry point accepting an explicit [`ExternalCarvingMatcher`] alongside
/// the 79 built-in formats.
#[allow(clippy::too_many_arguments)]
pub fn carve_source_with_external_matcher<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    free_map: Option<&FreeExtentMap>,
    existing_offsets: &HashSet<u64>,
    next_candidate_id: &mut u64,
    start_offset: u64,
    external_matcher: &ExternalCarvingMatcher,
    cancel: &CancellationToken,
    on_progress: P,
    on_candidate: C,
) -> Result<CarveOutput, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    let combined = external_matcher.combined_prefilter();
    carve_source_with_prefilter(
        reader,
        sector_size,
        config,
        free_map,
        existing_offsets,
        next_candidate_id,
        start_offset,
        CarveOptions::default(),
        external_matcher,
        combined,
        cancel,
        on_progress,
        on_candidate,
    )
}

#[allow(clippy::too_many_arguments)]
fn carve_source_with_prefilter<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    free_map: Option<&FreeExtentMap>,
    existing_offsets: &HashSet<u64>,
    next_candidate_id: &mut u64,
    start_offset: u64,
    options: CarveOptions,
    external_matcher: &ExternalCarvingMatcher,
    prefilter: &CombinedPrefilter,
    cancel: &CancellationToken,
    mut on_progress: P,
    mut on_candidate: C,
) -> Result<CarveOutput, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    let total_source_bytes = reader.len()?;
    let raw_ranges: Vec<Extent> = match config.mode {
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

    let target_total_bytes: u64 = raw_ranges
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.length));

    let mut bytes_scanned = 0u64;
    let mut ranges: Vec<Extent> = Vec::with_capacity(raw_ranges.len());
    for area in raw_ranges {
        let area_end = area.offset.saturating_add(area.length);
        if area_end <= start_offset {
            bytes_scanned = bytes_scanned.saturating_add(area.length);
            continue;
        }
        if area.offset < start_offset {
            let skipped = start_offset - area.offset;
            bytes_scanned = bytes_scanned.saturating_add(skipped);
            ranges.push(Extent {
                offset: start_offset,
                length: area_end - start_offset,
            });
        } else {
            ranges.push(area);
        }
    }

    if ranges.is_empty() {
        return Ok(CarveOutput {
            candidates: Vec::new(),
            bytes_scanned,
            bad_ranges: Vec::new(),
            cancelled: cancel.is_cancelled(),
        });
    }

    let remaining_total_bytes: u64 = ranges
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.length));
    let max_file_size = config.max_file_size.unwrap_or(u64::MAX);
    let sec_align = u64::from(sector_size.max(512));

    let mut ctx = CarveScanCtx {
        reader,
        config,
        options,
        free_map,
        external_matcher,
        prefilter,
        max_file_size,
        start_offset,
        target_total_bytes,
        seen_starts: existing_offsets.clone(),
        next_candidate_id,
        candidates: Vec::new(),
        val_scratch: ValidationScratch::default(),
        cluster_tracker: ClusterAlignmentTracker::default(),
        hits_buf: Vec::new(),
        rejected_builtin_starts: HashSet::new(),
        meta_scratch: Vec::new(),
        bytes_scanned,
        cancelled: false,
        reached_cap: false,
        on_progress: &mut on_progress,
        on_candidate: &mut on_candidate,
    };

    let bad_ranges = if remaining_total_bytes <= CARVE_WINDOW_BYTES as u64 {
        carve_single_threaded(sector_size, sec_align, &ranges, &mut ctx, cancel)?
    } else {
        carve_double_buffered(sector_size, sec_align, &ranges, &mut ctx, cancel)?
    };

    Ok(CarveOutput {
        candidates: ctx.candidates,
        bytes_scanned: ctx.bytes_scanned,
        bad_ranges,
        cancelled: ctx.cancelled,
    })
}

/// PhotoRec-style GCD histogram over validated candidate offsets aligned to powers of 2 in
/// `512..=65536`. Once alignment is established (`>= 8` non-zero validated hits with 0 unaligned
/// hits), unaligned false-positive signature triggers are rejected prior to validation.
#[derive(Debug, Default)]
pub struct ClusterAlignmentTracker {
    nonzero_validated: usize,
    unaligned_count: usize,
    aligned_counts: [usize; 8],
}

impl ClusterAlignmentTracker {
    const POWERS: [u64; 8] = [512, 1024, 2048, 4096, 8192, 16_384, 32_768, 65_536];
    const MIN_EVIDENCE: usize = 8;

    /// Records a structurally validated candidate start offset.
    pub fn record_validated(&mut self, offset: u64) {
        if offset == 0 {
            return;
        }
        self.nonzero_validated += 1;
        if (offset & 511) != 0 {
            self.unaligned_count += 1;
            return;
        }
        for (i, &c) in Self::POWERS.iter().enumerate() {
            if (offset & (c - 1)) == 0 {
                self.aligned_counts[i] += 1;
            }
        }
    }

    /// Returns the inferred cluster alignment size in `512..=65536` once established, or `None`.
    #[must_use]
    pub fn inferred_cluster_size(&self) -> Option<u64> {
        if self.nonzero_validated < Self::MIN_EVIDENCE || self.unaligned_count > 0 {
            return None;
        }
        for i in (0..Self::POWERS.len()).rev() {
            if self.aligned_counts[i] == self.nonzero_validated {
                return Some(Self::POWERS[i]);
            }
        }
        None
    }

    /// Returns `true` if `offset` violates an established cluster alignment.
    #[must_use]
    pub fn rejects_offset(&self, offset: u64) -> bool {
        if offset == 0 {
            return false;
        }
        self.inferred_cluster_size()
            .is_some_and(|c| (offset & (c - 1)) != 0)
    }
}

struct PatternSlot {
    builtins: Vec<(FormatId, usize)>,
    externals: Vec<(usize, usize)>,
}

enum CombinedGroupMatcher {
    Packed(packed::Searcher),
    Ac(AhoCorasick),
}

struct CombinedPrefilterGroup {
    matcher: CombinedGroupMatcher,
    slots: Vec<PatternSlot>,
}

/// Fused prefilter combining the 79 built-in format signatures with external TOML carving
/// rules, partitioned into `<= 16`-pattern Fat Teddy AVX2 groups so each SIMD bucket holds
/// at most one pattern (eliminating nibble collisions on `0x00`/`0xAA` runs).
pub(crate) struct CombinedPrefilter {
    groups: Vec<CombinedPrefilterGroup>,
    max_pat_len: usize,
    max_backtrack: usize,
}

#[derive(Clone, Copy)]
enum BuiltinOrExternalHit {
    Builtin(FormatId, usize),
    External(usize),
}

type BuiltinMagicSpec = (&'static [u8], &'static [(FormatId, usize)]);

// Multi-byte (>= 2 bytes) built-in signatures anchored on non-zero/non-0xAA bytes.
const BUILTIN_SPECS: &[BuiltinMagicSpec] = &[
    (b"\x89PNG\r\n\x1a\n", &[(FormatId::Png, 0)]),
    (b"\xFF\xD8\xFF", &[(FormatId::Jpeg, 0)]),
    (b"GIF8", &[(FormatId::Gif, 0)]),
    (b"RIFF", &[(FormatId::Riff, 0)]),
    (b"BM", &[(FormatId::Bmp, 0)]),
    (b"ftyp", &[(FormatId::IsoBmff, 4)]),
    (b"II", &[(FormatId::TiffRaw, 0)]),
    (b"MM\x00\x2A", &[(FormatId::TiffRaw, 0)]),
    (b"%PDF-", &[(FormatId::Pdf, 0)]),
    (b"PK\x03\x04", &[(FormatId::Zip, 0)]),
    (b"\x1F\x8B\x08", &[(FormatId::Gzip, 0)]),
    (b"ustar", &[(FormatId::Tar, 257)]),
    (b"\x37\x7A", &[(FormatId::SevenZip, 0), (FormatId::Xz, 1)]),
    (b"\x1A\x45\xDF\xA3", &[(FormatId::Ebml, 0)]),
    (b"OggS", &[(FormatId::Ogg, 0)]),
    (b"SQLite format 3\0", &[(FormatId::Sqlite, 0)]),
    (b"{\\rtf", &[(FormatId::Rtf, 0)]),
    (b"ITSF", &[(FormatId::Chm, 0)]),
    (b"From: ", &[(FormatId::Eml, 0)]),
    (b"Return-Path: ", &[(FormatId::Eml, 0)]),
    (b"Delivered-To: ", &[(FormatId::Eml, 0)]),
    (b"MIME-Version: ", &[(FormatId::Eml, 0)]),
    (b"!BDN", &[(FormatId::Pst, 0)]),
    (b"%!PS-Adobe-", &[(FormatId::PostScript, 0)]),
    (b"8BPS", &[(FormatId::Psd, 0)]),
    (b"\x01\x00", &[(FormatId::Ico, 2)]),
    (b"<svg", &[(FormatId::Svg, 0)]),
    (b"<?xml", &[(FormatId::Svg, 0)]),
    (b"FUJIFILMCCD-RAW ", &[(FormatId::Raf, 0)]),
    (b"\x76\x2F\x31\x01", &[(FormatId::Exr, 0)]),
    (b"\x0CJXL \x0D\x0A\x87\x0A", &[(FormatId::Jxl, 3)]),
    (b"BLENDER", &[(FormatId::Blend, 0)]),
    (b"solid ", &[(FormatId::Stl, 0)]),
    (b"Kaydara FBX Binary  \x00\x1A\x00", &[(FormatId::Fbx, 0)]),
    (b"fLaC", &[(FormatId::Flac, 0)]),
    (b"ID3", &[(FormatId::Mp3, 0)]),
    (b"\xFF\xF0", &[(FormatId::Aac, 0)]),
    (b"\xFF\xF1", &[(FormatId::Aac, 0)]),
    (b"\xFF\xF8", &[(FormatId::Aac, 0)]),
    (b"\xFF\xF9", &[(FormatId::Aac, 0)]),
    (b"FORM", &[(FormatId::Aiff, 0), (FormatId::Djvu, 4)]),
    (b"MThd\x00\x00\x00\x06", &[(FormatId::Midi, 0)]),
    (
        &[
            0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62,
            0xCE, 0x6C,
        ],
        &[(FormatId::Asf, 0)],
    ),
    (b"FLV\x01", &[(FormatId::Flv, 0)]),
    (b"Rar!\x1A\x07", &[(FormatId::Rar5, 0), (FormatId::Rar, 0)]),
    (b"\x28\xB5\x2F\xFD", &[(FormatId::Zstd, 0)]),
    (b"BZh", &[(FormatId::Bz2, 0)]),
    (b"\x04\x22\x4D\x18", &[(FormatId::Lz4, 0)]),
    (b"MSCF\x00\x00\x00\x00", &[(FormatId::Cab, 0)]),
    (b"CD001\x01", &[(FormatId::Iso9660, 32_769)]),
    (b"xar!\x00\x1C", &[(FormatId::Dmg, 0)]),
    (b"vhdxfile", &[(FormatId::Vhdx, 0)]),
    (b"QFI\xFB", &[(FormatId::Qcow2, 0)]),
    (b"\x7FELF", &[(FormatId::Elf, 0)]),
    (b"MZ", &[(FormatId::Pe, 0)]),
    (b"\xFE\xED\xFA", &[(FormatId::MachO, 0)]),
    (b"\xFA\xED\xFE", &[(FormatId::MachO, 1)]),
    (b"\xCA\xFE\xBA\xBE", &[(FormatId::MachO, 0)]),
    (b"asm\x01\x00\x00\x00", &[(FormatId::Wasm, 1)]),
    (b"PAR1", &[(FormatId::Parquet, 0)]),
    (b"\xA1\xB2", &[(FormatId::Pcap, 0)]),
    (b"\xB2\xA1", &[(FormatId::Pcap, 2)]),
    (b"\x0A\x0D\x0D\x0A", &[(FormatId::PcapNg, 0)]),
    (b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5", &[(FormatId::Kdbx, 0)]),
];

fn select_external_anchor(header: &[u8]) -> (&[u8], usize) {
    // Prefer matching an existing built-in sub-signature (e.g. `FORM` inside `AT&TFORM`)
    // so we avoid adding duplicate Teddy patterns.
    if header.len() >= 8 && &header[4..8] == b"FORM" {
        return (&header[4..], 4);
    }
    // Skip leading 0x00 / 0xAA bytes so Teddy never false-triggers on zero/filler runs,
    // mirroring built-in JXL/Wasm/Ico anchor offsets.
    for shift in 0..header.len().saturating_sub(1) {
        let b = header[shift];
        if b != 0x00 && b != 0xAA {
            return (&header[shift..], shift);
        }
    }
    (header, 0)
}

fn push_pattern_fused(
    patterns: &mut Vec<Vec<u8>>,
    slots: &mut Vec<PatternSlot>,
    pat: &[u8],
    builtins: &[(FormatId, usize)],
    externals: &[(usize, usize)],
) {
    // Fuse into an existing prefix pattern (e.g. `ftyp`, `II`, `%PDF-`, `Rar!\x1A\x07`,
    // `\x0CJXL...`, `asm\x01...`, `-----BEGIN `) so LeftmostFirst never shadows longer
    // signatures and we never bloat the automaton or scan twice.
    if let Some(slot_idx) = patterns.iter().position(|p| pat.starts_with(p.as_slice())) {
        slots[slot_idx].builtins.extend_from_slice(builtins);
        slots[slot_idx].externals.extend_from_slice(externals);
        return;
    }

    // If the new pattern is a strict prefix of one or more existing patterns,
    // merge their hits into the shorter anchor so `LeftmostFirst` never shadows them.
    let mut merged_builtins = builtins.to_vec();
    let mut merged_externals = externals.to_vec();
    let mut idx = 0usize;
    while idx < patterns.len() {
        if patterns[idx].starts_with(pat) {
            merged_builtins.extend_from_slice(&slots[idx].builtins);
            merged_externals.extend_from_slice(&slots[idx].externals);
            patterns.swap_remove(idx);
            slots.swap_remove(idx);
        } else {
            idx += 1;
        }
    }
    patterns.push(pat.to_vec());
    slots.push(PatternSlot {
        builtins: merged_builtins,
        externals: merged_externals,
    });
}

fn build_prefilter_group(
    chunk_pats: &[Vec<u8>],
    chunk_slots: Vec<PatternSlot>,
) -> CombinedPrefilterGroup {
    let matcher = if chunk_pats.len() >= 2 {
        packed::Config::new()
            .match_kind(packed::MatchKind::LeftmostFirst)
            .builder()
            .extend(chunk_pats)
            .build()
            .map(CombinedGroupMatcher::Packed)
    } else {
        None
    }
    .unwrap_or_else(|| {
        #[allow(clippy::expect_used)]
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .prefilter(true)
            .build(chunk_pats)
            .expect("combined magic group builds valid Aho-Corasick automaton");
        CombinedGroupMatcher::Ac(ac)
    });
    CombinedPrefilterGroup {
        matcher,
        slots: chunk_slots,
    }
}

fn push_bucket_groups(
    groups: &mut Vec<CombinedPrefilterGroup>,
    mut items: Vec<(Vec<u8>, PatternSlot)>,
    max_chunk: usize,
) {
    if items.is_empty() {
        return;
    }
    let chunk_size = if items.len() > max_chunk {
        let n_chunks = items.len().div_ceil(max_chunk);
        items.len().div_ceil(n_chunks)
    } else {
        items.len()
    };
    while !items.is_empty() {
        let take = chunk_size.min(items.len());
        let mut chunk_pats = Vec::with_capacity(take);
        let mut chunk_slots = Vec::with_capacity(take);
        for (p, s) in items.drain(..take) {
            chunk_pats.push(p);
            chunk_slots.push(s);
        }
        groups.push(build_prefilter_group(&chunk_pats, chunk_slots));
    }
}

impl CombinedPrefilter {
    pub(crate) fn compile(external_rules: &[CompiledExternalRule]) -> Self {
        let mut patterns: Vec<Vec<u8>> = Vec::with_capacity(BUILTIN_SPECS.len() + 16);
        let mut slots: Vec<PatternSlot> = Vec::with_capacity(BUILTIN_SPECS.len() + 16);

        let mut max_backtrack = 4usize; // MTS 0x47 anchor backtracks 4 bytes.
        for &(pat, rules) in BUILTIN_SPECS {
            for &(_, bt) in rules {
                max_backtrack = max_backtrack.max(bt);
            }
            push_pattern_fused(&mut patterns, &mut slots, pat, rules, &[]);
        }

        for (rule_idx, compiled) in external_rules.iter().enumerate() {
            if !compiled.rule.enabled {
                continue;
            }
            let (anchor, shift) = select_external_anchor(&compiled.header_bytes);
            let total_backtrack = compiled.rule.header_offset.saturating_add(shift);
            max_backtrack = max_backtrack.max(total_backtrack);
            push_pattern_fused(
                &mut patterns,
                &mut slots,
                anchor,
                &[],
                &[(rule_idx, total_backtrack)],
            );
        }

        let max_pat_len = patterns.iter().map(Vec::len).max().unwrap_or(0);

        // Separate patterns by length so short 2/3-byte magics do not shrink the 4-byte
        // SIMD mask width of longer signatures. Long patterns pack into Fat Teddy AVX2
        // groups (33..=64 patterns, 16 buckets), while 2/3-byte signatures pack into <= 8
        // pattern Slim Teddy groups (at most 1 pattern per bucket, preventing nibble collisions
        // on 0x00/0xAA runs).
        let mut len4_plus = Vec::new();
        let mut len3 = Vec::new();
        let mut len_short = Vec::new();
        for (p, s) in patterns.into_iter().zip(slots) {
            if p.len() >= 4 {
                len4_plus.push((p, s));
            } else if p.len() == 3 {
                len3.push((p, s));
            } else {
                len_short.push((p, s));
            }
        }

        let mut groups = Vec::new();
        push_bucket_groups(&mut groups, len4_plus, 64);
        push_bucket_groups(&mut groups, len3, 8);
        push_bucket_groups(&mut groups, len_short, 8);

        Self {
            groups,
            max_pat_len,
            max_backtrack,
        }
    }
}

static DEFAULT_COMBINED_PREFILTER: LazyLock<CombinedPrefilter> =
    LazyLock::new(|| CombinedPrefilter::compile(default_external_matcher().rules()));

struct CarveScanCtx<'a, P, C> {
    reader: &'a dyn ReadAt,
    config: &'a RecoveryScanConfig,
    options: CarveOptions,
    free_map: Option<&'a FreeExtentMap>,
    external_matcher: &'a ExternalCarvingMatcher,
    prefilter: &'a CombinedPrefilter,
    max_file_size: u64,
    start_offset: u64,
    target_total_bytes: u64,
    seen_starts: HashSet<u64>,
    next_candidate_id: &'a mut u64,
    candidates: Vec<RecoveryCandidate>,
    val_scratch: ValidationScratch,
    cluster_tracker: ClusterAlignmentTracker,
    hits_buf: Vec<(u64, u8, usize, BuiltinOrExternalHit)>,
    rejected_builtin_starts: HashSet<(u64, FormatId)>,
    meta_scratch: Vec<u8>,
    bytes_scanned: u64,
    cancelled: bool,
    reached_cap: bool,
    on_progress: &'a mut P,
    on_candidate: &'a mut C,
}

const SEEN_STARTS_PRUNE_THRESHOLD: usize = 65_536;

impl<P, C> CarveScanCtx<'_, P, C> {
    fn prune_seen_starts_below(&mut self, cutoff: u64) {
        if self.seen_starts.len() > SEEN_STARTS_PRUNE_THRESHOLD {
            self.seen_starts.retain(|&off| off >= cutoff);
        }
    }
}

fn ranges_strictly_ascending(ranges: &[Extent]) -> bool {
    ranges
        .windows(2)
        .all(|w| w[0].offset.saturating_add(w[0].length) <= w[1].offset)
}

fn carve_single_threaded<P, C>(
    sector_size: u32,
    sec_align: u64,
    ranges: &[Extent],
    ctx: &mut CarveScanCtx<'_, P, C>,
    cancel: &CancellationToken,
) -> Result<Vec<Extent>, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    let mut resilient = ResilientReader::new(ctx.reader, sector_size)?;
    let mut buf = AlignedBounceBuffer::new(CARVE_WINDOW_BYTES, sec_align as usize);
    let prune_safe = ranges_strictly_ascending(ranges);

    for (area_idx, area) in ranges.iter().enumerate() {
        if cancel.is_cancelled() {
            ctx.cancelled = true;
            break;
        }
        if ctx.reached_cap
            || ctx
                .config
                .max_candidates
                .is_some_and(|cap| ctx.candidates.len() >= cap)
        {
            break;
        }

        let area_end = area.offset.saturating_add(area.length);
        let mut cursor = area.offset;
        let mut jump_to: u64 = 0;

        while cursor < area_end {
            if cancel.is_cancelled() {
                ctx.cancelled = true;
                break;
            }
            if ctx
                .config
                .max_candidates
                .is_some_and(|cap| ctx.candidates.len() >= cap)
            {
                ctx.reached_cap = true;
                break;
            }

            let step = usize::try_from((area_end - cursor).min(CARVE_WINDOW_BYTES as u64))
                .unwrap_or(CARVE_WINDOW_BYTES);
            let (read_n, _had_err) =
                resilient.read_span(cursor, &mut buf.as_mut_slice()[..step], area_end)?;
            if read_n == 0 {
                break;
            }

            let window = &buf.as_slice()[..read_n];
            let remaining_ranges = &ranges[area_idx + 1..];
            let (scanned_idx, next_jump) = scan_window_simd(
                window,
                cursor,
                area_end,
                remaining_ranges,
                jump_to,
                |s, l| resilient.overlaps_bad_range(s, l),
                ctx,
                cancel,
            );
            jump_to = next_jump;

            if ctx.cancelled || ctx.reached_cap {
                ctx.bytes_scanned = ctx.bytes_scanned.saturating_add(scanned_idx as u64);
                break;
            }

            let window_end = cursor.saturating_add(read_n as u64);
            let advance =
                compute_window_advance(cursor, read_n, window_end, area_end, jump_to, sec_align);
            ctx.bytes_scanned = ctx.bytes_scanned.saturating_add(advance);
            cursor = cursor.saturating_add(advance);
            if prune_safe {
                let retain_margin =
                    (CARVE_OVERLAP_BYTES as u64).saturating_add(ctx.prefilter.max_backtrack as u64);
                ctx.prune_seen_starts_below(cursor.saturating_sub(retain_margin));
            }

            (ctx.on_progress)(RecoveryScanProgress {
                phase: "carving".to_string(),
                bytes_scanned: ctx.bytes_scanned,
                total_bytes: ctx.target_total_bytes,
                candidates_found: ctx.candidates.len(),
                bad_sector_ranges: resilient.bad_range_count(),
            });
        }
    }

    Ok(resilient.bad_extents())
}

fn carve_double_buffered<P, C>(
    sector_size: u32,
    sec_align: u64,
    ranges: &[Extent],
    ctx: &mut CarveScanCtx<'_, P, C>,
    cancel: &CancellationToken,
) -> Result<Vec<Extent>, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    struct ReadJob {
        cursor: u64,
        step: usize,
        area_end: u64,
        buf: AlignedBounceBuffer,
    }
    struct ReadResult {
        read_n: usize,
        bad_in_span: Vec<Extent>,
        bad_range_count: usize,
        buf: AlignedBounceBuffer,
    }
    enum PrefetchReq {
        Read(ReadJob),
        Shutdown,
    }

    let reader = ctx.reader;
    let align = sec_align as usize;
    let prune_safe = ranges_strictly_ascending(ranges);
    let (req_tx, req_rx) = mpsc::sync_channel::<PrefetchReq>(2);
    let (resp_tx, resp_rx) = mpsc::sync_channel::<Result<ReadResult, RecoveryError>>(2);

    std::thread::scope(|scope| {
        let prefetch_handle = scope.spawn(move || -> Result<Vec<Extent>, RecoveryError> {
            let mut resilient = ResilientReader::new(reader, sector_size)?;
            while let Ok(msg) = req_rx.recv() {
                match msg {
                    PrefetchReq::Shutdown => break,
                    PrefetchReq::Read(mut job) => {
                        if cancel.is_cancelled() {
                            let res = ReadResult {
                                read_n: 0,
                                bad_in_span: Vec::new(),
                                bad_range_count: resilient.bad_range_count(),
                                buf: job.buf,
                            };
                            if resp_tx.send(Ok(res)).is_err() {
                                break;
                            }
                            continue;
                        }
                        match resilient.read_span(
                            job.cursor,
                            &mut job.buf.as_mut_slice()[..job.step],
                            job.area_end,
                        ) {
                            Ok((read_n, had_err)) => {
                                let bad_in_span = if had_err {
                                    resilient.bad_ranges_in(
                                        job.cursor..job.cursor.saturating_add(read_n as u64),
                                    )
                                } else {
                                    Vec::new()
                                };
                                let res = ReadResult {
                                    read_n,
                                    bad_in_span,
                                    bad_range_count: resilient.bad_range_count(),
                                    buf: job.buf,
                                };
                                if resp_tx.send(Ok(res)).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                drop(resp_tx.send(Err(err)));
                                break;
                            }
                        }
                    }
                }
            }
            Ok(resilient.bad_extents())
        });

        let mut spare_buf = Some(AlignedBounceBuffer::new(CARVE_WINDOW_BYTES, align));
        let mut second_buf = Some(AlignedBounceBuffer::new(CARVE_WINDOW_BYTES, align));
        let mut inflight: Option<(usize, u64)> = None;
        let mut local_bad_ranges: BTreeMap<u64, u64> = BTreeMap::new();
        let mut loop_err: Option<RecoveryError> = None;

        'area_loop: for (area_idx, area) in ranges.iter().enumerate() {
            if cancel.is_cancelled() {
                ctx.cancelled = true;
                break;
            }
            if ctx.reached_cap
                || ctx
                    .config
                    .max_candidates
                    .is_some_and(|cap| ctx.candidates.len() >= cap)
            {
                break;
            }

            let area_end = area.offset.saturating_add(area.length);
            let mut cursor = area.offset;
            let mut jump_to: u64 = 0;

            while cursor < area_end {
                if cancel.is_cancelled() {
                    ctx.cancelled = true;
                    break 'area_loop;
                }
                if ctx
                    .config
                    .max_candidates
                    .is_some_and(|cap| ctx.candidates.len() >= cap)
                {
                    ctx.reached_cap = true;
                    break 'area_loop;
                }

                let step = usize::try_from((area_end - cursor).min(CARVE_WINDOW_BYTES as u64))
                    .unwrap_or(CARVE_WINDOW_BYTES);

                let resp = if inflight == Some((area_idx, cursor)) {
                    inflight = None;
                    match resp_rx.recv() {
                        Ok(Ok(r)) => r,
                        Ok(Err(e)) => {
                            loop_err = Some(e);
                            break 'area_loop;
                        }
                        Err(_) => break 'area_loop,
                    }
                } else {
                    if inflight.take().is_some() {
                        match resp_rx.recv() {
                            Ok(Ok(old)) => {
                                if second_buf.is_none() {
                                    second_buf = Some(old.buf);
                                } else {
                                    spare_buf = Some(old.buf);
                                }
                            }
                            Ok(Err(e)) => {
                                loop_err = Some(e);
                                break 'area_loop;
                            }
                            Err(_) => break 'area_loop,
                        }
                    }
                    let buf = match spare_buf.take().or_else(|| second_buf.take()) {
                        Some(b) => b,
                        None => break 'area_loop,
                    };
                    if req_tx
                        .send(PrefetchReq::Read(ReadJob {
                            cursor,
                            step,
                            area_end,
                            buf,
                        }))
                        .is_err()
                    {
                        break 'area_loop;
                    }
                    match resp_rx.recv() {
                        Ok(Ok(r)) => r,
                        Ok(Err(e)) => {
                            loop_err = Some(e);
                            break 'area_loop;
                        }
                        Err(_) => break 'area_loop,
                    }
                };

                for ext in &resp.bad_in_span {
                    local_bad_ranges.insert(ext.offset, ext.length);
                }

                if resp.read_n == 0 {
                    if spare_buf.is_none() {
                        spare_buf = Some(resp.buf);
                    } else {
                        second_buf = Some(resp.buf);
                    }
                    break;
                }

                // Speculatively prefetch the next sequential overlap window while CPU scans `resp.buf`.
                let window_end = cursor.saturating_add(resp.read_n as u64);
                if window_end < area_end
                    && !cancel.is_cancelled()
                    && let Some(pf_buf) = spare_buf.take().or_else(|| second_buf.take())
                {
                    let spec_adv = (resp.read_n.saturating_sub(CARVE_OVERLAP_BYTES)).max(1) as u64;
                    let spec_cursor = cursor.saturating_add(spec_adv);
                    if spec_cursor < area_end {
                        let spec_step = usize::try_from(
                            (area_end - spec_cursor).min(CARVE_WINDOW_BYTES as u64),
                        )
                        .unwrap_or(CARVE_WINDOW_BYTES);
                        if req_tx
                            .send(PrefetchReq::Read(ReadJob {
                                cursor: spec_cursor,
                                step: spec_step,
                                area_end,
                                buf: pf_buf,
                            }))
                            .is_ok()
                        {
                            inflight = Some((area_idx, spec_cursor));
                        }
                    } else {
                        spare_buf = Some(pf_buf);
                    }
                }

                let read_n = resp.read_n;
                let window = &resp.buf.as_slice()[..read_n];
                let remaining_ranges = &ranges[area_idx + 1..];
                let (scanned_idx, next_jump) = scan_window_simd(
                    window,
                    cursor,
                    area_end,
                    remaining_ranges,
                    jump_to,
                    |s, l| range_overlaps_btree(&local_bad_ranges, s, l),
                    ctx,
                    cancel,
                );
                jump_to = next_jump;

                if spare_buf.is_none() {
                    spare_buf = Some(resp.buf);
                } else {
                    second_buf = Some(resp.buf);
                }

                if ctx.cancelled || ctx.reached_cap {
                    ctx.bytes_scanned = ctx.bytes_scanned.saturating_add(scanned_idx as u64);
                    break 'area_loop;
                }

                let advance = compute_window_advance(
                    cursor, read_n, window_end, area_end, jump_to, sec_align,
                );
                ctx.bytes_scanned = ctx.bytes_scanned.saturating_add(advance);
                cursor = cursor.saturating_add(advance);
                if prune_safe {
                    let retain_margin = (CARVE_OVERLAP_BYTES as u64)
                        .saturating_add(ctx.prefilter.max_backtrack as u64);
                    ctx.prune_seen_starts_below(cursor.saturating_sub(retain_margin));
                }

                (ctx.on_progress)(RecoveryScanProgress {
                    phase: "carving".to_string(),
                    bytes_scanned: ctx.bytes_scanned,
                    total_bytes: ctx.target_total_bytes,
                    candidates_found: ctx.candidates.len(),
                    bad_sector_ranges: resp.bad_range_count,
                });
            }
        }

        if inflight.take().is_some() {
            drop(resp_rx.recv());
        }
        drop(req_tx.send(PrefetchReq::Shutdown));
        let thread_bad = prefetch_handle.join().unwrap_or_else(|_| Ok(Vec::new()))?;
        if let Some(err) = loop_err {
            return Err(err);
        }
        Ok(thread_bad)
    })
}

fn range_overlaps_btree(map: &BTreeMap<u64, u64>, start: u64, len: u64) -> bool {
    if len == 0 || map.is_empty() {
        return false;
    }
    let end = start.saturating_add(len);
    if let Some((&prev_s, &prev_l)) = map.range(..end).next_back()
        && prev_s.saturating_add(prev_l) > start
    {
        return true;
    }
    false
}

fn compute_window_advance(
    cursor: u64,
    read_n: usize,
    window_end: u64,
    area_end: u64,
    jump_to: u64,
    sec_align: u64,
) -> u64 {
    if jump_to > window_end {
        let clamped = jump_to.min(area_end);
        let next_cursor = if clamped >= area_end {
            area_end
        } else {
            // Align down to sector boundary so O_DIRECT remains aligned while never skipping data.
            let aligned = (clamped / sec_align) * sec_align;
            aligned.max(window_end.saturating_sub(CARVE_OVERLAP_BYTES as u64))
        };
        next_cursor.saturating_sub(cursor).max(1)
    } else if window_end >= area_end {
        read_n as u64
    } else {
        (read_n.saturating_sub(CARVE_OVERLAP_BYTES)).max(1) as u64
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_window_simd<P, C, B>(
    window: &[u8],
    cursor: u64,
    area_end: u64,
    remaining_ranges: &[Extent],
    mut jump_to: u64,
    overlaps_bad: B,
    ctx: &mut CarveScanCtx<'_, P, C>,
    cancel: &CancellationToken,
) -> (usize, u64)
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
    B: Fn(u64, u64) -> bool,
{
    let prefilter = ctx.prefilter;
    let read_n = window.len();
    let check_mts = ctx.config.categories.contains(MediaCategory::Video);
    let scan_pos =
        usize::try_from(jump_to.saturating_sub(cursor).min(read_n as u64)).unwrap_or(read_n);

    if scan_pos >= read_n {
        return (read_n, jump_to);
    }

    // Tile the 8 MiB window into L2-cache-resident 128 KiB blocks so all Fat Teddy groups and
    // the AVCHD 0x47 memchr pass hit hot L1/L2 cache instead of re-streaming 8 MiB from DRAM.
    const TILE_BYTES: usize = 128 * 1024;
    let max_pat_len = prefilter.max_pat_len.max(1);
    let tile_overlap = max_pat_len.saturating_sub(1);

    ctx.rejected_builtin_starts.clear();
    ctx.hits_buf.clear();
    let mut tile_start = scan_pos;
    while tile_start < read_n {
        if cancel.is_cancelled() {
            ctx.cancelled = true;
            return (tile_start, jump_to);
        }

        let core_end = tile_start.saturating_add(TILE_BYTES).min(read_n);
        let tile_end = core_end.saturating_add(tile_overlap).min(read_n);
        let core_len = core_end - tile_start;
        let tile = &window[tile_start..tile_end];

        for grp in &prefilter.groups {
            let mut pos = 0usize;
            while pos < core_len {
                let (abs_start, pat_idx) = match &grp.matcher {
                    CombinedGroupMatcher::Packed(searcher) => {
                        let Some(mat) = searcher.find_in(tile, Span::from(pos..tile.len())) else {
                            break;
                        };
                        (mat.start(), mat.pattern().as_usize())
                    }
                    CombinedGroupMatcher::Ac(ac) => {
                        let Some(mat) = ac.find(&tile[pos..]) else {
                            break;
                        };
                        (pos + mat.start(), mat.pattern().as_usize())
                    }
                };
                if abs_start >= core_len {
                    break;
                }
                let idx = tile_start + abs_start;
                let slot = &grp.slots[pat_idx];
                for &(format, start_backtrack) in &slot.builtins {
                    if idx >= start_backtrack {
                        let cand_start = cursor.saturating_add((idx - start_backtrack) as u64);
                        ctx.hits_buf.push((
                            cand_start,
                            0,
                            idx,
                            BuiltinOrExternalHit::Builtin(format, start_backtrack),
                        ));
                    }
                }
                for &(rule_idx, total_backtrack) in &slot.externals {
                    if idx >= total_backtrack {
                        let cand_start = cursor.saturating_add((idx - total_backtrack) as u64);
                        ctx.hits_buf.push((
                            cand_start,
                            1,
                            idx,
                            BuiltinOrExternalHit::External(rule_idx),
                        ));
                    }
                }
                pos = abs_start + 1;
            }
        }

        if check_mts {
            let mts_tile_start = tile_start.max(4);
            if mts_tile_start < core_end {
                for rel in memchr_iter(0x47, &window[mts_tile_start..core_end]) {
                    let m = mts_tile_start + rel;
                    if window.get(m + 192) == Some(&0x47) && window.get(m + 384) == Some(&0x47) {
                        let cand_start = cursor.saturating_add((m - 4) as u64);
                        ctx.hits_buf.push((
                            cand_start,
                            0,
                            m,
                            BuiltinOrExternalHit::Builtin(FormatId::Mts, 4),
                        ));
                    }
                }
            }
        }

        if ctx.hits_buf.len() > 1 {
            ctx.hits_buf
                .sort_unstable_by_key(|&(cand_start, prio, idx, _)| (cand_start, prio, idx));
        }

        // Only validate hits strictly earlier than any possible backtracked hit from later tiles.
        // Remaining hits in the backtrack tail stay in `ctx.hits_buf` and merge-sort with the
        // next tile (or drain completely on the final tile of the window).
        let safe_cand_cutoff = if core_end >= read_n {
            u64::MAX
        } else {
            cursor.saturating_add(core_end.saturating_sub(prefilter.max_backtrack) as u64)
        };
        let mut processed_end = 0usize;

        for hit_i in 0..ctx.hits_buf.len() {
            let (cand_start, _prio, idx, hit_kind) = ctx.hits_buf[hit_i];
            if cand_start >= safe_cand_cutoff {
                break;
            }
            processed_end = hit_i + 1;
            if cancel.is_cancelled() {
                ctx.cancelled = true;
                return (idx, jump_to);
            }
            if ctx
                .config
                .max_candidates
                .is_some_and(|cap| ctx.candidates.len() >= cap)
            {
                ctx.reached_cap = true;
                return (idx, jump_to);
            }

            if cand_start < ctx.start_offset
                || cand_start < jump_to
                || ctx.seen_starts.contains(&cand_start)
                || (!ctx.options.unaligned_mode && ctx.cluster_tracker.rejects_offset(cand_start))
            {
                continue;
            }

            match hit_kind {
                BuiltinOrExternalHit::Builtin(format, start_backtrack) => {
                    if ctx.rejected_builtin_starts.contains(&(cand_start, format))
                        || !quick_magic_match(format, window, idx, start_backtrack)
                    {
                        continue;
                    }
                    let spec = FormatSpec::for_id(format);
                    if !category_possibly_enabled(&ctx.config.categories, format, spec) {
                        continue;
                    }

                    let start_in_win = idx - start_backtrack;
                    let outcome = validate_candidate_in_window(
                        ctx.reader,
                        format,
                        cand_start,
                        area_end,
                        ctx.max_file_size.min(spec.max_size),
                        &window[start_in_win..],
                        &mut ctx.val_scratch,
                        cancel,
                    );
                    if cancel.is_cancelled() {
                        ctx.cancelled = true;
                        return (idx, jump_to);
                    }
                    if !ctx.config.categories.contains(outcome.category) {
                        continue;
                    }

                    if let CandidateEnd::Complete(len) = outcome.end {
                        if len < spec.min_size || overlaps_bad(cand_start, len) {
                            continue;
                        }
                        if outcome.level == ValidationLevel::Validated {
                            ctx.cluster_tracker.record_validated(cand_start);
                        }
                        let extents = vec![Extent {
                            offset: cand_start,
                            length: len,
                        }];
                        let recoverability = if let Some(fm) = ctx.free_map {
                            compute_recoverability(&extents, Some(fm), ctx.reader, None)
                        } else {
                            Recoverability::Unverified
                        };

                        let id = *ctx.next_candidate_id;
                        *ctx.next_candidate_id += 1;
                        ctx.seen_starts.insert(cand_start);

                        let original_name = try_extract_candidate_name(
                            ctx.reader,
                            cand_start,
                            len,
                            outcome.extension,
                            &window[start_in_win..],
                            id,
                            &mut ctx.meta_scratch,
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
                        (ctx.on_candidate)(&candidate);
                        ctx.candidates.push(candidate);
                        jump_to = cand_start.saturating_add(len);
                        if ctx
                            .config
                            .max_candidates
                            .is_some_and(|cap| ctx.candidates.len() >= cap)
                        {
                            ctx.reached_cap = true;
                            return (idx, jump_to);
                        }
                    } else if ctx.options.bi_fragment_recovery
                        && !remaining_ranges.is_empty()
                        && matches!(format, FormatId::Jpeg | FormatId::IsoBmff | FormatId::Pdf)
                        && let Some((bi_extents, bi_outcome)) = try_validate_bifragment_extents(
                            ctx.reader,
                            format,
                            cand_start,
                            area_end,
                            ctx.max_file_size.min(spec.max_size),
                            remaining_ranges,
                            cancel,
                        )
                    {
                        let total_len: u64 = bi_extents.iter().map(|e| e.length).sum();
                        if total_len >= spec.min_size
                            && !bi_extents.iter().any(|e| overlaps_bad(e.offset, e.length))
                            && ctx.config.categories.contains(bi_outcome.category)
                        {
                            if bi_outcome.level == ValidationLevel::Validated
                                && !ctx.options.unaligned_mode
                            {
                                ctx.cluster_tracker.record_validated(cand_start);
                            }
                            let recoverability = if let Some(fm) = ctx.free_map {
                                compute_recoverability(&bi_extents, Some(fm), ctx.reader, None)
                            } else {
                                Recoverability::Unverified
                            };
                            let id = *ctx.next_candidate_id;
                            *ctx.next_candidate_id += 1;
                            ctx.seen_starts.insert(cand_start);
                            let frag1_len = bi_extents[0].length;
                            let original_name = try_extract_candidate_name(
                                ctx.reader,
                                cand_start,
                                total_len,
                                bi_outcome.extension,
                                &window[start_in_win..],
                                id,
                                &mut ctx.meta_scratch,
                            );
                            let candidate = RecoveryCandidate {
                                id,
                                tier: RecoveryTier::RawCarving,
                                kind: format!("{} (Fragmented)", bi_outcome.kind),
                                category: bi_outcome.category,
                                extension: bi_outcome.extension.to_string(),
                                original_name,
                                virtual_path: None,
                                offset: cand_start,
                                extents: bi_extents,
                                size_bytes: total_len,
                                validation: bi_outcome.level,
                                recoverability,
                                timestamps: RecoveryTimestamps::default(),
                                resident_data: None,
                            };
                            (ctx.on_candidate)(&candidate);
                            ctx.candidates.push(candidate);
                            jump_to = cand_start.saturating_add(frag1_len);
                            if ctx
                                .config
                                .max_candidates
                                .is_some_and(|cap| ctx.candidates.len() >= cap)
                            {
                                ctx.reached_cap = true;
                                return (idx, jump_to);
                            }
                        }
                    } else if matches!(outcome.end, CandidateEnd::Invalid) {
                        ctx.rejected_builtin_starts.insert((cand_start, format));
                    }
                }
                BuiltinOrExternalHit::External(rule_idx) => {
                    let compiled = &ctx.external_matcher.rules()[rule_idx];
                    if !ctx.config.categories.contains(compiled.rule.category) {
                        continue;
                    }
                    // Fast O(1) in-window check of full header bytes before calling ReadAt validation.
                    if let Some(cand_win_off) = cand_start
                        .checked_sub(cursor)
                        .and_then(|d| usize::try_from(d).ok())
                    {
                        let hdr_start = cand_win_off.saturating_add(compiled.rule.header_offset);
                        let hdr_end = hdr_start.saturating_add(compiled.header_bytes.len());
                        if hdr_end <= window.len()
                            && window[hdr_start..hdr_end] != compiled.header_bytes[..]
                        {
                            continue;
                        }
                    }
                    let Some((len, level)) = validate_external_candidate(
                        ctx.reader,
                        compiled,
                        cand_start,
                        area_end,
                        ctx.max_file_size,
                        cancel,
                    ) else {
                        if cancel.is_cancelled() {
                            ctx.cancelled = true;
                            return (idx, jump_to);
                        }
                        continue;
                    };
                    if overlaps_bad(cand_start, len) {
                        continue;
                    }
                    if level == ValidationLevel::Validated {
                        ctx.cluster_tracker.record_validated(cand_start);
                    }
                    let extents = vec![Extent {
                        offset: cand_start,
                        length: len,
                    }];
                    let recoverability = if let Some(fm) = ctx.free_map {
                        compute_recoverability(&extents, Some(fm), ctx.reader, None)
                    } else {
                        Recoverability::Unverified
                    };

                    let id = *ctx.next_candidate_id;
                    *ctx.next_candidate_id += 1;
                    ctx.seen_starts.insert(cand_start);

                    let candidate = RecoveryCandidate {
                        id,
                        tier: RecoveryTier::RawCarving,
                        kind: compiled.rule.name.clone(),
                        category: compiled.rule.category,
                        extension: compiled.rule.extension.clone(),
                        original_name: None,
                        virtual_path: None,
                        offset: cand_start,
                        extents,
                        size_bytes: len,
                        validation: level,
                        recoverability,
                        timestamps: RecoveryTimestamps::default(),
                        resident_data: None,
                    };
                    (ctx.on_candidate)(&candidate);
                    ctx.candidates.push(candidate);
                    jump_to = cand_start.saturating_add(len);
                    if ctx
                        .config
                        .max_candidates
                        .is_some_and(|cap| ctx.candidates.len() >= cap)
                    {
                        ctx.reached_cap = true;
                        return (idx, jump_to);
                    }
                }
            }
        }

        ctx.hits_buf.drain(..processed_end);
        if jump_to > safe_cand_cutoff {
            ctx.hits_buf
                .retain(|&(cand_start, _, _, _)| cand_start >= jump_to);
        }

        let jump_rel =
            usize::try_from(jump_to.saturating_sub(cursor).min(read_n as u64)).unwrap_or(read_n);
        tile_start = core_end.max(jump_rel);
    }

    (read_n, jump_to)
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
    scratch: &mut Vec<u8>,
) -> Option<String> {
    let max_meta_read: u64 = match extension {
        "jpg" | "jpeg" | "mp3" => 128 * 1024,
        "mp4" | "mov" | "m4a" | "m4v" => 512 * 1024,
        "pdf" | "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "epub" => 4 * 1024 * 1024,
        _ => return None,
    };
    let take = usize::try_from(len.min(max_meta_read)).unwrap_or(max_meta_read as usize);
    if window_slice.len() >= take {
        return extract_metadata_filename(extension, &window_slice[..take], candidate_id);
    }
    scratch.resize(take, 0);
    let got = reader
        .read_exact_or_eof(cand_start, &mut scratch[..take])
        .ok()?;
    extract_metadata_filename(extension, &scratch[..got], candidate_id)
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
    let safe_dest = canonicalize_safe_restore_prefix(&safe_dest)?;
    let safe_dest = validate_safe_restore_target(&safe_dest, forbidden_prefixes)?;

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
        create_dir_all_nofollow(&safe_dest)?;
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
    let mut copy_buf = vec![0u8; 1024 * 1024];

    for cand in candidates {
        let base_name = candidate_filename(cand);
        let planned_path = safe_dest.join(&base_name);

        if matches!(conflict_policy, ConflictPolicy::Skip)
            && std::fs::symlink_metadata(&planned_path).is_ok()
        {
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
            if let Some(streamed) =
                crate::fs_meta::btrfs_meta::try_stream_btrfs_candidate_to_writer(reader, cand, out)?
            {
                actual_written = streamed;
                return Ok(());
            }
            actual_written = stream_extents_to_writer_with_buf(
                reader,
                &cand.extents,
                cand.size_bytes,
                out,
                &mut copy_buf,
            )?;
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::external_rules::{CompiledExternalRule, ExternalCarvingMatcher};
    use super::*;
    use crate::io_engine::MemorySource;
    use crate::model::{
        ExternalCarvingRule, MediaCategory, RecoveryScanConfig, RecoverySourceKind, ScanCategories,
        ScanMode,
    };

    #[test]
    fn rec10_external_rule_not_suppressed_by_rejected_builtin_and_overlapping_matches_preserved()
    -> Result<(), RecoveryError> {
        // Put an invalid built-in `%PDF-` prefix followed closely by `"PAYLOAD!"` so a custom
        // external rule sharing the `%PDF-` prefix still survives when built-in PDF fails.
        let mut img = vec![0u8; 8192];
        img[0..8].copy_from_slice(b"%PDF-XYZ");
        img[8..16].copy_from_slice(b"PAYLOAD!");

        let compiled_rule = CompiledExternalRule {
            rule: ExternalCarvingRule {
                id: "test-pdf-xyz".into(),
                name: "Custom PDF-XYZ".into(),
                extension: "xyz".into(),
                category: MediaCategory::Document,
                header_hex: "255044462D58595A".into(),
                footer_hex: Some("5041594C4F414421".into()),
                header_offset: 0,
                max_size: 1024,
                min_size: 16,
                enabled: true,
            },
            header_bytes: b"%PDF-XYZ".to_vec(),
            footer_bytes: Some(b"PAYLOAD!".to_vec()),
        };
        let matcher = ExternalCarvingMatcher::compile(vec![compiled_rule])?;

        let cfg = RecoveryScanConfig {
            source_path: PathBuf::from("test.img"),
            source_kind: RecoverySourceKind::Image,
            mode: ScanMode::FullRaw,
            categories: ScanCategories::all(),
            max_candidates: None,
            max_file_size: None,
            include_resident_data: false,
        };

        let reader = MemorySource::new(img);
        let mut next_id = 1u64;
        let out = carve_source_with_external_matcher(
            &reader,
            512,
            &cfg,
            None,
            &HashSet::new(),
            &mut next_id,
            0,
            &matcher,
            &CancellationToken::new(),
            |_| {},
            |_| {},
        )?;
        assert!(
            out.candidates
                .iter()
                .any(|c| c.extension == "xyz" && c.offset == 0 && c.size_bytes == 16),
            "external rule sharing %PDF- prefix must NOT be dropped when built-in PDF fails: {:?}",
            out.candidates
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn export_candidates_uses_nofollow_and_blocks_symlink_destinations() -> Result<(), RecoveryError>
    {
        use crate::model::{
            ConflictPolicy, Extent, MediaCategory, Recoverability, RecoveryCandidate, RecoveryTier,
            RecoveryTimestamps, ValidationLevel,
        };

        let tmp = tempfile::tempdir()?;
        let real_target = tmp.path().join("real_target");
        let forbidden_dir = tmp.path().join("forbidden");
        std::fs::create_dir_all(&real_target)?;
        std::fs::create_dir_all(&forbidden_dir)?;

        let img = MemorySource::new(b"hello-recovery".to_vec());
        let cand = RecoveryCandidate {
            id: 1,
            tier: RecoveryTier::RawCarving,
            kind: "BIN".to_string(),
            category: MediaCategory::Other,
            extension: "bin".to_string(),
            original_name: Some("test.bin".to_string()),
            virtual_path: None,
            offset: 0,
            extents: vec![Extent {
                offset: 0,
                length: 14,
            }],
            size_bytes: 14,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        };

        // 1. Symlink pointing into a forbidden prefix is rejected before any dir creation.
        let link_to_forbidden = tmp.path().join("link_forbidden");
        std::os::unix::fs::symlink(&forbidden_dir, &link_to_forbidden)?;
        let res_forbidden = export_candidates(
            &img,
            Path::new("/nonexistent/src.img"),
            std::slice::from_ref(&cand),
            &link_to_forbidden.join("subdir"),
            ConflictPolicy::Rename,
            true,
            false,
            std::slice::from_ref(&forbidden_dir),
        );
        assert!(matches!(
            res_forbidden,
            Err(RecoveryError::UnsafeTargetPath { .. })
        ));
        assert!(!forbidden_dir.join("subdir").exists());

        // 2. Dangling symlink intermediate directory is rejected by `create_dir_all_nofollow`.
        let dangling_link = tmp.path().join("dangling_dest");
        std::os::unix::fs::symlink(tmp.path().join("nonexistent_target"), &dangling_link)?;
        let res_dangling = export_candidates(
            &img,
            Path::new("/nonexistent/src.img"),
            std::slice::from_ref(&cand),
            &dangling_link.join("nested"),
            ConflictPolicy::Rename,
            true,
            false,
            &[],
        );
        assert!(matches!(
            res_dangling,
            Err(RecoveryError::UnsafeTargetPath { .. })
        ));
        assert!(!tmp.path().join("nonexistent_target").exists());

        Ok(())
    }

    #[test]
    fn eng12_per_tile_jump_to_skips_embedded_hits_and_reuses_meta_scratch()
    -> Result<(), RecoveryError> {
        fn make_chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(12 + data.len());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(ctype);
            out.extend_from_slice(data);
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(ctype);
            hasher.update(data);
            out.extend_from_slice(&hasher.finalize().to_be_bytes());
            out
        }

        fn make_png(idat_payload: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
            let mut ihdr = [0u8; 13];
            ihdr[0..4].copy_from_slice(&1u32.to_be_bytes());
            ihdr[4..8].copy_from_slice(&1u32.to_be_bytes());
            ihdr[8] = 8; // bit depth
            ihdr[9] = 2; // RGB
            out.extend_from_slice(&make_chunk(b"IHDR", &ihdr));
            out.extend_from_slice(&make_chunk(b"IDAT", idat_payload));
            out.extend_from_slice(&make_chunk(b"IEND", &[]));
            out
        }

        // Build an embedded valid PNG inside a 300 KiB outer PNG's IDAT payload at offset
        // 196_608 (inside tile 1: [128 KiB..256 KiB)), plus a second standalone PNG after it at
        // offset 393_216 (tile 3).
        let embedded_png = make_png(&[0x42u8; 64]);
        let mut idat_data = vec![0xAAu8; 300 * 1024];
        // Outer PNG header (8) + IHDR chunk (25) + IDAT len+type (8) = 41 bytes before IDAT payload.
        let embed_rel = 196_608 - 41;
        idat_data[embed_rel..embed_rel + embedded_png.len()].copy_from_slice(&embedded_png);
        let outer_png = make_png(&idat_data);

        let second_png = make_png(&[0x42u8; 64]);

        let mut img = vec![0u8; 512 * 1024];
        img[..outer_png.len()].copy_from_slice(&outer_png);
        img[393_216..393_216 + second_png.len()].copy_from_slice(&second_png);

        let reader = MemorySource::new(img);
        let cfg = RecoveryScanConfig {
            source_path: PathBuf::from("eng12.img"),
            source_kind: RecoverySourceKind::Image,
            mode: ScanMode::FullRaw,
            categories: ScanCategories::all(),
            max_candidates: None,
            max_file_size: None,
            include_resident_data: false,
        };
        let mut next_id = 1u64;
        let out = carve_source(
            &reader,
            512,
            &cfg,
            None,
            &HashSet::new(),
            &mut next_id,
            &CancellationToken::new(),
            |_| {},
            |_| {},
        )?;
        assert!(
            out.candidates
                .iter()
                .any(|c| c.offset == 0 && c.extension == "png"),
            "outer PNG must be carved"
        );
        assert!(
            !out.candidates.iter().any(|c| c.offset == 196_608),
            "embedded PNG in tile 1 must be skipped by jump_to"
        );
        assert!(
            out.candidates
                .iter()
                .any(|c| c.offset == 393_216 && c.extension == "png"),
            "second PNG after jump_to must still be carved"
        );

        // Verify meta_scratch reuse and tightened 128 KiB cap for JPEG/MP3.
        let mut scratch = Vec::new();
        let mut mp3 = vec![0u8; 256 * 1024];
        mp3[0..3].copy_from_slice(b"ID3");
        mp3[3] = 3; // ID3v2.3
        mp3[6..10].copy_from_slice(&[0x00, 0x00, 0x00, 0x20]);
        mp3[10..14].copy_from_slice(b"TIT2");
        mp3[14..18].copy_from_slice(&6u32.to_be_bytes());
        mp3[20..26].copy_from_slice(b"\x03Track");
        let mp3_reader = MemorySource::new(mp3);
        let name =
            try_extract_candidate_name(&mp3_reader, 0, 256 * 1024, "mp3", &[], 7, &mut scratch);
        assert_eq!(name.as_deref(), Some("Track_007.mp3"));
        assert_eq!(scratch.len(), 128 * 1024);

        // 3. Cross-tile backtrack ordering: an ISO9660 container starts in tile 0 (100 KiB),
        //    its `CD001\x01` trigger lands in tile 1 (132 KiB + 1 > 128 KiB), and an embedded
        //    valid PNG sits inside tile 0's backtrack tail (108 KiB). The outer ISO9660 must win
        //    and skip the embedded PNG.
        let mut iso_img = vec![0u8; 256 * 1024];
        let iso_start = 100 * 1024;
        let embedded_start = 108 * 1024;
        let embedded_in_iso = make_png(&[0x42u8; 64]);
        iso_img[embedded_start..embedded_start + embedded_in_iso.len()]
            .copy_from_slice(&embedded_in_iso);
        let pvd = iso_start + 0x8000;
        iso_img[pvd] = 1;
        iso_img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        iso_img[pvd + 6] = 1;
        iso_img[pvd + 80..pvd + 84].copy_from_slice(&32u32.to_le_bytes()); // 32 * 2048 = 64 KiB
        iso_img[pvd + 128..pvd + 130].copy_from_slice(&2048u16.to_le_bytes());

        let iso_reader = MemorySource::new(iso_img);
        let mut iso_next_id = 1u64;
        let iso_out = carve_source(
            &iso_reader,
            512,
            &cfg,
            None,
            &HashSet::new(),
            &mut iso_next_id,
            &CancellationToken::new(),
            |_| {},
            |_| {},
        )?;
        assert!(
            iso_out
                .candidates
                .iter()
                .any(|c| c.offset == iso_start as u64 && c.extension == "iso"),
            "outer ISO9660 starting in tile 0 with trigger in tile 1 must be carved: {:?}",
            iso_out.candidates
        );
        assert!(
            !iso_out
                .candidates
                .iter()
                .any(|c| c.offset == embedded_start as u64),
            "embedded PNG in tile 0 backtrack tail must be skipped by outer ISO9660"
        );

        Ok(())
    }
}
