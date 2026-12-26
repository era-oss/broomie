//! Clean-room perceptual deduplication for images (`zune_jpeg` / `image` dHash),
//! audio (pure-Rust radix-2 FFT + 32-band log-mel acoustic fingerprinting + `lofty` metadata),
//! and video (single-invocation multi-frame `ffmpeg` CLI in `PATH` with zero GPL linking).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::f64::consts::PI;
use std::ffi::OsString;
use std::fs::{File, Metadata};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, NaiveDateTime, Utc};
use image::imageops::FilterType;
use image::{DynamicImage, GrayImage, ImageFormat, ImageReader, Limits, RgbImage};
use lofty::config::ParseOptions;
use lofty::file::{AudioFile, FileType, TaggedFileExt};
use lofty::mp4::{AudioObjectType, Mp4Codec, Mp4File};
use lofty::tag::Accessor;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

use crate::disk_tree::prepare_safe_walk;
use crate::error::AnalyzerError;

const AUDIO_DURATION_TOLERANCE_MS: u64 = 2_000;
const FFMPEG_VERSION_TIMEOUT: Duration = Duration::from_secs(3);
const FFMPEG_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FFMPEG_FRAME_BYTES: u64 = 64 * 1024 * 1024;
const MAX_IMAGE_WIDTH: u32 = 32_768;
const MAX_IMAGE_HEIGHT: u32 = 32_768;
const MAX_IMAGE_DECODE_ALLOC_BYTES: u64 = 128 * 1024 * 1024;
const MAX_THUMBNAIL_DECODE_ALLOC_BYTES: u64 = 512 * 1024 * 1024;
#[allow(dead_code)]
const MAX_CONCURRENT_MEDIA_WORKERS: usize = 4;
const MIN_FRAME_LUMA_RANGE: u8 = 12;
const MIN_FRAME_H_GRAD_SUM: u32 = 64;
const MIN_FRAME_V_GRAD_SUM: u32 = 63;
const AUDIO_FP_WINDOWS: usize = 65;
const AUDIO_FP_MIN_PAYLOAD_BYTES: u64 = 256;
const AUDIO_FP_MAX_WINDOW_BYTES: usize = 4096;
const MIN_AUDIO_ACTIVITY_RANGE: f64 = 4.0;
const MIN_AUDIO_GRAD_SUM: f64 = 20.0;
const MIN_AUDIO_PEAK_ACTIVITY: f64 = 25.0;
const MIN_AUDIO_NONZERO_RATIO: f64 = 0.15;

/// Media category for perceptual deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MediaKind {
    /// Raster image compared via 64-bit difference hash (dHash).
    Image,
    /// Audio track compared via normalized artist/title metadata and duration.
    Audio,
    /// Video clip compared via extracted representative-frame dHash when `ffmpeg` is available.
    Video,
}

/// A single media file within a [`MediaDuplicateGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaItem {
    /// Path to the media file.
    pub path: PathBuf,
    /// Media category.
    pub kind: MediaKind,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Pixel width (for images and videos).
    pub width: Option<u32>,
    /// Pixel height (for images and videos).
    pub height: Option<u32>,
    /// Audio bitrate in kbps, if available.
    pub bitrate: Option<u32>,
    /// Media duration in milliseconds, if available.
    pub duration_ms: Option<u64>,
    /// Whether the container/codec is lossless (e.g. PNG/TIFF/BMP or FLAC/WAV/AIFF/ALAC).
    pub is_lossless: bool,
    /// 64-bit perceptual difference hash (for images and videos).
    pub dhash: Option<u64>,
    /// Normalized `"<artist>|<title>"` key (for audio).
    pub audio_key: Option<String>,
    /// `true` for the highest-ranked copy (`items[0]`) recommended to keep.
    pub is_recommended_keep: bool,
    /// EXIF capture timestamp (`DateTimeOriginal` / `DateTimeDigitized` / `DateTime`), if present.
    #[serde(default)]
    pub exif_taken_at: Option<DateTime<Utc>>,
    /// 64-bit pure-Rust FFT + 32-band log-mel acoustic audio fingerprint, if computed.
    #[serde(default)]
    pub acoustic_fp: Option<u64>,
}

/// Default folder-tier priority for [`SmartSelectStrategy::PathPriority`]:
/// `Archive / Pictures / Photos > Documents > Desktop > Downloads > Temp`.
pub const DEFAULT_MEDIA_PATH_PRIORITY: &[&str] = &[
    "archive",
    "pictures",
    "photos",
    "documents",
    "desktop",
    "downloads",
    "temp",
];

/// Human-readable difference badge comparing a media item against a reference item in the same group.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MediaDiffBadge {
    /// Higher pixel resolution (e.g. `"+4.2 MP"`).
    HigherResolution { label: String, delta_pixels: u64 },
    /// Lossless or camera RAW format (`"RAW/Lossless"`).
    RawOrLossless { label: String },
    /// Larger file size (`"2.4× larger"`).
    LargerFile { label: String, ratio_tenths: u32 },
    /// Earlier EXIF capture timestamp (`"Earlier EXIF"`).
    EarlierExif { label: String },
    /// Higher audio bitrate (`"Higher Bitrate"`).
    HigherBitrate { label: String, delta_kbps: u32 },
    /// Sharpest frame in an EXIF burst or duplicate cluster (`"Sharpest"`).
    SharpestFrame { label: String, sharpness_score: u64 },
}

impl MediaDiffBadge {
    /// Returns the display badge text.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::HigherResolution { label, .. }
            | Self::RawOrLossless { label }
            | Self::LargerFile { label, .. }
            | Self::EarlierExif { label }
            | Self::HigherBitrate { label, .. }
            | Self::SharpestFrame { label, .. } => label,
        }
    }
}

/// Explicit user-triggered smart selection strategy for perceptual media duplicate groups.
///
/// Note: Perceptual `Media` mode NEVER auto-selects duplicates for deletion on scan;
/// [`select_media_similars`] runs only on explicit user invocation and always preserves
/// at least one keeper per group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SmartSelectStrategy {
    /// Select lower-resolution items for removal, keeping the highest-resolution copy.
    #[default]
    LowestResolution,
    /// Select smaller files for removal, keeping the largest file.
    SmallestSize,
    /// Select older-modified items for removal, keeping the newest modified/captured copy.
    OldestModified,
    /// Select newer-modified items for removal, keeping the oldest modified/captured copy.
    NewestModified,
    /// Keep items in higher-priority folders (`Archive/Pictures/Photos > Documents > Desktop > Downloads > Temp`).
    PathPriority,
}

/// A cluster of perceptually or semantically duplicate media items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDuplicateGroup {
    /// Media category of all items in this group.
    pub kind: MediaKind,
    /// Stable identifier describing the group's primary key or dHash.
    pub group_key: String,
    /// Maximum pairwise Hamming distance observed in this group (`0` for audio).
    pub max_hamming_distance: u32,
    /// Ranked duplicate items (`items[0]` has `is_recommended_keep == true`).
    pub items: Vec<MediaItem>,
    /// Reclaimable bytes when keeping `items[0]`: sum of `items[1..].size_bytes`.
    pub wasted_bytes: u64,
}

/// Summary report returned by [`find_media_duplicates`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDuplicateReport {
    /// Number of image files scanned.
    pub scanned_images: u64,
    /// Number of audio files scanned.
    pub scanned_audio: u64,
    /// Number of video files scanned.
    pub scanned_video: u64,
    /// Number of media files satisfied from [`MediaHashCache`].
    pub cache_hits: u64,
    /// `true` when `include_video` was requested but `ffmpeg` was not found in `PATH`.
    pub video_skipped_no_ffmpeg: bool,
    /// Duplicate clusters sorted by `wasted_bytes` descending.
    pub groups: Vec<MediaDuplicateGroup>,
    /// Total reclaimable bytes across all groups.
    pub total_wasted_bytes: u64,
}

/// Persistent cache record for a previously analyzed media file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedMediaHash {
    /// Path to the media file.
    pub path: PathBuf,
    /// File modification timestamp in whole Unix seconds.
    pub mtime_secs: i64,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Media category.
    pub kind: MediaKind,
    /// Cached 64-bit dHash (images and videos).
    pub dhash: Option<u64>,
    /// Cached normalized audio key.
    pub audio_key: Option<String>,
    /// Cached width in pixels.
    pub width: Option<u32>,
    /// Cached height in pixels.
    pub height: Option<u32>,
    /// Cached audio bitrate in kbps.
    pub bitrate: Option<u32>,
    /// Cached duration in milliseconds.
    pub duration_ms: Option<u64>,
    /// Whether the container/codec is lossless (e.g. PNG/FLAC/ALAC).
    pub is_lossless: bool,
    /// Cached EXIF capture timestamp (`DateTimeOriginal` / `DateTimeDigitized` / `DateTime`), if present.
    pub exif_taken_at: Option<DateTime<Utc>>,
    /// Whether EXIF extraction has already been performed for this cached record (avoids re-opening
    /// JPEGs that have no EXIF metadata on subsequent cache hits).
    pub exif_checked: bool,
}

/// Optional persistence layer for perceptual media hashes keyed by `(path, mtime_secs, size_bytes)`.
pub trait MediaHashCache: Sync {
    /// Looks up a cached record matching `(path, mtime_secs, size_bytes)`.
    fn get(&self, path: &Path, mtime_secs: i64, size_bytes: u64) -> Option<CachedMediaHash>;
    /// Persists newly computed media hash records in a single batch.
    fn put_batch(&self, records: &[CachedMediaHash]);
}

/// Computes a 64-bit horizontal difference hash (dHash) for `img`.
///
/// Resizes `img` directly to `9×8` with [`FilterType::Triangle`], converts the `9×8`
/// thumbnail to 8-bit grayscale, and sets bit `y * 8 + x` whenever `luma(x, y) > luma(x + 1, y)`.
pub fn compute_image_dhash(img: &image::DynamicImage) -> u64 {
    compute_dhash_and_entropy(img).0
}

fn compute_dhash_and_entropy(img: &image::DynamicImage) -> (u64, bool) {
    let small = if img.width() == 9 && img.height() == 8 {
        img.to_luma8()
    } else {
        img.resize_exact(9, 8, FilterType::Triangle).to_luma8()
    };
    let mut hash = 0u64;
    let mut min_luma = u8::MAX;
    let mut max_luma = u8::MIN;
    let mut h_grad_sum = 0u32;
    let mut v_grad_sum = 0u32;
    for y in 0..8u32 {
        for x in 0..9u32 {
            let px = small.get_pixel(x, y).0[0];
            min_luma = min_luma.min(px);
            max_luma = max_luma.max(px);
            if x < 8 {
                let right = small.get_pixel(x + 1, y).0[0];
                if px > right {
                    hash |= 1u64 << (y * 8 + x);
                }
                h_grad_sum = h_grad_sum.saturating_add(u32::from(px.abs_diff(right)));
            }
            if y < 7 {
                let down = small.get_pixel(x, y + 1).0[0];
                v_grad_sum = v_grad_sum.saturating_add(u32::from(px.abs_diff(down)));
            }
        }
    }
    let luma_range = max_luma.saturating_sub(min_luma);
    let is_informative = luma_range >= MIN_FRAME_LUMA_RANGE
        && (h_grad_sum >= MIN_FRAME_H_GRAD_SUM || v_grad_sum >= MIN_FRAME_V_GRAD_SUM);
    (hash, is_informative)
}

/// Computes the bitwise Hamming distance between two 64-bit perceptual hashes.
pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Vantage-point Burkhard-Keller tree for exact Hamming-ball lookup on 64-bit hashes.
#[derive(Debug, Clone, Default)]
pub struct BkTree {
    nodes: Vec<BkNode>,
}

#[derive(Debug, Clone)]
struct BkNode {
    hash: u64,
    indices: Vec<usize>,
    children: Vec<(u32, usize)>,
}

impl BkTree {
    /// Creates an empty [`BkTree`].
    #[must_use]
    pub fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    /// Returns the number of distinct hash nodes stored in the tree.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if the tree contains no nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Inserts `(hash, index)` into the BK-tree iteratively.
    pub fn insert(&mut self, hash: u64, index: usize) {
        if self.nodes.is_empty() {
            self.nodes.push(BkNode {
                hash,
                indices: vec![index],
                children: Vec::new(),
            });
            return;
        }

        let mut cur = 0usize;
        loop {
            let d = hamming_distance(self.nodes[cur].hash, hash);
            if d == 0 {
                self.nodes[cur].indices.push(index);
                return;
            }
            if let Some(&(_, child_idx)) = self.nodes[cur]
                .children
                .iter()
                .find(|&&(edge_d, _)| edge_d == d)
            {
                cur = child_idx;
            } else {
                let new_idx = self.nodes.len();
                self.nodes[cur].children.push((d, new_idx));
                self.nodes.push(BkNode {
                    hash,
                    indices: vec![index],
                    children: Vec::new(),
                });
                return;
            }
        }
    }

    /// Returns all stored item indices whose hash is within `max_distance` Hamming bits of `target`.
    #[must_use]
    pub fn query_within(&self, target: u64, max_distance: u32) -> Vec<usize> {
        if self.nodes.is_empty() {
            return Vec::new();
        }
        let mut results = Vec::new();
        let mut stack = vec![0usize];
        while let Some(node_idx) = stack.pop() {
            let node = &self.nodes[node_idx];
            let d = hamming_distance(node.hash, target);
            if d <= max_distance {
                results.extend_from_slice(&node.indices);
            }
            let lo = d.saturating_sub(max_distance);
            let hi = d.saturating_add(max_distance);
            for &(edge_d, child_idx) in &node.children {
                if edge_d >= lo && edge_d <= hi {
                    stack.push(child_idx);
                }
            }
        }
        results
    }
}

#[derive(Debug, Clone)]
struct CandidateFile {
    path: PathBuf,
    kind: MediaKind,
    size_bytes: u64,
    mtime_secs: i64,
    is_lossless: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioFingerprintKind {
    FftSimHash,
    ByteActivity,
}

fn fp_kinds_compatible(a: Option<AudioFingerprintKind>, b: Option<AudioFingerprintKind>) -> bool {
    match (a, b) {
        (Some(ka), Some(kb)) => ka == kb,
        // Legacy cached items / direct callers without algorithm metadata remain comparable.
        (None, _) | (_, None) => true,
    }
}

enum ProcessedCandidate {
    Image {
        item: MediaItem,
        new_cache: Option<CachedMediaHash>,
        cache_hit: bool,
    },
    Audio {
        item: MediaItem,
        fp_kind: Option<AudioFingerprintKind>,
        new_cache: Option<CachedMediaHash>,
        cache_hit: bool,
    },
    Video {
        item: MediaItem,
        new_cache: Option<CachedMediaHash>,
        cache_hit: bool,
    },
    Skipped {
        kind: MediaKind,
    },
}

struct DisjointSet {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl DisjointSet {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            rank: vec![0; len],
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let gp = self.parent[self.parent[x]];
            self.parent[x] = gp;
            x = gp;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        match self.rank[ra].cmp(&self.rank[rb]) {
            Ordering::Less => self.parent[ra] = rb,
            Ordering::Greater => self.parent[rb] = ra,
            Ordering::Equal => {
                self.parent[rb] = ra;
                self.rank[ra] = self.rank[ra].saturating_add(1);
            }
        }
    }
}

/// Scans `root` for perceptually duplicate images, semantically duplicate audio tracks, and
/// (when `include_video` is `true` and `ffmpeg` is present in `PATH`) visually similar videos.
pub fn find_media_duplicates(
    root: &Path,
    max_hamming_distance: u32,
    include_video: bool,
    cache: Option<&dyn MediaHashCache>,
    cancel: &CancellationToken,
) -> Result<MediaDuplicateReport, AnalyzerError> {
    let (_walk_root, _root_meta, walker) = prepare_safe_walk(root, cancel)?;

    let ffmpeg_bin = broomie_platform::find_executable_in_enriched_path("ffmpeg");
    let ffprobe_bin = include_video
        .then(|| broomie_platform::find_executable_in_enriched_path("ffprobe"))
        .flatten();
    let has_ffmpeg = include_video
        && ffmpeg_bin
            .as_deref()
            .is_some_and(|bin| ffmpeg_bin_is_available(bin, cancel));
    let video_skipped_no_ffmpeg = include_video && !has_ffmpeg;

    let mut candidates: Vec<CandidateFile> = Vec::new();
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    #[cfg(windows)]
    let mut win_first_by_size: HashMap<u64, Option<PathBuf>> = HashMap::new();
    #[cfg(windows)]
    let mut win_seen_identities: HashSet<(u32, u32, u32)> = HashSet::new();

    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::debug!(error = %err, "skipping unreadable entry during media dedupe scan");
                continue;
            }
        };

        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }

        let path = entry.path();
        let Some((kind, is_lossless)) = classify_media_path(&path) else {
            continue;
        };

        if kind == MediaKind::Video && !has_ffmpeg {
            continue;
        }

        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::debug!(path = %path.display(), error = %err, "skipping metadata error");
                continue;
            }
        };

        if meta.file_type().is_symlink()
            || crate::disk_tree::is_windows_reparse_point_metadata(&meta)
            || !meta.is_file()
        {
            continue;
        }

        if broomie_platform::is_cloud_placeholder_metadata(&meta) {
            tracing::debug!(path = %path.display(), "skipping cloud-only placeholder during media dedupe scan");
            continue;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                continue;
            }
        }
        #[cfg(windows)]
        {
            let size = meta.len();
            match win_first_by_size.get_mut(&size) {
                Some(pending_first) => {
                    if let Some(first_path) = pending_first.take()
                        && let Some(first_id) = crate::reflink::windows_file_identity(&first_path)
                    {
                        win_seen_identities.insert(first_id);
                    }
                    if let Some(id) = crate::reflink::windows_file_identity(&path)
                        && !win_seen_identities.insert(id)
                    {
                        continue;
                    }
                }
                None => {
                    win_first_by_size.insert(size, Some(path.clone()));
                }
            }
        }

        candidates.push(CandidateFile {
            path,
            kind,
            size_bytes: meta.len(),
            mtime_secs: mtime_secs(&meta),
            is_lossless,
        });
    }

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let ffmpeg_ref = ffmpeg_bin.as_deref();
    let ffprobe_ref = ffprobe_bin.as_deref();
    let processed: Vec<ProcessedCandidate> = match crate::shared_walk_pool() {
        Some(pool) => pool.install(|| {
            candidates
                .into_par_iter()
                .map(|cand| {
                    if cancel.is_cancelled() {
                        return ProcessedCandidate::Skipped { kind: cand.kind };
                    }
                    process_candidate(cand, cache, ffmpeg_ref, ffprobe_ref, false, cancel)
                })
                .collect()
        }),
        None => candidates
            .into_iter()
            .map(|cand| {
                if cancel.is_cancelled() {
                    return ProcessedCandidate::Skipped { kind: cand.kind };
                }
                process_candidate(cand, cache, ffmpeg_ref, ffprobe_ref, false, cancel)
            })
            .collect(),
    };

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let mut report = MediaDuplicateReport {
        video_skipped_no_ffmpeg,
        ..MediaDuplicateReport::default()
    };

    let mut images: Vec<MediaItem> = Vec::new();
    let mut audios: Vec<(MediaItem, Option<AudioFingerprintKind>)> = Vec::new();
    let mut videos: Vec<MediaItem> = Vec::new();
    let mut new_cache_records: Vec<CachedMediaHash> = Vec::new();

    for entry in processed {
        match entry {
            ProcessedCandidate::Image {
                item,
                new_cache,
                cache_hit,
            } => {
                report.scanned_images = report.scanned_images.saturating_add(1);
                if cache_hit {
                    report.cache_hits = report.cache_hits.saturating_add(1);
                }
                if let Some(rec) = new_cache {
                    new_cache_records.push(rec);
                }
                images.push(item);
            }
            ProcessedCandidate::Audio {
                item,
                fp_kind,
                new_cache,
                cache_hit,
            } => {
                report.scanned_audio = report.scanned_audio.saturating_add(1);
                if cache_hit {
                    report.cache_hits = report.cache_hits.saturating_add(1);
                }
                if let Some(rec) = new_cache {
                    new_cache_records.push(rec);
                }
                audios.push((item, fp_kind));
            }
            ProcessedCandidate::Video {
                item,
                new_cache,
                cache_hit,
            } => {
                report.scanned_video = report.scanned_video.saturating_add(1);
                if cache_hit {
                    report.cache_hits = report.cache_hits.saturating_add(1);
                }
                if let Some(rec) = new_cache {
                    new_cache_records.push(rec);
                }
                videos.push(item);
            }
            ProcessedCandidate::Skipped { kind } => match kind {
                MediaKind::Image => {
                    report.scanned_images = report.scanned_images.saturating_add(1);
                }
                MediaKind::Audio => {
                    report.scanned_audio = report.scanned_audio.saturating_add(1);
                }
                MediaKind::Video => {
                    report.scanned_video = report.scanned_video.saturating_add(1);
                }
            },
        }
    }

    if let Some(c) = cache
        && !new_cache_records.is_empty()
    {
        c.put_batch(&new_cache_records);
    }

    let mut groups = Vec::new();
    groups.extend(cluster_dhash_items(
        images,
        MediaKind::Image,
        max_hamming_distance,
        cancel,
    )?);
    groups.extend(cluster_audio_items_with_kinds(
        audios,
        max_hamming_distance,
        cancel,
    )?);
    groups.extend(cluster_dhash_items(
        videos,
        MediaKind::Video,
        max_hamming_distance,
        cancel,
    )?);

    groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then_with(|| a.group_key.cmp(&b.group_key))
    });

    report.total_wasted_bytes = groups
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));
    report.groups = groups;

    Ok(report)
}

struct DecodedAudioMetadata {
    audio_key: Option<String>,
    bitrate: Option<u32>,
    duration_ms: Option<u64>,
    is_lossless: bool,
    dhash: Option<u64>,
    acoustic_fp: Option<u64>,
    fp_kind: Option<AudioFingerprintKind>,
}

fn process_candidate(
    cand: CandidateFile,
    cache: Option<&dyn MediaHashCache>,
    ffmpeg_bin: Option<&Path>,
    ffprobe_bin: Option<&Path>,
    check_cloud_placeholder: bool,
    cancel: &CancellationToken,
) -> ProcessedCandidate {
    if let Some(c) = cache
        && let Some(cached) = c.get(&cand.path, cand.mtime_secs, cand.size_bytes)
        && cached.kind == cand.kind
    {
        let (exif_taken_at, backfill_cache) = if cached.exif_checked {
            (cached.exif_taken_at, None)
        } else if cand.kind == MediaKind::Image && is_jpeg_path(&cand.path) {
            let parsed = read_jpeg_exif_taken_at_from_path(&cand.path);
            let updated = CachedMediaHash {
                path: cand.path.clone(),
                mtime_secs: cand.mtime_secs,
                size_bytes: cand.size_bytes,
                kind: cand.kind,
                dhash: cached.dhash,
                audio_key: cached.audio_key.clone(),
                width: cached.width,
                height: cached.height,
                bitrate: cached.bitrate,
                duration_ms: cached.duration_ms,
                is_lossless: cached.is_lossless || cand.is_lossless,
                exif_taken_at: parsed,
                exif_checked: true,
            };
            (parsed, Some(updated))
        } else {
            (None, None)
        };
        let acoustic_fp = if cand.kind == MediaKind::Audio {
            cached.dhash
        } else {
            None
        };
        let item = MediaItem {
            path: cand.path,
            kind: cand.kind,
            size_bytes: cand.size_bytes,
            width: cached.width,
            height: cached.height,
            bitrate: cached.bitrate,
            duration_ms: cached.duration_ms,
            is_lossless: cached.is_lossless || cand.is_lossless,
            dhash: cached.dhash,
            audio_key: cached.audio_key,
            is_recommended_keep: false,
            exif_taken_at,
            acoustic_fp,
        };
        return match cand.kind {
            MediaKind::Image => ProcessedCandidate::Image {
                item,
                new_cache: backfill_cache,
                cache_hit: true,
            },
            MediaKind::Audio => ProcessedCandidate::Audio {
                item,
                fp_kind: None,
                new_cache: None,
                cache_hit: true,
            },
            MediaKind::Video => ProcessedCandidate::Video {
                item,
                new_cache: None,
                cache_hit: true,
            },
        };
    }

    match cand.kind {
        MediaKind::Image => {
            match decode_image_metadata_with_exif(&cand.path, check_cloud_placeholder) {
                Some(DecodedImageMetadata {
                    width,
                    height,
                    dhash,
                    exif_taken_at,
                }) => {
                    let cache_rec = CachedMediaHash {
                        path: cand.path.clone(),
                        mtime_secs: cand.mtime_secs,
                        size_bytes: cand.size_bytes,
                        kind: MediaKind::Image,
                        dhash,
                        audio_key: None,
                        width: Some(width),
                        height: Some(height),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: cand.is_lossless,
                        exif_taken_at,
                        exif_checked: true,
                    };
                    ProcessedCandidate::Image {
                        item: MediaItem {
                            path: cand.path,
                            kind: MediaKind::Image,
                            size_bytes: cand.size_bytes,
                            width: Some(width),
                            height: Some(height),
                            bitrate: None,
                            duration_ms: None,
                            is_lossless: cand.is_lossless,
                            dhash,
                            audio_key: None,
                            is_recommended_keep: false,
                            exif_taken_at,
                            acoustic_fp: None,
                        },
                        new_cache: Some(cache_rec),
                        cache_hit: false,
                    }
                }
                None => ProcessedCandidate::Skipped {
                    kind: MediaKind::Image,
                },
            }
        }
        MediaKind::Audio => match decode_audio_metadata(
            &cand.path,
            cand.is_lossless,
            ffmpeg_bin,
            check_cloud_placeholder,
            cancel,
        ) {
            Some(meta) => {
                let cache_rec = CachedMediaHash {
                    path: cand.path.clone(),
                    mtime_secs: cand.mtime_secs,
                    size_bytes: cand.size_bytes,
                    kind: MediaKind::Audio,
                    dhash: meta.dhash,
                    audio_key: meta.audio_key.clone(),
                    width: None,
                    height: None,
                    bitrate: meta.bitrate,
                    duration_ms: meta.duration_ms,
                    is_lossless: meta.is_lossless,
                    exif_taken_at: None,
                    exif_checked: true,
                };
                ProcessedCandidate::Audio {
                    item: MediaItem {
                        path: cand.path,
                        kind: MediaKind::Audio,
                        size_bytes: cand.size_bytes,
                        width: None,
                        height: None,
                        bitrate: meta.bitrate,
                        duration_ms: meta.duration_ms,
                        is_lossless: meta.is_lossless,
                        dhash: meta.dhash,
                        audio_key: meta.audio_key,
                        is_recommended_keep: false,
                        exif_taken_at: None,
                        acoustic_fp: meta.acoustic_fp.or(meta.dhash),
                    },
                    fp_kind: meta.fp_kind,
                    new_cache: Some(cache_rec),
                    cache_hit: false,
                }
            }
            None => ProcessedCandidate::Skipped {
                kind: MediaKind::Audio,
            },
        },
        MediaKind::Video => match extract_video_frame_dhash(
            &cand.path,
            ffmpeg_bin,
            ffprobe_bin,
            check_cloud_placeholder,
            cancel,
        ) {
            Some((width, height, dhash)) => {
                let cache_rec = CachedMediaHash {
                    path: cand.path.clone(),
                    mtime_secs: cand.mtime_secs,
                    size_bytes: cand.size_bytes,
                    kind: MediaKind::Video,
                    dhash,
                    audio_key: None,
                    width,
                    height,
                    bitrate: None,
                    duration_ms: None,
                    is_lossless: cand.is_lossless,
                    exif_taken_at: None,
                    exif_checked: true,
                };
                ProcessedCandidate::Video {
                    item: MediaItem {
                        path: cand.path,
                        kind: MediaKind::Video,
                        size_bytes: cand.size_bytes,
                        width,
                        height,
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: cand.is_lossless,
                        dhash,
                        audio_key: None,
                        is_recommended_keep: false,
                        exif_taken_at: None,
                        acoustic_fp: None,
                    },
                    new_cache: Some(cache_rec),
                    cache_hit: false,
                }
            }
            None => ProcessedCandidate::Skipped {
                kind: MediaKind::Video,
            },
        },
    }
}

fn strict_image_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_WIDTH);
    limits.max_image_height = Some(MAX_IMAGE_HEIGHT);
    limits.max_alloc = Some(MAX_IMAGE_DECODE_ALLOC_BYTES);
    limits
}

fn thumbnail_image_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_WIDTH);
    limits.max_image_height = Some(MAX_IMAGE_HEIGHT);
    limits.max_alloc = Some(MAX_THUMBNAIL_DECODE_ALLOC_BYTES);
    limits
}

fn is_jpeg_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jpg") || e.eq_ignore_ascii_case("jpeg"))
}

/// Fast JPEG SOF0..SOF15 header dimension scanner without full bitstream decoding.
#[must_use]
pub fn read_jpeg_sof_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut pos = 2usize;
    while pos + 1 < bytes.len() {
        while pos < bytes.len() && bytes[pos] != 0xFF {
            pos += 1;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if pos + 2 > bytes.len() {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        if seg_len < 2 || pos + seg_len > bytes.len() {
            break;
        }
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof && seg_len >= 7 {
            let h = u32::from(u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]));
            let w = u32::from(u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]));
            return (w > 0 && h > 0).then_some((w, h));
        }
        pos += seg_len;
    }
    None
}

fn read_tiff_u16(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([slice[0], slice[1]])
    } else {
        u16::from_be_bytes([slice[0], slice[1]])
    })
}

fn read_tiff_u32(bytes: &[u8], off: usize, le: bool) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
    } else {
        u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]])
    })
}

fn parse_exif_datetime_ascii(raw: &[u8]) -> Option<DateTime<Utc>> {
    let s = std::str::from_utf8(raw).ok()?.trim_end_matches('\0').trim();
    let prefix = s.get(..19)?;
    let naive = NaiveDateTime::parse_from_str(prefix, "%Y:%m:%d %H:%M:%S").ok()?;
    Some(naive.and_utc())
}

fn scan_tiff_ifd_for_datetime(
    tiff: &[u8],
    ifd_off: usize,
    le: bool,
    depth: u8,
) -> Option<DateTime<Utc>> {
    if depth > 2 {
        return None;
    }
    let count = usize::from(read_tiff_u16(tiff, ifd_off, le)?).min(256);
    let mut exif_ifd_ptr: Option<usize> = None;
    let mut fallback_dt: Option<DateTime<Utc>> = None;

    for i in 0..count {
        let entry_off = ifd_off.checked_add(2)?.checked_add(i.checked_mul(12)?)?;
        let tag = read_tiff_u16(tiff, entry_off, le)?;
        let field_type = read_tiff_u16(tiff, entry_off + 2, le)?;
        let val_count = read_tiff_u32(tiff, entry_off + 4, le)? as usize;

        if tag == 0x8769 && (field_type == 4 || field_type == 3) && val_count == 1 {
            let ptr = read_tiff_u32(tiff, entry_off + 8, le)? as usize;
            exif_ifd_ptr = Some(ptr);
            continue;
        }
        // DateTimeOriginal (0x9003), DateTimeDigitized (0x9004), DateTime (0x0132)
        if matches!(tag, 0x9003 | 0x9004 | 0x0132)
            && field_type == 2
            && (19..=64).contains(&val_count)
        {
            let str_off = read_tiff_u32(tiff, entry_off + 8, le)? as usize;
            if let Some(raw) = tiff.get(str_off..str_off.checked_add(val_count)?)
                && let Some(dt) = parse_exif_datetime_ascii(raw)
            {
                if tag == 0x9003 {
                    return Some(dt);
                }
                if fallback_dt.is_none() {
                    fallback_dt = Some(dt);
                }
            }
        }
    }

    if let Some(sub_off) = exif_ifd_ptr
        && let Some(dt) = scan_tiff_ifd_for_datetime(tiff, sub_off, le, depth + 1)
    {
        return Some(dt);
    }
    fallback_dt
}

/// Extracts `DateTimeOriginal` / `DateTimeDigitized` / `DateTime` from raw EXIF payload bytes.
#[must_use]
pub fn parse_exif_taken_at(exif_bytes: &[u8]) -> Option<DateTime<Utc>> {
    let tiff = exif_bytes.strip_prefix(b"Exif\0\0").unwrap_or(exif_bytes);
    if tiff.len() < 8 {
        return None;
    }
    let le = match &tiff[0..4] {
        [b'I', b'I', 0x2A, 0x00] => true,
        [b'M', b'M', 0x00, 0x2A] => false,
        _ => return None,
    };
    let ifd0_off = read_tiff_u32(tiff, 4, le)? as usize;
    scan_tiff_ifd_for_datetime(tiff, ifd0_off, le, 0)
}

fn read_jpeg_exif_taken_at_from_path(path: &Path) -> Option<DateTime<Utc>> {
    let file = File::open(path).ok()?;
    let mut decoder = JpegDecoder::new(BufReader::new(file));
    decoder.decode_headers().ok()?;
    decoder.exif().and_then(|ex| parse_exif_taken_at(ex))
}

struct DecodedImageMetadata {
    width: u32,
    height: u32,
    dhash: Option<u64>,
    exif_taken_at: Option<DateTime<Utc>>,
}

fn decode_jpeg_with_zune(path: &Path) -> Option<DecodedImageMetadata> {
    let mut file = File::open(path).ok()?;
    decode_jpeg_with_zune_from_file(&mut file)
}

fn decode_jpeg_with_zune_from_file(file: &mut File) -> Option<DecodedImageMetadata> {
    let mut header_probe = [0u8; 64 * 1024];
    let n = file.read(&mut header_probe).ok()?;
    if n < 4 || header_probe[0] != 0xFF || header_probe[1] != 0xD8 {
        return None;
    }
    if let Some((sof_w, sof_h)) = read_jpeg_sof_dimensions(&header_probe[..n])
        && (sof_w > MAX_IMAGE_WIDTH || sof_h > MAX_IMAGE_HEIGHT)
    {
        return None;
    }
    file.rewind().ok()?;

    let options = DecoderOptions::default()
        .set_max_width(MAX_IMAGE_WIDTH as usize)
        .set_max_height(MAX_IMAGE_HEIGHT as usize)
        .jpeg_set_out_colorspace(ColorSpace::Luma);
    let mut decoder = JpegDecoder::new_with_options(BufReader::new(file), options);
    if decoder.decode_headers().is_err() {
        return None;
    }
    let (w_usize, h_usize) = decoder.dimensions()?;
    let w = u32::try_from(w_usize).ok()?;
    let h = u32::try_from(h_usize).ok()?;
    if w == 0 || h == 0 || w > MAX_IMAGE_WIDTH || h > MAX_IMAGE_HEIGHT {
        return None;
    }
    if u64::from(w).saturating_mul(u64::from(h)) > MAX_IMAGE_DECODE_ALLOC_BYTES {
        return None;
    }
    let exif_taken_at = decoder.exif().and_then(|ex| parse_exif_taken_at(ex));
    let luma = decoder.decode().ok()?;
    if luma.len() != w_usize.checked_mul(h_usize)? {
        return None;
    }

    let gray = GrayImage::from_raw(w, h, luma)?;
    let img = DynamicImage::ImageLuma8(gray);
    let (dhash, is_informative) = compute_dhash_and_entropy(&img);
    Some(DecodedImageMetadata {
        width: w,
        height: h,
        dhash: is_informative.then_some(dhash),
        exif_taken_at,
    })
}

#[allow(dead_code)]
fn decode_image_metadata(path: &Path) -> Option<(u32, u32, Option<u64>)> {
    let meta = decode_image_metadata_with_exif(path, true)?;
    Some((meta.width, meta.height, meta.dhash))
}

fn decode_image_metadata_with_exif(
    path: &Path,
    check_cloud_placeholder: bool,
) -> Option<DecodedImageMetadata> {
    if check_cloud_placeholder && broomie_platform::is_cloud_placeholder(path) {
        return None;
    }
    if is_jpeg_path(path)
        && let Some(res) = decode_jpeg_with_zune(path)
    {
        return Some(res);
    }

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to open image");
            return None;
        }
    };
    let mut dim_reader = match ImageReader::new(BufReader::new(&file)).with_guessed_format() {
        Ok(r) => r,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to guess image format");
            return None;
        }
    };
    dim_reader.limits(strict_image_limits());
    let format = dim_reader.format();
    let (w, h) = match dim_reader.into_dimensions() {
        Ok(dims) => dims,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "image rejected by dimension/header check");
            return None;
        }
    };
    if w == 0 || h == 0 || w > MAX_IMAGE_WIDTH || h > MAX_IMAGE_HEIGHT {
        tracing::debug!(path = %path.display(), width = w, height = h, "image exceeds safe dimension limits");
        return None;
    }

    if let Err(err) = file.rewind() {
        tracing::debug!(path = %path.display(), error = %err, "failed to rewind image file");
        return None;
    }
    if format == Some(ImageFormat::Jpeg) {
        if let Some(res) = decode_jpeg_with_zune_from_file(&mut file) {
            return Some(res);
        }
        if let Err(err) = file.rewind() {
            tracing::debug!(path = %path.display(), error = %err, "failed to rewind image file");
            return None;
        }
    }
    let mut reader = match format {
        Some(fmt) => {
            let mut r = ImageReader::new(BufReader::new(file));
            r.set_format(fmt);
            r
        }
        None => match ImageReader::new(BufReader::new(file)).with_guessed_format() {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(path = %path.display(), error = %err, "failed to guess image format");
                return None;
            }
        },
    };
    reader.limits(strict_image_limits());
    match reader.decode() {
        Ok(img) => {
            let (dhash, is_informative) = compute_dhash_and_entropy(&img);
            Some(DecodedImageMetadata {
                width: w,
                height: h,
                dhash: is_informative.then_some(dhash),
                exif_taken_at: None,
            })
        }
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to decode image");
            None
        }
    }
}

/// Decodes a media file (image, or video representative frame when `ffmpeg` is installed)
/// and returns PNG-encoded thumbnail bytes bounded to `max_dim × max_dim`.
pub fn decode_media_thumbnail(path: &Path, max_dim: u32) -> Result<Vec<u8>, AnalyzerError> {
    if max_dim == 0 {
        return Err(AnalyzerError::ParseError(
            "thumbnail max_dim must be greater than 0".to_string(),
        ));
    }
    let target_dim = max_dim.min(2048);
    if broomie_platform::is_cloud_placeholder(path) {
        return Err(AnalyzerError::Unsupported(format!(
            "cannot decode cloud-only placeholder '{}'",
            path.display()
        )));
    }
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(AnalyzerError::InvalidRoot {
            path: path.to_path_buf(),
            reason: "media thumbnail path must be a regular non-symlink file".to_string(),
        });
    }

    if let Some((MediaKind::Video, _)) = classify_media_path(path) {
        let cancel = CancellationToken::new();
        let Some(ffmpeg_bin) = broomie_platform::find_executable_in_enriched_path("ffmpeg") else {
            return Err(AnalyzerError::Unsupported(
                "ffmpeg is required to extract video thumbnails".to_string(),
            ));
        };
        if !ffmpeg_bin_is_available(&ffmpeg_bin, &cancel) {
            return Err(AnalyzerError::Unsupported(
                "ffmpeg is required to extract video thumbnails".to_string(),
            ));
        }
        let frames = run_ffmpeg_frames_single_invocation(path, Some(&ffmpeg_bin), &[0.0], &cancel);
        let first = frames.into_iter().next().ok_or_else(|| {
            AnalyzerError::ParseError(format!(
                "failed to extract video frame thumbnail from '{}'",
                path.display()
            ))
        })?;
        let mut reader = ImageReader::new(Cursor::new(&first));
        reader.set_format(ImageFormat::Png);
        reader.limits(strict_image_limits());
        let img = reader
            .decode()
            .map_err(|e| AnalyzerError::ParseError(format!("video frame decode failed: {e}")))?;
        let thumb = img.thumbnail(target_dim, target_dim);
        let mut out = Vec::new();
        thumb
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .map_err(|e| AnalyzerError::ParseError(format!("thumbnail PNG encode failed: {e}")))?;
        return Ok(out);
    }

    let decoded = if is_jpeg_path(path) {
        let file = File::open(path)?;
        let header_opts = DecoderOptions::default()
            .set_max_width(MAX_IMAGE_WIDTH as usize)
            .set_max_height(MAX_IMAGE_HEIGHT as usize);
        let mut header_decoder = JpegDecoder::new_with_options(BufReader::new(file), header_opts);
        if header_decoder.decode_headers().is_ok()
            && let Some((w_usize, h_usize)) = header_decoder.dimensions()
            && let (Ok(w), Ok(h)) = (u32::try_from(w_usize), u32::try_from(h_usize))
            && w > 0
            && h > 0
            && w <= MAX_IMAGE_WIDTH
            && h <= MAX_IMAGE_HEIGHT
        {
            let pixel_count = u64::from(w).saturating_mul(u64::from(h));
            if pixel_count.saturating_mul(3) <= MAX_THUMBNAIL_DECODE_ALLOC_BYTES {
                let rgb_file = File::open(path)?;
                let rgb_opts = DecoderOptions::default()
                    .set_max_width(MAX_IMAGE_WIDTH as usize)
                    .set_max_height(MAX_IMAGE_HEIGHT as usize)
                    .jpeg_set_out_colorspace(ColorSpace::RGB);
                let mut rgb_decoder =
                    JpegDecoder::new_with_options(BufReader::new(rgb_file), rgb_opts);
                rgb_decoder
                    .decode()
                    .ok()
                    .and_then(|rgb| RgbImage::from_raw(w, h, rgb))
                    .map(DynamicImage::ImageRgb8)
            } else if pixel_count <= MAX_THUMBNAIL_DECODE_ALLOC_BYTES {
                let luma_file = File::open(path)?;
                let luma_opts = DecoderOptions::default()
                    .set_max_width(MAX_IMAGE_WIDTH as usize)
                    .set_max_height(MAX_IMAGE_HEIGHT as usize)
                    .jpeg_set_out_colorspace(ColorSpace::Luma);
                let mut luma_decoder =
                    JpegDecoder::new_with_options(BufReader::new(luma_file), luma_opts);
                luma_decoder
                    .decode()
                    .ok()
                    .and_then(|luma| GrayImage::from_raw(w, h, luma))
                    .map(DynamicImage::ImageLuma8)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let img = match decoded {
        Some(img) => img,
        None => {
            let file = File::open(path)?;
            let mut reader = ImageReader::new(BufReader::new(file))
                .with_guessed_format()
                .map_err(AnalyzerError::Io)?;
            reader.limits(thumbnail_image_limits());
            let (w, h) = reader
                .into_dimensions()
                .map_err(|e| AnalyzerError::ParseError(format!("invalid image header: {e}")))?;
            if w == 0 || h == 0 || w > MAX_IMAGE_WIDTH || h > MAX_IMAGE_HEIGHT {
                return Err(AnalyzerError::ParseError(format!(
                    "image dimensions {w}x{h} exceed safe thumbnail limits"
                )));
            }
            let file = File::open(path)?;
            let mut reader = ImageReader::new(BufReader::new(file))
                .with_guessed_format()
                .map_err(AnalyzerError::Io)?;
            reader.limits(thumbnail_image_limits());
            reader
                .decode()
                .map_err(|e| AnalyzerError::ParseError(format!("image decode failed: {e}")))?
        }
    };

    let thumb = img.thumbnail(target_dim, target_dim);
    let mut png_out = Vec::new();
    thumb
        .write_to(&mut Cursor::new(&mut png_out), ImageFormat::Png)
        .map_err(|e| AnalyzerError::ParseError(format!("thumbnail PNG encode failed: {e}")))?;
    Ok(png_out)
}

fn is_mp4_lossless(path: &Path) -> bool {
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut reader = BufReader::new(file);
    let Ok(mp4) = Mp4File::read_from(&mut reader, ParseOptions::new().read_tags(false)) else {
        return false;
    };
    let props = mp4.properties();
    matches!(props.codec(), Some(Mp4Codec::ALAC | Mp4Codec::FLAC))
        || matches!(
            props.audio_object_type(),
            Some(
                AudioObjectType::AudioLosslessCoding
                    | AudioObjectType::ScalableLosslessCoding
                    | AudioObjectType::ScalableLosslessCodingNoneCore
            )
        )
}

fn decode_audio_metadata(
    path: &Path,
    default_is_lossless: bool,
    ffmpeg_bin: Option<&Path>,
    check_cloud_placeholder: bool,
    cancel: &CancellationToken,
) -> Option<DecodedAudioMetadata> {
    if check_cloud_placeholder && broomie_platform::is_cloud_placeholder(path) {
        return None;
    }
    let tagged = match lofty::read_from_path(path) {
        Ok(t) => t,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to read audio tags");
            return None;
        }
    };
    let props = tagged.properties();
    let duration_ms = u64::try_from(props.duration().as_millis())
        .ok()
        .filter(|&ms| ms > 0);
    let bitrate = props.audio_bitrate().or_else(|| props.overall_bitrate());
    let is_lossless = match tagged.file_type() {
        FileType::Flac
        | FileType::Wav
        | FileType::Aiff
        | FileType::Ape
        | FileType::WavPack
        | FileType::Dsf
        | FileType::Dff => true,
        FileType::Mp4 => is_mp4_lossless(path),
        _ => default_is_lossless,
    };

    let tag = tagged.primary_tag().or_else(|| tagged.first_tag());
    let norm_artist = tag
        .and_then(|t| t.artist())
        .map(|s| normalize_tag_text(&s))
        .unwrap_or_default();
    let norm_album = tag
        .and_then(|t| t.album())
        .map(|s| normalize_tag_text(&s))
        .unwrap_or_default();
    let norm_title = tag
        .and_then(|t| t.title())
        .map(|s| normalize_tag_text(&s))
        .unwrap_or_default();

    let audio_key = if !norm_artist.is_empty() && !norm_title.is_empty() {
        Some(format!("{norm_artist}|{norm_title}"))
    } else if !norm_album.is_empty() && !norm_title.is_empty() {
        Some(format!("album:{norm_album}|{norm_title}"))
    } else {
        None
    };

    let fp_with_kind =
        compute_audio_fingerprint_with_kind(path, ffmpeg_bin, check_cloud_placeholder, cancel);
    let acoustic_fp = fp_with_kind.map(|(fp, _)| fp);
    let fp_kind = fp_with_kind.map(|(_, kind)| kind);

    Some(DecodedAudioMetadata {
        audio_key,
        bitrate,
        duration_ms,
        is_lossless,
        dhash: acoustic_fp,
        acoustic_fp,
        fp_kind,
    })
}

const ACOUSTIC_FFT_SIZE: usize = 512;
const ACOUSTIC_FRAMES: usize = 33;
const ACOUSTIC_MEL_BANDS: usize = 32;
const ACOUSTIC_MAX_PCM_SAMPLES: usize = 2_000_000;

/// Pure-Rust iterative Cooley-Tukey radix-2 decimation-in-time in-place FFT.
///
/// Requires `buf.len()` to be a power of two; non-power-of-two or length `<= 1` buffers are
/// safely treated as a no-op.
pub fn fft_radix2_in_place(buf: &mut [(f64, f64)]) {
    let n = buf.len();
    if n <= 1 || !n.is_power_of_two() {
        return;
    }

    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }

    let mut len = 2usize;
    while len <= n {
        let ang = -2.0 * PI / (len as f64);
        let wlen = (ang.cos(), ang.sin());
        let half = len / 2;
        for start in (0..n).step_by(len) {
            let mut w = (1.0_f64, 0.0_f64);
            for k in 0..half {
                let u = buf[start + k];
                let t_in = buf[start + k + half];
                let v = (w.0 * t_in.0 - w.1 * t_in.1, w.0 * t_in.1 + w.1 * t_in.0);
                buf[start + k] = (u.0 + v.0, u.1 + v.1);
                buf[start + k + half] = (u.0 - v.0, u.1 - v.1);
                w = (w.0 * wlen.0 - w.1 * wlen.1, w.0 * wlen.1 + w.1 * wlen.0);
            }
        }
        len <<= 1;
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn simhash_accumulate(acc: &mut [f64; 64], seed: u64, weight: f64) {
    let bits = splitmix64(seed);
    for (i, slot) in acc.iter_mut().enumerate() {
        if ((bits >> i) & 1) != 0 {
            *slot += weight;
        } else {
            *slot -= weight;
        }
    }
}

#[inline]
fn hz_to_mel(hz: f64) -> f64 {
    2595.0 * (1.0 + hz / 700.0).log10()
}

#[inline]
fn mel_to_hz(mel: f64) -> f64 {
    700.0 * (10.0_f64.powf(mel / 2595.0) - 1.0)
}

/// Computes a 64-bit acoustic audio fingerprint from normalized mono PCM samples (`-1.0..=1.0`)
/// using a Hann window, [`fft_radix2_in_place`], 32-band log-mel energy filterbank, and
/// spectral peak pair SimHash projection.
#[must_use]
pub fn compute_acoustic_fingerprint_from_pcm(samples: &[f32], sample_rate: u32) -> Option<u64> {
    if sample_rate < 1_000 || samples.len() < ACOUSTIC_FFT_SIZE {
        return None;
    }

    let mut sum_sq = 0.0_f64;
    let mut min_s = f32::INFINITY;
    let mut max_s = f32::NEG_INFINITY;
    for &s in samples {
        if !s.is_finite() {
            continue;
        }
        let f = f64::from(s);
        sum_sq += f * f;
        min_s = min_s.min(s);
        max_s = max_s.max(s);
    }
    let rms = (sum_sq / (samples.len() as f64)).sqrt();
    if !rms.is_finite() || rms < 1e-4 || (max_s - min_s) < 1e-3 {
        return None;
    }

    let n_fft = ACOUSTIC_FFT_SIZE;
    let n_bins = n_fft / 2 + 1;
    let mut hann = [0.0_f64; ACOUSTIC_FFT_SIZE];
    for (k, w) in hann.iter_mut().enumerate() {
        *w = 0.5 * (1.0 - (2.0 * PI * (k as f64) / ((n_fft - 1) as f64)).cos());
    }

    let nyquist = f64::from(sample_rate) * 0.5;
    let f_min = 50.0_f64.min(nyquist * 0.25);
    let f_max = (nyquist * 0.90).min(8_000.0).max(f_min + 100.0);
    let mel_min = hz_to_mel(f_min);
    let mel_max = hz_to_mel(f_max);
    let mut bin_centers = [0.0_f64; ACOUSTIC_MEL_BANDS + 2];
    for (i, c) in bin_centers.iter_mut().enumerate() {
        let mel = mel_min + (mel_max - mel_min) * (i as f64) / ((ACOUSTIC_MEL_BANDS + 1) as f64);
        let hz = mel_to_hz(mel);
        *c = hz * (n_fft as f64) / f64::from(sample_rate);
    }

    let span = samples.len().saturating_sub(n_fft);
    let mut log_mel = [[0.0_f64; ACOUSTIC_MEL_BANDS]; ACOUSTIC_FRAMES];
    let mut fft_buf = [(0.0_f64, 0.0_f64); ACOUSTIC_FFT_SIZE];
    let mut global_min = f64::INFINITY;
    let mut global_max = f64::NEG_INFINITY;

    for (t, mel_row) in log_mel.iter_mut().enumerate() {
        let start = if ACOUSTIC_FRAMES > 1 {
            (t * span) / (ACOUSTIC_FRAMES - 1)
        } else {
            0
        };
        for (k, slot) in fft_buf.iter_mut().enumerate() {
            let raw = samples[start + k];
            let s = if raw.is_finite() {
                f64::from(raw).clamp(-1e6, 1e6)
            } else {
                0.0
            };
            *slot = (s * hann[k], 0.0);
        }
        fft_radix2_in_place(&mut fft_buf);

        let mut power = [0.0_f64; ACOUSTIC_FFT_SIZE / 2 + 1];
        for (k, p_slot) in power.iter_mut().enumerate().take(n_bins) {
            let (re, im) = fft_buf[k];
            *p_slot = re * re + im * im;
        }

        for b in 0..ACOUSTIC_MEL_BANDS {
            let left = bin_centers[b];
            let center = bin_centers[b + 1];
            let right = bin_centers[b + 2];
            let mut band_sum = 0.0_f64;
            let k_lo = (left.floor() as usize).clamp(1, n_bins - 1);
            let k_hi = (right.ceil() as usize).clamp(1, n_bins - 1);
            for (k, &pow_k) in power.iter().enumerate().take(k_hi + 1).skip(k_lo) {
                let kf = k as f64;
                let weight = if kf <= center {
                    ((kf - left) / (center - left).max(1e-6)).clamp(0.0, 1.0)
                } else {
                    ((right - kf) / (right - center).max(1e-6)).clamp(0.0, 1.0)
                };
                band_sum += pow_k * weight;
            }
            let val = (1.0 + band_sum).ln();
            mel_row[b] = val;
            global_min = global_min.min(val);
            global_max = global_max.max(val);
        }
    }

    if !global_min.is_finite() || !global_max.is_finite() || (global_max - global_min) < 0.05 {
        return None;
    }

    let mut band_mean = [0.0_f64; ACOUSTIC_MEL_BANDS];
    let mut frame_energy = [0.0_f64; ACOUSTIC_FRAMES];
    let mut frame_peaks: [(usize, Option<usize>); ACOUSTIC_FRAMES] = [(0, None); ACOUSTIC_FRAMES];

    for (t, row) in log_mel.iter().enumerate() {
        let mut fe = 0.0_f64;
        let mut best1: (usize, f64) = (0, f64::NEG_INFINITY);
        let mut best2: (usize, f64) = (0, f64::NEG_INFINITY);
        for (b, &v) in row.iter().enumerate() {
            band_mean[b] += v;
            fe += v;
            let is_local_peak =
                (b == 0 || v >= row[b - 1]) && (b + 1 == ACOUSTIC_MEL_BANDS || v >= row[b + 1]);
            if is_local_peak {
                if v > best1.1 {
                    best2 = best1;
                    best1 = (b, v);
                } else if v > best2.1 {
                    best2 = (b, v);
                }
            }
        }
        frame_energy[t] = fe;
        frame_peaks[t] = (best1.0, (best2.1 > global_min + 0.02).then_some(best2.0));
    }
    for bm in &mut band_mean {
        *bm /= ACOUSTIC_FRAMES as f64;
    }

    let mut acc = [0.0_f64; 64];

    // 1. 32-band log-mel spectral peak pair hashing across dt = 1..=3 frames + intra-frame pairs.
    for t1 in 0..ACOUSTIC_FRAMES {
        let (p1, p2_opt) = frame_peaks[t1];
        if let Some(p2) = p2_opt {
            let pair_seed = 0x504B_0000u64 | ((p1 as u64) << 8) | (p2 as u64);
            let w = (log_mel[t1][p1] + log_mel[t1][p2]) * 0.75;
            simhash_accumulate(&mut acc, pair_seed, w);
        }
        for dt in 1..=3usize {
            let t2 = t1 + dt;
            if t2 >= ACOUSTIC_FRAMES {
                break;
            }
            let b1 = p1;
            let b2 = frame_peaks[t2].0;
            let pair_seed = 0x5050_0000u64 | ((dt as u64) << 16) | ((b1 as u64) << 8) | (b2 as u64);
            let w = log_mel[t1][b1] + log_mel[t2][b2];
            simhash_accumulate(&mut acc, pair_seed, w);
        }
    }

    // 2. Mean 32-band log-mel spectral profile differences.
    for b in 0..(ACOUSTIC_MEL_BANDS - 1) {
        let diff = band_mean[b] - band_mean[b + 1];
        let seed = 0x5350_4543_0000u64 | (b as u64);
        simhash_accumulate(&mut acc, seed, diff * 4.0);
    }

    // 3. Temporal frame energy contour differences.
    for t in 0..(ACOUSTIC_FRAMES - 1) {
        let diff = frame_energy[t] - frame_energy[t + 1];
        let seed = 0x5445_4D50_0000u64 | (t as u64);
        simhash_accumulate(&mut acc, seed, diff * 2.0);
    }

    // 4. 2D Haitsma-Kalker time-frequency log-mel energy differences.
    for t in 0..(ACOUSTIC_FRAMES - 1) {
        for b in 0..(ACOUSTIC_MEL_BANDS - 1) {
            let d =
                (log_mel[t + 1][b] - log_mel[t + 1][b + 1]) - (log_mel[t][b] - log_mel[t][b + 1]);
            let seed = 0x3244_0000u64 | ((t as u64) << 8) | (b as u64);
            simhash_accumulate(&mut acc, seed, d * 0.5);
        }
    }

    let mut hash = 0u64;
    for (i, &val) in acc.iter().enumerate() {
        if val >= 0.0 {
            hash |= 1u64 << i;
        }
    }
    if hash == 0 || hash == u64::MAX {
        return None;
    }
    Some(hash)
}

fn decode_wav_pcm_samples_from_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Option<(Vec<f32>, u32)> {
    let mut start = 0u64;
    let mut end = file_len;
    if end >= 128 && reader.seek(SeekFrom::Start(end - 128)).is_ok() {
        let mut tag = [0u8; 3];
        if reader.read_exact(&mut tag).is_ok() && &tag == b"TAG" {
            end -= 128;
        }
    }
    if end.saturating_sub(start) >= 10 && reader.seek(SeekFrom::Start(start)).is_ok() {
        let mut id3 = [0u8; 10];
        if reader.read_exact(&mut id3).is_ok() && &id3[..3] == b"ID3" {
            let syncsafe = (u64::from(id3[6] & 0x7F) << 21)
                | (u64::from(id3[7] & 0x7F) << 14)
                | (u64::from(id3[8] & 0x7F) << 7)
                | u64::from(id3[9] & 0x7F);
            let footer = if (id3[5] & 0x10) != 0 { 10 } else { 0 };
            let total = 10 + syncsafe + footer;
            if total < end {
                start = total;
            }
        }
    }

    let wav_len = end.checked_sub(start)?;
    if wav_len < 12 {
        return None;
    }
    reader.seek(SeekFrom::Start(start)).ok()?;
    let mut riff_hdr = [0u8; 12];
    reader.read_exact(&mut riff_hdr).ok()?;
    if &riff_hdr[0..4] != b"RIFF" || &riff_hdr[8..12] != b"WAVE" {
        return None;
    }

    let mut pos = 12u64;
    let mut format_tag: Option<u16> = None;
    let mut channels: u16 = 0;
    let mut sample_rate: u32 = 0;
    let mut bits_per_sample: u16 = 0;
    let mut data_range: Option<(u64, u64)> = None;

    for _ in 0..128 {
        if pos.saturating_add(8) > wav_len {
            break;
        }
        reader.seek(SeekFrom::Start(start + pos)).ok()?;
        let mut chunk_hdr = [0u8; 8];
        if reader.read_exact(&mut chunk_hdr).is_err() {
            break;
        }
        let id = &chunk_hdr[0..4];
        let sz = u64::from(u32::from_le_bytes([
            chunk_hdr[4],
            chunk_hdr[5],
            chunk_hdr[6],
            chunk_hdr[7],
        ]));
        let payload_rel = pos + 8;
        let avail = wav_len.saturating_sub(payload_rel);
        let chunk_avail = sz.min(avail);

        if id == b"fmt " && chunk_avail >= 16 {
            let to_read = (chunk_avail.min(64)) as usize;
            let mut fmt_buf = [0u8; 64];
            if reader.read_exact(&mut fmt_buf[..to_read]).is_err() {
                break;
            }
            let payload = &fmt_buf[..to_read];
            let tag = u16::from_le_bytes([payload[0], payload[1]]);
            channels = u16::from_le_bytes([payload[2], payload[3]]);
            sample_rate = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            bits_per_sample = u16::from_le_bytes([payload[14], payload[15]]);
            format_tag = if tag == 0xFFFE && payload.len() >= 26 {
                Some(u16::from_le_bytes([payload[24], payload[25]]))
            } else {
                Some(tag)
            };
        } else if id == b"data" && chunk_avail > 0 {
            data_range = Some((start + payload_rel, chunk_avail));
            break;
        }

        let padded = sz.saturating_add(sz & 1);
        pos = payload_rel.saturating_add(padded);
    }

    let tag = format_tag?;
    let (data_offset, data_bytes) = data_range?;
    if channels == 0 || sample_rate < 1_000 {
        return None;
    }
    let ch = usize::from(channels);
    let bytes_per_sample = usize::from(bits_per_sample / 8);
    if bytes_per_sample == 0 {
        return None;
    }
    if !matches!((tag, bits_per_sample), (1, 8 | 16 | 24 | 32) | (3, 32)) {
        return None;
    }
    let frame_stride = ch.checked_mul(bytes_per_sample)?;
    if frame_stride == 0 {
        return None;
    }
    let total_frames = usize::try_from(data_bytes / frame_stride as u64)
        .unwrap_or(ACOUSTIC_MAX_PCM_SAMPLES)
        .min(ACOUSTIC_MAX_PCM_SAMPLES);
    if total_frames < ACOUSTIC_FFT_SIZE {
        return None;
    }

    reader.seek(SeekFrom::Start(data_offset)).ok()?;
    let chunk_frames = 8192usize.min((256 * 1024usize) / frame_stride).max(1);
    let mut chunk_buf = vec![0u8; chunk_frames * frame_stride];
    let mut out = Vec::with_capacity(total_frames);
    let mut frames_left = total_frames;

    while frames_left > 0 {
        let want_frames = frames_left.min(chunk_frames);
        let want_bytes = want_frames * frame_stride;
        if reader.read_exact(&mut chunk_buf[..want_bytes]).is_err() {
            break;
        }
        for frame in 0..want_frames {
            let base = frame * frame_stride;
            let mut acc = 0.0_f32;
            for c in 0..ch {
                let off = base + c * bytes_per_sample;
                let sample = match (tag, bits_per_sample) {
                    (1, 8) => (f32::from(chunk_buf[off]) - 128.0) / 128.0,
                    (1, 16) => {
                        let v = i16::from_le_bytes([chunk_buf[off], chunk_buf[off + 1]]);
                        f32::from(v) / 32768.0
                    }
                    (1, 24) => {
                        let sign = if (chunk_buf[off + 2] & 0x80) != 0 {
                            0xFFu8
                        } else {
                            0u8
                        };
                        let v = i32::from_le_bytes([
                            chunk_buf[off],
                            chunk_buf[off + 1],
                            chunk_buf[off + 2],
                            sign,
                        ]);
                        (v as f32) / 8_388_608.0
                    }
                    (1, 32) => {
                        let v = i32::from_le_bytes([
                            chunk_buf[off],
                            chunk_buf[off + 1],
                            chunk_buf[off + 2],
                            chunk_buf[off + 3],
                        ]);
                        (v as f32) / 2_147_483_648.0
                    }
                    (3, 32) => f32::from_le_bytes([
                        chunk_buf[off],
                        chunk_buf[off + 1],
                        chunk_buf[off + 2],
                        chunk_buf[off + 3],
                    ]),
                    _ => return None,
                };
                acc += sample;
            }
            out.push(acc / (ch as f32));
        }
        frames_left -= want_frames;
    }

    if out.len() < ACOUSTIC_FFT_SIZE {
        return None;
    }
    Some((out, sample_rate))
}

#[cfg_attr(not(test), allow(dead_code))]
fn decode_wav_pcm_samples(data: &[u8]) -> Option<(Vec<f32>, u32)> {
    let len = u64::try_from(data.len()).ok()?;
    let mut cursor = Cursor::new(data);
    decode_wav_pcm_samples_from_reader(&mut cursor, len)
}

fn decode_audio_pcm_via_ffmpeg(
    path: &Path,
    ffmpeg_bin: Option<&Path>,
    cancel: &CancellationToken,
) -> Option<(Vec<f32>, u32)> {
    let ffmpeg_bin = ffmpeg_bin?;
    let input_arg = ffmpeg_input_arg(path);
    let mut cmd = Command::new(ffmpeg_bin);
    cmd.args(["-threads", "1", "-v", "error", "-t", "60", "-i"])
        .arg(input_arg)
        .args([
            "-vn",
            "-ac",
            "1",
            "-ar",
            "11025",
            "-f",
            "s16le",
            "-acodec",
            "pcm_s16le",
            "-",
        ]);
    let (status, stdout) = run_command_bounded(&mut cmd, FFMPEG_FRAME_TIMEOUT, true, cancel)?;
    if !status.success() || stdout.len() < ACOUSTIC_FFT_SIZE * 2 {
        return None;
    }
    let samples: Vec<f32> = stdout
        .as_chunks::<2>()
        .0
        .iter()
        .take(ACOUSTIC_MAX_PCM_SAMPLES)
        .map(|b| f32::from(i16::from_le_bytes(*b)) / 32768.0)
        .collect();
    Some((samples, 11_025))
}

fn compute_audio_fingerprint_with_kind(
    path: &Path,
    ffmpeg_bin: Option<&Path>,
    check_cloud_placeholder: bool,
    cancel: &CancellationToken,
) -> Option<(u64, AudioFingerprintKind)> {
    if check_cloud_placeholder && broomie_platform::is_cloud_placeholder(path) {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let is_wav = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("wav"));

    if is_wav {
        if let Some((samples, sr)) = decode_wav_pcm_samples_from_reader(&mut file, len)
            && let Some(fp) = compute_acoustic_fingerprint_from_pcm(&samples, sr)
        {
            return Some((fp, AudioFingerprintKind::FftSimHash));
        }
        file.rewind().ok()?;
    }

    if let Some((samples, sr)) = decode_audio_pcm_via_ffmpeg(path, ffmpeg_bin, cancel)
        && let Some(fp) = compute_acoustic_fingerprint_from_pcm(&samples, sr)
    {
        return Some((fp, AudioFingerprintKind::FftSimHash));
    }

    compute_audio_fingerprint_from_reader(&mut file, len)
        .map(|fp| (fp, AudioFingerprintKind::ByteActivity))
}

/// Computes a pure-Rust deterministic 64-bit audio perceptual fingerprint from `path`.
///
/// Uses streaming WAV PCM decoding or `ffmpeg` mono `s16le` pipe into our pure-Rust radix-2 FFT
/// (`fft_radix2_in_place`) + Hann window + 32-band log-mel spectral peak pair hash,
/// falling back cleanly to payload window activity when compressed PCM decoding is unavailable.
#[must_use]
pub fn compute_audio_fingerprint(path: &Path) -> Option<u64> {
    let cancel = CancellationToken::new();
    let ffmpeg_bin = broomie_platform::find_executable_in_enriched_path("ffmpeg");
    compute_audio_fingerprint_with_kind(path, ffmpeg_bin.as_deref(), true, &cancel)
        .map(|(fp, _)| fp)
}

/// Computes a 64-bit audio perceptual fingerprint from an in-memory audio byte buffer.
///
/// Decodes RIFF/WAVE PCM directly through our pure-Rust FFT + 32-band log-mel spectral
/// peak pair pipeline when present, falling back to container payload activity hashing.
#[must_use]
pub fn compute_audio_fingerprint_from_bytes(data: &[u8]) -> Option<u64> {
    if let Some((samples, sr)) = decode_wav_pcm_samples(data)
        && let Some(fp) = compute_acoustic_fingerprint_from_pcm(&samples, sr)
    {
        return Some(fp);
    }
    let len = u64::try_from(data.len()).ok()?;
    let mut cursor = Cursor::new(data);
    compute_audio_fingerprint_from_reader(&mut cursor, len)
}

fn compute_audio_fingerprint_from_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Option<u64> {
    let (payload_start, payload_end) = locate_audio_payload_range(reader, file_len);
    let payload_len = payload_end.checked_sub(payload_start)?;
    if payload_len < AUDIO_FP_MIN_PAYLOAD_BYTES {
        return None;
    }

    let win_len =
        (payload_len / AUDIO_FP_WINDOWS as u64).clamp(4, AUDIO_FP_MAX_WINDOW_BYTES as u64) as usize;
    let span = payload_len.saturating_sub(win_len as u64);
    let mut buf = vec![0u8; win_len];
    let mut activity = [0.0_f64; AUDIO_FP_WINDOWS];
    let mut min_act = f64::INFINITY;
    let mut max_act = f64::NEG_INFINITY;
    let mut nonzero_bytes = 0usize;
    let mut total_sampled_bytes = 0usize;

    for (w, act_slot) in activity.iter_mut().enumerate() {
        let offset = payload_start + (w as u64 * span) / (AUDIO_FP_WINDOWS as u64 - 1);
        reader.seek(SeekFrom::Start(offset)).ok()?;
        reader.read_exact(&mut buf).ok()?;
        nonzero_bytes += buf.iter().filter(|&&b| b != 0).count();
        total_sampled_bytes += buf.len();
        let act = window_audio_activity(&buf);
        *act_slot = act;
        min_act = min_act.min(act);
        max_act = max_act.max(act);
    }

    let nonzero_ratio = (nonzero_bytes as f64) / (total_sampled_bytes.max(1) as f64);
    if nonzero_ratio < MIN_AUDIO_NONZERO_RATIO
        || max_act < MIN_AUDIO_PEAK_ACTIVITY
        || (max_act - min_act) < MIN_AUDIO_ACTIVITY_RANGE
    {
        return None;
    }

    let mut grad_sum = 0.0_f64;
    let mut hash = 0u64;
    for w in 0..(AUDIO_FP_WINDOWS - 1) {
        grad_sum += (activity[w] - activity[w + 1]).abs();
        if activity[w] > activity[w + 1] {
            hash |= 1u64 << w;
        }
    }

    if grad_sum < MIN_AUDIO_GRAD_SUM || hash == 0 || hash == u64::MAX {
        return None;
    }
    Some(hash)
}

fn window_audio_activity(buf: &[u8]) -> f64 {
    if buf.len() < 2 {
        return 0.0;
    }
    let sum: f64 = buf.iter().map(|&b| f64::from(b)).sum();
    let mean = sum / (buf.len() as f64);
    let mad: f64 = buf
        .iter()
        .map(|&b| (f64::from(b) - mean).abs())
        .sum::<f64>()
        / (buf.len() as f64);
    let flux: f64 = buf
        .windows(2)
        .map(|w| f64::from(w[0].abs_diff(w[1])))
        .sum::<f64>()
        / ((buf.len() - 1) as f64);
    mad * 1.5 + flux
}

fn locate_audio_payload_range<R: Read + Seek>(reader: &mut R, file_len: u64) -> (u64, u64) {
    let mut start = 0u64;
    let mut end = file_len;

    // Strip trailing ID3v1 tag (`TAG` + 125 bytes).
    if end >= 128 && reader.seek(SeekFrom::Start(end - 128)).is_ok() {
        let mut tag = [0u8; 3];
        if reader.read_exact(&mut tag).is_ok() && &tag == b"TAG" {
            end -= 128;
        }
    }

    // Strip trailing APEv2 footer (`APETAGEX` 32 bytes).
    if end.saturating_sub(start) >= 32 && reader.seek(SeekFrom::Start(end - 32)).is_ok() {
        let mut ape = [0u8; 32];
        if reader.read_exact(&mut ape).is_ok() && &ape[..8] == b"APETAGEX" {
            let tag_size = u64::from(u32::from_le_bytes([ape[12], ape[13], ape[14], ape[15]]));
            let flags = u32::from_le_bytes([ape[20], ape[21], ape[22], ape[23]]);
            let has_header = (flags & 0x8000_0000) != 0;
            let total_ape = tag_size.saturating_add(if has_header { 32 } else { 0 });
            if tag_size >= 32 && total_ape < end.saturating_sub(start) {
                end -= total_ape;
            }
        }
    }

    // Strip leading ID3v2 header.
    if end.saturating_sub(start) >= 10 && reader.seek(SeekFrom::Start(start)).is_ok() {
        let mut id3 = [0u8; 10];
        if reader.read_exact(&mut id3).is_ok() && &id3[..3] == b"ID3" {
            let syncsafe = (u64::from(id3[6] & 0x7F) << 21)
                | (u64::from(id3[7] & 0x7F) << 14)
                | (u64::from(id3[8] & 0x7F) << 7)
                | u64::from(id3[9] & 0x7F);
            let footer = if (id3[5] & 0x10) != 0 { 10 } else { 0 };
            let total = 10 + syncsafe + footer;
            if start + total < end {
                start += total;
            }
        }
    }

    // Inspect container magic at `start` to isolate raw audio payload chunks.
    if end.saturating_sub(start) >= 12 && reader.seek(SeekFrom::Start(start)).is_ok() {
        let mut head = [0u8; 12];
        if reader.read_exact(&mut head).is_ok() {
            if &head[..4] == b"RIFF" && &head[8..12] == b"WAVE" {
                if let Some(range) =
                    find_iff_chunk_payload(reader, start + 12, end, *b"data", true, 0)
                {
                    return range;
                }
            } else if &head[..4] == b"FORM" && (&head[8..12] == b"AIFF" || &head[8..12] == b"AIFC")
            {
                if let Some(range) =
                    find_iff_chunk_payload(reader, start + 12, end, *b"SSND", false, 8)
                {
                    return range;
                }
            } else if &head[4..8] == b"ftyp" {
                if let Some(range) = find_mp4_mdat_payload(reader, start, end) {
                    return range;
                }
            } else if &head[..4] == b"fLaC" {
                if let Some(audio_start) = skip_flac_metadata_blocks(reader, start + 4, end) {
                    return (audio_start, end);
                }
            } else if &head[..4] == b"OggS"
                && let Some(audio_start) = skip_ogg_header_pages(reader, start, end, 2)
            {
                return (audio_start, end);
            }
        }
    }

    (start, end)
}

fn find_iff_chunk_payload<R: Read + Seek>(
    reader: &mut R,
    mut pos: u64,
    end: u64,
    target: [u8; 4],
    little_endian: bool,
    extra_skip: u64,
) -> Option<(u64, u64)> {
    for _ in 0..128 {
        if pos.saturating_add(8) > end {
            break;
        }
        reader.seek(SeekFrom::Start(pos)).ok()?;
        let mut hdr = [0u8; 8];
        reader.read_exact(&mut hdr).ok()?;
        let size = if little_endian {
            u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]))
        } else {
            u64::from(u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]))
        };
        let payload_start = pos + 8 + extra_skip;
        let chunk_end = (pos + 8 + size).min(end);
        if hdr[..4] == target && chunk_end > payload_start {
            return Some((payload_start, chunk_end));
        }
        let padded = size.saturating_add(size & 1);
        pos = pos.saturating_add(8).saturating_add(padded);
    }
    None
}

fn find_mp4_mdat_payload<R: Read + Seek>(
    reader: &mut R,
    mut pos: u64,
    end: u64,
) -> Option<(u64, u64)> {
    for _ in 0..128 {
        if pos.saturating_add(8) > end {
            break;
        }
        reader.seek(SeekFrom::Start(pos)).ok()?;
        let mut hdr = [0u8; 8];
        reader.read_exact(&mut hdr).ok()?;
        let size32 = u64::from(u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]));
        let (hdr_len, box_size) = if size32 == 1 {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).ok()?;
            (16u64, u64::from_be_bytes(ext))
        } else if size32 == 0 {
            (8u64, end.saturating_sub(pos))
        } else {
            (8u64, size32)
        };
        if box_size < hdr_len {
            break;
        }
        let payload_start = pos.saturating_add(hdr_len);
        let box_end = pos.saturating_add(box_size).min(end);
        if &hdr[4..8] == b"mdat" && box_end > payload_start {
            return Some((payload_start, box_end));
        }
        pos = box_end;
    }
    None
}

fn skip_flac_metadata_blocks<R: Read + Seek>(
    reader: &mut R,
    mut pos: u64,
    end: u64,
) -> Option<u64> {
    for _ in 0..64 {
        if pos.saturating_add(4) > end {
            return None;
        }
        reader.seek(SeekFrom::Start(pos)).ok()?;
        let mut hdr = [0u8; 4];
        reader.read_exact(&mut hdr).ok()?;
        let is_last = (hdr[0] & 0x80) != 0;
        let len = u64::from(u32::from_be_bytes([0, hdr[1], hdr[2], hdr[3]]));
        pos = pos.saturating_add(4).saturating_add(len);
        if is_last {
            return (pos < end).then_some(pos);
        }
    }
    None
}

fn skip_ogg_header_pages<R: Read + Seek>(
    reader: &mut R,
    mut pos: u64,
    end: u64,
    pages: usize,
) -> Option<u64> {
    for _ in 0..pages {
        if pos.saturating_add(27) > end {
            return None;
        }
        reader.seek(SeekFrom::Start(pos)).ok()?;
        let mut hdr = [0u8; 27];
        reader.read_exact(&mut hdr).ok()?;
        if &hdr[..4] != b"OggS" {
            return None;
        }
        let n_seg = usize::from(hdr[26]);
        let mut seg_table = vec![0u8; n_seg];
        reader.read_exact(&mut seg_table).ok()?;
        let body_len: u64 = seg_table.iter().map(|&b| u64::from(b)).sum();
        pos = pos
            .saturating_add(27)
            .saturating_add(n_seg as u64)
            .saturating_add(body_len);
    }
    (pos < end).then_some(pos)
}

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    capture_stdout: bool,
    cancel: &CancellationToken,
) -> Option<(ExitStatus, Vec<u8>)> {
    if cancel.is_cancelled() {
        return None;
    }

    let program = cmd.get_program().to_str()?;
    let args: Vec<&std::ffi::OsStr> = cmd.get_args().collect();
    let max_bytes = if capture_stdout {
        usize::try_from(MAX_FFMPEG_FRAME_BYTES).unwrap_or(usize::MAX)
    } else {
        0
    };
    let should_cancel = || cancel.is_cancelled();
    let out = broomie_platform::run_command_bounded_os_with_cancel(
        program,
        &args,
        &[],
        None,
        timeout,
        max_bytes,
        Some(&should_cancel),
    )
    .ok()?;
    let stdout_bytes = if capture_stdout {
        out.stdout
    } else {
        Vec::new()
    };
    Some((out.status, stdout_bytes))
}

fn ffmpeg_bin_is_available(ffmpeg_bin: &Path, cancel: &CancellationToken) -> bool {
    let mut cmd = Command::new(ffmpeg_bin);
    cmd.arg("-version");
    run_command_bounded(&mut cmd, FFMPEG_VERSION_TIMEOUT, false, cancel)
        .is_some_and(|(status, _)| status.success())
}

#[allow(dead_code)]
fn ffmpeg_is_available(cancel: &CancellationToken) -> bool {
    let Some(ffmpeg_bin) = broomie_platform::find_executable_in_enriched_path("ffmpeg") else {
        return false;
    };
    ffmpeg_bin_is_available(&ffmpeg_bin, cancel)
}

fn ffmpeg_input_arg(path: &Path) -> OsString {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let is_windows_drive_or_unc = raw.starts_with(r"\\")
        || (cfg!(windows)
            && raw.as_bytes().get(1) == Some(&b':')
            && raw.as_bytes().first().is_some_and(u8::is_ascii_alphabetic));
    if raw.contains(':') && !is_windows_drive_or_unc && !raw.starts_with("file:") {
        let mut arg = OsString::from("file:");
        arg.push(resolved.as_os_str());
        arg
    } else {
        resolved.into_os_string()
    }
}

fn probe_video_metadata(
    path: &Path,
    ffprobe_bin: Option<&Path>,
    cancel: &CancellationToken,
) -> (Option<u32>, Option<u32>, Option<f64>) {
    let Some(ffprobe_bin) = ffprobe_bin else {
        return (None, None, None);
    };
    let input_arg = ffmpeg_input_arg(path);
    let mut cmd = Command::new(ffprobe_bin);
    cmd.args([
        "-v",
        "error",
        "-select_streams",
        "v:0",
        "-show_entries",
        "stream=width,height:format=duration",
        "-of",
        "default=noprint_wrappers=1:nokey=0",
    ])
    .arg(input_arg);

    let Some((status, stdout)) =
        run_command_bounded(&mut cmd, FFMPEG_VERSION_TIMEOUT, true, cancel)
    else {
        return (None, None, None);
    };
    if !status.success() {
        return (None, None, None);
    }

    let text = String::from_utf8_lossy(&stdout);
    let mut width = None;
    let mut height = None;
    let mut duration = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("width=") {
            width = val.parse::<u32>().ok().filter(|&v| v > 0);
        } else if let Some(val) = trimmed.strip_prefix("height=") {
            height = val.parse::<u32>().ok().filter(|&v| v > 0);
        } else if let Some(val) = trimmed.strip_prefix("duration=") {
            duration = val
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v > 0.0);
        }
    }
    (width, height, duration)
}

fn video_probe_timestamps_secs(duration_secs: Option<f64>) -> Vec<f64> {
    if let Some(dur) = duration_secs
        && dur.is_finite()
        && dur > 0.5
    {
        let mut out = Vec::with_capacity(4);
        out.push(0.0);
        for frac in [0.10_f64, 0.50_f64, 0.80_f64] {
            let t = ((dur * frac) * 1000.0).round() / 1000.0;
            if t > 0.05 && out.iter().all(|&x| (x - t).abs() > 0.05) {
                out.push(t);
            }
        }
        return out;
    }
    vec![0.0, 1.0, 3.0, 5.0]
}

/// Builds a single-invocation `ffmpeg` `-vf` filtergraph expression selecting all `timestamps_secs`
/// via `select='...',scale=64:-1` for `image2pipe`.
#[must_use]
pub fn build_ffmpeg_multiframe_vf(timestamps_secs: &[f64]) -> String {
    let mut times: Vec<f64> = timestamps_secs
        .iter()
        .copied()
        .filter(|t| t.is_finite() && *t >= 0.0)
        .collect();
    times.sort_by(|a, b| a.total_cmp(b));
    if times.is_empty() {
        times.push(0.0);
    }

    let mut terms = Vec::with_capacity(times.len());
    let mut saw_zero = false;
    for t in times {
        if t < 0.01 {
            if !saw_zero {
                terms.push("eq(n,0)".to_string());
                saw_zero = true;
            }
        } else {
            terms.push(format!("gte(t,{t:.3})*(isnan(prev_t)+lt(prev_t,{t:.3}))"));
        }
    }
    if terms.is_empty() {
        terms.push("eq(n,0)".to_string());
    }
    format!("select='{}',scale=64:-1", terms.join("+"))
}

/// Splits concatenated PNG frames emitted by `ffmpeg -f image2pipe -vcodec png -` into individual
/// PNG byte slices.
#[must_use]
pub fn split_png_stream(stream: &[u8]) -> Vec<&[u8]> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    let mut frames = Vec::new();
    let mut pos = 0usize;

    while pos + 8 <= stream.len() && frames.len() < 16 {
        let Some(rel_sig) = stream[pos..].windows(8).position(|w| w == PNG_SIG) else {
            break;
        };
        let start = pos + rel_sig;
        let mut cursor = start + 8;
        let mut found_iend = false;

        while cursor + 12 <= stream.len() {
            let chunk_len = u32::from_be_bytes([
                stream[cursor],
                stream[cursor + 1],
                stream[cursor + 2],
                stream[cursor + 3],
            ]) as usize;
            let chunk_type = &stream[cursor + 4..cursor + 8];
            let Some(next_cursor) = cursor
                .checked_add(12)
                .and_then(|c| c.checked_add(chunk_len))
            else {
                break;
            };
            if next_cursor > stream.len() {
                break;
            }
            cursor = next_cursor;
            if chunk_type == b"IEND" {
                frames.push(&stream[start..cursor]);
                pos = cursor;
                found_iend = true;
                break;
            }
        }

        if !found_iend {
            break;
        }
    }
    frames
}

fn run_ffmpeg_frames_single_invocation(
    path: &Path,
    ffmpeg_bin: Option<&Path>,
    timestamps_secs: &[f64],
    cancel: &CancellationToken,
) -> Vec<Vec<u8>> {
    let Some(ffmpeg_bin) = ffmpeg_bin else {
        return Vec::new();
    };
    let input_arg = ffmpeg_input_arg(path);
    let vf = build_ffmpeg_multiframe_vf(timestamps_secs);
    let frame_cap = timestamps_secs.len().clamp(1, 8).to_string();
    let mut cmd = Command::new(ffmpeg_bin);
    cmd.args(["-threads", "1", "-v", "error", "-i"])
        .arg(input_arg)
        .args([
            "-threads",
            "1",
            "-frames:v",
            &frame_cap,
            "-vf",
            &vf,
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "-",
        ]);

    let Some((status, stdout)) = run_command_bounded(&mut cmd, FFMPEG_FRAME_TIMEOUT, true, cancel)
    else {
        return Vec::new();
    };
    if !status.success() || stdout.is_empty() {
        return Vec::new();
    }
    split_png_stream(&stdout)
        .into_iter()
        .map(ToOwned::to_owned)
        .collect()
}

fn extract_video_frame_dhash(
    path: &Path,
    ffmpeg_bin: Option<&Path>,
    ffprobe_bin: Option<&Path>,
    check_cloud_placeholder: bool,
    cancel: &CancellationToken,
) -> Option<(Option<u32>, Option<u32>, Option<u64>)> {
    if check_cloud_placeholder && broomie_platform::is_cloud_placeholder(path) {
        return None;
    }
    let (width, height, duration) = probe_video_metadata(path, ffprobe_bin, cancel);
    if cancel.is_cancelled() {
        return None;
    }
    let timestamps = video_probe_timestamps_secs(duration);
    let frames = run_ffmpeg_frames_single_invocation(path, ffmpeg_bin, &timestamps, cancel);
    let mut decoded_any_frame = false;

    for png_bytes in frames {
        if cancel.is_cancelled() {
            return None;
        }
        let mut reader = ImageReader::new(Cursor::new(&png_bytes));
        reader.set_format(ImageFormat::Png);
        reader.limits(strict_image_limits());
        let Ok(img) = reader.decode() else {
            continue;
        };
        decoded_any_frame = true;
        let (dhash, is_informative) = compute_dhash_and_entropy(&img);
        if is_informative && dhash != 0 && dhash != u64::MAX {
            return Some((width, height, Some(dhash)));
        }
    }

    decoded_any_frame.then_some((width, height, None))
}

fn cluster_dhash_items(
    items: Vec<MediaItem>,
    kind: MediaKind,
    max_hamming_distance: u32,
    cancel: &CancellationToken,
) -> Result<Vec<MediaDuplicateGroup>, AnalyzerError> {
    let items: Vec<MediaItem> = items.into_iter().filter(|i| i.dhash.is_some()).collect();
    if items.len() < 2 {
        return Ok(Vec::new());
    }

    let mut hash_to_node: HashMap<u64, usize> = HashMap::new();
    let mut unique_hashes: Vec<u64> = Vec::new();
    let mut items_by_node: Vec<Vec<MediaItem>> = Vec::new();
    for item in items {
        let Some(h) = item.dhash else {
            continue;
        };
        if let Some(&node_idx) = hash_to_node.get(&h) {
            items_by_node[node_idx].push(item);
        } else {
            let node_idx = unique_hashes.len();
            hash_to_node.insert(h, node_idx);
            unique_hashes.push(h);
            items_by_node.push(vec![item]);
        }
    }
    drop(hash_to_node);

    let n = unique_hashes.len();
    let mut dsu = DisjointSet::new(n);
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];

    if max_hamming_distance == 0 {
        // Exact matches are already grouped in `items_by_node`.
    } else if max_hamming_distance <= 3 {
        // 4x16-bit pigeonhole multi-index hashing: any pair with Hamming <= 3
        // MUST share at least one 16-bit band.
        let mut bands: [HashMap<u16, Vec<usize>>; 4] = Default::default();
        for (idx, &h) in unique_hashes.iter().enumerate() {
            for (b, map) in bands.iter_mut().enumerate() {
                let key = ((h >> (b * 16)) & 0xFFFF) as u16;
                map.entry(key).or_default().push(idx);
            }
        }
        let mut seen_stamp = vec![0usize; n];
        for (u, &ha) in unique_hashes.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            let stamp = u + 1;
            for (b, map) in bands.iter().enumerate() {
                let key = ((ha >> (b * 16)) & 0xFFFF) as u16;
                if let Some(bucket) = map.get(&key) {
                    for &v in bucket {
                        if v <= u || seen_stamp[v] == stamp {
                            continue;
                        }
                        seen_stamp[v] = stamp;
                        if hamming_distance(ha, unique_hashes[v]) <= max_hamming_distance {
                            dsu.union(u, v);
                            adj[u].push(v);
                            adj[v].push(u);
                        }
                    }
                }
            }
        }
    } else {
        // BK-Tree exact Hamming-ball query for `max_hamming_distance > 3`.
        let mut tree = BkTree::new();
        for (idx, &h) in unique_hashes.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            tree.insert(h, idx);
        }
        for (u, &ha) in unique_hashes.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            for v in tree.query_within(ha, max_hamming_distance) {
                if v <= u {
                    continue;
                }
                dsu.union(u, v);
                adj[u].push(v);
                adj[v].push(u);
            }
        }
    }

    let mut components: HashMap<usize, Vec<usize>> = HashMap::new();
    for idx in 0..n {
        let root = dsu.find(idx);
        components.entry(root).or_default().push(idx);
    }

    let mut assigned = vec![false; n];
    let mut groups = Vec::new();
    for (_, mut comp) in components {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        if comp.len() == 1 {
            let node = comp[0];
            let members = std::mem::take(&mut items_by_node[node]);
            if members.len() >= 2 {
                groups.push(finalize_dhash_group(kind, members, 0));
            }
            continue;
        }

        let comp_len = comp.len();
        let is_clique = comp.iter().all(|&u| adj[u].len() + 1 == comp_len);
        if is_clique {
            let mut observed_max = 0u32;
            for (i, &u) in comp.iter().enumerate() {
                for &v in &comp[(i + 1)..] {
                    observed_max =
                        observed_max.max(hamming_distance(unique_hashes[u], unique_hashes[v]));
                }
            }
            let mut members = Vec::new();
            for u in comp {
                members.append(&mut items_by_node[u]);
            }
            if members.len() >= 2 {
                groups.push(finalize_dhash_group(kind, members, observed_max));
            }
            continue;
        }

        // Medoid-seeded complete-linkage: prevents `A~B~...~Z` single-linkage chaining
        // by verifying every candidate against all existing cluster members.
        comp.sort_by(|&a, &b| {
            adj[b]
                .len()
                .cmp(&adj[a].len())
                .then_with(|| items_by_node[b].len().cmp(&items_by_node[a].len()))
                .then_with(|| unique_hashes[a].cmp(&unique_hashes[b]))
        });

        for &seed in &comp {
            if assigned[seed] {
                continue;
            }
            assigned[seed] = true;
            let mut cluster_nodes = vec![seed];
            let mut neighbors: Vec<usize> = adj[seed]
                .iter()
                .copied()
                .filter(|&v| !assigned[v])
                .collect();
            neighbors.sort_by(|&a, &b| {
                hamming_distance(unique_hashes[seed], unique_hashes[a])
                    .cmp(&hamming_distance(unique_hashes[seed], unique_hashes[b]))
                    .then_with(|| unique_hashes[a].cmp(&unique_hashes[b]))
            });

            for cand in neighbors {
                if cluster_nodes.iter().all(|&m| {
                    hamming_distance(unique_hashes[m], unique_hashes[cand]) <= max_hamming_distance
                }) {
                    assigned[cand] = true;
                    cluster_nodes.push(cand);
                }
            }

            let mut observed_max = 0u32;
            for (i, &u) in cluster_nodes.iter().enumerate() {
                for &v in &cluster_nodes[(i + 1)..] {
                    observed_max =
                        observed_max.max(hamming_distance(unique_hashes[u], unique_hashes[v]));
                }
            }
            let mut members = Vec::new();
            for u in cluster_nodes {
                members.append(&mut items_by_node[u]);
            }
            if members.len() >= 2 {
                groups.push(finalize_dhash_group(kind, members, observed_max));
            }
        }
    }

    Ok(groups)
}

fn finalize_dhash_group(
    kind: MediaKind,
    mut members: Vec<MediaItem>,
    observed_max: u32,
) -> MediaDuplicateGroup {
    rank_visual_items(&mut members);
    if let Some(first) = members.first_mut() {
        first.is_recommended_keep = true;
    }
    let wasted_bytes = members[1..]
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let prefix = if kind == MediaKind::Video {
        "video:dhash"
    } else {
        "dhash"
    };
    let rep_hash = members[0].dhash.unwrap_or(0);
    MediaDuplicateGroup {
        kind,
        group_key: format!("{prefix}:{rep_hash:016x}"),
        max_hamming_distance: observed_max,
        items: members,
        wasted_bytes,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn cluster_audio_items(
    items: Vec<MediaItem>,
    max_hamming_distance: u32,
    cancel: &CancellationToken,
) -> Result<Vec<MediaDuplicateGroup>, AnalyzerError> {
    cluster_audio_items_with_kinds(
        items.into_iter().map(|item| (item, None)).collect(),
        max_hamming_distance,
        cancel,
    )
}

fn cluster_audio_items_with_kinds(
    items: Vec<(MediaItem, Option<AudioFingerprintKind>)>,
    max_hamming_distance: u32,
    cancel: &CancellationToken,
) -> Result<Vec<MediaDuplicateGroup>, AnalyzerError> {
    let mut by_key: BTreeMap<String, Vec<(MediaItem, Option<AudioFingerprintKind>)>> =
        BTreeMap::new();
    let mut leftovers: Vec<(MediaItem, Option<AudioFingerprintKind>)> = Vec::new();
    for (item, fp_kind) in items {
        if item.duration_ms.is_some()
            && let Some(ref key) = item.audio_key
        {
            by_key.entry(key.clone()).or_default().push((item, fp_kind));
        } else {
            leftovers.push((item, fp_kind));
        }
    }

    let mut groups = Vec::new();
    for (key, mut bucket) in by_key {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        if bucket.len() < 2 {
            leftovers.append(&mut bucket);
            continue;
        }

        bucket.sort_by(|a, b| {
            a.0.duration_ms
                .cmp(&b.0.duration_ms)
                .then_with(|| a.0.path.cmp(&b.0.path))
        });

        while bucket.len() >= 2 {
            let mut best_start = 0usize;
            let mut best_end = 0usize;
            let mut best_span = u64::MAX;
            let mut end = 0usize;

            for start in 0..bucket.len() {
                let Some(start_dur) = bucket[start].0.duration_ms else {
                    continue;
                };
                if end < start {
                    end = start;
                }
                while end < bucket.len()
                    && bucket[end]
                        .0
                        .duration_ms
                        .is_some_and(|d| d.saturating_sub(start_dur) <= AUDIO_DURATION_TOLERANCE_MS)
                {
                    end += 1;
                }
                let count = end - start;
                if count >= 2 {
                    let span = bucket[end - 1]
                        .0
                        .duration_ms
                        .unwrap_or(start_dur)
                        .saturating_sub(start_dur);
                    let best_count = best_end.saturating_sub(best_start);
                    if count > best_count || (count == best_count && span < best_span) {
                        best_start = start;
                        best_end = end;
                        best_span = span;
                    }
                }
            }

            if best_end.saturating_sub(best_start) < 2 {
                break;
            }

            let mut members: Vec<MediaItem> =
                bucket.drain(best_start..best_end).map(|(m, _)| m).collect();
            rank_audio_items(&mut members);
            if let Some(first) = members.first_mut() {
                first.is_recommended_keep = true;
            }
            let wasted_bytes = members[1..]
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            groups.push(MediaDuplicateGroup {
                kind: MediaKind::Audio,
                group_key: format!("audio:{key}"),
                max_hamming_distance: 0,
                items: members,
                wasted_bytes,
            });
        }

        leftovers.append(&mut bucket);
    }

    // Perceptual audio fingerprint fallback for stripped-tag or re-tagged tracks.
    let fp_items: Vec<(MediaItem, Option<AudioFingerprintKind>)> = leftovers
        .into_iter()
        .filter(|(i, _)| i.acoustic_fp.or(i.dhash).is_some())
        .collect();
    if fp_items.len() >= 2 {
        let n = fp_items.len();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut maybe_link = |u: usize, v: usize| {
            if !fp_kinds_compatible(fp_items[u].1, fp_items[v].1) {
                return;
            }
            if let (Some(da), Some(db)) = (fp_items[u].0.duration_ms, fp_items[v].0.duration_ms)
                && da.abs_diff(db) > AUDIO_DURATION_TOLERANCE_MS
            {
                return;
            }
            adj[u].push(v);
            adj[v].push(u);
        };

        if max_hamming_distance == 0 {
            let mut exact_buckets: HashMap<u64, Vec<usize>> = HashMap::new();
            for (idx, (item, _)) in fp_items.iter().enumerate() {
                if let Some(h) = item.acoustic_fp.or(item.dhash) {
                    exact_buckets.entry(h).or_default().push(idx);
                }
            }
            for bucket in exact_buckets.values() {
                if cancel.is_cancelled() {
                    return Err(AnalyzerError::Cancelled);
                }
                for (a_pos, &u) in bucket.iter().enumerate() {
                    for &v in &bucket[(a_pos + 1)..] {
                        maybe_link(u, v);
                    }
                }
            }
        } else if max_hamming_distance <= 3 {
            // 4x16-bit pigeonhole multi-index hashing: any pair with Hamming <= 3
            // MUST share at least one 16-bit band.
            let mut bands: [HashMap<u16, Vec<usize>>; 4] = Default::default();
            for (idx, (item, _)) in fp_items.iter().enumerate() {
                let Some(h) = item.acoustic_fp.or(item.dhash) else {
                    continue;
                };
                for (b, map) in bands.iter_mut().enumerate() {
                    let key = ((h >> (b * 16)) & 0xFFFF) as u16;
                    map.entry(key).or_default().push(idx);
                }
            }
            let mut seen_stamp = vec![0usize; n];
            for (u, (item_u, _)) in fp_items.iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(AnalyzerError::Cancelled);
                }
                let Some(ha) = item_u.acoustic_fp.or(item_u.dhash) else {
                    continue;
                };
                let stamp = u + 1;
                for (b, map) in bands.iter().enumerate() {
                    let key = ((ha >> (b * 16)) & 0xFFFF) as u16;
                    if let Some(bucket) = map.get(&key) {
                        for &v in bucket {
                            if v <= u || seen_stamp[v] == stamp {
                                continue;
                            }
                            seen_stamp[v] = stamp;
                            let Some(hb) = fp_items[v].0.acoustic_fp.or(fp_items[v].0.dhash) else {
                                continue;
                            };
                            if hamming_distance(ha, hb) <= max_hamming_distance {
                                maybe_link(u, v);
                            }
                        }
                    }
                }
            }
        } else {
            // BK-Tree exact Hamming-ball query for `max_hamming_distance > 3`.
            let mut tree = BkTree::new();
            for (idx, (item, _)) in fp_items.iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(AnalyzerError::Cancelled);
                }
                if let Some(h) = item.acoustic_fp.or(item.dhash) {
                    tree.insert(h, idx);
                }
            }
            for (u, (item_u, _)) in fp_items.iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(AnalyzerError::Cancelled);
                }
                let Some(ha) = item_u.acoustic_fp.or(item_u.dhash) else {
                    continue;
                };
                for v in tree.query_within(ha, max_hamming_distance) {
                    if v > u {
                        maybe_link(u, v);
                    }
                }
            }
        }

        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| {
            adj[b]
                .len()
                .cmp(&adj[a].len())
                .then_with(|| fp_items[a].0.path.cmp(&fp_items[b].0.path))
        });

        let mut assigned = vec![false; n];
        let mut slots: Vec<Option<(MediaItem, Option<AudioFingerprintKind>)>> =
            fp_items.into_iter().map(Some).collect();

        for seed in order {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            if assigned[seed] || adj[seed].is_empty() {
                continue;
            }
            assigned[seed] = true;
            let mut cluster = vec![seed];
            let mut neighbors: Vec<usize> = adj[seed]
                .iter()
                .copied()
                .filter(|&v| !assigned[v])
                .collect();
            let seed_hash = slots[seed]
                .as_ref()
                .and_then(|(m, _)| m.acoustic_fp.or(m.dhash))
                .unwrap_or(0);
            neighbors.sort_by(|&a, &b| {
                let ha = slots[a]
                    .as_ref()
                    .and_then(|(m, _)| m.acoustic_fp.or(m.dhash))
                    .unwrap_or(0);
                let hb = slots[b]
                    .as_ref()
                    .and_then(|(m, _)| m.acoustic_fp.or(m.dhash))
                    .unwrap_or(0);
                hamming_distance(seed_hash, ha)
                    .cmp(&hamming_distance(seed_hash, hb))
                    .then_with(|| a.cmp(&b))
            });

            for cand in neighbors {
                let Some((cand_item, cand_kind)) = slots[cand].as_ref() else {
                    continue;
                };
                let cand_hash = cand_item.acoustic_fp.or(cand_item.dhash).unwrap_or(0);
                let cand_dur = cand_item.duration_ms;
                let all_compatible = cluster.iter().all(|&m| {
                    let Some((m_item, m_kind)) = slots[m].as_ref() else {
                        return false;
                    };
                    if !fp_kinds_compatible(*m_kind, *cand_kind) {
                        return false;
                    }
                    let Some(m_hash) = m_item.acoustic_fp.or(m_item.dhash) else {
                        return false;
                    };
                    if hamming_distance(m_hash, cand_hash) > max_hamming_distance {
                        return false;
                    }
                    if let (Some(da), Some(db)) = (m_item.duration_ms, cand_dur)
                        && da.abs_diff(db) > AUDIO_DURATION_TOLERANCE_MS
                    {
                        return false;
                    }
                    true
                });
                if all_compatible {
                    assigned[cand] = true;
                    cluster.push(cand);
                }
            }

            if cluster.len() < 2 {
                continue;
            }

            let mut observed_max = 0u32;
            for (i, &u) in cluster.iter().enumerate() {
                let hu = slots[u]
                    .as_ref()
                    .and_then(|(m, _)| m.acoustic_fp.or(m.dhash))
                    .unwrap_or(0);
                for &v in &cluster[(i + 1)..] {
                    let hv = slots[v]
                        .as_ref()
                        .and_then(|(m, _)| m.acoustic_fp.or(m.dhash))
                        .unwrap_or(0);
                    observed_max = observed_max.max(hamming_distance(hu, hv));
                }
            }

            let mut members = Vec::with_capacity(cluster.len());
            for idx in cluster {
                if let Some((item, _)) = slots[idx].take() {
                    members.push(item);
                }
            }
            rank_audio_items(&mut members);
            if let Some(first) = members.first_mut() {
                first.is_recommended_keep = true;
            }
            let wasted_bytes = members[1..]
                .iter()
                .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            let rep_fp = members[0].acoustic_fp.or(members[0].dhash).unwrap_or(0);
            groups.push(MediaDuplicateGroup {
                kind: MediaKind::Audio,
                group_key: format!("audio:fp:{rep_fp:016x}"),
                max_hamming_distance: observed_max,
                items: members,
                wasted_bytes,
            });
        }
    }

    Ok(groups)
}

fn rank_visual_items(items: &mut [MediaItem]) {
    items.sort_by(|a, b| {
        let pixels_a =
            u64::from(a.width.unwrap_or(0)).saturating_mul(u64::from(a.height.unwrap_or(0)));
        let pixels_b =
            u64::from(b.width.unwrap_or(0)).saturating_mul(u64::from(b.height.unwrap_or(0)));
        pixels_b
            .cmp(&pixels_a)
            .then_with(|| b.is_lossless.cmp(&a.is_lossless))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
}

fn rank_audio_items(items: &mut [MediaItem]) {
    items.sort_by(|a, b| {
        b.is_lossless
            .cmp(&a.is_lossless)
            .then_with(|| b.bitrate.unwrap_or(0).cmp(&a.bitrate.unwrap_or(0)))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
}

fn is_raw_or_lossless_media(item: &MediaItem) -> bool {
    if item.is_lossless {
        return true;
    }
    item.path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "dng" | "cr2" | "cr3" | "nef" | "arw" | "orf" | "rw2" | "raf" | "raw"
            )
        })
}

/// Computes human-readable [`MediaDiffBadge`] indicators highlighting why `item` is superior to
/// `reference` (e.g., `+4.2 MP`, `RAW/Lossless`, `2.5× larger`, `Earlier EXIF`, `Higher Bitrate`).
#[must_use]
pub fn compute_media_diff_badges(item: &MediaItem, reference: &MediaItem) -> Vec<MediaDiffBadge> {
    let mut badges = Vec::new();

    let px_item =
        u64::from(item.width.unwrap_or(0)).saturating_mul(u64::from(item.height.unwrap_or(0)));
    let px_ref = u64::from(reference.width.unwrap_or(0))
        .saturating_mul(u64::from(reference.height.unwrap_or(0)));
    if px_item > px_ref && px_ref > 0 {
        let delta = px_item - px_ref;
        let mp_tenths = ((delta as f64 / 1_000_000.0) * 10.0).round().max(1.0) as u64;
        badges.push(MediaDiffBadge::HigherResolution {
            label: format!("+{}.{} MP", mp_tenths / 10, mp_tenths % 10),
            delta_pixels: delta,
        });
    }

    if is_raw_or_lossless_media(item) && !is_raw_or_lossless_media(reference) {
        badges.push(MediaDiffBadge::RawOrLossless {
            label: "RAW/Lossless".to_string(),
        });
    }

    if item.size_bytes > reference.size_bytes && reference.size_bytes > 0 {
        let ratio = item.size_bytes as f64 / reference.size_bytes as f64;
        if ratio >= 1.15 {
            let ratio_tenths = (ratio * 10.0).round().max(12.0) as u32;
            badges.push(MediaDiffBadge::LargerFile {
                label: format!("{}.{}× larger", ratio_tenths / 10, ratio_tenths % 10),
                ratio_tenths,
            });
        }
    }

    if let (Some(t_item), Some(t_ref)) = (item.exif_taken_at, reference.exif_taken_at)
        && t_item < t_ref
    {
        badges.push(MediaDiffBadge::EarlierExif {
            label: "Earlier EXIF".to_string(),
        });
    }

    if let (Some(br_item), Some(br_ref)) = (item.bitrate, reference.bitrate)
        && br_item > br_ref
    {
        badges.push(MediaDiffBadge::HigherBitrate {
            label: "Higher Bitrate".to_string(),
            delta_kbps: br_item - br_ref,
        });
    }

    badges
}

/// Computes per-item [`MediaDiffBadge`] vectors aligned with `group.items`.
///
/// The primary keeper (`items[0]`) is compared against `items[1]` so users immediately see why
/// it was chosen; secondary items are compared against `items[0]` in case any copy beats the
/// primary on a secondary axis (e.g. `Earlier EXIF` or `2.0× larger`).
#[must_use]
pub fn compute_group_media_diff_badges(group: &MediaDuplicateGroup) -> Vec<Vec<MediaDiffBadge>> {
    if group.items.len() < 2 {
        return vec![Vec::new(); group.items.len()];
    }
    let mut out = Vec::with_capacity(group.items.len());
    out.push(compute_media_diff_badges(&group.items[0], &group.items[1]));
    for item in &group.items[1..] {
        out.push(compute_media_diff_badges(item, &group.items[0]));
    }
    out
}

/// Returns the folder-tier priority rank for `path` (lower value = higher priority to keep).
///
/// Default order: `Archive/Pictures/Photos > Documents > Desktop > [Other] > Downloads > Temp`.
#[must_use]
pub fn media_path_priority_rank(path: &Path, custom_priority: Option<&[String]>) -> usize {
    let parent_components: Vec<String> = path
        .parent()
        .into_iter()
        .flat_map(|p| p.components())
        .filter_map(|c| c.as_os_str().to_str())
        .map(str::to_ascii_lowercase)
        .collect();

    if let Some(custom) = custom_priority
        && !custom.is_empty()
    {
        for comp in parent_components.iter().rev() {
            if let Some(idx) = custom
                .iter()
                .position(|pat| comp == &pat.to_ascii_lowercase())
            {
                return idx;
            }
        }
        return custom.len();
    }

    for comp in parent_components.iter().rev() {
        match comp.as_str() {
            "archive" | "pictures" | "photos" => return 0,
            "documents" => return 1,
            "desktop" => return 2,
            "downloads" => return 4,
            "temp" | "tmp" => return 5,
            _ => {}
        }
    }
    3
}

fn item_modified_timestamp_nanos(item: &MediaItem) -> i128 {
    if let Some(dt) = item.exif_taken_at {
        return i128::from(dt.timestamp()).saturating_mul(1_000_000_000)
            + i128::from(dt.timestamp_subsec_nanos());
    }
    if let Ok(meta) = std::fs::metadata(&item.path)
        && let Ok(mod_time) = meta.modified()
    {
        return match mod_time.duration_since(UNIX_EPOCH) {
            Ok(d) => i128::try_from(d.as_nanos()).unwrap_or(i128::MAX),
            Err(e) => -i128::try_from(e.duration().as_nanos()).unwrap_or(i128::MAX),
        };
    }
    0
}

/// Explicitly selects perceptual duplicate items for removal according to `strategy`, strictly
/// preserving at least one keeper per group (never empties a group).
///
/// Perceptual `Media` mode NEVER auto-selects duplicates on scan; call this only in response
/// to an explicit user `"Select Similars"` action.
#[must_use]
pub fn select_media_similars(
    groups: &[MediaDuplicateGroup],
    strategy: SmartSelectStrategy,
    custom_path_priority: Option<&[String]>,
) -> Vec<PathBuf> {
    let mut selected = Vec::new();
    for group in groups {
        if group.items.len() < 2 {
            continue;
        }
        let keeper_idx = match strategy {
            SmartSelectStrategy::LowestResolution => group
                .items
                .iter()
                .enumerate()
                .max_by(|(_, a), (_, b)| {
                    let pa = u64::from(a.width.unwrap_or(0))
                        .saturating_mul(u64::from(a.height.unwrap_or(0)));
                    let pb = u64::from(b.width.unwrap_or(0))
                        .saturating_mul(u64::from(b.height.unwrap_or(0)));
                    pa.cmp(&pb)
                        .then_with(|| a.is_lossless.cmp(&b.is_lossless))
                        .then_with(|| a.size_bytes.cmp(&b.size_bytes))
                        .then_with(|| b.path.cmp(&a.path))
                })
                .map_or(0, |(idx, _)| idx),
            SmartSelectStrategy::SmallestSize => group
                .items
                .iter()
                .enumerate()
                .max_by(|(_, a), (_, b)| {
                    a.size_bytes
                        .cmp(&b.size_bytes)
                        .then_with(|| a.is_lossless.cmp(&b.is_lossless))
                        .then_with(|| b.path.cmp(&a.path))
                })
                .map_or(0, |(idx, _)| idx),
            SmartSelectStrategy::OldestModified => group
                .items
                .iter()
                .enumerate()
                .max_by(|(_, a), (_, b)| {
                    item_modified_timestamp_nanos(a)
                        .cmp(&item_modified_timestamp_nanos(b))
                        .then_with(|| a.is_recommended_keep.cmp(&b.is_recommended_keep))
                        .then_with(|| b.path.cmp(&a.path))
                })
                .map_or(0, |(idx, _)| idx),
            SmartSelectStrategy::NewestModified => group
                .items
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    item_modified_timestamp_nanos(a)
                        .cmp(&item_modified_timestamp_nanos(b))
                        .then_with(|| b.is_recommended_keep.cmp(&a.is_recommended_keep))
                        .then_with(|| a.path.cmp(&b.path))
                })
                .map_or(0, |(idx, _)| idx),
            SmartSelectStrategy::PathPriority => group
                .items
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    media_path_priority_rank(&a.path, custom_path_priority)
                        .cmp(&media_path_priority_rank(&b.path, custom_path_priority))
                        .then_with(|| b.is_recommended_keep.cmp(&a.is_recommended_keep))
                        .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                        .then_with(|| a.path.cmp(&b.path))
                })
                .map_or(0, |(idx, _)| idx),
        };

        for (idx, item) in group.items.iter().enumerate() {
            if idx != keeper_idx {
                selected.push(item.path.clone());
            }
        }
    }
    selected
}

fn classify_media_path(path: &Path) -> Option<(MediaKind, bool)> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;

    match ext.as_str() {
        "png" | "tiff" | "tif" | "bmp" => Some((MediaKind::Image, true)),
        "jpg" | "jpeg" | "webp" | "gif" => Some((MediaKind::Image, false)),
        "flac" | "wav" | "aiff" | "aif" | "alac" => Some((MediaKind::Audio, true)),
        "mp3" | "m4a" | "aac" | "ogg" | "opus" | "wma" => Some((MediaKind::Audio, false)),
        "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v" => Some((MediaKind::Video, false)),
        _ => None,
    }
}

fn normalize_tag_text(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn mtime_secs(meta: &Metadata) -> i64 {
    let Ok(modified) = meta.modified() else {
        return 0;
    };
    match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(err) => {
            let secs = err.duration().as_secs();
            -i64::try_from(secs).unwrap_or(i64::MAX)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    fn make_atom(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(fourcc);
        out.extend_from_slice(payload);
        out
    }

    fn make_minimal_alac_m4a(artist: &str, title: &str) -> Vec<u8> {
        fn ilst_text_atom(fourcc: &[u8; 4], text: &str) -> Vec<u8> {
            let mut data_payload = Vec::new();
            data_payload.extend_from_slice(&1u32.to_be_bytes()); // UTF-8
            data_payload.extend_from_slice(&0u32.to_be_bytes()); // locale
            data_payload.extend_from_slice(text.as_bytes());
            let data_atom = make_atom(b"data", &data_payload);
            make_atom(fourcc, &data_atom)
        }

        // ftyp
        let mut ftyp_payload = Vec::new();
        ftyp_payload.extend_from_slice(b"M4A ");
        ftyp_payload.extend_from_slice(&0u32.to_be_bytes());
        ftyp_payload.extend_from_slice(b"M4A isom");
        let ftyp = make_atom(b"ftyp", &ftyp_payload);

        // mdhd (v0, 24 bytes payload: version/flags(4) + ctime(4) + mtime(4) + timescale(4) + duration(4) + lang/qual(4))
        let mut mdhd_payload = Vec::new();
        mdhd_payload.extend_from_slice(&0u32.to_be_bytes());
        mdhd_payload.extend_from_slice(&0u32.to_be_bytes());
        mdhd_payload.extend_from_slice(&0u32.to_be_bytes());
        mdhd_payload.extend_from_slice(&44_100u32.to_be_bytes());
        mdhd_payload.extend_from_slice(&88_200u32.to_be_bytes()); // 2 seconds
        mdhd_payload.extend_from_slice(&0u32.to_be_bytes());
        let mdhd = make_atom(b"mdhd", &mdhd_payload);

        // hdlr ("soun")
        let mut hdlr_payload = vec![0u8; 8];
        hdlr_payload.extend_from_slice(b"soun");
        hdlr_payload.extend_from_slice(&[0u8; 12]);
        let hdlr = make_atom(b"hdlr", &hdlr_payload);

        // inner `alac` atom (28 bytes payload => 36 bytes total)
        let mut inner_alac_payload = Vec::new();
        inner_alac_payload.extend_from_slice(&0u32.to_be_bytes()); // version/flags
        inner_alac_payload.extend_from_slice(&4096u32.to_be_bytes()); // samples per frame
        inner_alac_payload.push(0); // compatible version
        inner_alac_payload.push(16); // sample size
        inner_alac_payload.extend_from_slice(&[40, 10, 14]); // rice params
        inner_alac_payload.push(2); // channels
        inner_alac_payload.extend_from_slice(&255u16.to_be_bytes()); // max run
        inner_alac_payload.extend_from_slice(&0u32.to_be_bytes()); // max frame bytes
        inner_alac_payload.extend_from_slice(&900_000u32.to_be_bytes()); // avg bitrate bps
        inner_alac_payload.extend_from_slice(&44_100u32.to_be_bytes()); // sample rate
        let inner_alac = make_atom(b"alac", &inner_alac_payload);

        // outer `alac` sample entry (28 bytes AudioSampleEntry header + 36 bytes inner_alac = 64 payload => 72 total)
        let mut alac_entry_payload = Vec::new();
        alac_entry_payload.extend_from_slice(&[0u8; 6]); // reserved
        alac_entry_payload.extend_from_slice(&1u16.to_be_bytes()); // data ref index
        alac_entry_payload.extend_from_slice(&0u16.to_be_bytes()); // version 0
        alac_entry_payload.extend_from_slice(&[0u8; 6]); // revision/vendor
        alac_entry_payload.extend_from_slice(&2u16.to_be_bytes()); // channels
        alac_entry_payload.extend_from_slice(&16u16.to_be_bytes()); // sample size
        alac_entry_payload.extend_from_slice(&[0u8; 4]); // compression/pkt size
        alac_entry_payload.extend_from_slice(&(44_100u32 << 16).to_be_bytes()); // sample rate 16.16
        alac_entry_payload.extend_from_slice(&inner_alac);
        let alac_entry = make_atom(b"alac", &alac_entry_payload);

        // stsd (4 bytes version/flags + 4 bytes num_entries + 72 bytes alac_entry = 80 bytes payload)
        let mut stsd_payload = Vec::new();
        stsd_payload.extend_from_slice(&0u32.to_be_bytes());
        stsd_payload.extend_from_slice(&1u32.to_be_bytes());
        stsd_payload.extend_from_slice(&alac_entry);
        let stsd = make_atom(b"stsd", &stsd_payload);

        let stbl = make_atom(b"stbl", &stsd);
        let minf = make_atom(b"minf", &stbl);
        let mut mdia_payload = Vec::new();
        mdia_payload.extend_from_slice(&mdhd);
        mdia_payload.extend_from_slice(&hdlr);
        mdia_payload.extend_from_slice(&minf);
        let mdia = make_atom(b"mdia", &mdia_payload);
        let trak = make_atom(b"trak", &mdia);

        // udta -> meta -> ilst
        let mut ilst_payload = Vec::new();
        ilst_payload.extend_from_slice(&ilst_text_atom(b"\xa9ART", artist));
        ilst_payload.extend_from_slice(&ilst_text_atom(b"\xa9nam", title));
        let ilst = make_atom(b"ilst", &ilst_payload);
        let mut meta_payload = vec![0u8; 4]; // full-box version/flags
        meta_payload.extend_from_slice(&ilst);
        let meta = make_atom(b"meta", &meta_payload);
        let udta = make_atom(b"udta", &meta);

        let mut moov_payload = Vec::new();
        moov_payload.extend_from_slice(&trak);
        moov_payload.extend_from_slice(&udta);
        let moov = make_atom(b"moov", &moov_payload);

        let mut file_bytes = Vec::new();
        file_bytes.extend_from_slice(&ftyp);
        file_bytes.extend_from_slice(&moov);
        file_bytes.extend_from_slice(&make_atom(b"mdat", &[0u8; 64]));
        file_bytes
    }

    #[test]
    fn ffmpeg_input_arg_guards_colon_paths() {
        let arg = ffmpeg_input_arg(Path::new("foo:bar.mp4"));
        assert_eq!(arg.to_string_lossy(), "file:foo:bar.mp4");

        let plain = ffmpeg_input_arg(Path::new("plain_clip.mp4"));
        assert_eq!(plain.to_string_lossy(), "plain_clip.mp4");
    }

    #[test]
    fn run_command_bounded_kills_on_timeout_and_cancellation() {
        #[cfg(unix)]
        {
            let cancel = CancellationToken::new();
            let start = std::time::Instant::now();
            let mut cmd = Command::new("sleep");
            cmd.arg("10");
            let res = run_command_bounded(&mut cmd, Duration::from_millis(60), false, &cancel);
            assert!(res.is_none());
            assert!(start.elapsed() < Duration::from_secs(5));

            let precancelled = CancellationToken::new();
            precancelled.cancel();
            let mut cmd2 = Command::new("sleep");
            cmd2.arg("10");
            assert!(
                run_command_bounded(&mut cmd2, Duration::from_secs(5), false, &precancelled)
                    .is_none()
            );
        }
    }

    #[test]
    fn decode_audio_metadata_requires_artist_or_album_and_detects_alac_lossless() {
        let tmp = tempdir().unwrap();

        // ALAC .m4a should be detected as lossless with artist|title key.
        let alac_path = tmp.path().join("track.m4a");
        {
            let mut f = std::fs::File::create(&alac_path).unwrap();
            f.write_all(&make_minimal_alac_m4a("Example Band", "Lossless Song"))
                .unwrap();
        }
        let cancel = CancellationToken::new();
        let alac_meta = decode_audio_metadata(&alac_path, false, None, true, &cancel).unwrap();
        assert!(alac_meta.is_lossless, "ALAC .m4a must be marked lossless");
        assert_eq!(
            alac_meta.audio_key.as_deref(),
            Some("example band|lossless song")
        );
        assert_eq!(alac_meta.bitrate, Some(900));
        assert_eq!(alac_meta.duration_ms, Some(2000));
    }

    #[test]
    fn cluster_dhash_multi_index_and_anti_single_linkage() {
        let cancel = CancellationToken::new();
        let mk_img = |name: &str, dhash: u64| MediaItem {
            path: PathBuf::from(name),
            kind: MediaKind::Image,
            size_bytes: 1000,
            width: Some(100),
            height: Some(100),
            bitrate: None,
            duration_ms: None,
            is_lossless: false,
            dhash: Some(dhash),
            audio_key: None,
            is_recommended_keep: false,
            exif_taken_at: None,
            acoustic_fp: None,
        };

        // 1. Multi-index hashing (max_hamming = 3): 1 bit flipped in 3 different 16-bit bands
        //    leaves band 3 identical -> MUST match.
        let base = 0x1234_5678_9ABC_DEF0u64;
        let near = base ^ (1u64 << 1) ^ (1u64 << 18) ^ (1u64 << 35);
        let mih_groups = cluster_dhash_items(
            vec![mk_img("a.png", base), mk_img("b.png", near)],
            MediaKind::Image,
            3,
            &cancel,
        )
        .unwrap();
        assert_eq!(mih_groups.len(), 1);
        assert_eq!(mih_groups[0].max_hamming_distance, 3);

        // 2. Anti-single-linkage chain: A ~ B ~ C ~ D where consecutive Hamming == 2,
        //    but dist(A, C) == 4 and dist(A, D) == 6. No group may exceed diameter 2!
        let h_a = 0b0000_0000u64;
        let h_b = 0b0000_0011u64;
        let h_c = 0b0000_1111u64;
        let h_d = 0b0011_1111u64;
        let chain_groups = cluster_dhash_items(
            vec![
                mk_img("a.png", h_a),
                mk_img("b.png", h_b),
                mk_img("c.png", h_c),
                mk_img("d.png", h_d),
            ],
            MediaKind::Image,
            2,
            &cancel,
        )
        .unwrap();
        assert!(!chain_groups.is_empty());
        for g in &chain_groups {
            assert!(
                g.max_hamming_distance <= 2,
                "single-linkage chaining violated diameter bound: {g:?}"
            );
            for i in 0..g.items.len() {
                for j in (i + 1)..g.items.len() {
                    assert!(
                        hamming_distance(g.items[i].dhash.unwrap(), g.items[j].dhash.unwrap()) <= 2
                    );
                }
            }
        }
    }

    #[test]
    fn cluster_audio_anti_chaining_and_never_matches_none_durations() {
        let cancel = CancellationToken::new();
        let mk_audio = |name: &str, dur: Option<u64>| MediaItem {
            path: PathBuf::from(name),
            kind: MediaKind::Audio,
            size_bytes: 5000,
            width: None,
            height: None,
            bitrate: Some(320),
            duration_ms: dur,
            is_lossless: false,
            dhash: None,
            audio_key: Some("artist|song".to_string()),
            is_recommended_keep: false,
            exif_taken_at: None,
            acoustic_fp: None,
        };

        // None durations must NEVER match each other.
        let none_groups = cluster_audio_items(
            vec![mk_audio("n1.mp3", None), mk_audio("n2.mp3", None)],
            6,
            &cancel,
        )
        .unwrap();
        assert!(none_groups.is_empty());

        // Chained durations 10s, 11.8s, 13.6s, 15.4s must NOT collapse into one group.
        let chained = cluster_audio_items(
            vec![
                mk_audio("t1.mp3", Some(10_000)),
                mk_audio("t2.mp3", Some(11_800)),
                mk_audio("t3.mp3", Some(13_600)),
                mk_audio("t4.mp3", Some(15_400)),
            ],
            6,
            &cancel,
        )
        .unwrap();
        for g in &chained {
            let min_d = g.items.iter().filter_map(|i| i.duration_ms).min().unwrap();
            let max_d = g.items.iter().filter_map(|i| i.duration_ms).max().unwrap();
            assert!(max_d - min_d <= AUDIO_DURATION_TOLERANCE_MS);
        }
    }

    #[test]
    fn rejects_uniform_black_images_and_oversized_dimensions() {
        let tmp = tempdir().unwrap();

        // Two solid black PNG files and two solid white PNG files must NOT cluster as duplicates.
        let black = image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
            32,
            32,
            image::Rgb([0, 0, 0]),
        ));
        let white = image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
            32,
            32,
            image::Rgb([255, 255, 255]),
        ));
        black.save(tmp.path().join("black1.png")).unwrap();
        black.save(tmp.path().join("black2.png")).unwrap();
        white.save(tmp.path().join("white1.png")).unwrap();
        white.save(tmp.path().join("white2.png")).unwrap();

        // Oversized PNG IHDR (40_000 x 40_000 > 32_768) must be rejected cleanly before decode.
        let mut big_ihdr = Vec::new();
        big_ihdr.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr_data = Vec::new();
        ihdr_data.extend_from_slice(&40_000u32.to_be_bytes());
        ihdr_data.extend_from_slice(&40_000u32.to_be_bytes());
        ihdr_data.extend_from_slice(&[8, 2, 0, 0, 0]);
        big_ihdr.extend_from_slice(&(ihdr_data.len() as u32).to_be_bytes());
        big_ihdr.extend_from_slice(b"IHDR");
        big_ihdr.extend_from_slice(&ihdr_data);
        big_ihdr.extend_from_slice(&0u32.to_be_bytes());
        let big_path = tmp.path().join("huge_header.png");
        std::fs::write(&big_path, &big_ihdr).unwrap();
        assert!(decode_image_metadata(&big_path).is_none());

        let cancel = CancellationToken::new();
        let report = find_media_duplicates(tmp.path(), 6, false, None, &cancel).unwrap();
        assert!(
            report.groups.is_empty(),
            "uniform/black images must never collapse into duplicate groups: {:?}",
            report.groups
        );
    }

    #[test]
    fn bktree_clustering_matches_brute_force_100_percent() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || -> u64 {
            seed = splitmix64(seed);
            seed
        };

        let mut items = Vec::new();
        // 30 base anchors + perturbed variants within 1..=9 bits + unrelated hashes.
        for g in 0..30usize {
            let anchor = next_u64();
            items.push(MediaItem {
                path: PathBuf::from(format!("img_{g}_base.jpg")),
                kind: MediaKind::Image,
                size_bytes: 4096 + g as u64,
                width: Some(800),
                height: Some(600),
                bitrate: None,
                duration_ms: None,
                is_lossless: false,
                dhash: Some(anchor),
                audio_key: None,
                is_recommended_keep: false,
                exif_taken_at: None,
                acoustic_fp: None,
            });
            for v in 0..5usize {
                let mut mutated = anchor;
                for b in 0..=(v + 1) {
                    let bit = ((next_u64() as usize) + b * 7) % 64;
                    mutated ^= 1u64 << bit;
                }
                items.push(MediaItem {
                    path: PathBuf::from(format!("img_{g}_v{v}.jpg")),
                    kind: MediaKind::Image,
                    size_bytes: 2048 + v as u64,
                    width: Some(800),
                    height: Some(600),
                    bitrate: None,
                    duration_ms: None,
                    is_lossless: false,
                    dhash: Some(mutated),
                    audio_key: None,
                    is_recommended_keep: false,
                    exif_taken_at: None,
                    acoustic_fp: None,
                });
            }
        }

        fn brute_force_cluster(items: Vec<MediaItem>, max_dist: u32) -> Vec<MediaDuplicateGroup> {
            let mut hash_to_node: HashMap<u64, usize> = HashMap::new();
            let mut unique_hashes: Vec<u64> = Vec::new();
            let mut items_by_node: Vec<Vec<MediaItem>> = Vec::new();
            for item in items {
                let h = item.dhash.unwrap();
                if let Some(&idx) = hash_to_node.get(&h) {
                    items_by_node[idx].push(item);
                } else {
                    let idx = unique_hashes.len();
                    hash_to_node.insert(h, idx);
                    unique_hashes.push(h);
                    items_by_node.push(vec![item]);
                }
            }
            let n = unique_hashes.len();
            let mut dsu = DisjointSet::new(n);
            let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
            for u in 0..n {
                for v in (u + 1)..n {
                    if hamming_distance(unique_hashes[u], unique_hashes[v]) <= max_dist {
                        dsu.union(u, v);
                        adj[u].push(v);
                        adj[v].push(u);
                    }
                }
            }
            let mut components: HashMap<usize, Vec<usize>> = HashMap::new();
            for idx in 0..n {
                components.entry(dsu.find(idx)).or_default().push(idx);
            }
            let mut assigned = vec![false; n];
            let mut groups = Vec::new();
            for (_, mut comp) in components {
                if comp.len() == 1 {
                    let members = std::mem::take(&mut items_by_node[comp[0]]);
                    if members.len() >= 2 {
                        groups.push(finalize_dhash_group(MediaKind::Image, members, 0));
                    }
                    continue;
                }
                let comp_len = comp.len();
                if comp.iter().all(|&u| adj[u].len() + 1 == comp_len) {
                    let mut obs = 0u32;
                    for (i, &u) in comp.iter().enumerate() {
                        for &v in &comp[(i + 1)..] {
                            obs = obs.max(hamming_distance(unique_hashes[u], unique_hashes[v]));
                        }
                    }
                    let mut members = Vec::new();
                    for u in comp {
                        members.append(&mut items_by_node[u]);
                    }
                    if members.len() >= 2 {
                        groups.push(finalize_dhash_group(MediaKind::Image, members, obs));
                    }
                    continue;
                }
                comp.sort_by(|&a, &b| {
                    adj[b]
                        .len()
                        .cmp(&adj[a].len())
                        .then_with(|| items_by_node[b].len().cmp(&items_by_node[a].len()))
                        .then_with(|| unique_hashes[a].cmp(&unique_hashes[b]))
                });
                for &seed in &comp {
                    if assigned[seed] {
                        continue;
                    }
                    assigned[seed] = true;
                    let mut cluster = vec![seed];
                    let mut neighbors: Vec<usize> = adj[seed]
                        .iter()
                        .copied()
                        .filter(|&v| !assigned[v])
                        .collect();
                    neighbors.sort_by(|&a, &b| {
                        hamming_distance(unique_hashes[seed], unique_hashes[a])
                            .cmp(&hamming_distance(unique_hashes[seed], unique_hashes[b]))
                            .then_with(|| unique_hashes[a].cmp(&unique_hashes[b]))
                    });
                    for cand in neighbors {
                        if cluster.iter().all(|&m| {
                            hamming_distance(unique_hashes[m], unique_hashes[cand]) <= max_dist
                        }) {
                            assigned[cand] = true;
                            cluster.push(cand);
                        }
                    }
                    let mut obs = 0u32;
                    for (i, &u) in cluster.iter().enumerate() {
                        for &v in &cluster[(i + 1)..] {
                            obs = obs.max(hamming_distance(unique_hashes[u], unique_hashes[v]));
                        }
                    }
                    let mut members = Vec::new();
                    for u in cluster {
                        members.append(&mut items_by_node[u]);
                    }
                    if members.len() >= 2 {
                        groups.push(finalize_dhash_group(MediaKind::Image, members, obs));
                    }
                }
            }
            groups
        }

        let cancel = CancellationToken::new();
        for dist in [4u32, 6, 8, 12] {
            let mut bktree_groups =
                cluster_dhash_items(items.clone(), MediaKind::Image, dist, &cancel).unwrap();
            let mut bf_groups = brute_force_cluster(items.clone(), dist);
            let canonical_key = |g: &MediaDuplicateGroup| {
                let paths: Vec<PathBuf> = g.items.iter().map(|i| i.path.clone()).collect();
                (g.group_key.clone(), g.max_hamming_distance, paths)
            };
            bktree_groups.sort_by_key(canonical_key);
            bf_groups.sort_by_key(canonical_key);
            assert_eq!(
                bktree_groups, bf_groups,
                "BK-Tree clustering diverged from O(N^2) brute force at dist={dist}"
            );
        }
    }

    #[test]
    fn jpeg_sof_zune_dhash_and_thumbnail_work_and_parse_exif() {
        let tmp = tempdir().unwrap();
        let mut rgb = image::RgbImage::new(160, 120);
        for y in 0..120u32 {
            for x in 0..160u32 {
                let r = ((x * 255) / 160) as u8;
                let g = ((y * 255) / 120) as u8;
                let b = (((x + y) * 127) / 280) as u8;
                rgb.put_pixel(x, y, image::Rgb([r, g, b]));
            }
        }
        let jpg_path = tmp.path().join("photo.jpg");
        image::DynamicImage::ImageRgb8(rgb)
            .save_with_format(&jpg_path, ImageFormat::Jpeg)
            .unwrap();

        let bytes = std::fs::read(&jpg_path).unwrap();
        assert_eq!(read_jpeg_sof_dimensions(&bytes), Some((160, 120)));

        let meta = decode_image_metadata_with_exif(&jpg_path, true).unwrap();
        assert_eq!((meta.width, meta.height), (160, 120));
        assert!(meta.dhash.is_some());

        let thumb_png = decode_media_thumbnail(&jpg_path, 48).unwrap();
        assert!(thumb_png.starts_with(b"\x89PNG\r\n\x1a\n"));
        let decoded_thumb = image::load_from_memory(&thumb_png).unwrap();
        assert!(decoded_thumb.width() <= 48 && decoded_thumb.height() <= 48);
        assert_eq!(decoded_thumb.width(), 48);
        assert_eq!(decoded_thumb.height(), 36);

        // Minimal little-endian EXIF TIFF payload containing DateTimeOriginal (0x9003).
        let mut exif = b"Exif\0\0II\x2a\x00".to_vec();
        exif.extend_from_slice(&8u32.to_le_bytes()); // IFD0 offset = 8
        exif.extend_from_slice(&1u16.to_le_bytes()); // 1 entry in IFD0
        exif.extend_from_slice(&0x9003u16.to_le_bytes()); // DateTimeOriginal
        exif.extend_from_slice(&2u16.to_le_bytes()); // ASCII
        exif.extend_from_slice(&20u32.to_le_bytes()); // 20 bytes
        exif.extend_from_slice(&26u32.to_le_bytes()); // value offset = 8 + 2 + 12 + 4 = 26
        exif.extend_from_slice(&0u32.to_le_bytes()); // next IFD = 0
        exif.extend_from_slice(b"2025:03:14 09:26:53\0");
        let dt = parse_exif_taken_at(&exif).unwrap();
        assert_eq!(dt.to_rfc3339(), "2025-03-14T09:26:53+00:00");
    }

    #[test]
    fn ffmpeg_multiframe_vf_and_png_stream_splitter() {
        let vf = build_ffmpeg_multiframe_vf(&[3.5, 0.0, 1.25]);
        assert!(vf.starts_with("select='eq(n,0)+"));
        assert!(vf.contains("gte(t,1.250)"));
        assert!(vf.contains("gte(t,3.500)"));
        assert!(vf.ends_with("',scale=64:-1"));

        let img1 = DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
            16,
            16,
            image::Rgb([10, 20, 30]),
        ));
        let img2 = DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
            16,
            16,
            image::Rgb([40, 50, 60]),
        ));
        let mut stream = Vec::new();
        img1.write_to(&mut Cursor::new(&mut stream), ImageFormat::Png)
            .unwrap();
        let len1 = stream.len();
        let mut buf2 = Vec::new();
        img2.write_to(&mut Cursor::new(&mut buf2), ImageFormat::Png)
            .unwrap();
        stream.extend_from_slice(&buf2);

        let split = split_png_stream(&stream);
        assert_eq!(split.len(), 2);
        assert_eq!(split[0].len(), len1);
        assert_eq!(split[0].len() + split[1].len(), stream.len());
    }

    #[test]
    fn pure_rust_fft_and_acoustic_fingerprint_pipeline() {
        // Verify FFT energy peak for a pure 440 Hz tone at 8192 Hz over 512 bins -> bin ~27.5.
        let n = 512usize;
        let sr = 8192.0_f64;
        let mut buf: Vec<(f64, f64)> = (0..n)
            .map(|i| {
                let s = (2.0 * PI * 440.0 * (i as f64) / sr).sin();
                (s, 0.0)
            })
            .collect();
        fft_radix2_in_place(&mut buf);
        let peak_bin = (1..(n / 2))
            .max_by(|&a, &b| {
                let ma = buf[a].0 * buf[a].0 + buf[a].1 * buf[a].1;
                let mb = buf[b].0 * buf[b].0 + buf[b].1 * buf[b].1;
                ma.total_cmp(&mb)
            })
            .unwrap();
        assert!(
            (26..=29).contains(&peak_bin),
            "unexpected peak bin {peak_bin}"
        );

        // Distinct frequency/envelope PCM tracks produce distinct acoustic fingerprints;
        // mildly perturbed tracks remain close; silence yields None.
        let sr_u32 = 8000u32;
        let len = sr_u32 as usize * 2;
        let mk_pcm = |freq: f32, env_shift: usize, noise: f32| -> Vec<f32> {
            (0..len)
                .map(|i| {
                    let t = i as f32 / sr_u32 as f32;
                    let seg = ((i * 29) / len + env_shift) % 4;
                    let env = [0.2f32, 0.9, 0.35, 0.85][seg];
                    (2.0 * std::f32::consts::PI * freq * t).sin() * env + noise * ((i % 3) as f32)
                })
                .collect()
        };
        let pcm_a = mk_pcm(261.6, 0, 0.0);
        let pcm_a_noisy = mk_pcm(261.6, 0, 0.002);
        let pcm_b = mk_pcm(659.2, 2, 0.0);

        let fp_a = compute_acoustic_fingerprint_from_pcm(&pcm_a, sr_u32).unwrap();
        let fp_a_noisy = compute_acoustic_fingerprint_from_pcm(&pcm_a_noisy, sr_u32).unwrap();
        let fp_b = compute_acoustic_fingerprint_from_pcm(&pcm_b, sr_u32).unwrap();
        assert!(hamming_distance(fp_a, fp_a_noisy) <= 4);
        assert!(hamming_distance(fp_a, fp_b) > 8);
        assert_eq!(
            compute_acoustic_fingerprint_from_pcm(&vec![0.0; len], sr_u32),
            None
        );
    }

    #[test]
    fn diff_badges_and_smart_selection_enforce_safety_and_path_priority() {
        let dt_early = NaiveDateTime::parse_from_str("2024:01:10 10:00:00", "%Y:%m:%d %H:%M:%S")
            .unwrap()
            .and_utc();
        let dt_late = NaiveDateTime::parse_from_str("2025:05:10 10:00:00", "%Y:%m:%d %H:%M:%S")
            .unwrap()
            .and_utc();

        let keep_raw = MediaItem {
            path: PathBuf::from("/Users/test/Pictures/img_001.png"),
            kind: MediaKind::Image,
            size_bytes: 5_000_000,
            width: Some(4000),
            height: Some(3000),
            bitrate: None,
            duration_ms: None,
            is_lossless: true,
            dhash: Some(0x1111),
            audio_key: None,
            is_recommended_keep: true,
            exif_taken_at: Some(dt_early),
            acoustic_fp: None,
        };
        let dup_jpg = MediaItem {
            path: PathBuf::from("/Users/test/Downloads/img_001.jpg"),
            kind: MediaKind::Image,
            size_bytes: 2_000_000,
            width: Some(2000),
            height: Some(1500),
            bitrate: None,
            duration_ms: None,
            is_lossless: false,
            dhash: Some(0x1112),
            audio_key: None,
            is_recommended_keep: false,
            exif_taken_at: Some(dt_late),
            acoustic_fp: None,
        };

        let badges = compute_media_diff_badges(&keep_raw, &dup_jpg);
        let labels: Vec<&str> = badges.iter().map(MediaDiffBadge::label).collect();
        assert!(labels.contains(&"+9.0 MP"), "got {labels:?}");
        assert!(labels.contains(&"RAW/Lossless"), "got {labels:?}");
        assert!(labels.contains(&"2.5× larger"), "got {labels:?}");
        assert!(labels.contains(&"Earlier EXIF"), "got {labels:?}");

        let group = MediaDuplicateGroup {
            kind: MediaKind::Image,
            group_key: "dhash:1111".to_string(),
            max_hamming_distance: 2,
            items: vec![keep_raw.clone(), dup_jpg.clone()],
            wasted_bytes: dup_jpg.size_bytes,
        };

        // PathPriority must keep Archive/Pictures/Photos > Documents > Desktop > Downloads > Temp.
        assert!(
            media_path_priority_rank(Path::new("/home/u/Archive/a.jpg"), None)
                <= media_path_priority_rank(Path::new("/home/u/Pictures/a.jpg"), None)
        );
        assert!(
            media_path_priority_rank(Path::new("/home/u/Pictures/a.jpg"), None)
                < media_path_priority_rank(Path::new("/home/u/Documents/a.jpg"), None)
        );
        assert!(
            media_path_priority_rank(Path::new("/home/u/Documents/a.jpg"), None)
                < media_path_priority_rank(Path::new("/home/u/Desktop/a.jpg"), None)
        );
        assert!(
            media_path_priority_rank(Path::new("/home/u/Desktop/a.jpg"), None)
                < media_path_priority_rank(Path::new("/home/u/Downloads/a.jpg"), None)
        );
        assert!(
            media_path_priority_rank(Path::new("/home/u/Downloads/a.jpg"), None)
                < media_path_priority_rank(Path::new("/home/u/Temp/a.jpg"), None)
        );

        let selected_by_path = select_media_similars(
            std::slice::from_ref(&group),
            SmartSelectStrategy::PathPriority,
            None,
        );
        assert_eq!(selected_by_path, vec![dup_jpg.path.clone()]);

        // LowestResolution keeps 4000x3000 and selects 2000x1500.
        let selected_by_res =
            select_media_similars(&[group], SmartSelectStrategy::LowestResolution, None);
        assert_eq!(selected_by_res, vec![dup_jpg.path]);
    }

    #[test]
    fn exif_datetime_handles_multibyte_utf8_at_byte_19_without_panic() {
        // Multi-byte 'é' straddles byte index 19 (`"2024:01:02 03:04:5"` = 18 bytes + `é` = bytes 18..20).
        let raw = "2024:01:02 03:04:5é00".as_bytes();
        assert!(parse_exif_datetime_ascii(raw).is_none());
        assert!(parse_exif_datetime_ascii(b"2024:01:02 03:04:05").is_some());
    }

    #[test]
    fn decode_media_thumbnail_supports_oversized_34mp_jpeg() {
        let tmp = tempfile::tempdir().unwrap();
        let jpg_path = tmp.path().join("large_34mp.jpg");
        // 6000x5800 = 34.8 MP (RGBA would be ~139 MiB > 128 MiB limit).
        let img = RgbImage::from_fn(6000, 5800, |x, y| {
            image::Rgb([((x / 32) as u8), ((y / 32) as u8), 128])
        });
        DynamicImage::ImageRgb8(img)
            .save_with_format(&jpg_path, ImageFormat::Jpeg)
            .unwrap();

        let png_bytes = decode_media_thumbnail(&jpg_path, 64)
            .expect(">32MP JPEG thumbnail must decode without failing 128 MiB RGBA limit");
        assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn audio_fft_sanitizes_nan_and_streams_large_wav_and_segregates_fp_kinds() {
        // 1. NaN/Inf in PCM samples must not poison FFT bins or return None on otherwise valid audio.
        let mut samples: Vec<f32> = (0..16_384).map(|i| (i as f32 * 0.08).sin() * 0.5).collect();
        samples[128] = f32::NAN;
        samples[1024] = f32::INFINITY;
        assert!(
            compute_acoustic_fingerprint_from_pcm(&samples, 11_025).is_some(),
            "sparse NaN/Inf samples should be sanitized to 0.0 instead of poisoning FFT"
        );

        // 2. WAV > 16 MiB must stream via FFT SimHash rather than degrading to ByteActivity.
        let tmp = tempfile::tempdir().unwrap();
        let big_wav = tmp.path().join("song_large.wav");
        let n_samples = 8_920_000u32; // ~17.84 MiB of 16-bit mono PCM (> 16 MiB)
        let data_bytes = n_samples * 2;
        let riff_size = data_bytes + 36;
        {
            use std::io::Write;
            let mut f = std::io::BufWriter::new(File::create(&big_wav).unwrap());
            f.write_all(b"RIFF").unwrap();
            f.write_all(&riff_size.to_le_bytes()).unwrap();
            f.write_all(b"WAVEfmt ").unwrap();
            f.write_all(&16u32.to_le_bytes()).unwrap();
            f.write_all(&1u16.to_le_bytes()).unwrap(); // PCM
            f.write_all(&1u16.to_le_bytes()).unwrap(); // mono
            f.write_all(&44_100u32.to_le_bytes()).unwrap();
            f.write_all(&(44_100u32 * 2).to_le_bytes()).unwrap();
            f.write_all(&2u16.to_le_bytes()).unwrap();
            f.write_all(&16u16.to_le_bytes()).unwrap();
            f.write_all(b"data").unwrap();
            f.write_all(&data_bytes.to_le_bytes()).unwrap();
            let mut block = Vec::with_capacity(65536 * 2);
            for i in 0..65536u32 {
                let s = ((i as f32 * 0.09).sin() * 14000.0) as i16;
                block.extend_from_slice(&s.to_le_bytes());
            }
            let mut remaining = n_samples as usize;
            while remaining > 0 {
                let take = remaining.min(65536);
                f.write_all(&block[..take * 2]).unwrap();
                remaining -= take;
            }
            f.flush().unwrap();
        }
        let cancel = CancellationToken::new();
        let (fp, kind) = compute_audio_fingerprint_with_kind(&big_wav, None, true, &cancel)
            .expect(">16 MiB WAV must still yield FFT SimHash");
        assert_ne!(fp, 0);
        assert_eq!(kind, AudioFingerprintKind::FftSimHash);

        // 3. Incompatible fingerprint kinds must never cluster even with identical 64-bit hashes.
        let mk_audio = |name: &str, h: u64| MediaItem {
            path: PathBuf::from(name),
            kind: MediaKind::Audio,
            size_bytes: 1_000_000,
            width: None,
            height: None,
            bitrate: Some(320),
            duration_ms: Some(120_000),
            is_lossless: false,
            dhash: Some(h),
            audio_key: None,
            is_recommended_keep: false,
            exif_taken_at: None,
            acoustic_fp: Some(h),
        };
        let mixed_groups = cluster_audio_items_with_kinds(
            vec![
                (
                    mk_audio("/tmp/fft.wav", 0xAAAA_AAAA_AAAA_AAAA),
                    Some(AudioFingerprintKind::FftSimHash),
                ),
                (
                    mk_audio("/tmp/act.mp3", 0xAAAA_AAAA_AAAA_AAAA),
                    Some(AudioFingerprintKind::ByteActivity),
                ),
            ],
            0,
            &cancel,
        )
        .unwrap();
        assert!(
            mixed_groups.is_empty(),
            "FftSimHash and ByteActivity must never be clustered together"
        );
    }

    #[test]
    fn cluster_audio_items_with_kinds_covers_exact_band_and_bktree_paths() {
        let cancel = CancellationToken::new();
        let mk_audio = |name: &str, h: u64, dur: u64| MediaItem {
            path: PathBuf::from(name),
            kind: MediaKind::Audio,
            size_bytes: 2_000_000,
            width: None,
            height: None,
            bitrate: Some(320),
            duration_ms: Some(dur),
            is_lossless: false,
            dhash: Some(h),
            audio_key: None,
            is_recommended_keep: false,
            exif_taken_at: None,
            acoustic_fp: Some(h),
        };

        let items = vec![
            (
                mk_audio("/tmp/a1.flac", 0x1000_0000_0000_0000, 180_000),
                Some(AudioFingerprintKind::FftSimHash),
            ),
            (
                mk_audio("/tmp/a2.mp3", 0x1000_0000_0000_0003, 180_500), // hamming 2
                Some(AudioFingerprintKind::FftSimHash),
            ),
            (
                mk_audio("/tmp/a3.ogg", 0x1000_0000_0000_003F, 180_800), // hamming 6 from a1
                Some(AudioFingerprintKind::FftSimHash),
            ),
            (
                mk_audio("/tmp/a4_far_dur.mp3", 0x1000_0000_0000_0000, 220_000), // duration outside tolerance
                Some(AudioFingerprintKind::FftSimHash),
            ),
            (
                mk_audio("/tmp/b1.mp3", 0xDEAD_BEEF_CAFE_0001, 120_000),
                Some(AudioFingerprintKind::FftSimHash),
            ),
            (
                mk_audio("/tmp/b2.mp3", 0xDEAD_BEEF_CAFE_0001, 120_000),
                Some(AudioFingerprintKind::FftSimHash),
            ),
        ];

        // 1. max_hamming_distance == 0: exact buckets only (b1+b2, not a1+a4 due to duration).
        let g0 = cluster_audio_items_with_kinds(items.clone(), 0, &cancel).unwrap();
        assert_eq!(g0.len(), 1);
        assert_eq!(g0[0].items.len(), 2);

        // 2. max_hamming_distance == 3: pigeonhole band path groups a1+a2 and b1+b2.
        let g3 = cluster_audio_items_with_kinds(items.clone(), 3, &cancel).unwrap();
        assert_eq!(g3.len(), 2);

        // 3. max_hamming_distance == 6: BK-Tree path also pulls in a3 (hamming 6).
        let g6 = cluster_audio_items_with_kinds(items, 6, &cancel).unwrap();
        assert_eq!(g6.len(), 2);
        let a_group = g6
            .iter()
            .find(|g| g.items.iter().any(|i| i.path.ends_with("a1.flac")))
            .expect("a1 cluster");
        assert_eq!(a_group.items.len(), 3);
    }

    #[test]
    fn cached_media_hash_reuses_exif_taken_at_without_reopening_jpeg() {
        struct StaticCache(CachedMediaHash);
        impl MediaHashCache for StaticCache {
            fn get(
                &self,
                _path: &Path,
                _mtime_secs: i64,
                _size_bytes: u64,
            ) -> Option<CachedMediaHash> {
                Some(self.0.clone())
            }
            fn put_batch(&self, _records: &[CachedMediaHash]) {}
        }

        let expected = DateTime::from_timestamp_millis(1_700_000_000_000).expect("ts");
        let missing_path = PathBuf::from("/nonexistent/broomie_ac9_cache_hit.jpg");
        let cache = StaticCache(CachedMediaHash {
            path: missing_path.clone(),
            mtime_secs: 100,
            size_bytes: 1234,
            kind: MediaKind::Image,
            dhash: Some(0xABCD),
            audio_key: None,
            width: Some(640),
            height: Some(480),
            bitrate: None,
            duration_ms: None,
            is_lossless: false,
            exif_taken_at: Some(expected),
            exif_checked: true,
        });
        let cand = CandidateFile {
            path: missing_path,
            kind: MediaKind::Image,
            size_bytes: 1234,
            mtime_secs: 100,
            is_lossless: false,
        };
        let cancel = CancellationToken::new();
        match process_candidate(cand, Some(&cache), None, None, false, &cancel) {
            ProcessedCandidate::Image {
                item,
                new_cache,
                cache_hit,
            } => {
                assert!(cache_hit);
                assert!(new_cache.is_none());
                assert_eq!(item.exif_taken_at, Some(expected));
            }
            _ => panic!("expected cached image hit"),
        }
    }
}
