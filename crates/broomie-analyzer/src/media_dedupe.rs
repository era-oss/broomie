//! Clean-room perceptual deduplication for images (`image` dHash), audio (`lofty` metadata),
//! and video (optional external `ffmpeg` CLI in `PATH` with zero GPL linking).

use std::cmp::Ordering;
#[cfg(unix)]
use std::collections::HashSet;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs::{File, Metadata};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, UNIX_EPOCH};

use image::imageops::FilterType;
use image::{ImageFormat, ImageReader, Limits};
use lofty::config::ParseOptions;
use lofty::file::{AudioFile, FileType, TaggedFileExt};
use lofty::mp4::{AudioObjectType, Mp4Codec, Mp4File};
use lofty::tag::Accessor;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::disk_tree::prepare_safe_walk;
use crate::error::AnalyzerError;

const AUDIO_DURATION_TOLERANCE_MS: u64 = 2_000;
const FFMPEG_VERSION_TIMEOUT: Duration = Duration::from_secs(3);
const FFMPEG_FRAME_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FFMPEG_FRAME_BYTES: u64 = 64 * 1024 * 1024;
const MAX_IMAGE_WIDTH: u32 = 32_768;
const MAX_IMAGE_HEIGHT: u32 = 32_768;
const MAX_IMAGE_DECODE_ALLOC_BYTES: u64 = 128 * 1024 * 1024;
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

#[derive(Debug, Clone)]
struct CandidateFile {
    path: PathBuf,
    kind: MediaKind,
    size_bytes: u64,
    mtime_secs: i64,
    is_lossless: bool,
}

enum ProcessedCandidate {
    Image {
        item: MediaItem,
        new_cache: Option<CachedMediaHash>,
        cache_hit: bool,
    },
    Audio {
        item: MediaItem,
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

    let has_ffmpeg = include_video && ffmpeg_is_available(cancel);
    let video_skipped_no_ffmpeg = include_video && !has_ffmpeg;

    let mut candidates: Vec<CandidateFile> = Vec::new();
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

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

        if !entry.file_type().is_file() {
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

    let worker_count = std::thread::available_parallelism()
        .map_or(2, |n| n.get().clamp(1, MAX_CONCURRENT_MEDIA_WORKERS));
    let processed: Vec<ProcessedCandidate> = match rayon::ThreadPoolBuilder::new()
        .num_threads(worker_count)
        .build()
    {
        Ok(pool) => pool.install(|| {
            candidates
                .into_par_iter()
                .map(|cand| {
                    if cancel.is_cancelled() {
                        return ProcessedCandidate::Skipped { kind: cand.kind };
                    }
                    process_candidate(cand, cache, cancel)
                })
                .collect()
        }),
        Err(_) => candidates
            .into_iter()
            .map(|cand| {
                if cancel.is_cancelled() {
                    return ProcessedCandidate::Skipped { kind: cand.kind };
                }
                process_candidate(cand, cache, cancel)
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
    let mut audios: Vec<MediaItem> = Vec::new();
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
                audios.push(item);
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
    groups.extend(cluster_audio_items(audios, max_hamming_distance, cancel)?);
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
}

fn process_candidate(
    cand: CandidateFile,
    cache: Option<&dyn MediaHashCache>,
    cancel: &CancellationToken,
) -> ProcessedCandidate {
    if let Some(c) = cache
        && let Some(cached) = c.get(&cand.path, cand.mtime_secs, cand.size_bytes)
        && cached.kind == cand.kind
    {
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
        };
        return match cand.kind {
            MediaKind::Image => ProcessedCandidate::Image {
                item,
                new_cache: None,
                cache_hit: true,
            },
            MediaKind::Audio => ProcessedCandidate::Audio {
                item,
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
        MediaKind::Image => match decode_image_metadata(&cand.path) {
            Some((width, height, dhash)) => {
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
                    },
                    new_cache: Some(cache_rec),
                    cache_hit: false,
                }
            }
            None => ProcessedCandidate::Skipped {
                kind: MediaKind::Image,
            },
        },
        MediaKind::Audio => match decode_audio_metadata(&cand.path, cand.is_lossless) {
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
                    },
                    new_cache: Some(cache_rec),
                    cache_hit: false,
                }
            }
            None => ProcessedCandidate::Skipped {
                kind: MediaKind::Audio,
            },
        },
        MediaKind::Video => match extract_video_frame_dhash(&cand.path, cancel) {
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

fn decode_image_metadata(path: &Path) -> Option<(u32, u32, Option<u64>)> {
    if broomie_platform::is_cloud_placeholder(path) {
        return None;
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
    let mut reader = match ImageReader::new(BufReader::new(file)).with_guessed_format() {
        Ok(r) => r,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to guess image format");
            return None;
        }
    };
    reader.limits(strict_image_limits());
    match reader.decode() {
        Ok(img) => {
            let (dhash, is_informative) = compute_dhash_and_entropy(&img);
            Some((w, h, is_informative.then_some(dhash)))
        }
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to decode image");
            None
        }
    }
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

fn decode_audio_metadata(path: &Path, default_is_lossless: bool) -> Option<DecodedAudioMetadata> {
    if broomie_platform::is_cloud_placeholder(path) {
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
        FileType::Flac | FileType::Wav | FileType::Aiff | FileType::Ape | FileType::WavPack => true,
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

    let dhash = compute_audio_fingerprint(path);

    Some(DecodedAudioMetadata {
        audio_key,
        bitrate,
        duration_ms,
        is_lossless,
        dhash,
    })
}

/// Computes a pure-Rust deterministic 64-bit audio perceptual fingerprint from `path`
/// by skipping ID3/container metadata headers and comparing normalized window energy &
/// byte-flux across 65 evenly spaced payload windows.
#[must_use]
pub fn compute_audio_fingerprint(path: &Path) -> Option<u64> {
    if broomie_platform::is_cloud_placeholder(path) {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    compute_audio_fingerprint_from_reader(&mut file, len)
}

/// Computes a 64-bit audio perceptual fingerprint from an in-memory audio byte buffer,
/// skipping ID3v1/ID3v2/APE/RIFF/AIFF/MP4/FLAC/OGG metadata headers.
#[must_use]
pub fn compute_audio_fingerprint_from_bytes(data: &[u8]) -> Option<u64> {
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

    cmd.stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    let mut child = cmd.spawn().ok()?;
    let reader_handle = if capture_stdout {
        let stdout = child.stdout.take()?;
        Some(std::thread::spawn(move || {
            let mut buf = Vec::new();
            drop(stdout.take(MAX_FFMPEG_FRAME_BYTES).read_to_end(&mut buf));
            buf
        }))
    } else {
        None
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            drop(child.kill());
            drop(child.wait());
            if let Some(handle) = reader_handle {
                drop(handle.join());
            }
            return None;
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                drop(child.kill());
                drop(child.wait());
                if let Some(handle) = reader_handle {
                    drop(handle.join());
                }
                return None;
            }
        }
    };

    let stdout_bytes = match reader_handle {
        Some(handle) => handle.join().ok()?,
        None => Vec::new(),
    };
    Some((status, stdout_bytes))
}

fn ffmpeg_is_available(cancel: &CancellationToken) -> bool {
    let mut cmd = Command::new("ffmpeg");
    cmd.arg("-version");
    run_command_bounded(&mut cmd, FFMPEG_VERSION_TIMEOUT, false, cancel)
        .is_some_and(|(status, _)| status.success())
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
    cancel: &CancellationToken,
) -> (Option<u32>, Option<u32>, Option<f64>) {
    if broomie_platform::is_cloud_placeholder(path) {
        return (None, None, None);
    }
    let input_arg = ffmpeg_input_arg(path);
    let mut cmd = Command::new("ffprobe");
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

fn video_probe_timestamps(duration_secs: Option<f64>) -> Vec<String> {
    if let Some(dur) = duration_secs
        && dur.is_finite()
        && dur > 0.5
    {
        let mut out = Vec::with_capacity(4);
        for frac in [0.10_f64, 0.50_f64, 0.80_f64] {
            let ts = format!("{:.3}", dur * frac);
            if !out.contains(&ts) {
                out.push(ts);
            }
        }
        if !out.iter().any(|s| s == "0") {
            out.push("0".to_string());
        }
        return out;
    }
    vec![
        "1".to_string(),
        "3".to_string(),
        "5".to_string(),
        "0".to_string(),
    ]
}

fn extract_video_frame_dhash(
    path: &Path,
    cancel: &CancellationToken,
) -> Option<(Option<u32>, Option<u32>, Option<u64>)> {
    if broomie_platform::is_cloud_placeholder(path) {
        return None;
    }
    let (width, height, duration) = probe_video_metadata(path, cancel);
    let timestamps = video_probe_timestamps(duration);
    let mut decoded_any_frame = false;

    for ts in timestamps {
        if cancel.is_cancelled() {
            return None;
        }
        let Some(png_bytes) = run_ffmpeg_frame(path, &ts, cancel) else {
            continue;
        };
        let mut reader = ImageReader::new(std::io::Cursor::new(&png_bytes));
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

fn run_ffmpeg_frame(path: &Path, seek_secs: &str, cancel: &CancellationToken) -> Option<Vec<u8>> {
    let input_arg = ffmpeg_input_arg(path);
    let mut cmd = Command::new("ffmpeg");
    cmd.args(["-threads", "1", "-v", "error", "-ss", seek_secs, "-i"])
        .arg(input_arg)
        .args([
            "-threads",
            "1",
            "-frames:v",
            "1",
            "-vf",
            "scale=9:8",
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "-",
        ]);

    let (status, stdout) = run_command_bounded(&mut cmd, FFMPEG_FRAME_TIMEOUT, true, cancel)?;
    if status.success() && !stdout.is_empty() {
        Some(stdout)
    } else {
        None
    }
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
        for u in 0..n {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            let ha = unique_hashes[u];
            for (v_off, &hb) in unique_hashes[(u + 1)..].iter().enumerate() {
                if hamming_distance(ha, hb) <= max_hamming_distance {
                    let v = u + 1 + v_off;
                    dsu.union(u, v);
                    adj[u].push(v);
                    adj[v].push(u);
                }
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

fn cluster_audio_items(
    items: Vec<MediaItem>,
    max_hamming_distance: u32,
    cancel: &CancellationToken,
) -> Result<Vec<MediaDuplicateGroup>, AnalyzerError> {
    let mut by_key: BTreeMap<String, Vec<MediaItem>> = BTreeMap::new();
    let mut leftovers: Vec<MediaItem> = Vec::new();
    for item in items {
        if item.duration_ms.is_some()
            && let Some(ref key) = item.audio_key
        {
            by_key.entry(key.clone()).or_default().push(item);
        } else {
            leftovers.push(item);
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
            a.duration_ms
                .cmp(&b.duration_ms)
                .then_with(|| a.path.cmp(&b.path))
        });

        while bucket.len() >= 2 {
            let mut best_start = 0usize;
            let mut best_end = 0usize;
            let mut best_span = u64::MAX;
            let mut end = 0usize;

            for start in 0..bucket.len() {
                let Some(start_dur) = bucket[start].duration_ms else {
                    continue;
                };
                if end < start {
                    end = start;
                }
                while end < bucket.len()
                    && bucket[end]
                        .duration_ms
                        .is_some_and(|d| d.saturating_sub(start_dur) <= AUDIO_DURATION_TOLERANCE_MS)
                {
                    end += 1;
                }
                let count = end - start;
                if count >= 2 {
                    let span = bucket[end - 1]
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

            let mut members: Vec<MediaItem> = bucket.drain(best_start..best_end).collect();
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
    let fp_items: Vec<MediaItem> = leftovers
        .into_iter()
        .filter(|i| i.dhash.is_some())
        .collect();
    if fp_items.len() >= 2 {
        let n = fp_items.len();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        for i in 0..n {
            if cancel.is_cancelled() {
                return Err(AnalyzerError::Cancelled);
            }
            let Some(ha) = fp_items[i].dhash else {
                continue;
            };
            for j in (i + 1)..n {
                let Some(hb) = fp_items[j].dhash else {
                    continue;
                };
                if hamming_distance(ha, hb) > max_hamming_distance {
                    continue;
                }
                if let (Some(da), Some(db)) = (fp_items[i].duration_ms, fp_items[j].duration_ms)
                    && da.abs_diff(db) > AUDIO_DURATION_TOLERANCE_MS
                {
                    continue;
                }
                adj[i].push(j);
                adj[j].push(i);
            }
        }

        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&a, &b| {
            adj[b]
                .len()
                .cmp(&adj[a].len())
                .then_with(|| fp_items[a].path.cmp(&fp_items[b].path))
        });

        let mut assigned = vec![false; n];
        let mut slots: Vec<Option<MediaItem>> = fp_items.into_iter().map(Some).collect();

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
            let seed_hash = slots[seed].as_ref().and_then(|m| m.dhash).unwrap_or(0);
            neighbors.sort_by(|&a, &b| {
                let ha = slots[a].as_ref().and_then(|m| m.dhash).unwrap_or(0);
                let hb = slots[b].as_ref().and_then(|m| m.dhash).unwrap_or(0);
                hamming_distance(seed_hash, ha).cmp(&hamming_distance(seed_hash, hb))
            });

            for cand in neighbors {
                let cand_hash = slots[cand].as_ref().and_then(|m| m.dhash).unwrap_or(0);
                let cand_dur = slots[cand].as_ref().and_then(|m| m.duration_ms);
                let all_compatible = cluster.iter().all(|&m| {
                    let Some(m_item) = slots[m].as_ref() else {
                        return false;
                    };
                    let Some(m_hash) = m_item.dhash else {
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
                let hu = slots[u].as_ref().and_then(|m| m.dhash).unwrap_or(0);
                for &v in &cluster[(i + 1)..] {
                    let hv = slots[v].as_ref().and_then(|m| m.dhash).unwrap_or(0);
                    observed_max = observed_max.max(hamming_distance(hu, hv));
                }
            }

            let mut members = Vec::with_capacity(cluster.len());
            for idx in cluster {
                if let Some(item) = slots[idx].take() {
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
            let rep_fp = members[0].dhash.unwrap_or(0);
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
            let start = Instant::now();
            let mut cmd = Command::new("sleep");
            cmd.arg("10");
            let res = run_command_bounded(&mut cmd, Duration::from_millis(60), false, &cancel);
            assert!(res.is_none());
            assert!(start.elapsed() < Duration::from_secs(2));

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
        let alac_meta = decode_audio_metadata(&alac_path, false).unwrap();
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
}
