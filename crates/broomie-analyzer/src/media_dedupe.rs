//! Clean-room perceptual deduplication for images (`image` dHash), audio (`lofty` metadata),
//! and video (optional external `ffmpeg` CLI in `PATH` with zero GPL linking).

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::UNIX_EPOCH;

use image::ImageReader;
use image::imageops::FilterType;
use lofty::file::{AudioFile, TaggedFileExt};
use lofty::tag::Accessor;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::disk_tree::prepare_safe_walk;
use crate::error::AnalyzerError;

const AUDIO_DURATION_TOLERANCE_MS: u64 = 2_000;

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
/// Converts `img` to 8-bit grayscale, resizes to `9×8` with [`FilterType::Triangle`],
/// and sets bit `y * 8 + x` whenever `luma(x, y) > luma(x + 1, y)`.
pub fn compute_image_dhash(img: &image::DynamicImage) -> u64 {
    let luma = img.to_luma8();
    let resized = image::imageops::resize(&luma, 9, 8, FilterType::Triangle);
    let mut hash = 0u64;
    for y in 0..8u32 {
        for x in 0..8u32 {
            let left = resized.get_pixel(x, y).0[0];
            let right = resized.get_pixel(x + 1, y).0[0];
            if left > right {
                hash |= 1u64 << (y * 8 + x);
            }
        }
    }
    hash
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

    let has_ffmpeg = include_video && ffmpeg_is_available();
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

    let processed: Vec<ProcessedCandidate> = candidates
        .into_par_iter()
        .map(|cand| {
            if cancel.is_cancelled() {
                return ProcessedCandidate::Skipped { kind: cand.kind };
            }
            process_candidate(cand, cache)
        })
        .collect();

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
    groups.extend(cluster_audio_items(audios, cancel)?);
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

fn process_candidate(
    cand: CandidateFile,
    cache: Option<&dyn MediaHashCache>,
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
            is_lossless: cand.is_lossless,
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
                    dhash: Some(dhash),
                    audio_key: None,
                    width: Some(width),
                    height: Some(height),
                    bitrate: None,
                    duration_ms: None,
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
                        dhash: Some(dhash),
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
        MediaKind::Audio => match decode_audio_metadata(&cand.path) {
            Some((audio_key, bitrate, duration_ms)) => {
                let cache_rec = CachedMediaHash {
                    path: cand.path.clone(),
                    mtime_secs: cand.mtime_secs,
                    size_bytes: cand.size_bytes,
                    kind: MediaKind::Audio,
                    dhash: None,
                    audio_key: audio_key.clone(),
                    width: None,
                    height: None,
                    bitrate,
                    duration_ms,
                };
                ProcessedCandidate::Audio {
                    item: MediaItem {
                        path: cand.path,
                        kind: MediaKind::Audio,
                        size_bytes: cand.size_bytes,
                        width: None,
                        height: None,
                        bitrate,
                        duration_ms,
                        is_lossless: cand.is_lossless,
                        dhash: None,
                        audio_key,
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
        MediaKind::Video => match extract_video_frame_dhash(&cand.path) {
            Some((width, height, dhash)) => {
                let cache_rec = CachedMediaHash {
                    path: cand.path.clone(),
                    mtime_secs: cand.mtime_secs,
                    size_bytes: cand.size_bytes,
                    kind: MediaKind::Video,
                    dhash: Some(dhash),
                    audio_key: None,
                    width: Some(width),
                    height: Some(height),
                    bitrate: None,
                    duration_ms: None,
                };
                ProcessedCandidate::Video {
                    item: MediaItem {
                        path: cand.path,
                        kind: MediaKind::Video,
                        size_bytes: cand.size_bytes,
                        width: Some(width),
                        height: Some(height),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: cand.is_lossless,
                        dhash: Some(dhash),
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

fn decode_image_metadata(path: &Path) -> Option<(u32, u32, u64)> {
    let reader = match ImageReader::open(path) {
        Ok(r) => r,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to open image");
            return None;
        }
    };
    let reader = match reader.with_guessed_format() {
        Ok(r) => r,
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to guess image format");
            return None;
        }
    };
    match reader.decode() {
        Ok(img) => {
            let w = img.width();
            let h = img.height();
            let dhash = compute_image_dhash(&img);
            Some((w, h, dhash))
        }
        Err(err) => {
            tracing::debug!(path = %path.display(), error = %err, "failed to decode image");
            None
        }
    }
}

fn decode_audio_metadata(path: &Path) -> Option<(Option<String>, Option<u32>, Option<u64>)> {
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

    let tag = tagged.primary_tag().or_else(|| tagged.first_tag());
    let norm_artist = tag
        .and_then(|t| t.artist())
        .map(|s| normalize_tag_text(&s))
        .unwrap_or_default();
    let norm_title = tag
        .and_then(|t| t.title())
        .map(|s| normalize_tag_text(&s))
        .unwrap_or_default();

    let audio_key = if (!norm_artist.is_empty() && !norm_title.is_empty())
        || (!norm_title.is_empty() && duration_ms.unwrap_or(0) > 0)
    {
        Some(format!("{norm_artist}|{norm_title}"))
    } else {
        None
    };

    Some((audio_key, bitrate, duration_ms))
}

fn ffmpeg_is_available() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn extract_video_frame_dhash(path: &Path) -> Option<(u32, u32, u64)> {
    let png_bytes = run_ffmpeg_frame(path, "1")
        .filter(|bytes| !bytes.is_empty())
        .or_else(|| run_ffmpeg_frame(path, "0"))?;

    let img = image::load_from_memory_with_format(&png_bytes, image::ImageFormat::Png).ok()?;
    let w = img.width();
    let h = img.height();
    let dhash = compute_image_dhash(&img);
    Some((w, h, dhash))
}

fn run_ffmpeg_frame(path: &Path, seek_secs: &str) -> Option<Vec<u8>> {
    let output = Command::new("ffmpeg")
        .arg("-v")
        .arg("error")
        .arg("-ss")
        .arg(seek_secs)
        .arg("-i")
        .arg(path)
        .args(["-frames:v", "1", "-f", "image2pipe", "-vcodec", "png", "-"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;

    if output.status.success() && !output.stdout.is_empty() {
        Some(output.stdout)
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

    let hashes: Vec<u64> = items.iter().filter_map(|i| i.dhash).collect();
    let mut dsu = DisjointSet::new(items.len());

    for (i, &ha) in hashes.iter().enumerate() {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        for (offset, &hb) in hashes[(i + 1)..].iter().enumerate() {
            if hamming_distance(ha, hb) <= max_hamming_distance {
                dsu.union(i, i + 1 + offset);
            }
        }
    }

    let mut buckets: HashMap<usize, Vec<MediaItem>> = HashMap::new();
    for (idx, item) in items.into_iter().enumerate() {
        let root = dsu.find(idx);
        buckets.entry(root).or_default().push(item);
    }

    let mut groups = Vec::new();
    for (_, mut members) in buckets {
        if members.len() < 2 {
            continue;
        }

        let mut observed_max = 0u32;
        for i in 0..members.len() {
            if let Some(ha) = members[i].dhash {
                for member_j in &members[(i + 1)..] {
                    if let Some(hb) = member_j.dhash {
                        observed_max = observed_max.max(hamming_distance(ha, hb));
                    }
                }
            }
        }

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
        groups.push(MediaDuplicateGroup {
            kind,
            group_key: format!("{prefix}:{rep_hash:016x}"),
            max_hamming_distance: observed_max,
            items: members,
            wasted_bytes,
        });
    }

    Ok(groups)
}

fn cluster_audio_items(
    items: Vec<MediaItem>,
    cancel: &CancellationToken,
) -> Result<Vec<MediaDuplicateGroup>, AnalyzerError> {
    let mut by_key: BTreeMap<String, Vec<MediaItem>> = BTreeMap::new();
    for item in items {
        if let Some(ref key) = item.audio_key {
            by_key.entry(key.clone()).or_default().push(item);
        }
    }

    let mut groups = Vec::new();
    for (key, bucket) in by_key {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        if bucket.len() < 2 {
            continue;
        }

        let mut dsu = DisjointSet::new(bucket.len());
        for i in 0..bucket.len() {
            for j in (i + 1)..bucket.len() {
                if audio_durations_match(bucket[i].duration_ms, bucket[j].duration_ms) {
                    dsu.union(i, j);
                }
            }
        }

        let mut clusters: HashMap<usize, Vec<MediaItem>> = HashMap::new();
        for (idx, item) in bucket.into_iter().enumerate() {
            let root = dsu.find(idx);
            clusters.entry(root).or_default().push(item);
        }

        for (_, mut members) in clusters {
            if members.len() < 2 {
                continue;
            }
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
    }

    Ok(groups)
}

fn audio_durations_match(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(da), Some(db)) => da.abs_diff(db) <= AUDIO_DURATION_TOLERANCE_MS,
        (None, None) => true,
        _ => false,
    }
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
