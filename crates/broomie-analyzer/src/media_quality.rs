//! Media Dupes 2.0 pure-Rust blur/exposure scoring & EXIF burst-window clustering.
//!
//! Computes local sharpness (Laplacian variance over grayscale luminance) and over/under-exposure
//! ratios without calling external binaries or mutating any media files. Clusters frames captured
//! within a `<= 3s` EXIF burst window and identifies the sharpest frame for informational triage
//! badges — strictly ZERO auto-selection.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use broomie_platform::is_cloud_placeholder_metadata;
use image::imageops::FilterType;
use image::{DynamicImage, ImageReader, Limits};

use crate::media_dedupe::{MediaDiffBadge, MediaDuplicateGroup, MediaItem, MediaKind};

/// Maximum inter-frame EXIF timestamp gap (`<= 3s`) considered part of the same photo burst.
pub const DEFAULT_EXIF_BURST_WINDOW_SECS: i64 = 3;

/// Maximum analysis edge length in pixels for bounded fast Laplacian scoring.
const QUALITY_MAX_EDGE_PX: u32 = 512;
const QUALITY_DECODE_ALLOC_LIMIT: u64 = 128 * 1024 * 1024;

/// Default Laplacian variance threshold below which a frame is considered blurry.
pub const DEFAULT_BLUR_VARIANCE_THRESHOLD: f64 = 40.0;
/// Default fraction of clipped/crushed pixels flagging over/under-exposure.
pub const DEFAULT_EXPOSURE_CLIP_RATIO: f32 = 0.25;

/// Local image sharpness and exposure metrics computed purely in Rust.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MediaQualityMetrics {
    /// Discrete 4-neighbor Laplacian variance over grayscale luminance (higher = sharper).
    pub sharpness_variance: f64,
    /// Fraction of pixels with luma `>= 250` (`0.0..=1.0`).
    pub overexposed_ratio: f32,
    /// Fraction of pixels with luma `<= 5` (`0.0..=1.0`).
    pub underexposed_ratio: f32,
    /// Mean grayscale luminance (`0.0..=255.0`).
    pub mean_luminance: f32,
    /// `true` when `sharpness_variance < DEFAULT_BLUR_VARIANCE_THRESHOLD`.
    pub is_blurry: bool,
    /// `true` when `overexposed_ratio >= DEFAULT_EXPOSURE_CLIP_RATIO`.
    pub is_overexposed: bool,
    /// `true` when `underexposed_ratio >= DEFAULT_EXPOSURE_CLIP_RATIO`.
    pub is_underexposed: bool,
}

impl MediaQualityMetrics {
    /// Rounded integer sharpness score suitable for UI badges.
    #[must_use]
    pub fn sharpness_score_u64(&self) -> u64 {
        self.sharpness_variance.max(0.0).round() as u64
    }
}

/// EXIF burst cluster of media items captured within `<= window_secs` (`3s`) of adjacent frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExifBurstCluster {
    /// Zero-based burst cluster index.
    pub cluster_id: usize,
    /// Earliest EXIF capture timestamp in the burst.
    pub start_at: chrono::DateTime<chrono::Utc>,
    /// Latest EXIF capture timestamp in the burst.
    pub end_at: chrono::DateTime<chrono::Utc>,
    /// Indices into the input slice belonging to this burst (ordered by capture time).
    pub item_indices: Vec<usize>,
    /// Index into the input slice of the sharpest frame in this burst, if quality scores exist.
    pub sharpest_index: Option<usize>,
}

/// Computes pure-Rust Laplacian sharpness variance and over/under-exposure ratios for `img`.
#[must_use]
pub fn compute_laplacian_sharpness_and_exposure(img: &DynamicImage) -> MediaQualityMetrics {
    let w = img.width();
    let h = img.height();
    let scaled;
    let luma = if w > QUALITY_MAX_EDGE_PX || h > QUALITY_MAX_EDGE_PX {
        scaled = img.resize(
            QUALITY_MAX_EDGE_PX,
            QUALITY_MAX_EDGE_PX,
            FilterType::Triangle,
        );
        scaled.to_luma8()
    } else {
        img.to_luma8()
    };

    let gw = luma.width() as usize;
    let gh = luma.height() as usize;
    let raw = luma.as_raw();
    let total_px = raw.len().max(1);

    let mut over_cnt = 0usize;
    let mut under_cnt = 0usize;
    let mut luma_sum = 0u64;
    for &px in raw {
        luma_sum += u64::from(px);
        if px >= 250 {
            over_cnt += 1;
        } else if px <= 5 {
            under_cnt += 1;
        }
    }

    let overexposed_ratio = over_cnt as f32 / total_px as f32;
    let underexposed_ratio = under_cnt as f32 / total_px as f32;
    let mean_luminance = luma_sum as f32 / total_px as f32;

    let sharpness_variance = if gw >= 3 && gh >= 3 {
        let mut sum = 0.0f64;
        let mut sum_sq = 0.0f64;
        let mut count = 0usize;
        for y in 1..(gh - 1) {
            let row = y * gw;
            for x in 1..(gw - 1) {
                let c = f64::from(raw[row + x]);
                let top = f64::from(raw[(y - 1) * gw + x]);
                let bot = f64::from(raw[(y + 1) * gw + x]);
                let left = f64::from(raw[row + x - 1]);
                let right = f64::from(raw[row + x + 1]);
                let lap = 4.0 * c - top - bot - left - right;
                sum += lap;
                sum_sq += lap * lap;
                count += 1;
            }
        }
        if count == 0 {
            0.0
        } else {
            let n = count as f64;
            let mean = sum / n;
            (sum_sq / n - mean * mean).max(0.0)
        }
    } else {
        0.0
    };

    MediaQualityMetrics {
        sharpness_variance,
        overexposed_ratio,
        underexposed_ratio,
        mean_luminance,
        is_blurry: sharpness_variance < DEFAULT_BLUR_VARIANCE_THRESHOLD,
        is_overexposed: overexposed_ratio >= DEFAULT_EXPOSURE_CLIP_RATIO,
        is_underexposed: underexposed_ratio >= DEFAULT_EXPOSURE_CLIP_RATIO,
    }
}

/// Decodes an image file strictly read-only (never hydrating cloud placeholders) and returns
/// its [`MediaQualityMetrics`], or `None` if unreadable/non-image/cloud-dataless.
#[must_use]
pub fn analyze_image_quality_from_path(path: &Path) -> Option<MediaQualityMetrics> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || is_cloud_placeholder_metadata(&meta) {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut reader = ImageReader::new(BufReader::new(file))
        .with_guessed_format()
        .ok()?;
    let mut limits = Limits::default();
    limits.max_alloc = Some(QUALITY_DECODE_ALLOC_LIMIT);
    reader.limits(limits);
    let img = reader.decode().ok()?;
    Some(compute_laplacian_sharpness_and_exposure(&img))
}

/// Groups image [`MediaItem`] entries with `exif_taken_at` into burst clusters where adjacent
/// captures in the same parent directory are separated by `<= window_secs` (default `3s`).
///
/// Strictly read-only: performs ZERO item selection.
#[must_use]
pub fn cluster_exif_bursts(
    items: &[MediaItem],
    quality_by_path: &HashMap<PathBuf, MediaQualityMetrics>,
    window_secs: i64,
) -> Vec<ExifBurstCluster> {
    let effective_window = window_secs.max(0);
    let mut by_parent: HashMap<PathBuf, Vec<(usize, chrono::DateTime<chrono::Utc>)>> =
        HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        if item.kind != MediaKind::Image {
            continue;
        }
        let Some(taken_at) = item.exif_taken_at else {
            continue;
        };
        let parent = item
            .path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        by_parent.entry(parent).or_default().push((idx, taken_at));
    }

    let mut clusters = Vec::new();
    for (_parent, mut timed) in by_parent {
        if timed.len() < 2 {
            continue;
        }
        timed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

        let mut run_start = 0usize;
        for i in 1..=timed.len() {
            let split_here = if i == timed.len() {
                true
            } else {
                timed[i]
                    .1
                    .signed_duration_since(timed[i - 1].1)
                    .num_seconds()
                    > effective_window
            };
            if split_here {
                let slice = &timed[run_start..i];
                if slice.len() >= 2 {
                    let indices: Vec<usize> = slice.iter().map(|(idx, _)| *idx).collect();
                    let sharpest_index = pick_sharpest_index(&indices, items, quality_by_path);
                    clusters.push(ExifBurstCluster {
                        cluster_id: clusters.len(),
                        start_at: slice[0].1,
                        end_at: slice[slice.len() - 1].1,
                        item_indices: indices,
                        sharpest_index,
                    });
                }
                run_start = i;
            }
        }
    }

    clusters.sort_by(|a, b| {
        a.start_at
            .cmp(&b.start_at)
            .then_with(|| a.item_indices.cmp(&b.item_indices))
    });
    for (cid, cluster) in clusters.iter_mut().enumerate() {
        cluster.cluster_id = cid;
    }
    clusters
}

fn pick_sharpest_index(
    indices: &[usize],
    items: &[MediaItem],
    quality_by_path: &HashMap<PathBuf, MediaQualityMetrics>,
) -> Option<usize> {
    let mut best_idx: Option<usize> = None;
    let mut best_score = -1.0f64;
    let mut any_scored = false;

    for &idx in indices {
        let Some(item) = items.get(idx) else {
            continue;
        };
        if let Some(q) = quality_by_path.get(&item.path) {
            any_scored = true;
            let ord = q
                .sharpness_variance
                .partial_cmp(&best_score)
                .unwrap_or(Ordering::Equal);
            if best_idx.is_none() || ord == Ordering::Greater {
                best_score = q.sharpness_variance;
                best_idx = Some(idx);
            }
        }
    }
    if any_scored { best_idx } else { None }
}

/// Computes per-item [`MediaDiffBadge`] vectors for `group`, attaching `"Sharpest"` to the
/// sharpest frame in each EXIF burst (or image duplicate group when sharpness metrics differ).
///
/// Strictly read-only: never modifies selection state.
#[must_use]
pub fn compute_group_media_diff_badges_with_quality(
    group: &MediaDuplicateGroup,
    quality_by_path: &HashMap<PathBuf, MediaQualityMetrics>,
) -> Vec<Vec<MediaDiffBadge>> {
    let mut badges = crate::media_dedupe::compute_group_media_diff_badges(group);
    if group.kind != MediaKind::Image || group.items.len() < 2 {
        return badges;
    }

    let bursts = cluster_exif_bursts(
        &group.items,
        quality_by_path,
        DEFAULT_EXIF_BURST_WINDOW_SECS,
    );
    let mut sharpest_marked = false;
    for cluster in &bursts {
        if let Some(sharp_idx) = cluster.sharpest_index
            && let Some(q) = quality_by_path.get(&group.items[sharp_idx].path)
            && let Some(slot) = badges.get_mut(sharp_idx)
        {
            slot.push(MediaDiffBadge::SharpestFrame {
                label: "Sharpest".to_string(),
                sharpness_score: q.sharpness_score_u64(),
            });
            sharpest_marked = true;
        }
    }

    if !sharpest_marked {
        let all_indices: Vec<usize> = (0..group.items.len()).collect();
        if let Some(sharp_idx) = pick_sharpest_index(&all_indices, &group.items, quality_by_path)
            && let Some(best_q) = quality_by_path.get(&group.items[sharp_idx].path)
        {
            let has_spread = group.items.iter().any(|it| {
                quality_by_path
                    .get(&it.path)
                    .is_some_and(|other| other.sharpness_variance + 1.0 < best_q.sharpness_variance)
            });
            if has_spread && let Some(slot) = badges.get_mut(sharp_idx) {
                slot.push(MediaDiffBadge::SharpestFrame {
                    label: "Sharpest".to_string(),
                    sharpness_score: best_q.sharpness_score_u64(),
                });
            }
        }
    }

    badges
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};
    use image::{ImageBuffer, Luma};

    use super::*;

    fn make_checkerboard(size: u32) -> DynamicImage {
        let img = ImageBuffer::from_fn(size, size, |x, y| {
            if (x + y) % 2 == 0 {
                Luma([220u8])
            } else {
                Luma([30u8])
            }
        });
        DynamicImage::ImageLuma8(img)
    }

    fn make_flat(size: u32, val: u8) -> DynamicImage {
        let img = ImageBuffer::from_fn(size, size, |_, _| Luma([val]));
        DynamicImage::ImageLuma8(img)
    }

    fn dummy_item(path: &str, taken_at: Option<chrono::DateTime<chrono::Utc>>) -> MediaItem {
        MediaItem {
            path: PathBuf::from(path),
            kind: MediaKind::Image,
            size_bytes: 1024,
            width: Some(64),
            height: Some(64),
            bitrate: None,
            duration_ms: None,
            is_lossless: false,
            dhash: Some(0),
            audio_key: None,
            is_recommended_keep: false,
            exif_taken_at: taken_at,
            acoustic_fp: None,
        }
    }

    #[test]
    fn laplacian_sharpness_and_exposure_distinguish_sharp_blurry_over_and_under() {
        let sharp = compute_laplacian_sharpness_and_exposure(&make_checkerboard(64));
        let flat_blur = compute_laplacian_sharpness_and_exposure(&make_flat(64, 128));
        assert!(sharp.sharpness_variance > flat_blur.sharpness_variance);
        assert!(!sharp.is_blurry);
        assert!(flat_blur.is_blurry);

        let over = compute_laplacian_sharpness_and_exposure(&make_flat(32, 255));
        assert!(over.is_overexposed);
        assert!(!over.is_underexposed);

        let under = compute_laplacian_sharpness_and_exposure(&make_flat(32, 0));
        assert!(under.is_underexposed);
        assert!(!under.is_overexposed);
    }

    #[test]
    fn exif_burst_clustering_attaches_sharpest_badge_within_3s() {
        let t0 = Utc::now();
        let items = vec![
            dummy_item("/photos/burst_1.jpg", Some(t0)),
            dummy_item("/photos/burst_2.jpg", Some(t0 + Duration::seconds(2))),
            dummy_item("/photos/later.jpg", Some(t0 + Duration::seconds(15))),
        ];
        let mut qmap = HashMap::new();
        qmap.insert(
            PathBuf::from("/photos/burst_1.jpg"),
            compute_laplacian_sharpness_and_exposure(&make_flat(32, 120)),
        );
        qmap.insert(
            PathBuf::from("/photos/burst_2.jpg"),
            compute_laplacian_sharpness_and_exposure(&make_checkerboard(32)),
        );
        qmap.insert(
            PathBuf::from("/photos/later.jpg"),
            compute_laplacian_sharpness_and_exposure(&make_flat(32, 120)),
        );

        let clusters = cluster_exif_bursts(&items, &qmap, DEFAULT_EXIF_BURST_WINDOW_SECS);
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].item_indices, vec![0, 1]);
        assert_eq!(clusters[0].sharpest_index, Some(1));

        let group = MediaDuplicateGroup {
            kind: MediaKind::Image,
            group_key: "burst".to_string(),
            max_hamming_distance: 2,
            items,
            wasted_bytes: 2048,
        };
        let badges = compute_group_media_diff_badges_with_quality(&group, &qmap);
        assert!(badges[1].iter().any(
            |b| matches!(b, MediaDiffBadge::SharpestFrame { label, .. } if label == "Sharpest")
        ));
        assert!(
            !badges[0]
                .iter()
                .any(|b| matches!(b, MediaDiffBadge::SharpestFrame { .. }))
        );
    }
}
