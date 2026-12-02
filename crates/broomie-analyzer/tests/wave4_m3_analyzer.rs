#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use broomie_analyzer::{
    CachedMediaHash, DiskTreeNode, MediaHashCache, MediaKind, MftRecordEntry,
    build_disk_tree_from_mft_records, build_nested_bar_rows, compute_image_dhash,
    compute_squarified_treemap, find_broken_and_mismatched_files, find_media_duplicates,
    hamming_distance,
};
use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn write_bytes(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut f = File::create(path).unwrap();
    f.write_all(data).unwrap();
    f.sync_all().unwrap();
}

fn make_tree_node(
    name: &str,
    size_bytes: u64,
    is_dir: bool,
    children: Vec<DiskTreeNode>,
) -> DiskTreeNode {
    DiskTreeNode {
        name: name.to_string(),
        path: PathBuf::from(format!("/mock/{name}")),
        size_bytes,
        apparent_bytes: size_bytes,
        file_count: if is_dir {
            children.iter().map(|c| c.file_count).sum()
        } else {
            1
        },
        dir_count: if is_dir {
            children
                .iter()
                .map(|c| c.dir_count + u64::from(c.is_dir))
                .sum()
        } else {
            0
        },
        is_dir,
        modified_at: None,
        children,
    }
}

fn make_test_image(width: u32, height: u32, inverse_pattern: bool) -> DynamicImage {
    let mut img = RgbImage::new(width, height);
    for y in 0..height {
        for x in 0..width {
            let base = ((x * 255) / width.max(1)) as u8;
            let stripe = if ((x / 16) + (y / 16)) % 2 == 0 {
                40
            } else {
                0
            };
            let luma = if inverse_pattern {
                255u8.saturating_sub(base).saturating_sub(stripe)
            } else {
                base.saturating_add(stripe)
            };
            img.put_pixel(x, y, Rgb([luma, luma / 2, (y * 255 / height.max(1)) as u8]));
        }
    }
    DynamicImage::ImageRgb8(img)
}

fn encode_image_bytes(img: &DynamicImage, fmt: ImageFormat) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    img.write_to(&mut buf, fmt).unwrap();
    buf.into_inner()
}

/// Builds a minimal valid ZIP archive containing one stored entry (`hello.txt`).
fn make_minimal_zip(filename: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let name_bytes = filename.as_bytes();
    let crc = 0u32; // CRC is not verified by structural EOCD check; valid enough for container tests.
    let size = payload.len() as u32;

    // Local file header
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // compression (stored)
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(payload);

    let cd_offset = out.len() as u32;
    // Central directory header
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name_bytes);

    let cd_size = (out.len() as u32) - cd_offset;
    // EOCD
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Builds a minimal MP3 file with ID3v2.3 TPE1/TIT2 tags and MPEG-1 Layer III frames.
fn make_tagged_mp3(artist: &str, title: &str, frame_count: usize) -> Vec<u8> {
    fn id3_text_frame(id: &[u8; 4], text: &str) -> Vec<u8> {
        let mut body = Vec::with_capacity(1 + text.len());
        body.push(0x03); // UTF-8
        body.extend_from_slice(text.as_bytes());
        let mut frame = Vec::new();
        frame.extend_from_slice(id);
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&[0u8, 0u8]);
        frame.extend_from_slice(&body);
        frame
    }

    let mut frames = Vec::new();
    frames.extend_from_slice(&id3_text_frame(b"TPE1", artist));
    frames.extend_from_slice(&id3_text_frame(b"TIT2", title));

    // Syncsafe size for ID3v2.3 header
    let sz = frames.len() as u32;
    let syncsafe = [
        ((sz >> 21) & 0x7F) as u8,
        ((sz >> 14) & 0x7F) as u8,
        ((sz >> 7) & 0x7F) as u8,
        (sz & 0x7F) as u8,
    ];

    let mut out = Vec::new();
    out.extend_from_slice(b"ID3");
    out.extend_from_slice(&[3, 0, 0]); // v2.3.0
    out.extend_from_slice(&syncsafe);
    out.extend_from_slice(&frames);

    // MPEG1 Layer 3, 128 kbps (index 9 -> 0x90), 44100 Hz (index 0), no padding -> 417 bytes/frame
    for _ in 0..frame_count {
        let mut frame = vec![0u8; 417];
        frame[0] = 0xFF;
        frame[1] = 0xFB;
        frame[2] = 0x90;
        frame[3] = 0x00;
        out.extend_from_slice(&frame);
    }
    out
}

#[derive(Default)]
struct MockMediaCache {
    records: Mutex<HashMap<(PathBuf, i64, u64), CachedMediaHash>>,
    put_batches: AtomicUsize,
}

impl MediaHashCache for MockMediaCache {
    fn get(&self, path: &Path, mtime_secs: i64, size_bytes: u64) -> Option<CachedMediaHash> {
        self.records
            .lock()
            .unwrap()
            .get(&(path.to_path_buf(), mtime_secs, size_bytes))
            .cloned()
    }

    fn put_batch(&self, records: &[CachedMediaHash]) {
        self.put_batches.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.records.lock().unwrap();
        for rec in records {
            guard.insert(
                (rec.path.clone(), rec.mtime_secs, rec.size_bytes),
                rec.clone(),
            );
        }
    }
}

#[test]
fn squarified_treemap_geometry_and_other_bucketing() {
    let children = vec![
        make_tree_node("alpha", 500, true, Vec::new()),
        make_tree_node("beta", 300, false, Vec::new()),
        make_tree_node("gamma", 120, false, Vec::new()),
        make_tree_node("delta", 50, false, Vec::new()),
        make_tree_node("epsilon", 30, false, Vec::new()),
        make_tree_node("zero", 0, false, Vec::new()),
    ];
    let root = make_tree_node("root", 1000, true, children);

    // Test both landscape and portrait aspect ratios.
    for (width, height) in [(120.0_f32, 80.0_f32), (75.0_f32, 160.0_f32)] {
        let rects = compute_squarified_treemap(&root, width, height, 10);
        assert_eq!(rects.len(), 5, "zero-byte child must be filtered out");

        let mut total_area = 0.0_f64;
        for (i, r) in rects.iter().enumerate() {
            assert!(r.w > 0.0 && r.h > 0.0);
            assert!(r.x >= 0.0 && r.y >= 0.0);
            assert!(r.x + r.w <= width + 1e-4, "exceeds width: {r:?}");
            assert!(r.y + r.h <= height + 1e-4, "exceeds height: {r:?}");
            assert_eq!(r.depth, 1);
            total_area += f64::from(r.w) * f64::from(r.h);

            for other in &rects[(i + 1)..] {
                let separated_x =
                    (r.x + r.w <= other.x + 1e-5) || (other.x + other.w <= r.x + 1e-5);
                let separated_y =
                    (r.y + r.h <= other.y + 1e-5) || (other.y + other.h <= r.y + 1e-5);
                assert!(
                    separated_x || separated_y,
                    "overlapping rects: {r:?} vs {other:?}"
                );
            }
        }

        let expected_area = f64::from(width) * f64::from(height);
        assert!(
            (total_area - expected_area).abs() < 1e-2,
            "area mismatch: {total_area} vs {expected_area}"
        );
    }

    // max_items folding: 5 nonzero items folded to max_items = 3 => 2 top + "Other (3 items)"
    let folded = compute_squarified_treemap(&root, 100.0, 100.0, 3);
    assert_eq!(folded.len(), 3);
    let other = folded.iter().find(|r| r.name == "Other (3 items)").unwrap();
    assert_eq!(other.size_bytes, 120 + 50 + 30);

    // Empty / invalid dimension checks
    assert!(compute_squarified_treemap(&root, 0.0, 100.0, 10).is_empty());
    assert!(compute_squarified_treemap(&root, 100.0, -5.0, 10).is_empty());
    assert!(compute_squarified_treemap(&root, 100.0, 100.0, 0).is_empty());
    let empty_root = make_tree_node(
        "empty",
        0,
        true,
        vec![make_tree_node("z", 0, false, vec![])],
    );
    assert!(compute_squarified_treemap(&empty_root, 100.0, 100.0, 10).is_empty());
}

#[test]
fn nested_bar_rows_sort_limit_and_render_bars() {
    let sub_a = make_tree_node("small_sub", 100, false, Vec::new());
    let sub_b = make_tree_node("big_sub", 400, false, Vec::new());
    // Intentionally unsorted children to verify sorting at every level
    let dir_a = make_tree_node("dir_a", 500, true, vec![sub_a, sub_b]);
    let file_b = make_tree_node("file_b", 500, false, Vec::new());
    let small_root_child = make_tree_node("tiny", 10, false, Vec::new());
    let root = make_tree_node("root", 1010, true, vec![small_root_child, file_b, dir_a]);

    let rows = build_nested_bar_rows(&root, 2, 10, 20);
    assert_eq!(rows.len(), 6);
    assert_eq!(rows[0].name, "root");
    assert_eq!(rows[0].depth, 0);
    assert_eq!(rows[0].bar.chars().count(), 20);
    assert!(rows[0].bar.chars().all(|c| c == '█'));

    // `dir_a` and `file_b` both have 500; alphabetical tie-break puts `dir_a` first
    assert_eq!(rows[1].name, "dir_a");
    assert_eq!(rows[1].depth, 1);
    assert!(!rows[1].is_last_sibling);

    assert_eq!(rows[2].name, "big_sub");
    assert_eq!(rows[2].depth, 2);
    assert!(!rows[2].is_last_sibling);

    assert_eq!(rows[3].name, "small_sub");
    assert_eq!(rows[3].depth, 2);
    assert!(rows[3].is_last_sibling);

    assert_eq!(rows[4].name, "file_b");
    assert_eq!(rows[4].depth, 1);
    assert!(!rows[4].is_last_sibling);

    assert_eq!(rows[5].name, "tiny");
    assert_eq!(rows[5].depth, 1);
    assert!(rows[5].is_last_sibling);
    assert_eq!(rows[5].bar.chars().count(), 20);

    // Depth & row limits
    let limited_depth = build_nested_bar_rows(&root, 1, 10, 10);
    assert!(limited_depth.iter().all(|r| r.depth <= 1));
    let limited_rows = build_nested_bar_rows(&root, 3, 2, 10);
    assert_eq!(limited_rows.len(), 2);
}

#[test]
fn media_dedupe_clusters_similar_images_ranks_lossless_and_caches() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    let hi_res = make_test_image(128, 128, false);
    let lo_res = hi_res.resize_exact(64, 64, image::imageops::FilterType::Triangle);
    let distinct = make_test_image(128, 128, true);

    assert!(
        hamming_distance(compute_image_dhash(&hi_res), compute_image_dhash(&lo_res)) <= 6,
        "resized gradient image should have small dHash distance"
    );
    assert!(
        hamming_distance(compute_image_dhash(&hi_res), compute_image_dhash(&distinct)) > 12,
        "orthogonal gradient should have large dHash distance"
    );

    let png_path = root.join("photo_master.png");
    let jpg_path = root.join("photo_copy.jpg");
    let other_path = root.join("different.png");
    write_bytes(&png_path, &encode_image_bytes(&hi_res, ImageFormat::Png));
    write_bytes(&jpg_path, &encode_image_bytes(&lo_res, ImageFormat::Jpeg));
    write_bytes(
        &other_path,
        &encode_image_bytes(&distinct, ImageFormat::Png),
    );

    // Also place two audio tracks with same artist/title and close duration
    let mp3_a = root.join("a_low.mp3");
    let mp3_b = root.join("b_longer.mp3");
    let mp3_c = root.join("c_diff_duration.mp3");
    write_bytes(&mp3_a, &make_tagged_mp3("The Example", "Test Song", 60));
    write_bytes(
        &mp3_b,
        &make_tagged_mp3("  the   example ", "TEST SONG", 65),
    );
    write_bytes(&mp3_c, &make_tagged_mp3("The Example", "Test Song", 300));

    let cache = MockMediaCache::default();
    let cancel = CancellationToken::new();

    let report1 = find_media_duplicates(root, 6, false, Some(&cache), &cancel).unwrap();
    assert_eq!(report1.scanned_images, 3);
    assert_eq!(report1.scanned_audio, 3);
    assert_eq!(report1.cache_hits, 0);
    assert!(!report1.video_skipped_no_ffmpeg);
    assert_eq!(cache.put_batches.load(Ordering::SeqCst), 1);

    let image_group = report1
        .groups
        .iter()
        .find(|g| g.kind == MediaKind::Image)
        .expect("expected perceptual image duplicate group");
    assert_eq!(image_group.items.len(), 2);
    assert_eq!(image_group.items[0].path, png_path);
    assert!(image_group.items[0].is_recommended_keep);
    assert!(!image_group.items[1].is_recommended_keep);
    assert_eq!(image_group.wasted_bytes, image_group.items[1].size_bytes);

    let audio_group = report1
        .groups
        .iter()
        .find(|g| g.kind == MediaKind::Audio)
        .expect("expected audio duplicate group");
    assert_eq!(audio_group.items.len(), 2);
    assert!(audio_group.items[0].is_recommended_keep);
    assert!(!audio_group.items[1].is_recommended_keep);
    assert_eq!(audio_group.wasted_bytes, audio_group.items[1].size_bytes);

    let expected_total: u64 = report1.groups.iter().map(|g| g.wasted_bytes).sum();
    assert_eq!(report1.total_wasted_bytes, expected_total);

    // Second run hits the cache cleanly with zero extra `put_batch` writes.
    let report2 = find_media_duplicates(root, 6, false, Some(&cache), &cancel).unwrap();
    assert_eq!(report2.cache_hits, 6);
    assert_eq!(cache.put_batches.load(Ordering::SeqCst), 1);
    assert_eq!(report2.groups, report1.groups);
}

#[test]
fn media_dedupe_handles_video_flag_without_error() {
    let tmp = tempdir().unwrap();
    write_bytes(&tmp.path().join("clip.mp4"), b"not-a-real-mp4-container");

    let cancel = CancellationToken::new();
    let report = find_media_duplicates(tmp.path(), 6, true, None, &cancel).unwrap();
    // Whether ffmpeg is installed or not on the test host, scanning completes without error.
    if report.video_skipped_no_ffmpeg {
        assert_eq!(report.scanned_video, 0);
    } else {
        assert_eq!(report.scanned_video, 1);
    }
}

#[test]
fn broken_and_mismatched_files_detects_corruption_and_ignores_valid_containers() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    let img = make_test_image(32, 32, false);
    let valid_png = encode_image_bytes(&img, ImageFormat::Png);
    let valid_jpg = encode_image_bytes(&img, ImageFormat::Jpeg);
    let valid_zip = make_minimal_zip("word/document.xml", b"<w:document/>");
    let valid_pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n".to_vec();

    // Valid files
    write_bytes(&root.join("ok.png"), &valid_png);
    write_bytes(&root.join("ok.jpg"), &valid_jpg);
    write_bytes(&root.join("ok.zip"), &valid_zip);
    write_bytes(&root.join("ok.pdf"), &valid_pdf);
    // ZIP-based container extensions must NOT be false-flagged
    write_bytes(&root.join("report.docx"), &valid_zip);
    write_bytes(&root.join("lib.jar"), &valid_zip);

    // Bad extension: valid PNG saved as `.jpg`
    let misnamed_png = root.join("actually_png.jpg");
    write_bytes(&misnamed_png, &valid_png);

    // Truncated / broken files
    let bad_png = root.join("truncated.png");
    write_bytes(&bad_png, &valid_png[..valid_png.len() - 12]);

    let bad_jpg = root.join("truncated.jpg");
    write_bytes(&bad_jpg, &valid_jpg[..valid_jpg.len() - 4]);

    let bad_zip = root.join("truncated.zip");
    write_bytes(&bad_zip, &valid_zip[..valid_zip.len() - 10]);

    let bad_pdf = root.join("truncated.pdf");
    write_bytes(&bad_pdf, b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n");

    let cancel = CancellationToken::new();
    let report = find_broken_and_mismatched_files(root, true, &cancel).unwrap();

    assert_eq!(report.scanned_files, 11);

    // Only `actually_png.jpg` should be flagged as bad extension (not `.docx`/`.jar`!)
    assert_eq!(report.bad_extensions.len(), 1);
    assert_eq!(report.bad_extensions[0].path, misnamed_png);
    assert_eq!(report.bad_extensions[0].current_extension, "jpg");
    assert_eq!(report.bad_extensions[0].detected_extension, "png");

    // All 4 truncated files must be flagged, and `actually_png.jpg` must NOT be falsely broken.
    let broken_paths: Vec<&PathBuf> = report.broken_files.iter().map(|b| &b.path).collect();
    assert_eq!(
        report.broken_files.len(),
        4,
        "broken: {:?}",
        report.broken_files
    );
    assert!(broken_paths.contains(&&bad_png));
    assert!(broken_paths.contains(&&bad_jpg));
    assert!(broken_paths.contains(&&bad_zip));
    assert!(broken_paths.contains(&&bad_pdf));
    assert!(!broken_paths.contains(&&misnamed_png));

    // Sorted by size descending
    for pair in report.broken_files.windows(2) {
        assert!(pair[0].size_bytes >= pair[1].size_bytes);
    }

    // Disabling bad-extension checks skips bad_extensions
    let report_no_ext = find_broken_and_mismatched_files(root, false, &cancel).unwrap();
    assert!(report_no_ext.bad_extensions.is_empty());
    assert_eq!(report_no_ext.broken_files.len(), 4);
}

#[test]
fn mft_record_tree_builder_aggregates_sorts_and_guards_cycles() {
    let records = vec![
        MftRecordEntry {
            file_ref_number: 5,
            parent_file_ref_number: 5,
            name: "C:\\".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 10,
            parent_file_ref_number: 5,
            name: "small_dir".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 11,
            parent_file_ref_number: 5,
            name: "big_dir".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 12,
            parent_file_ref_number: 10,
            name: "a.txt".to_string(),
            size_bytes: 150,
            is_dir: false,
        },
        MftRecordEntry {
            file_ref_number: 13,
            parent_file_ref_number: 11,
            name: "b.bin".to_string(),
            size_bytes: 900,
            is_dir: false,
        },
        MftRecordEntry {
            file_ref_number: 14,
            parent_file_ref_number: 11,
            name: "nested".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 15,
            parent_file_ref_number: 14,
            name: "c.bin".to_string(),
            size_bytes: 300,
            is_dir: false,
        },
        // Cycle: directory 14 also appears as a child of 15? Or directory 20 <-> 21 cycle under 10
        MftRecordEntry {
            file_ref_number: 20,
            parent_file_ref_number: 10,
            name: "cyc_a".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 21,
            parent_file_ref_number: 20,
            name: "cyc_b".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
        MftRecordEntry {
            file_ref_number: 20,
            parent_file_ref_number: 21,
            name: "cyc_a".to_string(),
            size_bytes: 0,
            is_dir: true,
        },
    ];

    let tree = build_disk_tree_from_mft_records(Path::new("/mnt/c"), 5, &records).unwrap();
    assert_eq!(tree.size_bytes, 1350);
    assert_eq!(tree.apparent_bytes, 1350);
    assert_eq!(tree.file_count, 3);
    // Dirs: small_dir (10), big_dir (11), nested (14), cyc_a (20), cyc_b (21) => 5
    assert_eq!(tree.dir_count, 5);
    assert_eq!(tree.children.len(), 2);
    assert_eq!(tree.children[0].name, "big_dir");
    assert_eq!(tree.children[0].size_bytes, 1200);
    assert_eq!(tree.children[1].name, "small_dir");
    assert_eq!(tree.children[1].size_bytes, 150);

    // Missing root FRN returns None
    assert!(build_disk_tree_from_mft_records(Path::new("/mnt/c"), 999, &records).is_none());
}
