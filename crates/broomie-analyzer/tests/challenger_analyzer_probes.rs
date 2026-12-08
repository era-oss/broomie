use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use broomie_analyzer::{
    AnalyzerError, LargeOldFilter, find_duplicates, find_empty_and_broken, find_large_old_files,
    scan_disk_tree,
};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

#[allow(clippy::unwrap_used)]
fn write_bytes(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut f = File::create(path).unwrap();
    f.write_all(data).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn find_duplicates_handles_zero_byte_symlinks_and_4097_byte_prefix_boundary() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // 1. Zero-byte files
    write_bytes(&root.join("empty/e1.dat"), &[]);
    write_bytes(&root.join("empty/e2.dat"), &[]);
    write_bytes(&root.join("empty/e3.dat"), &[]);

    // 2. Exact 4096-byte identical pair (fits inside 4 KiB prefix window)
    let exact_4k = vec![0x1A; 4096];
    write_bytes(&root.join("k4/a.bin"), &exact_4k);
    write_bytes(&root.join("k4/b.bin"), &exact_4k);

    // 3. Exact 4097-byte boundary: identical 4096-byte prefix, differing ONLY at byte index 4096 (4097th byte)
    let mut diff_at_4097_a = vec![0x2B; 4097];
    let mut diff_at_4097_b = vec![0x2B; 4097];
    diff_at_4097_a[4096] = 0x01;
    diff_at_4097_b[4096] = 0x02;
    write_bytes(&root.join("boundary/diff_a.bin"), &diff_at_4097_a);
    write_bytes(&root.join("boundary/diff_b.bin"), &diff_at_4097_b);

    // 4. Exact 4097-byte true duplicates
    let same_4097 = vec![0x3C; 4097];
    write_bytes(&root.join("boundary/same_a.bin"), &same_4097);
    write_bytes(&root.join("boundary/same_b.bin"), &same_4097);

    // 5. Symlinks to duplicate files and symlink to directory containing duplicates
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            root.join("boundary/same_a.bin"),
            root.join("boundary/link_to_same_a.bin"),
        )
        .unwrap();
        std::os::unix::fs::symlink(root.join("boundary"), root.join("boundary_dir_link")).unwrap();
    }

    let cancel = CancellationToken::new();

    // With min_size_bytes = 1: zero-byte files are scanned but excluded from duplicate groups
    let rep_min1 = find_duplicates(root, 1, &cancel).unwrap();
    assert_eq!(
        rep_min1.scanned_files, 9,
        "must count only the 9 real regular files, never symlinks"
    );
    assert_eq!(
        rep_min1.groups.len(),
        2,
        "only exact 4096-byte pair and exact 4097-byte pair should match; 4097-byte diff must NOT match"
    );
    assert!(
        rep_min1.groups.iter().all(|g| !g
            .paths
            .iter()
            .any(|p| p.ends_with("diff_a.bin") || p.ends_with("diff_b.bin"))),
        "files differing at byte 4097 must NEVER be grouped as duplicates"
    );
    assert!(
        rep_min1
            .groups
            .iter()
            .all(|g| !g.paths.iter().any(|p| p.to_string_lossy().contains("link"))),
        "symlinks must NEVER appear in DuplicateGroup.paths"
    );
    assert_eq!(rep_min1.total_wasted_bytes, 4096 + 4097);

    // With min_size_bytes = 0: zero-byte files form a group with wasted_bytes = 0 without panic
    let rep_min0 = find_duplicates(root, 0, &cancel).unwrap();
    assert_eq!(rep_min0.scanned_files, 9);
    assert_eq!(rep_min0.groups.len(), 3);
    let zero_group = rep_min0
        .groups
        .iter()
        .find(|g| g.file_size == 0)
        .expect("zero-byte group present when min_size_bytes = 0");
    assert_eq!(zero_group.paths.len(), 3);
    assert_eq!(zero_group.wasted_bytes, 0);
    assert_eq!(rep_min0.total_wasted_bytes, 4096 + 4097);
}

#[test]
fn scan_disk_tree_handles_symlink_loops_and_precancelled_tokens() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    let dir_a = root.join("dir_a");
    let dir_b = root.join("dir_b");
    write_bytes(&dir_a.join("f1.bin"), &[1u8; 1024]);
    write_bytes(&dir_b.join("f2.bin"), &[2u8; 2048]);

    #[cfg(unix)]
    {
        // Self-loop, mutual loop, and loop back to scan root
        std::os::unix::fs::symlink(root, dir_a.join("loop_to_root")).unwrap();
        std::os::unix::fs::symlink(&dir_a, dir_a.join("self_loop")).unwrap();
        std::os::unix::fs::symlink(&dir_b, dir_a.join("to_b")).unwrap();
        std::os::unix::fs::symlink(&dir_a, dir_b.join("to_a")).unwrap();
    }

    let cancel = CancellationToken::new();
    let tree = scan_disk_tree(root, None, &cancel).unwrap();
    assert!(tree.is_dir);
    assert_eq!(tree.dir_count, 2);
    // Regular files contribute 1024 + 2048 = 3072 bytes (symlinks add only small symlink target path lengths if counted).
    assert!(tree.apparent_bytes >= 3072);
    assert!(
        tree.apparent_bytes < 4096,
        "symlink loops must not inflate tree size"
    );

    // Pre-cancelled CancellationToken must abort immediately across all analyzer entrypoints
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        scan_disk_tree(root, None, &cancelled),
        Err(AnalyzerError::Cancelled)
    ));
    assert!(matches!(
        find_duplicates(root, 0, &cancelled),
        Err(AnalyzerError::Cancelled)
    ));
    assert!(matches!(
        find_large_old_files(
            root,
            &LargeOldFilter {
                min_size_bytes: 0,
                min_age_days: None,
                top: 10,
                include_cloud_placeholders: false,
            },
            &cancelled
        ),
        Err(AnalyzerError::Cancelled)
    ));
    assert!(matches!(
        find_empty_and_broken(root, &cancelled),
        Err(AnalyzerError::Cancelled)
    ));
}

#[test]
fn find_duplicates_three_point_sample_rejects_middle_and_suffix_mismatches() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // 64 KiB files sharing identical 4 KiB prefix & suffix, differing ONLY in the middle.
    let mut mid_a = vec![0xAAu8; 64 * 1024];
    let mut mid_b = vec![0xAAu8; 64 * 1024];
    mid_a[32 * 1024] = 0x11;
    mid_b[32 * 1024] = 0x22;
    write_bytes(&root.join("mid_a.bin"), &mid_a);
    write_bytes(&root.join("mid_b.bin"), &mid_b);

    // 64 KiB files sharing identical 4 KiB prefix & middle, differing ONLY at the very last byte.
    let mut suf_a = vec![0xBBu8; 64 * 1024];
    let mut suf_b = vec![0xBBu8; 64 * 1024];
    suf_a[64 * 1024 - 1] = 0x33;
    suf_b[64 * 1024 - 1] = 0x44;
    write_bytes(&root.join("suf_a.bin"), &suf_a);
    write_bytes(&root.join("suf_b.bin"), &suf_b);

    // True 64 KiB duplicates.
    let same = vec![0xCCu8; 64 * 1024];
    write_bytes(&root.join("same_a.bin"), &same);
    write_bytes(&root.join("same_b.bin"), &same);

    let cancel = CancellationToken::new();
    let report = find_duplicates(root, 1, &cancel).unwrap();
    assert_eq!(report.scanned_files, 6);
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[0].file_size, 64 * 1024);
    assert_eq!(report.groups[0].paths.len(), 2);
    assert!(report.groups[0].paths[0].ends_with("same_a.bin"));
    assert!(report.groups[0].paths[1].ends_with("same_b.bin"));
    assert_eq!(report.total_wasted_bytes, 64 * 1024);
}
