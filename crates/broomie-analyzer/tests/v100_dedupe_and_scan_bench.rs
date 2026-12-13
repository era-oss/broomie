//! Milestone 6 (`v1.0.0 GA`) — `broomie-analyzer` Disk Scan & 2-Phase BLAKE3 Deduplication Benchmark.
//!
//! Builds a deterministic 10,500-file on-disk tree containing:
//! - 800 true duplicate clusters (8,000 files spanning `4 KiB`, `8 KiB`, and `16 KiB` tiers)
//! - 400 prefix-collision near-duplicates (`16 KiB` files sharing identical `4 KiB` prefix but
//!   differing mid-file, verifying 0 false-positive duplicate groups)
//! - 2,100 unique files
//!
//! Outputs structured `[v100_bench]` metric lines (`MB/s`, `files/sec`, `elapsed_ms`) and enforces
//! strict `#[cfg(not(debug_assertions))]` release latency budgets alongside generous debug ceilings.

use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use broomie_analyzer::{find_duplicates, scan_disk_tree};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

#[cfg(all(windows, debug_assertions))]
mod common;

type TestResult = Result<(), Box<dyn Error>>;

const DIR_BUCKETS: usize = 100;
const UNIQUE_FILES: usize = 2_100;
const PREFIX_COLLISION_PAIRS: usize = 200;
const DUP_CLUSTERS_4K: usize = 400;
const DUP_CLUSTERS_8K: usize = 200;
const DUP_CLUSTERS_16K: usize = 200;
const FILES_PER_DUP_CLUSTER: usize = 10;

const TOTAL_FILES: usize = UNIQUE_FILES
    + PREFIX_COLLISION_PAIRS * 2
    + (DUP_CLUSTERS_4K + DUP_CLUSTERS_8K + DUP_CLUSTERS_16K) * FILES_PER_DUP_CLUSTER;

const EXPECTED_DUP_GROUPS: usize = DUP_CLUSTERS_4K + DUP_CLUSTERS_8K + DUP_CLUSTERS_16K;
const EXPECTED_WASTED_BYTES: u64 = (DUP_CLUSTERS_4K as u64 * 9 * 4096)
    + (DUP_CLUSTERS_8K as u64 * 9 * 8192)
    + (DUP_CLUSTERS_16K as u64 * 9 * 16_384);

fn write_deterministic_file(path: &Path, buf: &[u8]) -> TestResult {
    let mut file = File::create(path)?;
    file.write_all(buf)?;
    Ok(())
}

fn fill_pattern(dst: &mut [u8], tag: u64, salt: u64) {
    let tag_bytes = tag.to_le_bytes();
    let salt_bytes = salt.to_le_bytes();
    for (idx, byte) in dst.iter_mut().enumerate() {
        let base = ((idx.wrapping_mul(31) ^ (idx >> 4)) & 0xFF) as u8;
        *byte = base ^ tag_bytes[idx & 7] ^ salt_bytes[(idx >> 3) & 7];
    }
}

#[test]
fn v100_bench_scan_disk_tree_and_blake3_dedupe_10k_files() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("bench_tree");
    fs::create_dir_all(&root)?;

    for b in 0..DIR_BUCKETS {
        fs::create_dir_all(root.join(format!("bucket_{b:02}")))?;
    }

    let mut total_bytes: u64 = 0;
    let mut file_seq: usize = 0;

    // 1. 2,100 unique files across buckets (4,096..=6,195 bytes)
    let mut unique_buf = Vec::with_capacity(6_200);
    for i in 0..UNIQUE_FILES {
        let sz = 4096 + (i % 2048);
        unique_buf.resize(sz, 0);
        fill_pattern(&mut unique_buf, i as u64 + 1, 0xA5A5_5A5A);
        let bucket = file_seq % DIR_BUCKETS;
        let path = root.join(format!("bucket_{bucket:02}/uniq_{i:04}.bin"));
        write_deterministic_file(&path, &unique_buf)?;
        total_bytes = total_bytes.saturating_add(sz as u64);
        file_seq += 1;
    }

    // 2. 200 pairs (400 files) of 16 KiB near-duplicates sharing identical 4 KiB prefix
    let mut near_a = vec![0u8; 16_384];
    let mut near_b = vec![0u8; 16_384];
    for p in 0..PREFIX_COLLISION_PAIRS {
        fill_pattern(&mut near_a, 10_000 + p as u64, 0x1111_2222);
        near_b.copy_from_slice(&near_a);
        // Differ only in the middle/tail beyond 4 KiB prefix
        near_b[8192] ^= 0xFF;
        near_b[16_383] ^= 0x01;

        let b_a = file_seq % DIR_BUCKETS;
        write_deterministic_file(
            &root.join(format!("bucket_{b_a:02}/near_{p:03}_a.bin")),
            &near_a,
        )?;
        file_seq += 1;

        let b_b = file_seq % DIR_BUCKETS;
        write_deterministic_file(
            &root.join(format!("bucket_{b_b:02}/near_{p:03}_b.bin")),
            &near_b,
        )?;
        file_seq += 1;

        total_bytes = total_bytes.saturating_add(32_768);
    }

    // 3. 800 exact duplicate clusters x 10 files = 8,000 files (4 KiB, 8 KiB, 16 KiB)
    let mut cluster_id: u64 = 0;
    for &(clusters, size) in &[
        (DUP_CLUSTERS_4K, 4096usize),
        (DUP_CLUSTERS_8K, 8192usize),
        (DUP_CLUSTERS_16K, 16_384usize),
    ] {
        let mut buf = vec![0u8; size];
        for _ in 0..clusters {
            fill_pattern(&mut buf, 50_000 + cluster_id, 0xCAFE_BABE);
            for copy in 0..FILES_PER_DUP_CLUSTER {
                let bucket = file_seq % DIR_BUCKETS;
                let path = root.join(format!(
                    "bucket_{bucket:02}/dup_{cluster_id:03}_copy_{copy:02}.bin"
                ));
                write_deterministic_file(&path, &buf)?;
                total_bytes = total_bytes.saturating_add(size as u64);
                file_seq += 1;
            }
            cluster_id += 1;
        }
    }
    assert_eq!(file_seq, TOTAL_FILES);

    let cancel = CancellationToken::new();

    // Keep the debug scan on the fixture-only walker, independent of the amount of NTFS
    // metadata on the runner. Release continues to benchmark normal dispatch.
    let scan_root = root.as_path();
    #[cfg(all(windows, debug_assertions))]
    let fixture_root = common::fixture_scan_root(scan_root)?;
    #[cfg(all(windows, debug_assertions))]
    let scan_root = fixture_root.as_ref();

    // Benchmark 1: `scan_disk_tree`
    let t_scan = Instant::now();
    let tree = scan_disk_tree(scan_root, None, &cancel)?;
    let scan_elapsed = t_scan.elapsed();
    let scan_ms = scan_elapsed.as_secs_f64() * 1000.0;
    let scan_secs = scan_elapsed.as_secs_f64().max(1e-6);
    let scan_files_per_sec = tree.file_count as f64 / scan_secs;
    let scan_mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / scan_secs;

    assert_eq!(tree.file_count, TOTAL_FILES as u64);
    assert_eq!(tree.dir_count, DIR_BUCKETS as u64);
    assert_eq!(tree.apparent_bytes, total_bytes);

    println!(
        "[v100_bench] analyzer_scan_disk_tree files={} dirs={} total_mb={:.2} elapsed_ms={:.2} files/sec={:.1} MB/s={:.2}",
        tree.file_count,
        tree.dir_count,
        total_bytes as f64 / (1024.0 * 1024.0),
        scan_ms,
        scan_files_per_sec,
        scan_mb_per_sec
    );

    // Benchmark 2: 2-phase BLAKE3 `find_duplicates`
    let t_dup = Instant::now();
    let dup_report = find_duplicates(&root, 1, &cancel)?;
    let dup_elapsed = t_dup.elapsed();
    let dup_ms = dup_elapsed.as_secs_f64() * 1000.0;
    let dup_secs = dup_elapsed.as_secs_f64().max(1e-6);
    let dup_files_per_sec = dup_report.scanned_files as f64 / dup_secs;
    let dup_mb_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / dup_secs;

    assert_eq!(dup_report.scanned_files, TOTAL_FILES as u64);
    assert_eq!(dup_report.groups.len(), EXPECTED_DUP_GROUPS);
    assert_eq!(dup_report.total_wasted_bytes, EXPECTED_WASTED_BYTES);

    println!(
        "[v100_bench] analyzer_find_duplicates files={} groups={} wasted_mb={:.2} elapsed_ms={:.2} files/sec={:.1} MB/s={:.2}",
        dup_report.scanned_files,
        dup_report.groups.len(),
        dup_report.total_wasted_bytes as f64 / (1024.0 * 1024.0),
        dup_ms,
        dup_files_per_sec,
        dup_mb_per_sec
    );

    // Release vs debug latency budgets
    #[cfg(not(debug_assertions))]
    {
        assert!(
            scan_ms <= 5_000.0,
            "release scan_disk_tree budget exceeded: {scan_ms:.2} ms > 5000 ms"
        );
        assert!(
            scan_files_per_sec >= 2_000.0,
            "release scan_disk_tree throughput too low: {scan_files_per_sec:.1} files/sec"
        );
        assert!(
            dup_ms <= 8_000.0,
            "release find_duplicates budget exceeded: {dup_ms:.2} ms > 8000 ms"
        );
        assert!(
            dup_mb_per_sec >= 10.0,
            "release find_duplicates throughput too low: {dup_mb_per_sec:.2} MB/s"
        );
    }

    // Absolute ceilings for the debug (unoptimised) build, separate from release budgets.
    #[cfg(debug_assertions)]
    {
        assert!(
            scan_ms <= 30_000.0,
            "debug scan_disk_tree ceiling exceeded: {scan_ms:.2} ms > 30000 ms"
        );
        assert!(
            dup_ms <= 45_000.0,
            "debug find_duplicates ceiling exceeded: {dup_ms:.2} ms > 45000 ms"
        );
    }

    Ok(())
}
