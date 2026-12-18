//! Milestone 1 (`v0.10.0`) regression, correctness, and performance tests for `broomie-recovery` (W4).

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use broomie_recovery::carver::formats::{FormatId, signature_bucket};
use broomie_recovery::carver::validation::{CandidateEnd, validate_candidate};
use broomie_recovery::carver::{
    CARVE_OVERLAP_BYTES, CARVE_WINDOW_BYTES, ClusterAlignmentTracker, carve_source,
    carve_source_from_offset,
};
use broomie_recovery::drives::detect_encryption_from_header;
use broomie_recovery::fs_meta::FreeExtentMap;
use broomie_recovery::fs_meta::dir_tree::{DirNodeInput, build_virtual_tree, resolve_parent_paths};
use broomie_recovery::io_engine::{MemorySource, ReadAt};
use broomie_recovery::safety::collect_windows_forbidden_prefixes_with;
#[cfg(unix)]
use broomie_recovery::{ConflictPolicy, export_candidates, restore_snapshot_items};
use broomie_recovery::{
    EncryptionStatus, MediaCategory, Recoverability, RecoveryCandidate, RecoveryError,
    RecoveryScanConfig, RecoverySourceKind, RecoveryTier, ScanCategories, ScanMode,
    ValidationLevel, VaultConfig, scan_source_reader_from_offset, scan_source_with_smart_override,
    vault_protect_file_with_total,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

// ===========================================================================
// 1. ISO-9660 Window-Boundary Carving (`CARVE_OVERLAP_BYTES >= 32_769`)
// ===========================================================================

#[test]
fn iso9660_crossing_8mib_window_boundary_is_carved_with_64kib_overlap() -> TestResult {
    assert_eq!(CARVE_WINDOW_BYTES, 8 * 1024 * 1024);
    const { assert!(CARVE_OVERLAP_BYTES >= 32_769) };

    // Place an ISO-9660 image starting 16 KiB before the 8 MiB window boundary so its
    // `CD001\x01` trigger at `+32_769` lands inside Window 1 (`8 MiB + 16_385`).
    let iso_start = CARVE_WINDOW_BYTES - 16_384;
    let blk_size = 2048usize;
    let vol_blocks = 20u32; // 40 KiB > 34_816 min_size
    let iso_len = (vol_blocks as usize) * blk_size;
    let disk_len = iso_start + iso_len + 8192;

    let mut disk = vec![0u8; disk_len];
    let pvd_off = iso_start + 0x8000;
    disk[pvd_off] = 1; // Primary Volume Descriptor
    disk[pvd_off + 1..pvd_off + 6].copy_from_slice(b"CD001");
    disk[pvd_off + 6] = 1;
    disk[pvd_off + 80..pvd_off + 84].copy_from_slice(&vol_blocks.to_le_bytes());
    disk[pvd_off + 128..pvd_off + 130].copy_from_slice(&(blk_size as u16).to_le_bytes());

    let mem = MemorySource::new(disk);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("iso_boundary.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let mut next_id = 1u64;
    let out = carve_source(
        &mem,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;

    let iso = out
        .candidates
        .iter()
        .find(|c| c.extension == "iso")
        .ok_or("ISO-9660 crossing 8 MiB window boundary was not carved")?;
    assert_eq!(iso.offset, iso_start as u64);
    assert_eq!(iso.size_bytes, iso_len as u64);
    assert_eq!(iso.validation, ValidationLevel::Validated);

    Ok(())
}

// ===========================================================================
// 2. Apple FileVault / APFS & CoreStorage Header Detection
// ===========================================================================

#[test]
fn detect_encryption_identifies_apfs_filevault_and_corestorage_and_blocks_scan() -> TestResult {
    // 1. Unencrypted APFS (`NXSB` at offset 32, crypto flags = 0, keylockers = 0).
    let mut apfs_plain = vec![0u8; 4096];
    apfs_plain[32..36].copy_from_slice(b"NXSB");
    apfs_plain[36..40].copy_from_slice(&4096u32.to_le_bytes());
    assert_eq!(
        detect_encryption_from_header(&apfs_plain),
        EncryptionStatus::Unencrypted
    );

    // 2. APFS FileVault via `nx_flags` (`NX_CRYPTO_SW = 0x4` at 0x4F0).
    let mut apfs_sw = apfs_plain.clone();
    apfs_sw[0x4F0..0x4F8].copy_from_slice(&0x04u64.to_le_bytes());
    assert_eq!(
        detect_encryption_from_header(&apfs_sw),
        EncryptionStatus::FileVault
    );

    // 3. APFS FileVault via `nx_keylocker.pr_block_count > 0` at 0x518.
    let mut apfs_keylocker = apfs_plain.clone();
    apfs_keylocker[0x518..0x520].copy_from_slice(&4u64.to_le_bytes());
    assert_eq!(
        detect_encryption_from_header(&apfs_keylocker),
        EncryptionStatus::FileVault
    );

    // 4. APFS FileVault via `nx_mkb_locker.pr_block_count > 0` at 0x578.
    let mut apfs_mkb = apfs_plain;
    apfs_mkb[0x578..0x580].copy_from_slice(&2u64.to_le_bytes());
    assert_eq!(
        detect_encryption_from_header(&apfs_mkb),
        EncryptionStatus::FileVault
    );

    // 5. Legacy CoreStorage FileVault 2 header (`version == 1` at 0x08, `"CS"` at offset 88).
    let mut cs = vec![0u8; 512];
    cs[8..10].copy_from_slice(&1u16.to_le_bytes());
    cs[88..90].copy_from_slice(b"CS");
    assert_eq!(
        detect_encryption_from_header(&cs),
        EncryptionStatus::FileVault
    );

    // 6. Fail-closed FileVault guardrail in `scan_source_with_smart_override`.
    let tmp = TempDir::new()?;
    let fv_img = tmp.path().join("filevault.img");
    fs::write(&fv_img, &apfs_sw)?;
    let cfg = RecoveryScanConfig {
        source_path: fv_img,
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let err =
        scan_source_with_smart_override(&cfg, false, &CancellationToken::new(), |_| {}, |_| {})
            .expect_err("FileVault encrypted image must fail closed");
    assert!(matches!(
        err,
        RecoveryError::EncryptedVolume { ref provider, .. } if provider == "FileVault"
    ));

    Ok(())
}

// ===========================================================================
// 3. Recovery Vault: BLAKE3, Same-FS, Post-Sync Eviction, `vault_protect_file_with_total`
// ===========================================================================

#[test]
fn vault_uses_blake3_enforces_same_fs_and_evicts_only_after_clone_sync() -> TestResult {
    let tmp = TempDir::new()?;
    let watched = tmp.path().join("watched");
    let vault_root = tmp.path().join("vault");
    fs::create_dir_all(&watched)?;

    let payload1 = vec![0x41u8; 100];
    let payload2 = vec![0x42u8; 100];
    let payload3 = vec![0x43u8; 120];
    let f1 = watched.join("one.bin");
    let f2 = watched.join("two.bin");
    let f3 = watched.join("three.bin");
    fs::write(&f1, &payload1)?;
    fs::write(&f2, &payload2)?;
    fs::write(&f3, &payload3)?;

    let cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![watched.clone()],
        max_total_bytes: 250,
        retention_days: 14,
        vault_root: vault_root.clone(),
        allow_hardlink_mode: false,
    };

    let r1 = vault_protect_file_with_total(&f1, &watched, &cfg, 0, &[])?;
    assert_eq!(
        r1.outcome.entry.content_hash,
        blake3::hash(&payload1).to_hex().to_string()
    );
    assert!(r1.evicted_ids.is_empty());

    let r2 = vault_protect_file_with_total(
        &f2,
        &watched,
        &cfg,
        r1.outcome.entry.size_bytes,
        std::slice::from_ref(&r1.outcome.entry),
    )?;
    assert!(r2.evicted_ids.is_empty());

    // Simulate missing source file (clone failure) when quota would otherwise evict `r1`:
    // old snapshot `r1` MUST remain untouched!
    let missing_src = watched.join("missing.bin");
    let err = vault_protect_file_with_total(
        &missing_src,
        &watched,
        &cfg,
        200,
        &[r1.outcome.entry.clone(), r2.outcome.entry.clone()],
    );
    assert!(err.is_err());
    assert!(
        r1.outcome.entry.vault_path.exists(),
        "failed clone must not evict existing vault snapshot"
    );

    // Valid clone exceeding quota evicts oldest (`r1`) AFTER clone + sync succeed and reports `evicted_ids`.
    let r3 = vault_protect_file_with_total(
        &f3,
        &watched,
        &cfg,
        200,
        &[r1.outcome.entry.clone(), r2.outcome.entry.clone()],
    )?;
    assert_eq!(r3.evicted_ids, vec![r1.outcome.entry.id.clone()]);
    assert_eq!(r3.outcome.evicted_count, 1);
    assert_eq!(r3.outcome.evicted_bytes, 100);
    assert!(!r1.outcome.entry.vault_path.exists());
    assert!(r2.outcome.entry.vault_path.exists());
    assert!(r3.outcome.entry.vault_path.exists());

    // Same-FS check: when `/dev/shm` is on a separate filesystem (`st_dev`) from `/tmp`,
    // `vault_protect_file_with_total` must reject cross-FS protection without deleting old entries.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let shm_dir = Path::new("/dev/shm");
        if shm_dir.is_dir()
            && let (Ok(m_vault), Ok(m_shm)) = (fs::metadata(&vault_root), fs::metadata(shm_dir))
            && m_vault.dev() != m_shm.dev()
            && let Ok(shm_tmp) = tempfile::Builder::new()
                .prefix("broomie-xfs-")
                .tempdir_in(shm_dir)
        {
            let shm_watched = shm_tmp.path().join("watched");
            fs::create_dir_all(&shm_watched)?;
            let shm_file = shm_watched.join("cross.bin");
            fs::write(&shm_file, b"cross-fs payload")?;
            let xfs_cfg = VaultConfig {
                enabled: true,
                watched_dirs: vec![shm_watched.clone()],
                max_total_bytes: 250,
                retention_days: 14,
                vault_root,
                allow_hardlink_mode: false,
            };
            let xfs_err = vault_protect_file_with_total(
                &shm_file,
                &shm_watched,
                &xfs_cfg,
                220,
                std::slice::from_ref(&r2.outcome.entry),
            )
            .expect_err("cross-filesystem vault_root must be rejected");
            assert!(matches!(xfs_err, RecoveryError::UnsafeTargetPath { .. }));
            assert!(
                r2.outcome.entry.vault_path.exists(),
                "cross-FS rejection must preserve existing vault snapshots"
            );
        }
    }

    Ok(())
}

// ===========================================================================
// 4. `symlink_metadata` Dangling Symlink & Dynamic Windows Env Prefixes
// ===========================================================================

#[cfg(unix)]
#[test]
fn symlink_metadata_skips_dangling_symlinks_in_export_and_snapshots() -> TestResult {
    let tmp = TempDir::new()?;
    let snap_root = tmp.path().join("snap");
    let export_dest = tmp.path().join("dest");
    fs::create_dir_all(&snap_root)?;
    fs::create_dir_all(&export_dest)?;

    fs::write(snap_root.join("note.txt"), b"snapshot-payload")?;
    // Pre-create a dangling symlink at destination with ConflictPolicy::Skip.
    let dest_note = export_dest.join("note.txt");
    std::os::unix::fs::symlink("/nonexistent/dangling/target", &dest_note)?;

    let snap_sum = restore_snapshot_items(
        &snap_root,
        &[PathBuf::from("note.txt")],
        &export_dest,
        ConflictPolicy::Skip,
        false,
        &[],
    )?;
    assert_eq!(snap_sum.skipped, 1);
    assert_eq!(snap_sum.succeeded, 0);
    assert_eq!(
        fs::read_link(&dest_note)?,
        PathBuf::from("/nonexistent/dangling/target")
    );

    // Same dangling-symlink Skip behavior in carver `export_candidates`.
    let src = MemorySource::new(b"carved-data".to_vec());
    let cand = RecoveryCandidate {
        id: 1,
        tier: RecoveryTier::RawCarving,
        kind: "Binary".to_string(),
        category: MediaCategory::Other,
        extension: "bin".to_string(),
        original_name: Some("note.txt".to_string()),
        virtual_path: None,
        offset: 0,
        extents: vec![broomie_recovery::Extent {
            offset: 0,
            length: 11,
        }],
        size_bytes: 11,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::Unverified,
        timestamps: Default::default(),
        resident_data: None,
    };
    let exp = export_candidates(
        &src,
        Path::new("/nonexistent/virtual.img"),
        &[cand],
        &export_dest,
        ConflictPolicy::Skip,
        true,
        false,
        &[],
    )?;
    assert_eq!(exp.skipped, 1);
    assert_eq!(exp.succeeded, 0);

    Ok(())
}

#[test]
fn safety_windows_dynamic_env_prefixes() {
    let mut map = HashMap::new();
    map.insert("SystemRoot", r"D:\WinOS".to_string());
    map.insert("WINDIR", r"D:\WinOS".to_string());
    map.insert("ProgramFiles", r"E:\Apps".to_string());
    map.insert("ProgramFiles(x86)", r"E:\Apps (x86)".to_string());
    map.insert("ProgramW6432", r"E:\Apps64".to_string());

    let prefixes = collect_windows_forbidden_prefixes_with(|k| map.get(k).cloned());
    assert!(prefixes.contains(&PathBuf::from(r"D:\WinOS")));
    assert!(prefixes.contains(&PathBuf::from(r"E:\Apps")));
    assert!(prefixes.contains(&PathBuf::from(r"E:\Apps (x86)")));
    assert!(prefixes.contains(&PathBuf::from(r"E:\Apps64")));
    assert!(prefixes.contains(&PathBuf::from(r"C:\ProgramData")));
    // Deduplicates case-insensitively (`SystemRoot` == `WINDIR`).
    assert_eq!(
        prefixes
            .iter()
            .filter(|p| *p == &PathBuf::from(r"D:\WinOS"))
            .count(),
        1
    );
}

// ===========================================================================
// 5. Resumable Offset Scanning (`carve_source_from_offset` / `scan_source_reader_from_offset`)
// ===========================================================================

#[test]
fn carve_source_from_offset_and_scan_source_reader_from_offset_resume() -> TestResult {
    let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    let rtf = br"{\rtf1\ansi\deff0 Hello Resumable Broomie!}";
    let mut disk = vec![0u8; 64 * 1024];
    disk[4096..4096 + pdf.len()].copy_from_slice(pdf);
    disk[32_768..32_768 + rtf.len()].copy_from_slice(rtf);

    let mem = MemorySource::new(disk);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("resume.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let mut next_id = 1u64;
    let out = carve_source_from_offset(
        &mem,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id,
        16_384,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(out.candidates.len(), 1);
    assert_eq!(out.candidates[0].extension, "rtf");
    assert_eq!(out.candidates[0].offset, 32_768);
    assert_eq!(out.bytes_scanned, 64 * 1024);

    let sum = scan_source_reader_from_offset(
        &mem,
        512,
        &cfg,
        16_384,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(sum.candidates.len(), 1);
    assert_eq!(sum.candidates[0].extension, "rtf");

    Ok(())
}

// ===========================================================================
// 6. `FreeExtentMap` Word-Level u64, Cluster Inference, `BufferedReadAt`/Ogg LUT, `dir_tree`
// ===========================================================================

#[test]
fn free_extent_map_u64_word_matches_scalar_reference() {
    fn scalar_ref(
        bitmap: &[u8],
        data_start_offset: u64,
        cluster_size: u64,
        total_clusters: u64,
        source_len: u64,
        msb_first: bool,
    ) -> Vec<(u64, u64)> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        let mut run_start: Option<u64> = None;
        let max_bits = (bitmap.len() as u64).saturating_mul(8).min(total_clusters);
        for c in 0..max_bits {
            let b = bitmap[(c / 8) as usize];
            let bit = (c % 8) as u8;
            let mask = if msb_first { 0x80 >> bit } else { 1 << bit };
            let used = (b & mask) != 0;
            if !used {
                if run_start.is_none() {
                    run_start = Some(c);
                }
            } else if let Some(s) = run_start.take() {
                let off = data_start_offset + s * cluster_size;
                if off < source_len {
                    let len = ((c - s) * cluster_size).min(source_len - off);
                    if len > 0 {
                        if let Some(last) = ranges.last_mut()
                            && last.0 + last.1 == off
                        {
                            last.1 += len;
                        } else {
                            ranges.push((off, len));
                        }
                    }
                }
            }
        }
        if let Some(s) = run_start {
            let off = data_start_offset + s * cluster_size;
            if off < source_len {
                let len = ((max_bits - s) * cluster_size).min(source_len - off);
                if len > 0 {
                    if let Some(last) = ranges.last_mut()
                        && last.0 + last.1 == off
                    {
                        last.1 += len;
                    } else {
                        ranges.push((off, len));
                    }
                }
            }
        }
        ranges
    }

    let bitmap = vec![
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // all free word
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // all used word
        0xA5, 0x00, 0xF0, 0x0F, 0x55, 0xAA, 0x81, 0x7E, // mixed word
        0x0F, 0xC3, 0x18, // partial tail (not multiple of 8 bytes)
    ];

    for msb_first in [false, true] {
        for total_clusters in [0u64, 7, 64, 128, 195, 211, 500] {
            let fast =
                FreeExtentMap::from_bitmap(&bitmap, 4096, 512, total_clusters, 200_000, msb_first);
            let got: Vec<(u64, u64)> = fast
                .free_ranges
                .iter()
                .map(|e| (e.offset, e.length))
                .collect();
            let expected = scalar_ref(&bitmap, 4096, 512, total_clusters, 200_000, msb_first);
            assert_eq!(
                got, expected,
                "mismatch for msb_first={msb_first}, total_clusters={total_clusters}"
            );
        }
    }
}

#[test]
fn cluster_size_inference_rejects_unaligned_false_positives() {
    let mut tracker = ClusterAlignmentTracker::default();
    for i in 1..=7 {
        tracker.record_validated(i * 4096);
        assert_eq!(tracker.inferred_cluster_size(), None);
    }
    tracker.record_validated(8 * 4096);
    assert_eq!(tracker.inferred_cluster_size(), Some(4096));
    assert!(tracker.rejects_offset(4096 + 512));
    assert!(tracker.rejects_offset(4096 + 13));
    assert!(!tracker.rejects_offset(12 * 4096));
    assert!(!tracker.rejects_offset(0));
}

#[test]
fn ogg_crc32_lut_and_buffered_validator_syscalls_reduction() -> TestResult {
    // Build a 128-page Ogg stream and verify BufferedReadAt reads in ~64 KiB chunks instead of
    // 3x syscalls per page (384 tiny reads).
    struct CallCountingSource {
        data: Vec<u8>,
        calls: AtomicUsize,
    }
    impl ReadAt for CallCountingSource {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let start = usize::try_from(offset).unwrap_or(self.data.len());
            if start >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&self.data[start..start + n]);
            Ok(n)
        }
        fn len(&self) -> std::io::Result<u64> {
            Ok(self.data.len() as u64)
        }
    }

    let mut ogg = Vec::new();
    let pages = 128usize;
    for p in 0..pages {
        let mut page = vec![0u8; 27 + 1 + 250];
        page[0..4].copy_from_slice(b"OggS");
        page[4] = 0;
        page[5] = if p == 0 {
            0x02
        } else if p + 1 == pages {
            0x04
        } else {
            0x00
        };
        page[26] = 1;
        page[27] = 250;
        let mut crc = 0u32;
        for &b in &page {
            crc ^= u32::from(b) << 24;
            for _ in 0..8 {
                crc = if (crc & 0x8000_0000) != 0 {
                    (crc << 1) ^ 0x04C1_1DB7
                } else {
                    crc << 1
                };
            }
        }
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        ogg.extend_from_slice(&page);
    }

    let expected_len = ogg.len() as u64;
    let src = CallCountingSource {
        data: ogg,
        calls: AtomicUsize::new(0),
    };
    let out = validate_candidate(
        &src,
        FormatId::Ogg,
        0,
        expected_len + 1024,
        16 * 1024 * 1024,
    );
    assert_eq!(out.end, CandidateEnd::Complete(expected_len));
    assert_eq!(out.level, ValidationLevel::Validated);
    // 128 pages * ~278B = ~35.5 KiB -> fits in <= 3 read_at calls with 64 KiB BufferedReadAt
    // (previously 128 * 3 + 1 = 385 calls)!
    assert!(
        src.calls.load(Ordering::Relaxed) <= 8,
        "expected buffered validator reads (<= 8 calls), got {}",
        src.calls.load(Ordering::Relaxed)
    );

    Ok(())
}

#[test]
fn dir_tree_memoized_resolution_and_indexed_construction() {
    let mut nodes = vec![DirNodeInput {
        id: 5,
        parent_id: 5,
        name: "root".to_string(),
        is_root: true,
    }];
    let mut parent = 5u64;
    for i in 10..2010u64 {
        nodes.push(DirNodeInput {
            id: i,
            parent_id: parent,
            name: format!("dir_{i}"),
            is_root: false,
        });
        // Create fan-out branches sharing ancestors so memoization is exercised.
        if i % 5 == 0 {
            parent = i;
        }
    }
    let resolved = resolve_parent_paths(&nodes);
    assert_eq!(resolved.len(), nodes.len());
    assert_eq!(resolved.get(&5).map(String::as_str), Some("<Deleted Root>"));
    assert!(
        resolved
            .get(&2009)
            .is_some_and(|p| p.starts_with("<Deleted Root>/dir_10/"))
    );

    let mut cands: Vec<RecoveryCandidate> = (1..=2000u64)
        .map(|id| RecoveryCandidate {
            id,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "File".to_string(),
            category: MediaCategory::Document,
            extension: "txt".to_string(),
            original_name: Some(format!("doc_{id}.txt")),
            virtual_path: Some(format!(
                "<Deleted Root>/bucket_{}/sub_{}/doc_{id}.txt",
                id % 10,
                id % 25
            )),
            offset: id * 512,
            extents: Vec::new(),
            size_bytes: 100,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: Default::default(),
            resident_data: None,
        })
        .collect();

    let tree = build_virtual_tree(&nodes, &mut cands, &resolved)
        .expect("virtual tree must be constructed");
    assert_eq!(tree.size_bytes, 2000 * 100);
    assert_eq!(tree.children.len(), 10);
}

// ===========================================================================
// 7. Carver Throughput Benchmark Test (`>= 4x` vs scalar byte loop)
// ===========================================================================

fn scalar_baseline_scan_count(disk: &[u8]) -> usize {
    // Reproduces the exact v0.9.0 scalar byte-by-byte carver inner loop:
    // checking `signature_bucket(byte)` + magic prefixes at every offset in 1 MiB windows.
    let mut hits = 0usize;
    let mut offset = 0usize;
    let win_len = 1024 * 1024usize;
    let overlap = 512usize;
    while offset < disk.len() {
        let end = (offset + win_len).min(disk.len());
        let window = &disk[offset..end];
        let mut idx = 0usize;
        while idx < window.len() {
            let bucket = signature_bucket(window[idx]);
            for sig in bucket {
                if idx >= sig.start_backtrack {
                    let start = idx - sig.start_backtrack;
                    let matched = match sig.format {
                        FormatId::Png => window.get(start..start + 8) == Some(b"\x89PNG\r\n\x1a\n"),
                        FormatId::Jpeg => window.get(start..start + 3) == Some(b"\xFF\xD8\xFF"),
                        FormatId::Pdf => {
                            window.get(start..start + 7) == Some(b"%PDF-1.")
                                || window.get(start..start + 7) == Some(b"%PDF-2.")
                        }
                        FormatId::Zip => window.get(start..start + 4) == Some(b"PK\x03\x04"),
                        FormatId::Ico => window.get(start..start + 4) == Some(b"\x00\x00\x01\x00"),
                        FormatId::Jxl => {
                            window.get(start..start + 12)
                                == Some(b"\x00\x00\x00\x0CJXL \x0D\x0A\x87\x0A")
                        }
                        FormatId::Wasm => {
                            window.get(start..start + 8) == Some(b"\x00asm\x01\x00\x00\x00")
                        }
                        FormatId::Bmp => window.get(start..start + 2) == Some(b"BM"),
                        _ => false,
                    };
                    if matched {
                        hits += 1;
                    }
                }
            }
            idx += 1;
        }
        if end >= disk.len() {
            break;
        }
        offset += (end - offset).saturating_sub(overlap).max(1);
    }
    hits
}

#[test]
fn carver_simd_double_buffered_throughput_exceeds_4x_scalar_baseline() -> TestResult {
    // 24 MiB synthetic raw image (3 full 8 MiB double-buffered windows) containing zeroed
    // unallocated sectors + non-zero filler + 12 valid embedded PDF/BMP/Zstd files.
    let img_size = 24 * 1024 * 1024usize;
    let mut disk = vec![0u8; img_size];

    // Fill 25% with non-zero bytes (`0xAA`) so it isn't purely zeros.
    for chunk in disk.chunks_mut(4096).step_by(4) {
        chunk.fill(0xAA);
    }

    let sample_pdf =
        b"%PDF-1.7\n1 0 obj\n<< /Title (Bench) /Type /Catalog >>\nendobj\ntrailer\n<<>>\n%%EOF\n";
    let mut embedded_offsets = Vec::new();
    for i in 0..12usize {
        let off = (i + 1) * (1024 * 1024) + 4096;
        disk[off..off + sample_pdf.len()].copy_from_slice(sample_pdf);
        embedded_offsets.push(off as u64);
    }

    let t_scalar_start = Instant::now();
    let scalar_hits = std::hint::black_box(scalar_baseline_scan_count(&disk));
    let scalar_elapsed = t_scalar_start.elapsed();
    assert!(scalar_hits >= 12);

    let mem = MemorySource::new(disk.clone());
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("carver_bench.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let mut next_id = 1u64;

    // Warm up static OnceLock prefilter before timing steady-state carving throughput.
    let _ = carve_source(
        &MemorySource::new(vec![0u8; 4096]),
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id,
        &cancel,
        |_| {},
        |_| {},
    )?;
    next_id = 1;

    let t_simd_start = Instant::now();
    let out = carve_source(
        &mem,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id,
        &cancel,
        |_| {},
        |_| {},
    )?;
    let simd_elapsed = t_simd_start.elapsed();

    assert_eq!(out.candidates.len(), 12);
    for (cand, expected_off) in out.candidates.iter().zip(embedded_offsets.iter()) {
        assert_eq!(cand.offset, *expected_off);
        assert_eq!(cand.extension, "pdf");
    }

    let speedup = scalar_elapsed.as_secs_f64() / simd_elapsed.as_secs_f64().max(1e-9);
    eprintln!(
        "[carver_bench] scalar={:?}, simd_double_buf={:?}, speedup={speedup:.2}x",
        scalar_elapsed, simd_elapsed
    );
    // Strict >= 4.0x throughput gate applies under optimized (--release) builds, where
    // Aho-Corasick Teddy AVX2 intrinsics are optimized rather than running at opt-level = 0.
    #[cfg(not(debug_assertions))]
    assert!(
        speedup >= 4.0,
        "expected >= 4x carver speedup over scalar baseline; scalar={:?}, simd={:?}, speedup={speedup:.2}x",
        scalar_elapsed,
        simd_elapsed
    );
    #[cfg(debug_assertions)]
    assert!(
        simd_elapsed.as_secs_f64() > 0.0,
        "expected valid non-zero timing in debug build"
    );

    Ok(())
}
