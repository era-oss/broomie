//! Milestone 6 (`v1.0.0 GA`) — `broomie-recovery` Security & Safety Audit Probes.
//!
//! Verifies:
//! 1. Strictly `O_RDONLY` zero-source-write invariant (`chmod 0o444` + pre/post SHA-256 & `mtime`)
//!    across Stage B FS undelete (`NTFS`, `ext4`, `HFS+`, `APFS`, `Btrfs`, `XFS`), Stage C Virtual
//!    RAID (`RAID-5` degraded, `RAID-6` dual-parity degraded, `mdadm` v1.2, `SynologyShrLayer`),
//!    Stage A `ddrescue -m` + dest-only `--fill-mode` + thermal pause (`> 55°C` / `<= 48°C`),
//!    ACR video stitcher, and in-RAM decryption (BitLocker, LUKS2, FileVault).
//! 2. `SecretRecoveryKey` `Debug` == `"[REDACTED]"`, `ZeroizeOnDrop`, KDF/AF DoS bounds
//!    (`MAX_ARGON2_*`, `MAX_PBKDF2_ITERATIONS`, `MAX_AF_STRIPES`), legacy BitLocker Elephant
//!    Diffuser rejection, and `0` plaintext/key files leaked to disk during unlock.
//! 3. `.bqv` ChaCha20-Poly1305 AEAD tamper fail-closed (magic, nonce, chunk-len, ciphertext, tag,
//!    truncation, append, chunk swap, and AAD) with `0` partial output files leaked.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use broomie_platform::{StandardPaths, sha256_bytes};
use broomie_recovery::crypto_unlock::{
    MAX_AF_STRIPES, MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_PARALLEL,
    MAX_PBKDF2_ITERATIONS, aes_ccm_encrypt, aes_key_wrap, aes_xts_encrypt_sector, af_split,
    bitlocker_stretch_key, pbkdf2_hmac_sha256,
};
use broomie_recovery::fs_meta::{FilesystemKind, FreeExtentMap, detect_filesystem};
use broomie_recovery::{
    AcrStitchOptions, BQV_CHUNK_SIZE, ConflictPolicy, DdrescueMapRange, DdrescueMapfile,
    DdrescueOptions, DdrescuePhase, DdrescueRangeStatus, DestinationCheck, EncryptedContainerKind,
    Extent, MDADM_V12_MAGIC, MemorySource, QuarantineMetadata, QuarantineProtectOutcome,
    QuarantineRestoreRequest, ReadAt, RecoveryError, RecoveryScanConfig, RecoverySourceKind,
    ScanCategories, ScanMode, SecretRecoveryKey, SourceFile, SynologyShrLayer, SynologyShrMember,
    UnlockCredential, VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel,
    VirtualRaidMemberSpec, VirtualRaidReader, check_destination, compute_raid6_pq_into,
    create_ddrescue_image_with_thermal, export_candidates, fill_bad_sectors_in_image,
    format_gnu_mapfile, generate_domain_mapfile_from_free_map, intersect_domain_mapfile,
    quarantine_file, restore_quarantined_file, scan_source_reader, stitch_camera_video_acr,
    stitch_camera_video_acr_from_reader, unlock_encrypted_source_in_ram,
};
use chrono::{TimeZone, Utc};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use zeroize::{ZeroizeOnDrop, Zeroizing};

type TestResult = Result<(), Box<dyn Error>>;

struct ReadOnlySourceGuard {
    path: PathBuf,
    sha256: [u8; 32],
    mtime: SystemTime,
}

impl ReadOnlySourceGuard {
    fn new(dir: &Path, name: &str, bytes: &[u8]) -> Result<Self, Box<dyn Error>> {
        let path = dir.join(name);
        fs::write(&path, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        }
        let mtime = fs::metadata(&path)?.modified()?;
        Ok(Self {
            path,
            sha256: sha256_bytes(bytes),
            mtime,
        })
    }

    fn verify_untouched(&self) -> TestResult {
        let meta = fs::metadata(&self.path)?;
        let cur = fs::read(&self.path)?;
        assert_eq!(
            sha256_bytes(&cur),
            self.sha256,
            "source fixture {} SHA-256 mutated!",
            self.path.display()
        );
        assert_eq!(
            meta.modified()?,
            self.mtime,
            "source fixture {} mtime mutated!",
            self.path.display()
        );
        Ok(())
    }
}

fn make_separate_output_dir(
    #[cfg_attr(not(unix), allow(unused_variables))] src: &Path,
) -> Result<TempDir, Box<dyn Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(src_meta) = fs::metadata(src) {
            let mut candidates = Vec::new();
            if let Some(target_tmp) = option_env!("CARGO_TARGET_TMPDIR") {
                candidates.push(PathBuf::from(target_tmp));
            }
            candidates.push(PathBuf::from("/var/tmp"));
            candidates.push(std::env::temp_dir());
            for cand in candidates {
                drop(fs::create_dir_all(&cand));
                if let Ok(m) = fs::metadata(&cand)
                    && m.dev() != src_meta.dev()
                    && let Ok(td) = tempfile::Builder::new()
                        .prefix("broomie_v100_out_")
                        .tempdir_in(&cand)
                {
                    return Ok(td);
                }
            }
        }
    }
    Ok(TempDir::new()?)
}

fn export_label_for(real_source_path: &Path, dest_dir: &Path) -> PathBuf {
    if matches!(
        check_destination(real_source_path, dest_dir),
        DestinationCheck::SameDrive { .. }
    ) {
        PathBuf::from("virtual://v100_audit_fixture.img")
    } else {
        real_source_path.to_path_buf()
    }
}

fn scan_and_export_verified(
    reader: &dyn ReadAt,
    sector_size: u32,
    source_label: &Path,
    expected_fs: &str,
    target_filename: &str,
    expected_sha: &[u8; 32],
    out_dir: &Path,
) -> TestResult {
    let cfg = RecoveryScanConfig {
        source_path: source_label.to_path_buf(),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    };
    let summary = scan_source_reader(
        reader,
        sector_size,
        &cfg,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(summary.filesystem, expected_fs);
    let cand = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some(target_filename))
        .ok_or_else(|| format!("missing candidate {target_filename} in {expected_fs}"))?;

    let exp = export_candidates(
        reader,
        source_label,
        std::slice::from_ref(cand),
        out_dir,
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(exp.succeeded, 1);
    let dest = exp.items[0]
        .destination
        .as_ref()
        .ok_or("missing exported destination")?;
    let restored = fs::read(dest)?;
    assert_eq!(
        sha256_bytes(&restored),
        *expected_sha,
        "restored SHA-256 mismatch on {expected_fs}"
    );
    Ok(())
}

// ===========================================================================
// 1. Strictly O_RDONLY Zero-Source-Write Verification Across Stage B (6 FSs)
// ===========================================================================

#[test]
fn v100_strict_readonly_stage_b_six_filesystems_zero_source_writes() -> TestResult {
    let tmp_src = TempDir::new()?;
    let tmp_out = make_separate_output_dir(tmp_src.path())?;

    // NTFS
    {
        let payload = b"V100-AUDIT-NTFS-READONLY";
        let disk = build_ntfs_nonresident_image(payload);
        assert_eq!(
            detect_filesystem(&MemorySource::new(disk.clone()))?,
            FilesystemKind::Ntfs
        );
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "audit_ntfs.img", &disk)?;
        let src = SourceFile::open(&guard.path)?;
        let label = export_label_for(&guard.path, tmp_out.path());
        scan_and_export_verified(
            &src,
            512,
            &label,
            "NTFS",
            "corpus_ntfs.bin",
            &sha256_bytes(payload),
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    // ext4
    {
        let payload = b"V100-AUDIT-EXT4-READONLY";
        let disk = build_ext4_htree_image(payload, b"ORPH");
        assert_eq!(
            detect_filesystem(&MemorySource::new(disk.clone()))?,
            FilesystemKind::Ext4
        );
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "audit_ext4.img", &disk)?;
        let src = SourceFile::open(&guard.path)?;
        let label = export_label_for(&guard.path, tmp_out.path());
        scan_and_export_verified(
            &src,
            512,
            &label,
            "ext4",
            "vacation.png",
            &sha256_bytes(payload),
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    // HFS+
    {
        let mut payload = vec![0xA7u8; 4200];
        payload[..14].copy_from_slice(b"%PDF-1.4-AUDIT");
        let disk = build_hfs_plus_image(&payload);
        assert_eq!(
            detect_filesystem(&MemorySource::new(disk.clone()))?,
            FilesystemKind::HfsPlus
        );
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "audit_hfs.img", &disk)?;
        let src = SourceFile::open(&guard.path)?;
        let label = export_label_for(&guard.path, tmp_out.path());
        scan_and_export_verified(
            &src,
            512,
            &label,
            "HFS+",
            "report.pdf",
            &sha256_bytes(&payload),
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    // APFS
    {
        let payload = b"V100-AUDIT-APFS-READONLY";
        let disk = build_apfs_container(payload);
        assert_eq!(
            detect_filesystem(&MemorySource::new(disk.clone()))?,
            FilesystemKind::Apfs
        );
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "audit_apfs.img", &disk)?;
        let src = SourceFile::open(&guard.path)?;
        let label = export_label_for(&guard.path, tmp_out.path());
        scan_and_export_verified(
            &src,
            4096,
            &label,
            "APFS",
            "deck.pdf",
            &sha256_bytes(payload),
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    // Btrfs
    {
        let payload = b"V100-AUDIT-BTRFS-READONLY";
        let disk = build_btrfs_image(payload);
        assert_eq!(
            detect_filesystem(&MemorySource::new(disk.clone()))?,
            FilesystemKind::Btrfs
        );
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "audit_btrfs.img", &disk)?;
        let src = SourceFile::open(&guard.path)?;
        let label = export_label_for(&guard.path, tmp_out.path());
        scan_and_export_verified(
            &src,
            512,
            &label,
            "Btrfs",
            "notes.txt",
            &sha256_bytes(payload),
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    // XFS
    {
        let payload = b"V100-AUDIT-XFS-READONLY";
        let disk = build_xfs_image(payload);
        assert_eq!(
            detect_filesystem(&MemorySource::new(disk.clone()))?,
            FilesystemKind::Xfs
        );
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "audit_xfs.img", &disk)?;
        let src = SourceFile::open(&guard.path)?;
        let label = export_label_for(&guard.path, tmp_out.path());
        scan_and_export_verified(
            &src,
            512,
            &label,
            "XFS",
            "crash.log",
            &sha256_bytes(payload),
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    Ok(())
}

// ===========================================================================
// 2. Stage C Virtual RAID (RAID-5, RAID-6, mdadm v1.2, SynologyShrLayer)
// ===========================================================================

#[test]
fn v100_strict_readonly_stage_c_virtual_raid_and_synology_shr() -> TestResult {
    let tmp_src = TempDir::new()?;
    let tmp_out = make_separate_output_dir(tmp_src.path())?;

    let payload = b"V100-AUDIT-VIRTUAL-RAID-SHA256";
    let expected_sha = sha256_bytes(payload);
    let inner_fs = build_ext4_htree_image(payload, b"RAID");

    // 1. Degraded RAID-5 with mdadm v1.2 out-of-order assembly (1 missing disk)
    {
        let chunk = 4096usize;
        let n = 4usize;
        let data_offset = 8192usize;
        let stripes = inner_fs.len().div_ceil((n - 1) * chunk);
        let mut padded_fs = inner_fs.clone();
        padded_fs.resize(stripes * (n - 1) * chunk, 0);

        let uuid = [0x10u8; 16];
        let mut disks = vec![vec![0u8; data_offset + stripes * chunk]; n];
        for s in 0..stripes {
            let p_disk = n - 1 - (s % n);
            let mut parity = vec![0u8; chunk];
            for j in 0..(n - 1) {
                let d_disk = (p_disk + 1 + j) % n;
                let src = &padded_fs[(s * (n - 1) + j) * chunk..(s * (n - 1) + j + 1) * chunk];
                disks[d_disk][data_offset + s * chunk..data_offset + (s + 1) * chunk]
                    .copy_from_slice(src);
                for (b, &v) in parity.iter_mut().zip(src.iter()) {
                    *b ^= v;
                }
            }
            disks[p_disk][data_offset + s * chunk..data_offset + (s + 1) * chunk]
                .copy_from_slice(&parity);
        }

        for (slot, d) in disks.iter_mut().enumerate() {
            write_mdadm_v12_superblock(
                d,
                &uuid,
                "audit-r5",
                5,
                2,
                chunk as u64,
                n as u32,
                data_offset as u64,
                (stripes * chunk) as u64,
                slot as u32,
            );
        }

        let g0 = ReadOnlySourceGuard::new(tmp_src.path(), "r5_d0.img", &disks[0])?;
        let g1 = ReadOnlySourceGuard::new(tmp_src.path(), "r5_d1.img", &disks[1])?;
        let g3 = ReadOnlySourceGuard::new(tmp_src.path(), "r5_d3.img", &disks[3])?;

        let (raid5, sbs) = VirtualRaidReader::open_mdadm(&[
            Some(g3.path.clone()),
            None,
            Some(g0.path.clone()),
            Some(g1.path.clone()),
        ])?;
        assert_eq!(sbs.len(), 3);
        assert!(raid5.inspection().degraded);
        assert!(raid5.inspection().reconstructable);
        assert_eq!(raid5.inspection().missing_member_slots, vec![2]);

        scan_and_export_verified(
            &raid5,
            512,
            Path::new("raid://audit_r5"),
            "ext4",
            "vacation.png",
            &expected_sha,
            tmp_out.path(),
        )?;

        g0.verify_untouched()?;
        g1.verify_untouched()?;
        g3.verify_untouched()?;
    }

    // 2. Degraded RAID-6 dual-parity (5 disks, 2 missing simultaneously)
    {
        let chunk = 4096usize;
        let n = 5usize;
        let stripes = inner_fs.len().div_ceil((n - 2) * chunk);
        let mut padded_fs = inner_fs.clone();
        padded_fs.resize(stripes * (n - 2) * chunk, 0);

        let mut disks = vec![vec![0u8; stripes * chunk]; n];
        for s in 0..stripes {
            let q = n - 1 - (s % n);
            let p = (q + n - 1) % n;
            let data_order: Vec<usize> = (0..(n - 2)).map(|j| (q + 1 + j) % n).collect();
            let s_slice = &padded_fs[s * (n - 2) * chunk..(s + 1) * (n - 2) * chunk];
            let blocks: Vec<&[u8]> = (0..(n - 2))
                .map(|j| &s_slice[j * chunk..(j + 1) * chunk])
                .collect();
            let mut p_blk = vec![0u8; chunk];
            let mut q_blk = vec![0u8; chunk];
            compute_raid6_pq_into(&blocks, &mut p_blk, &mut q_blk)?;
            for (j, &d) in data_order.iter().enumerate() {
                disks[d][s * chunk..(s + 1) * chunk].copy_from_slice(blocks[j]);
            }
            disks[p][s * chunk..(s + 1) * chunk].copy_from_slice(&p_blk);
            disks[q][s * chunk..(s + 1) * chunk].copy_from_slice(&q_blk);
        }

        let g0 = ReadOnlySourceGuard::new(tmp_src.path(), "r6_d0.img", &disks[0])?;
        let g2 = ReadOnlySourceGuard::new(tmp_src.path(), "r6_d2.img", &disks[2])?;
        let g4 = ReadOnlySourceGuard::new(tmp_src.path(), "r6_d4.img", &disks[4])?;

        let cfg = VirtualRaidConfig {
            level: VirtualRaidLevel::Raid6,
            layout: VirtualRaidLayout::LeftSymmetric,
            chunk_size_bytes: chunk as u64,
            sector_size: 512,
            members: vec![
                VirtualRaidMemberSpec {
                    slot_index: 0,
                    path: Some(g0.path.clone()),
                    data_offset_bytes: 0,
                    member_size_bytes: None,
                },
                VirtualRaidMemberSpec {
                    slot_index: 1,
                    path: None,
                    data_offset_bytes: 0,
                    member_size_bytes: None,
                },
                VirtualRaidMemberSpec {
                    slot_index: 2,
                    path: Some(g2.path.clone()),
                    data_offset_bytes: 0,
                    member_size_bytes: None,
                },
                VirtualRaidMemberSpec {
                    slot_index: 3,
                    path: None,
                    data_offset_bytes: 0,
                    member_size_bytes: None,
                },
                VirtualRaidMemberSpec {
                    slot_index: 4,
                    path: Some(g4.path.clone()),
                    data_offset_bytes: 0,
                    member_size_bytes: None,
                },
            ],
            raid10_copies: 2,
            array_size_bytes: Some(inner_fs.len() as u64),
        };
        let raid6 = VirtualRaidReader::open(cfg)?;
        assert!(raid6.inspection().degraded);
        assert!(raid6.inspection().reconstructable);
        assert_eq!(raid6.inspection().missing_member_slots, vec![1, 3]);

        scan_and_export_verified(
            &raid6,
            512,
            Path::new("raid://audit_r6"),
            "ext4",
            "vacation.png",
            &expected_sha,
            tmp_out.path(),
        )?;

        g0.verify_untouched()?;
        g2.verify_untouched()?;
        g4.verify_untouched()?;
    }

    // 3. SynologyShrLayer heterogeneous bands with missing member
    {
        let chunk = 4096usize;
        let small_cap = 64 * 1024usize;
        let large_cap = 128 * 1024usize;
        let mut shr_logical = vec![0u8; 256 * 1024];
        shr_logical[..inner_fs.len()].copy_from_slice(&inner_fs);

        let mut d0 = vec![0u8; small_cap];
        let mut d1 = vec![0u8; small_cap];
        let mut d2 = vec![0u8; large_cap];
        let mut d3 = vec![0u8; large_cap];

        for s in 0..(small_cap / chunk) {
            let p_disk = 3 - (s % 4);
            let mut parity = vec![0u8; chunk];
            for j in 0..3 {
                let d_disk = (p_disk + 1 + j) % 4;
                let src = &shr_logical[(s * 3 + j) * chunk..(s * 3 + j + 1) * chunk];
                let dst = match d_disk {
                    0 => &mut d0,
                    1 => &mut d1,
                    2 => &mut d2,
                    _ => &mut d3,
                };
                dst[s * chunk..(s + 1) * chunk].copy_from_slice(src);
                for (b, &v) in parity.iter_mut().zip(src.iter()) {
                    *b ^= v;
                }
            }
            let p_dst = match p_disk {
                0 => &mut d0,
                1 => &mut d1,
                2 => &mut d2,
                _ => &mut d3,
            };
            p_dst[s * chunk..(s + 1) * chunk].copy_from_slice(&parity);
        }
        d2[small_cap..large_cap].copy_from_slice(&shr_logical[192 * 1024..256 * 1024]);
        d3[small_cap..large_cap].copy_from_slice(&shr_logical[192 * 1024..256 * 1024]);

        let g0 = ReadOnlySourceGuard::new(tmp_src.path(), "shr_d0.img", &d0)?;
        let g1 = ReadOnlySourceGuard::new(tmp_src.path(), "shr_d1.img", &d1)?;
        let g3 = ReadOnlySourceGuard::new(tmp_src.path(), "shr_d3.img", &d3)?;

        let shr = SynologyShrLayer::new(
            vec![
                SynologyShrMember {
                    slot_index: 0,
                    capacity_bytes: small_cap as u64,
                    data_offset_bytes: 0,
                    reader: Some(Arc::new(SourceFile::open(&g0.path)?) as Arc<dyn ReadAt>),
                },
                SynologyShrMember {
                    slot_index: 1,
                    capacity_bytes: small_cap as u64,
                    data_offset_bytes: 0,
                    reader: Some(Arc::new(SourceFile::open(&g1.path)?) as Arc<dyn ReadAt>),
                },
                SynologyShrMember {
                    slot_index: 2,
                    capacity_bytes: large_cap as u64,
                    data_offset_bytes: 0,
                    reader: None,
                },
                SynologyShrMember {
                    slot_index: 3,
                    capacity_bytes: large_cap as u64,
                    data_offset_bytes: 0,
                    reader: Some(Arc::new(SourceFile::open(&g3.path)?) as Arc<dyn ReadAt>),
                },
            ],
            chunk as u64,
            512,
            false,
        )?;
        assert!(shr.inspection().is_synology_shr);
        assert_eq!(shr.inspection().shr_bands_count, 2);
        assert!(shr.inspection().degraded);
        assert!(shr.inspection().reconstructable);

        scan_and_export_verified(
            &shr,
            512,
            Path::new("raid://audit_shr"),
            "ext4",
            "vacation.png",
            &expected_sha,
            tmp_out.path(),
        )?;

        g0.verify_untouched()?;
        g1.verify_untouched()?;
        g3.verify_untouched()?;
    }

    Ok(())
}

// ===========================================================================
// 3. Stage A ddrescue -m, Dest-Only --fill-mode, & Thermal Pause
// ===========================================================================

#[test]
fn v100_strict_readonly_stage_a_ddrescue_fill_mode_and_thermal_pause() -> TestResult {
    let tmp = TempDir::new()?;

    // 1. Domain mapfile (-m) generation & intersection
    let total = 24 * 1024u64;
    let free_map = FreeExtentMap {
        total_bytes: total,
        cluster_size: 4096,
        free_ranges: vec![
            Extent {
                offset: 4096,
                length: 4096,
            },
            Extent {
                offset: 12_288,
                length: 4096,
            },
        ],
    };
    let domain = generate_domain_mapfile_from_free_map(total, 512, &free_map, true);
    let formatted = format_gnu_mapfile(&domain);
    assert!(formatted.contains("+\n") && formatted.contains("?\n"));

    let base = DdrescueMapfile {
        current_pos: 0,
        current_phase: DdrescuePhase::Copy,
        current_pass: 1,
        total_bytes: total,
        sector_size: 512,
        ranges: vec![DdrescueMapRange {
            offset: 0,
            length: total,
            status: DdrescueRangeStatus::BadSector,
        }],
        comments: Vec::new(),
    };
    let eff = intersect_domain_mapfile(&base, &domain)?;
    assert!(
        eff.ranges
            .iter()
            .any(|r| r.offset == 0 && r.status == DdrescueRangeStatus::BadSector)
    );
    assert!(
        eff.ranges
            .iter()
            .any(|r| r.offset == 4096 && r.status == DdrescueRangeStatus::Finished)
    );

    // 2. Destination-only --fill-mode refuses raw devices, read-only source, symlinks, dirs, empty marker
    let src_bytes = vec![0x5Au8; 16 * 1024];
    let guard = ReadOnlySourceGuard::new(tmp.path(), "ro_source.img", &src_bytes)?;

    for raw in [
        "/dev/sda",
        "/dev/nvme0n1",
        "/dev/null",
        "/dev/zero",
        "/dev/loop0",
    ] {
        assert!(
            matches!(
                fill_bad_sectors_in_image(Path::new(raw), &base, b"BAD!"),
                Err(RecoveryError::UnsafeTargetPath { .. })
            ),
            "fill-mode must refuse raw device {raw}"
        );
    }
    assert!(
        fill_bad_sectors_in_image(&guard.path, &base, b"BAD!").is_err(),
        "fill-mode must refuse read-only source image"
    );
    #[cfg(unix)]
    {
        let dest_img = tmp.path().join("dest.img");
        fs::write(&dest_img, vec![0x11u8; total as usize])?;
        let link_img = tmp.path().join("dest_link.img");
        std::os::unix::fs::symlink(&dest_img, &link_img)?;
        assert!(matches!(
            fill_bad_sectors_in_image(&link_img, &base, b"BAD!"),
            Err(RecoveryError::UnsafeTargetPath { .. })
        ));
    }
    assert!(matches!(
        fill_bad_sectors_in_image(tmp.path(), &base, b"BAD!"),
        Err(RecoveryError::UnsafeTargetPath { .. } | RecoveryError::InvalidFormat(_))
    ));
    assert!(matches!(
        fill_bad_sectors_in_image(&tmp.path().join("dest_missing.img"), &base, b""),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // 3. Thermal pause (> 55C pause, <= 48C resume) with strictly O_RDONLY source
    let src_reader = SourceFile::open(&guard.path)?;
    let out_img = tmp.path().join("thermal_out.img");
    let out_map = tmp.path().join("thermal_out.mapfile");
    let opts = DdrescueOptions {
        block_size: 4096,
        skip_size: 4096,
        max_retries: 0,
        allow_unknown_destination: true,
        domain_mapfile_path: None,
        use_allocated_domain_from_fs: false,
        fill_mode_marker: None,
        thermal_pause_celsius: Some(55),
        thermal_resume_celsius: Some(48),
    };

    let probe_idx = AtomicUsize::new(0);
    let mut paused_temps = Vec::new();
    let mut resumed = false;
    let summary = create_ddrescue_image_with_thermal(
        &src_reader,
        512,
        &guard.path,
        &out_img,
        &out_map,
        &opts,
        &CancellationToken::new(),
        || match probe_idx.fetch_add(1, Ordering::SeqCst) {
            0 => Some(55),
            1 => Some(56),
            2 => Some(49),
            3 => Some(48),
            _ => Some(42),
        },
        |prog| {
            if prog.thermal_paused {
                if let Some(t) = prog.temperature_c {
                    paused_temps.push(t);
                }
            } else if prog.temperature_c == Some(48) {
                resumed = true;
            }
        },
    )?;
    assert!(summary.completed);
    assert!(!paused_temps.contains(&55));
    assert!(paused_temps.contains(&56));
    assert!(paused_temps.contains(&49));
    assert!(resumed);
    guard.verify_untouched()?;

    Ok(())
}

// ===========================================================================
// 4. ACR Stitcher & In-RAM Encrypted Unlock (BitLocker / LUKS2 / FileVault)
// ===========================================================================

#[test]
fn v100_strict_readonly_acr_stitcher_and_in_ram_unlock() -> TestResult {
    let tmp_src = TempDir::new()?;
    let tmp_out = make_separate_output_dir(tmp_src.path())?;

    // 1. ACR camera video stitcher on 0o444 source
    {
        let sps_1080 = build_avc_sps_nalu(1920, 1080);
        let pps_1080 = vec![0x68, 0xEE, 0x3C, 0x80, 0x11];
        let mut idr1 = vec![0x65u8; 512];
        idr1[1] = 0x88;
        let mut p1 = vec![0x41u8; 384];
        p1[1] = 0x9A;

        let mut card = vec![0u8; 4096];
        card.extend_from_slice(&mp4_box(b"ftyp", b"mp42\x00\x00\x00\x00mp42isom"));
        card.extend_from_slice(&[0u8; 8]);
        push_avcc_nalu(&mut card, &sps_1080);
        push_avcc_nalu(&mut card, &pps_1080);
        push_avcc_nalu(&mut card, &idr1);
        push_avcc_nalu(&mut card, &p1);
        card.extend_from_slice(b"GPMF\x00\x00\x00\x10");
        card.extend_from_slice(&[0u8; 4096]);
        push_avcc_nalu(&mut card, &idr1);
        push_avcc_nalu(&mut card, &p1);

        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "acr_card.img", &card)?;
        let opts = AcrStitchOptions {
            allow_unknown_destination: true,
            min_gop_frames: 2,
            ..AcrStitchOptions::default()
        };
        let report = if matches!(
            check_destination(&guard.path, tmp_out.path()),
            DestinationCheck::SameDrive { .. }
        ) {
            let src = SourceFile::open(&guard.path)?;
            stitch_camera_video_acr_from_reader(
                &src,
                Path::new("virtual://acr_card.img"),
                tmp_out.path(),
                None,
                &opts,
                &[],
            )?
        } else {
            stitch_camera_video_acr(&guard.path, tmp_out.path(), &opts, &[])?
        };
        assert_eq!(report.output_files.len(), 1);
        assert_eq!(report.video_frames_stitched, 4);
        guard.verify_untouched()?;
    }

    // 2. In-RAM Unlock for LUKS2, BitLocker, and FileVault over 0o444 source images
    //    Snapshot tmp_src directory entries before & after to prove 0 plaintext/key files leaked.
    let src_entries_before: BTreeSet<PathBuf> = fs::read_dir(tmp_src.path())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();

    let payload = b"V100-IN-RAM-UNLOCK-PAYLOAD";
    let expected_sha = sha256_bytes(payload);
    let inner_ext4 = build_ext4_htree_image(payload, b"ENC");

    // LUKS2
    {
        let luks_img = build_luks2_image(&inner_ext4, "v100-luks-pass")?;
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "luks2_ro.img", &luks_img)?;
        let src: Arc<dyn ReadAt> = Arc::new(SourceFile::open(&guard.path)?);
        let unlocked = unlock_encrypted_source_in_ram(
            Arc::clone(&src),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("v100-luks-pass".into())),
        )?;
        assert_eq!(
            unlocked.info().container_kind,
            EncryptedContainerKind::Luks2
        );
        assert!(unlocked.info().read_only);
        scan_and_export_verified(
            &unlocked,
            512,
            Path::new("unlocked://luks2"),
            "ext4",
            "vacation.png",
            &expected_sha,
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    // BitLocker
    {
        let (bl_img, rec_pw) = build_bitlocker_image(&inner_ext4, 0x8004)?;
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "bitlocker_ro.img", &bl_img)?;
        let src: Arc<dyn ReadAt> = Arc::new(SourceFile::open(&guard.path)?);
        let unlocked = unlock_encrypted_source_in_ram(
            Arc::clone(&src),
            &UnlockCredential::RecoveryPassword(SecretRecoveryKey::new(rec_pw)),
        )?;
        assert_eq!(
            unlocked.info().container_kind,
            EncryptedContainerKind::BitLocker
        );
        assert!(unlocked.info().read_only);
        scan_and_export_verified(
            &unlocked,
            512,
            Path::new("unlocked://bitlocker"),
            "ext4",
            "vacation.png",
            &expected_sha,
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    // FileVault
    {
        let fv_img = build_filevault_apfs_image(payload, "v100-fv-pass")?;
        let guard = ReadOnlySourceGuard::new(tmp_src.path(), "filevault_ro.img", &fv_img)?;
        let src: Arc<dyn ReadAt> = Arc::new(SourceFile::open(&guard.path)?);
        let unlocked = unlock_encrypted_source_in_ram(
            Arc::clone(&src),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("v100-fv-pass".into())),
        )?;
        assert_eq!(
            unlocked.info().container_kind,
            EncryptedContainerKind::FileVault
        );
        assert!(unlocked.info().read_only);
        scan_and_export_verified(
            &unlocked,
            4096,
            Path::new("unlocked://filevault"),
            "APFS",
            "deck.pdf",
            &expected_sha,
            tmp_out.path(),
        )?;
        guard.verify_untouched()?;
    }

    // Verify no unexpected key/plaintext sidecar files were created next to encrypted sources
    let src_entries_after: BTreeSet<PathBuf> = fs::read_dir(tmp_src.path())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    let new_files: Vec<PathBuf> = src_entries_after
        .difference(&src_entries_before)
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            !matches!(
                name,
                "luks2_ro.img" | "bitlocker_ro.img" | "filevault_ro.img"
            )
        })
        .cloned()
        .collect();
    assert!(
        new_files.is_empty(),
        "plaintext or key sidecar files leaked during unlock: {new_files:?}"
    );

    Ok(())
}

// ===========================================================================
// 5. SecretRecoveryKey Redaction, ZeroizeOnDrop, KDF/AF Bounds & Diffuser
// ===========================================================================

#[test]
fn v100_secret_recovery_key_redaction_zeroize_kdf_dos_bounds_and_elephant_diffuser() -> TestResult {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SecretRecoveryKey>();
    assert_zeroize_on_drop::<UnlockCredential>();

    let raw_secret = "v100-ultra-secret-passphrase-42";
    let mut key = SecretRecoveryKey::new(raw_secret.to_string());
    assert_eq!(format!("{key:?}"), "[REDACTED]");
    assert_eq!(key.expose(), raw_secret);

    let cred_pw = UnlockCredential::Passphrase(key.clone());
    let cred_rec = UnlockCredential::RecoveryPassword(key.clone());
    let cred_kf = UnlockCredential::KeyfileBytes(Zeroizing::new(vec![0xDE, 0xAD, 0xBE, 0xEF]));
    assert!(!format!("{cred_pw:?}").contains(raw_secret));
    assert!(!format!("{cred_rec:?}").contains(raw_secret));
    assert!(!format!("{cred_kf:?}").contains("222"));
    assert!(format!("{cred_pw:?}").contains("[REDACTED]"));
    assert!(format!("{cred_rec:?}").contains("[REDACTED]"));
    assert!(format!("{cred_kf:?}").contains("[REDACTED"));
    key.clear();
    assert!(key.is_empty());

    let salt_b64 = encode_b64(b"0123456789abcdef");

    // Argon2id memory bounds
    for bad_mem in [0u64, MAX_ARGON2_MEMORY_KIB + 1, u64::MAX] {
        let json = serde_json::json!({
            "keyslots": { "0": {
                "type": "luks2", "key_size": 32,
                "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "argon2id", "time": 2, "memory": bad_mem, "cpus": 1, "salt": salt_b64 },
                "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
            }}, "segments": {}, "digests": {}
        });
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(build_luks2_with_json(&json)?)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(matches!(res, Err(RecoveryError::InvalidFormat(_))));
    }

    // Argon2id parallel bounds
    for bad_cpus in [0u32, MAX_ARGON2_PARALLEL + 1, u32::MAX] {
        let json = serde_json::json!({
            "keyslots": { "0": {
                "type": "luks2", "key_size": 32,
                "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "argon2id", "time": 2, "memory": 64, "cpus": bad_cpus, "salt": salt_b64 },
                "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
            }}, "segments": {}, "digests": {}
        });
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(build_luks2_with_json(&json)?)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(matches!(res, Err(RecoveryError::InvalidFormat(_))));
    }

    // Argon2id iteration bounds
    for bad_time in [0u32, MAX_ARGON2_ITERATIONS + 1, u32::MAX] {
        let json = serde_json::json!({
            "keyslots": { "0": {
                "type": "luks2", "key_size": 32,
                "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "argon2id", "time": bad_time, "memory": 64, "cpus": 1, "salt": salt_b64 },
                "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
            }}, "segments": {}, "digests": {}
        });
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(build_luks2_with_json(&json)?)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(matches!(res, Err(RecoveryError::InvalidFormat(_))));
    }

    // PBKDF2 iteration bounds
    for bad_iters in [0u64, MAX_PBKDF2_ITERATIONS + 1] {
        let json = serde_json::json!({
            "keyslots": { "0": {
                "type": "luks2", "key_size": 32,
                "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": bad_iters, "salt": salt_b64 },
                "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
            }}, "segments": {}, "digests": {}
        });
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(build_luks2_with_json(&json)?)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(matches!(res, Err(RecoveryError::InvalidFormat(_))));
    }

    // AF stripe bounds
    for bad_stripes in [0usize, MAX_AF_STRIPES + 1, 100_000] {
        let json = serde_json::json!({
            "keyslots": { "0": {
                "type": "luks2", "key_size": 32,
                "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 10, "salt": salt_b64 },
                "af": { "type": "luks1", "stripes": bad_stripes, "hash": "sha256" }
            }}, "segments": {}, "digests": {}
        });
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(build_luks2_with_json(&json)?)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(matches!(res, Err(RecoveryError::InvalidFormat(_))));
    }

    // Legacy BitLocker AES-CBC + Elephant Diffuser (0x8000 / 0x8001) fails closed
    let inner = build_ext4_htree_image(b"DIFFUSER", b"DIF");
    let (mut bl_img, rec_pw) = build_bitlocker_image(&inner, 0x8004)?;
    let fve_off = inner.len();
    for alg in [0x8000u16, 0x8001u16] {
        bl_img[fve_off + 100..fve_off + 102].copy_from_slice(&alg.to_le_bytes());
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(bl_img.clone())),
            &UnlockCredential::RecoveryPassword(SecretRecoveryKey::new(rec_pw.clone())),
        );
        assert!(
            matches!(res, Err(RecoveryError::UnsupportedFilesystem(_))),
            "Elephant Diffuser 0x{alg:04X} must fail closed"
        );
    }

    Ok(())
}

// ===========================================================================
// 6. .bqv ChaCha20-Poly1305 AEAD Tamper Probes (0 Partial Files Leaked)
// ===========================================================================

fn make_restore_req(
    outcome: &QuarantineProtectOutcome,
    dest_override: Option<PathBuf>,
) -> QuarantineRestoreRequest {
    QuarantineRestoreRequest {
        entry_id: outcome.entry_id.clone(),
        original_path: outcome.original_path.clone(),
        quarantine_path: outcome.quarantine_path.clone(),
        blake3_hex: outcome.blake3_hex.clone(),
        size_bytes: outcome.size_bytes,
        unix_mode: outcome.unix_mode,
        dest_override,
    }
}

fn assert_bqv_fails_no_leak(
    req: &QuarantineRestoreRequest,
    paths: &StandardPaths,
    dest_dir: &Path,
    label: &str,
) -> TestResult {
    let before = fs::read_dir(dest_dir)?.count();
    let res = restore_quarantined_file(req, paths, ConflictPolicy::Rename, false);
    assert!(res.is_err(), "expected failure for {label}, got {res:?}");
    let after = fs::read_dir(dest_dir)?.count();
    assert_eq!(before, after, "partial file leaked in dest_dir for {label}");
    Ok(())
}

#[test]
fn v100_bqv_chacha20_poly1305_aead_tamper_fail_closed_zero_leaks() -> TestResult {
    let tmp = TempDir::new()?;
    let paths = StandardPaths::for_home(tmp.path().join("home"));

    let payload_len = BQV_CHUNK_SIZE + 1024;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i.wrapping_mul(73) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&src_dir)?;
    let src = src_dir.join("two_chunks.bin");
    fs::write(&src, &payload)?;

    let outcome = quarantine_file(
        &src,
        &paths,
        QuarantineMetadata {
            entry_id: "v100-aead-01".to_string(),
            reason: "v100 security audit".to_string(),
            rule_id: "V100-AEAD".to_string(),
            severity: "high".to_string(),
        },
    )?;

    let orig_bqv = fs::read(&outcome.quarantine_path)?;
    let dest_dir = tmp.path().join("dest");
    fs::create_dir_all(&dest_dir)?;

    let len0 = u32::from_le_bytes(orig_bqv[16..20].try_into()?) as usize;
    let chunk0_frame_start = 16;
    let chunk0_ct_start = 20;
    let chunk0_tag_start = chunk0_ct_start + BQV_CHUNK_SIZE;
    let chunk1_frame_start = chunk0_ct_start + len0;
    let chunk1_ct_start = chunk1_frame_start + 4;
    let chunk1_tag_start = chunk1_ct_start + 1024;

    // Magic tamper
    for i in 0..4 {
        let mut buf = orig_bqv.clone();
        buf[i] ^= 0x01;
        fs::write(&outcome.quarantine_path, &buf)?;
        assert_bqv_fails_no_leak(
            &make_restore_req(&outcome, Some(dest_dir.join("out.bin"))),
            &paths,
            &dest_dir,
            &format!("magic[{i}]"),
        )?;
    }

    // Nonce tamper
    for i in 4..16 {
        let mut buf = orig_bqv.clone();
        buf[i] ^= 0x80;
        fs::write(&outcome.quarantine_path, &buf)?;
        assert_bqv_fails_no_leak(
            &make_restore_req(&outcome, Some(dest_dir.join("out.bin"))),
            &paths,
            &dest_dir,
            &format!("nonce[{i}]"),
        )?;
    }

    // Chunk-len tamper
    for off in 0..4 {
        let mut buf = orig_bqv.clone();
        buf[chunk0_frame_start + off] ^= 0x01;
        fs::write(&outcome.quarantine_path, &buf)?;
        assert_bqv_fails_no_leak(
            &make_restore_req(&outcome, Some(dest_dir.join("out.bin"))),
            &paths,
            &dest_dir,
            &format!("chunk_len[{off}]"),
        )?;
    }

    // Ciphertext tamper
    for idx in [chunk0_ct_start, chunk0_tag_start - 1, chunk1_ct_start] {
        let mut buf = orig_bqv.clone();
        buf[idx] ^= 0x04;
        fs::write(&outcome.quarantine_path, &buf)?;
        assert_bqv_fails_no_leak(
            &make_restore_req(&outcome, Some(dest_dir.join("out.bin"))),
            &paths,
            &dest_dir,
            &format!("ciphertext[{idx}]"),
        )?;
    }

    // Tag tamper
    for idx in [chunk0_tag_start, chunk0_tag_start + 15, chunk1_tag_start] {
        let mut buf = orig_bqv.clone();
        buf[idx] ^= 0x10;
        fs::write(&outcome.quarantine_path, &buf)?;
        assert_bqv_fails_no_leak(
            &make_restore_req(&outcome, Some(dest_dir.join("out.bin"))),
            &paths,
            &dest_dir,
            &format!("tag[{idx}]"),
        )?;
    }

    // Truncation & trailing append
    for trunc_len in [orig_bqv.len() - 1, chunk1_frame_start, 16] {
        fs::write(&outcome.quarantine_path, &orig_bqv[..trunc_len])?;
        assert_bqv_fails_no_leak(
            &make_restore_req(&outcome, Some(dest_dir.join("out.bin"))),
            &paths,
            &dest_dir,
            &format!("trunc[{trunc_len}]"),
        )?;
    }
    let mut appended = orig_bqv.clone();
    appended.push(0xAA);
    fs::write(&outcome.quarantine_path, &appended)?;
    assert_bqv_fails_no_leak(
        &make_restore_req(&outcome, Some(dest_dir.join("out.bin"))),
        &paths,
        &dest_dir,
        "append 1B",
    )?;

    // Chunk swap
    let mut swapped = Vec::with_capacity(orig_bqv.len());
    swapped.extend_from_slice(&orig_bqv[..16]);
    swapped.extend_from_slice(&orig_bqv[chunk1_frame_start..]);
    swapped.extend_from_slice(&orig_bqv[chunk0_frame_start..chunk1_frame_start]);
    fs::write(&outcome.quarantine_path, &swapped)?;
    assert_bqv_fails_no_leak(
        &make_restore_req(&outcome, Some(dest_dir.join("out.bin"))),
        &paths,
        &dest_dir,
        "chunk swap",
    )?;

    // AAD tamper (entry_id, original_path, blake3_hex, size_bytes)
    fs::write(&outcome.quarantine_path, &orig_bqv)?;
    let mut bad_id = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
    bad_id.entry_id = "v100-aead-tampered".to_string();
    assert_bqv_fails_no_leak(&bad_id, &paths, &dest_dir, "AAD entry_id")?;

    let mut bad_path = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
    bad_path.original_path = src_dir.join("tampered.bin");
    assert_bqv_fails_no_leak(&bad_path, &paths, &dest_dir, "AAD original_path")?;

    let mut bad_hash = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
    bad_hash.blake3_hex = "0".repeat(64);
    assert_bqv_fails_no_leak(&bad_hash, &paths, &dest_dir, "AAD blake3_hex")?;

    let mut bad_size = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
    bad_size.size_bytes += 1;
    assert_bqv_fails_no_leak(&bad_size, &paths, &dest_dir, "AAD size_bytes")?;

    // Valid restore succeeds cleanly
    let valid = restore_quarantined_file(
        &make_restore_req(&outcome, Some(dest_dir.join("restored.bin"))),
        &paths,
        ConflictPolicy::Rename,
        false,
    )?;
    assert_eq!(fs::read(&valid.destination)?, payload);

    Ok(())
}

// ===========================================================================
// Minimal Self-Contained Synthetic Image & Container Builders
// ===========================================================================

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn push_avcc_nalu(dst: &mut Vec<u8>, payload: &[u8]) {
    dst.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    dst.extend_from_slice(payload);
}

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

fn build_avc_sps_nalu(width: u32, height: u32) -> Vec<u8> {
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
    let mb_w = width.div_ceil(16);
    let mb_h = height.div_ceil(16);
    bw.write_ue(mb_w - 1);
    bw.write_ue(mb_h - 1);
    bw.write_bit(1);
    bw.write_bit(1);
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
    bw.write_bit(1);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(0);
    bw.write_bit(1);
    bw.write_bits(1, 32);
    bw.write_bits(60, 32);
    let mut nalu = vec![0x67];
    nalu.extend_from_slice(&bw.finish());
    nalu
}

#[allow(clippy::too_many_arguments)]
fn write_mdadm_v12_superblock(
    disk: &mut [u8],
    uuid: &[u8; 16],
    name: &str,
    level: i32,
    layout: i32,
    chunk_size_bytes: u64,
    raid_disks: u32,
    data_offset_bytes: u64,
    data_size_bytes: u64,
    slot: u32,
) {
    let s = &mut disk[4096..];
    s[0..4].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
    s[4..8].copy_from_slice(&1u32.to_le_bytes());
    s[16..32].copy_from_slice(uuid);
    let nb = name.as_bytes();
    let copy_n = nb.len().min(31);
    s[32..32 + copy_n].copy_from_slice(&nb[..copy_n]);
    s[72..76].copy_from_slice(&level.to_le_bytes());
    s[76..80].copy_from_slice(&layout.to_le_bytes());
    s[80..88].copy_from_slice(&(data_size_bytes / 512).to_le_bytes());
    s[88..92].copy_from_slice(&((chunk_size_bytes / 512) as u32).to_le_bytes());
    s[92..96].copy_from_slice(&raid_disks.to_le_bytes());
    s[128..136].copy_from_slice(&(data_offset_bytes / 512).to_le_bytes());
    s[136..144].copy_from_slice(&(data_size_bytes / 512).to_le_bytes());
    s[144..152].copy_from_slice(&8u64.to_le_bytes());
    s[160..164].copy_from_slice(&slot.to_le_bytes());
    s[192..196].copy_from_slice(&raid_disks.to_le_bytes());
    for d in 0..raid_disks as usize {
        s[256 + d * 2..256 + d * 2 + 2].copy_from_slice(&(d as u16).to_le_bytes());
    }
}

fn build_luks2_with_json(json: &serde_json::Value) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut img = vec![0u8; 64 * 1024];
    img[0..6].copy_from_slice(b"LUKS\xba\xbe");
    img[6..8].copy_from_slice(&2u16.to_be_bytes());
    img[8..16].copy_from_slice(&16384u64.to_be_bytes());
    let jb = serde_json::to_vec(json)?;
    let copy_len = jb.len().min(12288);
    img[4096..4096 + copy_len].copy_from_slice(&jb[..copy_len]);
    Ok(img)
}

fn build_ntfs_nonresident_image(payload: &[u8]) -> Vec<u8> {
    let mut disk = vec![0u8; 128 * 1024];
    disk[3..11].copy_from_slice(b"NTFS    ");
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 8;
    disk[40..48].copy_from_slice(&256u64.to_le_bytes());
    disk[48..56].copy_from_slice(&4u64.to_le_bytes());
    disk[64] = (-10i8) as u8;

    let mft_off = 4 * 4096usize;
    let mut rec0 = build_ntfs_rec(true, false, None, None, Some((4, 4, 16 * 1024)));
    apply_usa_encode(&mut rec0);
    disk[mft_off..mft_off + 1024].copy_from_slice(&rec0);

    let mut rec6 = build_ntfs_rec(true, false, None, Some(&[0xFF, 0x00, 0x00, 0x00]), None);
    apply_usa_encode(&mut rec6);
    disk[mft_off + 6 * 1024..mft_off + 7 * 1024].copy_from_slice(&rec6);

    let mut rec10 = build_ntfs_rec(true, true, Some(("Projects", 5)), None, None);
    apply_usa_encode(&mut rec10);
    disk[mft_off + 10 * 1024..mft_off + 11 * 1024].copy_from_slice(&rec10);

    let mut rec11 = build_ntfs_rec(
        false,
        false,
        Some(("corpus_ntfs.bin", 10)),
        None,
        Some((10, 1, payload.len() as u64)),
    );
    apply_usa_encode(&mut rec11);
    disk[mft_off + 11 * 1024..mft_off + 12 * 1024].copy_from_slice(&rec11);
    disk[10 * 4096..10 * 4096 + payload.len()].copy_from_slice(payload);
    disk
}

fn build_ntfs_rec(
    in_use: bool,
    is_dir: bool,
    name_parent: Option<(&str, u64)>,
    resident: Option<&[u8]>,
    nonresident: Option<(u64, u64, u64)>,
) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes());
    rec[6..8].copy_from_slice(&3u16.to_le_bytes());
    let mut pos = 56usize;
    rec[20..22].copy_from_slice(&(pos as u16).to_le_bytes());
    let mut flags = 0u16;
    if in_use {
        flags |= 0x0001;
    }
    if is_dir {
        flags |= 0x0002;
    }
    rec[22..24].copy_from_slice(&flags.to_le_bytes());

    let std_len = 72usize;
    rec[pos..pos + 4].copy_from_slice(&0x10u32.to_le_bytes());
    rec[pos + 4..pos + 8].copy_from_slice(&(std_len as u32).to_le_bytes());
    rec[pos + 16..pos + 20].copy_from_slice(&48u32.to_le_bytes());
    rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
    pos += std_len;

    if let Some((name, parent)) = name_parent {
        let units: Vec<u16> = name.encode_utf16().collect();
        let val_len = 66 + units.len() * 2;
        let attr_len = (24 + val_len + 7) & !7;
        rec[pos..pos + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(val_len as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 32].copy_from_slice(&parent.to_le_bytes());
        rec[pos + 24 + 64] = units.len() as u8;
        rec[pos + 24 + 65] = 1;
        for (i, u) in units.iter().enumerate() {
            rec[pos + 24 + 66 + i * 2..pos + 24 + 66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        pos += attr_len;
    }

    if let Some(data) = resident {
        let attr_len = (24 + data.len() + 7) & !7;
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 24 + data.len()].copy_from_slice(data);
        pos += attr_len;
    }

    if let Some((lcn, cluster_len, real_sz)) = nonresident {
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&72u32.to_le_bytes());
        rec[pos + 8] = 1;
        rec[pos + 32..pos + 34].copy_from_slice(&64u16.to_le_bytes());
        rec[pos + 48..pos + 56].copy_from_slice(&real_sz.to_le_bytes());
        rec[pos + 64] = 0x11;
        rec[pos + 65] = cluster_len as u8;
        rec[pos + 66] = lcn as u8;
        pos += 72;
    }

    rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rec
}

fn apply_usa_encode(rec: &mut [u8]) {
    let usn = [0x2Au8, 0x00];
    let s1 = [rec[510], rec[511]];
    let s2 = [rec[1022], rec[1023]];
    rec[48..50].copy_from_slice(&usn);
    rec[50..52].copy_from_slice(&s1);
    rec[52..54].copy_from_slice(&s2);
    rec[510..512].copy_from_slice(&usn);
    rec[1022..1024].copy_from_slice(&usn);
}

fn build_ext4_htree_image(vacation_payload: &[u8], orphan_payload: &[u8]) -> Vec<u8> {
    let bs = 1024usize;
    let total_blocks = 96usize;
    let mut disk = vec![0u8; total_blocks * bs];

    let sb = &mut disk[1024..2048];
    sb[0x04..0x08].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    sb[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    sb[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes());
    sb[0x20..0x24].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    sb[0x28..0x2C].copy_from_slice(&32u32.to_le_bytes());
    sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
    sb[0x58..0x5A].copy_from_slice(&128u16.to_le_bytes());
    sb[0x5C..0x60].copy_from_slice(&0x0004u32.to_le_bytes());
    sb[0x60..0x64].copy_from_slice(&0x0040u32.to_le_bytes());
    sb[0xE0..0xE4].copy_from_slice(&8u32.to_le_bytes());

    disk[2 * bs..2 * bs + 4].copy_from_slice(&3u32.to_le_bytes());
    disk[2 * bs + 8..2 * bs + 12].copy_from_slice(&4u32.to_le_bytes());
    disk[3 * bs] = 0xFF;
    disk[3 * bs + 1] = 0xFF;
    disk[3 * bs + 2] = 0xFF;
    disk[3 * bs + 3] = 0x3F;

    let ino2 = &mut disk[4 * bs + 128..4 * bs + 256];
    ino2[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
    ino2[26..28].copy_from_slice(&2u16.to_le_bytes());
    ino2[32..36].copy_from_slice(&(0x0008_0000u32 | 0x0000_1000u32).to_le_bytes());
    write_single_ext4_extent(&mut ino2[40..100], 20, 3);

    let dx_root = &mut disk[20 * bs..21 * bs];
    dx_root[0..4].copy_from_slice(&2u32.to_le_bytes());
    dx_root[4..6].copy_from_slice(&12u16.to_le_bytes());
    dx_root[6] = 1;
    dx_root[7] = 2;
    dx_root[8] = b'.';
    dx_root[12..16].copy_from_slice(&2u32.to_le_bytes());
    dx_root[16..18].copy_from_slice(&((bs - 12) as u16).to_le_bytes());
    dx_root[18] = 2;
    dx_root[19] = 2;
    dx_root[20..22].copy_from_slice(b"..");
    dx_root[29] = 8;
    dx_root[30] = 1;
    dx_root[32..34].copy_from_slice(&10u16.to_le_bytes());
    dx_root[34..36].copy_from_slice(&1u16.to_le_bytes());
    dx_root[36..40].copy_from_slice(&1u32.to_le_bytes());

    let dx_node = &mut disk[21 * bs..22 * bs];
    dx_node[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
    dx_node[8..10].copy_from_slice(&10u16.to_le_bytes());
    dx_node[10..12].copy_from_slice(&1u16.to_le_bytes());
    dx_node[12..16].copy_from_slice(&2u32.to_le_bytes());

    write_ext_dir_entry(&mut disk[22 * bs..23 * bs], 0, 12, bs as u16, 2, "photos");

    let ino12 = &mut disk[5 * bs + 3 * 128..5 * bs + 4 * 128];
    ino12[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
    ino12[26..28].copy_from_slice(&2u16.to_le_bytes());
    ino12[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    write_single_ext4_extent(&mut ino12[40..100], 23, 1);

    let d23 = &mut disk[23 * bs..24 * bs];
    write_ext_dir_entry(d23, 0, 12, 12, 2, ".");
    write_ext_dir_entry(d23, 12, 2, 12, 2, "..");
    write_ext_dir_entry(d23, 24, 13, (bs - 24) as u16, 2, "2026");

    let ino13 = &mut disk[5 * bs + 4 * 128..5 * bs + 5 * 128];
    ino13[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
    ino13[26..28].copy_from_slice(&2u16.to_le_bytes());
    ino13[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    write_single_ext4_extent(&mut ino13[40..100], 24, 1);
    write_ext_dir_entry(&mut disk[24 * bs..25 * bs], 0, 13, 12, 2, ".");
    write_ext_dir_entry(
        &mut disk[24 * bs..25 * bs],
        12,
        12,
        (bs - 12) as u16,
        2,
        "..",
    );

    for slot in [5usize, 6usize] {
        let off = 5 * bs + slot * 128;
        disk[off..off + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
        disk[off + 20..off + 24].copy_from_slice(&1000u32.to_le_bytes());
    }

    let ino8 = &mut disk[4 * bs + 7 * 128..4 * bs + 8 * 128];
    ino8[0..2].copy_from_slice(&0x8180u16.to_le_bytes());
    ino8[4..8].copy_from_slice(&(5 * bs as u32).to_le_bytes());
    ino8[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    write_single_ext4_extent(&mut ino8[40..100], 10, 5);

    let jb0 = &mut disk[10 * bs..11 * bs];
    jb0[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    jb0[4..8].copy_from_slice(&4u32.to_be_bytes());
    jb0[0x28..0x2C].copy_from_slice(&0x10u32.to_be_bytes());

    let jb1 = &mut disk[11 * bs..12 * bs];
    jb1[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    jb1[4..8].copy_from_slice(&1u32.to_be_bytes());
    jb1[12..16].copy_from_slice(&5u32.to_be_bytes());
    jb1[18..20].copy_from_slice(&0x0002u16.to_be_bytes());
    jb1[28..32].copy_from_slice(&24u32.to_be_bytes());
    jb1[34..36].copy_from_slice(&0x0002u16.to_be_bytes());
    jb1[44..48].copy_from_slice(&29u32.to_be_bytes());
    jb1[50..52].copy_from_slice(&0x000Au16.to_be_bytes());

    let jb2 = &mut disk[12 * bs..13 * bs];
    let j_ino14 = &mut jb2[5 * 128..6 * 128];
    j_ino14[0..2].copy_from_slice(&0x81A4u16.to_le_bytes());
    j_ino14[4..8].copy_from_slice(&(vacation_payload.len() as u32).to_le_bytes());
    j_ino14[26..28].copy_from_slice(&1u16.to_le_bytes());
    j_ino14[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    write_single_ext4_extent(&mut j_ino14[40..100], 40, 1);

    let j_ino15 = &mut jb2[6 * 128..7 * 128];
    j_ino15[0..2].copy_from_slice(&0x81A4u16.to_le_bytes());
    j_ino15[4..8].copy_from_slice(&(orphan_payload.len() as u32).to_le_bytes());
    j_ino15[26..28].copy_from_slice(&1u16.to_le_bytes());
    j_ino15[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    write_single_ext4_extent(&mut j_ino15[40..100], 41, 1);

    write_ext_dir_entry(
        &mut disk[13 * bs..14 * bs],
        0,
        14,
        bs as u16,
        1,
        "vacation.png",
    );
    write_ext_dir_entry(
        &mut disk[14 * bs..15 * bs],
        0,
        15,
        bs as u16,
        1,
        "orphan.bin",
    );

    disk[40 * bs..40 * bs + vacation_payload.len()].copy_from_slice(vacation_payload);
    disk[41 * bs..41 * bs + orphan_payload.len()].copy_from_slice(orphan_payload);
    disk
}

fn write_single_ext4_extent(iblock: &mut [u8], pblk: u32, len: u16) {
    iblock[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    iblock[2..4].copy_from_slice(&1u16.to_le_bytes());
    iblock[4..6].copy_from_slice(&4u16.to_le_bytes());
    iblock[6..8].copy_from_slice(&0u16.to_le_bytes());
    iblock[16..18].copy_from_slice(&len.to_le_bytes());
    iblock[20..24].copy_from_slice(&pblk.to_le_bytes());
}

fn write_ext_dir_entry(
    blk: &mut [u8],
    off: usize,
    inum: u32,
    rec_len: u16,
    file_type: u8,
    name: &str,
) {
    blk[off..off + 4].copy_from_slice(&inum.to_le_bytes());
    blk[off + 4..off + 6].copy_from_slice(&rec_len.to_le_bytes());
    blk[off + 6] = name.len() as u8;
    blk[off + 7] = file_type;
    blk[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
}

fn build_hfs_plus_image(payload: &[u8]) -> Vec<u8> {
    let bs = 4096usize;
    let total_blocks = 32usize;
    let mut disk = vec![0u8; total_blocks * bs];
    disk[12 * bs..13 * bs].copy_from_slice(&payload[..4096]);
    disk[15 * bs..15 * bs + (payload.len() - 4096)].copy_from_slice(&payload[4096..]);

    {
        let vh = &mut disk[1024..1536];
        vh[0..2].copy_from_slice(b"H+");
        vh[40..44].copy_from_slice(&(bs as u32).to_be_bytes());
        vh[44..48].copy_from_slice(&(total_blocks as u32).to_be_bytes());
        vh[112..120].copy_from_slice(&4u64.to_be_bytes());
        vh[128..132].copy_from_slice(&2u32.to_be_bytes());
        vh[132..136].copy_from_slice(&1u32.to_be_bytes());
        vh[272..280].copy_from_slice(&(4 * bs as u64).to_be_bytes());
        vh[288..292].copy_from_slice(&4u32.to_be_bytes());
        vh[292..296].copy_from_slice(&4u32.to_be_bytes());
    }
    disk[2 * bs] = 0xFF;
    disk[2 * bs + 1] = 0xF0;

    let n0 = &mut disk[4 * bs..5 * bs];
    n0[8] = 1;
    n0[10..12].copy_from_slice(&1u16.to_be_bytes());
    n0[14..16].copy_from_slice(&1u16.to_be_bytes());
    n0[16..20].copy_from_slice(&1u32.to_be_bytes());
    n0[24..28].copy_from_slice(&1u32.to_be_bytes());
    n0[28..32].copy_from_slice(&2u32.to_be_bytes());
    n0[32..34].copy_from_slice(&(bs as u16).to_be_bytes());
    n0[36..40].copy_from_slice(&4u32.to_be_bytes());

    let mut rec_u = build_hfs_key(2, "Users");
    let mut fu = vec![0u8; 88];
    fu[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    fu[8..12].copy_from_slice(&16u32.to_be_bytes());
    rec_u.extend_from_slice(&fu);

    let mut rec_p = build_hfs_key(16, "Projects");
    let mut fp = vec![0u8; 88];
    fp[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    fp[8..12].copy_from_slice(&17u32.to_be_bytes());
    rec_p.extend_from_slice(&fp);
    write_hfs_leaf_node(&mut disk[5 * bs..6 * bs], 2, &[&rec_u, &rec_p]);

    let mac_ts = Utc
        .with_ymd_and_hms(2026, 4, 1, 9, 0, 0)
        .single()
        .map_or(0u32, |dt| (dt.timestamp() + 2_082_844_800) as u32);
    let mut rec_f = build_hfs_key(17, "report.pdf");
    let mut fb = vec![0u8; 168];
    fb[0..2].copy_from_slice(&0x0002u16.to_be_bytes());
    fb[8..12].copy_from_slice(&18u32.to_be_bytes());
    fb[12..16].copy_from_slice(&mac_ts.to_be_bytes());
    fb[16..20].copy_from_slice(&mac_ts.to_be_bytes());
    fb[88..96].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    fb[104..108].copy_from_slice(&12u32.to_be_bytes());
    fb[108..112].copy_from_slice(&1u32.to_be_bytes());
    fb[112..116].copy_from_slice(&15u32.to_be_bytes());
    fb[116..120].copy_from_slice(&1u32.to_be_bytes());
    rec_f.extend_from_slice(&fb);
    write_hfs_leaf_node(&mut disk[6 * bs..7 * bs], 0, &[&rec_f]);
    disk
}

fn build_hfs_key(parent_id: u32, name: &str) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let key_len = 6 + utf16.len() * 2;
    let mut key = Vec::with_capacity(2 + key_len);
    key.extend_from_slice(&(key_len as u16).to_be_bytes());
    key.extend_from_slice(&parent_id.to_be_bytes());
    key.extend_from_slice(&(utf16.len() as u16).to_be_bytes());
    for u in utf16 {
        key.extend_from_slice(&u.to_be_bytes());
    }
    key
}

fn write_hfs_leaf_node(node: &mut [u8], f_link: u32, records: &[&[u8]]) {
    let ns = node.len();
    node[0..4].copy_from_slice(&f_link.to_be_bytes());
    node[8] = 0xFF;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    let mut pos = 14usize;
    let mut offsets = Vec::with_capacity(records.len() + 1);
    for rec in records {
        offsets.push(pos as u16);
        node[pos..pos + rec.len()].copy_from_slice(rec);
        pos += rec.len();
    }
    offsets.push(pos as u16);
    for (i, off) in offsets.iter().enumerate() {
        let slot = ns - (i + 1) * 2;
        node[slot..slot + 2].copy_from_slice(&off.to_be_bytes());
    }
}

fn build_apfs_container(payload: &[u8]) -> Vec<u8> {
    let bs = 4096usize;
    let total_blocks = 24usize;
    let mut disk = vec![0u8; total_blocks * bs];

    disk[24..28].copy_from_slice(&0x0001u32.to_le_bytes());
    disk[32..36].copy_from_slice(b"NXSB");
    disk[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
    disk[40..48].copy_from_slice(&(total_blocks as u64).to_le_bytes());
    disk[160..168].copy_from_slice(&1u64.to_le_bytes());
    disk[184..188].copy_from_slice(&1u32.to_le_bytes());
    disk[188..196].copy_from_slice(&100u64.to_le_bytes());

    disk[bs + 24..bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
    disk[bs + 48..bs + 56].copy_from_slice(&2u64.to_le_bytes());
    write_apfs_omap_leaf(&mut disk[2 * bs..3 * bs], 100, 3);

    disk[3 * bs + 24..3 * bs + 28].copy_from_slice(&0x000Du32.to_le_bytes());
    disk[3 * bs + 32..3 * bs + 36].copy_from_slice(b"APSB");
    disk[3 * bs + 120..3 * bs + 128].copy_from_slice(&4u64.to_le_bytes());
    disk[3 * bs + 128..3 * bs + 136].copy_from_slice(&200u64.to_le_bytes());

    disk[4 * bs + 24..4 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
    disk[4 * bs + 48..4 * bs + 56].copy_from_slice(&5u64.to_le_bytes());
    write_apfs_omap_leaf(&mut disk[5 * bs..6 * bs], 200, 6);

    let dir_ino_key = ((3u64 << 60) | 16u64).to_le_bytes();
    let mut dir_ino_val = vec![0u8; 92];
    dir_ino_val[0..8].copy_from_slice(&2u64.to_le_bytes());
    dir_ino_val[8..16].copy_from_slice(&16u64.to_le_bytes());
    dir_ino_val[80..82].copy_from_slice(&0x41EDu16.to_le_bytes());

    let drec_work_key = build_apfs_drec_key(2, "Work");
    let mut drec_work_val = vec![0u8; 18];
    drec_work_val[0..8].copy_from_slice(&16u64.to_le_bytes());
    drec_work_val[16..18].copy_from_slice(&4u16.to_le_bytes());

    let file_ino_key = ((3u64 << 60) | 17u64).to_le_bytes();
    let mut file_ino_val = vec![0u8; 92 + 4 + 4 + 16];
    file_ino_val[0..8].copy_from_slice(&16u64.to_le_bytes());
    file_ino_val[8..16].copy_from_slice(&1017u64.to_le_bytes());
    file_ino_val[80..82].copy_from_slice(&0x81A4u16.to_le_bytes());
    file_ino_val[92..94].copy_from_slice(&1u16.to_le_bytes());
    file_ino_val[94..96].copy_from_slice(&16u16.to_le_bytes());
    file_ino_val[96] = 8;
    file_ino_val[98..100].copy_from_slice(&16u16.to_le_bytes());
    file_ino_val[100..108].copy_from_slice(&(payload.len() as u64).to_le_bytes());

    let drec_file_key = build_apfs_drec_key(16, "deck.pdf");
    let mut drec_file_val = vec![0u8; 18];
    drec_file_val[0..8].copy_from_slice(&17u64.to_le_bytes());
    drec_file_val[16..18].copy_from_slice(&8u16.to_le_bytes());

    let mut ext_key = Vec::with_capacity(16);
    ext_key.extend_from_slice(&((8u64 << 60) | 1017u64).to_le_bytes());
    ext_key.extend_from_slice(&0u64.to_le_bytes());
    let mut ext_val = vec![0u8; 24];
    ext_val[0..8].copy_from_slice(&(bs as u64).to_le_bytes());
    ext_val[8..16].copy_from_slice(&14u64.to_le_bytes());

    write_apfs_var_leaf(
        &mut disk[6 * bs..7 * bs],
        &[
            (&dir_ino_key, &dir_ino_val),
            (&drec_work_key, &drec_work_val),
            (&file_ino_key, &file_ino_val),
            (&drec_file_key, &drec_file_val),
            (&ext_key, &ext_val),
        ],
    );
    disk[14 * bs..14 * bs + payload.len()].copy_from_slice(payload);
    disk
}

fn write_apfs_omap_leaf(blk: &mut [u8], oid: u64, paddr: u64) {
    let bs = blk.len();
    blk[24..28].copy_from_slice(&0x0002u32.to_le_bytes());
    blk[32..34].copy_from_slice(&0x0007u16.to_le_bytes());
    blk[36..40].copy_from_slice(&1u32.to_le_bytes());
    blk[42..44].copy_from_slice(&4u16.to_le_bytes());
    blk[58..60].copy_from_slice(&16u16.to_le_bytes());
    blk[60..68].copy_from_slice(&oid.to_le_bytes());
    blk[68..76].copy_from_slice(&1u64.to_le_bytes());
    let v_start = bs - 40 - 16;
    blk[v_start + 8..v_start + 16].copy_from_slice(&paddr.to_le_bytes());
}

fn write_apfs_var_leaf(blk: &mut [u8], recs: &[(&[u8], &[u8])]) {
    let bs = blk.len();
    blk[24..28].copy_from_slice(&0x0002u32.to_le_bytes());
    blk[32..34].copy_from_slice(&0x0003u16.to_le_bytes());
    blk[36..40].copy_from_slice(&(recs.len() as u32).to_le_bytes());
    let toc_len = recs.len() * 8;
    blk[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());
    let key_base = 56 + toc_len;
    let val_end = bs - 40;
    let mut k_cur = 0usize;
    let mut v_cur = 0usize;
    for (i, (k, v)) in recs.iter().enumerate() {
        blk[key_base + k_cur..key_base + k_cur + k.len()].copy_from_slice(k);
        v_cur += v.len();
        let v_start = val_end - v_cur;
        blk[v_start..v_start + v.len()].copy_from_slice(v);
        let toc = 56 + i * 8;
        blk[toc..toc + 2].copy_from_slice(&(k_cur as u16).to_le_bytes());
        blk[toc + 2..toc + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
        blk[toc + 4..toc + 6].copy_from_slice(&(v_cur as u16).to_le_bytes());
        blk[toc + 6..toc + 8].copy_from_slice(&(v.len() as u16).to_le_bytes());
        k_cur += k.len();
    }
}

fn build_apfs_drec_key(parent_ino: u64, name: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(12 + name.len() + 1);
    key.extend_from_slice(&((9u64 << 60) | parent_ino).to_le_bytes());
    key.extend_from_slice(&((name.len() + 1) as u32).to_le_bytes());
    key.extend_from_slice(name.as_bytes());
    key.push(0);
    key
}

fn build_btrfs_image(payload: &[u8]) -> Vec<u8> {
    let nodesize = 4096usize;
    let mut disk = vec![0u8; 160 * 1024];
    disk[0x20000..0x20000 + payload.len()].copy_from_slice(payload);

    let root_tree_logical = 0x104000u64;
    let chunk_tree_logical = 0x108000u64;
    let fs_tree_logical = 0x10C000u64;

    {
        let sb = &mut disk[0x10000..0x11000];
        sb[0x40..0x48].copy_from_slice(b"_BHRfS_M");
        sb[0x50..0x58].copy_from_slice(&root_tree_logical.to_le_bytes());
        sb[0x58..0x60].copy_from_slice(&chunk_tree_logical.to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&(160 * 1024u64).to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&(nodesize as u32).to_le_bytes());

        let mut sys = Vec::new();
        sys.extend_from_slice(&0x100u64.to_le_bytes());
        sys.push(228);
        sys.extend_from_slice(&0x100000u64.to_le_bytes());
        let mut chunk = vec![0u8; 80];
        chunk[0..8].copy_from_slice(&0x40000u64.to_le_bytes());
        chunk[44..46].copy_from_slice(&1u16.to_le_bytes());
        chunk[56..64].copy_from_slice(&0x10000u64.to_le_bytes());
        sys.extend_from_slice(&chunk);
        sb[0xA0..0xA4].copy_from_slice(&(sys.len() as u32).to_le_bytes());
        sb[0x32B..0x32B + sys.len()].copy_from_slice(&sys);
    }

    let mut root_item = vec![0u8; 184];
    root_item[168..176].copy_from_slice(&256u64.to_le_bytes());
    root_item[176..184].copy_from_slice(&fs_tree_logical.to_le_bytes());
    write_btrfs_leaf(&mut disk[0x14000..0x15000], &[(5, 132, 0, &root_item)]);

    let mut dir_inode = vec![0u8; 160];
    dir_inode[52..56].copy_from_slice(&0x41EDu32.to_le_bytes());
    let mut file_inode = vec![0u8; 160];
    file_inode[16..24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    file_inode[52..56].copy_from_slice(&0x81A4u32.to_le_bytes());

    let mut di_docs = vec![0u8; 34];
    di_docs[0..8].copy_from_slice(&257u64.to_le_bytes());
    di_docs[27..29].copy_from_slice(&4u16.to_le_bytes());
    di_docs[29] = 2;
    di_docs[30..34].copy_from_slice(b"docs");

    let mut di_notes = vec![0u8; 39];
    di_notes[0..8].copy_from_slice(&258u64.to_le_bytes());
    di_notes[27..29].copy_from_slice(&9u16.to_le_bytes());
    di_notes[29] = 1;
    di_notes[30..39].copy_from_slice(b"notes.txt");

    let mut ext_item = vec![0u8; 53];
    ext_item[20] = 1;
    ext_item[21..29].copy_from_slice(&0x110000u64.to_le_bytes());
    ext_item[29..37].copy_from_slice(&4096u64.to_le_bytes());
    ext_item[45..53].copy_from_slice(&(payload.len() as u64).to_le_bytes());

    write_btrfs_leaf(
        &mut disk[0x1C000..0x1D000],
        &[
            (256, 84, 1, &di_docs),
            (257, 1, 0, &dir_inode),
            (257, 84, 1, &di_notes),
            (258, 1, 0, &file_inode),
            (258, 108, 0, &ext_item),
        ],
    );
    disk
}

fn write_btrfs_leaf(node: &mut [u8], items: &[(u64, u8, u64, &[u8])]) {
    node[96..100].copy_from_slice(&(items.len() as u32).to_le_bytes());
    node[100] = 0;
    let mut data_end = node.len();
    for (i, (obj, ty, off, data)) in items.iter().enumerate() {
        data_end -= data.len();
        node[data_end..data_end + data.len()].copy_from_slice(data);
        let rel = (data_end - 101) as u32;
        let h = 101 + i * 25;
        node[h..h + 8].copy_from_slice(&obj.to_le_bytes());
        node[h + 8] = *ty;
        node[h + 9..h + 17].copy_from_slice(&off.to_le_bytes());
        node[h + 17..h + 21].copy_from_slice(&rel.to_le_bytes());
        node[h + 21..h + 25].copy_from_slice(&(data.len() as u32).to_le_bytes());
    }
}

fn build_xfs_image(payload: &[u8]) -> Vec<u8> {
    let bs = 4096usize;
    let total_blocks = 32usize;
    let mut disk = vec![0u8; total_blocks * bs];
    disk[12 * bs..12 * bs + payload.len()].copy_from_slice(payload);

    {
        let sb = &mut disk[0..512];
        sb[0..4].copy_from_slice(b"XFSB");
        sb[4..8].copy_from_slice(&(bs as u32).to_be_bytes());
        sb[8..16].copy_from_slice(&(total_blocks as u64).to_be_bytes());
        sb[56..64].copy_from_slice(&64u64.to_be_bytes());
        sb[84..88].copy_from_slice(&(total_blocks as u32).to_be_bytes());
        sb[88..92].copy_from_slice(&1u32.to_be_bytes());
        sb[100..102].copy_from_slice(&0xB4A5u16.to_be_bytes());
        sb[102..104].copy_from_slice(&512u16.to_be_bytes());
        sb[104..106].copy_from_slice(&512u16.to_be_bytes());
        sb[106..108].copy_from_slice(&8u16.to_be_bytes());
        sb[120] = 12;
        sb[121] = 9;
        sb[122] = 9;
        sb[123] = 3;
        sb[124] = 5;
    }

    disk[512..516].copy_from_slice(b"XAGF");
    disk[512 + 16..512 + 20].copy_from_slice(&2u32.to_be_bytes());
    disk[2 * bs..2 * bs + 4].copy_from_slice(&0x4142_3342u32.to_be_bytes());
    disk[2 * bs + 6..2 * bs + 8].copy_from_slice(&1u16.to_be_bytes());
    disk[2 * bs + 56..2 * bs + 60].copy_from_slice(&12u32.to_be_bytes());
    disk[2 * bs + 60..2 * bs + 64].copy_from_slice(&8u32.to_be_bytes());

    disk[1024..1028].copy_from_slice(b"XAGI");
    disk[1024 + 20..1024 + 24].copy_from_slice(&3u32.to_be_bytes());
    disk[3 * bs..3 * bs + 4].copy_from_slice(&0x4941_3342u32.to_be_bytes());
    disk[3 * bs + 6..3 * bs + 8].copy_from_slice(&1u16.to_be_bytes());
    disk[3 * bs + 56..3 * bs + 60].copy_from_slice(&64u32.to_be_bytes());
    disk[3 * bs + 64..3 * bs + 72].copy_from_slice(&(1u64 << 2).to_be_bytes());

    {
        let d64 = &mut disk[8 * bs..8 * bs + 512];
        d64[0..2].copy_from_slice(&0x494Eu16.to_be_bytes());
        d64[2..4].copy_from_slice(&0x41EDu16.to_be_bytes());
        d64[4] = 3;
        d64[5] = 1;
        d64[16..20].copy_from_slice(&2u32.to_be_bytes());
        let sf = &mut d64[176..];
        sf[0] = 1;
        sf[2..6].copy_from_slice(&64u32.to_be_bytes());
        sf[6] = 4;
        sf[9..13].copy_from_slice(b"logs");
        sf[13] = 2;
        sf[14..18].copy_from_slice(&65u32.to_be_bytes());
    }
    {
        let d65 = &mut disk[8 * bs + 512..8 * bs + 1024];
        d65[0..2].copy_from_slice(&0x494Eu16.to_be_bytes());
        d65[2..4].copy_from_slice(&0x41EDu16.to_be_bytes());
        d65[4] = 3;
        d65[5] = 2;
        d65[16..20].copy_from_slice(&2u32.to_be_bytes());
        d65[76..80].copy_from_slice(&1u32.to_be_bytes());
        write_xfs_bmbt_rec(&mut d65[176..192], 0, 9, 1);

        let b9 = &mut disk[9 * bs..10 * bs];
        b9[0..4].copy_from_slice(&0x5844_4233u32.to_be_bytes());
        let ent = &mut b9[64..];
        ent[0..8].copy_from_slice(&66u64.to_be_bytes());
        ent[8] = 9;
        ent[9..18].copy_from_slice(b"crash.log");
        ent[18] = 1;
    }
    {
        let d66 = &mut disk[8 * bs + 1024..8 * bs + 1536];
        d66[0..2].copy_from_slice(&0x494Eu16.to_be_bytes());
        d66[2..4].copy_from_slice(&0x81A4u16.to_be_bytes());
        d66[4] = 3;
        d66[5] = 2;
        d66[56..64].copy_from_slice(&(payload.len() as i64).to_be_bytes());
        d66[76..80].copy_from_slice(&1u32.to_be_bytes());
        write_xfs_bmbt_rec(&mut d66[176..192], 0, 12, 1);
    }
    disk
}

fn write_xfs_bmbt_rec(rec: &mut [u8], startoff: u64, startblock: u64, blockcount: u64) {
    let hi = ((startoff & 0x003F_FFFF_FFFF_FFFF) << 9) | ((startblock >> 43) & 0x1FF);
    let lo = ((startblock & 0x07FF_FFFF_FFFF) << 21) | (blockcount & 0x1F_FFFF);
    rec[0..8].copy_from_slice(&hi.to_be_bytes());
    rec[8..16].copy_from_slice(&lo.to_be_bytes());
}

fn build_luks2_image(inner_plain: &[u8], passphrase: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let volume_key = [0x3Cu8; 32];
    let sector_size = 512usize;
    let data_offset = 65536usize;
    let area0_offset = 16384usize;
    let mut container = vec![0u8; data_offset + inner_plain.len()];

    let mut enc = inner_plain.to_vec();
    for (sec_idx, chunk) in enc.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&volume_key, sec_idx as u64, chunk)?;
    }
    container[data_offset..].copy_from_slice(&enc);

    let stripes = 50usize;
    let area_len = (stripes * volume_key.len()).div_ceil(sector_size) * sector_size;
    let rng = vec![0x5Au8; (stripes - 1) * volume_key.len()];
    let split = af_split(&volume_key, stripes, &rng)?;
    let mut slot_key = [0u8; 32];
    let salt = b"v100-luks2-salt!";
    pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, 50, &mut slot_key)?;
    let mut area0 = vec![0u8; area_len];
    area0[..split.len()].copy_from_slice(&split);
    for (i, sec) in area0.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&slot_key, i as u64, sec)?;
    }
    container[area0_offset..area0_offset + area0.len()].copy_from_slice(&area0);

    let dig_salt = b"v100-dig-salt!!!";
    let mut dig_hash = [0u8; 32];
    pbkdf2_hmac_sha256(&volume_key, dig_salt, 25, &mut dig_hash)?;

    let json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": { "type": "raw", "offset": area0_offset.to_string(), "size": area_len.to_string(), "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 50, "salt": encode_b64(salt) },
                "af": { "type": "luks1", "stripes": stripes, "hash": "sha256" }
            }
        },
        "segments": {
            "0": { "type": "crypt", "offset": data_offset.to_string(), "size": "dynamic", "iv_tweak": "0", "encryption": "aes-xts-plain64", "sector_size": 512 }
        },
        "digests": {
            "0": { "type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256", "iterations": 25, "salt": encode_b64(dig_salt), "digest": encode_b64(&dig_hash) }
        }
    });
    let jb = serde_json::to_vec(&json)?;
    container[0..6].copy_from_slice(b"LUKS\xba\xbe");
    container[6..8].copy_from_slice(&2u16.to_be_bytes());
    container[8..16].copy_from_slice(&16384u64.to_be_bytes());
    container[24..32].copy_from_slice(b"V100_L2\0");
    container[4096..4096 + jb.len()].copy_from_slice(&jb);
    Ok(container)
}

fn build_bitlocker_image(
    inner_plain: &[u8],
    alg: u16,
) -> Result<(Vec<u8>, String), Box<dyn Error>> {
    let words: [u16; 8] = [1001, 2002, 3003, 4004, 5005, 6006, 7007, 8008];
    let rec_pw: String = words
        .iter()
        .map(|&w| format!("{:06}", u32::from(w) * 11))
        .collect::<Vec<_>>()
        .join("-");
    let mut rec_bytes = [0u8; 16];
    for (i, w) in words.iter().enumerate() {
        rec_bytes[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
    }
    let initial_hash = sha256_bytes(&rec_bytes);
    let vmk = [0x77u8; 32];
    let fvek = [0x55u8; 32];

    let mut img = inner_plain.to_vec();
    let fve_offset = img.len();
    let orig_boot = img[0..512].to_vec();

    for (sec_idx, chunk) in img.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&fvek, sec_idx as u64, chunk)?;
    }

    let relocated_off = fve_offset + 4096;
    img.resize(relocated_off + 512, 0);
    img[relocated_off..relocated_off + 512].copy_from_slice(&orig_boot);

    img[0..512].fill(0);
    img[3..11].copy_from_slice(b"-FVE-FS-");
    img[11..13].copy_from_slice(&512u16.to_le_bytes());
    img[176..184].copy_from_slice(&(fve_offset as u64).to_le_bytes());

    let salt = [0x12u8; 16];
    let stretched = bitlocker_stretch_key(&initial_hash, &salt);
    let mut vmk_payload = Vec::with_capacity(44);
    vmk_payload.extend_from_slice(&44u16.to_le_bytes()); // FVE_DATUM_KEY datum_size
    vmk_payload.extend_from_slice(&0u16.to_le_bytes());
    vmk_payload.extend_from_slice(&0x0001u16.to_le_bytes()); // FVE_VALUE_KEY
    vmk_payload.extend_from_slice(&0u16.to_le_bytes());
    vmk_payload.extend_from_slice(&0x2000u16.to_le_bytes());
    vmk_payload.extend_from_slice(&0u16.to_le_bytes());
    vmk_payload.extend_from_slice(&vmk);
    let vmk_nonce = [0x21u8; 12];
    let (vmk_ct, vmk_tag) = aes_ccm_encrypt(&*stretched, &vmk_nonce, &[], &vmk_payload)?;

    let mut stretch_entry = vec![0u8; 28];
    stretch_entry[0..2].copy_from_slice(&28u16.to_le_bytes());
    stretch_entry[2..4].copy_from_slice(&0x0000u16.to_le_bytes());
    stretch_entry[4..6].copy_from_slice(&0x0006u16.to_le_bytes());
    stretch_entry[12..28].copy_from_slice(&salt);

    let vmk_ccm_len = 36 + vmk_ct.len();
    let mut vmk_ccm_entry = vec![0u8; vmk_ccm_len];
    vmk_ccm_entry[0..2].copy_from_slice(&(vmk_ccm_len as u16).to_le_bytes());
    vmk_ccm_entry[2..4].copy_from_slice(&0x0000u16.to_le_bytes());
    vmk_ccm_entry[4..6].copy_from_slice(&0x0005u16.to_le_bytes());
    vmk_ccm_entry[8..20].copy_from_slice(&vmk_nonce);
    vmk_ccm_entry[20..36].copy_from_slice(&vmk_tag);
    vmk_ccm_entry[36..].copy_from_slice(&vmk_ct);

    let mut vmk_entry = vec![0u8; 8 + 28];
    vmk_entry.extend_from_slice(&stretch_entry);
    vmk_entry.extend_from_slice(&vmk_ccm_entry);
    let vmk_len = vmk_entry.len() as u16;
    vmk_entry[0..2].copy_from_slice(&vmk_len.to_le_bytes());
    vmk_entry[2..4].copy_from_slice(&0x0002u16.to_le_bytes()); // FVE_ENTRY_VMK
    vmk_entry[4..6].copy_from_slice(&0x0008u16.to_le_bytes()); // FVE_VALUE_VMK

    let mut fvek_payload = Vec::with_capacity(44);
    fvek_payload.extend_from_slice(&44u16.to_le_bytes()); // FVE_DATUM_KEY datum_size
    fvek_payload.extend_from_slice(&0u16.to_le_bytes());
    fvek_payload.extend_from_slice(&0x0001u16.to_le_bytes()); // FVE_VALUE_KEY
    fvek_payload.extend_from_slice(&0u16.to_le_bytes());
    fvek_payload.extend_from_slice(&alg.to_le_bytes());
    fvek_payload.extend_from_slice(&0u16.to_le_bytes());
    fvek_payload.extend_from_slice(&fvek);
    let fvek_nonce = [0x33u8; 12];
    let (fvek_ct, fvek_tag) = aes_ccm_encrypt(&vmk, &fvek_nonce, &[], &fvek_payload)?;
    let fvek_len = 36 + fvek_ct.len();
    let mut fvek_entry = vec![0u8; fvek_len];
    fvek_entry[0..2].copy_from_slice(&(fvek_len as u16).to_le_bytes());
    fvek_entry[2..4].copy_from_slice(&0x0003u16.to_le_bytes()); // FVE_ENTRY_FVEK
    fvek_entry[4..6].copy_from_slice(&0x0005u16.to_le_bytes()); // FVE_VALUE_AES_CCM_KEY
    fvek_entry[8..20].copy_from_slice(&fvek_nonce);
    fvek_entry[20..36].copy_from_slice(&fvek_tag);
    fvek_entry[36..].copy_from_slice(&fvek_ct);

    let mut hdr_blk_entry = vec![0u8; 24];
    hdr_blk_entry[0..2].copy_from_slice(&24u16.to_le_bytes());
    hdr_blk_entry[2..4].copy_from_slice(&0x000Bu16.to_le_bytes()); // FVE_ENTRY_VOLUME_HEADER_BLOCK
    hdr_blk_entry[4..6].copy_from_slice(&0x0001u16.to_le_bytes());
    hdr_blk_entry[8..16].copy_from_slice(&(relocated_off as u64).to_le_bytes());
    hdr_blk_entry[16..24].copy_from_slice(&512u64.to_le_bytes());

    let meta_size = 112 + vmk_entry.len() + fvek_entry.len() + hdr_blk_entry.len();
    let fve = &mut img[fve_offset..fve_offset + meta_size];
    fve[0..8].copy_from_slice(b"-FVE-FS-");
    fve[64..68].copy_from_slice(&(meta_size as u32).to_le_bytes());
    fve[68..72].copy_from_slice(&1u32.to_le_bytes());
    fve[72..76].copy_from_slice(&48u32.to_le_bytes());
    fve[100..102].copy_from_slice(&alg.to_le_bytes());
    let mut pos = 112usize;
    fve[pos..pos + vmk_entry.len()].copy_from_slice(&vmk_entry);
    pos += vmk_entry.len();
    fve[pos..pos + fvek_entry.len()].copy_from_slice(&fvek_entry);
    pos += fvek_entry.len();
    fve[pos..pos + hdr_blk_entry.len()].copy_from_slice(&hdr_blk_entry);

    Ok((img, rec_pw))
}

fn build_filevault_apfs_image(payload: &[u8], passphrase: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut container = build_apfs_container(payload);
    let bs = 4096usize;
    let vek = [0x99u8; 32];
    let kek = [0x44u8; 32];
    let salt = [0x7Au8; 16];
    let iterations = 50u64;
    let mut pbkdf_key = Zeroizing::new(vec![0u8; 32]);
    pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations, &mut pbkdf_key)?;
    let wrapped_kek = aes_key_wrap(&pbkdf_key, &kek)?;
    let wrapped_vek = aes_key_wrap(&kek, &vek)?;

    let mut der_kek = vec![0x30, 0, 0x04, wrapped_kek.len() as u8];
    der_kek.extend_from_slice(&wrapped_kek);
    der_kek.extend_from_slice(&[0x02, 2]);
    der_kek.extend_from_slice(&(iterations as u16).to_be_bytes());
    der_kek.extend_from_slice(&[0x04, salt.len() as u8]);
    der_kek.extend_from_slice(&salt);
    der_kek[1] = (der_kek.len() - 2) as u8;

    let nx_uuid = [0x1Au8; 16];
    let vol_uuid = [0x2Bu8; 16];
    container[72..88].copy_from_slice(&nx_uuid);

    let kl_blk = 10usize;
    let vkb_blk = 11usize;
    let prange = [(vkb_blk as u64).to_le_bytes(), 1u64.to_le_bytes()].concat();
    write_apfs_keybag(
        &mut container[kl_blk * bs..(kl_blk + 1) * bs],
        vol_uuid,
        &[(2, &wrapped_vek), (3, &prange)],
    );
    write_apfs_keybag(
        &mut container[vkb_blk * bs..(vkb_blk + 1) * bs],
        vol_uuid,
        &[(3, &der_kek)],
    );

    let mut nx_kb_key = [0u8; 32];
    nx_kb_key[..16].copy_from_slice(&nx_uuid);
    nx_kb_key[16..].copy_from_slice(&nx_uuid);
    for (sub, sec) in container[kl_blk * bs..(kl_blk + 1) * bs]
        .as_chunks_mut::<512>()
        .0
        .iter_mut()
        .enumerate()
    {
        aes_xts_encrypt_sector(&nx_kb_key, (kl_blk * 8 + sub) as u64, sec)?;
    }

    let mut vol_kb_key = [0u8; 32];
    vol_kb_key[..16].copy_from_slice(&vol_uuid);
    vol_kb_key[16..].copy_from_slice(&vol_uuid);
    for (sub, sec) in container[vkb_blk * bs..(vkb_blk + 1) * bs]
        .as_chunks_mut::<512>()
        .0
        .iter_mut()
        .enumerate()
    {
        aes_xts_encrypt_sector(&vol_kb_key, (vkb_blk * 8 + sub) as u64, sec)?;
    }

    container[0x4F0..0x4F8].copy_from_slice(&0x4u64.to_le_bytes());
    container[0x510..0x518].copy_from_slice(&(kl_blk as u64).to_le_bytes());
    container[0x518..0x520].copy_from_slice(&1u64.to_le_bytes());

    // Encrypt volume metadata & extent blocks (3..) in 512-byte XTS sectors;
    // keep block 0 (NXSB), blocks 1..=2 (container OMAP), and keybags unencrypted by VEK.
    let block_count = container.len() / bs;
    for blk_idx in 3..block_count {
        if blk_idx == kl_blk || blk_idx == vkb_blk {
            continue;
        }
        for (sub, sec) in container[blk_idx * bs..(blk_idx + 1) * bs]
            .as_chunks_mut::<512>()
            .0
            .iter_mut()
            .enumerate()
        {
            aes_xts_encrypt_sector(&vek, (blk_idx * 8 + sub) as u64, sec)?;
        }
    }
    Ok(container)
}

fn write_apfs_keybag(blk: &mut [u8], uuid: [u8; 16], entries: &[(u16, &[u8])]) {
    blk[32..34].copy_from_slice(&2u16.to_le_bytes());
    blk[34..36].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    let mut pos = 48usize;
    for &(tag, data) in entries {
        blk[pos..pos + 16].copy_from_slice(&uuid);
        blk[pos + 16..pos + 18].copy_from_slice(&tag.to_le_bytes());
        blk[pos + 18..pos + 20].copy_from_slice(&(data.len() as u16).to_le_bytes());
        blk[pos + 24..pos + 24 + data.len()].copy_from_slice(data);
        pos += (24 + data.len() + 15) & !15;
    }
    blk[36..40].copy_from_slice(&((pos - 48) as u32).to_le_bytes());
}

fn encode_b64(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}
