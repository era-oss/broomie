//! Comprehensive tests for v0.5.0 feature F17:
//! - GNU `ddrescue` 4-phase disk imager (`Copy -> Trim -> Scrape -> Retry`)
//! - GNU `.mapfile` bidirectional parsing/formatting & validation
//! - Spatial `BadSectorHeatmap` exact byte-sum invariants
//! - Strictly read-only lost partition search (Backup GPT CRC32 recovery, MBR/GPT,
//!   NTFS/FAT32/exFAT/ext4/HFS+/APFS signature scans, backup NTFS boot sector)
//! - `SliceReadAt` boundary clamping & `scan_partition_slice` virtual mounting

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use broomie_recovery::drives::partition::format_mixed_endian_guid;
use broomie_recovery::{
    BadSectorHeatmap, DdrescueMapRange, DdrescueMapfile, DdrescueOptions, DdrescuePhase,
    DdrescueRangeStatus, LostPartitionStatus, MemorySource, PartitionConfidence,
    PartitionDiscoverySource, PartitionScheme, ReadAt, Recoverability, RecoveryError,
    RecoveryScanConfig, RecoverySourceKind, ScanCategories, ScanMode, SliceReadAt,
    build_bad_sector_heatmap, create_ddrescue_image, create_ddrescue_image_from_reader,
    format_gnu_mapfile, parse_gnu_mapfile, scan_partition_slice, scan_source_reader,
    search_lost_partitions, search_lost_partitions_from_reader,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

/// Flaky `ReadAt` mock supporting permanent bad sectors and intermittent sectors
/// that succeed only after `succeed_on_attempt` reads of that exact single sector.
struct FlakyMockSource {
    data: Vec<u8>,
    sector_size: u64,
    permanent_bad_sectors: Vec<u64>,
    intermittent_sector: Option<(u64, u32)>,
    sector_read_attempts: Mutex<HashMap<u64, u32>>,
}

impl FlakyMockSource {
    fn new(
        data: Vec<u8>,
        sector_size: u64,
        permanent_bad_sectors: Vec<u64>,
        intermittent_sector: Option<(u64, u32)>,
    ) -> Self {
        Self {
            data,
            sector_size,
            permanent_bad_sectors,
            intermittent_sector,
            sector_read_attempts: Mutex::new(HashMap::new()),
        }
    }
}

impl ReadAt for FlakyMockSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let avail = self.data.len() - start;
        let to_copy = avail.min(buf.len());
        let end_off = offset.saturating_add(to_copy as u64);

        let first_sec = offset / self.sector_size;
        let last_sec = (end_off.saturating_sub(1)) / self.sector_size;
        let is_single_sector = first_sec == last_sec && (to_copy as u64) <= self.sector_size;

        for sec_idx in first_sec..=last_sec {
            if self.permanent_bad_sectors.contains(&sec_idx) {
                return Err(std::io::Error::other(format!(
                    "simulated permanent I/O error at sector {sec_idx}"
                )));
            }
            if let Some((inter_sec, succeed_on)) = self.intermittent_sector
                && sec_idx == inter_sec
            {
                if !is_single_sector {
                    // Fail multi-sector block reads touching the intermittent sector.
                    return Err(std::io::Error::other(format!(
                        "simulated intermittent block read error at sector {sec_idx}"
                    )));
                }
                let mut guard = self
                    .sector_read_attempts
                    .lock()
                    .map_err(|_| std::io::Error::other("mutex poisoned"))?;
                let attempts = guard.entry(sec_idx).or_insert(0);
                *attempts += 1;
                if *attempts < succeed_on {
                    return Err(std::io::Error::other(format!(
                        "simulated intermittent sector error (attempt {} < {succeed_on})",
                        *attempts
                    )));
                }
            }
        }

        buf[..to_copy].copy_from_slice(&self.data[start..start + to_copy]);
        Ok(to_copy)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.data.len() as u64)
    }
}

fn assert_heatmap_exact(heatmap: &BadSectorHeatmap, expected_total: u64) {
    assert_eq!(heatmap.total_bytes, expected_total);
    let sum_len: u64 = heatmap.bins.iter().map(|b| b.length).sum();
    assert_eq!(sum_len, expected_total);
    for (idx, bin) in heatmap.bins.iter().enumerate() {
        assert_eq!(bin.index, idx);
        let accounted = bin.good_bytes
            + bin.bad_bytes
            + bin.non_trimmed_bytes
            + bin.non_scraped_bytes
            + bin.untried_bytes;
        assert_eq!(
            accounted, bin.length,
            "bin {idx} accounting mismatch: {accounted} != {}",
            bin.length
        );
    }
}

#[test]
fn ddrescue_gnu_mapfile_roundtrip_validation_and_heatmap() -> TestResult {
    let total = 256 * 1024u64;
    let map = DdrescueMapfile {
        current_pos: 128 * 1024,
        current_phase: DdrescuePhase::Trim,
        current_pass: 2,
        total_bytes: total,
        sector_size: 512,
        comments: vec![
            "# Mapfile. Created by GNU ddrescue version 1.27".to_string(),
            "# Command line: ddrescue /dev/sdb out.img out.map".to_string(),
        ],
        ranges: vec![
            DdrescueMapRange {
                offset: 0,
                length: 64 * 1024,
                status: DdrescueRangeStatus::Finished,
            },
            DdrescueMapRange {
                offset: 64 * 1024,
                length: 4096,
                status: DdrescueRangeStatus::BadSector,
            },
            DdrescueMapRange {
                offset: 64 * 1024 + 4096,
                length: 4096,
                status: DdrescueRangeStatus::NonScraped,
            },
            DdrescueMapRange {
                offset: 72 * 1024,
                length: 56 * 1024,
                status: DdrescueRangeStatus::NonTrimmed,
            },
            DdrescueMapRange {
                offset: 128 * 1024,
                length: 128 * 1024,
                status: DdrescueRangeStatus::NonTried,
            },
        ],
    };

    let formatted = format_gnu_mapfile(&map);
    let reparsed = parse_gnu_mapfile(&formatted, total, 512)?;
    assert_eq!(reparsed, map);

    // Decimal offsets and missing current_pass (older GNU ddrescue format) must also parse.
    let legacy_raw = "# legacy mapfile\n0 ?\n0 4096 +\n4096 4096 -\n";
    let legacy = parse_gnu_mapfile(legacy_raw, 8192, 512)?;
    assert_eq!(legacy.current_phase, DdrescuePhase::Copy);
    assert_eq!(legacy.current_pass, 1);
    assert_eq!(legacy.ranges.len(), 2);

    // Malformed / overlapping / out-of-bounds rejection.
    assert!(matches!(
        parse_gnu_mapfile("0x00 +\n0x00 0x200 +\n0x100 0x200 -\n", 4096, 512),
        Err(RecoveryError::InvalidImageMap(_))
    ));
    assert!(matches!(
        parse_gnu_mapfile("0x00 +\n0x00 0x2000 +\n", 4096, 512),
        Err(RecoveryError::InvalidImageMap(_))
    ));
    assert!(matches!(
        parse_gnu_mapfile("0x00 Z\n0x00 0x200 +\n", 4096, 512),
        Err(RecoveryError::InvalidImageMap(_))
    ));

    // Heatmap exact accounting across bin sizes (including clamp(1, 256) and non-divisible sizes).
    let hm_64 = build_bad_sector_heatmap(&map, 64);
    assert_eq!(hm_64.bins.len(), 64);
    assert_heatmap_exact(&hm_64, total);
    let hm_clamped = build_bad_sector_heatmap(&map, 999);
    assert_eq!(hm_clamped.bins.len(), 256);
    assert_heatmap_exact(&hm_clamped, total);

    Ok(())
}

#[test]
fn ddrescue_four_phase_copy_trim_scrape_retry_and_pause_resume() -> TestResult {
    // 64 KiB image (128 sectors of 512 B), block_size = 8 KiB (16 sectors), skip_size = 8 KiB.
    // Sector 18 (in block [16..32), i.e., 8 KiB..16 KiB) = permanent bad sector.
    // Sector 25 (also in block [16..32)) = intermittent sector:
    //   - Attempt 1 (during Trim or Scrape): fails!
    //   - Attempt 2 (during Retry pass 1): fails!
    //   - Attempt 3 (during Retry pass 2): SUCCEEDS!
    // Note: in Trim, front stops at sector 18 (first bad), back stops at sector 25 (last bad ->
    // wait: if sector 25 is hit by back trim, attempt 1 fails -> BadSector, then Retry pass 1 is
    // attempt 2 (fails), Retry pass 2 is attempt 3 (succeeds)!
    // Also place a permanent bad sector at sector 50 (in block [48..64)) and keep sectors 19..24
    // healthy inside [18..25) so Phase 3 (Scrape) rescues 19..24!
    let sec = 512u64;
    let total_bytes = 64 * 1024usize;
    let mut source_data = vec![0u8; total_bytes];
    for (i, b) in source_data.iter_mut().enumerate() {
        *b = ((i * 7 + 13) % 251) as u8;
    }

    let perm_bad_sec = 18u64;
    let perm_bad_sec2 = 50u64;
    let inter_sec = 25u64;
    // With succeed_on = 3:
    //   Trim back-scan touches sector 25 (attempt 1 -> fails -> BadSector),
    //   Retry pass 1 touches sector 25 (attempt 2 -> fails -> still BadSector),
    //   Retry pass 2 touches sector 25 (attempt 3 -> succeeds -> promoted to Finished!).
    let mock = FlakyMockSource::new(
        source_data.clone(),
        sec,
        vec![perm_bad_sec, perm_bad_sec2],
        Some((inter_sec, 3)),
    );

    let tmp = TempDir::new()?;
    let img_path = tmp.path().join("rescued.img");
    let map_path = tmp.path().join("rescued.mapfile");
    let options = DdrescueOptions {
        block_size: 8192,
        skip_size: 8192,
        max_retries: 2,
        allow_unknown_destination: true,
        ..DdrescueOptions::default()
    };

    // First test pause/resume: cancel right after Copy phase rescues the first healthy block.
    let cancel = CancellationToken::new();
    let cancelled_once = AtomicBool::new(false);
    let cancel_clone = cancel.clone();
    let paused = create_ddrescue_image_from_reader(
        &mock,
        512,
        Path::new("mock_disk.img"),
        &img_path,
        &map_path,
        &options,
        &cancel,
        |p| {
            if p.bytes_rescued >= 8192 && !cancelled_once.swap(true, Ordering::SeqCst) {
                cancel_clone.cancel();
            }
        },
    )?;
    assert!(paused.cancelled);
    assert!(!paused.completed);
    assert!(map_path.is_file());

    let mid_map = parse_gnu_mapfile(&fs::read_to_string(&map_path)?, total_bytes as u64, 512)?;
    assert!(
        mid_map
            .ranges
            .iter()
            .any(|r| r.status == DdrescueRangeStatus::Finished)
    );
    assert!(
        mid_map
            .ranges
            .iter()
            .any(|r| r.status == DdrescueRangeStatus::NonTried)
    );

    // Resume to full completion across all 4 phases.
    let mut seen_phases = Vec::new();
    let summary = create_ddrescue_image_from_reader(
        &mock,
        512,
        Path::new("mock_disk.img"),
        &img_path,
        &map_path,
        &options,
        &CancellationToken::new(),
        |p| {
            if seen_phases.last().copied() != Some(p.phase) {
                seen_phases.push(p.phase);
            }
        },
    )?;

    assert!(summary.completed);
    assert!(!summary.cancelled);
    assert_eq!(summary.retries_performed, 2);
    assert!(summary.phases_completed.contains(&DdrescuePhase::Copy));
    assert!(summary.phases_completed.contains(&DdrescuePhase::Trim));
    assert!(summary.phases_completed.contains(&DdrescuePhase::Scrape));
    assert!(summary.phases_completed.contains(&DdrescuePhase::Retry));
    assert!(summary.phases_completed.contains(&DdrescuePhase::Finished));

    // Verify Scrape phase rescued interior sectors 19..24 and Retry pass 2 rescued sector 25!
    assert!(seen_phases.contains(&DdrescuePhase::Copy));
    assert!(seen_phases.contains(&DdrescuePhase::Trim));
    assert!(seen_phases.contains(&DdrescuePhase::Scrape));
    assert!(seen_phases.contains(&DdrescuePhase::Retry));

    // Only the 2 permanent bad sectors (2 * 512 = 1024 bytes) remain bad!
    assert_eq!(summary.bytes_bad, 1024);
    assert_eq!(summary.bytes_rescued, total_bytes as u64 - 1024);
    assert_eq!(summary.bytes_non_tried, 0);
    assert_eq!(summary.bytes_non_trimmed, 0);
    assert_eq!(summary.bytes_non_scraped, 0);
    assert_eq!(summary.bad_ranges.len(), 2);
    assert_eq!(summary.bad_ranges[0].offset, perm_bad_sec * sec);
    assert_eq!(summary.bad_ranges[1].offset, perm_bad_sec2 * sec);
    assert_heatmap_exact(&summary.heatmap, total_bytes as u64);

    // Check output .img bytes: permanent bad sectors zero-filled, intermittent sector 25 & all
    // other sectors match `source_data` byte-for-byte.
    let out_bytes = fs::read(&img_path)?;
    assert_eq!(out_bytes.len(), total_bytes);
    for sec_idx in 0..(total_bytes as u64 / sec) {
        let s = (sec_idx * sec) as usize;
        let e = s + sec as usize;
        if sec_idx == perm_bad_sec || sec_idx == perm_bad_sec2 {
            assert!(
                out_bytes[s..e].iter().all(|&b| b == 0),
                "permanent bad sector {sec_idx} should be zero-filled"
            );
        } else {
            assert_eq!(
                &out_bytes[s..e],
                &source_data[s..e],
                "sector {sec_idx} should match source data"
            );
        }
    }

    // Same-drive guard check on `create_ddrescue_image`.
    let same_src = tmp.path().join("real_src.img");
    fs::write(&same_src, &source_data)?;
    let blocked = create_ddrescue_image(
        &same_src,
        &tmp.path().join("blocked.img"),
        &tmp.path().join("blocked.map"),
        &DdrescueOptions::default(),
        &CancellationToken::new(),
        |_| {},
    );
    assert!(matches!(
        blocked,
        Err(RecoveryError::SameDriveDestination { .. })
    ));

    Ok(())
}

#[test]
fn lost_partition_search_recovers_backup_gpt_when_primary_wiped() -> TestResult {
    // 256 sectors (128 KiB) disk with 512-byte sectors.
    // Partition 1: sectors 34..100 (FAT32), Partition 2: sectors 100..200 (ext4).
    // Primary GPT (LBA 1..33) is completely zeroed, while Backup GPT (entries at LBA 223..254,
    // header at LBA 255) is CRC32-valid!
    let sec = 512usize;
    let total_sectors = 256u64;
    let mut disk = vec![0u8; total_sectors as usize * sec];

    // Protective MBR at LBA 0 (0xEE entry)
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&(total_sectors as u32 - 1).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // Build Backup GPT entry array (4 entries * 128 bytes = 512 bytes at LBA 254).
    let mut entries = vec![0u8; 4 * 128];
    let ms_basic_guid: [u8; 16] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ];
    let linux_guid: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    assert_eq!(
        format_mixed_endian_guid(&linux_guid),
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
    );

    // Entry 0: sectors 34..99
    entries[0..16].copy_from_slice(&ms_basic_guid);
    entries[16..32].copy_from_slice(&[0x11u8; 16]);
    entries[32..40].copy_from_slice(&34u64.to_le_bytes());
    entries[40..48].copy_from_slice(&99u64.to_le_bytes());
    for (i, u) in "EFI_DATA".encode_utf16().enumerate() {
        entries[56 + i * 2..56 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }

    // Entry 1: sectors 100..199
    let e1 = 128;
    entries[e1..e1 + 16].copy_from_slice(&linux_guid);
    entries[e1 + 16..e1 + 32].copy_from_slice(&[0x22u8; 16]);
    entries[e1 + 32..e1 + 40].copy_from_slice(&100u64.to_le_bytes());
    entries[e1 + 40..e1 + 48].copy_from_slice(&199u64.to_le_bytes());
    for (i, u) in "LinuxRoot".encode_utf16().enumerate() {
        entries[e1 + 56 + i * 2..e1 + 56 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }

    let arr_crc = crc32fast::hash(&entries);
    let entries_lba = total_sectors - 2; // LBA 254
    let entries_off = entries_lba as usize * sec;
    disk[entries_off..entries_off + entries.len()].copy_from_slice(&entries);

    // Backup GPT Header at LBA 255
    let hdr_lba = total_sectors - 1;
    let hdr_off = hdr_lba as usize * sec;
    let hdr = &mut disk[hdr_off..hdr_off + 92];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&hdr_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&1u64.to_le_bytes());
    hdr[40..48].copy_from_slice(&34u64.to_le_bytes());
    hdr[48..56].copy_from_slice(&(total_sectors - 3).to_le_bytes());
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
    let hdr_crc = crc32fast::hash(hdr);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());

    let mem = MemorySource::new(disk);
    let report = search_lost_partitions_from_reader(
        &mem,
        Path::new("wiped_primary_gpt.img"),
        512,
        &CancellationToken::new(),
    )?;

    assert!(report.backup_gpt_valid);
    assert_eq!(report.primary_scheme, PartitionScheme::Mbr);
    assert!(!report.read_only_notice.is_empty());
    assert_eq!(report.partitions.len(), 2);

    assert_eq!(report.partitions[0].start_offset, 34 * 512);
    assert_eq!(report.partitions[0].size_bytes, 66 * 512);
    assert_eq!(report.partitions[0].label.as_deref(), Some("EFI_DATA"));
    assert_eq!(
        report.partitions[0].scheme_source,
        PartitionDiscoverySource::BackupGpt
    );
    assert_eq!(
        report.partitions[0].status,
        LostPartitionStatus::BackupTableRecovered
    );
    assert_eq!(report.partitions[0].confidence, PartitionConfidence::High);

    assert_eq!(report.partitions[1].start_offset, 100 * 512);
    assert_eq!(report.partitions[1].size_bytes, 100 * 512);
    assert_eq!(report.partitions[1].label.as_deref(), Some("LinuxRoot"));
    assert_eq!(
        report.partitions[1].status,
        LostPartitionStatus::BackupTableRecovered
    );

    Ok(())
}

#[test]
fn lost_partition_search_discovers_deleted_ntfs_fat32_ext4_and_virtual_slice_scan() -> TestResult {
    // Construct a 512 KiB disk image with wiped partition table (LBA 0 zeroed) containing:
    // 1. Deleted FAT32 partition at offset 64 KiB (size 64 KiB, 128 sectors) with volume label "DOCS_FAT"
    //    AND a deleted file `secret_lost.txt` inside its root dir!
    // 2. Deleted NTFS partition at offset 192 KiB (size 128 KiB, 256 sectors; total_sectors = 255 + backup boot)
    //    with a deleted resident file `ntfs_lost.txt` inside $MFT!
    // 3. Deleted ext4 partition at offset 384 KiB (size 128 KiB, 128 blocks * 1024 B) with label "EXT4_LOST".
    let disk_size = 512 * 1024usize;
    let mut disk = vec![0u8; disk_size];

    // --- Partition 1: FAT32 at 64 KiB (len 64 KiB = 128 * 512 B) ---
    let fat_off = 64 * 1024usize;
    let fat_len = 64 * 1024usize;
    {
        let p = &mut disk[fat_off..fat_off + fat_len];
        p[11..13].copy_from_slice(&512u16.to_le_bytes()); // bps
        p[13] = 1; // spc
        p[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved
        p[16] = 1; // num FATs
        p[32..36].copy_from_slice(&128u32.to_le_bytes()); // total sectors
        p[36..40].copy_from_slice(&8u32.to_le_bytes()); // fat_sz_32
        p[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
        p[71..82].copy_from_slice(b"DOCS_FAT   ");
        p[82..90].copy_from_slice(b"FAT32   ");
        p[510] = 0x55;
        p[511] = 0xAA;

        // FAT entry cluster 2 = EOC
        let f_off = 32 * 512;
        p[f_off + 8..f_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        // Root dir at cluster 2 (data_off = 40 * 512)
        let root_off = 40 * 512;
        let payload = b"Recovered from virtual SliceReadAt inside lost FAT32 partition!";
        let file_off = root_off + 512; // cluster 3 (left free in FAT!)
        p[file_off..file_off + payload.len()].copy_from_slice(payload);

        // Deleted short 8.3 entry in root dir: `\xE5OST    TXT` at cluster 3
        let mut ent = [0u8; 32];
        ent[0..11].copy_from_slice(b"\xE5OST    TXT");
        ent[11] = 0x20;
        ent[26..28].copy_from_slice(&3u16.to_le_bytes());
        ent[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        p[root_off..root_off + 32].copy_from_slice(&ent);
    }

    // --- Partition 2: NTFS at 192 KiB (len 128 KiB = 256 * 512 B) ---
    let ntfs_off = 192 * 1024usize;
    let ntfs_len = 128 * 1024usize;
    {
        let p = &mut disk[ntfs_off..ntfs_off + ntfs_len];
        p[3..11].copy_from_slice(b"NTFS    ");
        p[11..13].copy_from_slice(&512u16.to_le_bytes());
        p[13] = 8; // 4096 B cluster
        p[40..48].copy_from_slice(&255u64.to_le_bytes()); // total_sectors = partition_sectors - 1
        p[48..56].copy_from_slice(&4u64.to_le_bytes()); // MFT at LCN 4 (16384)
        p[64] = (-10i8) as u8;
        p[510] = 0x55;
        p[511] = 0xAA;

        // Place backup NTFS boot sector at last sector of partition (255 * 512)
        let boot_copy: [u8; 512] = p[..512].try_into()?;
        p[255 * 512..256 * 512].copy_from_slice(&boot_copy);

        // Minimal $MFT record 0 + record 10 (deleted resident file "ntfs_lost.txt")
        let mft_off = 4 * 4096usize;
        let rec0 = build_ntfs_mft_record(true, false, None, 5, None, Some((4, 4, 16 * 1024)));
        p[mft_off..mft_off + 1024].copy_from_slice(&rec0);
        let rec6 =
            build_ntfs_mft_record(true, false, None, 5, Some(&[0x1F, 0x00, 0x00, 0x00]), None);
        p[mft_off + 6 * 1024..mft_off + 7 * 1024].copy_from_slice(&rec6);
        let rec10 = build_ntfs_mft_record(
            false,
            false,
            Some(("ntfs_lost.txt", 5)),
            5,
            Some(b"NTFS resident payload inside lost partition"),
            None,
        );
        p[mft_off + 10 * 1024..mft_off + 11 * 1024].copy_from_slice(&rec10);
    }

    // --- Partition 3: ext4 at 384 KiB (len 128 KiB = 128 blocks * 1024 B) ---
    let ext_off = 384 * 1024usize;
    {
        let sb = &mut disk[ext_off + 1024..ext_off + 2048];
        sb[0x04..0x08].copy_from_slice(&128u32.to_le_bytes()); // s_blocks_count_lo
        sb[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // s_log_block_size = 0 => 1024 B
        sb[0x38] = 0x53;
        sb[0x39] = 0xEF;
        sb[0x60..0x64].copy_from_slice(&0x0040u32.to_le_bytes()); // INCOMPAT_EXTENTS => ext4
        sb[120..129].copy_from_slice(b"EXT4_LOST");
    }

    let tmp = TempDir::new()?;
    let img_path = tmp.path().join("lost_parts.img");
    fs::write(&img_path, &disk)?;
    let original_bytes = fs::read(&img_path)?;

    let report = search_lost_partitions(&img_path, &CancellationToken::new())?;
    assert_eq!(report.primary_scheme, PartitionScheme::Unknown);
    assert!(!report.backup_gpt_valid);
    assert!(!report.read_only_notice.is_empty());
    assert_eq!(report.partitions.len(), 3);

    // 1. FAT32
    let p_fat = &report.partitions[0];
    assert_eq!(p_fat.start_offset, fat_off as u64);
    assert_eq!(p_fat.size_bytes, fat_len as u64);
    assert_eq!(p_fat.filesystem, "FAT32");
    assert_eq!(p_fat.label.as_deref(), Some("DOCS_FAT"));
    assert_eq!(p_fat.status, LostPartitionStatus::DeletedOrLost);
    assert_eq!(
        p_fat.scheme_source,
        PartitionDiscoverySource::FilesystemSignatureScan
    );

    // 2. NTFS
    let p_ntfs = &report.partitions[1];
    assert_eq!(p_ntfs.start_offset, ntfs_off as u64);
    assert_eq!(p_ntfs.size_bytes, ntfs_len as u64);
    assert_eq!(p_ntfs.filesystem, "NTFS");
    assert_eq!(p_ntfs.status, LostPartitionStatus::DeletedOrLost);
    assert!(
        p_ntfs
            .notes
            .iter()
            .any(|n| n.contains("Backup NTFS boot sector verified"))
    );

    // 3. ext4
    let p_ext = &report.partitions[2];
    assert_eq!(p_ext.start_offset, ext_off as u64);
    assert_eq!(p_ext.size_bytes, 128 * 1024);
    assert_eq!(p_ext.filesystem, "ext4");
    assert_eq!(p_ext.label.as_deref(), Some("EXT4_LOST"));
    assert_eq!(p_ext.status, LostPartitionStatus::DeletedOrLost);

    // Virtual read-only SliceReadAt boundary clamping & direct scan_source_reader check
    let mem_arc: Arc<dyn ReadAt> = Arc::new(MemorySource::new(disk.clone()));
    assert!(SliceReadAt::new(Arc::clone(&mem_arc), disk_size as u64, 512).is_err());
    assert!(SliceReadAt::new(Arc::clone(&mem_arc), u64::MAX - 10, 100).is_err());

    let fat_slice = SliceReadAt::new(Arc::clone(&mem_arc), p_fat.start_offset, p_fat.size_bytes)?;
    assert_eq!(fat_slice.len()?, p_fat.size_bytes);
    let mut over_buf = vec![0u8; p_fat.size_bytes as usize + 1024];
    let clamped_read = fat_slice.read_exact_or_eof(p_fat.size_bytes - 16, &mut over_buf)?;
    assert_eq!(clamped_read, 16);

    let slice_cfg = RecoveryScanConfig {
        source_path: img_path.clone(),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    };

    let fat_scan = scan_source_reader(
        &fat_slice,
        512,
        &slice_cfg,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(fat_scan.filesystem, "FAT32");
    let fat_cand = fat_scan
        .candidates
        .iter()
        .find(|c| {
            c.original_name.as_deref() == Some("_OST.TXT")
                && c.recoverability == Recoverability::High
        })
        .ok_or("missing deleted FAT32 file _OST.TXT")?;
    let (fat_payload, _) = broomie_recovery::io_engine::read_extents_with_cap(
        &fat_slice,
        &fat_cand.extents,
        fat_cand.size_bytes,
        4096,
    )?;
    assert_eq!(
        fat_payload,
        b"Recovered from virtual SliceReadAt inside lost FAT32 partition!"
    );

    // Virtual mount + scan via `scan_partition_slice` on the lost NTFS partition!
    let ntfs_scan = scan_partition_slice(
        &img_path,
        p_ntfs.start_offset,
        p_ntfs.size_bytes,
        &slice_cfg,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(ntfs_scan.filesystem, "NTFS");
    let lost_ntfs_file = ntfs_scan
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("ntfs_lost.txt"))
        .ok_or("missing deleted file ntfs_lost.txt inside virtual SliceReadAt NTFS scan")?;
    assert_eq!(
        lost_ntfs_file.resident_data.as_deref(),
        Some(b"NTFS resident payload inside lost partition".as_slice())
    );

    // Source image MUST remain 100% unmodified byte-for-byte!
    assert_eq!(fs::read(&img_path)?, original_bytes);

    Ok(())
}

fn build_ntfs_mft_record(
    in_use: bool,
    is_dir: bool,
    file_name: Option<(&str, u64)>,
    _parent_frn: u64,
    resident_data: Option<&[u8]>,
    nonresident_data_run: Option<(u64, u64, u64)>,
) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
    rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // USA count (header + 2 sectors)
    let first_attr_off = 56usize;
    rec[20..22].copy_from_slice(&(first_attr_off as u16).to_le_bytes());
    let mut flags = 0u16;
    if in_use {
        flags |= 0x01;
    }
    if is_dir {
        flags |= 0x02;
    }
    rec[22..24].copy_from_slice(&flags.to_le_bytes());

    let mut off = first_attr_off;
    if let Some((name, p_frn)) = file_name {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let val_len = 66 + utf16.len() * 2;
        let attr_len = (24 + val_len + 7) & !7;
        rec[off..off + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[off + 8] = 0; // resident
        rec[off + 16..off + 20].copy_from_slice(&(val_len as u32).to_le_bytes());
        rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
        let val = &mut rec[off + 24..off + 24 + val_len];
        val[0..6].copy_from_slice(&p_frn.to_le_bytes()[0..6]);
        val[64] = utf16.len() as u8;
        val[65] = 1;
        for (i, u) in utf16.iter().enumerate() {
            val[66 + i * 2..66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        off += attr_len;
    }

    if let Some(payload) = resident_data {
        let val_len = payload.len();
        let attr_len = (24 + val_len + 7) & !7;
        rec[off..off + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[off + 8] = 0;
        rec[off + 16..off + 20].copy_from_slice(&(val_len as u32).to_le_bytes());
        rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[off + 24..off + 24 + val_len].copy_from_slice(payload);
        off += attr_len;
    } else if let Some((lcn, len_clusters, data_size)) = nonresident_data_run {
        let mut run = Vec::new();
        let lcn_bytes = lcn.to_le_bytes();
        let len_bytes = len_clusters.to_le_bytes();
        let len_sz = 8usize
            .saturating_sub(len_bytes.iter().rev().take_while(|&&b| b == 0).count())
            .max(1);
        let lcn_sz = 8usize
            .saturating_sub(lcn_bytes.iter().rev().take_while(|&&b| b == 0).count())
            .max(1);
        run.push(((lcn_sz as u8) << 4) | (len_sz as u8));
        run.extend_from_slice(&len_bytes[..len_sz]);
        run.extend_from_slice(&lcn_bytes[..lcn_sz]);
        run.push(0);

        let attr_len = (64 + run.len() + 7) & !7;
        rec[off..off + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[off + 8] = 1; // nonresident
        rec[off + 32..off + 34].copy_from_slice(&64u16.to_le_bytes());
        rec[off + 48..off + 56].copy_from_slice(&data_size.to_le_bytes());
        rec[off + 64..off + 64 + run.len()].copy_from_slice(&run);
        off += attr_len;
    }

    rec[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let usa_seq = [0x01u8, 0x00u8];
    let s1 = [rec[510], rec[511]];
    let s2 = [rec[1022], rec[1023]];
    rec[48..50].copy_from_slice(&usa_seq);
    rec[50..52].copy_from_slice(&s1);
    rec[52..54].copy_from_slice(&s2);
    rec[510..512].copy_from_slice(&usa_seq);
    rec[1022..1024].copy_from_slice(&usa_seq);
    rec
}

#[test]
fn lost_partition_search_detects_exfat_hfs_apfs_and_backup_ntfs_boot_sector() -> TestResult {
    let mut disk = vec![0u8; 512 * 1024];

    // 1. exFAT at 32 KiB (size 64 KiB = 128 sectors @ 512 B)
    let exfat_off = 32 * 1024usize;
    disk[exfat_off + 3..exfat_off + 11].copy_from_slice(b"EXFAT   ");
    disk[exfat_off + 72..exfat_off + 80].copy_from_slice(&128u64.to_le_bytes()); // VolumeLength
    disk[exfat_off + 108] = 9; // 512 B/sector
    disk[exfat_off + 109] = 3; // 8 sectors/cluster
    disk[exfat_off + 510] = 0x55;
    disk[exfat_off + 511] = 0xAA;

    // 2. HFSX at 128 KiB (size 64 KiB = 16 blocks * 4096 B)
    let hfs_off = 128 * 1024usize;
    disk[hfs_off + 1024..hfs_off + 1026].copy_from_slice(b"HX");
    disk[hfs_off + 1024 + 40..hfs_off + 1024 + 44].copy_from_slice(&4096u32.to_be_bytes());
    disk[hfs_off + 1024 + 44..hfs_off + 1024 + 48].copy_from_slice(&16u32.to_be_bytes());

    // 3. APFS (NXSB) at 224 KiB (size 64 KiB = 16 blocks * 4096 B)
    let apfs_off = 224 * 1024usize;
    disk[apfs_off + 32..apfs_off + 36].copy_from_slice(b"NXSB");
    disk[apfs_off + 36..apfs_off + 40].copy_from_slice(&4096u32.to_le_bytes());
    disk[apfs_off + 40..apfs_off + 48].copy_from_slice(&16u64.to_le_bytes());

    // 4. Backup NTFS boot sector recovery when primary boot sector at 320 KiB is wiped!
    let ntfs_off = 320 * 1024usize;
    let ntfs_len = 64 * 1024usize; // 128 sectors of 512 B
    let backup_off = ntfs_off + 127 * 512;
    disk[backup_off + 3..backup_off + 11].copy_from_slice(b"NTFS    ");
    disk[backup_off + 11..backup_off + 13].copy_from_slice(&512u16.to_le_bytes());
    disk[backup_off + 13] = 8; // 4096 B cluster
    disk[backup_off + 40..backup_off + 48].copy_from_slice(&127u64.to_le_bytes());
    disk[backup_off + 48..backup_off + 56].copy_from_slice(&4u64.to_le_bytes());
    disk[backup_off + 510] = 0x55;
    disk[backup_off + 511] = 0xAA;
    // MFT magic "FILE" at LCN 4 inside the wiped-primary NTFS partition
    let mft_off = ntfs_off + 4 * 4096;
    disk[mft_off..mft_off + 4].copy_from_slice(b"FILE");

    let mem = MemorySource::new(disk);
    let report = search_lost_partitions_from_reader(
        &mem,
        Path::new("multi_fs.img"),
        512,
        &CancellationToken::new(),
    )?;

    assert_eq!(report.partitions.len(), 4);
    assert_eq!(report.partitions[0].start_offset, exfat_off as u64);
    assert_eq!(report.partitions[0].filesystem, "exFAT");
    assert_eq!(report.partitions[0].size_bytes, 64 * 1024);

    assert_eq!(report.partitions[1].start_offset, hfs_off as u64);
    assert_eq!(report.partitions[1].filesystem, "HFSX");
    assert_eq!(report.partitions[1].size_bytes, 64 * 1024);

    assert_eq!(report.partitions[2].start_offset, apfs_off as u64);
    assert_eq!(report.partitions[2].filesystem, "APFS");
    assert_eq!(report.partitions[2].size_bytes, 64 * 1024);

    assert_eq!(report.partitions[3].start_offset, ntfs_off as u64);
    assert_eq!(report.partitions[3].filesystem, "NTFS");
    assert_eq!(report.partitions[3].size_bytes, ntfs_len as u64);
    assert!(
        report.partitions[3]
            .notes
            .iter()
            .any(|n| n.contains("backup NTFS boot sector"))
    );

    Ok(())
}
