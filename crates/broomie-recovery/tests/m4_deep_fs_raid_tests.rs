#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Milestone 4 Wave 4A — Deep FS & RAID Pro Extensions golden-image & security tests.
//!
//! Covers:
//! - ZFS raw pool/dataset walk (active + historical txg, MicroZAP, LZ4/LZJB) & Virtual RAID-Z1/2/3
//! - ReFS v3.x VBR / Superblock / Checkpoint / Object-Table & Directory MSB+ B+tree recovery
//! - F2FS Superblock / Checkpoint / NAT (+ shadow NAT) / SIT FreeExtentMap / inline+direct+indirect
//! - XFS v5 `XFS_SB_FEAT_INCOMPAT_NREXT64` / `XFS_DIFLAG2_NREXT64` dinodes
//! - LVM2 `thin-pool` (`dm-thin` 2-level B-tree) & Windows Storage Spaces (`SDBC` Simple/Mirror/Parity)
//! - Automated Blind RAID Solver (shuffled 3/4-disk RAID-5 & 4-disk RAID-6 with wiped superblocks)
//! - Portable `.bscan` session bundles (determinism, key redaction, atomic 0o600, BLAKE3 tamper reject)
//! - Remote `ssh://` NAS block-stream recovery (shell-injection reject, MockSshTransport, SameDrive block)

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

use broomie_recovery::fs_meta::{FilesystemKind, detect_filesystem};
use broomie_recovery::{
    BlindRaidSolverConfig, BscanSessionBundle, ConflictPolicy, DM_THIN_SUPERBLOCK_MAGIC, Extent,
    F2FS_SUPER_MAGIC, Lvm2SegmentType, Lvm2ThinPoolReader, MediaCategory, MemorySource,
    RaidZParity, ReadAt, Recoverability, RecoveryCandidate, RecoveryError, RecoveryScanConfig,
    RecoveryScanSummary, RecoverySourceKind, RecoveryTier, RecoveryTimestamps,
    STORAGE_SPACES_DEFAULT_META_OFFSET, STORAGE_SPACES_SDBC_MAGIC, ScanCategories, ScanMode,
    SshBlockReader, SshSourceSpec, SshTransport, StorageSpacesLayout, StorageSpacesReader,
    ValidationLevel, VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel, VirtualRaidMemberSpec,
    VirtualRaidReader, VirtualRaidZReader, ZFS_COMP_LZ4, ZFS_COMP_OFF, ZFS_UBERBLOCK_ARRAY_OFFSET,
    ZFS_UBERBLOCK_MAGIC, ZFS_VDEV_LABEL_START_SIZE, build_hardened_ssh_args,
    build_readonly_dd_command, compress_zfs_lz4_for_test, compute_raid6_pq_into,
    compute_raidz_parity_into, decode_bscan_bytes, decompress_zfs_lz4, decompress_zfs_lzjb,
    encode_bscan_bytes, export_bscan_file, export_remote_candidates, import_bscan_file,
    list_dm_thin_devices, list_zfs_uberblocks, parse_lvm2_mda_ascii, scan_source_reader,
    scan_zfs_at_txg, solve_blind_raid, validate_remote_export_destination,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scan_cfg(name: &str, mode: ScanMode) -> RecoveryScanConfig {
    RecoveryScanConfig {
        source_path: std::path::PathBuf::from(name),
        source_kind: RecoverySourceKind::Image,
        mode,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    }
}

// ---------------------------------------------------------------------------
// 1. ZFS Raw Pool / LZ4 / LZJB / Historical txg + Virtual RAID-Z1/2/3 Tests
// ---------------------------------------------------------------------------

fn encode_zfs_blkptr(
    phys_offset: u64,
    psize: usize,
    lsize: usize,
    comp: u8,
    obj_type: u8,
    level: u8,
    birth_txg: u64,
) -> [u8; 128] {
    let mut bp = [0u8; 128];
    let asize_sec = (psize as u64).div_ceil(512);
    let rel_off_sec = phys_offset
        .checked_sub(ZFS_VDEV_LABEL_START_SIZE)
        .expect("phys_offset >= 4MiB")
        / 512;
    bp[0..8].copy_from_slice(&asize_sec.to_le_bytes());
    bp[8..16].copy_from_slice(&rel_off_sec.to_le_bytes());

    let lsec = ((lsize.div_ceil(512)).saturating_sub(1)) as u64;
    let psec = ((psize.div_ceil(512)).saturating_sub(1)) as u64;
    let prop: u64 = (lsec & 0xFFFF)
        | ((psec & 0xFFFF) << 16)
        | ((u64::from(comp) & 0x7F) << 32)
        | ((u64::from(obj_type) & 0xFF) << 48)
        | ((u64::from(level) & 0x1F) << 56)
        | (1u64 << 63); // little-endian
    bp[48..56].copy_from_slice(&prop.to_le_bytes());
    bp[80..88].copy_from_slice(&birth_txg.to_le_bytes());
    bp
}

fn write_zfs_dnode(
    buf: &mut [u8],
    dn_type: u8,
    bonustype: u8,
    datablksz: u16,
    bp: &[u8; 128],
    bonus: &[u8],
) {
    buf[0] = dn_type;
    buf[2] = 1; // nlevels = 1
    buf[3] = 1; // nblkptr = 1
    buf[4] = bonustype;
    buf[8..10].copy_from_slice(&(datablksz / 512).to_le_bytes());
    buf[10..12].copy_from_slice(&(bonus.len() as u16).to_le_bytes());
    buf[64..192].copy_from_slice(bp);
    buf[192..192 + bonus.len()].copy_from_slice(bonus);
}

fn build_synthetic_zfs_pool_image() -> Vec<u8> {
    // 5 MiB image: 4 MiB vdev label region + 1 MiB data area.
    let mut img = vec![0u8; 5 * 1024 * 1024];
    let base = ZFS_VDEV_LABEL_START_SIZE as usize;

    // Helper: write XDR NVList in Label 0 at 16 KiB with `name = "tank"`.
    let nv_off = 16 * 1024;
    img[nv_off] = 1; // XDR
    img[nv_off + 1] = 1; // LE
    let mut p = nv_off + 12;
    let key = b"name";
    let val = b"tank\0";
    // encoded_size: 8 (sizes) + 4 (klen) + 4 (key) + 8 (type+nelem) + 4 (vlen) + 8 (val padded) = 36
    let enc_sz: u32 = 36;
    img[p..p + 4].copy_from_slice(&enc_sz.to_be_bytes());
    img[p + 4..p + 8].copy_from_slice(&enc_sz.to_be_bytes());
    img[p + 8..p + 12].copy_from_slice(&(key.len() as u32).to_be_bytes());
    img[p + 12..p + 16].copy_from_slice(key);
    img[p + 16..p + 20].copy_from_slice(&9u32.to_be_bytes()); // DATA_TYPE_STRING
    img[p + 20..p + 24].copy_from_slice(&1u32.to_be_bytes());
    img[p + 24..p + 28].copy_from_slice(&(val.len() as u32).to_be_bytes());
    img[p + 28..p + 33].copy_from_slice(val);
    p += enc_sz as usize;
    let _ = p;

    // Data blocks:
    // +0x10000: active file (LZ4 compressed!)
    let lz4_plain = b"ZFS_LZ4_RECOVERED_CONTENT_REPEAT_REPEAT_REPEAT_1234567890!";
    let lz4_comp = compress_zfs_lz4_for_test(lz4_plain);
    let f1_off = base + 0x10000;
    img[f1_off..f1_off + lz4_comp.len()].copy_from_slice(&lz4_comp);

    // +0x12000: historical deleted file (uncompressed, only in txg 41!)
    let hist_plain = b"ZFS_HISTORICAL_TXG41_DELETED_SECRET_NOTE";
    let f2_off = base + 0x12000;
    img[f2_off..f2_off + hist_plain.len()].copy_from_slice(hist_plain);

    // +0x14000: root directory MicroZAP for txg 42 (only contains active_lz4.txt -> obj 3)
    let dir42_off = base + 0x14000;
    img[dir42_off..dir42_off + 8].copy_from_slice(&((1u64 << 63) | 3).to_le_bytes()); // ZBT_MICRO
    let entry42_val: u64 = (8u64 << 60) | 3; // reg file obj 3
    img[dir42_off + 64..dir42_off + 72].copy_from_slice(&entry42_val.to_le_bytes());
    img[dir42_off + 64 + 14..dir42_off + 64 + 14 + 14].copy_from_slice(b"active_lz4.txt");

    // +0x15000: root directory MicroZAP for txg 41 (contains deleted_old.txt -> obj 4)
    let dir41_off = base + 0x15000;
    img[dir41_off..dir41_off + 8].copy_from_slice(&((1u64 << 63) | 3).to_le_bytes());
    let entry41_val: u64 = (8u64 << 60) | 4;
    img[dir41_off + 64..dir41_off + 72].copy_from_slice(&entry41_val.to_le_bytes());
    img[dir41_off + 64 + 14..dir41_off + 64 + 14 + 15].copy_from_slice(b"deleted_old.txt");

    // +0x16000: Master node MicroZAP (`ROOT` -> obj 2)
    let master_off = base + 0x16000;
    img[master_off..master_off + 8].copy_from_slice(&((1u64 << 63) | 3).to_le_bytes());
    img[master_off + 64..master_off + 72].copy_from_slice(&2u64.to_le_bytes());
    img[master_off + 64 + 14..master_off + 64 + 18].copy_from_slice(b"ROOT");

    // +0x18000: dnode array for txg 42 (objects 0..5, 4096 bytes)
    let dn42_off = base + 0x18000;
    // obj 1: MASTER_NODE (21)
    let master_bp = encode_zfs_blkptr(master_off as u64, 4096, 4096, ZFS_COMP_OFF, 21, 0, 42);
    write_zfs_dnode(
        &mut img[dn42_off + 512..dn42_off + 1024],
        21,
        0,
        4096,
        &master_bp,
        &[],
    );
    // obj 2: ROOT DIR (20)
    let dir42_bp = encode_zfs_blkptr(dir42_off as u64, 4096, 4096, ZFS_COMP_OFF, 20, 0, 42);
    write_zfs_dnode(
        &mut img[dn42_off + 1024..dn42_off + 1536],
        20,
        0,
        4096,
        &dir42_bp,
        &[],
    );
    // obj 3: active_lz4.txt (19, bonustype ZNODE=44)
    let mut zbonus3 = [0u8; 96];
    zbonus3[80..88].copy_from_slice(&(lz4_plain.len() as u64).to_le_bytes());
    zbonus3[88..96].copy_from_slice(&2u64.to_le_bytes());
    let f1_bp = encode_zfs_blkptr(
        f1_off as u64,
        lz4_comp.len().div_ceil(512) * 512,
        4096,
        ZFS_COMP_LZ4,
        19,
        0,
        42,
    );
    write_zfs_dnode(
        &mut img[dn42_off + 1536..dn42_off + 2048],
        19,
        44,
        4096,
        &f1_bp,
        &zbonus3,
    );

    // +0x1A000: dnode array for txg 41 (objects 0..5, includes deleted_old.txt at obj 4!)
    let dn41_off = base + 0x1A000;
    write_zfs_dnode(
        &mut img[dn41_off + 512..dn41_off + 1024],
        21,
        0,
        4096,
        &master_bp,
        &[],
    );
    let dir41_bp = encode_zfs_blkptr(dir41_off as u64, 4096, 4096, ZFS_COMP_OFF, 20, 0, 41);
    write_zfs_dnode(
        &mut img[dn41_off + 1024..dn41_off + 1536],
        20,
        0,
        4096,
        &dir41_bp,
        &[],
    );
    let mut zbonus4 = [0u8; 96];
    zbonus4[80..88].copy_from_slice(&(hist_plain.len() as u64).to_le_bytes());
    zbonus4[88..96].copy_from_slice(&2u64.to_le_bytes());
    let f2_bp = encode_zfs_blkptr(f2_off as u64, 512, 512, ZFS_COMP_OFF, 19, 0, 41);
    write_zfs_dnode(
        &mut img[dn41_off + 2048..dn41_off + 2560],
        19,
        44,
        512,
        &f2_bp,
        &zbonus4,
    );

    // +0x1C000: objset_phys_t for txg 42 (meta_dnode points to dn42_off)
    let os42_off = base + 0x1C000;
    let dn42_bp = encode_zfs_blkptr(dn42_off as u64, 4096, 4096, ZFS_COMP_OFF, 10, 0, 42);
    write_zfs_dnode(
        &mut img[os42_off..os42_off + 512],
        10,
        0,
        4096,
        &dn42_bp,
        &[],
    );

    // +0x1D000: objset_phys_t for txg 41 (meta_dnode points to dn41_off)
    let os41_off = base + 0x1D000;
    let dn41_bp = encode_zfs_blkptr(dn41_off as u64, 4096, 4096, ZFS_COMP_OFF, 10, 0, 41);
    write_zfs_dnode(
        &mut img[os41_off..os41_off + 512],
        10,
        0,
        4096,
        &dn41_bp,
        &[],
    );

    // Write Uberblock slot 0 (txg 41) & slot 1 (txg 42) in Vdev Label 0.
    let ub0 = ZFS_UBERBLOCK_ARRAY_OFFSET as usize;
    img[ub0..ub0 + 8].copy_from_slice(&ZFS_UBERBLOCK_MAGIC.to_le_bytes());
    img[ub0 + 8..ub0 + 16].copy_from_slice(&5000u64.to_le_bytes());
    img[ub0 + 16..ub0 + 24].copy_from_slice(&41u64.to_le_bytes());
    img[ub0 + 32..ub0 + 40].copy_from_slice(&1_700_000_041u64.to_le_bytes());
    let root41_bp = encode_zfs_blkptr(os41_off as u64, 1024, 1024, ZFS_COMP_OFF, 11, 0, 41);
    img[ub0 + 40..ub0 + 168].copy_from_slice(&root41_bp);

    let ub1 = ub0 + 1024;
    img[ub1..ub1 + 8].copy_from_slice(&ZFS_UBERBLOCK_MAGIC.to_le_bytes());
    img[ub1 + 8..ub1 + 16].copy_from_slice(&5000u64.to_le_bytes());
    img[ub1 + 16..ub1 + 24].copy_from_slice(&42u64.to_le_bytes());
    img[ub1 + 32..ub1 + 40].copy_from_slice(&1_700_000_042u64.to_le_bytes());
    let root42_bp = encode_zfs_blkptr(os42_off as u64, 1024, 1024, ZFS_COMP_OFF, 11, 0, 42);
    img[ub1 + 40..ub1 + 168].copy_from_slice(&root42_bp);

    img
}

#[test]
fn zfs_raw_pool_active_historical_txg_lz4_lzjb_and_raidz123() -> TestResult {
    // 1.LZ4 & LZJB decompression round-trip + adversarial corruption rejection.
    let sample = b"ABCDABCDABCDABCD_ZFS_BLOCK_TEST_PAYLOAD_0123456789";
    let lz4_blob = compress_zfs_lz4_for_test(sample);
    assert_eq!(decompress_zfs_lz4(&lz4_blob, 4096)?, sample);
    assert!(decompress_zfs_lz4(&[0, 0, 0, 99, 1, 2], 4096).is_err());

    // Hand-craft valid LZJB stream: copymap=0b0000_0000 (8 literals "ABCDEFGH"),
    // then copymap=0b0000_0001 (1 match: mlen=3+3=6, offset=4 => "EFGHEF").
    let lzjb_stream = [
        0x00,
        b'A',
        b'B',
        b'C',
        b'D',
        b'E',
        b'F',
        b'G',
        b'H',
        0x01,
        3 << 2,
        4,
    ];
    assert_eq!(decompress_zfs_lzjb(&lzjb_stream, 14)?, b"ABCDEFGHEFGHEF");
    assert!(decompress_zfs_lzjb(&[0x01, 0x00, 0x05], 64).is_err()); // invalid offset > dst.len()

    // 2. Full synthetic ZFS pool scan (active txg 42 + historical txg 41).
    let zfs_img = build_synthetic_zfs_pool_image();
    let mem = MemorySource::new(zfs_img.clone());
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Zfs);

    let ubs = list_zfs_uberblocks(&mem)?;
    assert_eq!(ubs.len(), 2);
    assert_eq!(ubs[0].txg, 42);
    assert_eq!(ubs[1].txg, 41);

    let cancel = CancellationToken::new();
    let summary = scan_source_reader(
        &mem,
        512,
        &scan_cfg("tank.img", ScanMode::UnusedOnly),
        &cancel,
        |_| {},
        |_| {},
    )?;
    assert_eq!(summary.filesystem, "ZFS");
    assert!(summary.warnings.iter().any(|w| w.contains("'tank'")));

    let active = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("active_lz4.txt"))
        .expect("active_lz4.txt recovered from active txg 42");
    assert_eq!(
        active.resident_data.as_deref(),
        Some(b"ZFS_LZ4_RECOVERED_CONTENT_REPEAT_REPEAT_REPEAT_1234567890!".as_slice())
    );

    let hist = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("deleted_old.txt"))
        .expect("deleted_old.txt recovered from historical txg 41");
    assert!(hist.kind.contains("txg 41"));
    let mut got_hist = vec![0u8; hist.size_bytes as usize];
    mem.read_exact_or_eof(hist.extents[0].offset, &mut got_hist)?;
    assert_eq!(got_hist, b"ZFS_HISTORICAL_TXG41_DELETED_SECRET_NOTE");

    // Targeted historical txg=41 scan only.
    let mut next_id = 1u64;
    let txg41_only = scan_zfs_at_txg(&mem, Some(41), &mut next_id, &cancel)?;
    assert_eq!(txg41_only.candidates.len(), 1);
    assert_eq!(
        txg41_only.candidates[0].original_name.as_deref(),
        Some("deleted_old.txt")
    );

    // 3. Virtual RAID-Z1, RAID-Z2, and RAID-Z3 parity reconstruction under maximum disk loss!
    let sector_sz = 512usize;
    let stripes = 12usize;
    for (parity, ncols, missing_slots) in [
        (RaidZParity::RaidZ1, 4usize, vec![1usize]),
        (RaidZParity::RaidZ2, 5usize, vec![0usize, 3usize]),
        (RaidZParity::RaidZ3, 6usize, vec![0usize, 2usize, 5usize]),
    ] {
        let np = parity.nparity();
        let n_data = ncols - np;
        let logical: Vec<u8> = (0..(stripes * n_data * sector_sz))
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 3)) & 0xFF) as u8)
            .collect();

        let mut disks = vec![vec![0u8; stripes * sector_sz]; ncols];
        for s in 0..stripes {
            let first_col = s % ncols;
            let mut data_slices = Vec::with_capacity(n_data);
            for d in 0..n_data {
                let start = (s * n_data + d) * sector_sz;
                let col = (first_col + np + d) % ncols;
                disks[col][s * sector_sz..(s + 1) * sector_sz]
                    .copy_from_slice(&logical[start..start + sector_sz]);
                data_slices.push(&logical[start..start + sector_sz]);
            }
            let mut p_vecs = vec![vec![0u8; sector_sz]; np];
            let mut p_refs: Vec<&mut [u8]> = p_vecs.iter_mut().map(Vec::as_mut_slice).collect();
            compute_raidz_parity_into(parity, &data_slices, &mut p_refs)?;
            for (p_idx, p_vec) in p_vecs.into_iter().enumerate() {
                let col = (first_col + p_idx) % ncols;
                disks[col][s * sector_sz..(s + 1) * sector_sz].copy_from_slice(&p_vec);
            }
        }

        let members: Vec<Option<Arc<dyn ReadAt>>> = disks
            .into_iter()
            .enumerate()
            .map(|(idx, d)| {
                if missing_slots.contains(&idx) {
                    None
                } else {
                    Some(Arc::new(MemorySource::new(d)) as Arc<dyn ReadAt>)
                }
            })
            .collect();

        let rz = VirtualRaidZReader::new(members, parity, sector_sz as u64, 0)?;
        assert_eq!(rz.len()?, logical.len() as u64);
        assert_eq!(rz.missing_count(), missing_slots.len());

        let mut reconstructed = vec![0u8; logical.len()];
        assert_eq!(rz.read_exact_or_eof(0, &mut reconstructed)?, logical.len());
        assert_eq!(
            reconstructed, logical,
            "{parity:?} reconstruction mismatch with missing slots {missing_slots:?}"
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 2. ReFS v3.x Golden-Image Tests
// ---------------------------------------------------------------------------

fn encode_utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn write_msbp_leaf_page(page: &mut [u8], node_flags: u8, rows: &[(u16, u16, &[u8], &[u8])]) {
    page[0..4].copy_from_slice(b"MSB+");
    page[48..52].copy_from_slice(&80u32.to_le_bytes()); // data_start
    page[52..56].copy_from_slice(&(rows.len() as u32).to_le_bytes());
    page[56] = 0; // leaf
    page[57] = node_flags;

    let mut cur = 80usize;
    let mut offsets = Vec::with_capacity(rows.len());
    for &(r_flags, rec_type, key, val) in rows {
        offsets.push(cur as u32);
        let key_off: u16 = 16;
        let val_off: u16 = 16 + key.len() as u16;
        let row_len = 16 + key.len() + val.len();
        page[cur..cur + 4].copy_from_slice(&(row_len as u32).to_le_bytes());
        page[cur + 4..cur + 6].copy_from_slice(&key_off.to_le_bytes());
        page[cur + 6..cur + 8].copy_from_slice(&(key.len() as u16).to_le_bytes());
        page[cur + 8..cur + 10].copy_from_slice(&r_flags.to_le_bytes());
        page[cur + 10..cur + 12].copy_from_slice(&val_off.to_le_bytes());
        page[cur + 12..cur + 14].copy_from_slice(&(val.len() as u16).to_le_bytes());
        page[cur + 14..cur + 16].copy_from_slice(&rec_type.to_le_bytes());
        page[cur + 16..cur + 16 + key.len()].copy_from_slice(key);
        page[cur + 16 + key.len()..cur + row_len].copy_from_slice(val);
        cur += (row_len + 7) & !7;
    }

    let idx_off = cur;
    page[60..64].copy_from_slice(&(idx_off as u32).to_le_bytes());
    for (i, off) in offsets.into_iter().enumerate() {
        page[idx_off + i * 4..idx_off + (i + 1) * 4].copy_from_slice(&off.to_le_bytes());
    }
}

fn build_refs_file_row(
    name: &str,
    obj_id: u64,
    parent_id: u64,
    size: u64,
    attrs: u32,
    lcn: u64,
    clusters: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut key = vec![0x30, 0x00];
    key.extend_from_slice(&encode_utf16le(name));
    let mut val = vec![0u8; 56 + 24];
    val[0..8].copy_from_slice(&obj_id.to_le_bytes());
    val[8..16].copy_from_slice(&parent_id.to_le_bytes());
    val[16..24].copy_from_slice(&133_500_000_000_000_000u64.to_le_bytes()); // FILETIME
    val[24..32].copy_from_slice(&133_500_000_000_000_000u64.to_le_bytes());
    val[40..48].copy_from_slice(&size.to_le_bytes());
    val[48..52].copy_from_slice(&attrs.to_le_bytes());
    val[52..56].copy_from_slice(&1u32.to_le_bytes()); // 1 extent
    val[56..64].copy_from_slice(&0u64.to_le_bytes()); // vcn
    val[64..72].copy_from_slice(&lcn.to_le_bytes()); // lcn
    val[72..80].copy_from_slice(&clusters.to_le_bytes());
    (key, val)
}

#[test]
fn refs_v3_golden_image_intact_deleted_and_historical_checkpoint() -> TestResult {
    let cs = 4096usize;
    let mut img = vec![0u8; 128 * cs];

    // VBR at cluster 0
    img[3..11].copy_from_slice(b"ReFS\0\0\0\0");
    img[24..32].copy_from_slice(&((128 * 8) as u64).to_le_bytes());
    img[32..36].copy_from_slice(&512u32.to_le_bytes());
    img[36..40].copy_from_slice(&8u32.to_le_bytes()); // 4 KiB cluster
    img[40] = 3; // ReFS v3.7
    img[41] = 7;

    // Superblock (`SUPB`) at cluster 30 (0x1E)
    let sb = 30 * cs;
    img[sb..sb + 4].copy_from_slice(b"SUPB");
    img[sb + 64..sb + 72].copy_from_slice(&31u64.to_le_bytes()); // primary CHKP at cluster 31
    img[sb + 72..sb + 80].copy_from_slice(&32u64.to_le_bytes()); // historical CHKP at cluster 32
    img[sb + 80..sb + 84].copy_from_slice(&(cs as u32).to_le_bytes());

    // Active Checkpoint (clock 200) at cluster 31 -> Object Table (33) + Free Allocator (36)
    let c1 = 31 * cs;
    img[c1..c1 + 4].copy_from_slice(b"CHKP");
    img[c1 + 64..c1 + 72].copy_from_slice(&200u64.to_le_bytes());
    img[c1 + 80..c1 + 84].copy_from_slice(&2u32.to_le_bytes());
    img[c1 + 88..c1 + 96].copy_from_slice(&0x0002u64.to_le_bytes()); // Object Table
    img[c1 + 96..c1 + 104].copy_from_slice(&33u64.to_le_bytes());
    img[c1 + 104..c1 + 112].copy_from_slice(&0x000Du64.to_le_bytes()); // Free Allocator
    img[c1 + 112..c1 + 120].copy_from_slice(&36u64.to_le_bytes());

    // Historical Checkpoint (clock 100) at cluster 32 -> Object Table (34)
    let c2 = 32 * cs;
    img[c2..c2 + 4].copy_from_slice(b"CHKP");
    img[c2 + 64..c2 + 72].copy_from_slice(&100u64.to_le_bytes());
    img[c2 + 80..c2 + 84].copy_from_slice(&1u32.to_le_bytes());
    img[c2 + 88..c2 + 96].copy_from_slice(&0x0002u64.to_le_bytes());
    img[c2 + 96..c2 + 104].copy_from_slice(&34u64.to_le_bytes());

    // Object Table (active) at cluster 33: maps root dir 0x0600 -> dir page cluster 35
    let obj_key = 0x0600u64.to_le_bytes();
    let obj_val_active = 35u64.to_le_bytes();
    write_msbp_leaf_page(
        &mut img[33 * cs..34 * cs],
        0,
        &[(0, 0x0010, &obj_key, &obj_val_active)],
    );

    // Object Table (historical) at cluster 34: maps root dir 0x0600 -> dir page cluster 37
    let obj_val_hist = 37u64.to_le_bytes();
    write_msbp_leaf_page(
        &mut img[34 * cs..35 * cs],
        0,
        &[(0, 0x0010, &obj_key, &obj_val_hist)],
    );

    // File data payloads at clusters 50 (intact), 51 (deleted row), 52 (historical deleted)
    let p_intact = b"%PDF-1.7 ReFS v3 intact ledger";
    let p_deleted = b"ReFS deleted row payload 2026";
    let p_hist = b"ReFS historical checkpoint recovery!";
    img[50 * cs..50 * cs + p_intact.len()].copy_from_slice(p_intact);
    img[51 * cs..51 * cs + p_deleted.len()].copy_from_slice(p_deleted);
    img[52 * cs..52 * cs + p_hist.len()].copy_from_slice(p_hist);

    // Active Directory Table at cluster 35: intact `ledger.pdf` + row-deleted `deleted_note.txt`
    let (k1, v1) = build_refs_file_row(
        "ledger.pdf",
        0x0701,
        0x0600,
        p_intact.len() as u64,
        0,
        50,
        1,
    );
    let (k2, v2) = build_refs_file_row(
        "deleted_note.txt",
        0x0702,
        0x0600,
        p_deleted.len() as u64,
        0,
        51,
        1,
    );
    write_msbp_leaf_page(
        &mut img[35 * cs..36 * cs],
        0,
        &[(0, 0x0031, &k1, &v1), (0x0004, 0x0031, &k2, &v2)],
    );

    // Historical Directory Table at cluster 37: `prev_tx.txt` (obj 0x0703, absent from active!)
    let (k3, v3) =
        build_refs_file_row("prev_tx.txt", 0x0703, 0x0600, p_hist.len() as u64, 0, 52, 1);
    write_msbp_leaf_page(&mut img[37 * cs..38 * cs], 0, &[(0, 0x0031, &k3, &v3)]);

    // Free-Space Allocator at cluster 36: marks clusters 51..53 free!
    let mut free_val = [0u8; 16];
    free_val[0..8].copy_from_slice(&51u64.to_le_bytes());
    free_val[8..16].copy_from_slice(&2u64.to_le_bytes());
    write_msbp_leaf_page(
        &mut img[36 * cs..37 * cs],
        0,
        &[(0, 0x0040, &[0; 8], &free_val)],
    );

    let mem = MemorySource::new(img);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Refs);

    let cancel = CancellationToken::new();
    let summary = scan_source_reader(
        &mem,
        512,
        &scan_cfg("refs_v3.img", ScanMode::UnusedOnly),
        &cancel,
        |_| {},
        |_| {},
    )?;
    assert_eq!(summary.filesystem, "ReFS");

    let names: Vec<&str> = summary
        .candidates
        .iter()
        .filter_map(|c| c.original_name.as_deref())
        .collect();
    assert!(names.contains(&"ledger.pdf"), "got {names:?}");
    assert!(names.contains(&"deleted_note.txt"), "got {names:?}");
    assert!(names.contains(&"prev_tx.txt"), "got {names:?}");

    let del = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("deleted_note.txt"))
        .expect("deleted_note.txt");
    assert_eq!(del.kind, "ReFS Deleted File");
    assert_eq!(del.recoverability, Recoverability::High);
    let mut buf = vec![0u8; del.size_bytes as usize];
    mem.read_exact_or_eof(del.extents[0].offset, &mut buf)?;
    assert_eq!(buf, p_deleted);

    let hist = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("prev_tx.txt"))
        .expect("prev_tx.txt");
    assert_eq!(hist.kind, "ReFS Deleted File");
    let mut buf2 = vec![0u8; hist.size_bytes as usize];
    mem.read_exact_or_eof(hist.extents[0].offset, &mut buf2)?;
    assert_eq!(buf2, p_hist);

    Ok(())
}

// ---------------------------------------------------------------------------
// 3. F2FS Golden-Image Tests
// ---------------------------------------------------------------------------

#[test]
fn f2fs_golden_image_nat_sit_inline_direct_indirect_and_shadow_deleted() -> TestResult {
    let bs = 4096usize;
    let blocks_per_seg = 16usize; // log_blocks_per_seg = 4 -> compact 16-block segments!
    // Layout (blocks):
    // 0..16:   SB at offset 1024
    // 16..48:  CP (2 segments: pack 0 @ 16, pack 1 @ 32)
    // 48..80:  SIT (2 segments: copy 0 @ 48, copy 1 @ 64)
    // 80..112: NAT (2 segments: copy 0 @ 80, copy 1 @ 96)
    // 112..144: Main area (2 segments = 32 blocks)
    let mut img = vec![0u8; 160 * bs];

    // Superblock at byte offset 1024
    let sb = 1024usize;
    img[sb..sb + 4].copy_from_slice(&F2FS_SUPER_MAGIC.to_le_bytes());
    img[sb + 4..sb + 6].copy_from_slice(&1u16.to_le_bytes());
    img[sb + 8..sb + 12].copy_from_slice(&9u32.to_le_bytes()); // log_sectorsize
    img[sb + 12..sb + 16].copy_from_slice(&3u32.to_le_bytes());
    img[sb + 16..sb + 20].copy_from_slice(&12u32.to_le_bytes()); // 4096B blocks
    img[sb + 20..sb + 24].copy_from_slice(&4u32.to_le_bytes()); // 16 blocks/seg
    img[sb + 36..sb + 44].copy_from_slice(&160u64.to_le_bytes()); // block_count
    img[sb + 52..sb + 56].copy_from_slice(&2u32.to_le_bytes()); // seg_ckpt
    img[sb + 56..sb + 60].copy_from_slice(&2u32.to_le_bytes()); // seg_sit
    img[sb + 60..sb + 64].copy_from_slice(&2u32.to_le_bytes()); // seg_nat
    img[sb + 68..sb + 72].copy_from_slice(&2u32.to_le_bytes()); // seg_main
    img[sb + 76..sb + 80].copy_from_slice(&16u32.to_le_bytes()); // cp_blkaddr
    img[sb + 80..sb + 84].copy_from_slice(&48u32.to_le_bytes()); // sit_blkaddr
    img[sb + 84..sb + 88].copy_from_slice(&80u32.to_le_bytes()); // nat_blkaddr
    img[sb + 92..sb + 96].copy_from_slice(&112u32.to_le_bytes()); // main_blkaddr
    img[sb + 96..sb + 100].copy_from_slice(&3u32.to_le_bytes()); // root_ino = 3
    img[sb + 100..sb + 104].copy_from_slice(&1u32.to_le_bytes());
    img[sb + 104..sb + 108].copy_from_slice(&2u32.to_le_bytes());

    // Checkpoint pack 0 (ver 5) at block 16, pack 1 (ver 9, active!) at block 32
    img[16 * bs..16 * bs + 8].copy_from_slice(&5u64.to_le_bytes());
    let cp1 = 32 * bs;
    img[cp1..cp1 + 8].copy_from_slice(&9u64.to_le_bytes());
    img[cp1 + 140..cp1 + 144].copy_from_slice(&1u32.to_le_bytes()); // sit_bm_sz
    img[cp1 + 144..cp1 + 148].copy_from_slice(&1u32.to_le_bytes()); // nat_bm_sz
    // nat_ver_bitmap = 0x00 -> active NAT is copy 0 (blk 80), shadow NAT is copy 1 (blk 96)!
    img[cp1 + 192] = 0x00;
    img[cp1 + 193] = 0x00;

    // SIT copy 0 at block 48: mark main seg 0 blocks 0..5 used (`0b1111_1000 = 0xF8`), rest free!
    img[48 * bs + 2] = 0xF8;

    // Helper to write a NAT entry at block `nat_blk` for `nid`:
    let write_nat = |img: &mut [u8], nat_blk: usize, nid: usize, ino: u32, blk_addr: u32| {
        let e = nat_blk * bs + nid * 9;
        img[e] = 1;
        img[e + 1..e + 5].copy_from_slice(&ino.to_le_bytes());
        img[e + 5..e + 9].copy_from_slice(&blk_addr.to_le_bytes());
    };

    // Active NAT (block 80):
    // nid 3 = root dir @ main blk 112
    // nid 4 = inline file `tiny_note.txt` @ blk 113
    // nid 5 = direct + indirect file `firmware.bin` @ blk 114 (direct data @ 115, direct-node nid 6 @ 116 -> data @ 117)
    write_nat(&mut img, 80, 3, 3, 112);
    write_nat(&mut img, 80, 4, 4, 113);
    write_nat(&mut img, 80, 5, 5, 114);
    write_nat(&mut img, 80, 6, 5, 116); // direct node block for ino 5

    // Shadow NAT (block 96): deleted file `sd_deleted.txt` (nid 7 @ blk 118 -> data @ 119, which is FREE in SIT!)
    write_nat(&mut img, 96, 7, 7, 118);

    // Helper to write F2FS node footer at offset 4072
    let write_footer = |img: &mut [u8], blk: usize, nid: u32, ino: u32| {
        let f = blk * bs + 4072;
        img[f..f + 4].copy_from_slice(&nid.to_le_bytes());
        img[f + 4..f + 8].copy_from_slice(&ino.to_le_bytes());
    };

    // Inode 3 (root dir @ blk 112)
    img[112 * bs..112 * bs + 2].copy_from_slice(&0x41EDu16.to_le_bytes()); // S_IFDIR
    img[112 * bs + 12..112 * bs + 16].copy_from_slice(&2u32.to_le_bytes());
    write_footer(&mut img, 112, 3, 3);

    // Inode 4 (inline data `tiny_note.txt` @ blk 113)
    let inline_msg = b"F2FS_INLINE_FLASH_DATA_OK";
    let n4 = 113 * bs;
    img[n4..n4 + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
    img[n4 + 3] = 0x02; // F2FS_INLINE_DATA
    img[n4 + 12..n4 + 16].copy_from_slice(&1u32.to_le_bytes());
    img[n4 + 16..n4 + 24].copy_from_slice(&(inline_msg.len() as u64).to_le_bytes());
    img[n4 + 80..n4 + 84].copy_from_slice(&3u32.to_le_bytes()); // i_pino = 3
    img[n4 + 84..n4 + 88].copy_from_slice(&13u32.to_le_bytes());
    img[n4 + 88..n4 + 88 + 13].copy_from_slice(b"tiny_note.txt");
    img[n4 + 364..n4 + 364 + inline_msg.len()].copy_from_slice(inline_msg);
    write_footer(&mut img, 113, 4, 4);

    // Inode 5 (direct + indirect `firmware.bin` @ blk 114): 923 direct slots -> put direct block 0 @ 115,
    // and direct-node nid 6 @ i_nid[0] (offset 4052) pointing to block 117!
    // Wait: to test i_nid[0] cleanly, make file size = 924 * 4096 bytes? Even better: put 923 direct blocks
    // (1..922 sparse zeros, slot 0 = 115) and direct node block nid 6 slot 0 = 117!
    let n5 = 114 * bs;
    let f5_size = (923u64 * 4096) + 128;
    img[n5..n5 + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
    img[n5 + 12..n5 + 16].copy_from_slice(&1u32.to_le_bytes());
    img[n5 + 16..n5 + 24].copy_from_slice(&f5_size.to_le_bytes());
    img[n5 + 80..n5 + 84].copy_from_slice(&3u32.to_le_bytes());
    img[n5 + 84..n5 + 88].copy_from_slice(&12u32.to_le_bytes());
    img[n5 + 88..n5 + 100].copy_from_slice(b"firmware.bin");
    img[n5 + 360..n5 + 364].copy_from_slice(&115u32.to_le_bytes()); // direct blk 0
    img[n5 + 4052..n5 + 4056].copy_from_slice(&6u32.to_le_bytes()); // i_nid[0] = nid 6
    write_footer(&mut img, 114, 5, 5);
    img[115 * bs..115 * bs + 16].copy_from_slice(b"F2FS_DIRECT_BLK0");
    // Direct node block nid 6 @ blk 116: first entry = data blk 117
    img[116 * bs..116 * bs + 4].copy_from_slice(&117u32.to_le_bytes());
    write_footer(&mut img, 116, 6, 5);
    img[117 * bs..117 * bs + 18].copy_from_slice(b"F2FS_INDIRECT_BLK1");

    // Inode 7 (deleted via shadow NAT @ blk 118, data @ blk 119 which is FREE in SIT!)
    let del_msg = b"F2FS_SHADOW_NAT_DELETED_SDCARD_FILE";
    let n7 = 118 * bs;
    img[n7..n7 + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
    img[n7 + 12..n7 + 16].copy_from_slice(&0u32.to_le_bytes()); // i_links = 0
    img[n7 + 16..n7 + 24].copy_from_slice(&(del_msg.len() as u64).to_le_bytes());
    img[n7 + 80..n7 + 84].copy_from_slice(&3u32.to_le_bytes());
    img[n7 + 84..n7 + 88].copy_from_slice(&14u32.to_le_bytes());
    img[n7 + 88..n7 + 102].copy_from_slice(b"sd_deleted.txt");
    img[n7 + 360..n7 + 364].copy_from_slice(&119u32.to_le_bytes());
    write_footer(&mut img, 118, 7, 7);
    img[119 * bs..119 * bs + del_msg.len()].copy_from_slice(del_msg);

    let _ = blocks_per_seg;
    let mem = MemorySource::new(img);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::F2fs);

    let cancel = CancellationToken::new();
    let summary = scan_source_reader(
        &mem,
        512,
        &scan_cfg("sdcard_f2fs.img", ScanMode::UnusedOnly),
        &cancel,
        |_| {},
        |_| {},
    )?;
    assert_eq!(summary.filesystem, "F2FS");

    let tiny = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("tiny_note.txt"))
        .expect("inline tiny_note.txt recovered");
    assert_eq!(tiny.resident_data.as_deref(), Some(inline_msg.as_slice()));

    let fw = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("firmware.bin"))
        .expect("firmware.bin recovered");
    assert!(fw.extents.iter().any(|e| e.offset == (115 * bs) as u64));
    assert!(fw.extents.iter().any(|e| e.offset == (117 * bs) as u64));

    let del = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("sd_deleted.txt"))
        .expect("shadow-NAT deleted sd_deleted.txt recovered");
    assert_eq!(del.kind, "F2FS Deleted File");
    assert_eq!(del.recoverability, Recoverability::High);
    let mut got = vec![0u8; del.size_bytes as usize];
    mem.read_exact_or_eof(del.extents[0].offset, &mut got)?;
    assert_eq!(got, del_msg);

    Ok(())
}

// ---------------------------------------------------------------------------
// 4. XFS v5 `nrext64` Golden-Image Test
// ---------------------------------------------------------------------------

#[test]
fn xfs_v5_nrext64_dinode_extent_recovery() -> TestResult {
    let bs = 4096usize;
    let ino_sz = 512usize;
    let mut img = vec![0u8; 64 * bs];

    // XFS v5 superblock with XFS_SB_FEAT_INCOMPAT_NREXT64 (0x10)
    img[0..4].copy_from_slice(b"XFSB");
    img[4..8].copy_from_slice(&(bs as u32).to_be_bytes());
    img[8..16].copy_from_slice(&64u64.to_be_bytes()); // dblocks
    img[56..64].copy_from_slice(&64u64.to_be_bytes()); // root_ino = 64 (blk 8, slot 0)
    img[84..88].copy_from_slice(&64u32.to_be_bytes()); // ag_blocks
    img[88..92].copy_from_slice(&1u32.to_be_bytes()); // ag_count
    img[100..102].copy_from_slice(&0xB4A5u16.to_be_bytes()); // v5 (low nibble 5)
    img[102..104].copy_from_slice(&512u16.to_be_bytes()); // sect_size
    img[104..106].copy_from_slice(&(ino_sz as u16).to_be_bytes());
    img[106..108].copy_from_slice(&8u16.to_be_bytes()); // inopblock = 8
    img[123] = 3; // inopblog = 3
    img[124] = 6; // agblklog = 6
    img[216..220].copy_from_slice(&0x0000_0011u32.to_be_bytes()); // FTYPE | NREXT64

    // XAGI at sector 2 (offset 1024) pointing to IBT3 leaf at block 2
    img[1024..1028].copy_from_slice(b"XAGI");
    img[1024 + 20..1024 + 24].copy_from_slice(&2u32.to_be_bytes());

    // IA3B leaf at block 2: ir_startino = 64, ir_free = 0
    let ibt = 2 * bs;
    img[ibt..ibt + 4].copy_from_slice(b"IA3B");
    img[ibt + 4..ibt + 6].copy_from_slice(&0u16.to_be_bytes()); // level 0
    img[ibt + 6..ibt + 8].copy_from_slice(&1u16.to_be_bytes()); // 1 rec
    img[ibt + 56..ibt + 60].copy_from_slice(&64u32.to_be_bytes()); // ir_startino = 64

    // Root directory dinode 64 (blk 8, slot 0): short-form dir pointing to `huge_nrext64.dat` -> ino 65
    let r_off = 8 * bs;
    img[r_off..r_off + 2].copy_from_slice(&0x494Eu16.to_be_bytes()); // "IN"
    img[r_off + 2..r_off + 4].copy_from_slice(&0x41EDu16.to_be_bytes()); // S_IFDIR
    img[r_off + 4] = 3; // v3 dinode
    img[r_off + 5] = 1; // FMT_LOCAL
    img[r_off + 16..r_off + 20].copy_from_slice(&2u32.to_be_bytes());
    let sf = r_off + 176;
    img[sf] = 1; // count = 1
    img[sf + 1] = 0; // 4-byte ino
    img[sf + 2..sf + 6].copy_from_slice(&64u32.to_be_bytes()); // parent
    let fname = b"huge_nrext64.dat";
    img[sf + 6] = fname.len() as u8;
    img[sf + 9..sf + 9 + fname.len()].copy_from_slice(fname);
    img[sf + 9 + fname.len()] = 1; // ftype = regular file
    img[sf + 10 + fname.len()..sf + 14 + fname.len()].copy_from_slice(&65u32.to_be_bytes());

    // File dinode 65 (blk 8, slot 1) with XFS_DIFLAG2_NREXT64 (`1 << 4`):
    // Legacy offset 76..80 is ZERO (attr extents), real data extent count (2) is at offset 112..120!
    let f_off = 8 * bs + ino_sz;
    let payload_a = b"XFS_NREXT64_EXTENT_ZERO_DATA";
    let payload_b = b"XFS_NREXT64_EXTENT_ONE_DATA!";
    img[20 * bs..20 * bs + payload_a.len()].copy_from_slice(payload_a);
    img[25 * bs..25 * bs + payload_b.len()].copy_from_slice(payload_b);

    img[f_off..f_off + 2].copy_from_slice(&0x494Eu16.to_be_bytes());
    img[f_off + 2..f_off + 4].copy_from_slice(&0x81A4u16.to_be_bytes());
    img[f_off + 4] = 3; // v3 dinode
    img[f_off + 5] = 2; // FMT_EXTENTS
    img[f_off + 16..f_off + 20].copy_from_slice(&0u32.to_be_bytes()); // unlinked!
    img[f_off + 56..f_off + 64].copy_from_slice(&((bs + payload_b.len()) as i64).to_be_bytes());
    // Legacy di_nextents at 76..80 intentionally 0 (it's di_big_anextents under nrext64!).
    img[f_off + 76..f_off + 80].copy_from_slice(&0u32.to_be_bytes());
    // di_big_nextents at 112..120 = 2!
    img[f_off + 112..f_off + 120].copy_from_slice(&2u64.to_be_bytes());
    // di_flags2 at 120..128 = XFS_DIFLAG2_NREXT64 (1 << 4)
    img[f_off + 120..f_off + 128].copy_from_slice(&(1u64 << 4).to_be_bytes());

    // Encode two 128-bit bmbt_rec extents in data fork at +176:
    // rec 0: startoff=0, fsbno=20, count=1
    // rec 1: startoff=1, fsbno=25, count=1
    let write_bmbt = |dst: &mut [u8], startoff: u64, fsbno: u64, count: u64| {
        let hi: u64 = ((startoff & 0x003F_FFFF_FFFF_FFFF) << 9) | ((fsbno >> 43) & 0x1FF);
        let lo: u64 = ((fsbno & 0x7FF_FFFF_FFFF) << 21) | (count & 0x1F_FFFF);
        dst[0..8].copy_from_slice(&hi.to_be_bytes());
        dst[8..16].copy_from_slice(&lo.to_be_bytes());
    };
    write_bmbt(&mut img[f_off + 176..f_off + 192], 0, 20, 1);
    write_bmbt(&mut img[f_off + 192..f_off + 208], 1, 25, 1);

    let mem = MemorySource::new(img);
    let cancel = CancellationToken::new();
    let summary = scan_source_reader(
        &mem,
        512,
        &scan_cfg("xfs_nrext64.img", ScanMode::UnusedOnly),
        &cancel,
        |_| {},
        |_| {},
    )?;
    assert_eq!(summary.filesystem, "XFS");
    let cand = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("huge_nrext64.dat"))
        .expect("nrext64 file recovered");
    assert_eq!(cand.extents.len(), 2);
    assert_eq!(cand.extents[0].offset, (20 * bs) as u64);
    assert_eq!(cand.extents[1].offset, (25 * bs) as u64);

    Ok(())
}

// ---------------------------------------------------------------------------
// 5. LVM2 `thin-pool` & Windows Storage Spaces Tests
// ---------------------------------------------------------------------------

fn write_dm_btree_leaf(
    block: &mut [u8],
    blocknr: u64,
    max_entries: u32,
    value_size: u32,
    entries: &[(u64, &[u8])],
) {
    block[4..8].copy_from_slice(&2u32.to_le_bytes()); // LEAF_NODE
    block[8..16].copy_from_slice(&blocknr.to_le_bytes());
    block[16..20].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    block[20..24].copy_from_slice(&max_entries.to_le_bytes());
    block[24..28].copy_from_slice(&value_size.to_le_bytes());
    let keys_end = 32 + (max_entries as usize) * 8;
    for (i, &(k, v)) in entries.iter().enumerate() {
        block[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&k.to_le_bytes());
        let vs = value_size as usize;
        block[keys_end + i * vs..keys_end + i * vs + v.len()].copy_from_slice(v);
    }
}

#[test]
fn lvm2_thin_pool_and_windows_storage_spaces_layers() -> TestResult {
    // 1. LVM2 MDA parsing recognizes `thin-pool` and `thin` segments.
    let mda = r#"
vg0 {
    extent_size = 8192
    physical_volumes {
        pv0 {
            id = "abcdef-1234"
            pe_start = 2048
            pe_count = 100
        }
    }
    logical_volumes {
        pool0 {
            segment1 {
                start_extent = 0
                extent_count = 50
                type = "thin-pool"
                stripes = [ "pv0", 0 ]
            }
        }
        thin_vol {
            segment1 {
                start_extent = 0
                extent_count = 10
                type = "thin"
                stripes = [ "pv0", 0 ]
            }
        }
    }
}
"#;
    let vg = parse_lvm2_mda_ascii(mda)?;
    assert_eq!(
        vg.logical_volumes[0].segments[0].seg_type,
        Lvm2SegmentType::ThinPool
    );
    assert_eq!(
        vg.logical_volumes[1].segments[0].seg_type,
        Lvm2SegmentType::Thin
    );

    // 2. LVM2 `dm-thin` 2-level B-tree (`tmeta` -> `tdata`) with sparse unmapped block!
    let mbs = 4096usize;
    let chunk_sz = 64 * 1024usize;
    let mut tmeta = vec![0u8; 8 * mbs];
    tmeta[32..40].copy_from_slice(&DM_THIN_SUPERBLOCK_MAGIC.to_le_bytes());
    tmeta[40..44].copy_from_slice(&2u32.to_le_bytes()); // version 2
    tmeta[320..328].copy_from_slice(&1u64.to_le_bytes()); // data_mapping_root = blk 1
    tmeta[328..336].copy_from_slice(&3u64.to_le_bytes()); // device_details_root = blk 3
    tmeta[336..340].copy_from_slice(&((chunk_sz / 512) as u32).to_le_bytes()); // 64 KiB chunks
    tmeta[340..344].copy_from_slice(&8u32.to_le_bytes()); // 4 KiB metadata blocks

    // Block 1: top-level mapping: thin_dev_id 7 -> bottom tree blk 2
    let sub_root = 2u64.to_le_bytes();
    write_dm_btree_leaf(&mut tmeta[mbs..2 * mbs], 1, 16, 8, &[(7, &sub_root)]);

    // Block 2: bottom-level mapping for thin dev 7:
    // vblock 0 -> data_block 2, vblock 2 -> data_block 0 (vblock 1 is UNMAPPED sparse!)
    let m0 = (2u64 << 24).to_le_bytes();
    let m2 = (0u64 << 24).to_le_bytes();
    write_dm_btree_leaf(
        &mut tmeta[2 * mbs..3 * mbs],
        2,
        16,
        8,
        &[(0, &m0), (2, &m2)],
    );

    // Block 3: device details for thin dev 7
    let mut det = [0u8; 24];
    det[0..8].copy_from_slice(&2u64.to_le_bytes()); // 2 mapped blocks
    det[8..16].copy_from_slice(&42u64.to_le_bytes());
    write_dm_btree_leaf(&mut tmeta[3 * mbs..4 * mbs], 3, 16, 24, &[(7, &det)]);

    let mut tdata = vec![0u8; 4 * chunk_sz];
    tdata[2 * chunk_sz..2 * chunk_sz + 16].copy_from_slice(b"THIN_VBLOCK_ZERO");
    tdata[0..15].copy_from_slice(b"THIN_VBLOCK_TWO");

    let tmeta_arc: Arc<dyn ReadAt> = Arc::new(MemorySource::new(tmeta));
    let tdata_arc: Arc<dyn ReadAt> = Arc::new(MemorySource::new(tdata));
    let (_, devs) = list_dm_thin_devices(tmeta_arc.as_ref())?;
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0].device_id, 7);
    assert_eq!(devs[0].mapped_blocks, 2);

    let thin_reader = Lvm2ThinPoolReader::open(tmeta_arc, tdata_arc, 7, None)?;
    assert_eq!(thin_reader.mapped_chunk_count(), 2);
    let mut b0 = [0u8; 16];
    let mut b1 = [0xAAu8; 16];
    let mut b2 = [0u8; 15];
    thin_reader.read_exact_or_eof(0, &mut b0)?;
    thin_reader.read_exact_or_eof(chunk_sz as u64, &mut b1)?;
    thin_reader.read_exact_or_eof((2 * chunk_sz) as u64, &mut b2)?;
    assert_eq!(&b0, b"THIN_VBLOCK_ZERO");
    assert!(
        b1.iter().all(|&x| x == 0),
        "unmapped thin block must read as zeros"
    );
    assert_eq!(&b2, b"THIN_VBLOCK_TWO");

    // 3. Windows Storage Spaces (`SDBC`) Parity (3-col, 1 parity, 1 MISSING disk!) & Mirror failover!
    let slab_sz = 16 * 1024usize;
    let interleave = 4 * 1024usize;
    let logical_parity: Vec<u8> = (0..(2 * slab_sz))
        .map(|i| ((i.wrapping_mul(29) ^ 0x5A) & 0xFF) as u8)
        .collect();

    let meta_off = STORAGE_SPACES_DEFAULT_META_OFFSET as usize;
    let data_base = 0x10000usize;
    let mut p_disks = vec![vec![0u8; data_base + slab_sz]; 3];

    // Write SDBC Parity header onto disk 0 (and disk 1 so degraded disk 0 still works!)
    for disk in p_disks.iter_mut().take(2) {
        disk[meta_off..meta_off + 4].copy_from_slice(STORAGE_SPACES_SDBC_MAGIC);
        disk[meta_off + 4..meta_off + 8].copy_from_slice(&1u32.to_le_bytes()); // version
        disk[meta_off + 8..meta_off + 12].copy_from_slice(&2u32.to_le_bytes()); // Parity
        disk[meta_off + 12..meta_off + 16].copy_from_slice(&3u32.to_le_bytes()); // 3 columns
        disk[meta_off + 16..meta_off + 20].copy_from_slice(&1u32.to_le_bytes());
        disk[meta_off + 20..meta_off + 24].copy_from_slice(&1u32.to_le_bytes()); // 1 parity col
        disk[meta_off + 24..meta_off + 32].copy_from_slice(&(slab_sz as u64).to_le_bytes());
        disk[meta_off + 32..meta_off + 40].copy_from_slice(&(interleave as u64).to_le_bytes());
        disk[meta_off + 40..meta_off + 48]
            .copy_from_slice(&(logical_parity.len() as u64).to_le_bytes());
        disk[meta_off + 48..meta_off + 52].copy_from_slice(&3u32.to_le_bytes()); // 3 col records
        disk[meta_off + 64..meta_off + 74].copy_from_slice(b"ParityPool");

        for col in 0..3u32 {
            let r = meta_off + 128 + (col as usize) * 28;
            disk[r..r + 8].copy_from_slice(&0u64.to_le_bytes()); // logical slab 0
            disk[r + 8..r + 12].copy_from_slice(&col.to_le_bytes());
            disk[r + 12..r + 16].copy_from_slice(&0u32.to_le_bytes());
            disk[r + 16..r + 20].copy_from_slice(&col.to_le_bytes()); // disk_index == col
            disk[r + 20..r + 28].copy_from_slice(&(data_base as u64).to_le_bytes());
        }
    }

    // Populate 4 stripes of 4 KiB interleave across col 0 (data), col 1 (data), col 2 (XOR parity).
    for s in 0..(slab_sz / interleave) {
        let d0 = &logical_parity[(s * 2) * interleave..(s * 2 + 1) * interleave];
        let d1 = &logical_parity[(s * 2 + 1) * interleave..(s * 2 + 2) * interleave];
        let off = data_base + s * interleave;
        p_disks[0][off..off + interleave].copy_from_slice(d0);
        p_disks[1][off..off + interleave].copy_from_slice(d1);
        for i in 0..interleave {
            p_disks[2][off + i] = d0[i] ^ d1[i];
        }
    }

    // Drop disk 0 (missing data column!) and verify StorageSpacesReader reconstructs byte-for-byte!
    let ss_members: Vec<Option<Arc<dyn ReadAt>>> = vec![
        None,
        Some(Arc::new(MemorySource::new(p_disks[1].clone()))),
        Some(Arc::new(MemorySource::new(p_disks[2].clone()))),
    ];
    let ss_reader = StorageSpacesReader::open_auto(ss_members)?;
    assert_eq!(ss_reader.metadata().layout, StorageSpacesLayout::Parity);
    let mut got_ss = vec![0u8; logical_parity.len()];
    assert_eq!(
        ss_reader.read_exact_or_eof(0, &mut got_ss)?,
        logical_parity.len()
    );
    assert_eq!(got_ss, logical_parity);

    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Automated Blind RAID Solver Tests (Shuffled 3/4-Disk RAID-5 & RAID-6)
// ---------------------------------------------------------------------------

fn stripe_raid5(
    logical: &[u8],
    ncols: usize,
    chunk_size: usize,
    layout: VirtualRaidLayout,
) -> Vec<Vec<u8>> {
    let data_cols = ncols - 1;
    let stripe_bytes = data_cols * chunk_size;
    let num_stripes = logical.len().div_ceil(stripe_bytes);
    let mut disks = vec![vec![0u8; num_stripes * chunk_size]; ncols];

    for s in 0..num_stripes {
        let p_slot = match layout {
            VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::LeftAsymmetric => {
                (ncols - 1 + ncols - (s % ncols)) % ncols
            }
            VirtualRaidLayout::RightSymmetric | VirtualRaidLayout::RightAsymmetric => s % ncols,
            _ => (ncols - 1 + ncols - (s % ncols)) % ncols,
        };
        let mut d_slots = Vec::with_capacity(data_cols);
        match layout {
            VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::RightSymmetric => {
                for step in 1..=data_cols {
                    d_slots.push((p_slot + step) % ncols);
                }
            }
            _ => {
                for slot in 0..ncols {
                    if slot != p_slot {
                        d_slots.push(slot);
                    }
                }
            }
        }

        let mut parity = vec![0u8; chunk_size];
        for (d_idx, &slot) in d_slots.iter().enumerate() {
            let l_start = s * stripe_bytes + d_idx * chunk_size;
            let l_end = (l_start + chunk_size).min(logical.len());
            if l_start < logical.len() {
                let slice = &logical[l_start..l_end];
                disks[slot][s * chunk_size..s * chunk_size + slice.len()].copy_from_slice(slice);
                for (p, &b) in parity.iter_mut().zip(slice.iter()) {
                    *p ^= b;
                }
            }
        }
        disks[p_slot][s * chunk_size..(s + 1) * chunk_size].copy_from_slice(&parity);
    }

    disks
}

fn build_structured_logical_volume(total_bytes: usize) -> Vec<u8> {
    let mut vol = vec![0u8; total_bytes];
    // Valid NTFS VBR at offset 0 so FS superblock alignment fires strongly on true disk 0!
    vol[3..11].copy_from_slice(b"NTFS    ");
    vol[11..13].copy_from_slice(&512u16.to_le_bytes());
    vol[13] = 8;
    vol[510] = 0x55;
    vol[511] = 0xAA;

    // Distinct smooth streams spanning multiple 16K/64K chunk boundaries:
    // Regions of structured ASCII logs & distinct byte alphabets per multi-chunk band so ANY
    // wrong permutation or parity rotation breaks cross-chunk distribution & ASCII continuity!
    let bands = [
        b"2026-12-18 INFO broomie recovery audit log entry alpha-0001\n".as_slice(),
        b"012345678901234567890123456789012345678901234567890123456789".as_slice(),
        b"ZZZZYYYYXXXXWWWWVVVVUUUUTTTTSSSSRRRRQQQQPPPPOOOONNNNMMMMLLLL".as_slice(),
        b"{\"record\":\"telemetry\",\"seq\":42,\"status\":\"healthy\"}\n".as_slice(),
    ];
    let band_len = (total_bytes - 4096) / bands.len();
    for (idx, pattern) in bands.iter().enumerate() {
        let start = 4096 + idx * band_len;
        let end = (start + band_len).min(total_bytes);
        for (j, byte) in vol[start..end].iter_mut().enumerate() {
            *byte = pattern[j % pattern.len()];
        }
    }
    vol
}

#[test]
fn blind_raid_solver_recovers_shuffled_3disk_and_4disk_raid5_and_raid6() -> TestResult {
    // 1. Shuffled 3-disk RAID-5 (LeftSymmetric, 16 KiB chunks, wiped superblock!)
    let cs = 16 * 1024usize;
    let logical = build_structured_logical_volume(16 * cs);
    let true_disks = stripe_raid5(&logical, 3, cs, VirtualRaidLayout::LeftSymmetric);
    // Shuffle input order: input[0]=disk2, input[1]=disk0, input[2]=disk1 => true order is [1, 2, 0]!
    let shuffled: Vec<Arc<dyn ReadAt>> = vec![
        Arc::new(MemorySource::new(true_disks[2].clone())),
        Arc::new(MemorySource::new(true_disks[0].clone())),
        Arc::new(MemorySource::new(true_disks[1].clone())),
    ];
    let cfg = BlindRaidSolverConfig {
        chunk_sizes: vec![16 * 1024, 32 * 1024, 64 * 1024],
        data_offsets: vec![0],
        max_permutations: 720,
        max_probe_chunks: 16,
        top_k: 5,
        sector_size: 512,
    };
    let report = solve_blind_raid(&shuffled, &[], &cfg)?;
    let best = &report.candidates[0];
    assert_eq!(best.level, VirtualRaidLevel::Raid5, "top: {best:?}");
    assert_eq!(
        best.layout,
        VirtualRaidLayout::LeftSymmetric,
        "top: {best:?}"
    );
    assert_eq!(best.chunk_size_bytes, cs as u64, "top: {best:?}");
    assert_eq!(best.disk_order, vec![1, 2, 0], "top: {best:?}");
    assert_eq!(best.detected_filesystem.as_deref(), Some("NTFS"));
    assert!(best.parity_score > 0.99);
    assert!(best.raid_scan_command.contains("--level raid5"));

    // Verify re-assembling with the solver's #1 candidate reproduces `logical` byte-for-byte!
    let members: Vec<VirtualRaidMemberSpec> = best
        .disk_order
        .iter()
        .enumerate()
        .map(|(slot_index, _)| VirtualRaidMemberSpec {
            slot_index,
            path: None,
            data_offset_bytes: best.data_offset_bytes,
            member_size_bytes: None,
        })
        .collect();
    let ordered: Vec<Option<Arc<dyn ReadAt>>> = best
        .disk_order
        .iter()
        .map(|&i| Some(Arc::clone(&shuffled[i])))
        .collect();
    let vr = VirtualRaidReader::from_readers(
        VirtualRaidConfig {
            level: best.level,
            layout: best.layout,
            chunk_size_bytes: best.chunk_size_bytes,
            sector_size: 512,
            members,
            raid10_copies: 2,
            array_size_bytes: None,
        },
        ordered,
    )?;
    let mut back = vec![0u8; logical.len()];
    vr.read_exact_or_eof(0, &mut back)?;
    assert_eq!(back, logical);

    // 2. Shuffled 4-disk RAID-6 (LeftSymmetric, 16 KiB chunks, wiped superblock!)
    let r6_logical = build_structured_logical_volume(12 * cs);
    let num_stripes = 6usize;
    let mut r6_disks = vec![vec![0u8; num_stripes * cs]; 4];
    for s in 0..num_stripes {
        let p_slot = (2 + 4 - (s % 4)) % 4;
        let q_slot = (p_slot + 1) % 4;
        let d0_slot = (q_slot + 1) % 4;
        let d1_slot = (q_slot + 2) % 4;
        let d0 = &r6_logical[(s * 2) * cs..(s * 2 + 1) * cs];
        let d1 = &r6_logical[(s * 2 + 1) * cs..(s * 2 + 2) * cs];
        r6_disks[d0_slot][s * cs..(s + 1) * cs].copy_from_slice(d0);
        r6_disks[d1_slot][s * cs..(s + 1) * cs].copy_from_slice(d1);
        let mut p = vec![0u8; cs];
        let mut q = vec![0u8; cs];
        compute_raid6_pq_into(&[d0, d1], &mut p, &mut q)?;
        r6_disks[p_slot][s * cs..(s + 1) * cs].copy_from_slice(&p);
        r6_disks[q_slot][s * cs..(s + 1) * cs].copy_from_slice(&q);
    }
    // Shuffle 4 disks: input = [d3, d1, d0, d2] => true order = [2, 1, 3, 0]
    let r6_shuffled: Vec<Arc<dyn ReadAt>> = vec![
        Arc::new(MemorySource::new(r6_disks[3].clone())),
        Arc::new(MemorySource::new(r6_disks[1].clone())),
        Arc::new(MemorySource::new(r6_disks[0].clone())),
        Arc::new(MemorySource::new(r6_disks[2].clone())),
    ];
    let r6_report = solve_blind_raid(
        &r6_shuffled,
        &[],
        &BlindRaidSolverConfig {
            chunk_sizes: vec![16 * 1024, 32 * 1024],
            data_offsets: vec![0],
            max_permutations: 720,
            max_probe_chunks: 12,
            top_k: 5,
            sector_size: 512,
        },
    )?;
    let r6_best = &r6_report.candidates[0];
    assert_eq!(
        r6_best.level,
        VirtualRaidLevel::Raid6,
        "r6 top: {r6_best:?}"
    );
    assert_eq!(
        r6_best.layout,
        VirtualRaidLayout::LeftSymmetric,
        "r6 top: {r6_best:?}"
    );
    assert_eq!(r6_best.disk_order, vec![2, 1, 3, 0], "r6 top: {r6_best:?}");
    assert!(r6_best.parity_score > 0.99);

    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Portable `.bscan` Session Bundle Round-Trip, Key Exclusion & Tamper Tests
// ---------------------------------------------------------------------------

#[test]
fn bscan_roundtrip_determinism_key_redaction_and_blake3_tamper_rejection() -> TestResult {
    let ts = Utc.with_ymd_and_hms(2026, 12, 18, 3, 0, 0).unwrap();
    let summary = RecoveryScanSummary {
        source_path: std::path::PathBuf::from("unlocked://luks-secret-session-token-999"),
        source_kind: RecoverySourceKind::Image,
        filesystem: "ZFS".to_string(),
        mode: ScanMode::UnusedOnly,
        total_bytes: 1_048_576,
        bytes_scanned: 524_288,
        candidates: vec![RecoveryCandidate {
            id: 42,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "ZFS Metadata File".to_string(),
            category: MediaCategory::Document,
            extension: "pdf".to_string(),
            original_name: Some("report.pdf".to_string()),
            virtual_path: Some("<Deleted Root>/report.pdf".to_string()),
            offset: 65536,
            extents: vec![Extent {
                offset: 65536,
                length: 4096,
            }],
            size_bytes: 4096,
            validation: ValidationLevel::Heuristic,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps::default(),
            resident_data: None,
        }],
        virtual_tree: None,
        bad_ranges: vec![Extent {
            offset: 131072,
            length: 512,
        }],
        warnings: vec!["passphrase=SUPERSECRET must never leak".to_string()],
        cancelled: false,
    };

    let bundle = BscanSessionBundle::from_scan_summary("sess-portable-1", &summary, None, ts);
    let (bytes1, hash1, redacted1) = encode_bscan_bytes(&bundle)?;
    let (bytes2, hash2, redacted2) = encode_bscan_bytes(&bundle)?;
    assert!(redacted1 && redacted2);
    assert_eq!(bytes1, bytes2, ".bscan encoding must be byte-deterministic");
    assert_eq!(hash1, hash2);

    // Ensure no secret string leaked into compressed or decompressed bundle!
    let report = decode_bscan_bytes(&bytes1)?;
    assert_eq!(report.blake3_hex, hash1);
    assert!(!report.bundle.contains_decryption_keys);
    assert_eq!(report.bundle.source_path, "<redacted-unlocked-source>");
    assert!(
        !report
            .bundle
            .warnings
            .iter()
            .any(|w| w.contains("SUPERSECRET"))
    );
    assert_eq!(report.bundle.resume_offset, 524_288);
    assert_eq!(report.bundle.candidates.len(), 1);

    // Single-bit tamper rejection on BOTH header and compressed payload!
    let mut tampered_payload = bytes1.clone();
    let last = tampered_payload.len() - 1;
    tampered_payload[last] ^= 0x01;
    let err = decode_bscan_bytes(&tampered_payload).expect_err("tampered payload must fail BLAKE3");
    assert!(err.to_string().contains("BLAKE3"));

    let mut tampered_hdr = bytes1.clone();
    tampered_hdr[12] ^= 0x01;
    assert!(decode_bscan_bytes(&tampered_hdr).is_err());

    // File export/import with atomic 0o600 no-clobber writes!
    let tmp = TempDir::new()?;
    let out_file = tmp.path().join("nas_pause.bscan");
    let receipt = export_bscan_file(&bundle, &out_file)?;
    assert_eq!(receipt.blake3_hex, hash1);
    assert!(receipt.path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&receipt.path)?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            ".bscan file must be written with 0o600 permissions"
        );
    }

    let imported = import_bscan_file(&receipt.path)?;
    assert_eq!(imported.blake3_hex, hash1);
    assert_eq!(imported.bundle.session_id, "sess-portable-1");

    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Remote `ssh://` NAS Block-Stream Recovery & MockSshTransport Tests
// ---------------------------------------------------------------------------

struct MockSshNasTransport {
    images: HashMap<String, Vec<u8>>,
}

impl SshTransport for MockSshNasTransport {
    fn probe_remote_size(&self, spec: &SshSourceSpec) -> Result<u64, RecoveryError> {
        self.images
            .get(&spec.remote_path)
            .map(|v| v.len() as u64)
            .ok_or_else(|| RecoveryError::NotFound(spec.remote_path.clone()))
    }

    fn read_remote_sectors(
        &self,
        spec: &SshSourceSpec,
        sector_offset: u64,
        sector_count: u64,
    ) -> Result<Vec<u8>, RecoveryError> {
        // Also assert the generated dd command is strictly read-only and injection-free.
        let dd_cmd = build_readonly_dd_command(&spec.remote_path, sector_offset, sector_count)?;
        assert!(dd_cmd.starts_with("dd if=/"));
        assert!(!dd_cmd.contains("of="));

        let img = self
            .images
            .get(&spec.remote_path)
            .ok_or_else(|| RecoveryError::NotFound(spec.remote_path.clone()))?;
        let start = (sector_offset as usize).saturating_mul(512);
        if start >= img.len() {
            return Ok(Vec::new());
        }
        let end = start
            .saturating_add((sector_count as usize).saturating_mul(512))
            .min(img.len());
        Ok(img[start..end].to_vec())
    }
}

#[test]
fn remote_ssh_nas_hardening_mock_transport_scan_and_samedrive_guard() -> TestResult {
    // 1. Reject shell injection, path traversal, and invalid hosts/options!
    for bad in [
        "http://nas.local/dev/sda",
        "ssh://nas.local/dev/sda;rm -rf /",
        "ssh://nas.local/dev/$(id)",
        "ssh://nas.local/dev/../etc/shadow",
        "ssh://-oProxyCommand=evil/dev/sda",
        "ssh://user;id@nas.local/dev/sda",
        "ssh://nas.local/dev/sda|cat",
    ] {
        assert!(SshSourceSpec::parse(bad).is_err(), "must reject {bad}");
    }

    // 2. Verify hardened SSH argv flags.
    let spec = SshSourceSpec::parse("ssh://backup@nas.lan:2222/volume1/nas_disk.img")?
        .with_chunk_size(64 * 1024);
    let dd_cmd = build_readonly_dd_command(&spec.remote_path, 0, 8)?;
    assert_eq!(
        dd_cmd,
        "dd if=/volume1/nas_disk.img bs=512 skip=0 count=8 status=none"
    );
    let argv = build_hardened_ssh_args(&spec, &dd_cmd);
    assert!(
        argv.windows(2)
            .any(|w| w == ["-o", "StrictHostKeyChecking=yes"])
    );
    assert!(argv.windows(2).any(|w| w == ["-o", "BatchMode=yes"]));
    assert!(argv.windows(2).any(|w| w == ["-o", "ForwardAgent=no"]));
    assert!(argv.windows(2).any(|w| w == ["-p", "2222"]));

    // 3. Reject remote URI as extraction destination!
    assert!(
        validate_remote_export_destination(
            &spec,
            std::path::Path::new("ssh://nas.lan/tmp/out"),
            &[]
        )
        .is_err()
    );

    // 4. Hard-block SameDrive when scanning via loopback `ssh://localhost/...`!
    let tmp = TempDir::new()?;
    let local_img = tmp.path().join("loopback_src.img");
    std::fs::write(&local_img, vec![0u8; 4096])?;
    let local_dest = tmp.path().join("dest_same_drive");
    std::fs::create_dir_all(&local_dest)?;
    let local_uri = format!(
        "ssh://localhost/{}",
        local_img.to_string_lossy().trim_start_matches('/')
    );
    if let Ok(loop_spec) = SshSourceSpec::parse(&local_uri) {
        let same_res = validate_remote_export_destination(&loop_spec, &local_dest, &[]);
        assert!(
            matches!(same_res, Err(RecoveryError::SameDriveDestination { .. })),
            "loopback SSH export onto same drive must be blocked, got {same_res:?}"
        );
    }

    // 5. End-to-end MockSshTransport read-only scan + local extraction of a PNG carved over SSH!
    let mut nas_disk = vec![0u8; 64 * 1024];
    // Embed a valid minimal PNG at offset 4096 inside the remote NAS image.
    let mut png_bytes = Vec::new();
    let img_buf = image::RgbaImage::from_pixel(2, 2, image::Rgba([10, 20, 30, 255]));
    image::DynamicImage::ImageRgba8(img_buf).write_to(
        &mut std::io::Cursor::new(&mut png_bytes),
        image::ImageFormat::Png,
    )?;
    nas_disk[4096..4096 + png_bytes.len()].copy_from_slice(&png_bytes);

    let mut images = HashMap::new();
    images.insert("/volume1/nas_disk.img".to_string(), nas_disk);
    let transport = Arc::new(MockSshNasTransport { images });
    let ssh_reader = SshBlockReader::connect_with_transport(spec, transport)?;
    assert_eq!(ssh_reader.len()?, 64 * 1024);

    let cancel = CancellationToken::new();
    let scan = scan_source_reader(
        &ssh_reader,
        512,
        &scan_cfg(
            "ssh://backup@nas.lan:2222/volume1/nas_disk.img",
            ScanMode::FullRaw,
        ),
        &cancel,
        |_| {},
        |_| {},
    )?;
    let png_cand = scan
        .candidates
        .iter()
        .find(|c| c.extension == "png")
        .expect("PNG carved over MockSshTransport");

    let extract_dir = tmp.path().join("local_recovered");
    let exported = export_remote_candidates(
        &ssh_reader,
        std::slice::from_ref(png_cand),
        &extract_dir,
        ConflictPolicy::Rename,
        false,
        &[],
    )?;
    assert_eq!(exported.succeeded, 1);
    let dest_path = exported.items[0]
        .destination
        .as_ref()
        .expect("exported destination");
    let extracted_bytes = std::fs::read(dest_path)?;
    assert_eq!(extracted_bytes, png_bytes);

    Ok(())
}
