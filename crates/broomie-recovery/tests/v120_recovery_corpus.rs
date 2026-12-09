//! Comprehensive v1.2.0 Stage-D Deep Recovery Corpus & Immutability Test Suite.
//!
//! Covers all 8 Track E deep recovery capabilities using synthetic in-memory and temporary
//! disk fixtures, asserting strict `O_RDONLY` source immutability (SHA-256 unchanged before and
//! after recovery) and zero-panic resilience on malformed/truncated inputs.

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use broomie_platform::sha256_bytes;
use broomie_recovery::carver::{CarveOptions, carve_source_unaligned, carve_source_with_options};
use broomie_recovery::crypto_unlock::{
    aes_cbc_encrypt_in_place, aes_ccm_encrypt, aes_key_wrap, aes_xts_encrypt_sector, af_split,
    pbkdf2_hmac_sha256, pbkdf2_hmac_sha512, veracrypt_xts_crypt_header,
};
use broomie_recovery::drives::windows::{
    open_readonly_device_with_vss_fallback, parse_vss_cim_shadow_copies_json,
    parse_vss_shadow_copy_paths, parse_windows_drive_letter_path,
};
use broomie_recovery::fs_meta::apfs::{discover_apfs_checkpoints, scan_apfs};
use broomie_recovery::fs_meta::btrfs_meta::{
    decompress_btrfs_lzo_bounded, decompress_lzo1x_bounded, decompress_zstd_bounded, scan_btrfs,
    scan_btrfs_multi_device,
};
use broomie_recovery::fs_meta::exfat::scan_exfat;
use broomie_recovery::fs_meta::fat::scan_fat;
use broomie_recovery::fs_meta::ntfs::{
    WofCompressionAlgorithm, decompress_lznt1_bounded, decompress_wof_overlay,
    extract_ntfs_journal_timeline, parse_ntfs_logfile, parse_usn_journal_j, scan_ntfs,
};
use broomie_recovery::fs_meta::{FilesystemKind, FreeExtentMap};
use broomie_recovery::{
    ConflictPolicy, ExtendedContainerKind, Extent, Lvm2LogicalVolumeReader, MDADM_V12_MAGIC,
    MdadmSuperblockVersion, MemorySource, ReadAt, RecoveryError, RecoveryScanConfig,
    RecoverySourceKind, ScanCategories, ScanMode, SecretRecoveryKey, SourceFile, UnlockCredential,
    ValidationLevel, VirtualRaidLayout, VirtualRaidLevel, VirtualRaidReader, compute_raid6_pq_into,
    elephant_diffuser_decrypt_sector, elephant_diffuser_encrypt_sector, export_candidates,
    parse_lvm2_mda_ascii, parse_lvm2_pv_label, parse_mdadm_superblock_from_reader,
    parse_mdadm_v090_superblock, scan_source_reader, unlock_corestorage_in_ram,
    unlock_encrypted_source_in_ram, unlock_extended_container_in_ram, unlock_luks1_in_ram,
    unlock_veracrypt_in_ram,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

fn base_scan_config(name: &str, mode: ScanMode) -> RecoveryScanConfig {
    RecoveryScanConfig {
        source_path: name.into(),
        source_kind: RecoverySourceKind::Image,
        mode,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    }
}

fn sha256_file(path: &Path) -> Result<[u8; 32], Box<dyn Error>> {
    Ok(sha256_bytes(&fs::read(path)?))
}

// ===========================================================================
// 1. APFS Checkpoint History Traversal
// ===========================================================================

fn build_apfs_omap_leaf(blk: &mut [u8], oid: u64, xid: u64, paddr: u64) {
    let bs = blk.len();
    blk[24..28].copy_from_slice(&0x0002u32.to_le_bytes()); // OBJ_TYPE_BTREE
    blk[32..34].copy_from_slice(&0x0007u16.to_le_bytes()); // ROOT | LEAF | FIXED_KV
    blk[36..40].copy_from_slice(&1u32.to_le_bytes()); // nkeys = 1
    blk[42..44].copy_from_slice(&4u16.to_le_bytes()); // toc_len = 4
    let v_start = bs - 40 - 16;
    blk[56..58].copy_from_slice(&0u16.to_le_bytes());
    blk[58..60].copy_from_slice(&16u16.to_le_bytes());
    blk[60..68].copy_from_slice(&oid.to_le_bytes());
    blk[68..76].copy_from_slice(&xid.to_le_bytes());
    blk[v_start + 8..v_start + 16].copy_from_slice(&paddr.to_le_bytes());
}

fn build_apfs_fs_leaf(blk: &mut [u8], files: &[(u64, u64, &str, u64, u64)]) {
    let bs = blk.len();
    let mut recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for &(ino_id, priv_id, name, phys_blk, len) in files {
        let mut ino_k = [0u8; 8];
        ino_k.copy_from_slice(&((3u64 << 60) | ino_id).to_le_bytes());
        let name_bytes = name.as_bytes();
        let name_pad = (name_bytes.len() + 1 + 7) & !7;
        let mut ino_v = vec![0u8; 92 + 4 + 8 + name_pad + 16];
        ino_v[0..8].copy_from_slice(&2u64.to_le_bytes()); // parent = root (2)
        ino_v[8..16].copy_from_slice(&priv_id.to_le_bytes());
        ino_v[80..82].copy_from_slice(&0x81A4u16.to_le_bytes()); // S_IFREG
        ino_v[92..94].copy_from_slice(&2u16.to_le_bytes()); // 2 xfields
        ino_v[94..96].copy_from_slice(&((8 + name_pad + 16) as u16).to_le_bytes());
        ino_v[96] = 4; // INO_EXT_TYPE_NAME
        ino_v[98..100].copy_from_slice(&((name_bytes.len() + 1) as u16).to_le_bytes());
        ino_v[100] = 8; // INO_EXT_TYPE_DSTREAM
        ino_v[102..104].copy_from_slice(&16u16.to_le_bytes());
        let xf_data = 92 + 4 + 8;
        ino_v[xf_data..xf_data + name_bytes.len()].copy_from_slice(name_bytes);
        ino_v[xf_data + name_pad..xf_data + name_pad + 8].copy_from_slice(&len.to_le_bytes());
        recs.push((ino_k.to_vec(), ino_v));

        let mut ext_k = [0u8; 16];
        ext_k[0..8].copy_from_slice(&((8u64 << 60) | priv_id).to_le_bytes());
        let mut ext_v = [0u8; 24];
        ext_v[0..8].copy_from_slice(&len.to_le_bytes());
        ext_v[8..16].copy_from_slice(&phys_blk.to_le_bytes());
        recs.push((ext_k.to_vec(), ext_v.to_vec()));
    }

    blk[24..28].copy_from_slice(&0x0002u32.to_le_bytes());
    blk[32..34].copy_from_slice(&0x0003u16.to_le_bytes()); // ROOT | LEAF
    blk[36..40].copy_from_slice(&(recs.len() as u32).to_le_bytes());
    let toc_len = recs.len() * 8;
    blk[42..44].copy_from_slice(&(toc_len as u16).to_le_bytes());
    let key_base = 56 + toc_len;
    let mut kc = 0usize;
    let mut vc = 0usize;
    for (i, (k, v)) in recs.iter().enumerate() {
        blk[key_base + kc..key_base + kc + k.len()].copy_from_slice(k);
        vc += v.len();
        let vs = bs - 40 - vc;
        blk[vs..vs + v.len()].copy_from_slice(v);
        let t = 56 + i * 8;
        blk[t..t + 2].copy_from_slice(&(kc as u16).to_le_bytes());
        blk[t + 2..t + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
        blk[t + 4..t + 6].copy_from_slice(&(vc as u16).to_le_bytes());
        blk[t + 6..t + 8].copy_from_slice(&(v.len() as u16).to_le_bytes());
        kc += k.len();
    }
}

#[test]
fn v120_apfs_checkpoint_history_recovers_deleted_prior_transaction_file() -> TestResult {
    let bs = 4096usize;
    let blocks = 32usize;
    let mut disk = vec![0u8; blocks * bs];

    let write_nxsb = |blk: &mut [u8], xid: u64, omap_oid: u64, fs_oid: u64| {
        blk[16..24].copy_from_slice(&xid.to_le_bytes());
        blk[24..28].copy_from_slice(&0x0001u32.to_le_bytes());
        blk[32..36].copy_from_slice(b"NXSB");
        blk[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
        blk[40..48].copy_from_slice(&(blocks as u64).to_le_bytes());
        blk[104..108].copy_from_slice(&4u32.to_le_bytes()); // xp_desc_blocks = 4
        blk[112..120].copy_from_slice(&1u64.to_le_bytes()); // xp_desc_base = blk 1..5
        blk[160..168].copy_from_slice(&omap_oid.to_le_bytes());
        blk[184..188].copy_from_slice(&1u32.to_le_bytes());
        blk[188..196].copy_from_slice(&fs_oid.to_le_bytes());
    };

    // Head NXSB (xid=2) at blk 0: only `live.txt` exists in its FS tree (blk 12).
    write_nxsb(&mut disk[0..bs], 2, 5, 100);
    // Checkpoint descriptor ring blk 1..5:
    // - blk 1: historical NXSB (xid=1) with ephemeral container OMAP oid 777 & fs_oid 100
    // - blk 2: CHECKPOINT_MAP for xid=1 mapping ephemeral oid 777 -> paddr 13
    write_nxsb(&mut disk[bs..2 * bs], 1, 777, 100);
    disk[2 * bs + 16..2 * bs + 24].copy_from_slice(&1u64.to_le_bytes()); // xid=1
    disk[2 * bs + 24..2 * bs + 28].copy_from_slice(&0x000Cu32.to_le_bytes()); // CHECKPOINT_MAP
    disk[2 * bs + 36..2 * bs + 40].copy_from_slice(&1u32.to_le_bytes());
    disk[2 * bs + 40 + 24..2 * bs + 40 + 32].copy_from_slice(&777u64.to_le_bytes());
    disk[2 * bs + 40 + 32..2 * bs + 40 + 40].copy_from_slice(&13u64.to_le_bytes());

    // Head xid=2 OMAP/APSB/FS: blk 5->6 (100->7), APSB blk 7 (vol_omap=8, root=200), blk 8->9 (200->12)
    disk[5 * bs + 24..5 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
    disk[5 * bs + 48..5 * bs + 56].copy_from_slice(&6u64.to_le_bytes());
    build_apfs_omap_leaf(&mut disk[6 * bs..7 * bs], 100, 2, 7);
    disk[7 * bs + 24..7 * bs + 28].copy_from_slice(&0x000Du32.to_le_bytes());
    disk[7 * bs + 32..7 * bs + 36].copy_from_slice(b"APSB");
    disk[7 * bs + 120..7 * bs + 128].copy_from_slice(&8u64.to_le_bytes());
    disk[7 * bs + 128..7 * bs + 136].copy_from_slice(&200u64.to_le_bytes());
    disk[8 * bs + 24..8 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
    disk[8 * bs + 48..8 * bs + 56].copy_from_slice(&9u64.to_le_bytes());
    build_apfs_omap_leaf(&mut disk[9 * bs..10 * bs], 200, 2, 12);

    let live_payload = b"APFS-LIVE-FILE-XID2";
    disk[20 * bs..20 * bs + live_payload.len()].copy_from_slice(live_payload);
    build_apfs_fs_leaf(
        &mut disk[12 * bs..13 * bs],
        &[(16, 1016, "live.txt", 20, live_payload.len() as u64)],
    );

    // Historical xid=1 OMAP/APSB/FS: blk 13->14 (100->15), APSB blk 15 (vol_omap=16, root=200), blk 16->17 (200->18)
    disk[13 * bs + 24..13 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
    disk[13 * bs + 48..13 * bs + 56].copy_from_slice(&14u64.to_le_bytes());
    build_apfs_omap_leaf(&mut disk[14 * bs..15 * bs], 100, 1, 15);
    disk[15 * bs + 24..15 * bs + 28].copy_from_slice(&0x000Du32.to_le_bytes());
    disk[15 * bs + 32..15 * bs + 36].copy_from_slice(b"APSB");
    disk[15 * bs + 120..15 * bs + 128].copy_from_slice(&16u64.to_le_bytes());
    disk[15 * bs + 128..15 * bs + 136].copy_from_slice(&200u64.to_le_bytes());
    disk[16 * bs + 24..16 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
    disk[16 * bs + 48..16 * bs + 56].copy_from_slice(&17u64.to_le_bytes());
    build_apfs_omap_leaf(&mut disk[17 * bs..18 * bs], 200, 1, 18);

    let deleted_payload = b"%PDF-1.7\nAPFS-DELETED-IN-CHECKPOINT-XID1\n%%EOF\n";
    disk[21 * bs..21 * bs + deleted_payload.len()].copy_from_slice(deleted_payload);
    build_apfs_fs_leaf(
        &mut disk[18 * bs..19 * bs],
        &[
            (16, 1016, "live.txt", 20, live_payload.len() as u64),
            (
                17,
                1017,
                "deleted_prev.pdf",
                21,
                deleted_payload.len() as u64,
            ),
        ],
    );

    let tmp = TempDir::new()?;
    let img_path = tmp.path().join("apfs_cp.img");
    fs::write(&img_path, &disk)?;
    let before_sha = sha256_file(&img_path)?;

    let sf = SourceFile::open(&img_path)?;
    let cps = discover_apfs_checkpoints(&sf)?;
    assert_eq!(cps.len(), 1);
    assert_eq!(cps[0].xid, 1);

    let mut next_id = 1u64;
    let scan = scan_apfs(&sf, &mut next_id, &CancellationToken::new())?;
    let live_hits: Vec<_> = scan
        .candidates
        .iter()
        .filter(|c| c.original_name.as_deref() == Some("live.txt"))
        .collect();
    assert_eq!(
        live_hits.len(),
        1,
        "live file must not be duplicated across checkpoints"
    );
    let cp_del = scan
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("deleted_prev.pdf"))
        .ok_or("missing deleted file from historical APFS checkpoint xid=1")?;
    assert!(cp_del.kind.contains("xid 1"));

    let mut restored = vec![0u8; deleted_payload.len()];
    sf.read_exact_or_eof(cp_del.extents[0].offset, &mut restored)?;
    assert_eq!(&restored, deleted_payload);
    assert_eq!(sha256_file(&img_path)?, before_sha);
    Ok(())
}

// ===========================================================================
// 2. Btrfs LZO, ZSTD & Multi-Device Chunk Reconstruction (RAID0/10/5/6)
// ===========================================================================

fn encode_lzo1x_literal_and_match(literal: &[u8]) -> Vec<u8> {
    // Valid LZO1X-1 stream: initial literal run (>17 -> t = 17 + len) + EOF (`0x11, 0x00, 0x00`).
    assert!(literal.len() >= 4 && literal.len() <= 238);
    let mut out = Vec::with_capacity(literal.len() + 4);
    out.push((17 + literal.len()) as u8);
    out.extend_from_slice(literal);
    out.extend_from_slice(&[0x11, 0x00, 0x00]);
    out
}

fn encode_zstd_raw_and_rle_frame(raw_part: &[u8], rle_byte: u8, rle_len: usize) -> Vec<u8> {
    let total = raw_part.len() + rle_len;
    let mut out = Vec::new();
    // Magic
    out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
    // FHD: single_segment=1 (bit 5), fcs_flag=2 (4-byte FCS, bits 6..7 = 2 => 0xA0)
    out.push(0xA0);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    // Block 1: Raw (type=0), last=0
    let hdr1 = (raw_part.len() as u32) << 3;
    out.extend_from_slice(&hdr1.to_le_bytes()[..3]);
    out.extend_from_slice(raw_part);
    // Block 2: RLE (type=1), last=1
    let hdr2 = 1u32 | (1u32 << 1) | ((rle_len as u32) << 3);
    out.extend_from_slice(&hdr2.to_le_bytes()[..3]);
    out.push(rle_byte);
    out
}

fn btrfs_leaf(node: &mut [u8], items: &[(u64, u8, u64, &[u8])]) {
    node[0x30..0x38].copy_from_slice(&1u64.to_le_bytes());
    node[0x60..0x64].copy_from_slice(&(items.len() as u32).to_le_bytes());
    node[0x64] = 0;
    let mut tail = node.len();
    for (i, &(obj, typ, off, data)) in items.iter().enumerate() {
        tail -= data.len();
        node[tail..tail + data.len()].copy_from_slice(data);
        let h = 101 + i * 25;
        node[h..h + 8].copy_from_slice(&obj.to_le_bytes());
        node[h + 8] = typ;
        node[h + 9..h + 17].copy_from_slice(&off.to_le_bytes());
        node[h + 17..h + 21].copy_from_slice(&((tail - 101) as u32).to_le_bytes());
        node[h + 21..h + 25].copy_from_slice(&(data.len() as u32).to_le_bytes());
    }
}

#[test]
fn v120_btrfs_lzo_zstd_and_multidevice_raid5_degraded_reconstruction() -> TestResult {
    // 1. LZO1X + Btrfs page-framed LZO + ZSTD bounded decoders + cap checks
    let lzo_plain = b"BTRFS-LZO1X-BOUNDED-PAYLOAD-2026!";
    let lzo_raw = encode_lzo1x_literal_and_match(lzo_plain);
    assert_eq!(
        decompress_lzo1x_bounded(&lzo_raw, 1024).as_deref(),
        Some(lzo_plain.as_slice())
    );
    assert!(decompress_lzo1x_bounded(&lzo_raw, 8).is_none());

    let mut btrfs_lzo = Vec::new();
    let total_lzo_len = 8 + lzo_raw.len();
    btrfs_lzo.extend_from_slice(&(total_lzo_len as u32).to_le_bytes());
    btrfs_lzo.extend_from_slice(&(lzo_raw.len() as u32).to_le_bytes());
    btrfs_lzo.extend_from_slice(&lzo_raw);
    assert_eq!(
        decompress_btrfs_lzo_bounded(&btrfs_lzo, 4096, 1024).as_deref(),
        Some(lzo_plain.as_slice())
    );

    let zstd_raw_part = b"BTRFS-ZSTD-PREFIX-";
    let zstd_frame = encode_zstd_raw_and_rle_frame(zstd_raw_part, b'Z', 16);
    let mut zstd_expected = zstd_raw_part.to_vec();
    zstd_expected.resize(zstd_raw_part.len() + 16, b'Z');
    assert_eq!(
        decompress_zstd_bounded(&zstd_frame, 1024).as_deref(),
        Some(zstd_expected.as_slice())
    );
    assert!(decompress_zstd_bounded(&zstd_frame, 10).is_none());

    // 2. Single-image Btrfs scan with both LZO (regular) and ZSTD (inline) compressed files
    let mut disk = vec![0u8; 256 * 1024];
    disk[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
    disk[0x10050..0x10058].copy_from_slice(&0x12000u64.to_le_bytes());
    disk[0x10058..0x10060].copy_from_slice(&0x11000u64.to_le_bytes());
    let dl = disk.len() as u64;
    disk[0x10070..0x10078].copy_from_slice(&dl.to_le_bytes());
    disk[0x10090..0x10094].copy_from_slice(&4096u32.to_le_bytes());
    disk[0x10094..0x10098].copy_from_slice(&4096u32.to_le_bytes());
    let sys_off = 0x1032Busize;
    disk[sys_off..sys_off + 8].copy_from_slice(&256u64.to_le_bytes());
    disk[sys_off + 8] = 228;
    disk[sys_off + 9..sys_off + 17].copy_from_slice(&0x10000u64.to_le_bytes());
    disk[sys_off + 17..sys_off + 25].copy_from_slice(&0x20000u64.to_le_bytes());
    disk[sys_off + 17 + 44..sys_off + 17 + 46].copy_from_slice(&1u16.to_le_bytes());
    disk[sys_off + 17 + 56..sys_off + 17 + 64].copy_from_slice(&0x10000u64.to_le_bytes());
    disk[0x100A0..0x100A4].copy_from_slice(&97u32.to_le_bytes());

    btrfs_leaf(&mut disk[0x11000..0x12000], &[]);
    let mut fs_root = vec![0u8; 184];
    fs_root[168..176].copy_from_slice(&256u64.to_le_bytes());
    fs_root[176..184].copy_from_slice(&0x13000u64.to_le_bytes());
    btrfs_leaf(&mut disk[0x12000..0x13000], &[(5, 132, 0, &fs_root)]);

    disk[0x15000..0x15000 + btrfs_lzo.len()].copy_from_slice(&btrfs_lzo);
    let mut dir1 = vec![0u8; 30 + 7];
    dir1[0..8].copy_from_slice(&257u64.to_le_bytes());
    dir1[27..29].copy_from_slice(&7u16.to_le_bytes());
    dir1[29] = 1;
    dir1[30..37].copy_from_slice(b"lzo.txt");

    let mut dir2 = vec![0u8; 30 + 8];
    dir2[0..8].copy_from_slice(&258u64.to_le_bytes());
    dir2[27..29].copy_from_slice(&8u16.to_le_bytes());
    dir2[29] = 1;
    dir2[30..38].copy_from_slice(b"zstd.txt");

    let mut ino257 = vec![0u8; 160];
    ino257[16..24].copy_from_slice(&(lzo_plain.len() as u64).to_le_bytes());
    ino257[52..56].copy_from_slice(&0o100644u32.to_le_bytes());
    let mut ext257 = vec![0u8; 53];
    ext257[8..16].copy_from_slice(&(lzo_plain.len() as u64).to_le_bytes());
    ext257[16] = 2; // LZO
    ext257[20] = 1; // REG
    ext257[21..29].copy_from_slice(&0x15000u64.to_le_bytes());
    ext257[29..37].copy_from_slice(&(btrfs_lzo.len() as u64).to_le_bytes());
    ext257[45..53].copy_from_slice(&(lzo_plain.len() as u64).to_le_bytes());

    let mut ino258 = vec![0u8; 160];
    ino258[16..24].copy_from_slice(&(zstd_expected.len() as u64).to_le_bytes());
    ino258[52..56].copy_from_slice(&0o100644u32.to_le_bytes());
    let mut ext258 = vec![0u8; 21 + zstd_frame.len()];
    ext258[8..16].copy_from_slice(&(zstd_expected.len() as u64).to_le_bytes());
    ext258[16] = 3; // ZSTD
    ext258[20] = 0; // INLINE
    ext258[21..].copy_from_slice(&zstd_frame);

    btrfs_leaf(
        &mut disk[0x13000..0x14000],
        &[
            (256, 84, 1, &dir1),
            (256, 84, 2, &dir2),
            (257, 1, 0, &ino257),
            (257, 108, 0, &ext257),
            (258, 1, 0, &ino258),
            (258, 108, 0, &ext258),
        ],
    );

    let mut id = 1u64;
    let scan = scan_btrfs(&MemorySource::new(disk), &mut id, &CancellationToken::new())?;
    assert_eq!(scan.candidates.len(), 2);
    assert_eq!(
        scan.candidates[0].resident_data.as_deref(),
        Some(lzo_plain.as_slice())
    );
    assert_eq!(
        scan.candidates[1].resident_data.as_deref(),
        Some(zstd_expected.as_slice())
    );

    // 3. Multi-device Btrfs RAID5 (3 devices, 1 missing/degraded!) parity reconstruction
    let mut devs = vec![vec![0u8; 256 * 1024]; 3];
    // Put superblock on devid=1 (devs[0]) with sys_chunk_array pointing 0x10000->0x10000 on devid=1,
    // and Chunk Tree containing a 3-stripe RAID5 chunk at logical 0x100000 (stripe_len=4096) at
    // physical 0x20000 on devids 1, 2, 3!
    devs[0][0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
    devs[0][0x10050..0x10058].copy_from_slice(&0x12000u64.to_le_bytes());
    devs[0][0x10058..0x10060].copy_from_slice(&0x11000u64.to_le_bytes());
    devs[0][0x10070..0x10078].copy_from_slice(&(256 * 1024u64).to_le_bytes());
    devs[0][0x10090..0x10094].copy_from_slice(&4096u32.to_le_bytes());
    devs[0][0x10094..0x10098].copy_from_slice(&4096u32.to_le_bytes());
    devs[0][0x100C9..0x100D1].copy_from_slice(&1u64.to_le_bytes()); // sb_devid = 1
    devs[0][sys_off..sys_off + 8].copy_from_slice(&256u64.to_le_bytes());
    devs[0][sys_off + 8] = 228;
    devs[0][sys_off + 9..sys_off + 17].copy_from_slice(&0x10000u64.to_le_bytes());
    devs[0][sys_off + 17..sys_off + 25].copy_from_slice(&0x20000u64.to_le_bytes());
    devs[0][sys_off + 17 + 44..sys_off + 17 + 46].copy_from_slice(&1u16.to_le_bytes());
    devs[0][sys_off + 17 + 48..sys_off + 17 + 56].copy_from_slice(&1u64.to_le_bytes());
    devs[0][sys_off + 17 + 56..sys_off + 17 + 64].copy_from_slice(&0x10000u64.to_le_bytes());
    devs[0][0x100A0..0x100A4].copy_from_slice(&97u32.to_le_bytes());

    let mut r5_chunk = vec![0u8; 48 + 3 * 32];
    r5_chunk[0..8].copy_from_slice(&0x20000u64.to_le_bytes());
    r5_chunk[16..24].copy_from_slice(&4096u64.to_le_bytes()); // stripe_len
    r5_chunk[24..32].copy_from_slice(&(1u64 << 8).to_le_bytes()); // BTRFS_BG_RAID5
    r5_chunk[44..46].copy_from_slice(&3u16.to_le_bytes());
    for s in 0..3 {
        let off = 48 + s * 32;
        r5_chunk[off..off + 8].copy_from_slice(&((s + 1) as u64).to_le_bytes());
        r5_chunk[off + 8..off + 16].copy_from_slice(&0x20000u64.to_le_bytes());
    }
    btrfs_leaf(
        &mut devs[0][0x11000..0x12000],
        &[(256, 228, 0x100000, &r5_chunk)],
    );
    btrfs_leaf(&mut devs[0][0x12000..0x13000], &[(5, 132, 0, &fs_root)]);

    // 8192-byte file spanning stripe 0 (dev 1) and stripe 1 (dev 2), parity on dev 3!
    let r5_file: Vec<u8> = (0..8192).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    devs[0][0x20000..0x21000].copy_from_slice(&r5_file[..4096]);
    devs[1][0x20000..0x21000].copy_from_slice(&r5_file[4096..8192]);
    for i in 0..4096 {
        devs[2][0x20000 + i] = r5_file[i] ^ r5_file[4096 + i];
    }

    let mut r5_dir = vec![0u8; 30 + 9];
    r5_dir[0..8].copy_from_slice(&259u64.to_le_bytes());
    r5_dir[27..29].copy_from_slice(&9u16.to_le_bytes());
    r5_dir[29] = 1;
    r5_dir[30..39].copy_from_slice(b"raid5.bin");
    let mut r5_ino = vec![0u8; 160];
    r5_ino[16..24].copy_from_slice(&8192u64.to_le_bytes());
    r5_ino[52..56].copy_from_slice(&0o100644u32.to_le_bytes());
    let mut r5_ext = vec![0u8; 53];
    r5_ext[8..16].copy_from_slice(&8192u64.to_le_bytes());
    r5_ext[20] = 1;
    r5_ext[21..29].copy_from_slice(&0x100000u64.to_le_bytes());
    r5_ext[29..37].copy_from_slice(&8192u64.to_le_bytes());
    r5_ext[45..53].copy_from_slice(&8192u64.to_le_bytes());
    btrfs_leaf(
        &mut devs[0][0x13000..0x14000],
        &[
            (256, 84, 1, &r5_dir),
            (259, 1, 0, &r5_ino),
            (259, 108, 0, &r5_ext),
        ],
    );

    // Drop device 2 (devid=2)! Degraded RAID5 XOR rebuild must reconstruct `r5_file` identically!
    let present_devs: Vec<(u64, Arc<dyn ReadAt>)> = vec![
        (1, Arc::new(MemorySource::new(devs[0].clone()))),
        (3, Arc::new(MemorySource::new(devs[2].clone()))),
    ];
    let mut md_id = 1u64;
    let md_scan = scan_btrfs_multi_device(&present_devs, &mut md_id, &CancellationToken::new())?;
    assert_eq!(md_scan.candidates.len(), 1);
    assert_eq!(
        md_scan.candidates[0].resident_data.as_deref(),
        Some(r5_file.as_slice())
    );
    Ok(())
}

// ===========================================================================
// 3. NTFS Deep Metadata: LZNT1, WOF, ADS, $ATTRIBUTE_LIST, $UsnJrnl, $LogFile
// ===========================================================================

fn write_ntfs_mft_header(rec: &mut [u8], base_frn: u64, in_use: bool) {
    rec.fill(0);
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes());
    rec[6..8].copy_from_slice(&3u16.to_le_bytes());
    rec[20..22].copy_from_slice(&56u16.to_le_bytes());
    rec[22..24].copy_from_slice(&(u16::from(in_use)).to_le_bytes());
    rec[32..40].copy_from_slice(&base_frn.to_le_bytes());
    rec[48..50].copy_from_slice(&1u16.to_le_bytes());
    rec[510..512].copy_from_slice(&1u16.to_le_bytes());
    rec[1022..1024].copy_from_slice(&1u16.to_le_bytes());
}

fn append_resident_attr(
    rec: &mut [u8],
    pos: &mut usize,
    attr_type: u32,
    name: Option<&str>,
    flags: u16,
    val: &[u8],
) {
    let name_u16: Vec<u16> = name.map(|n| n.encode_utf16().collect()).unwrap_or_default();
    let name_off = 24usize;
    let val_off = (name_off + name_u16.len() * 2 + 7) & !7;
    let attr_len = (val_off + val.len() + 7) & !7;
    rec[*pos..*pos + 4].copy_from_slice(&attr_type.to_le_bytes());
    rec[*pos + 4..*pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
    rec[*pos + 8] = 0; // resident
    rec[*pos + 9] = name_u16.len() as u8;
    rec[*pos + 10..*pos + 12].copy_from_slice(&(name_off as u16).to_le_bytes());
    rec[*pos + 12..*pos + 14].copy_from_slice(&flags.to_le_bytes());
    rec[*pos + 16..*pos + 20].copy_from_slice(&(val.len() as u32).to_le_bytes());
    rec[*pos + 20..*pos + 22].copy_from_slice(&(val_off as u16).to_le_bytes());
    for (i, u) in name_u16.iter().enumerate() {
        rec[*pos + name_off + i * 2..*pos + name_off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    rec[*pos + val_off..*pos + val_off + val.len()].copy_from_slice(val);
    *pos += attr_len;
}

fn append_nonresident_attr(
    rec: &mut [u8],
    pos: &mut usize,
    attr_type: u32,
    name: Option<&str>,
    flags: u16,
    real_size: u64,
    runs: &[u8],
) {
    let name_u16: Vec<u16> = name.map(|n| n.encode_utf16().collect()).unwrap_or_default();
    let name_off = 64usize;
    let run_off = (name_off + name_u16.len() * 2 + 7) & !7;
    let attr_len = (run_off + runs.len() + 7) & !7;
    rec[*pos..*pos + 4].copy_from_slice(&attr_type.to_le_bytes());
    rec[*pos + 4..*pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
    rec[*pos + 8] = 1; // non-resident
    rec[*pos + 9] = name_u16.len() as u8;
    rec[*pos + 10..*pos + 12].copy_from_slice(&(name_off as u16).to_le_bytes());
    rec[*pos + 12..*pos + 14].copy_from_slice(&flags.to_le_bytes());
    rec[*pos + 32..*pos + 34].copy_from_slice(&(run_off as u16).to_le_bytes());
    rec[*pos + 34] = 4; // compression unit = 16 clusters
    rec[*pos + 48..*pos + 56].copy_from_slice(&real_size.to_le_bytes());
    for (i, u) in name_u16.iter().enumerate() {
        rec[*pos + name_off + i * 2..*pos + name_off + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    rec[*pos + run_off..*pos + run_off + runs.len()].copy_from_slice(runs);
    *pos += attr_len;
}

fn make_fn_val(parent_frn: u64, name: &str) -> Vec<u8> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    let mut val = vec![0u8; 66 + u16s.len() * 2];
    val[0..8].copy_from_slice(&parent_frn.to_le_bytes());
    val[64] = u16s.len() as u8;
    val[65] = 1;
    for (i, u) in u16s.iter().enumerate() {
        val[66 + i * 2..68 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    val
}

#[test]
fn v120_ntfs_lznt1_wof_ads_attribute_list_usnjrnl_and_logfile() -> TestResult {
    // 1. Direct LZNT1 unit check (literals + back-reference)
    // "ABCDABCDABCD" -> 4 literals "ABCD" + back-ref (disp=4 -> (3)<<12 | (8-3) = 0x3005)
    let mut lznt1_stream = Vec::new();
    let payload_hdr = 0xB000u16 | (7 - 1); // compressed chunk of 7 bytes
    lznt1_stream.extend_from_slice(&payload_hdr.to_le_bytes());
    lznt1_stream.push(0b0001_0000); // bit 4 = back-ref after 4 literals
    lznt1_stream.extend_from_slice(b"ABCD");
    lznt1_stream.extend_from_slice(&0x3005u16.to_le_bytes());
    lznt1_stream.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        decompress_lznt1_bounded(&lznt1_stream, 1024).as_deref(),
        Some(b"ABCDABCDABCD".as_slice())
    );

    // 2. WOF overlay check (raw stored chunk fallback inside WofCompressedData)
    let wof_plain = b"WOF-OVERLAY-RECOVERED-DATA";
    assert_eq!(
        decompress_wof_overlay(
            wof_plain,
            wof_plain.len() as u64,
            WofCompressionAlgorithm::Xpress4k
        )
        .as_deref(),
        Some(wof_plain.as_slice())
    );

    // 3. Full NTFS image with:
    //    - Record 2: $LogFile (RSTR + RCRD)
    //    - Record 10: Deleted file `lznt.txt` (LZNT1 non-resident) + ADS `lznt.txt:secret`
    //    - Record 11: Deleted file `wof.bin` ($REPARSE_POINT WOF + `WofCompressedData` ADS)
    //    - Record 12: Deleted file `split.bin` using `$ATTRIBUTE_LIST` chasing extension record 13
    //    - Record 14: `$UsnJrnl` with `$J` ADS containing V2 & V3 deletion records
    let mut disk = vec![0u8; 256 * 1024];
    disk[3..11].copy_from_slice(b"NTFS    ");
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 8; // 4096B cluster
    disk[40..48].copy_from_slice(&512u64.to_le_bytes());
    disk[48..56].copy_from_slice(&4u64.to_le_bytes()); // MFT at cluster 4 (0x4000)
    disk[64] = (-10i8) as u8;

    let mft_off = 4 * 4096;
    // Record 0 ($MFT): 32 clusters @ LCN 4
    write_ntfs_mft_header(&mut disk[mft_off..mft_off + 1024], 0, true);
    let mut p = 56;
    append_nonresident_attr(
        &mut disk[mft_off..mft_off + 1024],
        &mut p,
        0x80,
        None,
        0,
        32 * 1024,
        &[0x11, 8, 4, 0],
    );
    disk[mft_off + p..mft_off + p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Record 2 ($LogFile): at cluster 20 (offset 20*4096), 8192 bytes (RSTR + RCRD)
    let lf_off = 20 * 4096;
    disk[lf_off..lf_off + 4].copy_from_slice(b"RSTR");
    disk[lf_off + 24..lf_off + 26].copy_from_slice(&64u16.to_le_bytes());
    disk[lf_off + 64..lf_off + 72].copy_from_slice(&0x1122_3344u64.to_le_bytes());
    disk[lf_off + 4096..lf_off + 4100].copy_from_slice(b"RCRD");
    disk[lf_off + 4096 + 8..lf_off + 4096 + 16].copy_from_slice(&0x5566_7788u64.to_le_bytes());
    let r2 = &mut disk[mft_off + 2 * 1024..mft_off + 3 * 1024];
    write_ntfs_mft_header(r2, 0, true);
    let mut p = 56;
    append_resident_attr(r2, &mut p, 0x30, None, 0, &make_fn_val(5, "$LogFile"));
    append_nonresident_attr(r2, &mut p, 0x80, None, 0, 8192, &[0x11, 2, 20, 0]);
    r2[p..p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Record 10: LZNT1 file at cluster 22 + ADS `secret`
    disk[22 * 4096..22 * 4096 + lznt1_stream.len()].copy_from_slice(&lznt1_stream);
    let r10 = &mut disk[mft_off + 10 * 1024..mft_off + 11 * 1024];
    write_ntfs_mft_header(r10, 0, false);
    let mut p = 56;
    append_resident_attr(r10, &mut p, 0x30, None, 0, &make_fn_val(5, "lznt.txt"));
    append_nonresident_attr(r10, &mut p, 0x80, None, 0x0001, 12, &[0x11, 1, 22, 0]);
    append_resident_attr(r10, &mut p, 0x80, Some("secret"), 0, b"ADS-SECRET-STREAM");
    r10[p..p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Record 11: WOF reparse point + `WofCompressedData`
    let mut rp = vec![0u8; 24];
    rp[0..4].copy_from_slice(&0x8000_0017u32.to_le_bytes());
    rp[20..24].copy_from_slice(&0u32.to_le_bytes()); // XPRESS4K
    let r11 = &mut disk[mft_off + 11 * 1024..mft_off + 12 * 1024];
    write_ntfs_mft_header(r11, 0, false);
    let mut p = 56;
    append_resident_attr(r11, &mut p, 0x30, None, 0, &make_fn_val(5, "wof.bin"));
    append_nonresident_attr(
        r11,
        &mut p,
        0x80,
        None,
        0,
        wof_plain.len() as u64,
        &[0x01, 1, 0],
    );
    append_resident_attr(r11, &mut p, 0x80, Some("WofCompressedData"), 0, wof_plain);
    append_resident_attr(r11, &mut p, 0xC0, None, 0, &rp);
    r11[p..p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Record 12 + Extension Record 13 via $ATTRIBUTE_LIST (0x20)
    let split_payload = b"EXTERNAL-ATTR-LIST-PAYLOAD";
    disk[24 * 4096..24 * 4096 + split_payload.len()].copy_from_slice(split_payload);
    let mut al = vec![0u8; 32];
    al[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    al[4..6].copy_from_slice(&32u16.to_le_bytes());
    al[16..24].copy_from_slice(&13u64.to_le_bytes()); // ext_frn = 13
    let r12 = &mut disk[mft_off + 12 * 1024..mft_off + 13 * 1024];
    write_ntfs_mft_header(r12, 0, false);
    let mut p = 56;
    append_resident_attr(r12, &mut p, 0x30, None, 0, &make_fn_val(5, "split.bin"));
    append_resident_attr(r12, &mut p, 0x20, None, 0, &al);
    r12[p..p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    let r13 = &mut disk[mft_off + 13 * 1024..mft_off + 14 * 1024];
    write_ntfs_mft_header(r13, 12, false); // base_frn = 12
    let mut p = 56;
    append_nonresident_attr(
        r13,
        &mut p,
        0x80,
        None,
        0,
        split_payload.len() as u64,
        &[0x11, 1, 24, 0],
    );
    r13[p..p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Record 14: $UsnJrnl with $J ADS (USN_RECORD_V2 + USN_RECORD_V3)
    let mut j_bytes = vec![0u8; 16]; // leading 16 zero sparse bytes
    let name_v2: Vec<u16> = "gone_v2.txt".encode_utf16().collect();
    let rec_v2_len = (60 + name_v2.len() * 2 + 7) & !7;
    let mut rec_v2 = vec![0u8; rec_v2_len];
    rec_v2[0..4].copy_from_slice(&(rec_v2_len as u32).to_le_bytes());
    rec_v2[4..6].copy_from_slice(&2u16.to_le_bytes()); // V2
    rec_v2[8..16].copy_from_slice(&10u64.to_le_bytes());
    rec_v2[16..24].copy_from_slice(&5u64.to_le_bytes());
    rec_v2[24..32].copy_from_slice(&1001u64.to_le_bytes()); // USN
    rec_v2[40..44].copy_from_slice(&0x8000_0200u32.to_le_bytes()); // CLOSE | FILE_DELETE
    rec_v2[56..58].copy_from_slice(&((name_v2.len() * 2) as u16).to_le_bytes());
    rec_v2[58..60].copy_from_slice(&60u16.to_le_bytes());
    for (i, u) in name_v2.iter().enumerate() {
        rec_v2[60 + i * 2..62 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    j_bytes.extend_from_slice(&rec_v2);

    let name_v3: Vec<u16> = "gone_v3.bin".encode_utf16().collect();
    let rec_v3_len = (76 + name_v3.len() * 2 + 7) & !7;
    let mut rec_v3 = vec![0u8; rec_v3_len];
    rec_v3[0..4].copy_from_slice(&(rec_v3_len as u32).to_le_bytes());
    rec_v3[4..6].copy_from_slice(&3u16.to_le_bytes()); // V3
    rec_v3[8..16].copy_from_slice(&12u64.to_le_bytes());
    rec_v3[24..32].copy_from_slice(&5u64.to_le_bytes());
    rec_v3[40..48].copy_from_slice(&1002u64.to_le_bytes());
    rec_v3[56..60].copy_from_slice(&0x0000_0200u32.to_le_bytes()); // FILE_DELETE
    rec_v3[72..74].copy_from_slice(&((name_v3.len() * 2) as u16).to_le_bytes());
    rec_v3[74..76].copy_from_slice(&76u16.to_le_bytes());
    for (i, u) in name_v3.iter().enumerate() {
        rec_v3[76 + i * 2..78 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    j_bytes.extend_from_slice(&rec_v3);
    disk[26 * 4096..26 * 4096 + j_bytes.len()].copy_from_slice(&j_bytes);
    let r14 = &mut disk[mft_off + 14 * 1024..mft_off + 15 * 1024];
    write_ntfs_mft_header(r14, 0, true);
    let mut p = 56;
    append_resident_attr(r14, &mut p, 0x30, None, 0, &make_fn_val(5, "$UsnJrnl"));
    append_nonresident_attr(
        r14,
        &mut p,
        0x80,
        Some("$J"),
        0,
        j_bytes.len() as u64,
        &[0x11, 1, 26, 0],
    );
    r14[p..p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    let mem = MemorySource::new(disk);
    let mut id = 1u64;
    let scan = scan_ntfs(&mem, &mut id, true, &CancellationToken::new())?;

    let lznt = scan
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("lznt.txt"))
        .ok_or("missing lznt.txt")?;
    assert_eq!(
        lznt.resident_data.as_deref(),
        Some(b"ABCDABCDABCD".as_slice())
    );

    let ads = scan
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("lznt.txt:secret"))
        .ok_or("missing lznt.txt:secret ADS")?;
    assert_eq!(
        ads.resident_data.as_deref(),
        Some(b"ADS-SECRET-STREAM".as_slice())
    );

    let wof = scan
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("wof.bin"))
        .ok_or("missing wof.bin")?;
    assert_eq!(wof.resident_data.as_deref(), Some(wof_plain.as_slice()));

    let split = scan
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("split.bin"))
        .ok_or("missing split.bin from $ATTRIBUTE_LIST")?;
    assert_eq!(split.extents.len(), 1);
    assert_eq!(split.extents[0].offset, 24 * 4096);
    assert!(
        !scan
            .candidates
            .iter()
            .any(|c| c.original_name.as_deref() == Some("mft_record_13.bin")),
        "extension record 13 must not emit standalone duplicate"
    );

    let timeline = extract_ntfs_journal_timeline(&mem)?;
    assert_eq!(timeline.usn_records.len(), 2);
    assert_eq!(timeline.usn_records[0].file_name, "gone_v2.txt");
    assert!(timeline.usn_records[0].is_deletion);
    assert_eq!(timeline.usn_records[1].file_name, "gone_v3.bin");
    assert!(timeline.usn_records[1].is_deletion);
    let lf = timeline.logfile.ok_or("missing $LogFile summary")?;
    assert_eq!(lf.rstr_lsn, Some(0x1122_3344));
    assert_eq!(lf.rcrd_count, 1);
    assert_eq!(lf.last_lsns, vec![0x5566_7788]);

    // Direct parser smoke checks
    assert_eq!(parse_usn_journal_j(&j_bytes).len(), 2);
    assert_eq!(parse_ntfs_logfile(&[]).rcrd_count, 0);
    Ok(())
}

// ===========================================================================
// 4. Header-Verified FAT32 & exFAT Cluster Chains
// ===========================================================================

#[test]
fn v120_fat_and_exfat_header_verified_continuation_skips_foreign_clusters() -> TestResult {
    // 1. FAT32: 512B clusters. Deleted `photo.jpg` (1024B = 2 clusters) starts at cluster 3 (FAT=0).
    //    Cluster 4 has a foreign `%PDF-1.7` header; Cluster 5 has the real JPEG continuation + FF D9!
    let mut fat_disk = vec![0u8; 32 * 512];
    fat_disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    fat_disk[13] = 1;
    fat_disk[14..16].copy_from_slice(&4u16.to_le_bytes());
    fat_disk[16] = 1;
    fat_disk[32..36].copy_from_slice(&32u32.to_le_bytes());
    fat_disk[36..40].copy_from_slice(&4u32.to_le_bytes());
    fat_disk[44..48].copy_from_slice(&2u32.to_le_bytes());
    fat_disk[510] = 0x55;
    fat_disk[511] = 0xAA;
    let fat_off = 4 * 512;
    fat_disk[fat_off + 8..fat_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    let data_off = 8 * 512; // cluster 2 = root dir
    let root = &mut fat_disk[data_off..data_off + 32];
    root[0..11].copy_from_slice(b"\xE5HOTO   JPG");
    root[11] = 0x20;
    root[26..28].copy_from_slice(&3u16.to_le_bytes());
    root[28..32].copy_from_slice(&1024u32.to_le_bytes());

    let mut jpg_part1 = vec![0xAAu8; 512];
    jpg_part1[..4].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]);
    let mut jpg_part2 = vec![0xBBu8; 512];
    jpg_part2[510..512].copy_from_slice(&[0xFF, 0xD9]);
    let c3 = data_off + 512;
    let c4 = data_off + 2 * 512;
    let c5 = data_off + 3 * 512;
    fat_disk[c3..c3 + 512].copy_from_slice(&jpg_part1);
    fat_disk[c4..c4 + 8].copy_from_slice(b"%PDF-1.7"); // foreign header in cluster 4!
    fat_disk[c5..c5 + 512].copy_from_slice(&jpg_part2);

    let mut fid = 1u64;
    let fat_scan = scan_fat(
        &MemorySource::new(fat_disk),
        FilesystemKind::Fat32,
        &mut fid,
        &CancellationToken::new(),
    )?;
    assert_eq!(fat_scan.candidates.len(), 1);
    assert_eq!(
        fat_scan.candidates[0].validation,
        ValidationLevel::Validated
    );
    assert_eq!(fat_scan.candidates[0].extents.len(), 2);
    assert_eq!(fat_scan.candidates[0].extents[0].offset, c3 as u64);
    assert_eq!(fat_scan.candidates[0].extents[1].offset, c5 as u64);

    // 2. exFAT: same test with deleted `doc.pdf` (1024B = 2 clusters) starting at cluster 4,
    //    skipping foreign `\x89PNG` cluster 5 to recover continuation + `%%EOF` in cluster 6!
    let mut ex = vec![0u8; 32 * 512];
    ex[3..11].copy_from_slice(b"EXFAT   ");
    ex[80..84].copy_from_slice(&4u32.to_le_bytes());
    ex[84..88].copy_from_slice(&4u32.to_le_bytes());
    ex[88..92].copy_from_slice(&8u32.to_le_bytes());
    ex[92..96].copy_from_slice(&24u32.to_le_bytes());
    ex[96..100].copy_from_slice(&3u32.to_le_bytes());
    ex[108] = 9;
    ex[109] = 0;
    let heap = 8 * 512;
    ex[heap] = 0x03; // bitmap cluster 2
    let r_off = heap + 512;
    ex[r_off] = 0x81;
    ex[r_off + 20..r_off + 24].copy_from_slice(&2u32.to_le_bytes());
    ex[r_off + 24..r_off + 32].copy_from_slice(&4u64.to_le_bytes());
    let f_off = r_off + 32;
    ex[f_off] = 0x05;
    ex[f_off + 1] = 2;
    let s_off = f_off + 32;
    ex[s_off] = 0x40;
    ex[s_off + 1] = 0x00; // FAT chain zeroed (NoFatChain = 0)
    ex[s_off + 3] = 7; // "doc.pdf"
    ex[s_off + 20..s_off + 24].copy_from_slice(&4u32.to_le_bytes());
    ex[s_off + 24..s_off + 32].copy_from_slice(&1024u64.to_le_bytes());
    let n_off = s_off + 32;
    ex[n_off] = 0x41;
    for (i, u) in "doc.pdf".encode_utf16().enumerate() {
        ex[n_off + 2 + i * 2..n_off + 4 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    let ec4 = heap + 2 * 512;
    let ec5 = heap + 3 * 512;
    let ec6 = heap + 4 * 512;
    ex[ec4..ec4 + 9].copy_from_slice(b"%PDF-1.7\n");
    ex[ec4 + 9..ec4 + 512].fill(b' ');
    ex[ec5..ec5 + 8].copy_from_slice(b"\x89PNG\r\n\x1a\n"); // foreign PNG in cluster 5!
    ex[ec6..ec6 + 500].fill(b'x');
    ex[ec6 + 500..ec6 + 507].copy_from_slice(b"\n%%EOF\n");

    let mut ex_id = 1u64;
    let ex_scan = scan_exfat(
        &MemorySource::new(ex),
        &mut ex_id,
        &CancellationToken::new(),
    )?;
    assert_eq!(ex_scan.candidates.len(), 1);
    assert_eq!(ex_scan.candidates[0].validation, ValidationLevel::Validated);
    assert_eq!(ex_scan.candidates[0].extents.len(), 2);
    assert_eq!(ex_scan.candidates[0].extents[0].offset, ec4 as u64);
    assert_eq!(ex_scan.candidates[0].extents[1].offset, ec6 as u64);
    Ok(())
}

// ===========================================================================
// 5. Fragmented Carver Beyond 8 MiB + Bi-Fragment + Unaligned Mode
// ===========================================================================

#[test]
fn v120_carver_beyond_8mib_bifragment_and_unaligned_mode() -> TestResult {
    // 1. > 8 MiB PDF (9.5 MiB) + > 8 MiB MP4 (9.5 MiB) carved cleanly
    let mut big_img = vec![0u8; 21 * 1024 * 1024];
    let pdf_off = 4096usize;
    let pdf_len = 9 * 1024 * 1024 + 65_536;
    big_img[pdf_off..pdf_off + 9].copy_from_slice(b"%PDF-1.7\n");
    big_img[pdf_off + 9..pdf_off + pdf_len - 32].fill(b' ');
    let pdf_tail = b"xref\n0 1\ntrailer\nstartxref\n0\n%%EOF\n";
    big_img[pdf_off + pdf_len - pdf_tail.len()..pdf_off + pdf_len].copy_from_slice(pdf_tail);

    let mp4_off = 10 * 1024 * 1024usize;
    let ftyp_len = 24usize;
    let mdat_len = 9 * 1024 * 1024usize;
    let moov_len = 128usize;
    big_img[mp4_off..mp4_off + 4].copy_from_slice(&(ftyp_len as u32).to_be_bytes());
    big_img[mp4_off + 4..mp4_off + 12].copy_from_slice(b"ftypisom");
    let mdat_off = mp4_off + ftyp_len;
    big_img[mdat_off..mdat_off + 4].copy_from_slice(&(mdat_len as u32).to_be_bytes());
    big_img[mdat_off + 4..mdat_off + 8].copy_from_slice(b"mdat");
    let moov_off = mdat_off + mdat_len;
    big_img[moov_off..moov_off + 4].copy_from_slice(&(moov_len as u32).to_be_bytes());
    big_img[moov_off + 4..moov_off + 8].copy_from_slice(b"moov");

    let cfg = base_scan_config("big.img", ScanMode::FullRaw);
    let mut id = 1u64;
    let out = carve_source_with_options(
        &MemorySource::new(big_img),
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut id,
        0,
        CarveOptions::default(),
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert!(
        out.candidates.iter().any(|c| c.extension == "pdf"
            && c.size_bytes == pdf_len as u64
            && c.size_bytes > 8 * 1024 * 1024),
        "PDF > 8 MiB must be carved"
    );
    assert!(
        out.candidates.iter().any(
            |c| c.extension == "mp4" && c.size_bytes == (ftyp_len + mdat_len + moov_len) as u64
        ),
        "MP4 > 8 MiB must be carved"
    );

    // 2. Bi-fragmented JPEG across two discontiguous free extents (`UnusedOnly`)
    let mut frag_disk = vec![0u8; 32 * 1024];
    let mut jpg_f1 = vec![0u8; 4096];
    jpg_f1[0..4].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]);
    jpg_f1[4..6].copy_from_slice(&16u16.to_be_bytes());
    jpg_f1[20..22].copy_from_slice(&[0xFF, 0xC0]); // SOF0 right after 16-byte APP0 (4+16=20)
    jpg_f1[22..24].copy_from_slice(&8u16.to_be_bytes());
    jpg_f1[30..32].copy_from_slice(&[0xFF, 0xDA]); // SOS right after 8-byte SOF0 (22+8=30)
    jpg_f1[32..34].copy_from_slice(&6u16.to_be_bytes());
    jpg_f1[38..].fill(0x55);
    frag_disk[0..4096].copy_from_slice(&jpg_f1);
    frag_disk[4096..8192].fill(0xCC); // allocated middle block
    frag_disk[8192..8192 + 2046].fill(0x77);
    frag_disk[8192 + 2046..8192 + 2048].copy_from_slice(&[0xFF, 0xD9]);

    let free_map = FreeExtentMap {
        total_bytes: frag_disk.len() as u64,
        cluster_size: 4096,
        free_ranges: vec![
            Extent {
                offset: 0,
                length: 4096,
            },
            Extent {
                offset: 8192,
                length: 4096,
            },
        ],
    };
    let mut fid = 1u64;
    let bi_out = carve_source_with_options(
        &MemorySource::new(frag_disk),
        512,
        &base_scan_config("frag.img", ScanMode::UnusedOnly),
        Some(&free_map),
        &HashSet::new(),
        &mut fid,
        0,
        CarveOptions::default(),
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    let bi_jpg = bi_out
        .candidates
        .iter()
        .find(|c| c.extension == "jpg")
        .ok_or("missing bi-fragmented JPEG")?;
    assert_eq!(bi_jpg.extents.len(), 2);
    assert_eq!(bi_jpg.size_bytes, 4096 + 2048);

    // 3. Opt-in Unaligned Mode: 8 aligned valid BMPs establish 512B alignment, then a shifted
    //    PDF at `+137` bytes off sector boundary!
    let mut shifted_img = vec![0u8; 32 * 1024];
    for i in 1..=8usize {
        let off = i * 512;
        shifted_img[off..off + 2].copy_from_slice(b"BM");
        shifted_img[off + 2..off + 6].copy_from_slice(&64u32.to_le_bytes());
        shifted_img[off + 10..off + 14].copy_from_slice(&54u32.to_le_bytes());
        shifted_img[off + 14..off + 18].copy_from_slice(&40u32.to_le_bytes());
        shifted_img[off + 18..off + 22].copy_from_slice(&1u32.to_le_bytes());
        shifted_img[off + 22..off + 26].copy_from_slice(&1u32.to_le_bytes());
    }
    let shift_off = 16 * 512 + 137;
    let shift_pdf =
        b"%PDF-1.7\nshifted unaligned partition payload\nxref\n0 1\ntrailer\nstartxref\n0\n%%EOF\n";
    shifted_img[shift_off..shift_off + shift_pdf.len()].copy_from_slice(shift_pdf);

    let shift_mem = MemorySource::new(shifted_img);
    let mut uid1 = 1u64;
    let aligned_res = carve_source_with_options(
        &shift_mem,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut uid1,
        0,
        CarveOptions {
            unaligned_mode: false,
            bi_fragment_recovery: true,
        },
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert!(
        !aligned_res
            .candidates
            .iter()
            .any(|c| c.offset == shift_off as u64),
        "standard aligned mode suppresses unaligned hit after 8 aligned hits"
    );

    let mut uid2 = 1u64;
    let unaligned_res = carve_source_unaligned(
        &shift_mem,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut uid2,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert!(
        unaligned_res
            .candidates
            .iter()
            .any(|c| c.extension == "pdf" && c.offset == shift_off as u64),
        "unaligned mode must carve +137-byte shifted PDF"
    );
    Ok(())
}

// ===========================================================================
// 6. Crypto Unlock Extensions: LUKS1, VeraCrypt, BitLocker Elephant, CoreStorage
// ===========================================================================

#[test]
fn v120_crypto_unlock_luks1_veracrypt_elephant_diffuser_and_corestorage() -> TestResult {
    let tmp = TempDir::new()?;

    // 1. LUKS1 (cbc-essiv:sha256, 32-byte key, AF-splitter, PBKDF2-SHA256)
    let luks1_payload_off = 8192usize;
    let mut luks1_img = vec![0u8; luks1_payload_off + 4096];
    let mk = [0x42u8; 32];
    let pw = b"luks1-pass-2026";
    let slot_salt = [0x11u8; 32];
    let mk_salt = [0x22u8; 32];
    let mut mk_dig = [0u8; 20];
    pbkdf2_hmac_sha256(&mk, &mk_salt, 10, &mut mk_dig)?;
    let mut slot_key = [0u8; 32];
    pbkdf2_hmac_sha256(pw, &slot_salt, 10, &mut slot_key)?;
    let af_rand = vec![0xA3u8; 15 * 32];
    let mut split = af_split(&mk, 16, &af_rand)?;
    let essiv_k = sha256_bytes(&slot_key);
    let essiv_aes = broomie_recovery::crypto_unlock::AesKey::new(&essiv_k)?;
    for (s_idx, chunk) in split.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&(s_idx as u64).to_le_bytes());
        essiv_aes.encrypt_block(&mut iv);
        aes_cbc_encrypt_in_place(&slot_key, &iv, chunk)?;
    }
    luks1_img[0..6].copy_from_slice(b"LUKS\xba\xbe");
    luks1_img[6..8].copy_from_slice(&1u16.to_be_bytes());
    luks1_img[8..11].copy_from_slice(b"aes");
    luks1_img[40..56].copy_from_slice(b"cbc-essiv:sha256");
    luks1_img[72..78].copy_from_slice(b"sha256");
    luks1_img[104..108].copy_from_slice(&((luks1_payload_off / 512) as u32).to_be_bytes());
    luks1_img[108..112].copy_from_slice(&32u32.to_be_bytes());
    luks1_img[112..132].copy_from_slice(&mk_dig);
    luks1_img[132..164].copy_from_slice(&mk_salt);
    luks1_img[164..168].copy_from_slice(&10u32.to_be_bytes());
    luks1_img[208..212].copy_from_slice(&0x00AC_71F3u32.to_be_bytes());
    luks1_img[212..216].copy_from_slice(&10u32.to_be_bytes());
    luks1_img[216..248].copy_from_slice(&slot_salt);
    luks1_img[248..252].copy_from_slice(&8u32.to_be_bytes()); // sector 8 = 4096
    luks1_img[252..256].copy_from_slice(&16u32.to_be_bytes()); // stripes = 16 (512B)
    luks1_img[4096..4096 + split.len()].copy_from_slice(&split);

    let plain_luks1 = b"LUKS1-CBC-ESSIV-PLAINTEXT-OK";
    luks1_img[luks1_payload_off..luks1_payload_off + plain_luks1.len()]
        .copy_from_slice(plain_luks1);
    let vol_essiv_k = sha256_bytes(&mk);
    let vol_essiv_aes = broomie_recovery::crypto_unlock::AesKey::new(&vol_essiv_k)?;
    for (s_idx, chunk) in luks1_img[luks1_payload_off..]
        .as_chunks_mut::<512>()
        .0
        .iter_mut()
        .enumerate()
    {
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&(s_idx as u64).to_le_bytes());
        vol_essiv_aes.encrypt_block(&mut iv);
        aes_cbc_encrypt_in_place(&mk, &iv, chunk)?;
    }
    let luks1_path = tmp.path().join("luks1.img");
    fs::write(&luks1_path, &luks1_img)?;
    let luks1_sha = sha256_file(&luks1_path)?;
    let unlocked_l1 = unlock_luks1_in_ram(
        Arc::new(SourceFile::open(&luks1_path)?),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("luks1-pass-2026".into())),
    )?;
    assert_eq!(unlocked_l1.extended_kind(), ExtendedContainerKind::Luks1);
    let mut out_l1 = vec![0u8; plain_luks1.len()];
    unlocked_l1.read_exact_or_eof(0, &mut out_l1)?;
    assert_eq!(&out_l1, plain_luks1);
    assert_eq!(sha256_file(&luks1_path)?, luks1_sha);

    // 2. VeraCrypt (512B encrypted header trial decryption with PBKDF2-SHA512 + PIM=5 -> 20000 iters)
    let vc_data_off = 2048u64;
    let mut vc_img = vec![0u8; 4096];
    let vc_salt = [0x33u8; 64];
    let mut vc_hdr = [0u8; 512];
    vc_hdr[0..64].copy_from_slice(&vc_salt);
    vc_hdr[64..68].copy_from_slice(b"VERA");
    vc_hdr[68..70].copy_from_slice(&5u16.to_be_bytes());
    vc_hdr[100..108].copy_from_slice(&2048u64.to_be_bytes());
    vc_hdr[108..116].copy_from_slice(&vc_data_off.to_be_bytes());
    vc_hdr[116..124].copy_from_slice(&2048u64.to_be_bytes());
    vc_hdr[128..132].copy_from_slice(&512u32.to_be_bytes());
    let vc_mk = [0x77u8; 64];
    vc_hdr[256..320].copy_from_slice(&vc_mk);
    let key_crc = crc32fast::hash(&vc_hdr[256..512]);
    vc_hdr[72..76].copy_from_slice(&key_crc.to_be_bytes());
    let hdr_crc = crc32fast::hash(&vc_hdr[64..252]);
    vc_hdr[252..256].copy_from_slice(&hdr_crc.to_be_bytes());
    let mut vc_hdr_key = [0u8; 64];
    pbkdf2_hmac_sha512(b"vc-secret", &vc_salt, 20_000, &mut vc_hdr_key)?;
    veracrypt_xts_crypt_header(&vc_hdr_key, &mut vc_hdr, true)?;
    vc_img[0..512].copy_from_slice(&vc_hdr);
    let vc_plain = b"VERACRYPT-XTS-512-OK";
    vc_img[vc_data_off as usize..vc_data_off as usize + vc_plain.len()].copy_from_slice(vc_plain);
    for (s_idx, chunk) in vc_img[vc_data_off as usize..]
        .as_chunks_mut::<512>()
        .0
        .iter_mut()
        .enumerate()
    {
        aes_xts_encrypt_sector(&vc_mk, (vc_data_off / 512) + s_idx as u64, chunk)?;
    }
    let vc_reader: Arc<dyn ReadAt> = Arc::new(MemorySource::new(vc_img));
    let vc_opts = broomie_recovery::VeraCryptUnlockOptions {
        pim: Some(5),
        custom_iterations: None,
        header_offset: 0,
    };
    let unlocked_vc = unlock_veracrypt_in_ram(
        Arc::clone(&vc_reader),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("vc-secret".into())),
        vc_opts,
    )?;
    assert_eq!(
        unlocked_vc.extended_kind(),
        ExtendedContainerKind::VeraCrypt
    );
    let mut out_vc = vec![0u8; vc_plain.len()];
    unlocked_vc.read_exact_or_eof(0, &mut out_vc)?;
    assert_eq!(&out_vc, vc_plain);
    assert!(matches!(
        unlock_extended_container_in_ram(
            vc_reader,
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("wrong".into())),
            Some(ExtendedContainerKind::VeraCrypt),
            vc_opts,
        ),
        Err(RecoveryError::PermissionDenied { .. })
    ));

    // 3. BitLocker AES-256-CBC + Elephant Diffuser (`0x8001`, 64-byte FVEK)
    let mut bl_img = vec![0u8; 8192];
    let bl_plain = b"BITLOCKER-ELEPHANT-DIFFUSER-2026";
    let orig_boot_tag = b"ORIG-NTFS-BOOT-0";
    bl_img[0..orig_boot_tag.len()].copy_from_slice(orig_boot_tag);
    let orig_boot = bl_img[0..512].to_vec();
    bl_img[512..512 + bl_plain.len()].copy_from_slice(bl_plain);
    let fvek_aes = [0x51u8; 32];
    let fvek_diff = [0x62u8; 32];
    let mut full_fvek = [0u8; 64];
    full_fvek[..32].copy_from_slice(&fvek_aes);
    full_fvek[32..].copy_from_slice(&fvek_diff);
    let aes_key_obj = broomie_recovery::crypto_unlock::AesKey::new(&fvek_aes)?;
    for (s_idx, chunk) in bl_img[..4096]
        .as_chunks_mut::<512>()
        .0
        .iter_mut()
        .enumerate()
    {
        let byte_off = (s_idx as u64) * 512;
        elephant_diffuser_encrypt_sector(&fvek_diff, byte_off, chunk)?;
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&byte_off.to_le_bytes());
        aes_key_obj.encrypt_block(&mut iv);
        aes_cbc_encrypt_in_place(&fvek_aes, &iv, chunk)?;
    }
    bl_img[0..512].fill(0);
    bl_img[3..11].copy_from_slice(b"-FVE-FS-");
    bl_img[11..13].copy_from_slice(&512u16.to_le_bytes());
    bl_img[176..184].copy_from_slice(&4096u64.to_le_bytes());
    // FVE metadata at 4096
    let vmk = [0x31u8; 32];
    let bl_pass_u16: Vec<u8> = "bl-elephant"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let init_hash = sha256_bytes(&sha256_bytes(&bl_pass_u16));
    let bl_salt = [0x12u8; 16];
    let stretched = broomie_recovery::crypto_unlock::bitlocker_stretch_key(&init_hash, &bl_salt);
    let mut vmk_pay = vec![0u8; 44];
    vmk_pay[0..2].copy_from_slice(&44u16.to_le_bytes());
    vmk_pay[4..6].copy_from_slice(&1u16.to_le_bytes());
    vmk_pay[8..10].copy_from_slice(&0x2000u16.to_le_bytes());
    vmk_pay[12..44].copy_from_slice(&vmk);
    let (vmk_ct, vmk_tag) = aes_ccm_encrypt(&stretched[..], &[0x21u8; 12], &[], &vmk_pay)?;
    let mut fvek_pay = vec![0u8; 76];
    fvek_pay[0..2].copy_from_slice(&76u16.to_le_bytes());
    fvek_pay[4..6].copy_from_slice(&1u16.to_le_bytes());
    fvek_pay[8..10].copy_from_slice(&0x8001u16.to_le_bytes());
    fvek_pay[12..76].copy_from_slice(&full_fvek);
    let (fvek_ct, fvek_tag) = aes_ccm_encrypt(&vmk, &[0x33u8; 12], &[], &fvek_pay)?;
    let mut entries = Vec::new();
    // VMK entry (0x0002, 0x0008): 8B header + 28B fixed VMK body + stretch (28B) + ccm
    let mut vmk_ent = vec![0u8; 36];
    let mut stretch = vec![0u8; 28];
    stretch[0..2].copy_from_slice(&28u16.to_le_bytes());
    stretch[4..6].copy_from_slice(&0x0006u16.to_le_bytes());
    stretch[12..28].copy_from_slice(&bl_salt);
    vmk_ent.extend_from_slice(&stretch);
    let vmk_ccm_len = (36 + vmk_ct.len()) as u16;
    let mut vmk_ccm = vec![0u8; vmk_ccm_len as usize];
    vmk_ccm[0..2].copy_from_slice(&vmk_ccm_len.to_le_bytes());
    vmk_ccm[4..6].copy_from_slice(&0x0005u16.to_le_bytes());
    vmk_ccm[8..20].copy_from_slice(&[0x21u8; 12]);
    vmk_ccm[20..36].copy_from_slice(&vmk_tag);
    vmk_ccm[36..].copy_from_slice(&vmk_ct);
    vmk_ent.extend_from_slice(&vmk_ccm);
    let vlen = vmk_ent.len() as u16;
    vmk_ent[0..2].copy_from_slice(&vlen.to_le_bytes());
    vmk_ent[2..4].copy_from_slice(&0x0002u16.to_le_bytes());
    vmk_ent[4..6].copy_from_slice(&0x0008u16.to_le_bytes());
    entries.extend_from_slice(&vmk_ent);
    let fvek_ent_len = (36 + fvek_ct.len()) as u16;
    let mut fvek_ent = vec![0u8; fvek_ent_len as usize];
    fvek_ent[0..2].copy_from_slice(&fvek_ent_len.to_le_bytes());
    fvek_ent[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
    fvek_ent[4..6].copy_from_slice(&0x0005u16.to_le_bytes());
    fvek_ent[8..20].copy_from_slice(&[0x33u8; 12]);
    fvek_ent[20..36].copy_from_slice(&fvek_tag);
    fvek_ent[36..].copy_from_slice(&fvek_ct);
    entries.extend_from_slice(&fvek_ent);
    // VOLUME_HEADER_BLOCK relocated boot at 7168
    bl_img[7168..7168 + 512].copy_from_slice(&orig_boot);
    let mut vhb = vec![0u8; 24];
    vhb[0..2].copy_from_slice(&24u16.to_le_bytes());
    vhb[2..4].copy_from_slice(&0x000Bu16.to_le_bytes());
    vhb[4..6].copy_from_slice(&0x0001u16.to_le_bytes());
    vhb[8..16].copy_from_slice(&7168u64.to_le_bytes());
    vhb[16..24].copy_from_slice(&512u64.to_le_bytes());
    entries.extend_from_slice(&vhb);

    let fve = &mut bl_img[4096..];
    fve[0..8].copy_from_slice(b"-FVE-FS-");
    fve[64..68].copy_from_slice(&((112 + entries.len()) as u32).to_le_bytes());
    fve[72..76].copy_from_slice(&48u32.to_le_bytes());
    fve[100..102].copy_from_slice(&0x8001u16.to_le_bytes());
    fve[112..112 + entries.len()].copy_from_slice(&entries);

    let unlocked_bl = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(bl_img)),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("bl-elephant".into())),
    )?;
    assert!(unlocked_bl.info().cipher.contains("elephant"));
    let mut out_boot = vec![0u8; orig_boot_tag.len()];
    unlocked_bl.read_exact_or_eof(0, &mut out_boot)?;
    assert_eq!(&out_boot, orig_boot_tag);
    let mut out_bl = vec![0u8; bl_plain.len()];
    unlocked_bl.read_exact_or_eof(512, &mut out_bl)?;
    assert_eq!(&out_bl, bl_plain);
    let mut out_bl_s2 = [0u8; 512];
    unlocked_bl.read_exact_or_eof(1024, &mut out_bl_s2)?;
    assert!(out_bl_s2.iter().all(|&b| b == 0));

    // 4. Apple CoreStorage ("CS" @ 0x58 + LVG/LVF plist + RFC 3394 wrap + AES-XTS)
    let mut cs_img = vec![0u8; 16 * 1024];
    cs_img[60..64].copy_from_slice(&4096u32.to_le_bytes());
    cs_img[0x58..0x5A].copy_from_slice(b"CS");
    cs_img[96..104].copy_from_slice(&1u64.to_le_bytes()); // metadata block 1 (4096)

    let cs_salt = [0x44u8; 16];
    let mut pass_kek = [0u8; 16];
    pbkdf2_hmac_sha256(b"cs-pass", &cs_salt, 16, &mut pass_kek)?;
    let kek = [0x88u8; 16];
    let vk_32 = [0x99u8; 32];
    let wrapped_kek = aes_key_wrap(&pass_kek, &kek)?;
    let wrapped_vk = aes_key_wrap(&kek, &vk_32)?;
    let b64 = |bytes: &[u8]| -> String {
        const ALPHA: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in bytes.chunks(3) {
            let b0 = c[0];
            let b1 = *c.get(1).unwrap_or(&0);
            let b2 = *c.get(2).unwrap_or(&0);
            s.push(ALPHA[(b0 >> 2) as usize] as char);
            s.push(ALPHA[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
            s.push(if c.len() > 1 {
                ALPHA[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
            } else {
                '='
            });
            s.push(if c.len() > 2 {
                ALPHA[(b2 & 0x3F) as usize] as char
            } else {
                '='
            });
        }
        s
    };
    let plist = format!(
        "<plist><dict><key>VolumeUUID</key><string>CS-UUID-1</string><key>Salt</key><data>{}</data><key>Iterations</key><integer>16</integer><key>WrappedKEK</key><data>{}</data><key>WrappedVolumeKey</key><data>{}</data><key>ExtentOffset</key><integer>8192</integer><key>ExtentSize</key><integer>4096</integer></dict></plist>",
        b64(&cs_salt),
        b64(&wrapped_kek),
        b64(&wrapped_vk)
    );
    cs_img[4096..4096 + plist.len()].copy_from_slice(plist.as_bytes());
    let cs_plain = b"APPLE-CORESTORAGE-LVF-XTS-OK";
    cs_img[8192..8192 + cs_plain.len()].copy_from_slice(cs_plain);
    for (s_idx, chunk) in cs_img[8192..12288]
        .as_chunks_mut::<512>()
        .0
        .iter_mut()
        .enumerate()
    {
        aes_xts_encrypt_sector(&vk_32, s_idx as u64, chunk)?;
    }

    let unlocked_cs = unlock_corestorage_in_ram(
        Arc::new(MemorySource::new(cs_img)),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("cs-pass".into())),
    )?;
    assert_eq!(
        unlocked_cs.extended_kind(),
        ExtendedContainerKind::CoreStorage
    );
    let mut out_cs = vec![0u8; cs_plain.len()];
    unlocked_cs.read_exact_or_eof(0, &mut out_cs)?;
    assert_eq!(&out_cs, cs_plain);
    Ok(())
}

// ===========================================================================
// 7. LVM2 PV/MDA & mdadm v0.90/v1.0/v1.1 + RAID10 Offset Layout
// ===========================================================================

#[test]
fn v120_lvm2_linear_striped_and_mdadm_versions_raid10_offset() -> TestResult {
    // 1. LVM2 2-PV striped + linear assembly
    let extent_bytes = 4096usize;
    let stripe_bytes = 1024usize;
    let pe_start = 8192usize;
    let mut pv0 = vec![0u8; 32 * 1024];
    let mut pv1 = vec![0u8; 32 * 1024];

    let write_pv_label = |pv: &mut [u8], uuid: &[u8; 32], has_mda: bool| {
        let s1 = &mut pv[512..1024];
        s1[0..8].copy_from_slice(b"LABELONE");
        s1[8..16].copy_from_slice(&1u64.to_le_bytes());
        s1[20..24].copy_from_slice(&32u32.to_le_bytes());
        s1[24..32].copy_from_slice(b"LVM2 001");
        s1[32..64].copy_from_slice(uuid);
        s1[64..72].copy_from_slice(&(32 * 1024u64).to_le_bytes());
        // data area (8192, 24576), terminator (0,0)
        s1[72..80].copy_from_slice(&(pe_start as u64).to_le_bytes());
        s1[80..88].copy_from_slice(&24576u64.to_le_bytes());
        // mda area at 104..120 -> offset 4096, size 4096
        if has_mda {
            s1[104..112].copy_from_slice(&4096u64.to_le_bytes());
            s1[112..120].copy_from_slice(&4096u64.to_le_bytes());
        }
    };
    write_pv_label(&mut pv0, b"PV000000000000000000000000000001", true);
    write_pv_label(&mut pv1, b"PV000000000000000000000000000002", false);

    let mda_ascii = r#"vg_test {
        extent_size = 8
        physical_volumes {
            pv0 {
                id = "PV0000-0000-0000-0000-0000-0000-0000-01"
                pe_start = 16
                pe_count = 4
            }
            pv1 {
                id = "PV0000-0000-0000-0000-0000-0000-0000-02"
                pe_start = 16
                pe_count = 4
            }
        }
        logical_volumes {
            lv_mixed {
                segment1 {
                    start_extent = 0
                    extent_count = 2
                    type = "striped"
                    stripe_size = 2
                    stripes = [ "pv0", 0, "pv1", 0 ]
                }
                segment2 {
                    start_extent = 2
                    extent_count = 1
                    type = "linear"
                    stripes = [ "pv1", 2 ]
                }
            }
        }
    }"#;
    pv0[4096 + 4..4096 + 20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    pv0[4096 + 40..4096 + 48].copy_from_slice(&512u64.to_le_bytes());
    pv0[4096 + 48..4096 + 56].copy_from_slice(&(mda_ascii.len() as u64).to_le_bytes());
    pv0[4096 + 512..4096 + 512 + mda_ascii.len()].copy_from_slice(mda_ascii.as_bytes());

    let mut expected_lv = vec![0u8; 3 * extent_bytes];
    for (i, b) in expected_lv.iter_mut().enumerate() {
        *b = ((i * 7 + 3) & 0xFF) as u8;
    }
    // Segment 1 (2 extents = 8192 bytes, striped 1024B across pv0 PE0 & pv1 PE0)
    for stripe_idx in 0..(2 * extent_bytes / stripe_bytes) {
        let src = &expected_lv[stripe_idx * stripe_bytes..(stripe_idx + 1) * stripe_bytes];
        let row = stripe_idx / 2;
        let dst = if stripe_idx % 2 == 0 {
            &mut pv0
        } else {
            &mut pv1
        };
        let off = pe_start + row * stripe_bytes;
        dst[off..off + stripe_bytes].copy_from_slice(src);
    }
    // Segment 2 (1 extent = 4096 bytes, linear on pv1 PE2)
    pv1[pe_start + 2 * extent_bytes..pe_start + 3 * extent_bytes]
        .copy_from_slice(&expected_lv[2 * extent_bytes..]);

    let lvm_label = parse_lvm2_pv_label(&MemorySource::new(pv0.clone()))?;
    assert_eq!(lvm_label.label_sector, 1);
    assert_eq!(parse_lvm2_mda_ascii(mda_ascii)?.vg_name, "vg_test");
    let (lv_reader, _) = Lvm2LogicalVolumeReader::from_pv_readers(
        vec![
            Arc::new(MemorySource::new(pv0)),
            Arc::new(MemorySource::new(pv1)),
        ],
        Some("lv_mixed"),
    )?;
    let mut lv_out = vec![0u8; expected_lv.len()];
    lv_reader.read_exact_or_eof(0, &mut lv_out)?;
    assert_eq!(lv_out, expected_lv);

    // 2. mdadm v0.90, v1.0, v1.1 + RAID10 offset (`0x10200`) + `0x10000` (64 KiB) data_offset
    let mut v090_disk = vec![0u8; 256 * 1024];
    let sb090_off = 256 * 1024 - 65536;
    let s90 = &mut v090_disk[sb090_off..];
    s90[0..4].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
    s90[4..8].copy_from_slice(&0u32.to_le_bytes());
    s90[8..12].copy_from_slice(&90u32.to_le_bytes());
    s90[24..28].copy_from_slice(&5i32.to_le_bytes());
    s90[28..32].copy_from_slice(&128u32.to_le_bytes());
    s90[36..40].copy_from_slice(&3u32.to_le_bytes());
    s90[88..92].copy_from_slice(&2i32.to_le_bytes());
    s90[92..96].copy_from_slice(&4096u32.to_le_bytes());
    s90[256 + 12..256 + 16].copy_from_slice(&1u32.to_le_bytes());
    let (ver090, sb090) =
        parse_mdadm_superblock_from_reader(&MemorySource::new(v090_disk.clone()))?;
    assert_eq!(ver090, MdadmSuperblockVersion::V0_90);
    assert_eq!(sb090.level, VirtualRaidLevel::Raid5);
    assert_eq!(sb090.dev_role, 1);
    assert!(parse_mdadm_v090_superblock(&v090_disk[sb090_off..], sb090_off as u64).is_ok());

    // v1.0 near end of device `(len - 8192) & !4095`
    let mut v10_disk = vec![0u8; 64 * 1024];
    let v10_off = (v10_disk.len() - 8192) & !4095;
    let s10 = &mut v10_disk[v10_off..];
    s10[0..4].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
    s10[4..8].copy_from_slice(&1u32.to_le_bytes());
    s10[72..76].copy_from_slice(&1i32.to_le_bytes());
    s10[92..96].copy_from_slice(&2u32.to_le_bytes());
    let (ver10, _) = parse_mdadm_superblock_from_reader(&MemorySource::new(v10_disk))?;
    assert_eq!(ver10, MdadmSuperblockVersion::V1_0);

    // v1.1 at offset 0 with `0x10000` data_offset + RAID10 offset (`0x10200`) across 3 disks (1 missing!)
    let chunk = 4096usize;
    let data_off_0x10000 = 0x10000usize;
    let mut r10_disks = vec![vec![0u8; data_off_0x10000 + 8 * chunk]; 3];
    for (slot, d) in r10_disks.iter_mut().enumerate() {
        d[0..4].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
        d[4..8].copy_from_slice(&1u32.to_le_bytes());
        d[16..32].copy_from_slice(&[0xABu8; 16]);
        d[72..76].copy_from_slice(&10i32.to_le_bytes()); // RAID10
        d[76..80].copy_from_slice(&0x1_0200i32.to_le_bytes()); // offset + 2 copies
        d[88..92].copy_from_slice(&8u32.to_le_bytes()); // 4096B chunk
        d[92..96].copy_from_slice(&3u32.to_le_bytes());
        d[128..136].copy_from_slice(&((data_off_0x10000 / 512) as u64).to_le_bytes()); // 0x10000
        d[136..144].copy_from_slice(&64u64.to_le_bytes()); // 8 chunks = 32 KiB
        d[160..164].copy_from_slice(&(slot as u32).to_le_bytes());
        d[192..196].copy_from_slice(&3u32.to_le_bytes());
        d[256..258].copy_from_slice(&0u16.to_le_bytes());
        d[258..260].copy_from_slice(&1u16.to_le_bytes());
        d[260..262].copy_from_slice(&2u16.to_le_bytes());
    }
    let logical_r10: Vec<u8> = (0..(6 * chunk))
        .map(|i| ((i * 5 + 1) & 0xFF) as u8)
        .collect();
    for chunk_idx in 0..6usize {
        let src = &logical_r10[chunk_idx * chunk..(chunk_idx + 1) * chunk];
        let stripe_set = chunk_idx / 3;
        let slot = chunk_idx % 3;
        for c in 0..2usize {
            let disk = (slot + c) % 3;
            let phys_stripe = stripe_set * 2 + c;
            let off = data_off_0x10000 + phys_stripe * chunk;
            r10_disks[disk][off..off + chunk].copy_from_slice(src);
        }
    }
    let (r10_raid, _) = VirtualRaidReader::from_mdadm_readers(vec![
        Some(Arc::new(MemorySource::new(r10_disks[0].clone()))),
        None, // degraded: disk 1 missing!
        Some(Arc::new(MemorySource::new(r10_disks[2].clone()))),
    ])?;
    assert_eq!(
        r10_raid.inspection().layout,
        VirtualRaidLayout::Raid10Offset
    );
    assert!(r10_raid.inspection().degraded);
    assert!(r10_raid.inspection().reconstructable);
    let mut r10_out = vec![0u8; 6 * chunk];
    r10_raid.read_exact_or_eof(0, &mut r10_out)?;
    assert_eq!(r10_out, logical_r10);

    // Silence unused import warning if compute_raid6_pq_into used in quick sanity check
    let mut p = [0u8; 16];
    let mut q = [0u8; 16];
    compute_raid6_pq_into(&[&[1u8; 16], &[2u8; 16]], &mut p, &mut q)?;
    Ok(())
}

// ===========================================================================
// 8. Windows Auto-VSS Read Fallback (Pure-Rust, Executable on Linux)
// ===========================================================================

#[test]
fn v120_windows_auto_vss_read_fallback_cross_platform() -> TestResult {
    assert_eq!(
        parse_windows_drive_letter_path(Path::new(r"\\.\C:")).as_deref(),
        Some("C:")
    );
    assert_eq!(
        parse_windows_drive_letter_path(Path::new(r"\\.\PhysicalDrive0")),
        None
    );

    let vss_stdout = "\
Contents of shadow copy set ID: {aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}
   Original Volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3
   Original Volume: (D:)\\\\?\\Volume{99999999-2222-3333-4444-555555555555}\\
   Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy9
   Original Volume: (C:)\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\
   Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy7
";
    let c_shadows = parse_vss_shadow_copy_paths(vss_stdout, Some("C:"));
    assert_eq!(
        c_shadows,
        vec![
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3",
        ]
    );

    let cim_json = r#"[
        {"DeviceObject":"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy4","VolumeName":"\\\\?\\Volume{1}\\"},
        {"DeviceObject":"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12","VolumeName":"C:\\"}
    ]"#;
    let cim_paths = parse_vss_cim_shadow_copies_json(cim_json, Some("C:"));
    assert_eq!(
        cim_paths[0],
        r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12"
    );

    // Simulate ERROR_SHARING_VIOLATION (32) / ERROR_ACCESS_DENIED (5) on \\.\C: falling back to
    // HarddiskVolumeShadowCopy7 strictly read-only.
    let mut opened_paths = Vec::new();
    let chosen = open_readonly_device_with_vss_fallback(
        Path::new(r"\\.\C:"),
        |p| {
            opened_paths.push(p.to_string_lossy().into_owned());
            if p == Path::new(r"\\.\C:") {
                Err(std::io::Error::from_raw_os_error(32))
            } else {
                Ok(p.to_string_lossy().into_owned())
            }
        },
        |vol| parse_vss_shadow_copy_paths(vss_stdout, Some(vol)),
    )?;
    assert_eq!(chosen, r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7");
    assert_eq!(
        opened_paths,
        vec![
            r"\\.\C:",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7",
        ]
    );
    Ok(())
}

// ===========================================================================
// 9. O_RDONLY Immutability + Malformed/Truncated Input Resilience (0 Panics)
// ===========================================================================

#[test]
fn v120_malformed_inputs_never_panic_and_export_preserves_source_sha256() -> TestResult {
    for garbage in [
        vec![],
        vec![0u8; 7],
        vec![0xFFu8; 512],
        b"LUKS\xba\xbe\x00\x01".to_vec(),
        b"LABELONE\x00\x00\x00\x00".to_vec(),
    ] {
        let mem = MemorySource::new(garbage.clone());
        drop(discover_apfs_checkpoints(&mem));
        assert!(decompress_lzo1x_bounded(&garbage, 4096).is_none());
        assert!(decompress_btrfs_lzo_bounded(&garbage, 4096, 4096).is_none());
        assert!(decompress_zstd_bounded(&garbage, 4096).is_none());
        assert!(decompress_lznt1_bounded(&garbage, 4096).is_none());
        assert!(parse_usn_journal_j(&garbage).is_empty());
        assert_eq!(parse_ntfs_logfile(&garbage).rcrd_count, 0);
        assert!(parse_lvm2_pv_label(&mem).is_err());
        assert!(parse_lvm2_mda_ascii(&String::from_utf8_lossy(&garbage)).is_err());
        assert!(parse_mdadm_v090_superblock(&garbage, 0).is_err());
        assert!(parse_mdadm_superblock_from_reader(&mem).is_err());
        let cred = UnlockCredential::Passphrase(SecretRecoveryKey::new("test".into()));
        let mem_arc: Arc<dyn ReadAt> = Arc::new(mem);
        assert!(unlock_luks1_in_ram(Arc::clone(&mem_arc), &cred).is_err());
        assert!(
            unlock_veracrypt_in_ram(
                Arc::clone(&mem_arc),
                &cred,
                broomie_recovery::VeraCryptUnlockOptions {
                    pim: None,
                    custom_iterations: Some(1),
                    header_offset: 0,
                },
            )
            .is_err()
        );
        assert!(unlock_corestorage_in_ram(mem_arc, &cred).is_err());
        let mut s = garbage.clone();
        drop(elephant_diffuser_decrypt_sector(&[0u8; 32], 0, &mut s));
    }

    // End-to-end temp file O_RDONLY scan + export SHA-256 verification
    let tmp = TempDir::new()?;
    let src_img = tmp.path().join("readonly_probe.img");
    let export_dir = tmp.path().join("out");
    fs::create_dir_all(&export_dir)?;
    let mut raw = vec![0u8; 16 * 1024];
    let pdf =
        b"%PDF-1.7\nhello readonly immutability check payload\nxref\n0 1\ntrailer\nstartxref\n0\n%%EOF\n";
    raw[137..137 + pdf.len()].copy_from_slice(pdf);
    fs::write(&src_img, &raw)?;
    let before_sha = sha256_file(&src_img)?;

    let sf = SourceFile::open(&src_img)?;
    let mut id = 1u64;
    let out = carve_source_unaligned(
        &sf,
        512,
        &base_scan_config("readonly_probe.img", ScanMode::FullRaw),
        None,
        &HashSet::new(),
        &mut id,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(out.candidates.len(), 1);
    let exp = export_candidates(
        &sf,
        Path::new("/virtual-source/readonly_probe.img"),
        &out.candidates,
        &export_dir,
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(exp.succeeded, 1);
    assert_eq!(sha256_file(&src_img)?, before_sha);
    let sum = scan_source_reader(
        &sf,
        512,
        &base_scan_config("readonly_probe.img", ScanMode::FullRaw),
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(sum.total_bytes, raw.len() as u64);
    assert_eq!(sha256_file(&src_img)?, before_sha);
    Ok(())
}
