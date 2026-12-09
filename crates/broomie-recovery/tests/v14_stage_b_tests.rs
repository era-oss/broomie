//! Stage B Integration Tests for Milestone 5 (`v0.14.0`) in `broomie-recovery`:
//! - B1: HFS+ / HFSX Catalog B-tree traversal (folders, files, Mac 1904 timestamps, 8 extents)
//! - B2: ext4 full directory tree & HTree (`dx_root`/`dx_node`) reconstruction + JBD2 undelete
//! - B3: Read-only APFS (`NXSB`), Btrfs (`_BHRfS_M`), and XFS (`XFSB`) metadata undelete
//! - B4: Pure-Rust in-RAM LUKS2 (PBKDF2 & Argon2id), BitLocker (AES-XTS/CBC & Elephant Diffuser
//!   rejection), and APFS FileVault unlock -> filesystem scan round-trips with SHA-256 verification
//!   and strictly `0` bytes written to read-only (`0444`) sources.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_platform::sha256_bytes;
use broomie_recovery::crypto_unlock::{
    MAX_AF_STRIPES, MAX_ARGON2_MEMORY_KIB, MAX_PBKDF2_ITERATIONS, aes_cbc_encrypt_in_place,
    aes_ccm_encrypt, aes_key_wrap, aes_xts_encrypt_sector, af_split, argon2id_derive,
    bitlocker_stretch_key, pbkdf2_hmac_sha256,
};
use broomie_recovery::drives::detect_encryption_from_header;
use broomie_recovery::fs_meta::{FilesystemKind, detect_filesystem};
use broomie_recovery::{
    ConflictPolicy, EncryptedContainerKind, EncryptionStatus, MemorySource, ReadAt, Recoverability,
    RecoveryError, RecoveryScanConfig, RecoverySourceKind, RecoveryTier, ScanCategories, ScanMode,
    SecretRecoveryKey, SourceFile, UnlockCredential, export_candidates, scan_source_reader,
    unlock_encrypted_source_in_ram,
};
use chrono::{TimeZone, Utc};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn Error>>;

fn default_scan_config(name: &str) -> RecoveryScanConfig {
    RecoveryScanConfig {
        source_path: PathBuf::from(name),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    }
}

fn write_readonly_image(
    dir: &Path,
    name: &str,
    bytes: &[u8],
) -> Result<(PathBuf, [u8; 32]), Box<dyn Error>> {
    let path = dir.join(name);
    fs::write(&path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
    }
    Ok((path, sha256_bytes(bytes)))
}

fn assert_source_unchanged(path: &Path, expected_sha: &[u8; 32]) -> TestResult {
    let current = fs::read(path)?;
    assert_eq!(
        sha256_bytes(&current),
        *expected_sha,
        "source file {} was mutated",
        path.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// B1: HFS+ / HFSX Catalog B-tree
// ---------------------------------------------------------------------------

#[test]
fn stage_b1_hfs_plus_catalog_btree_folders_files_timestamps_and_export() -> TestResult {
    let bs = 4096usize;
    let total_blocks = 32usize;
    let mut disk = vec![0u8; total_blocks * bs];

    // Payload across two non-contiguous extents: block 12 (4096 B) + block 15 (100 B) = 4196 B.
    let mut payload = vec![0xA7u8; 4196];
    payload[..16].copy_from_slice(b"%PDF-1.4-HFSPLUS");
    let payload_sha = sha256_bytes(&payload);
    disk[12 * bs..13 * bs].copy_from_slice(&payload[..4096]);
    disk[15 * bs..15 * bs + 100].copy_from_slice(&payload[4096..]);

    // Volume Header at offset 1024.
    {
        let vh = &mut disk[1024..1536];
        vh[0..2].copy_from_slice(b"H+");
        vh[40..44].copy_from_slice(&(bs as u32).to_be_bytes());
        vh[44..48].copy_from_slice(&(total_blocks as u32).to_be_bytes());

        // Allocation file ForkData at +112 (1 extent at block 2, 1 block).
        vh[112..120].copy_from_slice(&4u64.to_be_bytes());
        vh[128..132].copy_from_slice(&2u32.to_be_bytes());
        vh[132..136].copy_from_slice(&1u32.to_be_bytes());

        // Catalog file ForkData at +272 (node size 4096, 4 nodes at block 4..8).
        let cat_start_blk = 4u32;
        vh[272..280].copy_from_slice(&(4 * bs as u64).to_be_bytes());
        vh[288..292].copy_from_slice(&cat_start_blk.to_be_bytes());
        vh[292..296].copy_from_slice(&4u32.to_be_bytes());
    }
    // Mark blocks 0..12 allocated, blocks 12..32 free (so payload blocks 12 & 15 are free -> High).
    disk[2 * bs] = 0xFF;
    disk[2 * bs + 1] = 0xF0;

    // Catalog Node 0: BTHeaderRec (kind = 1).
    let n0 = &mut disk[4 * bs..5 * bs];
    n0[8] = 1u8; // kBTHeaderNode
    n0[10..12].copy_from_slice(&1u16.to_be_bytes());
    n0[14..16].copy_from_slice(&1u16.to_be_bytes()); // treeDepth
    n0[16..20].copy_from_slice(&1u32.to_be_bytes()); // rootNode
    n0[24..28].copy_from_slice(&1u32.to_be_bytes()); // firstLeafNode = 1
    n0[28..32].copy_from_slice(&2u32.to_be_bytes()); // lastLeafNode = 2
    n0[32..34].copy_from_slice(&(bs as u16).to_be_bytes()); // nodeSize = 4096
    n0[36..40].copy_from_slice(&4u32.to_be_bytes()); // totalNodes = 4

    // Leaf Node 1 (fLink = 2): folder "Users" (id 16, parent 2) + folder "Projects" (id 17, parent 16).
    let mut rec_users = build_hfs_key(2, "Users");
    let mut folder_u = vec![0u8; 88];
    folder_u[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    folder_u[8..12].copy_from_slice(&16u32.to_be_bytes());
    rec_users.extend_from_slice(&folder_u);

    let mut rec_projects = build_hfs_key(16, "Projects");
    let mut folder_p = vec![0u8; 88];
    folder_p[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    folder_p[8..12].copy_from_slice(&17u32.to_be_bytes());
    rec_projects.extend_from_slice(&folder_p);

    write_hfs_leaf_node(&mut disk[5 * bs..6 * bs], 2, &[&rec_users, &rec_projects]);

    // Leaf Node 2 (fLink = 0): file "report.pdf" (id 18, parent 17) with Mac 1904 timestamps & 2 extents.
    let expected_created = Utc
        .with_ymd_and_hms(2025, 3, 15, 10, 30, 0)
        .single()
        .ok_or("ts")?;
    let expected_mod = Utc
        .with_ymd_and_hms(2025, 3, 16, 12, 0, 0)
        .single()
        .ok_or("ts")?;
    let mac_created = (expected_created.timestamp() + 2_082_844_800) as u32;
    let mac_mod = (expected_mod.timestamp() + 2_082_844_800) as u32;

    let mut rec_file = build_hfs_key(17, "report.pdf");
    let mut file_body = vec![0u8; 168];
    file_body[0..2].copy_from_slice(&0x0002u16.to_be_bytes());
    file_body[8..12].copy_from_slice(&18u32.to_be_bytes());
    file_body[12..16].copy_from_slice(&mac_created.to_be_bytes());
    file_body[16..20].copy_from_slice(&mac_mod.to_be_bytes());
    file_body[88..96].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    // Extent 0: block 12, count 1
    file_body[104..108].copy_from_slice(&12u32.to_be_bytes());
    file_body[108..112].copy_from_slice(&1u32.to_be_bytes());
    // Extent 1: block 15, count 1
    file_body[112..116].copy_from_slice(&15u32.to_be_bytes());
    file_body[116..120].copy_from_slice(&1u32.to_be_bytes());
    rec_file.extend_from_slice(&file_body);

    write_hfs_leaf_node(&mut disk[6 * bs..7 * bs], 0, &[&rec_file]);

    let mem = MemorySource::new(disk);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::HfsPlus);

    let cfg = default_scan_config("hfs_catalog.img");
    let cancel = CancellationToken::new();
    let sum = scan_source_reader(&mem, 512, &cfg, &cancel, |_| {}, |_| {})?;
    assert_eq!(sum.filesystem, "HFS+");

    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("report.pdf"))
        .ok_or("missing report.pdf from HFS+ catalog")?;
    assert_eq!(cand.tier, RecoveryTier::FilesystemMetadata);
    assert_eq!(
        cand.virtual_path.as_deref(),
        Some("<Deleted Root>/Users/Projects/report.pdf")
    );
    assert_eq!(cand.recoverability, Recoverability::High);
    assert_eq!(cand.timestamps.created, Some(expected_created));
    assert_eq!(cand.timestamps.modified, Some(expected_mod));
    assert_eq!(cand.size_bytes, payload.len() as u64);

    let out_dir = TempDir::new()?;
    let exp = export_candidates(
        &mem,
        Path::new("hfs_catalog.img"),
        std::slice::from_ref(cand),
        out_dir.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(exp.succeeded, 1);
    let dest = exp.items[0].destination.as_ref().ok_or("missing dest")?;
    let restored = fs::read(dest)?;
    assert_eq!(sha256_bytes(&restored), payload_sha);

    Ok(())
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
    node[8] = 0xFFu8; // kBTLeafNode (-1)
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

// ---------------------------------------------------------------------------
// B2: ext4 Full Directory Tree & HTree Reconstruction
// ---------------------------------------------------------------------------

#[test]
fn stage_b2_ext4_htree_directory_tree_and_jbd2_full_path_reconstruction() -> TestResult {
    let disk =
        build_synthetic_ext4_htree_image(b"EXT4-HTREE-RECOVERED-PAYLOAD-2026-PNG", b"ORPHAN-RAW");
    let expected_sha = sha256_bytes(b"EXT4-HTREE-RECOVERED-PAYLOAD-2026-PNG");
    let mem = MemorySource::new(disk);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Ext4);

    let cfg = default_scan_config("ext4_htree.img");
    let cancel = CancellationToken::new();
    let sum = scan_source_reader(&mem, 512, &cfg, &cancel, |_| {}, |_| {})?;
    assert_eq!(sum.filesystem, "ext4");

    let vacation = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("vacation.png"))
        .ok_or("missing vacation.png from ext4 HTree scan")?;
    assert_eq!(
        vacation.virtual_path.as_deref(),
        Some("<Deleted Root>/photos/2026/vacation.png")
    );
    assert_eq!(vacation.recoverability, Recoverability::High);

    let orphan = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("orphan.bin"))
        .ok_or("missing truly parentless orphan.bin")?;
    assert_eq!(
        orphan.virtual_path.as_deref(),
        Some("<Deleted Root>/[Orphaned Files]/orphan.bin")
    );

    let out_dir = TempDir::new()?;
    let exp = export_candidates(
        &mem,
        Path::new("ext4_htree.img"),
        std::slice::from_ref(vacation),
        out_dir.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    let dest = exp.items[0].destination.as_ref().ok_or("missing dest")?;
    let restored = fs::read(dest)?;
    assert_eq!(sha256_bytes(&restored), expected_sha);

    Ok(())
}

fn build_synthetic_ext4_htree_image(vacation_payload: &[u8], orphan_payload: &[u8]) -> Vec<u8> {
    let bs = 1024usize;
    let total_blocks = 96usize;
    let mut disk = vec![0u8; total_blocks * bs];

    // Superblock at offset 1024 (block 1).
    let sb = &mut disk[1024..2048];
    sb[0x04..0x08].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    sb[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // first_data_block = 1
    sb[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // 1024B blocks
    sb[0x20..0x24].copy_from_slice(&(total_blocks as u32).to_le_bytes());
    sb[0x28..0x2C].copy_from_slice(&32u32.to_le_bytes()); // 32 inodes
    sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // rev = 1
    sb[0x58..0x5A].copy_from_slice(&128u16.to_le_bytes()); // inode_size = 128
    sb[0x5C..0x60].copy_from_slice(&0x0004u32.to_le_bytes()); // HAS_JOURNAL
    sb[0x60..0x64].copy_from_slice(&0x0040u32.to_le_bytes()); // INCOMPAT_EXTENTS -> ext4
    sb[0xE0..0xE4].copy_from_slice(&8u32.to_le_bytes()); // journal_inum = 8

    // BGDT at block 2: block_bitmap = 3, inode_table = 4 (blocks 4..8).
    disk[2 * bs..2 * bs + 4].copy_from_slice(&3u32.to_le_bytes());
    disk[2 * bs + 8..2 * bs + 12].copy_from_slice(&4u32.to_le_bytes());

    // Block bitmap at block 3: mark blocks 1..30 allocated, 30..96 free.
    disk[3 * bs] = 0xFF;
    disk[3 * bs + 1] = 0xFF;
    disk[3 * bs + 2] = 0xFF;
    disk[3 * bs + 3] = 0x3F;

    // Inode 2 (root dir) at block 4, slot 1: HTree directory (EXT4_INDEX_FL = 0x1000 + EXT4_EXTENTS_FL = 0x80000)
    // Extents: 3 contiguous blocks at physical blocks 20, 21, 22 (logical 0 = dx_root, 1 = dx_node, 2 = leaf).
    let ino2 = &mut disk[4 * bs + 128..4 * bs + 256];
    ino2[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
    ino2[26..28].copy_from_slice(&2u16.to_le_bytes());
    ino2[32..36].copy_from_slice(&(0x0008_0000u32 | 0x0000_1000u32).to_le_bytes());
    write_single_ext4_extent(&mut ino2[40..100], 20, 3);

    // Block 20: dx_root (indirect_levels = 1 -> points to logical block 1 = dx_node).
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
    dx_root[29] = 8; // info_length = 8
    dx_root[30] = 1; // indirect_levels = 1
    dx_root[32..34].copy_from_slice(&10u16.to_le_bytes()); // limit
    dx_root[34..36].copy_from_slice(&1u16.to_le_bytes()); // count = 1
    dx_root[36..40].copy_from_slice(&1u32.to_le_bytes()); // child logical block 1 (dx_node)

    // Block 21: dx_node -> points to logical block 2 (leaf dir block).
    let dx_node = &mut disk[21 * bs..22 * bs];
    dx_node[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
    dx_node[8..10].copy_from_slice(&10u16.to_le_bytes());
    dx_node[10..12].copy_from_slice(&1u16.to_le_bytes());
    dx_node[12..16].copy_from_slice(&2u32.to_le_bytes()); // leaf logical block 2

    // Block 22: HTree leaf dir block containing subdir "photos" (inode 12).
    write_ext_dir_entry(&mut disk[22 * bs..23 * bs], 0, 12, bs as u16, 2, "photos");

    // Inode 12 ("photos") at block 5, slot 3 (12 - 1 - 8 = 3): linear directory at block 23.
    let ino12 = &mut disk[5 * bs + 3 * 128..5 * bs + 4 * 128];
    ino12[0..2].copy_from_slice(&0x41EDu16.to_le_bytes());
    ino12[26..28].copy_from_slice(&2u16.to_le_bytes());
    ino12[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    write_single_ext4_extent(&mut ino12[40..100], 23, 1);

    // Block 23: "." (12), ".." (2), "2026" (inode 13).
    let d23 = &mut disk[23 * bs..24 * bs];
    write_ext_dir_entry(d23, 0, 12, 12, 2, ".");
    write_ext_dir_entry(d23, 12, 2, 12, 2, "..");
    write_ext_dir_entry(d23, 24, 13, (bs - 24) as u16, 2, "2026");

    // Inode 13 ("2026") at block 5, slot 4: linear directory at block 24 (initially empty live,
    // deleted file entry preserved in JBD2 journal!).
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

    // Live deleted regular files: inode 14 (vacation.png) and inode 15 (orphan.bin) at block 5 slots 5 & 6.
    for slot in [5usize, 6usize] {
        let off = 5 * bs + slot * 128;
        disk[off..off + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
        disk[off + 20..off + 24].copy_from_slice(&1000u32.to_le_bytes()); // dtime != 0
    }

    // Journal inode 8 at block 4, slot 7: blocks 10..15.
    let ino8 = &mut disk[4 * bs + 7 * 128..4 * bs + 8 * 128];
    ino8[0..2].copy_from_slice(&0x8180u16.to_le_bytes());
    ino8[4..8].copy_from_slice(&(5 * bs as u32).to_le_bytes());
    ino8[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    write_single_ext4_extent(&mut ino8[40..100], 10, 5);

    // Block 10: JBD2 Superblock v2 (CSUM_V3 -> 16B tags).
    let jb0 = &mut disk[10 * bs..11 * bs];
    jb0[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    jb0[4..8].copy_from_slice(&4u32.to_be_bytes());
    jb0[0x28..0x2C].copy_from_slice(&0x10u32.to_be_bytes());

    // Block 11: JBD2 Descriptor tagging fs_blk=5 (inode table), fs_blk=24 (2026 dir block), fs_blk=29 (orphan dir block).
    let jb1 = &mut disk[11 * bs..12 * bs];
    jb1[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    jb1[4..8].copy_from_slice(&1u32.to_be_bytes());
    jb1[12..16].copy_from_slice(&5u32.to_be_bytes());
    jb1[18..20].copy_from_slice(&0x0002u16.to_be_bytes());
    jb1[28..32].copy_from_slice(&24u32.to_be_bytes());
    jb1[34..36].copy_from_slice(&0x0002u16.to_be_bytes());
    jb1[44..48].copy_from_slice(&29u32.to_be_bytes());
    jb1[50..52].copy_from_slice(&0x000Au16.to_be_bytes()); // SAME_UUID | LAST_TAG

    // Block 12: journaled inode table block 5 with intact inode 14 (block 40) & inode 15 (block 41).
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

    // Block 13: journaled block 24 ("2026" directory) containing inode 14 -> "vacation.png".
    write_ext_dir_entry(
        &mut disk[13 * bs..14 * bs],
        0,
        14,
        bs as u16,
        1,
        "vacation.png",
    );

    // Block 14: unowned directory block 29 naming inode 15 -> "orphan.bin".
    write_ext_dir_entry(
        &mut disk[14 * bs..15 * bs],
        0,
        15,
        bs as u16,
        1,
        "orphan.bin",
    );

    // Actual payloads in free blocks 40 & 41.
    disk[40 * bs..40 * bs + vacation_payload.len()].copy_from_slice(vacation_payload);
    disk[41 * bs..41 * bs + orphan_payload.len()].copy_from_slice(orphan_payload);

    disk
}

fn write_single_ext4_extent(iblock: &mut [u8], pblk: u32, len: u16) {
    iblock[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    iblock[2..4].copy_from_slice(&1u16.to_le_bytes());
    iblock[4..6].copy_from_slice(&4u16.to_le_bytes());
    iblock[6..8].copy_from_slice(&0u16.to_le_bytes());
    iblock[12 + 4..12 + 6].copy_from_slice(&len.to_le_bytes());
    iblock[12 + 8..12 + 12].copy_from_slice(&pblk.to_le_bytes());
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

// ---------------------------------------------------------------------------
// B3: APFS, Btrfs, XFS Metadata Undelete & Short-Source Guard
// ---------------------------------------------------------------------------

#[test]
fn stage_b3_btrfs_short_probe_and_metadata_undelete() -> TestResult {
    // Sources shorter than 0x10050 must gracefully skip the Btrfs probe without error.
    let short_mem = MemorySource::new(vec![0u8; 4096]);
    assert_eq!(detect_filesystem(&short_mem)?, FilesystemKind::Unknown);

    // Build synthetic Btrfs image (160 KiB).
    let nodesize = 4096usize;
    let mut disk = vec![0u8; 160 * 1024];
    let payload = b"BTRFS-SUBVOL-RECOVERED-DOCUMENT-SHA256-CHECK";
    let payload_sha = sha256_bytes(payload);
    let data_phys = 0x20000u64;
    disk[data_phys as usize..data_phys as usize + payload.len()].copy_from_slice(payload);

    // Superblock at 0x10000.
    let root_tree_logical = 0x104000u64;
    let root_tree_phys = 0x14000usize;
    let chunk_tree_logical = 0x108000u64;
    let chunk_tree_phys = 0x18000usize;
    let fs_tree_logical = 0x10C000u64;
    let fs_tree_phys = 0x1C000usize;

    {
        let sb = &mut disk[0x10000..0x11000];
        sb[0x40..0x48].copy_from_slice(b"_BHRfS_M");
        sb[0x50..0x58].copy_from_slice(&root_tree_logical.to_le_bytes());
        sb[0x58..0x60].copy_from_slice(&chunk_tree_logical.to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&(160 * 1024u64).to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&(nodesize as u32).to_le_bytes());

        // sys_chunk_array: map logical 0x100000 (len 0x20000) -> phys 0x14000 (wait: make 0x100000 -> 0x20000? Let's map 0x100000..0x110000 -> 0x10000..0x20000, wait: 0x104000->0x14000, 0x108000->0x18000, 0x10C000->0x1C000, and 0x110000->0x20000!).
        // Even simpler: map 0x100000 (len 0x40000) -> phys 0x10000!
        // Then 0x104000 -> 0x14000, 0x108000 -> 0x18000, 0x10C000 -> 0x1C000, and data_logical = 0x110000 -> 0x20000!
        let mut sys = Vec::new();
        sys.extend_from_slice(&0x100u64.to_le_bytes()); // FIRST_CHUNK_TREE_OBJECTID
        sys.push(228); // CHUNK_ITEM_KEY
        sys.extend_from_slice(&0x100000u64.to_le_bytes());
        let mut chunk = vec![0u8; 48 + 32];
        chunk[0..8].copy_from_slice(&0x40000u64.to_le_bytes());
        chunk[44..46].copy_from_slice(&1u16.to_le_bytes());
        chunk[48 + 8..48 + 16].copy_from_slice(&0x10000u64.to_le_bytes());
        sys.extend_from_slice(&chunk);
        sb[0xA0..0xA4].copy_from_slice(&(sys.len() as u32).to_le_bytes());
        sb[0x32B..0x32B + sys.len()].copy_from_slice(&sys);
    }
    // Move payload to 0x20000 -> logical 0x110000 under the 0x100000->0x10000 chunk!
    let data_logical = 0x110000u64;
    let _ = data_logical;

    // Chunk Tree leaf (empty valid leaf).
    disk[chunk_tree_phys + 96..chunk_tree_phys + 100].copy_from_slice(&0u32.to_le_bytes());
    disk[chunk_tree_phys + 100] = 0;

    // Root Tree leaf: ROOT_ITEM (objectid 5, type 132) -> fs_tree_logical.
    let mut root_item = vec![0u8; 184];
    root_item[168..176].copy_from_slice(&256u64.to_le_bytes());
    root_item[176..184].copy_from_slice(&fs_tree_logical.to_le_bytes());
    write_btrfs_leaf(
        &mut disk[root_tree_phys..root_tree_phys + nodesize],
        &[(5, 132, 0, &root_item)],
    );

    // FS Tree leaf: dir 256 -> "docs" (257) -> "notes.txt" (258).
    let mut dir_inode = vec![0u8; 160];
    dir_inode[52..56].copy_from_slice(&0x41EDu32.to_le_bytes());

    let mut file_inode = vec![0u8; 160];
    file_inode[16..24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    file_inode[52..56].copy_from_slice(&0x81A4u32.to_le_bytes());

    let dir_item_docs = build_btrfs_dir_item(257, 2, "docs");
    let dir_item_notes = build_btrfs_dir_item(258, 1, "notes.txt");

    let mut ext_item = vec![0u8; 53];
    ext_item[20] = 1; // FILE_EXTENT_REG
    ext_item[21..29].copy_from_slice(&0x110000u64.to_le_bytes());
    ext_item[29..37].copy_from_slice(&4096u64.to_le_bytes());
    ext_item[45..53].copy_from_slice(&(payload.len() as u64).to_le_bytes());

    write_btrfs_leaf(
        &mut disk[fs_tree_phys..fs_tree_phys + nodesize],
        &[
            (256, 84, 1, &dir_item_docs),
            (257, 1, 0, &dir_inode),
            (257, 84, 1, &dir_item_notes),
            (258, 1, 0, &file_inode),
            (258, 108, 0, &ext_item),
        ],
    );

    let mem = MemorySource::new(disk);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Btrfs);

    let cfg = default_scan_config("btrfs.img");
    let sum = scan_source_reader(&mem, 512, &cfg, &CancellationToken::new(), |_| {}, |_| {})?;
    assert_eq!(sum.filesystem, "Btrfs");

    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("notes.txt"))
        .ok_or("missing notes.txt from Btrfs scan")?;
    assert_eq!(
        cand.virtual_path.as_deref(),
        Some("<Deleted Root>/docs/notes.txt")
    );
    assert_eq!(cand.recoverability, Recoverability::High);

    let out_dir = TempDir::new()?;
    let exp = export_candidates(
        &mem,
        Path::new("btrfs.img"),
        std::slice::from_ref(cand),
        out_dir.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(
        sha256_bytes(&fs::read(
            exp.items[0].destination.as_ref().ok_or("missing dest")?
        )?),
        payload_sha
    );

    Ok(())
}

fn build_btrfs_dir_item(child_ino: u64, ft: u8, name: &str) -> Vec<u8> {
    let mut item = vec![0u8; 30 + name.len()];
    item[0..8].copy_from_slice(&child_ino.to_le_bytes());
    item[27..29].copy_from_slice(&(name.len() as u16).to_le_bytes());
    item[29] = ft;
    item[30..].copy_from_slice(name.as_bytes());
    item
}

fn write_btrfs_leaf(node: &mut [u8], items: &[(u64, u8, u64, &[u8])]) {
    node[96..100].copy_from_slice(&(items.len() as u32).to_le_bytes());
    node[100] = 0;
    let mut data_end = node.len();
    for (i, (obj, ty, off, data)) in items.iter().enumerate() {
        data_end -= data.len();
        node[data_end..data_end + data.len()].copy_from_slice(data);
        let rel = (data_end - 101) as u32;
        let hdr_off = 101 + i * 25;
        node[hdr_off..hdr_off + 8].copy_from_slice(&obj.to_le_bytes());
        node[hdr_off + 8] = *ty;
        node[hdr_off + 9..hdr_off + 17].copy_from_slice(&off.to_le_bytes());
        node[hdr_off + 17..hdr_off + 21].copy_from_slice(&rel.to_le_bytes());
        node[hdr_off + 21..hdr_off + 25].copy_from_slice(&(data.len() as u32).to_le_bytes());
    }
}

#[test]
fn stage_b3_apfs_metadata_undelete_and_export() -> TestResult {
    let payload = b"APFS-OMAP-BTREE-RECOVERED-PDF-PAYLOAD";
    let payload_sha = sha256_bytes(payload);
    let disk = build_synthetic_apfs_container(payload, false);

    let mem = MemorySource::new(disk);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Apfs);
    let cfg = default_scan_config("apfs.img");
    let sum = scan_source_reader(&mem, 512, &cfg, &CancellationToken::new(), |_| {}, |_| {})?;
    assert_eq!(sum.filesystem, "APFS");

    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("deck.pdf"))
        .ok_or("missing deck.pdf from APFS scan")?;
    assert_eq!(
        cand.virtual_path.as_deref(),
        Some("<Deleted Root>/Work/deck.pdf")
    );
    assert_eq!(cand.recoverability, Recoverability::High);

    let out_dir = TempDir::new()?;
    let exp = export_candidates(
        &mem,
        Path::new("apfs.img"),
        std::slice::from_ref(cand),
        out_dir.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(
        sha256_bytes(&fs::read(
            exp.items[0].destination.as_ref().ok_or("missing dest")?
        )?),
        payload_sha
    );
    Ok(())
}

#[test]
fn stage_b3_xfs_ag_btree_dinode_and_bmbt_undelete() -> TestResult {
    let bs = 4096usize;
    let total_blocks = 32usize;
    let mut disk = vec![0u8; total_blocks * bs];
    let payload = b"XFS-V5-BMBT-RECOVERED-CRASH-LOG-2026";
    let payload_sha = sha256_bytes(payload);
    disk[12 * bs..12 * bs + payload.len()].copy_from_slice(payload);

    // Superblock at 0 (v5, 1 AG, 4096B blocks, 512B sect, 512B dinodes, 8 inopblock).
    {
        let sb = &mut disk[0..512];
        sb[0..4].copy_from_slice(b"XFSB");
        sb[4..8].copy_from_slice(&(bs as u32).to_be_bytes());
        sb[8..16].copy_from_slice(&(total_blocks as u64).to_be_bytes());
        sb[56..64].copy_from_slice(&64u64.to_be_bytes()); // root_ino = 64 (ag_blk 8, slot 0)
        sb[84..88].copy_from_slice(&(total_blocks as u32).to_be_bytes());
        sb[88..92].copy_from_slice(&1u32.to_be_bytes());
        sb[100..102].copy_from_slice(&0xB4A5u16.to_be_bytes()); // v5
        sb[102..104].copy_from_slice(&512u16.to_be_bytes());
        sb[104..106].copy_from_slice(&512u16.to_be_bytes());
        sb[106..108].copy_from_slice(&8u16.to_be_bytes());
        sb[120] = 12;
        sb[121] = 9;
        sb[122] = 9;
        sb[123] = 3; // inopblog = 3
        sb[124] = 5; // agblklog = 5
    }

    // XAGF at sector 1 (offset 512): bno_root = block 2.
    disk[512..516].copy_from_slice(b"XAGF");
    disk[512 + 16..512 + 20].copy_from_slice(&2u32.to_be_bytes());
    disk[2 * bs..2 * bs + 4].copy_from_slice(&0x4142_3342u32.to_be_bytes()); // AB3B
    disk[2 * bs + 4..2 * bs + 6].copy_from_slice(&0u16.to_be_bytes());
    disk[2 * bs + 6..2 * bs + 8].copy_from_slice(&1u16.to_be_bytes());
    disk[2 * bs + 56..2 * bs + 60].copy_from_slice(&12u32.to_be_bytes()); // free start block 12
    disk[2 * bs + 60..2 * bs + 64].copy_from_slice(&8u32.to_be_bytes()); // count 8 blocks

    // XAGI at sector 2 (offset 1024): ino_root = block 3.
    disk[1024..1028].copy_from_slice(b"XAGI");
    disk[1024 + 20..1024 + 24].copy_from_slice(&3u32.to_be_bytes());
    disk[3 * bs..3 * bs + 4].copy_from_slice(&0x4941_3342u32.to_be_bytes()); // IA3B
    disk[3 * bs + 4..3 * bs + 6].copy_from_slice(&0u16.to_be_bytes());
    disk[3 * bs + 6..3 * bs + 8].copy_from_slice(&1u16.to_be_bytes());
    disk[3 * bs + 56..3 * bs + 60].copy_from_slice(&64u32.to_be_bytes()); // ir_startino = 64
    // Bit 2 (inode 66) marked free/unlinked in ir_free!
    disk[3 * bs + 64..3 * bs + 72].copy_from_slice(&(1u64 << 2).to_be_bytes());

    // Dinode 64 (root) at block 8, slot 0: sfdir3 -> "logs" (ino 65).
    {
        let d64 = &mut disk[8 * bs..8 * bs + 512];
        d64[0..2].copy_from_slice(&0x494Eu16.to_be_bytes());
        d64[2..4].copy_from_slice(&0x41EDu16.to_be_bytes());
        d64[4] = 3; // v3
        d64[5] = 1; // LOCAL (sfdir3)
        d64[16..20].copy_from_slice(&2u32.to_be_bytes());
        let sf = &mut d64[176..];
        sf[0] = 1; // count = 1
        sf[1] = 0; // 4-byte inos
        sf[2..6].copy_from_slice(&64u32.to_be_bytes());
        sf[6] = 4; // namelen "logs"
        sf[7..9].copy_from_slice(&0u16.to_be_bytes());
        sf[9..13].copy_from_slice(b"logs");
        sf[13] = 2; // ftype = dir
        sf[14..18].copy_from_slice(&65u32.to_be_bytes());
    }

    // Dinode 65 ("logs") at block 8, slot 1: XDB3 block dir at block 9 -> "crash.log" (ino 66).
    {
        let d65 = &mut disk[8 * bs + 512..8 * bs + 1024];
        d65[0..2].copy_from_slice(&0x494Eu16.to_be_bytes());
        d65[2..4].copy_from_slice(&0x41EDu16.to_be_bytes());
        d65[4] = 3;
        d65[5] = 2; // EXTENTS
        d65[16..20].copy_from_slice(&2u32.to_be_bytes());
        d65[76..80].copy_from_slice(&1u32.to_be_bytes());
        write_xfs_bmbt_rec(&mut d65[176..192], 0, 9, 1);

        let b9 = &mut disk[9 * bs..10 * bs];
        b9[0..4].copy_from_slice(&0x5844_4233u32.to_be_bytes()); // XDB3
        let ent = &mut b9[64..];
        ent[0..8].copy_from_slice(&66u64.to_be_bytes());
        ent[8] = 9; // "crash.log"
        ent[9..18].copy_from_slice(b"crash.log");
        ent[18] = 1; // ftype = reg
    }

    // Dinode 66 (unlinked regular file "crash.log") at block 8, slot 2: bmbt_rec -> block 12.
    {
        let d66 = &mut disk[8 * bs + 1024..8 * bs + 1536];
        d66[0..2].copy_from_slice(&0x494Eu16.to_be_bytes());
        d66[2..4].copy_from_slice(&0x81A4u16.to_be_bytes());
        d66[4] = 3;
        d66[5] = 2; // EXTENTS
        d66[16..20].copy_from_slice(&0u32.to_be_bytes()); // nlink = 0
        d66[56..64].copy_from_slice(&(payload.len() as i64).to_be_bytes());
        d66[76..80].copy_from_slice(&1u32.to_be_bytes());
        write_xfs_bmbt_rec(&mut d66[176..192], 0, 12, 1);
    }

    let mem = MemorySource::new(disk);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Xfs);

    let cfg = default_scan_config("xfs.img");
    let sum = scan_source_reader(&mem, 512, &cfg, &CancellationToken::new(), |_| {}, |_| {})?;
    assert_eq!(sum.filesystem, "XFS");

    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("crash.log"))
        .ok_or("missing crash.log from XFS scan")?;
    assert_eq!(
        cand.virtual_path.as_deref(),
        Some("<Deleted Root>/logs/crash.log")
    );
    assert_eq!(cand.recoverability, Recoverability::High);

    let out_dir = TempDir::new()?;
    let exp = export_candidates(
        &mem,
        Path::new("xfs.img"),
        std::slice::from_ref(cand),
        out_dir.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(
        sha256_bytes(&fs::read(
            exp.items[0].destination.as_ref().ok_or("missing dest")?
        )?),
        payload_sha
    );
    Ok(())
}

fn write_xfs_bmbt_rec(rec: &mut [u8], startoff: u64, startblock: u64, blockcount: u64) {
    let hi = ((startoff & 0x003F_FFFF_FFFF_FFFF) << 9) | ((startblock >> 43) & 0x1FF);
    let lo = ((startblock & 0x07FF_FFFF_FFFF) << 21) | (blockcount & 0x1F_FFFF);
    rec[0..8].copy_from_slice(&hi.to_be_bytes());
    rec[8..16].copy_from_slice(&lo.to_be_bytes());
}

// ---------------------------------------------------------------------------
// B4: LUKS2 (PBKDF2 & Argon2id), BitLocker, FileVault In-RAM Unlock
// ---------------------------------------------------------------------------

#[test]
fn stage_b4_luks2_pbkdf2_and_argon2id_unlock_and_dos_bounds() -> TestResult {
    let inner_plain =
        build_synthetic_ext4_htree_image(b"LUKS2-DECRYPTED-EXT4-FILE-SHA256", b"LUKS2-ORPHAN");
    let expected_sha = sha256_bytes(b"LUKS2-DECRYPTED-EXT4-FILE-SHA256");

    let volume_key = [0x3Cu8; 32]; // AES-XTS-128 (32 bytes = 256-bit XTS key)
    let sector_size = 512usize;
    let data_offset = 65536usize;
    let area0_offset = 16384usize;
    let area1_offset = 32768usize;

    let mut container = vec![0u8; data_offset + inner_plain.len()];

    // Encrypt inner filesystem into data segment with aes-xts-plain64.
    let mut enc_seg = inner_plain.clone();
    for (sec_idx, chunk) in enc_seg.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&volume_key, sec_idx as u64, chunk)?;
    }
    container[data_offset..].copy_from_slice(&enc_seg);

    // Keyslot 0: PBKDF2-HMAC-SHA256 ("pbkdf2-pass"), 100 stripes, aes-xts-plain64.
    let stripes = 100usize;
    let area_len = (stripes * volume_key.len()).div_ceil(sector_size) * sector_size;
    let rng0 = vec![0x5Au8; (stripes - 1) * volume_key.len()];
    let split0 = af_split(&volume_key, stripes, &rng0)?;
    let mut slot0_key = [0u8; 32];
    let salt0 = b"luks2-pbkdf-salt";
    pbkdf2_hmac_sha256(b"pbkdf2-pass", salt0, 100, &mut slot0_key)?;
    let mut area0 = vec![0u8; area_len];
    area0[..split0.len()].copy_from_slice(&split0);
    for (i, sec) in area0.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&slot0_key, i as u64, sec)?;
    }
    container[area0_offset..area0_offset + area0.len()].copy_from_slice(&area0);

    // Keyslot 1: Argon2id ("argon2-pass"), 100 stripes, aes-xts-plain64.
    let salt1 = b"luks2-argon-salt";
    let slot1_key = argon2id_derive(b"argon2-pass", salt1, 2, 32, 2, 32)?;
    let split1 = af_split(&volume_key, stripes, &rng0)?;
    let mut area1 = vec![0u8; area_len];
    area1[..split1.len()].copy_from_slice(&split1);
    for (i, sec) in area1.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&slot1_key, i as u64, sec)?;
    }
    container[area1_offset..area1_offset + area1.len()].copy_from_slice(&area1);

    // Digest for volume_key.
    let dig_salt = b"luks2-digest-slt";
    let mut dig_hash = [0u8; 32];
    pbkdf2_hmac_sha256(&volume_key, dig_salt, 50, &mut dig_hash)?;

    let json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": {
                    "type": "raw",
                    "offset": area0_offset.to_string(),
                    "size": area_len.to_string(),
                    "encryption": "aes-xts-plain64",
                    "key_size": 32
                },
                "kdf": {
                    "type": "pbkdf2",
                    "hash": "sha256",
                    "iterations": 100,
                    "salt": encode_base64(salt0)
                },
                "af": { "type": "luks1", "stripes": stripes, "hash": "sha256" }
            },
            "1": {
                "type": "luks2",
                "key_size": 32,
                "area": {
                    "type": "raw",
                    "offset": area1_offset.to_string(),
                    "size": area_len.to_string(),
                    "encryption": "aes-xts-plain64",
                    "key_size": 32
                },
                "kdf": {
                    "type": "argon2id",
                    "time": 2,
                    "memory": 32,
                    "cpus": 2,
                    "salt": encode_base64(salt1)
                },
                "af": { "type": "luks1", "stripes": stripes, "hash": "sha256" }
            }
        },
        "segments": {
            "0": {
                "type": "crypt",
                "offset": data_offset.to_string(),
                "size": "dynamic",
                "iv_tweak": "0",
                "encryption": "aes-xts-plain64",
                "sector_size": 512
            }
        },
        "digests": {
            "0": {
                "type": "pbkdf2",
                "keyslots": ["0", "1"],
                "segments": ["0"],
                "hash": "sha256",
                "iterations": 50,
                "salt": encode_base64(dig_salt),
                "digest": encode_base64(&dig_hash)
            }
        }
    });
    let json_bytes = serde_json::to_vec(&json)?;
    container[0..6].copy_from_slice(b"LUKS\xba\xbe");
    container[6..8].copy_from_slice(&2u16.to_be_bytes());
    container[8..16].copy_from_slice(&(16384u64).to_be_bytes());
    container[24..34].copy_from_slice(b"BROOMIE_L2");
    container[168..177].copy_from_slice(b"1111-2222");
    container[4096..4096 + json_bytes.len()].copy_from_slice(&json_bytes);

    let tmp = TempDir::new()?;
    let (img_path, img_sha) = write_readonly_image(tmp.path(), "luks2.img", &container)?;
    let src: Arc<dyn ReadAt> = Arc::new(SourceFile::open(&img_path)?);

    // 1. Unlock via PBKDF2 keyslot 0 and scan ext4 inside.
    let unlocked_pbkdf2 = unlock_encrypted_source_in_ram(
        Arc::clone(&src),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("pbkdf2-pass".to_string())),
    )?;
    assert_eq!(
        unlocked_pbkdf2.info().container_kind,
        EncryptedContainerKind::Luks2
    );
    assert!(unlocked_pbkdf2.info().read_only);

    let cfg = default_scan_config("luks2_unlocked.img");
    let sum = scan_source_reader(
        &unlocked_pbkdf2,
        512,
        &cfg,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("vacation.png"))
        .ok_or("missing vacation.png inside unlocked LUKS2 ext4")?;
    let out_dir = TempDir::new()?;
    let exp = export_candidates(
        &unlocked_pbkdf2,
        Path::new("unlocked://luks2.img"),
        std::slice::from_ref(cand),
        out_dir.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(
        sha256_bytes(&fs::read(
            exp.items[0].destination.as_ref().ok_or("missing dest")?
        )?),
        expected_sha
    );

    // 2. Unlock via Argon2id keyslot 1 and verify identical decrypted byte stream.
    let unlocked_argon2 = unlock_encrypted_source_in_ram(
        Arc::clone(&src),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("argon2-pass".to_string())),
    )?;
    let mut b_a = vec![0u8; 4096];
    let mut b_b = vec![0u8; 4096];
    unlocked_pbkdf2.read_exact_or_eof(0, &mut b_a)?;
    unlocked_argon2.read_exact_or_eof(0, &mut b_b)?;
    assert_eq!(b_a, b_b);

    // 3. Wrong passphrase must fail closed.
    let bad = unlock_encrypted_source_in_ram(
        Arc::clone(&src),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("wrong-pass".to_string())),
    );
    assert!(matches!(bad, Err(RecoveryError::PermissionDenied { .. })));

    // 4. DoS bounds check: reject header claiming >1 GiB Argon2id memory or >16384 AF stripes.
    let mut evil = container.clone();
    let evil_json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "argon2id", "time": 2, "memory": MAX_ARGON2_MEMORY_KIB + 1024, "cpus": 1, "salt": encode_base64(salt1) },
                "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
            }
        },
        "segments": {},
        "digests": {}
    });
    let ej = serde_json::to_vec(&evil_json)?;
    evil[4096..16384].fill(0);
    evil[4096..4096 + ej.len()].copy_from_slice(&ej);
    assert!(matches!(
        unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(evil)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("x".into()))
        ),
        Err(RecoveryError::InvalidFormat(_))
    ));

    let mut evil_af = container.clone();
    let evil_af_json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": MAX_PBKDF2_ITERATIONS, "salt": encode_base64(salt0) },
                "af": { "type": "luks1", "stripes": MAX_AF_STRIPES + 1, "hash": "sha256" }
            }
        },
        "segments": {},
        "digests": {}
    });
    let eaf = serde_json::to_vec(&evil_af_json)?;
    evil_af[4096..16384].fill(0);
    evil_af[4096..4096 + eaf.len()].copy_from_slice(&eaf);
    assert!(matches!(
        unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(evil_af)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("x".into()))
        ),
        Err(RecoveryError::InvalidFormat(_))
    ));

    assert_source_unchanged(&img_path, &img_sha)?;
    Ok(())
}

#[test]
fn stage_b4_bitlocker_xts_cbc_unlock_and_diffuser_rejection() -> TestResult {
    // Inner plaintext ext4 filesystem.
    let inner_plain =
        build_synthetic_ext4_htree_image(b"BITLOCKER-XTS-RECOVERED-SHA256", b"BL-ORPHAN");
    let expected_sha = sha256_bytes(b"BITLOCKER-XTS-RECOVERED-SHA256");

    // 48-digit BitLocker recovery password: 8 groups of 6 digits each = (word * 11).
    let words: [u16; 8] = [1234, 5678, 9012, 3456, 7890, 1111, 2222, 3333];
    let rec_pw: String = words
        .iter()
        .map(|&w| format!("{:06}", u32::from(w) * 11))
        .collect::<Vec<_>>()
        .join("-");
    let mut rec_bytes = [0u8; 16];
    for (i, w) in words.iter().enumerate() {
        rec_bytes[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
    }
    let rec_initial_hash = sha256_bytes(&rec_bytes);

    let vmk = [0x77u8; 32];
    let fvek = [0x55u8; 32]; // AES-XTS-128

    let bl_xts =
        build_synthetic_bitlocker_image(&inner_plain, 0x8004, &rec_initial_hash, &vmk, &fvek)?;
    let tmp = TempDir::new()?;
    let (xts_path, xts_sha) = write_readonly_image(tmp.path(), "bitlocker_xts.img", &bl_xts)?;
    let xts_src: Arc<dyn ReadAt> = Arc::new(SourceFile::open(&xts_path)?);

    let unlocked = unlock_encrypted_source_in_ram(
        Arc::clone(&xts_src),
        &UnlockCredential::RecoveryPassword(SecretRecoveryKey::new(rec_pw.clone())),
    )?;
    assert_eq!(
        unlocked.info().container_kind,
        EncryptedContainerKind::BitLocker
    );

    let cfg = default_scan_config("bitlocker_unlocked.img");
    let sum = scan_source_reader(
        &unlocked,
        512,
        &cfg,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("vacation.png"))
        .ok_or("missing vacation.png inside unlocked BitLocker ext4")?;
    let out_dir = TempDir::new()?;
    let exp = export_candidates(
        &unlocked,
        Path::new("unlocked://bitlocker_xts.img"),
        std::slice::from_ref(cand),
        out_dir.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(
        sha256_bytes(&fs::read(
            exp.items[0].destination.as_ref().ok_or("missing dest")?
        )?),
        expected_sha
    );
    assert_source_unchanged(&xts_path, &xts_sha)?;

    // Test AES-CBC-256 (0x8003) with passphrase unlock.
    let mut utf16 = Vec::new();
    for u in "BitLocker-Pass-2026".encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    let pw_initial_hash = sha256_bytes(&sha256_bytes(&utf16));
    let bl_cbc = build_synthetic_bitlocker_image(
        &inner_plain,
        0x8003,
        &pw_initial_hash,
        &vmk,
        &[0x66u8; 32],
    )?;
    let unlocked_cbc = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(bl_cbc)),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("BitLocker-Pass-2026".to_string())),
    )?;
    assert_eq!(unlocked_cbc.info().cipher, "aes-cbc-256-bitlocker");
    let mut sec1 = vec![0u8; 512];
    unlocked_cbc.read_exact_or_eof(1024, &mut sec1)?;
    assert_eq!(&sec1[0x38..0x3A], &[0x53, 0xEF]);

    // Legacy BitLocker AES-CBC + Elephant Diffuser (0x8000 / 0x8001) when FVEK carries 0x8001
    // with truncated 32-byte key must fail cleanly with InvalidFormat; valid 64-byte FVEK unlocks.
    let mut bl_diffuser_short = build_synthetic_bitlocker_image(
        &inner_plain,
        0x8001,
        &pw_initial_hash,
        &[0x33u8; 32],
        &[0x44u8; 32],
    )?;
    let fve_off = u64::from_le_bytes(bl_diffuser_short[176..184].try_into()?) as usize;
    bl_diffuser_short[fve_off + 100..fve_off + 102].copy_from_slice(&0x8001u16.to_le_bytes());
    let diffuser_res = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(bl_diffuser_short)),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("BitLocker-Pass-2026".to_string())),
    );
    assert!(matches!(diffuser_res, Err(RecoveryError::InvalidFormat(_))));
    let _ = (bl_xts, rec_pw);

    Ok(())
}

fn build_synthetic_bitlocker_image(
    inner_plain: &[u8],
    alg: u16,
    initial_hash: &[u8; 32],
    vmk: &[u8; 32],
    fvek: &[u8; 32],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut img = inner_plain.to_vec();
    let fve_offset = img.len();
    let orig_boot = img[0..512].to_vec();

    // Encrypt volume sectors in-place (for CBC, using sector byte offset encrypted with FVEK as IV;
    // for XTS, using plain64 sector number).
    if alg == 0x8004 {
        for (sec_idx, chunk) in img.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            aes_xts_encrypt_sector(fvek, sec_idx as u64, chunk)?;
        }
    } else if alg == 0x8003 {
        let aes = broomie_recovery::crypto_unlock::AesKey::new(fvek)?;
        for (sec_idx, chunk) in img.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            let mut iv = [0u8; 16];
            iv[..8].copy_from_slice(&((sec_idx as u64) * 512).to_le_bytes());
            aes.encrypt_block(&mut iv);
            aes_cbc_encrypt_in_place(fvek, &iv, chunk)?;
        }
    }

    // Relocate original plaintext sector 0 after FVE metadata so BitLocker header block restores it.
    let relocated_off = fve_offset + 4096;
    img.resize(relocated_off + 512, 0);
    img[relocated_off..relocated_off + 512].copy_from_slice(&orig_boot);

    // Overwrite sector 0 with BitLocker VBR.
    img[0..512].fill(0);
    img[3..11].copy_from_slice(b"-FVE-FS-");
    img[11..13].copy_from_slice(&512u16.to_le_bytes());
    img[176..184].copy_from_slice(&(fve_offset as u64).to_le_bytes());

    // Build FVE metadata entries:
    let salt = [0x12u8; 16];
    let stretched = bitlocker_stretch_key(initial_hash, &salt);
    let mut vmk_payload = Vec::with_capacity(44);
    vmk_payload.extend_from_slice(&44u16.to_le_bytes());
    vmk_payload.extend_from_slice(&0u16.to_le_bytes());
    vmk_payload.extend_from_slice(&0x0001u16.to_le_bytes());
    vmk_payload.extend_from_slice(&0u16.to_le_bytes());
    vmk_payload.extend_from_slice(&0x2000u16.to_le_bytes());
    vmk_payload.extend_from_slice(&0u16.to_le_bytes());
    vmk_payload.extend_from_slice(vmk);
    let vmk_nonce = [0x21u8; 12];
    let (vmk_ct, vmk_tag) = aes_ccm_encrypt(&*stretched, &vmk_nonce, &[], &vmk_payload)?;

    let stretch_len = 8 + 20;
    let mut stretch_entry = vec![0u8; stretch_len];
    stretch_entry[0..2].copy_from_slice(&(stretch_len as u16).to_le_bytes());
    stretch_entry[2..4].copy_from_slice(&0x0000u16.to_le_bytes());
    stretch_entry[4..6].copy_from_slice(&0x0006u16.to_le_bytes());
    stretch_entry[8 + 4..8 + 20].copy_from_slice(&salt);

    let vmk_ccm_len = 8 + 12 + 16 + vmk_ct.len();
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
    vmk_entry[2..4].copy_from_slice(&0x0002u16.to_le_bytes());
    vmk_entry[4..6].copy_from_slice(&0x0008u16.to_le_bytes());

    let mut fvek_payload = Vec::with_capacity(44);
    fvek_payload.extend_from_slice(&44u16.to_le_bytes());
    fvek_payload.extend_from_slice(&0u16.to_le_bytes());
    fvek_payload.extend_from_slice(&0x0001u16.to_le_bytes());
    fvek_payload.extend_from_slice(&0u16.to_le_bytes());
    fvek_payload.extend_from_slice(&alg.to_le_bytes());
    fvek_payload.extend_from_slice(&0u16.to_le_bytes());
    fvek_payload.extend_from_slice(fvek);
    let fvek_nonce = [0x33u8; 12];
    let (fvek_ct, fvek_tag) = aes_ccm_encrypt(vmk, &fvek_nonce, &[], &fvek_payload)?;
    let fvek_entry_len = 8 + 12 + 16 + fvek_ct.len();
    let mut fvek_entry = vec![0u8; fvek_entry_len];
    fvek_entry[0..2].copy_from_slice(&(fvek_entry_len as u16).to_le_bytes());
    fvek_entry[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
    fvek_entry[4..6].copy_from_slice(&0x0005u16.to_le_bytes());
    fvek_entry[8..20].copy_from_slice(&fvek_nonce);
    fvek_entry[20..36].copy_from_slice(&fvek_tag);
    fvek_entry[36..].copy_from_slice(&fvek_ct);

    let hdr_blk_len = 8 + 16;
    let mut hdr_blk_entry = vec![0u8; hdr_blk_len];
    hdr_blk_entry[0..2].copy_from_slice(&(hdr_blk_len as u16).to_le_bytes());
    hdr_blk_entry[2..4].copy_from_slice(&0x000Bu16.to_le_bytes());
    hdr_blk_entry[4..6].copy_from_slice(&0x0001u16.to_le_bytes());
    hdr_blk_entry[8..16].copy_from_slice(&(relocated_off as u64).to_le_bytes());
    hdr_blk_entry[16..24].copy_from_slice(&512u64.to_le_bytes());

    let meta_size = 112 + vmk_entry.len() + fvek_entry.len() + hdr_blk_entry.len();
    let fve = &mut img[fve_offset..fve_offset + meta_size];
    fve[0..8].copy_from_slice(b"-FVE-FS-");
    fve[64..68].copy_from_slice(&(meta_size as u32).to_le_bytes());
    fve[68..72].copy_from_slice(&1u32.to_le_bytes());
    fve[72..76].copy_from_slice(&48u32.to_le_bytes()); // header_size
    fve[100..102].copy_from_slice(&alg.to_le_bytes());
    let mut pos = 112usize;
    fve[pos..pos + vmk_entry.len()].copy_from_slice(&vmk_entry);
    pos += vmk_entry.len();
    fve[pos..pos + fvek_entry.len()].copy_from_slice(&fvek_entry);
    pos += fvek_entry.len();
    fve[pos..pos + hdr_blk_entry.len()].copy_from_slice(&hdr_blk_entry);

    Ok(img)
}

#[test]
fn stage_b4_filevault_apfs_unlock_and_scan_roundtrip() -> TestResult {
    let payload = b"FILEVAULT-APFS-AES-XTS-128-RECOVERED-DECK";
    let payload_sha = sha256_bytes(payload);
    let mut container = build_synthetic_apfs_container(payload, true);

    let bs = 4096usize;
    let vek = [0x99u8; 32]; // AES-XTS-128 (16B key1 + 16B key2)
    let kek = [0x44u8; 32];
    let salt = [0x7Au8; 16];
    let iterations = 150u64;
    let mut pbkdf_key = Zeroizing::new(vec![0u8; 32]);
    pbkdf2_hmac_sha256(b"filevault-secret", &salt, iterations, &mut pbkdf_key)?;

    let wrapped_kek = aes_key_wrap(&pbkdf_key, &kek)?; // 40 bytes
    let wrapped_vek = aes_key_wrap(&kek, &vek)?; // 40 bytes

    // Build DER KEK blob: SEQUENCE { OCTET STRING(wrapped_kek), INTEGER(iterations), OCTET STRING(salt) }
    let mut der_kek = vec![0x30, 0];
    der_kek.push(0x04);
    der_kek.push(wrapped_kek.len() as u8);
    der_kek.extend_from_slice(&wrapped_kek);
    der_kek.push(0x02);
    der_kek.push(2);
    der_kek.extend_from_slice(&(iterations as u16).to_be_bytes());
    der_kek.push(0x04);
    der_kek.push(salt.len() as u8);
    der_kek.extend_from_slice(&salt);
    der_kek[1] = (der_kek.len() - 2) as u8;

    let nx_uuid = [0x1Au8; 16];
    let vol_uuid = [0x2Bu8; 16];
    container[72..88].copy_from_slice(&nx_uuid);

    // Place container keybag at block 10 and volume keybag at block 11, encrypted in 512-byte AES-XTS-128 units.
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

    // Set NX_CRYPTO_SW (0x4) and nx_keylocker in NXSB block 0.
    container[0x4F0..0x4F8].copy_from_slice(&0x4u64.to_le_bytes());
    container[0x510..0x518].copy_from_slice(&(kl_blk as u64).to_le_bytes());
    container[0x518..0x520].copy_from_slice(&1u64.to_le_bytes());

    // Encrypt volume metadata & extent blocks (3..) in 512-byte AES-XTS-128 sectors;
    // keep block 0 (NXSB), blocks 1..=2 (container OMAP), and keybags plaintext to VEK.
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

    let tmp = TempDir::new()?;
    let (fv_path, fv_sha) = write_readonly_image(tmp.path(), "filevault.img", &container)?;
    let fv_src: Arc<dyn ReadAt> = Arc::new(SourceFile::open(&fv_path)?);

    let mut hdr = [0u8; 4096];
    fv_src.read_exact_or_eof(0, &mut hdr)?;
    assert_eq!(
        detect_encryption_from_header(&hdr),
        EncryptionStatus::FileVault
    );

    let unlocked = unlock_encrypted_source_in_ram(
        Arc::clone(&fv_src),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("filevault-secret".to_string())),
    )?;
    assert_eq!(
        unlocked.info().container_kind,
        EncryptedContainerKind::FileVault
    );

    let cfg = default_scan_config("filevault_unlocked.img");
    let sum = scan_source_reader(
        &unlocked,
        4096,
        &cfg,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(sum.filesystem, "APFS");

    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("deck.pdf"))
        .ok_or("missing deck.pdf inside unlocked FileVault APFS")?;
    let out_dir = TempDir::new()?;
    let exp = export_candidates(
        &unlocked,
        Path::new("unlocked://filevault.img"),
        std::slice::from_ref(cand),
        out_dir.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(
        sha256_bytes(&fs::read(
            exp.items[0].destination.as_ref().ok_or("missing dest")?
        )?),
        payload_sha
    );
    assert_source_unchanged(&fv_path, &fv_sha)?;

    Ok(())
}

fn write_apfs_keybag(blk: &mut [u8], uuid: [u8; 16], entries: &[(u16, &[u8])]) {
    blk[32..34].copy_from_slice(&2u16.to_le_bytes()); // kl_version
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

fn build_synthetic_apfs_container(payload: &[u8], reserve_keybag_blocks: bool) -> Vec<u8> {
    let bs = 4096usize;
    let total_blocks = 24usize;
    let mut disk = vec![0u8; total_blocks * bs];

    let _ = reserve_keybag_blocks;
    // Layout:
    // 0: NXSB
    // 1: Container OMAP phys
    // 2: Container OMAP B-tree leaf (OID 100 -> paddr 3)
    // 3: APSB volume superblock
    // 4: Volume OMAP phys
    // 5: Volume OMAP B-tree leaf (OID 200 -> paddr 6)
    // 6: FS Root B-tree leaf (folder "Work" ino 16, file "deck.pdf" ino 17, extent block 14)
    // 14: file payload

    // Block 0: NXSB.
    disk[24..28].copy_from_slice(&0x0001u32.to_le_bytes());
    disk[32..36].copy_from_slice(b"NXSB");
    disk[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
    disk[40..48].copy_from_slice(&(total_blocks as u64).to_le_bytes());
    disk[160..168].copy_from_slice(&1u64.to_le_bytes()); // nx_omap_oid = 1
    disk[184..188].copy_from_slice(&1u32.to_le_bytes()); // nx_max_file_systems = 1
    disk[188..196].copy_from_slice(&100u64.to_le_bytes()); // fs_oid[0] = 100

    // Block 1 & 2: Container OMAP.
    disk[bs + 24..bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
    disk[bs + 48..bs + 56].copy_from_slice(&2u64.to_le_bytes());
    write_apfs_omap_leaf(&mut disk[2 * bs..3 * bs], 100, 3);

    // Block 3: APSB.
    disk[3 * bs + 24..3 * bs + 28].copy_from_slice(&0x000Du32.to_le_bytes());
    disk[3 * bs + 32..3 * bs + 36].copy_from_slice(b"APSB");
    disk[3 * bs + 120..3 * bs + 128].copy_from_slice(&4u64.to_le_bytes()); // apfs_omap_oid = 4
    disk[3 * bs + 128..3 * bs + 136].copy_from_slice(&200u64.to_le_bytes()); // apfs_root_tree_oid = 200

    // Block 4 & 5: Volume OMAP.
    disk[4 * bs + 24..4 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
    disk[4 * bs + 48..4 * bs + 56].copy_from_slice(&5u64.to_le_bytes());
    write_apfs_omap_leaf(&mut disk[5 * bs..6 * bs], 200, 6);

    // Block 6: FS Root B-tree leaf.
    let dir_ino_key = ((3u64 << 60) | 16u64).to_le_bytes();
    let mut dir_ino_val = vec![0u8; 92];
    dir_ino_val[0..8].copy_from_slice(&2u64.to_le_bytes());
    dir_ino_val[8..16].copy_from_slice(&16u64.to_le_bytes());
    dir_ino_val[80..82].copy_from_slice(&0x41EDu16.to_le_bytes());

    let drec_work_key = build_apfs_drec_key(2, "Work");
    let mut drec_work_val = vec![0u8; 18];
    drec_work_val[0..8].copy_from_slice(&16u64.to_le_bytes());
    drec_work_val[16..18].copy_from_slice(&4u16.to_le_bytes()); // DT_DIR

    let file_ino_key = ((3u64 << 60) | 17u64).to_le_bytes();
    let file_ino_val = build_apfs_file_inode_val(16, 1017, payload.len() as u64);

    let drec_file_key = build_apfs_drec_key(16, "deck.pdf");
    let mut drec_file_val = vec![0u8; 18];
    drec_file_val[0..8].copy_from_slice(&17u64.to_le_bytes());
    drec_file_val[16..18].copy_from_slice(&8u16.to_le_bytes()); // DT_REG

    let mut ext_key = Vec::with_capacity(16);
    ext_key.extend_from_slice(&((8u64 << 60) | 1017u64).to_le_bytes());
    ext_key.extend_from_slice(&0u64.to_le_bytes());
    let mut ext_val = vec![0u8; 24];
    ext_val[0..8].copy_from_slice(&(bs as u64).to_le_bytes());
    ext_val[8..16].copy_from_slice(&14u64.to_le_bytes()); // phys block 14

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

    // Payload at block 14.
    disk[14 * bs..14 * bs + payload.len()].copy_from_slice(payload);

    disk
}

fn write_apfs_omap_leaf(blk: &mut [u8], oid: u64, paddr: u64) {
    let bs = blk.len();
    blk[24..28].copy_from_slice(&0x0002u32.to_le_bytes()); // OBJ_TYPE_BTREE
    blk[32..34].copy_from_slice(&0x0007u16.to_le_bytes()); // ROOT | LEAF | FIXED_KV_SIZE
    blk[34..36].copy_from_slice(&0u16.to_le_bytes());
    blk[36..40].copy_from_slice(&1u32.to_le_bytes());
    blk[40..42].copy_from_slice(&0u16.to_le_bytes()); // toc_off = 0 -> 56
    blk[42..44].copy_from_slice(&4u16.to_le_bytes()); // toc_len = 4

    let val_end = bs - 40;
    let v_start = val_end - 16;
    blk[56..58].copy_from_slice(&0u16.to_le_bytes()); // k_off
    blk[58..60].copy_from_slice(&16u16.to_le_bytes()); // v_off

    let k_start = 60;
    blk[k_start..k_start + 8].copy_from_slice(&oid.to_le_bytes());
    blk[k_start + 8..k_start + 16].copy_from_slice(&1u64.to_le_bytes());

    blk[v_start + 8..v_start + 16].copy_from_slice(&paddr.to_le_bytes());
}

fn write_apfs_var_leaf(blk: &mut [u8], recs: &[(&[u8], &[u8])]) {
    let bs = blk.len();
    blk[24..28].copy_from_slice(&0x0002u32.to_le_bytes());
    blk[32..34].copy_from_slice(&0x0003u16.to_le_bytes()); // ROOT | LEAF (variable KV)
    blk[34..36].copy_from_slice(&0u16.to_le_bytes());
    blk[36..40].copy_from_slice(&(recs.len() as u32).to_le_bytes());
    let toc_len = recs.len() * 8;
    blk[40..42].copy_from_slice(&0u16.to_le_bytes());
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
    let len_with_nul = (name.len() + 1) as u32;
    key.extend_from_slice(&len_with_nul.to_le_bytes());
    key.extend_from_slice(name.as_bytes());
    key.push(0);
    key
}

fn build_apfs_file_inode_val(parent_id: u64, private_id: u64, size: u64) -> Vec<u8> {
    let mut val = vec![0u8; 92 + 4 + 4 + 16];
    val[0..8].copy_from_slice(&parent_id.to_le_bytes());
    val[8..16].copy_from_slice(&private_id.to_le_bytes());
    val[80..82].copy_from_slice(&0x81A4u16.to_le_bytes());
    val[92..94].copy_from_slice(&1u16.to_le_bytes()); // xf_num_exts = 1
    val[94..96].copy_from_slice(&16u16.to_le_bytes()); // xf_used_data
    val[96] = 8; // INO_EXT_TYPE_DSTREAM
    val[98..100].copy_from_slice(&16u16.to_le_bytes());
    val[100..108].copy_from_slice(&size.to_le_bytes());
    val
}

fn encode_base64(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TBL[usize::from(b0 >> 2)] as char);
        out.push(TBL[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        if chunk.len() > 1 {
            out.push(TBL[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TBL[usize::from(b2 & 0x3F)] as char);
        } else {
            out.push('=');
        }
    }
    out
}
