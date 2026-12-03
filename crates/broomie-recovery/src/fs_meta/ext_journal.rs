//! ext2 / ext3 / ext4 superblock parser, block-bitmap free-extent builder, and JBD2
//! (`0xC03B3998`) journal scanner for recovering deleted inodes & filenames.
//!
//! Adapted from `sudo-py-dev/reclaim` (`allocation/ext.rs`, `allocation/journal.rs`) under the
//! MIT License.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::DateTime;
use tokio_util::sync::CancellationToken;

use crate::fs_meta::dir_tree::DirNodeInput;
use crate::fs_meta::ext_indirect::scan_freed_indirect_maps;
use crate::fs_meta::{
    FilesystemKind, FreeExtentMap, FsMetadataScan, MAX_FREE_RANGES, classify_filename,
};
use crate::io_engine::ReadAt;
use crate::model::{
    Extent, MediaCategory, Recoverability, RecoveryCandidate, RecoveryError, RecoveryTier,
    RecoveryTimestamps, ValidationLevel,
};
use crate::safety::portable_name;

const JBD2_MAGIC: u32 = 0xC03B_3998;
const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
const JBD2_COMMIT_BLOCK: u32 = 2;
const JBD2_SUPERBLOCK_V1: u32 = 3;
const JBD2_SUPERBLOCK_V2: u32 = 4;
const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x02;
const JBD2_FEATURE_INCOMPAT_CSUM_V3: u32 = 0x10;
const JBD2_FLAG_SAME_UUID: u32 = 0x02;
const JBD2_FLAG_LAST_TAG: u32 = 0x08;
const MAX_EXTENTS_PER_INODE: usize = 65_536;

/// Parsed ext2/3/4 superblock geometry.
#[derive(Debug, Clone)]
pub struct ExtSuperblock {
    /// Filesystem variant (`Ext2`, `Ext3`, `Ext4`).
    pub kind: FilesystemKind,
    /// Block size in bytes (1024, 2048, 4096, etc.).
    pub block_size: u64,
    /// Total blocks in filesystem.
    pub total_blocks: u64,
    /// First data block (1 for 1 KiB block size, 0 otherwise).
    pub first_data_block: u64,
    /// Blocks per block group.
    pub blocks_per_group: u64,
    /// Inodes per block group.
    pub inodes_per_group: u64,
    /// Inode byte size (128 or 256).
    pub inode_size: usize,
    /// Block group descriptor size (32 or 64 bytes).
    pub desc_size: usize,
    /// Journal inode number (typically 8).
    pub journal_inum: u32,
    /// Uses ext4 extent trees (`INCOMPAT_EXTENTS = 0x40`).
    pub uses_extents: bool,
    /// Block group descriptors.
    pub groups: Vec<ExtGroupDesc>,
}

/// Single ext2/3/4 block group descriptor.
#[derive(Debug, Clone, Copy)]
pub struct ExtGroupDesc {
    /// Block bitmap block number.
    pub block_bitmap: u64,
    /// Inode table starting block number.
    pub inode_table: u64,
}

/// Scans an ext2/3/4 volume/image for free blocks, JBD2 journaled deleted inodes/filenames,
/// and (for ext2/3) freed indirect block maps.
pub fn scan_ext(
    reader: &dyn ReadAt,
    kind: FilesystemKind,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let sb = parse_ext_superblock(reader, kind, source_len)?;
    let free_map = build_ext_free_map(reader, &sb, source_len)?;

    let mut candidates = Vec::new();
    let mut warnings = Vec::new();
    let dir_nodes = vec![DirNodeInput {
        id: 2,
        parent_id: 2,
        name: String::new(),
        is_root: true,
    }];

    // Scan JBD2 journal if journal inode is present.
    if sb.journal_inum >= 2 && !cancel.is_cancelled() {
        match scan_jbd2_journal(reader, &sb, next_candidate_id, cancel) {
            Ok(mut j_cands) => candidates.append(&mut j_cands),
            Err(err) => warnings.push(format!("JBD2 journal scan skipped: {err}")),
        }
    }

    // For ext2/3 without extent trees, also scan freed indirect block maps.
    if !sb.uses_extents && !cancel.is_cancelled() {
        let mut ind_cands =
            scan_freed_indirect_maps(reader, &sb, &free_map, next_candidate_id, cancel);
        candidates.append(&mut ind_cands);
    }

    Ok(FsMetadataScan {
        filesystem: kind,
        free_map: Some(free_map),
        candidates,
        dir_nodes,
        warnings,
    })
}

fn parse_ext_superblock(
    reader: &dyn ReadAt,
    kind: FilesystemKind,
    source_len: u64,
) -> Result<ExtSuperblock, RecoveryError> {
    let mut sb = [0u8; 1024];
    let n = reader.read_exact_or_eof(1024, &mut sb)?;
    if n < 256 || sb[0x38] != 0x53 || sb[0x39] != 0xEF {
        return Err(RecoveryError::InvalidFormat(
            "invalid ext superblock magic".to_string(),
        ));
    }

    let log_bs = u32::from_le_bytes([sb[0x18], sb[0x19], sb[0x1A], sb[0x1B]]);
    if log_bs > 6 {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported ext s_log_block_size {log_bs}"
        )));
    }
    let block_size = 1024u64 << log_bs;
    let first_data_block = u64::from(u32::from_le_bytes([sb[0x14], sb[0x15], sb[0x16], sb[0x17]]));

    let blocks_lo = u64::from(u32::from_le_bytes([sb[0x04], sb[0x05], sb[0x06], sb[0x07]]));
    let incompat = u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]);
    let is_64bit = (incompat & 0x0080) != 0;
    let uses_extents = (incompat & 0x0040) != 0;

    let blocks_hi = if is_64bit {
        u64::from(u32::from_le_bytes([
            sb[0x150], sb[0x151], sb[0x152], sb[0x153],
        ]))
    } else {
        0
    };
    let total_blocks = ((blocks_hi << 32) | blocks_lo).min(source_len / block_size.max(1));

    let blocks_per_group =
        u64::from(u32::from_le_bytes([sb[0x20], sb[0x21], sb[0x22], sb[0x23]])).max(1);
    let inodes_per_group =
        u64::from(u32::from_le_bytes([sb[0x28], sb[0x29], sb[0x2A], sb[0x2B]])).max(1);

    let rev_level = u32::from_le_bytes([sb[0x4C], sb[0x4D], sb[0x4E], sb[0x4F]]);
    let inode_size = if rev_level >= 1 {
        usize::from(u16::from_le_bytes([sb[0x58], sb[0x59]])).clamp(128, 1024)
    } else {
        128
    };
    let desc_size = if is_64bit {
        usize::from(u16::from_le_bytes([sb[0xFE], sb[0xFF]])).clamp(32, 128)
    } else {
        32
    };
    let journal_inum = u32::from_le_bytes([sb[0xE0], sb[0xE1], sb[0xE2], sb[0xE3]]);

    let group_count = total_blocks.div_ceil(blocks_per_group).min(1_000_000) as usize;
    let bgdt_offset = if block_size == 1024 { 2048 } else { block_size };
    let bgdt_len = group_count.saturating_mul(desc_size);
    let mut bgdt = vec![0u8; bgdt_len.min(64 * 1024 * 1024)];
    let got = reader.read_exact_or_eof(bgdt_offset, &mut bgdt)?;
    bgdt.truncate(got);

    let mut groups = Vec::with_capacity(group_count);
    for g in 0..group_count {
        let off = g * desc_size;
        if off.saturating_add(desc_size) > bgdt.len() {
            break;
        }
        let rec = &bgdt[off..off + desc_size];
        let bm_lo = u64::from(u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]));
        let it_lo = u64::from(u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]));
        let (bm_hi, it_hi) = if desc_size >= 64 {
            (
                u64::from(u32::from_le_bytes([rec[32], rec[33], rec[34], rec[35]])),
                u64::from(u32::from_le_bytes([rec[40], rec[41], rec[42], rec[43]])),
            )
        } else {
            (0, 0)
        };
        groups.push(ExtGroupDesc {
            block_bitmap: (bm_hi << 32) | bm_lo,
            inode_table: (it_hi << 32) | it_lo,
        });
    }

    Ok(ExtSuperblock {
        kind,
        block_size,
        total_blocks,
        first_data_block,
        blocks_per_group,
        inodes_per_group,
        inode_size,
        desc_size,
        journal_inum,
        uses_extents,
        groups,
    })
}

fn build_ext_free_map(
    reader: &dyn ReadAt,
    sb: &ExtSuperblock,
    source_len: u64,
) -> Result<FreeExtentMap, RecoveryError> {
    let mut free_ranges: Vec<Extent> = Vec::new();
    let bm_bytes = usize::try_from(sb.block_size).unwrap_or(4096);
    let mut bm = vec![0u8; bm_bytes];

    for (g_idx, grp) in sb.groups.iter().enumerate() {
        if free_ranges.len() >= MAX_FREE_RANGES {
            break;
        }
        let bm_off = grp.block_bitmap.saturating_mul(sb.block_size);
        let got = reader.read_exact_or_eof(bm_off, &mut bm)?;
        if got == 0 {
            continue;
        }
        let group_start_block = sb
            .first_data_block
            .saturating_add((g_idx as u64).saturating_mul(sb.blocks_per_group));
        let group_blocks = sb
            .total_blocks
            .saturating_sub(group_start_block)
            .min(sb.blocks_per_group);

        let local_map = FreeExtentMap::from_bitmap(
            &bm[..got],
            group_start_block.saturating_mul(sb.block_size),
            sb.block_size,
            group_blocks,
            source_len,
            false,
        );
        for ext in local_map.free_ranges {
            if let Some(last) = free_ranges.last_mut()
                && last.offset.saturating_add(last.length) == ext.offset
            {
                last.length = last.length.saturating_add(ext.length);
            } else {
                free_ranges.push(ext);
            }
            if free_ranges.len() >= MAX_FREE_RANGES {
                break;
            }
        }
    }

    Ok(FreeExtentMap {
        total_bytes: source_len,
        cluster_size: sb.block_size,
        free_ranges,
    })
}

fn scan_jbd2_journal(
    reader: &dyn ReadAt,
    sb: &ExtSuperblock,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<Vec<RecoveryCandidate>, RecoveryError> {
    let journal_inode = read_inode(reader, sb, sb.journal_inum)?
        .ok_or_else(|| RecoveryError::NotFound("journal inode missing".to_string()))?;
    let j_extents = extract_inode_extents(reader, sb, &journal_inode);
    if j_extents.is_empty() {
        return Ok(Vec::new());
    }

    let j_bs = usize::try_from(sb.block_size).unwrap_or(4096);
    let mut journal_blocks: Vec<u8> = Vec::new();
    let max_journal_bytes = 64 * 1024 * 1024usize;
    for ext in j_extents {
        if journal_blocks.len() >= max_journal_bytes {
            break;
        }
        let rem = max_journal_bytes - journal_blocks.len();
        let take = usize::try_from(ext.length.min(rem as u64)).unwrap_or(rem);
        let old = journal_blocks.len();
        journal_blocks.resize(old + take, 0);
        let got = reader.read_exact_or_eof(ext.offset, &mut journal_blocks[old..old + take])?;
        journal_blocks.truncate(old + got);
    }

    if journal_blocks.len() < j_bs {
        return Ok(Vec::new());
    }

    // Check JBD2 superblock in block 0.
    let magic = u32::from_be_bytes([
        journal_blocks[0],
        journal_blocks[1],
        journal_blocks[2],
        journal_blocks[3],
    ]);
    let btype = u32::from_be_bytes([
        journal_blocks[4],
        journal_blocks[5],
        journal_blocks[6],
        journal_blocks[7],
    ]);
    if magic != JBD2_MAGIC || (btype != JBD2_SUPERBLOCK_V1 && btype != JBD2_SUPERBLOCK_V2) {
        return Ok(Vec::new());
    }

    let total_j_blocks = journal_blocks.len() / j_bs;
    let s_feature_incompat = if btype == JBD2_SUPERBLOCK_V2 && j_bs >= 0x2C {
        u32::from_be_bytes([
            journal_blocks[0x28],
            journal_blocks[0x29],
            journal_blocks[0x2A],
            journal_blocks[0x2B],
        ])
    } else {
        0
    };
    let has_csum_v3 = (s_feature_incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3) != 0;
    let has_64bit = (s_feature_incompat & JBD2_FEATURE_INCOMPAT_64BIT) != 0;
    let tag_size = if has_csum_v3 {
        16usize
    } else if has_64bit {
        12usize
    } else {
        8usize
    };

    // Map backed-up inode table block numbers -> per-transaction copies `(h_sequence, data)`,
    // plus directory entries.
    let mut inode_table_blocks: BTreeMap<u64, Vec<(u32, Vec<u8>)>> = BTreeMap::new();
    let mut dir_names: HashMap<u32, String> = HashMap::new();
    let inode_blocks_per_group =
        (sb.inodes_per_group * sb.inode_size as u64).div_ceil(sb.block_size);
    let mut sorted_inode_tables: Vec<(u64, usize)> = sb
        .groups
        .iter()
        .enumerate()
        .map(|(g_idx, g)| (g.inode_table, g_idx))
        .collect();
    sorted_inode_tables.sort_by_key(|&(it, _)| it);

    let mut j_idx = 1usize;
    while j_idx < total_j_blocks && !cancel.is_cancelled() {
        let blk = &journal_blocks[j_idx * j_bs..(j_idx + 1) * j_bs];
        let h_magic = u32::from_be_bytes([blk[0], blk[1], blk[2], blk[3]]);
        let h_type = u32::from_be_bytes([blk[4], blk[5], blk[6], blk[7]]);
        let h_sequence = u32::from_be_bytes([blk[8], blk[9], blk[10], blk[11]]);

        if h_magic != JBD2_MAGIC || h_type != JBD2_DESCRIPTOR_BLOCK {
            j_idx += 1;
            continue;
        }

        // Parse block tags in descriptor block; data blocks immediately follow.
        let mut pos = 12usize;
        let mut data_idx = j_idx + 1;
        while pos + tag_size <= j_bs && data_idx < total_j_blocks {
            let fs_blk_lo = u64::from(u32::from_be_bytes([
                blk[pos],
                blk[pos + 1],
                blk[pos + 2],
                blk[pos + 3],
            ]));
            let (flags, fs_blk) = if has_csum_v3 {
                let fl =
                    u32::from_be_bytes([blk[pos + 4], blk[pos + 5], blk[pos + 6], blk[pos + 7]]);
                let hi = u64::from(u32::from_be_bytes([
                    blk[pos + 8],
                    blk[pos + 9],
                    blk[pos + 10],
                    blk[pos + 11],
                ]));
                (fl, (hi << 32) | fs_blk_lo)
            } else if has_64bit {
                let fl = u32::from(u16::from_be_bytes([blk[pos + 6], blk[pos + 7]]));
                let hi = u64::from(u32::from_be_bytes([
                    blk[pos + 8],
                    blk[pos + 9],
                    blk[pos + 10],
                    blk[pos + 11],
                ]));
                (fl, (hi << 32) | fs_blk_lo)
            } else {
                let fl = u32::from(u16::from_be_bytes([blk[pos + 6], blk[pos + 7]]));
                (fl, fs_blk_lo)
            };

            let data_blk = &journal_blocks[data_idx * j_bs..(data_idx + 1) * j_bs];
            let is_inode_tbl =
                find_inode_table_group(&sorted_inode_tables, fs_blk, inode_blocks_per_group)
                    .is_some();

            if is_inode_tbl {
                inode_table_blocks
                    .entry(fs_blk)
                    .or_default()
                    .push((h_sequence, data_blk.to_vec()));
            } else {
                parse_ext_dir_block(data_blk, &mut dir_names);
            }

            // JBD2_FLAG_SAME_UUID = 0x02 (omits 16-byte UUID); JBD2_FLAG_LAST_TAG = 0x08.
            pos += tag_size;
            if (flags & JBD2_FLAG_SAME_UUID) == 0 {
                pos += 16;
            }
            data_idx += 1;
            if (flags & JBD2_FLAG_LAST_TAG) != 0 {
                break;
            }
        }

        // Advance past descriptor + data (+ optional commit block).
        if data_idx < total_j_blocks {
            let next_blk = &journal_blocks[data_idx * j_bs..(data_idx + 1) * j_bs];
            let nm = u32::from_be_bytes([next_blk[0], next_blk[1], next_blk[2], next_blk[3]]);
            let nt = u32::from_be_bytes([next_blk[4], next_blk[5], next_blk[6], next_blk[7]]);
            if nm == JBD2_MAGIC && nt == JBD2_COMMIT_BLOCK {
                data_idx += 1;
            }
        }
        j_idx = data_idx.max(j_idx + 1);
    }

    // Inspect journaled inode table blocks for deleted regular files whose current live inode is
    // zeroed/unlinked (links_count == 0 or dtime != 0).
    let inodes_per_block = j_bs / sb.inode_size;
    let mut seen_inodes = HashSet::new();
    let mut candidates = Vec::new();

    for (blk_num, mut snapshots) in inode_table_blocks {
        // Order newest transaction first so we pick the most recent intact inode snapshot.
        snapshots.sort_by_key(|a| std::cmp::Reverse(a.0));

        // Find matching block group via binary search to compute inode numbers.
        let Some(g_idx) =
            find_inode_table_group(&sorted_inode_tables, blk_num, inode_blocks_per_group)
        else {
            continue;
        };
        let grp = &sb.groups[g_idx];
        let rel_blk = blk_num - grp.inode_table;

        for slot in 0..inodes_per_block {
            let inum_u64 = (g_idx as u64) * sb.inodes_per_group
                + rel_blk * (inodes_per_block as u64)
                + (slot as u64)
                + 1;
            let Ok(inum) = u32::try_from(inum_u64) else {
                continue;
            };
            if seen_inodes.contains(&inum) {
                continue;
            }

            let off = slot * sb.inode_size;

            for (_, blk_data) in &snapshots {
                let raw_inode = &blk_data[off..off + sb.inode_size];
                let mode = u16::from_le_bytes([raw_inode[0], raw_inode[1]]);
                let is_regular = (mode & 0xF000) == 0x8000;
                if !is_regular {
                    continue;
                }

                let size_lo = u64::from(u32::from_le_bytes([
                    raw_inode[4],
                    raw_inode[5],
                    raw_inode[6],
                    raw_inode[7],
                ]));
                let size_hi = if sb.inode_size >= 112 {
                    u64::from(u32::from_le_bytes([
                        raw_inode[108],
                        raw_inode[109],
                        raw_inode[110],
                        raw_inode[111],
                    ]))
                } else {
                    0
                };
                let file_size = (size_hi << 32) | size_lo;
                if file_size == 0 {
                    continue;
                }

                let mut extents = extract_inode_extents(reader, sb, raw_inode);
                clamp_extents_to_size(&mut extents, file_size);
                if extents.is_empty() {
                    continue;
                }

                let live_deleted = match read_inode(reader, sb, inum)? {
                    Some(live) => {
                        let live_links = u16::from_le_bytes([live[26], live[27]]);
                        let live_dtime =
                            u32::from_le_bytes([live[20], live[21], live[22], live[23]]);
                        live_links == 0 || live_dtime != 0
                    }
                    None => true,
                };
                if !live_deleted {
                    seen_inodes.insert(inum);
                    break;
                }

                seen_inodes.insert(inum);
                let orig_name = dir_names
                    .get(&inum)
                    .cloned()
                    .unwrap_or_else(|| format!("ext_inode_{inum}.bin"));
                let safe_leaf = portable_name(&orig_name);
                let (category, ext) = classify_filename(&safe_leaf);

                let mtime_secs = i64::from(u32::from_le_bytes([
                    raw_inode[16],
                    raw_inode[17],
                    raw_inode[18],
                    raw_inode[19],
                ]));
                let timestamps = RecoveryTimestamps {
                    modified: DateTime::from_timestamp(mtime_secs, 0),
                    ..Default::default()
                };

                let id = *next_candidate_id;
                *next_candidate_id += 1;

                candidates.push(RecoveryCandidate {
                    id,
                    tier: RecoveryTier::FilesystemMetadata,
                    kind: format!("{} Journal Deleted File", sb.kind),
                    category: if dir_names.contains_key(&inum) {
                        category
                    } else {
                        MediaCategory::Other
                    },
                    extension: if ext.is_empty() {
                        "bin".to_string()
                    } else {
                        ext
                    },
                    original_name: Some(orig_name),
                    virtual_path: Some(format!("[Orphaned Files]/{safe_leaf}")),
                    offset: extents[0].offset,
                    extents,
                    size_bytes: file_size,
                    validation: ValidationLevel::Heuristic,
                    recoverability: Recoverability::Unverified,
                    timestamps,
                    resident_data: None,
                });
                break;
            }
        }
    }

    Ok(candidates)
}

fn find_inode_table_group(
    sorted_inode_tables: &[(u64, usize)],
    blk_num: u64,
    inode_blocks_per_group: u64,
) -> Option<usize> {
    let pos = sorted_inode_tables.partition_point(|&(it, _)| it <= blk_num);
    if pos == 0 {
        return None;
    }
    let (it, g_idx) = sorted_inode_tables[pos - 1];
    if blk_num < it.saturating_add(inode_blocks_per_group) {
        Some(g_idx)
    } else {
        None
    }
}

fn parse_ext_dir_block(blk: &[u8], out: &mut HashMap<u32, String>) {
    let mut pos = 0usize;
    while pos + 8 <= blk.len() {
        let inum = u32::from_le_bytes([blk[pos], blk[pos + 1], blk[pos + 2], blk[pos + 3]]);
        let rec_len = u16::from_le_bytes([blk[pos + 4], blk[pos + 5]]) as usize;
        let name_len = usize::from(blk[pos + 6]);
        if rec_len < 8 || pos + rec_len > blk.len() {
            break;
        }
        if inum != 0 && name_len > 0 && 8 + name_len <= rec_len {
            let name = String::from_utf8_lossy(&blk[pos + 8..pos + 8 + name_len]).into_owned();
            if name != "." && name != ".." {
                out.entry(inum).or_insert(name);
            }
        }
        pos += rec_len;
    }
}

fn read_inode(
    reader: &dyn ReadAt,
    sb: &ExtSuperblock,
    inum: u32,
) -> Result<Option<Vec<u8>>, RecoveryError> {
    if inum == 0 {
        return Ok(None);
    }
    let idx = u64::from(inum - 1);
    let grp_idx = usize::try_from(idx / sb.inodes_per_group).unwrap_or(usize::MAX);
    let Some(grp) = sb.groups.get(grp_idx) else {
        return Ok(None);
    };
    let local_idx = idx % sb.inodes_per_group;
    let off = grp
        .inode_table
        .saturating_mul(sb.block_size)
        .saturating_add(local_idx.saturating_mul(sb.inode_size as u64));
    let mut buf = vec![0u8; sb.inode_size];
    let got = reader.read_exact_or_eof(off, &mut buf)?;
    if got < sb.inode_size {
        return Ok(None);
    }
    Ok(Some(buf))
}

/// Extracts data block extents from an ext2/3/4 inode (`i_block[15]` or ext4 extent tree).
pub fn extract_inode_extents(
    reader: &dyn ReadAt,
    sb: &ExtSuperblock,
    raw_inode: &[u8],
) -> Vec<Extent> {
    if raw_inode.len() < 100 {
        return Vec::new();
    }
    let flags = u32::from_le_bytes([raw_inode[32], raw_inode[33], raw_inode[34], raw_inode[35]]);
    let iblock = &raw_inode[40..100];

    // EXT4_EXTENTS_FL = 0x0008_0000 and extent header magic 0xF30A.
    if (flags & 0x0008_0000) != 0 && iblock[0] == 0x0A && iblock[1] == 0xF3 {
        let mut visited = HashSet::new();
        let mut out = Vec::new();
        parse_extent_tree_node(reader, sb, iblock, 0, &mut visited, &mut out);
        return out;
    }

    // Classic ext2/3 direct (0..12) + single indirect (12) + double indirect (13).
    let mut blocks = Vec::new();
    for i in 0..12 {
        let b = u32::from_le_bytes([
            iblock[i * 4],
            iblock[i * 4 + 1],
            iblock[i * 4 + 2],
            iblock[i * 4 + 3],
        ]);
        if b != 0 && u64::from(b) < sb.total_blocks {
            blocks.push(u64::from(b));
        }
    }
    let ind_blk = u32::from_le_bytes([iblock[48], iblock[49], iblock[50], iblock[51]]);
    if ind_blk != 0 && u64::from(ind_blk) < sb.total_blocks {
        collect_indirect_block(reader, sb, u64::from(ind_blk), &mut blocks);
    }
    let dind_blk = u32::from_le_bytes([iblock[52], iblock[53], iblock[54], iblock[55]]);
    if dind_blk != 0 && u64::from(dind_blk) < sb.total_blocks {
        collect_double_indirect_block(reader, sb, u64::from(dind_blk), &mut blocks);
    }

    coalesce_block_numbers(&blocks, sb.block_size)
}

fn parse_extent_tree_node(
    reader: &dyn ReadAt,
    sb: &ExtSuperblock,
    node: &[u8],
    depth_guard: u8,
    visited_blocks: &mut HashSet<u64>,
    out: &mut Vec<Extent>,
) {
    if depth_guard > 6
        || out.len() >= MAX_EXTENTS_PER_INODE
        || node.len() < 12
        || node[0] != 0x0A
        || node[1] != 0xF3
    {
        return;
    }
    let entries = u16::from_le_bytes([node[2], node[3]]) as usize;
    let depth = u16::from_le_bytes([node[6], node[7]]);

    if depth == 0 {
        for i in 0..entries {
            if out.len() >= MAX_EXTENTS_PER_INODE {
                break;
            }
            let off = 12 + i * 12;
            if off + 12 > node.len() {
                break;
            }
            let e = &node[off..off + 12];
            let ee_len = u16::from_le_bytes([e[4], e[5]]);
            // Per Linux ext4 EXT_INIT_MAX_LEN: 1..=0x8000 is initialized; > 0x8000 is unwritten.
            let raw_len = if ee_len <= 0x8000 {
                u64::from(ee_len)
            } else {
                u64::from(ee_len - 0x8000)
            };
            let hi = u64::from(u16::from_le_bytes([e[6], e[7]]));
            let lo = u64::from(u32::from_le_bytes([e[8], e[9], e[10], e[11]]));
            let pblk = (hi << 32) | lo;
            if raw_len > 0 && pblk < sb.total_blocks {
                out.push(Extent {
                    offset: pblk.saturating_mul(sb.block_size),
                    length: raw_len.saturating_mul(sb.block_size),
                });
            }
        }
    } else {
        let bs = usize::try_from(sb.block_size).unwrap_or(4096);
        let mut child_buf = vec![0u8; bs];
        for i in 0..entries {
            if out.len() >= MAX_EXTENTS_PER_INODE {
                break;
            }
            let off = 12 + i * 12;
            if off + 12 > node.len() {
                break;
            }
            let e = &node[off..off + 12];
            let lo = u64::from(u32::from_le_bytes([e[4], e[5], e[6], e[7]]));
            let hi = u64::from(u16::from_le_bytes([e[8], e[9]]));
            let leaf_blk = (hi << 32) | lo;
            if leaf_blk < sb.total_blocks
                && visited_blocks.insert(leaf_blk)
                && reader
                    .read_exact_or_eof(leaf_blk.saturating_mul(sb.block_size), &mut child_buf)
                    .is_ok()
            {
                parse_extent_tree_node(
                    reader,
                    sb,
                    &child_buf,
                    depth_guard + 1,
                    visited_blocks,
                    out,
                );
            }
        }
    }
}

fn collect_indirect_block(reader: &dyn ReadAt, sb: &ExtSuperblock, blk: u64, out: &mut Vec<u64>) {
    let bs = usize::try_from(sb.block_size).unwrap_or(4096);
    let mut buf = vec![0u8; bs];
    if reader
        .read_exact_or_eof(blk.saturating_mul(sb.block_size), &mut buf)
        .unwrap_or(0)
        < bs
    {
        return;
    }
    for c in buf.as_chunks::<4>().0 {
        let b = u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        if b != 0 && b < sb.total_blocks {
            out.push(b);
        }
    }
}

fn collect_double_indirect_block(
    reader: &dyn ReadAt,
    sb: &ExtSuperblock,
    blk: u64,
    out: &mut Vec<u64>,
) {
    let bs = usize::try_from(sb.block_size).unwrap_or(4096);
    let mut buf = vec![0u8; bs];
    if reader
        .read_exact_or_eof(blk.saturating_mul(sb.block_size), &mut buf)
        .unwrap_or(0)
        < bs
    {
        return;
    }
    for c in buf.as_chunks::<4>().0 {
        let ind = u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
        if ind != 0 && ind < sb.total_blocks {
            collect_indirect_block(reader, sb, ind, out);
        }
    }
}

pub(crate) fn coalesce_block_numbers(blocks: &[u64], block_size: u64) -> Vec<Extent> {
    let mut out: Vec<Extent> = Vec::new();
    for &blk in blocks {
        let off = blk.saturating_mul(block_size);
        if let Some(last) = out.last_mut()
            && last.offset.saturating_add(last.length) == off
        {
            last.length = last.length.saturating_add(block_size);
        } else {
            out.push(Extent {
                offset: off,
                length: block_size,
            });
        }
    }
    out
}

fn clamp_extents_to_size(extents: &mut Vec<Extent>, file_size: u64) {
    let mut rem = file_size;
    for ext in extents.iter_mut() {
        if rem == 0 {
            ext.length = 0;
        } else if ext.length > rem {
            ext.length = rem;
            rem = 0;
        } else {
            rem -= ext.length;
        }
    }
    extents.retain(|e| e.length > 0);
}
