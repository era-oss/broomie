//! Read-only Linux F2FS (Flash-Friendly File System) metadata parser.
//!
//! Strictly `O_RDONLY` parsing of Superblock (`0xF2F52010`), Checkpoint (CP), NAT (Node Address
//! Table, including inactive shadow NAT entries for deleted nodes), SIT (Segment Information Table
//! -> `FreeExtentMap`), inodes (inline data, direct, single/double/triple indirect node blocks),
//! and dentry blocks for Linux flash / SD card recovery.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use tokio_util::sync::CancellationToken;

use crate::fs_meta::dir_tree::{DirNodeInput, resolve_parent_paths};
use crate::fs_meta::{
    FilesystemKind, FreeExtentMap, FsMetadataScan, MAX_FREE_RANGES, classify_filename,
};
use crate::io_engine::ReadAt;
use crate::model::{
    Extent, Recoverability, RecoveryCandidate, RecoveryError, RecoveryTier, RecoveryTimestamps,
    ValidationLevel,
};
use crate::safety::portable_name;

/// F2FS superblock magic (`0xF2F5_2010` little-endian at byte offset `1024` or `5120`).
pub const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;

/// F2FS fixed block size (4096 bytes).
const F2FS_BLKSIZE: u64 = 4096;

/// Primary superblock byte offset (`0x400`).
const F2FS_SB_OFFSET_PRIMARY: u64 = 1024;

/// Backup superblock byte offset (`0x1400`).
const F2FS_SB_OFFSET_BACKUP: u64 = 4096 + 1024;

const NAT_ENTRY_PER_BLOCK: usize = 455;
const SIT_ENTRY_PER_BLOCK: usize = 55;
const SIT_ENTRY_SIZE: usize = 74;
const NODE_FOOTER_OFFSET: usize = 4072;
const INODE_I_ADDR_OFFSET: usize = 360;
const INODE_I_NID_OFFSET: usize = 4052;
const DEF_ADDRS_PER_BLOCK: usize = 1018;
const NIDS_PER_BLOCK: usize = 1018;
const NR_DENTRY_IN_BLOCK: usize = 214;

const F2FS_INLINE_DATA: u8 = 0x02;
const F2FS_EXTRA_ATTR: u8 = 0x20;
const F2FS_NEW_ADDR: u32 = 0xFFFF_FFFF;

const MAX_F2FS_INODES: usize = 500_000;
const MAX_F2FS_NAT_BLOCKS: u64 = 65_536;
const MAX_F2FS_SIT_BLOCKS: u64 = 16_384;
const MAX_F2FS_FILE_BLOCKS: usize = 1_048_576;

/// Parsed F2FS superblock parameters.
#[derive(Debug, Clone)]
pub struct F2fsSuperblock {
    /// Block size in bytes (4096).
    pub block_size: u64,
    /// Blocks per segment (typically 512).
    pub blocks_per_seg: u64,
    /// Total blocks in volume.
    pub block_count: u64,
    /// Checkpoint segment count.
    pub segment_count_ckpt: u32,
    /// SIT segment count.
    pub segment_count_sit: u32,
    /// NAT segment count.
    pub segment_count_nat: u32,
    /// Main area segment count.
    pub segment_count_main: u32,
    /// Checkpoint area starting block address.
    pub cp_blkaddr: u32,
    /// SIT area starting block address.
    pub sit_blkaddr: u32,
    /// NAT area starting block address.
    pub nat_blkaddr: u32,
    /// Main data/node area starting block address.
    pub main_blkaddr: u32,
    /// Root directory inode number (typically 3).
    pub root_ino: u32,
    /// Node inode number (1).
    pub node_ino: u32,
    /// Meta inode number (2).
    pub meta_ino: u32,
}

#[derive(Debug, Clone)]
struct F2fsCheckpoint {
    ver: u64,
    nat_ver_bitmap: Vec<u8>,
    sit_ver_bitmap: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct F2fsNatEntry {
    ino: u32,
    block_addr: u32,
    from_shadow_copy: bool,
}

#[derive(Debug, Clone)]
struct F2fsParsedFile {
    ino: u32,
    parent_ino: u32,
    name: String,
    size_bytes: u64,
    extents: Vec<Extent>,
    resident_data: Option<Vec<u8>>,
    timestamps: RecoveryTimestamps,
    is_deleted: bool,
    is_dir: bool,
}

/// Parses an F2FS superblock from primary (`1024`) or backup (`5120`) offset.
pub fn parse_f2fs_superblock(reader: &dyn ReadAt) -> Result<F2fsSuperblock, RecoveryError> {
    let mut buf = [0u8; 512];
    for sb_off in [F2FS_SB_OFFSET_PRIMARY, F2FS_SB_OFFSET_BACKUP] {
        let got = reader.read_exact_or_eof(sb_off, &mut buf)?;
        if got < 112 || le_u32(&buf, 0) != F2FS_SUPER_MAGIC {
            continue;
        }
        let log_blocksize = le_u32(&buf, 16);
        let log_blocks_per_seg = le_u32(&buf, 20);
        if log_blocksize != 12 || !(1..=16).contains(&log_blocks_per_seg) {
            return Err(RecoveryError::InvalidFormat(format!(
                "unsupported F2FS geometry (log_blocksize={log_blocksize}, log_blocks_per_seg={log_blocks_per_seg})"
            )));
        }
        let block_size = 1u64 << log_blocksize;
        let blocks_per_seg = 1u64 << log_blocks_per_seg;
        let block_count = le_u64(&buf, 36);
        let segment_count_ckpt = le_u32(&buf, 52);
        let segment_count_sit = le_u32(&buf, 56);
        let segment_count_nat = le_u32(&buf, 60);
        let segment_count_main = le_u32(&buf, 68);
        let cp_blkaddr = le_u32(&buf, 76);
        let sit_blkaddr = le_u32(&buf, 80);
        let nat_blkaddr = le_u32(&buf, 84);
        let main_blkaddr = le_u32(&buf, 92);
        let root_ino = le_u32(&buf, 96).max(3);
        let node_ino = le_u32(&buf, 100);
        let meta_ino = le_u32(&buf, 104);

        return Ok(F2fsSuperblock {
            block_size,
            blocks_per_seg,
            block_count,
            segment_count_ckpt,
            segment_count_sit,
            segment_count_nat,
            segment_count_main,
            cp_blkaddr,
            sit_blkaddr,
            nat_blkaddr,
            main_blkaddr,
            root_ino,
            node_ino,
            meta_ino,
        });
    }

    Err(RecoveryError::InvalidFormat(
        "F2FS superblock magic 0xF2F52010 not found".to_string(),
    ))
}

/// Scans an F2FS volume/image strictly read-only.
pub fn scan_f2fs(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let sb = parse_f2fs_superblock(reader)?;
    let total_blocks =
        (source_len / sb.block_size).min(sb.block_count.max(source_len / sb.block_size));
    let mut warnings = Vec::new();

    // 1. Read active Checkpoint pack (select highest checkpoint_ver between pack 0 and pack 1).
    let cp = read_active_checkpoint(reader, &sb, source_len);
    if cp.is_none() {
        warnings.push("F2FS Checkpoint header not found; using NAT/SIT copy 0.".to_string());
    }
    let nat_bitmap = cp.as_ref().map_or(&[][..], |c| c.nat_ver_bitmap.as_slice());
    let sit_bitmap = cp.as_ref().map_or(&[][..], |c| c.sit_ver_bitmap.as_slice());

    // 2. Parse NAT (active copy + shadow copy for deleted nodes).
    let (active_nat, shadow_nat) = parse_f2fs_nat(reader, &sb, nat_bitmap, total_blocks, cancel);

    // 3. Parse SIT -> FreeExtentMap.
    let free_map = parse_f2fs_sit_free_map(reader, &sb, sit_bitmap, source_len, cancel);

    // 4. Inspect every inode referenced in active NAT and shadow NAT.
    let mut parsed_entries: HashMap<u32, F2fsParsedFile> = HashMap::new();
    let mut dir_name_map: HashMap<u32, (u32, String)> = HashMap::new();
    let mut node_buf = vec![0u8; F2FS_BLKSIZE as usize];

    let mut all_nids: Vec<(u32, F2fsNatEntry)> = active_nat
        .iter()
        .map(|(&nid, &e)| (nid, e))
        .chain(
            shadow_nat
                .iter()
                .filter_map(|(&nid, &e)| (!active_nat.contains_key(&nid)).then_some((nid, e))),
        )
        .collect();
    all_nids.sort_unstable_by_key(|(nid, _)| *nid);

    for (nid, nat_entry) in all_nids {
        if cancel.is_cancelled() || parsed_entries.len() >= MAX_F2FS_INODES {
            break;
        }
        // Only inode node blocks have `nid == ino` and exclude internal `node_ino`/`meta_ino`.
        if nid != nat_entry.ino
            || nid == 0
            || nid == sb.node_ino
            || nid == sb.meta_ino
            || nat_entry.block_addr == 0
            || nat_entry.block_addr == F2FS_NEW_ADDR
        {
            continue;
        }
        if !read_f2fs_block(reader, &sb, nat_entry.block_addr, &mut node_buf) {
            continue;
        }
        let footer_nid = le_u32(&node_buf, NODE_FOOTER_OFFSET);
        let footer_ino = le_u32(&node_buf, NODE_FOOTER_OFFSET + 4);
        if footer_nid != nid || footer_ino != nid {
            continue;
        }

        let Some(parsed) = parse_f2fs_inode(
            reader,
            &sb,
            nid,
            &node_buf,
            nat_entry.from_shadow_copy,
            &active_nat,
            &shadow_nat,
            total_blocks,
            cancel,
        ) else {
            continue;
        };

        if parsed.is_dir {
            // Also extract dentry blocks to recover names/parents even if i_name was cleared.
            for ext in &parsed.extents {
                if ext.is_sparse() {
                    continue;
                }
                let mut off = ext.offset;
                let end = ext.offset.saturating_add(ext.length);
                let mut dblk = [0u8; F2FS_BLKSIZE as usize];
                while off.saturating_add(F2FS_BLKSIZE) <= end {
                    if reader.read_exact_or_eof(off, &mut dblk).unwrap_or(0)
                        == F2FS_BLKSIZE as usize
                    {
                        for (child_ino, child_name) in parse_f2fs_dentry_block(&dblk) {
                            dir_name_map
                                .entry(child_ino)
                                .or_insert((parsed.ino, child_name));
                        }
                    }
                    off = off.saturating_add(F2FS_BLKSIZE);
                }
            }
        }

        parsed_entries.insert(nid, parsed);
    }

    // 5. Build virtual directory tree and RecoveryCandidates deterministically.
    let mut dir_nodes = vec![DirNodeInput {
        id: u64::from(sb.root_ino),
        parent_id: u64::from(sb.root_ino),
        name: String::new(),
        is_root: true,
    }];
    let mut seen_dirs = HashSet::from([sb.root_ino]);

    let mut ordered_inos: Vec<u32> = parsed_entries.keys().copied().collect();
    ordered_inos.sort_unstable();

    for &ino in &ordered_inos {
        let entry = &parsed_entries[&ino];
        if entry.is_dir && seen_dirs.insert(ino) {
            let (parent, name) = if !entry.name.is_empty() {
                (entry.parent_ino, entry.name.clone())
            } else if let Some((p, n)) = dir_name_map.get(&ino) {
                (*p, n.clone())
            } else {
                (sb.root_ino, format!("dir_{ino}"))
            };
            dir_nodes.push(DirNodeInput {
                id: u64::from(ino),
                parent_id: u64::from(if parent == 0 { sb.root_ino } else { parent }),
                name,
                is_root: false,
            });
        }
    }

    let dir_paths = resolve_parent_paths(&dir_nodes);
    let mut candidates = Vec::new();

    for ino in ordered_inos {
        let Some(entry) = parsed_entries.remove(&ino) else {
            continue;
        };
        if entry.is_dir {
            continue;
        }
        let (parent_ino, orig_name) = if !entry.name.is_empty() {
            (entry.parent_ino, entry.name)
        } else if let Some((p, n)) = dir_name_map.get(&ino) {
            (*p, n.clone())
        } else {
            (0, format!("f2fs_ino_{ino}.bin"))
        };

        let safe_leaf = portable_name(&orig_name);
        let (category, ext) = classify_filename(&safe_leaf);

        let virtual_path = if parent_ino == sb.root_ino {
            Some(format!("<Deleted Root>/{safe_leaf}"))
        } else if parent_ino != 0 {
            match dir_paths.get(&u64::from(parent_ino)) {
                Some(parent_path) => Some(format!("{parent_path}/{safe_leaf}")),
                None => Some(format!("[Orphaned Files]/{safe_leaf}")),
            }
        } else {
            Some(format!("[Orphaned Files]/{safe_leaf}"))
        };

        let offset = entry
            .extents
            .iter()
            .find(|e| !e.is_sparse())
            .map_or(0, |e| e.offset);
        let id = *next_candidate_id;
        *next_candidate_id += 1;

        candidates.push(RecoveryCandidate {
            id,
            tier: RecoveryTier::FilesystemMetadata,
            kind: if entry.is_deleted {
                "F2FS Deleted File".to_string()
            } else {
                "F2FS Metadata File".to_string()
            },
            category,
            extension: if ext.is_empty() {
                "bin".to_string()
            } else {
                ext
            },
            original_name: Some(orig_name),
            virtual_path,
            offset,
            extents: entry.extents,
            size_bytes: entry.size_bytes,
            validation: ValidationLevel::Heuristic,
            recoverability: if entry.resident_data.is_some() {
                Recoverability::High
            } else {
                Recoverability::Unverified
            },
            timestamps: entry.timestamps,
            resident_data: entry.resident_data,
        });
    }

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::F2fs,
        free_map,
        candidates,
        dir_nodes,
        warnings,
    })
}

fn read_active_checkpoint(
    reader: &dyn ReadAt,
    sb: &F2fsSuperblock,
    source_len: u64,
) -> Option<F2fsCheckpoint> {
    let mut best: Option<F2fsCheckpoint> = None;
    let mut buf = vec![0u8; F2FS_BLKSIZE as usize];

    for pack in 0u64..2 {
        let blk = u64::from(sb.cp_blkaddr).saturating_add(pack.saturating_mul(sb.blocks_per_seg));
        let off = blk.saturating_mul(sb.block_size);
        if off.saturating_add(F2FS_BLKSIZE) > source_len {
            continue;
        }
        let got = reader.read_exact_or_eof(off, &mut buf).unwrap_or(0);
        if got < 200 {
            continue;
        }
        let ver = le_u64(&buf, 0);
        if ver == 0 {
            continue;
        }
        let sit_bm_sz = (le_u32(&buf, 140) as usize).min(2048);
        let nat_bm_sz = (le_u32(&buf, 144) as usize).min(2048);
        let bm_start = 192usize;
        let nat_end = bm_start.saturating_add(nat_bm_sz).min(got);
        let sit_end = nat_end.saturating_add(sit_bm_sz).min(got);

        let cp = F2fsCheckpoint {
            ver,
            nat_ver_bitmap: buf[bm_start..nat_end].to_vec(),
            sit_ver_bitmap: buf[nat_end..sit_end].to_vec(),
        };
        if best.as_ref().is_none_or(|b| cp.ver > b.ver) {
            best = Some(cp);
        }
    }
    best
}

fn f2fs_test_bit(bitmap: &[u8], nr: usize) -> bool {
    let byte_idx = nr >> 3;
    let Some(&byte) = bitmap.get(byte_idx) else {
        return false;
    };
    let mask = 1u8 << (7 - (nr & 7));
    (byte & mask) != 0
}

fn parse_f2fs_nat(
    reader: &dyn ReadAt,
    sb: &F2fsSuperblock,
    nat_bitmap: &[u8],
    total_blocks: u64,
    cancel: &CancellationToken,
) -> (HashMap<u32, F2fsNatEntry>, HashMap<u32, F2fsNatEntry>) {
    let mut active = HashMap::new();
    let mut shadow = HashMap::new();

    // NAT segments are paired (2 copies of each NAT block). Half the NAT segments hold copy 0,
    // half hold copy 1 (or single segment in minimal synthetic images).
    let half_segs = u64::from(sb.segment_count_nat / 2).max(1);
    let nat_blocks = half_segs
        .saturating_mul(sb.blocks_per_seg)
        .min(MAX_F2FS_NAT_BLOCKS);
    let has_second_copy = sb.segment_count_nat >= 2;
    let mut blk_buf = [0u8; F2FS_BLKSIZE as usize];

    for blk_idx in 0..nat_blocks {
        if cancel.is_cancelled() {
            break;
        }
        let seg_off = blk_idx / sb.blocks_per_seg;
        let in_seg = blk_idx % sb.blocks_per_seg;
        let active_copy = u64::from(f2fs_test_bit(nat_bitmap, blk_idx as usize));

        let copies: &[(u64, bool)] = if has_second_copy {
            &[(active_copy, false), (1 - active_copy, true)]
        } else {
            &[(0, false)]
        };

        for &(copy_idx, is_shadow) in copies {
            let phys_blk = u64::from(sb.nat_blkaddr)
                .saturating_add((seg_off * 2 + copy_idx).saturating_mul(sb.blocks_per_seg))
                .saturating_add(in_seg);
            if phys_blk >= total_blocks {
                continue;
            }
            let off = phys_blk.saturating_mul(sb.block_size);
            if reader.read_exact_or_eof(off, &mut blk_buf).unwrap_or(0) < F2FS_BLKSIZE as usize {
                continue;
            }

            let base_nid = blk_idx.saturating_mul(NAT_ENTRY_PER_BLOCK as u64);
            for slot in 0..NAT_ENTRY_PER_BLOCK {
                let e_off = slot * 9;
                let ino = le_u32(&blk_buf, e_off + 1);
                let block_addr = le_u32(&blk_buf, e_off + 5);
                if ino == 0 || block_addr == 0 || u64::from(block_addr) >= total_blocks {
                    continue;
                }
                let Ok(nid) = u32::try_from(base_nid + slot as u64) else {
                    continue;
                };
                let entry = F2fsNatEntry {
                    ino,
                    block_addr,
                    from_shadow_copy: is_shadow,
                };
                if is_shadow {
                    shadow.entry(nid).or_insert(entry);
                } else {
                    active.insert(nid, entry);
                }
            }
        }
    }

    (active, shadow)
}

fn parse_f2fs_sit_free_map(
    reader: &dyn ReadAt,
    sb: &F2fsSuperblock,
    sit_bitmap: &[u8],
    source_len: u64,
    cancel: &CancellationToken,
) -> Option<FreeExtentMap> {
    if sb.segment_count_sit == 0 || sb.segment_count_main == 0 {
        return None;
    }
    let sit_blocks = (u64::from(sb.segment_count_main).div_ceil(SIT_ENTRY_PER_BLOCK as u64))
        .min(MAX_F2FS_SIT_BLOCKS);
    let has_second_copy = sb.segment_count_sit >= 2;
    let mut blk_buf = [0u8; F2FS_BLKSIZE as usize];
    let mut free_ranges: Vec<Extent> = Vec::new();
    let mut parsed_any = false;

    for blk_idx in 0..sit_blocks {
        if cancel.is_cancelled() || free_ranges.len() >= MAX_FREE_RANGES {
            break;
        }
        let copy_idx = if has_second_copy {
            u64::from(f2fs_test_bit(sit_bitmap, blk_idx as usize))
        } else {
            0
        };
        let seg_off = blk_idx / sb.blocks_per_seg;
        let in_seg = blk_idx % sb.blocks_per_seg;
        let phys_blk = u64::from(sb.sit_blkaddr)
            .saturating_add(
                (seg_off * (if has_second_copy { 2 } else { 1 }) + copy_idx)
                    .saturating_mul(sb.blocks_per_seg),
            )
            .saturating_add(in_seg);
        let off = phys_blk.saturating_mul(sb.block_size);
        if reader.read_exact_or_eof(off, &mut blk_buf).unwrap_or(0) < F2FS_BLKSIZE as usize {
            continue;
        }

        for slot in 0..SIT_ENTRY_PER_BLOCK {
            let main_seg = blk_idx
                .saturating_mul(SIT_ENTRY_PER_BLOCK as u64)
                .saturating_add(slot as u64);
            if main_seg >= u64::from(sb.segment_count_main) {
                break;
            }
            let e_off = slot * SIT_ENTRY_SIZE;
            let valid_map = &blk_buf[e_off + 2..e_off + 66];
            parsed_any = true;

            let seg_base_blk = u64::from(sb.main_blkaddr)
                .saturating_add(main_seg.saturating_mul(sb.blocks_per_seg));
            let blocks_in_seg = sb.blocks_per_seg.min(512) as usize;

            let mut run_start: Option<usize> = None;
            for b in 0..blocks_in_seg {
                let is_used = f2fs_test_bit(valid_map, b);
                if !is_used {
                    if run_start.is_none() {
                        run_start = Some(b);
                    }
                } else if let Some(s) = run_start.take() {
                    push_f2fs_free_run(
                        &mut free_ranges,
                        seg_base_blk + s as u64,
                        (b - s) as u64,
                        sb.block_size,
                        source_len,
                    );
                }
            }
            if let Some(s) = run_start {
                push_f2fs_free_run(
                    &mut free_ranges,
                    seg_base_blk + s as u64,
                    (blocks_in_seg - s) as u64,
                    sb.block_size,
                    source_len,
                );
            }
        }
    }

    if !parsed_any {
        return None;
    }

    Some(FreeExtentMap {
        total_bytes: source_len,
        cluster_size: sb.block_size,
        free_ranges,
    })
}

fn push_f2fs_free_run(
    out: &mut Vec<Extent>,
    start_blk: u64,
    blk_count: u64,
    block_size: u64,
    source_len: u64,
) {
    if blk_count == 0 || out.len() >= MAX_FREE_RANGES {
        return;
    }
    let offset = start_blk.saturating_mul(block_size);
    if offset >= source_len {
        return;
    }
    let length = blk_count
        .saturating_mul(block_size)
        .min(source_len - offset);
    if length == 0 {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.offset.saturating_add(last.length) == offset
    {
        last.length = last.length.saturating_add(length);
    } else {
        out.push(Extent { offset, length });
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_f2fs_inode(
    reader: &dyn ReadAt,
    sb: &F2fsSuperblock,
    ino: u32,
    raw: &[u8],
    from_shadow_nat: bool,
    active_nat: &HashMap<u32, F2fsNatEntry>,
    shadow_nat: &HashMap<u32, F2fsNatEntry>,
    total_blocks: u64,
    cancel: &CancellationToken,
) -> Option<F2fsParsedFile> {
    if raw.len() < F2FS_BLKSIZE as usize {
        return None;
    }
    let i_mode = le_u16(raw, 0);
    let i_inline = raw[3];
    let i_links = le_u32(raw, 12);
    let i_size = le_u64(raw, 16);
    let atime = f2fs_ts(le_u64(raw, 32), le_u32(raw, 56));
    let ctime = f2fs_ts(le_u64(raw, 40), le_u32(raw, 60));
    let mtime = f2fs_ts(le_u64(raw, 48), le_u32(raw, 64));
    let i_pino = le_u32(raw, 80);
    let i_namelen = (le_u32(raw, 84) as usize).min(255);
    let name = if i_namelen > 0 {
        String::from_utf8_lossy(&raw[88..88 + i_namelen]).into_owned()
    } else {
        String::new()
    };

    let file_type = i_mode & 0xF000;
    let is_dir = file_type == 0x4000;
    let is_reg = file_type == 0x8000;
    if !is_dir && !is_reg {
        return None;
    }

    let extra_isize = if (i_inline & F2FS_EXTRA_ATTR) != 0 {
        usize::from(le_u16(raw, INODE_I_ADDR_OFFSET)).min(512)
    } else {
        0
    };
    let addr_start = INODE_I_ADDR_OFFSET.saturating_add(extra_isize);
    let addr_end = INODE_I_NID_OFFSET;

    let mut resident_data = None;
    let mut extents = Vec::new();

    if is_reg && (i_inline & F2FS_INLINE_DATA) != 0 {
        // Inline data starts 4 bytes after extra_attr (skipping inline reserved word).
        let data_start = addr_start.saturating_add(4).min(addr_end);
        let avail = addr_end.saturating_sub(data_start);
        let take = (i_size as usize).min(avail);
        if take > 0 {
            resident_data = Some(raw[data_start..data_start + take].to_vec());
        }
    } else {
        let mut blk_addrs = Vec::new();
        let direct_slots = addr_end.saturating_sub(addr_start) / 4;
        let max_blocks_needed = if is_reg && i_size > 0 {
            (i_size.div_ceil(sb.block_size) as usize).min(MAX_F2FS_FILE_BLOCKS)
        } else {
            MAX_F2FS_FILE_BLOCKS
        };

        for slot in 0..direct_slots {
            if blk_addrs.len() >= max_blocks_needed {
                break;
            }
            let addr = le_u32(raw, addr_start + slot * 4);
            blk_addrs.push(addr);
        }

        // Resolve i_nid[0..5]: [0..2] direct nodes, [2..4] single-indirect, [4] double-indirect.
        let mut nids = [0u32; 5];
        for (i, nid_slot) in nids.iter_mut().enumerate() {
            *nid_slot = le_u32(raw, INODE_I_NID_OFFSET + i * 4);
        }

        let mut visited_nids = HashSet::new();
        for (idx, &nid) in nids.iter().enumerate() {
            if nid == 0 || blk_addrs.len() >= max_blocks_needed || cancel.is_cancelled() {
                continue;
            }
            let depth = match idx {
                0 | 1 => 0u8,
                2 | 3 => 1u8,
                _ => 2u8,
            };
            collect_f2fs_indirect_blocks(
                reader,
                sb,
                nid,
                depth,
                active_nat,
                shadow_nat,
                total_blocks,
                max_blocks_needed,
                &mut visited_nids,
                &mut blk_addrs,
                cancel,
            );
        }

        // Trim trailing zeros so we don't emit huge trailing sparse runs beyond actual data.
        while blk_addrs.last() == Some(&0) {
            blk_addrs.pop();
        }

        let mut remaining = if is_reg { i_size } else { u64::MAX };
        for addr in blk_addrs {
            if remaining == 0 {
                break;
            }
            let len = sb.block_size.min(remaining);
            if addr == 0 || addr == F2FS_NEW_ADDR || u64::from(addr) >= total_blocks {
                push_coalesced_extent(&mut extents, Extent::sparse(len));
            } else {
                let byte_off = u64::from(addr).saturating_mul(sb.block_size);
                push_coalesced_extent(
                    &mut extents,
                    Extent {
                        offset: byte_off,
                        length: len,
                    },
                );
            }
            remaining = remaining.saturating_sub(len);
        }
    }

    if is_reg && i_size == 0 && extents.is_empty() && resident_data.is_none() {
        return None;
    }

    Some(F2fsParsedFile {
        ino,
        parent_ino: i_pino,
        name,
        size_bytes: i_size,
        extents,
        resident_data,
        timestamps: RecoveryTimestamps {
            created: ctime,
            modified: mtime,
            accessed: atime,
            mft_changed: ctime,
        },
        is_deleted: from_shadow_nat || i_links == 0,
        is_dir,
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_f2fs_indirect_blocks(
    reader: &dyn ReadAt,
    sb: &F2fsSuperblock,
    nid: u32,
    depth: u8,
    active_nat: &HashMap<u32, F2fsNatEntry>,
    shadow_nat: &HashMap<u32, F2fsNatEntry>,
    total_blocks: u64,
    max_blocks: usize,
    visited: &mut HashSet<u32>,
    out_addrs: &mut Vec<u32>,
    cancel: &CancellationToken,
) {
    if cancel.is_cancelled()
        || out_addrs.len() >= max_blocks
        || !visited.insert(nid)
        || visited.len() > 65_536
    {
        return;
    }
    let Some(nat) = active_nat.get(&nid).or_else(|| shadow_nat.get(&nid)) else {
        return;
    };
    if nat.block_addr == 0 || u64::from(nat.block_addr) >= total_blocks {
        return;
    }
    let mut buf = [0u8; F2FS_BLKSIZE as usize];
    if !read_f2fs_block(reader, sb, nat.block_addr, &mut buf) {
        return;
    }
    if depth == 0 {
        for i in 0..DEF_ADDRS_PER_BLOCK {
            if out_addrs.len() >= max_blocks {
                break;
            }
            out_addrs.push(le_u32(&buf, i * 4));
        }
    } else {
        for i in 0..NIDS_PER_BLOCK {
            if out_addrs.len() >= max_blocks || cancel.is_cancelled() {
                break;
            }
            let child_nid = le_u32(&buf, i * 4);
            if child_nid == 0 {
                continue;
            }
            collect_f2fs_indirect_blocks(
                reader,
                sb,
                child_nid,
                depth - 1,
                active_nat,
                shadow_nat,
                total_blocks,
                max_blocks,
                visited,
                out_addrs,
                cancel,
            );
        }
    }
}

fn parse_f2fs_dentry_block(blk: &[u8]) -> Vec<(u32, String)> {
    if blk.len() < F2FS_BLKSIZE as usize {
        return Vec::new();
    }
    let bitmap = &blk[0..27];
    let dentries_off = 30usize; // 27 bitmap + 3 reserved
    let filenames_off = dentries_off + NR_DENTRY_IN_BLOCK * 11; // 2384

    let mut out = Vec::new();
    let mut slot = 0usize;
    while slot < NR_DENTRY_IN_BLOCK {
        if !f2fs_test_bit(bitmap, slot) {
            slot += 1;
            continue;
        }
        let d_off = dentries_off + slot * 11;
        let ino = le_u32(blk, d_off + 4);
        let name_len = usize::from(le_u16(blk, d_off + 8)).min(255);
        let slots_used = name_len.div_ceil(8).max(1);
        if ino != 0 && name_len > 0 && slot + slots_used <= NR_DENTRY_IN_BLOCK {
            let fn_off = filenames_off + slot * 8;
            if fn_off + name_len <= blk.len() {
                let name = String::from_utf8_lossy(&blk[fn_off..fn_off + name_len]).into_owned();
                if name != "." && name != ".." {
                    out.push((ino, name));
                }
            }
        }
        slot += slots_used;
    }
    out
}

fn read_f2fs_block(
    reader: &dyn ReadAt,
    sb: &F2fsSuperblock,
    blk_addr: u32,
    buf: &mut [u8],
) -> bool {
    let off = u64::from(blk_addr).saturating_mul(sb.block_size);
    reader.read_exact_or_eof(off, buf).unwrap_or(0) == buf.len()
}

fn push_coalesced_extent(out: &mut Vec<Extent>, ext: Extent) {
    if ext.length == 0 {
        return;
    }
    if let Some(last) = out.last_mut() {
        if last.is_sparse() && ext.is_sparse() {
            last.length = last.length.saturating_add(ext.length);
            return;
        }
        if !last.is_sparse()
            && !ext.is_sparse()
            && last.offset.saturating_add(last.length) == ext.offset
        {
            last.length = last.length.saturating_add(ext.length);
            return;
        }
    }
    out.push(ext);
}

fn f2fs_ts(sec: u64, nsec: u32) -> Option<DateTime<Utc>> {
    if sec == 0 {
        return None;
    }
    DateTime::from_timestamp(sec as i64, nsec % 1_000_000_000)
}

#[inline]
fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
