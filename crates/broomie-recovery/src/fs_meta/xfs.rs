//! Read-only SGI / Linux XFS (`XFSB`) metadata parser: Allocation Group headers (`XAGF`
//! free-space B+tree -> `FreeExtentMap`, `XAGI` inode B+tree `IABT`/`IA3B`), active and unlinked
//! dinodes (`di_magic == 0x494E`), short-form/block/data directories (`sfdir2`/`sfdir3`/`XD2B`/
//! `XDB3`/`XD2D`/`XDD3`), and 128-bit `bmbt_rec` extent reconstruction.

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

const XFS_SB_MAGIC: &[u8; 4] = b"XFSB";
const XFS_AGF_MAGIC: &[u8; 4] = b"XAGF";
const XFS_AGI_MAGIC: &[u8; 4] = b"XAGI";
const XFS_DINODE_MAGIC: u16 = 0x494E;

const XFS_ABTB_MAGIC: u32 = 0x4142_5442; // "ABTB"
const XFS_AB3B_MAGIC: u32 = 0x4142_3342; // "AB3B"
const XFS_IBT_MAGIC: u32 = 0x4941_4254; // "IABT"
const XFS_IBT3_MAGIC: u32 = 0x4941_3342; // "IA3B"
const XFS_BMAP_MAGIC: u32 = 0x424D_4150; // "BMAP"
const XFS_BMAP3_MAGIC: u32 = 0x424D_4133; // "BMA3"

const XFS_DIR2_BLOCK_MAGIC: u32 = 0x5844_3242; // "XD2B"
const XFS_DIR3_BLOCK_MAGIC: u32 = 0x5844_4233; // "XDB3"
const XFS_DIR2_DATA_MAGIC: u32 = 0x5844_3244; // "XD2D"
const XFS_DIR3_DATA_MAGIC: u32 = 0x5844_4433; // "XDD3"

const XFS_DINODE_FMT_LOCAL: u8 = 1;
const XFS_DINODE_FMT_EXTENTS: u8 = 2;
const XFS_DINODE_FMT_BTREE: u8 = 3;

const MAX_XFS_ALLOC_GROUPS: u32 = 100_000;
const MAX_XFS_BTREE_NODES: usize = 200_000;
const MAX_XFS_INODES: usize = 500_000;
const MAX_XFS_EXTENTS: usize = 65_536;
const XFS_DIFLAG2_BIGTIME: u64 = 1 << 3;
const XFS_DIFLAG2_NREXT64: u64 = 1 << 4;
const XFS_SB_FEAT_INCOMPAT_NREXT64: u32 = 1 << 4;
const XFS_BIGTIME_EPOCH_SEC: i64 = 2_147_483_648;

#[derive(Debug, Clone)]
struct XfsSuperblock {
    block_size: u64,
    dblocks: u64,
    root_ino: u64,
    ag_blocks: u32,
    ag_count: u32,
    sect_size: u64,
    inode_size: usize,
    inopblock: u16,
    inopblog: u8,
    agblklog: u8,
    is_v5: bool,
    has_ftype: bool,
    has_nrext64: bool,
}

#[derive(Debug, Clone)]
struct XfsParsedFile {
    ino: u64,
    size_bytes: u64,
    extents: Vec<Extent>,
    timestamps: RecoveryTimestamps,
    is_unlinked: bool,
}

struct ParsedXfsDir {
    ino: u64,
    entries: Vec<(u64, String, Option<u8>)>,
}

#[derive(Default)]
struct XfsInodeCollector {
    seen_inos: HashSet<u64>,
    dir_inos: HashSet<u64>,
    parsed_dirs: Vec<ParsedXfsDir>,
    parsed_files: Vec<XfsParsedFile>,
    dir_blk_buf: Vec<u8>,
}

/// Scans an XFS volume/image (`XFSB` at offset 0) strictly read-only.
pub fn scan_xfs(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let sb = parse_xfs_superblock(reader, source_len)?;

    let mut free_ranges: Vec<Extent> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut collector = XfsInodeCollector {
        dir_blk_buf: vec![0u8; sb.block_size as usize],
        ..Default::default()
    };
    let mut btree_buf = vec![0u8; sb.block_size as usize];
    let mut ino_buf = vec![0u8; sb.inode_size];

    for ag_no in 0..sb.ag_count {
        if cancel.is_cancelled() {
            break;
        }
        let ag_base_blk = u64::from(ag_no).saturating_mul(u64::from(sb.ag_blocks));
        let ag_base_off = ag_base_blk.saturating_mul(sb.block_size);

        // 1. Parse XAGF free-space B+tree -> FreeExtentMap.
        let agf_off = ag_base_off.saturating_add(sb.sect_size);
        let mut agf = [0u8; 64];
        if reader.read_exact_or_eof(agf_off, &mut agf).unwrap_or(0) >= 36
            && &agf[0..4] == XFS_AGF_MAGIC
        {
            let bno_root = u32::from_be_bytes([agf[16], agf[17], agf[18], agf[19]]);
            collect_ag_free_extents(
                reader,
                &sb,
                ag_no,
                bno_root,
                source_len,
                cancel,
                &mut free_ranges,
            );
        }

        // 2. Parse XAGI inode B+tree -> discover allocated and unlinked/freed dinodes eagerly
        //    into compact metadata without retaining up to 500k raw dinode buffers.
        let agi_off = ag_base_off.saturating_add(sb.sect_size.saturating_mul(2));
        let mut agi = [0u8; 64];
        if reader.read_exact_or_eof(agi_off, &mut agi).unwrap_or(0) >= 32
            && &agi[0..4] == XFS_AGI_MAGIC
        {
            let ino_root = u32::from_be_bytes([agi[20], agi[21], agi[22], agi[23]]);
            collect_ag_dinodes(
                reader,
                &sb,
                ag_no,
                ino_root,
                cancel,
                &mut btree_buf,
                &mut ino_buf,
                &mut collector,
            );
        }
    }

    // Ensure root inode is loaded even if AGI wasn't populated in a minimal image.
    if !collector.seen_inos.contains(&sb.root_ino)
        && read_xfs_dinode_into(reader, &sb, sb.root_ino, &mut ino_buf)
        && ino_buf.len() >= 100
        && u16::from_be_bytes([ino_buf[0], ino_buf[1]]) == XFS_DINODE_MAGIC
        && collector.seen_inos.insert(sb.root_ino)
    {
        process_xfs_dinode(reader, &sb, sb.root_ino, &ino_buf, false, &mut collector);
    }

    // 3. Resolve directory parent/child relationships using `dir_inos` HashSet in ascending
    //    inode order for deterministic output.
    let mut dir_nodes = vec![DirNodeInput {
        id: sb.root_ino,
        parent_id: sb.root_ino,
        name: String::new(),
        is_root: true,
    }];
    let mut child_parents: HashMap<u64, (u64, String)> = HashMap::new();

    collector.parsed_dirs.sort_unstable_by_key(|d| d.ino);
    for dir in collector.parsed_dirs {
        if cancel.is_cancelled() {
            break;
        }
        for (child_ino, name, ftype_opt) in dir.entries {
            let is_dir = ftype_opt == Some(2) || collector.dir_inos.contains(&child_ino);
            if is_dir && child_ino != sb.root_ino {
                dir_nodes.push(DirNodeInput {
                    id: child_ino,
                    parent_id: dir.ino,
                    name: name.clone(),
                    is_root: false,
                });
            }
            child_parents.entry(child_ino).or_insert((dir.ino, name));
        }
    }

    let dir_paths = resolve_parent_paths(&dir_nodes);
    collector.parsed_files.sort_unstable_by_key(|f| f.ino);
    let mut candidates = Vec::with_capacity(collector.parsed_files.len());

    for f in collector.parsed_files {
        let (parent_opt, orig_name) = match child_parents.get(&f.ino) {
            Some((p, n)) => (Some(*p), n.clone()),
            None => (None, format!("xfs_inode_{}.bin", f.ino)),
        };
        let safe_leaf = portable_name(&orig_name);
        let (category, ext) = classify_filename(&safe_leaf);

        let virtual_path = match parent_opt {
            Some(p) if p == sb.root_ino => Some(format!("<Deleted Root>/{safe_leaf}")),
            Some(p) => match dir_paths.get(&p) {
                Some(parent_path) => Some(format!("{parent_path}/{safe_leaf}")),
                None => Some(format!("[Orphaned Files]/{safe_leaf}")),
            },
            None => Some(format!("[Orphaned Files]/{safe_leaf}")),
        };

        let offset = f
            .extents
            .iter()
            .find(|e| !e.is_sparse())
            .map_or(0, |e| e.offset);
        let id = *next_candidate_id;
        *next_candidate_id += 1;

        candidates.push(RecoveryCandidate {
            id,
            tier: RecoveryTier::FilesystemMetadata,
            kind: if f.is_unlinked {
                "XFS Unlinked File".to_string()
            } else {
                "XFS Metadata File".to_string()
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
            extents: f.extents,
            size_bytes: f.size_bytes,
            validation: ValidationLevel::Heuristic,
            recoverability: Recoverability::Unverified,
            timestamps: f.timestamps,
            resident_data: None,
        });
    }

    free_ranges.sort_by_key(|e| e.offset);
    let mut coalesced = Vec::with_capacity(free_ranges.len());
    for ext in free_ranges {
        push_coalesced(&mut coalesced, ext);
    }

    if coalesced.is_empty() && sb.ag_count > 0 {
        warnings.push("XFS XAGF free-space B+tree yielded no free ranges.".to_string());
    }

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::Xfs,
        free_map: Some(FreeExtentMap {
            total_bytes: source_len,
            cluster_size: sb.block_size,
            free_ranges: coalesced,
        }),
        candidates,
        dir_nodes,
        warnings,
    })
}

fn parse_xfs_superblock(
    reader: &dyn ReadAt,
    source_len: u64,
) -> Result<XfsSuperblock, RecoveryError> {
    let mut sb = [0u8; 512];
    let n = reader.read_exact_or_eof(0, &mut sb)?;
    if n < 128 || &sb[0..4] != XFS_SB_MAGIC {
        return Err(RecoveryError::InvalidFormat(
            "invalid XFS XFSB superblock magic".to_string(),
        ));
    }

    let block_size = u64::from(u32::from_be_bytes([sb[4], sb[5], sb[6], sb[7]]));
    let dblocks = u64::from_be_bytes(arr8(&sb, 8));
    let root_ino = u64::from_be_bytes(arr8(&sb, 56));
    let ag_blocks = u32::from_be_bytes([sb[84], sb[85], sb[86], sb[87]]).max(1);
    let ag_count =
        u32::from_be_bytes([sb[88], sb[89], sb[90], sb[91]]).clamp(1, MAX_XFS_ALLOC_GROUPS);
    let versionnum = u16::from_be_bytes([sb[100], sb[101]]);
    let sect_size = u64::from(u16::from_be_bytes([sb[102], sb[103]])).clamp(512, 65536);
    let inode_size = usize::from(u16::from_be_bytes([sb[104], sb[105]])).clamp(256, 2048);
    let inopblock = u16::from_be_bytes([sb[106], sb[107]]).max(1);
    let inopblog = sb[123].min(16);
    let agblklog = sb[124].min(32);

    if block_size < 512 || !block_size.is_power_of_two() || block_size > 65536 || dblocks == 0 {
        return Err(RecoveryError::InvalidFormat(
            "invalid XFS block geometry".to_string(),
        ));
    }

    let is_v5 = (versionnum & 0x000F) == 5;
    let features_incompat = if n >= 220 {
        u32::from_be_bytes([sb[216], sb[217], sb[218], sb[219]])
    } else {
        0
    };
    let has_ftype = is_v5 || (features_incompat & 0x0001) != 0;
    let has_nrext64 = is_v5 && (features_incompat & XFS_SB_FEAT_INCOMPAT_NREXT64) != 0;

    Ok(XfsSuperblock {
        block_size,
        dblocks: dblocks.min(source_len / block_size).max(1),
        root_ino: root_ino.max(1),
        ag_blocks,
        ag_count,
        sect_size,
        inode_size,
        inopblock,
        inopblog,
        agblklog,
        is_v5,
        has_ftype,
        has_nrext64,
    })
}

fn collect_ag_free_extents(
    reader: &dyn ReadAt,
    sb: &XfsSuperblock,
    ag_no: u32,
    root_ag_blk: u32,
    source_len: u64,
    cancel: &CancellationToken,
    out: &mut Vec<Extent>,
) {
    if root_ag_blk == 0 || root_ag_blk == u32::MAX || root_ag_blk >= sb.ag_blocks {
        return;
    }
    let ag_base_blk = u64::from(ag_no).saturating_mul(u64::from(sb.ag_blocks));
    let mut stack = vec![root_ag_blk];
    let mut visited = HashSet::new();
    let mut buf = vec![0u8; sb.block_size as usize];

    while let Some(ag_blk) = stack.pop() {
        if cancel.is_cancelled() || visited.len() >= MAX_XFS_BTREE_NODES {
            break;
        }
        if ag_blk >= sb.ag_blocks || !visited.insert(ag_blk) {
            continue;
        }
        let off = ag_base_blk
            .saturating_add(u64::from(ag_blk))
            .saturating_mul(sb.block_size);
        let got = reader.read_exact_or_eof(off, &mut buf).unwrap_or(0);
        if got < 16 {
            continue;
        }
        let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let hdr_len = if magic == XFS_AB3B_MAGIC {
            56usize
        } else if magic == XFS_ABTB_MAGIC {
            16usize
        } else {
            continue;
        };
        if got < hdr_len {
            continue;
        }

        let level = u16::from_be_bytes([buf[4], buf[5]]);
        let numrecs = usize::from(u16::from_be_bytes([buf[6], buf[7]]));

        if level == 0 {
            let max_recs = (got - hdr_len) / 8;
            for i in 0..numrecs.min(max_recs) {
                let r = hdr_len + i * 8;
                let start_blk = u64::from(u32::from_be_bytes([
                    buf[r],
                    buf[r + 1],
                    buf[r + 2],
                    buf[r + 3],
                ]));
                let blk_cnt = u64::from(u32::from_be_bytes([
                    buf[r + 4],
                    buf[r + 5],
                    buf[r + 6],
                    buf[r + 7],
                ]));
                if blk_cnt == 0 {
                    continue;
                }
                let byte_off = ag_base_blk
                    .saturating_add(start_blk)
                    .saturating_mul(sb.block_size);
                if byte_off >= source_len {
                    continue;
                }
                let byte_len = blk_cnt
                    .saturating_mul(sb.block_size)
                    .min(source_len - byte_off);
                if byte_len > 0 {
                    out.push(Extent {
                        offset: byte_off,
                        length: byte_len,
                    });
                }
            }
        } else {
            let max_recs = (got - hdr_len) / 12; // 8-byte key + 4-byte ptr
            let ptr_base = hdr_len + max_recs * 8;
            for i in (0..numrecs.min(max_recs)).rev() {
                let p = ptr_base + i * 4;
                if p + 4 > got {
                    break;
                }
                let child = u32::from_be_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]);
                if child != 0 && child != u32::MAX && child < sb.ag_blocks {
                    stack.push(child);
                }
            }
        }
    }
}

fn process_xfs_dinode(
    reader: &dyn ReadAt,
    sb: &XfsSuperblock,
    ino: u64,
    raw: &[u8],
    is_unlinked_slot: bool,
    collector: &mut XfsInodeCollector,
) {
    let mode = u16::from_be_bytes([raw[2], raw[3]]);
    let version = raw[4];
    let format = raw[5];
    let nlink = if version >= 2 {
        u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]])
    } else {
        u32::from(u16::from_be_bytes([raw[6], raw[7]]))
    };
    let fork_start = if version >= 3 { 176usize } else { 100usize };
    if raw.len() < fork_start {
        return;
    }
    let fork_off_units = usize::from(raw[82]);
    let fork_end = if fork_off_units > 0 {
        (fork_start + fork_off_units * 8).min(raw.len())
    } else {
        raw.len()
    };
    let data_fork = &raw[fork_start..fork_end];

    if (mode & 0xF000) == 0x4000 {
        collector.dir_inos.insert(ino);
        let entries = parse_xfs_directory(
            reader,
            sb,
            format,
            raw,
            data_fork,
            &mut collector.dir_blk_buf,
        );
        collector.parsed_dirs.push(ParsedXfsDir { ino, entries });
        return;
    }

    // Inspect regular files (or unlinked files whose mode was cleared but size/extents remain).
    let is_regular = (mode & 0xF000) == 0x8000 || (mode == 0 && is_unlinked_slot);
    if !is_regular {
        return;
    }

    let di_size = i64::from_be_bytes(arr8(raw, 56));
    if di_size <= 0 {
        return;
    }
    let size_bytes = di_size as u64;
    let di_nextents = read_xfs_data_nextents(sb, version, raw);
    let mut extents = extract_xfs_file_extents(reader, sb, format, di_nextents, data_fork, true);
    clamp_extents_to_size(&mut extents, size_bytes);
    if extents.is_empty() {
        return;
    }

    let is_bigtime = version >= 3
        && raw.len() >= 128
        && (u64::from_be_bytes(arr8(raw, 120)) & XFS_DIFLAG2_BIGTIME) != 0;
    let accessed = parse_xfs_ts(&raw[32..40], is_bigtime);
    let modified = parse_xfs_ts(&raw[40..48], is_bigtime);
    let mft_changed = parse_xfs_ts(&raw[48..56], is_bigtime);
    let created = if version >= 3 && raw.len() >= 152 {
        parse_xfs_ts(&raw[144..152], is_bigtime)
    } else {
        None
    };

    collector.parsed_files.push(XfsParsedFile {
        ino,
        size_bytes,
        extents,
        timestamps: RecoveryTimestamps {
            created,
            modified,
            accessed,
            mft_changed,
        },
        is_unlinked: nlink == 0 || is_unlinked_slot,
    });
}

fn collect_ag_dinodes(
    reader: &dyn ReadAt,
    sb: &XfsSuperblock,
    ag_no: u32,
    root_ag_blk: u32,
    cancel: &CancellationToken,
    btree_buf: &mut [u8],
    ino_buf: &mut [u8],
    collector: &mut XfsInodeCollector,
) {
    if root_ag_blk == 0 || root_ag_blk == u32::MAX || root_ag_blk >= sb.ag_blocks {
        return;
    }
    let ag_base_blk = u64::from(ag_no).saturating_mul(u64::from(sb.ag_blocks));
    let mut stack = vec![root_ag_blk];
    let mut visited = HashSet::new();

    while let Some(ag_blk) = stack.pop() {
        if cancel.is_cancelled()
            || visited.len() >= MAX_XFS_BTREE_NODES
            || collector.seen_inos.len() >= MAX_XFS_INODES
        {
            break;
        }
        if ag_blk >= sb.ag_blocks || !visited.insert(ag_blk) {
            continue;
        }
        let off = ag_base_blk
            .saturating_add(u64::from(ag_blk))
            .saturating_mul(sb.block_size);
        let got = reader.read_exact_or_eof(off, btree_buf).unwrap_or(0);
        if got < 16 {
            continue;
        }
        let magic = u32::from_be_bytes([btree_buf[0], btree_buf[1], btree_buf[2], btree_buf[3]]);
        let hdr_len = if magic == XFS_IBT3_MAGIC {
            56usize
        } else if magic == XFS_IBT_MAGIC {
            16usize
        } else {
            continue;
        };
        if got < hdr_len {
            continue;
        }

        let level = u16::from_be_bytes([btree_buf[4], btree_buf[5]]);
        let numrecs = usize::from(u16::from_be_bytes([btree_buf[6], btree_buf[7]]));

        if level == 0 {
            let max_recs = (got - hdr_len) / 16;
            for i in 0..numrecs.min(max_recs) {
                let r = hdr_len + i * 16;
                let ir_startino = u32::from_be_bytes([
                    btree_buf[r],
                    btree_buf[r + 1],
                    btree_buf[r + 2],
                    btree_buf[r + 3],
                ]);
                let ir_free = u64::from_be_bytes(arr8(btree_buf, r + 8));

                for bit in 0..64u32 {
                    if collector.seen_inos.len() >= MAX_XFS_INODES {
                        break;
                    }
                    let ag_rel_ino = u64::from(ir_startino).saturating_add(u64::from(bit));
                    let global_ino = (u64::from(ag_no) << (sb.agblklog + sb.inopblog)) | ag_rel_ino;
                    if read_xfs_dinode_into(reader, sb, global_ino, ino_buf)
                        && ino_buf.len() >= 100
                        && u16::from_be_bytes([ino_buf[0], ino_buf[1]]) == XFS_DINODE_MAGIC
                        && collector.seen_inos.insert(global_ino)
                    {
                        let is_unlinked_slot = ((ir_free >> bit) & 1) != 0;
                        process_xfs_dinode(
                            reader,
                            sb,
                            global_ino,
                            ino_buf,
                            is_unlinked_slot,
                            collector,
                        );
                    }
                }
            }
        } else {
            let max_recs = (got - hdr_len) / 8; // 4-byte key + 4-byte ptr
            let ptr_base = hdr_len + max_recs * 4;
            for i in (0..numrecs.min(max_recs)).rev() {
                let p = ptr_base + i * 4;
                if p + 4 > got {
                    break;
                }
                let child = u32::from_be_bytes([
                    btree_buf[p],
                    btree_buf[p + 1],
                    btree_buf[p + 2],
                    btree_buf[p + 3],
                ]);
                if child != 0 && child != u32::MAX && child < sb.ag_blocks {
                    stack.push(child);
                }
            }
        }
    }
}

fn read_xfs_dinode_into(
    reader: &dyn ReadAt,
    sb: &XfsSuperblock,
    global_ino: u64,
    buf: &mut [u8],
) -> bool {
    if buf.len() < sb.inode_size {
        return false;
    }
    let shift = sb.agblklog + sb.inopblog;
    let ag_no = global_ino >> shift;
    if ag_no >= u64::from(sb.ag_count) {
        return false;
    }
    let ag_rel_ino = global_ino & ((1u64 << shift) - 1);
    let ag_blk = ag_rel_ino >> sb.inopblog;
    let slot = ag_rel_ino & ((1u64 << sb.inopblog) - 1);
    if ag_blk >= u64::from(sb.ag_blocks) || slot >= u64::from(sb.inopblock) {
        return false;
    }

    let phys_blk = ag_no
        .saturating_mul(u64::from(sb.ag_blocks))
        .saturating_add(ag_blk);
    let off = phys_blk
        .saturating_mul(sb.block_size)
        .saturating_add(slot.saturating_mul(sb.inode_size as u64));
    let Ok(got) = reader.read_exact_or_eof(off, &mut buf[..sb.inode_size]) else {
        return false;
    };
    got >= sb.inode_size
}

fn fsbno_to_byte_offset(sb: &XfsSuperblock, fsbno: u64) -> Option<u64> {
    let ag_no = fsbno >> sb.agblklog;
    let ag_blk = fsbno & ((1u64 << sb.agblklog) - 1);
    if ag_no >= u64::from(sb.ag_count) || ag_blk >= u64::from(sb.ag_blocks) {
        return None;
    }
    let phys_blk = ag_no
        .saturating_mul(u64::from(sb.ag_blocks))
        .saturating_add(ag_blk);
    if phys_blk >= sb.dblocks {
        return None;
    }
    Some(phys_blk.saturating_mul(sb.block_size))
}

struct XfsBmbtRec {
    startoff_blk: u64,
    extent: Extent,
}

fn decode_bmbt_rec(sb: &XfsSuperblock, rec: &[u8]) -> Option<XfsBmbtRec> {
    if rec.len() < 16 {
        return None;
    }
    let hi = u64::from_be_bytes(arr8(rec, 0));
    let lo = u64::from_be_bytes(arr8(rec, 8));
    let br_state = (hi >> 63) & 1;
    let startoff_blk = (hi >> 9) & 0x003F_FFFF_FFFF_FFFF;
    let fsbno = ((hi & 0x01FF) << 43) | (lo >> 21);
    let blk_count = lo & 0x001F_FFFF;
    if blk_count == 0 {
        return None;
    }
    let length = blk_count.saturating_mul(sb.block_size);
    let extent = if br_state == 1 || fsbno == 0 {
        Extent::sparse(length)
    } else {
        let offset = fsbno_to_byte_offset(sb, fsbno)?;
        Extent { offset, length }
    };
    Some(XfsBmbtRec {
        startoff_blk,
        extent,
    })
}

fn assemble_xfs_extents(
    sb: &XfsSuperblock,
    mut recs: Vec<XfsBmbtRec>,
    fill_sparse_holes: bool,
) -> Vec<Extent> {
    recs.sort_by_key(|r| r.startoff_blk);
    let mut out = Vec::with_capacity(recs.len());
    let mut cursor_blk = 0u64;
    let bs = sb.block_size.max(1);
    for rec in recs {
        if fill_sparse_holes && rec.startoff_blk > cursor_blk {
            let hole_blks = rec.startoff_blk - cursor_blk;
            out.push(Extent::sparse(hole_blks.saturating_mul(bs)));
        }
        let rec_blks = rec.extent.length / bs;
        cursor_blk = cursor_blk.max(rec.startoff_blk.saturating_add(rec_blks));
        out.push(rec.extent);
    }
    out
}

fn read_xfs_data_nextents(sb: &XfsSuperblock, version: u8, raw: &[u8]) -> u64 {
    if version >= 3 && raw.len() >= 128 {
        let flags2 = u64::from_be_bytes(arr8(raw, 120));
        if (flags2 & XFS_DIFLAG2_NREXT64) != 0 {
            // Under XFS_DIFLAG2_NREXT64 (Linux 5.19+), data-fork extent count is a 48-bit
            // unsigned integer stored big-endian at offset 0x70 (`di_big_nextents`, replacing
            // `di_pad2`), while offset 0x4C holds the 32-bit attribute-fork extent count.
            let _ = sb.has_nrext64;
            return u64::from_be_bytes(arr8(raw, 112)) & 0x0000_FFFF_FFFF_FFFF;
        }
    }
    if raw.len() >= 80 {
        u64::from(u32::from_be_bytes([raw[76], raw[77], raw[78], raw[79]]))
    } else {
        0
    }
}

fn extract_xfs_file_extents(
    reader: &dyn ReadAt,
    sb: &XfsSuperblock,
    format: u8,
    di_nextents: u64,
    data_fork: &[u8],
    fill_sparse_holes: bool,
) -> Vec<Extent> {
    match format {
        XFS_DINODE_FMT_EXTENTS => {
            let max_in_fork = data_fork.len() / 16;
            let capped =
                usize::try_from(di_nextents.min(MAX_XFS_EXTENTS as u64)).unwrap_or(MAX_XFS_EXTENTS);
            let count = capped.min(max_in_fork).min(MAX_XFS_EXTENTS);
            let mut recs = Vec::with_capacity(count);
            for i in 0..count {
                if let Some(rec) = decode_bmbt_rec(sb, &data_fork[i * 16..(i + 1) * 16]) {
                    recs.push(rec);
                }
            }
            assemble_xfs_extents(sb, recs, fill_sparse_holes)
        }
        XFS_DINODE_FMT_BTREE => {
            if data_fork.len() < 4 {
                return Vec::new();
            }
            let level = u16::from_be_bytes([data_fork[0], data_fork[1]]);
            let numrecs = usize::from(u16::from_be_bytes([data_fork[2], data_fork[3]]));
            if level == 0 {
                let count = numrecs.min((data_fork.len() - 4) / 16);
                let mut recs = Vec::with_capacity(count);
                for i in 0..count {
                    let off = 4 + i * 16;
                    if let Some(rec) = decode_bmbt_rec(sb, &data_fork[off..off + 16]) {
                        recs.push(rec);
                    }
                }
                return assemble_xfs_extents(sb, recs, fill_sparse_holes);
            }
            let max_recs = (data_fork.len() - 4) / 16; // 8-byte key + 8-byte fsbno ptr
            let ptr_base = 4 + max_recs * 8;
            let mut stack = Vec::new();
            for i in (0..numrecs.min(max_recs)).rev() {
                let p = ptr_base + i * 8;
                if p + 8 <= data_fork.len() {
                    stack.push(u64::from_be_bytes(arr8(data_fork, p)));
                }
            }
            let mut visited = HashSet::new();
            let mut buf = vec![0u8; sb.block_size as usize];
            let mut recs = Vec::new();
            while let Some(fsbno) = stack.pop() {
                if visited.len() >= MAX_XFS_BTREE_NODES || recs.len() >= MAX_XFS_EXTENTS {
                    break;
                }
                if !visited.insert(fsbno) {
                    continue;
                }
                let Some(off) = fsbno_to_byte_offset(sb, fsbno) else {
                    continue;
                };
                let got = reader.read_exact_or_eof(off, &mut buf).unwrap_or(0);
                if got < 24 {
                    continue;
                }
                let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let hdr_len = if magic == XFS_BMAP3_MAGIC {
                    72usize
                } else if magic == XFS_BMAP_MAGIC {
                    24usize
                } else {
                    continue;
                };
                if got < hdr_len {
                    continue;
                }
                let b_level = u16::from_be_bytes([buf[4], buf[5]]);
                let b_numrecs = usize::from(u16::from_be_bytes([buf[6], buf[7]]));
                if b_level == 0 {
                    let max_r = (got - hdr_len) / 16;
                    for i in 0..b_numrecs.min(max_r) {
                        let r = hdr_len + i * 16;
                        if let Some(rec) = decode_bmbt_rec(sb, &buf[r..r + 16]) {
                            recs.push(rec);
                        }
                    }
                } else {
                    let max_r = (got - hdr_len) / 16;
                    let pb = hdr_len + max_r * 8;
                    for i in (0..b_numrecs.min(max_r)).rev() {
                        let p = pb + i * 8;
                        if p + 8 <= got {
                            stack.push(u64::from_be_bytes(arr8(&buf, p)));
                        }
                    }
                }
            }
            assemble_xfs_extents(sb, recs, fill_sparse_holes)
        }
        _ => Vec::new(),
    }
}

fn parse_xfs_directory(
    reader: &dyn ReadAt,
    sb: &XfsSuperblock,
    format: u8,
    raw_dinode: &[u8],
    data_fork: &[u8],
    blk_buf: &mut [u8],
) -> Vec<(u64, String, Option<u8>)> {
    if format == XFS_DINODE_FMT_LOCAL {
        return parse_xfs_sfdir(data_fork, sb.is_v5 || sb.has_ftype);
    }
    let version = raw_dinode.get(4).copied().unwrap_or(0);
    let di_nextents = read_xfs_data_nextents(sb, version, raw_dinode);
    let exts = extract_xfs_file_extents(reader, sb, format, di_nextents, data_fork, false);
    let mut entries = Vec::new();
    if blk_buf.len() < sb.block_size as usize {
        return entries;
    }

    for ext in exts {
        if ext.is_sparse() {
            continue;
        }
        let mut off = ext.offset;
        let end = ext.offset.saturating_add(ext.length);
        while off.saturating_add(sb.block_size) <= end {
            if reader
                .read_exact_or_eof(off, &mut blk_buf[..sb.block_size as usize])
                .unwrap_or(0)
                >= 64
            {
                parse_xfs_dir_data_block(
                    &blk_buf[..sb.block_size as usize],
                    sb.has_ftype,
                    &mut entries,
                );
            }
            off = off.saturating_add(sb.block_size);
        }
    }
    entries
}

fn parse_xfs_sfdir(fork: &[u8], has_ftype: bool) -> Vec<(u64, String, Option<u8>)> {
    if fork.len() < 6 {
        return Vec::new();
    }
    let count = usize::from(fork[0]);
    let i8count = usize::from(fork[1]);
    let total = if count > 0 { count } else { i8count };
    let ino_bytes = if i8count > 0 { 8usize } else { 4usize };
    let mut pos = 2 + ino_bytes;
    let mut out = Vec::with_capacity(total);

    for _ in 0..total {
        if pos + 3 > fork.len() {
            break;
        }
        let namelen = usize::from(fork[pos]);
        pos += 3; // namelen (1) + offset (2)
        if pos + namelen > fork.len() {
            break;
        }
        let name = String::from_utf8_lossy(&fork[pos..pos + namelen]).into_owned();
        pos += namelen;
        let ftype = if has_ftype {
            if pos >= fork.len() {
                break;
            }
            let ft = fork[pos];
            pos += 1;
            Some(ft)
        } else {
            None
        };
        if pos + ino_bytes > fork.len() {
            break;
        }
        let ino = if ino_bytes == 8 {
            u64::from_be_bytes(arr8(fork, pos))
        } else {
            u64::from(u32::from_be_bytes([
                fork[pos],
                fork[pos + 1],
                fork[pos + 2],
                fork[pos + 3],
            ]))
        };
        pos += ino_bytes;
        if ino > 0 && !name.is_empty() && name != "." && name != ".." {
            out.push((ino, name, ftype));
        }
    }

    out
}

fn parse_xfs_dir_data_block(
    blk: &[u8],
    sb_has_ftype: bool,
    out: &mut Vec<(u64, String, Option<u8>)>,
) {
    if blk.len() < 16 {
        return;
    }
    let magic = u32::from_be_bytes([blk[0], blk[1], blk[2], blk[3]]);
    let (mut pos, has_ftype, is_block_fmt) = match magic {
        XFS_DIR2_BLOCK_MAGIC => (16usize, sb_has_ftype, true),
        XFS_DIR3_BLOCK_MAGIC => (64usize, true, true),
        XFS_DIR2_DATA_MAGIC => (16usize, sb_has_ftype, false),
        XFS_DIR3_DATA_MAGIC => (64usize, true, false),
        _ => return,
    };

    // `XD2B`/`XDB3` single-block directories carry a trailing `xfs_dir2_block_tail` (`count: u32, stale: u32`)
    // and `count * 8` leaf-hash entries immediately before the tail; stop before that leaf region.
    let data_end = if is_block_fmt && blk.len() >= pos + 8 {
        let tail_off = blk.len() - 8;
        let leaf_count = usize::try_from(u32::from_be_bytes([
            blk[tail_off],
            blk[tail_off + 1],
            blk[tail_off + 2],
            blk[tail_off + 3],
        ]))
        .unwrap_or(usize::MAX);
        let tail_bytes = 8usize.saturating_add(leaf_count.saturating_mul(8));
        if tail_bytes <= blk.len() - pos {
            blk.len() - tail_bytes
        } else {
            tail_off
        }
    } else {
        blk.len()
    };

    while pos + 4 <= data_end {
        let freetag = u16::from_be_bytes([blk[pos], blk[pos + 1]]);
        if freetag == 0xFFFF {
            let free_len = usize::from(u16::from_be_bytes([blk[pos + 2], blk[pos + 3]]));
            if free_len < 4 {
                break;
            }
            pos = pos.saturating_add(free_len);
            continue;
        }
        if pos + 11 > data_end {
            break;
        }
        let ino = u64::from_be_bytes(arr8(blk, pos));
        let namelen = usize::from(blk[pos + 8]);
        if namelen == 0 || pos + 9 + namelen > data_end {
            break;
        }
        let name = String::from_utf8_lossy(&blk[pos + 9..pos + 9 + namelen]).into_owned();
        let ftype_off = pos + 9 + namelen;
        let ftype = if has_ftype && ftype_off < data_end {
            Some(blk[ftype_off])
        } else {
            None
        };
        let raw_len = 9 + namelen + usize::from(has_ftype) + 2;
        let entry_len = (raw_len + 7) & !7;
        if ino > 0 && name != "." && name != ".." {
            out.push((ino, name, ftype));
        }
        pos = pos.saturating_add(entry_len.max(8));
    }
}

fn parse_xfs_ts(raw: &[u8], is_bigtime: bool) -> Option<DateTime<Utc>> {
    if raw.len() < 8 {
        return None;
    }
    if is_bigtime {
        let raw_ns = u64::from_be_bytes(arr8(raw, 0));
        if raw_ns == 0 {
            return None;
        }
        let secs = i64::try_from(raw_ns / 1_000_000_000)
            .ok()?
            .checked_sub(XFS_BIGTIME_EPOCH_SEC)?;
        let nsec = (raw_ns % 1_000_000_000) as u32;
        return DateTime::from_timestamp(secs, nsec);
    }
    let secs = i64::from(i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]));
    let nsec = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if secs == 0 && nsec == 0 {
        return None;
    }
    DateTime::from_timestamp(secs, nsec.min(999_999_999))
}

fn push_coalesced(out: &mut Vec<Extent>, ext: Extent) {
    if ext.length == 0 || out.len() >= MAX_FREE_RANGES {
        return;
    }
    if let Some(last) = out.last_mut()
        && last.offset.saturating_add(last.length) == ext.offset
    {
        last.length = last.length.saturating_add(ext.length);
    } else {
        out.push(ext);
    }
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

const fn arr8(b: &[u8], off: usize) -> [u8; 8] {
    [
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_engine::MemorySource;
    use std::sync::Arc;

    #[test]
    fn rec06_rec13_xfs_btree_order_startoff_sparse_dir_tail_and_bigtime()
    -> Result<(), RecoveryError> {
        let bs = 4096usize;
        let dblocks = 24usize;
        let mut disk = vec![0u8; dblocks * bs];

        // Superblock at 0: 4096B blocks, 1 AG, inode_size = 512, inopblog = 3 (8/blk), agblklog = 5.
        disk[0..4].copy_from_slice(b"XFSB");
        disk[4..8].copy_from_slice(&(bs as u32).to_be_bytes());
        disk[8..16].copy_from_slice(&(dblocks as u64).to_be_bytes());
        disk[56..64].copy_from_slice(&64u64.to_be_bytes());
        disk[84..88].copy_from_slice(&(dblocks as u32).to_be_bytes());
        disk[88..92].copy_from_slice(&1u32.to_be_bytes());
        disk[100..102].copy_from_slice(&(0x0200u16 | 5).to_be_bytes());
        disk[102..104].copy_from_slice(&512u16.to_be_bytes());
        disk[104..106].copy_from_slice(&512u16.to_be_bytes());
        disk[106..108].copy_from_slice(&8u16.to_be_bytes());
        disk[123] = 3;
        disk[124] = 5;

        disk[512..516].copy_from_slice(b"XAGF");
        disk[512 + 16..512 + 20].copy_from_slice(&u32::MAX.to_be_bytes());
        disk[1024..1028].copy_from_slice(b"XAGI");
        disk[1024 + 20..1024 + 24].copy_from_slice(&3u32.to_be_bytes());

        let b3 = &mut disk[3 * bs..4 * bs];
        b3[0..4].copy_from_slice(&XFS_IBT3_MAGIC.to_be_bytes());
        b3[4..6].copy_from_slice(&0u16.to_be_bytes());
        b3[6..8].copy_from_slice(&1u16.to_be_bytes());
        b3[56..60].copy_from_slice(&64u32.to_be_bytes());

        let b4 = &mut disk[4 * bs..5 * bs];
        b4[0..4].copy_from_slice(&XFS_DIR3_BLOCK_MAGIC.to_be_bytes());
        b4[64..72].copy_from_slice(&65u64.to_be_bytes());
        b4[72] = 9;
        b4[73..82].copy_from_slice(b"btree.bin");
        b4[82] = 1;
        let tail_off = bs - 8;
        b4[tail_off..tail_off + 4].copy_from_slice(&2u32.to_be_bytes());
        let leaf_pos = bs - 24;
        b4[leaf_pos..leaf_pos + 8].copy_from_slice(&66u64.to_be_bytes());
        b4[leaf_pos + 8] = 5;
        b4[leaf_pos + 9..leaf_pos + 14].copy_from_slice(b"bogus");

        let write_rec = |dst: &mut [u8], state: u64, off: u64, fsbno: u64, cnt: u64| {
            let hi = (state << 63) | ((off & 0x003F_FFFF_FFFF_FFFF) << 9) | ((fsbno >> 43) & 0x1FF);
            let lo = ((fsbno & 0x07FF_FFFF_FFFF) << 21) | (cnt & 0x1F_FFFF);
            dst[0..8].copy_from_slice(&hi.to_be_bytes());
            dst[8..16].copy_from_slice(&lo.to_be_bytes());
        };

        let d64 = &mut disk[8 * bs..8 * bs + 512];
        d64[0..2].copy_from_slice(&0x494Eu16.to_be_bytes());
        d64[2..4].copy_from_slice(&0x41EDu16.to_be_bytes());
        d64[4] = 3;
        d64[5] = XFS_DINODE_FMT_EXTENTS;
        d64[16..20].copy_from_slice(&2u32.to_be_bytes());
        d64[76..80].copy_from_slice(&1u32.to_be_bytes());
        write_rec(&mut d64[176..192], 0, 0, 4, 1);

        write_rec(&mut disk[5 * bs + 72..5 * bs + 88], 0, 0, 12, 1);
        write_rec(&mut disk[5 * bs + 88..5 * bs + 104], 1, 2, 13, 1);
        disk[5 * bs..5 * bs + 4].copy_from_slice(&XFS_BMAP3_MAGIC.to_be_bytes());
        disk[5 * bs + 4..5 * bs + 6].copy_from_slice(&0u16.to_be_bytes());
        disk[5 * bs + 6..5 * bs + 8].copy_from_slice(&2u16.to_be_bytes());

        write_rec(&mut disk[6 * bs + 72..6 * bs + 88], 0, 3, 14, 1);
        disk[6 * bs..6 * bs + 4].copy_from_slice(&XFS_BMAP3_MAGIC.to_be_bytes());
        disk[6 * bs + 4..6 * bs + 6].copy_from_slice(&0u16.to_be_bytes());
        disk[6 * bs + 6..6 * bs + 8].copy_from_slice(&1u16.to_be_bytes());

        disk[12 * bs..12 * bs + 5].copy_from_slice(b"PART1");
        disk[13 * bs..13 * bs + 5].copy_from_slice(b"NOISE");
        disk[14 * bs..14 * bs + 5].copy_from_slice(b"PART4");

        let d65 = &mut disk[8 * bs + 512..8 * bs + 1024];
        d65[0..2].copy_from_slice(&0x494Eu16.to_be_bytes());
        d65[2..4].copy_from_slice(&0x81A4u16.to_be_bytes());
        d65[4] = 3;
        d65[5] = XFS_DINODE_FMT_BTREE;
        d65[16..20].copy_from_slice(&1u32.to_be_bytes());
        let big_sec = (1_700_000_000i64 + XFS_BIGTIME_EPOCH_SEC) as u64 * 1_000_000_000;
        d65[40..48].copy_from_slice(&big_sec.to_be_bytes());
        d65[56..64].copy_from_slice(&(4 * bs as i64).to_be_bytes());
        d65[120..128].copy_from_slice(&XFS_DIFLAG2_BIGTIME.to_be_bytes());
        let df = &mut d65[176..];
        df[0..2].copy_from_slice(&1u16.to_be_bytes());
        df[2..4].copy_from_slice(&2u16.to_be_bytes());
        let max_recs = (df.len() - 4) / 16;
        let ptr_base = 4 + max_recs * 8;
        df[ptr_base..ptr_base + 8].copy_from_slice(&5u64.to_be_bytes());
        df[ptr_base + 8..ptr_base + 16].copy_from_slice(&6u64.to_be_bytes());

        let reader: Arc<dyn ReadAt> = Arc::new(MemorySource::new(disk));
        let mut next_id = 1u64;
        let scan = scan_xfs(reader.as_ref(), &mut next_id, &CancellationToken::new())?;
        assert_eq!(scan.candidates.len(), 1);
        let c = &scan.candidates[0];
        assert_eq!(c.original_name.as_deref(), Some("btree.bin"));
        assert_eq!(
            c.timestamps.modified.map(|t| t.timestamp()),
            Some(1_700_000_000)
        );
        assert_eq!(c.extents.len(), 4);
        assert_eq!(c.extents[0].offset, (12 * bs) as u64);
        assert!(c.extents[1].is_sparse());
        assert!(c.extents[2].is_sparse());
        assert_eq!(c.extents[3].offset, (14 * bs) as u64);
        Ok(())
    }
}
