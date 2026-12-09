//! Read-only Apple APFS (`NXSB`) metadata parser: container superblock, OMAP B-tree,
//! `APSB` volume superblocks, FS root B-tree (`APFS_TYPE_INODE`, `APFS_TYPE_DIR_REC`,
//! `APFS_TYPE_FILE_EXTENT`), and allocation map extraction.

use std::collections::{BTreeMap, HashMap, HashSet};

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

const MAX_APFS_BTREE_NODES: usize = 200_000;
const MAX_APFS_CHECKPOINTS: usize = 64;
const APFS_ROOT_DIR_INO: u64 = 2;

const OBJ_TYPE_MASK: u32 = 0x0000_FFFF;
const OBJ_TYPE_NX_SUPERBLOCK: u32 = 0x0001;
const OBJ_TYPE_BTREE: u32 = 0x0002;
const OBJ_TYPE_BTREE_NODE: u32 = 0x0003;
const OBJ_TYPE_SPACEMAN: u32 = 0x0005;
const OBJ_TYPE_OMAP: u32 = 0x000B;
const OBJ_TYPE_CHECKPOINT_MAP: u32 = 0x000C;
const OBJ_TYPE_APSB: u32 = 0x000D;

/// Historical `NXSB` container superblock entry discovered inside the APFS checkpoint descriptor
/// ring (`nx_xp_desc_base`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsCheckpointEntry {
    /// Transaction ID (`o_xid`) of this checkpoint.
    pub xid: u64,
    /// Physical block address of the `NXSB` superblock block.
    pub superblock_paddr: u64,
    /// Container OMAP OID recorded in this checkpoint's `NXSB`.
    pub omap_oid: u64,
    /// File system volume OIDs listed in this checkpoint's `NXSB`.
    pub fs_oids: Vec<u64>,
}

const BTNODE_ROOT: u16 = 0x0001;
const BTNODE_LEAF: u16 = 0x0002;
const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;

const APFS_TYPE_INODE: u8 = 3;
const APFS_TYPE_FILE_EXTENT: u8 = 8;
const APFS_TYPE_DIR_REC: u8 = 9;

const INO_EXT_TYPE_NAME: u8 = 4;
const INO_EXT_TYPE_DSTREAM: u8 = 8;

#[derive(Debug, Clone)]
struct ApfsInode {
    inode_id: u64,
    parent_id: u64,
    private_id: u64,
    mode: u16,
    size: u64,
    name: Option<String>,
    timestamps: RecoveryTimestamps,
}

#[derive(Debug, Clone)]
struct ApfsExtentRec {
    logical_addr: u64,
    phys_block: u64,
    length: u64,
}

/// Scans an unencrypted (or in-RAM unlocked) APFS container (`NXSB`) strictly read-only.
pub fn scan_apfs(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let mut nx_buf = [0u8; 4096];
    let n = reader.read_exact_or_eof(0, &mut nx_buf)?;
    if n < 1024 || &nx_buf[32..36] != b"NXSB" {
        return Err(RecoveryError::InvalidFormat(
            "invalid APFS NXSB container superblock".to_string(),
        ));
    }

    let block_size = u64::from(u32::from_le_bytes([
        nx_buf[36], nx_buf[37], nx_buf[38], nx_buf[39],
    ]));
    let block_count = u64::from_le_bytes(arr8(&nx_buf, 40));
    if block_size < 512 || !block_size.is_power_of_two() || block_size > 65536 || block_count == 0 {
        return Err(RecoveryError::InvalidFormat(
            "invalid APFS container block geometry".to_string(),
        ));
    }

    let head_xid = u64::from_le_bytes(arr8(&nx_buf, 16));
    let nx_xp_desc_blocks =
        u32::from_le_bytes([nx_buf[104], nx_buf[105], nx_buf[106], nx_buf[107]]);
    let nx_xp_desc_base = u64::from_le_bytes(arr8(&nx_buf, 112));
    let nx_spaceman_oid = u64::from_le_bytes(arr8(&nx_buf, 152));
    let nx_omap_oid = u64::from_le_bytes(arr8(&nx_buf, 160));
    let fs_oids = parse_nx_fs_oids(&nx_buf[..n]);

    let mut warnings = Vec::new();
    let mut metadata_blocks: HashSet<u64> = HashSet::new();
    metadata_blocks.insert(0);

    // Collect checkpoint descriptor ring (historical NXSB superblocks + CHECKPOINT_MAP mappings).
    let (checkpoints, cp_maps_by_xid) = collect_apfs_checkpoint_ring(
        reader,
        block_size,
        block_count,
        nx_xp_desc_base,
        nx_xp_desc_blocks,
        &mut metadata_blocks,
    );

    let mut dir_nodes = vec![DirNodeInput {
        id: APFS_ROOT_DIR_INO,
        parent_id: APFS_ROOT_DIR_INO,
        name: String::new(),
        is_root: true,
    }];
    let mut candidates = Vec::new();
    let mut seen_file_keys: HashSet<(u64, u64, u64)> = HashSet::new();

    // 1. Scan head superblock (block 0) first so live/current files take precedence.
    scan_apfs_superblock_volumes(
        reader,
        block_size,
        block_count,
        nx_omap_oid,
        &fs_oids,
        cp_maps_by_xid.get(&head_xid),
        None,
        &mut metadata_blocks,
        &mut dir_nodes,
        &mut candidates,
        &mut seen_file_keys,
        next_candidate_id,
        cancel,
        &mut warnings,
    );

    // 2. Traverse historical NXSB checkpoints (newest to oldest) to recover files deleted before
    //    the head transaction.
    for cp in checkpoints {
        if cancel.is_cancelled() {
            break;
        }
        if cp.xid == head_xid && cp.superblock_paddr == 0 {
            continue;
        }
        scan_apfs_superblock_volumes(
            reader,
            block_size,
            block_count,
            cp.omap_oid,
            &cp.fs_oids,
            cp_maps_by_xid.get(&cp.xid),
            Some(cp.xid),
            &mut metadata_blocks,
            &mut dir_nodes,
            &mut candidates,
            &mut seen_file_keys,
            next_candidate_id,
            cancel,
            &mut warnings,
        );
    }

    let free_map = build_apfs_free_map(
        reader,
        block_size,
        block_count,
        source_len,
        nx_xp_desc_base,
        nx_xp_desc_blocks,
        nx_spaceman_oid,
        &metadata_blocks,
    );

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::Apfs,
        free_map: Some(free_map),
        candidates,
        dir_nodes,
        warnings,
    })
}

/// Discovers historical `NXSB` container superblocks inside the APFS checkpoint descriptor ring
/// (`nx_xp_desc_base`), sorted from newest `xid` to oldest.
pub fn discover_apfs_checkpoints(
    reader: &dyn ReadAt,
) -> Result<Vec<ApfsCheckpointEntry>, RecoveryError> {
    let mut nx_buf = [0u8; 4096];
    let n = reader.read_exact_or_eof(0, &mut nx_buf)?;
    if n < 1024 || &nx_buf[32..36] != b"NXSB" {
        return Err(RecoveryError::InvalidFormat(
            "invalid APFS NXSB container superblock".to_string(),
        ));
    }
    let block_size = u64::from(u32::from_le_bytes([
        nx_buf[36], nx_buf[37], nx_buf[38], nx_buf[39],
    ]));
    let block_count = u64::from_le_bytes(arr8(&nx_buf, 40));
    if block_size < 512 || !block_size.is_power_of_two() || block_size > 65536 || block_count == 0 {
        return Err(RecoveryError::InvalidFormat(
            "invalid APFS container block geometry".to_string(),
        ));
    }
    let nx_xp_desc_blocks =
        u32::from_le_bytes([nx_buf[104], nx_buf[105], nx_buf[106], nx_buf[107]]);
    let nx_xp_desc_base = u64::from_le_bytes(arr8(&nx_buf, 112));
    let mut meta = HashSet::new();
    let (cps, _) = collect_apfs_checkpoint_ring(
        reader,
        block_size,
        block_count,
        nx_xp_desc_base,
        nx_xp_desc_blocks,
        &mut meta,
    );
    Ok(cps)
}

fn parse_nx_fs_oids(nx_buf: &[u8]) -> Vec<u64> {
    if nx_buf.len() < 188 {
        return Vec::new();
    }
    let max_fs = u32::from_le_bytes([nx_buf[184], nx_buf[185], nx_buf[186], nx_buf[187]]).min(100);
    let mut fs_oids = Vec::new();
    for i in 0..max_fs as usize {
        let off = 188 + i * 8;
        if off + 8 > nx_buf.len() {
            break;
        }
        let oid = u64::from_le_bytes(arr8(nx_buf, off));
        if oid != 0 {
            fs_oids.push(oid);
        }
    }
    fs_oids
}

fn collect_apfs_checkpoint_ring(
    reader: &dyn ReadAt,
    block_size: u64,
    block_count: u64,
    xp_desc_base: u64,
    xp_desc_blocks: u32,
    metadata_blocks: &mut HashSet<u64>,
) -> (Vec<ApfsCheckpointEntry>, HashMap<u64, HashMap<u64, u64>>) {
    let mut checkpoints = Vec::new();
    let mut cp_maps_by_xid: HashMap<u64, HashMap<u64, u64>> = HashMap::new();

    if xp_desc_base == 0 || (xp_desc_blocks & 0x8000_0000) != 0 {
        return (checkpoints, cp_maps_by_xid);
    }
    let cnt = u64::from(xp_desc_blocks & 0x7FFF_FFFF).min(4096);
    if cnt == 0 || xp_desc_base.saturating_add(cnt) > block_count {
        return (checkpoints, cp_maps_by_xid);
    }

    let mut buf = vec![0u8; block_size as usize];
    for i in 0..cnt {
        let pblk = xp_desc_base.saturating_add(i);
        let got = reader
            .read_exact_or_eof(pblk.saturating_mul(block_size), &mut buf)
            .unwrap_or(0);
        if got < 40 {
            continue;
        }
        let o_xid = u64::from_le_bytes(arr8(&buf, 16));
        let o_type = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) & OBJ_TYPE_MASK;
        if o_type == OBJ_TYPE_CHECKPOINT_MAP {
            metadata_blocks.insert(pblk);
            let cpm_count = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]) as usize;
            let max_entries = (got - 40) / 40;
            let entry_map = cp_maps_by_xid.entry(o_xid).or_default();
            for m in 0..cpm_count.min(max_entries) {
                let off = 40 + m * 40;
                let cpm_oid = u64::from_le_bytes(arr8(&buf, off + 24));
                let cpm_paddr = u64::from_le_bytes(arr8(&buf, off + 32));
                if cpm_oid != 0 && cpm_paddr != 0 && cpm_paddr < block_count {
                    entry_map.insert(cpm_oid, cpm_paddr);
                }
            }
        } else if o_type == OBJ_TYPE_NX_SUPERBLOCK
            && got >= 200
            && &buf[32..36] == b"NXSB"
            && checkpoints.len() < MAX_APFS_CHECKPOINTS
        {
            metadata_blocks.insert(pblk);
            let omap_oid = u64::from_le_bytes(arr8(&buf, 160));
            let fs_oids = parse_nx_fs_oids(&buf[..got]);
            checkpoints.push(ApfsCheckpointEntry {
                xid: o_xid,
                superblock_paddr: pblk,
                omap_oid,
                fs_oids,
            });
        }
    }

    checkpoints.sort_by_key(|a| std::cmp::Reverse(a.xid));
    (checkpoints, cp_maps_by_xid)
}

#[allow(clippy::too_many_arguments)]
fn scan_apfs_superblock_volumes(
    reader: &dyn ReadAt,
    block_size: u64,
    block_count: u64,
    nx_omap_oid: u64,
    fs_oids: &[u64],
    cp_map: Option<&HashMap<u64, u64>>,
    historical_xid: Option<u64>,
    metadata_blocks: &mut HashSet<u64>,
    dir_nodes: &mut Vec<DirNodeInput>,
    candidates: &mut Vec<RecoveryCandidate>,
    seen_file_keys: &mut HashSet<(u64, u64, u64)>,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
    warnings: &mut Vec<String>,
) {
    let omap_paddr = cp_map
        .and_then(|m| m.get(&nx_omap_oid).copied())
        .unwrap_or(nx_omap_oid);
    let container_omap = if omap_paddr != 0 && omap_paddr < block_count {
        metadata_blocks.insert(omap_paddr);
        parse_omap(
            reader,
            block_size,
            block_count,
            omap_paddr,
            metadata_blocks,
            cancel,
        )
    } else {
        HashMap::new()
    };

    for &fs_oid in fs_oids {
        if cancel.is_cancelled() {
            break;
        }
        let apsb_paddr = container_omap
            .get(&fs_oid)
            .copied()
            .or_else(|| cp_map.and_then(|m| m.get(&fs_oid).copied()))
            .unwrap_or(fs_oid);
        if apsb_paddr == 0 || apsb_paddr >= block_count {
            continue;
        }
        let mut apsb_buf = vec![0u8; block_size as usize];
        if reader
            .read_exact_or_eof(apsb_paddr.saturating_mul(block_size), &mut apsb_buf)
            .unwrap_or(0)
            < 256
        {
            continue;
        }
        if &apsb_buf[32..36] != b"APSB" {
            let obj_type =
                u32::from_le_bytes([apsb_buf[24], apsb_buf[25], apsb_buf[26], apsb_buf[27]])
                    & OBJ_TYPE_MASK;
            if obj_type != OBJ_TYPE_APSB {
                continue;
            }
        }
        metadata_blocks.insert(apsb_paddr);

        let vol_omap_oid = u64::from_le_bytes(arr8(&apsb_buf, 120));
        let root_tree_oid = u64::from_le_bytes(arr8(&apsb_buf, 128));
        let vol_omap_paddr = cp_map
            .and_then(|m| m.get(&vol_omap_oid).copied())
            .unwrap_or(vol_omap_oid);

        let vol_omap = if vol_omap_paddr != 0 && vol_omap_paddr < block_count {
            metadata_blocks.insert(vol_omap_paddr);
            parse_omap(
                reader,
                block_size,
                block_count,
                vol_omap_paddr,
                metadata_blocks,
                cancel,
            )
        } else {
            HashMap::new()
        };

        let root_tree_paddr = vol_omap
            .get(&root_tree_oid)
            .copied()
            .or_else(|| container_omap.get(&root_tree_oid).copied())
            .or_else(|| cp_map.and_then(|m| m.get(&root_tree_oid).copied()))
            .unwrap_or(root_tree_oid);
        if root_tree_paddr == 0 || root_tree_paddr >= block_count {
            continue;
        }

        let mut inodes: HashMap<u64, ApfsInode> = HashMap::new();
        let mut dir_recs: Vec<(u64, u64, String, u16)> = Vec::new();
        let mut file_extents: HashMap<u64, Vec<ApfsExtentRec>> = HashMap::new();

        traverse_fs_btree(
            reader,
            block_size,
            block_count,
            root_tree_paddr,
            &vol_omap,
            metadata_blocks,
            cancel,
            &mut inodes,
            &mut dir_recs,
            &mut file_extents,
            warnings,
        );

        let mut local_dir_nodes = dir_nodes.clone();
        let mut parent_names: HashMap<u64, (u64, String)> = HashMap::new();
        for (parent_ino, child_ino, name, drec_flags) in dir_recs {
            let is_dir_flag = (drec_flags & 0x000F) == 4;
            let is_dir_inode = inodes
                .get(&child_ino)
                .is_some_and(|ino| (ino.mode & 0xF000) == 0x4000);
            if (is_dir_flag || is_dir_inode) && child_ino != APFS_ROOT_DIR_INO {
                let node = DirNodeInput {
                    id: child_ino,
                    parent_id: parent_ino,
                    name: name.clone(),
                    is_root: false,
                };
                if historical_xid.is_none() {
                    dir_nodes.push(node.clone());
                }
                local_dir_nodes.push(node);
            }
            parent_names.entry(child_ino).or_insert((parent_ino, name));
        }

        for ino in inodes.values() {
            if (ino.mode & 0xF000) == 0x4000
                && ino.inode_id != APFS_ROOT_DIR_INO
                && let Some(ref name) = ino.name
            {
                let node = DirNodeInput {
                    id: ino.inode_id,
                    parent_id: ino.parent_id,
                    name: name.clone(),
                    is_root: false,
                };
                if historical_xid.is_none() {
                    dir_nodes.push(node.clone());
                }
                local_dir_nodes.push(node);
            }
        }

        let dir_paths = resolve_parent_paths(&local_dir_nodes);

        let mut sorted_inodes: Vec<&ApfsInode> = inodes.values().collect();
        sorted_inodes.sort_by_key(|i| i.inode_id);

        for ino in sorted_inodes {
            if (ino.mode & 0xF000) == 0x4000 {
                continue;
            }
            let dedup_key = (fs_oid, ino.inode_id, ino.private_id);
            if !seen_file_keys.insert(dedup_key) {
                continue;
            }
            let Some(raw_exts) = file_extents.get(&ino.private_id) else {
                continue;
            };
            let mut sorted_exts = raw_exts.clone();
            sorted_exts.sort_by_key(|e| e.logical_addr);

            let mut extents: Vec<Extent> = Vec::new();
            let mut cursor_logical = 0u64;
            for e in sorted_exts {
                if e.length == 0 {
                    continue;
                }
                if e.logical_addr > cursor_logical {
                    extents.push(Extent::sparse(e.logical_addr - cursor_logical));
                }
                if e.phys_block == 0 {
                    extents.push(Extent::sparse(e.length));
                } else if e.phys_block < block_count {
                    extents.push(Extent {
                        offset: e.phys_block.saturating_mul(block_size),
                        length: e.length,
                    });
                } else {
                    continue;
                }
                cursor_logical = cursor_logical.max(e.logical_addr.saturating_add(e.length));
            }
            let size_bytes = if ino.size > 0 {
                clamp_extents_to_size(&mut extents, ino.size);
                ino.size
            } else {
                extents.iter().map(|e| e.length).sum()
            };
            if extents.is_empty() || size_bytes == 0 {
                continue;
            }

            let (parent_id, orig_name) = match parent_names.get(&ino.inode_id) {
                Some((p, n)) => (*p, n.clone()),
                None => (
                    ino.parent_id,
                    ino.name
                        .clone()
                        .unwrap_or_else(|| format!("apfs_inode_{}.bin", ino.inode_id)),
                ),
            };
            let safe_leaf = portable_name(&orig_name);
            let (category, ext) = classify_filename(&safe_leaf);

            let virtual_path = if parent_id == APFS_ROOT_DIR_INO {
                Some(format!("<Deleted Root>/{safe_leaf}"))
            } else if let Some(parent_path) = dir_paths.get(&parent_id) {
                Some(format!("{parent_path}/{safe_leaf}"))
            } else {
                Some(format!("[Orphaned Files]/{safe_leaf}"))
            };

            let offset = extents
                .iter()
                .find(|e| !e.is_sparse())
                .map_or(0, |e| e.offset);
            let id = *next_candidate_id;
            *next_candidate_id += 1;

            let kind = match historical_xid {
                Some(xid) => format!("APFS Checkpoint (xid {xid}) Deleted File"),
                None => "APFS Metadata File".to_string(),
            };

            candidates.push(RecoveryCandidate {
                id,
                tier: RecoveryTier::FilesystemMetadata,
                kind,
                category,
                extension: if ext.is_empty() {
                    "bin".to_string()
                } else {
                    ext
                },
                original_name: Some(orig_name),
                virtual_path,
                offset,
                extents,
                size_bytes,
                validation: ValidationLevel::Heuristic,
                recoverability: Recoverability::Unverified,
                timestamps: ino.timestamps.clone(),
                resident_data: None,
            });
        }
    }
}

fn parse_omap(
    reader: &dyn ReadAt,
    block_size: u64,
    block_count: u64,
    omap_paddr: u64,
    metadata_blocks: &mut HashSet<u64>,
    cancel: &CancellationToken,
) -> HashMap<u64, u64> {
    let mut map: HashMap<u64, (u64, u64)> = HashMap::new(); // oid -> (xid, paddr)
    let mut buf = vec![0u8; block_size as usize];
    if reader
        .read_exact_or_eof(omap_paddr.saturating_mul(block_size), &mut buf)
        .unwrap_or(0)
        < 56
    {
        return HashMap::new();
    }
    let otype = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) & OBJ_TYPE_MASK;
    if otype != OBJ_TYPE_OMAP {
        return HashMap::new();
    }
    let tree_paddr = u64::from_le_bytes(arr8(&buf, 48));
    if tree_paddr == 0 || tree_paddr >= block_count {
        return HashMap::new();
    }

    let mut stack = vec![tree_paddr];
    let mut visited = HashSet::new();

    while let Some(node_paddr) = stack.pop() {
        if cancel.is_cancelled() || visited.len() >= MAX_APFS_BTREE_NODES {
            break;
        }
        if node_paddr == 0 || node_paddr >= block_count || !visited.insert(node_paddr) {
            continue;
        }
        metadata_blocks.insert(node_paddr);
        let got = reader
            .read_exact_or_eof(node_paddr.saturating_mul(block_size), &mut buf)
            .unwrap_or(0);
        if got < 56 {
            continue;
        }
        let ntype = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) & OBJ_TYPE_MASK;
        if ntype != OBJ_TYPE_BTREE && ntype != OBJ_TYPE_BTREE_NODE {
            continue;
        }

        let flags = u16::from_le_bytes([buf[32], buf[33]]);
        let level = u16::from_le_bytes([buf[34], buf[35]]);
        let nkeys = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]) as usize;
        let toc_off = 56 + usize::from(u16::from_le_bytes([buf[40], buf[41]]));
        let toc_len = usize::from(u16::from_le_bytes([buf[42], buf[43]]));
        let key_base = toc_off + toc_len;
        let val_end = if (flags & BTNODE_ROOT) != 0 {
            got.saturating_sub(40)
        } else {
            got
        };
        let is_leaf = level == 0 || (flags & BTNODE_LEAF) != 0;
        let is_fixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;

        for i in 0..nkeys {
            if is_fixed {
                let rec_off = toc_off + i * 4;
                if rec_off + 4 > key_base || rec_off + 4 > got {
                    break;
                }
                let k_off = usize::from(u16::from_le_bytes([buf[rec_off], buf[rec_off + 1]]));
                let v_off = usize::from(u16::from_le_bytes([buf[rec_off + 2], buf[rec_off + 3]]));
                let k_start = key_base + k_off;
                let Some(v_start) = val_end.checked_sub(v_off) else {
                    continue;
                };
                if k_start + 16 > got {
                    continue;
                }
                let ok_oid = u64::from_le_bytes(arr8(&buf, k_start));
                let ok_xid = u64::from_le_bytes(arr8(&buf, k_start + 8));
                if is_leaf {
                    if v_start + 16 <= val_end {
                        let ov_paddr = u64::from_le_bytes(arr8(&buf, v_start + 8));
                        match map.get_mut(&ok_oid) {
                            Some((cur_xid, cur_paddr)) if ok_xid >= *cur_xid => {
                                *cur_xid = ok_xid;
                                *cur_paddr = ov_paddr;
                            }
                            None => {
                                map.insert(ok_oid, (ok_xid, ov_paddr));
                            }
                            _ => {}
                        }
                    }
                } else if v_start + 8 <= val_end {
                    let child_paddr = u64::from_le_bytes(arr8(&buf, v_start));
                    stack.push(child_paddr);
                }
            } else {
                let rec_off = toc_off + i * 8;
                if rec_off + 8 > key_base || rec_off + 8 > got {
                    break;
                }
                let k_off = usize::from(u16::from_le_bytes([buf[rec_off], buf[rec_off + 1]]));
                let k_len = usize::from(u16::from_le_bytes([buf[rec_off + 2], buf[rec_off + 3]]));
                let v_off = usize::from(u16::from_le_bytes([buf[rec_off + 4], buf[rec_off + 5]]));
                let v_len = usize::from(u16::from_le_bytes([buf[rec_off + 6], buf[rec_off + 7]]));
                let k_start = key_base + k_off;
                let Some(v_start) = val_end.checked_sub(v_off) else {
                    continue;
                };
                if k_len < 16 || k_start + k_len > got || v_start + v_len > val_end {
                    continue;
                }
                let ok_oid = u64::from_le_bytes(arr8(&buf, k_start));
                let ok_xid = u64::from_le_bytes(arr8(&buf, k_start + 8));
                if is_leaf && v_len >= 16 {
                    let ov_paddr = u64::from_le_bytes(arr8(&buf, v_start + 8));
                    map.insert(ok_oid, (ok_xid, ov_paddr));
                } else if !is_leaf && v_len >= 8 {
                    let child_paddr = u64::from_le_bytes(arr8(&buf, v_start));
                    stack.push(child_paddr);
                }
            }
        }
    }

    map.into_iter().map(|(k, (_, p))| (k, p)).collect()
}

#[allow(clippy::too_many_arguments)]
fn traverse_fs_btree(
    reader: &dyn ReadAt,
    block_size: u64,
    block_count: u64,
    root_paddr: u64,
    vol_omap: &HashMap<u64, u64>,
    metadata_blocks: &mut HashSet<u64>,
    cancel: &CancellationToken,
    inodes: &mut HashMap<u64, ApfsInode>,
    dir_recs: &mut Vec<(u64, u64, String, u16)>,
    file_extents: &mut HashMap<u64, Vec<ApfsExtentRec>>,
    warnings: &mut Vec<String>,
) {
    let mut stack = vec![root_paddr];
    let mut visited = HashSet::new();
    let mut buf = vec![0u8; block_size as usize];

    while let Some(node_paddr) = stack.pop() {
        if cancel.is_cancelled() {
            break;
        }
        if visited.len() >= MAX_APFS_BTREE_NODES {
            warnings.push(format!(
                "APFS FS B-tree traversal hit safety cap of {MAX_APFS_BTREE_NODES} nodes."
            ));
            break;
        }
        if node_paddr == 0 || node_paddr >= block_count || !visited.insert(node_paddr) {
            continue;
        }
        metadata_blocks.insert(node_paddr);

        let got = reader
            .read_exact_or_eof(node_paddr.saturating_mul(block_size), &mut buf)
            .unwrap_or(0);
        if got < 56 {
            continue;
        }
        let ntype = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) & OBJ_TYPE_MASK;
        if ntype != OBJ_TYPE_BTREE && ntype != OBJ_TYPE_BTREE_NODE {
            continue;
        }

        let flags = u16::from_le_bytes([buf[32], buf[33]]);
        let level = u16::from_le_bytes([buf[34], buf[35]]);
        let nkeys = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]) as usize;
        let toc_off = 56 + usize::from(u16::from_le_bytes([buf[40], buf[41]]));
        let toc_len = usize::from(u16::from_le_bytes([buf[42], buf[43]]));
        let key_base = toc_off + toc_len;
        let val_end = if (flags & BTNODE_ROOT) != 0 {
            got.saturating_sub(40)
        } else {
            got
        };
        let is_leaf = level == 0 || (flags & BTNODE_LEAF) != 0;
        let is_fixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;

        for i in 0..nkeys {
            let (k_start, k_len, v_start, v_len) = if is_fixed {
                let rec_off = toc_off + i * 4;
                if rec_off + 4 > key_base || rec_off + 4 > got {
                    break;
                }
                let k_off = usize::from(u16::from_le_bytes([buf[rec_off], buf[rec_off + 1]]));
                let v_off = usize::from(u16::from_le_bytes([buf[rec_off + 2], buf[rec_off + 3]]));
                let ks = key_base + k_off;
                let Some(vs) = val_end.checked_sub(v_off) else {
                    continue;
                };
                (ks, got.saturating_sub(ks), vs, val_end.saturating_sub(vs))
            } else {
                let rec_off = toc_off + i * 8;
                if rec_off + 8 > key_base || rec_off + 8 > got {
                    break;
                }
                let k_off = usize::from(u16::from_le_bytes([buf[rec_off], buf[rec_off + 1]]));
                let k_len = usize::from(u16::from_le_bytes([buf[rec_off + 2], buf[rec_off + 3]]));
                let v_off = usize::from(u16::from_le_bytes([buf[rec_off + 4], buf[rec_off + 5]]));
                let v_len = usize::from(u16::from_le_bytes([buf[rec_off + 6], buf[rec_off + 7]]));
                let ks = key_base + k_off;
                let Some(vs) = val_end.checked_sub(v_off) else {
                    continue;
                };
                if ks + k_len > got || vs + v_len > val_end {
                    continue;
                }
                (ks, k_len, vs, v_len)
            };

            if !is_leaf {
                if v_len >= 8 {
                    let child_oid = u64::from_le_bytes(arr8(&buf, v_start));
                    let child_paddr = vol_omap.get(&child_oid).copied().unwrap_or(child_oid);
                    stack.push(child_paddr);
                }
                continue;
            }

            if k_len < 8 || k_start + 8 > got {
                continue;
            }
            let key = &buf[k_start..k_start + k_len];
            let val = &buf[v_start..v_start + v_len];
            let hdr = u64::from_le_bytes(arr8(key, 0));
            let obj_id = hdr & 0x0FFF_FFFF_FFFF_FFFF;
            let obj_type = (hdr >> 60) as u8;

            match obj_type {
                APFS_TYPE_INODE => {
                    if val.len() < 92 {
                        continue;
                    }
                    let parent_id = u64::from_le_bytes(arr8(val, 0));
                    let private_id = u64::from_le_bytes(arr8(val, 8));
                    let created = parse_apfs_ns(u64::from_le_bytes(arr8(val, 16)));
                    let modified = parse_apfs_ns(u64::from_le_bytes(arr8(val, 24)));
                    let mft_changed = parse_apfs_ns(u64::from_le_bytes(arr8(val, 32)));
                    let accessed = parse_apfs_ns(u64::from_le_bytes(arr8(val, 40)));
                    let mode = u16::from_le_bytes([val[80], val[81]]);
                    let (name, dstream_size) = parse_inode_xfields(&val[92..]);

                    inodes.insert(
                        obj_id,
                        ApfsInode {
                            inode_id: obj_id,
                            parent_id,
                            private_id,
                            mode,
                            size: dstream_size,
                            name,
                            timestamps: RecoveryTimestamps {
                                created,
                                modified,
                                accessed,
                                mft_changed,
                            },
                        },
                    );
                }
                APFS_TYPE_DIR_REC => {
                    if val.len() < 18 {
                        continue;
                    }
                    let name = parse_drec_name(key);
                    if name.is_empty() || name == "." || name == ".." {
                        continue;
                    }
                    let file_id = u64::from_le_bytes(arr8(val, 0));
                    let drec_flags = u16::from_le_bytes([val[16], val[17]]);
                    dir_recs.push((obj_id, file_id, name, drec_flags));
                }
                APFS_TYPE_FILE_EXTENT => {
                    if key.len() < 16 || val.len() < 16 {
                        continue;
                    }
                    let logical_addr = u64::from_le_bytes(arr8(key, 8));
                    let len_and_flags = u64::from_le_bytes(arr8(val, 0));
                    let length = len_and_flags & 0x00FF_FFFF_FFFF_FFFF;
                    let phys_block = u64::from_le_bytes(arr8(val, 8));
                    file_extents.entry(obj_id).or_default().push(ApfsExtentRec {
                        logical_addr,
                        phys_block,
                        length,
                    });
                }
                _ => {}
            }
        }
    }
}

fn parse_inode_xfields(xf: &[u8]) -> (Option<String>, u64) {
    if xf.len() < 4 {
        return (None, 0);
    }
    let num_exts = usize::from(u16::from_le_bytes([xf[0], xf[1]]));
    let mut name = None;
    let mut dstream_size = 0u64;

    let headers_end = 4 + num_exts.saturating_mul(4);
    if headers_end > xf.len() {
        return (None, 0);
    }

    let mut data_off = headers_end;
    for i in 0..num_exts {
        let h_off = 4 + i * 4;
        let x_type = xf[h_off];
        let x_size = usize::from(u16::from_le_bytes([xf[h_off + 2], xf[h_off + 3]]));
        if data_off + x_size > xf.len() {
            break;
        }
        let payload = &xf[data_off..data_off + x_size];
        match x_type {
            INO_EXT_TYPE_NAME => {
                let trimmed = payload.split(|&b| b == 0).next().unwrap_or(payload);
                let s = String::from_utf8_lossy(trimmed).into_owned();
                if !s.is_empty() {
                    name = Some(s);
                }
            }
            INO_EXT_TYPE_DSTREAM if payload.len() >= 8 => {
                dstream_size = u64::from_le_bytes(arr8(payload, 0));
            }
            _ => {}
        }
        let padded = (x_size + 7) & !7;
        data_off = data_off.saturating_add(padded);
    }

    (name, dstream_size)
}

fn parse_drec_name(key: &[u8]) -> String {
    if key.len() >= 12 {
        let len_and_hash = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let len = (len_and_hash & 0x03FF) as usize;
        if len > 0 && 12 + len <= key.len() {
            let raw = &key[12..12 + len];
            let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
            return String::from_utf8_lossy(trimmed).into_owned();
        }
    }
    if key.len() >= 10 {
        let len = usize::from(u16::from_le_bytes([key[8], key[9]]));
        if len > 0 && 10 + len <= key.len() {
            let raw = &key[10..10 + len];
            let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
            return String::from_utf8_lossy(trimmed).into_owned();
        }
    }
    String::new()
}

fn resolve_ephemeral_oid_in_checkpoint(
    reader: &dyn ReadAt,
    block_size: u64,
    block_count: u64,
    xp_desc_base: u64,
    xp_desc_blocks: u32,
    target_oid: u64,
) -> Option<u64> {
    if target_oid == 0 || xp_desc_base == 0 || (xp_desc_blocks & 0x8000_0000) != 0 {
        return None;
    }
    let cnt = u64::from(xp_desc_blocks & 0x7FFF_FFFF).min(4096);
    if cnt == 0 || xp_desc_base.saturating_add(cnt) > block_count {
        return None;
    }
    let mut buf = vec![0u8; block_size as usize];
    let mut best: Option<(u64, u64)> = None; // (o_xid, paddr)
    for i in 0..cnt {
        let pblk = xp_desc_base.saturating_add(i);
        let got = reader
            .read_exact_or_eof(pblk.saturating_mul(block_size), &mut buf)
            .unwrap_or(0);
        if got < 40 {
            continue;
        }
        let o_type = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) & OBJ_TYPE_MASK;
        if o_type != OBJ_TYPE_CHECKPOINT_MAP {
            continue;
        }
        let o_xid = u64::from_le_bytes(arr8(&buf, 16));
        let cpm_count = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]) as usize;
        let max_entries = (got - 40) / 40;
        for m in 0..cpm_count.min(max_entries) {
            let off = 40 + m * 40;
            let cpm_oid = u64::from_le_bytes(arr8(&buf, off + 24));
            let cpm_paddr = u64::from_le_bytes(arr8(&buf, off + 32));
            if cpm_oid == target_oid && cpm_paddr != 0 && cpm_paddr < block_count {
                match best {
                    Some((bx, _)) if o_xid < bx => {}
                    _ => best = Some((o_xid, cpm_paddr)),
                }
            }
        }
    }
    best.map(|(_, paddr)| paddr)
}

#[allow(clippy::too_many_arguments)]
fn build_apfs_free_map(
    reader: &dyn ReadAt,
    block_size: u64,
    block_count: u64,
    source_len: u64,
    xp_desc_base: u64,
    xp_desc_blocks: u32,
    nx_spaceman_oid: u64,
    metadata_blocks: &HashSet<u64>,
) -> FreeExtentMap {
    let spaceman_paddr = resolve_ephemeral_oid_in_checkpoint(
        reader,
        block_size,
        block_count,
        xp_desc_base,
        xp_desc_blocks,
        nx_spaceman_oid,
    )
    .unwrap_or(nx_spaceman_oid);

    // Attempt to read Spaceman CAB/CIB bitmaps if present.
    if spaceman_paddr != 0 && spaceman_paddr < block_count {
        let mut sm_buf = vec![0u8; block_size as usize];
        let sm_got = reader
            .read_exact_or_eof(spaceman_paddr.saturating_mul(block_size), &mut sm_buf)
            .unwrap_or(0);
        if sm_got >= 96 {
            let otype = u32::from_le_bytes([sm_buf[24], sm_buf[25], sm_buf[26], sm_buf[27]])
                & OBJ_TYPE_MASK;
            if otype == OBJ_TYPE_SPACEMAN {
                let blocks_per_chunk = u64::from(u32::from_le_bytes([
                    sm_buf[36], sm_buf[37], sm_buf[38], sm_buf[39],
                ]));
                // `spaceman_device_t sm_dev[SD_MAIN]` begins at offset 48:
                // sm_cib_count (u32 @ 64), sm_cab_count (u32 @ 68), sm_addr_offset (u32 @ 80).
                let cib_count =
                    u32::from_le_bytes([sm_buf[64], sm_buf[65], sm_buf[66], sm_buf[67]]) as usize;
                let cab_count =
                    u32::from_le_bytes([sm_buf[68], sm_buf[69], sm_buf[70], sm_buf[71]]) as usize;
                let addr_off =
                    u32::from_le_bytes([sm_buf[80], sm_buf[81], sm_buf[82], sm_buf[83]]) as usize;
                if blocks_per_chunk > 0
                    && cib_count > 0
                    && cib_count <= 4096
                    && addr_off >= 96
                    && addr_off + 8 <= sm_got
                {
                    let mut cib_paddrs: Vec<u64> = Vec::new();
                    if cab_count > 0 {
                        let mut cab_buf = vec![0u8; block_size as usize];
                        for ca in 0..cab_count.min(1024) {
                            if addr_off + ca * 8 + 8 > sm_got {
                                break;
                            }
                            let cab_paddr = u64::from_le_bytes(arr8(&sm_buf, addr_off + ca * 8));
                            if cab_paddr == 0 || cab_paddr >= block_count {
                                continue;
                            }
                            let cab_got = reader
                                .read_exact_or_eof(
                                    cab_paddr.saturating_mul(block_size),
                                    &mut cab_buf,
                                )
                                .unwrap_or(0);
                            if cab_got < 40 {
                                continue;
                            }
                            let cab_n = u32::from_le_bytes([
                                cab_buf[36],
                                cab_buf[37],
                                cab_buf[38],
                                cab_buf[39],
                            ]) as usize;
                            for ci in 0..cab_n.min(4096) {
                                let p_off = 40 + ci * 8;
                                if p_off + 8 > cab_got {
                                    break;
                                }
                                let p = u64::from_le_bytes(arr8(&cab_buf, p_off));
                                if p != 0 && p < block_count {
                                    cib_paddrs.push(p);
                                }
                            }
                        }
                    } else {
                        for c in 0..cib_count {
                            if addr_off + c * 8 + 8 > sm_got {
                                break;
                            }
                            let p = u64::from_le_bytes(arr8(&sm_buf, addr_off + c * 8));
                            if p != 0 && p < block_count {
                                cib_paddrs.push(p);
                            }
                        }
                    }

                    let mut ranges: Vec<Extent> = Vec::new();
                    let mut cib_buf = vec![0u8; block_size as usize];
                    let mut bm_buf = vec![0u8; block_size as usize];
                    let mut chunk_base_block = 0u64;
                    let mut parsed_any = false;

                    for cib_paddr in cib_paddrs {
                        let cib_got = reader
                            .read_exact_or_eof(cib_paddr.saturating_mul(block_size), &mut cib_buf)
                            .unwrap_or(0);
                        if cib_got < 40 {
                            continue;
                        }
                        // `chunk_info_block_t`: cib_index (32..36), cib_chunk_info_count (36..40), cib_chunk_info (40..).
                        let n_chunks = u32::from_le_bytes([
                            cib_buf[36],
                            cib_buf[37],
                            cib_buf[38],
                            cib_buf[39],
                        ]) as usize;
                        for ci in 0..n_chunks {
                            let ci_off = 40 + ci * 32;
                            if ci_off + 32 > cib_got {
                                break;
                            }
                            let ci_addr = u64::from_le_bytes(arr8(&cib_buf, ci_off + 8));
                            let ci_blk_cnt = u64::from(u32::from_le_bytes([
                                cib_buf[ci_off + 16],
                                cib_buf[ci_off + 17],
                                cib_buf[ci_off + 18],
                                cib_buf[ci_off + 19],
                            ]));
                            let ci_free_cnt = u64::from(u32::from_le_bytes([
                                cib_buf[ci_off + 20],
                                cib_buf[ci_off + 21],
                                cib_buf[ci_off + 22],
                                cib_buf[ci_off + 23],
                            ]));
                            let ci_bm_addr = u64::from_le_bytes(arr8(&cib_buf, ci_off + 24));
                            let base_blk = if ci_addr > 0 && ci_addr < block_count {
                                ci_addr
                            } else {
                                chunk_base_block
                            };
                            if ci_bm_addr != 0
                                && ci_bm_addr < block_count
                                && ci_blk_cnt > 0
                                && reader
                                    .read_exact_or_eof(
                                        ci_bm_addr.saturating_mul(block_size),
                                        &mut bm_buf,
                                    )
                                    .unwrap_or(0)
                                    > 0
                            {
                                parsed_any = true;
                                let local = FreeExtentMap::from_bitmap(
                                    &bm_buf,
                                    base_blk.saturating_mul(block_size),
                                    block_size,
                                    ci_blk_cnt,
                                    source_len,
                                    false,
                                );
                                for ext in local.free_ranges {
                                    push_coalesced(&mut ranges, ext);
                                }
                            } else if ci_bm_addr == 0 && ci_blk_cnt > 0 && ci_free_cnt == ci_blk_cnt
                            {
                                parsed_any = true;
                                let off = base_blk.saturating_mul(block_size);
                                let len = ci_blk_cnt
                                    .saturating_mul(block_size)
                                    .min(source_len.saturating_sub(off));
                                if len > 0 {
                                    push_coalesced(
                                        &mut ranges,
                                        Extent {
                                            offset: off,
                                            length: len,
                                        },
                                    );
                                }
                            }
                            chunk_base_block = chunk_base_block.saturating_add(blocks_per_chunk);
                        }
                    }

                    if parsed_any {
                        return FreeExtentMap {
                            total_bytes: source_len,
                            cluster_size: block_size,
                            free_ranges: ranges,
                        };
                    }
                }
            }
        }
    }

    // Fallback: mark all blocks not occupied by container/volume metadata structures as free.
    let mut occupied: BTreeMap<u64, u64> = BTreeMap::new();
    for &b in metadata_blocks {
        let start = b.saturating_mul(block_size);
        let end = start.saturating_add(block_size).min(source_len);
        if start < end {
            occupied.insert(start, end);
        }
    }
    free_map_from_occupied(
        occupied,
        block_size,
        source_len.min(block_count.saturating_mul(block_size)),
    )
}

fn free_map_from_occupied(
    occupied: BTreeMap<u64, u64>,
    cluster_size: u64,
    total_bytes: u64,
) -> FreeExtentMap {
    let mut free_ranges = Vec::new();
    let mut cursor = 0u64;
    for (start, end) in occupied {
        if start > cursor {
            push_coalesced(
                &mut free_ranges,
                Extent {
                    offset: cursor,
                    length: start - cursor,
                },
            );
        }
        cursor = cursor.max(end);
        if free_ranges.len() >= MAX_FREE_RANGES {
            break;
        }
    }
    if cursor < total_bytes && free_ranges.len() < MAX_FREE_RANGES {
        push_coalesced(
            &mut free_ranges,
            Extent {
                offset: cursor,
                length: total_bytes - cursor,
            },
        );
    }
    FreeExtentMap {
        total_bytes,
        cluster_size,
        free_ranges,
    }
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

fn parse_apfs_ns(ns: u64) -> Option<DateTime<Utc>> {
    if ns == 0 {
        return None;
    }
    let secs = i64::try_from(ns / 1_000_000_000).ok()?;
    let nsec = u32::try_from(ns % 1_000_000_000).ok()?;
    DateTime::from_timestamp(secs, nsec)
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
    fn rec11_apfs_sparse_hole_checkpoint_spaceman_and_cib_offsets() -> Result<(), RecoveryError> {
        let bs = 4096usize;
        let blocks = 16usize;
        let mut disk = vec![0u8; blocks * bs];

        // NXSB at blk 0: xp_desc at blk 1..3, spaceman ephemeral oid = 999, nx_omap_oid = 3, fs_oid = 100.
        disk[24..28].copy_from_slice(&0x0001u32.to_le_bytes());
        disk[32..36].copy_from_slice(b"NXSB");
        disk[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
        disk[40..48].copy_from_slice(&(blocks as u64).to_le_bytes());
        disk[104..108].copy_from_slice(&2u32.to_le_bytes());
        disk[112..120].copy_from_slice(&1u64.to_le_bytes());
        disk[152..160].copy_from_slice(&999u64.to_le_bytes()); // ephemeral spaceman oid
        disk[160..168].copy_from_slice(&3u64.to_le_bytes());
        disk[184..188].copy_from_slice(&1u32.to_le_bytes());
        disk[188..196].copy_from_slice(&100u64.to_le_bytes());

        // Checkpoint map at blk 1 mapping ephemeral oid 999 -> spaceman paddr 2.
        disk[bs + 16..bs + 24].copy_from_slice(&5u64.to_le_bytes());
        disk[bs + 24..bs + 28].copy_from_slice(&OBJ_TYPE_CHECKPOINT_MAP.to_le_bytes());
        disk[bs + 36..bs + 40].copy_from_slice(&1u32.to_le_bytes());
        disk[bs + 40 + 24..bs + 40 + 32].copy_from_slice(&999u64.to_le_bytes());
        disk[bs + 40 + 32..bs + 40 + 40].copy_from_slice(&2u64.to_le_bytes());

        // Spaceman at blk 2: blocks_per_chunk=16, cib_count=1 @64, cab_count=0 @68, addr_offset=96 @80.
        disk[2 * bs + 24..2 * bs + 28].copy_from_slice(&OBJ_TYPE_SPACEMAN.to_le_bytes());
        disk[2 * bs + 36..2 * bs + 40].copy_from_slice(&16u32.to_le_bytes());
        disk[2 * bs + 64..2 * bs + 68].copy_from_slice(&1u32.to_le_bytes());
        disk[2 * bs + 68..2 * bs + 72].copy_from_slice(&0u32.to_le_bytes());
        disk[2 * bs + 80..2 * bs + 84].copy_from_slice(&96u32.to_le_bytes());
        disk[2 * bs + 96..2 * bs + 104].copy_from_slice(&8u64.to_le_bytes()); // CIB paddr 8

        // CIB at blk 8: cib_chunk_info_count=1 @36, chunk_info[0] @40 (blk_cnt=16, free_cnt=2, bm_addr=9).
        disk[8 * bs + 36..8 * bs + 40].copy_from_slice(&1u32.to_le_bytes());
        disk[8 * bs + 40 + 16..8 * bs + 40 + 20].copy_from_slice(&16u32.to_le_bytes());
        disk[8 * bs + 40 + 24..8 * bs + 40 + 32].copy_from_slice(&9u64.to_le_bytes());

        // Bitmap at blk 9: all 16 bits allocated except bit 10 and bit 11 (2 free blocks at 10..12).
        disk[9 * bs..9 * bs + 2].copy_from_slice(&[0xFF, 0xF3]);

        // Container OMAP (blk 3 -> leaf blk 4), APSB (blk 5), Vol OMAP (blk 6 -> leaf blk 7), FS root (blk 12).
        let write_omap_leaf = |blk: &mut [u8], oid: u64, paddr: u64| {
            blk[24..28].copy_from_slice(&0x0002u32.to_le_bytes());
            blk[32..34].copy_from_slice(&0x0007u16.to_le_bytes());
            blk[36..40].copy_from_slice(&1u32.to_le_bytes());
            blk[42..44].copy_from_slice(&4u16.to_le_bytes());
            let v_start = bs - 40 - 16;
            blk[56..58].copy_from_slice(&0u16.to_le_bytes());
            blk[58..60].copy_from_slice(&16u16.to_le_bytes());
            blk[60..68].copy_from_slice(&oid.to_le_bytes());
            blk[68..76].copy_from_slice(&1u64.to_le_bytes());
            blk[v_start + 8..v_start + 16].copy_from_slice(&paddr.to_le_bytes());
        };
        disk[3 * bs + 24..3 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
        disk[3 * bs + 48..3 * bs + 56].copy_from_slice(&4u64.to_le_bytes());
        write_omap_leaf(&mut disk[4 * bs..5 * bs], 100, 5);
        disk[5 * bs + 24..5 * bs + 28].copy_from_slice(&0x000Du32.to_le_bytes());
        disk[5 * bs + 32..5 * bs + 36].copy_from_slice(b"APSB");
        disk[5 * bs + 120..5 * bs + 128].copy_from_slice(&6u64.to_le_bytes());
        disk[5 * bs + 128..5 * bs + 136].copy_from_slice(&200u64.to_le_bytes());
        disk[6 * bs + 24..6 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
        disk[6 * bs + 48..6 * bs + 56].copy_from_slice(&7u64.to_le_bytes());
        write_omap_leaf(&mut disk[7 * bs..8 * bs], 200, 12);

        // FS Root at blk 12: inode 16 with extent phys_block=0 (sparse) and phys_block=13 @ logical 8192 (gap!).
        let file_ino_k = ((3u64 << 60) | 16u64).to_le_bytes();
        let mut file_ino_v = vec![0u8; 92 + 4 + 4 + 16];
        file_ino_v[0..8].copy_from_slice(&2u64.to_le_bytes());
        file_ino_v[8..16].copy_from_slice(&1016u64.to_le_bytes());
        file_ino_v[80..82].copy_from_slice(&0x81A4u16.to_le_bytes());
        file_ino_v[92..94].copy_from_slice(&1u16.to_le_bytes());
        file_ino_v[94..96].copy_from_slice(&16u16.to_le_bytes());
        file_ino_v[96] = 8;
        file_ino_v[98..100].copy_from_slice(&16u16.to_le_bytes());
        file_ino_v[100..108].copy_from_slice(&(3 * bs as u64).to_le_bytes());

        let mut ext1_k = [0u8; 16];
        ext1_k[0..8].copy_from_slice(&((8u64 << 60) | 1016u64).to_le_bytes());
        let mut ext1_v = [0u8; 24];
        ext1_v[0..8].copy_from_slice(&(bs as u64).to_le_bytes());
        ext1_v[8..16].copy_from_slice(&0u64.to_le_bytes()); // phys_block == 0 -> sparse!

        let mut ext2_k = [0u8; 16];
        ext2_k[0..8].copy_from_slice(&((8u64 << 60) | 1016u64).to_le_bytes());
        ext2_k[8..16].copy_from_slice(&((2 * bs) as u64).to_le_bytes()); // logical_addr = 8192 (gap at 4096)
        let mut ext2_v = [0u8; 24];
        ext2_v[0..8].copy_from_slice(&(bs as u64).to_le_bytes());
        ext2_v[8..16].copy_from_slice(&13u64.to_le_bytes());

        let recs: [(&[u8], &[u8]); 3] = [
            (&file_ino_k, &file_ino_v),
            (&ext1_k, &ext1_v),
            (&ext2_k, &ext2_v),
        ];
        let b12 = &mut disk[12 * bs..13 * bs];
        b12[24..28].copy_from_slice(&0x0002u32.to_le_bytes());
        b12[32..34].copy_from_slice(&0x0003u16.to_le_bytes());
        b12[36..40].copy_from_slice(&3u32.to_le_bytes());
        b12[42..44].copy_from_slice(&24u16.to_le_bytes());
        let mut kc = 0usize;
        let mut vc = 0usize;
        for (i, (k, v)) in recs.iter().enumerate() {
            b12[80 + kc..80 + kc + k.len()].copy_from_slice(k);
            vc += v.len();
            let vs = bs - 40 - vc;
            b12[vs..vs + v.len()].copy_from_slice(v);
            let t = 56 + i * 8;
            b12[t..t + 2].copy_from_slice(&(kc as u16).to_le_bytes());
            b12[t + 2..t + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
            b12[t + 4..t + 6].copy_from_slice(&(vc as u16).to_le_bytes());
            b12[t + 6..t + 8].copy_from_slice(&(v.len() as u16).to_le_bytes());
            kc += k.len();
        }

        let reader: Arc<dyn ReadAt> = Arc::new(MemorySource::new(disk));
        let mut next_id = 1u64;
        let scan = scan_apfs(reader.as_ref(), &mut next_id, &CancellationToken::new())?;
        assert_eq!(scan.candidates.len(), 1);
        let c = &scan.candidates[0];
        assert_eq!(c.extents.len(), 3);
        assert!(c.extents[0].is_sparse()); // phys_block == 0 MUST NOT read NXSB offset 0!
        assert!(c.extents[1].is_sparse()); // gap at 4096..8192
        assert_eq!(c.extents[2].offset, (13 * bs) as u64);

        let free = scan.free_map.as_ref().map(|m| &m.free_ranges);
        assert_eq!(
            free.map(|r| r.iter().map(|e| (e.offset, e.length)).collect::<Vec<_>>()),
            Some(vec![((10 * bs) as u64, (2 * bs) as u64)])
        );
        Ok(())
    }
}
