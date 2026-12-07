//! Read-only Linux Btrfs (`_BHRfS_M`) metadata parser: `sys_chunk_array`, Chunk Tree
//! logical-to-physical mapping, Root Tree, FS Subvolume Trees (`objectid 5` and snapshots),
//! `INODE_ITEM` / `DIR_ITEM` / `DIR_INDEX` / `EXTENT_DATA` reconstruction, and `FreeExtentMap`.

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

const BTRFS_SUPER_OFFSET: u64 = 0x10000;
const BTRFS_MAGIC: &[u8; 8] = b"_BHRfS_M";
const BTRFS_HEADER_LEN: usize = 101;
const MAX_BTRFS_NODES: usize = 200_000;

const INODE_ITEM_KEY: u8 = 1;
const DIR_ITEM_KEY: u8 = 84;
const DIR_INDEX_KEY: u8 = 96;
const EXTENT_DATA_KEY: u8 = 108;
const ROOT_ITEM_KEY: u8 = 132;
const EXTENT_ITEM_KEY: u8 = 168;
const METADATA_ITEM_KEY: u8 = 169;
const CHUNK_ITEM_KEY: u8 = 228;

const FS_TREE_OBJECTID: u64 = 5;
const EXTENT_TREE_OBJECTID: u64 = 2;
const FIRST_FREE_OBJECTID: u64 = 256;

const FILE_EXTENT_INLINE: u8 = 0;
const FILE_EXTENT_REG: u8 = 1;
const FILE_EXTENT_PREALLOC: u8 = 2;

const BTRFS_COMPRESS_NONE: u8 = 0;
const BTRFS_COMPRESS_ZLIB: u8 = 1;
const MAX_BTRFS_DECOMP_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BTRFS_EXTENT_READ_BYTES: usize = 8 * 1024 * 1024;

const BTRFS_BG_RAID0: u64 = 1 << 4;
const BTRFS_BG_RAID1: u64 = 1 << 5;
const BTRFS_BG_RAID10: u64 = 1 << 7;
const BTRFS_BG_RAID5: u64 = 1 << 8;
const BTRFS_BG_RAID6: u64 = 1 << 9;
const BTRFS_BG_RAID1C3: u64 = 1 << 10;
const BTRFS_BG_RAID1C4: u64 = 1 << 11;

#[derive(Debug, Clone)]
struct BtrfsChunk {
    logical_start: u64,
    length: u64,
    physical_offset: u64,
}

#[derive(Debug, Clone)]
struct BtrfsInode {
    inode_id: u64,
    size: u64,
    mode: u32,
    timestamps: RecoveryTimestamps,
}

#[derive(Debug, Clone)]
struct BtrfsExtentData {
    file_offset: u64,
    compression: u8,
    encryption: u8,
    ram_bytes: u64,
    disk_bytenr: u64,
    disk_num_bytes: u64,
    ext_offset: u64,
    num_bytes: u64,
    extent: Option<Extent>,
    inline_data: Option<Vec<u8>>,
}

/// Scans a Btrfs volume/image (`_BHRfS_M` at `0x10040`) strictly read-only.
pub fn scan_btrfs(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    if source_len < BTRFS_SUPER_OFFSET + 0x400 {
        return Err(RecoveryError::InvalidFormat(
            "source too small for Btrfs superblock".to_string(),
        ));
    }

    let mut sb = [0u8; 4096];
    let n = reader.read_exact_or_eof(BTRFS_SUPER_OFFSET, &mut sb)?;
    if n < 0x330 || &sb[0x40..0x48] != BTRFS_MAGIC {
        return Err(RecoveryError::InvalidFormat(
            "invalid Btrfs _BHRfS_M superblock magic".to_string(),
        ));
    }

    let root_logical = u64::from_le_bytes(arr8(&sb, 0x50));
    let chunk_root_logical = u64::from_le_bytes(arr8(&sb, 0x58));
    let total_bytes = u64::from_le_bytes(arr8(&sb, 0x70)).min(source_len);
    let sectorsize = u64::from(u32::from_le_bytes([sb[0x90], sb[0x91], sb[0x92], sb[0x93]]));
    let nodesize = u32::from_le_bytes([sb[0x94], sb[0x95], sb[0x96], sb[0x97]]) as usize;
    let sys_chunk_array_size =
        (u32::from_le_bytes([sb[0xA0], sb[0xA1], sb[0xA2], sb[0xA3]]) as usize).min(2048);

    if nodesize < 4096 || !nodesize.is_power_of_two() || nodesize > 65536 {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported Btrfs nodesize {nodesize}"
        )));
    }
    let cluster_size = if sectorsize >= 512 && sectorsize.is_power_of_two() {
        sectorsize
    } else {
        4096
    };

    let sb_devid = u64::from_le_bytes(arr8(&sb, 0xC9));
    let mut warnings = Vec::new();
    let mut chunks = parse_sys_chunk_array(
        &sb[0x32B..0x32B + sys_chunk_array_size],
        sb_devid,
        &mut warnings,
    );
    sort_chunks(&mut chunks);

    let mut occupied_ranges: BTreeMap<u64, u64> = BTreeMap::new();
    // Superblock at 0x10000..0x11000 is always occupied metadata.
    occupied_ranges.insert(BTRFS_SUPER_OFFSET, BTRFS_SUPER_OFFSET + 4096);

    // Traverse Chunk Tree to discover all remaining chunks.
    if chunk_root_logical != 0 && !cancel.is_cancelled() {
        let mut more_chunks = Vec::new();
        let mut chunk_warnings = Vec::new();
        traverse_btrfs_tree(
            reader,
            &chunks,
            nodesize,
            chunk_root_logical,
            &mut occupied_ranges,
            cancel,
            &mut warnings,
            |key, item| {
                if key.item_type == CHUNK_ITEM_KEY
                    && let Some(c) =
                        parse_btrfs_chunk_item(key.offset, item, sb_devid, &mut chunk_warnings)
                {
                    more_chunks.push(c);
                }
            },
        );
        for w in chunk_warnings {
            if !warnings.contains(&w) {
                warnings.push(w);
            }
        }
        if !more_chunks.is_empty() {
            chunks.extend(more_chunks);
            sort_chunks(&mut chunks);
        }
    }

    // Traverse Root Tree to locate FS Tree (objectid 5), subvolumes/snapshots (>= 256), and Extent Tree (2).
    let mut fs_roots: Vec<(u64, u64, u64)> = Vec::new(); // (tree_id, root_bytenr, root_dirid)
    let mut extent_tree_bytenr: Option<u64> = None;

    if root_logical != 0 && !cancel.is_cancelled() {
        traverse_btrfs_tree(
            reader,
            &chunks,
            nodesize,
            root_logical,
            &mut occupied_ranges,
            cancel,
            &mut warnings,
            |key, item| {
                if key.item_type == ROOT_ITEM_KEY && item.len() >= 184 {
                    let root_dirid = u64::from_le_bytes(arr8(item, 168));
                    let bytenr = u64::from_le_bytes(arr8(item, 176));
                    if bytenr != 0 {
                        if key.objectid == EXTENT_TREE_OBJECTID {
                            extent_tree_bytenr = Some(bytenr);
                        } else if key.objectid == FS_TREE_OBJECTID
                            || key.objectid >= FIRST_FREE_OBJECTID
                        {
                            fs_roots.push((key.objectid, bytenr, root_dirid));
                        }
                    }
                }
            },
        );
    }

    // Optionally read Extent Tree allocations into `occupied_ranges`.
    if let Some(ext_bytenr) = extent_tree_bytenr
        && !cancel.is_cancelled()
    {
        let mut extent_allocs: Vec<(u64, u64)> = Vec::new();
        traverse_btrfs_tree(
            reader,
            &chunks,
            nodesize,
            ext_bytenr,
            &mut occupied_ranges,
            cancel,
            &mut warnings,
            |key, _item| {
                if key.item_type == EXTENT_ITEM_KEY
                    && key.offset > 0
                    && let Some(phys) = logical_to_physical(&chunks, key.objectid)
                {
                    extent_allocs.push((phys, phys.saturating_add(key.offset).min(source_len)));
                } else if key.item_type == METADATA_ITEM_KEY
                    && let Some(phys) = logical_to_physical(&chunks, key.objectid)
                {
                    extent_allocs.push((
                        phys,
                        phys.saturating_add(u64::try_from(nodesize).unwrap_or(16384))
                            .min(source_len),
                    ));
                }
            },
        );
        for (start, end) in extent_allocs {
            if start < end {
                occupied_ranges
                    .entry(start)
                    .and_modify(|e| *e = (*e).max(end))
                    .or_insert(end);
            }
        }
    }

    let mut dir_nodes = vec![DirNodeInput {
        id: FIRST_FREE_OBJECTID,
        parent_id: FIRST_FREE_OBJECTID,
        name: String::new(),
        is_root: true,
    }];
    let mut candidates = Vec::new();

    // Prioritize FS_TREE (5) first, then snapshots/subvolumes.
    fs_roots.sort_by_key(|&(tree_id, _, _)| (tree_id != FS_TREE_OBJECTID, tree_id));
    let mut visited_fs_roots = HashSet::new();

    for (tree_id, root_bytenr, root_dirid) in fs_roots {
        if cancel.is_cancelled() || !visited_fs_roots.insert(root_bytenr) {
            continue;
        }
        let tree_root_dir = if root_dirid >= FIRST_FREE_OBJECTID {
            root_dirid
        } else {
            FIRST_FREE_OBJECTID
        };

        let mut inodes: HashMap<u64, BtrfsInode> = HashMap::new();
        let mut dir_links: Vec<(u64, u64, String, u8)> = Vec::new(); // (parent_dir, child_ino, name, ft)
        let mut extents_by_ino: HashMap<u64, Vec<BtrfsExtentData>> = HashMap::new();

        traverse_btrfs_tree(
            reader,
            &chunks,
            nodesize,
            root_bytenr,
            &mut occupied_ranges,
            cancel,
            &mut warnings,
            |key, item| match key.item_type {
                INODE_ITEM_KEY => {
                    if item.len() >= 160 {
                        let size = u64::from_le_bytes(arr8(item, 16));
                        let mode = u32::from_le_bytes([item[52], item[53], item[54], item[55]]);
                        let accessed = parse_btrfs_timespec(&item[112..124]);
                        let mft_changed = parse_btrfs_timespec(&item[124..136]);
                        let modified = parse_btrfs_timespec(&item[136..148]);
                        let created = parse_btrfs_timespec(&item[148..160]);
                        inodes.insert(
                            key.objectid,
                            BtrfsInode {
                                inode_id: key.objectid,
                                size,
                                mode,
                                timestamps: RecoveryTimestamps {
                                    created,
                                    modified,
                                    accessed,
                                    mft_changed,
                                },
                            },
                        );
                    }
                }
                DIR_ITEM_KEY | DIR_INDEX_KEY => {
                    if item.len() >= 30 {
                        let child_ino = u64::from_le_bytes(arr8(item, 0));
                        let name_len = usize::from(u16::from_le_bytes([item[27], item[28]]));
                        let ft = item[29];
                        if name_len > 0 && 30 + name_len <= item.len() {
                            let name =
                                String::from_utf8_lossy(&item[30..30 + name_len]).into_owned();
                            if name != "." && name != ".." {
                                dir_links.push((key.objectid, child_ino, name, ft));
                            }
                        }
                    }
                }
                EXTENT_DATA_KEY if item.len() >= 21 => {
                    let ram_bytes = u64::from_le_bytes(arr8(item, 8));
                    let compression = item[16];
                    let encryption = item[17];
                    let ext_type = item[20];
                    if ext_type == FILE_EXTENT_INLINE {
                        let inline_bytes = item[21..].to_vec();
                        extents_by_ino
                            .entry(key.objectid)
                            .or_default()
                            .push(BtrfsExtentData {
                                file_offset: key.offset,
                                compression,
                                encryption,
                                ram_bytes,
                                disk_bytenr: 0,
                                disk_num_bytes: 0,
                                ext_offset: 0,
                                num_bytes: u64::try_from(inline_bytes.len()).unwrap_or(0),
                                extent: None,
                                inline_data: Some(inline_bytes),
                            });
                    } else if (ext_type == FILE_EXTENT_REG || ext_type == FILE_EXTENT_PREALLOC)
                        && item.len() >= 53
                    {
                        let disk_bytenr = u64::from_le_bytes(arr8(item, 21));
                        let disk_num_bytes = u64::from_le_bytes(arr8(item, 29));
                        let ext_offset = u64::from_le_bytes(arr8(item, 37));
                        let num_bytes = u64::from_le_bytes(arr8(item, 45));
                        if num_bytes > 0 {
                            let ext = if disk_bytenr == 0 || ext_type == FILE_EXTENT_PREALLOC {
                                Some(Extent::sparse(num_bytes))
                            } else if compression == BTRFS_COMPRESS_NONE && encryption == 0 {
                                logical_to_physical(&chunks, disk_bytenr.saturating_add(ext_offset))
                                    .map(|phys| Extent {
                                        offset: phys,
                                        length: num_bytes,
                                    })
                            } else {
                                logical_to_physical(&chunks, disk_bytenr).map(|phys| Extent {
                                    offset: phys,
                                    length: disk_num_bytes,
                                })
                            };
                            if ext.is_some() {
                                extents_by_ino.entry(key.objectid).or_default().push(
                                    BtrfsExtentData {
                                        file_offset: key.offset,
                                        compression,
                                        encryption,
                                        ram_bytes,
                                        disk_bytenr,
                                        disk_num_bytes,
                                        ext_offset,
                                        num_bytes,
                                        extent: ext,
                                        inline_data: None,
                                    },
                                );
                            }
                        }
                    }
                }
                _ => {}
            },
        );

        let mut tree_dir_nodes = vec![DirNodeInput {
            id: tree_root_dir,
            parent_id: tree_root_dir,
            name: String::new(),
            is_root: true,
        }];
        let mut child_parents: HashMap<u64, (u64, String)> = HashMap::new();

        for (parent_ino, child_ino, name, ft) in dir_links {
            let is_dir = ft == 2
                || inodes
                    .get(&child_ino)
                    .is_some_and(|i| (i.mode & 0xF000) == 0x4000);
            if is_dir && child_ino != tree_root_dir {
                let node = DirNodeInput {
                    id: child_ino,
                    parent_id: parent_ino,
                    name: name.clone(),
                    is_root: false,
                };
                tree_dir_nodes.push(node.clone());
                if tree_id == FS_TREE_OBJECTID {
                    dir_nodes.push(node);
                }
            }
            child_parents.entry(child_ino).or_insert((parent_ino, name));
        }

        let dir_paths = resolve_parent_paths(&tree_dir_nodes);
        let mut sorted_inodes: Vec<&BtrfsInode> = inodes.values().collect();
        sorted_inodes.sort_by_key(|i| i.inode_id);

        for ino in sorted_inodes {
            if (ino.mode & 0xF000) == 0x4000 {
                continue;
            }
            let Some(mut exts) = extents_by_ino.remove(&ino.inode_id) else {
                continue;
            };
            exts.sort_by_key(|e| e.file_offset);

            if exts.iter().any(|e| e.encryption != 0) {
                let w =
                    "Btrfs encrypted extents are unsupported; skipped to prevent corrupted output."
                        .to_string();
                if !warnings.contains(&w) {
                    warnings.push(w);
                }
                continue;
            }
            if let Some(bad) = exts.iter().find(|e| e.compression > BTRFS_COMPRESS_ZLIB) {
                let codec_name = match bad.compression {
                    2 => "LZO",
                    3 => "ZSTD",
                    _ => "unknown",
                };
                let w = format!(
                    "Btrfs {codec_name} compression (type {}) is unsupported; skipped compressed extents to prevent corrupted output.",
                    bad.compression
                );
                if !warnings.contains(&w) {
                    warnings.push(w);
                }
                continue;
            }

            let has_zlib = exts.iter().any(|e| e.compression == BTRFS_COMPRESS_ZLIB);
            let mut disk_extents = Vec::new();
            let mut resident_data = None;

            if has_zlib {
                let Some(buf) = reconstruct_btrfs_zlib_file(reader, &chunks, ino.size, &exts)
                else {
                    let w = format!(
                        "Btrfs ZLIB compressed inode {} could not be decompressed cleanly; skipped.",
                        ino.inode_id
                    );
                    if !warnings.contains(&w) {
                        warnings.push(w);
                    }
                    continue;
                };
                resident_data = Some(buf);
            } else {
                let mut cursor_off = 0u64;
                for ed in exts {
                    if let Some(inline) = ed.inline_data {
                        if resident_data.is_none() && !inline.is_empty() {
                            let clamped_len = if ino.size > 0 {
                                usize::try_from(ino.size)
                                    .unwrap_or(inline.len())
                                    .min(inline.len())
                            } else {
                                inline.len()
                            };
                            resident_data = Some(inline[..clamped_len].to_vec());
                        }
                    } else if let Some(ext) = ed.extent {
                        if ed.file_offset > cursor_off {
                            disk_extents.push(Extent::sparse(ed.file_offset - cursor_off));
                        }
                        cursor_off = cursor_off.max(ed.file_offset.saturating_add(ext.length));
                        disk_extents.push(ext);
                    }
                }
            }

            if disk_extents.is_empty() && resident_data.is_none() {
                continue;
            }

            let size_bytes = if let Some(ref rd) = resident_data {
                if ino.size > 0 {
                    ino.size.min(rd.len() as u64)
                } else {
                    rd.len() as u64
                }
            } else if ino.size > 0 {
                clamp_extents_to_size(&mut disk_extents, ino.size);
                ino.size
            } else {
                disk_extents.iter().map(|e| e.length).sum()
            };
            if size_bytes == 0 {
                continue;
            }

            let (parent_opt, orig_name) = match child_parents.get(&ino.inode_id) {
                Some((p, n)) => (Some(*p), n.clone()),
                None => (None, format!("btrfs_inode_{}.bin", ino.inode_id)),
            };
            let safe_leaf = portable_name(&orig_name);
            let (category, ext) = classify_filename(&safe_leaf);

            let subvol_prefix = if tree_id == FS_TREE_OBJECTID {
                String::new()
            } else {
                format!("/[Subvol {tree_id}]")
            };
            let virtual_path = match parent_opt {
                Some(p) if p == tree_root_dir => {
                    Some(format!("<Deleted Root>{subvol_prefix}/{safe_leaf}"))
                }
                Some(p) => match dir_paths.get(&p) {
                    Some(parent_path) => {
                        if tree_id == FS_TREE_OBJECTID {
                            Some(format!("{parent_path}/{safe_leaf}"))
                        } else {
                            let rel = parent_path
                                .strip_prefix("<Deleted Root>")
                                .unwrap_or(parent_path);
                            Some(format!("<Deleted Root>{subvol_prefix}{rel}/{safe_leaf}"))
                        }
                    }
                    None => Some(format!("[Orphaned Files]/{safe_leaf}")),
                },
                None => Some(format!("[Orphaned Files]/{safe_leaf}")),
            };

            let offset = disk_extents
                .iter()
                .find(|e| !e.is_sparse())
                .map_or(0, |e| e.offset);
            let id = *next_candidate_id;
            *next_candidate_id += 1;

            candidates.push(RecoveryCandidate {
                id,
                tier: RecoveryTier::FilesystemMetadata,
                kind: if tree_id == FS_TREE_OBJECTID {
                    "Btrfs Metadata File".to_string()
                } else {
                    format!("Btrfs Subvolume ({tree_id}) File")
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
                extents: disk_extents,
                size_bytes,
                validation: if resident_data.is_some() {
                    ValidationLevel::Validated
                } else {
                    ValidationLevel::Heuristic
                },
                recoverability: Recoverability::Unverified,
                timestamps: ino.timestamps.clone(),
                resident_data,
            });
        }
    }

    let free_map = build_free_map_from_occupied(occupied_ranges, cluster_size, total_bytes);

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::Btrfs,
        free_map: Some(free_map),
        candidates,
        dir_nodes,
        warnings,
    })
}

#[derive(Debug, Clone, Copy)]
struct BtrfsKey {
    objectid: u64,
    item_type: u8,
    offset: u64,
}

#[allow(clippy::too_many_arguments)]
fn traverse_btrfs_tree<F>(
    reader: &dyn ReadAt,
    chunks: &[BtrfsChunk],
    nodesize: usize,
    root_logical: u64,
    occupied_ranges: &mut BTreeMap<u64, u64>,
    cancel: &CancellationToken,
    warnings: &mut Vec<String>,
    mut on_item: F,
) where
    F: FnMut(BtrfsKey, &[u8]),
{
    let mut stack = vec![root_logical];
    let mut visited = HashSet::new();
    let mut buf = vec![0u8; nodesize];

    while let Some(logical) = stack.pop() {
        if cancel.is_cancelled() {
            break;
        }
        if visited.len() >= MAX_BTRFS_NODES {
            warnings.push(format!(
                "Btrfs B-tree traversal hit safety cap of {MAX_BTRFS_NODES} nodes."
            ));
            break;
        }
        if !visited.insert(logical) {
            continue;
        }
        let Some(phys) = logical_to_physical(chunks, logical) else {
            continue;
        };
        let got = reader.read_exact_or_eof(phys, &mut buf).unwrap_or(0);
        if got < BTRFS_HEADER_LEN {
            continue;
        }
        occupied_ranges.insert(phys, phys.saturating_add(nodesize as u64));

        let nritems = u32::from_le_bytes([buf[96], buf[97], buf[98], buf[99]]) as usize;
        let level = buf[100];

        if level == 0 {
            let max_items = (got - BTRFS_HEADER_LEN) / 25;
            let count = nritems.min(max_items);
            for i in 0..count {
                let off = BTRFS_HEADER_LEN + i * 25;
                let key = parse_btrfs_key(&buf[off..off + 17]);
                let data_rel = u32::from_le_bytes([
                    buf[off + 17],
                    buf[off + 18],
                    buf[off + 19],
                    buf[off + 20],
                ]) as usize;
                let data_size = u32::from_le_bytes([
                    buf[off + 21],
                    buf[off + 22],
                    buf[off + 23],
                    buf[off + 24],
                ]) as usize;
                let data_start = BTRFS_HEADER_LEN.saturating_add(data_rel);
                let Some(data_end) = data_start.checked_add(data_size) else {
                    continue;
                };
                if data_end <= got {
                    on_item(key, &buf[data_start..data_end]);
                }
            }
        } else {
            let max_ptrs = (got - BTRFS_HEADER_LEN) / 33;
            let count = nritems.min(max_ptrs);
            for i in (0..count).rev() {
                let off = BTRFS_HEADER_LEN + i * 33;
                let blockptr = u64::from_le_bytes(arr8(&buf, off + 17));
                if blockptr != 0 {
                    stack.push(blockptr);
                }
            }
        }
    }
}

fn parse_sys_chunk_array(
    bytes: &[u8],
    sb_devid: u64,
    warnings: &mut Vec<String>,
) -> Vec<BtrfsChunk> {
    let mut chunks = Vec::new();
    let mut pos = 0usize;
    while pos + 17 + 48 <= bytes.len() {
        let key = parse_btrfs_key(&bytes[pos..pos + 17]);
        pos += 17;
        if key.item_type != CHUNK_ITEM_KEY {
            break;
        }
        let num_stripes = usize::from(u16::from_le_bytes([bytes[pos + 44], bytes[pos + 45]]));
        let chunk_len = 48 + num_stripes.saturating_mul(32);
        if pos + chunk_len > bytes.len() {
            break;
        }
        if let Some(chunk) =
            parse_btrfs_chunk_item(key.offset, &bytes[pos..pos + chunk_len], sb_devid, warnings)
        {
            chunks.push(chunk);
        }
        pos += chunk_len;
    }
    chunks
}

fn parse_btrfs_chunk_item(
    logical_start: u64,
    item: &[u8],
    sb_devid: u64,
    warnings: &mut Vec<String>,
) -> Option<BtrfsChunk> {
    if item.len() < 48 + 32 {
        return None;
    }
    let length = u64::from_le_bytes(arr8(item, 0));
    let chunk_type = u64::from_le_bytes(arr8(item, 24));
    let num_stripes = usize::from(u16::from_le_bytes([item[44], item[45]]));
    if length == 0 || num_stripes == 0 {
        return None;
    }

    if (chunk_type & (BTRFS_BG_RAID0 | BTRFS_BG_RAID10 | BTRFS_BG_RAID5 | BTRFS_BG_RAID6)) != 0 {
        let w = format!(
            "Btrfs multi-device striped/parity chunk profile (0x{chunk_type:X}) is unsupported on single-device scans."
        );
        if !warnings.contains(&w) {
            warnings.push(w);
        }
        return None;
    }

    let is_mirror = (chunk_type & (BTRFS_BG_RAID1 | BTRFS_BG_RAID1C3 | BTRFS_BG_RAID1C4)) != 0;
    let mut chosen_offset = None;
    if sb_devid != 0 {
        for s in 0..num_stripes {
            let st_off = 48 + s * 32;
            if st_off + 32 > item.len() {
                break;
            }
            let stripe_devid = u64::from_le_bytes(arr8(item, st_off));
            if stripe_devid == sb_devid {
                chosen_offset = Some(u64::from_le_bytes(arr8(item, st_off + 8)));
                break;
            }
        }
    }
    let physical_offset = match chosen_offset {
        Some(off) => off,
        None if is_mirror && sb_devid != 0 => {
            let w =
                "Btrfs RAID1 chunk has no mirror stripe matching this device's devid.".to_string();
            if !warnings.contains(&w) {
                warnings.push(w);
            }
            return None;
        }
        None => u64::from_le_bytes(arr8(item, 48 + 8)),
    };

    Some(BtrfsChunk {
        logical_start,
        length,
        physical_offset,
    })
}

fn decompress_zlib_bounded(compressed: &[u8], cap: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    if cap == 0 {
        return Some(Vec::new());
    }
    let decoder = flate2::read::ZlibDecoder::new(compressed);
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    decoder.take(cap as u64).read_to_end(&mut out).ok()?;
    Some(out)
}

fn reconstruct_btrfs_zlib_file(
    reader: &dyn ReadAt,
    chunks: &[BtrfsChunk],
    inode_size: u64,
    exts: &[BtrfsExtentData],
) -> Option<Vec<u8>> {
    let target_len_u64 = if inode_size > 0 {
        inode_size
    } else {
        exts.iter()
            .map(|e| e.file_offset.saturating_add(e.num_bytes))
            .max()
            .unwrap_or(0)
    };
    let target_len = usize::try_from(target_len_u64).ok()?;
    if target_len == 0 || target_len > MAX_BTRFS_DECOMP_FILE_BYTES {
        return None;
    }

    let mut out = Vec::with_capacity(target_len);
    for ed in exts {
        if out.len() >= target_len {
            break;
        }
        let file_off = usize::try_from(ed.file_offset)
            .unwrap_or(target_len)
            .min(target_len);
        if file_off > out.len() {
            out.resize(file_off, 0);
        }
        if let Some(ref raw_inline) = ed.inline_data {
            let want = (target_len - out.len()).min(
                usize::try_from(ed.ram_bytes)
                    .unwrap_or(target_len)
                    .max(raw_inline.len()),
            );
            if ed.compression == BTRFS_COMPRESS_ZLIB {
                let dec = decompress_zlib_bounded(raw_inline, MAX_BTRFS_EXTENT_READ_BYTES)?;
                let take = dec.len().min(target_len - out.len());
                out.extend_from_slice(&dec[..take]);
            } else {
                let take = raw_inline.len().min(want).min(target_len - out.len());
                out.extend_from_slice(&raw_inline[..take]);
            }
            continue;
        }

        let num_bytes = usize::try_from(ed.num_bytes).ok()?;
        let take_max = num_bytes.min(target_len - out.len());
        if ed.disk_bytenr == 0 {
            out.resize(out.len() + take_max, 0);
            continue;
        }
        if ed.compression == BTRFS_COMPRESS_ZLIB {
            let disk_len = usize::try_from(ed.disk_num_bytes).ok()?;
            if disk_len == 0 || disk_len > MAX_BTRFS_EXTENT_READ_BYTES {
                return None;
            }
            let phys = logical_to_physical(chunks, ed.disk_bytenr)?;
            let mut comp_buf = vec![0u8; disk_len];
            let got = reader.read_exact_or_eof(phys, &mut comp_buf).ok()?;
            if got < disk_len {
                return None;
            }
            let ext_off = usize::try_from(ed.ext_offset).ok()?;
            let decomp_cap = usize::try_from(ed.ram_bytes)
                .unwrap_or(MAX_BTRFS_EXTENT_READ_BYTES)
                .max(ext_off.saturating_add(num_bytes))
                .min(MAX_BTRFS_EXTENT_READ_BYTES);
            let dec = decompress_zlib_bounded(&comp_buf, decomp_cap)?;
            if ext_off >= dec.len() {
                return None;
            }
            let end = ext_off.saturating_add(take_max).min(dec.len());
            out.extend_from_slice(&dec[ext_off..end]);
        } else {
            let phys = logical_to_physical(chunks, ed.disk_bytenr.saturating_add(ed.ext_offset))?;
            if take_max > MAX_BTRFS_EXTENT_READ_BYTES {
                return None;
            }
            let mut raw = vec![0u8; take_max];
            let got = reader.read_exact_or_eof(phys, &mut raw).ok()?;
            out.extend_from_slice(&raw[..got]);
        }
    }

    if out.len() > target_len {
        out.truncate(target_len);
    } else if inode_size > 0 && out.len() < target_len {
        out.resize(target_len, 0);
    }
    Some(out)
}

fn sort_chunks(chunks: &mut Vec<BtrfsChunk>) {
    chunks.sort_by_key(|c| (c.logical_start, c.length));
    chunks.dedup_by(|a, b| a.logical_start == b.logical_start && a.length == b.length);
}

fn logical_to_physical(chunks: &[BtrfsChunk], logical: u64) -> Option<u64> {
    let pos = chunks.partition_point(|c| c.logical_start <= logical);
    if pos == 0 {
        return None;
    }
    let chunk = &chunks[pos - 1];
    let end = chunk.logical_start.saturating_add(chunk.length);
    if logical < end {
        Some(
            chunk
                .physical_offset
                .saturating_add(logical - chunk.logical_start),
        )
    } else {
        None
    }
}

fn parse_btrfs_key(raw: &[u8]) -> BtrfsKey {
    BtrfsKey {
        objectid: u64::from_le_bytes(arr8(raw, 0)),
        item_type: raw[8],
        offset: u64::from_le_bytes(arr8(raw, 9)),
    }
}

fn parse_btrfs_timespec(raw: &[u8]) -> Option<DateTime<Utc>> {
    if raw.len() < 12 {
        return None;
    }
    let secs = i64::from_le_bytes(arr8(raw, 0));
    let nsec = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if secs == 0 && nsec == 0 {
        return None;
    }
    DateTime::from_timestamp(secs, nsec.min(999_999_999))
}

fn build_free_map_from_occupied(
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
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;
    use std::sync::Arc;

    fn leaf(node: &mut [u8], items: &[(u64, u8, u64, &[u8])]) {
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
    fn rec05_btrfs_zlib_compressed_extent_skinny_metadata_and_raid_guard()
    -> Result<(), RecoveryError> {
        let mut disk = vec![0u8; 256 * 1024];
        disk[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
        disk[0x10050..0x10058].copy_from_slice(&0x12000u64.to_le_bytes()); // root_logical
        disk[0x10058..0x10060].copy_from_slice(&0x11000u64.to_le_bytes()); // chunk_root
        let disk_len_bytes = disk.len() as u64;
        disk[0x10070..0x10078].copy_from_slice(&disk_len_bytes.to_le_bytes());
        disk[0x10090..0x10094].copy_from_slice(&4096u32.to_le_bytes());
        disk[0x10094..0x10098].copy_from_slice(&4096u32.to_le_bytes());
        let sys_chunk_off = 0x1032Busize;
        let mut pos = sys_chunk_off;
        disk[pos..pos + 8].copy_from_slice(&256u64.to_le_bytes()); // FIRST_CHUNK_TREE_OBJECTID
        disk[pos + 8] = 228; // CHUNK_ITEM_KEY
        disk[pos + 9..pos + 17].copy_from_slice(&0x10000u64.to_le_bytes()); // key.offset = logical_start
        pos += 17;
        disk[pos..pos + 8].copy_from_slice(&0x20000u64.to_le_bytes()); // len
        disk[pos + 44..pos + 46].copy_from_slice(&1u16.to_le_bytes());
        disk[pos + 48 + 8..pos + 48 + 16].copy_from_slice(&0x10000u64.to_le_bytes());
        pos += 80;
        disk[0x100A0..0x100A4].copy_from_slice(&((pos - sys_chunk_off) as u32).to_le_bytes());

        // Chunk tree includes a RAID0 chunk that must warn & be skipped cleanly.
        let mut raid0_chunk = vec![0u8; 80 + 32];
        raid0_chunk[0..8].copy_from_slice(&0x10000u64.to_le_bytes());
        raid0_chunk[24..32].copy_from_slice(&BTRFS_BG_RAID0.to_le_bytes());
        raid0_chunk[44..46].copy_from_slice(&2u16.to_le_bytes());
        leaf(
            &mut disk[0x11000..0x12000],
            &[(256, 228, 0x40000, &raid0_chunk)],
        );

        // Root tree points to Extent tree (2 at 0x14000) and FS_TREE (5 at 0x13000).
        let mut ext_root = vec![0u8; 184];
        ext_root[176..184].copy_from_slice(&0x14000u64.to_le_bytes());
        let mut fs_root = vec![0u8; 184];
        fs_root[168..176].copy_from_slice(&256u64.to_le_bytes());
        fs_root[176..184].copy_from_slice(&0x13000u64.to_le_bytes());
        leaf(
            &mut disk[0x12000..0x13000],
            &[(2, 132, 0, &ext_root), (5, 132, 0, &fs_root)],
        );

        // Extent tree contains METADATA_ITEM_KEY (169) at 0x15000 (skinny metadata, nodesize 4096).
        leaf(&mut disk[0x14000..0x15000], &[(0x15000, 169, 0, &[])]);

        // ZLIB compressed regular file (skipping first 4 bytes via ext_offset=4) and ZSTD file (must skip cleanly).
        let full_decomp = b"HEADhello-btrfs-zlib-compressed-tail";
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(full_decomp).ok();
        let comp_bytes = enc.finish().unwrap_or_default();
        disk[0x16000..0x16000 + comp_bytes.len()].copy_from_slice(&comp_bytes);

        let mut dir_item = vec![0u8; 30 + 8];
        dir_item[0..8].copy_from_slice(&257u64.to_le_bytes());
        dir_item[27..29].copy_from_slice(&8u16.to_le_bytes());
        dir_item[29] = 1;
        dir_item[30..38].copy_from_slice(b"zlib.txt");

        let mut zstd_dir = vec![0u8; 30 + 8];
        zstd_dir[0..8].copy_from_slice(&258u64.to_le_bytes());
        zstd_dir[27..29].copy_from_slice(&8u16.to_le_bytes());
        zstd_dir[29] = 1;
        zstd_dir[30..38].copy_from_slice(b"zstd.txt");

        let mut ino257 = vec![0u8; 160];
        ino257[16..24].copy_from_slice(&((full_decomp.len() - 4) as u64).to_le_bytes());
        ino257[52..56].copy_from_slice(&0o100644u32.to_le_bytes());
        let mut ext257 = vec![0u8; 53];
        ext257[8..16].copy_from_slice(&(full_decomp.len() as u64).to_le_bytes());
        ext257[16] = BTRFS_COMPRESS_ZLIB;
        ext257[20] = FILE_EXTENT_REG;
        ext257[21..29].copy_from_slice(&0x16000u64.to_le_bytes());
        ext257[29..37].copy_from_slice(&(comp_bytes.len() as u64).to_le_bytes());
        ext257[37..45].copy_from_slice(&4u64.to_le_bytes()); // ext_offset
        ext257[45..53].copy_from_slice(&((full_decomp.len() - 4) as u64).to_le_bytes());

        let mut ino258 = vec![0u8; 160];
        ino258[16..24].copy_from_slice(&12u64.to_le_bytes());
        ino258[52..56].copy_from_slice(&0o100644u32.to_le_bytes());
        let mut ext258 = vec![0u8; 28];
        ext258[16] = 3; // ZSTD unsupported
        ext258[20] = FILE_EXTENT_INLINE;
        ext258[21..28].copy_from_slice(b"zstdraw");

        leaf(
            &mut disk[0x13000..0x14000],
            &[
                (256, DIR_ITEM_KEY, 1, &dir_item),
                (256, DIR_ITEM_KEY, 2, &zstd_dir),
                (257, INODE_ITEM_KEY, 0, &ino257),
                (257, EXTENT_DATA_KEY, 0, &ext257),
                (258, INODE_ITEM_KEY, 0, &ino258),
                (258, EXTENT_DATA_KEY, 0, &ext258),
            ],
        );

        let reader: Arc<dyn ReadAt> = Arc::new(MemorySource::new(disk));
        let mut next_id = 1u64;
        let scan = scan_btrfs(reader.as_ref(), &mut next_id, &CancellationToken::new())?;

        // 1. ZLIB file reconstructed with ext_offset skipped; ZSTD file not emitted as corrupted bytes.
        assert_eq!(scan.candidates.len(), 1);
        assert_eq!(
            scan.candidates[0].resident_data.as_deref(),
            Some(&full_decomp[4..])
        );
        // 2. RAID0 + ZSTD produced explicit warnings.
        assert!(scan.warnings.iter().any(|w| w.contains("striped/parity")));
        assert!(scan.warnings.iter().any(|w| w.contains("ZSTD")));
        // 3. METADATA_ITEM_KEY (0x15000..0x16000) is marked occupied (excluded from free_ranges).
        let free = scan.free_map.as_ref().map(|m| &m.free_ranges);
        assert!(free.is_some_and(|r| {
            !r.iter()
                .any(|e| e.offset <= 0x15000 && e.offset + e.length > 0x15000)
        }));
        Ok(())
    }
}
