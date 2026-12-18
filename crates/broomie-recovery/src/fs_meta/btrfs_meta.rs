//! Read-only Linux Btrfs (`_BHRfS_M`) metadata parser: `sys_chunk_array`, Chunk Tree
//! logical-to-physical mapping, Root Tree, FS Subvolume Trees (`objectid 5` and snapshots),
//! `INODE_ITEM` / `DIR_ITEM` / `DIR_INDEX` / `EXTENT_DATA` reconstruction, and `FreeExtentMap`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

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
use crate::virtual_raid::compute_raid6_pq_into;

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
const BTRFS_COMPRESS_LZO: u8 = 2;
const BTRFS_COMPRESS_ZSTD: u8 = 3;
/// Small compressed files (<= 1 MiB) are materialized inline into `resident_data` for instant preview.
/// Larger compressed files (> 1 MiB, up to multi-GiB) stream extent-by-extent on export/preview
/// with bounded constant memory (<= 4 MiB peak buffer).
const BTRFS_RESIDENT_MATERIALIZE_LIMIT: u64 = 1024 * 1024;
/// Per-extent compressed read ceiling (2 MiB) so `comp_buf + decomp_buf` stays strictly <= 4 MiB.
const BTRFS_STREAM_MAX_COMP_EXTENT_BYTES: usize = 2 * 1024 * 1024;
/// Per-extent decompressed ceiling (2 MiB) for LZO/ZSTD single-extent decode (Btrfs standard max is 128 KiB).
const BTRFS_STREAM_MAX_DECOMP_EXTENT_BYTES: usize = 2 * 1024 * 1024;
/// Chunk size for streaming ZLIB decompression and zero-hole fills (64 KiB).
const BTRFS_STREAM_IO_CHUNK_BYTES: usize = 64 * 1024;

const BTRFS_BG_RAID0: u64 = 1 << 4;
const BTRFS_BG_RAID1: u64 = 1 << 5;
const BTRFS_BG_RAID10: u64 = 1 << 7;
const BTRFS_BG_RAID5: u64 = 1 << 8;
const BTRFS_BG_RAID6: u64 = 1 << 9;
const BTRFS_BG_RAID1C3: u64 = 1 << 10;
const BTRFS_BG_RAID1C4: u64 = 1 << 11;

#[derive(Debug, Clone)]
struct BtrfsStripe {
    devid: u64,
    offset: u64,
}

#[derive(Debug, Clone)]
struct BtrfsChunk {
    logical_start: u64,
    length: u64,
    physical_offset: u64,
    chunk_type: u64,
    stripe_len: u64,
    sub_stripes: usize,
    stripes: Vec<BtrfsStripe>,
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
    scan_btrfs_internal(reader, None, next_candidate_id, cancel)
}

/// Scans a multi-device Btrfs volume (`RAID0`, `RAID1`, `RAID10`, `RAID5` including degraded
/// single-disk XOR rebuild, `RAID6`) across `(devid, reader)` pairs strictly read-only.
pub fn scan_btrfs_multi_device(
    devices: &[(u64, Arc<dyn ReadAt>)],
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    if devices.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "Btrfs multi-device scan requires at least one device".to_string(),
        ));
    }
    let mut dev_map: HashMap<u64, Arc<dyn ReadAt>> = HashMap::with_capacity(devices.len());
    let mut primary_dev: Option<(u64, Arc<dyn ReadAt>)> = None;
    for (devid, r) in devices {
        dev_map.insert(*devid, Arc::clone(r));
        if primary_dev.is_none() {
            let mut probe = [0u8; 0x50];
            if r.read_exact_or_eof(BTRFS_SUPER_OFFSET, &mut probe)
                .unwrap_or(0)
                >= 0x48
                && &probe[0x40..0x48] == BTRFS_MAGIC
            {
                primary_dev = Some((*devid, Arc::clone(r)));
            }
        }
    }
    let (_, primary_reader) = primary_dev.unwrap_or_else(|| devices[0].clone());
    scan_btrfs_internal(
        primary_reader.as_ref(),
        Some(&dev_map),
        next_candidate_id,
        cancel,
    )
}

fn scan_btrfs_internal(
    reader: &dyn ReadAt,
    multi_devices: Option<&HashMap<u64, Arc<dyn ReadAt>>>,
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
        multi_devices.is_some(),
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
            multi_devices,
            &chunks,
            nodesize,
            chunk_root_logical,
            &mut occupied_ranges,
            cancel,
            &mut warnings,
            |key, item| {
                if key.item_type == CHUNK_ITEM_KEY
                    && let Some(c) = parse_btrfs_chunk_item(
                        key.offset,
                        item,
                        sb_devid,
                        multi_devices.is_some(),
                        &mut chunk_warnings,
                    )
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
            multi_devices,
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
            multi_devices,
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
            multi_devices,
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
                            } else if multi_devices.is_some() {
                                // In multi-device mode, striped/parity extents are materialized via
                                // `read_btrfs_logical_bytes` into `resident_data` when needed, or
                                // mapped directly if single-stripe on primary disk.
                                Some(Extent {
                                    offset: disk_bytenr,
                                    length: if compression == BTRFS_COMPRESS_NONE {
                                        num_bytes
                                    } else {
                                        disk_num_bytes
                                    },
                                })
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
            if let Some(bad) = exts.iter().find(|e| e.compression > BTRFS_COMPRESS_ZSTD) {
                let w = format!(
                    "Btrfs unknown compression (type {}) is unsupported; skipped compressed extents to prevent corrupted output.",
                    bad.compression
                );
                if !warnings.contains(&w) {
                    warnings.push(w);
                }
                continue;
            }

            let has_compressed = exts.iter().any(|e| {
                matches!(
                    e.compression,
                    BTRFS_COMPRESS_ZLIB | BTRFS_COMPRESS_LZO | BTRFS_COMPRESS_ZSTD
                )
            });
            let is_striped_multi = multi_devices.is_some()
                && exts.iter().any(|e| {
                    e.disk_bytenr != 0
                        && find_chunk(&chunks, e.disk_bytenr)
                            .is_some_and(|c| is_striped_or_parity_chunk(c.chunk_type))
                });
            let mut disk_extents = Vec::new();
            let mut resident_data = None;
            let mut streamed_target_len = 0u64;

            if has_compressed || is_striped_multi {
                let target_len_u64 = compute_btrfs_target_len(ino.size, &exts);
                if target_len_u64 == 0 {
                    continue;
                }
                if target_len_u64 <= BTRFS_RESIDENT_MATERIALIZE_LIMIT || is_striped_multi {
                    let Some(buf) = reconstruct_btrfs_file(
                        reader,
                        multi_devices,
                        &chunks,
                        cluster_size as usize,
                        ino.size,
                        &exts,
                    ) else {
                        let codec_label = exts
                            .iter()
                            .find_map(|e| match e.compression {
                                BTRFS_COMPRESS_ZLIB => Some("ZLIB"),
                                BTRFS_COMPRESS_LZO => Some("LZO"),
                                BTRFS_COMPRESS_ZSTD => Some("ZSTD"),
                                _ => None,
                            })
                            .unwrap_or("striped/parity");
                        let w = format!(
                            "Btrfs {codec_label} compressed/striped inode {} could not be reconstructed cleanly; skipped.",
                            ino.inode_id
                        );
                        if !warnings.contains(&w) {
                            warnings.push(w);
                        }
                        continue;
                    };
                    resident_data = Some(buf);
                } else {
                    // Large compressed file (> 1 MiB): validate header/first compressed extent
                    // with bounded memory (<= 4 MiB) and defer full decompression to streaming
                    // export/preview so arbitrarily large compressed files never OOM RAM.
                    let mut probe_sink = BoundedSink::new(BTRFS_STREAM_IO_CHUNK_BYTES);
                    let probe_ok = stream_btrfs_extents_to_writer(
                        reader,
                        multi_devices,
                        &chunks,
                        cluster_size as usize,
                        ino.size,
                        &exts,
                        Some(BTRFS_STREAM_IO_CHUNK_BYTES as u64),
                        &mut probe_sink,
                    )
                    .is_some();
                    if !probe_ok {
                        let codec_label = exts
                            .iter()
                            .find_map(|e| match e.compression {
                                BTRFS_COMPRESS_ZLIB => Some("ZLIB"),
                                BTRFS_COMPRESS_LZO => Some("LZO"),
                                BTRFS_COMPRESS_ZSTD => Some("ZSTD"),
                                _ => None,
                            })
                            .unwrap_or("compressed");
                        let w = format!(
                            "Btrfs {codec_label} compressed inode {} failed streaming probe; skipped.",
                            ino.inode_id
                        );
                        if !warnings.contains(&w) {
                            warnings.push(w);
                        }
                        continue;
                    }
                    for ed in &exts {
                        if let Some(ext) = ed.extent {
                            disk_extents.push(ext);
                        }
                    }
                    streamed_target_len = target_len_u64;
                }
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

            let streamed_compressed = streamed_target_len > 0;
            let size_bytes = if let Some(ref rd) = resident_data {
                if ino.size > 0 {
                    ino.size.min(rd.len() as u64)
                } else {
                    rd.len() as u64
                }
            } else if streamed_compressed {
                streamed_target_len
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
                kind: if streamed_compressed {
                    format!(
                        "Btrfs Compressed File [tree={tree_id},ino={}]",
                        ino.inode_id
                    )
                } else if tree_id == FS_TREE_OBJECTID {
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
                validation: if resident_data.is_some() || streamed_compressed {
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
    multi_devices: Option<&HashMap<u64, Arc<dyn ReadAt>>>,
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
        let Some(got) = read_btrfs_logical(reader, multi_devices, chunks, logical, &mut buf) else {
            continue;
        };
        if got < BTRFS_HEADER_LEN {
            continue;
        }
        if let Some(phys) = logical_to_physical(chunks, logical) {
            occupied_ranges.insert(phys, phys.saturating_add(nodesize as u64));
        }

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
    allow_multi_device: bool,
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
        if let Some(chunk) = parse_btrfs_chunk_item(
            key.offset,
            &bytes[pos..pos + chunk_len],
            sb_devid,
            allow_multi_device,
            warnings,
        ) {
            chunks.push(chunk);
        }
        pos += chunk_len;
    }
    chunks
}

fn is_striped_or_parity_chunk(chunk_type: u64) -> bool {
    (chunk_type & (BTRFS_BG_RAID0 | BTRFS_BG_RAID10 | BTRFS_BG_RAID5 | BTRFS_BG_RAID6)) != 0
}

fn parse_btrfs_chunk_item(
    logical_start: u64,
    item: &[u8],
    sb_devid: u64,
    allow_multi_device: bool,
    warnings: &mut Vec<String>,
) -> Option<BtrfsChunk> {
    if item.len() < 48 + 32 {
        return None;
    }
    let length = u64::from_le_bytes(arr8(item, 0));
    let stripe_len = u64::from_le_bytes(arr8(item, 16)).max(4096);
    let chunk_type = u64::from_le_bytes(arr8(item, 24));
    let num_stripes = usize::from(u16::from_le_bytes([item[44], item[45]]));
    let sub_stripes = usize::from(u16::from_le_bytes([item[46], item[47]])).max(1);
    if length == 0 || num_stripes == 0 {
        return None;
    }

    if !allow_multi_device && is_striped_or_parity_chunk(chunk_type) {
        let w = format!(
            "Btrfs multi-device striped/parity chunk profile (0x{chunk_type:X}) is unsupported on single-device scans."
        );
        if !warnings.contains(&w) {
            warnings.push(w);
        }
        return None;
    }

    let mut stripes = Vec::with_capacity(num_stripes.min(257));
    for s in 0..num_stripes.min(257) {
        let st_off = 48 + s * 32;
        if st_off + 32 > item.len() {
            break;
        }
        stripes.push(BtrfsStripe {
            devid: u64::from_le_bytes(arr8(item, st_off)),
            offset: u64::from_le_bytes(arr8(item, st_off + 8)),
        });
    }
    if stripes.is_empty() {
        return None;
    }

    let is_mirror = (chunk_type & (BTRFS_BG_RAID1 | BTRFS_BG_RAID1C3 | BTRFS_BG_RAID1C4)) != 0;
    let mut chosen_offset = None;
    if sb_devid != 0 {
        for st in &stripes {
            if st.devid == sb_devid {
                chosen_offset = Some(st.offset);
                break;
            }
        }
    }
    let physical_offset = match chosen_offset {
        Some(off) => off,
        None if is_mirror && sb_devid != 0 && !allow_multi_device => {
            let w =
                "Btrfs RAID1 chunk has no mirror stripe matching this device's devid.".to_string();
            if !warnings.contains(&w) {
                warnings.push(w);
            }
            return None;
        }
        None => stripes[0].offset,
    };

    Some(BtrfsChunk {
        logical_start,
        length,
        physical_offset,
        chunk_type,
        stripe_len,
        sub_stripes,
        stripes,
    })
}

fn find_chunk(chunks: &[BtrfsChunk], logical: u64) -> Option<&BtrfsChunk> {
    let pos = chunks.partition_point(|c| c.logical_start <= logical);
    if pos == 0 {
        return None;
    }
    let chunk = &chunks[pos - 1];
    let end = chunk.logical_start.saturating_add(chunk.length);
    (logical < end).then_some(chunk)
}

fn read_btrfs_logical(
    primary_reader: &dyn ReadAt,
    multi_devices: Option<&HashMap<u64, Arc<dyn ReadAt>>>,
    chunks: &[BtrfsChunk],
    logical: u64,
    dst: &mut [u8],
) -> Option<usize> {
    if dst.is_empty() {
        return Some(0);
    }
    let Some(devs) = multi_devices else {
        let phys = logical_to_physical(chunks, logical)?;
        return primary_reader.read_exact_or_eof(phys, dst).ok();
    };

    let mut done = 0usize;
    while done < dst.len() {
        let cur_logical = logical.saturating_add(done as u64);
        let chunk = find_chunk(chunks, cur_logical)?;
        let chunk_end = chunk.logical_start.saturating_add(chunk.length);
        let chunk_rem = chunk_end.saturating_sub(cur_logical);
        let in_chunk = cur_logical - chunk.logical_start;
        let sl = chunk.stripe_len.max(4096);
        let in_stripe = in_chunk % sl;
        let step = usize::try_from(
            (sl - in_stripe)
                .min(chunk_rem)
                .min((dst.len() - done) as u64),
        )
        .unwrap_or(dst.len() - done);
        if step == 0 {
            break;
        }
        let slice = &mut dst[done..done + step];

        if !read_btrfs_chunk_slice(devs, chunk, in_chunk, slice) {
            return if done > 0 { Some(done) } else { None };
        }
        done += step;
    }
    Some(done)
}

fn read_stripe_exact(
    devs: &HashMap<u64, Arc<dyn ReadAt>>,
    stripe: &BtrfsStripe,
    rel_off: u64,
    dst: &mut [u8],
) -> bool {
    let Some(r) = devs.get(&stripe.devid) else {
        return false;
    };
    let phys = stripe.offset.saturating_add(rel_off);
    r.read_exact_or_eof(phys, dst).unwrap_or(0) == dst.len()
}

fn read_btrfs_chunk_slice(
    devs: &HashMap<u64, Arc<dyn ReadAt>>,
    chunk: &BtrfsChunk,
    in_chunk: u64,
    out: &mut [u8],
) -> bool {
    let n = chunk.stripes.len();
    if n == 0 {
        return false;
    }
    let sl = chunk.stripe_len.max(4096);
    let in_stripe = in_chunk % sl;

    if (chunk.chunk_type & BTRFS_BG_RAID0) != 0 {
        let stripe_nr = in_chunk / sl;
        let s_idx = (stripe_nr % (n as u64)) as usize;
        let row = stripe_nr / (n as u64);
        let rel = row.saturating_mul(sl).saturating_add(in_stripe);
        return read_stripe_exact(devs, &chunk.stripes[s_idx], rel, out);
    }

    if (chunk.chunk_type & BTRFS_BG_RAID10) != 0 {
        let sub = chunk.sub_stripes.max(2).min(n);
        let factor = (n / sub).max(1);
        let stripe_nr = in_chunk / sl;
        let set_idx = (stripe_nr % (factor as u64)) as usize;
        let row = stripe_nr / (factor as u64);
        let rel = row.saturating_mul(sl).saturating_add(in_stripe);
        for k in 0..sub {
            let s_idx = set_idx * sub + k;
            if s_idx < n && read_stripe_exact(devs, &chunk.stripes[s_idx], rel, out) {
                return true;
            }
        }
        return false;
    }

    if (chunk.chunk_type & BTRFS_BG_RAID5) != 0 && n >= 3 {
        let nr_data = n - 1;
        let stripe_len_row = sl.saturating_mul(nr_data as u64);
        let row = in_chunk / stripe_len_row;
        let col = ((in_chunk % stripe_len_row) / sl) as usize;
        let rot = (row % (n as u64)) as usize;
        let rel = row.saturating_mul(sl).saturating_add(in_stripe);
        let target_idx = (rot + col) % n;
        if read_stripe_exact(devs, &chunk.stripes[target_idx], rel, out) {
            return true;
        }
        // Single-disk degraded RAID5 XOR rebuild from remaining (n - 1) stripes.
        out.fill(0);
        let mut tmp = vec![0u8; out.len()];
        for i in 0..n {
            let s_idx = (rot + i) % n;
            if s_idx == target_idx {
                continue;
            }
            if !read_stripe_exact(devs, &chunk.stripes[s_idx], rel, &mut tmp) {
                return false;
            }
            for (d, &s) in out.iter_mut().zip(tmp.iter()) {
                *d ^= s;
            }
        }
        return true;
    }

    if (chunk.chunk_type & BTRFS_BG_RAID6) != 0 && n >= 4 {
        let nr_data = n - 2;
        let stripe_len_row = sl.saturating_mul(nr_data as u64);
        let row = in_chunk / stripe_len_row;
        let col = ((in_chunk % stripe_len_row) / sl) as usize;
        let rot = (row % (n as u64)) as usize;
        let rel = row.saturating_mul(sl).saturating_add(in_stripe);
        let target_idx = (rot + col) % n;
        if read_stripe_exact(devs, &chunk.stripes[target_idx], rel, out) {
            return true;
        }
        // Degraded RAID6 P-parity single-disk XOR fallback (or P+Q parity verification).
        let p_idx = (rot + nr_data) % n;
        let mut data_blocks: Vec<Vec<u8>> = Vec::with_capacity(nr_data);
        let mut missing_cols = Vec::new();
        for c in 0..nr_data {
            let s_idx = (rot + c) % n;
            let mut b = vec![0u8; out.len()];
            if c != col && read_stripe_exact(devs, &chunk.stripes[s_idx], rel, &mut b) {
                data_blocks.push(b);
            } else {
                missing_cols.push(c);
                data_blocks.push(vec![0u8; out.len()]);
            }
        }
        if missing_cols.len() == 1 {
            let mut p_buf = vec![0u8; out.len()];
            if read_stripe_exact(devs, &chunk.stripes[p_idx], rel, &mut p_buf) {
                out.copy_from_slice(&p_buf);
                for (c, b) in data_blocks.iter().enumerate() {
                    if c != col {
                        for (d, &s) in out.iter_mut().zip(b.iter()) {
                            *d ^= s;
                        }
                    }
                }
                return true;
            }
        }
        // Check Q parity if P is unavailable or 2 data disks are missing via GF(2^8) solve.
        let q_idx = (rot + nr_data + 1) % n;
        let mut q_buf = vec![0u8; out.len()];
        if missing_cols.len() == 1
            && read_stripe_exact(devs, &chunk.stripes[q_idx], rel, &mut q_buf)
        {
            let mut p_dummy = vec![0u8; out.len()];
            let mut q_part = vec![0u8; out.len()];
            let refs: Vec<&[u8]> = data_blocks.iter().map(Vec::as_slice).collect();
            if compute_raid6_pq_into(&refs, &mut p_dummy, &mut q_part).is_ok() {
                for (d, &s) in q_buf.iter_mut().zip(q_part.iter()) {
                    *d ^= s;
                }
                // Solve g^col * D_col = q_buf in GF(2^8) (poly 0x11D, g = 2).
                let inv_g = gf256_inv(gf256_pow2(col));
                for (d, &q) in out.iter_mut().zip(q_buf.iter()) {
                    *d = gf256_mul(inv_g, q);
                }
                return true;
            }
        }
        if missing_cols.len() == 2 {
            let mut p_buf = vec![0u8; out.len()];
            if read_stripe_exact(devs, &chunk.stripes[p_idx], rel, &mut p_buf)
                && read_stripe_exact(devs, &chunk.stripes[q_idx], rel, &mut q_buf)
            {
                let (x, y) = if missing_cols[0] == col {
                    (missing_cols[0], missing_cols[1])
                } else {
                    (missing_cols[1], missing_cols[0])
                };
                let mut p_part = vec![0u8; out.len()];
                let mut q_part = vec![0u8; out.len()];
                let refs: Vec<&[u8]> = data_blocks.iter().map(Vec::as_slice).collect();
                if compute_raid6_pq_into(&refs, &mut p_part, &mut q_part).is_ok() {
                    for (d, &s) in p_buf.iter_mut().zip(p_part.iter()) {
                        *d ^= s;
                    }
                    for (d, &s) in q_buf.iter_mut().zip(q_part.iter()) {
                        *d ^= s;
                    }
                    let gy = gf256_pow2(y);
                    let gx = gf256_pow2(x);
                    let inv_denom = gf256_inv(gx ^ gy);
                    for i in 0..out.len() {
                        let num = q_buf[i] ^ gf256_mul(gy, p_buf[i]);
                        out[i] = gf256_mul(inv_denom, num);
                    }
                    return true;
                }
            }
        }
        return false;
    }

    // Single / DUP / RAID1 / RAID1C3 / RAID1C4: try each available mirror stripe.
    for st in &chunk.stripes {
        if read_stripe_exact(devs, st, in_chunk, out) {
            return true;
        }
    }
    false
}

const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
        i += 1;
    }
    res
}

const fn gf256_pow2(exp: usize) -> u8 {
    let mut v = 1u8;
    let mut i = 0;
    let rem = exp % 255;
    while i < rem {
        v = gf256_mul(v, 2);
        i += 1;
    }
    v
}

const fn gf256_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254 in GF(2^8)
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf256_mul(res, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    res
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

/// Pure-Rust strictly bounded LZO1X-1 decompressor (no unsafe code, capped at `cap` output bytes).
pub fn decompress_lzo1x_bounded(src: &[u8], cap: usize) -> Option<Vec<u8>> {
    if src.is_empty() || cap == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut ip = 0usize;

    let copy_literals =
        |src: &[u8], ip: &mut usize, out: &mut Vec<u8>, count: usize| -> Option<()> {
            let end = ip.checked_add(count)?;
            if end > src.len() || out.len().checked_add(count)? > cap {
                return None;
            }
            out.extend_from_slice(&src[*ip..end]);
            *ip = end;
            Some(())
        };

    let copy_match = |out: &mut Vec<u8>, dist: usize, len: usize| -> Option<()> {
        if dist == 0 || dist > out.len() || out.len().checked_add(len)? > cap {
            return None;
        }
        for _ in 0..len {
            let b = out[out.len() - dist];
            out.push(b);
        }
        Some(())
    };

    let mut t = usize::from(*src.get(ip)?);
    ip += 1;
    let mut skip_outer = false;
    let mut first_lit_done = false;

    if t > 17 {
        t -= 17;
        copy_literals(src, &mut ip, &mut out, t)?;
        if t < 4 {
            t = usize::from(*src.get(ip)?);
            ip += 1;
            skip_outer = true;
        } else {
            first_lit_done = true;
        }
    }

    'outer: loop {
        if !skip_outer {
            if !first_lit_done {
                t = usize::from(*src.get(ip)?);
                ip += 1;
                if t < 16 {
                    if t == 0 {
                        while *src.get(ip)? == 0 {
                            t = t.checked_add(255)?;
                            ip += 1;
                            if t > cap {
                                return None;
                            }
                        }
                        t = t.checked_add(15 + usize::from(*src.get(ip)?))?;
                        ip += 1;
                    }
                    copy_literals(src, &mut ip, &mut out, t.checked_add(3)?)?;
                    first_lit_done = true;
                }
            }
            if first_lit_done {
                first_lit_done = false;
                t = usize::from(*src.get(ip)?);
                ip += 1;
                if t < 16 {
                    let b1 = usize::from(*src.get(ip)?);
                    ip += 1;
                    let dist = 1 + 0x0800 + (t >> 2) + (b1 << 2);
                    copy_match(&mut out, dist, 3)?;
                    let trail = t & 3;
                    if trail > 0 {
                        copy_literals(src, &mut ip, &mut out, trail)?;
                        t = usize::from(*src.get(ip)?);
                        ip += 1;
                    } else {
                        continue 'outer;
                    }
                }
            }
        }
        skip_outer = false;

        // Match loop (`t` holds current match opcode).
        loop {
            let (dist, len, trail) = if t >= 64 {
                let b1 = usize::from(*src.get(ip)?);
                ip += 1;
                let dist = 1 + ((t >> 2) & 7) + (b1 << 3);
                let len = (t >> 5) + 1;
                (dist, len, t & 3)
            } else if t >= 32 {
                let mut m_len = t & 31;
                if m_len == 0 {
                    while *src.get(ip)? == 0 {
                        m_len = m_len.checked_add(255)?;
                        ip += 1;
                        if m_len > cap {
                            return None;
                        }
                    }
                    m_len = m_len.checked_add(31 + usize::from(*src.get(ip)?))?;
                    ip += 1;
                }
                let lo = usize::from(*src.get(ip)?);
                let hi = usize::from(*src.get(ip + 1)?);
                ip += 2;
                let word = lo | (hi << 8);
                (1 + (word >> 2), m_len + 2, word & 3)
            } else if t >= 16 {
                let mut m_off = (t & 8) << 11;
                let mut m_len = t & 7;
                if m_len == 0 {
                    while *src.get(ip)? == 0 {
                        m_len = m_len.checked_add(255)?;
                        ip += 1;
                        if m_len > cap {
                            return None;
                        }
                    }
                    m_len = m_len.checked_add(7 + usize::from(*src.get(ip)?))?;
                    ip += 1;
                }
                let lo = usize::from(*src.get(ip)?);
                let hi = usize::from(*src.get(ip + 1)?);
                ip += 2;
                let word = lo | (hi << 8);
                m_off += word >> 2;
                if m_off == 0 {
                    // LZO1X EOF sentinel (`0x11 0x00 0x00`).
                    return Some(out);
                }
                (m_off + 0x4000, m_len + 2, word & 3)
            } else {
                let b1 = usize::from(*src.get(ip)?);
                ip += 1;
                (1 + (t >> 2) + (b1 << 2), 2, t & 3)
            };

            copy_match(&mut out, dist, len)?;
            if trail == 0 {
                break;
            }
            copy_literals(src, &mut ip, &mut out, trail)?;
            t = usize::from(*src.get(ip)?);
            ip += 1;
        }
    }
}

/// Decompresses Btrfs page-framed LZO extent data (`u32 total_len` followed by `u32 seg_len`
/// LZO1X segments per sector/page) bounded by `cap`.
pub fn decompress_btrfs_lzo_bounded(
    compressed: &[u8],
    sectorsize: usize,
    cap: usize,
) -> Option<Vec<u8>> {
    if compressed.len() < 8 || cap == 0 {
        return None;
    }
    let total_len =
        u32::from_le_bytes([compressed[0], compressed[1], compressed[2], compressed[3]]) as usize;
    if total_len < 8 || total_len > compressed.len() {
        return None;
    }
    let page = sectorsize.max(4096);
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut pos = 4usize;

    while pos < total_len && out.len() < cap {
        let in_page = pos % page;
        if page - in_page < 4 {
            pos = pos.saturating_add(page - in_page);
            continue;
        }
        if pos + 4 > total_len {
            break;
        }
        let seg_len = u32::from_le_bytes([
            compressed[pos],
            compressed[pos + 1],
            compressed[pos + 2],
            compressed[pos + 3],
        ]) as usize;
        pos += 4;
        if seg_len == 0 || pos + seg_len > total_len {
            return None;
        }
        let seg_cap = (cap - out.len()).min(page.max(65_536));
        let dec = decompress_lzo1x_bounded(&compressed[pos..pos + seg_len], seg_cap)?;
        out.extend_from_slice(&dec);
        pos += seg_len;
    }

    (!out.is_empty()).then_some(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust Bounded ZSTD (RFC 8878) Decoder
// ---------------------------------------------------------------------------

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const MAX_ZSTD_BLOCKS: usize = 4096;
const MAX_ZSTD_BLOCK_BYTES: usize = 128 * 1024;

#[derive(Clone)]
struct ZstdFseEntry {
    symbol: u8,
    nb_bits: u8,
    baseline: u16,
}

#[derive(Clone)]
struct ZstdFseTable {
    accuracy_log: u8,
    entries: Vec<ZstdFseEntry>,
}

struct ZstdRevBits<'a> {
    data: &'a [u8],
    bit_pos: usize, // total bits remaining from bit 0 of byte 0 up to sentinel
}

impl<'a> ZstdRevBits<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        let last = *data.last()?;
        if last == 0 {
            return None;
        }
        let top_bit = 7 - last.leading_zeros() as usize;
        let total_bits = (data.len() - 1) * 8 + top_bit;
        Some(Self {
            data,
            bit_pos: total_bits,
        })
    }

    fn read_bits(&mut self, n: u8) -> Option<u32> {
        let n_us = usize::from(n);
        if n_us == 0 {
            return Some(0);
        }
        if n_us > self.bit_pos || n_us > 32 {
            return None;
        }
        let start = self.bit_pos - n_us;
        let mut val = 0u32;
        for i in 0..n_us {
            let b_idx = start + i;
            let byte = self.data[b_idx / 8];
            let bit = (byte >> (b_idx % 8)) & 1;
            val |= u32::from(bit) << i;
        }
        self.bit_pos = start;
        Some(val)
    }
}

struct ZstdFwdBits<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> ZstdFwdBits<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bits(&mut self, n: u8) -> Option<u32> {
        let n_us = usize::from(n);
        if n_us == 0 {
            return Some(0);
        }
        if self.bit_pos.checked_add(n_us)? > self.data.len() * 8 || n_us > 32 {
            return None;
        }
        let mut val = 0u32;
        for i in 0..n_us {
            let b_idx = self.bit_pos + i;
            let bit = (self.data[b_idx / 8] >> (b_idx % 8)) & 1;
            val |= u32::from(bit) << i;
        }
        self.bit_pos += n_us;
        Some(val)
    }

    const fn bytes_consumed(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }
}

fn build_fse_table(norm: &[i16], accuracy_log: u8) -> Option<ZstdFseTable> {
    if accuracy_log > 9 || norm.is_empty() || norm.len() > 256 {
        return None;
    }
    let table_size = 1usize << accuracy_log;
    let mut entries = vec![
        ZstdFseEntry {
            symbol: 0,
            nb_bits: 0,
            baseline: 0
        };
        table_size
    ];
    let mut high_threshold = table_size;
    let mut symbol_next = vec![0u16; norm.len()];
    let mut sum = 0i32;

    for (sym, &freq) in norm.iter().enumerate() {
        if freq == -1 {
            high_threshold = high_threshold.checked_sub(1)?;
            entries[high_threshold].symbol = sym as u8;
            symbol_next[sym] = 1;
            sum += 1;
        } else if freq > 0 {
            symbol_next[sym] = freq as u16;
            sum += i32::from(freq);
        }
    }
    if sum != table_size as i32 {
        return None;
    }

    let mask = table_size - 1;
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mut pos = 0usize;
    for (sym, &freq) in norm.iter().enumerate() {
        if freq <= 0 {
            continue;
        }
        for _ in 0..freq {
            entries[pos].symbol = sym as u8;
            pos = (pos + step) & mask;
            while pos >= high_threshold {
                pos = (pos + step) & mask;
            }
        }
    }

    for entry in &mut entries {
        let sym = usize::from(entry.symbol);
        let next_state = symbol_next[sym];
        symbol_next[sym] = next_state + 1;
        let nb_bits = accuracy_log
            .saturating_sub((u32::BITS - 1 - u32::from(next_state).leading_zeros()) as u8);
        entry.nb_bits = nb_bits;
        entry.baseline = (next_state << nb_bits).saturating_sub(table_size as u16);
    }

    Some(ZstdFseTable {
        accuracy_log,
        entries,
    })
}

fn parse_fse_table_header(
    src: &[u8],
    max_sym: usize,
    max_log: u8,
) -> Option<(ZstdFseTable, usize)> {
    let mut bits = ZstdFwdBits::new(src);
    let accuracy_log = (bits.read_bits(4)? as u8).saturating_add(5);
    if accuracy_log > max_log {
        return None;
    }
    let table_size = 1i32 << accuracy_log;
    let mut remaining = table_size + 1;
    let mut threshold = table_size;
    let mut nb_bits = accuracy_log + 1;
    let mut norm = Vec::with_capacity(max_sym + 1);
    let mut prev_zero = false;

    while remaining > 1 && norm.len() <= max_sym {
        if prev_zero {
            let mut n0 = norm.len();
            loop {
                let rep = bits.read_bits(2)?;
                n0 += rep as usize;
                for _ in 0..rep {
                    if norm.len() <= max_sym {
                        norm.push(0);
                    }
                }
                if rep < 3 || norm.len() > max_sym {
                    break;
                }
            }
            if n0 > max_sym + 1 {
                return None;
            }
        }

        let max_val = (2 * threshold - 1) - remaining;
        let low_bits = bits.read_bits(nb_bits - 1)? as i32;
        let val = if low_bits < max_val {
            low_bits
        } else {
            let high_bit = bits.read_bits(1)? as i32;
            let combined = low_bits + (high_bit << (nb_bits - 1));
            if combined >= threshold {
                combined - max_val
            } else {
                combined
            }
        };
        let prob = val - 1;
        remaining -= if prob < 0 { -prob } else { prob };
        norm.push(prob as i16);
        prev_zero = prob == 0;

        while remaining < threshold && nb_bits > 1 {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }

    if remaining != 1 {
        return None;
    }
    let table = build_fse_table(&norm, accuracy_log)?;
    Some((table, bits.bytes_consumed()))
}

const LL_DEFAULT_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
const ML_DEFAULT_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OF_DEFAULT_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

fn rle_fse_table(sym: u8) -> ZstdFseTable {
    ZstdFseTable {
        accuracy_log: 0,
        entries: vec![ZstdFseEntry {
            symbol: sym,
            nb_bits: 0,
            baseline: 0,
        }],
    }
}

struct ZstdHuffmanTable {
    max_bits: u8,
    symbols: Vec<u8>,
    bit_lens: Vec<u8>,
}

fn build_zstd_huffman_table(weights: &[u8]) -> Option<ZstdHuffmanTable> {
    if weights.is_empty() || weights.len() > 256 {
        return None;
    }
    let mut weight_sum = 0u32;
    for &w in weights {
        if w > 11 {
            return None;
        }
        if w > 0 {
            weight_sum += 1u32 << (w - 1);
        }
    }
    if weight_sum == 0 {
        return None;
    }
    let max_bits = (32 - weight_sum.leading_zeros()) as u8;
    if max_bits > 11 {
        return None;
    }
    let total = 1u32 << max_bits;
    let rem = total.checked_sub(weight_sum)?;
    if rem == 0 || !rem.is_power_of_two() {
        return None;
    }
    let last_weight = (31 - rem.leading_zeros()) as u8 + 1;

    let mut all_weights = weights.to_vec();
    all_weights.push(last_weight);

    let mut nb_bits_by_sym = vec![0u8; all_weights.len()];
    let mut rank_count = [0usize; 12];
    for (s, &w) in all_weights.iter().enumerate() {
        if w > 0 {
            let nb = max_bits + 1 - w;
            nb_bits_by_sym[s] = nb;
            rank_count[usize::from(nb)] += 1;
        }
    }

    let table_size = 1usize << max_bits;
    let mut symbols = vec![0u8; table_size];
    let mut bit_lens = vec![0u8; table_size];

    let mut idx = 0usize;
    for nb in (1..=max_bits).rev() {
        let span = 1usize << (max_bits - nb);
        for (sym, &sym_nb) in nb_bits_by_sym.iter().enumerate() {
            if sym_nb == nb {
                for _ in 0..span {
                    if idx >= table_size {
                        return None;
                    }
                    symbols[idx] = sym as u8;
                    bit_lens[idx] = nb;
                    idx += 1;
                }
            }
        }
    }
    if idx != table_size {
        return None;
    }

    Some(ZstdHuffmanTable {
        max_bits,
        symbols,
        bit_lens,
    })
}

fn decode_zstd_huffman_stream(
    table: &ZstdHuffmanTable,
    stream: &[u8],
    regen_size: usize,
    out: &mut Vec<u8>,
) -> Option<()> {
    let mut bits = ZstdRevBits::new(stream)?;
    let max_b = usize::from(table.max_bits);
    let mask = (1usize << max_b) - 1;
    let mut bit_buf = 0usize;
    let mut num_bits = 0usize;

    let start_len = out.len();
    while out.len() - start_len < regen_size {
        while num_bits < max_b && bits.bit_pos > 0 {
            let take = (max_b - num_bits).min(bits.bit_pos);
            let v = bits.read_bits(take as u8)? as usize;
            bit_buf = (bit_buf << take) | v;
            num_bits += take;
        }
        if num_bits == 0 {
            return None;
        }
        let lookup = if num_bits >= max_b {
            (bit_buf >> (num_bits - max_b)) & mask
        } else {
            (bit_buf << (max_b - num_bits)) & mask
        };
        let sym = table.symbols[lookup];
        let nb = usize::from(table.bit_lens[lookup]);
        if nb == 0 || nb > num_bits {
            return None;
        }
        num_bits -= nb;
        out.push(sym);
    }
    Some(())
}

/// Pure-Rust strictly bounded ZSTD (RFC 8878) frame decompressor.
pub fn decompress_zstd_bounded(compressed: &[u8], cap: usize) -> Option<Vec<u8>> {
    if compressed.len() < 5 || cap == 0 {
        return None;
    }
    let mut ip = 0usize;
    let mut out = Vec::new();

    while ip + 4 <= compressed.len() {
        let magic = u32::from_le_bytes([
            compressed[ip],
            compressed[ip + 1],
            compressed[ip + 2],
            compressed[ip + 3],
        ]);
        ip += 4;
        if (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
            if ip + 4 > compressed.len() {
                return None;
            }
            let skip = u32::from_le_bytes([
                compressed[ip],
                compressed[ip + 1],
                compressed[ip + 2],
                compressed[ip + 3],
            ]) as usize;
            ip = ip.checked_add(4)?.checked_add(skip)?;
            if ip > compressed.len() {
                return None;
            }
            continue;
        }
        if magic != ZSTD_MAGIC {
            return None;
        }

        let fhd = *compressed.get(ip)?;
        ip += 1;
        let fcs_flag = (fhd >> 6) & 3;
        let single_seg = (fhd >> 5) & 1 != 0;
        let reserved = (fhd >> 3) & 1 != 0;
        let checksum_flag = (fhd >> 2) & 1 != 0;
        let dict_id_flag = fhd & 3;
        if reserved || dict_id_flag != 0 {
            return None;
        }
        if !single_seg {
            let _wd = *compressed.get(ip)?;
            ip += 1;
        }
        let fcs: Option<u64> = match fcs_flag {
            0 => {
                if single_seg {
                    let b = *compressed.get(ip)?;
                    ip += 1;
                    Some(u64::from(b))
                } else {
                    None
                }
            }
            1 => {
                if ip + 2 > compressed.len() {
                    return None;
                }
                let v = u16::from_le_bytes([compressed[ip], compressed[ip + 1]]);
                ip += 2;
                Some(u64::from(v) + 256)
            }
            2 => {
                if ip + 4 > compressed.len() {
                    return None;
                }
                let v = u32::from_le_bytes([
                    compressed[ip],
                    compressed[ip + 1],
                    compressed[ip + 2],
                    compressed[ip + 3],
                ]);
                ip += 4;
                Some(u64::from(v))
            }
            _ => {
                if ip + 8 > compressed.len() {
                    return None;
                }
                let v = u64::from_le_bytes(arr8(compressed, ip));
                ip += 8;
                Some(v)
            }
        };
        if let Some(sz) = fcs
            && sz > cap as u64
        {
            return None;
        }

        let mut huf_table: Option<ZstdHuffmanTable> = None;
        let mut ll_table: Option<ZstdFseTable> = None;
        let mut of_table: Option<ZstdFseTable> = None;
        let mut ml_table: Option<ZstdFseTable> = None;
        let mut rep_offsets = [1usize, 4, 8];

        let mut blocks = 0usize;
        loop {
            if blocks >= MAX_ZSTD_BLOCKS || ip + 3 > compressed.len() {
                return None;
            }
            blocks += 1;
            let hdr = u32::from(compressed[ip])
                | (u32::from(compressed[ip + 1]) << 8)
                | (u32::from(compressed[ip + 2]) << 16);
            ip += 3;
            let last_block = (hdr & 1) != 0;
            let btype = (hdr >> 1) & 3;
            let bsize = (hdr >> 3) as usize;
            if bsize > MAX_ZSTD_BLOCK_BYTES {
                return None;
            }

            match btype {
                0 => {
                    if ip.checked_add(bsize)? > compressed.len()
                        || out.len().checked_add(bsize)? > cap
                    {
                        return None;
                    }
                    out.extend_from_slice(&compressed[ip..ip + bsize]);
                    ip += bsize;
                }
                1 => {
                    let byte = *compressed.get(ip)?;
                    ip += 1;
                    if out.len().checked_add(bsize)? > cap {
                        return None;
                    }
                    out.resize(out.len() + bsize, byte);
                }
                2 => {
                    if ip.checked_add(bsize)? > compressed.len() {
                        return None;
                    }
                    let blk = &compressed[ip..ip + bsize];
                    ip += bsize;
                    decode_zstd_compressed_block(
                        blk,
                        cap,
                        &mut huf_table,
                        &mut ll_table,
                        &mut of_table,
                        &mut ml_table,
                        &mut rep_offsets,
                        &mut out,
                    )?;
                }
                _ => return None,
            }

            if last_block {
                break;
            }
        }

        if checksum_flag {
            if ip + 4 > compressed.len() {
                return None;
            }
            let _ = &compressed[ip..ip + 4];
        }
        break;
    }

    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn decode_zstd_compressed_block(
    blk: &[u8],
    cap: usize,
    huf_table: &mut Option<ZstdHuffmanTable>,
    ll_table: &mut Option<ZstdFseTable>,
    of_table: &mut Option<ZstdFseTable>,
    ml_table: &mut Option<ZstdFseTable>,
    rep_offsets: &mut [usize; 3],
    out: &mut Vec<u8>,
) -> Option<()> {
    if blk.is_empty() {
        return None;
    }
    let lit_b0 = blk[0];
    let lit_type = lit_b0 & 3;
    let size_fmt = (lit_b0 >> 2) & 3;
    let mut pos = 1usize;

    let mut literals = Vec::new();
    match lit_type {
        0 | 1 => {
            let regen_size = match size_fmt {
                0 | 2 => usize::from(lit_b0 >> 3),
                1 => {
                    let b1 = usize::from(*blk.get(pos)?);
                    pos += 1;
                    (usize::from(lit_b0) >> 4) | (b1 << 4)
                }
                _ => {
                    let b1 = usize::from(*blk.get(pos)?);
                    let b2 = usize::from(*blk.get(pos + 1)?);
                    pos += 2;
                    (usize::from(lit_b0) >> 4) | (b1 << 4) | (b2 << 12)
                }
            };
            if regen_size > MAX_ZSTD_BLOCK_BYTES {
                return None;
            }
            if lit_type == 0 {
                if pos.checked_add(regen_size)? > blk.len() {
                    return None;
                }
                literals.extend_from_slice(&blk[pos..pos + regen_size]);
                pos += regen_size;
            } else {
                let byte = *blk.get(pos)?;
                pos += 1;
                literals.resize(regen_size, byte);
            }
        }
        2 | 3 => {
            let (single_stream, regen_size, comp_size) = match size_fmt {
                0 => {
                    let b1 = usize::from(*blk.get(pos)?);
                    let b2 = usize::from(*blk.get(pos + 1)?);
                    pos += 2;
                    let comb = usize::from(lit_b0 >> 4) | (b1 << 4) | (b2 << 12);
                    (true, comb & 0x3FF, comb >> 10)
                }
                1 => {
                    let b1 = usize::from(*blk.get(pos)?);
                    let b2 = usize::from(*blk.get(pos + 1)?);
                    pos += 2;
                    let comb = usize::from(lit_b0 >> 4) | (b1 << 4) | (b2 << 12);
                    (false, comb & 0x3FF, comb >> 10)
                }
                2 => {
                    let b1 = usize::from(*blk.get(pos)?);
                    let b2 = usize::from(*blk.get(pos + 1)?);
                    let b3 = usize::from(*blk.get(pos + 2)?);
                    pos += 3;
                    let comb = usize::from(lit_b0 >> 4) | (b1 << 4) | (b2 << 12) | (b3 << 20);
                    (false, comb & 0x3FFF, comb >> 14)
                }
                _ => {
                    let b1 = usize::from(*blk.get(pos)?);
                    let b2 = usize::from(*blk.get(pos + 1)?);
                    let b3 = usize::from(*blk.get(pos + 2)?);
                    let b4 = usize::from(*blk.get(pos + 3)?);
                    pos += 4;
                    let comb =
                        usize::from(lit_b0 >> 4) | (b1 << 4) | (b2 << 12) | (b3 << 20) | (b4 << 28);
                    (false, comb & 0x3FFFF, comb >> 18)
                }
            };
            if regen_size > MAX_ZSTD_BLOCK_BYTES || pos.checked_add(comp_size)? > blk.len() {
                return None;
            }
            let comp_slice = &blk[pos..pos + comp_size];
            pos += comp_size;

            let mut cpos = 0usize;
            if lit_type == 2 {
                let hb = *comp_slice.get(cpos)?;
                cpos += 1;
                let mut weights = Vec::new();
                if hb < 128 {
                    let fse_len = usize::from(hb);
                    if cpos.checked_add(fse_len)? > comp_slice.len() {
                        return None;
                    }
                    let (w_table, hdr_used) =
                        parse_fse_table_header(&comp_slice[cpos..cpos + fse_len], 12, 6)?;
                    let mut rbits = ZstdRevBits::new(&comp_slice[cpos + hdr_used..cpos + fse_len])?;
                    let mut st1 = rbits.read_bits(w_table.accuracy_log)? as usize;
                    let mut st2 = rbits.read_bits(w_table.accuracy_log)? as usize;
                    loop {
                        let e1 = &w_table.entries[st1];
                        weights.push(e1.symbol);
                        if rbits.bit_pos < usize::from(e1.nb_bits) {
                            weights.push(w_table.entries[st2].symbol);
                            break;
                        }
                        st1 = usize::from(e1.baseline) + rbits.read_bits(e1.nb_bits)? as usize;
                        let e2 = &w_table.entries[st2];
                        weights.push(e2.symbol);
                        if rbits.bit_pos < usize::from(e2.nb_bits) {
                            weights.push(w_table.entries[st1].symbol);
                            break;
                        }
                        st2 = usize::from(e2.baseline) + rbits.read_bits(e2.nb_bits)? as usize;
                        if weights.len() > 256 {
                            return None;
                        }
                    }
                    cpos += fse_len;
                } else {
                    let num_w = usize::from(hb - 127);
                    let w_bytes = num_w.div_ceil(2);
                    if cpos.checked_add(w_bytes)? > comp_slice.len() {
                        return None;
                    }
                    for i in 0..num_w {
                        let b = comp_slice[cpos + i / 2];
                        weights.push(if i % 2 == 0 { b >> 4 } else { b & 0x0F });
                    }
                    cpos += w_bytes;
                }
                *huf_table = Some(build_zstd_huffman_table(&weights)?);
            }

            let table = huf_table.as_ref()?;
            let stream_data = &comp_slice[cpos..];
            literals.reserve(regen_size);
            if single_stream {
                decode_zstd_huffman_stream(table, stream_data, regen_size, &mut literals)?;
            } else {
                if stream_data.len() < 6 {
                    return None;
                }
                let s1_len = u16::from_le_bytes([stream_data[0], stream_data[1]]) as usize;
                let s2_len = u16::from_le_bytes([stream_data[2], stream_data[3]]) as usize;
                let s3_len = u16::from_le_bytes([stream_data[4], stream_data[5]]) as usize;
                let streams = &stream_data[6..];
                let s4_start = s1_len.checked_add(s2_len)?.checked_add(s3_len)?;
                if s4_start > streams.len() {
                    return None;
                }
                let q1 = regen_size.div_ceil(4);
                let q4 = regen_size - 3 * q1;
                decode_zstd_huffman_stream(table, &streams[..s1_len], q1, &mut literals)?;
                decode_zstd_huffman_stream(
                    table,
                    &streams[s1_len..s1_len + s2_len],
                    q1,
                    &mut literals,
                )?;
                decode_zstd_huffman_stream(
                    table,
                    &streams[s1_len + s2_len..s4_start],
                    q1,
                    &mut literals,
                )?;
                decode_zstd_huffman_stream(table, &streams[s4_start..], q4, &mut literals)?;
            }
        }
        _ => return None,
    }

    // Sequences section
    if pos >= blk.len() {
        return None;
    }
    let nb0 = usize::from(blk[pos]);
    pos += 1;
    let num_seq = if nb0 == 0 {
        0
    } else if nb0 < 128 {
        nb0
    } else if nb0 < 255 {
        let nb1 = usize::from(*blk.get(pos)?);
        pos += 1;
        ((nb0 - 128) << 8) + nb1
    } else {
        let lo = usize::from(*blk.get(pos)?);
        let hi = usize::from(*blk.get(pos + 1)?);
        pos += 2;
        lo + (hi << 8) + 0x7F00
    };

    if num_seq == 0 {
        if out.len().checked_add(literals.len())? > cap {
            return None;
        }
        out.extend_from_slice(&literals);
        return Some(());
    }

    let modes = *blk.get(pos)?;
    pos += 1;
    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    let mut load_seq_table = |mode: u8,
                              slot: &mut Option<ZstdFseTable>,
                              default_dist: &[i16],
                              default_log: u8,
                              max_sym: usize,
                              max_log: u8|
     -> Option<()> {
        match mode {
            0 => *slot = Some(build_fse_table(default_dist, default_log)?),
            1 => {
                let sym = *blk.get(pos)?;
                pos += 1;
                *slot = Some(rle_fse_table(sym));
            }
            2 => {
                let (tbl, used) = parse_fse_table_header(&blk[pos..], max_sym, max_log)?;
                pos += used;
                *slot = Some(tbl);
            }
            _ => {
                if slot.is_none() {
                    return None;
                }
            }
        }
        Some(())
    };

    load_seq_table(ll_mode, ll_table, &LL_DEFAULT_DIST, 6, 35, 9)?;
    load_seq_table(of_mode, of_table, &OF_DEFAULT_DIST, 5, 31, 8)?;
    load_seq_table(ml_mode, ml_table, &ML_DEFAULT_DIST, 6, 52, 9)?;

    let ll_t = ll_table.as_ref()?;
    let of_t = of_table.as_ref()?;
    let ml_t = ml_table.as_ref()?;

    let mut rbits = ZstdRevBits::new(&blk[pos..])?;
    let mut ll_state = rbits.read_bits(ll_t.accuracy_log)? as usize;
    let mut of_state = rbits.read_bits(of_t.accuracy_log)? as usize;
    let mut ml_state = rbits.read_bits(ml_t.accuracy_log)? as usize;

    let mut lit_pos = 0usize;
    for seq_idx in 0..num_seq {
        let ll_sym = ll_t.entries.get(ll_state)?.symbol;
        let of_sym = of_t.entries.get(of_state)?.symbol;
        let ml_sym = ml_t.entries.get(ml_state)?.symbol;

        let (of_base, of_extra_bits) = zstd_of_code(of_sym);
        let (ml_base, ml_extra_bits) = zstd_ml_code(ml_sym)?;
        let (ll_base, ll_extra_bits) = zstd_ll_code(ll_sym)?;

        let of_extra = rbits.read_bits(of_extra_bits)? as usize;
        let ml_extra = rbits.read_bits(ml_extra_bits)? as usize;
        let ll_extra = rbits.read_bits(ll_extra_bits)? as usize;

        let lit_len = ll_base + ll_extra;
        let match_len = ml_base + ml_extra;
        let raw_off = of_base + of_extra;

        let offset = if of_sym > 1 {
            rep_offsets[2] = rep_offsets[1];
            rep_offsets[1] = rep_offsets[0];
            rep_offsets[0] = raw_off;
            raw_off
        } else if raw_off > 0 && raw_off <= 3 {
            let idx = if lit_len == 0 { raw_off } else { raw_off - 1 };
            let chosen = if idx < 3 {
                rep_offsets[idx]
            } else {
                rep_offsets[0].saturating_sub(1)
            };
            if idx == 1 {
                rep_offsets[1] = rep_offsets[0];
                rep_offsets[0] = chosen;
            } else if idx >= 2 {
                rep_offsets[2] = rep_offsets[1];
                rep_offsets[1] = rep_offsets[0];
                rep_offsets[0] = chosen;
            }
            chosen
        } else {
            return None;
        };

        if lit_pos.checked_add(lit_len)? > literals.len()
            || out.len().checked_add(lit_len)?.checked_add(match_len)? > cap
        {
            return None;
        }
        out.extend_from_slice(&literals[lit_pos..lit_pos + lit_len]);
        lit_pos += lit_len;

        if offset == 0 || offset > out.len() {
            return None;
        }
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }

        if seq_idx + 1 < num_seq {
            let ll_e = &ll_t.entries[ll_state];
            let ml_e = &ml_t.entries[ml_state];
            let of_e = &of_t.entries[of_state];
            ll_state = usize::from(ll_e.baseline) + rbits.read_bits(ll_e.nb_bits)? as usize;
            ml_state = usize::from(ml_e.baseline) + rbits.read_bits(ml_e.nb_bits)? as usize;
            of_state = usize::from(of_e.baseline) + rbits.read_bits(of_e.nb_bits)? as usize;
        }
    }

    let rem_lit = literals.len() - lit_pos;
    if out.len().checked_add(rem_lit)? > cap {
        return None;
    }
    out.extend_from_slice(&literals[lit_pos..]);
    Some(())
}

const fn zstd_of_code(sym: u8) -> (usize, u8) {
    if sym == 0 {
        (1, 0)
    } else if sym == 1 {
        (2, 1)
    } else {
        (1usize << sym, sym)
    }
}

const fn zstd_ll_code(sym: u8) -> Option<(usize, u8)> {
    const BASE: [usize; 20] = [
        16, 17, 18, 19, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192,
        16384,
    ];
    const BITS: [u8; 20] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    ];
    if sym < 16 {
        Some((sym as usize, 0))
    } else if (sym as usize) < 36 {
        let idx = (sym - 16) as usize;
        Some((BASE[idx], BITS[idx]))
    } else {
        None
    }
}

const fn zstd_ml_code(sym: u8) -> Option<(usize, u8)> {
    const BASE: [usize; 21] = [
        35, 37, 39, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387,
        32771, 65539, 131075,
    ];
    const BITS: [u8; 21] = [
        1, 1, 2, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 16,
    ];
    if sym < 32 {
        Some((sym as usize + 3, 0))
    } else if (sym as usize) < 53 {
        let idx = (sym - 32) as usize;
        Some((BASE[idx], BITS[idx]))
    } else {
        None
    }
}

fn decompress_btrfs_extent_payload(
    compression: u8,
    compressed: &[u8],
    sectorsize: usize,
    cap: usize,
) -> Option<Vec<u8>> {
    match compression {
        BTRFS_COMPRESS_ZLIB => decompress_zlib_bounded(compressed, cap),
        BTRFS_COMPRESS_LZO => decompress_btrfs_lzo_bounded(compressed, sectorsize, cap),
        BTRFS_COMPRESS_ZSTD => decompress_zstd_bounded(compressed, cap),
        _ => None,
    }
}

struct BoundedSink {
    written: usize,
    limit: usize,
}

impl BoundedSink {
    const fn new(limit: usize) -> Self {
        Self { written: 0, limit }
    }
}

impl std::io::Write for BoundedSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written = self.written.saturating_add(buf.len()).min(self.limit);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn compute_btrfs_target_len(inode_size: u64, exts: &[BtrfsExtentData]) -> u64 {
    if inode_size > 0 {
        inode_size
    } else {
        exts.iter()
            .map(|e| e.file_offset.saturating_add(e.num_bytes))
            .max()
            .unwrap_or(0)
    }
}

fn write_zeroes_chunked<W: std::io::Write>(out: &mut W, mut count: u64) -> std::io::Result<()> {
    let zeros = [0u8; BTRFS_STREAM_IO_CHUNK_BYTES];
    while count > 0 {
        let step = usize::try_from(count.min(zeros.len() as u64)).unwrap_or(zeros.len());
        out.write_all(&zeros[..step])?;
        count -= step as u64;
    }
    Ok(())
}

/// Streams a Btrfs ZLIB compressed extent directly into `out` in `64 KiB` chunks without
/// allocating the full decompressed extent in memory.
fn stream_zlib_extent_to_writer<W: std::io::Write>(
    compressed: &[u8],
    ext_offset: u64,
    take_max: u64,
    out: &mut W,
) -> Option<u64> {
    use std::io::Read;
    let mut decoder = flate2::read::ZlibDecoder::new(compressed);
    let mut buf = [0u8; BTRFS_STREAM_IO_CHUNK_BYTES];
    let mut skip_rem = ext_offset;
    let mut write_rem = take_max;
    let mut written = 0u64;

    while write_rem > 0 {
        let want = if skip_rem > 0 {
            usize::try_from(skip_rem.min(buf.len() as u64)).unwrap_or(buf.len())
        } else {
            usize::try_from(write_rem.min(buf.len() as u64)).unwrap_or(buf.len())
        };
        let n = decoder.read(&mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        if skip_rem > 0 {
            skip_rem -= n as u64;
        } else {
            out.write_all(&buf[..n]).ok()?;
            write_rem -= n as u64;
            written += n as u64;
        }
    }
    if skip_rem > 0 && written == 0 {
        return None;
    }
    Some(written)
}

/// Streams a Btrfs file's extents (uncompressed, sparse, ZLIB, LZO, or ZSTD) directly into `out`
/// with strictly bounded constant memory (`<= 4 MiB` peak scratch buffer regardless of file size).
#[allow(clippy::too_many_arguments)]
fn stream_btrfs_extents_to_writer<W: std::io::Write>(
    reader: &dyn ReadAt,
    multi_devices: Option<&HashMap<u64, Arc<dyn ReadAt>>>,
    chunks: &[BtrfsChunk],
    sectorsize: usize,
    inode_size: u64,
    exts: &[BtrfsExtentData],
    max_output_bytes: Option<u64>,
    out: &mut W,
) -> Option<u64> {
    let target_len = compute_btrfs_target_len(inode_size, exts);
    let effective_limit = max_output_bytes.map_or(target_len, |m| target_len.min(m));
    if effective_limit == 0 {
        return None;
    }

    let mut written = 0u64;
    let mut comp_buf: Vec<u8> = Vec::new();
    let mut raw_chunk = vec![0u8; BTRFS_STREAM_IO_CHUNK_BYTES];

    for ed in exts {
        if written >= effective_limit {
            break;
        }
        let file_off = ed.file_offset.min(effective_limit);
        if file_off > written {
            let hole = file_off - written;
            write_zeroes_chunked(out, hole).ok()?;
            written += hole;
        }
        if written >= effective_limit {
            break;
        }

        if let Some(ref raw_inline) = ed.inline_data {
            let rem = effective_limit - written;
            if ed.compression == BTRFS_COMPRESS_ZLIB {
                let got = stream_zlib_extent_to_writer(raw_inline, 0, rem, out)?;
                written += got;
            } else if ed.compression != BTRFS_COMPRESS_NONE {
                let dec = decompress_btrfs_extent_payload(
                    ed.compression,
                    raw_inline,
                    sectorsize,
                    BTRFS_STREAM_MAX_DECOMP_EXTENT_BYTES,
                )?;
                let take = (dec.len() as u64).min(rem) as usize;
                out.write_all(&dec[..take]).ok()?;
                written += take as u64;
            } else {
                let want = rem.min(ed.ram_bytes.max(raw_inline.len() as u64));
                let take = (raw_inline.len() as u64).min(want) as usize;
                out.write_all(&raw_inline[..take]).ok()?;
                written += take as u64;
            }
            continue;
        }

        let take_max = ed.num_bytes.min(effective_limit - written);
        if take_max == 0 {
            continue;
        }
        if ed.disk_bytenr == 0 {
            write_zeroes_chunked(out, take_max).ok()?;
            written += take_max;
            continue;
        }

        if ed.compression != BTRFS_COMPRESS_NONE {
            let disk_len = usize::try_from(ed.disk_num_bytes).ok()?;
            if disk_len == 0 || disk_len > BTRFS_STREAM_MAX_COMP_EXTENT_BYTES {
                return None;
            }
            comp_buf.resize(disk_len, 0);
            let got =
                read_btrfs_logical(reader, multi_devices, chunks, ed.disk_bytenr, &mut comp_buf)?;
            if got < disk_len {
                return None;
            }

            if ed.compression == BTRFS_COMPRESS_ZLIB {
                let n = stream_zlib_extent_to_writer(&comp_buf, ed.ext_offset, take_max, out)?;
                written += n;
            } else {
                let ext_off = usize::try_from(ed.ext_offset).ok()?;
                let decomp_cap = usize::try_from(ed.ram_bytes)
                    .unwrap_or(BTRFS_STREAM_MAX_DECOMP_EXTENT_BYTES)
                    .max(ext_off.saturating_add(usize::try_from(ed.num_bytes).unwrap_or(0)))
                    .min(BTRFS_STREAM_MAX_DECOMP_EXTENT_BYTES);
                let dec = decompress_btrfs_extent_payload(
                    ed.compression,
                    &comp_buf,
                    sectorsize,
                    decomp_cap,
                )?;
                if ext_off >= dec.len() {
                    return None;
                }
                let take_us = usize::try_from(take_max).unwrap_or(dec.len());
                let end = ext_off.saturating_add(take_us).min(dec.len());
                out.write_all(&dec[ext_off..end]).ok()?;
                written += (end - ext_off) as u64;
            }
        } else {
            let mut rem = take_max;
            let mut cur_log = ed.disk_bytenr.saturating_add(ed.ext_offset);
            while rem > 0 {
                let step =
                    usize::try_from(rem.min(raw_chunk.len() as u64)).unwrap_or(raw_chunk.len());
                let got = read_btrfs_logical(
                    reader,
                    multi_devices,
                    chunks,
                    cur_log,
                    &mut raw_chunk[..step],
                )?;
                if got == 0 {
                    break;
                }
                out.write_all(&raw_chunk[..got]).ok()?;
                written += got as u64;
                cur_log = cur_log.saturating_add(got as u64);
                rem -= got as u64;
            }
        }
    }

    if inode_size > 0 && written < effective_limit {
        write_zeroes_chunked(out, effective_limit - written).ok()?;
        written = effective_limit;
    }
    Some(written)
}

fn reconstruct_btrfs_file(
    reader: &dyn ReadAt,
    multi_devices: Option<&HashMap<u64, Arc<dyn ReadAt>>>,
    chunks: &[BtrfsChunk],
    sectorsize: usize,
    inode_size: u64,
    exts: &[BtrfsExtentData],
) -> Option<Vec<u8>> {
    let target_len_u64 = compute_btrfs_target_len(inode_size, exts);
    let target_len = usize::try_from(target_len_u64).ok()?;
    if target_len == 0 || target_len_u64 > BTRFS_RESIDENT_MATERIALIZE_LIMIT {
        return None;
    }
    let mut out = Vec::with_capacity(target_len);
    stream_btrfs_extents_to_writer(
        reader,
        multi_devices,
        chunks,
        sectorsize,
        inode_size,
        exts,
        Some(target_len_u64),
        &mut out,
    )?;
    if out.len() > target_len {
        out.truncate(target_len);
    }
    Some(out)
}

fn parse_btrfs_stream_tag(kind: &str) -> Option<(u64, u64)> {
    let tag = kind.strip_prefix("Btrfs Compressed File [tree=")?;
    let inner = tag.strip_suffix(']')?;
    let (tree_s, ino_s) = inner.split_once(",ino=")?;
    Some((tree_s.parse().ok()?, ino_s.parse().ok()?))
}

/// Streams a Btrfs compressed inode (`subvol_id`, `inode_id`) directly from `reader` into `out`
/// using strictly bounded constant memory (`<= 4 MiB` peak buffer), supporting files well beyond
/// the old 16 MiB RAM ceiling.
pub fn stream_btrfs_inode_to_writer<W: std::io::Write>(
    reader: &dyn ReadAt,
    subvol_id: u64,
    inode_id: u64,
    max_output_bytes: Option<u64>,
    out: &mut W,
) -> Result<u64, RecoveryError> {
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
        sectorsize as usize
    } else {
        4096
    };
    let sb_devid = u64::from_le_bytes(arr8(&sb, 0xC9));
    let cancel = CancellationToken::new();
    let mut warnings = Vec::new();
    let mut occupied = BTreeMap::new();
    let mut chunks = parse_sys_chunk_array(
        &sb[0x32B..0x32B + sys_chunk_array_size],
        sb_devid,
        false,
        &mut warnings,
    );
    sort_chunks(&mut chunks);

    if chunk_root_logical != 0 {
        let mut more = Vec::new();
        let mut cw = Vec::new();
        traverse_btrfs_tree(
            reader,
            None,
            &chunks,
            nodesize,
            chunk_root_logical,
            &mut occupied,
            &cancel,
            &mut warnings,
            |key, item| {
                if key.item_type == CHUNK_ITEM_KEY
                    && let Some(c) =
                        parse_btrfs_chunk_item(key.offset, item, sb_devid, false, &mut cw)
                {
                    more.push(c);
                }
            },
        );
        if !more.is_empty() {
            chunks.extend(more);
            sort_chunks(&mut chunks);
        }
    }

    let mut target_root_bytenr = None;
    if root_logical != 0 {
        traverse_btrfs_tree(
            reader,
            None,
            &chunks,
            nodesize,
            root_logical,
            &mut occupied,
            &cancel,
            &mut warnings,
            |key, item| {
                if key.item_type == ROOT_ITEM_KEY && key.objectid == subvol_id && item.len() >= 184
                {
                    let bytenr = u64::from_le_bytes(arr8(item, 176));
                    if bytenr != 0 {
                        target_root_bytenr = Some(bytenr);
                    }
                }
            },
        );
    }

    let root_bytenr = target_root_bytenr.ok_or_else(|| {
        RecoveryError::NotFound(format!("Btrfs subvolume tree {subvol_id} not found"))
    })?;

    let mut inode_size = 0u64;
    let mut exts = Vec::new();
    traverse_btrfs_tree(
        reader,
        None,
        &chunks,
        nodesize,
        root_bytenr,
        &mut occupied,
        &cancel,
        &mut warnings,
        |key, item| {
            if key.objectid != inode_id {
                return;
            }
            if key.item_type == INODE_ITEM_KEY && item.len() >= 24 {
                inode_size = u64::from_le_bytes(arr8(item, 16));
            } else if key.item_type == EXTENT_DATA_KEY && item.len() >= 21 {
                let ram_bytes = u64::from_le_bytes(arr8(item, 8));
                let compression = item[16];
                let encryption = item[17];
                let ext_type = item[20];
                if ext_type == FILE_EXTENT_INLINE {
                    exts.push(BtrfsExtentData {
                        file_offset: key.offset,
                        compression,
                        encryption,
                        ram_bytes,
                        disk_bytenr: 0,
                        disk_num_bytes: 0,
                        ext_offset: 0,
                        num_bytes: item[21..].len() as u64,
                        extent: None,
                        inline_data: Some(item[21..].to_vec()),
                    });
                } else if (ext_type == FILE_EXTENT_REG || ext_type == FILE_EXTENT_PREALLOC)
                    && item.len() >= 53
                {
                    let disk_bytenr = u64::from_le_bytes(arr8(item, 21));
                    let disk_num_bytes = u64::from_le_bytes(arr8(item, 29));
                    let ext_offset = u64::from_le_bytes(arr8(item, 37));
                    let num_bytes = u64::from_le_bytes(arr8(item, 45));
                    if num_bytes > 0 {
                        exts.push(BtrfsExtentData {
                            file_offset: key.offset,
                            compression,
                            encryption,
                            ram_bytes,
                            disk_bytenr,
                            disk_num_bytes,
                            ext_offset,
                            num_bytes,
                            extent: None,
                            inline_data: None,
                        });
                    }
                }
            }
        },
    );

    if exts.is_empty() {
        return Err(RecoveryError::NotFound(format!(
            "Btrfs inode {inode_id} has no extents"
        )));
    }
    exts.sort_by_key(|e| e.file_offset);
    stream_btrfs_extents_to_writer(
        reader,
        None,
        &chunks,
        cluster_size,
        inode_size,
        &exts,
        max_output_bytes,
        out,
    )
    .ok_or_else(|| {
        RecoveryError::InvalidFormat(format!(
            "failed streaming Btrfs compressed inode {inode_id}"
        ))
    })
}

/// If `candidate` is a streamed compressed Btrfs candidate, decompresses and streams it directly
/// into `out` with bounded constant memory (`<= 4 MiB` peak buffer). Returns `Ok(None)` for
/// non-streamed candidates.
pub fn try_stream_btrfs_candidate_to_writer<W: std::io::Write>(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    out: &mut W,
) -> Result<Option<u64>, RecoveryError> {
    let Some((tree_id, inode_id)) = parse_btrfs_stream_tag(&candidate.kind) else {
        return Ok(None);
    };
    let n =
        stream_btrfs_inode_to_writer(reader, tree_id, inode_id, Some(candidate.size_bytes), out)?;
    Ok(Some(n))
}

/// Reads at most `cap` decompressed bytes from a streamed Btrfs compressed candidate for preview.
pub fn read_btrfs_candidate_prefix(
    reader: &dyn ReadAt,
    candidate: &RecoveryCandidate,
    cap: usize,
) -> Result<(Vec<u8>, bool), RecoveryError> {
    let Some((tree_id, inode_id)) = parse_btrfs_stream_tag(&candidate.kind) else {
        return Ok((Vec::new(), false));
    };
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let cap_u64 = (cap as u64).min(candidate.size_bytes);
    let _ = stream_btrfs_inode_to_writer(reader, tree_id, inode_id, Some(cap_u64), &mut buf)?;
    Ok((buf, candidate.size_bytes > cap as u64))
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

    #[test]
    fn btrfs_streaming_decompression_exceeds_20_mib_with_bounded_memory()
    -> Result<(), RecoveryError> {
        // Construct a synthetic Btrfs image containing a 22 MiB ZLIB-compressed file
        // (176 × 128 KiB compressed extents), well above the legacy 16 MiB RAM cap!
        let extent_uncomp_len = 128 * 1024usize;
        let num_extents = 176usize; // 22 MiB uncompressed
        let total_uncomp = (extent_uncomp_len * num_extents) as u64;

        // One highly compressible 128 KiB pattern -> ~400 bytes ZLIB compressed per extent!
        let mut block_plain = vec![b'B'; extent_uncomp_len];
        block_plain[0..16].copy_from_slice(b"BTRFS-STREAM-22M");
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&block_plain).ok();
        let comp_chunk = enc.finish().unwrap_or_default();
        assert!(comp_chunk.len() < 4096);

        // Compute expected BLAKE3 hash of the full 22 MiB uncompressed file
        let mut expected_hasher = blake3::Hasher::new();
        for _ in 0..num_extents {
            expected_hasher.update(&block_plain);
        }
        let expected_hash = expected_hasher.finalize();

        // Disk layout (nodesize = 16384 so all 176 EXTENT_DATA items fit in a single FS_TREE leaf!):
        // 0x10000: Superblock
        // 0x20000: Root tree (16 KiB)
        // 0x24000: FS_TREE leaf (16 KiB)
        // 0x30000: Compressed payload chunk (reused logically across extents)
        let mut disk = vec![0u8; 256 * 1024];
        disk[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
        disk[0x10050..0x10058].copy_from_slice(&0x20000u64.to_le_bytes()); // root_logical
        disk[0x10058..0x10060].copy_from_slice(&0u64.to_le_bytes()); // no extra chunk tree
        let disk_len_bytes = disk.len() as u64;
        disk[0x10070..0x10078].copy_from_slice(&disk_len_bytes.to_le_bytes());
        disk[0x10090..0x10094].copy_from_slice(&4096u32.to_le_bytes());
        disk[0x10094..0x10098].copy_from_slice(&16384u32.to_le_bytes()); // nodesize 16 KiB

        let sys_chunk_off = 0x1032Busize;
        let mut pos = sys_chunk_off;
        disk[pos..pos + 8].copy_from_slice(&256u64.to_le_bytes());
        disk[pos + 8] = CHUNK_ITEM_KEY;
        disk[pos + 9..pos + 17].copy_from_slice(&0x10000u64.to_le_bytes());
        pos += 17;
        disk[pos..pos + 8].copy_from_slice(&0x30000u64.to_le_bytes());
        disk[pos + 44..pos + 46].copy_from_slice(&1u16.to_le_bytes());
        disk[pos + 48 + 8..pos + 48 + 16].copy_from_slice(&0x10000u64.to_le_bytes());
        pos += 80;
        disk[0x100A0..0x100A4].copy_from_slice(&((pos - sys_chunk_off) as u32).to_le_bytes());

        // Root tree -> FS_TREE (5) at 0x24000
        let mut fs_root = vec![0u8; 184];
        fs_root[168..176].copy_from_slice(&256u64.to_le_bytes());
        fs_root[176..184].copy_from_slice(&0x24000u64.to_le_bytes());
        leaf(
            &mut disk[0x20000..0x24000],
            &[(5, ROOT_ITEM_KEY, 0, &fs_root)],
        );

        // Write compressed chunk at 0x30000
        disk[0x30000..0x30000 + comp_chunk.len()].copy_from_slice(&comp_chunk);

        let mut dir_item = vec![0u8; 30 + 11];
        dir_item[0..8].copy_from_slice(&257u64.to_le_bytes());
        dir_item[27..29].copy_from_slice(&11u16.to_le_bytes());
        dir_item[29] = 1;
        dir_item[30..41].copy_from_slice(b"big22mb.bin");

        let mut ino257 = vec![0u8; 160];
        ino257[16..24].copy_from_slice(&total_uncomp.to_le_bytes());
        ino257[52..56].copy_from_slice(&0o100644u32.to_le_bytes());

        let mut ext_items: Vec<Vec<u8>> = Vec::with_capacity(num_extents);
        for _ in 0..num_extents {
            let mut ext = vec![0u8; 53];
            ext[8..16].copy_from_slice(&(extent_uncomp_len as u64).to_le_bytes());
            ext[16] = BTRFS_COMPRESS_ZLIB;
            ext[20] = FILE_EXTENT_REG;
            ext[21..29].copy_from_slice(&0x30000u64.to_le_bytes());
            ext[29..37].copy_from_slice(&(comp_chunk.len() as u64).to_le_bytes());
            ext[37..45].copy_from_slice(&0u64.to_le_bytes());
            ext[45..53].copy_from_slice(&(extent_uncomp_len as u64).to_le_bytes());
            ext_items.push(ext);
        }

        let mut leaf_entries: Vec<(u64, u8, u64, &[u8])> = Vec::with_capacity(num_extents + 2);
        leaf_entries.push((256, DIR_ITEM_KEY, 1, &dir_item));
        leaf_entries.push((257, INODE_ITEM_KEY, 0, &ino257));
        for (i, e) in ext_items.iter().enumerate() {
            leaf_entries.push((
                257,
                EXTENT_DATA_KEY,
                (i * extent_uncomp_len) as u64,
                e.as_slice(),
            ));
        }
        leaf(&mut disk[0x24000..0x28000], &leaf_entries);

        let reader: Arc<dyn ReadAt> = Arc::new(MemorySource::new(disk));
        let mut next_id = 1u64;
        let scan = scan_btrfs(reader.as_ref(), &mut next_id, &CancellationToken::new())?;
        assert_eq!(scan.candidates.len(), 1);
        let cand = &scan.candidates[0];
        assert_eq!(cand.size_bytes, total_uncomp);
        assert!(
            cand.resident_data.is_none(),
            "22 MiB compressed Btrfs file must stream instead of materializing in RAM"
        );

        struct HashWriter(blake3::Hasher);
        impl std::io::Write for HashWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.update(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut hw = HashWriter(blake3::Hasher::new());
        let streamed = try_stream_btrfs_candidate_to_writer(reader.as_ref(), cand, &mut hw)?;
        assert_eq!(streamed, Some(total_uncomp));
        assert_eq!(hw.0.finalize(), expected_hash);
        Ok(())
    }
}
