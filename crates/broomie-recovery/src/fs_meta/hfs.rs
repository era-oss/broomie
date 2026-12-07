//! Apple HFS+ / HFSX Volume Header (`"H+"` / `"HX"`), Allocation File free-block bitmap,
//! and Catalog B-tree folder/file reconstruction.
//!
//! Adapted from `sudo-py-dev/reclaim` (`allocation/hfs.rs`) under the MIT License, with
//! full Catalog B-tree traversal and virtual tree reconstruction for Broomie Stage B.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use tokio_util::sync::CancellationToken;

use crate::fs_meta::dir_tree::{DirNodeInput, resolve_parent_paths};
use crate::fs_meta::{
    FilesystemKind, FreeExtentMap, FsMetadataScan, MAX_BITMAP_BYTES, classify_filename,
};
use crate::io_engine::ReadAt;
use crate::model::{
    Extent, Recoverability, RecoveryCandidate, RecoveryError, RecoveryTier, RecoveryTimestamps,
    ValidationLevel,
};
use crate::safety::portable_name;

/// Seconds between Mac HFS+ epoch (1904-01-01 00:00:00 UTC) and Unix epoch (1970-01-01 00:00:00 UTC).
const HFS_MAC_EPOCH_OFFSET_SECS: i64 = 2_082_844_800;

/// Maximum B-tree nodes visited during Catalog traversal to prevent cycle/DoS hangs.
const MAX_HFS_CATALOG_NODES: usize = 200_000;

const HFS_ROOT_FOLDER_ID: u32 = 2;
const HFS_CATALOG_FILE_ID: u32 = 4;
const HFS_FORK_DATA: u8 = 0x00;
const HFS_RECORD_FOLDER: u16 = 0x0001;
const HFS_RECORD_FILE: u16 = 0x0002;
const MAX_HFS_EXTENTS_RECORDS: usize = 500_000;

struct RawHfsFile {
    file_id: u32,
    parent_id: u32,
    name: String,
    logical_size: u64,
    initial_blocks: u64,
    extents: Vec<Extent>,
    timestamps: RecoveryTimestamps,
}

/// Scans an HFS+ / HFSX volume header for its Allocation File bitmap and traverses the
/// Catalog B-tree to emit [`DirNodeInput`]s and [`RecoveryCandidate`]s.
pub fn scan_hfs(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let mut vh = [0u8; 512];
    let n = reader.read_exact_or_eof(1024, &mut vh)?;
    if n < 512 || (&vh[0..2] != b"H+" && &vh[0..2] != b"HX") {
        return Err(RecoveryError::InvalidFormat(
            "invalid HFS+ Volume Header signature".to_string(),
        ));
    }

    let is_hfsx = &vh[0..2] == b"HX";
    let block_size = u64::from(u32::from_be_bytes([vh[40], vh[41], vh[42], vh[43]]));
    let total_blocks = u64::from(u32::from_be_bytes([vh[44], vh[45], vh[46], vh[47]]));
    if block_size < 512 || !block_size.is_power_of_two() || total_blocks == 0 {
        return Err(RecoveryError::InvalidFormat(
            "invalid HFS+ block geometry".to_string(),
        ));
    }

    // Allocation file ForkData starts at offset 112 in VolumeHeader (logical_size at +112,
    // 8 extents at +128).
    let alloc_logical_size = u64::from_be_bytes(arr8(&vh, 112));
    let alloc_extents = parse_hfs_extents(&vh[128..192], block_size);

    let mut free_map = None;
    if !cancel.is_cancelled() && alloc_logical_size > 0 && !alloc_extents.is_empty() {
        let cap = usize::try_from(alloc_logical_size.min(MAX_BITMAP_BYTES as u64))
            .unwrap_or(MAX_BITMAP_BYTES);
        let mut bitmap = Vec::with_capacity(cap);
        for ext in alloc_extents {
            if bitmap.len() >= cap {
                break;
            }
            let rem = cap - bitmap.len();
            let step = usize::try_from(ext.length.min(rem as u64)).unwrap_or(rem);
            let old = bitmap.len();
            bitmap.resize(old + step, 0);
            let got = reader.read_exact_or_eof(ext.offset, &mut bitmap[old..old + step])?;
            bitmap.truncate(old + got);
        }
        // HFS+ Allocation File uses MSB-first bit ordering.
        free_map = Some(FreeExtentMap::from_bitmap(
            &bitmap,
            0,
            block_size,
            total_blocks,
            source_len,
            true,
        ));
    }

    // Extents Overflow ForkData sits at offset 192 (logical_size at +192, 8 extents at +208).
    let extents_logical_size = u64::from_be_bytes(arr8(&vh, 192));
    let extents_file_extents = parse_hfs_extents(&vh[208..272], block_size);

    // Catalog File ForkData sits at offset 272 (logical_size at +272, 8 extents at +288).
    let mut warnings = Vec::new();
    let overflow_map = if !extents_file_extents.is_empty() && !cancel.is_cancelled() {
        parse_extents_overflow_btree(
            reader,
            &extents_file_extents,
            extents_logical_size,
            block_size,
            cancel,
            &mut warnings,
        )
    } else {
        HashMap::new()
    };

    let mut dir_nodes = vec![DirNodeInput {
        id: u64::from(HFS_ROOT_FOLDER_ID),
        parent_id: u64::from(HFS_ROOT_FOLDER_ID),
        name: String::new(),
        is_root: true,
    }];
    let mut raw_files = Vec::new();

    let catalog_logical_size = u64::from_be_bytes(arr8(&vh, 272));
    let mut catalog_extents = parse_hfs_extents(&vh[288..352], block_size);
    let catalog_init_blocks: u64 = catalog_extents.iter().map(|e| e.length / block_size).sum();
    append_overflow_extents(
        &mut catalog_extents,
        catalog_init_blocks,
        block_size,
        overflow_map.get(&(HFS_CATALOG_FILE_ID, HFS_FORK_DATA)),
    );

    if !catalog_extents.is_empty() && !cancel.is_cancelled() {
        let mut hdr = [0u8; 120];
        let hdr_len = read_fork_bytes(reader, &catalog_extents, 0, &mut hdr).unwrap_or(0);
        if hdr_len >= 44 {
            let node_kind = hdr[8] as i8;
            if node_kind != 1 {
                warnings.push(
                    "HFS+ Catalog B-tree header node not in expected state; falling back to unused-space carving."
                        .to_string(),
                );
            } else {
                let first_leaf_node = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
                let node_size = usize::from(u16::from_be_bytes([hdr[32], hdr[33]]));
                let total_nodes = u32::from_be_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);

                if node_size < 512 || !node_size.is_power_of_two() || node_size > 65536 {
                    warnings.push(format!(
                        "HFS+ Catalog B-tree has unsupported nodeSize {node_size}; skipping B-tree walk."
                    ));
                } else {
                    let max_nodes_from_fork = if catalog_logical_size > 0 {
                        u32::try_from(catalog_logical_size / node_size as u64).unwrap_or(u32::MAX)
                    } else {
                        u32::MAX
                    };
                    let node_limit = if total_nodes > 0 {
                        total_nodes.min(max_nodes_from_fork)
                    } else {
                        max_nodes_from_fork
                    };

                    if first_leaf_node != 0 && first_leaf_node < node_limit {
                        traverse_catalog_leaves(
                            reader,
                            &catalog_extents,
                            block_size,
                            node_size,
                            first_leaf_node,
                            node_limit,
                            cancel,
                            &mut dir_nodes,
                            &mut raw_files,
                            &mut warnings,
                        );
                    }
                }
            }
        }
    }

    let dir_paths = resolve_parent_paths(&dir_nodes);
    let mut dir_lookup: HashMap<u64, String> = HashMap::with_capacity(dir_paths.len());
    for (id, path) in dir_paths {
        dir_lookup.insert(id, path);
    }

    let kind_label = if is_hfsx {
        "HFSX Catalog File"
    } else {
        "HFS+ Catalog File"
    };

    let mut candidates = Vec::with_capacity(raw_files.len());
    for mut file in raw_files {
        append_overflow_extents(
            &mut file.extents,
            file.initial_blocks,
            block_size,
            overflow_map.get(&(file.file_id, HFS_FORK_DATA)),
        );
        clamp_extents_to_size(&mut file.extents, file.logical_size);
        if file.extents.is_empty() {
            continue;
        }

        let orig_name = if file.name.is_empty() {
            format!("hfs_file_{}.bin", file.file_id)
        } else {
            file.name
        };
        let safe_leaf = portable_name(&orig_name);
        let (category, ext) = classify_filename(&safe_leaf);

        let virtual_path = if file.parent_id == HFS_ROOT_FOLDER_ID {
            Some(format!("<Deleted Root>/{safe_leaf}"))
        } else if let Some(parent_path) = dir_lookup.get(&u64::from(file.parent_id)) {
            Some(format!("{parent_path}/{safe_leaf}"))
        } else {
            Some(format!("[Orphaned Files]/{safe_leaf}"))
        };

        let offset = file.extents.first().map_or(0, |e| e.offset);
        let id = *next_candidate_id;
        *next_candidate_id += 1;

        candidates.push(RecoveryCandidate {
            id,
            tier: RecoveryTier::FilesystemMetadata,
            kind: kind_label.to_string(),
            category,
            extension: if ext.is_empty() {
                "bin".to_string()
            } else {
                ext
            },
            original_name: Some(orig_name),
            virtual_path,
            offset,
            extents: file.extents,
            size_bytes: file.logical_size,
            validation: ValidationLevel::Heuristic,
            recoverability: Recoverability::Unverified,
            timestamps: file.timestamps,
            resident_data: None,
        });
    }

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::HfsPlus,
        free_map,
        candidates,
        dir_nodes,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn traverse_catalog_leaves(
    reader: &dyn ReadAt,
    catalog_extents: &[Extent],
    block_size: u64,
    node_size: usize,
    first_leaf_node: u32,
    node_limit: u32,
    cancel: &CancellationToken,
    dir_nodes: &mut Vec<DirNodeInput>,
    raw_files: &mut Vec<RawHfsFile>,
    warnings: &mut Vec<String>,
) {
    let mut visited = HashSet::new();
    let mut node_buf = vec![0u8; node_size];
    let mut cur_node = first_leaf_node;

    while cur_node != 0 && cur_node < node_limit && !cancel.is_cancelled() {
        if visited.len() >= MAX_HFS_CATALOG_NODES {
            warnings.push(format!(
                "HFS+ Catalog B-tree traversal hit safety cap of {MAX_HFS_CATALOG_NODES} nodes."
            ));
            break;
        }
        if !visited.insert(cur_node) {
            warnings.push("HFS+ Catalog B-tree leaf chain cycle detected; stopping.".to_string());
            break;
        }

        let logical_off = u64::from(cur_node).saturating_mul(node_size as u64);
        let got = match read_fork_bytes(reader, catalog_extents, logical_off, &mut node_buf) {
            Ok(n) => n,
            Err(_) => break,
        };
        if got < node_size {
            break;
        }

        let f_link = u32::from_be_bytes([node_buf[0], node_buf[1], node_buf[2], node_buf[3]]);
        let kind = node_buf[8] as i8;
        let num_records = usize::from(u16::from_be_bytes([node_buf[10], node_buf[11]]));

        if kind == -1 && num_records > 0 {
            parse_catalog_leaf_node(&node_buf, num_records, block_size, dir_nodes, raw_files);
        }

        cur_node = f_link;
    }
}

fn parse_catalog_leaf_node(
    node: &[u8],
    num_records: usize,
    block_size: u64,
    dir_nodes: &mut Vec<DirNodeInput>,
    raw_files: &mut Vec<RawHfsFile>,
) {
    let node_size = node.len();
    let max_possible_records = (node_size.saturating_sub(14)) / 2;
    let count = num_records.min(max_possible_records);
    let offset_table_floor = node_size.saturating_sub((count + 1) * 2);

    for idx in 0..count {
        let slot_pos = node_size - (idx + 1) * 2;
        if slot_pos + 2 > node_size {
            break;
        }
        let rec_off = usize::from(u16::from_be_bytes([node[slot_pos], node[slot_pos + 1]]));

        let next_slot_pos = node_size - (idx + 2) * 2;
        let rec_end = if next_slot_pos >= offset_table_floor && next_slot_pos + 2 <= node_size {
            let next_off = usize::from(u16::from_be_bytes([
                node[next_slot_pos],
                node[next_slot_pos + 1],
            ]));
            if next_off > rec_off && next_off <= offset_table_floor {
                next_off
            } else {
                offset_table_floor
            }
        } else {
            offset_table_floor
        };

        if rec_off < 14 || rec_off >= rec_end || rec_end > node_size {
            continue;
        }

        let rec = &node[rec_off..rec_end];
        if rec.len() < 10 {
            continue;
        }
        let key_len = usize::from(u16::from_be_bytes([rec[0], rec[1]]));
        if key_len < 6 || 2 + key_len + 2 > rec.len() {
            continue;
        }

        let parent_id = u32::from_be_bytes([rec[2], rec[3], rec[4], rec[5]]);
        let name_chars = usize::from(u16::from_be_bytes([rec[6], rec[7]]));
        let name_bytes = name_chars.saturating_mul(2);
        let name = if 8 + name_bytes <= 2 + key_len {
            decode_utf16_be(&rec[8..8 + name_bytes])
        } else {
            String::new()
        };

        // HFS+ catalog data immediately follows the 2-byte keyLength + key_len bytes
        // (aligned to 2 bytes if an odd key length is encountered).
        let mut data_off = 2 + key_len;
        if !data_off.is_multiple_of(2) && data_off + 1 < rec.len() {
            data_off += 1;
        }
        if data_off + 2 > rec.len() {
            continue;
        }
        let data = &rec[data_off..];
        let record_type = u16::from_be_bytes([data[0], data[1]]);

        match record_type {
            HFS_RECORD_FOLDER => {
                if data.len() < 12 {
                    continue;
                }
                let folder_id = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
                if folder_id == 0 {
                    continue;
                }
                if folder_id == HFS_ROOT_FOLDER_ID {
                    continue;
                }
                dir_nodes.push(DirNodeInput {
                    id: u64::from(folder_id),
                    parent_id: u64::from(parent_id),
                    name,
                    is_root: false,
                });
            }
            HFS_RECORD_FILE => {
                if data.len() < 168 {
                    continue;
                }
                let file_id = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
                let created = parse_mac_timestamp(u32::from_be_bytes([
                    data[12], data[13], data[14], data[15],
                ]));
                let modified = parse_mac_timestamp(u32::from_be_bytes([
                    data[16], data[17], data[18], data[19],
                ]));
                let mft_changed = parse_mac_timestamp(u32::from_be_bytes([
                    data[20], data[21], data[22], data[23],
                ]));
                let accessed = parse_mac_timestamp(u32::from_be_bytes([
                    data[24], data[25], data[26], data[27],
                ]));

                let logical_size = u64::from_be_bytes(arr8(data, 88));
                if logical_size == 0 {
                    continue;
                }

                let extents = parse_hfs_extents(&data[104..168], block_size);
                if extents.is_empty() {
                    continue;
                }
                let initial_blocks = extents.iter().map(|e| e.length / block_size).sum();

                raw_files.push(RawHfsFile {
                    file_id,
                    parent_id,
                    name,
                    logical_size,
                    initial_blocks,
                    extents,
                    timestamps: RecoveryTimestamps {
                        created,
                        modified,
                        accessed,
                        mft_changed,
                    },
                });
            }
            _ => {}
        }
    }
}

fn read_fork_bytes(
    reader: &dyn ReadAt,
    extents: &[Extent],
    fork_offset: u64,
    out: &mut [u8],
) -> Result<usize, RecoveryError> {
    let mut copied = 0usize;
    let mut cur_logical = 0u64;
    let target_end = fork_offset.saturating_add(out.len() as u64);

    for ext in extents {
        let ext_end = cur_logical.saturating_add(ext.length);
        if ext_end <= fork_offset {
            cur_logical = ext_end;
            continue;
        }
        if cur_logical >= target_end {
            break;
        }
        let overlap_start = fork_offset.max(cur_logical);
        let overlap_end = target_end.min(ext_end);
        let len = usize::try_from(overlap_end - overlap_start).unwrap_or(0);
        if len == 0 {
            cur_logical = ext_end;
            continue;
        }
        let phys_off = ext.offset.saturating_add(overlap_start - cur_logical);
        let got = reader.read_exact_or_eof(phys_off, &mut out[copied..copied + len])?;
        copied += got;
        if got < len {
            break;
        }
        cur_logical = ext_end;
    }

    Ok(copied)
}

fn decode_utf16_be(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn parse_mac_timestamp(mac_secs: u32) -> Option<DateTime<Utc>> {
    if mac_secs == 0 {
        return None;
    }
    let unix_secs = i64::from(mac_secs).checked_sub(HFS_MAC_EPOCH_OFFSET_SECS)?;
    DateTime::from_timestamp(unix_secs, 0)
}

fn parse_hfs_extents(raw_64: &[u8], block_size: u64) -> Vec<Extent> {
    let mut out = Vec::new();
    for chunk in raw_64.as_chunks::<8>().0 {
        let start_blk = u64::from(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        let blk_count = u64::from(u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]));
        if blk_count == 0 {
            continue;
        }
        out.push(Extent {
            offset: start_blk.saturating_mul(block_size),
            length: blk_count.saturating_mul(block_size),
        });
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

type OverflowExtentMap = HashMap<(u32, u8), Vec<(u32, Vec<Extent>)>>;

fn append_overflow_extents(
    extents: &mut Vec<Extent>,
    initial_blocks: u64,
    block_size: u64,
    overflow_records: Option<&Vec<(u32, Vec<Extent>)>>,
) {
    let Some(records) = overflow_records else {
        return;
    };
    let mut cur_block = initial_blocks;
    for (start_block, chunk_extents) in records {
        if u64::from(*start_block) == cur_block {
            for ext in chunk_extents {
                cur_block = cur_block.saturating_add(ext.length / block_size);
                extents.push(*ext);
            }
        }
    }
}

fn parse_extents_overflow_btree(
    reader: &dyn ReadAt,
    extents_file_extents: &[Extent],
    extents_logical_size: u64,
    block_size: u64,
    cancel: &CancellationToken,
    warnings: &mut Vec<String>,
) -> OverflowExtentMap {
    let mut map: OverflowExtentMap = HashMap::new();
    let mut hdr = [0u8; 120];
    let hdr_len = read_fork_bytes(reader, extents_file_extents, 0, &mut hdr).unwrap_or(0);
    if hdr_len < 44 {
        return map;
    }

    let node_kind = hdr[8] as i8;
    if node_kind != 1 {
        return map;
    }
    let first_leaf_node = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let node_size = usize::from(u16::from_be_bytes([hdr[32], hdr[33]]));
    let total_nodes = u32::from_be_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);

    if node_size < 512 || !node_size.is_power_of_two() || node_size > 65536 {
        warnings.push(format!(
            "HFS+ Extents Overflow B-tree has unsupported nodeSize {node_size}; skipping overflow extents."
        ));
        return map;
    }

    let max_nodes_from_fork = if extents_logical_size > 0 {
        u32::try_from(extents_logical_size / node_size as u64).unwrap_or(u32::MAX)
    } else {
        u32::MAX
    };
    let node_limit = if total_nodes > 0 {
        total_nodes.min(max_nodes_from_fork)
    } else {
        max_nodes_from_fork
    };

    if first_leaf_node == 0 || first_leaf_node >= node_limit {
        return map;
    }

    let mut visited = HashSet::new();
    let mut node_buf = vec![0u8; node_size];
    let mut cur_node = first_leaf_node;
    let mut total_records = 0usize;

    while cur_node != 0 && cur_node < node_limit && !cancel.is_cancelled() {
        if visited.len() >= MAX_HFS_CATALOG_NODES {
            warnings.push(format!(
                "HFS+ Extents Overflow B-tree traversal hit safety cap of {MAX_HFS_CATALOG_NODES} nodes."
            ));
            break;
        }
        if !visited.insert(cur_node) {
            warnings.push(
                "HFS+ Extents Overflow B-tree leaf chain cycle detected; stopping.".to_string(),
            );
            break;
        }

        let logical_off = u64::from(cur_node).saturating_mul(node_size as u64);
        let got = match read_fork_bytes(reader, extents_file_extents, logical_off, &mut node_buf) {
            Ok(n) => n,
            Err(_) => break,
        };
        if got < node_size {
            break;
        }

        let f_link = u32::from_be_bytes([node_buf[0], node_buf[1], node_buf[2], node_buf[3]]);
        let kind = node_buf[8] as i8;
        let num_records = usize::from(u16::from_be_bytes([node_buf[10], node_buf[11]]));
        if kind == -1 && num_records > 0 {
            total_records += parse_extents_leaf_node(
                &node_buf,
                num_records,
                block_size,
                &mut map,
                MAX_HFS_EXTENTS_RECORDS.saturating_sub(total_records),
            );
            if total_records >= MAX_HFS_EXTENTS_RECORDS {
                break;
            }
        }
        cur_node = f_link;
    }

    for records in map.values_mut() {
        records.sort_by_key(|(start_blk, _)| *start_blk);
    }
    map
}

fn parse_extents_leaf_node(
    node: &[u8],
    num_records: usize,
    block_size: u64,
    out: &mut OverflowExtentMap,
    remaining_budget: usize,
) -> usize {
    let node_size = node.len();
    let max_possible_records = (node_size.saturating_sub(14)) / 2;
    let count = num_records.min(max_possible_records);
    let offset_table_floor = node_size.saturating_sub((count + 1) * 2);
    let mut parsed = 0usize;

    for idx in 0..count {
        if parsed >= remaining_budget {
            break;
        }
        let slot_pos = node_size - (idx + 1) * 2;
        if slot_pos + 2 > node_size {
            break;
        }
        let rec_off = usize::from(u16::from_be_bytes([node[slot_pos], node[slot_pos + 1]]));
        let next_slot_pos = node_size - (idx + 2) * 2;
        let rec_end = if next_slot_pos >= offset_table_floor && next_slot_pos + 2 <= node_size {
            let next_off = usize::from(u16::from_be_bytes([
                node[next_slot_pos],
                node[next_slot_pos + 1],
            ]));
            if next_off > rec_off && next_off <= offset_table_floor {
                next_off
            } else {
                offset_table_floor
            }
        } else {
            offset_table_floor
        };

        if rec_off < 14 || rec_off >= rec_end || rec_end > node_size {
            continue;
        }

        let rec = &node[rec_off..rec_end];
        if rec.len() < 12 {
            continue;
        }
        let key_len = usize::from(u16::from_be_bytes([rec[0], rec[1]]));
        if key_len < 10 || 2 + key_len > rec.len() {
            continue;
        }

        let fork_type = rec[2];
        let file_id = u32::from_be_bytes([rec[4], rec[5], rec[6], rec[7]]);
        let start_block = u32::from_be_bytes([rec[8], rec[9], rec[10], rec[11]]);

        let mut data_off = 2 + key_len;
        if !data_off.is_multiple_of(2) && data_off + 1 < rec.len() {
            data_off += 1;
        }
        if data_off + 64 > rec.len() {
            continue;
        }
        let extents = parse_hfs_extents(&rec[data_off..data_off + 64], block_size);
        if extents.is_empty() {
            continue;
        }
        out.entry((file_id, fork_type))
            .or_default()
            .push((start_block, extents));
        parsed += 1;
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_engine::MemorySource;

    fn write_btree_header_node(buf: &mut [u8], node_off: usize, node_size: usize, first_leaf: u32) {
        buf[node_off + 8] = 1; // kBTHeaderNode
        buf[node_off + 10..node_off + 12].copy_from_slice(&3u16.to_be_bytes());
        buf[node_off + 24..node_off + 28].copy_from_slice(&first_leaf.to_be_bytes());
        buf[node_off + 32..node_off + 34].copy_from_slice(&(node_size as u16).to_be_bytes());
        buf[node_off + 36..node_off + 40].copy_from_slice(&2u32.to_be_bytes());
    }

    fn write_btree_leaf_records(
        buf: &mut [u8],
        node_off: usize,
        node_size: usize,
        recs: &[Vec<u8>],
    ) {
        buf[node_off + 8] = 0xFF; // kBTLeafNode (-1)
        buf[node_off + 10..node_off + 12].copy_from_slice(&(recs.len() as u16).to_be_bytes());

        let mut cur = 14usize;
        let mut offsets = Vec::with_capacity(recs.len() + 1);
        for rec in recs {
            offsets.push(cur as u16);
            buf[node_off + cur..node_off + cur + rec.len()].copy_from_slice(rec);
            cur += rec.len();
        }
        offsets.push(cur as u16);
        for (i, off) in offsets.into_iter().enumerate() {
            let slot = node_off + node_size - (i + 1) * 2;
            buf[slot..slot + 2].copy_from_slice(&off.to_be_bytes());
        }
    }

    #[test]
    fn hfs_recovers_fragmented_file_beyond_eight_extents_via_extents_overflow() {
        let block_size = 4096usize;
        let total_blocks = 64usize;
        let mut img = vec![0u8; block_size * total_blocks];

        // Volume Header at byte 1024
        let vh = 1024usize;
        img[vh..vh + 2].copy_from_slice(b"H+");
        img[vh + 40..vh + 44].copy_from_slice(&(block_size as u32).to_be_bytes());
        img[vh + 44..vh + 48].copy_from_slice(&(total_blocks as u32).to_be_bytes());

        // Extents Overflow B-tree at blocks 2..4 (2 nodes of 4096 bytes)
        img[vh + 192..vh + 200].copy_from_slice(&((2 * block_size) as u64).to_be_bytes());
        img[vh + 208..vh + 212].copy_from_slice(&2u32.to_be_bytes());
        img[vh + 212..vh + 216].copy_from_slice(&2u32.to_be_bytes());

        // Catalog B-tree at blocks 4..6 (2 nodes of 4096 bytes)
        img[vh + 272..vh + 280].copy_from_slice(&((2 * block_size) as u64).to_be_bytes());
        img[vh + 288..vh + 292].copy_from_slice(&4u32.to_be_bytes());
        img[vh + 292..vh + 296].copy_from_slice(&2u32.to_be_bytes());

        // File CNID 42 has 10 non-contiguous 1-block fragments (logical size = 10 * 4096 - 100)
        let frag_blocks: [u32; 10] = [10, 12, 14, 16, 18, 20, 22, 24, 26, 28];
        let logical_size = (10 * block_size - 100) as u64;
        for (idx, &blk) in frag_blocks.iter().enumerate() {
            let start = blk as usize * block_size;
            img[start..start + block_size].fill(u8::try_from(0xA0 + idx).unwrap());
        }

        // Catalog leaf record for CNID 42 with first 8 extents
        let name_utf16: Vec<u8> = "frag.bin"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let key_len = 6 + name_utf16.len();
        let mut cat_rec = Vec::new();
        cat_rec.extend_from_slice(&(key_len as u16).to_be_bytes());
        cat_rec.extend_from_slice(&HFS_ROOT_FOLDER_ID.to_be_bytes());
        cat_rec.extend_from_slice(&("frag.bin".encode_utf16().count() as u16).to_be_bytes());
        cat_rec.extend_from_slice(&name_utf16);
        let mut data = vec![0u8; 168];
        data[0..2].copy_from_slice(&HFS_RECORD_FILE.to_be_bytes());
        data[8..12].copy_from_slice(&42u32.to_be_bytes());
        data[88..96].copy_from_slice(&logical_size.to_be_bytes());
        for (i, &blk) in frag_blocks[0..8].iter().enumerate() {
            let off = 104 + i * 8;
            data[off..off + 4].copy_from_slice(&blk.to_be_bytes());
            data[off + 4..off + 8].copy_from_slice(&1u32.to_be_bytes());
        }
        cat_rec.extend_from_slice(&data);

        write_btree_header_node(&mut img, 4 * block_size, block_size, 1);
        write_btree_leaf_records(&mut img, 5 * block_size, block_size, &[cat_rec]);

        // Extents Overflow leaf record for (fileID=42, fork=0, startBlock=8) -> blocks 26, 28
        let mut ov_rec = Vec::new();
        ov_rec.extend_from_slice(&10u16.to_be_bytes()); // keyLength = 10
        ov_rec.push(HFS_FORK_DATA);
        ov_rec.push(0); // pad
        ov_rec.extend_from_slice(&42u32.to_be_bytes());
        ov_rec.extend_from_slice(&8u32.to_be_bytes());
        let mut ov_extents = vec![0u8; 64];
        for (i, &blk) in frag_blocks[8..10].iter().enumerate() {
            let off = i * 8;
            ov_extents[off..off + 4].copy_from_slice(&blk.to_be_bytes());
            ov_extents[off + 4..off + 8].copy_from_slice(&1u32.to_be_bytes());
        }
        ov_rec.extend_from_slice(&ov_extents);

        write_btree_header_node(&mut img, 2 * block_size, block_size, 1);
        write_btree_leaf_records(&mut img, 3 * block_size, block_size, &[ov_rec]);

        let reader = MemorySource::new(img);
        let mut next_id = 1;
        let scan =
            scan_hfs(&reader, &mut next_id, &CancellationToken::new()).expect("scan_hfs succeeds");
        assert_eq!(scan.candidates.len(), 1);
        let cand = &scan.candidates[0];
        assert_eq!(cand.size_bytes, logical_size);
        assert_eq!(cand.extents.len(), 10);
        assert_eq!(cand.extents[8].offset, 26 * block_size as u64);
        assert_eq!(cand.extents[9].offset, 28 * block_size as u64);
        assert_eq!(cand.extents[9].length, (block_size - 100) as u64);
    }
}
