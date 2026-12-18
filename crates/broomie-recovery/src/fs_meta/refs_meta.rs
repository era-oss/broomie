//! Read-only Microsoft ReFS v3.x (`ReFS\0\0\0\0`) metadata parser.
//!
//! Performs strictly `O_RDONLY` discovery across VBR -> Superblock (`SUPB`) -> active & historical
//! Checkpoints (`CHKP`) -> Object Table & Directory/File `MSB+` B+trees -> intact & deleted file
//! extent extraction and free-space allocator mapping.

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

const REFS_VBR_MAGIC: &[u8; 8] = b"ReFS\0\0\0\0";
const REFS_SUPB_MAGIC: &[u8; 4] = b"SUPB";
const REFS_CHKP_MAGIC: &[u8; 4] = b"CHKP";
const REFS_MSBP_MAGIC: &[u8; 4] = b"MSB+";

const REFS_PRIMARY_SUPB_CLUSTER: u64 = 0x1E; // Cluster 30 per ReFS v3.x specification.
const REFS_TABLE_OBJECT: u64 = 0x0002;
const REFS_TABLE_ALLOCATOR_FREE: u64 = 0x000D;

const REFS_ROW_FLAG_DELETED: u16 = 0x0004;
const REFS_REC_DIR_ENTRY: u16 = 0x0030;
const REFS_REC_FILE_ENTRY: u16 = 0x0031;
const REFS_REC_SUBDIR_ENTRY: u16 = 0x0032;
const REFS_REC_FREE_RUN: u16 = 0x0040;

const REFS_ATTR_DIRECTORY: u32 = 0x0000_0010;
const REFS_ATTR_DELETED: u32 = 0x8000_0000;

const MAX_REFS_BTREE_NODES: usize = 100_000;
const MAX_REFS_ROWS_PER_PAGE: usize = 4_096;
const MAX_REFS_EXTENTS_PER_FILE: usize = 16_384;
const MAX_REFS_FILES: usize = 500_000;

/// Parsed ReFS v3.x Volume Boot Record geometry.
#[derive(Debug, Clone)]
pub struct RefsVbr {
    /// Bytes per sector (typically 512 or 4096).
    pub bytes_per_sector: u64,
    /// Sectors per cluster (typically 8 or 16 -> 4 KiB or 64 KiB clusters).
    pub sectors_per_cluster: u64,
    /// Cluster size in bytes.
    pub cluster_size: u64,
    /// Total sectors on volume.
    pub total_sectors: u64,
    /// ReFS major version (e.g. `3`).
    pub major_version: u8,
    /// ReFS minor version (e.g. `4`, `7`, `9`).
    pub minor_version: u8,
}

#[derive(Debug, Clone)]
struct RefsSuperblock {
    primary_chkp_lcn: u64,
    secondary_chkp_lcn: u64,
    metadata_page_size: usize,
}

#[derive(Debug, Clone)]
struct RefsCheckpoint {
    virtual_clock: u64,
    tables: Vec<(u64, u64)>, // (table_id, root_lcn)
}

#[derive(Debug, Clone)]
struct RefsFileRecord {
    object_id: u64,
    parent_id: u64,
    name: String,
    size_bytes: u64,
    extents: Vec<Extent>,
    timestamps: RecoveryTimestamps,
    is_deleted: bool,
    is_directory: bool,
    checkpoint_clock: u64,
}

/// Parses the ReFS Volume Boot Record at offset 0.
pub fn parse_refs_vbr(reader: &dyn ReadAt) -> Result<RefsVbr, RecoveryError> {
    let mut buf = [0u8; 512];
    let n = reader.read_exact_or_eof(0, &mut buf)?;
    if n < 64 || &buf[3..11] != REFS_VBR_MAGIC {
        return Err(RecoveryError::InvalidFormat(
            "invalid ReFS VBR signature".to_string(),
        ));
    }

    let total_sectors = le_u64(&buf, 24);
    let bytes_per_sector = u64::from(le_u32(&buf, 32));
    let sectors_per_cluster = u64::from(le_u32(&buf, 36));
    let major_version = buf[40];
    let minor_version = buf[41];

    if !bytes_per_sector.is_power_of_two()
        || !(512..=65536).contains(&bytes_per_sector)
        || !sectors_per_cluster.is_power_of_two()
        || !(1..=1024).contains(&sectors_per_cluster)
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid ReFS VBR geometry (bps={bytes_per_sector}, spc={sectors_per_cluster})"
        )));
    }

    let cluster_size = bytes_per_sector.saturating_mul(sectors_per_cluster);
    if !(512..=65536).contains(&cluster_size) {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported ReFS cluster size {cluster_size}"
        )));
    }

    Ok(RefsVbr {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        total_sectors,
        major_version,
        minor_version,
    })
}

/// Scans a ReFS v3.x volume strictly read-only, walking VBR -> Superblock -> active & historical
/// Checkpoints -> Object Table & Directory/File `MSB+` B+trees.
pub fn scan_refs(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let mut warnings = Vec::new();

    let vbr = match parse_refs_vbr(reader) {
        Ok(v) => v,
        Err(err) => {
            warnings.push(format!(
                "ReFS VBR incomplete or damaged ({err}); metadata walk skipped."
            ));
            return Ok(FsMetadataScan {
                filesystem: FilesystemKind::Refs,
                free_map: None,
                candidates: Vec::new(),
                dir_nodes: Vec::new(),
                warnings,
            });
        }
    };

    if vbr.major_version < 3 {
        warnings.push(format!(
            "ReFS v{}.{} detected; parser targets ReFS v3.x structures and will attempt best-effort recovery.",
            vbr.major_version, vbr.minor_version
        ));
    }

    let Some(sb) = find_refs_superblock(reader, &vbr, source_len) else {
        warnings.push(
            "ReFS Superblock (SUPB) not found at primary or backup cluster locations.".to_string(),
        );
        return Ok(FsMetadataScan {
            filesystem: FilesystemKind::Refs,
            free_map: None,
            candidates: Vec::new(),
            dir_nodes: Vec::new(),
            warnings,
        });
    };

    // Load both primary and secondary checkpoints (active = higher virtual_clock, historical = lower).
    let mut checkpoints = Vec::new();
    for lcn in [sb.primary_chkp_lcn, sb.secondary_chkp_lcn] {
        if lcn == 0 {
            continue;
        }
        if let Some(chkp) = read_refs_checkpoint(reader, &vbr, &sb, lcn, source_len)
            && !checkpoints
                .iter()
                .any(|c: &RefsCheckpoint| c.virtual_clock == chkp.virtual_clock)
        {
            checkpoints.push(chkp);
        }
    }
    checkpoints.sort_by_key(|c| std::cmp::Reverse(c.virtual_clock));

    if checkpoints.is_empty() {
        warnings.push("ReFS Checkpoint (CHKP) could not be parsed.".to_string());
        return Ok(FsMetadataScan {
            filesystem: FilesystemKind::Refs,
            free_map: None,
            candidates: Vec::new(),
            dir_nodes: Vec::new(),
            warnings,
        });
    }

    let mut free_ranges: Vec<Extent> = Vec::new();
    let mut records: Vec<RefsFileRecord> = Vec::new();
    let mut seen_record_keys: HashSet<(u64, String, u64)> = HashSet::new();

    for (chkp_idx, chkp) in checkpoints.iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        let is_historical_chkp = chkp_idx > 0;
        let mut dir_table_roots: Vec<(u64, u64)> = Vec::new(); // (table_obj_id, root_lcn)

        for &(table_id, root_lcn) in &chkp.tables {
            if cancel.is_cancelled() || root_lcn == 0 {
                continue;
            }
            match table_id {
                REFS_TABLE_OBJECT => {
                    walk_refs_object_table(
                        reader,
                        &vbr,
                        &sb,
                        root_lcn,
                        source_len,
                        cancel,
                        &mut dir_table_roots,
                    );
                }
                REFS_TABLE_ALLOCATOR_FREE if !is_historical_chkp => {
                    walk_refs_free_allocator(
                        reader,
                        &vbr,
                        &sb,
                        root_lcn,
                        source_len,
                        cancel,
                        &mut free_ranges,
                    );
                }
                other if other >= 0x0500 => {
                    dir_table_roots.push((other, root_lcn));
                }
                _ => {}
            }
        }

        let mut walked_roots = HashSet::new();
        for (dir_obj_id, root_lcn) in dir_table_roots {
            if cancel.is_cancelled() || !walked_roots.insert(root_lcn) {
                continue;
            }
            walk_refs_dir_table(
                reader,
                &vbr,
                &sb,
                dir_obj_id,
                root_lcn,
                chkp.virtual_clock,
                is_historical_chkp,
                source_len,
                cancel,
                &mut seen_record_keys,
                &mut records,
            );
        }
    }

    // Build virtual directory tree and RecoveryCandidates deterministically.
    let root_id: u64 = 0x0600;
    let mut dir_nodes = vec![DirNodeInput {
        id: root_id,
        parent_id: root_id,
        name: String::new(),
        is_root: true,
    }];
    let mut seen_dirs = HashSet::from([root_id]);

    records.sort_by(|a, b| {
        a.object_id
            .cmp(&b.object_id)
            .then_with(|| b.checkpoint_clock.cmp(&a.checkpoint_clock))
            .then_with(|| a.name.cmp(&b.name))
    });

    for rec in &records {
        if rec.is_directory && seen_dirs.insert(rec.object_id) {
            dir_nodes.push(DirNodeInput {
                id: rec.object_id,
                parent_id: if rec.parent_id == 0 {
                    root_id
                } else {
                    rec.parent_id
                },
                name: rec.name.clone(),
                is_root: false,
            });
        }
    }

    let dir_paths = resolve_parent_paths(&dir_nodes);
    let mut candidates = Vec::new();
    let mut seen_file_ids: HashMap<u64, bool> = HashMap::new();

    for rec in records {
        if rec.is_directory || candidates.len() >= MAX_REFS_FILES {
            continue;
        }
        // Keep the latest checkpoint's record per object_id (historical checkpoint only adds files
        // missing from the active checkpoint, i.e., deleted files!).
        if seen_file_ids.contains_key(&rec.object_id) {
            continue;
        }
        seen_file_ids.insert(rec.object_id, rec.is_deleted);

        let safe_leaf = portable_name(&rec.name);
        let (category, ext) = classify_filename(&safe_leaf);

        let virtual_path = if rec.parent_id == 0 || rec.parent_id == root_id {
            Some(format!("<Deleted Root>/{safe_leaf}"))
        } else if let Some(parent_path) = dir_paths.get(&rec.parent_id) {
            Some(format!("{parent_path}/{safe_leaf}"))
        } else {
            Some(format!("[Orphaned Files]/{safe_leaf}"))
        };

        let offset = rec
            .extents
            .iter()
            .find(|e| !e.is_sparse())
            .map_or(0, |e| e.offset);
        let id = *next_candidate_id;
        *next_candidate_id += 1;

        candidates.push(RecoveryCandidate {
            id,
            tier: RecoveryTier::FilesystemMetadata,
            kind: if rec.is_deleted {
                "ReFS Deleted File".to_string()
            } else {
                "ReFS Metadata File".to_string()
            },
            category,
            extension: if ext.is_empty() {
                "bin".to_string()
            } else {
                ext
            },
            original_name: Some(rec.name),
            virtual_path,
            offset,
            extents: rec.extents,
            size_bytes: rec.size_bytes,
            validation: ValidationLevel::Heuristic,
            recoverability: Recoverability::Unverified,
            timestamps: rec.timestamps,
            resident_data: None,
        });
    }

    let free_map = if free_ranges.is_empty() {
        None
    } else {
        free_ranges.sort_by_key(|e| e.offset);
        let mut coalesced: Vec<Extent> = Vec::with_capacity(free_ranges.len());
        for ext in free_ranges {
            if let Some(last) = coalesced.last_mut()
                && last.offset.saturating_add(last.length) >= ext.offset
            {
                let end = last
                    .offset
                    .saturating_add(last.length)
                    .max(ext.offset.saturating_add(ext.length));
                last.length = end.saturating_sub(last.offset);
            } else if coalesced.len() < MAX_FREE_RANGES {
                coalesced.push(ext);
            }
        }
        Some(FreeExtentMap {
            total_bytes: source_len,
            cluster_size: vbr.cluster_size,
            free_ranges: coalesced,
        })
    };

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::Refs,
        free_map,
        candidates,
        dir_nodes,
        warnings,
    })
}

fn find_refs_superblock(
    reader: &dyn ReadAt,
    vbr: &RefsVbr,
    source_len: u64,
) -> Option<RefsSuperblock> {
    let total_clusters = source_len / vbr.cluster_size;
    let mut probe_clusters = vec![REFS_PRIMARY_SUPB_CLUSTER, 1];
    if total_clusters > 3 {
        probe_clusters.push(total_clusters - 1);
        probe_clusters.push(total_clusters - 2);
    }

    let mut buf = vec![0u8; vbr.cluster_size.max(4096) as usize];
    for lcn in probe_clusters {
        let off = lcn.saturating_mul(vbr.cluster_size);
        if off.saturating_add(96) > source_len {
            continue;
        }
        let got = reader.read_exact_or_eof(off, &mut buf).unwrap_or(0);
        if got < 88 || &buf[0..4] != REFS_SUPB_MAGIC {
            continue;
        }
        let primary_chkp_lcn = le_u64(&buf, 64);
        let secondary_chkp_lcn = le_u64(&buf, 72);
        let raw_page_sz = le_u32(&buf, 80) as usize;
        let metadata_page_size =
            if raw_page_sz.is_power_of_two() && (4096..=65536).contains(&raw_page_sz) {
                raw_page_sz
            } else {
                (vbr.cluster_size as usize).clamp(4096, 65536)
            };
        if primary_chkp_lcn > 0 || secondary_chkp_lcn > 0 {
            return Some(RefsSuperblock {
                primary_chkp_lcn,
                secondary_chkp_lcn,
                metadata_page_size,
            });
        }
    }
    None
}

fn read_refs_checkpoint(
    reader: &dyn ReadAt,
    vbr: &RefsVbr,
    sb: &RefsSuperblock,
    lcn: u64,
    source_len: u64,
) -> Option<RefsCheckpoint> {
    let off = lcn.checked_mul(vbr.cluster_size)?;
    if off.saturating_add(96) > source_len {
        return None;
    }
    let mut buf = vec![0u8; sb.metadata_page_size];
    let got = reader.read_exact_or_eof(off, &mut buf).ok()?;
    if got < 88 || &buf[0..4] != REFS_CHKP_MAGIC {
        return None;
    }
    let header_clock = le_u64(&buf, 8);
    let body_clock = le_u64(&buf, 64);
    let virtual_clock = body_clock.max(header_clock);
    let num_tables = (le_u32(&buf, 80) as usize).min(256);

    let mut tables = Vec::with_capacity(num_tables);
    let mut pos = 88usize;
    for _ in 0..num_tables {
        if pos + 16 > got {
            break;
        }
        let table_id = le_u64(&buf, pos);
        let root_lcn = le_u64(&buf, pos + 8);
        pos += 16;
        if root_lcn > 0 {
            tables.push((table_id, root_lcn));
        }
    }

    Some(RefsCheckpoint {
        virtual_clock,
        tables,
    })
}

struct MsbpRow<'a> {
    flags: u16,
    record_type: u16,
    key: &'a [u8],
    value: &'a [u8],
}

fn iterate_msbp_rows(page: &[u8]) -> Option<(u8, u8, Vec<MsbpRow<'_>>)> {
    if page.len() < 80 || &page[0..4] != REFS_MSBP_MAGIC {
        return None;
    }
    let row_count = (le_u32(page, 52) as usize).min(MAX_REFS_ROWS_PER_PAGE);
    let height = page[56];
    let node_flags = page[57];
    let row_index_off = le_u32(page, 60) as usize;
    if row_index_off < 80 || row_index_off > page.len() {
        return None;
    }

    let mut rows = Vec::with_capacity(row_count);
    for i in 0..row_count {
        let ptr_off = row_index_off.saturating_add(i.saturating_mul(4));
        if ptr_off + 4 > page.len() {
            break;
        }
        let r_off = le_u32(page, ptr_off) as usize;
        if r_off < 80 || r_off + 16 > page.len() {
            continue;
        }
        let row_len = le_u32(page, r_off) as usize;
        if row_len < 16 || r_off.saturating_add(row_len) > page.len() {
            continue;
        }
        let row = &page[r_off..r_off + row_len];
        let key_off = usize::from(le_u16(row, 4));
        let key_len = usize::from(le_u16(row, 6));
        let flags = le_u16(row, 8);
        let val_off = usize::from(le_u16(row, 10));
        let val_len = usize::from(le_u16(row, 12));
        let record_type = le_u16(row, 14);

        if key_off.saturating_add(key_len) > row.len()
            || val_off.saturating_add(val_len) > row.len()
        {
            continue;
        }
        rows.push(MsbpRow {
            flags,
            record_type,
            key: &row[key_off..key_off + key_len],
            value: &row[val_off..val_off + val_len],
        });
    }

    Some((height, node_flags, rows))
}

fn walk_refs_object_table(
    reader: &dyn ReadAt,
    vbr: &RefsVbr,
    sb: &RefsSuperblock,
    root_lcn: u64,
    source_len: u64,
    cancel: &CancellationToken,
    out_tables: &mut Vec<(u64, u64)>,
) {
    let mut stack = vec![root_lcn];
    let mut visited = HashSet::new();
    let mut page = vec![0u8; sb.metadata_page_size];

    while let Some(lcn) = stack.pop() {
        if cancel.is_cancelled() || visited.len() >= MAX_REFS_BTREE_NODES {
            break;
        }
        if !visited.insert(lcn) {
            continue;
        }
        let Some(off) = lcn.checked_mul(vbr.cluster_size) else {
            continue;
        };
        if off >= source_len {
            continue;
        }
        let got = reader.read_exact_or_eof(off, &mut page).unwrap_or(0);
        let Some((height, _flags, rows)) = iterate_msbp_rows(&page[..got]) else {
            continue;
        };
        if height > 0 {
            for r in rows.into_iter().rev() {
                if r.value.len() >= 8 {
                    let child = le_u64(r.value, 0);
                    if child > 0 {
                        stack.push(child);
                    }
                }
            }
        } else {
            for r in rows {
                if r.key.len() >= 8 && r.value.len() >= 8 {
                    let obj_id = le_u64(r.key, 0);
                    let table_root_lcn = le_u64(r.value, 0);
                    if table_root_lcn > 0 {
                        out_tables.push((obj_id, table_root_lcn));
                    }
                }
            }
        }
    }
}

fn walk_refs_free_allocator(
    reader: &dyn ReadAt,
    vbr: &RefsVbr,
    sb: &RefsSuperblock,
    root_lcn: u64,
    source_len: u64,
    cancel: &CancellationToken,
    out_free: &mut Vec<Extent>,
) {
    let mut stack = vec![root_lcn];
    let mut visited = HashSet::new();
    let mut page = vec![0u8; sb.metadata_page_size];

    while let Some(lcn) = stack.pop() {
        if cancel.is_cancelled()
            || visited.len() >= MAX_REFS_BTREE_NODES
            || out_free.len() >= MAX_FREE_RANGES
        {
            break;
        }
        if !visited.insert(lcn) {
            continue;
        }
        let Some(off) = lcn.checked_mul(vbr.cluster_size) else {
            continue;
        };
        if off >= source_len {
            continue;
        }
        let got = reader.read_exact_or_eof(off, &mut page).unwrap_or(0);
        let Some((height, _flags, rows)) = iterate_msbp_rows(&page[..got]) else {
            continue;
        };
        if height > 0 {
            for r in rows.into_iter().rev() {
                if r.value.len() >= 8 {
                    let child = le_u64(r.value, 0);
                    if child > 0 {
                        stack.push(child);
                    }
                }
            }
        } else {
            for r in rows {
                if r.record_type == REFS_REC_FREE_RUN && r.value.len() >= 16 {
                    let start_lcn = le_u64(r.value, 0);
                    let count = le_u64(r.value, 8);
                    if count == 0 {
                        continue;
                    }
                    let byte_off = start_lcn.saturating_mul(vbr.cluster_size);
                    if byte_off >= source_len {
                        continue;
                    }
                    let byte_len = count
                        .saturating_mul(vbr.cluster_size)
                        .min(source_len - byte_off);
                    if byte_len > 0 {
                        out_free.push(Extent {
                            offset: byte_off,
                            length: byte_len,
                        });
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_refs_dir_table(
    reader: &dyn ReadAt,
    vbr: &RefsVbr,
    sb: &RefsSuperblock,
    dir_obj_id: u64,
    root_lcn: u64,
    checkpoint_clock: u64,
    is_historical_chkp: bool,
    source_len: u64,
    cancel: &CancellationToken,
    seen_keys: &mut HashSet<(u64, String, u64)>,
    out_records: &mut Vec<RefsFileRecord>,
) {
    let mut stack = vec![root_lcn];
    let mut visited = HashSet::new();
    let mut page = vec![0u8; sb.metadata_page_size];

    while let Some(lcn) = stack.pop() {
        if cancel.is_cancelled()
            || visited.len() >= MAX_REFS_BTREE_NODES
            || out_records.len() >= MAX_REFS_FILES
        {
            break;
        }
        if !visited.insert(lcn) {
            continue;
        }
        let Some(off) = lcn.checked_mul(vbr.cluster_size) else {
            continue;
        };
        if off >= source_len {
            continue;
        }
        let got = reader.read_exact_or_eof(off, &mut page).unwrap_or(0);
        let Some((height, node_flags, rows)) = iterate_msbp_rows(&page[..got]) else {
            continue;
        };

        if height > 0 {
            for r in rows.into_iter().rev() {
                if r.value.len() >= 8 {
                    let child = le_u64(r.value, 0);
                    if child > 0 {
                        stack.push(child);
                    }
                }
            }
            continue;
        }

        let node_is_deleted = (node_flags & 0x02) != 0;
        for r in rows {
            if !matches!(
                r.record_type,
                REFS_REC_DIR_ENTRY | REFS_REC_FILE_ENTRY | REFS_REC_SUBDIR_ENTRY
            ) {
                continue;
            }
            if r.key.len() < 4 || r.value.len() < 56 {
                continue;
            }
            let name = decode_utf16le(&r.key[2..]);
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }

            let object_id = le_u64(r.value, 0);
            let raw_parent = le_u64(r.value, 8);
            let parent_id = if raw_parent != 0 {
                raw_parent
            } else {
                dir_obj_id
            };
            let created = filetime_to_utc(le_u64(r.value, 16));
            let modified = filetime_to_utc(le_u64(r.value, 24));
            let accessed = filetime_to_utc(le_u64(r.value, 32));
            let file_size = le_u64(r.value, 40);
            let attrs = le_u32(r.value, 48);
            let extent_count = (le_u32(r.value, 52) as usize).min(MAX_REFS_EXTENTS_PER_FILE);

            let is_directory =
                r.record_type == REFS_REC_SUBDIR_ENTRY || (attrs & REFS_ATTR_DIRECTORY) != 0;
            let is_deleted = is_historical_chkp
                || node_is_deleted
                || (r.flags & REFS_ROW_FLAG_DELETED) != 0
                || (attrs & REFS_ATTR_DELETED) != 0;

            let mut extents = Vec::with_capacity(extent_count.min(64));
            let mut pos = 56usize;
            let mut remaining = file_size;
            for _ in 0..extent_count {
                if pos + 24 > r.value.len() {
                    break;
                }
                let _vcn = le_u64(r.value, pos);
                let ext_lcn = le_u64(r.value, pos + 8);
                let clusters = le_u64(r.value, pos + 16);
                pos += 24;
                if clusters == 0 {
                    continue;
                }
                let raw_len = clusters.saturating_mul(vbr.cluster_size);
                let clamped_len = if file_size > 0 {
                    raw_len.min(remaining)
                } else {
                    raw_len
                };
                if clamped_len == 0 {
                    continue;
                }
                if ext_lcn == u64::MAX {
                    extents.push(Extent::sparse(clamped_len));
                } else {
                    let byte_off = ext_lcn.saturating_mul(vbr.cluster_size);
                    if byte_off < source_len {
                        let avail = clamped_len.min(source_len - byte_off);
                        if avail > 0 {
                            extents.push(Extent {
                                offset: byte_off,
                                length: avail,
                            });
                        }
                    }
                }
                remaining = remaining.saturating_sub(clamped_len);
            }

            if !seen_keys.insert((object_id, name.clone(), checkpoint_clock)) {
                continue;
            }

            out_records.push(RefsFileRecord {
                object_id,
                parent_id,
                name,
                size_bytes: file_size,
                extents,
                timestamps: RecoveryTimestamps {
                    created,
                    modified,
                    accessed,
                    mft_changed: modified,
                },
                is_deleted,
                is_directory,
                checkpoint_clock,
            });
        }
    }
}

fn decode_utf16le(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len() / 2);
    for &pair in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(pair);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn filetime_to_utc(ft: u64) -> Option<DateTime<Utc>> {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    if ft == 0 {
        return None;
    }
    let total_secs = (ft / 10_000_000) as i64;
    let unix_secs = total_secs.checked_sub(EPOCH_DIFF_SECS)?;
    let nsec = ((ft % 10_000_000) * 100) as u32;
    DateTime::from_timestamp(unix_secs, nsec)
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
