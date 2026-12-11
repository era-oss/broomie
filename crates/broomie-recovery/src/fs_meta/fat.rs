//! FAT12 / FAT16 / FAT32 deleted-entry undelete, LFN checksum verification, cluster-chain
//! recovery, and FAT free-cluster allocation map builder.
//!
//! Adapted from `sudo-py-dev/reclaim` (`allocation/fat.rs`, `allocation/directory.rs`) under the
//! MIT License.

use std::collections::HashSet;

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use tokio_util::sync::CancellationToken;

use crate::fs_meta::dir_tree::DirNodeInput;
use crate::fs_meta::{
    FilesystemKind, FreeExtentMap, FsMetadataScan, MAX_FREE_RANGES, classify_filename,
    is_verifiable_cluster_ext, matches_expected_cluster_header, verify_continuation_cluster,
};
use crate::io_engine::ReadAt;
use crate::model::{
    Extent, Recoverability, RecoveryCandidate, RecoveryError, RecoveryTier, RecoveryTimestamps,
    ValidationLevel,
};
use crate::safety::portable_name;

const MAX_DEPTH: usize = 32;
const MAX_DIRECTORIES: usize = 20_000;
const MAX_DIRECTORY_BYTES: usize = 128 * 1024 * 1024;
const MAX_FILES: usize = 50_000;

struct FatBpb {
    kind: FilesystemKind,
    cluster_size: u64,
    fat_offset: u64,
    fat_bytes: u64,
    root_dir_offset: u64,
    root_dir_bytes: u64,
    root_cluster: u32,
    data_offset: u64,
    total_clusters: u32,
}

/// Scans a FAT12/16/32 filesystem for free clusters and deleted `0xE5` files with LFN recovery.
pub fn scan_fat(
    reader: &dyn ReadAt,
    kind: FilesystemKind,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let mut boot = [0u8; 512];
    let n = reader.read_exact_or_eof(0, &mut boot)?;
    if n < 512 || boot[510] != 0x55 || boot[511] != 0xAA {
        return Err(RecoveryError::InvalidFormat(
            "invalid FAT boot sector".to_string(),
        ));
    }

    let bpb = parse_bpb(&boot, kind, source_len)?;
    let fat_len_clamped = usize::try_from(bpb.fat_bytes.min(64 * 1024 * 1024)).unwrap_or(0);
    let mut fat = vec![0u8; fat_len_clamped];
    let fat_read = reader.read_exact_or_eof(bpb.fat_offset, &mut fat)?;
    fat.truncate(fat_read);

    let free_map = build_fat_free_map(&bpb, &fat, source_len);

    let mut dir_nodes = vec![DirNodeInput {
        id: 1,
        parent_id: 1,
        name: String::new(),
        is_root: true,
    }];
    let mut candidates = Vec::new();
    let mut visited_dirs: HashSet<u64> = HashSet::new();
    let mut dirs_scanned = 0usize;
    let mut dir_bytes_scanned = 0usize;

    // Queue: (dir_id, path_prefix, cluster_opt, raw_offset_opt, raw_len_opt, depth)
    enum DirSource {
        FixedRoot { offset: u64, len: u64 },
        ClusterChain { start_cluster: u32 },
    }
    let mut queue: Vec<(String, DirSource, usize)> = Vec::new();
    if bpb.kind == FilesystemKind::Fat32 {
        queue.push((
            "<Deleted Root>".to_string(),
            DirSource::ClusterChain {
                start_cluster: bpb.root_cluster,
            },
            0,
        ));
    } else {
        queue.push((
            "<Deleted Root>".to_string(),
            DirSource::FixedRoot {
                offset: bpb.root_dir_offset,
                len: bpb.root_dir_bytes,
            },
            0,
        ));
    }

    while let Some((dir_path, src, depth)) = queue.pop() {
        if cancel.is_cancelled()
            || dirs_scanned >= MAX_DIRECTORIES
            || dir_bytes_scanned >= MAX_DIRECTORY_BYTES
            || candidates.len() >= MAX_FILES
        {
            break;
        }
        if depth > MAX_DEPTH {
            continue;
        }

        let dir_bytes = match src {
            DirSource::FixedRoot { offset, len } => {
                if !visited_dirs.insert(offset) {
                    continue;
                }
                let read_len = usize::try_from(len.min(4 * 1024 * 1024)).unwrap_or(0);
                let mut buf = vec![0u8; read_len];
                let got = reader.read_exact_or_eof(offset, &mut buf)?;
                buf.truncate(got);
                buf
            }
            DirSource::ClusterChain { start_cluster } => {
                if start_cluster < 2 || !visited_dirs.insert(u64::from(start_cluster)) {
                    continue;
                }
                read_cluster_chain(reader, &bpb, &fat, start_cluster, 8 * 1024 * 1024)?
            }
        };

        dirs_scanned += 1;
        dir_bytes_scanned = dir_bytes_scanned.saturating_add(dir_bytes.len());

        // Pending LFN segments accumulated in reverse order (`0x40|N .. 1`, including deleted `0xE5` LFN slots).
        let mut lfn_parts: Vec<(u8, String, u8)> = Vec::new(); // (seq_num, utf16_chunk, checksum)

        for entry in dir_bytes.as_chunks::<32>().0 {
            let first = entry[0];
            if first == 0x00 {
                break;
            }
            let attr = entry[11];

            // LFN entry (attr == 0x0F). Note: deleted LFN entries have `first == 0xE5`,
            // which we STILL capture so checksum verification can reconstruct the lost first char!
            if (attr & 0x3F) == 0x0F {
                let checksum = entry[13];
                let chunk = decode_lfn_chunk(entry);
                lfn_parts.push((first, chunk, checksum));
                continue;
            }

            // Skip volume labels.
            if (attr & 0x08) != 0 {
                lfn_parts.clear();
                continue;
            }

            let is_deleted = first == 0xE5;
            let is_dir = (attr & 0x10) != 0;

            let short_sum = fat_lfn_checksum(&entry[0..11]);
            let lfn_name = try_assemble_lfn(&lfn_parts, short_sum, is_deleted);
            lfn_parts.clear();

            let short_name = decode_short_name(&entry[0..11], is_deleted);
            if short_name == "." || short_name == ".." {
                continue;
            }

            let display_name = lfn_name.unwrap_or(short_name);
            let safe_leaf = portable_name(&display_name);

            let hi = u32::from(u16::from_le_bytes([entry[20], entry[21]]));
            let lo = u32::from(u16::from_le_bytes([entry[26], entry[27]]));
            let first_cluster = if bpb.kind == FilesystemKind::Fat32 {
                (hi << 16) | lo
            } else {
                lo
            };

            if is_dir {
                if first_cluster >= 2
                    && u64::from(first_cluster) < u64::from(bpb.total_clusters) + 2
                {
                    let sub_path = format!("{dir_path}/{safe_leaf}");
                    dir_nodes.push(DirNodeInput {
                        id: u64::from(first_cluster),
                        parent_id: 1,
                        name: safe_leaf,
                        is_root: false,
                    });
                    queue.push((
                        sub_path,
                        DirSource::ClusterChain {
                            start_cluster: first_cluster,
                        },
                        depth + 1,
                    ));
                }
                continue;
            }

            if !is_deleted {
                continue;
            }

            let file_size = u64::from(u32::from_le_bytes([
                entry[28], entry[29], entry[30], entry[31],
            ]));
            if file_size == 0
                || first_cluster < 2
                || u64::from(first_cluster) >= u64::from(bpb.total_clusters) + 2
            {
                continue;
            }

            let timestamps = parse_fat_timestamps(entry);
            let (category, ext) = classify_filename(&safe_leaf);

            let (extents, validation) =
                recover_fat_file_extents(reader, &bpb, &fat, first_cluster, file_size, &ext);
            if extents.is_empty() {
                continue;
            }

            let id = *next_candidate_id;
            *next_candidate_id += 1;

            candidates.push(RecoveryCandidate {
                id,
                tier: RecoveryTier::FilesystemMetadata,
                kind: format!("{kind} Deleted File"),
                category,
                extension: if ext.is_empty() {
                    "bin".to_string()
                } else {
                    ext
                },
                original_name: Some(display_name),
                virtual_path: Some(format!("{dir_path}/{safe_leaf}")),
                offset: extents[0].offset,
                extents,
                size_bytes: file_size,
                validation,
                recoverability: Recoverability::Unverified,
                timestamps,
                resident_data: None,
            });
        }
    }

    Ok(FsMetadataScan {
        filesystem: kind,
        free_map: Some(free_map),
        candidates,
        dir_nodes,
        warnings: Vec::new(),
    })
}

fn parse_bpb(boot: &[u8], kind: FilesystemKind, source_len: u64) -> Result<FatBpb, RecoveryError> {
    let bps = u64::from(u16::from_le_bytes([boot[11], boot[12]]));
    let spc = u64::from(boot[13]);
    if bps < 512 || spc == 0 {
        return Err(RecoveryError::InvalidFormat(
            "invalid FAT BPB geometry".to_string(),
        ));
    }
    let cluster_size = bps * spc;
    let reserved = u64::from(u16::from_le_bytes([boot[14], boot[15]]));
    let num_fats = u64::from(boot[16].max(1));
    let root_entries = u64::from(u16::from_le_bytes([boot[17], boot[18]]));
    let tot_16 = u64::from(u16::from_le_bytes([boot[19], boot[20]]));
    let fat_sz_16 = u64::from(u16::from_le_bytes([boot[22], boot[23]]));
    let tot_32 = u64::from(u32::from_le_bytes([boot[32], boot[33], boot[34], boot[35]]));
    let fat_sz_32 = u64::from(u32::from_le_bytes([boot[36], boot[37], boot[38], boot[39]]));
    let root_cluster = if kind == FilesystemKind::Fat32 {
        u32::from_le_bytes([boot[44], boot[45], boot[46], boot[47]]).max(2)
    } else {
        0
    };

    let total_sectors = if tot_16 != 0 { tot_16 } else { tot_32 };
    let fat_sectors = if fat_sz_16 != 0 { fat_sz_16 } else { fat_sz_32 };
    let root_dir_sectors = (root_entries * 32).div_ceil(bps);

    let fat_offset = reserved * bps;
    let fat_bytes = fat_sectors * bps;
    let root_dir_offset = fat_offset + num_fats * fat_bytes;
    let root_dir_bytes = root_dir_sectors * bps;
    let data_offset = root_dir_offset + root_dir_bytes;

    let max_sectors_by_len = source_len / bps;
    let effective_sectors = total_sectors.min(max_sectors_by_len);
    let data_sectors =
        effective_sectors.saturating_sub(reserved + num_fats * fat_sectors + root_dir_sectors);
    let total_clusters = u32::try_from(data_sectors / spc).unwrap_or(u32::MAX);

    Ok(FatBpb {
        kind,
        cluster_size,
        fat_offset,
        fat_bytes,
        root_dir_offset,
        root_dir_bytes,
        root_cluster,
        data_offset,
        total_clusters,
    })
}

fn read_fat_entry(kind: FilesystemKind, fat: &[u8], cluster: u32) -> Option<u32> {
    match kind {
        FilesystemKind::Fat32 => {
            let off = (cluster as usize).checked_mul(4)?;
            let slice = fat.get(off..off + 4)?;
            Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) & 0x0FFF_FFFF)
        }
        FilesystemKind::Fat16 => {
            let off = (cluster as usize).checked_mul(2)?;
            let slice = fat.get(off..off + 2)?;
            Some(u32::from(u16::from_le_bytes([slice[0], slice[1]])))
        }
        FilesystemKind::Fat12 => {
            let idx = cluster as usize;
            let off = idx + idx / 2;
            let b0 = *fat.get(off)?;
            let b1 = *fat.get(off + 1)?;
            let pair = u16::from_le_bytes([b0, b1]);
            let val = if idx.is_multiple_of(2) {
                pair & 0x0FFF
            } else {
                pair >> 4
            };
            Some(u32::from(val))
        }
        _ => None,
    }
}

fn is_fat_eoc(kind: FilesystemKind, val: u32) -> bool {
    match kind {
        FilesystemKind::Fat32 => val >= 0x0FFF_FFF8,
        FilesystemKind::Fat16 => val >= 0xFFF8,
        FilesystemKind::Fat12 => val >= 0x0FF8,
        _ => true,
    }
}

fn build_fat_free_map(bpb: &FatBpb, fat: &[u8], source_len: u64) -> FreeExtentMap {
    let mut free_ranges = Vec::new();
    let mut run_start: Option<u32> = None;
    let end_cluster = bpb.total_clusters.saturating_add(2);

    for c in 2..end_cluster {
        let is_free = read_fat_entry(bpb.kind, fat, c) == Some(0);
        if is_free {
            if run_start.is_none() {
                run_start = Some(c);
            }
        } else if let Some(start_c) = run_start.take() {
            push_fat_run(bpb, &mut free_ranges, start_c, c, source_len);
            if free_ranges.len() >= MAX_FREE_RANGES {
                break;
            }
        }
    }
    if let Some(start_c) = run_start
        && free_ranges.len() < MAX_FREE_RANGES
    {
        push_fat_run(bpb, &mut free_ranges, start_c, end_cluster, source_len);
    }

    FreeExtentMap {
        total_bytes: source_len,
        cluster_size: bpb.cluster_size,
        free_ranges,
    }
}

fn push_fat_run(bpb: &FatBpb, out: &mut Vec<Extent>, start_c: u32, end_c: u32, source_len: u64) {
    let offset = bpb
        .data_offset
        .saturating_add(u64::from(start_c - 2).saturating_mul(bpb.cluster_size));
    if offset >= source_len {
        return;
    }
    let length = u64::from(end_c - start_c)
        .saturating_mul(bpb.cluster_size)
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

fn read_cluster_chain(
    reader: &dyn ReadAt,
    bpb: &FatBpb,
    fat: &[u8],
    start_cluster: u32,
    max_bytes: usize,
) -> Result<Vec<u8>, RecoveryError> {
    let mut out = Vec::new();
    let mut cur = start_cluster;
    let mut visited = HashSet::new();
    let csize = usize::try_from(bpb.cluster_size).unwrap_or(4096);

    let max_cluster_excl = u64::from(bpb.total_clusters) + 2;
    while cur >= 2
        && u64::from(cur) < max_cluster_excl
        && visited.insert(cur)
        && out.len() < max_bytes
    {
        let run_start = cur;
        let mut run_clusters = 1usize;
        let mut tail = cur;
        let mut next_after_run: Option<u32> = None;

        while run_clusters.saturating_mul(csize) < max_bytes - out.len() {
            let Some(next) = read_fat_entry(bpb.kind, fat, tail) else {
                break;
            };
            if next < 2 || is_fat_eoc(bpb.kind, next) || u64::from(next) >= max_cluster_excl {
                break;
            }
            if next == tail.saturating_add(1) && visited.insert(next) {
                tail = next;
                run_clusters += 1;
            } else {
                next_after_run = Some(next);
                break;
            }
        }

        let off = bpb
            .data_offset
            .saturating_add(u64::from(run_start - 2).saturating_mul(bpb.cluster_size));
        let take = run_clusters
            .saturating_mul(csize)
            .min(max_bytes - out.len());
        let old = out.len();
        out.resize(old + take, 0);
        let got = reader.read_exact_or_eof(off, &mut out[old..old + take])?;
        out.truncate(old + got);
        if got < take {
            break;
        }

        if let Some(next) = next_after_run {
            cur = next;
        } else {
            let Some(next) = read_fat_entry(bpb.kind, fat, tail) else {
                break;
            };
            if next < 2 || is_fat_eoc(bpb.kind, next) {
                break;
            }
            cur = next;
        }
    }
    Ok(out)
}

fn recover_fat_file_extents(
    reader: &dyn ReadAt,
    bpb: &FatBpb,
    fat: &[u8],
    start_cluster: u32,
    file_size: u64,
    ext: &str,
) -> (Vec<Extent>, ValidationLevel) {
    const MAX_VERIFIED_CLUSTERS: u64 = 1024;
    const MAX_PROBE_AHEAD: u64 = 256;

    let needed_clusters = file_size.div_ceil(bpb.cluster_size).max(1);
    let mut extents: Vec<Extent> = Vec::new();
    let mut cur = start_cluster;
    let mut visited = HashSet::new();
    let mut collected_clusters = 0u64;
    let mut validation = ValidationLevel::Heuristic;

    let max_cluster_excl = u64::from(bpb.total_clusters) + 2;
    let mut header_verified = false;
    let can_verify = is_verifiable_cluster_ext(ext) && bpb.cluster_size <= 1024 * 1024;
    let csize_usize = usize::try_from(bpb.cluster_size)
        .unwrap_or(4096)
        .min(1024 * 1024);
    let mut probe_buf = if can_verify {
        vec![0u8; csize_usize]
    } else {
        Vec::new()
    };

    if can_verify && cur >= 2 && u64::from(cur) < max_cluster_excl {
        let first_off = bpb
            .data_offset
            .saturating_add(u64::from(cur - 2).saturating_mul(bpb.cluster_size));
        if let Ok(got) = reader.read_exact_or_eof(first_off, &mut probe_buf)
            && got > 0
            && matches_expected_cluster_header(ext, &probe_buf[..got])
        {
            header_verified = true;
            if needed_clusters == 1 {
                let final_len = usize::try_from(file_size).unwrap_or(got).min(got);
                let (_, trailer_hit) =
                    verify_continuation_cluster(ext, &probe_buf[..got], true, final_len);
                if trailer_hit
                    || matches!(
                        ext,
                        "txt"
                            | "json"
                            | "csv"
                            | "xml"
                            | "md"
                            | "log"
                            | "bmp"
                            | "sqlite"
                            | "sqlite3"
                            | "mp4"
                            | "mov"
                            | "m4a"
                    )
                {
                    validation = ValidationLevel::Validated;
                }
            }
        }
    }

    let push_cluster = |extents: &mut Vec<Extent>, cluster: u32| {
        let off = bpb
            .data_offset
            .saturating_add(u64::from(cluster - 2).saturating_mul(bpb.cluster_size));
        if let Some(last) = extents.last_mut()
            && last.offset.saturating_add(last.length) == off
        {
            last.length = last.length.saturating_add(bpb.cluster_size);
        } else {
            extents.push(Extent {
                offset: off,
                length: bpb.cluster_size,
            });
        }
    };

    while collected_clusters < needed_clusters
        && cur >= 2
        && u64::from(cur) < max_cluster_excl
        && visited.insert(cur)
    {
        push_cluster(&mut extents, cur);
        collected_clusters += 1;
        if collected_clusters >= needed_clusters {
            break;
        }

        let next = read_fat_entry(bpb.kind, fat, cur).unwrap_or(0);
        if next == 0 {
            let rem = needed_clusters.saturating_sub(collected_clusters);
            if header_verified && needed_clusters <= MAX_VERIFIED_CLUSTERS {
                // Header-verified continuation recovery: avoid allocated clusters, foreign
                // headers, and blank clusters, preferring clusters with structural markers.
                let mut search_c = u64::from(cur).saturating_add(1);
                let mut picked_next: Option<u32> = None;
                let mut fallback_free: Option<u32> = None;
                let is_final = rem == 1;
                let rem_bytes =
                    file_size.saturating_sub(collected_clusters.saturating_mul(bpb.cluster_size));
                let final_valid_len = usize::try_from(rem_bytes)
                    .unwrap_or(csize_usize)
                    .min(csize_usize);

                let limit = search_c
                    .saturating_add(MAX_PROBE_AHEAD)
                    .min(max_cluster_excl);
                while search_c < limit {
                    let cand_u32 = search_c as u32;
                    if !visited.contains(&cand_u32)
                        && read_fat_entry(bpb.kind, fat, cand_u32) == Some(0)
                    {
                        if fallback_free.is_none() {
                            fallback_free = Some(cand_u32);
                        }
                        let off = bpb
                            .data_offset
                            .saturating_add((search_c - 2).saturating_mul(bpb.cluster_size));
                        if let Ok(got) = reader.read_exact_or_eof(off, &mut probe_buf)
                            && got > 0
                        {
                            let (ok, trailer) = verify_continuation_cluster(
                                ext,
                                &probe_buf[..got],
                                is_final,
                                final_valid_len,
                            );
                            if ok
                                && (!is_final
                                    || trailer
                                    || !matches!(ext, "jpg" | "jpeg" | "pdf" | "png"))
                            {
                                if trailer {
                                    validation = ValidationLevel::Validated;
                                }
                                picked_next = Some(cand_u32);
                                break;
                            }
                            if ok && picked_next.is_none() {
                                picked_next = Some(cand_u32);
                            }
                        }
                    }
                    search_c += 1;
                }

                if let Some(next_c) = picked_next.or(fallback_free) {
                    cur = next_c;
                    continue;
                }
            }

            // O(1) contiguous fallback for unverified/oversized entries.
            let avail_after_cur = max_cluster_excl.saturating_sub(u64::from(cur).saturating_add(1));
            let cont_clusters = rem.min(avail_after_cur);
            if cont_clusters > 0 {
                let first_cont_c = u64::from(cur) + 1;
                let cont_off = bpb
                    .data_offset
                    .saturating_add((first_cont_c - 2).saturating_mul(bpb.cluster_size));
                let cont_len = cont_clusters.saturating_mul(bpb.cluster_size);
                if let Some(last) = extents.last_mut()
                    && last.offset.saturating_add(last.length) == cont_off
                {
                    last.length = last.length.saturating_add(cont_len);
                } else {
                    extents.push(Extent {
                        offset: cont_off,
                        length: cont_len,
                    });
                }
            }
            break;
        } else if is_fat_eoc(bpb.kind, next) {
            break;
        } else {
            cur = next;
        }
    }

    // Clamp total extent byte length to exact logical `file_size`.
    let mut remaining = file_size;
    for ext_item in &mut extents {
        if remaining == 0 {
            ext_item.length = 0;
        } else if ext_item.length > remaining {
            ext_item.length = remaining;
            remaining = 0;
        } else {
            remaining -= ext_item.length;
        }
    }
    extents.retain(|e| e.length > 0);
    (extents, validation)
}

/// Computes the standard Microsoft FAT 8.3 LFN checksum.
#[must_use]
pub fn fat_lfn_checksum(short_name_11: &[u8]) -> u8 {
    let mut sum = 0u8;
    for &b in &short_name_11[..11] {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

fn decode_lfn_chunk(entry: &[u8]) -> String {
    let offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    let mut units = Vec::with_capacity(13);
    for &off in &offsets {
        let code = u16::from_le_bytes([entry[off], entry[off + 1]]);
        if code == 0x0000 || code == 0xFFFF {
            break;
        }
        units.push(code);
    }
    String::from_utf16_lossy(&units)
}

fn try_assemble_lfn(
    parts: &[(u8, String, u8)],
    expected_short_sum: u8,
    short_is_deleted: bool,
) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    // Checksum matches when the short entry is live (`entry[0] != 0xE5`), OR when deleted,
    // all LFN chunks share the same checksum and all LFN slots are deleted (`0xE5`).
    let first_sum = parts[0].2;
    let all_same_sum = parts.iter().all(|(_, _, s)| *s == first_sum);
    if !all_same_sum {
        return None;
    }

    // Never attach deleted LFN entries (`0xE5`) to live short entries or live LFN entries to
    // deleted short entries (`0xE5`), and require exact checksum match when live.
    let checksum_ok = if short_is_deleted {
        parts.iter().all(|(seq, _, _)| *seq == 0xE5) || first_sum == expected_short_sum
    } else {
        parts.iter().all(|(seq, _, _)| *seq != 0xE5) && first_sum == expected_short_sum
    };
    if !checksum_ok {
        return None;
    }

    // LFN entries appear on disk in reverse order (N..1).
    let mut name = String::new();
    for (_, chunk, _) in parts.iter().rev() {
        name.push_str(chunk);
    }
    let trimmed = name.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn decode_short_name(raw: &[u8], is_deleted: bool) -> String {
    let mut base = String::new();
    for (i, &b) in raw[0..8].iter().enumerate() {
        if i == 0 && is_deleted && b == 0xE5 {
            base.push('_');
        } else if b != b' ' {
            base.push(char::from(b));
        }
    }
    let base = base.trim_end().to_string();
    let ext: String = raw[8..11]
        .iter()
        .copied()
        .filter(|&b| b != b' ')
        .map(char::from)
        .collect();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

fn parse_fat_timestamps(entry: &[u8]) -> RecoveryTimestamps {
    let c_time = u16::from_le_bytes([entry[14], entry[15]]);
    let c_date = u16::from_le_bytes([entry[16], entry[17]]);
    let a_date = u16::from_le_bytes([entry[18], entry[19]]);
    let m_time = u16::from_le_bytes([entry[22], entry[23]]);
    let m_date = u16::from_le_bytes([entry[24], entry[25]]);

    RecoveryTimestamps {
        created: decode_dos_datetime(c_date, c_time),
        modified: decode_dos_datetime(m_date, m_time),
        accessed: decode_dos_datetime(a_date, 0),
        mft_changed: None,
    }
}

fn decode_dos_datetime(date: u16, time: u16) -> Option<DateTime<Utc>> {
    if date == 0 {
        return None;
    }
    let year = 1980 + i32::from(date >> 9);
    let month = u32::from((date >> 5) & 0x0F);
    let day = u32::from(date & 0x1F);
    let hour = u32::from(time >> 11);
    let min = u32::from((time >> 5) & 0x3F);
    let sec = u32::from((time & 0x1F) * 2);

    let d = NaiveDate::from_ymd_opt(year, month, day)?;
    let t = NaiveTime::from_hms_opt(hour.min(23), min.min(59), sec.min(59))?;
    Some(Utc.from_utc_datetime(&NaiveDateTime::new(d, t)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rec21_deleted_lfn_not_attached_to_live_short_entry() {
        let deleted_lfn = vec![(0xE5, "secret.txt".to_string(), 0x42)];
        // Live short entry must NEVER receive a deleted 0xE5 LFN, even if checksum collides.
        assert_eq!(try_assemble_lfn(&deleted_lfn, 0x42, false), None);
        // Deleted short entry CAN receive the deleted LFN.
        assert_eq!(
            try_assemble_lfn(&deleted_lfn, 0x11, true).as_deref(),
            Some("secret.txt")
        );
    }
}
