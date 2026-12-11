//! exFAT deleted entry-set parser (`0x05`/`0x40`/`0x41`), Allocation Bitmap reader, and
//! `NoFatChain` / FAT-chain extent recovery.
//!
//! Adapted from `sudo-py-dev/reclaim` (`allocation/fat.rs`, `allocation/directory.rs`) under the
//! MIT License.

use std::collections::HashSet;

use tokio_util::sync::CancellationToken;

use crate::fs_meta::dir_tree::DirNodeInput;
use crate::fs_meta::{
    FilesystemKind, FreeExtentMap, FsMetadataScan, MAX_BITMAP_BYTES, classify_filename,
    is_verifiable_cluster_ext, matches_expected_cluster_header, verify_continuation_cluster,
};
use crate::io_engine::ReadAt;
use crate::model::{
    Extent, Recoverability, RecoveryCandidate, RecoveryError, RecoveryTier, RecoveryTimestamps,
    ValidationLevel,
};
use crate::safety::portable_name;

const MAX_EXFAT_DIRECTORIES: usize = 50_000;
const MAX_EXFAT_FILES: usize = 500_000;
const MAX_EXFAT_DIRECTORY_BYTES: usize = 128 * 1024 * 1024;

struct ExFatHeader {
    fat_offset: u64,
    fat_bytes: u64,
    cluster_heap_offset: u64,
    cluster_count: u32,
    root_cluster: u32,
    cluster_size: u64,
}

/// Scans an exFAT volume/image for its Allocation Bitmap and deleted directory entry sets.
pub fn scan_exfat(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let mut vbr = [0u8; 512];
    let n = reader.read_exact_or_eof(0, &mut vbr)?;
    if n < 512 || &vbr[3..11] != b"EXFAT   " {
        return Err(RecoveryError::InvalidFormat(
            "invalid exFAT VBR signature".to_string(),
        ));
    }

    let bps_shift = vbr[108];
    let spc_shift = vbr[109];
    if !(9..=12).contains(&bps_shift) || spc_shift > 20 {
        return Err(RecoveryError::InvalidFormat(
            "invalid exFAT sector/cluster shift".to_string(),
        ));
    }

    let bytes_per_sector = 1u64 << bps_shift;
    let cluster_size = 1u64 << (u32::from(bps_shift) + u32::from(spc_shift));
    let fat_off_sec = u64::from(u32::from_le_bytes([vbr[80], vbr[81], vbr[82], vbr[83]]));
    let fat_len_sec = u64::from(u32::from_le_bytes([vbr[84], vbr[85], vbr[86], vbr[87]]));
    let heap_off_sec = u64::from(u32::from_le_bytes([vbr[88], vbr[89], vbr[90], vbr[91]]));
    let cluster_count = u32::from_le_bytes([vbr[92], vbr[93], vbr[94], vbr[95]]);
    let root_cluster = u32::from_le_bytes([vbr[96], vbr[97], vbr[98], vbr[99]]).max(2);

    let hdr = ExFatHeader {
        fat_offset: fat_off_sec * bytes_per_sector,
        fat_bytes: fat_len_sec * bytes_per_sector,
        cluster_heap_offset: heap_off_sec * bytes_per_sector,
        cluster_count,
        root_cluster,
        cluster_size,
    };

    let fat_len = usize::try_from(hdr.fat_bytes.min(64 * 1024 * 1024)).unwrap_or(0);
    let mut fat = vec![0u8; fat_len];
    let fat_read = reader.read_exact_or_eof(hdr.fat_offset, &mut fat)?;
    fat.truncate(fat_read);

    // Read root directory first to find the Allocation Bitmap (`0x81`) and walk subdirectories.
    let root_bytes = read_exfat_chain(
        reader,
        &hdr,
        &fat,
        hdr.root_cluster,
        8 * 1024 * 1024,
        false,
        None,
    )?;
    let mut free_map: Option<FreeExtentMap> = None;

    for ent in root_bytes.as_chunks::<32>().0 {
        if ent[0] == 0x00 {
            break;
        }
        if ent[0] == 0x81 {
            let bm_cluster = u32::from_le_bytes([ent[20], ent[21], ent[22], ent[23]]);
            let bm_len = u64::from_le_bytes([
                ent[24], ent[25], ent[26], ent[27], ent[28], ent[29], ent[30], ent[31],
            ]);
            if bm_cluster >= 2 && bm_len > 0 {
                let bm_bytes = read_exfat_chain(
                    reader,
                    &hdr,
                    &fat,
                    bm_cluster,
                    usize::try_from(bm_len.min(MAX_BITMAP_BYTES as u64))
                        .unwrap_or(MAX_BITMAP_BYTES),
                    false,
                    Some(bm_len),
                )?;
                free_map = Some(FreeExtentMap::from_bitmap(
                    &bm_bytes,
                    hdr.cluster_heap_offset,
                    hdr.cluster_size,
                    u64::from(hdr.cluster_count),
                    source_len,
                    false,
                ));
            }
            break;
        }
    }

    let mut dir_nodes = vec![DirNodeInput {
        id: u64::from(hdr.root_cluster),
        parent_id: u64::from(hdr.root_cluster),
        name: String::new(),
        is_root: true,
    }];
    let mut candidates = Vec::new();
    let mut visited = HashSet::new();
    let mut dirs_scanned = 0usize;
    let mut dir_bytes_scanned = root_bytes.len();
    let mut queue = vec![(
        "<Deleted Root>".to_string(),
        hdr.root_cluster,
        0usize,
        false,
        None::<u64>,
    )];

    while let Some((dir_path, cluster, depth, dir_no_fat_chain, dir_data_len)) = queue.pop() {
        if cancel.is_cancelled()
            || depth > 32
            || dirs_scanned >= MAX_EXFAT_DIRECTORIES
            || dir_bytes_scanned >= MAX_EXFAT_DIRECTORY_BYTES
            || candidates.len() >= MAX_EXFAT_FILES
            || !visited.insert(cluster)
        {
            continue;
        }
        let dir_bytes = if cluster == hdr.root_cluster {
            root_bytes.clone()
        } else {
            let bytes = read_exfat_chain(
                reader,
                &hdr,
                &fat,
                cluster,
                8 * 1024 * 1024,
                dir_no_fat_chain,
                dir_data_len,
            )?;
            dir_bytes_scanned = dir_bytes_scanned.saturating_add(bytes.len());
            bytes
        };
        dirs_scanned += 1;

        let entries: Vec<&[u8]> = dir_bytes
            .as_chunks::<32>()
            .0
            .iter()
            .map(|c| &c[..])
            .collect();
        let mut idx = 0usize;
        while idx < entries.len() {
            let e = entries[idx];
            if e[0] == 0x00 {
                break;
            }
            // Live File entry = 0x85; Deleted File entry = 0x05 (bit 7 cleared).
            if e[0] != 0x85 && e[0] != 0x05 {
                idx += 1;
                continue;
            }
            let is_deleted = e[0] == 0x05;
            let secondary_count = usize::from(e[1]);
            let file_attrs = u16::from_le_bytes([e[4], e[5]]);
            let is_dir = (file_attrs & 0x0010) != 0;

            if secondary_count < 2 || idx + secondary_count >= entries.len() {
                idx += 1;
                continue;
            }

            let stream = entries[idx + 1];
            // Live Stream = 0xC0, Deleted Stream = 0x40.
            if stream[0] != 0xC0 && stream[0] != 0x40 {
                idx += 1;
                continue;
            }
            let sec_flags = stream[1];
            let no_fat_chain = (sec_flags & 0x02) != 0;
            let name_len = usize::from(stream[3]);
            let first_cluster =
                u32::from_le_bytes([stream[20], stream[21], stream[22], stream[23]]);
            let data_length = u64::from_le_bytes([
                stream[24], stream[25], stream[26], stream[27], stream[28], stream[29], stream[30],
                stream[31],
            ]);

            let mut utf16_units = Vec::with_capacity(name_len);
            for s_idx in 2..=secondary_count {
                let fn_ent = entries[idx + s_idx];
                if fn_ent[0] != 0xC1 && fn_ent[0] != 0x41 {
                    continue;
                }
                for c in fn_ent[2..32].as_chunks::<2>().0 {
                    if utf16_units.len() >= name_len {
                        break;
                    }
                    utf16_units.push(u16::from_le_bytes([c[0], c[1]]));
                }
            }

            idx += secondary_count + 1;

            let orig_name = String::from_utf16_lossy(&utf16_units);
            if orig_name.is_empty() {
                continue;
            }
            let safe_leaf = portable_name(&orig_name);

            let max_cluster_excl = u64::from(hdr.cluster_count) + 2;
            if is_dir {
                if first_cluster >= 2
                    && u64::from(first_cluster) < max_cluster_excl
                    && dir_nodes.len() < MAX_EXFAT_DIRECTORIES
                {
                    dir_nodes.push(DirNodeInput {
                        id: u64::from(first_cluster),
                        parent_id: u64::from(cluster),
                        name: safe_leaf.clone(),
                        is_root: false,
                    });
                    queue.push((
                        format!("{dir_path}/{safe_leaf}"),
                        first_cluster,
                        depth + 1,
                        no_fat_chain,
                        Some(data_length),
                    ));
                }
                continue;
            }

            if !is_deleted
                || data_length == 0
                || first_cluster < 2
                || u64::from(first_cluster) >= max_cluster_excl
            {
                continue;
            }

            let (category, ext) = classify_filename(&safe_leaf);

            let (extents, validation) = if no_fat_chain {
                let off = cluster_to_offset(&hdr, first_cluster);
                (
                    vec![Extent {
                        offset: off,
                        length: data_length,
                    }],
                    ValidationLevel::Heuristic,
                )
            } else {
                recover_exfat_extents(reader, &hdr, &fat, first_cluster, data_length, &ext)
            };

            if extents.is_empty() || candidates.len() >= MAX_EXFAT_FILES {
                continue;
            }

            let id = *next_candidate_id;
            *next_candidate_id += 1;

            candidates.push(RecoveryCandidate {
                id,
                tier: RecoveryTier::FilesystemMetadata,
                kind: "exFAT Deleted File".to_string(),
                category,
                extension: if ext.is_empty() {
                    "bin".to_string()
                } else {
                    ext
                },
                original_name: Some(orig_name),
                virtual_path: Some(format!("{dir_path}/{safe_leaf}")),
                offset: extents[0].offset,
                extents,
                size_bytes: data_length,
                validation,
                recoverability: Recoverability::Unverified,
                timestamps: RecoveryTimestamps::default(),
                resident_data: None,
            });
        }
    }

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::ExFat,
        free_map,
        candidates,
        dir_nodes,
        warnings: Vec::new(),
    })
}

fn cluster_to_offset(hdr: &ExFatHeader, cluster: u32) -> u64 {
    hdr.cluster_heap_offset
        .saturating_add(u64::from(cluster - 2).saturating_mul(hdr.cluster_size))
}

fn read_exfat_fat(fat: &[u8], cluster: u32) -> Option<u32> {
    let off = (cluster as usize).checked_mul(4)?;
    let s = fat.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_exfat_chain(
    reader: &dyn ReadAt,
    hdr: &ExFatHeader,
    fat: &[u8],
    start_cluster: u32,
    max_bytes: usize,
    no_fat_chain: bool,
    data_length: Option<u64>,
) -> Result<Vec<u8>, RecoveryError> {
    let target_bytes = match data_length {
        Some(len) => usize::try_from(len.min(max_bytes as u64)).unwrap_or(max_bytes),
        None => max_bytes,
    };
    if target_bytes == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let csize = usize::try_from(hdr.cluster_size).unwrap_or(4096);
    let max_cluster_excl = u64::from(hdr.cluster_count) + 2;

    if no_fat_chain {
        let start_u64 = u64::from(start_cluster);
        if start_u64 >= 2 && start_u64 < max_cluster_excl {
            let avail_clusters = max_cluster_excl - start_u64;
            let avail_bytes = avail_clusters.saturating_mul(hdr.cluster_size);
            let take =
                usize::try_from(avail_bytes.min(target_bytes as u64)).unwrap_or(target_bytes);
            if take > 0 {
                let off = hdr
                    .cluster_heap_offset
                    .saturating_add((start_u64 - 2).saturating_mul(hdr.cluster_size));
                out.resize(take, 0);
                let got = reader.read_exact_or_eof(off, &mut out[..take])?;
                out.truncate(got);
            }
        }
        return Ok(out);
    }

    let mut cur = start_cluster;
    let mut visited = HashSet::new();

    while cur >= 2
        && u64::from(cur) < max_cluster_excl
        && visited.insert(cur)
        && out.len() < target_bytes
    {
        let run_start = cur;
        let mut run_clusters = 1usize;
        let mut tail = cur;
        let mut next_after_run: Option<u32> = None;

        while run_clusters.saturating_mul(csize) < target_bytes - out.len() {
            let next = read_exfat_fat(fat, tail).unwrap_or(0xFFFF_FFFF);
            if !(2..0xFFFF_FFF8).contains(&next) || u64::from(next) >= max_cluster_excl {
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

        let off = cluster_to_offset(hdr, run_start);
        let take = run_clusters
            .saturating_mul(csize)
            .min(target_bytes - out.len());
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
            let next = read_exfat_fat(fat, tail).unwrap_or(0xFFFF_FFFF);
            if !(2..0xFFFF_FFF8).contains(&next) {
                break;
            }
            cur = next;
        }
    }
    Ok(out)
}

fn recover_exfat_extents(
    reader: &dyn ReadAt,
    hdr: &ExFatHeader,
    fat: &[u8],
    start_cluster: u32,
    data_length: u64,
    ext: &str,
) -> (Vec<Extent>, ValidationLevel) {
    const MAX_VERIFIED_CLUSTERS: u64 = 1024;
    const MAX_PROBE_AHEAD: u64 = 256;

    let needed = data_length.div_ceil(hdr.cluster_size).max(1);
    let mut out: Vec<Extent> = Vec::new();
    let mut cur = start_cluster;
    let mut visited = HashSet::new();
    let mut count = 0u64;
    let mut validation = ValidationLevel::Heuristic;
    let max_cluster_excl = u64::from(hdr.cluster_count) + 2;

    let can_verify = is_verifiable_cluster_ext(ext) && hdr.cluster_size <= 1024 * 1024;
    let csize_usize = usize::try_from(hdr.cluster_size)
        .unwrap_or(4096)
        .min(1024 * 1024);
    let mut probe_buf = if can_verify {
        vec![0u8; csize_usize]
    } else {
        Vec::new()
    };
    let mut header_verified = false;
    if can_verify && cur >= 2 && u64::from(cur) < max_cluster_excl {
        let off = cluster_to_offset(hdr, cur);
        if let Ok(got) = reader.read_exact_or_eof(off, &mut probe_buf)
            && got > 0
            && matches_expected_cluster_header(ext, &probe_buf[..got])
        {
            header_verified = true;
            if needed == 1 {
                let final_len = usize::try_from(data_length).unwrap_or(got).min(got);
                let (_, trailer) =
                    verify_continuation_cluster(ext, &probe_buf[..got], true, final_len);
                if trailer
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

    while count < needed && cur >= 2 && u64::from(cur) < max_cluster_excl && visited.insert(cur) {
        let off = cluster_to_offset(hdr, cur);
        if let Some(last) = out.last_mut()
            && last.offset.saturating_add(last.length) == off
        {
            last.length = last.length.saturating_add(hdr.cluster_size);
        } else {
            out.push(Extent {
                offset: off,
                length: hdr.cluster_size,
            });
        }
        count += 1;
        if count >= needed {
            break;
        }

        let next = read_exfat_fat(fat, cur).unwrap_or(0);
        if next == 0 {
            let rem = needed.saturating_sub(count);
            if header_verified && needed <= MAX_VERIFIED_CLUSTERS {
                let mut search_c = u64::from(cur).saturating_add(1);
                let mut picked_next: Option<u32> = None;
                let mut fallback_free: Option<u32> = None;
                let is_final = rem == 1;
                let rem_bytes = data_length.saturating_sub(count.saturating_mul(hdr.cluster_size));
                let final_valid_len = usize::try_from(rem_bytes)
                    .unwrap_or(csize_usize)
                    .min(csize_usize);
                let limit = search_c
                    .saturating_add(MAX_PROBE_AHEAD)
                    .min(max_cluster_excl);

                while search_c < limit {
                    let cand_u32 = search_c as u32;
                    if !visited.contains(&cand_u32) && read_exfat_fat(fat, cand_u32) == Some(0) {
                        if fallback_free.is_none() {
                            fallback_free = Some(cand_u32);
                        }
                        let c_off = cluster_to_offset(hdr, cand_u32);
                        if let Ok(got) = reader.read_exact_or_eof(c_off, &mut probe_buf)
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

            // Compute remaining contiguous cluster run in O(1) math.
            let avail_after_cur = max_cluster_excl.saturating_sub(u64::from(cur).saturating_add(1));
            let cont_clusters = rem.min(avail_after_cur);
            if cont_clusters > 0 {
                let first_cont_c = u64::from(cur) + 1;
                let cont_off = hdr
                    .cluster_heap_offset
                    .saturating_add((first_cont_c - 2).saturating_mul(hdr.cluster_size));
                let cont_len = cont_clusters.saturating_mul(hdr.cluster_size);
                if let Some(last) = out.last_mut()
                    && last.offset.saturating_add(last.length) == cont_off
                {
                    last.length = last.length.saturating_add(cont_len);
                } else {
                    out.push(Extent {
                        offset: cont_off,
                        length: cont_len,
                    });
                }
            }
            break;
        } else if next >= 0xFFFF_FFF8 {
            break;
        } else {
            cur = next;
        }
    }

    let mut rem = data_length;
    for ext_item in &mut out {
        if rem == 0 {
            ext_item.length = 0;
        } else if ext_item.length > rem {
            ext_item.length = rem;
            rem = 0;
        } else {
            rem -= ext_item.length;
        }
    }
    out.retain(|e| e.length > 0);
    (out, validation)
}
