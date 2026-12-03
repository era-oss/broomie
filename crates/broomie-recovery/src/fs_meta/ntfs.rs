//! NTFS `$MFT` deleted-record parser, `$Bitmap` free-cluster extractor, USA fixup handler,
//! runlist decoder, and resident `$DATA` reader.
//!
//! Adapted from `sudo-py-dev/reclaim` (`ntfs.rs`, `allocation/ntfs.rs`) under the MIT License.

use std::collections::HashMap;

use tokio_util::sync::CancellationToken;

use crate::fs_meta::dir_tree::{DirNodeInput, resolve_parent_paths};
use crate::fs_meta::{
    FreeExtentMap, FsMetadataScan, MAX_BITMAP_BYTES, MAX_RESIDENT_CACHE_BYTES, classify_filename,
};
use crate::io_engine::{ReadAt, ResilientReader};
use crate::model::{
    Extent, Recoverability, RecoveryCandidate, RecoveryError, RecoveryTier, RecoveryTimestamps,
    ValidationLevel,
};
use crate::safety::portable_name;
use crate::trash_undo::filetime_to_utc;

const MAX_RUNS_PER_FILE: usize = 4096;
const MAX_MFT_RECORDS: u64 = 2_000_000;
const MFT_READ_CHUNK_BYTES: usize = 1024 * 1024;
const NTFS_ROOT_FRN: u64 = 5;

#[derive(Debug, Clone)]
struct ParsedNtfsRecord {
    frn: u64,
    is_in_use: bool,
    is_dir: bool,
    name: Option<String>,
    parent_frn: Option<u64>,
    timestamps: RecoveryTimestamps,
    resident_data: Option<Vec<u8>>,
    data_extents: Vec<Extent>,
    data_size: u64,
}

/// Scans an NTFS volume/image for `$Bitmap` free clusters and deleted `$MFT` `FILE` records.
pub fn scan_ntfs(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    include_resident_data: bool,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let source_len = reader.len()?;
    let mut boot = [0u8; 512];
    let n = reader.read_exact_or_eof(0, &mut boot)?;
    if n < 80 || &boot[3..11] != b"NTFS    " {
        return Err(RecoveryError::InvalidFormat(
            "invalid NTFS boot sector".to_string(),
        ));
    }

    let bytes_per_sector = u16::from_le_bytes([boot[11], boot[12]]);
    let sectors_per_cluster = boot[13];
    if bytes_per_sector < 512
        || !bytes_per_sector.is_power_of_two()
        || sectors_per_cluster == 0
        || !sectors_per_cluster.is_power_of_two()
    {
        return Err(RecoveryError::InvalidFormat(
            "invalid NTFS BPB sector/cluster geometry".to_string(),
        ));
    }

    let cluster_size = u64::from(bytes_per_sector) * u64::from(sectors_per_cluster);
    let total_sectors = u64::from_le_bytes(arr8(&boot, 40));
    let total_clusters =
        (total_sectors / u64::from(sectors_per_cluster)).min(source_len / cluster_size.max(1));

    let mft_lcn = u64::from_le_bytes(arr8(&boot, 48));
    let raw_mft_rec_size = boot[64] as i8;
    let mft_record_size = if raw_mft_rec_size < 0 {
        let shift = u32::from(raw_mft_rec_size.unsigned_abs());
        1usize.checked_shl(shift).unwrap_or(1024)
    } else {
        usize::try_from(u64::from(raw_mft_rec_size as u8) * cluster_size).unwrap_or(1024)
    }
    .clamp(512, 65536);

    let mft_start_offset = mft_lcn.saturating_mul(cluster_size);
    let mut warnings = Vec::new();

    // Parse record 0 ($MFT) to discover MFT extents (handles fragmented $MFT).
    let mut mft0_buf = vec![0u8; mft_record_size];
    let mft0_n = reader.read_exact_or_eof(mft_start_offset, &mut mft0_buf)?;
    let mft_extents = if mft0_n == mft_record_size
        && let Ok(Some(rec0)) = parse_mft_record(&mut mft0_buf, 0, cluster_size, false)
        && !rec0.data_extents.is_empty()
    {
        rec0.data_extents
    } else {
        // Fallback: probe contiguous MFT starting at `mft_start_offset`.
        let avail = source_len.saturating_sub(mft_start_offset);
        vec![Extent {
            offset: mft_start_offset,
            length: avail.min(256 * 1024 * 1024),
        }]
    };

    // Read record 6 ($Bitmap) to build FreeExtentMap.
    let mut free_map: Option<FreeExtentMap> = None;
    if let Some(bitmap_bytes) = read_mft_record_by_index(reader, &mft_extents, 6, mft_record_size)
        && let Ok(Some(mut rec6)) =
            parse_mft_record(&mut bitmap_bytes.clone(), 6, cluster_size, true)
    {
        let raw_bitmap = if let Some(inline) = rec6.resident_data.take() {
            Some(inline)
        } else if !rec6.data_extents.is_empty() {
            read_extents_capped(reader, &rec6.data_extents, rec6.data_size, MAX_BITMAP_BYTES)
        } else {
            None
        };
        if let Some(bm) = raw_bitmap {
            free_map = Some(FreeExtentMap::from_bitmap(
                &bm,
                0,
                cluster_size,
                total_clusters.max(1),
                source_len,
                false,
            ));
        }
    }

    if free_map.is_none() {
        warnings.push("NTFS $Bitmap could not be read; recoverability cannot be verified against live clusters.".to_string());
    }

    // Iterate all $MFT records across `mft_extents`.
    let mut dir_nodes = vec![DirNodeInput {
        id: NTFS_ROOT_FRN,
        parent_id: NTFS_ROOT_FRN,
        name: String::new(),
        is_root: true,
    }];

    let mut raw_deleted: Vec<ParsedNtfsRecord> = Vec::new();
    let mut resident_budget_used = 0usize;
    let mut resilient = ResilientReader::new(reader, u32::from(bytes_per_sector))?;
    let chunk_cap = (MFT_READ_CHUNK_BYTES / mft_record_size).max(1) * mft_record_size;
    let mut chunk_buf = vec![0u8; chunk_cap];
    let mut record_index = 0u64;

    'outer: for mft_ext in &mft_extents {
        if mft_ext.is_sparse() {
            record_index = record_index.saturating_add(mft_ext.length / (mft_record_size as u64));
            if record_index >= MAX_MFT_RECORDS {
                break;
            }
            continue;
        }
        let mut off = mft_ext.offset;
        let end = mft_ext.offset.saturating_add(mft_ext.length);
        while off.saturating_add(mft_record_size as u64) <= end {
            if cancel.is_cancelled() || record_index >= MAX_MFT_RECORDS {
                break 'outer;
            }
            let rem_bytes = (MAX_MFT_RECORDS - record_index).saturating_mul(mft_record_size as u64);
            let ext_rem_aligned =
                ((end - off) / (mft_record_size as u64)).saturating_mul(mft_record_size as u64);
            let step = usize::try_from(ext_rem_aligned.min(rem_bytes).min(chunk_cap as u64))
                .unwrap_or(chunk_cap);
            if step < mft_record_size {
                break;
            }

            let (got, _had_bad) = resilient.read_span(off, &mut chunk_buf[..step], end)?;
            let usable = (got / mft_record_size) * mft_record_size;
            if usable == 0 {
                break 'outer;
            }

            for rec_slice in chunk_buf[..usable].chunks_exact_mut(mft_record_size) {
                if cancel.is_cancelled() || record_index >= MAX_MFT_RECORDS {
                    break 'outer;
                }
                let allow_resident =
                    include_resident_data && resident_budget_used < MAX_RESIDENT_CACHE_BYTES;
                if let Ok(Some(mut parsed)) =
                    parse_mft_record(rec_slice, record_index, cluster_size, allow_resident)
                {
                    if let Some(ref data) = parsed.resident_data {
                        if resident_budget_used + data.len() > MAX_RESIDENT_CACHE_BYTES {
                            parsed.resident_data = None;
                        } else {
                            resident_budget_used += data.len();
                        }
                    }

                    if parsed.is_dir
                        && let Some(ref name) = parsed.name
                    {
                        let parent = parsed.parent_frn.unwrap_or(NTFS_ROOT_FRN);
                        if parsed.frn != NTFS_ROOT_FRN {
                            dir_nodes.push(DirNodeInput {
                                id: parsed.frn,
                                parent_id: parent,
                                name: name.clone(),
                                is_root: false,
                            });
                        }
                    } else if !parsed.is_in_use
                        && !parsed.is_dir
                        && (parsed.data_size > 0
                            || parsed.resident_data.as_ref().is_some_and(|d| !d.is_empty()))
                    {
                        raw_deleted.push(parsed);
                    }
                }
                record_index += 1;
            }

            off = off.saturating_add(usable as u64);
            if got < step {
                break 'outer;
            }
        }
    }

    if resilient.bad_range_count() > 0 {
        warnings.push(format!(
            "NTFS $MFT encountered {} unreadable sector range(s); damaged records were skipped.",
            resilient.bad_range_count()
        ));
    }

    let dir_paths = resolve_parent_paths(&dir_nodes);
    let mut dir_name_lookup: HashMap<u64, String> = HashMap::with_capacity(dir_paths.len());
    for (id, path) in dir_paths {
        dir_name_lookup.insert(id, path);
    }

    let mut candidates = Vec::with_capacity(raw_deleted.len());
    for rec in raw_deleted {
        let orig_name = rec
            .name
            .unwrap_or_else(|| format!("mft_record_{}.bin", rec.frn));
        let safe_leaf = portable_name(&orig_name);
        let (category, ext) = classify_filename(&safe_leaf);

        let virtual_path = match rec.parent_frn {
            Some(p) if p == NTFS_ROOT_FRN => Some(format!("<Deleted Root>/{safe_leaf}")),
            Some(p) => match dir_name_lookup.get(&p) {
                Some(parent_path) => Some(format!("{parent_path}/{safe_leaf}")),
                None => Some(format!("[Orphaned Files]/{safe_leaf}")),
            },
            None => Some(format!("[Orphaned Files]/{safe_leaf}")),
        };

        let primary_offset = rec
            .data_extents
            .iter()
            .find(|e| !e.is_sparse())
            .map_or(0, |e| e.offset);
        let size_bytes = if let Some(ref rd) = rec.resident_data {
            rd.len() as u64
        } else {
            rec.data_size
        };
        let validation = if rec.resident_data.is_some() {
            ValidationLevel::Validated
        } else {
            ValidationLevel::Heuristic
        };

        let id = *next_candidate_id;
        *next_candidate_id += 1;

        candidates.push(RecoveryCandidate {
            id,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "NTFS Deleted File".to_string(),
            category,
            extension: if ext.is_empty() {
                "bin".to_string()
            } else {
                ext
            },
            original_name: Some(orig_name),
            virtual_path,
            offset: primary_offset,
            extents: rec.data_extents,
            size_bytes,
            validation,
            recoverability: Recoverability::Unverified,
            timestamps: rec.timestamps,
            resident_data: rec.resident_data,
        });
    }

    Ok(FsMetadataScan {
        filesystem: crate::fs_meta::FilesystemKind::Ntfs,
        free_map,
        candidates,
        dir_nodes,
        warnings,
    })
}

fn read_mft_record_by_index(
    reader: &dyn ReadAt,
    mft_extents: &[Extent],
    target_idx: u64,
    rec_size: usize,
) -> Option<Vec<u8>> {
    let mut byte_off = target_idx.checked_mul(rec_size as u64)?;
    for ext in mft_extents {
        if ext.is_sparse() {
            if byte_off < ext.length {
                return None;
            }
            byte_off -= ext.length;
            continue;
        }
        if byte_off < ext.length {
            let mut buf = vec![0u8; rec_size];
            let got = reader
                .read_exact_or_eof(ext.offset.saturating_add(byte_off), &mut buf)
                .ok()?;
            if got == rec_size {
                return Some(buf);
            }
            return None;
        }
        byte_off -= ext.length;
    }
    None
}

fn read_extents_capped(
    reader: &dyn ReadAt,
    extents: &[Extent],
    logical_size: u64,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let target = usize::try_from(logical_size.min(max_bytes as u64)).ok()?;
    let mut out = Vec::with_capacity(target);
    for ext in extents {
        if out.len() >= target {
            break;
        }
        let rem = target - out.len();
        let step = usize::try_from(ext.length.min(rem as u64)).unwrap_or(rem);
        let old = out.len();
        out.resize(old + step, 0);
        if ext.is_sparse() {
            continue;
        }
        let got = reader
            .read_exact_or_eof(ext.offset, &mut out[old..old + step])
            .ok()?;
        out.truncate(old + got);
    }
    Some(out)
}

/// Applies NTFS Update Sequence Array (USA) fixups to a mutable MFT record buffer and parses its
/// attributes (`$STANDARD_INFORMATION`, `$FILE_NAME`, `$DATA`).
fn parse_mft_record(
    buf: &mut [u8],
    frn: u64,
    cluster_size: u64,
    capture_resident: bool,
) -> Result<Option<ParsedNtfsRecord>, RecoveryError> {
    if buf.len() < 48 || &buf[0..4] != b"FILE" {
        return Ok(None);
    }

    let usa_offset = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    let usa_count = u16::from_le_bytes([buf[6], buf[7]]) as usize;
    if usa_count > 1 && usa_offset + usa_count * 2 <= buf.len() {
        let usn = [buf[usa_offset], buf[usa_offset + 1]];
        for sector_idx in 1..usa_count {
            let sec_end = sector_idx * 512;
            if sec_end > buf.len() {
                break;
            }
            if buf[sec_end - 2] != usn[0] || buf[sec_end - 1] != usn[1] {
                return Ok(None);
            }
            let rep_off = usa_offset + sector_idx * 2;
            buf[sec_end - 2] = buf[rep_off];
            buf[sec_end - 1] = buf[rep_off + 1];
        }
    }

    let first_attr_off = u16::from_le_bytes([buf[20], buf[21]]) as usize;
    let flags = u16::from_le_bytes([buf[22], buf[23]]);
    let is_in_use = (flags & 0x0001) != 0;
    let is_dir = (flags & 0x0002) != 0;

    if first_attr_off < 42 || first_attr_off >= buf.len() {
        return Ok(None);
    }

    let mut pos = first_attr_off;
    let mut timestamps = RecoveryTimestamps::default();
    let mut best_name: Option<(u8, String, u64)> = None; // (namespace_rank, name, parent_frn)
    let mut resident_data: Option<Vec<u8>> = None;
    let mut data_extents: Vec<Extent> = Vec::new();
    let mut data_size: u64 = 0;

    while pos + 16 <= buf.len() {
        let attr_type = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len =
            u32::from_le_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]) as usize;
        let Some(attr_end) = pos.checked_add(attr_len) else {
            break;
        };
        if attr_len < 16 || attr_end > buf.len() {
            break;
        }
        let attr = &buf[pos..attr_end];
        let non_resident = attr[8] != 0;
        let name_len = attr[9];

        match attr_type {
            // $STANDARD_INFORMATION
            0x10 if !non_resident && attr.len() >= 22 => {
                let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                let val_len = u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                if val_len >= 32
                    && val_off
                        .checked_add(val_len)
                        .is_some_and(|e| e <= attr.len())
                {
                    let std_info = &attr[val_off..val_off + val_len];
                    timestamps.created = filetime_to_utc(u64::from_le_bytes(arr8(std_info, 0)));
                    timestamps.modified = filetime_to_utc(u64::from_le_bytes(arr8(std_info, 8)));
                    timestamps.mft_changed =
                        filetime_to_utc(u64::from_le_bytes(arr8(std_info, 16)));
                    timestamps.accessed = filetime_to_utc(u64::from_le_bytes(arr8(std_info, 24)));
                }
            }
            // $FILE_NAME
            0x30 if !non_resident && attr.len() >= 22 => {
                let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                let val_len = u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                if val_len >= 66
                    && val_off
                        .checked_add(val_len)
                        .is_some_and(|e| e <= attr.len())
                {
                    let fn_attr = &attr[val_off..val_off + val_len];
                    let parent_raw = u64::from_le_bytes(arr8(fn_attr, 0));
                    let parent_frn = parent_raw & 0x0000_FFFF_FFFF_FFFF;
                    let ch_len = usize::from(fn_attr[64]);
                    let ns = fn_attr[65];
                    let name_bytes = ch_len * 2;
                    if 66 + name_bytes <= fn_attr.len() {
                        let units: Vec<u16> = fn_attr[66..66 + name_bytes]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        if let Ok(decoded) = String::from_utf16(&units) {
                            let rank = match ns {
                                1 | 3 => 3, // Win32 or Win32+DOS
                                0 => 2,     // POSIX
                                _ => 1,     // DOS 8.3
                            };
                            let replace = best_name.as_ref().is_none_or(|(r, _, _)| rank > *r);
                            if replace {
                                best_name = Some((rank, decoded, parent_frn));
                            }
                        }
                    }
                }
            }
            // Unnamed $DATA (default stream)
            0x80 if name_len == 0 => {
                if !non_resident {
                    if attr.len() >= 22 {
                        let val_len =
                            u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                        let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                        if val_off
                            .checked_add(val_len)
                            .is_some_and(|e| e <= attr.len())
                        {
                            data_size = val_len as u64;
                            if capture_resident {
                                resident_data = Some(attr[val_off..val_off + val_len].to_vec());
                            }
                        }
                    }
                } else if attr.len() >= 56 {
                    let run_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                    let real_size = u64::from_le_bytes(arr8(attr, 48));
                    data_size = real_size;
                    if run_off < attr.len() {
                        data_extents = decode_data_runs(&attr[run_off..], cluster_size);
                    }
                }
            }
            _ => {}
        }

        pos += attr_len;
    }

    let (name, parent_frn) = match best_name {
        Some((_, n, p)) => (Some(n), Some(p)),
        None => (None, None),
    };

    Ok(Some(ParsedNtfsRecord {
        frn,
        is_in_use,
        is_dir,
        name,
        parent_frn,
        timestamps,
        resident_data,
        data_extents,
        data_size,
    }))
}

/// Decodes NTFS variable-length nonresident data runs into physical byte [`Extent`]s.
#[must_use]
pub fn decode_data_runs(runs: &[u8], cluster_size: u64) -> Vec<Extent> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut cur_lcn: i64 = 0;

    while pos < runs.len() && out.len() < MAX_RUNS_PER_FILE {
        let header = runs[pos];
        if header == 0 {
            break;
        }
        pos += 1;

        let len_bytes = usize::from(header & 0x0F);
        let off_bytes = usize::from((header >> 4) & 0x0F);
        if len_bytes == 0
            || len_bytes > 8
            || off_bytes > 8
            || pos + len_bytes + off_bytes > runs.len()
        {
            break;
        }

        let mut run_len: u64 = 0;
        for i in 0..len_bytes {
            run_len |= u64::from(runs[pos + i]) << (i * 8);
        }
        pos += len_bytes;

        if off_bytes == 0 {
            // Sparse run — emit zero-filled sparse extent and skip advancing LCN.
            if let Some(byte_len) = run_len.checked_mul(cluster_size) {
                out.push(Extent::sparse(byte_len));
            }
            continue;
        }

        let mut delta_lcn: i64 = 0;
        for i in 0..off_bytes {
            delta_lcn |= i64::from(runs[pos + i]) << (i * 8);
        }
        // Sign-extend if highest bit of `off_bytes` is set.
        if (runs[pos + off_bytes - 1] & 0x80) != 0 && off_bytes < 8 {
            delta_lcn |= !0i64 << (off_bytes * 8);
        }
        pos += off_bytes;

        let Some(next_lcn) = cur_lcn.checked_add(delta_lcn) else {
            break;
        };
        if next_lcn < 0 {
            break;
        }
        cur_lcn = next_lcn;

        if let (Ok(lcn_u64), Some(byte_len)) =
            (u64::try_from(cur_lcn), run_len.checked_mul(cluster_size))
            && let Some(byte_off) = lcn_u64.checked_mul(cluster_size)
        {
            out.push(Extent {
                offset: byte_off,
                length: byte_len,
            });
        }
    }

    out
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
