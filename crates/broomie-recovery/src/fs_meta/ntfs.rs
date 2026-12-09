//! NTFS `$MFT` deleted-record parser, `$Bitmap` free-cluster extractor, USA fixup handler,
//! runlist decoder, resident/compressed `$DATA` (`LZNT1` + `WOF`), Alternate Data Streams (`ADS`),
//! `$ATTRIBUTE_LIST` (`0x20`) extension chasing, and `$UsnJrnl` (`$J`) / `$LogFile` timeline
//! extraction.
//!
//! Adapted from `sudo-py-dev/reclaim` (`ntfs.rs`, `allocation/ntfs.rs`) under the MIT License.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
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
const NTFS_LOGFILE_FRN: u64 = 2;
const MAX_ATTR_LIST_EXT_RECORDS: usize = 64;
const MAX_NTFS_DECOMP_BYTES: usize = 4 * 1024 * 1024;
const MAX_USN_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_LOGFILE_BYTES: usize = 8 * 1024 * 1024;
const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;

/// WOF FileProvider compression algorithm parsed from `$REPARSE_POINT` (`0xC0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WofCompressionAlgorithm {
    /// XPRESS 4 KiB chunks (`0`).
    Xpress4k,
    /// LZX 32 KiB chunks (`1`).
    Lzx,
    /// XPRESS 8 KiB chunks (`2`).
    Xpress8k,
    /// XPRESS 16 KiB chunks (`3`).
    Xpress16k,
    /// Unknown algorithm ID.
    Unknown(u32),
}

impl WofCompressionAlgorithm {
    const fn chunk_size(self) -> usize {
        match self {
            Self::Xpress4k => 4096,
            Self::Xpress8k => 8192,
            Self::Xpress16k => 16384,
            Self::Lzx => 32768,
            Self::Unknown(_) => 4096,
        }
    }
}

/// Parsed NTFS `$UsnJrnl:$J` (`USN_RECORD_V2` / `USN_RECORD_V3`) journal entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsUsnRecord {
    /// Update Sequence Number (`usn`).
    pub usn: u64,
    /// Record timestamp (UTC).
    pub timestamp: Option<DateTime<Utc>>,
    /// Raw USN reason bitmask (`0x0000_0200` = `FILE_DELETE`, `0x0000_1000` = `RENAME_OLD_NAME`).
    pub reason: u32,
    /// File Reference Number (48-bit MFT index).
    pub frn: u64,
    /// Parent directory File Reference Number (48-bit MFT index).
    pub parent_frn: u64,
    /// Filename stored in the USN record.
    pub file_name: String,
    /// `true` if `reason` indicates deletion or rename-away (`FILE_DELETE` / `RENAME_OLD_NAME`).
    pub is_deletion: bool,
}

/// Parsed NTFS `$LogFile` `RSTR` / `RCRD` header summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsLogFileHeader {
    /// Current LSN from the `RSTR` restart area, if present.
    pub rstr_lsn: Option<u64>,
    /// Number of valid `RCRD` log pages observed.
    pub rcrd_count: usize,
    /// `last_lsn` values extracted from `RCRD` headers.
    pub last_lsns: Vec<u64>,
}

/// Combined `$UsnJrnl:$J` + `$LogFile` forensic timeline report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsJournalTimeline {
    /// Parsed USN journal entries (newest or stream order).
    pub usn_records: Vec<NtfsUsnRecord>,
    /// Parsed `$LogFile` `RSTR` / `RCRD` header metadata, if `$LogFile` was readable.
    pub logfile: Option<NtfsLogFileHeader>,
}

#[derive(Debug, Clone)]
struct NamedDataStream {
    stream_name: String,
    resident_data: Option<Vec<u8>>,
    data_extents: Vec<Extent>,
    data_size: u64,
    compression_unit_clusters: u64,
}

#[derive(Debug, Clone)]
struct AttrListEntry {
    attr_type: u32,
    start_vcn: u64,
    ext_frn: u64,
}

#[derive(Debug, Clone)]
struct ParsedNtfsRecord {
    frn: u64,
    base_frn: u64,
    is_in_use: bool,
    is_dir: bool,
    name: Option<String>,
    parent_frn: Option<u64>,
    timestamps: RecoveryTimestamps,
    resident_data: Option<Vec<u8>>,
    data_extents: Vec<Extent>,
    data_size: u64,
    is_compressed: bool,
    compression_unit_clusters: u64,
    wof_algorithm: Option<WofCompressionAlgorithm>,
    ads_streams: Vec<NamedDataStream>,
    attr_list_entries: Vec<AttrListEntry>,
    attr_list_extents: Vec<Extent>,
    attr_list_size: u64,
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
                    if parsed.base_frn != 0 {
                        // Extension MFT record; chased via its base record's $ATTRIBUTE_LIST.
                        record_index += 1;
                        continue;
                    }

                    // Chase $ATTRIBUTE_LIST (0x20) external attributes if present.
                    if (!parsed.attr_list_entries.is_empty()
                        || !parsed.attr_list_extents.is_empty())
                        && !parsed.is_dir
                    {
                        chase_attribute_list(
                            reader,
                            &mft_extents,
                            mft_record_size,
                            cluster_size,
                            allow_resident,
                            &mut parsed,
                        );
                    }

                    // Decode compressed LZNT1 or WOF overlay payloads into resident_data when
                    // within memory budget so callers receive plaintext bytes directly.
                    if allow_resident
                        && !parsed.is_in_use
                        && !parsed.is_dir
                        && parsed.resident_data.is_none()
                    {
                        try_materialize_ntfs_compressed_payload(reader, cluster_size, &mut parsed);
                    }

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
                            || parsed.resident_data.as_ref().is_some_and(|d| !d.is_empty())
                            || !parsed.ads_streams.is_empty())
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

        let has_default_data =
            rec.data_size > 0 || rec.resident_data.as_ref().is_some_and(|d| !d.is_empty());

        if has_default_data {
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
                kind: if rec.wof_algorithm.is_some() {
                    "NTFS WOF Compressed Deleted File".to_string()
                } else if rec.is_compressed {
                    "NTFS LZNT1 Compressed Deleted File".to_string()
                } else {
                    "NTFS Deleted File".to_string()
                },
                category,
                extension: if ext.is_empty() {
                    "bin".to_string()
                } else {
                    ext.clone()
                },
                original_name: Some(orig_name.clone()),
                virtual_path: virtual_path.clone(),
                offset: primary_offset,
                extents: rec.data_extents,
                size_bytes,
                validation,
                recoverability: Recoverability::Unverified,
                timestamps: rec.timestamps.clone(),
                resident_data: rec.resident_data,
            });
        }

        // Emit Alternate Data Streams (`file.txt:stream`) as distinct recoverable candidates.
        for ads in rec.ads_streams {
            if ads.stream_name == "WofCompressedData" && rec.wof_algorithm.is_some() {
                continue;
            }
            if ads.data_size == 0 && ads.resident_data.as_ref().is_none_or(Vec::is_empty) {
                continue;
            }
            let ads_orig_name = format!("{orig_name}:{}", ads.stream_name);
            let ads_safe_leaf = portable_name(&ads_orig_name);
            let (ads_cat, ads_ext) = classify_filename(&ads_safe_leaf);
            let ads_vpath = virtual_path
                .as_deref()
                .and_then(|vp| {
                    vp.rsplit_once('/')
                        .map(|(dir, _)| format!("{dir}/{ads_safe_leaf}"))
                })
                .or_else(|| Some(format!("<Deleted Root>/{ads_safe_leaf}")));
            let ads_offset = ads
                .data_extents
                .iter()
                .find(|e| !e.is_sparse())
                .map_or(0, |e| e.offset);
            let ads_size = if let Some(ref rd) = ads.resident_data {
                rd.len() as u64
            } else {
                ads.data_size
            };
            let id = *next_candidate_id;
            *next_candidate_id += 1;

            candidates.push(RecoveryCandidate {
                id,
                tier: RecoveryTier::FilesystemMetadata,
                kind: "NTFS Alternate Data Stream".to_string(),
                category: ads_cat,
                extension: if ads_ext.is_empty() {
                    "bin".to_string()
                } else {
                    ads_ext
                },
                original_name: Some(ads_orig_name),
                virtual_path: ads_vpath,
                offset: ads_offset,
                extents: ads.data_extents,
                size_bytes: ads_size,
                validation: if ads.resident_data.is_some() {
                    ValidationLevel::Validated
                } else {
                    ValidationLevel::Heuristic
                },
                recoverability: Recoverability::Unverified,
                timestamps: rec.timestamps.clone(),
                resident_data: ads.resident_data,
            });
        }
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

    let base_frn = u64::from_le_bytes(arr8(buf, 32)) & 0x0000_FFFF_FFFF_FFFF;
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
    let mut is_compressed = false;
    let mut compression_unit_clusters: u64 = 16;
    let mut wof_algorithm: Option<WofCompressionAlgorithm> = None;
    let mut ads_streams: Vec<NamedDataStream> = Vec::new();
    let mut attr_list_entries: Vec<AttrListEntry> = Vec::new();
    let mut attr_list_extents: Vec<Extent> = Vec::new();
    let mut attr_list_size: u64 = 0;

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
        let name_len = usize::from(attr[9]);
        let name_off = usize::from(u16::from_le_bytes([attr[10], attr[11]]));
        let attr_flags = u16::from_le_bytes([attr[12], attr[13]]);

        let attr_name = if name_len > 0 {
            let nb = name_len.saturating_mul(2);
            if name_off.checked_add(nb).is_some_and(|e| e <= attr.len()) {
                let units: Vec<u16> = attr[name_off..name_off + nb]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16(&units).ok()
            } else {
                None
            }
        } else {
            None
        };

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
            // $ATTRIBUTE_LIST (0x20)
            0x20 => {
                if !non_resident && attr.len() >= 22 {
                    let val_len =
                        u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                    let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                    if val_off
                        .checked_add(val_len)
                        .is_some_and(|e| e <= attr.len())
                    {
                        parse_attribute_list_bytes(
                            &attr[val_off..val_off + val_len],
                            &mut attr_list_entries,
                        );
                    }
                } else if non_resident && attr.len() >= 56 {
                    let run_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                    attr_list_size = u64::from_le_bytes(arr8(attr, 48));
                    if run_off < attr.len() {
                        attr_list_extents = decode_data_runs(&attr[run_off..], cluster_size);
                    }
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
            // $DATA (unnamed default stream OR named ADS)
            0x80 => {
                let comp = (attr_flags & 0x0001) != 0;
                if name_len == 0 {
                    is_compressed |= comp;
                    if !non_resident {
                        if attr.len() >= 22 {
                            let val_len =
                                u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]])
                                    as usize;
                            let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                            if val_off
                                .checked_add(val_len)
                                .is_some_and(|e| e <= attr.len())
                            {
                                data_size = data_size.max(val_len as u64);
                                if capture_resident && resident_data.is_none() {
                                    resident_data = Some(attr[val_off..val_off + val_len].to_vec());
                                }
                            }
                        }
                    } else if attr.len() >= 56 {
                        let run_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                        let comp_unit_shift = attr[34];
                        if comp_unit_shift > 0 && comp_unit_shift <= 8 {
                            compression_unit_clusters = 1u64 << comp_unit_shift;
                        }
                        let real_size = u64::from_le_bytes(arr8(attr, 48));
                        data_size = data_size.max(real_size);
                        if run_off < attr.len() {
                            data_extents.extend(decode_data_runs(&attr[run_off..], cluster_size));
                        }
                    }
                } else if let Some(stream_name) = attr_name {
                    let mut ads = NamedDataStream {
                        stream_name,
                        resident_data: None,
                        data_extents: Vec::new(),
                        data_size: 0,
                        compression_unit_clusters: 16,
                    };
                    if !non_resident && attr.len() >= 22 {
                        let val_len =
                            u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                        let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                        if val_off
                            .checked_add(val_len)
                            .is_some_and(|e| e <= attr.len())
                        {
                            ads.data_size = val_len as u64;
                            if capture_resident || ads.stream_name == "WofCompressedData" {
                                ads.resident_data = Some(attr[val_off..val_off + val_len].to_vec());
                            }
                        }
                    } else if non_resident && attr.len() >= 56 {
                        let run_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                        let comp_unit_shift = attr[34];
                        if comp_unit_shift > 0 && comp_unit_shift <= 8 {
                            ads.compression_unit_clusters = 1u64 << comp_unit_shift;
                        }
                        ads.data_size = u64::from_le_bytes(arr8(attr, 48));
                        if run_off < attr.len() {
                            ads.data_extents = decode_data_runs(&attr[run_off..], cluster_size);
                        }
                    }
                    ads_streams.push(ads);
                }
            }
            // $REPARSE_POINT (0xC0) — detect WOF overlay (`IO_REPARSE_TAG_WOF = 0x8000_0017`)
            0xC0 if !non_resident && attr.len() >= 22 => {
                let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                let val_len = u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                if val_len >= 24
                    && val_off
                        .checked_add(val_len)
                        .is_some_and(|e| e <= attr.len())
                {
                    let rp = &attr[val_off..val_off + val_len];
                    let tag = u32::from_le_bytes([rp[0], rp[1], rp[2], rp[3]]);
                    if tag == IO_REPARSE_TAG_WOF {
                        // ReparseData(8..) -> WOF_EXTERNAL_INFO (version@8, provider@12) ->
                        // WOF_FILE_COMPRESSION_INFO_V1 (version@16, alg@20).
                        let alg_raw = u32::from_le_bytes([rp[20], rp[21], rp[22], rp[23]]);
                        wof_algorithm = Some(match alg_raw {
                            0 => WofCompressionAlgorithm::Xpress4k,
                            1 => WofCompressionAlgorithm::Lzx,
                            2 => WofCompressionAlgorithm::Xpress8k,
                            3 => WofCompressionAlgorithm::Xpress16k,
                            other => WofCompressionAlgorithm::Unknown(other),
                        });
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
        base_frn,
        is_in_use,
        is_dir,
        name,
        parent_frn,
        timestamps,
        resident_data,
        data_extents,
        data_size,
        is_compressed,
        compression_unit_clusters,
        wof_algorithm,
        ads_streams,
        attr_list_entries,
        attr_list_extents,
        attr_list_size,
    }))
}

fn parse_attribute_list_bytes(raw: &[u8], out: &mut Vec<AttrListEntry>) {
    let mut pos = 0usize;
    while pos + 26 <= raw.len() && out.len() < 1024 {
        let attr_type = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        let rec_len = u16::from_le_bytes([raw[pos + 4], raw[pos + 5]]) as usize;
        if rec_len < 26 || pos.checked_add(rec_len).is_none_or(|e| e > raw.len()) {
            break;
        }
        let start_vcn = u64::from_le_bytes(arr8(raw, pos + 8));
        let ext_frn = u64::from_le_bytes(arr8(raw, pos + 16)) & 0x0000_FFFF_FFFF_FFFF;
        out.push(AttrListEntry {
            attr_type,
            start_vcn,
            ext_frn,
        });
        pos += rec_len;
    }
}

fn chase_attribute_list(
    reader: &dyn ReadAt,
    mft_extents: &[Extent],
    mft_record_size: usize,
    cluster_size: u64,
    capture_resident: bool,
    base: &mut ParsedNtfsRecord,
) {
    if !base.attr_list_extents.is_empty()
        && base.attr_list_size > 0
        && let Some(raw_al) = read_extents_capped(
            reader,
            &base.attr_list_extents,
            base.attr_list_size,
            256 * 1024,
        )
    {
        parse_attribute_list_bytes(&raw_al, &mut base.attr_list_entries);
    }

    let mut visited_frns: HashSet<u64> = HashSet::new();
    visited_frns.insert(base.frn);
    let mut chased_data_runs: Vec<(u64, Vec<Extent>)> = Vec::new();
    let mut saw_external_data = false;

    let mut entries = base.attr_list_entries.clone();
    entries.sort_by_key(|e| (e.attr_type, e.start_vcn));

    for entry in entries {
        if visited_frns.len() >= MAX_ATTR_LIST_EXT_RECORDS {
            break;
        }
        if entry.ext_frn == base.frn || !visited_frns.insert(entry.ext_frn) {
            continue;
        }
        let Some(mut ext_buf) =
            read_mft_record_by_index(reader, mft_extents, entry.ext_frn, mft_record_size)
        else {
            continue;
        };
        let Ok(Some(ext_rec)) =
            parse_mft_record(&mut ext_buf, entry.ext_frn, cluster_size, capture_resident)
        else {
            continue;
        };
        if base.name.is_none() && ext_rec.name.is_some() {
            base.name = ext_rec.name;
            base.parent_frn = ext_rec.parent_frn;
        }
        if base.wof_algorithm.is_none() && ext_rec.wof_algorithm.is_some() {
            base.wof_algorithm = ext_rec.wof_algorithm;
        }
        base.is_compressed |= ext_rec.is_compressed;
        base.data_size = base.data_size.max(ext_rec.data_size);
        if base.resident_data.is_none() && ext_rec.resident_data.is_some() {
            base.resident_data = ext_rec.resident_data;
        }
        if !ext_rec.data_extents.is_empty() {
            saw_external_data = true;
            chased_data_runs.push((entry.start_vcn, ext_rec.data_extents));
        }
        for ads in ext_rec.ads_streams {
            base.ads_streams.push(ads);
        }
    }

    if saw_external_data {
        chased_data_runs.sort_by_key(|(vcn, _)| *vcn);
        for (_, exts) in chased_data_runs {
            base.data_extents.extend(exts);
        }
    }
}

/// Pure-Rust strictly bounded Microsoft `LZNT1` decompressor (used by NTFS `$DATA` compression).
pub fn decompress_lznt1_bounded(compressed: &[u8], cap: usize) -> Option<Vec<u8>> {
    if compressed.is_empty() || cap == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut ip = 0usize;

    while ip + 2 <= compressed.len() && out.len() < cap {
        let hdr = u16::from_le_bytes([compressed[ip], compressed[ip + 1]]);
        ip += 2;
        if hdr == 0 {
            break;
        }
        let chunk_len = usize::from(hdr & 0x0FFF) + 1;
        let is_compressed = (hdr & 0x8000) != 0;
        let chunk_end = ip.checked_add(chunk_len)?;
        if chunk_end > compressed.len() {
            return None;
        }
        let chunk_start_out = out.len();

        if !is_compressed {
            let take = chunk_len.min(cap - out.len());
            out.extend_from_slice(&compressed[ip..ip + take]);
            ip = chunk_end;
            continue;
        }

        while ip < chunk_end && out.len() < cap {
            let flags = compressed[ip];
            ip += 1;
            for bit in 0..8 {
                if ip >= chunk_end || out.len() >= cap {
                    break;
                }
                if (flags & (1 << bit)) == 0 {
                    out.push(compressed[ip]);
                    ip += 1;
                } else {
                    if ip + 2 > chunk_end {
                        return None;
                    }
                    let token = u16::from_le_bytes([compressed[ip], compressed[ip + 1]]);
                    ip += 2;
                    let chunk_out_pos = out.len() - chunk_start_out;
                    let mut l_bits = 12u32;
                    let mut threshold = 16usize;
                    while chunk_out_pos > threshold {
                        threshold <<= 1;
                        l_bits = l_bits.saturating_sub(1);
                    }
                    let len_mask = (1usize << l_bits) - 1;
                    let match_len = (usize::from(token) & len_mask) + 3;
                    let disp = (usize::from(token) >> l_bits) + 1;
                    if disp > chunk_out_pos || out.len().checked_add(match_len)? > cap {
                        return None;
                    }
                    for _ in 0..match_len {
                        let b = out[out.len() - disp];
                        out.push(b);
                    }
                }
            }
        }
    }

    (!out.is_empty()).then_some(out)
}

/// Pure-Rust bounded XPRESS Huffman decompressor (MS-XCA §2.2) for `WofCompressedData` chunks.
pub fn decompress_xpress_huffman_bounded(src: &[u8], expected_len: usize) -> Option<Vec<u8>> {
    if src.len() < 256 || expected_len == 0 || expected_len > MAX_NTFS_DECOMP_BYTES {
        return None;
    }
    let mut lengths = [0u8; 512];
    for (i, &b) in src[..256].iter().enumerate() {
        lengths[i * 2] = b & 0x0F;
        lengths[i * 2 + 1] = b >> 4;
    }
    let max_len = *lengths.iter().max().unwrap_or(&0);
    if max_len == 0 || max_len > 15 {
        return None;
    }

    // Build canonical MSB-first Huffman decode table of size `1 << max_len`.
    let table_sz = 1usize << max_len;
    let mut sym_table = vec![0u16; table_sz];
    let mut len_table = vec![0u8; table_sz];
    let mut idx = 0usize;
    for bits in 1..=max_len {
        let span = 1usize << (max_len - bits);
        for (sym, &l) in lengths.iter().enumerate() {
            if l == bits {
                for _ in 0..span {
                    if idx >= table_sz {
                        return None;
                    }
                    sym_table[idx] = sym as u16;
                    len_table[idx] = bits;
                    idx += 1;
                }
            }
        }
    }
    if idx != table_sz {
        return None;
    }

    let mut pos = 256usize;
    let mut bit_buf = 0u32;
    let mut bits_left = 0u8;
    let refill = |src: &[u8], pos: &mut usize, bit_buf: &mut u32, bits_left: &mut u8| {
        if *bits_left <= 16 && *pos + 1 < src.len() {
            let w = u32::from(u16::from_le_bytes([src[*pos], src[*pos + 1]]));
            *pos += 2;
            *bit_buf |= w << (16 - *bits_left);
            *bits_left += 16;
        }
    };

    refill(src, &mut pos, &mut bit_buf, &mut bits_left);
    refill(src, &mut pos, &mut bit_buf, &mut bits_left);

    let mut out = Vec::with_capacity(expected_len);
    while out.len() < expected_len {
        refill(src, &mut pos, &mut bit_buf, &mut bits_left);
        if bits_left == 0 {
            break;
        }
        let lookup = (bit_buf >> (32 - max_len)) as usize;
        let sym = sym_table[lookup];
        let blen = len_table[lookup];
        if blen == 0 || blen > bits_left {
            return None;
        }
        bit_buf <<= blen;
        bits_left -= blen;

        if sym < 256 {
            out.push(sym as u8);
        } else {
            let code = sym - 256;
            let disp_bits = (code >> 4) as u8;
            let mut match_len = usize::from(code & 0x0F);
            if match_len == 15 {
                let extra_b = *src.get(pos)?;
                pos += 1;
                if extra_b == 255 {
                    if pos + 2 > src.len() {
                        return None;
                    }
                    let l16 = usize::from(u16::from_le_bytes([src[pos], src[pos + 1]]));
                    pos += 2;
                    if l16 == 0 {
                        if pos + 4 > src.len() {
                            return None;
                        }
                        match_len = u32::from_le_bytes([
                            src[pos],
                            src[pos + 1],
                            src[pos + 2],
                            src[pos + 3],
                        ]) as usize;
                        pos += 4;
                    } else {
                        match_len = l16;
                    }
                } else {
                    match_len = usize::from(extra_b) + 15;
                }
            }
            match_len += 3;

            refill(src, &mut pos, &mut bit_buf, &mut bits_left);
            if disp_bits > bits_left {
                return None;
            }
            let disp_extra = if disp_bits > 0 {
                let v = (bit_buf >> (32 - disp_bits)) as usize;
                bit_buf <<= disp_bits;
                bits_left -= disp_bits;
                v
            } else {
                0
            };
            let disp = (1usize << disp_bits) + disp_extra;
            if disp > out.len() || out.len().checked_add(match_len)? > expected_len {
                return None;
            }
            for _ in 0..match_len {
                let b = out[out.len() - disp];
                out.push(b);
            }
        }
    }

    (out.len() == expected_len).then_some(out)
}

/// Decodes a `WofCompressedData` overlay stream given the uncompressed `logical_size` and
/// [`WofCompressionAlgorithm`].
pub fn decompress_wof_overlay(
    raw: &[u8],
    logical_size: u64,
    alg: WofCompressionAlgorithm,
) -> Option<Vec<u8>> {
    let target = usize::try_from(logical_size).ok()?;
    if target == 0 || target > MAX_NTFS_DECOMP_BYTES {
        return None;
    }
    if matches!(
        alg,
        WofCompressionAlgorithm::Lzx | WofCompressionAlgorithm::Unknown(_)
    ) {
        return None;
    }
    let chunk_sz = alg.chunk_size();
    let num_chunks = target.div_ceil(chunk_sz);
    if num_chunks == 0 {
        return None;
    }
    let table_entries = num_chunks - 1;
    let table_bytes = table_entries.checked_mul(4)?;
    if table_bytes > raw.len() {
        return None;
    }

    let mut offsets = Vec::with_capacity(num_chunks + 1);
    offsets.push(table_bytes);
    for i in 0..table_entries {
        let rel = u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]])
            as usize;
        let abs = table_bytes.checked_add(rel)?;
        if abs > raw.len() || abs < *offsets.last()? {
            return None;
        }
        offsets.push(abs);
    }
    offsets.push(raw.len());

    let mut out = Vec::with_capacity(target);
    for c in 0..num_chunks {
        let s = offsets[c];
        let e = offsets[c + 1];
        let expected = (target - out.len()).min(chunk_sz);
        let slice = &raw[s..e];
        if slice.len() == expected {
            out.extend_from_slice(slice);
        } else {
            let dec = decompress_xpress_huffman_bounded(slice, expected)?;
            out.extend_from_slice(&dec);
        }
    }
    (out.len() == target).then_some(out)
}

fn try_materialize_ntfs_compressed_payload(
    reader: &dyn ReadAt,
    cluster_size: u64,
    rec: &mut ParsedNtfsRecord,
) {
    // 1. WOF overlay: `$REPARSE_POINT` (IO_REPARSE_TAG_WOF) + `WofCompressedData` ADS.
    if let Some(alg) = rec.wof_algorithm
        && let Some(wof_ads) = rec
            .ads_streams
            .iter()
            .find(|s| s.stream_name == "WofCompressedData")
    {
        let raw_wof = if let Some(ref rd) = wof_ads.resident_data {
            Some(rd.clone())
        } else if !wof_ads.data_extents.is_empty() {
            read_extents_capped(
                reader,
                &wof_ads.data_extents,
                wof_ads.data_size,
                MAX_NTFS_DECOMP_BYTES,
            )
        } else {
            None
        };
        if let Some(buf) = raw_wof
            && let Some(dec) = decompress_wof_overlay(&buf, rec.data_size, alg)
        {
            rec.resident_data = Some(dec);
            return;
        }
    }

    // 2. Native NTFS LZNT1 compressed non-resident `$DATA`.
    if rec.is_compressed
        && !rec.data_extents.is_empty()
        && rec.data_size > 0
        && rec.data_size <= MAX_NTFS_DECOMP_BYTES as u64
    {
        let cu_bytes = rec
            .compression_unit_clusters
            .saturating_mul(cluster_size)
            .max(cluster_size);
        let target = rec.data_size as usize;
        let mut out = Vec::with_capacity(target);
        let mut cu_buf = Vec::new();
        let mut cu_logical = 0u64;

        for ext in &rec.data_extents {
            if out.len() >= target {
                break;
            }
            if ext.is_sparse() {
                if !cu_buf.is_empty() {
                    if let Some(dec) = decompress_lznt1_bounded(&cu_buf, cu_bytes as usize) {
                        let take = dec.len().min(target - out.len());
                        out.extend_from_slice(&dec[..take]);
                    } else {
                        return;
                    }
                    cu_buf.clear();
                    cu_logical = 0;
                } else {
                    let zeros =
                        usize::try_from(ext.length.min((target - out.len()) as u64)).unwrap_or(0);
                    out.resize(out.len() + zeros, 0);
                }
                continue;
            }

            let read_len =
                usize::try_from(ext.length.min(MAX_NTFS_DECOMP_BYTES as u64)).unwrap_or(0);
            if read_len == 0 {
                continue;
            }
            let old = cu_buf.len();
            cu_buf.resize(old + read_len, 0);
            let got = reader
                .read_exact_or_eof(ext.offset, &mut cu_buf[old..])
                .unwrap_or(0);
            cu_buf.truncate(old + got);
            cu_logical = cu_logical.saturating_add(got as u64);

            if cu_logical >= cu_bytes {
                let take = cu_buf.len().min(target - out.len());
                out.extend_from_slice(&cu_buf[..take]);
                cu_buf.clear();
                cu_logical = 0;
            }
        }

        if !cu_buf.is_empty() && out.len() < target {
            if let Some(dec) = decompress_lznt1_bounded(&cu_buf, target - out.len()) {
                let take = dec.len().min(target - out.len());
                out.extend_from_slice(&dec[..take]);
            } else {
                let take = cu_buf.len().min(target - out.len());
                out.extend_from_slice(&cu_buf[..take]);
            }
        }

        if !out.is_empty() {
            out.truncate(target);
            rec.resident_data = Some(out);
        }
    }
}

/// Parses raw `$UsnJrnl:$J` change log bytes (`USN_RECORD_V2` and `USN_RECORD_V3`), skipping
/// zero-filled sparse regions cleanly.
#[must_use]
pub fn parse_usn_journal_j(data: &[u8]) -> Vec<NtfsUsnRecord> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    let cap = data.len().min(MAX_USN_JOURNAL_BYTES);

    while pos + 8 <= cap && records.len() < 100_000 {
        let rec_len =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        if rec_len == 0 {
            // Sparse/zero-filled padding: advance by 8 bytes.
            pos += 8;
            continue;
        }
        if rec_len < 60 || pos.checked_add(rec_len).is_none_or(|e| e > cap) {
            break;
        }
        let rec = &data[pos..pos + rec_len];
        let major = u16::from_le_bytes([rec[4], rec[5]]);
        let parsed = match major {
            2 if rec_len >= 60 => {
                let frn = u64::from_le_bytes(arr8(rec, 8)) & 0x0000_FFFF_FFFF_FFFF;
                let parent_frn = u64::from_le_bytes(arr8(rec, 16)) & 0x0000_FFFF_FFFF_FFFF;
                let usn = u64::from_le_bytes(arr8(rec, 24));
                let timestamp = filetime_to_utc(u64::from_le_bytes(arr8(rec, 32)));
                let reason = u32::from_le_bytes([rec[40], rec[41], rec[42], rec[43]]);
                let name_len = usize::from(u16::from_le_bytes([rec[56], rec[57]]));
                let name_off = usize::from(u16::from_le_bytes([rec[58], rec[59]]));
                decode_usn_name(rec, name_off, name_len).map(|file_name| NtfsUsnRecord {
                    usn,
                    timestamp,
                    reason,
                    frn,
                    parent_frn,
                    file_name,
                    is_deletion: (reason & 0x0000_1200) != 0,
                })
            }
            3 if rec_len >= 76 => {
                let frn = u64::from_le_bytes(arr8(rec, 8)) & 0x0000_FFFF_FFFF_FFFF;
                let parent_frn = u64::from_le_bytes(arr8(rec, 24)) & 0x0000_FFFF_FFFF_FFFF;
                let usn = u64::from_le_bytes(arr8(rec, 40));
                let timestamp = filetime_to_utc(u64::from_le_bytes(arr8(rec, 48)));
                let reason = u32::from_le_bytes([rec[56], rec[57], rec[58], rec[59]]);
                let name_len = usize::from(u16::from_le_bytes([rec[72], rec[73]]));
                let name_off = usize::from(u16::from_le_bytes([rec[74], rec[75]]));
                decode_usn_name(rec, name_off, name_len).map(|file_name| NtfsUsnRecord {
                    usn,
                    timestamp,
                    reason,
                    frn,
                    parent_frn,
                    file_name,
                    is_deletion: (reason & 0x0000_1200) != 0,
                })
            }
            _ => None,
        };
        if let Some(r) = parsed {
            records.push(r);
        }
        pos += (rec_len + 7) & !7;
    }

    records
}

fn decode_usn_name(rec: &[u8], name_off: usize, name_len: usize) -> Option<String> {
    if name_len == 0 || name_off.checked_add(name_len).is_none_or(|e| e > rec.len()) {
        return None;
    }
    let units: Vec<u16> = rec[name_off..name_off + name_len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).ok()
}

/// Parses NTFS `$LogFile` `RSTR` restart areas and `RCRD` log page headers.
#[must_use]
pub fn parse_ntfs_logfile(data: &[u8]) -> NtfsLogFileHeader {
    const PAGE_SIZE: usize = 4096;
    let cap = data.len().min(MAX_LOGFILE_BYTES);
    let mut rstr_lsn: Option<u64> = None;
    let mut rcrd_count = 0usize;
    let mut last_lsns = Vec::new();

    for page in data[..cap].chunks(PAGE_SIZE) {
        if page.len() < 64 {
            break;
        }
        if &page[0..4] == b"RSTR" {
            let restart_off = usize::from(u16::from_le_bytes([page[24], page[25]]));
            if restart_off + 8 <= page.len() {
                let lsn = u64::from_le_bytes(arr8(page, restart_off));
                if lsn > 0 {
                    rstr_lsn = Some(rstr_lsn.map_or(lsn, |cur| cur.max(lsn)));
                }
            }
        } else if &page[0..4] == b"RCRD" {
            rcrd_count += 1;
            let last_lsn = u64::from_le_bytes(arr8(page, 8));
            if last_lsn > 0 {
                last_lsns.push(last_lsn);
            }
        }
    }

    NtfsLogFileHeader {
        rstr_lsn,
        rcrd_count,
        last_lsns,
    }
}

/// Extracts `$UsnJrnl:$J` deletion records and `$LogFile` (`RSTR`/`RCRD`) metadata directly
/// from an NTFS volume/image strictly read-only.
pub fn extract_ntfs_journal_timeline(
    reader: &dyn ReadAt,
) -> Result<NtfsJournalTimeline, RecoveryError> {
    let mut boot = [0u8; 512];
    if reader.read_exact_or_eof(0, &mut boot)? < 80 || &boot[3..11] != b"NTFS    " {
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
    let mft_lcn = u64::from_le_bytes(arr8(&boot, 48));
    let raw_mft_rec_size = boot[64] as i8;
    let mft_record_size = if raw_mft_rec_size < 0 {
        1usize
            .checked_shl(u32::from(raw_mft_rec_size.unsigned_abs()))
            .unwrap_or(1024)
    } else {
        usize::try_from(u64::from(raw_mft_rec_size as u8) * cluster_size).unwrap_or(1024)
    }
    .clamp(512, 65536);

    let mft_start = mft_lcn.saturating_mul(cluster_size);
    let mut mft0 = vec![0u8; mft_record_size];
    let mft_extents = if reader.read_exact_or_eof(mft_start, &mut mft0)? == mft_record_size
        && let Ok(Some(rec0)) = parse_mft_record(&mut mft0, 0, cluster_size, false)
        && !rec0.data_extents.is_empty()
    {
        rec0.data_extents
    } else {
        vec![Extent {
            offset: mft_start,
            length: reader
                .len()?
                .saturating_sub(mft_start)
                .min(64 * 1024 * 1024),
        }]
    };

    let logfile = if let Some(mut lf_buf) =
        read_mft_record_by_index(reader, &mft_extents, NTFS_LOGFILE_FRN, mft_record_size)
        && let Ok(Some(lf_rec)) =
            parse_mft_record(&mut lf_buf, NTFS_LOGFILE_FRN, cluster_size, true)
    {
        let raw_lf = if let Some(rd) = lf_rec.resident_data {
            Some(rd)
        } else if !lf_rec.data_extents.is_empty() {
            read_extents_capped(
                reader,
                &lf_rec.data_extents,
                lf_rec.data_size,
                MAX_LOGFILE_BYTES,
            )
        } else {
            None
        };
        raw_lf.map(|b| parse_ntfs_logfile(&b))
    } else {
        None
    };

    let mut usn_records = Vec::new();
    let total_mft_recs = mft_extents
        .iter()
        .map(|e| e.length / (mft_record_size as u64))
        .sum::<u64>()
        .min(65_536);
    for idx in 0..total_mft_recs {
        let Some(mut buf) = read_mft_record_by_index(reader, &mft_extents, idx, mft_record_size)
        else {
            continue;
        };
        if let Ok(Some(rec)) = parse_mft_record(&mut buf, idx, cluster_size, true)
            && rec.name.as_deref() == Some("$UsnJrnl")
            && let Some(j_stream) = rec.ads_streams.iter().find(|s| s.stream_name == "$J")
        {
            let raw_j = if let Some(ref rd) = j_stream.resident_data {
                Some(rd.clone())
            } else if !j_stream.data_extents.is_empty() {
                read_extents_capped(
                    reader,
                    &j_stream.data_extents,
                    j_stream.data_size,
                    MAX_USN_JOURNAL_BYTES,
                )
            } else {
                None
            };
            if let Some(j_bytes) = raw_j {
                usn_records = parse_usn_journal_j(&j_bytes);
            }
            break;
        }
    }

    Ok(NtfsJournalTimeline {
        usn_records,
        logfile,
    })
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
