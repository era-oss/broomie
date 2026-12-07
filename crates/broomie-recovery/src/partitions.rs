//! Strictly read-only lost partition search (Primary MBR/GPT, Backup GPT CRC32 recovery,
//! and filesystem superblock / boot-sector signature scan).
//!
//! # Safety Invariant
//! This module NEVER opens any source device or image writable and NEVER modifies MBR/GPT
//! partition tables on disk. All discovered partitions are virtual read-only candidates that can
//! be scanned via [`crate::SliceReadAt`] or [`crate::scan_partition_slice`].

use std::collections::HashSet;
use std::path::Path;

use tokio_util::sync::CancellationToken;

use crate::drives::detect_partition_scheme;
use crate::drives::partition::{format_mixed_endian_guid, parse_gpt, parse_mbr};
use crate::io_engine::{ReadAt, SourceFile};
use crate::model::{
    LostPartitionCandidate, LostPartitionReport, LostPartitionStatus, PartitionConfidence,
    PartitionDiscoverySource, PartitionEntry, PartitionScheme, RecoveryError,
};

const READ_ONLY_NOTICE: &str = "Strictly read-only virtual inspection: source media and MBR/GPT tables were never modified. Scan any candidate virtually via SliceReadAt.";

/// Threshold at or below which signature scanning uses a fine 4 KiB step (`64 MiB`).
const FINE_SCAN_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;

const FINE_SCAN_STEP: u64 = 4096;
const COARSE_SCAN_STEP: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
struct ProbedFs {
    filesystem: String,
    size_bytes: u64,
    label: Option<String>,
    confidence: PartitionConfidence,
    notes: Vec<String>,
}

/// Searches a raw disk/image `source_path` strictly read-only for existing, backup-GPT-recovered,
/// and deleted/lost partitions.
pub fn search_lost_partitions(
    source_path: &Path,
    cancel: &CancellationToken,
) -> Result<LostPartitionReport, RecoveryError> {
    let source = SourceFile::open(source_path)?;
    let sector_size = source.sector_size();
    search_lost_partitions_from_reader(&source, source_path, sector_size, cancel)
}

/// Searches any [`ReadAt`] source strictly read-only for existing, backup-GPT-recovered, and
/// deleted/lost partitions.
pub fn search_lost_partitions_from_reader(
    reader: &dyn ReadAt,
    source_path: &Path,
    sector_size: u32,
    cancel: &CancellationToken,
) -> Result<LostPartitionReport, RecoveryError> {
    if cancel.is_cancelled() {
        return Err(RecoveryError::Cancelled);
    }

    let total_bytes = reader.len()?;
    let sec_u32 = sector_size.clamp(512, 65536);
    let sec = u64::from(sec_u32);

    let head_len = usize::try_from(total_bytes.min(512 * 1024)).unwrap_or(512 * 1024);
    let mut head = vec![0u8; head_len];
    let head_read = reader.read_exact_or_eof(0, &mut head)?;
    head.truncate(head_read);

    let primary_scheme = detect_partition_scheme(&head, sec_u32);
    let mut warnings = Vec::new();
    let mut candidates: Vec<LostPartitionCandidate> = Vec::new();
    let mut seen_offsets: HashSet<u64> = HashSet::new();

    // 1. Parse Primary GPT or Primary MBR.
    let mut primary_gpt_valid = false;
    match primary_scheme {
        PartitionScheme::Gpt => match parse_gpt(&head, sec_u32) {
            Ok(entries) => {
                primary_gpt_valid = true;
                for entry in entries {
                    if let Some(cand) = candidate_from_table_entry(
                        reader,
                        total_bytes,
                        &entry,
                        PartitionDiscoverySource::PrimaryGpt,
                        LostPartitionStatus::Existing,
                    ) {
                        seen_offsets.insert(cand.start_offset);
                        candidates.push(cand);
                    }
                }
            }
            Err(err) => {
                warnings.push(format!("Primary GPT header/table invalid: {err}"));
            }
        },
        PartitionScheme::Mbr => {
            if let Some(entries) = parse_mbr(&head) {
                let mut only_protective = true;
                for entry in entries {
                    if entry.type_guid.as_deref() == Some("0xEE") {
                        continue;
                    }
                    only_protective = false;
                    // Skip extended container descriptors (0x05/0x0F) as non-filesystem wrappers.
                    if matches!(entry.type_guid.as_deref(), Some("0x05" | "0x0F")) {
                        continue;
                    }
                    if let Some(cand) = candidate_from_table_entry(
                        reader,
                        total_bytes,
                        &entry,
                        PartitionDiscoverySource::Mbr,
                        LostPartitionStatus::Existing,
                    ) {
                        seen_offsets.insert(cand.start_offset);
                        candidates.push(cand);
                    }
                }
                if only_protective {
                    warnings.push(
                        "Protective MBR (0xEE) found without valid Primary GPT; checking Backup GPT and unreferenced filesystems."
                            .to_string(),
                    );
                }
            }
        }
        PartitionScheme::Superfloppy => {
            if let Some(probed) = probe_filesystem_at(reader, 0, total_bytes) {
                seen_offsets.insert(0);
                candidates.push(LostPartitionCandidate {
                    index: 1,
                    start_offset: 0,
                    size_bytes: probed.size_bytes.min(total_bytes),
                    filesystem: probed.filesystem,
                    label: probed.label,
                    scheme_source: PartitionDiscoverySource::FilesystemSignatureScan,
                    status: LostPartitionStatus::Existing,
                    confidence: probed.confidence,
                    notes: probed.notes,
                });
            }
        }
        PartitionScheme::Unknown => {}
    }

    // 2. Validate Backup GPT at `total_bytes - sector_size`.
    let backup_entries = parse_backup_gpt(reader, total_bytes, sec_u32, &mut warnings);
    let backup_gpt_valid = backup_entries.is_some();

    if let Some(b_entries) = backup_entries {
        for entry in b_entries {
            if seen_offsets.contains(&entry.start_offset) {
                continue;
            }
            if let Some(mut cand) = candidate_from_table_entry(
                reader,
                total_bytes,
                &entry,
                PartitionDiscoverySource::BackupGpt,
                LostPartitionStatus::BackupTableRecovered,
            ) {
                if !primary_gpt_valid {
                    cand.notes.push(
                        "Recovered from CRC32-verified Backup GPT while primary GPT was missing or damaged."
                            .to_string(),
                    );
                } else {
                    cand.notes.push(
                        "Entry present in Backup GPT but absent from Primary GPT.".to_string(),
                    );
                }
                seen_offsets.insert(cand.start_offset);
                candidates.push(cand);
            }
        }
    }

    // Track referenced spans so signature scan only probes unreferenced regions.
    let referenced_spans: Vec<(u64, u64)> = candidates
        .iter()
        .map(|c| (c.start_offset, c.start_offset.saturating_add(c.size_bytes)))
        .collect();

    // 3. Filesystem superblock / boot-sector signature scan across unreferenced regions.
    let probe_offsets = iter_scan_offsets(total_bytes, sec, &referenced_spans);
    let mut scan_buf = vec![0u8; 4096 + 2048];

    for off in probe_offsets {
        if cancel.is_cancelled() {
            return Err(RecoveryError::Cancelled);
        }
        if is_inside_any_span(off, &referenced_spans) || seen_offsets.contains(&off) {
            continue;
        }
        let Ok(n) = reader.read_exact_or_eof(off, &mut scan_buf) else {
            continue;
        };
        if n < 512 {
            continue;
        }
        let window = &scan_buf[..n];

        if let Some(probed) = detect_fs_in_window(window, total_bytes.saturating_sub(off)) {
            if probed.filesystem == "NTFS" {
                // Disambiguate primary NTFS boot sector vs backup NTFS boot sector at partition tail.
                if let Some((actual_start, mut resolved)) =
                    resolve_ntfs_primary_or_backup(reader, off, window, total_bytes)
                {
                    if !is_inside_any_span(actual_start, &referenced_spans)
                        && seen_offsets.insert(actual_start)
                    {
                        candidates.push(LostPartitionCandidate {
                            index: 0,
                            start_offset: actual_start,
                            size_bytes: resolved.size_bytes,
                            filesystem: resolved.filesystem,
                            label: resolved.label,
                            scheme_source: PartitionDiscoverySource::FilesystemSignatureScan,
                            status: LostPartitionStatus::DeletedOrLost,
                            confidence: resolved.confidence,
                            notes: std::mem::take(&mut resolved.notes),
                        });
                    }
                    continue;
                }
            }

            if seen_offsets.insert(off) {
                let clamped_size = probed.size_bytes.min(total_bytes.saturating_sub(off));
                candidates.push(LostPartitionCandidate {
                    index: 0,
                    start_offset: off,
                    size_bytes: clamped_size,
                    filesystem: probed.filesystem,
                    label: probed.label,
                    scheme_source: PartitionDiscoverySource::FilesystemSignatureScan,
                    status: LostPartitionStatus::DeletedOrLost,
                    confidence: probed.confidence,
                    notes: probed.notes,
                });
            }
        }

        // Also check 512-byte sub-sectors inside this 4 KiB block for backup NTFS boot sectors
        // (e.g. NTFS volumes whose `total_sectors` is `(N * 8) - 1`, placing backup at +3584).
        let sub_limit = n.min(4096);
        let mut sub = 512usize;
        while sub + 512 <= sub_limit {
            let sub_off = off.saturating_add(sub as u64);
            if !is_inside_any_span(sub_off, &referenced_spans)
                && window[sub..sub + 11].len() == 11
                && &window[sub + 3..sub + 11] == b"NTFS    "
                && let Some((actual_start, mut resolved)) =
                    resolve_ntfs_primary_or_backup(reader, sub_off, &window[sub..], total_bytes)
                && !is_inside_any_span(actual_start, &referenced_spans)
                && seen_offsets.insert(actual_start)
            {
                candidates.push(LostPartitionCandidate {
                    index: 0,
                    start_offset: actual_start,
                    size_bytes: resolved.size_bytes,
                    filesystem: resolved.filesystem,
                    label: resolved.label,
                    scheme_source: PartitionDiscoverySource::FilesystemSignatureScan,
                    status: LostPartitionStatus::DeletedOrLost,
                    confidence: resolved.confidence,
                    notes: std::mem::take(&mut resolved.notes),
                });
            }
            sub += 512;
        }
    }

    // Sort deterministically by start_offset and assign sequential 1-based indices.
    candidates.sort_by_key(|c| (c.start_offset, c.size_bytes));
    for (i, cand) in candidates.iter_mut().enumerate() {
        cand.index = u32::try_from(i + 1).unwrap_or(u32::MAX);
    }

    Ok(LostPartitionReport {
        source_path: source_path.to_path_buf(),
        total_bytes,
        sector_size: sec_u32,
        primary_scheme,
        backup_gpt_valid,
        partitions: candidates,
        warnings,
        read_only_notice: READ_ONLY_NOTICE.to_string(),
    })
}

fn candidate_from_table_entry(
    reader: &dyn ReadAt,
    total_bytes: u64,
    entry: &PartitionEntry,
    scheme_source: PartitionDiscoverySource,
    status: LostPartitionStatus,
) -> Option<LostPartitionCandidate> {
    if entry.start_offset >= total_bytes || entry.size_bytes == 0 {
        return None;
    }
    let clamped_size = entry.size_bytes.min(total_bytes - entry.start_offset);
    let probed = probe_filesystem_at(reader, entry.start_offset, clamped_size);

    let (filesystem, label, mut notes) = match probed {
        Some(p) => (p.filesystem, entry.name.clone().or(p.label), p.notes),
        None => (
            entry
                .filesystem_hint
                .clone()
                .unwrap_or_else(|| entry.type_name.clone()),
            entry.name.clone(),
            Vec::new(),
        ),
    };

    if let Some(guid) = &entry.type_guid {
        notes.push(format!("Partition type: {guid}"));
    }

    Some(LostPartitionCandidate {
        index: entry.index,
        start_offset: entry.start_offset,
        size_bytes: clamped_size,
        filesystem,
        label,
        scheme_source,
        status,
        confidence: PartitionConfidence::High,
        notes,
    })
}

fn parse_backup_gpt(
    reader: &dyn ReadAt,
    total_bytes: u64,
    sector_size: u32,
    warnings: &mut Vec<String>,
) -> Option<Vec<PartitionEntry>> {
    let sec = u64::from(sector_size.clamp(512, 65536));
    if total_bytes < sec * 3 {
        return None;
    }

    let hdr_offset = total_bytes - sec;
    let mut hdr = vec![0u8; sec as usize];
    if reader.read_exact_or_eof(hdr_offset, &mut hdr).ok()? < 92 {
        return None;
    }
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }

    let header_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if header_size < 92 || header_size > hdr.len() {
        warnings.push(format!("Backup GPT header has invalid size {header_size}"));
        return None;
    }

    let expected_hdr_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut hdr_copy = hdr[..header_size].to_vec();
    hdr_copy[16..20].fill(0);
    let actual_hdr_crc = crc32fast::hash(&hdr_copy);
    if actual_hdr_crc != expected_hdr_crc {
        warnings.push(format!(
            "Backup GPT header CRC32 mismatch: expected 0x{expected_hdr_crc:08X}, got 0x{actual_hdr_crc:08X}"
        ));
        return None;
    }

    let part_entry_lba = u64::from_le_bytes(arr8(&hdr, 72));
    let num_entries = u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]) as usize;
    let entry_size = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]) as usize;
    let expected_arr_crc = u32::from_le_bytes([hdr[88], hdr[89], hdr[90], hdr[91]]);

    if !(128..=4096).contains(&entry_size) || num_entries == 0 || num_entries > 4096 {
        warnings.push(format!(
            "Unsupported Backup GPT entry geometry: count={num_entries}, size={entry_size}"
        ));
        return None;
    }

    let table_offset = part_entry_lba.checked_mul(sec)?;
    let table_len = num_entries.checked_mul(entry_size)?;
    let table_end = table_offset.checked_add(table_len as u64)?;
    if table_offset < sec || table_end > hdr_offset {
        warnings.push("Backup GPT partition entry array out of bounds".to_string());
        return None;
    }

    let mut table = vec![0u8; table_len];
    if reader.read_exact_or_eof(table_offset, &mut table).ok()? != table_len {
        warnings.push("Failed to read complete Backup GPT entry array".to_string());
        return None;
    }
    let actual_arr_crc = crc32fast::hash(&table);
    if actual_arr_crc != expected_arr_crc {
        warnings.push(format!(
            "Backup GPT partition array CRC32 mismatch: expected 0x{expected_arr_crc:08X}, got 0x{actual_arr_crc:08X}"
        ));
        return None;
    }

    let mut out = Vec::new();
    for idx in 0..num_entries {
        let rec = &table[idx * entry_size..idx * entry_size + entry_size];
        if rec[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let type_guid = format_mixed_endian_guid(&rec[0..16]);
        let first_lba = u64::from_le_bytes(arr8(rec, 32));
        let last_lba = u64::from_le_bytes(arr8(rec, 40));
        if last_lba < first_lba {
            continue;
        }
        let start_offset = first_lba.checked_mul(sec)?;
        let size_bytes = last_lba
            .saturating_sub(first_lba)
            .saturating_add(1)
            .checked_mul(sec)?;
        if start_offset >= total_bytes {
            continue;
        }
        let attrs = u64::from_le_bytes(arr8(rec, 48));
        let name = decode_gpt_utf16le_name(&rec[56..128]);
        let type_name = gpt_type_name(&type_guid).to_string();

        out.push(PartitionEntry {
            index: u32::try_from(idx + 1).unwrap_or(1),
            name,
            type_name,
            type_guid: Some(type_guid),
            start_offset,
            size_bytes: size_bytes.min(total_bytes - start_offset),
            bootable: (attrs & 0x04) != 0,
            filesystem_hint: None,
        });
    }
    Some(out)
}

struct ScanOffsetsIter<'a> {
    total_bytes: u64,
    referenced_spans: &'a [(u64, u64)],
    fine_mode: bool,
    priority: Vec<u64>,
    priority_idx: usize,
    stride_off: u64,
    pending_before: Option<u64>,
}

impl Iterator for ScanOffsetsIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        if self.total_bytes < 512 {
            return None;
        }
        if self.fine_mode {
            while self.stride_off + 512 <= self.total_bytes {
                let off = self.stride_off;
                self.stride_off = self.stride_off.saturating_add(FINE_SCAN_STEP);
                if !is_inside_any_span(off, self.referenced_spans) {
                    return Some(off);
                }
            }
            return None;
        }

        while self.priority_idx < self.priority.len() {
            let off = self.priority[self.priority_idx];
            self.priority_idx += 1;
            if !is_inside_any_span(off, self.referenced_spans) {
                return Some(off);
            }
        }

        loop {
            if let Some(before) = self.pending_before.take()
                && !self.priority.contains(&before)
                && !is_inside_any_span(before, self.referenced_spans)
            {
                return Some(before);
            }
            if self.stride_off + 512 > self.total_bytes {
                return None;
            }
            let off = self.stride_off;
            self.stride_off = self.stride_off.saturating_add(COARSE_SCAN_STEP);
            if off >= 512 {
                self.pending_before = Some(off - 512);
            }
            if !self.priority.contains(&off) && !is_inside_any_span(off, self.referenced_spans) {
                return Some(off);
            }
        }
    }
}

fn iter_scan_offsets(
    total_bytes: u64,
    sector_size: u64,
    referenced_spans: &[(u64, u64)],
) -> ScanOffsetsIter<'_> {
    if total_bytes < 512 {
        return ScanOffsetsIter {
            total_bytes,
            referenced_spans,
            fine_mode: true,
            priority: Vec::new(),
            priority_idx: 0,
            stride_off: 0,
            pending_before: None,
        };
    }

    if total_bytes <= FINE_SCAN_THRESHOLD_BYTES {
        return ScanOffsetsIter {
            total_bytes,
            referenced_spans,
            fine_mode: true,
            priority: Vec::new(),
            priority_idx: 0,
            stride_off: 0,
            pending_before: None,
        };
    }

    // Larger sources: O(1) priority partition-aligned offsets + lazy 1 MiB stride.
    let mut priority = Vec::with_capacity(16);
    for aligned_sectors in [34u64, 63, 64, 128, 256, 512, 1024, 2048] {
        let off = aligned_sectors.saturating_mul(sector_size);
        if off + 512 <= total_bytes && !priority.contains(&off) {
            priority.push(off);
        }
        if sector_size != 512 {
            let off_512 = aligned_sectors.saturating_mul(512);
            if off_512 + 512 <= total_bytes && !priority.contains(&off_512) {
                priority.push(off_512);
            }
        }
    }

    ScanOffsetsIter {
        total_bytes,
        referenced_spans,
        fine_mode: false,
        priority,
        priority_idx: 0,
        stride_off: 0,
        pending_before: None,
    }
}

fn is_inside_any_span(offset: u64, spans: &[(u64, u64)]) -> bool {
    spans
        .iter()
        .any(|&(start, end)| offset >= start && offset < end)
}

fn probe_filesystem_at(reader: &dyn ReadAt, offset: u64, max_bytes: u64) -> Option<ProbedFs> {
    let mut buf = [0u8; 2048];
    let n = reader.read_exact_or_eof(offset, &mut buf).ok()?;
    if n < 512 {
        return None;
    }
    detect_fs_in_window(&buf[..n], max_bytes)
}

fn detect_fs_in_window(buf: &[u8], max_bytes: u64) -> Option<ProbedFs> {
    if let Some(ntfs) = parse_ntfs_boot(buf) {
        return Some(ntfs);
    }
    if let Some(exfat) = parse_exfat_boot(buf, max_bytes) {
        return Some(exfat);
    }
    if let Some(fat) = parse_fat_boot(buf, max_bytes) {
        return Some(fat);
    }
    if let Some(apfs) = parse_apfs_superblock(buf, max_bytes) {
        return Some(apfs);
    }
    if let Some(ext) = parse_ext_superblock_window(buf, max_bytes) {
        return Some(ext);
    }
    if let Some(hfs) = parse_hfs_volume_header(buf, max_bytes) {
        return Some(hfs);
    }
    None
}

fn parse_ntfs_boot(b: &[u8]) -> Option<ProbedFs> {
    if b.len() < 512 || &b[3..11] != b"NTFS    " || b[510] != 0x55 || b[511] != 0xAA {
        return None;
    }
    let bps = u16::from_le_bytes([b[11], b[12]]);
    if !matches!(bps, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let spc = b[13];
    if spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let total_sectors = u64::from_le_bytes(arr8(b, 40));
    let mft_lcn = u64::from_le_bytes(arr8(b, 48));
    if total_sectors == 0 || mft_lcn == 0 {
        return None;
    }
    let mft_sectors = mft_lcn.checked_mul(u64::from(spc))?;
    if mft_sectors >= total_sectors {
        return None;
    }

    // NTFS stores `total_sectors = partition_sectors - 1` (last sector holds backup boot sector).
    let size_bytes = total_sectors
        .saturating_add(1)
        .saturating_mul(u64::from(bps));
    Some(ProbedFs {
        filesystem: "NTFS".to_string(),
        size_bytes,
        label: None,
        confidence: PartitionConfidence::High,
        notes: vec![format!("NTFS BPB: {bps} B/sector, {total_sectors} sectors")],
    })
}

fn resolve_ntfs_primary_or_backup(
    reader: &dyn ReadAt,
    boot_offset: u64,
    boot: &[u8],
    total_bytes: u64,
) -> Option<(u64, ProbedFs)> {
    let mut probed = parse_ntfs_boot(boot)?;
    let bps = u64::from(u16::from_le_bytes([boot[11], boot[12]]));
    let spc = u64::from(boot[13]);
    let total_sectors = u64::from_le_bytes(arr8(boot, 40));
    let mft_lcn = u64::from_le_bytes(arr8(boot, 48));
    let cluster_size = bps.saturating_mul(spc);
    let span_without_backup = total_sectors.checked_mul(bps)?;

    let mft_rel = mft_lcn.checked_mul(cluster_size)?;
    let primary_mft_off = boot_offset.checked_add(mft_rel);
    let primary_fits = boot_offset.saturating_add(span_without_backup) <= total_bytes;

    let mut magic = [0u8; 4];
    let has_primary_mft = primary_fits
        && primary_mft_off
            .and_then(|off| {
                if off + 4 <= total_bytes {
                    reader.read_exact_or_eof(off, &mut magic).ok()
                } else {
                    None
                }
            })
            .is_some_and(|n| n == 4 && &magic == b"FILE");

    if has_primary_mft {
        // Also check if backup NTFS boot sector exists at `boot_offset + total_sectors * bps`.
        let backup_off = boot_offset.saturating_add(span_without_backup);
        if backup_off.saturating_add(512) <= total_bytes {
            let mut bsec = [0u8; 512];
            if reader.read_exact_or_eof(backup_off, &mut bsec).unwrap_or(0) == 512
                && &bsec[3..11] == b"NTFS    "
            {
                probed
                    .notes
                    .push("Backup NTFS boot sector verified at partition tail.".to_string());
            }
        }
        probed.size_bytes = probed
            .size_bytes
            .min(total_bytes.saturating_sub(boot_offset));
        return Some((boot_offset, probed));
    }

    // Check if `boot_offset` is actually a backup NTFS boot sector at the end of a partition!
    if let Some(cand_start) = boot_offset.checked_sub(span_without_backup) {
        let mut start_head = [0u8; 16];
        let start_has_ntfs = reader
            .read_exact_or_eof(cand_start, &mut start_head)
            .unwrap_or(0)
            >= 11
            && &start_head[3..11] == b"NTFS    ";

        let backup_mft_off = cand_start.saturating_add(mft_rel);
        let backup_mft_valid = backup_mft_off + 4 <= boot_offset
            && reader
                .read_exact_or_eof(backup_mft_off, &mut magic)
                .unwrap_or(0)
                == 4
            && &magic == b"FILE";

        if backup_mft_valid && !start_has_ntfs {
            probed.notes.push(
                "Recovered from backup NTFS boot sector (primary boot sector damaged/wiped)."
                    .to_string(),
            );
            probed.size_bytes = probed
                .size_bytes
                .min(total_bytes.saturating_sub(cand_start));
            return Some((cand_start, probed));
        }
        if start_has_ntfs {
            // Primary boot sector exists at `cand_start`; don't duplicate the backup sector.
            return None;
        }
    }

    if primary_fits {
        probed.confidence = PartitionConfidence::Medium;
        probed.size_bytes = probed
            .size_bytes
            .min(total_bytes.saturating_sub(boot_offset));
        Some((boot_offset, probed))
    } else {
        None
    }
}

fn parse_exfat_boot(b: &[u8], max_bytes: u64) -> Option<ProbedFs> {
    if b.len() < 512 || &b[3..11] != b"EXFAT   " || b[510] != 0x55 || b[511] != 0xAA {
        return None;
    }
    let bps_shift = b[108];
    let spc_shift = b[109];
    if !(9..=12).contains(&bps_shift) || spc_shift > 20 {
        return None;
    }
    let volume_length = u64::from_le_bytes(arr8(b, 72));
    if volume_length == 0 {
        return None;
    }
    let sec_size = 1u64 << bps_shift;
    let size_bytes = volume_length.checked_mul(sec_size)?;
    if size_bytes > max_bytes {
        return None;
    }
    Some(ProbedFs {
        filesystem: "exFAT".to_string(),
        size_bytes,
        label: None,
        confidence: PartitionConfidence::High,
        notes: vec![format!("exFAT VBR: {volume_length} sectors @ {sec_size} B")],
    })
}

fn parse_fat_boot(b: &[u8], max_bytes: u64) -> Option<ProbedFs> {
    if b.len() < 512 || b[510] != 0x55 || b[511] != 0xAA {
        return None;
    }
    if &b[3..11] == b"NTFS    " || &b[3..11] == b"EXFAT   " {
        return None;
    }

    let bps = u16::from_le_bytes([b[11], b[12]]);
    if !matches!(bps, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let spc = b[13];
    if spc == 0 || !spc.is_power_of_two() {
        return None;
    }
    let reserved = u16::from_le_bytes([b[14], b[15]]);
    let num_fats = b[16];
    if reserved == 0 || !(1..=4).contains(&num_fats) {
        return None;
    }

    let tot_16 = u16::from_le_bytes([b[19], b[20]]);
    let tot_32 = u32::from_le_bytes([b[32], b[33], b[34], b[35]]);
    let total_sectors = if tot_16 != 0 {
        u64::from(tot_16)
    } else {
        u64::from(tot_32)
    };
    if total_sectors == 0 {
        return None;
    }
    let size_bytes = total_sectors.checked_mul(u64::from(bps))?;
    if size_bytes > max_bytes {
        return None;
    }

    let fat_sz_16 = u16::from_le_bytes([b[22], b[23]]);
    let fat_sz_32 = u32::from_le_bytes([b[36], b[37], b[38], b[39]]);

    if &b[82..90] == b"FAT32   " && fat_sz_16 == 0 && fat_sz_32 > 0 {
        let label = clean_fat_label(&b[71..82]);
        return Some(ProbedFs {
            filesystem: "FAT32".to_string(),
            size_bytes,
            label,
            confidence: PartitionConfidence::High,
            notes: vec![format!("FAT32 BPB: {total_sectors} sectors @ {bps} B")],
        });
    }

    if &b[54..62] == b"FAT16   " && fat_sz_16 > 0 {
        let label = clean_fat_label(&b[43..54]);
        return Some(ProbedFs {
            filesystem: "FAT16".to_string(),
            size_bytes,
            label,
            confidence: PartitionConfidence::High,
            notes: vec![format!("FAT16 BPB: {total_sectors} sectors @ {bps} B")],
        });
    }

    if &b[54..62] == b"FAT12   " && fat_sz_16 > 0 {
        let label = clean_fat_label(&b[43..54]);
        return Some(ProbedFs {
            filesystem: "FAT12".to_string(),
            size_bytes,
            label,
            confidence: PartitionConfidence::High,
            notes: vec![format!("FAT12 BPB: {total_sectors} sectors @ {bps} B")],
        });
    }

    None
}

fn clean_fat_label(raw: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim_end_matches([' ', '\0']).trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("NO NAME")
        || !trimmed.chars().all(|c| c.is_ascii_graphic() || c == ' ')
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn parse_ext_superblock_window(b: &[u8], max_bytes: u64) -> Option<ProbedFs> {
    if b.len() < 1024 + 256 {
        return None;
    }
    let sb = &b[1024..];
    if sb[56] != 0x53 || sb[57] != 0xEF {
        return None;
    }
    let log_bs = u32::from_le_bytes([sb[0x18], sb[0x19], sb[0x1A], sb[0x1B]]);
    if log_bs > 6 {
        return None;
    }
    let block_size = 1024u64 << log_bs;
    let blocks_lo = u64::from(u32::from_le_bytes([sb[0x04], sb[0x05], sb[0x06], sb[0x07]]));
    let compat = u32::from_le_bytes([sb[0x5C], sb[0x5D], sb[0x5E], sb[0x5F]]);
    let incompat = u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]);
    let is_64bit = (incompat & 0x0080) != 0;
    let blocks_hi = if is_64bit && sb.len() >= 0x154 {
        u64::from(u32::from_le_bytes([
            sb[0x150], sb[0x151], sb[0x152], sb[0x153],
        ]))
    } else {
        0
    };
    let total_blocks = (blocks_hi << 32) | blocks_lo;
    if total_blocks == 0 {
        return None;
    }
    let size_bytes = total_blocks.checked_mul(block_size)?;
    if size_bytes > max_bytes {
        return None;
    }

    let filesystem = if (incompat & 0x0040) != 0 || is_64bit {
        "ext4"
    } else if (compat & 0x0004) != 0 {
        "ext3"
    } else {
        "ext2"
    };

    // Volume name at +1024 + 120 (16 bytes, NUL-terminated).
    let label = clean_nul_label(&sb[120..136]);

    Some(ProbedFs {
        filesystem: filesystem.to_string(),
        size_bytes,
        label,
        confidence: PartitionConfidence::High,
        notes: vec![format!(
            "{filesystem} superblock: {total_blocks} blocks @ {block_size} B"
        )],
    })
}

fn clean_nul_label(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let text = std::str::from_utf8(&raw[..end]).ok()?.trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        None
    } else {
        Some(text.to_string())
    }
}

fn parse_hfs_volume_header(b: &[u8], max_bytes: u64) -> Option<ProbedFs> {
    if b.len() < 1024 + 64 {
        return None;
    }
    let vh = &b[1024..];
    let fs_name = if &vh[0..2] == b"H+" {
        "HFS+"
    } else if &vh[0..2] == b"HX" {
        "HFSX"
    } else {
        return None;
    };
    let block_size = u32::from_be_bytes([vh[40], vh[41], vh[42], vh[43]]);
    let total_blocks = u32::from_be_bytes([vh[44], vh[45], vh[46], vh[47]]);
    if block_size < 512 || !block_size.is_power_of_two() || total_blocks == 0 {
        return None;
    }
    let size_bytes = u64::from(block_size).checked_mul(u64::from(total_blocks))?;
    if size_bytes > max_bytes {
        return None;
    }
    Some(ProbedFs {
        filesystem: fs_name.to_string(),
        size_bytes,
        label: None,
        confidence: PartitionConfidence::High,
        notes: vec![format!(
            "{fs_name} volume header: {total_blocks} blocks @ {block_size} B"
        )],
    })
}

fn parse_apfs_superblock(b: &[u8], max_bytes: u64) -> Option<ProbedFs> {
    if b.len() < 48 || &b[32..36] != b"NXSB" {
        return None;
    }
    let block_size = u32::from_le_bytes([b[36], b[37], b[38], b[39]]);
    let block_count = u64::from_le_bytes(arr8(b, 40));
    if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() || block_count == 0 {
        return None;
    }
    let size_bytes = u64::from(block_size).checked_mul(block_count)?;
    if size_bytes > max_bytes {
        return None;
    }
    Some(ProbedFs {
        filesystem: "APFS".to_string(),
        size_bytes,
        label: None,
        confidence: PartitionConfidence::High,
        notes: vec![format!(
            "APFS container (NXSB): {block_count} blocks @ {block_size} B"
        )],
    })
}

fn decode_gpt_utf16le_name(bytes: &[u8]) -> Option<String> {
    let mut units = Vec::new();
    for chunk in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        units.push(code);
    }
    let name = String::from_utf16_lossy(&units).trim().to_string();
    if name.is_empty() { None } else { Some(name) }
}

fn gpt_type_name(guid: &str) -> &'static str {
    match guid {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System Partition",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft Basic Data (NTFS/FAT/exFAT)",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft Reserved",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows Recovery Environment",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux Filesystem Data",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux Swap",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "Apple APFS Container",
        "48465300-0000-11AA-AA11-00306543ECAC" => "Apple HFS+",
        _ => "GPT Partition",
    }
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
    use std::collections::HashSet;

    #[test]
    fn iter_scan_offsets_streams_multi_tb_without_eager_allocation_or_duplicates() {
        // 16 TiB virtual disk size must construct lazily without OOM and yield expected priority
        // + 1 MiB grid offsets without duplicates or referenced-span hits.
        let total_16_tb = 16u64 * 1024 * 1024 * 1024 * 1024;
        let spans = [(0u64, 64 * 512)];
        let mut iter = iter_scan_offsets(total_16_tb, 512, &spans);
        assert!(iter.priority.len() <= 16);

        let first_30: Vec<u64> = iter.by_ref().take(30).collect();
        let unique: HashSet<u64> = first_30.iter().copied().collect();
        assert_eq!(unique.len(), first_30.len());
        assert!(first_30.contains(&(64 * 512)));
        assert!(first_30.contains(&(2048 * 512)));
        assert!(first_30.contains(&COARSE_SCAN_STEP));
        assert!(first_30.contains(&(COARSE_SCAN_STEP - 512)));
        assert!(!first_30.iter().any(|&o| o < 64 * 512));
    }
}
