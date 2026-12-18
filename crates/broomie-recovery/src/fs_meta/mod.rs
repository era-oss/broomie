//! Tier 3 Recovery: Filesystem detection, free-extent allocation maps, metadata undelete
//! (NTFS, FAT12/16/32, exFAT, ext2/3/4 journal & indirect, HFS+), virtual directory tree,
//! and Recoverability Score calculation.
//!
//! Adapted from `sudo-py-dev/reclaim` (`allocation/*`, `ntfs.rs`) under the MIT License,
//! with Broomie extensions for virtual directory reconstruction and Recoverability scoring.

pub mod apfs;
pub mod btrfs_meta;
pub mod dir_tree;
pub mod exfat;
pub mod ext_indirect;
pub mod ext_journal;
pub mod f2fs_meta;
pub mod fat;
pub mod hfs;
pub mod ntfs;
pub mod refs_meta;
pub mod xfs;
pub mod zfs_meta;

use std::fmt;

use tokio_util::sync::CancellationToken;

use crate::io_engine::ReadAt;
use crate::model::{Extent, MediaCategory, Recoverability, RecoveryCandidate, RecoveryError};
use dir_tree::DirNodeInput;

/// Maximum ranges retained in a [`FreeExtentMap`].
pub const MAX_FREE_RANGES: usize = 1_000_000;

/// Maximum resident `$DATA` bytes cached across an NTFS scan (64 MiB).
pub const MAX_RESIDENT_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum allocation bitmap buffer read into memory (64 MiB).
pub const MAX_BITMAP_BYTES: usize = 64 * 1024 * 1024;

/// Supported filesystem families detected from volume boot sector / superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemKind {
    /// Windows NTFS.
    Ntfs,
    /// FAT12.
    Fat12,
    /// FAT16.
    Fat16,
    /// FAT32.
    Fat32,
    /// exFAT.
    ExFat,
    /// Linux ext2.
    Ext2,
    /// Linux ext3 (with journal).
    Ext3,
    /// Linux ext4 (with extents/journal).
    Ext4,
    /// Apple HFS+ / HFSX.
    HfsPlus,
    /// Apple APFS container (`NXSB`).
    Apfs,
    /// Linux Btrfs (`_BHRfS_M`).
    Btrfs,
    /// SGI / Linux XFS (`XFSB`).
    Xfs,
    /// Microsoft ReFS v3.x (`ReFS\0\0\0\0`).
    Refs,
    /// Linux F2FS (`0xF2F52010`).
    F2fs,
    /// OpenZFS / ZFS raw vdev pool (`0x00bab10c`).
    Zfs,
    /// Unrecognized or raw partitionless data.
    Unknown,
}

impl fmt::Display for FilesystemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Ntfs => "NTFS",
            Self::Fat12 => "FAT12",
            Self::Fat16 => "FAT16",
            Self::Fat32 => "FAT32",
            Self::ExFat => "exFAT",
            Self::Ext2 => "ext2",
            Self::Ext3 => "ext3",
            Self::Ext4 => "ext4",
            Self::HfsPlus => "HFS+",
            Self::Apfs => "APFS",
            Self::Btrfs => "Btrfs",
            Self::Xfs => "XFS",
            Self::Refs => "ReFS",
            Self::F2fs => "F2FS",
            Self::Zfs => "ZFS",
            Self::Unknown => "Unknown",
        };
        f.write_str(name)
    }
}

/// Sorted, non-overlapping map of unallocated byte ranges on a volume.
#[derive(Debug, Clone)]
pub struct FreeExtentMap {
    /// Total source size covered by the volume.
    pub total_bytes: u64,
    /// Allocation unit (cluster or block) size in bytes.
    pub cluster_size: u64,
    /// Sorted, coalesced non-overlapping free byte ranges.
    pub free_ranges: Vec<Extent>,
}

impl FreeExtentMap {
    /// Builds a [`FreeExtentMap`] from a raw allocation bitmap.
    #[must_use]
    pub fn from_bitmap(
        bitmap: &[u8],
        data_start_offset: u64,
        cluster_size: u64,
        total_clusters: u64,
        source_len: u64,
        msb_first: bool,
    ) -> Self {
        let mut free_ranges = Vec::new();
        let mut run_start: Option<u64> = None;
        let max_bits = (bitmap.len() as u64).saturating_mul(8).min(total_clusters);

        let mut word_idx = 0usize;
        let total_bytes_needed = max_bits.div_ceil(8) as usize;
        let used_slice = &bitmap[..bitmap.len().min(total_bytes_needed)];

        for chunk in used_slice.chunks(8) {
            let base_bit = (word_idx as u64).saturating_mul(64);
            if base_bit >= max_bits {
                break;
            }
            let valid_bits = usize::try_from((max_bits - base_bit).min(64)).unwrap_or(64);
            let mut raw = [0u8; 8];
            raw[..chunk.len()].copy_from_slice(chunk);

            if msb_first {
                let word = u64::from_be_bytes(raw);
                if valid_bits == 64 && word == 0 {
                    if run_start.is_none() {
                        run_start = Some(base_bit);
                    }
                    word_idx += 1;
                    continue;
                }
                if valid_bits == 64 && word == u64::MAX {
                    if let Some(start_c) = run_start.take() {
                        Self::push_cluster_run(
                            &mut free_ranges,
                            data_start_offset,
                            cluster_size,
                            start_c,
                            base_bit,
                            source_len,
                        );
                        if free_ranges.len() >= MAX_FREE_RANGES {
                            break;
                        }
                    }
                    word_idx += 1;
                    continue;
                }

                let mut bit = 0usize;
                while bit < valid_bits {
                    if let Some(start_c) = run_start {
                        let used_off = (word << bit).leading_zeros() as usize;
                        if bit + used_off >= valid_bits {
                            break;
                        }
                        bit += used_off;
                        Self::push_cluster_run(
                            &mut free_ranges,
                            data_start_offset,
                            cluster_size,
                            start_c,
                            base_bit + bit as u64,
                            source_len,
                        );
                        run_start = None;
                        if free_ranges.len() >= MAX_FREE_RANGES {
                            break;
                        }
                    } else {
                        let free_off = ((!word) << bit).leading_zeros() as usize;
                        bit += free_off;
                        if bit >= valid_bits {
                            break;
                        }
                        run_start = Some(base_bit + bit as u64);
                    }
                }
            } else {
                let word = u64::from_le_bytes(raw);
                if valid_bits == 64 && word == 0 {
                    if run_start.is_none() {
                        run_start = Some(base_bit);
                    }
                    word_idx += 1;
                    continue;
                }
                if valid_bits == 64 && word == u64::MAX {
                    if let Some(start_c) = run_start.take() {
                        Self::push_cluster_run(
                            &mut free_ranges,
                            data_start_offset,
                            cluster_size,
                            start_c,
                            base_bit,
                            source_len,
                        );
                        if free_ranges.len() >= MAX_FREE_RANGES {
                            break;
                        }
                    }
                    word_idx += 1;
                    continue;
                }

                let mut bit = 0usize;
                while bit < valid_bits {
                    if let Some(start_c) = run_start {
                        let used_off = (word >> bit).trailing_zeros() as usize;
                        if bit + used_off >= valid_bits {
                            break;
                        }
                        bit += used_off;
                        Self::push_cluster_run(
                            &mut free_ranges,
                            data_start_offset,
                            cluster_size,
                            start_c,
                            base_bit + bit as u64,
                            source_len,
                        );
                        run_start = None;
                        if free_ranges.len() >= MAX_FREE_RANGES {
                            break;
                        }
                    } else {
                        let free_off = ((!word) >> bit).trailing_zeros() as usize;
                        bit += free_off;
                        if bit >= valid_bits {
                            break;
                        }
                        run_start = Some(base_bit + bit as u64);
                    }
                }
            }

            if free_ranges.len() >= MAX_FREE_RANGES {
                break;
            }
            word_idx += 1;
        }

        if let Some(start_c) = run_start
            && free_ranges.len() < MAX_FREE_RANGES
        {
            Self::push_cluster_run(
                &mut free_ranges,
                data_start_offset,
                cluster_size,
                start_c,
                max_bits,
                source_len,
            );
        }

        Self {
            total_bytes: source_len,
            cluster_size,
            free_ranges,
        }
    }

    fn push_cluster_run(
        out: &mut Vec<Extent>,
        data_start_offset: u64,
        cluster_size: u64,
        start_c: u64,
        end_c: u64,
        source_len: u64,
    ) {
        let offset = data_start_offset.saturating_add(start_c.saturating_mul(cluster_size));
        if offset >= source_len {
            return;
        }
        let raw_len = end_c.saturating_sub(start_c).saturating_mul(cluster_size);
        let length = raw_len.min(source_len - offset);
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

    /// Total free byte count represented by this map.
    #[must_use]
    pub fn total_free_bytes(&self) -> u64 {
        self.free_ranges.iter().map(|e| e.length).sum()
    }

    /// Computes `(free_bytes, total_extent_bytes)` overlap for a candidate's extents.
    #[must_use]
    pub fn overlap_bytes(&self, extents: &[Extent]) -> (u64, u64) {
        let mut free_total = 0u64;
        let mut total = 0u64;

        for ext in extents {
            if ext.length == 0 {
                continue;
            }
            if ext.is_sparse() {
                total = total.saturating_add(ext.length);
                free_total = free_total.saturating_add(ext.length);
                continue;
            }
            total = total.saturating_add(ext.length);
            let ext_end = ext.offset.saturating_add(ext.length);

            let idx = self
                .free_ranges
                .partition_point(|r| r.offset.saturating_add(r.length) <= ext.offset);
            for range in &self.free_ranges[idx..] {
                if range.offset >= ext_end {
                    break;
                }
                let ov_start = range.offset.max(ext.offset);
                let ov_end = range.offset.saturating_add(range.length).min(ext_end);
                if ov_end > ov_start {
                    free_total = free_total.saturating_add(ov_end - ov_start);
                }
            }
        }

        (free_total, total)
    }
}

/// Output produced by Tier 3 filesystem metadata parsing.
#[derive(Debug)]
pub struct FsMetadataScan {
    /// Detected filesystem kind.
    pub filesystem: FilesystemKind,
    /// Unallocated byte ranges extracted from the volume allocation map.
    pub free_map: Option<FreeExtentMap>,
    /// Undelete file candidates discovered in metadata/journals.
    pub candidates: Vec<RecoveryCandidate>,
    /// Directory nodes `(id, parent_id, name)` for virtual tree reconstruction.
    pub dir_nodes: Vec<DirNodeInput>,
    /// Non-fatal warnings encountered during parsing.
    pub warnings: Vec<String>,
}

/// Detects the filesystem kind from volume boot sector / superblock signatures.
pub fn detect_filesystem(reader: &dyn ReadAt) -> Result<FilesystemKind, RecoveryError> {
    let mut buf = [0u8; 4096];
    let n = reader.read_exact_or_eof(0, &mut buf)?;
    let head = &buf[..n];

    if head.len() >= 11 && &head[3..11] == b"ReFS\0\0\0\0" {
        return Ok(FilesystemKind::Refs);
    }
    if head.len() >= 11 && &head[3..11] == b"NTFS    " {
        return Ok(FilesystemKind::Ntfs);
    }
    if head.len() >= 11 && &head[3..11] == b"EXFAT   " {
        return Ok(FilesystemKind::ExFat);
    }
    if head.len() >= 4 && &head[0..4] == b"XFSB" {
        return Ok(FilesystemKind::Xfs);
    }
    if head.len() >= 36 && &head[32..36] == b"NXSB" {
        return Ok(FilesystemKind::Apfs);
    }
    if head.len() >= 1028
        && u32::from_le_bytes([head[1024], head[1025], head[1026], head[1027]])
            == f2fs_meta::F2FS_SUPER_MAGIC
    {
        return Ok(FilesystemKind::F2fs);
    }
    if head.len() >= 1024 + 0x64 && head[1024 + 0x38] == 0x53 && head[1024 + 0x39] == 0xEF {
        let sb = &head[1024..];
        let compat = u32::from_le_bytes([sb[0x5C], sb[0x5D], sb[0x5E], sb[0x5F]]);
        let incompat = u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]);
        if (incompat & 0x0040) != 0 || (incompat & 0x0080) != 0 {
            return Ok(FilesystemKind::Ext4);
        }
        if (compat & 0x0004) != 0 {
            return Ok(FilesystemKind::Ext3);
        }
        return Ok(FilesystemKind::Ext2);
    }
    if head.len() >= 1026 && (&head[1024..1026] == b"H+" || &head[1024..1026] == b"HX") {
        return Ok(FilesystemKind::HfsPlus);
    }

    // F2FS backup superblock sits at block 1 + 1024 (`0x1400`).
    let source_len = reader.len()?;
    if source_len >= 0x1404 {
        let mut f2fs_bak = [0u8; 4];
        if reader.read_exact_or_eof(0x1400, &mut f2fs_bak)? == 4
            && u32::from_le_bytes(f2fs_bak) == f2fs_meta::F2FS_SUPER_MAGIC
        {
            return Ok(FilesystemKind::F2fs);
        }
    }

    // Btrfs primary superblock sits at 0x10000 with magic `_BHRfS_M` at +0x40 (0x10040).
    // Gracefully skip the probe on sources shorter than 0x10050 bytes.
    if source_len >= 0x10050 {
        let mut btrfs_sb = [0u8; 0x50];
        if reader.read_exact_or_eof(0x10000, &mut btrfs_sb)? >= 0x48
            && &btrfs_sb[0x40..0x48] == b"_BHRfS_M"
        {
            return Ok(FilesystemKind::Btrfs);
        }
    }

    // ZFS vdev label uberblock array starts at 128 KiB (`0x20000`).
    if source_len >= zfs_meta::ZFS_UBERBLOCK_ARRAY_OFFSET + 1024
        && zfs_meta::is_zfs_volume(reader).unwrap_or(false)
    {
        return Ok(FilesystemKind::Zfs);
    }
    if head.len() >= 512 && head[510] == 0x55 && head[511] == 0xAA {
        let bps = u16::from_le_bytes([head[11], head[12]]);
        let spc = head[13];
        if bps.is_power_of_two() && bps >= 512 && spc.is_power_of_two() {
            let fat_sz_16 = u16::from_le_bytes([head[22], head[23]]);
            let fat_sz_32 = u32::from_le_bytes([head[36], head[37], head[38], head[39]]);
            if (head.len() >= 90 && &head[82..90] == b"FAT32   ")
                || (fat_sz_16 == 0 && fat_sz_32 > 0)
            {
                return Ok(FilesystemKind::Fat32);
            }
            if head.len() >= 62 && &head[54..62] == b"FAT12   " {
                return Ok(FilesystemKind::Fat12);
            }
            if head.len() >= 62 && &head[54..62] == b"FAT16   " {
                return Ok(FilesystemKind::Fat16);
            }
            // Fallback FAT cluster-count classification per Microsoft FAT32 spec.
            let root_entries = u16::from_le_bytes([head[17], head[18]]);
            let root_dir_sectors =
                ((u64::from(root_entries) * 32) + u64::from(bps) - 1) / u64::from(bps);
            let reserved = u64::from(u16::from_le_bytes([head[14], head[15]]));
            let num_fats = u64::from(head[16]);
            let fsz = if fat_sz_16 != 0 {
                u64::from(fat_sz_16)
            } else {
                u64::from(fat_sz_32)
            };
            let tot_16 = u16::from_le_bytes([head[19], head[20]]);
            let tot_32 = u32::from_le_bytes([head[32], head[33], head[34], head[35]]);
            let total_sec = if tot_16 != 0 {
                u64::from(tot_16)
            } else {
                u64::from(tot_32)
            };
            let overhead = reserved
                .saturating_add(num_fats.saturating_mul(fsz))
                .saturating_add(root_dir_sectors);
            let data_sec = total_sec.saturating_sub(overhead);
            let clusters = data_sec / u64::from(spc.max(1));
            if clusters < 4085 {
                return Ok(FilesystemKind::Fat12);
            }
            if clusters < 65525 {
                return Ok(FilesystemKind::Fat16);
            }
            return Ok(FilesystemKind::Fat32);
        }
    }

    Ok(FilesystemKind::Unknown)
}

/// Runs Tier 3 filesystem metadata parsing & allocation bitmap extraction for `reader`.
pub fn scan_filesystem_metadata(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    include_resident_data: bool,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let fs_kind = detect_filesystem(reader)?;
    match fs_kind {
        FilesystemKind::Refs => refs_meta::scan_refs(reader, next_candidate_id, cancel),
        FilesystemKind::F2fs => f2fs_meta::scan_f2fs(reader, next_candidate_id, cancel),
        FilesystemKind::Zfs => zfs_meta::scan_zfs(reader, next_candidate_id, cancel),
        FilesystemKind::Ntfs => {
            ntfs::scan_ntfs(reader, next_candidate_id, include_resident_data, cancel)
        }
        FilesystemKind::Fat12 | FilesystemKind::Fat16 | FilesystemKind::Fat32 => {
            fat::scan_fat(reader, fs_kind, next_candidate_id, cancel)
        }
        FilesystemKind::ExFat => exfat::scan_exfat(reader, next_candidate_id, cancel),
        FilesystemKind::Ext2 | FilesystemKind::Ext3 | FilesystemKind::Ext4 => {
            ext_journal::scan_ext(reader, fs_kind, next_candidate_id, cancel)
        }
        FilesystemKind::HfsPlus => hfs::scan_hfs(reader, next_candidate_id, cancel),
        FilesystemKind::Apfs => apfs::scan_apfs(reader, next_candidate_id, cancel),
        FilesystemKind::Btrfs => btrfs_meta::scan_btrfs(reader, next_candidate_id, cancel),
        FilesystemKind::Xfs => xfs::scan_xfs(reader, next_candidate_id, cancel),
        FilesystemKind::Unknown => Ok(FsMetadataScan {
            filesystem: FilesystemKind::Unknown,
            free_map: None,
            candidates: Vec::new(),
            dir_nodes: Vec::new(),
            warnings: vec![
                "No recognized filesystem boot sector/superblock found; metadata undelete unavailable."
                    .to_string(),
            ],
        }),
    }
}

/// Computes [`Recoverability`] for a candidate given its extents, optional [`FreeExtentMap`],
/// random-access reader (to sample for zero-filled SSD TRIM), and optional inline resident payload.
#[must_use]
pub fn compute_recoverability(
    extents: &[Extent],
    free_map: Option<&FreeExtentMap>,
    reader: &dyn ReadAt,
    resident_data: Option<&[u8]>,
) -> Recoverability {
    if resident_data.is_some() {
        return Recoverability::High;
    }
    if extents.is_empty() {
        return Recoverability::Unverified;
    }

    let Some(map) = free_map else {
        return Recoverability::Unverified;
    };

    let (free_bytes, total_bytes) = map.overlap_bytes(extents);
    if total_bytes == 0 {
        return Recoverability::Unverified;
    }
    if free_bytes == 0 {
        return Recoverability::Overwritten;
    }
    if free_bytes < total_bytes {
        let pct = ((free_bytes.saturating_mul(100)) / total_bytes).clamp(1, 99);
        let intact_pct = u8::try_from(pct).unwrap_or(50);
        return Recoverability::Partial { intact_pct };
    }

    // 100% of extents are in free clusters; sample up to 4 KiB to detect zero-filled SSD TRIM.
    if let Some(first) = extents.iter().find(|e| !e.is_sparse()) {
        let sample_len = usize::try_from(first.length.min(4096)).unwrap_or(4096);
        let mut sample = vec![0u8; sample_len];
        if let Ok(n) = reader.read_exact_or_eof(first.offset, &mut sample)
            && n > 0
            && sample[..n].iter().all(|&b| b == 0)
        {
            return Recoverability::TrimSuspected;
        }
    }

    Recoverability::High
}

/// Infers [`MediaCategory`] and lowercase extension from a filename.
#[must_use]
pub fn classify_filename(name: &str) -> (MediaCategory, String) {
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let cat = match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic" | "heif"
        | "cr2" | "nef" | "arw" | "dng" | "svg" => MediaCategory::Image,
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv" | "rtf"
        | "odt" => MediaCategory::Document,
        "zip" | "gz" | "gzip" | "tar" | "7z" | "rar" | "xz" | "zst" | "bz2" => {
            MediaCategory::Archive
        }
        "wav" | "mp3" | "flac" | "ogg" | "oga" | "opus" | "m4a" | "aac" | "aiff" => {
            MediaCategory::Audio
        }
        "mp4" | "mov" | "mkv" | "webm" | "avi" | "m4v" | "ogv" => MediaCategory::Video,
        "db" | "sqlite" | "sqlite3" | "db3" => MediaCategory::Database,
        _ => MediaCategory::Other,
    };
    (cat, ext)
}

/// Recompute recoverability across candidates and attach reconstructed virtual directory paths.
pub fn finalize_metadata_candidates(
    scan: &mut FsMetadataScan,
    reader: &dyn ReadAt,
) -> Option<crate::model::VirtualTreeNode> {
    let path_map = dir_tree::resolve_parent_paths(&scan.dir_nodes);
    for cand in &mut scan.candidates {
        cand.recoverability = compute_recoverability(
            &cand.extents,
            scan.free_map.as_ref(),
            reader,
            cand.resident_data.as_deref(),
        );
    }

    // Build virtual directory tree and sync `virtual_path` on candidates.
    dir_tree::build_virtual_tree(&scan.dir_nodes, &mut scan.candidates, &path_map)
}

/// Returns `true` when `ext` (lowercase without dot) has known magic/structural signatures for
/// header-verified FAT/exFAT continuation cluster probing.
pub(crate) fn is_verifiable_cluster_ext(ext: &str) -> bool {
    matches!(
        ext,
        "jpg"
            | "jpeg"
            | "png"
            | "pdf"
            | "gif"
            | "zip"
            | "docx"
            | "xlsx"
            | "pptx"
            | "mp4"
            | "mov"
            | "m4a"
            | "bmp"
            | "wav"
            | "avi"
            | "webp"
            | "gz"
            | "gzip"
            | "sqlite"
            | "sqlite3"
            | "txt"
            | "json"
            | "csv"
            | "xml"
            | "md"
            | "log"
    )
}

/// Checks whether a first cluster's leading bytes match the expected file signature for `ext`.
pub(crate) fn matches_expected_cluster_header(ext: &str, buf: &[u8]) -> bool {
    match ext {
        "jpg" | "jpeg" => buf.starts_with(b"\xFF\xD8\xFF"),
        "png" => buf.starts_with(b"\x89PNG\r\n\x1a\n"),
        "pdf" => buf.starts_with(b"%PDF-"),
        "gif" => buf.starts_with(b"GIF87a") || buf.starts_with(b"GIF89a"),
        "zip" | "docx" | "xlsx" | "pptx" => buf.starts_with(b"PK\x03\x04"),
        "mp4" | "mov" | "m4a" => buf.len() >= 8 && &buf[4..8] == b"ftyp",
        "bmp" => buf.starts_with(b"BM"),
        "wav" | "avi" | "webp" => buf.starts_with(b"RIFF"),
        "gz" | "gzip" => buf.starts_with(b"\x1F\x8B\x08"),
        "sqlite" | "sqlite3" => buf.starts_with(b"SQLite format 3\0"),
        "txt" | "json" | "csv" | "xml" | "md" | "log" => is_plausible_text_slice(buf),
        _ => false,
    }
}

/// Returns `true` if `buf` begins with a known file signature belonging to a new/unrelated file
/// (used to avoid chaining into another file's start cluster on fragmented FAT/exFAT volumes).
pub(crate) fn starts_with_foreign_file_magic(buf: &[u8]) -> bool {
    buf.starts_with(b"\xFF\xD8\xFF")
        || buf.starts_with(b"\x89PNG\r\n\x1a\n")
        || buf.starts_with(b"%PDF-")
        || buf.starts_with(b"GIF87a")
        || buf.starts_with(b"GIF89a")
        || buf.starts_with(b"PK\x03\x04")
        || buf.starts_with(b"RIFF")
        || buf.starts_with(b"\x7FELF")
        || buf.starts_with(b"SQLite format 3\0")
        || (buf.len() >= 8 && &buf[4..8] == b"ftyp")
}

fn is_plausible_text_slice(buf: &[u8]) -> bool {
    let sample = &buf[..buf.len().min(512)];
    if sample.is_empty() || sample.iter().all(|&b| b == 0) {
        return false;
    }
    let non_zero_end = sample.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    std::str::from_utf8(&sample[..non_zero_end]).is_ok_and(|s| {
        s.bytes()
            .all(|b| b == b'\n' || b == b'\r' || b == b'\t' || b >= 0x20)
    })
}

/// Checks whether `cluster_buf` (read up to `cluster_size`) is a plausible continuation cluster
/// for a file of extension `ext`, returning `(accepted, trailer_matched)`.
pub(crate) fn verify_continuation_cluster(
    ext: &str,
    cluster_buf: &[u8],
    is_final_cluster: bool,
    final_valid_len: usize,
) -> (bool, bool) {
    if cluster_buf.is_empty() || starts_with_foreign_file_magic(cluster_buf) {
        return (false, false);
    }
    let active_len = if is_final_cluster {
        final_valid_len.min(cluster_buf.len()).max(1)
    } else {
        cluster_buf.len()
    };
    let active = &cluster_buf[..active_len];
    if active.iter().all(|&b| b == 0) {
        return (false, false);
    }
    if matches!(ext, "txt" | "json" | "csv" | "xml" | "md" | "log")
        && !is_plausible_text_slice(active)
    {
        return (false, false);
    }

    if is_final_cluster {
        let trailer_hit = match ext {
            "jpg" | "jpeg" => active.windows(2).any(|w| w == [0xFF, 0xD9]),
            "pdf" => active.windows(5).any(|w| w == b"%%EOF"),
            "png" => active.windows(4).any(|w| w == b"IEND"),
            "gif" => active.last() == Some(&0x3B),
            "zip" | "docx" | "xlsx" | "pptx" => active.windows(4).any(|w| w == b"PK\x05\x06"),
            _ => false,
        };
        return (true, trailer_hit);
    }

    (true, false)
}
