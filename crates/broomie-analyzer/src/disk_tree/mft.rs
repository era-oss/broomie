use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::aggregation::{node_name, sort_disk_children};
use super::{DiskTreeNode, DiskTreeScanExtras, NodeProvenanceFlags, is_sparse_file_entry};

/// Flat NTFS Master File Table / USN journal entry used to build a [`DiskTreeNode`] tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftRecordEntry {
    /// 48-bit NTFS file reference number (FRN).
    pub file_ref_number: u64,
    /// Parent directory's 48-bit file reference number.
    pub parent_file_ref_number: u64,
    /// File or directory basename.
    pub name: String,
    /// Logical size in bytes (`0` for directories).
    pub size_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
}

/// Builds a recursive [`DiskTreeNode`] tree from flat NTFS MFT/USN records rooted at `root_frn`.
///
/// Uses a `HashSet<u64>` guard to prevent infinite loops on cyclic parent links or duplicate
/// hardlink FRNs, aggregates `size_bytes`, `apparent_bytes`, `file_count`, and `dir_count`,
/// and sorts every directory's `children` descending by `size_bytes`. Returns `None` if
/// `root_frn` is missing from `records`.
pub fn build_disk_tree_from_mft_records(
    root_path: &Path,
    root_frn: u64,
    records: &[MftRecordEntry],
) -> Option<DiskTreeNode> {
    build_disk_tree_from_mft_records_with_max_depth(root_path, root_frn, records, None)
}

/// Builds a recursive [`DiskTreeNode`] tree from flat NTFS MFT/USN records rooted at `root_frn`,
/// enforcing an optional `max_depth` iteratively during tree construction while still rolling up
/// deeper subtree totals into kept ancestor nodes.
pub fn build_disk_tree_from_mft_records_with_max_depth(
    root_path: &Path,
    root_frn: u64,
    records: &[MftRecordEntry],
    max_depth: Option<usize>,
) -> Option<DiskTreeNode> {
    let mut by_frn: HashMap<u64, &MftRecordEntry> = HashMap::with_capacity(records.len());
    for rec in records {
        by_frn.entry(rec.file_ref_number).or_insert(rec);
    }

    if !by_frn.contains_key(&root_frn) {
        return None;
    }

    let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::new();
    for rec in records {
        if rec.file_ref_number == rec.parent_file_ref_number {
            continue;
        }
        children_by_parent
            .entry(rec.parent_file_ref_number)
            .or_default()
            .push(rec.file_ref_number);
    }

    enum Frame {
        Enter {
            frn: u64,
            path: PathBuf,
            is_root: bool,
            depth: usize,
        },
        Exit {
            path: PathBuf,
            name: String,
            is_dir: bool,
            own_size: u64,
            child_count: usize,
            extra_size: u64,
            extra_apparent: u64,
            extra_files: u64,
            extra_dirs: u64,
        },
    }

    let mut visited: HashSet<u64> = HashSet::with_capacity(by_frn.len());
    visited.insert(root_frn);

    let mut stack = vec![Frame::Enter {
        frn: root_frn,
        path: root_path.to_path_buf(),
        is_root: true,
        depth: 0,
    }];
    let mut built: Vec<DiskTreeNode> = Vec::new();
    let keep_limit = max_depth.unwrap_or(usize::MAX);

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter {
                frn,
                path,
                is_root,
                depth,
            } => {
                let Some(rec) = by_frn.get(&frn) else {
                    continue;
                };
                let name = if is_root && rec.name.is_empty() {
                    node_name(root_path)
                } else {
                    rec.name.clone()
                };

                if rec.is_dir && depth >= keep_limit {
                    let mut extra_size = 0u64;
                    let mut extra_apparent = 0u64;
                    let mut extra_files = 0u64;
                    let mut extra_dirs = 0u64;
                    let mut rollup_stack = Vec::new();
                    if let Some(raw_children) = children_by_parent.get(&frn) {
                        for &child_frn in raw_children {
                            if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                                rollup_stack.push(child_frn);
                            }
                        }
                    }
                    while let Some(desc_frn) = rollup_stack.pop() {
                        let Some(desc_rec) = by_frn.get(&desc_frn) else {
                            continue;
                        };
                        if desc_rec.is_dir {
                            extra_dirs = extra_dirs.saturating_add(1);
                            if let Some(raw_children) = children_by_parent.get(&desc_frn) {
                                for &child_frn in raw_children {
                                    if by_frn.contains_key(&child_frn) && visited.insert(child_frn)
                                    {
                                        rollup_stack.push(child_frn);
                                    }
                                }
                            }
                        } else {
                            extra_size = extra_size.saturating_add(desc_rec.size_bytes);
                            extra_apparent = extra_apparent.saturating_add(desc_rec.size_bytes);
                            extra_files = extra_files.saturating_add(1);
                        }
                    }
                    stack.push(Frame::Exit {
                        path,
                        name,
                        is_dir: true,
                        own_size: rec.size_bytes,
                        child_count: 0,
                        extra_size,
                        extra_apparent,
                        extra_files,
                        extra_dirs,
                    });
                    continue;
                }

                let mut child_frns = Vec::new();
                if rec.is_dir
                    && let Some(raw_children) = children_by_parent.get(&frn)
                {
                    for &child_frn in raw_children {
                        if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                            child_frns.push(child_frn);
                        }
                    }
                }

                let child_count = child_frns.len();
                stack.push(Frame::Exit {
                    path: path.clone(),
                    name,
                    is_dir: rec.is_dir,
                    own_size: rec.size_bytes,
                    child_count,
                    extra_size: 0,
                    extra_apparent: 0,
                    extra_files: 0,
                    extra_dirs: 0,
                });

                for child_frn in child_frns.into_iter().rev() {
                    if let Some(child_rec) = by_frn.get(&child_frn) {
                        stack.push(Frame::Enter {
                            frn: child_frn,
                            path: path.join(&child_rec.name),
                            is_root: false,
                            depth: depth + 1,
                        });
                    }
                }
            }
            Frame::Exit {
                path,
                name,
                is_dir,
                own_size,
                child_count,
                extra_size,
                extra_apparent,
                extra_files,
                extra_dirs,
            } => {
                let split_idx = built.len().saturating_sub(child_count);
                let mut children = built.split_off(split_idx);

                let (size_bytes, apparent_bytes, file_count, dir_count) = if is_dir {
                    let mut sz = extra_size;
                    let mut app = extra_apparent;
                    let mut fc = extra_files;
                    let mut dc = extra_dirs;
                    for child in &children {
                        sz = sz.saturating_add(child.size_bytes);
                        app = app.saturating_add(child.apparent_bytes);
                        fc = fc.saturating_add(child.file_count);
                        dc = dc
                            .saturating_add(child.dir_count)
                            .saturating_add(u64::from(child.is_dir));
                    }
                    children.sort_by(|a, b| {
                        b.size_bytes
                            .cmp(&a.size_bytes)
                            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                            .then_with(|| a.name.cmp(&b.name))
                    });
                    (sz, app, fc, dc)
                } else {
                    (own_size, own_size, 1, 0)
                };

                built.push(DiskTreeNode {
                    name,
                    path,
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    is_dir,
                    modified_at: None,
                    children,
                });
            }
        }
    }

    built.pop()
}

/// Parsed NTFS Volume Boot Record (BPB) geometry needed for direct `$MFT` reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsBootSector {
    /// Bytes per hardware sector (typically 512 or 4096).
    pub bytes_per_sector: u16,
    /// Sectors per NTFS cluster.
    pub sectors_per_cluster: u8,
    /// Bytes per NTFS cluster (`bytes_per_sector * sectors_per_cluster`).
    pub cluster_size: u64,
    /// Total number of sectors on the volume.
    pub total_sectors: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFT`.
    pub mft_lcn: u64,
    /// Starting Logical Cluster Number (LCN) of `$MFTMirr`.
    pub mft_mirr_lcn: u64,
    /// Size of a single MFT file record in bytes (typically 1024).
    pub mft_record_size: usize,
    /// Size of an NTFS index allocation block in bytes (typically 4096).
    pub index_block_size: usize,
}

/// Decoded non-resident NTFS attribute data run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtfsDataRun {
    /// Starting Logical Cluster Number on disk (`-1` when the run is sparse).
    pub lcn: i64,
    /// Number of clusters spanned by this run.
    pub cluster_count: u64,
    /// Starting byte offset on the volume (`-1` when the run is sparse).
    pub byte_offset: i64,
    /// Byte length of this run (`cluster_count * cluster_size`).
    pub byte_len: u64,
}

impl NtfsDataRun {
    /// Returns `true` when this run represents a sparse (unallocated zero-filled) extent.
    #[must_use]
    pub const fn is_sparse(&self) -> bool {
        self.lcn < 0
    }
}

fn decode_ntfs_record_size(raw: i8, cluster_size: u64) -> Option<usize> {
    if raw > 0 {
        usize::try_from(u64::from(raw as u8).checked_mul(cluster_size)?).ok()
    } else if raw < 0 {
        let shift = u32::try_from(-i16::from(raw)).ok()?;
        if shift > 20 {
            return None;
        }
        1usize.checked_shl(shift)
    } else {
        None
    }
}

/// Parses a 512-byte (or larger) NTFS Volume Boot Sector into [`NtfsBootSector`].
///
/// Validates the `"NTFS    "` OEM identifier, `0x55AA` boot signature, power-of-two sector
/// and cluster sizes, non-negative `$MFT` LCN, and MFT record size.
pub fn parse_ntfs_boot_sector(boot_sector: &[u8]) -> Option<NtfsBootSector> {
    if boot_sector.len() < 512 {
        return None;
    }
    if &boot_sector[0x03..0x0B] != b"NTFS    " {
        return None;
    }
    if boot_sector[0x1FE] != 0x55 || boot_sector[0x1FF] != 0xAA {
        return None;
    }

    let bytes_per_sector = u16::from_le_bytes(boot_sector[0x0B..0x0D].try_into().ok()?);
    if !bytes_per_sector.is_power_of_two() || !(512..=4096).contains(&bytes_per_sector) {
        return None;
    }

    let sectors_per_cluster = boot_sector[0x0D];
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return None;
    }

    let cluster_size = u64::from(bytes_per_sector).checked_mul(u64::from(sectors_per_cluster))?;
    let total_sectors = u64::from_le_bytes(boot_sector[0x28..0x30].try_into().ok()?);
    let mft_lcn_raw = i64::from_le_bytes(boot_sector[0x30..0x38].try_into().ok()?);
    let mft_mirr_lcn_raw = i64::from_le_bytes(boot_sector[0x38..0x40].try_into().ok()?);
    if mft_lcn_raw < 0 {
        return None;
    }

    let mft_record_size = decode_ntfs_record_size(boot_sector[0x40] as i8, cluster_size)?;
    if !(256..=65536).contains(&mft_record_size) {
        return None;
    }
    let index_block_size =
        decode_ntfs_record_size(boot_sector[0x44] as i8, cluster_size).unwrap_or(4096);

    Some(NtfsBootSector {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        total_sectors,
        mft_lcn: mft_lcn_raw as u64,
        mft_mirr_lcn: u64::try_from(mft_mirr_lcn_raw).unwrap_or(0),
        mft_record_size,
        index_block_size,
    })
}

/// Decodes an NTFS non-resident attribute runlist (`Mapping Pairs`) into [`NtfsDataRun`] entries.
pub fn parse_mft_data_runs(runlist: &[u8], cluster_size: u64) -> Vec<NtfsDataRun> {
    if cluster_size == 0 {
        return Vec::new();
    }
    let mut runs = Vec::new();
    let mut idx = 0usize;
    let mut prev_lcn = 0i64;

    while idx < runlist.len() {
        let header = runlist[idx];
        idx += 1;
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            break;
        }
        let Some(next_idx) = idx
            .checked_add(len_size)
            .and_then(|v| v.checked_add(off_size))
        else {
            break;
        };
        if next_idx > runlist.len() {
            break;
        }

        let mut len_buf = [0u8; 8];
        len_buf[..len_size].copy_from_slice(&runlist[idx..idx + len_size]);
        let cluster_count = u64::from_le_bytes(len_buf);
        idx += len_size;

        let (lcn, byte_offset) = if off_size == 0 {
            (-1i64, -1i64)
        } else {
            let sign_byte = if (runlist[idx + off_size - 1] & 0x80) != 0 {
                0xFF
            } else {
                0x00
            };
            let mut off_buf = [sign_byte; 8];
            off_buf[..off_size].copy_from_slice(&runlist[idx..idx + off_size]);
            idx += off_size;
            let delta = i64::from_le_bytes(off_buf);
            let Some(next_lcn) = prev_lcn.checked_add(delta) else {
                break;
            };
            if next_lcn < 0 {
                break;
            }
            prev_lcn = next_lcn;
            let Some(offset_bytes) = i64::try_from(cluster_size)
                .ok()
                .and_then(|cs| next_lcn.checked_mul(cs))
            else {
                break;
            };
            (next_lcn, offset_bytes)
        };

        let Some(byte_len) = cluster_count.checked_mul(cluster_size) else {
            break;
        };
        runs.push(NtfsDataRun {
            lcn,
            cluster_count,
            byte_offset,
            byte_len,
        });
    }

    runs
}

const NTFS_FILE_RECORD_IN_USE: u16 = 0x0001;
const NTFS_FILE_RECORD_IS_DIR: u16 = 0x0002;
pub(super) const NTFS_ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub(super) const NTFS_ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub(super) const NTFS_ATTR_FILE_NAME: u32 = 0x30;
pub(super) const NTFS_ATTR_DATA: u32 = 0x80;
pub(super) const NTFS_ATTR_END: u32 = 0xFFFF_FFFF;
const NTFS_FRN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
const NTFS_ROOT_FRN: u64 = 5;

const WIN_FILE_ATTR_OFFLINE: u32 = 0x0000_1000;
const WIN_FILE_ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub(super) const WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
pub(super) const WIN_CLOUD_PLACEHOLDER_MASK: u32 =
    WIN_FILE_ATTR_OFFLINE | WIN_FILE_ATTR_RECALL_ON_OPEN | WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS;

/// Extended NTFS `$MFT` record capturing `$ATTRIBUTE_LIST`, physical allocated `$DATA` runs,
/// sparse/apparent delta, timestamps, and Cloud Filter attributes while keeping [`MftRecordEntry`]
/// unchanged for backwards compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftExtendedRecord {
    /// 48-bit NTFS file reference number (FRN).
    pub file_ref_number: u64,
    /// Parent directory's 48-bit file reference number.
    pub parent_file_ref_number: u64,
    /// File or directory basename.
    pub name: String,
    /// Physical allocated size in bytes from `$DATA` (`0` for dirs, sparse holes, and cloud placeholders).
    pub allocated_bytes: u64,
    /// Apparent/logical size in bytes from `$DATA`.
    pub apparent_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
    /// Whether Windows Cloud Filter / Offline placeholder attributes are set.
    pub is_cloud_placeholder: bool,
    /// Last modification timestamp decoded from `$STANDARD_INFORMATION` or `$FILE_NAME`.
    pub modified_at: Option<DateTime<Utc>>,
    /// `$ATTRIBUTE_LIST`-resolved base FRN (0 when the record owns its name).
    pub(super) base_frn: u64,
    /// Lower rank wins when several `$FILE_NAME` attributes compete for the display name.
    pub(super) best_name_rank: u8,
    /// Raw NTFS `$STANDARD_INFORMATION` file attribute bits.
    pub(super) file_attributes: u32,
    /// FRNs discovered through an `$ATTRIBUTE_LIST` extension.
    pub(super) extension_frns: Vec<u64>,
}

pub(super) fn windows_filetime_to_utc(filetime: u64) -> Option<DateTime<Utc>> {
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;
    if filetime < WINDOWS_TO_UNIX_EPOCH_100NS {
        return None;
    }
    let rel_100ns = filetime - WINDOWS_TO_UNIX_EPOCH_100NS;
    let secs = i64::try_from(rel_100ns / 10_000_000).ok()?;
    let nanos = u32::try_from((rel_100ns % 10_000_000) * 100).unwrap_or(0);
    DateTime::<Utc>::from_timestamp(secs, nanos)
}

fn apply_ntfs_usa_fixup(rec: &mut [u8]) -> bool {
    if rec.len() < 48 || !rec.len().is_multiple_of(512) {
        return false;
    }
    if &rec[0..4] != b"FILE" {
        return false;
    }
    let usa_offset = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    let expected_sectors = rec.len() / 512;
    if usa_offset < 0x2A
        || usa_count != expected_sectors + 1
        || usa_offset
            .checked_add(usa_count.saturating_mul(2))
            .is_none_or(|end| end > rec.len())
    {
        return false;
    }

    let usn0 = rec[usa_offset];
    let usn1 = rec[usa_offset + 1];
    for sector in 0..expected_sectors {
        let sector_end = (sector + 1) * 512 - 2;
        if rec[sector_end] != usn0 || rec[sector_end + 1] != usn1 {
            return false;
        }
        let fix_idx = usa_offset + 2 + sector * 2;
        rec[sector_end] = rec[fix_idx];
        rec[sector_end + 1] = rec[fix_idx + 1];
    }
    true
}

fn ntfs_namespace_rank(namespace: u8) -> u8 {
    match namespace {
        3 => 4, // Win32 & DOS combined
        1 => 3, // Win32
        0 => 2, // POSIX
        2 => 1, // DOS 8.3
        _ => 0,
    }
}

fn parse_single_mft_record(rec: &mut [u8], fallback_frn: u64) -> Option<MftRecordEntry> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let flags = u16::from_le_bytes([rec[0x16], rec[0x17]]);
    if (flags & NTFS_FILE_RECORD_IN_USE) == 0 {
        return None;
    }
    let base_frn = u64::from_le_bytes(rec[0x20..0x28].try_into().ok()?) & NTFS_FRN_MASK;
    if base_frn != 0 {
        return None;
    }
    if !apply_ntfs_usa_fixup(rec) {
        return None;
    }

    let first_attr_offset = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    if first_attr_offset < 0x2A || first_attr_offset >= rec.len() {
        return None;
    }

    let frn = if first_attr_offset >= 0x30 {
        let raw_num = u32::from_le_bytes(rec[0x2C..0x30].try_into().ok()?);
        if raw_num != 0 {
            u64::from(raw_num)
        } else {
            fallback_frn
        }
    } else {
        fallback_frn
    };
    let is_dir = (flags & NTFS_FILE_RECORD_IS_DIR) != 0;

    let mut best_rank = 0u8;
    let mut best_parent = 0u64;
    let mut best_name: Option<String> = None;
    let mut file_size = 0u64;
    let mut saw_primary_data = false;

    let mut offset = first_attr_offset;
    while offset.checked_add(16).is_some_and(|end| end <= rec.len()) {
        let attr_type = u32::from_le_bytes(rec[offset..offset + 4].try_into().ok()?);
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(rec[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > rec.len() {
            break;
        }

        let non_resident = rec[offset + 8];
        let name_len = rec[offset + 9] as usize;

        if attr_type == NTFS_ATTR_FILE_NAME && non_resident == 0 && offset + 24 <= attr_end {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(fn_start) = offset.checked_add(content_off)
                && let Some(fn_end) = fn_start.checked_add(content_len)
                && content_len >= 66
                && fn_end <= attr_end
            {
                let parent_frn = u64::from_le_bytes(rec[fn_start..fn_start + 8].try_into().ok()?)
                    & NTFS_FRN_MASK;
                let chars = rec[fn_start + 64] as usize;
                let namespace = rec[fn_start + 65];
                let name_bytes_len = chars.saturating_mul(2);
                if 66usize
                    .checked_add(name_bytes_len)
                    .is_some_and(|n| n <= content_len)
                {
                    let name_slice = &rec[fn_start + 66..fn_start + 66 + name_bytes_len];
                    let rank = ntfs_namespace_rank(namespace);
                    if best_name.is_none() || rank > best_rank {
                        let utf16: Vec<u16> = name_slice
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&pair| u16::from_le_bytes(pair))
                            .collect();
                        best_rank = rank;
                        best_parent = parent_frn;
                        best_name = Some(String::from_utf16_lossy(&utf16));
                    }
                }
            }
        } else if attr_type == NTFS_ATTR_DATA && name_len == 0 && !is_dir && !saw_primary_data {
            if non_resident == 0 && offset + 24 <= attr_end {
                let real_size = u64::from(u32::from_le_bytes(
                    rec[offset + 16..offset + 20].try_into().ok()?,
                ));
                file_size = real_size;
                saw_primary_data = true;
            } else if non_resident == 1 && offset + 0x38 <= attr_end {
                let starting_vcn =
                    u64::from_le_bytes(rec[offset + 0x10..offset + 0x18].try_into().ok()?);
                if starting_vcn == 0 {
                    let real_size =
                        u64::from_le_bytes(rec[offset + 0x30..offset + 0x38].try_into().ok()?);
                    let alloc_size =
                        u64::from_le_bytes(rec[offset + 0x28..offset + 0x30].try_into().ok()?);
                    file_size = if real_size > 0 { real_size } else { alloc_size };
                    saw_primary_data = true;
                }
            }
        }

        offset = attr_end;
    }

    let name = best_name?;
    Some(MftRecordEntry {
        file_ref_number: frn,
        parent_file_ref_number: best_parent,
        name,
        size_bytes: if is_dir { 0 } else { file_size },
        is_dir,
    })
}

fn parse_mft_records_into(
    raw_mft: &[u8],
    record_size: usize,
    base_frn_index: u64,
    out: &mut Vec<MftRecordEntry>,
) {
    if record_size < 48 || raw_mft.len() < record_size {
        return;
    }
    let mut scratch = vec![0u8; record_size];
    for (idx, chunk) in raw_mft.chunks_exact(record_size).enumerate() {
        scratch.copy_from_slice(chunk);
        if let Some(entry) =
            parse_single_mft_record(&mut scratch, base_frn_index.saturating_add(idx as u64))
        {
            out.push(entry);
        }
    }
}

/// Parses raw `$MFT` record bytes into [`MftRecordEntry`] values.
///
/// Handles `"FILE"` magic validation, Update Sequence Array (USA) fixup verification and
/// restoration, `$FILE_NAME` namespace preference (Win32/POSIX over DOS 8.3), unnamed `$DATA`
/// resident and non-resident sizes, directory flags, and skips unused/deleted records.
pub fn parse_mft_records_from_slice(raw_mft: &[u8], record_size: usize) -> Vec<MftRecordEntry> {
    if record_size < 48 || raw_mft.len() < record_size {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw_mft.len() / record_size);
    parse_mft_records_into(raw_mft, record_size, 0, &mut out);
    out
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(super) fn extract_mft_record_data_runs(
    raw_record: &[u8],
    cluster_size: u64,
) -> Option<Vec<NtfsDataRun>> {
    let mut rec = raw_record.to_vec();
    if !apply_ntfs_usa_fixup(&mut rec) {
        return None;
    }
    let first_attr_offset = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    if first_attr_offset < 0x2A || first_attr_offset >= rec.len() {
        return None;
    }

    let mut runs = Vec::new();
    let mut offset = first_attr_offset;
    while offset.checked_add(16).is_some_and(|end| end <= rec.len()) {
        let attr_type = u32::from_le_bytes(rec[offset..offset + 4].try_into().ok()?);
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(rec[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > rec.len() {
            break;
        }
        let non_resident = rec[offset + 8];
        let name_len = rec[offset + 9];
        if attr_type == NTFS_ATTR_DATA
            && non_resident == 1
            && name_len == 0
            && offset + 0x22 <= attr_end
        {
            let run_off =
                u16::from_le_bytes(rec[offset + 0x20..offset + 0x22].try_into().ok()?) as usize;
            if let Some(run_start) = offset.checked_add(run_off)
                && run_start < attr_end
            {
                runs.extend(parse_mft_data_runs(&rec[run_start..attr_end], cluster_size));
            }
        }
        offset = attr_end;
    }
    if runs.is_empty() { None } else { Some(runs) }
}

fn parse_single_extended_mft_record(
    rec: &mut [u8],
    fallback_frn: u64,
    cluster_size: u64,
) -> Option<MftExtendedRecord> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let flags = u16::from_le_bytes([rec[0x16], rec[0x17]]);
    if (flags & NTFS_FILE_RECORD_IN_USE) == 0 {
        return None;
    }
    let base_frn = u64::from_le_bytes(rec[0x20..0x28].try_into().ok()?) & NTFS_FRN_MASK;
    if !apply_ntfs_usa_fixup(rec) {
        return None;
    }

    let first_attr_offset = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    if first_attr_offset < 0x2A || first_attr_offset >= rec.len() {
        return None;
    }

    let frn = if first_attr_offset >= 0x30 {
        let raw_num = u32::from_le_bytes(rec[0x2C..0x30].try_into().ok()?);
        if raw_num != 0 {
            u64::from(raw_num)
        } else {
            fallback_frn
        }
    } else {
        fallback_frn
    };
    let is_dir = (flags & NTFS_FILE_RECORD_IS_DIR) != 0;

    let mut best_rank = 0u8;
    let mut best_parent = 0u64;
    let mut best_name: Option<String> = None;
    let mut allocated_bytes = 0u64;
    let mut apparent_bytes = 0u64;
    let mut saw_resident_data = false;
    let mut saw_nonres_data = false;
    let mut file_attributes = 0u32;
    let mut modified_at: Option<DateTime<Utc>> = None;
    let mut extension_frns = Vec::new();

    let mut offset = first_attr_offset;
    while offset.checked_add(16).is_some_and(|end| end <= rec.len()) {
        let attr_type = u32::from_le_bytes(rec[offset..offset + 4].try_into().ok()?);
        if attr_type == NTFS_ATTR_END {
            break;
        }
        let attr_len = u32::from_le_bytes(rec[offset + 4..offset + 8].try_into().ok()?) as usize;
        if attr_len < 16 {
            break;
        }
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_end > rec.len() {
            break;
        }

        let non_resident = rec[offset + 8];
        let name_len = rec[offset + 9] as usize;

        if attr_type == NTFS_ATTR_STANDARD_INFORMATION
            && non_resident == 0
            && offset + 24 <= attr_end
        {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(si_start) = offset.checked_add(content_off)
                && let Some(si_end) = si_start.checked_add(content_len)
                && si_end <= attr_end
            {
                if content_len >= 0x10 && modified_at.is_none() {
                    let mtime_raw =
                        u64::from_le_bytes(rec[si_start + 0x08..si_start + 0x10].try_into().ok()?);
                    modified_at = windows_filetime_to_utc(mtime_raw);
                }
                if content_len >= 0x24 {
                    let attrs =
                        u32::from_le_bytes(rec[si_start + 0x20..si_start + 0x24].try_into().ok()?);
                    file_attributes |= attrs;
                }
            }
        } else if attr_type == NTFS_ATTR_ATTRIBUTE_LIST
            && non_resident == 0
            && offset + 24 <= attr_end
        {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(al_start) = offset.checked_add(content_off)
                && let Some(al_end) = al_start.checked_add(content_len)
                && al_end <= attr_end
            {
                let mut pos = al_start;
                while pos.checked_add(26).is_some_and(|e| e <= al_end) {
                    let entry_len = u16::from_le_bytes([rec[pos + 4], rec[pos + 5]]) as usize;
                    if entry_len < 26 {
                        break;
                    }
                    let Some(next_pos) = pos.checked_add(entry_len) else {
                        break;
                    };
                    if next_pos > al_end {
                        break;
                    }
                    let target_frn = u64::from_le_bytes(rec[pos + 16..pos + 24].try_into().ok()?)
                        & NTFS_FRN_MASK;
                    if target_frn != 0 && target_frn != frn && !extension_frns.contains(&target_frn)
                    {
                        extension_frns.push(target_frn);
                    }
                    pos = next_pos;
                }
            }
        } else if attr_type == NTFS_ATTR_FILE_NAME && non_resident == 0 && offset + 24 <= attr_end {
            let content_len =
                u32::from_le_bytes(rec[offset + 16..offset + 20].try_into().ok()?) as usize;
            let content_off =
                u16::from_le_bytes(rec[offset + 20..offset + 22].try_into().ok()?) as usize;
            if let Some(fn_start) = offset.checked_add(content_off)
                && let Some(fn_end) = fn_start.checked_add(content_len)
                && content_len >= 66
                && fn_end <= attr_end
            {
                let parent_frn = u64::from_le_bytes(rec[fn_start..fn_start + 8].try_into().ok()?)
                    & NTFS_FRN_MASK;
                if modified_at.is_none() {
                    let mtime_raw =
                        u64::from_le_bytes(rec[fn_start + 0x10..fn_start + 0x18].try_into().ok()?);
                    modified_at = windows_filetime_to_utc(mtime_raw);
                }
                let fn_flags =
                    u32::from_le_bytes(rec[fn_start + 0x38..fn_start + 0x3C].try_into().ok()?);
                file_attributes |= fn_flags;

                let chars = rec[fn_start + 64] as usize;
                let namespace = rec[fn_start + 65];
                let name_bytes_len = chars.saturating_mul(2);
                if 66usize
                    .checked_add(name_bytes_len)
                    .is_some_and(|n| n <= content_len)
                {
                    let name_slice = &rec[fn_start + 66..fn_start + 66 + name_bytes_len];
                    let rank = ntfs_namespace_rank(namespace);
                    if best_name.is_none() || rank > best_rank {
                        let utf16: Vec<u16> = name_slice
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&pair| u16::from_le_bytes(pair))
                            .collect();
                        best_rank = rank;
                        best_parent = parent_frn;
                        best_name = Some(String::from_utf16_lossy(&utf16));
                    }
                }
            }
        } else if attr_type == NTFS_ATTR_DATA && name_len == 0 && !is_dir {
            if non_resident == 0 && offset + 24 <= attr_end && !saw_resident_data {
                let real_size = u64::from(u32::from_le_bytes(
                    rec[offset + 16..offset + 20].try_into().ok()?,
                ));
                apparent_bytes = real_size;
                allocated_bytes = real_size;
                saw_resident_data = true;
            } else if non_resident == 1 && offset + 0x38 <= attr_end {
                let starting_vcn =
                    u64::from_le_bytes(rec[offset + 0x10..offset + 0x18].try_into().ok()?);
                let alloc_hdr =
                    u64::from_le_bytes(rec[offset + 0x28..offset + 0x30].try_into().ok()?);
                let real_size =
                    u64::from_le_bytes(rec[offset + 0x30..offset + 0x38].try_into().ok()?);
                if starting_vcn == 0 && !saw_nonres_data {
                    apparent_bytes = real_size;
                    saw_nonres_data = true;
                }
                let run_off =
                    u16::from_le_bytes(rec[offset + 0x20..offset + 0x22].try_into().ok()?) as usize;
                if run_off >= 0x40
                    && let Some(run_start) = offset.checked_add(run_off)
                    && run_start < attr_end
                    && cluster_size > 0
                {
                    let runs = parse_mft_data_runs(&rec[run_start..attr_end], cluster_size);
                    let run_phys: u64 = runs
                        .iter()
                        .filter(|r| !r.is_sparse())
                        .map(|r| r.byte_len)
                        .fold(0u64, u64::saturating_add);
                    allocated_bytes = allocated_bytes.saturating_add(run_phys);
                } else if run_off == 0 && starting_vcn == 0 {
                    allocated_bytes = allocated_bytes.saturating_add(alloc_hdr);
                }
            }
        }

        offset = attr_end;
    }

    // Retain `base_frn == 0` base records even when `$FILE_NAME` spilled into an
    // `$ATTRIBUTE_LIST` extension record; unnamed orphan records are filtered after merging.
    Some(MftExtendedRecord {
        file_ref_number: frn,
        parent_file_ref_number: best_parent,
        name: best_name.unwrap_or_default(),
        allocated_bytes: if is_dir { 0 } else { allocated_bytes },
        apparent_bytes: if is_dir { 0 } else { apparent_bytes },
        is_dir,
        is_cloud_placeholder: false,
        modified_at,
        base_frn,
        best_name_rank: best_rank,
        file_attributes,
        extension_frns,
    })
}

pub(super) fn parse_extended_mft_records_into(
    raw_mft: &[u8],
    record_size: usize,
    cluster_size: u64,
    base_frn_index: u64,
    out: &mut Vec<MftExtendedRecord>,
) {
    if record_size < 48 || raw_mft.len() < record_size {
        return;
    }
    let mut scratch = vec![0u8; record_size];
    for (idx, chunk) in raw_mft.chunks_exact(record_size).enumerate() {
        scratch.copy_from_slice(chunk);
        if let Some(entry) = parse_single_extended_mft_record(
            &mut scratch,
            base_frn_index.saturating_add(idx as u64),
            cluster_size,
        ) {
            out.push(entry);
        }
    }
}

/// Merges `$ATTRIBUTE_LIST` extension records (`base_frn != 0`) onto base FRN records and
/// normalizes Cloud Filter placeholder attributes (`size_bytes = 0`).
#[must_use]
pub fn merge_extended_mft_records(raw_records: Vec<MftExtendedRecord>) -> Vec<MftExtendedRecord> {
    let mut base_map: HashMap<u64, MftExtendedRecord> = HashMap::with_capacity(raw_records.len());
    let mut extensions: Vec<MftExtendedRecord> = Vec::new();

    for rec in raw_records {
        if rec.base_frn == 0 {
            base_map.entry(rec.file_ref_number).or_insert(rec);
        } else {
            extensions.push(rec);
        }
    }

    for ext in extensions {
        let Some(base) = base_map.get_mut(&ext.base_frn) else {
            continue;
        };
        base.file_attributes |= ext.file_attributes;
        if !base.is_dir {
            base.allocated_bytes = base.allocated_bytes.saturating_add(ext.allocated_bytes);
            if base.apparent_bytes == 0 && ext.apparent_bytes > 0 {
                base.apparent_bytes = ext.apparent_bytes;
            }
        }
        if base.modified_at.is_none() {
            base.modified_at = ext.modified_at;
        }
        if !ext.name.is_empty() && ext.best_name_rank > base.best_name_rank {
            base.name = ext.name;
            base.parent_file_ref_number = ext.parent_file_ref_number;
            base.best_name_rank = ext.best_name_rank;
        }
    }

    let mut merged: Vec<MftExtendedRecord> = base_map.into_values().collect();
    merged.retain(|rec| rec.file_ref_number == 5 || !rec.name.is_empty());
    for rec in &mut merged {
        let is_cloud = !rec.is_dir && (rec.file_attributes & WIN_CLOUD_PLACEHOLDER_MASK) != 0;
        if is_cloud {
            rec.is_cloud_placeholder = true;
            rec.allocated_bytes = 0;
        }
    }
    merged.sort_by_key(|r| r.file_ref_number);
    merged
}

/// Parses raw `$MFT` record bytes into merged [`MftExtendedRecord`] values, resolving
/// `$ATTRIBUTE_LIST` extension records, non-resident `$DATA` physical runs (treating sparse
/// runs as 0 physical bytes), and Windows Cloud Filter placeholder attributes.
#[must_use]
pub fn parse_extended_mft_records_from_slice(
    raw_mft: &[u8],
    record_size: usize,
    cluster_size: u64,
) -> Vec<MftExtendedRecord> {
    if record_size < 48 || raw_mft.len() < record_size {
        return Vec::new();
    }
    let mut raw_records = Vec::with_capacity(raw_mft.len() / record_size);
    parse_extended_mft_records_into(raw_mft, record_size, cluster_size, 0, &mut raw_records);
    merge_extended_mft_records(raw_records)
}

fn ntfs_subpath_components(root_path: &Path) -> Vec<String> {
    let raw = root_path.to_string_lossy();
    let trimmed = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\??\"))
        .unwrap_or(&raw);
    let after_drive = if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        &trimmed[2..]
    } else {
        trimmed
    };
    after_drive
        .split(['\\', '/'])
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect()
}

/// Resolves the NTFS FRN for `root_path` (supporting both drive roots like `C:\` -> FRN 5 and
/// subdirectories like `C:\Users\Alice\Projects`) by walking the parent-FRN chain.
#[must_use]
pub fn resolve_mft_root_frn(root_path: &Path, records: &[MftExtendedRecord]) -> Option<u64> {
    let by_frn: HashMap<u64, &MftExtendedRecord> =
        records.iter().map(|r| (r.file_ref_number, r)).collect();
    if !by_frn.contains_key(&NTFS_ROOT_FRN) {
        return None;
    }
    let components = ntfs_subpath_components(root_path);
    if components.is_empty() {
        return Some(NTFS_ROOT_FRN);
    }

    let mut children_by_parent: HashMap<u64, Vec<&MftExtendedRecord>> = HashMap::new();
    for rec in records {
        if rec.file_ref_number == rec.parent_file_ref_number || !rec.is_dir {
            continue;
        }
        children_by_parent
            .entry(rec.parent_file_ref_number)
            .or_default()
            .push(rec);
    }

    let mut current_frn = NTFS_ROOT_FRN;
    for comp in components {
        let candidates = children_by_parent.get(&current_frn)?;
        let found = candidates.iter().find(|r| r.name == comp).or_else(|| {
            candidates
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(&comp))
        })?;
        current_frn = found.file_ref_number;
    }
    Some(current_frn)
}

/// Builds a [`DiskTreeNode`] and [`DiskTreeScanExtras`] from merged [`MftExtendedRecord`] values
/// rooted at `root_frn`, tracking cloud placeholders (`DiskTreeCloudStats`) and `[Sparse]` files.
#[must_use]
pub fn build_disk_tree_from_extended_mft_records(
    root_path: &Path,
    root_frn: u64,
    records: &[MftExtendedRecord],
    max_depth: Option<usize>,
) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
    let mut by_frn: HashMap<u64, &MftExtendedRecord> = HashMap::with_capacity(records.len());
    for rec in records {
        by_frn.entry(rec.file_ref_number).or_insert(rec);
    }
    if !by_frn.contains_key(&root_frn) {
        return None;
    }

    let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::new();
    for rec in records {
        if rec.file_ref_number == rec.parent_file_ref_number {
            continue;
        }
        children_by_parent
            .entry(rec.parent_file_ref_number)
            .or_default()
            .push(rec.file_ref_number);
    }

    enum Frame {
        Enter {
            frn: u64,
            path: PathBuf,
            is_root: bool,
            depth: usize,
        },
        Exit {
            path: PathBuf,
            name: String,
            is_dir: bool,
            own_alloc: u64,
            own_apparent: u64,
            modified_at: Option<DateTime<Utc>>,
            child_count: usize,
            extra_size: u64,
            extra_apparent: u64,
            extra_files: u64,
            extra_dirs: u64,
        },
    }

    let mut visited: HashSet<u64> = HashSet::with_capacity(by_frn.len());
    visited.insert(root_frn);

    let mut extras = DiskTreeScanExtras::default();
    let mut stack = vec![Frame::Enter {
        frn: root_frn,
        path: root_path.to_path_buf(),
        is_root: true,
        depth: 0,
    }];
    let mut built: Vec<DiskTreeNode> = Vec::new();
    let keep_limit = max_depth.unwrap_or(usize::MAX);

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter {
                frn,
                path,
                is_root,
                depth,
            } => {
                let Some(rec) = by_frn.get(&frn) else {
                    continue;
                };
                let name = if is_root && (rec.name.is_empty() || rec.name == ".") {
                    node_name(root_path)
                } else {
                    rec.name.clone()
                };

                if !rec.is_dir {
                    if rec.is_cloud_placeholder {
                        extras.record_provenance(
                            path.clone(),
                            NodeProvenanceFlags::CLOUD_PLACEHOLDER,
                        );
                        extras.cloud_stats.placeholder_files =
                            extras.cloud_stats.placeholder_files.saturating_add(1);
                        extras.cloud_stats.placeholder_apparent_bytes = extras
                            .cloud_stats
                            .placeholder_apparent_bytes
                            .saturating_add(rec.apparent_bytes);
                    } else if is_sparse_file_entry(
                        &name,
                        false,
                        false,
                        rec.allocated_bytes,
                        rec.apparent_bytes,
                    ) {
                        extras.record_provenance(path.clone(), NodeProvenanceFlags::SPARSE_FILE);
                    }
                }

                if rec.is_dir && depth >= keep_limit {
                    let mut extra_size = 0u64;
                    let mut extra_apparent = 0u64;
                    let mut extra_files = 0u64;
                    let mut extra_dirs = 0u64;
                    let mut rollup_stack = Vec::new();
                    if let Some(raw_children) = children_by_parent.get(&frn) {
                        for &child_frn in raw_children {
                            if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                                rollup_stack.push((child_frn, path.clone()));
                            }
                        }
                    }
                    while let Some((desc_frn, parent_p)) = rollup_stack.pop() {
                        let Some(desc_rec) = by_frn.get(&desc_frn) else {
                            continue;
                        };
                        let desc_path = parent_p.join(&desc_rec.name);
                        if desc_rec.is_dir {
                            extra_dirs = extra_dirs.saturating_add(1);
                            if let Some(raw_children) = children_by_parent.get(&desc_frn) {
                                for &child_frn in raw_children {
                                    if by_frn.contains_key(&child_frn) && visited.insert(child_frn)
                                    {
                                        rollup_stack.push((child_frn, desc_path.clone()));
                                    }
                                }
                            }
                        } else {
                            if desc_rec.is_cloud_placeholder {
                                extras.record_provenance(
                                    desc_path,
                                    NodeProvenanceFlags::CLOUD_PLACEHOLDER,
                                );
                                extras.cloud_stats.placeholder_files =
                                    extras.cloud_stats.placeholder_files.saturating_add(1);
                                extras.cloud_stats.placeholder_apparent_bytes = extras
                                    .cloud_stats
                                    .placeholder_apparent_bytes
                                    .saturating_add(desc_rec.apparent_bytes);
                            } else if is_sparse_file_entry(
                                &desc_rec.name,
                                false,
                                false,
                                desc_rec.allocated_bytes,
                                desc_rec.apparent_bytes,
                            ) {
                                extras
                                    .record_provenance(desc_path, NodeProvenanceFlags::SPARSE_FILE);
                            }
                            extra_size = extra_size.saturating_add(desc_rec.allocated_bytes);
                            extra_apparent = extra_apparent.saturating_add(desc_rec.apparent_bytes);
                            extra_files = extra_files.saturating_add(1);
                        }
                    }
                    stack.push(Frame::Exit {
                        path,
                        name,
                        is_dir: true,
                        own_alloc: 0,
                        own_apparent: 0,
                        modified_at: rec.modified_at,
                        child_count: 0,
                        extra_size,
                        extra_apparent,
                        extra_files,
                        extra_dirs,
                    });
                    continue;
                }

                let mut child_frns = Vec::new();
                if rec.is_dir
                    && let Some(raw_children) = children_by_parent.get(&frn)
                {
                    for &child_frn in raw_children {
                        if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                            child_frns.push(child_frn);
                        }
                    }
                }

                let child_count = child_frns.len();
                stack.push(Frame::Exit {
                    path: path.clone(),
                    name,
                    is_dir: rec.is_dir,
                    own_alloc: rec.allocated_bytes,
                    own_apparent: rec.apparent_bytes,
                    modified_at: rec.modified_at,
                    child_count,
                    extra_size: 0,
                    extra_apparent: 0,
                    extra_files: 0,
                    extra_dirs: 0,
                });

                for child_frn in child_frns.into_iter().rev() {
                    if let Some(child_rec) = by_frn.get(&child_frn) {
                        stack.push(Frame::Enter {
                            frn: child_frn,
                            path: path.join(&child_rec.name),
                            is_root: false,
                            depth: depth + 1,
                        });
                    }
                }
            }
            Frame::Exit {
                path,
                name,
                is_dir,
                own_alloc,
                own_apparent,
                modified_at,
                child_count,
                extra_size,
                extra_apparent,
                extra_files,
                extra_dirs,
            } => {
                let split_idx = built.len().saturating_sub(child_count);
                let mut children = built.split_off(split_idx);

                let (size_bytes, apparent_bytes, file_count, dir_count) = if is_dir {
                    let mut sz = extra_size;
                    let mut app = extra_apparent;
                    let mut fc = extra_files;
                    let mut dc = extra_dirs;
                    for child in &children {
                        sz = sz.saturating_add(child.size_bytes);
                        app = app.saturating_add(child.apparent_bytes);
                        fc = fc.saturating_add(child.file_count);
                        dc = dc
                            .saturating_add(child.dir_count)
                            .saturating_add(u64::from(child.is_dir));
                    }
                    sort_disk_children(&mut children);
                    (sz, app, fc, dc)
                } else {
                    (own_alloc, own_apparent, 1, 0)
                };

                built.push(DiskTreeNode {
                    name,
                    path,
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    is_dir,
                    modified_at,
                    children,
                });
            }
        }
    }

    built.pop().map(|tree| (tree, extras))
}

/// Pure-Rust synthetic `$MFT` slice-to-tree builder supporting subdirectory roots,
/// `$ATTRIBUTE_LIST` extension merging, physical allocated runs (sparse -> 0), and Cloud Filter
/// placeholders.
#[must_use]
pub fn build_disk_tree_from_extended_mft_slice(
    raw_mft: &[u8],
    record_size: usize,
    cluster_size: u64,
    root_path: &Path,
    max_depth: Option<usize>,
) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
    let records = parse_extended_mft_records_from_slice(raw_mft, record_size, cluster_size);
    let root_frn = resolve_mft_root_frn(root_path, &records)?;
    build_disk_tree_from_extended_mft_records(root_path, root_frn, &records, max_depth)
}
