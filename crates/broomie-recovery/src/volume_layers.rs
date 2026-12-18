//! Extended read-only volume mapping layers (`ReadAt`):
//! - **LVM2 `thin-pool` (`Lvm2ThinPoolReader`)**: Parses Linux `dm-thin` metadata superblock
//!   (`tmeta`, magic `27022010`) and 2-level `dm-btree` (`data_mapping_root` +
//!   `device_details_root`) to translate thin logical offsets into `tdata` blocks.
//! - **Windows Storage Spaces (`StorageSpacesReader`)**: Parses `SDBC` SpaceDB pool/space/slab
//!   metadata and maps `Simple`, `Mirror`, and `Parity` (single/dual parity) column slabs across
//!   member disks with degraded-disk reconstruction.
//!
//! Strictly `O_RDONLY` (0 bytes written to source media), bounded against corrupt/cyclic trees.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::fs_meta::zfs_meta::{RaidZParity, reconstruct_raidz_stripe};
use crate::io_engine::ReadAt;
use crate::model::RecoveryError;

// ---------------------------------------------------------------------------
// LVM2 Thin-Pool (`dm-thin`) Read-Only Metadata B-Tree & Block Mapping Layer
// ---------------------------------------------------------------------------

/// Linux `dm-thin` superblock magic (`27022010` = `0x019C_59AA` LE at offset 32).
pub const DM_THIN_SUPERBLOCK_MAGIC: u64 = 27_022_010;

/// Standard `dm-thin` metadata block size (4096 bytes).
pub const DM_THIN_METADATA_BLOCK_SIZE: u64 = 4096;

const DM_BTREE_NODE_INTERNAL: u32 = 1 << 0;
const DM_BTREE_NODE_LEAF: u32 = 1 << 1;
const DM_BTREE_HEADER_SIZE: usize = 32;

const MAX_THIN_BTREE_NODES: usize = 200_000;
const MAX_THIN_MAPPINGS: usize = 2_000_000;

/// Parsed Linux `dm-thin` metadata superblock (`tmeta` block 0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmThinSuperblock {
    /// Superblock version (`1` or `2`).
    pub version: u32,
    /// Pool time counter.
    pub time: u32,
    /// Transaction ID.
    pub trans_id: u64,
    /// Root block of the 2-level data mapping B-tree (`thin_dev_id -> sub_tree_root`).
    pub data_mapping_root: u64,
    /// Root block of the device details B-tree (`thin_dev_id -> details`).
    pub device_details_root: u64,
    /// Data block (chunk) size in bytes (`data_block_size_sectors * 512`).
    pub data_block_size_bytes: u64,
    /// Metadata block size in bytes (typically 4096).
    pub metadata_block_size_bytes: u64,
    /// Total metadata blocks in `tmeta`.
    pub metadata_nr_blocks: u64,
}

/// Per-thin-volume summary parsed from `device_details_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lvm2ThinDeviceDetails {
    /// Thin device ID (`device_id` in LVM2 VG metadata).
    pub device_id: u64,
    /// Number of mapped data chunks.
    pub mapped_blocks: u64,
    /// Creation transaction ID.
    pub transaction_id: u64,
    /// Creation pool time.
    pub creation_time: u32,
    /// Last snapshot pool time.
    pub snapshotted_time: u32,
}

/// Parses the `dm-thin` metadata superblock at block 0 of `tmeta`.
pub fn parse_dm_thin_superblock(tmeta: &dyn ReadAt) -> Result<DmThinSuperblock, RecoveryError> {
    let mut sb = [0u8; 512];
    let got = tmeta.read_exact_or_eof(0, &mut sb)?;
    if got < 352 {
        return Err(RecoveryError::InvalidFormat(
            "tmeta image shorter than 352-byte dm-thin superblock".to_string(),
        ));
    }
    let magic = le_u64(&sb, 32);
    if magic != DM_THIN_SUPERBLOCK_MAGIC {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid dm-thin superblock magic 0x{magic:016X} (expected 0x{DM_THIN_SUPERBLOCK_MAGIC:016X})"
        )));
    }
    let version = le_u32(&sb, 40);
    let time = le_u32(&sb, 44);
    let trans_id = le_u64(&sb, 48);
    let data_mapping_root = le_u64(&sb, 320);
    let device_details_root = le_u64(&sb, 328);
    let data_block_sectors = u64::from(le_u32(&sb, 336));
    let metadata_block_sectors = u64::from(le_u32(&sb, 340));
    let metadata_nr_blocks = le_u64(&sb, 344);

    let data_block_size_bytes = data_block_sectors.saturating_mul(512);
    let metadata_block_size_bytes = if metadata_block_sectors == 0 {
        DM_THIN_METADATA_BLOCK_SIZE
    } else {
        metadata_block_sectors.saturating_mul(512)
    };
    if !(512..=1024 * 1024 * 1024).contains(&data_block_size_bytes)
        || !(4096..=65536).contains(&metadata_block_size_bytes)
    {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid dm-thin block sizes (data={data_block_size_bytes}, meta={metadata_block_size_bytes})"
        )));
    }

    Ok(DmThinSuperblock {
        version,
        time,
        trans_id,
        data_mapping_root,
        device_details_root,
        data_block_size_bytes,
        metadata_block_size_bytes,
        metadata_nr_blocks,
    })
}

/// Lists all thin volume IDs and metadata details stored in `tmeta`.
pub fn list_dm_thin_devices(
    tmeta: &dyn ReadAt,
) -> Result<(DmThinSuperblock, Vec<Lvm2ThinDeviceDetails>), RecoveryError> {
    let sb = parse_dm_thin_superblock(tmeta)?;
    let mut devices = Vec::new();
    if sb.device_details_root > 0 {
        let raw_entries = walk_dm_btree(
            tmeta,
            sb.metadata_block_size_bytes,
            sb.device_details_root,
            24,
        )?;
        for (dev_id, val) in raw_entries {
            if val.len() >= 24 {
                devices.push(Lvm2ThinDeviceDetails {
                    device_id: dev_id,
                    mapped_blocks: le_u64(&val, 0),
                    transaction_id: le_u64(&val, 8),
                    creation_time: le_u32(&val, 16),
                    snapshotted_time: le_u32(&val, 20),
                });
            }
        }
    }
    Ok((sb, devices))
}

fn walk_dm_btree(
    tmeta: &dyn ReadAt,
    meta_block_size: u64,
    root_block: u64,
    expected_val_size: usize,
) -> Result<Vec<(u64, Vec<u8>)>, RecoveryError> {
    let tmeta_len = tmeta.len()?;
    let bsz = meta_block_size as usize;
    let mut stack = vec![root_block];
    let mut visited = HashSet::new();
    let mut buf = vec![0u8; bsz];
    let mut out = Vec::new();

    while let Some(blocknr) = stack.pop() {
        if visited.len() >= MAX_THIN_BTREE_NODES || out.len() >= MAX_THIN_MAPPINGS {
            break;
        }
        if !visited.insert(blocknr) {
            continue;
        }
        let Some(off) = blocknr.checked_mul(meta_block_size) else {
            continue;
        };
        if off.saturating_add(meta_block_size) > tmeta_len {
            continue;
        }
        if tmeta.read_exact_or_eof(off, &mut buf)? < DM_BTREE_HEADER_SIZE {
            continue;
        }
        let flags = le_u32(&buf, 4);
        let nr_entries = le_u32(&buf, 16) as usize;
        let max_entries = le_u32(&buf, 20) as usize;
        let value_size = le_u32(&buf, 24) as usize;

        if max_entries == 0 || nr_entries > max_entries || value_size == 0 || value_size > 256 {
            continue;
        }
        let keys_end = DM_BTREE_HEADER_SIZE.saturating_add(max_entries.saturating_mul(8));
        let vals_end = keys_end.saturating_add(max_entries.saturating_mul(value_size));
        if vals_end > bsz {
            continue;
        }

        if (flags & DM_BTREE_NODE_INTERNAL) != 0 {
            if value_size < 8 {
                continue;
            }
            for i in (0..nr_entries).rev() {
                let v_off = keys_end + i * value_size;
                let child = le_u64(&buf, v_off);
                if child > 0 {
                    stack.push(child);
                }
            }
        } else if (flags & DM_BTREE_NODE_LEAF) != 0 {
            if value_size < expected_val_size {
                continue;
            }
            for i in 0..nr_entries {
                if out.len() >= MAX_THIN_MAPPINGS {
                    break;
                }
                let k_off = DM_BTREE_HEADER_SIZE + i * 8;
                let v_off = keys_end + i * value_size;
                let key = le_u64(&buf, k_off);
                out.push((key, buf[v_off..v_off + value_size].to_vec()));
            }
        }
    }

    Ok(out)
}

/// Strictly read-only LVM2 `thin-pool` virtual volume reader (`ReadAt`).
///
/// Maps logical thin-volume byte offsets via the `tmeta` 2-level B-tree onto `tdata` chunks,
/// returning zeroed bytes for unallocated sparse thin chunks.
pub struct Lvm2ThinPoolReader {
    sb: DmThinSuperblock,
    thin_device_id: u64,
    tdata: Arc<dyn ReadAt>,
    /// Map of `virtual_block_index -> physical_data_block_index`.
    block_map: BTreeMap<u64, u64>,
    logical_size_bytes: u64,
}

impl Lvm2ThinPoolReader {
    /// Opens thin device `thin_device_id` strictly read-only from `(tmeta, tdata)`.
    pub fn open(
        tmeta: Arc<dyn ReadAt>,
        tdata: Arc<dyn ReadAt>,
        thin_device_id: u64,
        logical_size_bytes: Option<u64>,
    ) -> Result<Self, RecoveryError> {
        let sb = parse_dm_thin_superblock(tmeta.as_ref())?;
        if sb.data_mapping_root == 0 {
            return Err(RecoveryError::InvalidFormat(
                "dm-thin superblock has empty data_mapping_root".to_string(),
            ));
        }

        // Top-level B-tree maps `thin_device_id -> bottom_tree_root_block`.
        let top_entries = walk_dm_btree(
            tmeta.as_ref(),
            sb.metadata_block_size_bytes,
            sb.data_mapping_root,
            8,
        )?;
        let sub_root = top_entries
            .iter()
            .find_map(|(dev_id, val)| {
                (*dev_id == thin_device_id && val.len() >= 8).then(|| le_u64(val, 0))
            })
            .ok_or_else(|| {
                RecoveryError::NotFound(format!(
                    "thin device ID {thin_device_id} not found in dm-thin data_mapping_root"
                ))
            })?;

        // Bottom-level B-tree maps `virtual_block -> (data_block << 24) | time`.
        let leaf_entries =
            walk_dm_btree(tmeta.as_ref(), sb.metadata_block_size_bytes, sub_root, 8)?;
        let mut block_map = BTreeMap::new();
        let mut max_vblock = 0u64;
        for (vblock, val) in leaf_entries {
            if val.len() < 8 {
                continue;
            }
            let packed = le_u64(&val, 0);
            let data_block = packed >> 24;
            block_map.insert(vblock, data_block);
            max_vblock = max_vblock.max(vblock.saturating_add(1));
        }

        let inferred_size = max_vblock.saturating_mul(sb.data_block_size_bytes);
        let logical_size = logical_size_bytes
            .unwrap_or(inferred_size)
            .max(inferred_size);

        Ok(Self {
            sb,
            thin_device_id,
            tdata,
            block_map,
            logical_size_bytes: logical_size,
        })
    }

    /// Parsed `dm-thin` superblock.
    #[must_use]
    pub const fn superblock(&self) -> &DmThinSuperblock {
        &self.sb
    }

    /// Opened thin device ID.
    #[must_use]
    pub const fn thin_device_id(&self) -> u64 {
        self.thin_device_id
    }

    /// Number of provisioned (mapped) data chunks in this thin volume.
    #[must_use]
    pub fn mapped_chunk_count(&self) -> usize {
        self.block_map.len()
    }
}

impl ReadAt for Lvm2ThinPoolReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.logical_size_bytes || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.logical_size_bytes - offset).min(buf.len() as u64) as usize;
        let chunk_sz = self.sb.data_block_size_bytes;
        let mut done = 0usize;

        while done < max_len {
            let cur = offset + done as u64;
            let vblock = cur / chunk_sz;
            let within = cur % chunk_sz;
            let take = ((chunk_sz - within) as usize).min(max_len - done);

            if let Some(&data_block) = self.block_map.get(&vblock) {
                let phys_off = data_block.saturating_mul(chunk_sz).saturating_add(within);
                let got = self.tdata.read_at(phys_off, &mut buf[done..done + take])?;
                if got < take {
                    buf[done + got..done + take].fill(0);
                }
            } else {
                // Sparse/unmapped thin block reads as zeros.
                buf[done..done + take].fill(0);
            }
            done += take;
        }
        Ok(done)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.logical_size_bytes)
    }
}

// ---------------------------------------------------------------------------
// Windows Storage Spaces (`SDBC` SpaceDB) Read-Only Slab/Column Layer
// ---------------------------------------------------------------------------

/// Windows Storage Spaces SpaceDB header signature (`b"SDBC"`).
pub const STORAGE_SPACES_SDBC_MAGIC: &[u8; 4] = b"SDBC";

/// Default SpaceDB metadata byte offset on a Storage Spaces pool disk (`0x2000`).
pub const STORAGE_SPACES_DEFAULT_META_OFFSET: u64 = 0x2000;

const MAX_STORAGE_SPACES_SLABS: usize = 262_144;

/// Windows Storage Spaces resiliency / provisioning layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageSpacesLayout {
    /// Striped across `columns` with no redundancy.
    Simple,
    /// 2-way or 3-way mirrored slabs with automatic healthy-copy failover.
    Mirror,
    /// Single-parity (`parity_columns == 1`, XOR) or dual-parity (`parity_columns == 2`, RS)
    /// striped columns with degraded reconstruction.
    Parity,
}

/// Physical column extent inside a Storage Spaces slab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSpacesSlabColumn {
    /// Logical column index (`0..columns` for Simple/Parity; copy/column index for Mirror).
    pub column_index: u32,
    /// Copy index (`0` for Simple/Parity; `0..num_copies` for Mirror).
    pub copy_index: u32,
    /// Pool member disk ID (`0..members.len()`).
    pub disk_index: u32,
    /// Physical byte offset of this column's slab on `disk_index`.
    pub physical_offset_bytes: u64,
}

/// Parsed Windows Storage Spaces `SDBC` virtual disk / space descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSpacesMetadata {
    /// Virtual space name (e.g. `"DataSpace"`).
    pub space_name: String,
    /// Resiliency layout (`Simple`, `Mirror`, `Parity`).
    pub layout: StorageSpacesLayout,
    /// Slab size per column in bytes (typically 256 MiB; configurable for compact test images).
    pub slab_size_bytes: u64,
    /// Stripe interleave unit in bytes (typically 256 KiB; must divide `slab_size_bytes`).
    pub interleave_bytes: u64,
    /// Total number of columns per slab (`>= 1`).
    pub number_of_columns: u32,
    /// Number of mirrored copies (`2` or `3` for Mirror; `1` otherwise).
    pub number_of_copies: u32,
    /// Number of parity columns (`1` or `2` for Parity; `0` otherwise).
    pub parity_columns: u32,
    /// Total virtual logical size in bytes.
    pub logical_size_bytes: u64,
    /// Slab map: `logical_slab_index -> physical column placements`.
    pub slabs: BTreeMap<u64, Vec<StorageSpacesSlabColumn>>,
}

/// Parses Windows Storage Spaces `SDBC` SpaceDB metadata from `reader` (probing standard offsets
/// `0x2000`, `0x1000`, and `0x0`).
pub fn parse_storage_spaces_sdbc(
    reader: &dyn ReadAt,
) -> Result<StorageSpacesMetadata, RecoveryError> {
    let source_len = reader.len()?;
    let probe_offsets = [STORAGE_SPACES_DEFAULT_META_OFFSET, 0x1000, 0];

    for meta_off in probe_offsets {
        if meta_off.saturating_add(128) > source_len {
            continue;
        }
        let mut hdr = [0u8; 128];
        if reader.read_exact_or_eof(meta_off, &mut hdr)? < 128 {
            continue;
        }
        if &hdr[0..4] != STORAGE_SPACES_SDBC_MAGIC {
            continue;
        }
        let version = le_u32(&hdr, 4);
        if version == 0 || version > 16 {
            continue;
        }
        let layout = match le_u32(&hdr, 8) {
            0 => StorageSpacesLayout::Simple,
            1 => StorageSpacesLayout::Mirror,
            2 => StorageSpacesLayout::Parity,
            other => {
                return Err(RecoveryError::InvalidFormat(format!(
                    "unsupported Storage Spaces layout code {other}"
                )));
            }
        };
        let number_of_columns = le_u32(&hdr, 12).max(1);
        let number_of_copies = le_u32(&hdr, 16).max(1);
        let parity_columns = le_u32(&hdr, 20);
        let slab_size_bytes = le_u64(&hdr, 24);
        let interleave_bytes = le_u64(&hdr, 32);
        let logical_size_bytes = le_u64(&hdr, 40);
        let slab_entry_count = (le_u32(&hdr, 48) as usize).min(MAX_STORAGE_SPACES_SLABS);

        let raw_name = &hdr[64..128];
        let name_end = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_name.len());
        let space_name = String::from_utf8_lossy(&raw_name[..name_end])
            .trim()
            .to_string();

        if slab_size_bytes < 512
            || interleave_bytes < 512
            || interleave_bytes > slab_size_bytes
            || !slab_size_bytes.is_multiple_of(interleave_bytes)
        {
            return Err(RecoveryError::InvalidFormat(format!(
                "invalid Storage Spaces slab/interleave geometry (slab={slab_size_bytes}, interleave={interleave_bytes})"
            )));
        }
        if layout == StorageSpacesLayout::Parity
            && (parity_columns == 0 || parity_columns > 2 || number_of_columns <= parity_columns)
        {
            return Err(RecoveryError::InvalidFormat(format!(
                "invalid Storage Spaces Parity geometry (columns={number_of_columns}, parity={parity_columns})"
            )));
        }

        // Read 28-byte slab column records immediately following the 128-byte SDBC header:
        // [0..8] logical_slab_index, [8..12] column_index, [12..16] copy_index,
        // [16..20] disk_index, [20..28] physical_offset_bytes.
        let rec_size = 28usize;
        let table_bytes = slab_entry_count.saturating_mul(rec_size);
        let table_off = meta_off.saturating_add(128);
        if table_off.saturating_add(table_bytes as u64) > source_len {
            return Err(RecoveryError::InvalidFormat(
                "truncated Storage Spaces SDBC slab table".to_string(),
            ));
        }

        let mut table_buf = vec![0u8; table_bytes];
        let got = reader.read_exact_or_eof(table_off, &mut table_buf)?;
        let actual_recs = got / rec_size;
        let mut slabs: BTreeMap<u64, Vec<StorageSpacesSlabColumn>> = BTreeMap::new();
        for i in 0..actual_recs {
            let r = &table_buf[i * rec_size..(i + 1) * rec_size];
            let logical_slab = le_u64(r, 0);
            let col = StorageSpacesSlabColumn {
                column_index: le_u32(r, 8),
                copy_index: le_u32(r, 12),
                disk_index: le_u32(r, 16),
                physical_offset_bytes: le_u64(r, 20),
            };
            slabs.entry(logical_slab).or_default().push(col);
        }

        return Ok(StorageSpacesMetadata {
            space_name: if space_name.is_empty() {
                "StorageSpace".to_string()
            } else {
                space_name
            },
            layout,
            slab_size_bytes,
            interleave_bytes,
            number_of_columns,
            number_of_copies,
            parity_columns,
            logical_size_bytes,
            slabs,
        });
    }

    Err(RecoveryError::InvalidFormat(
        "Windows Storage Spaces SDBC metadata signature not found".to_string(),
    ))
}

/// Strictly read-only Windows Storage Spaces virtual disk reader (`ReadAt`).
pub struct StorageSpacesReader {
    meta: StorageSpacesMetadata,
    members: Vec<Option<Arc<dyn ReadAt>>>,
}

impl StorageSpacesReader {
    /// Opens a Storage Spaces virtual disk by parsing `SDBC` metadata from the first healthy
    /// member disk.
    pub fn open_auto(members: Vec<Option<Arc<dyn ReadAt>>>) -> Result<Self, RecoveryError> {
        let mut parsed = None;
        for m in members.iter().flatten() {
            if let Ok(meta) = parse_storage_spaces_sdbc(m.as_ref()) {
                parsed = Some(meta);
                break;
            }
        }
        let meta = parsed.ok_or_else(|| {
            RecoveryError::InvalidFormat(
                "no healthy Storage Spaces pool disk contains valid SDBC metadata".to_string(),
            )
        })?;
        Self::from_metadata(meta, members)
    }

    /// Constructs a Storage Spaces virtual disk reader from pre-parsed metadata and member disks.
    pub fn from_metadata(
        meta: StorageSpacesMetadata,
        members: Vec<Option<Arc<dyn ReadAt>>>,
    ) -> Result<Self, RecoveryError> {
        if members.is_empty() {
            return Err(RecoveryError::InvalidFormat(
                "Storage Spaces pool requires at least 1 member disk".to_string(),
            ));
        }
        Ok(Self { meta, members })
    }

    /// Parsed SpaceDB metadata.
    #[must_use]
    pub const fn metadata(&self) -> &StorageSpacesMetadata {
        &self.meta
    }

    fn data_columns_per_slab(&self) -> u64 {
        match self.meta.layout {
            StorageSpacesLayout::Simple | StorageSpacesLayout::Mirror => {
                u64::from(self.meta.number_of_columns)
            }
            StorageSpacesLayout::Parity => u64::from(
                self.meta
                    .number_of_columns
                    .saturating_sub(self.meta.parity_columns)
                    .max(1),
            ),
        }
    }

    fn read_member_slice(&self, disk_index: u32, phys_off: u64, len: usize) -> Option<Vec<u8>> {
        let member = self.members.get(disk_index as usize)?.as_ref()?;
        let mut buf = vec![0u8; len];
        let got = member.read_exact_or_eof(phys_off, &mut buf).ok()?;
        if got < len {
            return None;
        }
        Some(buf)
    }

    fn read_parity_stripe(
        &self,
        slab_cols: &[StorageSpacesSlabColumn],
        stripe_in_slab: u64,
        interleave: usize,
    ) -> Result<Vec<Vec<u8>>, RecoveryError> {
        let total_cols = self.meta.number_of_columns as usize;
        let np = self.meta.parity_columns as usize;
        let n_data = total_cols.saturating_sub(np);
        let parity_kind = if np == 2 {
            RaidZParity::RaidZ2
        } else {
            RaidZParity::RaidZ1
        };

        let col_map: HashMap<u32, StorageSpacesSlabColumn> =
            slab_cols.iter().map(|c| (c.column_index, *c)).collect();

        let within_col_off = stripe_in_slab.saturating_mul(interleave as u64);

        let mut data_bufs: Vec<Option<Vec<u8>>> = Vec::with_capacity(n_data);
        for d_idx in 0..n_data {
            let chunk = col_map.get(&(d_idx as u32)).and_then(|c| {
                self.read_member_slice(
                    c.disk_index,
                    c.physical_offset_bytes.saturating_add(within_col_off),
                    interleave,
                )
            });
            data_bufs.push(chunk);
        }

        if data_bufs.iter().any(Option::is_none) {
            let mut parity_bufs: Vec<Option<Vec<u8>>> = Vec::with_capacity(np);
            for p_idx in 0..np {
                let col_no = (n_data + p_idx) as u32;
                let chunk = col_map.get(&col_no).and_then(|c| {
                    self.read_member_slice(
                        c.disk_index,
                        c.physical_offset_bytes.saturating_add(within_col_off),
                        interleave,
                    )
                });
                parity_bufs.push(chunk);
            }
            let p_refs: Vec<Option<&[u8]>> = parity_bufs.iter().map(|p| p.as_deref()).collect();
            reconstruct_raidz_stripe(parity_kind, &p_refs, &mut data_bufs, interleave)?;
        }

        Ok(data_bufs
            .into_iter()
            .map(|opt| opt.unwrap_or_else(|| vec![0u8; interleave]))
            .collect())
    }
}

impl ReadAt for StorageSpacesReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.meta.logical_size_bytes || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.meta.logical_size_bytes - offset).min(buf.len() as u64) as usize;
        let data_cols = self.data_columns_per_slab();
        let logical_slab_bytes = self.meta.slab_size_bytes.saturating_mul(data_cols);
        let interleave = self.meta.interleave_bytes;
        let stripe_bytes = interleave.saturating_mul(data_cols);

        let mut done = 0usize;
        while done < max_len {
            let cur = offset + done as u64;
            let slab_idx = cur / logical_slab_bytes;
            let within_slab = cur % logical_slab_bytes;
            let stripe_in_slab = within_slab / stripe_bytes;
            let within_stripe = within_slab % stripe_bytes;
            let col_idx = (within_stripe / interleave) as u32;
            let within_interleave = within_stripe % interleave;
            let take = ((interleave - within_interleave) as usize).min(max_len - done);

            let Some(slab_cols) = self.meta.slabs.get(&slab_idx) else {
                // Thinly provisioned unallocated Storage Spaces slab reads as zeros.
                buf[done..done + take].fill(0);
                done += take;
                continue;
            };

            match self.meta.layout {
                StorageSpacesLayout::Simple => {
                    let placement = slab_cols
                        .iter()
                        .find(|c| c.column_index == col_idx)
                        .ok_or_else(|| {
                            std::io::Error::new(
                                ErrorKind::InvalidData,
                                format!("missing Simple column {col_idx} in slab {slab_idx}"),
                            )
                        })?;
                    let phys = placement
                        .physical_offset_bytes
                        .saturating_add(stripe_in_slab.saturating_mul(interleave))
                        .saturating_add(within_interleave);
                    let chunk = self
                        .read_member_slice(placement.disk_index, phys, take)
                        .ok_or_else(|| {
                            std::io::Error::new(
                                ErrorKind::UnexpectedEof,
                                format!(
                                    "Storage Spaces Simple disk {} unavailable",
                                    placement.disk_index
                                ),
                            )
                        })?;
                    buf[done..done + take].copy_from_slice(&chunk);
                }
                StorageSpacesLayout::Mirror => {
                    // Try every available mirror copy for `col_idx`.
                    let mut read_ok = false;
                    for placement in slab_cols.iter().filter(|c| c.column_index == col_idx) {
                        let phys = placement
                            .physical_offset_bytes
                            .saturating_add(stripe_in_slab.saturating_mul(interleave))
                            .saturating_add(within_interleave);
                        if let Some(chunk) =
                            self.read_member_slice(placement.disk_index, phys, take)
                        {
                            buf[done..done + take].copy_from_slice(&chunk);
                            read_ok = true;
                            break;
                        }
                    }
                    if !read_ok {
                        return Err(std::io::Error::new(
                            ErrorKind::UnexpectedEof,
                            format!(
                                "no healthy Storage Spaces Mirror copy for slab {slab_idx} column {col_idx}"
                            ),
                        ));
                    }
                }
                StorageSpacesLayout::Parity => {
                    let stripe_cols = self
                        .read_parity_stripe(slab_cols, stripe_in_slab, interleave as usize)
                        .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e.to_string()))?;
                    let off_in = within_interleave as usize;
                    buf[done..done + take]
                        .copy_from_slice(&stripe_cols[col_idx as usize][off_in..off_in + take]);
                }
            }
            done += take;
        }

        Ok(done)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.meta.logical_size_bytes)
    }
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
