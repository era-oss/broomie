//! Read-only Virtual Software RAID / NAS Builder (`Stage C` of Milestone 5 `v0.14.0`).
//!
//! Provides strictly read-only virtual assembly over member images/drives (`SourceFile::open` or
//! `Vec<Option<Arc<dyn ReadAt>>>` with `None` for missing/failed disks):
//! - **RAID-0**: Striped across `N` members.
//! - **RAID-1**: Mirrored with automatic fallback to healthy member(s).
//! - **RAID-5**: `LeftSymmetric`, `LeftAsymmetric`, `RightSymmetric`, `RightAsymmetric` with
//!   **1-missing-disk XOR reconstruction**.
//! - **RAID-6**: Dual-parity `P` (XOR) + `Q` (Reed-Solomon over `GF(2^8)`, polynomial `0x11D`,
//!   generator `g = 2`) with **1- or 2-missing-disk reconstruction**.
//! - **RAID-10**: Striped mirrors (`near` and `far` layouts) with automatic mirror fallback.
//! - **`mdadm` v1.2 superblock parser** (`0xA92B_4EFC` at offset `4096`) and auto-assembly.
//! - **Synology SHR (`SynologyShrLayer`)**: Heterogeneous-capacity `SliceBand` composition across
//!   RAID-1 / RAID-5 / RAID-6 slice bands.
//!
//! Both [`VirtualRaidReader`] and [`SynologyShrLayer`] implement [`ReadAt`] and compose directly
//! with [`crate::scan_source_reader`] and all Stage B filesystem parsers, writing strictly `0`
//! bytes to any member source.

use std::collections::{BTreeSet, HashSet};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;

use crate::io_engine::{ReadAt, SourceFile};
use crate::model::{
    RecoveryError, VirtualRaidConfig, VirtualRaidInspection, VirtualRaidLayout, VirtualRaidLevel,
    VirtualRaidMemberSpec,
};

type MdadmMemberInput = (Option<PathBuf>, Option<Arc<dyn ReadAt>>);

/// `mdadm` v1.2 superblock magic (`0xA92B_4EFC`, little-endian at offset `4096`).
pub const MDADM_V12_MAGIC: u32 = 0xA92B_4EFC;

/// Byte offset on a member disk/partition where `mdadm` v1.2 metadata begins.
pub const MDADM_V12_OFFSET: u64 = 4096;

/// Minimum byte length of an `mdadm` v1.2 fixed superblock header.
const MDADM_V12_MIN_LEN: usize = 256;

/// `GF(2^8)` irreducible primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
const GF_POLY: u16 = 0x11D;

/// Maximum RAID-6 member disks supported (`255` data disks + `2` parity disks) so every `g^i`
/// coefficient in `GF(2^8)` is unique and invertible.
const MAX_RAID6_DISKS: usize = 257;

// ---------------------------------------------------------------------------
// GF(2^8) Arithmetic for RAID-6 Reed-Solomon Q Parity (poly 0x11D, g = 2)
// ---------------------------------------------------------------------------

struct Gf256Tables {
    exp: [u8; 510],
    log: [u8; 256],
}

const fn build_gf256_tables() -> Gf256Tables {
    let mut exp = [0u8; 510];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_POLY;
        }
        i += 1;
    }
    Gf256Tables { exp, log }
}

const GF256: Gf256Tables = build_gf256_tables();

#[inline]
const fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let la = GF256.log[a as usize] as usize;
    let lb = GF256.log[b as usize] as usize;
    let diff = (la + 255 - lb) % 255;
    GF256.exp[diff]
}

#[inline]
const fn gf_pow2(exp_idx: usize) -> u8 {
    GF256.exp[exp_idx % 255]
}

#[inline]
fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= s;
    }
}

#[inline]
fn gf_mul_xor_into(dst: &mut [u8], coeff: u8, src: &[u8]) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        xor_into(dst, src);
        return;
    }
    let log_c = GF256.log[coeff as usize] as usize;
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        if s != 0 {
            *d ^= GF256.exp[log_c + GF256.log[s as usize] as usize];
        }
    }
}

/// Computes RAID-6 `P` (XOR) and `Q` (`GF(2^8)` Reed-Solomon `sum g^i * D_i` with `0x11D`,
/// `g = 2`) parity slices from `data_blocks`.
pub fn compute_raid6_pq_into(
    data_blocks: &[&[u8]],
    p_out: &mut [u8],
    q_out: &mut [u8],
) -> Result<(), RecoveryError> {
    if data_blocks.len() > 255 {
        return Err(RecoveryError::InvalidFormat(
            "RAID-6 supports at most 255 data disks per stripe".to_string(),
        ));
    }
    let len = p_out.len();
    if q_out.len() != len || data_blocks.iter().any(|b| b.len() != len) {
        return Err(RecoveryError::InvalidFormat(
            "RAID-6 P/Q parity buffers and data blocks must have identical lengths".to_string(),
        ));
    }
    p_out.fill(0);
    q_out.fill(0);
    for (i, block) in data_blocks.iter().enumerate() {
        xor_into(p_out, block);
        gf_mul_xor_into(q_out, gf_pow2(i), block);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// mdadm v1.2 Superblock Parser
// ---------------------------------------------------------------------------

/// Parsed `mdadm` v1.2 metadata superblock (offset `4096` on member devices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdadmV12Superblock {
    /// Superblock magic (`0xA92B_4EFC`).
    pub magic: u32,
    /// Superblock format major version (`1`).
    pub major_version: u32,
    /// `mdadm` feature bitmap.
    pub feature_map: u32,
    /// Raw 16-byte array UUID.
    pub set_uuid: [u8; 16],
    /// Formatted hyphenated UUID string.
    pub uuid_string: String,
    /// Array name (trimmed NUL-terminated ASCII/UTF-8).
    pub set_name: String,
    /// Detected RAID level (`0`, `1`, `5`, `6`, `10`).
    pub level: VirtualRaidLevel,
    /// Detected parity/copy rotation layout.
    pub layout: VirtualRaidLayout,
    /// Stripe chunk size in bytes.
    pub chunk_size_bytes: u64,
    /// Total member disks in the array.
    pub raid_disks: u32,
    /// Data start offset on this member in bytes.
    pub data_offset_bytes: u64,
    /// Usable array data size per member in bytes.
    pub data_size_bytes: u64,
    /// Superblock offset on this member in bytes.
    pub super_offset_bytes: u64,
    /// Member index within `dev_roles`.
    pub dev_number: u32,
    /// Assigned RAID slot index from `dev_roles[dev_number]` (`0xFFFF` = spare, `0xFFFE` = faulty).
    pub dev_role: u16,
    /// Copy count for RAID-10 (defaults to `2`).
    pub raid10_copies: u32,
}

/// Parses an `mdadm` v1.2 superblock either from a slice starting directly at the superblock
/// (`buf[0..4] == 0xA92B_4EFC` LE) or from a disk prefix slice (`buf[4096..4100] == 0xA92B_4EFC`).
pub fn parse_mdadm_v12_superblock(buf: &[u8]) -> Result<MdadmV12Superblock, RecoveryError> {
    let sb = if buf.len() >= MDADM_V12_MIN_LEN
        && u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) == MDADM_V12_MAGIC
    {
        buf
    } else if buf.len() >= (MDADM_V12_OFFSET as usize) + MDADM_V12_MIN_LEN
        && u32::from_le_bytes([
            buf[MDADM_V12_OFFSET as usize],
            buf[MDADM_V12_OFFSET as usize + 1],
            buf[MDADM_V12_OFFSET as usize + 2],
            buf[MDADM_V12_OFFSET as usize + 3],
        ]) == MDADM_V12_MAGIC
    {
        &buf[MDADM_V12_OFFSET as usize..]
    } else {
        return Err(RecoveryError::InvalidFormat(
            "mdadm v1.2 magic 0xA92B4EFC not found at offset 0 or 4096".to_string(),
        ));
    };

    let major_version = le_u32(sb, 4);
    if major_version != 1 {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported mdadm superblock major_version {major_version} (expected 1)"
        )));
    }
    let feature_map = le_u32(sb, 8);
    let mut set_uuid = [0u8; 16];
    set_uuid.copy_from_slice(&sb[16..32]);
    let uuid_string = format_uuid(&set_uuid);

    let raw_name = &sb[32..64];
    let name_end = raw_name.iter().position(|&b| b == 0).unwrap_or(32);
    let set_name = String::from_utf8_lossy(&raw_name[..name_end])
        .trim()
        .to_string();

    let raw_level = i32::from_le_bytes([sb[72], sb[73], sb[74], sb[75]]);
    let raw_layout = i32::from_le_bytes([sb[76], sb[77], sb[78], sb[79]]);
    let used_size_sectors = le_u64(sb, 80);
    let chunk_sectors = le_u32(sb, 88);
    let raid_disks = le_u32(sb, 92);
    let data_offset_sectors = le_u64(sb, 128);
    let data_size_sectors = le_u64(sb, 136);
    let super_offset_sectors = le_u64(sb, 144);
    let dev_number = le_u32(sb, 160);
    let max_dev = le_u32(sb, 192);

    let level = match raw_level {
        0 => VirtualRaidLevel::Raid0,
        1 => VirtualRaidLevel::Raid1,
        5 => VirtualRaidLevel::Raid5,
        6 => VirtualRaidLevel::Raid6,
        10 => VirtualRaidLevel::Raid10,
        other => {
            return Err(RecoveryError::UnsupportedFilesystem(format!(
                "unsupported mdadm RAID level {other}"
            )));
        }
    };

    let (layout, raid10_copies) = match level {
        VirtualRaidLevel::Raid5 | VirtualRaidLevel::Raid6 => {
            let l = match raw_layout {
                0 => VirtualRaidLayout::LeftAsymmetric,
                1 => VirtualRaidLayout::RightAsymmetric,
                2 => VirtualRaidLayout::LeftSymmetric,
                3 => VirtualRaidLayout::RightSymmetric,
                _ => VirtualRaidLayout::LeftSymmetric,
            };
            (l, 2)
        }
        VirtualRaidLevel::Raid10 => {
            if (raw_layout & 0x1_0000) != 0 {
                return Err(RecoveryError::UnsupportedFilesystem(
                    "mdadm RAID-10 offset layout (0x10000) is unsupported; only near and far layouts are supported"
                        .to_string(),
                ));
            }
            let near_copies = (raw_layout & 0xFF).max(0) as u32;
            let far_copies = ((raw_layout >> 8) & 0xFF).max(0) as u32;
            if far_copies > 1 {
                (VirtualRaidLayout::Raid10Far, far_copies)
            } else {
                (VirtualRaidLayout::Raid10Near, near_copies.max(2))
            }
        }
        VirtualRaidLevel::Raid0 | VirtualRaidLevel::Raid1 => (VirtualRaidLayout::LeftSymmetric, 2),
    };

    let role_off = 256usize.saturating_add((dev_number as usize).saturating_mul(2));
    let dev_role = if (dev_number < max_dev || max_dev == 0) && role_off + 2 <= sb.len() {
        u16::from_le_bytes([sb[role_off], sb[role_off + 1]])
    } else if dev_number < raid_disks {
        dev_number as u16
    } else {
        0xFFFF
    };

    let chunk_size_bytes = if chunk_sectors == 0 {
        64 * 1024
    } else {
        u64::from(chunk_sectors).saturating_mul(512)
    };
    let effective_data_size = if data_size_sectors > 0 {
        data_size_sectors.saturating_mul(512)
    } else {
        used_size_sectors.saturating_mul(512)
    };

    Ok(MdadmV12Superblock {
        magic: MDADM_V12_MAGIC,
        major_version,
        feature_map,
        set_uuid,
        uuid_string,
        set_name,
        level,
        layout,
        chunk_size_bytes,
        raid_disks,
        data_offset_bytes: data_offset_sectors.saturating_mul(512),
        data_size_bytes: effective_data_size,
        super_offset_bytes: super_offset_sectors.saturating_mul(512),
        dev_number,
        dev_role,
        raid10_copies,
    })
}

/// Reads and parses an `mdadm` v1.2 superblock at offset `4096` from `reader`.
pub fn parse_mdadm_v12_superblock_from_reader(
    reader: &dyn ReadAt,
) -> Result<MdadmV12Superblock, RecoveryError> {
    let mut buf = vec![0u8; 4096];
    let n = reader.read_exact_or_eof(MDADM_V12_OFFSET, &mut buf)?;
    if n < MDADM_V12_MIN_LEN {
        return Err(RecoveryError::InvalidFormat(
            "source too small to contain mdadm v1.2 superblock at offset 4096".to_string(),
        ));
    }
    parse_mdadm_v12_superblock(&buf[..n])
}

// ---------------------------------------------------------------------------
// VirtualRaidReader & VirtualRaidIoCursor
// ---------------------------------------------------------------------------

/// Strictly read-only virtual software RAID reader implementing [`ReadAt`].
///
/// Supports RAID-0, RAID-1, RAID-5 (`LeftSymmetric`, `LeftAsymmetric`, `RightSymmetric`,
/// `RightAsymmetric` with 1-disk XOR reconstruction), RAID-6 (`P` XOR + `Q` `GF(2^8)` Reed-Solomon
/// with 1- or 2-disk reconstruction), and RAID-10 (`near`/`far`).
#[derive(Clone)]
pub struct VirtualRaidReader {
    config: VirtualRaidConfig,
    /// Ordered by `slot_index` (`0..total_members`).
    members: Vec<Option<Arc<dyn ReadAt>>>,
    member_data_offsets: Vec<u64>,
    common_usable_chunks: u64,
    logical_size_bytes: u64,
    inspection: VirtualRaidInspection,
}

impl std::fmt::Debug for VirtualRaidReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualRaidReader")
            .field("inspection", &self.inspection)
            .field("logical_size_bytes", &self.logical_size_bytes)
            .finish()
    }
}

impl VirtualRaidReader {
    /// Opens all present member paths strictly read-only (`SourceFile::open`, `O_RDONLY`) and
    /// assembles a [`VirtualRaidReader`].
    pub fn open(config: VirtualRaidConfig) -> Result<Self, RecoveryError> {
        let mut readers: Vec<Option<Arc<dyn ReadAt>>> = Vec::with_capacity(config.members.len());
        for m in &config.members {
            if let Some(ref p) = m.path {
                let sf = SourceFile::open(p)?;
                readers.push(Some(Arc::new(sf) as Arc<dyn ReadAt>));
            } else {
                readers.push(None);
            }
        }
        Self::from_readers(config, readers)
    }

    /// Assembles a strictly read-only [`VirtualRaidReader`] from pre-opened [`ReadAt`] members
    /// (with `None` denoting missing/failed disk slots).
    pub fn from_readers(
        mut config: VirtualRaidConfig,
        readers: Vec<Option<Arc<dyn ReadAt>>>,
    ) -> Result<Self, RecoveryError> {
        if config.members.len() != readers.len() {
            return Err(RecoveryError::InvalidFormat(format!(
                "VirtualRaidConfig has {} members but {} readers were supplied",
                config.members.len(),
                readers.len()
            )));
        }
        let n = config.members.len();
        if n == 0 {
            return Err(RecoveryError::InvalidFormat(
                "Virtual RAID requires at least 1 member slot".to_string(),
            ));
        }
        if config.sector_size < 512 || !config.sector_size.is_power_of_two() {
            return Err(RecoveryError::InvalidFormat(format!(
                "invalid RAID sector size {}",
                config.sector_size
            )));
        }
        if config.chunk_size_bytes == 0
            || !config
                .chunk_size_bytes
                .is_multiple_of(u64::from(config.sector_size))
        {
            return Err(RecoveryError::InvalidFormat(format!(
                "RAID chunk_size_bytes ({}) must be a positive multiple of sector_size ({})",
                config.chunk_size_bytes, config.sector_size
            )));
        }

        match config.level {
            VirtualRaidLevel::Raid0 => {}
            VirtualRaidLevel::Raid1 => {
                if n < 1 {
                    return Err(RecoveryError::InvalidFormat(
                        "RAID-1 requires at least 1 member".to_string(),
                    ));
                }
            }
            VirtualRaidLevel::Raid5 => {
                if n < 3 {
                    return Err(RecoveryError::InvalidFormat(
                        "RAID-5 requires at least 3 member disks".to_string(),
                    ));
                }
            }
            VirtualRaidLevel::Raid6 => {
                if !(4..=MAX_RAID6_DISKS).contains(&n) {
                    return Err(RecoveryError::InvalidFormat(format!(
                        "RAID-6 requires 4..={MAX_RAID6_DISKS} member disks (got {n})"
                    )));
                }
            }
            VirtualRaidLevel::Raid10 => {
                let copies = config.raid10_copies.max(2) as usize;
                if n < 2 || copies > n {
                    return Err(RecoveryError::InvalidFormat(format!(
                        "RAID-10 requires >= 2 disks and raid10_copies ({copies}) <= members ({n})"
                    )));
                }
                config.raid10_copies = copies as u32;
            }
        }

        // Order slots 0..n deterministically by `slot_index`.
        let mut pairs: Vec<(VirtualRaidMemberSpec, Option<Arc<dyn ReadAt>>)> =
            config.members.iter().cloned().zip(readers).collect();
        pairs.sort_by_key(|(spec, _)| spec.slot_index);
        let mut seen_slots = HashSet::with_capacity(n);
        for (idx, (spec, _)) in pairs.iter().enumerate() {
            if spec.slot_index != idx || !seen_slots.insert(spec.slot_index) {
                return Err(RecoveryError::InvalidFormat(format!(
                    "Virtual RAID member slot_index must cover 0..{n} without duplicates"
                )));
            }
        }

        config.members = pairs.iter().map(|(s, _)| s.clone()).collect();
        let ordered_readers: Vec<Option<Arc<dyn ReadAt>>> =
            pairs.into_iter().map(|(_, r)| r).collect();

        let mut member_data_offsets = Vec::with_capacity(n);
        let mut member_usable_bytes = Vec::with_capacity(n);
        let mut missing_member_slots = Vec::new();
        let mut present_members = 0usize;
        let mut warnings = Vec::new();

        for (slot, (spec, r_opt)) in config
            .members
            .iter()
            .zip(ordered_readers.iter())
            .enumerate()
        {
            member_data_offsets.push(spec.data_offset_bytes);
            if let Some(r) = r_opt {
                present_members += 1;
                let total = r.len()?;
                let avail = total.saturating_sub(spec.data_offset_bytes);
                let usable = spec.member_size_bytes.map_or(avail, |cap| cap.min(avail));
                member_usable_bytes.push(usable);
            } else {
                missing_member_slots.push(slot);
                member_usable_bytes.push(spec.member_size_bytes.unwrap_or(u64::MAX));
            }
        }

        let min_present_usable = ordered_readers
            .iter()
            .zip(member_usable_bytes.iter())
            .filter_map(|(r, &u)| r.as_ref().map(|_| u))
            .min()
            .unwrap_or(0);

        let chunk = config.chunk_size_bytes;
        let common_usable_chunks = min_present_usable / chunk;

        let raw_logical_size = match config.level {
            VirtualRaidLevel::Raid0 => common_usable_chunks
                .saturating_mul(chunk)
                .saturating_mul(n as u64),
            VirtualRaidLevel::Raid1 => min_present_usable,
            VirtualRaidLevel::Raid5 => common_usable_chunks
                .saturating_mul(chunk)
                .saturating_mul((n - 1) as u64),
            VirtualRaidLevel::Raid6 => common_usable_chunks
                .saturating_mul(chunk)
                .saturating_mul((n - 2) as u64),
            VirtualRaidLevel::Raid10 => {
                let copies = u64::from(config.raid10_copies.max(2));
                let usable_chunks = match config.layout {
                    VirtualRaidLayout::Raid10Far => {
                        (common_usable_chunks / copies).saturating_mul(copies)
                    }
                    _ => common_usable_chunks,
                };
                ((usable_chunks.saturating_mul(n as u64)) / copies).saturating_mul(chunk)
            }
        };

        let logical_size_bytes = config
            .array_size_bytes
            .map_or(raw_logical_size, |cap| cap.min(raw_logical_size));

        let degraded = !missing_member_slots.is_empty();
        let reconstructable = match config.level {
            VirtualRaidLevel::Raid0 => missing_member_slots.is_empty() && present_members == n,
            VirtualRaidLevel::Raid1 => present_members >= 1,
            VirtualRaidLevel::Raid5 => missing_member_slots.len() <= 1 && present_members >= n - 1,
            VirtualRaidLevel::Raid6 => missing_member_slots.len() <= 2 && present_members >= n - 2,
            VirtualRaidLevel::Raid10 => {
                let copies = config.raid10_copies.max(2) as usize;
                if present_members == 0 {
                    false
                } else if missing_member_slots.is_empty() {
                    true
                } else {
                    match config.layout {
                        VirtualRaidLayout::Raid10Far => (0..n)
                            .all(|d| (0..copies).any(|c| ordered_readers[(d + c) % n].is_some())),
                        _ => {
                            let total_test_chunks = n.saturating_mul(copies).max(n);
                            (0..total_test_chunks).all(|lc| {
                                (0..copies).any(|c| {
                                    let m = lc * copies + c;
                                    ordered_readers[m % n].is_some()
                                })
                            })
                        }
                    }
                }
            }
        };

        if degraded {
            if reconstructable {
                warnings.push(format!(
                    "Array is degraded ({} missing slot(s): {:?}); reading in live read-only reconstruction mode.",
                    missing_member_slots.len(),
                    missing_member_slots
                ));
            } else {
                warnings.push(format!(
                    "Array is critically degraded ({} missing slot(s): {:?}); exceeding parity tolerance.",
                    missing_member_slots.len(),
                    missing_member_slots
                ));
            }
        }

        let inspection = VirtualRaidInspection {
            level: config.level,
            layout: config.layout,
            chunk_size_bytes: config.chunk_size_bytes,
            total_members: n,
            present_members,
            missing_member_slots,
            degraded,
            reconstructable,
            logical_size_bytes,
            mdadm_uuid: None,
            mdadm_name: None,
            is_synology_shr: false,
            shr_bands_count: 0,
            warnings,
        };

        Ok(Self {
            config,
            members: ordered_readers,
            member_data_offsets,
            common_usable_chunks,
            logical_size_bytes,
            inspection,
        })
    }

    /// Discovers `mdadm` v1.2 metadata on present readers and assembles a [`VirtualRaidReader`].
    pub fn from_mdadm_readers(
        readers: Vec<Option<Arc<dyn ReadAt>>>,
    ) -> Result<(Self, Vec<MdadmV12Superblock>), RecoveryError> {
        let items = readers.into_iter().map(|r| (None, r)).collect();
        Self::assemble_mdadm_internal(items)
    }

    fn assemble_mdadm_internal(
        items: Vec<MdadmMemberInput>,
    ) -> Result<(Self, Vec<MdadmV12Superblock>), RecoveryError> {
        let mut parsed = Vec::new();
        for (idx, (path_opt, r_opt)) in items.into_iter().enumerate() {
            if let Some(r) = r_opt {
                let sb = parse_mdadm_v12_superblock_from_reader(r.as_ref())?;
                parsed.push((idx, sb, r, path_opt));
            }
        }
        if parsed.is_empty() {
            return Err(RecoveryError::InvalidFormat(
                "no readable member disks contain an mdadm v1.2 superblock".to_string(),
            ));
        }

        let ref_sb = &parsed[0].1;
        let raid_disks = ref_sb.raid_disks as usize;
        if raid_disks == 0 {
            return Err(RecoveryError::InvalidFormat(
                "mdadm v1.2 superblock reports raid_disks == 0".to_string(),
            ));
        }

        for (_, sb, _, _) in &parsed[1..] {
            if sb.set_uuid != ref_sb.set_uuid {
                return Err(RecoveryError::InvalidFormat(format!(
                    "mdadm UUID mismatch: expected {}, found {}",
                    ref_sb.uuid_string, sb.uuid_string
                )));
            }
        }

        let mut ordered_readers: Vec<Option<Arc<dyn ReadAt>>> = vec![None; raid_disks];
        let mut specs: Vec<VirtualRaidMemberSpec> = (0..raid_disks)
            .map(|slot_index| VirtualRaidMemberSpec {
                slot_index,
                path: None,
                data_offset_bytes: ref_sb.data_offset_bytes,
                member_size_bytes: if ref_sb.data_size_bytes > 0 {
                    Some(ref_sb.data_size_bytes)
                } else {
                    None
                },
            })
            .collect();

        for (_, sb, r, path_opt) in &parsed {
            let slot = usize::from(sb.dev_role);
            if slot < raid_disks {
                ordered_readers[slot] = Some(Arc::clone(r));
                specs[slot].path = path_opt.clone();
                specs[slot].data_offset_bytes = sb.data_offset_bytes;
                if sb.data_size_bytes > 0 {
                    specs[slot].member_size_bytes = Some(sb.data_size_bytes);
                }
            }
        }

        let cfg = VirtualRaidConfig {
            level: ref_sb.level,
            layout: ref_sb.layout,
            chunk_size_bytes: ref_sb.chunk_size_bytes,
            sector_size: 512,
            members: specs,
            raid10_copies: ref_sb.raid10_copies,
            array_size_bytes: None,
        };

        let mut raid = Self::from_readers(cfg, ordered_readers)?;
        raid.inspection.mdadm_uuid = Some(ref_sb.uuid_string.clone());
        if !ref_sb.set_name.is_empty() {
            raid.inspection.mdadm_name = Some(ref_sb.set_name.clone());
        }

        let superblocks = parsed.into_iter().map(|(_, sb, _, _)| sb).collect();
        Ok((raid, superblocks))
    }

    /// Opens `paths` strictly read-only and auto-assembles via `mdadm` v1.2 superblocks.
    pub fn open_mdadm(
        paths: &[Option<PathBuf>],
    ) -> Result<(Self, Vec<MdadmV12Superblock>), RecoveryError> {
        let mut items: Vec<MdadmMemberInput> = Vec::with_capacity(paths.len());
        for p_opt in paths {
            if let Some(p) = p_opt {
                items.push((
                    Some(p.clone()),
                    Some(Arc::new(SourceFile::open(p)?) as Arc<dyn ReadAt>),
                ));
            } else {
                items.push((None, None));
            }
        }
        Self::assemble_mdadm_internal(items)
    }

    /// Returns diagnostic inspection metadata for this virtual RAID array.
    #[must_use]
    pub fn inspection(&self) -> &VirtualRaidInspection {
        &self.inspection
    }

    /// Returns the resolved configuration for this virtual RAID array.
    #[must_use]
    pub fn config(&self) -> &VirtualRaidConfig {
        &self.config
    }

    /// Creates a `Read + Seek` cursor wrapper over this `Arc<VirtualRaidReader>`.
    #[must_use]
    pub fn cursor(self: &Arc<Self>) -> VirtualRaidIoCursor {
        VirtualRaidIoCursor {
            reader: Arc::clone(self) as Arc<dyn ReadAt>,
            pos: 0,
            len: self.logical_size_bytes,
        }
    }

    fn read_member_exact(
        &self,
        slot: usize,
        phys_offset: u64,
        dst: &mut [u8],
    ) -> std::io::Result<()> {
        let Some(ref member) = self.members[slot] else {
            return Err(std::io::Error::new(
                ErrorKind::NotFound,
                format!("RAID member slot {slot} is missing"),
            ));
        };
        let n = member.read_exact_or_eof(phys_offset, dst)?;
        if n < dst.len() {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                format!(
                    "RAID member slot {slot} short read at {phys_offset} (got {n} of {})",
                    dst.len()
                ),
            ));
        }
        Ok(())
    }

    fn member_phys_offset(&self, slot: usize, stripe: u64, in_chunk: u64) -> u64 {
        self.member_data_offsets[slot]
            .saturating_add(stripe.saturating_mul(self.config.chunk_size_bytes))
            .saturating_add(in_chunk)
    }

    fn raid5_geometry(&self, chunk_idx: u64) -> (usize, usize, u64) {
        let n = self.members.len();
        let data_per_stripe = n - 1;
        let stripe = chunk_idx / (data_per_stripe as u64);
        let slot_in_stripe = (chunk_idx % (data_per_stripe as u64)) as usize;
        let s_mod = (stripe % (n as u64)) as usize;

        let parity_disk = match self.config.layout {
            VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::LeftAsymmetric => n - 1 - s_mod,
            _ => s_mod,
        };

        let target_disk = match self.config.layout {
            VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::RightSymmetric => {
                (parity_disk + 1 + slot_in_stripe) % n
            }
            VirtualRaidLayout::LeftAsymmetric | VirtualRaidLayout::RightAsymmetric => {
                if slot_in_stripe < parity_disk {
                    slot_in_stripe
                } else {
                    slot_in_stripe + 1
                }
            }
            _ => (parity_disk + 1 + slot_in_stripe) % n,
        };

        (parity_disk, target_disk, stripe)
    }

    fn raid6_geometry(&self, chunk_idx: u64) -> (usize, usize, Vec<usize>, usize, u64) {
        let n = self.members.len();
        let data_per_stripe = n - 2;
        let stripe = chunk_idx / (data_per_stripe as u64);
        let slot_in_stripe = (chunk_idx % (data_per_stripe as u64)) as usize;
        let s_mod = (stripe % (n as u64)) as usize;

        let (p_disk, q_disk) = match self.config.layout {
            VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::LeftAsymmetric => {
                let q = n - 1 - s_mod;
                let p = (q + n - 1) % n;
                (p, q)
            }
            _ => {
                let p = s_mod;
                let q = (p + 1) % n;
                (p, q)
            }
        };

        let mut data_disks = Vec::with_capacity(data_per_stripe);
        match self.config.layout {
            VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::RightSymmetric => {
                for j in 0..data_per_stripe {
                    data_disks.push((q_disk + 1 + j) % n);
                }
            }
            _ => {
                for d in 0..n {
                    if d != p_disk && d != q_disk {
                        data_disks.push(d);
                    }
                }
            }
        }

        (p_disk, q_disk, data_disks, slot_in_stripe, stripe)
    }

    fn read_chunk_slice(&self, logical_pos: u64, out: &mut [u8]) -> std::io::Result<()> {
        let chunk_sz = self.config.chunk_size_bytes;
        let n = self.members.len();

        match self.config.level {
            VirtualRaidLevel::Raid0 => {
                let chunk_idx = logical_pos / chunk_sz;
                let in_chunk = logical_pos % chunk_sz;
                let disk = (chunk_idx % (n as u64)) as usize;
                let stripe = chunk_idx / (n as u64);
                let phys = self.member_phys_offset(disk, stripe, in_chunk);
                self.read_member_exact(disk, phys, out)
            }
            VirtualRaidLevel::Raid1 => {
                let mut last_err = None;
                for slot in 0..n {
                    if self.members[slot].is_some() {
                        let phys = self.member_data_offsets[slot].saturating_add(logical_pos);
                        match self.read_member_exact(slot, phys, out) {
                            Ok(()) => return Ok(()),
                            Err(e) => last_err = Some(e),
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    std::io::Error::new(
                        ErrorKind::BrokenPipe,
                        "RAID-1 has no readable mirror members",
                    )
                }))
            }
            VirtualRaidLevel::Raid5 => {
                let chunk_idx = logical_pos / chunk_sz;
                let in_chunk = logical_pos % chunk_sz;
                let (_parity_disk, target_disk, stripe) = self.raid5_geometry(chunk_idx);
                let target_phys = self.member_phys_offset(target_disk, stripe, in_chunk);
                if self.members[target_disk].is_some()
                    && self
                        .read_member_exact(target_disk, target_phys, out)
                        .is_ok()
                {
                    return Ok(());
                }

                // 1-missing-disk XOR reconstruction from the remaining (n - 1) members.
                out.fill(0);
                let mut tmp = vec![0u8; out.len()];
                for slot in 0..n {
                    if slot == target_disk {
                        continue;
                    }
                    let phys = self.member_phys_offset(slot, stripe, in_chunk);
                    self.read_member_exact(slot, phys, &mut tmp).map_err(|e| {
                        std::io::Error::new(
                            ErrorKind::BrokenPipe,
                            format!(
                                "RAID-5 degraded reconstruction failed (additional disk {slot} unreadable): {e}"
                            ),
                        )
                    })?;
                    xor_into(out, &tmp);
                }
                Ok(())
            }
            VirtualRaidLevel::Raid6 => {
                let chunk_idx = logical_pos / chunk_sz;
                let in_chunk = logical_pos % chunk_sz;
                let (p_disk, q_disk, data_disks, target_data_idx, stripe) =
                    self.raid6_geometry(chunk_idx);
                let target_disk = data_disks[target_data_idx];
                let target_phys = self.member_phys_offset(target_disk, stripe, in_chunk);
                if self.members[target_disk].is_some()
                    && self
                        .read_member_exact(target_disk, target_phys, out)
                        .is_ok()
                {
                    return Ok(());
                }

                // Read all available disks in the stripe for this slice.
                let k = data_disks.len();
                let mut data_bufs: Vec<Option<Vec<u8>>> = vec![None; k];
                let mut missing_data_indices = Vec::new();
                for (i, &disk) in data_disks.iter().enumerate() {
                    if i == target_data_idx {
                        missing_data_indices.push(i);
                        continue;
                    }
                    if self.members[disk].is_some() {
                        let mut b = vec![0u8; out.len()];
                        let phys = self.member_phys_offset(disk, stripe, in_chunk);
                        if self.read_member_exact(disk, phys, &mut b).is_ok() {
                            data_bufs[i] = Some(b);
                            continue;
                        }
                    }
                    missing_data_indices.push(i);
                }

                let p_buf = if self.members[p_disk].is_some() {
                    let mut b = vec![0u8; out.len()];
                    let phys = self.member_phys_offset(p_disk, stripe, in_chunk);
                    if self.read_member_exact(p_disk, phys, &mut b).is_ok() {
                        Some(b)
                    } else {
                        None
                    }
                } else {
                    None
                };

                let q_buf = if self.members[q_disk].is_some() {
                    let mut b = vec![0u8; out.len()];
                    let phys = self.member_phys_offset(q_disk, stripe, in_chunk);
                    if self.read_member_exact(q_disk, phys, &mut b).is_ok() {
                        Some(b)
                    } else {
                        None
                    }
                } else {
                    None
                };

                match (missing_data_indices.as_slice(), p_buf, q_buf) {
                    // Single data disk missing and P is available -> XOR recovery.
                    ([x], Some(p), _) => {
                        debug_assert_eq!(*x, target_data_idx);
                        out.copy_from_slice(&p);
                        for (i, b_opt) in data_bufs.iter().enumerate() {
                            if i != *x
                                && let Some(b) = b_opt
                            {
                                xor_into(out, b);
                            }
                        }
                        Ok(())
                    }
                    // Single data disk missing and P is also missing, Q is available -> GF(2^8) Q recovery.
                    ([x], None, Some(q)) => {
                        debug_assert_eq!(*x, target_data_idx);
                        let mut q_rem = q;
                        for (i, b_opt) in data_bufs.iter().enumerate() {
                            if i != *x
                                && let Some(b) = b_opt
                            {
                                gf_mul_xor_into(&mut q_rem, gf_pow2(i), b);
                            }
                        }
                        let inv_gx = gf_div(1, gf_pow2(*x));
                        out.fill(0);
                        gf_mul_xor_into(out, inv_gx, &q_rem);
                        Ok(())
                    }
                    // Two data disks missing (`x`, `y`), both P and Q available -> 2-disk RS solve.
                    ([a, b], Some(p), Some(q)) => {
                        let (x, y) = if *a == target_data_idx {
                            (*a, *b)
                        } else {
                            (*b, *a)
                        };
                        let mut p_rest = p;
                        let mut q_rest = q;
                        for (i, b_opt) in data_bufs.iter().enumerate() {
                            if i != x
                                && i != y
                                && let Some(buf) = b_opt
                            {
                                xor_into(&mut p_rest, buf);
                                gf_mul_xor_into(&mut q_rest, gf_pow2(i), buf);
                            }
                        }
                        let gy = gf_pow2(y);
                        let gx = gf_pow2(x);
                        let denom = gy ^ gx;
                        if denom == 0 {
                            return Err(std::io::Error::new(
                                ErrorKind::InvalidData,
                                "RAID-6 GF(2^8) singular generator pair",
                            ));
                        }
                        // numerator = gy * P_rest ^ Q_rest; D_x = numerator / (gy ^ gx)
                        let mut num = vec![0u8; out.len()];
                        num.copy_from_slice(&q_rest);
                        gf_mul_xor_into(&mut num, gy, &p_rest);
                        let inv_denom = gf_div(1, denom);
                        out.fill(0);
                        gf_mul_xor_into(out, inv_denom, &num);
                        Ok(())
                    }
                    _ => Err(std::io::Error::new(
                        ErrorKind::BrokenPipe,
                        format!(
                            "RAID-6 cannot reconstruct stripe {stripe}: missing > 2 disks in stripe"
                        ),
                    )),
                }
            }
            VirtualRaidLevel::Raid10 => {
                let chunk_idx = logical_pos / chunk_sz;
                let in_chunk = logical_pos % chunk_sz;
                let copies = self.config.raid10_copies.max(2) as usize;
                let mut last_err = None;

                match self.config.layout {
                    VirtualRaidLayout::Raid10Far => {
                        let band_chunks = self.common_usable_chunks / (copies as u64);
                        let stripe = chunk_idx / (n as u64);
                        let base_disk = (chunk_idx % (n as u64)) as usize;
                        for c in 0..copies {
                            let disk = (base_disk + c) % n;
                            if self.members[disk].is_some() {
                                let phys_chunk = (c as u64)
                                    .saturating_mul(band_chunks)
                                    .saturating_add(stripe);
                                let phys = self.member_phys_offset(disk, phys_chunk, in_chunk);
                                match self.read_member_exact(disk, phys, out) {
                                    Ok(()) => return Ok(()),
                                    Err(e) => last_err = Some(e),
                                }
                            }
                        }
                    }
                    _ => {
                        for c in 0..copies {
                            let m = chunk_idx
                                .saturating_mul(copies as u64)
                                .saturating_add(c as u64);
                            let disk = (m % (n as u64)) as usize;
                            let stripe = m / (n as u64);
                            if self.members[disk].is_some() {
                                let phys = self.member_phys_offset(disk, stripe, in_chunk);
                                match self.read_member_exact(disk, phys, out) {
                                    Ok(()) => return Ok(()),
                                    Err(e) => last_err = Some(e),
                                }
                            }
                        }
                    }
                }

                Err(last_err.unwrap_or_else(|| {
                    std::io::Error::new(
                        ErrorKind::BrokenPipe,
                        format!("RAID-10 chunk {chunk_idx} has no readable mirror copy"),
                    )
                }))
            }
        }
    }
}

impl ReadAt for VirtualRaidReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || offset >= self.logical_size_bytes {
            return Ok(0);
        }
        let avail = self.logical_size_bytes - offset;
        let to_read = usize::try_from(avail.min(buf.len() as u64)).unwrap_or(buf.len());
        let chunk_sz = self.config.chunk_size_bytes;

        let mut done = 0usize;
        while done < to_read {
            let cur_pos = offset.saturating_add(done as u64);
            let rem_in_chunk = chunk_sz - (cur_pos % chunk_sz);
            let step = usize::try_from(rem_in_chunk.min((to_read - done) as u64))
                .unwrap_or(to_read - done);
            self.read_chunk_slice(cur_pos, &mut buf[done..done + step])?;
            done += step;
        }
        Ok(done)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.logical_size_bytes)
    }
}

/// Standard `std::io::Read + std::io::Seek` cursor over any [`ReadAt`] virtual RAID reader.
#[derive(Clone)]
pub struct VirtualRaidIoCursor {
    reader: Arc<dyn ReadAt>,
    pos: u64,
    len: u64,
}

impl std::fmt::Debug for VirtualRaidIoCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualRaidIoCursor")
            .field("pos", &self.pos)
            .field("len", &self.len)
            .finish()
    }
}

impl VirtualRaidIoCursor {
    /// Wraps any `Arc<dyn ReadAt>` (e.g. [`VirtualRaidReader`] or [`SynologyShrLayer`]) in a
    /// read-only `Read + Seek` cursor.
    pub fn new(reader: Arc<dyn ReadAt>) -> std::io::Result<Self> {
        let len = reader.len()?;
        Ok(Self {
            reader,
            pos: 0,
            len,
        })
    }
}

impl Read for VirtualRaidIoCursor {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        let n = self.reader.read_at(self.pos, buf)?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for VirtualRaidIoCursor {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        let next: i128 = match style {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::End(delta) => i128::from(self.len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if next < 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "cannot seek before start of virtual RAID volume",
            ));
        }
        self.pos = u64::try_from(next).unwrap_or(u64::MAX);
        Ok(self.pos)
    }
}

// ---------------------------------------------------------------------------
// Synology SHR Heterogeneous SliceBand Layer
// ---------------------------------------------------------------------------

/// Member disk descriptor for [`SynologyShrLayer`] assembly.
#[derive(Clone)]
pub struct SynologyShrMember {
    /// 0-based physical bay/slot index.
    pub slot_index: usize,
    /// Total usable capacity of this disk in bytes (required even if `reader` is `None` so band
    /// slicing matches original NAS geometry).
    pub capacity_bytes: u64,
    /// Data start offset on this disk (e.g. partition / `mdadm` offset).
    pub data_offset_bytes: u64,
    /// Read-only member reader, or `None` if disk is missing/failed.
    pub reader: Option<Arc<dyn ReadAt>>,
}

impl std::fmt::Debug for SynologyShrMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SynologyShrMember")
            .field("slot_index", &self.slot_index)
            .field("capacity_bytes", &self.capacity_bytes)
            .field("data_offset_bytes", &self.data_offset_bytes)
            .field("present", &self.reader.is_some())
            .finish()
    }
}

/// A single heterogeneous capacity slice band inside a Synology SHR volume.
#[derive(Debug, Clone)]
pub struct ShrSliceBand {
    /// 0-based band index.
    pub band_index: usize,
    /// Starting byte offset in the concatenated SHR logical volume.
    pub logical_offset: u64,
    /// Length in bytes of this band in the concatenated SHR logical volume.
    pub logical_length: u64,
    /// Starting byte offset on each participating member's usable area.
    pub slice_start_on_members: u64,
    /// Slice length in bytes on each participating member.
    pub slice_length_per_member: u64,
    /// Underlying RAID redundancy level for this band (`Raid1`, `Raid5`, or `Raid6`).
    pub raid_level: VirtualRaidLevel,
    /// Participating physical member `slot_index` values.
    pub active_member_slots: Vec<usize>,
    /// Assembled read-only RAID reader backing this band.
    pub reader: VirtualRaidReader,
}

/// Strictly read-only Synology Hybrid RAID (SHR-1 / SHR-2) volume composer implementing [`ReadAt`].
///
/// Slices heterogeneous member capacities into ascending [`ShrSliceBand`]s (RAID-1 for 2-disk
/// bands, RAID-5 for >= 3-disk SHR-1 bands, RAID-6 for >= 4-disk SHR-2 bands) and concatenates
/// them into a single linear volume.
#[derive(Debug, Clone)]
pub struct SynologyShrLayer {
    bands: Vec<ShrSliceBand>,
    logical_size_bytes: u64,
    inspection: VirtualRaidInspection,
}

impl SynologyShrLayer {
    /// Composes a strictly read-only [`SynologyShrLayer`] from heterogeneous-capacity member disks.
    pub fn new(
        mut members: Vec<SynologyShrMember>,
        chunk_size_bytes: u64,
        sector_size: u32,
        dual_redundancy_shr2: bool,
    ) -> Result<Self, RecoveryError> {
        if members.len() < 2 {
            return Err(RecoveryError::InvalidFormat(
                "Synology SHR requires at least 2 member disks".to_string(),
            ));
        }
        if chunk_size_bytes == 0
            || !chunk_size_bytes.is_multiple_of(u64::from(sector_size.max(512)))
        {
            return Err(RecoveryError::InvalidFormat(
                "SHR chunk_size_bytes must be a positive multiple of sector_size".to_string(),
            ));
        }
        members.sort_by_key(|m| m.slot_index);

        let mut thresholds = BTreeSet::new();
        for m in &members {
            let usable = m.capacity_bytes.saturating_sub(m.data_offset_bytes);
            let aligned = (usable / chunk_size_bytes).saturating_mul(chunk_size_bytes);
            if aligned > 0 {
                thresholds.insert(aligned);
            }
        }

        let mut bands = Vec::new();
        let mut prev = 0u64;
        let mut logical_cursor = 0u64;
        let mut warnings = Vec::new();

        for cap in thresholds {
            let slice_len = cap.saturating_sub(prev);
            if slice_len == 0 {
                continue;
            }
            let participating: Vec<&SynologyShrMember> = members
                .iter()
                .filter(|m| {
                    let usable = m.capacity_bytes.saturating_sub(m.data_offset_bytes);
                    let aligned = (usable / chunk_size_bytes).saturating_mul(chunk_size_bytes);
                    aligned >= cap
                })
                .collect();

            if participating.len() < 2 {
                warnings.push(format!(
                    "SHR tail slice [{prev}..{cap}) has only {} disk(s); unredundant tail excluded.",
                    participating.len()
                ));
                prev = cap;
                continue;
            }

            let raid_level = if dual_redundancy_shr2 && participating.len() >= 4 {
                VirtualRaidLevel::Raid6
            } else if participating.len() >= 3 {
                if dual_redundancy_shr2 {
                    warnings.push(format!(
                        "SHR-2 band [{prev}..{cap}) has only 3 disks; falling back to RAID-5."
                    ));
                }
                VirtualRaidLevel::Raid5
            } else {
                VirtualRaidLevel::Raid1
            };

            let mut band_specs = Vec::with_capacity(participating.len());
            let mut band_readers = Vec::with_capacity(participating.len());
            let mut active_member_slots = Vec::with_capacity(participating.len());

            for (band_slot, m) in participating.iter().enumerate() {
                active_member_slots.push(m.slot_index);
                band_specs.push(VirtualRaidMemberSpec {
                    slot_index: band_slot,
                    path: None,
                    data_offset_bytes: m.data_offset_bytes.saturating_add(prev),
                    member_size_bytes: Some(slice_len),
                });
                band_readers.push(m.reader.clone());
            }

            let cfg = VirtualRaidConfig {
                level: raid_level,
                layout: VirtualRaidLayout::LeftSymmetric,
                chunk_size_bytes,
                sector_size,
                members: band_specs,
                raid10_copies: 2,
                array_size_bytes: None,
            };
            let band_reader = VirtualRaidReader::from_readers(cfg, band_readers)?;
            let band_len = band_reader.len()?;
            if !band_reader.inspection().reconstructable {
                warnings.extend(band_reader.inspection().warnings.clone());
            }

            bands.push(ShrSliceBand {
                band_index: bands.len(),
                logical_offset: logical_cursor,
                logical_length: band_len,
                slice_start_on_members: prev,
                slice_length_per_member: slice_len,
                raid_level,
                active_member_slots,
                reader: band_reader,
            });
            logical_cursor = logical_cursor.saturating_add(band_len);
            prev = cap;
        }

        if bands.is_empty() {
            return Err(RecoveryError::InvalidFormat(
                "Synology SHR produced zero usable redundant slice bands".to_string(),
            ));
        }

        let present_members = members.iter().filter(|m| m.reader.is_some()).count();
        let missing_member_slots: Vec<usize> = members
            .iter()
            .filter(|m| m.reader.is_none())
            .map(|m| m.slot_index)
            .collect();
        let reconstructable = bands.iter().all(|b| b.reader.inspection().reconstructable);
        let primary_level = bands[0].raid_level;

        let inspection = VirtualRaidInspection {
            level: primary_level,
            layout: VirtualRaidLayout::LeftSymmetric,
            chunk_size_bytes,
            total_members: members.len(),
            present_members,
            missing_member_slots: missing_member_slots.clone(),
            degraded: !missing_member_slots.is_empty(),
            reconstructable,
            logical_size_bytes: logical_cursor,
            mdadm_uuid: None,
            mdadm_name: None,
            is_synology_shr: true,
            shr_bands_count: bands.len(),
            warnings,
        };

        Ok(Self {
            bands,
            logical_size_bytes: logical_cursor,
            inspection,
        })
    }

    /// Returns the ordered slice bands composed into this SHR volume.
    #[must_use]
    pub fn bands(&self) -> &[ShrSliceBand] {
        &self.bands
    }

    /// Returns diagnostic inspection metadata for this SHR volume.
    #[must_use]
    pub fn inspection(&self) -> &VirtualRaidInspection {
        &self.inspection
    }
}

impl ReadAt for SynologyShrLayer {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || offset >= self.logical_size_bytes {
            return Ok(0);
        }
        let avail = self.logical_size_bytes - offset;
        let to_read = usize::try_from(avail.min(buf.len() as u64)).unwrap_or(buf.len());
        let mut done = 0usize;

        while done < to_read {
            let cur = offset.saturating_add(done as u64);
            let Some(band) = self
                .bands
                .iter()
                .find(|b| cur >= b.logical_offset && cur < b.logical_offset + b.logical_length)
            else {
                break;
            };
            let rel = cur - band.logical_offset;
            let band_rem = band.logical_length - rel;
            let step =
                usize::try_from(band_rem.min((to_read - done) as u64)).unwrap_or(to_read - done);
            let got = band.reader.read_at(rel, &mut buf[done..done + step])?;
            if got == 0 {
                break;
            }
            done += got;
            if got < step {
                break;
            }
        }
        Ok(done)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.logical_size_bytes)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[inline]
const fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
const fn le_u64(b: &[u8], off: usize) -> u64 {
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

fn format_uuid(raw: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        raw[0],
        raw[1],
        raw[2],
        raw[3],
        raw[4],
        raw[5],
        raw[6],
        raw[7],
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io_engine::MemorySource;

    fn make_raid5_stripe(
        disks: &mut [Vec<u8>],
        chunk: usize,
        stripe: usize,
        parity_disk: usize,
        data_disks: &[usize],
        logical_stripe_data: &[u8],
    ) {
        let mut parity = vec![0u8; chunk];
        for (idx, &d) in data_disks.iter().enumerate() {
            let src = &logical_stripe_data[idx * chunk..(idx + 1) * chunk];
            let off = stripe * chunk;
            disks[d][off..off + chunk].copy_from_slice(src);
            xor_into(&mut parity, src);
        }
        let off = stripe * chunk;
        disks[parity_disk][off..off + chunk].copy_from_slice(&parity);
    }

    #[test]
    fn raid5_all_layouts_and_1_missing_disk_xor_reconstruction() -> Result<(), RecoveryError> {
        let chunk = 512usize;
        let n = 4usize;
        let stripes = 3usize;
        let logical_len = stripes * (n - 1) * chunk;
        let logical_data: Vec<u8> = (0..logical_len)
            .map(|i| ((i * 17 + 9) % 251) as u8)
            .collect();

        for layout in [
            VirtualRaidLayout::LeftSymmetric,
            VirtualRaidLayout::LeftAsymmetric,
            VirtualRaidLayout::RightSymmetric,
            VirtualRaidLayout::RightAsymmetric,
        ] {
            let mut disks = vec![vec![0u8; stripes * chunk]; n];
            for s in 0..stripes {
                let s_mod = s % n;
                let p = match layout {
                    VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::LeftAsymmetric => {
                        n - 1 - s_mod
                    }
                    _ => s_mod,
                };
                let mut d_order = Vec::new();
                match layout {
                    VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::RightSymmetric => {
                        for j in 0..(n - 1) {
                            d_order.push((p + 1 + j) % n);
                        }
                    }
                    _ => {
                        for d in 0..n {
                            if d != p {
                                d_order.push(d);
                            }
                        }
                    }
                }
                let slice = &logical_data[s * (n - 1) * chunk..(s + 1) * (n - 1) * chunk];
                make_raid5_stripe(&mut disks, chunk, s, p, &d_order, slice);
            }

            // Drop disk 1 completely!
            let readers: Vec<Option<Arc<dyn ReadAt>>> = disks
                .into_iter()
                .enumerate()
                .map(|(i, d)| {
                    if i == 1 {
                        None
                    } else {
                        Some(Arc::new(MemorySource::new(d)) as Arc<dyn ReadAt>)
                    }
                })
                .collect();

            let cfg = VirtualRaidConfig {
                level: VirtualRaidLevel::Raid5,
                layout,
                chunk_size_bytes: chunk as u64,
                sector_size: 512,
                members: (0..n)
                    .map(|slot_index| VirtualRaidMemberSpec {
                        slot_index,
                        path: None,
                        data_offset_bytes: 0,
                        member_size_bytes: None,
                    })
                    .collect(),
                raid10_copies: 2,
                array_size_bytes: None,
            };
            let raid = VirtualRaidReader::from_readers(cfg, readers)?;
            assert!(raid.inspection().degraded);
            assert!(raid.inspection().reconstructable);
            assert_eq!(raid.inspection().missing_member_slots, vec![1]);

            let mut out = vec![0u8; logical_len];
            let got = raid.read_exact_or_eof(0, &mut out)?;
            assert_eq!(got, logical_len);
            assert_eq!(out, logical_data, "layout {layout:?} mismatch");
        }
        Ok(())
    }

    #[test]
    fn raid6_gf256_2_missing_disk_reconstruction_and_cursor() -> Result<(), RecoveryError> {
        let chunk = 512usize;
        let n = 5usize; // 3 data disks + P + Q
        let stripes = 3usize;
        let logical_len = stripes * (n - 2) * chunk;
        let logical_data: Vec<u8> = (0..logical_len)
            .map(|i| ((i * 31 + 3) % 253) as u8)
            .collect();

        let mut disks = vec![vec![0u8; stripes * chunk]; n];
        for s in 0..stripes {
            let q = n - 1 - (s % n);
            let p = (q + n - 1) % n;
            let data_order: Vec<usize> = (0..(n - 2)).map(|j| (q + 1 + j) % n).collect();
            let s_slice = &logical_data[s * (n - 2) * chunk..(s + 1) * (n - 2) * chunk];
            let blocks: Vec<&[u8]> = (0..(n - 2))
                .map(|j| &s_slice[j * chunk..(j + 1) * chunk])
                .collect();
            let mut p_blk = vec![0u8; chunk];
            let mut q_blk = vec![0u8; chunk];
            compute_raid6_pq_into(&blocks, &mut p_blk, &mut q_blk)?;
            let off = s * chunk;
            for (j, &d) in data_order.iter().enumerate() {
                disks[d][off..off + chunk].copy_from_slice(blocks[j]);
            }
            disks[p][off..off + chunk].copy_from_slice(&p_blk);
            disks[q][off..off + chunk].copy_from_slice(&q_blk);
        }

        // Drop 2 disks simultaneously (slots 0 and 2)!
        let readers: Vec<Option<Arc<dyn ReadAt>>> = disks
            .into_iter()
            .enumerate()
            .map(|(i, d)| {
                if i == 0 || i == 2 {
                    None
                } else {
                    Some(Arc::new(MemorySource::new(d)) as Arc<dyn ReadAt>)
                }
            })
            .collect();

        let cfg = VirtualRaidConfig {
            level: VirtualRaidLevel::Raid6,
            layout: VirtualRaidLayout::LeftSymmetric,
            chunk_size_bytes: chunk as u64,
            sector_size: 512,
            members: (0..n)
                .map(|slot_index| VirtualRaidMemberSpec {
                    slot_index,
                    path: None,
                    data_offset_bytes: 0,
                    member_size_bytes: None,
                })
                .collect(),
            raid10_copies: 2,
            array_size_bytes: None,
        };
        let raid = Arc::new(VirtualRaidReader::from_readers(cfg, readers)?);
        assert!(raid.inspection().degraded);
        assert!(raid.inspection().reconstructable);
        assert_eq!(raid.inspection().missing_member_slots, vec![0, 2]);

        let mut cursor = raid.cursor();
        let mut out = Vec::new();
        cursor.read_to_end(&mut out)?;
        assert_eq!(out, logical_data);
        cursor.seek(SeekFrom::Start(chunk as u64 + 77))?;
        let mut mid = [0u8; 64];
        cursor.read_exact(&mut mid)?;
        assert_eq!(&mid, &logical_data[chunk + 77..chunk + 77 + 64]);
        Ok(())
    }

    #[test]
    fn mdadm_v12_superblock_parse_and_auto_assembly() -> Result<(), RecoveryError> {
        let mut sb = vec![0u8; 8192];
        let s = &mut sb[4096..];
        s[0..4].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
        s[4..8].copy_from_slice(&1u32.to_le_bytes()); // major_version
        let uuid = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x00,
        ];
        s[16..32].copy_from_slice(&uuid);
        s[32..42].copy_from_slice(b"nas-raid5\0");
        s[72..76].copy_from_slice(&5i32.to_le_bytes()); // level = 5
        s[76..80].copy_from_slice(&2i32.to_le_bytes()); // LeftSymmetric
        s[80..88].copy_from_slice(&16u64.to_le_bytes());
        s[88..92].copy_from_slice(&8u32.to_le_bytes()); // 4096B chunk
        s[92..96].copy_from_slice(&3u32.to_le_bytes()); // 3 disks
        s[128..136].copy_from_slice(&16u64.to_le_bytes()); // data_offset = 8192
        s[136..144].copy_from_slice(&16u64.to_le_bytes()); // data_size = 8192
        s[144..152].copy_from_slice(&8u64.to_le_bytes()); // super_offset = 4096
        s[192..196].copy_from_slice(&3u32.to_le_bytes()); // max_dev
        s[256..258].copy_from_slice(&0u16.to_le_bytes());
        s[258..260].copy_from_slice(&1u16.to_le_bytes());
        s[260..262].copy_from_slice(&2u16.to_le_bytes());

        let parsed = parse_mdadm_v12_superblock(&sb)?;
        assert_eq!(parsed.level, VirtualRaidLevel::Raid5);
        assert_eq!(parsed.layout, VirtualRaidLayout::LeftSymmetric);
        assert_eq!(parsed.chunk_size_bytes, 4096);
        assert_eq!(parsed.raid_disks, 3);
        assert_eq!(parsed.data_offset_bytes, 8192);
        assert_eq!(parsed.set_name, "nas-raid5");
        Ok(())
    }

    #[test]
    fn rec17_open_mdadm_out_of_order_paths_and_raid10_offset_rejected()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let make_sb_disk = |role: u16, layout: i32, level: i32| {
            let mut img = vec![0u8; 32 * 1024];
            let s = &mut img[4096..];
            s[0..4].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
            s[4..8].copy_from_slice(&1u32.to_le_bytes());
            s[16..32].copy_from_slice(&[0x55u8; 16]);
            s[72..76].copy_from_slice(&level.to_le_bytes());
            s[76..80].copy_from_slice(&layout.to_le_bytes());
            s[80..88].copy_from_slice(&64u64.to_le_bytes());
            s[88..92].copy_from_slice(&8u32.to_le_bytes());
            s[92..96].copy_from_slice(&2u32.to_le_bytes());
            s[128..136].copy_from_slice(&16u64.to_le_bytes());
            s[136..144].copy_from_slice(&32u64.to_le_bytes());
            s[160..164].copy_from_slice(&u32::from(role).to_le_bytes()); // dev_number
            s[192..196].copy_from_slice(&2u32.to_le_bytes());
            s[256..258].copy_from_slice(&0u16.to_le_bytes());
            s[258..260].copy_from_slice(&1u16.to_le_bytes());
            img
        };

        // Pass disk with dev_role=1 FIRST and dev_role=0 SECOND (out of slot order).
        let p_role1 = tmp.path().join("disk_role1.img");
        let p_role0 = tmp.path().join("disk_role0.img");
        std::fs::write(&p_role1, make_sb_disk(1, 0, 0))?;
        std::fs::write(&p_role0, make_sb_disk(0, 0, 0))?;

        let (raid, _) =
            VirtualRaidReader::open_mdadm(&[Some(p_role1.clone()), Some(p_role0.clone())])?;
        assert_eq!(raid.config().members[0].path.as_ref(), Some(&p_role0));
        assert_eq!(raid.config().members[1].path.as_ref(), Some(&p_role1));

        // RAID-10 offset layout (`0x10200` = `far=2 | offset=0x10000`) must return UnsupportedFilesystem.
        let r10_offset_sb = make_sb_disk(0, 0x1_0200, 10);
        assert!(matches!(
            parse_mdadm_v12_superblock(&r10_offset_sb),
            Err(RecoveryError::UnsupportedFilesystem(_))
        ));
        Ok(())
    }
}
