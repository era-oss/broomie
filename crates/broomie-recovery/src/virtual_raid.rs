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

/// `mdadm` superblock format version detected on a member disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MdadmSuperblockVersion {
    /// Legacy v0.90 superblock near end of disk (`(len & !65535) - 65536`).
    V0_90,
    /// v1.0 superblock near end of disk (`(len - 8192) & !4095`).
    V1_0,
    /// v1.1 superblock at offset `0`.
    V1_1,
    /// v1.2 superblock at offset `4096`.
    V1_2,
}

/// Parsed `mdadm` v1.2 (or v0.90/v1.0/v1.1) metadata superblock.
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

fn decode_mdadm_level_and_layout(
    raw_level: i32,
    raw_layout: i32,
) -> Result<(VirtualRaidLevel, VirtualRaidLayout, u32), RecoveryError> {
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
            let near_copies = (raw_layout & 0xFF).max(0) as u32;
            let far_copies = ((raw_layout >> 8) & 0xFF).max(0) as u32;
            if (raw_layout & 0x1_0000) != 0 {
                let copies = far_copies.max(near_copies).max(2);
                (VirtualRaidLayout::Raid10Offset, copies)
            } else if far_copies > 1 {
                (VirtualRaidLayout::Raid10Far, far_copies)
            } else {
                (VirtualRaidLayout::Raid10Near, near_copies.max(2))
            }
        }
        VirtualRaidLevel::Raid0 | VirtualRaidLevel::Raid1 => (VirtualRaidLayout::LeftSymmetric, 2),
    };

    Ok((level, layout, raid10_copies))
}

/// Parses an `mdadm` v1.x (v1.0, v1.1, or v1.2) superblock directly from `sb` (`sb[0..4] ==
/// 0xA92B_4EFC` LE).
pub fn parse_mdadm_v1_superblock_slice(sb: &[u8]) -> Result<MdadmV12Superblock, RecoveryError> {
    if sb.len() < MDADM_V12_MIN_LEN || le_u32(sb, 0) != MDADM_V12_MAGIC {
        return Err(RecoveryError::InvalidFormat(
            "mdadm v1.x magic 0xA92B4EFC not found".to_string(),
        ));
    }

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

    let (level, layout, raid10_copies) = decode_mdadm_level_and_layout(raw_level, raw_layout)?;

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

/// Parses an `mdadm` v0.90 superblock slice (4096 bytes located at `(dev_size & !65535) - 65536`).
pub fn parse_mdadm_v090_superblock(
    sb: &[u8],
    super_offset_bytes: u64,
) -> Result<MdadmV12Superblock, RecoveryError> {
    if sb.len() < 300 || le_u32(sb, 0) != MDADM_V12_MAGIC {
        return Err(RecoveryError::InvalidFormat(
            "mdadm v0.90 magic 0xA92B4EFC not found".to_string(),
        ));
    }
    let major_version = le_u32(sb, 4);
    let minor_version = le_u32(sb, 8);
    if major_version != 0 || minor_version != 90 {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported mdadm v0.90 version {major_version}.{minor_version}"
        )));
    }
    let mut set_uuid = [0u8; 16];
    set_uuid[0..4].copy_from_slice(&sb[16..20]);
    set_uuid[4..16].copy_from_slice(&sb[48..60]);
    let uuid_string = format_uuid(&set_uuid);

    let raw_level = i32::from_le_bytes([sb[24], sb[25], sb[26], sb[27]]);
    let size_kib = u64::from(le_u32(sb, 28));
    let raid_disks = le_u32(sb, 36);
    let raw_layout = i32::from_le_bytes([sb[88], sb[89], sb[90], sb[91]]);
    let chunk_size = u64::from(le_u32(sb, 92));

    // `this_disk` (`mdp_disk_t`) begins at offset 256 (`256 + 128 * 0`, or `this_disk` at 256+27*32?
    // In Linux `mdp_super_t`, `disks[27]` is at 256..1120 and `this_disk` is at 2048..2080, or
    // compact synthetic headers place `this_disk` at 256). Support standard `2048` and compact `256`.
    let this_off = if sb.len() >= 2080 && sb[2048..2080].iter().any(|&b| b != 0) {
        2048usize
    } else {
        256usize
    };
    let dev_number = le_u32(sb, this_off);
    let dev_role = u16::try_from(le_u32(sb, this_off + 12)).unwrap_or(0xFFFF);

    let (level, layout, raid10_copies) = decode_mdadm_level_and_layout(raw_level, raw_layout)?;
    let chunk_size_bytes = if chunk_size == 0 {
        64 * 1024
    } else {
        chunk_size
    };

    Ok(MdadmV12Superblock {
        magic: MDADM_V12_MAGIC,
        major_version,
        feature_map: 0,
        set_uuid,
        uuid_string,
        set_name: String::new(),
        level,
        layout,
        chunk_size_bytes,
        raid_disks,
        data_offset_bytes: 0,
        data_size_bytes: size_kib.saturating_mul(1024),
        super_offset_bytes,
        dev_number,
        dev_role,
        raid10_copies,
    })
}

/// Parses an `mdadm` v1.2 superblock either from a slice starting directly at the superblock
/// (`buf[0..4] == 0xA92B_4EFC` LE) or from a disk prefix slice (`buf[4096..4100] == 0xA92B_4EFC`).
pub fn parse_mdadm_v12_superblock(buf: &[u8]) -> Result<MdadmV12Superblock, RecoveryError> {
    let sb = if buf.len() >= MDADM_V12_MIN_LEN && le_u32(buf, 0) == MDADM_V12_MAGIC {
        buf
    } else if buf.len() >= (MDADM_V12_OFFSET as usize) + MDADM_V12_MIN_LEN
        && le_u32(buf, MDADM_V12_OFFSET as usize) == MDADM_V12_MAGIC
    {
        &buf[MDADM_V12_OFFSET as usize..]
    } else {
        return Err(RecoveryError::InvalidFormat(
            "mdadm v1.2 magic 0xA92B4EFC not found at offset 0 or 4096".to_string(),
        ));
    };
    parse_mdadm_v1_superblock_slice(sb)
}

/// Probes and parses `mdadm` superblock versions v1.2 (offset `4096`), v1.1 (offset `0`), v1.0
/// (end of device `(len - 8192) & !4095`), or v0.90 (end of device `(len & !65535) - 65536`)
/// from `reader`.
pub fn parse_mdadm_superblock_from_reader(
    reader: &dyn ReadAt,
) -> Result<(MdadmSuperblockVersion, MdadmV12Superblock), RecoveryError> {
    let total_len = reader.len()?;
    let mut buf = vec![0u8; 4096];

    // 1. Probe v1.2 at offset 4096.
    if total_len >= MDADM_V12_OFFSET + MDADM_V12_MIN_LEN as u64 {
        let n = reader.read_exact_or_eof(MDADM_V12_OFFSET, &mut buf)?;
        if n >= MDADM_V12_MIN_LEN
            && le_u32(&buf, 0) == MDADM_V12_MAGIC
            && le_u32(&buf, 4) == 1
            && let Ok(sb) = parse_mdadm_v1_superblock_slice(&buf[..n])
        {
            return Ok((MdadmSuperblockVersion::V1_2, sb));
        }
    }

    // 2. Probe v1.1 at offset 0.
    if total_len >= MDADM_V12_MIN_LEN as u64 {
        let n = reader.read_exact_or_eof(0, &mut buf)?;
        if n >= MDADM_V12_MIN_LEN
            && le_u32(&buf, 0) == MDADM_V12_MAGIC
            && le_u32(&buf, 4) == 1
            && let Ok(sb) = parse_mdadm_v1_superblock_slice(&buf[..n])
        {
            return Ok((MdadmSuperblockVersion::V1_1, sb));
        }
    }

    // 3. Probe v1.0 near end of device: `(total_len - 8192) & !4095`.
    if total_len >= 12288 {
        let v10_off = (total_len - 8192) & !4095u64;
        let n = reader.read_exact_or_eof(v10_off, &mut buf)?;
        if n >= MDADM_V12_MIN_LEN
            && le_u32(&buf, 0) == MDADM_V12_MAGIC
            && le_u32(&buf, 4) == 1
            && let Ok(mut sb) = parse_mdadm_v1_superblock_slice(&buf[..n])
        {
            if sb.data_size_bytes == 0 {
                sb.data_size_bytes = v10_off;
            }
            return Ok((MdadmSuperblockVersion::V1_0, sb));
        }
    }

    // 4. Probe v0.90 near end of device: `(total_len & !65535) - 65536`.
    let aligned_64k = total_len & !65535u64;
    if aligned_64k >= 131_072 {
        let v090_off = aligned_64k - 65536;
        let n = reader.read_exact_or_eof(v090_off, &mut buf)?;
        if n >= 300
            && le_u32(&buf, 0) == MDADM_V12_MAGIC
            && le_u32(&buf, 4) == 0
            && let Ok(mut sb) = parse_mdadm_v090_superblock(&buf[..n], v090_off)
        {
            if sb.data_size_bytes == 0 || sb.data_size_bytes > v090_off {
                sb.data_size_bytes = v090_off;
            }
            return Ok((MdadmSuperblockVersion::V0_90, sb));
        }
    }

    Err(RecoveryError::InvalidFormat(
        "no mdadm v0.90/v1.0/v1.1/v1.2 superblock found on device".to_string(),
    ))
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

const MAX_POOLED_RAID_BUFS: usize = 16;
const MAX_POOLED_RAID_BUF_BYTES: usize = 4 * 1024 * 1024;

thread_local! {
    static RAID_SCRATCH_POOL: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}

struct RaidScratchBuf {
    buf: Vec<u8>,
}

impl RaidScratchBuf {
    fn take(len: usize) -> Self {
        let mut buf = RAID_SCRATCH_POOL
            .with(|pool| pool.borrow_mut().pop())
            .unwrap_or_default();
        if buf.len() < len {
            buf.resize(len, 0);
        } else {
            buf.truncate(len);
        }
        Self { buf }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Drop for RaidScratchBuf {
    fn drop(&mut self) {
        if self.buf.capacity() == 0 || self.buf.capacity() > MAX_POOLED_RAID_BUF_BYTES {
            return;
        }
        let recycled = std::mem::take(&mut self.buf);
        RAID_SCRATCH_POOL.with(|pool| {
            let mut p = pool.borrow_mut();
            if p.len() < MAX_POOLED_RAID_BUFS {
                p.push(recycled);
            }
        });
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
                    VirtualRaidLayout::Raid10Far | VirtualRaidLayout::Raid10Offset => {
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
                        VirtualRaidLayout::Raid10Far | VirtualRaidLayout::Raid10Offset => (0..n)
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
                let (_ver, sb) = parse_mdadm_superblock_from_reader(r.as_ref())?;
                parsed.push((idx, sb, r, path_opt));
            }
        }
        if parsed.is_empty() {
            return Err(RecoveryError::InvalidFormat(
                "no readable member disks contain an mdadm superblock".to_string(),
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
                let mut tmp = RaidScratchBuf::take(out.len());
                for slot in 0..n {
                    if slot == target_disk {
                        continue;
                    }
                    let phys = self.member_phys_offset(slot, stripe, in_chunk);
                    self.read_member_exact(slot, phys, tmp.as_mut_slice())
                        .map_err(|e| {
                            std::io::Error::new(
                                ErrorKind::BrokenPipe,
                                format!(
                                    "RAID-5 degraded reconstruction failed (additional disk {slot} unreadable): {e}"
                                ),
                            )
                        })?;
                    xor_into(out, tmp.as_slice());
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

                // Read all available disks in the stripe for this slice using pooled scratch buffers.
                let k = data_disks.len();
                let mut data_bufs: Vec<Option<RaidScratchBuf>> = (0..k).map(|_| None).collect();
                let mut missing_data_indices = Vec::new();
                for (i, &disk) in data_disks.iter().enumerate() {
                    if i == target_data_idx {
                        missing_data_indices.push(i);
                        continue;
                    }
                    if self.members[disk].is_some() {
                        let mut b = RaidScratchBuf::take(out.len());
                        let phys = self.member_phys_offset(disk, stripe, in_chunk);
                        if self.read_member_exact(disk, phys, b.as_mut_slice()).is_ok() {
                            data_bufs[i] = Some(b);
                            continue;
                        }
                    }
                    missing_data_indices.push(i);
                }

                let p_buf = if self.members[p_disk].is_some() {
                    let mut b = RaidScratchBuf::take(out.len());
                    let phys = self.member_phys_offset(p_disk, stripe, in_chunk);
                    if self
                        .read_member_exact(p_disk, phys, b.as_mut_slice())
                        .is_ok()
                    {
                        Some(b)
                    } else {
                        None
                    }
                } else {
                    None
                };

                let q_buf = if self.members[q_disk].is_some() {
                    let mut b = RaidScratchBuf::take(out.len());
                    let phys = self.member_phys_offset(q_disk, stripe, in_chunk);
                    if self
                        .read_member_exact(q_disk, phys, b.as_mut_slice())
                        .is_ok()
                    {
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
                        out.copy_from_slice(p.as_slice());
                        for (i, b_opt) in data_bufs.iter().enumerate() {
                            if i != *x
                                && let Some(b) = b_opt
                            {
                                xor_into(out, b.as_slice());
                            }
                        }
                        Ok(())
                    }
                    // Single data disk missing and P is also missing, Q is available -> GF(2^8) Q recovery.
                    ([x], None, Some(mut q_rem)) => {
                        debug_assert_eq!(*x, target_data_idx);
                        for (i, b_opt) in data_bufs.iter().enumerate() {
                            if i != *x
                                && let Some(b) = b_opt
                            {
                                gf_mul_xor_into(q_rem.as_mut_slice(), gf_pow2(i), b.as_slice());
                            }
                        }
                        let inv_gx = gf_div(1, gf_pow2(*x));
                        out.fill(0);
                        gf_mul_xor_into(out, inv_gx, q_rem.as_slice());
                        Ok(())
                    }
                    // Two data disks missing (`x`, `y`), both P and Q available -> 2-disk RS solve.
                    ([a, b], Some(mut p_rest), Some(mut q_rest)) => {
                        let (x, y) = if *a == target_data_idx {
                            (*a, *b)
                        } else {
                            (*b, *a)
                        };
                        for (i, b_opt) in data_bufs.iter().enumerate() {
                            if i != x
                                && i != y
                                && let Some(buf) = b_opt
                            {
                                xor_into(p_rest.as_mut_slice(), buf.as_slice());
                                gf_mul_xor_into(q_rest.as_mut_slice(), gf_pow2(i), buf.as_slice());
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
                        let mut num = RaidScratchBuf::take(out.len());
                        num.as_mut_slice().copy_from_slice(q_rest.as_slice());
                        gf_mul_xor_into(num.as_mut_slice(), gy, p_rest.as_slice());
                        let inv_denom = gf_div(1, denom);
                        out.fill(0);
                        gf_mul_xor_into(out, inv_denom, num.as_slice());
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
                    VirtualRaidLayout::Raid10Offset => {
                        let stripe_set = chunk_idx / (n as u64);
                        let slot = (chunk_idx % (n as u64)) as usize;
                        for c in 0..copies {
                            let disk = (slot + c) % n;
                            if self.members[disk].is_some() {
                                let phys_stripe = stripe_set
                                    .saturating_mul(copies as u64)
                                    .saturating_add(c as u64);
                                let phys = self.member_phys_offset(disk, phys_stripe, in_chunk);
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
// LVM2 Physical Volume Label (LABELONE) & ASCII MDA Logical Volume Assembly
// ---------------------------------------------------------------------------

const LVM2_LABEL_MAGIC: &[u8; 8] = b"LABELONE";
const LVM2_LABEL_TYPE: &[u8; 8] = b"LVM2 001";
const LVM2_MDA_MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";
const MAX_LVM2_MDA_BYTES: usize = 4 * 1024 * 1024;
const MAX_LVM2_SEGMENTS: usize = 65_536;

/// Parsed LVM2 Physical Volume label (`LABELONE` / `LVM2 001`) and metadata area locations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2PvLabel {
    /// Sector index where the label was found (`0..=3`).
    pub label_sector: u64,
    /// Unhyphenated 32-char PV UUID string.
    pub pv_uuid: String,
    /// Device size reported in `pv_header` (bytes).
    pub device_size_bytes: u64,
    /// Data area descriptors `(offset_bytes, size_bytes)`.
    pub data_areas: Vec<(u64, u64)>,
    /// Metadata area descriptors `(offset_bytes, size_bytes)`.
    pub mda_areas: Vec<(u64, u64)>,
}

/// LVM2 segment mapping type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lvm2SegmentType {
    /// Contiguous linear mapping onto a single PV extent range.
    Linear,
    /// Striped mapping across `stripe_count` PVs with `stripe_size_bytes`.
    Striped,
    /// LVM2 thin-pool container (`metadata` + `pool` backing LVs).
    ThinPool,
    /// LVM2 thin logical volume inside a `thin-pool` (`thin_pool` + `device_id`).
    Thin,
}

/// Single stripe leg within an LVM2 segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2StripeLeg {
    /// Physical volume name in the VG metadata (e.g. `"pv0"`).
    pub pv_name: String,
    /// Starting physical extent index on that PV.
    pub start_pe: u64,
}

/// Single contiguous or striped segment of an LVM2 logical volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2Segment {
    /// Starting logical extent within the LV.
    pub start_extent: u64,
    /// Number of logical extents covered by this segment.
    pub extent_count: u64,
    /// Mapping type (`Linear` or `Striped`).
    pub seg_type: Lvm2SegmentType,
    /// Stripe size in bytes (for `Striped`, typically 64 KiB).
    pub stripe_size_bytes: u64,
    /// Ordered stripe legs.
    pub stripes: Vec<Lvm2StripeLeg>,
}

/// Parsed LVM2 physical volume descriptor inside VG metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2VgPhysicalVolume {
    /// Symbolic PV name inside the VG metadata (e.g. `"pv0"`).
    pub pv_name: String,
    /// PV UUID string (hyphens stripped).
    pub pv_uuid: String,
    /// Start of physical extents on this PV in bytes (`pe_start * 512`).
    pub pe_start_bytes: u64,
    /// Number of physical extents on this PV.
    pub pe_count: u64,
}

/// Parsed LVM2 logical volume definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2LogicalVolume {
    /// Logical volume name.
    pub name: String,
    /// Segments ordered by `start_extent`.
    pub segments: Vec<Lvm2Segment>,
}

/// Parsed LVM2 Volume Group metadata from an ASCII MDA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lvm2VgMetadata {
    /// Volume group name.
    pub vg_name: String,
    /// Physical extent size in bytes (`extent_size_sectors * 512`).
    pub extent_size_bytes: u64,
    /// Physical volumes in this VG.
    pub physical_volumes: Vec<Lvm2VgPhysicalVolume>,
    /// Logical volumes in this VG.
    pub logical_volumes: Vec<Lvm2LogicalVolume>,
}

/// Parses an LVM2 `LABELONE` / `LVM2 001` PV label from `reader` (probing sectors `0..4`).
pub fn parse_lvm2_pv_label(reader: &dyn ReadAt) -> Result<Lvm2PvLabel, RecoveryError> {
    let mut buf = [0u8; 512];
    for sector in 0u64..4 {
        let off = sector * 512;
        if reader.read_exact_or_eof(off, &mut buf)? < 512 {
            continue;
        }
        if &buf[0..8] != LVM2_LABEL_MAGIC || &buf[24..32] != LVM2_LABEL_TYPE {
            continue;
        }
        let label_sector = le_u64(&buf, 8);
        let pv_hdr_rel = le_u32(&buf, 20) as usize;
        if pv_hdr_rel < 32 || pv_hdr_rel + 40 > 512 {
            return Err(RecoveryError::InvalidFormat(
                "invalid LVM2 pv_header offset".to_string(),
            ));
        }
        let pv_uuid = String::from_utf8_lossy(&buf[pv_hdr_rel..pv_hdr_rel + 32])
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>();
        let device_size_bytes = le_u64(&buf, pv_hdr_rel + 32);

        let mut pos = pv_hdr_rel + 40;
        let mut data_areas = Vec::new();
        while pos + 16 <= 512 {
            let d_off = le_u64(&buf, pos);
            let d_sz = le_u64(&buf, pos + 8);
            pos += 16;
            if d_off == 0 && d_sz == 0 {
                break;
            }
            data_areas.push((d_off, d_sz));
        }

        let mut mda_areas = Vec::new();
        while pos + 16 <= 512 {
            let m_off = le_u64(&buf, pos);
            let m_sz = le_u64(&buf, pos + 8);
            pos += 16;
            if m_off == 0 && m_sz == 0 {
                break;
            }
            mda_areas.push((m_off, m_sz));
        }

        return Ok(Lvm2PvLabel {
            label_sector,
            pv_uuid,
            device_size_bytes,
            data_areas,
            mda_areas,
        });
    }

    Err(RecoveryError::InvalidFormat(
        "LVM2 LABELONE / LVM2 001 physical volume label not found".to_string(),
    ))
}

/// Reads the first valid ASCII VG metadata text from an LVM2 PV's MDA area.
pub fn read_lvm2_mda_text(
    reader: &dyn ReadAt,
    pv_label: &Lvm2PvLabel,
) -> Result<String, RecoveryError> {
    let total_len = reader.len()?;
    for &(mda_off, mda_sz) in &pv_label.mda_areas {
        if mda_sz < 512 || mda_off.saturating_add(512) > total_len {
            continue;
        }
        let mut hdr = [0u8; 512];
        if reader.read_exact_or_eof(mda_off, &mut hdr)? < 512 {
            continue;
        }
        if &hdr[4..20] != LVM2_MDA_MAGIC {
            continue;
        }
        let mut pos = 40usize;
        while pos + 24 <= 512 {
            let rel_off = le_u64(&hdr, pos);
            let text_len = le_u64(&hdr, pos + 8);
            pos += 24;
            if rel_off == 0 && text_len == 0 {
                break;
            }
            if text_len == 0 || text_len > MAX_LVM2_MDA_BYTES as u64 {
                continue;
            }
            let Some(abs_off) = mda_off.checked_add(rel_off) else {
                continue;
            };
            if abs_off.saturating_add(text_len) > total_len {
                continue;
            }
            let len_usize = text_len as usize;
            let mut text_buf = vec![0u8; len_usize];
            if reader.read_exact_or_eof(abs_off, &mut text_buf)? == len_usize {
                let nul_end = text_buf.iter().position(|&b| b == 0).unwrap_or(len_usize);
                return Ok(String::from_utf8_lossy(&text_buf[..nul_end]).into_owned());
            }
        }
    }
    Err(RecoveryError::InvalidFormat(
        "no valid LVM2 MDA metadata text found".to_string(),
    ))
}

/// Parses LVM2 ASCII VG metadata text (as stored in an LVM2 MDA) into [`Lvm2VgMetadata`].
pub fn parse_lvm2_mda_ascii(text: &str) -> Result<Lvm2VgMetadata, RecoveryError> {
    let mut vg_name = String::new();
    let mut extent_size_sectors: u64 = 0;
    let mut physical_volumes = Vec::new();
    let mut logical_volumes = Vec::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Top,
        Vg,
        Pvs,
        PvItem,
        Lvs,
        LvItem,
        Segment,
    }

    let mut stack: Vec<Section> = Vec::new();
    let mut cur_pv = Lvm2VgPhysicalVolume {
        pv_name: String::new(),
        pv_uuid: String::new(),
        pe_start_bytes: 0,
        pe_count: 0,
    };
    let mut cur_lv = Lvm2LogicalVolume {
        name: String::new(),
        segments: Vec::new(),
    };
    let mut cur_seg = Lvm2Segment {
        start_extent: 0,
        extent_count: 0,
        seg_type: Lvm2SegmentType::Linear,
        stripe_size_bytes: 0,
        stripes: Vec::new(),
    };
    let mut in_stripes_array = false;
    let mut stripes_tokens: Vec<String> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if in_stripes_array {
            for tok in line
                .split(['[', ']', ',', ' ', '\t'])
                .filter(|t| !t.is_empty())
            {
                stripes_tokens.push(tok.trim_matches('"').to_string());
            }
            if line.contains(']') {
                in_stripes_array = false;
                for pair in stripes_tokens.as_chunks::<2>().0 {
                    if let Ok(pe) = pair[1].parse::<u64>() {
                        cur_seg.stripes.push(Lvm2StripeLeg {
                            pv_name: pair[0].clone(),
                            start_pe: pe,
                        });
                    }
                }
                stripes_tokens.clear();
            }
            continue;
        }

        if let Some(hdr) = line.strip_suffix('{').map(str::trim) {
            let cur = stack.last().copied().unwrap_or(Section::Top);
            match cur {
                Section::Top => {
                    vg_name = hdr.to_string();
                    stack.push(Section::Vg);
                }
                Section::Vg => {
                    if hdr == "physical_volumes" {
                        stack.push(Section::Pvs);
                    } else if hdr == "logical_volumes" {
                        stack.push(Section::Lvs);
                    } else {
                        stack.push(Section::Top);
                    }
                }
                Section::Pvs => {
                    cur_pv = Lvm2VgPhysicalVolume {
                        pv_name: hdr.to_string(),
                        pv_uuid: String::new(),
                        pe_start_bytes: 0,
                        pe_count: 0,
                    };
                    stack.push(Section::PvItem);
                }
                Section::Lvs => {
                    cur_lv = Lvm2LogicalVolume {
                        name: hdr.to_string(),
                        segments: Vec::new(),
                    };
                    stack.push(Section::LvItem);
                }
                Section::LvItem => {
                    cur_seg = Lvm2Segment {
                        start_extent: 0,
                        extent_count: 0,
                        seg_type: Lvm2SegmentType::Linear,
                        stripe_size_bytes: 0,
                        stripes: Vec::new(),
                    };
                    stack.push(Section::Segment);
                }
                _ => stack.push(cur),
            }
            continue;
        }

        if line == "}" {
            if let Some(popped) = stack.pop() {
                match popped {
                    Section::PvItem => physical_volumes.push(cur_pv.clone()),
                    Section::Segment => {
                        if cur_lv.segments.len() < MAX_LVM2_SEGMENTS {
                            cur_lv.segments.push(cur_seg.clone());
                        }
                    }
                    Section::LvItem => {
                        cur_lv.segments.sort_by_key(|s| s.start_extent);
                        logical_volumes.push(cur_lv.clone());
                    }
                    _ => {}
                }
            }
            continue;
        }

        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        let cur = stack.last().copied().unwrap_or(Section::Top);

        match cur {
            Section::Vg => {
                if key == "extent_size" {
                    extent_size_sectors = val.parse::<u64>().unwrap_or(0);
                }
            }
            Section::PvItem => match key {
                "id" => {
                    cur_pv.pv_uuid = val
                        .trim_matches('"')
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric())
                        .collect();
                }
                "pe_start" => {
                    cur_pv.pe_start_bytes = val.parse::<u64>().unwrap_or(0).saturating_mul(512);
                }
                "pe_count" => {
                    cur_pv.pe_count = val.parse::<u64>().unwrap_or(0);
                }
                _ => {}
            },
            Section::Segment => match key {
                "start_extent" => cur_seg.start_extent = val.parse::<u64>().unwrap_or(0),
                "extent_count" => cur_seg.extent_count = val.parse::<u64>().unwrap_or(0),
                "type" => {
                    let t = val.trim_matches('"');
                    cur_seg.seg_type = match t {
                        "striped" => Lvm2SegmentType::Striped,
                        "thin-pool" => Lvm2SegmentType::ThinPool,
                        "thin" => Lvm2SegmentType::Thin,
                        _ => Lvm2SegmentType::Linear,
                    };
                }
                "stripe_size" => {
                    cur_seg.stripe_size_bytes = val.parse::<u64>().unwrap_or(0).saturating_mul(512);
                }
                "stripes" => {
                    if let Some(rest) = val.strip_prefix('[') {
                        for tok in rest.split([']', ',', ' ', '\t']).filter(|t| !t.is_empty()) {
                            stripes_tokens.push(tok.trim_matches('"').to_string());
                        }
                        if rest.contains(']') {
                            for pair in stripes_tokens.as_chunks::<2>().0 {
                                if let Ok(pe) = pair[1].parse::<u64>() {
                                    cur_seg.stripes.push(Lvm2StripeLeg {
                                        pv_name: pair[0].clone(),
                                        start_pe: pe,
                                    });
                                }
                            }
                            stripes_tokens.clear();
                        } else {
                            in_stripes_array = true;
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    if vg_name.is_empty() || extent_size_sectors == 0 || logical_volumes.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "incomplete or invalid LVM2 VG metadata".to_string(),
        ));
    }

    Ok(Lvm2VgMetadata {
        vg_name,
        extent_size_bytes: extent_size_sectors.saturating_mul(512),
        physical_volumes,
        logical_volumes,
    })
}

/// Strictly read-only virtual reader over an LVM2 `linear` or `striped` logical volume.
pub struct Lvm2LogicalVolumeReader {
    lv_name: String,
    extent_size_bytes: u64,
    logical_size_bytes: u64,
    segments: Vec<Lvm2Segment>,
    pv_readers: std::collections::HashMap<String, (u64, Arc<dyn ReadAt>)>, // pv_name -> (pe_start_bytes, reader)
}

impl std::fmt::Debug for Lvm2LogicalVolumeReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lvm2LogicalVolumeReader")
            .field("lv_name", &self.lv_name)
            .field("extent_size_bytes", &self.extent_size_bytes)
            .field("logical_size_bytes", &self.logical_size_bytes)
            .field("segments", &self.segments.len())
            .finish()
    }
}

impl Lvm2LogicalVolumeReader {
    /// Assembles a read-only [`Lvm2LogicalVolumeReader`] for `lv_name` (or the first LV if `None`)
    /// from the supplied PV [`ReadAt`] devices, parsing `LABELONE` + MDA metadata on the PVs.
    pub fn from_pv_readers(
        pvs: Vec<Arc<dyn ReadAt>>,
        lv_name: Option<&str>,
    ) -> Result<(Self, Lvm2VgMetadata), RecoveryError> {
        if pvs.is_empty() {
            return Err(RecoveryError::InvalidFormat(
                "LVM2 assembly requires at least one PV reader".to_string(),
            ));
        }

        let mut by_uuid: std::collections::HashMap<String, Arc<dyn ReadAt>> =
            std::collections::HashMap::new();
        let mut vg_meta: Option<Lvm2VgMetadata> = None;

        for pv in pvs {
            let label = parse_lvm2_pv_label(pv.as_ref())?;
            if vg_meta.is_none()
                && !label.mda_areas.is_empty()
                && let Ok(text) = read_lvm2_mda_text(pv.as_ref(), &label)
                && let Ok(meta) = parse_lvm2_mda_ascii(&text)
            {
                vg_meta = Some(meta);
            }
            by_uuid.insert(label.pv_uuid, pv);
        }

        let meta = vg_meta.ok_or_else(|| {
            RecoveryError::InvalidFormat("no LVM2 PV contained readable VG metadata".to_string())
        })?;

        let lv = match lv_name {
            Some(want) => meta
                .logical_volumes
                .iter()
                .find(|lv| lv.name == want)
                .cloned()
                .ok_or_else(|| {
                    RecoveryError::InvalidFormat(format!("LVM2 logical volume '{want}' not found"))
                })?,
            None => meta.logical_volumes[0].clone(),
        };

        let mut pv_readers = std::collections::HashMap::new();
        for pv_desc in &meta.physical_volumes {
            let Some(r) = by_uuid.get(&pv_desc.pv_uuid) else {
                return Err(RecoveryError::InvalidFormat(format!(
                    "LVM2 missing physical volume {} ({})",
                    pv_desc.pv_name, pv_desc.pv_uuid
                )));
            };
            pv_readers.insert(
                pv_desc.pv_name.clone(),
                (pv_desc.pe_start_bytes, Arc::clone(r)),
            );
        }

        for seg in &lv.segments {
            if seg.stripes.is_empty() {
                return Err(RecoveryError::InvalidFormat(
                    "LVM2 segment has no stripes".to_string(),
                ));
            }
            for leg in &seg.stripes {
                if !pv_readers.contains_key(&leg.pv_name) {
                    return Err(RecoveryError::InvalidFormat(format!(
                        "LVM2 segment references unknown PV '{}'",
                        leg.pv_name
                    )));
                }
            }
            if seg.seg_type == Lvm2SegmentType::Striped
                && seg.stripes.len() > 1
                && seg.stripe_size_bytes == 0
            {
                return Err(RecoveryError::InvalidFormat(
                    "LVM2 striped segment has stripe_size == 0".to_string(),
                ));
            }
        }

        let total_extents = lv
            .segments
            .iter()
            .map(|s| s.start_extent.saturating_add(s.extent_count))
            .max()
            .unwrap_or(0);
        let logical_size_bytes = total_extents.saturating_mul(meta.extent_size_bytes);

        Ok((
            Self {
                lv_name: lv.name,
                extent_size_bytes: meta.extent_size_bytes,
                logical_size_bytes,
                segments: lv.segments,
                pv_readers,
            },
            meta,
        ))
    }

    /// Returns the mounted logical volume name.
    #[must_use]
    pub fn lv_name(&self) -> &str {
        &self.lv_name
    }
}

impl ReadAt for Lvm2LogicalVolumeReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || offset >= self.logical_size_bytes {
            return Ok(0);
        }
        let avail = self.logical_size_bytes - offset;
        let to_read = usize::try_from(avail.min(buf.len() as u64)).unwrap_or(buf.len());
        let mut done = 0usize;

        while done < to_read {
            let cur = offset.saturating_add(done as u64);
            let cur_extent = cur / self.extent_size_bytes;
            let Some(seg) = self.segments.iter().find(|s| {
                cur_extent >= s.start_extent
                    && cur_extent < s.start_extent.saturating_add(s.extent_count)
            }) else {
                break;
            };

            let seg_base_byte = seg.start_extent.saturating_mul(self.extent_size_bytes);
            let seg_end_byte = seg
                .start_extent
                .saturating_add(seg.extent_count)
                .saturating_mul(self.extent_size_bytes);
            let in_seg = cur - seg_base_byte;

            let (pv_name, phys_off, max_step) =
                if seg.seg_type == Lvm2SegmentType::Striped && seg.stripes.len() > 1 {
                    let n = seg.stripes.len() as u64;
                    let stripe_sz = seg.stripe_size_bytes;
                    let stripe_idx = in_seg / stripe_sz;
                    let in_stripe = in_seg % stripe_sz;
                    let leg_idx = (stripe_idx % n) as usize;
                    let row = stripe_idx / n;
                    let leg = &seg.stripes[leg_idx];
                    let leg_pe_bytes = leg.start_pe.saturating_mul(self.extent_size_bytes);
                    let rel_phys = leg_pe_bytes
                        .saturating_add(row.saturating_mul(stripe_sz))
                        .saturating_add(in_stripe);
                    let rem_stripe = stripe_sz - in_stripe;
                    (&leg.pv_name, rel_phys, rem_stripe.min(seg_end_byte - cur))
                } else {
                    let leg = &seg.stripes[0];
                    let rel_phys = leg
                        .start_pe
                        .saturating_mul(self.extent_size_bytes)
                        .saturating_add(in_seg);
                    (&leg.pv_name, rel_phys, seg_end_byte - cur)
                };

            let Some((pe_start, pv_reader)) = self.pv_readers.get(pv_name) else {
                return Err(std::io::Error::new(
                    ErrorKind::NotFound,
                    format!("missing LVM2 PV '{pv_name}'"),
                ));
            };
            let step =
                usize::try_from(max_step.min((to_read - done) as u64)).unwrap_or(to_read - done);
            let abs_off = pe_start.saturating_add(phys_off);
            let got = pv_reader.read_at(abs_off, &mut buf[done..done + step])?;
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

        // RAID-10 offset layout (`0x10200` = `far=2 | offset=0x10000`) must parse as Raid10Offset.
        let r10_offset_sb = make_sb_disk(0, 0x1_0200, 10);
        let parsed_r10 = parse_mdadm_v12_superblock(&r10_offset_sb)?;
        assert_eq!(parsed_r10.level, VirtualRaidLevel::Raid10);
        assert_eq!(parsed_r10.layout, VirtualRaidLayout::Raid10Offset);
        assert_eq!(parsed_r10.raid10_copies, 2);
        Ok(())
    }
}
