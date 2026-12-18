//! Read-only ZFS raw pool/dataset metadata parser, LZ4/LZJB decompressor, and Virtual
//! RAID-Z1/2/3 parity reconstruction reader (`ReadAt`).
//!
//! Strictly `O_RDONLY` (zero bytes written to source media), bounded against adversarial/corrupt
//! disk images, and pure-Rust with zero external C dependencies.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::fs_meta::dir_tree::{DirNodeInput, resolve_parent_paths};
use crate::fs_meta::{FilesystemKind, FsMetadataScan, classify_filename};
use crate::io_engine::ReadAt;
use crate::model::{
    Extent, Recoverability, RecoveryCandidate, RecoveryError, RecoveryTier, RecoveryTimestamps,
    ValidationLevel,
};
use crate::safety::portable_name;

/// Standard ZFS vdev label size (256 KiB).
pub const ZFS_VDEV_LABEL_SIZE: u64 = 256 * 1024;

/// Standard ZFS vdev data start offset (`VDEV_LABEL_START_SIZE` = 4 MiB).
pub const ZFS_VDEV_LABEL_START_SIZE: u64 = 4 * 1024 * 1024;

/// Offset of the NVList payload inside a 256 KiB vdev label (`16 KiB`).
pub const ZFS_NVLIST_OFFSET: u64 = 16 * 1024;

/// Size of the NVList region inside a 256 KiB vdev label (`112 KiB`).
pub const ZFS_NVLIST_SIZE: usize = 112 * 1024;

/// Offset of the 128 KiB uberblock array inside a 256 KiB vdev label (`128 KiB`).
pub const ZFS_UBERBLOCK_ARRAY_OFFSET: u64 = 128 * 1024;

/// Size of the uberblock array inside a vdev label (`128 KiB`).
pub const ZFS_UBERBLOCK_ARRAY_SIZE: usize = 128 * 1024;

/// ZFS uberblock magic (`0x00ba_b10c`).
pub const ZFS_UBERBLOCK_MAGIC: u64 = 0x0000_0000_00BA_B10C;

/// Maximum decompressed ZFS block size permitted in RAM (16 MiB).
pub const MAX_ZFS_BLOCK_BYTES: usize = 16 * 1024 * 1024;

/// Maximum ZFS dnodes inspected during a read-only scan.
const MAX_ZFS_DNODES: usize = 200_000;

/// Maximum ZFS blocks traversed per dnode.
const MAX_ZFS_DATA_BLOCKS: usize = 65_536;

/// Maximum historical uberblocks scanned for deleted files.
const MAX_HISTORICAL_TXGS: usize = 4;

/// ZFS compression algorithm IDs in `blk_prop`.
pub const ZFS_COMP_INHERIT: u8 = 0;
pub const ZFS_COMP_ON: u8 = 1;
pub const ZFS_COMP_OFF: u8 = 2;
pub const ZFS_COMP_LZJB: u8 = 3;
pub const ZFS_COMP_EMPTY: u8 = 4;
pub const ZFS_COMP_LZ4: u8 = 15;

/// DMU object types relevant for read-only metadata traversal.
const DMU_OBJTYPE_DNODE: u8 = 10;
const DMU_OBJTYPE_OBJSET: u8 = 11;
const DMU_OBJTYPE_DSL_DIR: u8 = 12;
const DMU_OBJTYPE_DSL_DATASET: u8 = 16;
const DMU_OBJTYPE_PLAIN_FILE_CONTENTS: u8 = 19;
const DMU_OBJTYPE_DIRECTORY_CONTENTS: u8 = 20;
const DMU_OBJTYPE_MASTER_NODE: u8 = 21;
const DMU_OBJTYPE_ZNODE: u8 = 44;

/// ZAP block type constants.
const ZBT_LEAF: u64 = 1u64 << 63;
const ZBT_HEADER: u64 = (1u64 << 63) | 1;
const ZBT_MICRO: u64 = (1u64 << 63) | 3;

/// FatZAP chunk types.
const ZAP_CHUNK_ENTRY: u8 = 252;
const ZAP_CHUNK_ARRAY: u8 = 251;

/// `GF(2^8)` primitive polynomial `0x11D` (matches OpenZFS RAID-Z2/Z3 `vdev_raidz_math_scalar.c`).
const GF_POLY: u16 = 0x11D;

struct Gf256 {
    exp: [u8; 510],
    log: [u8; 256],
}

const fn build_gf256() -> Gf256 {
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
    Gf256 { exp, log }
}

const GF: Gf256 = build_gf256();

#[inline]
const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    GF.exp[GF.log[a as usize] as usize + GF.log[b as usize] as usize]
}

#[inline]
const fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let la = GF.log[a as usize] as usize;
    let lb = GF.log[b as usize] as usize;
    GF.exp[(la + 255 - lb) % 255]
}

#[inline]
const fn gf_pow2(exp_idx: usize) -> u8 {
    GF.exp[exp_idx % 255]
}

#[inline]
const fn gf_pow4(exp_idx: usize) -> u8 {
    GF.exp[(exp_idx.saturating_mul(2)) % 255]
}

// ---------------------------------------------------------------------------
// ZFS LZJB and LZ4 Decompression (Pure Rust, Bounded, Zero-Panic)
// ---------------------------------------------------------------------------

/// Decompresses a ZFS LZJB-compressed block into a newly allocated buffer bounded by `expected_len`
/// (and [`MAX_ZFS_BLOCK_BYTES`]).
pub fn decompress_zfs_lzjb(src: &[u8], expected_len: usize) -> Result<Vec<u8>, RecoveryError> {
    let cap = expected_len.min(MAX_ZFS_BLOCK_BYTES);
    let mut dst = Vec::with_capacity(cap.min(256 * 1024));
    let mut s = 0usize;
    let mut copymap = 0u8;
    let mut copymask = 1u16 << 7;

    while s < src.len() && dst.len() < cap {
        copymask <<= 1;
        if copymask == (1u16 << 8) {
            copymask = 1;
            copymap = src[s];
            s += 1;
            if s >= src.len() {
                break;
            }
        }
        if (copymap & (copymask as u8)) != 0 {
            if s + 1 >= src.len() {
                return Err(RecoveryError::InvalidFormat(
                    "truncated ZFS LZJB back-reference".to_string(),
                ));
            }
            let b0 = src[s];
            let b1 = src[s + 1];
            s += 2;
            let mlen = usize::from(b0 >> 2) + 3;
            let offset = (usize::from(b0 & 0x03) << 8) | usize::from(b1);
            if offset == 0 || offset > dst.len() {
                return Err(RecoveryError::InvalidFormat(
                    "invalid ZFS LZJB back-reference offset".to_string(),
                ));
            }
            for _ in 0..mlen {
                if dst.len() >= cap {
                    break;
                }
                let byte = dst[dst.len() - offset];
                dst.push(byte);
            }
        } else {
            dst.push(src[s]);
            s += 1;
        }
    }

    Ok(dst)
}

/// Decompresses a ZFS LZ4-compressed block (4-byte big-endian compressed length prefix followed by
/// raw LZ4 block payload) with strict output bounds.
pub fn decompress_zfs_lz4(src: &[u8], expected_len: usize) -> Result<Vec<u8>, RecoveryError> {
    if src.len() < 4 {
        return Err(RecoveryError::InvalidFormat(
            "ZFS LZ4 block shorter than 4-byte length prefix".to_string(),
        ));
    }
    let comp_len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
    if comp_len == 0 || 4usize.saturating_add(comp_len) > src.len() {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid ZFS LZ4 compressed payload length {comp_len} (buffer len {})",
            src.len()
        )));
    }
    decompress_raw_lz4_block(&src[4..4 + comp_len], expected_len)
}

/// Decompresses a raw LZ4 block stream into at most `expected_len.min(MAX_ZFS_BLOCK_BYTES)` bytes.
pub fn decompress_raw_lz4_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>, RecoveryError> {
    let cap = expected_len.min(MAX_ZFS_BLOCK_BYTES);
    let mut dst = Vec::with_capacity(cap.min(256 * 1024));
    let mut i = 0usize;

    while i < src.len() {
        let token = src[i];
        i += 1;

        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                if i >= src.len() {
                    return Err(RecoveryError::InvalidFormat(
                        "truncated LZ4 literal length".to_string(),
                    ));
                }
                let extra = usize::from(src[i]);
                i += 1;
                lit_len = lit_len.saturating_add(extra);
                if lit_len > cap {
                    return Err(RecoveryError::InvalidFormat(
                        "LZ4 literal length exceeds block cap".to_string(),
                    ));
                }
                if extra != 255 {
                    break;
                }
            }
        }

        if i.saturating_add(lit_len) > src.len() {
            return Err(RecoveryError::InvalidFormat(
                "truncated LZ4 literal payload".to_string(),
            ));
        }
        if dst.len().saturating_add(lit_len) > cap {
            return Err(RecoveryError::InvalidFormat(
                "LZ4 output exceeds expected block size".to_string(),
            ));
        }
        dst.extend_from_slice(&src[i..i + lit_len]);
        i += lit_len;

        if i >= src.len() {
            break;
        }

        if i + 2 > src.len() {
            return Err(RecoveryError::InvalidFormat(
                "truncated LZ4 match offset".to_string(),
            ));
        }
        let offset = usize::from(u16::from_le_bytes([src[i], src[i + 1]]));
        i += 2;
        if offset == 0 || offset > dst.len() {
            return Err(RecoveryError::InvalidFormat(
                "invalid LZ4 match offset".to_string(),
            ));
        }

        let mut match_len = usize::from(token & 0x0F) + 4;
        if (token & 0x0F) == 15 {
            loop {
                if i >= src.len() {
                    return Err(RecoveryError::InvalidFormat(
                        "truncated LZ4 match length".to_string(),
                    ));
                }
                let extra = usize::from(src[i]);
                i += 1;
                match_len = match_len.saturating_add(extra);
                if match_len > cap {
                    return Err(RecoveryError::InvalidFormat(
                        "LZ4 match length exceeds block cap".to_string(),
                    ));
                }
                if extra != 255 {
                    break;
                }
            }
        }

        if dst.len().saturating_add(match_len) > cap {
            return Err(RecoveryError::InvalidFormat(
                "LZ4 match expansion exceeds expected block size".to_string(),
            ));
        }
        for _ in 0..match_len {
            let b = dst[dst.len() - offset];
            dst.push(b);
        }
    }

    Ok(dst)
}

/// Minimal pure-Rust LZ4 block encoder (used for deterministic golden-image tests and round-trip
/// verification; produces ZFS 4-byte BE length-prefixed LZ4 blocks).
#[must_use]
pub fn compress_zfs_lz4_for_test(input: &[u8]) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut anchor = 0usize;
    let mut pos = 0usize;

    while pos < input.len() {
        // Simple greedy back-reference search within 4 KiB window.
        let mut best_off = 0usize;
        let mut best_len = 0usize;
        let search_start = pos.saturating_sub(4096);
        if pos + 4 <= input.len() {
            for cand in search_start..pos {
                if input[cand] == input[pos]
                    && input[cand + 1] == input[pos + 1]
                    && input[cand + 2] == input[pos + 2]
                    && input[cand + 3] == input[pos + 3]
                {
                    let mut mlen = 4usize;
                    while pos + mlen < input.len() && input[cand + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_off = pos - cand;
                    }
                }
            }
        }

        if best_len >= 4 {
            let lit_len = pos - anchor;
            let token_lit = lit_len.min(15) as u8;
            let token_match = (best_len - 4).min(15) as u8;
            raw.push((token_lit << 4) | token_match);
            if lit_len >= 15 {
                let mut rem = lit_len - 15;
                while rem >= 255 {
                    raw.push(255);
                    rem -= 255;
                }
                raw.push(rem as u8);
            }
            raw.extend_from_slice(&input[anchor..pos]);
            raw.extend_from_slice(&(best_off as u16).to_le_bytes());
            if best_len - 4 >= 15 {
                let mut rem = best_len - 4 - 15;
                while rem >= 255 {
                    raw.push(255);
                    rem -= 255;
                }
                raw.push(rem as u8);
            }
            pos += best_len;
            anchor = pos;
        } else {
            pos += 1;
        }
    }

    if anchor < input.len() || input.is_empty() {
        let lit_len = input.len() - anchor;
        let token_lit = lit_len.min(15) as u8;
        raw.push(token_lit << 4);
        if lit_len >= 15 {
            let mut rem = lit_len - 15;
            while rem >= 255 {
                raw.push(255);
                rem -= 255;
            }
            raw.push(rem as u8);
        }
        raw.extend_from_slice(&input[anchor..]);
    }

    let mut out = Vec::with_capacity(4 + raw.len());
    out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    out.extend_from_slice(&raw);
    out
}

// ---------------------------------------------------------------------------
// Virtual RAID-Z1 / RAID-Z2 / RAID-Z3 Stripe Parity Reconstruction (`ReadAt`)
// ---------------------------------------------------------------------------

/// RAID-Z parity level (`1` = RAID-Z1, `2` = RAID-Z2, `3` = RAID-Z3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaidZParity {
    /// Single XOR parity (`P`), tolerates 1 missing member.
    RaidZ1 = 1,
    /// Dual parity (`P` + `Q` over `GF(2^8)`), tolerates up to 2 missing members.
    RaidZ2 = 2,
    /// Triple parity (`P` + `Q` + `R` over `GF(2^8)`), tolerates up to 3 missing members.
    RaidZ3 = 3,
}

impl RaidZParity {
    /// Number of parity columns per stripe (`1`, `2`, or `3`).
    #[must_use]
    pub const fn nparity(self) -> usize {
        self as usize
    }
}

/// Computes ZFS RAID-Z1/2/3 parity blocks (`P`, optional `Q`, optional `R`) over `GF(2^8)`
/// (`0x11D`) from `data_cols`.
///
/// For data columns `D_0, D_1, ..., D_{k-1}`:
/// - `P = XOR(D_i)`
/// - `Q = XOR(2^i * D_i)`
/// - `R = XOR(4^i * D_i)`
pub fn compute_raidz_parity_into(
    parity: RaidZParity,
    data_cols: &[&[u8]],
    parity_out: &mut [&mut [u8]],
) -> Result<(), RecoveryError> {
    let np = parity.nparity();
    if parity_out.len() != np {
        return Err(RecoveryError::InvalidFormat(format!(
            "expected {np} parity buffers for {parity:?}, got {}",
            parity_out.len()
        )));
    }
    if data_cols.is_empty() || data_cols.len() > 250 {
        return Err(RecoveryError::InvalidFormat(
            "RAID-Z requires 1..=250 data columns per stripe".to_string(),
        ));
    }
    let sector_len = data_cols[0].len();
    if data_cols.iter().any(|c| c.len() != sector_len)
        || parity_out.iter().any(|p| p.len() != sector_len)
    {
        return Err(RecoveryError::InvalidFormat(
            "all RAID-Z data and parity buffers must have equal length".to_string(),
        ));
    }

    for p in parity_out.iter_mut() {
        p.fill(0);
    }

    for (i, d) in data_cols.iter().enumerate() {
        // P: coeff 1
        for (dst, &src) in parity_out[0].iter_mut().zip(d.iter()) {
            *dst ^= src;
        }
        // Q: coeff 2^i
        if np >= 2 {
            let c_q = gf_pow2(i);
            for (dst, &src) in parity_out[1].iter_mut().zip(d.iter()) {
                *dst ^= gf_mul(c_q, src);
            }
        }
        // R: coeff 4^i
        if np >= 3 {
            let c_r = gf_pow4(i);
            for (dst, &src) in parity_out[2].iter_mut().zip(d.iter()) {
                *dst ^= gf_mul(c_r, src);
            }
        }
    }
    Ok(())
}

/// Reconstructs up to `nparity` missing data columns in a single RAID-Z stripe using `GF(2^8)`
/// Vandermonde linear system solving.
///
/// `parity_present` has length `nparity` (each `Option<&[u8]>`), and `data_cols` has length
/// `n_data` (`Option<Vec<u8>>`). On return, every `None` entry in `data_cols` is populated.
pub fn reconstruct_raidz_stripe(
    parity: RaidZParity,
    parity_present: &[Option<&[u8]>],
    data_cols: &mut [Option<Vec<u8>>],
    sector_len: usize,
) -> Result<(), RecoveryError> {
    let np = parity.nparity();
    if parity_present.len() != np {
        return Err(RecoveryError::InvalidFormat(
            "parity_present length mismatch".to_string(),
        ));
    }
    let missing_data: Vec<usize> = data_cols
        .iter()
        .enumerate()
        .filter_map(|(idx, c)| c.is_none().then_some(idx))
        .collect();
    if missing_data.is_empty() {
        return Ok(());
    }

    let avail_parities: Vec<(usize, &[u8])> = parity_present
        .iter()
        .enumerate()
        .filter_map(|(p_idx, opt)| opt.map(|slice| (p_idx, slice)))
        .collect();

    if avail_parities.len() < missing_data.len() {
        return Err(RecoveryError::InvalidFormat(format!(
            "cannot reconstruct RAID-Z stripe: {} missing data column(s) but only {} parity column(s) available",
            missing_data.len(),
            avail_parities.len()
        )));
    }

    let k = missing_data.len();
    let chosen_parities = &avail_parities[..k];

    // Build k x k Vandermonde coefficient matrix M where M[row][col] = base(p_idx)^(missing_data[col]).
    let mut mat = vec![vec![0u8; k]; k];
    for (row, &(p_idx, _)) in chosen_parities.iter().enumerate() {
        for (col, &d_idx) in missing_data.iter().enumerate() {
            mat[row][col] = match p_idx {
                0 => 1,
                1 => gf_pow2(d_idx),
                _ => gf_pow4(d_idx),
            };
        }
    }

    // Invert M over GF(2^8) using Gauss-Jordan elimination.
    let inv = invert_gf256_matrix(&mat)?;

    // Compute syndromes S[row] = Parity[p_idx] XOR sum_{present j} coeff(p_idx, j) * D_j.
    let mut syndromes = vec![vec![0u8; sector_len]; k];
    for (row, &(p_idx, p_bytes)) in chosen_parities.iter().enumerate() {
        if p_bytes.len() != sector_len {
            return Err(RecoveryError::InvalidFormat(
                "RAID-Z parity column length mismatch".to_string(),
            ));
        }
        syndromes[row].copy_from_slice(p_bytes);
        for (d_idx, opt_d) in data_cols.iter().enumerate() {
            if let Some(d_bytes) = opt_d {
                let coeff = match p_idx {
                    0 => 1,
                    1 => gf_pow2(d_idx),
                    _ => gf_pow4(d_idx),
                };
                if coeff == 1 {
                    for (s, &b) in syndromes[row].iter_mut().zip(d_bytes.iter()) {
                        *s ^= b;
                    }
                } else {
                    for (s, &b) in syndromes[row].iter_mut().zip(d_bytes.iter()) {
                        *s ^= gf_mul(coeff, b);
                    }
                }
            }
        }
    }

    // Recover each missing data column: X[col] = sum_row inv[col][row] * S[row].
    for (col, &d_idx) in missing_data.iter().enumerate() {
        let mut recovered = vec![0u8; sector_len];
        for row in 0..k {
            let factor = inv[col][row];
            if factor == 0 {
                continue;
            }
            for (dst, &s_byte) in recovered.iter_mut().zip(syndromes[row].iter()) {
                *dst ^= gf_mul(factor, s_byte);
            }
        }
        data_cols[d_idx] = Some(recovered);
    }

    Ok(())
}

fn invert_gf256_matrix(mat: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, RecoveryError> {
    let n = mat.len();
    let mut aug = vec![vec![0u8; 2 * n]; n];
    for i in 0..n {
        aug[i][..n].copy_from_slice(&mat[i]);
        aug[i][n + i] = 1;
    }

    for col in 0..n {
        let pivot = (col..n).find(|&r| aug[r][col] != 0).ok_or_else(|| {
            RecoveryError::InvalidFormat(
                "singular GF(2^8) RAID-Z reconstruction matrix".to_string(),
            )
        })?;
        aug.swap(col, pivot);

        let pv = aug[col][col];
        if pv != 1 {
            for cell in aug[col].iter_mut().skip(col) {
                *cell = gf_div(*cell, pv);
            }
        }

        for r in 0..n {
            if r == col {
                continue;
            }
            let factor = aug[r][col];
            if factor != 0 {
                for c in col..2 * n {
                    let v = aug[col][c];
                    aug[r][c] ^= gf_mul(factor, v);
                }
            }
        }
    }

    Ok(aug.into_iter().map(|row| row[n..].to_vec()).collect())
}

/// Strictly read-only Virtual RAID-Z1 / RAID-Z2 / RAID-Z3 `ReadAt` reader.
///
/// Maps linear logical offsets across `ncols` member vdevs (`None` for failed/missing disks) using
/// rotating first-column placement (`first_col = (stripe_idx * ncols) % ncols` or stripe-rotated
/// `stripe_idx % ncols`), reconstructing up to `nparity` missing disks on the fly without writing
/// a single byte to any member.
pub struct VirtualRaidZReader {
    members: Vec<Option<Arc<dyn ReadAt>>>,
    parity: RaidZParity,
    sector_size: u64,
    data_offset_bytes: u64,
    logical_size_bytes: u64,
}

impl VirtualRaidZReader {
    /// Constructs a read-only Virtual RAID-Z1/2/3 reader over `members`.
    pub fn new(
        members: Vec<Option<Arc<dyn ReadAt>>>,
        parity: RaidZParity,
        sector_size: u64,
        data_offset_bytes: u64,
    ) -> Result<Self, RecoveryError> {
        let ncols = members.len();
        let np = parity.nparity();
        if ncols <= np {
            return Err(RecoveryError::InvalidFormat(format!(
                "RAID-Z{np} requires at least {} disks, got {ncols}",
                np + 1
            )));
        }
        if !sector_size.is_power_of_two() || !(512..=65536).contains(&sector_size) {
            return Err(RecoveryError::InvalidFormat(format!(
                "invalid RAID-Z sector_size {sector_size} (expected power of two in 512..=65536)"
            )));
        }
        let missing_count = members.iter().filter(|m| m.is_none()).count();
        if missing_count > np {
            return Err(RecoveryError::InvalidFormat(format!(
                "RAID-Z{np} tolerates at most {np} missing disk(s), but {missing_count} are missing"
            )));
        }

        let mut min_member_len = u64::MAX;
        for m in members.iter().flatten() {
            let len = m.len()?;
            min_member_len = min_member_len.min(len);
        }
        if min_member_len == u64::MAX || min_member_len <= data_offset_bytes {
            return Err(RecoveryError::InvalidFormat(
                "no healthy RAID-Z member exceeds data_offset_bytes".to_string(),
            ));
        }

        let usable_per_member = min_member_len - data_offset_bytes;
        let stripes = usable_per_member / sector_size;
        let data_cols = (ncols - np) as u64;
        let logical_size_bytes = stripes
            .saturating_mul(data_cols)
            .saturating_mul(sector_size);

        Ok(Self {
            members,
            parity,
            sector_size,
            data_offset_bytes,
            logical_size_bytes,
        })
    }

    /// Number of parity columns (`1`, `2`, or `3`).
    #[must_use]
    pub const fn parity(&self) -> RaidZParity {
        self.parity
    }

    /// Total member column count.
    #[must_use]
    pub fn ncols(&self) -> usize {
        self.members.len()
    }

    /// Number of missing/offline member columns.
    #[must_use]
    pub fn missing_count(&self) -> usize {
        self.members.iter().filter(|m| m.is_none()).count()
    }

    /// Maps logical `(stripe_idx, slot_in_stripe)` (`0..np` parity, `np..ncols` data) to
    /// physical member index using ZFS rotating first-column placement.
    #[inline]
    fn member_for_slot(&self, stripe_idx: u64, slot: usize) -> usize {
        let ncols = self.members.len();
        let first_col = (stripe_idx as usize) % ncols;
        (first_col + slot) % ncols
    }

    fn read_stripe_data(&self, stripe_idx: u64) -> Result<Vec<Vec<u8>>, RecoveryError> {
        let ncols = self.members.len();
        let np = self.parity.nparity();
        let n_data = ncols - np;
        let slen = self.sector_size as usize;
        let phys_off = self
            .data_offset_bytes
            .saturating_add(stripe_idx.saturating_mul(self.sector_size));

        let mut parity_bufs: Vec<Option<Vec<u8>>> = Vec::with_capacity(np);
        for p_slot in 0..np {
            let member_idx = self.member_for_slot(stripe_idx, p_slot);
            parity_bufs.push(self.try_read_member_sector(member_idx, phys_off, slen));
        }

        let mut data_bufs: Vec<Option<Vec<u8>>> = Vec::with_capacity(n_data);
        for d_slot in 0..n_data {
            let member_idx = self.member_for_slot(stripe_idx, np + d_slot);
            data_bufs.push(self.try_read_member_sector(member_idx, phys_off, slen));
        }

        if data_bufs.iter().any(Option::is_none) {
            let p_refs: Vec<Option<&[u8]>> = parity_bufs.iter().map(|b| b.as_deref()).collect();
            reconstruct_raidz_stripe(self.parity, &p_refs, &mut data_bufs, slen)?;
        }

        Ok(data_bufs
            .into_iter()
            .map(|opt| opt.unwrap_or_else(|| vec![0u8; slen]))
            .collect())
    }

    fn try_read_member_sector(
        &self,
        member_idx: usize,
        phys_off: u64,
        slen: usize,
    ) -> Option<Vec<u8>> {
        let member = self.members.get(member_idx)?.as_ref()?;
        let mut buf = vec![0u8; slen];
        let got = member.read_exact_or_eof(phys_off, &mut buf).ok()?;
        if got < slen {
            return None;
        }
        Some(buf)
    }
}

impl ReadAt for VirtualRaidZReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset >= self.logical_size_bytes || buf.is_empty() {
            return Ok(0);
        }
        let max_len = (self.logical_size_bytes - offset).min(buf.len() as u64) as usize;
        let data_cols = (self.members.len() - self.parity.nparity()) as u64;
        let stripe_bytes = data_cols.saturating_mul(self.sector_size);

        let mut done = 0usize;
        while done < max_len {
            let cur_off = offset + done as u64;
            let stripe_idx = cur_off / stripe_bytes;
            let within_stripe = (cur_off % stripe_bytes) as usize;
            let cols = self
                .read_stripe_data(stripe_idx)
                .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e.to_string()))?;

            let mut stripe_pos = within_stripe;
            let slen = self.sector_size as usize;
            while done < max_len && stripe_pos < stripe_bytes as usize {
                let col_idx = stripe_pos / slen;
                let col_off = stripe_pos % slen;
                let take = (slen - col_off).min(max_len - done);
                buf[done..done + take].copy_from_slice(&cols[col_idx][col_off..col_off + take]);
                done += take;
                stripe_pos += take;
            }
        }
        Ok(done)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.logical_size_bytes)
    }
}

// ---------------------------------------------------------------------------
// ZFS Vdev Label, Uberblock Array, Blkptr, MOS, Dnode & ZAP Metadata Parser
// ---------------------------------------------------------------------------

/// Decoded ZFS Data Virtual Address (`dva_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZfsDva {
    /// Allocated size on disk in bytes (`asize * 512`).
    pub asize_bytes: u64,
    /// Vdev index.
    pub vdev: u32,
    /// Physical byte offset relative to vdev start (including `VDEV_LABEL_START_SIZE`).
    pub phys_offset_bytes: u64,
    /// Gang block flag.
    pub is_gang: bool,
}

/// Decoded ZFS 128-byte block pointer (`blkptr_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsBlkptr {
    /// Up to 3 ditto/copy DVAs.
    pub dvas: [ZfsDva; 3],
    /// Logical (uncompressed) block size in bytes.
    pub lsize: usize,
    /// Physical (compressed/stored) block size in bytes.
    pub psize: usize,
    /// Compression algorithm ID (`ZFS_COMP_*`).
    pub comp: u8,
    /// DMU object type.
    pub obj_type: u8,
    /// Indirection level (`0` = data block, `>0` = indirect blkptr array).
    pub level: u8,
    /// `true` if little-endian, `false` if big-endian.
    pub little_endian: bool,
    /// Birth transaction group (`txg`).
    pub birth_txg: u64,
}

impl ZfsBlkptr {
    /// Returns `true` when this block pointer is a hole (all DVAs empty or zero size).
    #[must_use]
    pub fn is_hole(&self) -> bool {
        self.dvas.iter().all(|d| d.asize_bytes == 0) || self.lsize == 0
    }
}

/// Decoded ZFS uberblock (`uberblock_t`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZfsUberblock {
    /// Which vdev label (`0..=3`) contained this uberblock.
    pub label_index: u8,
    /// Slot index inside the label's uberblock array.
    pub slot_index: u32,
    /// SPA version (`ub_version`).
    pub version: u64,
    /// Transaction group (`ub_txg`).
    pub txg: u64,
    /// Pool GUID checksum (`ub_guid_sum`).
    pub guid_sum: u64,
    /// Commit timestamp (Unix seconds).
    pub timestamp: u64,
    /// Endianness detected from `ub_magic`.
    pub little_endian: bool,
    /// Root MOS `blkptr_t`.
    pub rootbp: ZfsBlkptr,
}

/// Summary metadata parsed from a ZFS vdev label NVList.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZfsVdevLabelInfo {
    /// Pool name extracted from XDR NVList (if present).
    pub pool_name: Option<String>,
    /// Pool GUID (if present).
    pub pool_guid: Option<u64>,
    /// Vdev ashift (if present).
    pub ashift: Option<u64>,
    /// Label txg (if present).
    pub txg: Option<u64>,
}

/// Probes whether `reader` contains at least one valid ZFS vdev label uberblock (`0x00ba_b10c`).
pub fn is_zfs_volume(reader: &dyn ReadAt) -> Result<bool, RecoveryError> {
    let ubs = list_zfs_uberblocks(reader)?;
    Ok(!ubs.is_empty())
}

/// Scans all 4 ZFS vdev labels (`L0..L3`) and returns all valid uberblocks sorted by descending
/// `txg` (highest active `txg` first, followed by historical `txg`s for point-in-time recovery).
pub fn list_zfs_uberblocks(reader: &dyn ReadAt) -> Result<Vec<ZfsUberblock>, RecoveryError> {
    let source_len = reader.len()?;
    if source_len < ZFS_UBERBLOCK_ARRAY_OFFSET + 1024 {
        return Ok(Vec::new());
    }

    let mut label_offsets: Vec<(u8, u64)> = vec![(0, 0)];
    if source_len >= 2 * ZFS_VDEV_LABEL_SIZE {
        label_offsets.push((1, ZFS_VDEV_LABEL_SIZE));
    }
    let aligned_end = source_len & !(ZFS_VDEV_LABEL_SIZE - 1);
    if aligned_end >= 4 * ZFS_VDEV_LABEL_SIZE {
        label_offsets.push((2, aligned_end - 2 * ZFS_VDEV_LABEL_SIZE));
        label_offsets.push((3, aligned_end - ZFS_VDEV_LABEL_SIZE));
    }

    let mut out = Vec::new();
    let mut ub_buf = vec![0u8; ZFS_UBERBLOCK_ARRAY_SIZE];

    for (label_idx, base) in label_offsets {
        let array_off = base.saturating_add(ZFS_UBERBLOCK_ARRAY_OFFSET);
        if array_off >= source_len {
            continue;
        }
        let got = reader
            .read_exact_or_eof(array_off, &mut ub_buf)
            .unwrap_or(0);
        let slots = got / 1024;
        for slot in 0..slots {
            let chunk = &ub_buf[slot * 1024..(slot + 1) * 1024];
            if let Some(ub) = parse_uberblock_slice(chunk, label_idx, slot as u32) {
                out.push(ub);
            }
        }
    }

    out.sort_by(|a, b| {
        b.txg
            .cmp(&a.txg)
            .then_with(|| b.timestamp.cmp(&a.timestamp))
            .then_with(|| a.label_index.cmp(&b.label_index))
    });
    Ok(out)
}

/// Selects the active (highest `txg`) or a specific historical `target_txg` uberblock.
pub fn select_zfs_uberblock(
    uberblocks: &[ZfsUberblock],
    target_txg: Option<u64>,
) -> Option<ZfsUberblock> {
    match target_txg {
        Some(txg) => uberblocks.iter().find(|u| u.txg == txg).cloned(),
        None => uberblocks.first().cloned(),
    }
}

/// Parses basic pool metadata (`name`, `pool_guid`, `txg`, `ashift`) from the XDR NVList inside
/// Vdev Label 0 (strictly bounded, zero-panic).
pub fn parse_zfs_vdev_label_nvlist(reader: &dyn ReadAt) -> Result<ZfsVdevLabelInfo, RecoveryError> {
    let mut info = ZfsVdevLabelInfo::default();
    let mut buf = vec![0u8; ZFS_NVLIST_SIZE];
    let got = reader
        .read_exact_or_eof(ZFS_NVLIST_OFFSET, &mut buf)
        .unwrap_or(0);
    if got < 16 {
        return Ok(info);
    }

    // XDR NVList encoding:
    // 0..4: encoding (0x01 = NV_ENCODE_XDR), endian (0x01 = LE / 0x00 = BE), reserved
    // 4..8: nvl_version (BE u32 == 0)
    // 8..12: nvl_nvflag (BE u32)
    // 12..: sequence of nvpair: [encoded_size: u32 BE][decoded_size: u32 BE]
    //       [name_len: u32 BE][name_bytes padded to 4][data_type: u32 BE][nelem: u32 BE][value...]
    let mut pos = 12usize;
    let mut pairs_seen = 0usize;
    while pos + 8 <= got && pairs_seen < 512 {
        let encoded_size =
            u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        let decoded_size =
            u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]) as usize;
        if encoded_size == 0 && decoded_size == 0 {
            break;
        }
        if encoded_size < 16 || pos.saturating_add(encoded_size) > got {
            break;
        }
        let pair = &buf[pos..pos + encoded_size];
        pos += encoded_size;
        pairs_seen += 1;

        let name_len = u32::from_be_bytes([pair[8], pair[9], pair[10], pair[11]]) as usize;
        let padded_name = (name_len + 3) & !3;
        if 12usize.saturating_add(padded_name).saturating_add(8) > pair.len() {
            continue;
        }
        let key = String::from_utf8_lossy(&pair[12..12 + name_len]);
        let val_hdr = 12 + padded_name;
        let data_type = u32::from_be_bytes([
            pair[val_hdr],
            pair[val_hdr + 1],
            pair[val_hdr + 2],
            pair[val_hdr + 3],
        ]);
        let val_off = val_hdr + 8;

        // XDR data types: 8 = UINT64, 9 = STRING
        if data_type == 8 && val_off + 8 <= pair.len() {
            let v = u64::from_be_bytes([
                pair[val_off],
                pair[val_off + 1],
                pair[val_off + 2],
                pair[val_off + 3],
                pair[val_off + 4],
                pair[val_off + 5],
                pair[val_off + 6],
                pair[val_off + 7],
            ]);
            match key.as_ref() {
                "pool_guid" => info.pool_guid = Some(v),
                "txg" => info.txg = Some(v),
                "ashift" => info.ashift = Some(v),
                _ => {}
            }
        } else if data_type == 9 && val_off + 4 <= pair.len() {
            let slen = u32::from_be_bytes([
                pair[val_off],
                pair[val_off + 1],
                pair[val_off + 2],
                pair[val_off + 3],
            ]) as usize;
            if val_off + 4 + slen <= pair.len() && key == "name" {
                let s = String::from_utf8_lossy(&pair[val_off + 4..val_off + 4 + slen])
                    .trim_matches('\0')
                    .to_string();
                if !s.is_empty() {
                    info.pool_name = Some(s);
                }
            }
        }
    }

    Ok(info)
}

fn read_u64_endian(buf: &[u8], off: usize, le: bool) -> u64 {
    let arr = [
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ];
    if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    }
}

fn read_u16_endian(buf: &[u8], off: usize, le: bool) -> u16 {
    let arr = [buf[off], buf[off + 1]];
    if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    }
}

fn parse_uberblock_slice(chunk: &[u8], label_idx: u8, slot_idx: u32) -> Option<ZfsUberblock> {
    if chunk.len() < 168 {
        return None;
    }
    let magic_le = u64::from_le_bytes([
        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
    ]);
    let magic_be = u64::from_be_bytes([
        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
    ]);
    let le = if magic_le == ZFS_UBERBLOCK_MAGIC {
        true
    } else if magic_be == ZFS_UBERBLOCK_MAGIC {
        false
    } else {
        return None;
    };

    let version = read_u64_endian(chunk, 8, le);
    let txg = read_u64_endian(chunk, 16, le);
    let guid_sum = read_u64_endian(chunk, 24, le);
    let timestamp = read_u64_endian(chunk, 32, le);
    if version == 0 || txg == 0 {
        return None;
    }
    let rootbp = parse_blkptr(&chunk[40..168], le)?;

    Some(ZfsUberblock {
        label_index: label_idx,
        slot_index: slot_idx,
        version,
        txg,
        guid_sum,
        timestamp,
        little_endian: le,
        rootbp,
    })
}

/// Parses a 128-byte ZFS `blkptr_t`.
pub fn parse_blkptr(raw: &[u8], default_le: bool) -> Option<ZfsBlkptr> {
    if raw.len() < 128 {
        return None;
    }
    let prop_le = read_u64_endian(raw, 48, true);
    let prop_be = read_u64_endian(raw, 48, false);
    // Bit 63 in blk_prop is the byte-order flag (`1` = little-endian, `0` = big-endian).
    let le = if default_le {
        ((prop_le >> 63) & 1) == 1 || prop_le == 0
    } else {
        ((prop_be >> 63) & 1) == 1
    };
    let prop = if le { prop_le } else { prop_be };

    let mut dvas = [ZfsDva {
        asize_bytes: 0,
        vdev: 0,
        phys_offset_bytes: 0,
        is_gang: false,
    }; 3];
    for (idx, dva) in dvas.iter_mut().enumerate() {
        let w0 = read_u64_endian(raw, idx * 16, le);
        let w1 = read_u64_endian(raw, idx * 16 + 8, le);
        let asize_sec = w0 & 0x00FF_FFFF;
        let vdev = (w0 >> 32) as u32;
        let offset_sec = w1 & 0x7FFF_FFFF_FFFF_FFFF;
        let is_gang = ((w1 >> 63) & 1) != 0;
        *dva = ZfsDva {
            asize_bytes: asize_sec.saturating_mul(512),
            vdev,
            phys_offset_bytes: offset_sec
                .saturating_mul(512)
                .saturating_add(ZFS_VDEV_LABEL_START_SIZE),
            is_gang,
        };
    }

    let lsize_sec = (prop & 0xFFFF) as usize;
    let psize_sec = ((prop >> 16) & 0xFFFF) as usize;
    let comp = ((prop >> 32) & 0x7F) as u8;
    let obj_type = ((prop >> 48) & 0xFF) as u8;
    let level = ((prop >> 56) & 0x1F) as u8;
    let birth_txg = read_u64_endian(raw, 80, le);

    let lsize = if dvas.iter().all(|d| d.asize_bytes == 0) {
        0
    } else {
        (lsize_sec + 1).saturating_mul(512).min(MAX_ZFS_BLOCK_BYTES)
    };
    let psize = if dvas.iter().all(|d| d.asize_bytes == 0) {
        0
    } else {
        (psize_sec + 1).saturating_mul(512).min(MAX_ZFS_BLOCK_BYTES)
    };

    Some(ZfsBlkptr {
        dvas,
        lsize,
        psize,
        comp,
        obj_type,
        level,
        little_endian: le,
        birth_txg,
    })
}

fn read_zfs_blkptr_data(reader: &dyn ReadAt, bp: &ZfsBlkptr) -> Result<Vec<u8>, RecoveryError> {
    if bp.is_hole() {
        return Ok(vec![0u8; bp.lsize]);
    }
    let source_len = reader.len()?;

    for dva in &bp.dvas {
        if dva.asize_bytes == 0 || dva.is_gang {
            continue;
        }
        let read_len = bp
            .psize
            .min(dva.asize_bytes as usize)
            .min(MAX_ZFS_BLOCK_BYTES);
        if read_len == 0 || dva.phys_offset_bytes >= source_len {
            continue;
        }
        let mut raw = vec![0u8; read_len];
        let got = reader.read_exact_or_eof(dva.phys_offset_bytes, &mut raw)?;
        if got < read_len {
            continue;
        }

        let decoded = match bp.comp {
            ZFS_COMP_OFF | ZFS_COMP_INHERIT | ZFS_COMP_EMPTY => {
                raw.truncate(bp.lsize);
                raw
            }
            ZFS_COMP_ON | ZFS_COMP_LZJB => decompress_zfs_lzjb(&raw, bp.lsize)?,
            ZFS_COMP_LZ4 => decompress_zfs_lz4(&raw, bp.lsize)?,
            _ => {
                // Unknown compression codec: return raw bytes capped to lsize rather than crashing.
                raw.truncate(bp.lsize);
                raw
            }
        };
        return Ok(decoded);
    }

    Err(RecoveryError::InvalidFormat(
        "no readable DVA copy in ZFS blkptr".to_string(),
    ))
}

#[derive(Debug, Clone)]
struct ParsedZfsDnode {
    obj_id: u64,
    dn_type: u8,
    dn_nlevels: u8,
    dn_bonustype: u8,
    dn_datablksz: usize,
    dn_maxblkid: u64,
    blkptrs: Vec<ZfsBlkptr>,
    bonus: Vec<u8>,
}

fn parse_dnode_slice(obj_id: u64, raw: &[u8], le: bool) -> Option<ParsedZfsDnode> {
    if raw.len() < 512 {
        return None;
    }
    let dn_type = raw[0];
    if dn_type == 0 {
        return None;
    }
    let dn_nlevels = raw[2].clamp(1, 7);
    let dn_nblkptr = usize::from(raw[3]).min(3);
    let dn_bonustype = raw[4];
    let dn_datablksz = usize::from(read_u16_endian(raw, 8, le)).saturating_mul(512);
    let dn_bonuslen = usize::from(read_u16_endian(raw, 10, le));
    let dn_maxblkid = read_u64_endian(raw, 16, le);

    let mut blkptrs = Vec::with_capacity(dn_nblkptr);
    for i in 0..dn_nblkptr {
        let off = 64 + i * 128;
        if off + 128 <= raw.len()
            && let Some(bp) = parse_blkptr(&raw[off..off + 128], le)
        {
            blkptrs.push(bp);
        }
    }

    let bonus_start = 64 + dn_nblkptr * 128;
    let bonus_end = bonus_start.saturating_add(dn_bonuslen).min(raw.len());
    let bonus = if bonus_start < bonus_end {
        raw[bonus_start..bonus_end].to_vec()
    } else {
        Vec::new()
    };

    Some(ParsedZfsDnode {
        obj_id,
        dn_type,
        dn_nlevels,
        dn_bonustype,
        dn_datablksz,
        dn_maxblkid,
        blkptrs,
        bonus,
    })
}

fn collect_dnode_leaf_blkptrs(
    reader: &dyn ReadAt,
    dnode: &ParsedZfsDnode,
    le: bool,
    cancel: &CancellationToken,
) -> Vec<ZfsBlkptr> {
    let mut leaves = Vec::new();
    let mut stack: Vec<(ZfsBlkptr, u8)> = dnode
        .blkptrs
        .iter()
        .rev()
        .map(|bp| (bp.clone(), dnode.dn_nlevels.saturating_sub(1)))
        .collect();
    let mut visited = HashSet::new();

    while let Some((bp, remaining_lvl)) = stack.pop() {
        if cancel.is_cancelled() || leaves.len() >= MAX_ZFS_DATA_BLOCKS {
            break;
        }
        if bp.is_hole() {
            if remaining_lvl == 0 && bp.lsize > 0 {
                leaves.push(bp);
            }
            continue;
        }
        let eff_lvl = if bp.level > 0 {
            bp.level
        } else {
            remaining_lvl
        };
        if eff_lvl == 0 {
            leaves.push(bp);
            continue;
        }
        let key = bp.dvas[0].phys_offset_bytes;
        if !visited.insert(key) || visited.len() > MAX_ZFS_DATA_BLOCKS {
            continue;
        }
        let Ok(block) = read_zfs_blkptr_data(reader, &bp) else {
            continue;
        };
        let count = block.len() / 128;
        for i in (0..count).rev() {
            if let Some(child) = parse_blkptr(&block[i * 128..(i + 1) * 128], le)
                && !child.is_hole()
            {
                stack.push((child, eff_lvl.saturating_sub(1)));
            }
        }
    }

    leaves
}

fn parse_zap_entries(block: &[u8], le: bool) -> Vec<(String, u64)> {
    if block.len() < 64 {
        return Vec::new();
    }
    let block_type = read_u64_endian(block, 0, le);
    let mut entries = Vec::new();

    if block_type == ZBT_MICRO {
        let mut off = 64usize;
        while off + 64 <= block.len() {
            let value = read_u64_endian(block, off, le);
            let raw_name = &block[off + 14..off + 64];
            let end = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            if end > 0 {
                let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
                entries.push((name, value));
            }
            off += 64;
        }
        return entries;
    }

    if block_type == ZBT_LEAF {
        // FatZAP leaf block: 48-byte leaf header + hash table + 24-byte chunks.
        // We scan 24-byte chunks after header/hash area cleanly for ZAP_CHUNK_ENTRY records.
        let chunk_size = 24usize;
        let hash_entries = (block.len() / 32).max(1);
        let chunks_start = 48usize.saturating_add(hash_entries.saturating_mul(2));
        if chunks_start + chunk_size > block.len() {
            return entries;
        }
        let chunks = &block[chunks_start..];
        let num_chunks = chunks.len() / chunk_size;

        for idx in 0..num_chunks {
            let c = &chunks[idx * chunk_size..(idx + 1) * chunk_size];
            if c[0] != ZAP_CHUNK_ENTRY {
                continue;
            }
            let int_size = usize::from(c[1]);
            let name_chunk = usize::from(read_u16_endian(c, 4, le));
            let name_len = usize::from(read_u16_endian(c, 6, le));
            let value_chunk = usize::from(read_u16_endian(c, 8, le));
            let value_len = usize::from(read_u16_endian(c, 10, le));

            if int_size != 8 || value_len == 0 || name_len == 0 || name_len > 256 {
                continue;
            }

            let name_bytes = read_fatzap_array_chain(chunks, num_chunks, name_chunk, name_len, le);
            let val_bytes =
                read_fatzap_array_chain(chunks, num_chunks, value_chunk, value_len * 8, le);
            if !name_bytes.is_empty() && val_bytes.len() >= 8 {
                let nul_end = name_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_bytes.len());
                if nul_end > 0 {
                    let name = String::from_utf8_lossy(&name_bytes[..nul_end]).into_owned();
                    let val = read_u64_endian(&val_bytes, 0, le);
                    entries.push((name, val));
                }
            }
        }
    }

    entries
}

fn read_fatzap_array_chain(
    chunks: &[u8],
    num_chunks: usize,
    start_chunk: usize,
    max_bytes: usize,
    le: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_bytes.min(512));
    let mut cur = start_chunk;
    let mut hops = 0usize;
    while cur < num_chunks && out.len() < max_bytes && hops < 64 {
        let c = &chunks[cur * 24..(cur + 1) * 24];
        if c[0] != ZAP_CHUNK_ARRAY {
            break;
        }
        let take = 21usize.min(max_bytes - out.len());
        out.extend_from_slice(&c[1..1 + take]);
        let next = usize::from(read_u16_endian(c, 22, le));
        if next == 0xFFFF || next == cur {
            break;
        }
        cur = next;
        hops += 1;
    }
    out
}

fn read_objset_dnodes(
    reader: &dyn ReadAt,
    objset_bp: &ZfsBlkptr,
    le: bool,
    cancel: &CancellationToken,
) -> HashMap<u64, ParsedZfsDnode> {
    let mut map = HashMap::new();
    let Ok(os_bytes) = read_zfs_blkptr_data(reader, objset_bp) else {
        return map;
    };
    let Some(meta_dnode) = parse_dnode_slice(0, &os_bytes, le) else {
        return map;
    };

    let leaf_bps = collect_dnode_leaf_blkptrs(reader, &meta_dnode, le, cancel);
    let mut next_obj_id = 0u64;
    for bp in leaf_bps {
        if cancel.is_cancelled() || map.len() >= MAX_ZFS_DNODES {
            break;
        }
        if bp.is_hole() {
            next_obj_id = next_obj_id.saturating_add((bp.lsize / 512) as u64);
            continue;
        }
        let Ok(dnode_blk) = read_zfs_blkptr_data(reader, &bp) else {
            next_obj_id = next_obj_id.saturating_add((bp.lsize / 512) as u64);
            continue;
        };
        let count = dnode_blk.len() / 512;
        for i in 0..count {
            let obj_id = next_obj_id + i as u64;
            if let Some(dn) = parse_dnode_slice(obj_id, &dnode_blk[i * 512..(i + 1) * 512], le) {
                map.insert(obj_id, dn);
            }
        }
        next_obj_id = next_obj_id.saturating_add(count as u64);
    }

    map
}

fn parse_znode_bonus(bonus: &[u8], le: bool) -> (Option<u64>, Option<u64>, RecoveryTimestamps) {
    // Classic ZFS znode_phys_t layout (used in DMU_OBJTYPE_ZNODE):
    // 0..16 atime, 16..32 mtime, 32..48 ctime, 48..64 crtime
    // 64..72 gen, 72..80 mode, 80..88 size, 88..96 parent
    if bonus.len() >= 96 {
        let accessed = zfs_ts(read_u64_endian(bonus, 0, le), read_u64_endian(bonus, 8, le));
        let modified = zfs_ts(
            read_u64_endian(bonus, 16, le),
            read_u64_endian(bonus, 24, le),
        );
        let mft_changed = zfs_ts(
            read_u64_endian(bonus, 32, le),
            read_u64_endian(bonus, 40, le),
        );
        let created = zfs_ts(
            read_u64_endian(bonus, 48, le),
            read_u64_endian(bonus, 56, le),
        );
        let size = read_u64_endian(bonus, 80, le);
        let parent = read_u64_endian(bonus, 88, le);
        return (
            Some(size),
            (parent > 0).then_some(parent),
            RecoveryTimestamps {
                created,
                modified,
                accessed,
                mft_changed,
            },
        );
    }
    (None, None, RecoveryTimestamps::default())
}

fn zfs_ts(sec: u64, nsec: u64) -> Option<DateTime<Utc>> {
    if sec == 0 {
        return None;
    }
    DateTime::from_timestamp(sec as i64, (nsec % 1_000_000_000) as u32)
}

#[allow(clippy::too_many_arguments)]
fn walk_dataset_objset(
    reader: &dyn ReadAt,
    objset_bp: &ZfsBlkptr,
    le: bool,
    txg: u64,
    is_historical: bool,
    seen_file_keys: &mut HashSet<(u64, u64)>,
    next_candidate_id: &mut u64,
    dir_nodes: &mut Vec<DirNodeInput>,
    candidates: &mut Vec<RecoveryCandidate>,
    cancel: &CancellationToken,
) {
    let dnodes = read_objset_dnodes(reader, objset_bp, le, cancel);
    if dnodes.is_empty() {
        return;
    }

    // Identify root directory object via MASTER_NODE (`ROOT` entry) or fallback to first dir dnode.
    let mut root_dir_obj: Option<u64> = None;
    for dn in dnodes.values() {
        if dn.dn_type == DMU_OBJTYPE_MASTER_NODE {
            for bp in collect_dnode_leaf_blkptrs(reader, dn, le, cancel) {
                if let Ok(blk) = read_zfs_blkptr_data(reader, &bp) {
                    for (k, v) in parse_zap_entries(&blk, le) {
                        if k == "ROOT" {
                            root_dir_obj = Some(v & 0x0000_FFFF_FFFF_FFFF);
                        }
                    }
                }
            }
        }
    }
    let root_obj = root_dir_obj.unwrap_or_else(|| {
        dnodes
            .values()
            .filter(|d| d.dn_type == DMU_OBJTYPE_DIRECTORY_CONTENTS)
            .map(|d| d.obj_id)
            .min()
            .unwrap_or(1)
    });

    if !dir_nodes.iter().any(|d| d.id == root_obj && d.is_root) {
        dir_nodes.push(DirNodeInput {
            id: root_obj,
            parent_id: root_obj,
            name: String::new(),
            is_root: true,
        });
    }

    let mut child_parents: HashMap<u64, (u64, String)> = HashMap::new();
    let mut dir_objs: Vec<u64> = dnodes
        .values()
        .filter(|d| d.dn_type == DMU_OBJTYPE_DIRECTORY_CONTENTS)
        .map(|d| d.obj_id)
        .collect();
    dir_objs.sort_unstable();

    for dir_id in dir_objs {
        if cancel.is_cancelled() {
            break;
        }
        let Some(dn) = dnodes.get(&dir_id) else {
            continue;
        };
        let leaf_bps = collect_dnode_leaf_blkptrs(reader, dn, le, cancel);
        for bp in leaf_bps {
            let Ok(blk) = read_zfs_blkptr_data(reader, &bp) else {
                continue;
            };
            // Skip FatZAP header block (`ZBT_HEADER`), parse `ZBT_MICRO` and `ZBT_LEAF`.
            if blk.len() >= 8 && read_u64_endian(&blk, 0, le) == ZBT_HEADER {
                continue;
            }
            for (name, raw_val) in parse_zap_entries(&blk, le) {
                let child_obj = raw_val & 0x0000_FFFF_FFFF_FFFF;
                let dirent_type = (raw_val >> 60) as u8;
                if child_obj == 0 || name == "." || name == ".." {
                    continue;
                }
                let is_dir = dirent_type == 4
                    || dnodes
                        .get(&child_obj)
                        .is_some_and(|c| c.dn_type == DMU_OBJTYPE_DIRECTORY_CONTENTS);
                if is_dir && child_obj != root_obj && !dir_nodes.iter().any(|d| d.id == child_obj) {
                    dir_nodes.push(DirNodeInput {
                        id: child_obj,
                        parent_id: dir_id,
                        name: name.clone(),
                        is_root: false,
                    });
                }
                child_parents.entry(child_obj).or_insert((dir_id, name));
            }
        }
    }

    let dir_paths = resolve_parent_paths(dir_nodes);
    let mut file_objs: Vec<u64> = dnodes
        .values()
        .filter(|d| d.dn_type == DMU_OBJTYPE_PLAIN_FILE_CONTENTS)
        .map(|d| d.obj_id)
        .collect();
    file_objs.sort_unstable();

    for obj_id in file_objs {
        if cancel.is_cancelled() {
            break;
        }
        let Some(dn) = dnodes.get(&obj_id) else {
            continue;
        };
        let (bonus_size, bonus_parent, timestamps) = if dn.dn_bonustype == DMU_OBJTYPE_ZNODE {
            parse_znode_bonus(&dn.bonus, le)
        } else {
            (None, None, RecoveryTimestamps::default())
        };

        let leaf_bps = collect_dnode_leaf_blkptrs(reader, dn, le, cancel);
        let first_birth = leaf_bps.first().map_or(txg, |b| b.birth_txg);
        if !seen_file_keys.insert((obj_id, first_birth)) {
            continue;
        }

        let is_compressed = leaf_bps
            .iter()
            .any(|bp| matches!(bp.comp, ZFS_COMP_ON | ZFS_COMP_LZJB | ZFS_COMP_LZ4));

        let mut extents = Vec::new();
        let mut decompressed_buf = Vec::new();
        let mut total_logical = 0u64;

        for bp in &leaf_bps {
            if bp.is_hole() {
                let hole_len = bp.lsize as u64;
                if hole_len > 0 {
                    extents.push(Extent::sparse(hole_len));
                    total_logical = total_logical.saturating_add(hole_len);
                    if is_compressed
                        && decompressed_buf.len().saturating_add(bp.lsize) <= MAX_ZFS_BLOCK_BYTES
                    {
                        decompressed_buf.resize(decompressed_buf.len() + bp.lsize, 0);
                    }
                }
                continue;
            }
            if is_compressed {
                if let Ok(decoded) = read_zfs_blkptr_data(reader, bp) {
                    total_logical = total_logical.saturating_add(decoded.len() as u64);
                    if decompressed_buf.len().saturating_add(decoded.len()) <= MAX_ZFS_BLOCK_BYTES {
                        decompressed_buf.extend_from_slice(&decoded);
                    }
                }
            } else {
                let dva = bp.dvas[0];
                if dva.asize_bytes > 0 {
                    let len = bp.lsize as u64;
                    extents.push(Extent {
                        offset: dva.phys_offset_bytes,
                        length: len,
                    });
                    total_logical = total_logical.saturating_add(len);
                }
            }
        }

        let size_bytes = bonus_size.filter(|&s| s > 0).unwrap_or_else(|| {
            let max_est =
                (dn.dn_maxblkid.saturating_add(1)).saturating_mul(dn.dn_datablksz.max(512) as u64);
            if total_logical > 0 {
                total_logical.min(max_est)
            } else {
                0
            }
        });
        if size_bytes == 0 && extents.is_empty() && decompressed_buf.is_empty() {
            continue;
        }

        if is_compressed && decompressed_buf.len() > size_bytes as usize {
            decompressed_buf.truncate(size_bytes as usize);
        }
        clamp_extents(&mut extents, size_bytes);

        let (parent_opt, orig_name) = match child_parents.get(&obj_id) {
            Some((p, n)) => (Some(*p), n.clone()),
            None => (bonus_parent, format!("zfs_txg{txg}_obj{obj_id}.bin")),
        };
        let safe_leaf = portable_name(&orig_name);
        let (category, ext) = classify_filename(&safe_leaf);

        let virtual_path = match parent_opt {
            Some(p) if p == root_obj => Some(format!("<Deleted Root>/{safe_leaf}")),
            Some(p) => match dir_paths.get(&p) {
                Some(parent_path) => Some(format!("{parent_path}/{safe_leaf}")),
                None => Some(format!("[Orphaned Files]/{safe_leaf}")),
            },
            None => Some(format!("[Orphaned Files]/{safe_leaf}")),
        };

        let first_offset = extents.iter().find(|e| !e.is_sparse()).map_or_else(
            || leaf_bps.first().map_or(0, |b| b.dvas[0].phys_offset_bytes),
            |e| e.offset,
        );
        let id = *next_candidate_id;
        *next_candidate_id += 1;

        let kind = if is_historical {
            format!("ZFS Historical File (txg {txg})")
        } else if is_compressed {
            "ZFS Compressed Metadata File".to_string()
        } else {
            "ZFS Metadata File".to_string()
        };

        candidates.push(RecoveryCandidate {
            id,
            tier: RecoveryTier::FilesystemMetadata,
            kind,
            category,
            extension: if ext.is_empty() {
                "bin".to_string()
            } else {
                ext
            },
            original_name: Some(orig_name),
            virtual_path,
            offset: first_offset,
            extents,
            size_bytes,
            validation: ValidationLevel::Heuristic,
            recoverability: if is_compressed && !decompressed_buf.is_empty() {
                Recoverability::High
            } else {
                Recoverability::Unverified
            },
            timestamps,
            resident_data: if is_compressed && !decompressed_buf.is_empty() {
                Some(decompressed_buf)
            } else {
                None
            },
        });
    }
}

fn clamp_extents(extents: &mut Vec<Extent>, mut remaining: u64) {
    let mut kept = Vec::with_capacity(extents.len());
    for mut ext in extents.drain(..) {
        if remaining == 0 {
            break;
        }
        if ext.length > remaining {
            ext.length = remaining;
        }
        remaining = remaining.saturating_sub(ext.length);
        kept.push(ext);
    }
    *extents = kept;
}

/// Scans a raw ZFS vdev / RAID-Z virtual reader strictly read-only, walking the active uberblock
/// (highest `txg`) plus up to 3 historical uberblocks for deleted/previous-txg file recovery.
pub fn scan_zfs(
    reader: &dyn ReadAt,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    scan_zfs_at_txg(reader, None, next_candidate_id, cancel)
}

/// Scans a raw ZFS vdev / RAID-Z virtual reader at a specific `target_txg` (or active + historical
/// uberblocks when `target_txg` is `None`).
pub fn scan_zfs_at_txg(
    reader: &dyn ReadAt,
    target_txg: Option<u64>,
    next_candidate_id: &mut u64,
    cancel: &CancellationToken,
) -> Result<FsMetadataScan, RecoveryError> {
    let uberblocks = list_zfs_uberblocks(reader)?;
    if uberblocks.is_empty() {
        return Err(RecoveryError::InvalidFormat(
            "no valid ZFS uberblocks (0x00bab10c) found in vdev labels".to_string(),
        ));
    }

    let mut warnings = Vec::new();
    let label_info = parse_zfs_vdev_label_nvlist(reader).unwrap_or_default();
    if let Some(pool) = &label_info.pool_name {
        warnings.push(format!("Detected ZFS pool '{pool}' (read-only raw walk)."));
    }

    // Deduplicate uberblocks by txg (keeping highest-priority label copy per txg).
    let mut unique_ubs: Vec<ZfsUberblock> = Vec::new();
    let mut seen_txgs = HashSet::new();
    for ub in uberblocks {
        if seen_txgs.insert(ub.txg) {
            unique_ubs.push(ub);
        }
    }

    let selected_ubs: Vec<ZfsUberblock> = if let Some(txg) = target_txg {
        match select_zfs_uberblock(&unique_ubs, Some(txg)) {
            Some(u) => vec![u],
            None => {
                return Err(RecoveryError::NotFound(format!(
                    "ZFS uberblock for txg {txg} not found in vdev labels"
                )));
            }
        }
    } else {
        unique_ubs.into_iter().take(MAX_HISTORICAL_TXGS).collect()
    };

    let mut dir_nodes = Vec::new();
    let mut candidates = Vec::new();
    let mut seen_file_keys = HashSet::new();

    for (idx, ub) in selected_ubs.iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        let is_historical = idx > 0;
        let le = ub.little_endian;

        // Read MOS object set from rootbp.
        let mos_dnodes = read_objset_dnodes(reader, &ub.rootbp, le, cancel);

        // If the MOS directly contains ZPL files/directories (compact single-objset pool layout),
        // walk it directly; also discover child DSL dataset objsets inside MOS!
        let has_direct_zpl = mos_dnodes.values().any(|d| {
            matches!(
                d.dn_type,
                DMU_OBJTYPE_PLAIN_FILE_CONTENTS | DMU_OBJTYPE_DIRECTORY_CONTENTS
            )
        });
        if has_direct_zpl {
            walk_dataset_objset(
                reader,
                &ub.rootbp,
                le,
                ub.txg,
                is_historical,
                &mut seen_file_keys,
                next_candidate_id,
                &mut dir_nodes,
                &mut candidates,
                cancel,
            );
        }

        // Walk DSL dataset dnodes (`DMU_OBJTYPE_DSL_DATASET`, bonus contains `dsl_dataset_phys_t` with
        // `ds_bp` blkptr at offset 128) and standalone `DMU_OBJTYPE_OBJSET` / `DMU_OBJTYPE_DSL_DIR` pointers.
        let mut ds_ids: Vec<u64> = mos_dnodes.keys().copied().collect();
        ds_ids.sort_unstable();
        for ds_id in ds_ids {
            if cancel.is_cancelled() {
                break;
            }
            let Some(dn) = mos_dnodes.get(&ds_id) else {
                continue;
            };
            if dn.dn_type == DMU_OBJTYPE_DSL_DATASET && dn.bonus.len() >= 256 {
                if let Some(ds_bp) = parse_blkptr(&dn.bonus[128..256], le)
                    && !ds_bp.is_hole()
                {
                    walk_dataset_objset(
                        reader,
                        &ds_bp,
                        le,
                        ub.txg,
                        is_historical,
                        &mut seen_file_keys,
                        next_candidate_id,
                        &mut dir_nodes,
                        &mut candidates,
                        cancel,
                    );
                }
            } else if matches!(
                dn.dn_type,
                DMU_OBJTYPE_OBJSET | DMU_OBJTYPE_DSL_DIR | DMU_OBJTYPE_DNODE
            ) {
                for bp in &dn.blkptrs {
                    if bp.obj_type == DMU_OBJTYPE_OBJSET && !bp.is_hole() {
                        walk_dataset_objset(
                            reader,
                            bp,
                            le,
                            ub.txg,
                            is_historical,
                            &mut seen_file_keys,
                            next_candidate_id,
                            &mut dir_nodes,
                            &mut candidates,
                            cancel,
                        );
                    }
                }
            }
        }
    }

    Ok(FsMetadataScan {
        filesystem: FilesystemKind::Zfs,
        free_map: None,
        candidates,
        dir_nodes,
        warnings,
    })
}
