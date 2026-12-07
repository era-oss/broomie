//! Pure-Rust compact `BNSRLB01` Bloom filter for skipping NSRL known-good OS/vendor files
//! during data recovery.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use broomie_platform::{Sha256, sha256_bytes};

use crate::io_engine::ReadAt;
use crate::model::{NsrlFilterReport, RecoveryCandidate, RecoveryError};

/// Binary file magic header for Broomie NSRL Bloom filters (`BNSRLB01`).
pub const NSRL_BLOOM_MAGIC: &[u8; 8] = b"BNSRLB01";
/// Binary header length in bytes.
pub const NSRL_BLOOM_HEADER_LEN: usize = 32;
/// Safety cap on bit array allocation (512 MiB = 4,294,967,296 bits).
const MAX_BLOOM_BITS: u64 = 4_294_967_296;
/// Safety cap on hash function count `k`.
const MAX_BLOOM_HASHES: u32 = 64;

/// Compact pure-Rust Bloom filter storing SHA-256 digests (`BNSRLB01` binary format).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsrlBloomFilter {
    bit_count: u64,
    num_hashes: u32,
    entry_count: u64,
    bits: Vec<u8>,
}

impl NsrlBloomFilter {
    /// Allocates a new Bloom filter sized for `expected_items` at target `false_positive_rate`.
    #[must_use]
    pub fn new_for_capacity(expected_items: usize, false_positive_rate: f64) -> Self {
        let n = (expected_items.max(1)) as f64;
        let p = if false_positive_rate.is_finite() {
            false_positive_rate.clamp(1e-9, 0.5)
        } else {
            0.001
        };

        let ln2 = std::f64::consts::LN_2;
        let raw_bits = (-(n * p.ln()) / (ln2 * ln2)).ceil();
        let bit_count = if raw_bits.is_finite() && raw_bits >= 64.0 {
            (raw_bits as u64).clamp(64, MAX_BLOOM_BITS)
        } else {
            64
        };
        let raw_k = ((bit_count as f64 / n) * ln2).round();
        let num_hashes = if raw_k.is_finite() && raw_k >= 1.0 {
            (raw_k as u32).clamp(1, 32)
        } else {
            1
        };
        let byte_len = usize::try_from(bit_count.div_ceil(8)).unwrap_or(8);

        Self {
            bit_count,
            num_hashes,
            entry_count: 0,
            bits: vec![0u8; byte_len],
        }
    }

    /// Number of bits in the Bloom filter array.
    #[must_use]
    pub const fn bit_count(&self) -> u64 {
        self.bit_count
    }

    /// Number of double-hashing probe functions `k`.
    #[must_use]
    pub const fn num_hashes(&self) -> u32 {
        self.num_hashes
    }

    /// Number of SHA-256 entries inserted into this Bloom filter.
    #[must_use]
    pub const fn entry_count(&self) -> u64 {
        self.entry_count
    }

    /// Inserts a raw 32-byte SHA-256 digest into the Bloom filter.
    pub fn insert_sha256_bytes(&mut self, digest: &[u8; 32]) {
        let (h1, h2) = double_hash_pair(digest);
        for i in 0..self.num_hashes {
            let bit_idx = h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % self.bit_count;
            let byte_idx = (bit_idx / 8) as usize;
            let bit_mask = 1u8 << (bit_idx % 8);
            if let Some(slot) = self.bits.get_mut(byte_idx) {
                *slot |= bit_mask;
            }
        }
        self.entry_count = self.entry_count.saturating_add(1);
    }

    /// Parses a 64-character hexadecimal SHA-256 digest and inserts it into the Bloom filter.
    pub fn insert_sha256_hex(&mut self, hex: &str) -> Result<(), RecoveryError> {
        let digest = parse_sha256_hex(hex)?;
        self.insert_sha256_bytes(&digest);
        Ok(())
    }

    /// Returns `true` if `digest` may be present in the Bloom filter (`false` guarantees absence).
    #[must_use]
    pub fn contains_sha256_bytes(&self, digest: &[u8; 32]) -> bool {
        if self.bit_count == 0 || self.bits.is_empty() {
            return false;
        }
        let (h1, h2) = double_hash_pair(digest);
        for i in 0..self.num_hashes {
            let bit_idx = h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % self.bit_count;
            let byte_idx = (bit_idx / 8) as usize;
            let bit_mask = 1u8 << (bit_idx % 8);
            if self.bits.get(byte_idx).is_none_or(|&b| (b & bit_mask) == 0) {
                return false;
            }
        }
        true
    }

    /// Computes SHA-256 of `data` via `broomie_platform::sha256_bytes` and probes the Bloom filter.
    #[must_use]
    pub fn contains_payload(&self, data: &[u8]) -> bool {
        let digest = sha256_bytes(data);
        self.contains_sha256_bytes(&digest)
    }

    /// Serializes the Bloom filter into the `BNSRLB01` binary format.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NSRL_BLOOM_HEADER_LEN + self.bits.len());
        out.extend_from_slice(NSRL_BLOOM_MAGIC);
        out.extend_from_slice(&self.bit_count.to_le_bytes());
        out.extend_from_slice(&self.num_hashes.to_le_bytes());
        out.extend_from_slice(&self.entry_count.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved
        out.extend_from_slice(&self.bits);
        out
    }

    /// Deserializes and validates a `BNSRLB01` Bloom filter byte buffer.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecoveryError> {
        if bytes.len() < NSRL_BLOOM_HEADER_LEN {
            return Err(RecoveryError::InvalidFormat(format!(
                "NSRL Bloom filter truncated ({} < {NSRL_BLOOM_HEADER_LEN} bytes)",
                bytes.len()
            )));
        }
        if &bytes[0..8] != NSRL_BLOOM_MAGIC {
            return Err(RecoveryError::InvalidFormat(
                "invalid NSRL Bloom filter magic (expected BNSRLB01)".to_string(),
            ));
        }

        let bit_count = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let num_hashes = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let entry_count = u64::from_le_bytes([
            bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27],
        ]);

        if bit_count == 0 || bit_count > MAX_BLOOM_BITS {
            return Err(RecoveryError::InvalidFormat(format!(
                "NSRL Bloom bit_count {bit_count} out of valid bounds (1..={MAX_BLOOM_BITS})"
            )));
        }
        if num_hashes == 0 || num_hashes > MAX_BLOOM_HASHES {
            return Err(RecoveryError::InvalidFormat(format!(
                "NSRL Bloom num_hashes {num_hashes} out of valid bounds (1..={MAX_BLOOM_HASHES})"
            )));
        }

        let expected_bit_bytes = usize::try_from(bit_count.div_ceil(8)).map_err(|_| {
            RecoveryError::InvalidFormat("NSRL Bloom bit array size overflows usize".into())
        })?;
        let expected_total = NSRL_BLOOM_HEADER_LEN
            .checked_add(expected_bit_bytes)
            .ok_or_else(|| {
                RecoveryError::InvalidFormat("NSRL Bloom total size overflows usize".into())
            })?;

        if bytes.len() != expected_total {
            return Err(RecoveryError::InvalidFormat(format!(
                "NSRL Bloom length mismatch: got {} bytes, expected {expected_total}",
                bytes.len()
            )));
        }

        Ok(Self {
            bit_count,
            num_hashes,
            entry_count,
            bits: bytes[NSRL_BLOOM_HEADER_LEN..].to_vec(),
        })
    }

    /// Loads and validates a `BNSRLB01` Bloom filter from a regular non-symlink file.
    pub fn load_from_path(path: &Path) -> Result<Self, RecoveryError> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(RecoveryError::UnsafeTargetPath {
                path: path.to_path_buf(),
                reason: "NSRL Bloom filter path must be a regular non-symlink file".to_string(),
            });
        }
        let max_file_bytes = (MAX_BLOOM_BITS / 8) + NSRL_BLOOM_HEADER_LEN as u64;
        if meta.len() > max_file_bytes {
            return Err(RecoveryError::InvalidFormat(format!(
                "NSRL Bloom file exceeds maximum allowed size ({} > {max_file_bytes} bytes)",
                meta.len()
            )));
        }
        let mut file = File::open(path)?;
        let mut buf = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut buf)?;
        Self::from_bytes(&buf)
    }
}

fn double_hash_pair(digest: &[u8; 32]) -> (u64, u64) {
    let h1 = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let h2 = u64::from_le_bytes([
        digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
        digest[15],
    ]) | 1;
    (h1, h2)
}

fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], RecoveryError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(RecoveryError::InvalidFormat(format!(
            "expected 64-char hex SHA-256 digest, got {} chars",
            trimmed.len()
        )));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, RecoveryError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(RecoveryError::InvalidFormat(format!(
            "invalid hex character '{}'",
            b as char
        ))),
    }
}

fn hash_candidate_payload(reader: &dyn ReadAt, cand: &RecoveryCandidate) -> Option<[u8; 32]> {
    if let Some(ref inline) = cand.resident_data {
        let mut hasher = Sha256::new();
        hasher.update(inline);
        return Some(hasher.finalize_bytes());
    }
    if cand.extents.is_empty() || cand.size_bytes == 0 {
        return None;
    }

    let mut hasher = Sha256::new();
    let mut rem = cand.size_bytes;
    let mut buf = [0u8; 64 * 1024];

    for ext in &cand.extents {
        if rem == 0 {
            break;
        }
        let take_ext = ext.length.min(rem);
        if take_ext == 0 {
            continue;
        }
        if ext.is_sparse() {
            let mut zrem = take_ext;
            let zeros = [0u8; 64 * 1024];
            while zrem > 0 {
                let step = usize::try_from(zrem.min(zeros.len() as u64)).unwrap_or(zeros.len());
                hasher.update(&zeros[..step]);
                zrem -= step as u64;
                rem -= step as u64;
            }
            continue;
        }
        let mut off = ext.offset;
        let mut erem = take_ext;
        while erem > 0 {
            let step = usize::try_from(erem.min(buf.len() as u64)).unwrap_or(buf.len());
            let got = reader.read_exact_or_eof(off, &mut buf[..step]).ok()?;
            if got == 0 {
                return None;
            }
            hasher.update(&buf[..got]);
            off = off.saturating_add(got as u64);
            erem -= got as u64;
            rem -= got as u64;
            if got < step && erem > 0 {
                return None;
            }
        }
    }

    if rem > 0 {
        return None;
    }
    Some(hasher.finalize_bytes())
}

/// Filters `candidates` against `bloom`, suppressing known-good OS/vendor matches while
/// retaining unknown/user files and any candidate larger than `max_hash_bytes`.
#[must_use]
pub fn filter_known_good_candidates(
    reader: &dyn ReadAt,
    candidates: Vec<RecoveryCandidate>,
    bloom: &NsrlBloomFilter,
    max_hash_bytes: u64,
) -> (Vec<RecoveryCandidate>, NsrlFilterReport) {
    let total_candidates = candidates.len();
    let mut retained = Vec::with_capacity(total_candidates);
    let mut skipped_known_good = 0usize;
    let mut bytes_hashed = 0u64;
    let mut skipped_oversize = 0usize;

    for cand in candidates {
        if cand.size_bytes > max_hash_bytes {
            skipped_oversize += 1;
            retained.push(cand);
            continue;
        }

        if let Some(digest) = hash_candidate_payload(reader, &cand) {
            let hashed_len = cand
                .resident_data
                .as_ref()
                .map_or(cand.size_bytes, |d| d.len() as u64);
            bytes_hashed = bytes_hashed.saturating_add(hashed_len);
            if bloom.contains_sha256_bytes(&digest) {
                skipped_known_good += 1;
                continue;
            }
        }
        retained.push(cand);
    }

    let report = NsrlFilterReport {
        total_candidates,
        skipped_known_good,
        retained_candidates: retained.len(),
        bytes_hashed,
        skipped_oversize,
    };
    (retained, report)
}
