//! Pure-Rust strictly read-only in-RAM volume decryption for **LUKS1**, **LUKS2**, **VeraCrypt**,
//! **BitLocker** (including **Elephant Diffuser**), **APFS FileVault**, and **Apple CoreStorage**
//! containers.
//!
//! # Security & Safety Invariants
//! - **Zero disk writes:** Operates exclusively over `Arc<dyn ReadAt>` (`O_RDONLY` / in-memory).
//! - **Zero disk key persistence:** Passphrases, recovery keys, KEKs, VMKs, FVEKs, and working
//!   buffers reside exclusively in `zeroize::Zeroizing` buffers and are explicitly zeroized on drop.
//! - **Adversarial DoS bounds:** Enforces strict upper bounds on Argon2id memory (`<= 1 GiB`),
//!   parallelism (`<= 16`), iterations (`<= 64`), PBKDF2 iterations (`<= 10_000_000`), and LUKS
//!   AFsplitter stripes (`1..=16_384`), rejecting out-of-bounds headers with
//!   [`RecoveryError::InvalidFormat`].

use std::ops::Range;
use std::sync::Arc;

use broomie_platform::{Sha256, sha256_bytes};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::io_engine::ReadAt;
use crate::model::{EncryptedContainerKind, RecoveryError, UnlockCredential, UnlockVolumeInfo};

/// Maximum Argon2id memory parameter in KiB (`1 GiB`).
pub const MAX_ARGON2_MEMORY_KIB: u64 = 1_048_576;
/// Maximum Argon2id parallelism / lanes (`16`).
pub const MAX_ARGON2_PARALLEL: u32 = 16;
/// Maximum Argon2id time-cost iterations (`64`).
pub const MAX_ARGON2_ITERATIONS: u32 = 64;
/// Maximum PBKDF2-HMAC-SHA256 iterations (`10_000_000`).
pub const MAX_PBKDF2_ITERATIONS: u64 = 10_000_000;
/// Maximum LUKS anti-forensic splitter stripes (`16_384`).
pub const MAX_AF_STRIPES: usize = 16_384;

const BITLOCKER_STRETCH_ITERATIONS: u64 = 1_048_576;
const MAX_LUKS2_HEADER_BYTES: u64 = 4 * 1024 * 1024;
const MAX_KEYSLOT_AREA_BYTES: u64 = 16 * 1024 * 1024;

/// Extended container format classification for in-RAM read-only unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendedContainerKind {
    /// Linux LUKS1 container (`LUKS\xba\xbe` v1).
    Luks1,
    /// Linux LUKS2 container (`LUKS\xba\xbe` v2).
    Luks2,
    /// VeraCrypt encrypted volume (512-byte encrypted header).
    VeraCrypt,
    /// Microsoft BitLocker volume (`-FVE-FS-`, including legacy Elephant Diffuser).
    BitLocker,
    /// Apple APFS FileVault (`NXSB` encrypted volume).
    FileVault,
    /// Apple CoreStorage (`CS` LVG/LVF encrypted volume).
    CoreStorage,
}

#[derive(Clone, Copy)]
enum VolumeCipherMode {
    AesXts { iv_tweak: u64 },
    AesCbcPlain64 { iv_tweak: u64 },
    AesCbcEssivSha256 { iv_tweak: u64, essiv_key: [u8; 32] },
    AesCbcBitlocker,
    AesCbcBitlockerElephant { diffuser_key: [u8; 32] },
}

/// Strictly read-only random-access reader decrypting sectors on demand in RAM from an underlying
/// encrypted container (`LUKS1`, `LUKS2`, `VeraCrypt`, `BitLocker`, `FileVault`, or `CoreStorage`)
/// with zero disk persistence.
pub struct UnlockedVolumeReadAt {
    inner: Arc<dyn ReadAt>,
    data_offset: u64,
    info: UnlockVolumeInfo,
    extended_kind: ExtendedContainerKind,
    cipher_mode: VolumeCipherMode,
    volume_key: Zeroizing<Vec<u8>>,
    /// Optional plaintext boot-sector / header overlay (e.g. BitLocker `VOLUME_HEADER_BLOCK` at
    /// offset `0`, or APFS FileVault unencrypted `NXSB`/keylocker blocks).
    plaintext_ranges: Vec<Range<u64>>,
    relocated_header: Option<(u64, Vec<u8>)>,
}

impl std::fmt::Debug for UnlockedVolumeReadAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVolumeReadAt")
            .field("info", &self.info)
            .field("data_offset", &self.data_offset)
            .field("volume_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for UnlockedVolumeReadAt {
    fn drop(&mut self) {
        self.volume_key.zeroize();
        match &mut self.cipher_mode {
            VolumeCipherMode::AesCbcEssivSha256 { essiv_key, .. } => essiv_key.zeroize(),
            VolumeCipherMode::AesCbcBitlockerElephant { diffuser_key } => diffuser_key.zeroize(),
            _ => {}
        }
    }
}

impl UnlockedVolumeReadAt {
    /// Returns metadata describing the unlocked volume.
    #[must_use]
    pub fn info(&self) -> &UnlockVolumeInfo {
        &self.info
    }

    /// Returns the exact extended container format that was unlocked.
    #[must_use]
    pub const fn extended_kind(&self) -> ExtendedContainerKind {
        self.extended_kind
    }

    fn decrypt_sector(&self, sector_idx: u64, sector_buf: &mut [u8]) -> std::io::Result<()> {
        match &self.cipher_mode {
            VolumeCipherMode::AesXts { iv_tweak } => {
                let tweak = sector_idx.wrapping_add(*iv_tweak);
                aes_xts_decrypt_sector(&self.volume_key, tweak, sector_buf).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })
            }
            VolumeCipherMode::AesCbcPlain64 { iv_tweak } => {
                let mut iv = [0u8; 16];
                iv[..8].copy_from_slice(&sector_idx.wrapping_add(*iv_tweak).to_le_bytes());
                aes_cbc_decrypt_in_place(&self.volume_key, &iv, sector_buf).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })
            }
            VolumeCipherMode::AesCbcEssivSha256 {
                iv_tweak,
                essiv_key,
            } => {
                let mut iv = [0u8; 16];
                iv[..8].copy_from_slice(&sector_idx.wrapping_add(*iv_tweak).to_le_bytes());
                let essiv_aes = AesKey::new(essiv_key).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
                essiv_aes.encrypt_block(&mut iv);
                aes_cbc_decrypt_in_place(&self.volume_key, &iv, sector_buf).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })
            }
            VolumeCipherMode::AesCbcBitlocker => {
                let byte_off = sector_idx.saturating_mul(u64::from(self.info.sector_size));
                let mut iv = [0u8; 16];
                iv[..8].copy_from_slice(&byte_off.to_le_bytes());
                let fvek_aes = AesKey::new(&self.volume_key).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
                fvek_aes.encrypt_block(&mut iv);
                aes_cbc_decrypt_in_place(&self.volume_key, &iv, sector_buf).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })
            }
            VolumeCipherMode::AesCbcBitlockerElephant { diffuser_key } => {
                let byte_off = sector_idx.saturating_mul(u64::from(self.info.sector_size));
                let mut iv = [0u8; 16];
                iv[..8].copy_from_slice(&byte_off.to_le_bytes());
                let fvek_aes = AesKey::new(&self.volume_key).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
                fvek_aes.encrypt_block(&mut iv);
                aes_cbc_decrypt_in_place(&self.volume_key, &iv, sector_buf).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
                elephant_diffuser_decrypt_sector(diffuser_key, byte_off, sector_buf).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })
            }
        }
    }
}

impl ReadAt for UnlockedVolumeReadAt {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || offset >= self.info.volume_size_bytes {
            return Ok(0);
        }
        let max_len = (self.info.volume_size_bytes - offset) as usize;
        let to_read = buf.len().min(max_len);
        let sec = u64::from(self.info.sector_size.max(512));
        let sec_usize = sec as usize;

        let start_sector = offset / sec;
        let end_sector = (offset + to_read as u64 - 1) / sec;
        let mut scratch = Zeroizing::new(vec![0u8; sec_usize]);
        let mut written = 0usize;

        for s in start_sector..=end_sector {
            let sec_vol_start = s.saturating_mul(sec);
            let sec_phys_start = self.data_offset.saturating_add(sec_vol_start);
            scratch.fill(0);
            let got = self.inner.read_exact_or_eof(sec_phys_start, &mut scratch)?;
            if got == 0 {
                break;
            }
            let is_plaintext = self
                .plaintext_ranges
                .iter()
                .any(|r| sec_vol_start >= r.start && sec_vol_start < r.end);
            if !is_plaintext && got == sec_usize {
                self.decrypt_sector(s, &mut scratch)?;
            }

            // Apply BitLocker relocated boot header overlay if this sector overlaps it.
            if let Some((rel_off, ref rel_bytes)) = self.relocated_header {
                let rel_end = rel_off.saturating_add(rel_bytes.len() as u64);
                let sec_end = sec_vol_start.saturating_add(got as u64);
                let ov_start = sec_vol_start.max(rel_off);
                let ov_end = sec_end.min(rel_end);
                if ov_end > ov_start {
                    let dst_off = (ov_start - sec_vol_start) as usize;
                    let src_off = (ov_start - rel_off) as usize;
                    let cnt = (ov_end - ov_start) as usize;
                    scratch[dst_off..dst_off + cnt]
                        .copy_from_slice(&rel_bytes[src_off..src_off + cnt]);
                }
            }

            let copy_start = offset.max(sec_vol_start);
            let copy_end = (offset + to_read as u64).min(sec_vol_start + got as u64);
            if copy_end <= copy_start {
                break;
            }
            let src_off = (copy_start - sec_vol_start) as usize;
            let count = (copy_end - copy_start) as usize;
            buf[written..written + count].copy_from_slice(&scratch[src_off..src_off + count]);
            written += count;
            if got < sec_usize {
                break;
            }
        }

        Ok(written)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.info.volume_size_bytes)
    }
}

/// Unlocks an encrypted **LUKS1**, **LUKS2**, **BitLocker** (including Elephant Diffuser),
/// **APFS FileVault**, or **Apple CoreStorage** container strictly read-only in RAM and returns an
/// [`UnlockedVolumeReadAt`] composable with [`crate::scan_source_reader`].
pub fn unlock_encrypted_source_in_ram(
    reader: Arc<dyn ReadAt>,
    cred: &UnlockCredential,
) -> Result<UnlockedVolumeReadAt, RecoveryError> {
    let mut head = [0u8; 8192];
    let n = reader.read_exact_or_eof(0, &mut head)?;
    let head = &head[..n];

    if head.len() >= 8 && &head[0..6] == b"LUKS\xba\xbe" {
        let ver = u16::from_be_bytes([head[6], head[7]]);
        return match ver {
            1 => unlock_luks1_in_ram(reader, cred),
            2 => unlock_luks2(reader, cred),
            _ => Err(RecoveryError::UnsupportedFilesystem(format!(
                "LUKS version {ver} is unsupported; only LUKS1 and LUKS2 are supported for in-RAM unlock"
            ))),
        };
    }

    if head.len() >= 11 && &head[3..11] == b"-FVE-FS-" {
        return unlock_bitlocker(reader, cred);
    }

    if head.len() >= 0x520 && &head[32..36] == b"NXSB" {
        return unlock_filevault_apfs(reader, cred);
    }

    if head.len() >= 0x60 && &head[0x58..0x5A] == b"CS" {
        return unlock_corestorage_in_ram(reader, cred);
    }

    Err(RecoveryError::InvalidFormat(
        "unrecognized encrypted volume header (expected LUKS1/LUKS2, BitLocker -FVE-FS-, APFS FileVault NXSB, or Apple CoreStorage CS)"
            .to_string(),
    ))
}

/// Unlocks any supported encrypted container including headerless **VeraCrypt** volumes (when
/// `kind_hint` is `Some(ExtendedContainerKind::VeraCrypt)`).
pub fn unlock_extended_container_in_ram(
    reader: Arc<dyn ReadAt>,
    cred: &UnlockCredential,
    kind_hint: Option<ExtendedContainerKind>,
    veracrypt_opts: VeraCryptUnlockOptions,
) -> Result<UnlockedVolumeReadAt, RecoveryError> {
    match kind_hint {
        Some(ExtendedContainerKind::Luks1) => unlock_luks1_in_ram(reader, cred),
        Some(ExtendedContainerKind::Luks2) => unlock_luks2(reader, cred),
        Some(ExtendedContainerKind::VeraCrypt) => {
            unlock_veracrypt_in_ram(reader, cred, veracrypt_opts)
        }
        Some(ExtendedContainerKind::BitLocker) => unlock_bitlocker(reader, cred),
        Some(ExtendedContainerKind::FileVault) => unlock_filevault_apfs(reader, cred),
        Some(ExtendedContainerKind::CoreStorage) => unlock_corestorage_in_ram(reader, cred),
        None => unlock_encrypted_source_in_ram(reader, cred),
    }
}

// ---------------------------------------------------------------------------
// 1. LUKS2 Unlocker
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Luks2Metadata {
    keyslots: std::collections::BTreeMap<String, Luks2Keyslot>,
    segments: std::collections::BTreeMap<String, Luks2Segment>,
    digests: std::collections::BTreeMap<String, Luks2Digest>,
}

#[derive(Debug, Deserialize)]
struct Luks2Keyslot {
    #[serde(rename = "type")]
    slot_type: String,
    #[serde(default)]
    key_size: Option<usize>,
    #[serde(default)]
    area: Option<Luks2Area>,
    #[serde(default)]
    kdf: Option<Luks2Kdf>,
    #[serde(default)]
    af: Option<Luks2Af>,
}

#[derive(Debug, Deserialize)]
struct Luks2Area {
    #[serde(rename = "type")]
    area_type: String,
    #[serde(deserialize_with = "de_u64_flex")]
    offset: u64,
    #[serde(deserialize_with = "de_u64_flex")]
    size: u64,
    #[serde(default)]
    encryption: Option<String>,
    #[serde(default)]
    key_size: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct Luks2Kdf {
    #[serde(rename = "type")]
    kdf_type: String,
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    iterations: Option<u64>,
    #[serde(default)]
    time: Option<u32>,
    #[serde(default)]
    memory: Option<u64>,
    #[serde(default)]
    cpus: Option<u32>,
    salt: String,
}

#[derive(Debug, Deserialize)]
struct Luks2Af {
    #[serde(rename = "type")]
    af_type: String,
    stripes: usize,
    #[serde(default)]
    hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Luks2Segment {
    #[serde(rename = "type")]
    seg_type: String,
    #[serde(deserialize_with = "de_u64_flex")]
    offset: u64,
    size: serde_json::Value,
    #[serde(default, deserialize_with = "de_u64_flex_opt")]
    iv_tweak: Option<u64>,
    encryption: String,
    sector_size: u32,
}

#[derive(Debug, Deserialize)]
struct Luks2Digest {
    #[serde(rename = "type")]
    digest_type: String,
    keyslots: Vec<String>,
    #[serde(default)]
    segments: Vec<String>,
    #[serde(default)]
    hash: Option<String>,
    iterations: u64,
    salt: String,
    digest: String,
}

fn de_u64_flex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let val = serde_json::Value::deserialize(d)?;
    match val {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| serde::de::Error::custom("expected unsigned integer")),
        serde_json::Value::String(s) => s.parse::<u64>().map_err(serde::de::Error::custom),
        _ => Err(serde::de::Error::custom("expected u64 or numeric string")),
    }
}

fn de_u64_flex_opt<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let val = Option::<serde_json::Value>::deserialize(d)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom("expected unsigned integer")),
        Some(serde_json::Value::String(s)) => {
            s.parse::<u64>().map(Some).map_err(serde::de::Error::custom)
        }
        _ => Err(serde::de::Error::custom("expected u64 or numeric string")),
    }
}

fn unlock_luks2(
    reader: Arc<dyn ReadAt>,
    cred: &UnlockCredential,
) -> Result<UnlockedVolumeReadAt, RecoveryError> {
    let total_len = reader.len()?;
    let mut bin_hdr = [0u8; 4096];
    if reader.read_exact_or_eof(0, &mut bin_hdr)? < 512 {
        return Err(RecoveryError::InvalidFormat(
            "truncated LUKS2 binary header".to_string(),
        ));
    }
    let hdr_size = u64::from_be_bytes(arr8(&bin_hdr, 8));
    if !(8192..=MAX_LUKS2_HEADER_BYTES).contains(&hdr_size) || hdr_size > total_len {
        return Err(RecoveryError::InvalidFormat(format!(
            "invalid LUKS2 hdr_size {hdr_size}"
        )));
    }

    let label = cstr_lossy(&bin_hdr[24..72]);
    let uuid = cstr_lossy(&bin_hdr[168..208]);

    let json_area_len = (hdr_size - 4096) as usize;
    let mut json_buf = vec![0u8; json_area_len];
    let got = reader.read_exact_or_eof(4096, &mut json_buf)?;
    let json_slice = &json_buf[..got];
    let json_trimmed = json_slice.split(|&b| b == 0).next().unwrap_or(json_slice);
    let meta: Luks2Metadata = serde_json::from_slice(json_trimmed)?;

    let passphrase = credential_bytes(cred);

    let mut saw_unsupported_kdf = false;
    let mut tried_supported_slot = false;

    // Validate DoS bounds across all LUKS2 keyslots & digests before executing KDFs.
    for slot in meta.keyslots.values() {
        if slot.slot_type != "luks2" {
            continue;
        }
        let (Some(slot_key_size), Some(area), Some(kdf), Some(af)) = (
            slot.key_size,
            slot.area.as_ref(),
            slot.kdf.as_ref(),
            slot.af.as_ref(),
        ) else {
            continue;
        };
        let area_key_size = area.key_size.unwrap_or(slot_key_size);
        if !matches!(area_key_size, 16 | 32 | 64) {
            return Err(RecoveryError::InvalidFormat(format!(
                "LUKS2 keyslot area.key_size {area_key_size} must be 16, 32, or 64 bytes"
            )));
        }
        if slot_key_size == 0 || slot_key_size > 64 {
            return Err(RecoveryError::InvalidFormat(format!(
                "LUKS2 keyslot key_size {slot_key_size} outside safe range 1..=64"
            )));
        }
        if af.stripes == 0 || af.stripes > MAX_AF_STRIPES {
            return Err(RecoveryError::InvalidFormat(format!(
                "LUKS2 AF stripes {} outside safe range 1..={MAX_AF_STRIPES}",
                af.stripes
            )));
        }
        match kdf.kdf_type.as_str() {
            "pbkdf2" => {
                if kdf.hash.as_deref().unwrap_or("sha256") != "sha256" {
                    saw_unsupported_kdf = true;
                    continue;
                }
                let iters = kdf.iterations.unwrap_or(0);
                if iters == 0 || iters > MAX_PBKDF2_ITERATIONS {
                    return Err(RecoveryError::InvalidFormat(format!(
                        "LUKS2 PBKDF2 iterations {iters} outside safe range 1..={MAX_PBKDF2_ITERATIONS}"
                    )));
                }
            }
            "argon2id" => {
                let mem = kdf.memory.unwrap_or(0);
                let cpus = kdf.cpus.unwrap_or(0);
                let time = kdf.time.unwrap_or(0);
                validate_argon2_bounds(mem, cpus, time)?;
            }
            _other => {
                saw_unsupported_kdf = true;
                continue;
            }
        }
        if area.size == 0 || area.size > MAX_KEYSLOT_AREA_BYTES {
            return Err(RecoveryError::InvalidFormat(format!(
                "LUKS2 keyslot area size {} exceeds bound",
                area.size
            )));
        }
        if area.offset.checked_add(area.size).is_none() {
            return Err(RecoveryError::InvalidFormat(
                "LUKS2 keyslot area offset + size overflow".to_string(),
            ));
        }
    }

    for dig in meta.digests.values() {
        if dig.iterations == 0 || dig.iterations > MAX_PBKDF2_ITERATIONS {
            return Err(RecoveryError::InvalidFormat(format!(
                "LUKS2 digest iterations {} outside safe range",
                dig.iterations
            )));
        }
        let dig_expected = decode_base64(&dig.digest)?;
        if dig_expected.is_empty() || dig_expected.len() < 32 {
            return Err(RecoveryError::InvalidFormat(format!(
                "LUKS2 digest length {} is invalid (expected >= 32 bytes)",
                dig_expected.len()
            )));
        }
    }

    for (slot_id, slot) in &meta.keyslots {
        if slot.slot_type != "luks2" {
            continue;
        }
        let (Some(slot_key_size), Some(area), Some(kdf), Some(af)) = (
            slot.key_size,
            slot.area.as_ref(),
            slot.kdf.as_ref(),
            slot.af.as_ref(),
        ) else {
            continue;
        };
        if area.area_type != "raw" || af.af_type != "luks1" {
            continue;
        }
        let Some(area_encryption) = area.encryption.as_deref() else {
            continue;
        };
        if let Some(ref h) = af.hash
            && h != "sha256"
        {
            continue;
        }
        let area_key_size = area.key_size.unwrap_or(slot_key_size);
        let salt = decode_base64(&kdf.salt)?;

        let mut derived_slot_key = Zeroizing::new(vec![0u8; area_key_size]);
        match kdf.kdf_type.as_str() {
            "pbkdf2" => {
                if kdf.hash.as_deref().unwrap_or("sha256") != "sha256" {
                    continue;
                }
                let iters = kdf.iterations.unwrap_or(1);
                pbkdf2_hmac_sha256(&passphrase, &salt, iters, &mut derived_slot_key)?;
            }
            "argon2id" => {
                let mem = kdf.memory.unwrap_or(0);
                let cpus = kdf.cpus.unwrap_or(1);
                let time = kdf.time.unwrap_or(1);
                let out = argon2id_derive(&passphrase, &salt, time, mem, cpus, area_key_size)?;
                derived_slot_key.copy_from_slice(&out);
            }
            _ => continue,
        }
        tried_supported_slot = true;

        let area_len = area.size as usize;
        let expected_split_len = slot_key_size.checked_mul(af.stripes).ok_or_else(|| {
            RecoveryError::InvalidFormat("LUKS2 AF split length overflow".to_string())
        })?;
        if area_len < expected_split_len || !area_len.is_multiple_of(512) {
            continue;
        }

        let mut split_buf = Zeroizing::new(vec![0u8; area_len]);
        if reader.read_exact_or_eof(area.offset, &mut split_buf)? < expected_split_len {
            continue;
        }

        // Decrypt the keyslot area sector-by-sector (512-byte sectors per LUKS2 keyslot spec).
        let area_mode = parse_luks_cipher_mode(area_encryption, &derived_slot_key, 0)?;
        for (sec_idx, chunk) in split_buf.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            decrypt_with_mode(&area_mode, &derived_slot_key, sec_idx as u64, chunk)?;
        }

        let candidate_vk = af_merge(&split_buf[..expected_split_len], slot_key_size, af.stripes)?;
        split_buf.zeroize();
        derived_slot_key.zeroize();

        // Check matching digest.
        for dig in meta.digests.values() {
            if !dig.keyslots.iter().any(|k| k == slot_id) {
                continue;
            }
            if dig.digest_type != "pbkdf2" || dig.hash.as_deref().unwrap_or("sha256") != "sha256" {
                continue;
            }
            let dig_salt = decode_base64(&dig.salt)?;
            let dig_expected = decode_base64(&dig.digest)?;
            if dig_expected.len() < 32 {
                return Err(RecoveryError::InvalidFormat(
                    "LUKS2 digest length must be at least 32 bytes".to_string(),
                ));
            }
            let mut dig_actual = Zeroizing::new(vec![0u8; dig_expected.len()]);
            pbkdf2_hmac_sha256(&candidate_vk, &dig_salt, dig.iterations, &mut dig_actual)?;

            if constant_time_eq(&dig_actual, &dig_expected) {
                let seg = dig
                    .segments
                    .first()
                    .and_then(|sid| meta.segments.get(sid))
                    .or_else(|| meta.segments.values().next())
                    .ok_or_else(|| {
                        RecoveryError::InvalidFormat("LUKS2 metadata missing segment".to_string())
                    })?;
                if seg.seg_type != "crypt" {
                    return Err(RecoveryError::UnsupportedFilesystem(format!(
                        "unsupported LUKS2 segment type '{}'",
                        seg.seg_type
                    )));
                }
                let seg_size = match &seg.size {
                    serde_json::Value::String(s) if s == "dynamic" => {
                        total_len.saturating_sub(seg.offset)
                    }
                    serde_json::Value::String(s) => s.parse::<u64>().map_err(|_| {
                        RecoveryError::InvalidFormat("invalid LUKS2 segment size".to_string())
                    })?,
                    serde_json::Value::Number(n) => n.as_u64().ok_or_else(|| {
                        RecoveryError::InvalidFormat("invalid LUKS2 segment size".to_string())
                    })?,
                    _ => {
                        return Err(RecoveryError::InvalidFormat(
                            "invalid LUKS2 segment size".to_string(),
                        ));
                    }
                };
                let iv_tweak = seg.iv_tweak.unwrap_or(0);
                let vol_mode = parse_luks_cipher_mode(&seg.encryption, &candidate_vk, iv_tweak)?;
                let sector_size = seg.sector_size.clamp(512, 4096);
                let key_bits = u16::try_from(candidate_vk.len().saturating_mul(8)).unwrap_or(256);

                let info = UnlockVolumeInfo {
                    session_id: None,
                    container_kind: EncryptedContainerKind::Luks2,
                    cipher: seg.encryption.clone(),
                    key_bits,
                    sector_size,
                    volume_size_bytes: seg_size.min(total_len.saturating_sub(seg.offset)),
                    volume_uuid: if uuid.is_empty() { None } else { Some(uuid) },
                    label: if label.is_empty() { None } else { Some(label) },
                    read_only: true,
                    warnings: Vec::new(),
                };

                return Ok(UnlockedVolumeReadAt {
                    inner: reader,
                    data_offset: seg.offset,
                    info,
                    extended_kind: ExtendedContainerKind::Luks2,
                    cipher_mode: vol_mode,
                    volume_key: candidate_vk,
                    plaintext_ranges: Vec::new(),
                    relocated_header: None,
                });
            }
        }
    }

    if !tried_supported_slot && saw_unsupported_kdf {
        return Err(RecoveryError::UnsupportedFilesystem(
            "LUKS2 container uses only unsupported KDF algorithms".to_string(),
        ));
    }

    Err(RecoveryError::PermissionDenied {
        path: std::path::PathBuf::from("LUKS2"),
        hint: "Invalid LUKS2 passphrase or keyfile (no keyslot digest matched).".to_string(),
    })
}

fn parse_luks_cipher_mode(
    spec: &str,
    key: &[u8],
    iv_tweak: u64,
) -> Result<VolumeCipherMode, RecoveryError> {
    match spec {
        "aes-xts-plain64" | "aes-xts-plain" => {
            if key.len() != 32 && key.len() != 64 {
                return Err(RecoveryError::InvalidFormat(format!(
                    "invalid AES-XTS key length {} bytes",
                    key.len()
                )));
            }
            Ok(VolumeCipherMode::AesXts { iv_tweak })
        }
        "aes-cbc-plain64" | "aes-cbc-plain" => {
            if key.len() != 16 && key.len() != 32 {
                return Err(RecoveryError::InvalidFormat(format!(
                    "invalid AES-CBC key length {} bytes",
                    key.len()
                )));
            }
            Ok(VolumeCipherMode::AesCbcPlain64 { iv_tweak })
        }
        "aes-cbc-essiv:sha256" => {
            if key.len() != 16 && key.len() != 32 {
                return Err(RecoveryError::InvalidFormat(format!(
                    "invalid AES-CBC-ESSIV key length {} bytes",
                    key.len()
                )));
            }
            let essiv_key = sha256_bytes(key);
            Ok(VolumeCipherMode::AesCbcEssivSha256 {
                iv_tweak,
                essiv_key,
            })
        }
        other => Err(RecoveryError::UnsupportedFilesystem(format!(
            "unsupported LUKS2 cipher '{other}'"
        ))),
    }
}

fn decrypt_with_mode(
    mode: &VolumeCipherMode,
    key: &[u8],
    sector_idx: u64,
    sector_buf: &mut [u8],
) -> Result<(), RecoveryError> {
    match mode {
        VolumeCipherMode::AesXts { iv_tweak } => {
            aes_xts_decrypt_sector(key, sector_idx.wrapping_add(*iv_tweak), sector_buf)
        }
        VolumeCipherMode::AesCbcPlain64 { iv_tweak } => {
            let mut iv = [0u8; 16];
            iv[..8].copy_from_slice(&sector_idx.wrapping_add(*iv_tweak).to_le_bytes());
            aes_cbc_decrypt_in_place(key, &iv, sector_buf)
        }
        VolumeCipherMode::AesCbcEssivSha256 {
            iv_tweak,
            essiv_key,
        } => {
            let mut iv = [0u8; 16];
            iv[..8].copy_from_slice(&sector_idx.wrapping_add(*iv_tweak).to_le_bytes());
            let aes = AesKey::new(essiv_key)?;
            aes.encrypt_block(&mut iv);
            aes_cbc_decrypt_in_place(key, &iv, sector_buf)
        }
        VolumeCipherMode::AesCbcBitlocker | VolumeCipherMode::AesCbcBitlockerElephant { .. } => {
            Err(RecoveryError::InvalidFormat(
                "unexpected BitLocker mode inside LUKS keyslot".to_string(),
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// 2. BitLocker Unlocker
// ---------------------------------------------------------------------------

const FVE_ENTRY_VMK: u16 = 0x0002;
const FVE_ENTRY_FVEK: u16 = 0x0003;
const FVE_ENTRY_DESCRIPTION: u16 = 0x0007;
const FVE_ENTRY_VOLUME_HEADER_BLOCK: u16 = 0x000B;

const FVE_VALUE_KEY: u16 = 0x0001;
const FVE_VALUE_AES_CCM_KEY: u16 = 0x0005;
const FVE_VALUE_STRETCH_KEY: u16 = 0x0006;
const FVE_VALUE_VMK: u16 = 0x0008;

fn unlock_bitlocker(
    reader: Arc<dyn ReadAt>,
    cred: &UnlockCredential,
) -> Result<UnlockedVolumeReadAt, RecoveryError> {
    let total_len = reader.len()?;
    let mut vbr = [0u8; 512];
    if reader.read_exact_or_eof(0, &mut vbr)? < 512 || &vbr[3..11] != b"-FVE-FS-" {
        return Err(RecoveryError::InvalidFormat(
            "invalid BitLocker -FVE-FS- boot sector".to_string(),
        ));
    }

    let bps = u32::from(u16::from_le_bytes([vbr[11], vbr[12]]));
    let sector_size = if bps >= 512 && bps.is_power_of_two() && bps <= 4096 {
        bps
    } else {
        512
    };

    let meta_offsets = [
        u64::from_le_bytes(arr8(&vbr, 176)),
        u64::from_le_bytes(arr8(&vbr, 184)),
        u64::from_le_bytes(arr8(&vbr, 192)),
    ];

    let mut meta_buf = Vec::new();
    for off in meta_offsets {
        if off == 0 {
            continue;
        }
        let hdr_end = off.checked_add(112).ok_or_else(|| {
            RecoveryError::InvalidFormat("BitLocker FVE metadata offset overflow".to_string())
        })?;
        if hdr_end > total_len {
            continue;
        }
        let mut hdr = [0u8; 112];
        if reader.read_exact_or_eof(off, &mut hdr)? < 112 {
            continue;
        }
        if &hdr[0..8] != b"-FVE-FS-" {
            continue;
        }
        let meta_size = u32::from_le_bytes([hdr[64], hdr[65], hdr[66], hdr[67]]) as usize;
        let meta_end = off.checked_add(meta_size as u64).ok_or_else(|| {
            RecoveryError::InvalidFormat("BitLocker FVE metadata size overflow".to_string())
        })?;
        if !(112..=1024 * 1024).contains(&meta_size) || meta_end > total_len {
            continue;
        }
        meta_buf.resize(meta_size, 0);
        if reader.read_exact_or_eof(off, &mut meta_buf)? == meta_size {
            break;
        }
        meta_buf.clear();
    }

    if meta_buf.len() < 112 {
        return Err(RecoveryError::InvalidFormat(
            "no valid BitLocker FVE metadata block found".to_string(),
        ));
    }

    let header_size =
        u32::from_le_bytes([meta_buf[72], meta_buf[73], meta_buf[74], meta_buf[75]]) as usize;
    let alg = u16::from_le_bytes([meta_buf[100], meta_buf[101]]);
    let guid_str = format_uuid(&meta_buf[80..96]);

    let entries_start = 64usize
        .checked_add(header_size)
        .ok_or_else(|| {
            RecoveryError::InvalidFormat("BitLocker FVE header size overflow".to_string())
        })?
        .max(112);
    let mut pos = entries_start;

    let mut vmk_entries: Vec<&[u8]> = Vec::new();
    let mut fvek_datum: Option<&[u8]> = None;
    let mut relocated_header: Option<(u64, Vec<u8>)> = None;
    let mut description: Option<String> = None;

    while let Some(hdr_end) = pos.checked_add(8)
        && hdr_end <= meta_buf.len()
    {
        let entry_size = usize::from(u16::from_le_bytes([meta_buf[pos], meta_buf[pos + 1]]));
        let entry_type = u16::from_le_bytes([meta_buf[pos + 2], meta_buf[pos + 3]]);
        let value_type = u16::from_le_bytes([meta_buf[pos + 4], meta_buf[pos + 5]]);
        let Some(entry_end) = pos.checked_add(entry_size) else {
            break;
        };
        if entry_size < 8 || entry_end > meta_buf.len() {
            break;
        }
        let body = &meta_buf[hdr_end..entry_end];
        match (entry_type, value_type) {
            (FVE_ENTRY_VMK, FVE_VALUE_VMK) => {
                vmk_entries.push(body);
            }
            (FVE_ENTRY_FVEK, FVE_VALUE_AES_CCM_KEY) => {
                fvek_datum = Some(body);
            }
            (FVE_ENTRY_VOLUME_HEADER_BLOCK, _) => {
                if body.len() >= 16 {
                    let disk_off = u64::from_le_bytes(arr8(body, 0));
                    let blk_bytes_u64 = u64::from_le_bytes(arr8(body, 8));
                    let blk_end = disk_off.checked_add(blk_bytes_u64);
                    if blk_bytes_u64 > 0
                        && blk_bytes_u64 <= 65536
                        && let Some(end) = blk_end
                        && end <= total_len
                    {
                        let blk_bytes = blk_bytes_u64 as usize;
                        let mut hdr_copy = vec![0u8; blk_bytes];
                        if reader.read_exact_or_eof(disk_off, &mut hdr_copy)? == blk_bytes {
                            relocated_header = Some((0, hdr_copy));
                        }
                    } else if body.len() > 16 {
                        relocated_header = Some((disk_off, body[16..].to_vec()));
                    }
                }
            }
            (FVE_ENTRY_DESCRIPTION, _) => {
                description = Some(decode_utf16_le(body));
            }
            _ => {}
        }
        pos = entry_end;
    }

    let fvek_body = fvek_datum.ok_or_else(|| {
        RecoveryError::InvalidFormat("BitLocker FVE metadata missing FVEK datum".to_string())
    })?;

    let initial_hash = derive_bitlocker_initial_hash(cred)?;

    // Attempt to unwrap a VMK using the credential's stretched key.
    let mut unwrapped_vmk: Option<Zeroizing<Vec<u8>>> = None;
    for vmk_body in vmk_entries {
        if let Some(vmk) = try_unwrap_bitlocker_vmk(vmk_body, &initial_hash)? {
            unwrapped_vmk = Some(vmk);
            break;
        }
    }

    let vmk = unwrapped_vmk.ok_or_else(|| RecoveryError::PermissionDenied {
        path: std::path::PathBuf::from("BitLocker"),
        hint: "Invalid BitLocker recovery password or passphrase.".to_string(),
    })?;

    let fvek_plain = decrypt_bitlocker_ccm_datum(&vmk, fvek_body).ok_or_else(|| {
        RecoveryError::InvalidFormat("failed to unwrap BitLocker FVEK with VMK".to_string())
    })?;

    // Decrypted FVEK payload is an FVE_DATUM_KEY:
    // [datum_size(2) | entry_type(2) | value_type=0x0001(2) | error_status(2) | encryption_method(2) | flags(2) | raw_key...]
    let (fvek_alg, raw_key) =
        parse_bitlocker_decrypted_key_datum(&fvek_plain).ok_or_else(|| {
            RecoveryError::InvalidFormat("invalid decrypted BitLocker FVEK structure".to_string())
        })?;
    let eff_alg = if fvek_alg != 0 { fvek_alg } else { alg };

    let (cipher_name, cipher_mode, volume_key) = match eff_alg & 0x0FFF {
        0x0000 => {
            if raw_key.len() < 64 {
                return Err(RecoveryError::InvalidFormat(
                    "short AES-CBC-128 + Elephant Diffuser FVEK (expected 64 bytes)".to_string(),
                ));
            }
            let mut diff_key = [0u8; 32];
            diff_key.copy_from_slice(&raw_key[32..64]);
            (
                "aes-cbc-128-elephant-bitlocker".to_string(),
                VolumeCipherMode::AesCbcBitlockerElephant {
                    diffuser_key: diff_key,
                },
                Zeroizing::new(raw_key[..16].to_vec()),
            )
        }
        0x0001 => {
            if raw_key.len() < 64 {
                return Err(RecoveryError::InvalidFormat(
                    "short AES-CBC-256 + Elephant Diffuser FVEK (expected 64 bytes)".to_string(),
                ));
            }
            let mut diff_key = [0u8; 32];
            diff_key.copy_from_slice(&raw_key[32..64]);
            (
                "aes-cbc-256-elephant-bitlocker".to_string(),
                VolumeCipherMode::AesCbcBitlockerElephant {
                    diffuser_key: diff_key,
                },
                Zeroizing::new(raw_key[..32].to_vec()),
            )
        }
        0x0002 => {
            if raw_key.len() < 16 {
                return Err(RecoveryError::InvalidFormat(
                    "short AES-CBC-128 FVEK".to_string(),
                ));
            }
            (
                "aes-cbc-128-bitlocker".to_string(),
                VolumeCipherMode::AesCbcBitlocker,
                Zeroizing::new(raw_key[..16].to_vec()),
            )
        }
        0x0003 => {
            if raw_key.len() < 32 {
                return Err(RecoveryError::InvalidFormat(
                    "short AES-CBC-256 FVEK".to_string(),
                ));
            }
            (
                "aes-cbc-256-bitlocker".to_string(),
                VolumeCipherMode::AesCbcBitlocker,
                Zeroizing::new(raw_key[..32].to_vec()),
            )
        }
        0x0004 => {
            if raw_key.len() < 32 {
                return Err(RecoveryError::InvalidFormat(
                    "short AES-XTS-128 FVEK".to_string(),
                ));
            }
            (
                "aes-xts-128-bitlocker".to_string(),
                VolumeCipherMode::AesXts { iv_tweak: 0 },
                Zeroizing::new(raw_key[..32].to_vec()),
            )
        }
        0x0005 => {
            if raw_key.len() < 64 {
                return Err(RecoveryError::InvalidFormat(
                    "short AES-XTS-256 FVEK".to_string(),
                ));
            }
            (
                "aes-xts-256-bitlocker".to_string(),
                VolumeCipherMode::AesXts { iv_tweak: 0 },
                Zeroizing::new(raw_key[..64].to_vec()),
            )
        }
        _ => {
            return Err(RecoveryError::UnsupportedFilesystem(format!(
                "unsupported BitLocker encryption algorithm 0x{eff_alg:04X}"
            )));
        }
    };

    let key_bits = u16::try_from(volume_key.len().saturating_mul(8)).unwrap_or(256);
    let info = UnlockVolumeInfo {
        session_id: None,
        container_kind: EncryptedContainerKind::BitLocker,
        cipher: cipher_name,
        key_bits,
        sector_size,
        volume_size_bytes: total_len,
        volume_uuid: Some(guid_str),
        label: description.filter(|s| !s.is_empty()),
        read_only: true,
        warnings: Vec::new(),
    };

    Ok(UnlockedVolumeReadAt {
        inner: reader,
        data_offset: 0,
        info,
        extended_kind: ExtendedContainerKind::BitLocker,
        cipher_mode,
        volume_key,
        plaintext_ranges: Vec::new(),
        relocated_header,
    })
}

/// Applies the Microsoft BitLocker Elephant Diffuser encryption transform (`tweak_iv` XOR +
/// Diffuser B 5 cycles + Diffuser A 3 cycles) to a single sector buffer in place.
pub fn elephant_diffuser_encrypt_sector(
    tweak_key: &[u8],
    byte_off: u64,
    sector: &mut [u8],
) -> Result<(), RecoveryError> {
    if sector.len() < 24 || !sector.len().is_multiple_of(4) {
        return Err(RecoveryError::InvalidFormat(
            "BitLocker Elephant Diffuser requires >= 24 byte 4-byte-aligned sector".to_string(),
        ));
    }
    let tweak_aes = AesKey::new(tweak_key)?;
    let mut tweak_iv = [0u8; 16];
    tweak_iv[..8].copy_from_slice(&byte_off.to_le_bytes());
    tweak_aes.encrypt_block(&mut tweak_iv);

    for (i, b) in sector.iter_mut().enumerate() {
        *b ^= tweak_iv[i & 15];
    }

    let n = sector.len() / 4;
    let mut words: Zeroizing<Vec<u32>> = Zeroizing::new(
        sector
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect(),
    );

    const RB: [u32; 4] = [0, 10, 0, 25];
    const RA: [u32; 4] = [9, 0, 13, 0];

    for i in (0..(5 * n)).rev() {
        let cur = i % n;
        let i2 = (cur + n - 2) % n;
        let i5 = (cur + n - 5) % n;
        words[cur] = words[cur].wrapping_add(words[i2] ^ words[i5].rotate_left(RB[i & 3]));
    }
    for i in (0..(3 * n)).rev() {
        let cur = i % n;
        let i2 = (cur + n - 2) % n;
        let i5 = (cur + n - 5) % n;
        words[cur] = words[cur].wrapping_add(words[i2] ^ words[i5].rotate_left(RA[i & 3]));
    }

    for (idx, w) in words.iter().enumerate() {
        sector[idx * 4..idx * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    Ok(())
}

/// Applies the inverse Microsoft BitLocker Elephant Diffuser decryption transform (Diffuser A
/// 3 cycles -> Diffuser B 5 cycles -> `tweak_iv` XOR) to a single sector buffer in place.
pub fn elephant_diffuser_decrypt_sector(
    tweak_key: &[u8],
    byte_off: u64,
    sector: &mut [u8],
) -> Result<(), RecoveryError> {
    if sector.len() < 24 || !sector.len().is_multiple_of(4) {
        return Err(RecoveryError::InvalidFormat(
            "BitLocker Elephant Diffuser requires >= 24 byte 4-byte-aligned sector".to_string(),
        ));
    }
    let tweak_aes = AesKey::new(tweak_key)?;
    let mut tweak_iv = [0u8; 16];
    tweak_iv[..8].copy_from_slice(&byte_off.to_le_bytes());
    tweak_aes.encrypt_block(&mut tweak_iv);

    let n = sector.len() / 4;
    let mut words: Zeroizing<Vec<u32>> = Zeroizing::new(
        sector
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect(),
    );

    const RA: [u32; 4] = [9, 0, 13, 0];
    const RB: [u32; 4] = [0, 10, 0, 25];

    for i in 0..(3 * n) {
        let cur = i % n;
        let i2 = (cur + n - 2) % n;
        let i5 = (cur + n - 5) % n;
        words[cur] = words[cur].wrapping_sub(words[i2] ^ words[i5].rotate_left(RA[i & 3]));
    }
    for i in 0..(5 * n) {
        let cur = i % n;
        let i2 = (cur + n - 2) % n;
        let i5 = (cur + n - 5) % n;
        words[cur] = words[cur].wrapping_sub(words[i2] ^ words[i5].rotate_left(RB[i & 3]));
    }

    for (idx, w) in words.iter().enumerate() {
        sector[idx * 4..idx * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    for (i, b) in sector.iter_mut().enumerate() {
        *b ^= tweak_iv[i & 15];
    }
    Ok(())
}

fn derive_bitlocker_initial_hash(
    cred: &UnlockCredential,
) -> Result<Zeroizing<[u8; 32]>, RecoveryError> {
    match cred {
        UnlockCredential::RecoveryPassword(key) => {
            let digits: String = key
                .expose()
                .chars()
                .filter(|c| c.is_ascii_digit())
                .collect();
            if digits.len() != 48 {
                return Err(RecoveryError::InvalidFormat(
                    "BitLocker recovery password must contain 48 decimal digits".to_string(),
                ));
            }
            let mut intermediate = Zeroizing::new([0u8; 16]);
            for (i, group) in digits.as_bytes().as_chunks::<6>().0.iter().enumerate() {
                let s = std::str::from_utf8(group).unwrap_or("");
                let val = s.parse::<u32>().map_err(|_| {
                    RecoveryError::InvalidFormat("invalid BitLocker recovery digit".to_string())
                })?;
                if val % 11 != 0 || val / 11 > u32::from(u16::MAX) {
                    return Err(RecoveryError::InvalidFormat(
                        "BitLocker recovery password checksum mismatch".to_string(),
                    ));
                }
                let word = (val / 11) as u16;
                intermediate[i * 2..i * 2 + 2].copy_from_slice(&word.to_le_bytes());
            }
            Ok(Zeroizing::new(sha256_bytes(&*intermediate)))
        }
        UnlockCredential::Passphrase(key) => {
            let mut utf16 = Zeroizing::new(Vec::with_capacity(key.expose().len() * 2));
            for unit in key.expose().encode_utf16() {
                utf16.extend_from_slice(&unit.to_le_bytes());
            }
            let h1 = Zeroizing::new(sha256_bytes(&utf16));
            Ok(Zeroizing::new(sha256_bytes(&*h1)))
        }
        UnlockCredential::KeyfileBytes(bytes) => {
            if bytes.len() == 32 {
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(bytes);
                Ok(out)
            } else {
                Ok(Zeroizing::new(sha256_bytes(bytes)))
            }
        }
    }
}

fn try_unwrap_bitlocker_vmk(
    vmk_body: &[u8],
    initial_hash: &[u8; 32],
) -> Result<Option<Zeroizing<Vec<u8>>>, RecoveryError> {
    // VMK body: 16-byte GUID + 12-byte nonce/timestamp + 2-byte protection_type + 2-byte flags (32 bytes),
    // followed by nested FVE entries (`stretch_key` + `aes_ccm_encrypted_key`).
    if vmk_body.len() < 32 {
        return Ok(None);
    }
    // VMK value body starts with 28-byte fixed header (16B GUID + 8B FILETIME + 4B protection/nonce)
    // followed by nested property sub-datums (`FVE_VALUE_STRETCH_KEY`, `FVE_VALUE_AES_CCM_KEY`).
    if vmk_body.len() < 28 {
        return Ok(None);
    }
    let mut pos = 28usize;
    let mut salt: Option<[u8; 16]> = None;
    let mut ccm_datum: Option<&[u8]> = None;

    while pos + 8 <= vmk_body.len() {
        let esize = usize::from(u16::from_le_bytes([vmk_body[pos], vmk_body[pos + 1]]));
        let vtype = u16::from_le_bytes([vmk_body[pos + 4], vmk_body[pos + 5]]);
        if esize < 8 || pos + esize > vmk_body.len() {
            break;
        }
        let sub = &vmk_body[pos + 8..pos + esize];
        match vtype {
            FVE_VALUE_STRETCH_KEY if sub.len() >= 20 => {
                // sub[0..4] = encryption_method, sub[4..20] = 16-byte salt
                let mut s = [0u8; 16];
                s.copy_from_slice(&sub[4..20]);
                salt = Some(s);
            }
            FVE_VALUE_AES_CCM_KEY if sub.len() >= 28 => {
                ccm_datum = Some(sub);
            }
            _ => {}
        }
        pos += esize;
    }

    let (Some(salt), Some(ccm)) = (salt, ccm_datum) else {
        return Ok(None);
    };

    let stretched = bitlocker_stretch_key(initial_hash, &salt);
    let Some(decrypted) = decrypt_bitlocker_ccm_datum(&*stretched, ccm) else {
        return Ok(None);
    };
    let Some((_vmk_alg, raw_vmk)) = parse_bitlocker_decrypted_key_datum(&decrypted) else {
        return Ok(None);
    };
    if raw_vmk.len() >= 32 {
        Ok(Some(Zeroizing::new(raw_vmk[..32].to_vec())))
    } else {
        Ok(None)
    }
}

fn parse_bitlocker_decrypted_key_datum(plain: &[u8]) -> Option<(u16, &[u8])> {
    if plain.len() < 28 {
        return None;
    }
    let datum_size = usize::from(u16::from_le_bytes([plain[0], plain[1]]));
    let value_type = u16::from_le_bytes([plain[4], plain[5]]);
    if value_type != FVE_VALUE_KEY || datum_size < 28 || datum_size > plain.len() {
        return None;
    }
    let encryption_method = u16::from_le_bytes([plain[8], plain[9]]);
    Some((encryption_method, &plain[12..datum_size]))
}

fn decrypt_bitlocker_ccm_datum(key: &[u8], datum: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if datum.len() < 28 {
        return None;
    }
    let nonce: [u8; 12] = datum[0..12].try_into().ok()?;
    let tag: [u8; 16] = datum[12..28].try_into().ok()?;
    let ct = &datum[28..];
    aes_ccm_decrypt(key, &nonce, &[], ct, &tag).ok()
}

/// BitLocker SHA-256 key-stretching (`1_048_576` iterations over 88-byte state).
#[must_use]
pub fn bitlocker_stretch_key(initial_hash: &[u8; 32], salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut state = Zeroizing::new([0u8; 88]);
    state[32..64].copy_from_slice(initial_hash);
    state[64..80].copy_from_slice(salt);

    for i in 0..BITLOCKER_STRETCH_ITERATIONS {
        state[80..88].copy_from_slice(&i.to_le_bytes());
        let digest = sha256_bytes(&*state);
        state[0..32].copy_from_slice(&digest);
    }

    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&state[0..32]);
    out
}

// ---------------------------------------------------------------------------
// 3. APFS FileVault Unlocker
// ---------------------------------------------------------------------------

const KB_TAG_VOLUME_KEY: u16 = 2;
const KB_TAG_VOLUME_UNLOCK_RECORDS: u16 = 3;

fn unlock_filevault_apfs(
    reader: Arc<dyn ReadAt>,
    cred: &UnlockCredential,
) -> Result<UnlockedVolumeReadAt, RecoveryError> {
    let total_len = reader.len()?;
    let mut nx = [0u8; 4096];
    if reader.read_exact_or_eof(0, &mut nx)? < 0x580 || &nx[32..36] != b"NXSB" {
        return Err(RecoveryError::InvalidFormat(
            "invalid APFS NXSB FileVault container header".to_string(),
        ));
    }

    let block_size = u32::from_le_bytes([nx[36], nx[37], nx[38], nx[39]]).clamp(512, 65536);
    let bs_u64 = u64::from(block_size);
    let block_count = u64::from_le_bytes(arr8(&nx, 40));
    let mut nx_uuid_bytes = [0u8; 16];
    nx_uuid_bytes.copy_from_slice(&nx[72..88]);
    let nx_uuid = format_uuid(&nx_uuid_bytes);
    let nx_xp_desc_blocks = u32::from_le_bytes([nx[104], nx[105], nx[106], nx[107]]);
    let nx_xp_data_blocks = u32::from_le_bytes([nx[108], nx[109], nx[110], nx[111]]);
    let nx_xp_desc_base = u64::from_le_bytes(arr8(&nx, 112));
    let nx_xp_data_base = u64::from_le_bytes(arr8(&nx, 120));
    let nx_spaceman_oid = u64::from_le_bytes(arr8(&nx, 152));
    let nx_omap_oid = u64::from_le_bytes(arr8(&nx, 160));

    let kl_start = u64::from_le_bytes(arr8(&nx, 0x510));
    let kl_count = u64::from_le_bytes(arr8(&nx, 0x518));
    let mkb_start = u64::from_le_bytes(arr8(&nx, 0x570));
    let mkb_count = u64::from_le_bytes(arr8(&nx, 0x578));

    let (kb_start, kb_count) = if kl_count > 0 {
        (kl_start, kl_count)
    } else if mkb_count > 0 {
        (mkb_start, mkb_count)
    } else {
        return Err(RecoveryError::InvalidFormat(
            "APFS FileVault container has no keylocker".to_string(),
        ));
    };

    let kb_end_blk = kb_start.checked_add(kb_count).ok_or_else(|| {
        RecoveryError::InvalidFormat("APFS FileVault keylocker bounds overflow".to_string())
    })?;
    if kb_count > 4096 || kb_end_blk > block_count {
        return Err(RecoveryError::InvalidFormat(
            "invalid APFS FileVault keylocker bounds".to_string(),
        ));
    }

    let kb_byte_off = kb_start.checked_mul(bs_u64).ok_or_else(|| {
        RecoveryError::InvalidFormat("APFS FileVault keylocker byte offset overflow".to_string())
    })?;
    let kb_byte_len_u64 = kb_count
        .checked_mul(bs_u64)
        .ok_or_else(|| {
            RecoveryError::InvalidFormat(
                "APFS FileVault keylocker byte length overflow".to_string(),
            )
        })?
        .min(1024 * 1024);
    let kb_byte_end = kb_byte_off.checked_add(kb_byte_len_u64).ok_or_else(|| {
        RecoveryError::InvalidFormat("APFS FileVault keylocker end offset overflow".to_string())
    })?;
    let kb_byte_len = kb_byte_len_u64 as usize;
    let mut kb_buf = vec![0u8; kb_byte_len];
    let got = reader.read_exact_or_eof(kb_byte_off, &mut kb_buf)?;
    let container_entries =
        decrypt_and_parse_apfs_keybag(&kb_buf[..got], kb_byte_off, &[nx_uuid_bytes])?;

    let mut wrapped_veks: Vec<Vec<u8>> = Vec::new();
    let mut unlock_records: Vec<Vec<u8>> = Vec::new();
    let mut plaintext_ranges: Vec<Range<u64>> = vec![0..bs_u64, kb_byte_off..kb_byte_end];
    if mkb_count > 0 {
        let mkb_end_blk = mkb_start.checked_add(mkb_count).ok_or_else(|| {
            RecoveryError::InvalidFormat("APFS FileVault MKB locker bounds overflow".to_string())
        })?;
        if mkb_count > 4096 || mkb_end_blk > block_count {
            return Err(RecoveryError::InvalidFormat(
                "invalid APFS FileVault MKB locker bounds".to_string(),
            ));
        }
        let mkb_off = mkb_start.checked_mul(bs_u64).ok_or_else(|| {
            RecoveryError::InvalidFormat("APFS FileVault MKB offset overflow".to_string())
        })?;
        let mkb_len = mkb_count
            .checked_mul(bs_u64)
            .ok_or_else(|| {
                RecoveryError::InvalidFormat("APFS FileVault MKB length overflow".to_string())
            })?
            .min(1024 * 1024);
        let mkb_end = mkb_off.checked_add(mkb_len).ok_or_else(|| {
            RecoveryError::InvalidFormat("APFS FileVault MKB end overflow".to_string())
        })?;
        plaintext_ranges.push(mkb_off..mkb_end);
    }

    // Add contiguous checkpoint descriptor & checkpoint data areas (plaintext in real APFS containers).
    for (desc_flag_cnt, base_blk) in [
        (nx_xp_desc_blocks, nx_xp_desc_base),
        (nx_xp_data_blocks, nx_xp_data_base),
    ] {
        if (desc_flag_cnt & 0x8000_0000) == 0 && base_blk != 0 {
            let cnt = u64::from(desc_flag_cnt & 0x7FFF_FFFF);
            if cnt > 0
                && cnt <= 262_144
                && let Some(end_blk) = base_blk.checked_add(cnt)
                && end_blk <= block_count
                && let Some(start_off) = base_blk.checked_mul(bs_u64)
                && let Some(end_off) = end_blk.checked_mul(bs_u64)
            {
                plaintext_ranges.push(start_off..end_off);
            }
        }
    }

    // Collect non-zero volume UUIDs referenced in the container keybag as decryption key candidates
    // alongside each entry's `ke_uuid` and `nx_uuid_bytes`.
    let mut vol_uuid_candidates: Vec<[u8; 16]> = Vec::new();
    for entry in &container_entries {
        if entry.uuid != [0u8; 16] && !vol_uuid_candidates.contains(&entry.uuid) {
            vol_uuid_candidates.push(entry.uuid);
        }
    }
    vol_uuid_candidates.push(nx_uuid_bytes);

    for entry in &container_entries {
        match entry.tag {
            KB_TAG_VOLUME_KEY => wrapped_veks.push(entry.data.clone()),
            KB_TAG_VOLUME_UNLOCK_RECORDS => {
                // `prange_t` (16 bytes: start_paddr, block_count) pointing to volume keybag,
                // OR inline DER KEK blob.
                if entry.data.len() == 16 {
                    let v_start = u64::from_le_bytes(arr8(&entry.data, 0));
                    let v_count = u64::from_le_bytes(arr8(&entry.data, 8));
                    if v_count > 0
                        && v_count <= 1024
                        && let Some(v_end_blk) = v_start.checked_add(v_count)
                        && v_end_blk <= block_count
                        && let Some(v_off) = v_start.checked_mul(bs_u64)
                        && let Some(v_len_u64) = v_count.checked_mul(bs_u64)
                        && let Some(v_end) = v_off.checked_add(v_len_u64)
                    {
                        let v_len = v_len_u64.min(1024 * 1024) as usize;
                        plaintext_ranges.push(v_off..v_end);
                        let mut v_buf = vec![0u8; v_len];
                        if let Ok(vg) = reader.read_exact_or_eof(v_off, &mut v_buf) {
                            let mut key_order = Vec::with_capacity(1 + vol_uuid_candidates.len());
                            if entry.uuid != [0u8; 16] {
                                key_order.push(entry.uuid);
                            }
                            for cand in &vol_uuid_candidates {
                                if !key_order.contains(cand) {
                                    key_order.push(*cand);
                                }
                            }
                            if let Ok(v_entries) =
                                decrypt_and_parse_apfs_keybag(&v_buf[..vg], v_off, &key_order)
                            {
                                for ve in v_entries {
                                    if ve.tag == KB_TAG_VOLUME_UNLOCK_RECORDS {
                                        unlock_records.push(ve.data);
                                    } else if ve.tag == KB_TAG_VOLUME_KEY {
                                        wrapped_veks.push(ve.data);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    unlock_records.push(entry.data.clone());
                }
            }
            _ => {}
        }
    }

    // Container spaceman & container OMAP (+ all container OMAP B-tree nodes) are container-level
    // plaintext metadata in APFS FileVault containers; preserve them unencrypted so `scan_apfs`
    // does not decrypt plaintext OMAP/spaceman blocks with volume VEK.
    if nx_spaceman_oid != 0 && nx_spaceman_oid < block_count {
        let sm_off = nx_spaceman_oid.saturating_mul(bs_u64);
        let mut sm_head = [0u8; 32];
        if reader.read_exact_or_eof(sm_off, &mut sm_head).unwrap_or(0) >= 32 {
            let otype =
                u32::from_le_bytes([sm_head[24], sm_head[25], sm_head[26], sm_head[27]]) & 0xFFFF;
            if otype == 0x0005 {
                plaintext_ranges.push(sm_off..sm_off + bs_u64);
            }
        }
    }

    if nx_omap_oid != 0 && nx_omap_oid < block_count {
        collect_plaintext_apfs_omap_ranges(
            reader.as_ref(),
            bs_u64,
            block_count,
            nx_omap_oid,
            &mut plaintext_ranges,
        );
    }

    let passphrase = credential_bytes(cred);
    let mut unwrapped_vek: Option<Zeroizing<Vec<u8>>> = None;

    for rec in &unlock_records {
        let Ok(kek_blob) = parse_apfs_kek_blob(rec) else {
            continue;
        };
        if kek_blob.iterations == 0 || kek_blob.iterations > MAX_PBKDF2_ITERATIONS {
            return Err(RecoveryError::InvalidFormat(format!(
                "APFS FileVault PBKDF2 iterations {} outside safe bound",
                kek_blob.iterations
            )));
        }
        let key_len = match kek_blob.wrapped_kek.len() {
            24 => 16,
            40 => 32,
            _ => continue,
        };
        let mut pbkdf_key = Zeroizing::new(vec![0u8; key_len]);
        pbkdf2_hmac_sha256(
            &passphrase,
            &kek_blob.salt,
            kek_blob.iterations,
            &mut pbkdf_key,
        )?;
        let Ok(kek) = aes_key_unwrap(&pbkdf_key, &kek_blob.wrapped_kek) else {
            continue;
        };
        for wvek_raw in &wrapped_veks {
            let wrapped_vek = extract_apfs_wrapped_vek(wvek_raw);
            if let Ok(vek) = aes_key_unwrap(&kek, wrapped_vek) {
                unwrapped_vek = Some(vek);
                break;
            }
        }
        if unwrapped_vek.is_some() {
            break;
        }
    }

    let vek = unwrapped_vek.ok_or_else(|| RecoveryError::PermissionDenied {
        path: std::path::PathBuf::from("FileVault"),
        hint: "Invalid APFS FileVault passphrase or recovery key.".to_string(),
    })?;

    // Build AES-XTS-128 key pair: if 32 bytes, use directly; if 16 bytes, derive tweak key via SHA-256.
    let xts_key = if vek.len() == 32 || vek.len() == 64 {
        vek
    } else if vek.len() == 16 {
        let mut combined = Zeroizing::new(Vec::with_capacity(32));
        combined.extend_from_slice(&vek);
        let tweak_hash = Zeroizing::new(sha256_bytes(&vek));
        combined.extend_from_slice(&tweak_hash[..16]);
        combined
    } else {
        return Err(RecoveryError::InvalidFormat(format!(
            "unexpected FileVault VEK length {} bytes",
            vek.len()
        )));
    };

    let key_bits = u16::try_from(xts_key.len().saturating_mul(8)).unwrap_or(256);
    let info = UnlockVolumeInfo {
        session_id: None,
        container_kind: EncryptedContainerKind::FileVault,
        cipher: "aes-xts-128-filevault".to_string(),
        key_bits,
        // APFS AES-XTS operates in 512-byte cryptographic sector units (`tweak = block * (bs / 512) + sub_sector`).
        sector_size: 512,
        volume_size_bytes: total_len,
        volume_uuid: Some(nx_uuid),
        label: None,
        read_only: true,
        warnings: Vec::new(),
    };

    Ok(UnlockedVolumeReadAt {
        inner: reader,
        data_offset: 0,
        info,
        extended_kind: ExtendedContainerKind::FileVault,
        cipher_mode: VolumeCipherMode::AesXts { iv_tweak: 0 },
        volume_key: xts_key,
        plaintext_ranges,
        relocated_header: None,
    })
}

// ---------------------------------------------------------------------------
// 3b. LUKS1, VeraCrypt & Apple CoreStorage Unlockers
// ---------------------------------------------------------------------------

/// Options controlling headerless VeraCrypt trial decryption.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VeraCryptUnlockOptions {
    /// Personal Iterations Multiplier (PIM). When `None` or `0`, defaults to `500_000`
    /// PBKDF2-HMAC-SHA512 iterations; when `Some(p)` (`p > 0`), uses `15_000 + p * 1_000`.
    pub pim: Option<u32>,
    /// Optional explicit PBKDF2 iteration override (capped at `MAX_PBKDF2_ITERATIONS`).
    pub custom_iterations: Option<u64>,
    /// Byte offset of the 512-byte encrypted VeraCrypt header (default `0`).
    pub header_offset: u64,
}

/// Unlocks a **LUKS1** container (`LUKS\xba\xbe` version `1`) strictly read-only in RAM.
pub fn unlock_luks1_in_ram(
    reader: Arc<dyn ReadAt>,
    cred: &UnlockCredential,
) -> Result<UnlockedVolumeReadAt, RecoveryError> {
    let total_len = reader.len()?;
    let mut hdr = [0u8; 592];
    if reader.read_exact_or_eof(0, &mut hdr)? < 592 {
        return Err(RecoveryError::InvalidFormat(
            "source too small for 592-byte LUKS1 header".to_string(),
        ));
    }
    if &hdr[0..6] != b"LUKS\xba\xbe" || u16::from_be_bytes([hdr[6], hdr[7]]) != 1 {
        return Err(RecoveryError::InvalidFormat(
            "invalid LUKS1 header magic or version".to_string(),
        ));
    }

    let cstr = |s: &[u8]| -> String {
        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
        String::from_utf8_lossy(&s[..end]).trim().to_string()
    };
    let cipher_name = cstr(&hdr[8..40]);
    let cipher_mode = cstr(&hdr[40..72]);
    let hash_spec = cstr(&hdr[72..104]);
    let payload_sectors = u64::from(u32::from_be_bytes([hdr[104], hdr[105], hdr[106], hdr[107]]));
    let key_bytes = u32::from_be_bytes([hdr[108], hdr[109], hdr[110], hdr[111]]) as usize;
    let mk_digest = &hdr[112..132];
    let mk_digest_salt = &hdr[132..164];
    let mk_digest_iter = u64::from(u32::from_be_bytes([hdr[164], hdr[165], hdr[166], hdr[167]]));
    let uuid = cstr(&hdr[168..208]);

    if !matches!(key_bytes, 16 | 24 | 32 | 64) {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported LUKS1 key_bytes {key_bytes}"
        )));
    }
    if mk_digest_iter == 0 || mk_digest_iter > MAX_PBKDF2_ITERATIONS {
        return Err(RecoveryError::InvalidFormat(format!(
            "LUKS1 mk_digest_iter {mk_digest_iter} out of bounds"
        )));
    }
    if !cipher_name.eq_ignore_ascii_case("aes") {
        return Err(RecoveryError::UnsupportedFilesystem(format!(
            "unsupported LUKS1 cipher '{cipher_name}'"
        )));
    }

    let full_cipher = format!("{cipher_name}-{cipher_mode}");
    let pass = Zeroizing::new(credential_bytes(cred));
    let mut saw_active = false;

    for slot_idx in 0..8usize {
        let off = 208 + slot_idx * 48;
        let active = u32::from_be_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]);
        if active != 0x00AC_71F3 {
            continue;
        }
        saw_active = true;
        let iters = u64::from(u32::from_be_bytes([
            hdr[off + 4],
            hdr[off + 5],
            hdr[off + 6],
            hdr[off + 7],
        ]));
        let salt = &hdr[off + 8..off + 40];
        let km_sectors = u64::from(u32::from_be_bytes([
            hdr[off + 40],
            hdr[off + 41],
            hdr[off + 42],
            hdr[off + 43],
        ]));
        let stripes =
            u32::from_be_bytes([hdr[off + 44], hdr[off + 45], hdr[off + 46], hdr[off + 47]])
                as usize;

        if iters == 0 || iters > MAX_PBKDF2_ITERATIONS {
            return Err(RecoveryError::InvalidFormat(format!(
                "LUKS1 keyslot {slot_idx} iterations {iters} out of bounds"
            )));
        }
        if stripes == 0 || stripes > MAX_AF_STRIPES {
            return Err(RecoveryError::InvalidFormat(format!(
                "LUKS1 keyslot {slot_idx} stripes {stripes} out of bounds"
            )));
        }

        let split_len = key_bytes.checked_mul(stripes).ok_or_else(|| {
            RecoveryError::InvalidFormat("LUKS1 AF split length overflow".to_string())
        })?;
        let area_bytes = split_len.div_ceil(512).saturating_mul(512);
        let km_off = km_sectors.saturating_mul(512);
        if area_bytes as u64 > MAX_KEYSLOT_AREA_BYTES
            || km_off.saturating_add(split_len as u64) > total_len
        {
            continue;
        }

        let mut derived = Zeroizing::new(vec![0u8; key_bytes]);
        pbkdf2_by_name(&hash_spec, &pass, salt, iters, &mut derived)?;

        let mut split_buf = Zeroizing::new(vec![0u8; area_bytes]);
        let got = reader.read_exact_or_eof(km_off, &mut split_buf)?;
        if got < split_len {
            continue;
        }

        let slot_mode = parse_luks_cipher_mode(&full_cipher, &derived, 0)?;
        for (sec_idx, chunk) in split_buf.as_chunks_mut::<512>().0.iter_mut().enumerate() {
            decrypt_with_mode(&slot_mode, &derived, sec_idx as u64, chunk)?;
        }
        let candidate_mk =
            af_merge_with_hash(&split_buf[..split_len], key_bytes, stripes, &hash_spec)?;
        split_buf.zeroize();
        derived.zeroize();

        let mut digest_actual = Zeroizing::new([0u8; 20]);
        pbkdf2_by_name(
            &hash_spec,
            &candidate_mk,
            mk_digest_salt,
            mk_digest_iter,
            &mut *digest_actual,
        )?;
        if constant_time_eq(&*digest_actual, mk_digest) {
            let data_offset = payload_sectors.saturating_mul(512);
            let vol_mode = parse_luks_cipher_mode(&full_cipher, &candidate_mk, 0)?;
            let key_bits = u16::try_from(key_bytes.saturating_mul(8)).unwrap_or(256);
            let info = UnlockVolumeInfo {
                session_id: None,
                container_kind: EncryptedContainerKind::Luks2,
                cipher: full_cipher,
                key_bits,
                sector_size: 512,
                volume_size_bytes: total_len.saturating_sub(data_offset),
                volume_uuid: if uuid.is_empty() { None } else { Some(uuid) },
                label: None,
                read_only: true,
                warnings: vec!["Unlocked LUKS1 container in RAM.".to_string()],
            };
            return Ok(UnlockedVolumeReadAt {
                inner: reader,
                data_offset,
                info,
                extended_kind: ExtendedContainerKind::Luks1,
                cipher_mode: vol_mode,
                volume_key: candidate_mk,
                plaintext_ranges: Vec::new(),
                relocated_header: None,
            });
        }
    }

    if !saw_active {
        return Err(RecoveryError::InvalidFormat(
            "LUKS1 header has no active keyslots".to_string(),
        ));
    }
    Err(RecoveryError::PermissionDenied {
        path: std::path::PathBuf::from("LUKS1"),
        hint: "Invalid LUKS1 passphrase or keyfile.".to_string(),
    })
}

/// Applies VeraCrypt XTS header encryption/decryption over bytes `64..512` (data unit `0`,
/// starting at AES block index `4` after the 64-byte plaintext salt).
pub fn veracrypt_xts_crypt_header(
    header_key_64: &[u8],
    header_512: &mut [u8; 512],
    encrypt: bool,
) -> Result<(), RecoveryError> {
    if header_key_64.len() != 64 {
        return Err(RecoveryError::InvalidFormat(
            "VeraCrypt header XTS requires 64-byte key".to_string(),
        ));
    }
    let aes1 = AesKey::new(&header_key_64[..32])?;
    let aes2 = AesKey::new(&header_key_64[32..64])?;
    let mut tweak = [0u8; 16];
    aes2.encrypt_block(&mut tweak);
    for _ in 0..4 {
        gf128_mul_alpha(&mut tweak);
    }

    for off in (64..512).step_by(16) {
        let mut blk = [0u8; 16];
        for j in 0..16 {
            blk[j] = header_512[off + j] ^ tweak[j];
        }
        if encrypt {
            aes1.encrypt_block(&mut blk);
        } else {
            aes1.decrypt_block(&mut blk);
        }
        for j in 0..16 {
            header_512[off + j] = blk[j] ^ tweak[j];
        }
        gf128_mul_alpha(&mut tweak);
    }
    Ok(())
}

/// Unlocks a **VeraCrypt** volume via 512-byte encrypted header trial decryption (PBKDF2-HMAC-SHA512
/// + PIM + AES-256-XTS) strictly read-only in RAM.
pub fn unlock_veracrypt_in_ram(
    reader: Arc<dyn ReadAt>,
    cred: &UnlockCredential,
    opts: VeraCryptUnlockOptions,
) -> Result<UnlockedVolumeReadAt, RecoveryError> {
    let total_len = reader.len()?;
    if opts.header_offset.saturating_add(512) > total_len {
        return Err(RecoveryError::InvalidFormat(
            "source too small for 512-byte VeraCrypt header".to_string(),
        ));
    }
    let mut hdr = Zeroizing::new([0u8; 512]);
    if reader.read_exact_or_eof(opts.header_offset, &mut *hdr)? < 512 {
        return Err(RecoveryError::InvalidFormat(
            "truncated VeraCrypt header".to_string(),
        ));
    }

    let iterations = opts.custom_iterations.unwrap_or_else(|| match opts.pim {
        Some(p) if p > 0 => 15_000u64.saturating_add(u64::from(p).saturating_mul(1_000)),
        _ => 500_000,
    });
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(RecoveryError::InvalidFormat(format!(
            "VeraCrypt PBKDF2 iterations {iterations} out of bounds"
        )));
    }

    let salt = hdr[0..64].to_vec();
    let pass = Zeroizing::new(credential_bytes(cred));
    let mut header_key = Zeroizing::new([0u8; 64]);
    pbkdf2_hmac_sha512(&pass, &salt, iterations, &mut *header_key)?;

    veracrypt_xts_crypt_header(&*header_key, &mut hdr, false)?;
    header_key.zeroize();

    if &hdr[64..68] != b"VERA" {
        return Err(RecoveryError::PermissionDenied {
            path: std::path::PathBuf::from("VeraCrypt"),
            hint: "VeraCrypt header trial decryption failed (wrong passphrase/PIM or non-VeraCrypt header)."
                .to_string(),
        });
    }

    let expected_key_crc = u32::from_be_bytes([hdr[72], hdr[73], hdr[74], hdr[75]]);
    let actual_key_crc = crc32fast::hash(&hdr[256..512]);
    let expected_hdr_crc = u32::from_be_bytes([hdr[252], hdr[253], hdr[254], hdr[255]]);
    let actual_hdr_crc = crc32fast::hash(&hdr[64..252]);
    if expected_key_crc != actual_key_crc || expected_hdr_crc != actual_hdr_crc {
        return Err(RecoveryError::InvalidFormat(
            "VeraCrypt decrypted header CRC-32 verification failed".to_string(),
        ));
    }

    let volume_size = u64::from_be_bytes(arr8(&*hdr, 100));
    let enc_area_start = u64::from_be_bytes(arr8(&*hdr, 108));
    let enc_area_len = u64::from_be_bytes(arr8(&*hdr, 116));
    let raw_sec = u32::from_be_bytes([hdr[128], hdr[129], hdr[130], hdr[131]]);
    let sector_size = if raw_sec >= 512 && raw_sec.is_power_of_two() && raw_sec <= 4096 {
        raw_sec
    } else {
        512
    };

    let data_len = if enc_area_len > 0 {
        enc_area_len
    } else if volume_size > 0 {
        volume_size
    } else {
        total_len.saturating_sub(enc_area_start)
    };
    let iv_tweak = enc_area_start / u64::from(sector_size);
    let master_key = Zeroizing::new(hdr[256..320].to_vec());

    let info = UnlockVolumeInfo {
        session_id: None,
        container_kind: EncryptedContainerKind::Luks2,
        cipher: "veracrypt-aes-xts-256".to_string(),
        key_bits: 512,
        sector_size,
        volume_size_bytes: data_len.min(total_len.saturating_sub(enc_area_start)),
        volume_uuid: None,
        label: None,
        read_only: true,
        warnings: vec!["Unlocked VeraCrypt volume in RAM via trial header decryption.".to_string()],
    };

    Ok(UnlockedVolumeReadAt {
        inner: reader,
        data_offset: enc_area_start,
        info,
        extended_kind: ExtendedContainerKind::VeraCrypt,
        cipher_mode: VolumeCipherMode::AesXts { iv_tweak },
        volume_key: master_key,
        plaintext_ranges: Vec::new(),
        relocated_header: None,
    })
}

/// Unlocks an **Apple CoreStorage** encrypted Logical Volume (`"CS"` PV header at `0x58` -> LVG/LVF
/// XML plist metadata + PBKDF2-HMAC-SHA256 + RFC 3394 KEK/VEK unwrap + AES-XTS) in RAM.
pub fn unlock_corestorage_in_ram(
    reader: Arc<dyn ReadAt>,
    cred: &UnlockCredential,
) -> Result<UnlockedVolumeReadAt, RecoveryError> {
    let total_len = reader.len()?;
    let mut pv_hdr = [0u8; 512];
    if reader.read_exact_or_eof(0, &mut pv_hdr)? < 512 || &pv_hdr[0x58..0x5A] != b"CS" {
        return Err(RecoveryError::InvalidFormat(
            "invalid Apple CoreStorage PV header (missing 'CS' magic at 0x58)".to_string(),
        ));
    }

    let raw_bs = u32::from_le_bytes([pv_hdr[60], pv_hdr[61], pv_hdr[62], pv_hdr[63]]);
    let block_size = if raw_bs >= 512 && raw_bs.is_power_of_two() && raw_bs <= 65536 {
        u64::from(raw_bs)
    } else {
        4096
    };

    let mut plist_text: Option<String> = None;
    for slot in 0..4usize {
        let off_ptr = 96 + slot * 8;
        let blk_idx = u64::from_le_bytes(arr8(&pv_hdr, off_ptr));
        if blk_idx == 0 {
            continue;
        }
        let byte_off = blk_idx.saturating_mul(block_size);
        if byte_off >= total_len {
            continue;
        }
        let read_len = usize::try_from((total_len - byte_off).min(256 * 1024)).unwrap_or(0);
        if read_len < 32 {
            continue;
        }
        let mut buf = vec![0u8; read_len];
        if reader.read_exact_or_eof(byte_off, &mut buf)? < 32 {
            continue;
        }
        let text = String::from_utf8_lossy(&buf);
        if text.contains("<plist") && text.contains("WrappedVolumeKey") {
            let end_idx = text
                .find("</plist>")
                .map_or(text.len(), |p| p + "</plist>".len());
            plist_text = Some(text[..end_idx].to_string());
            break;
        }
    }

    let plist = plist_text.ok_or_else(|| {
        RecoveryError::InvalidFormat(
            "Apple CoreStorage metadata plist with LVF EncryptionContext not found".to_string(),
        )
    })?;

    let salt_b64 = extract_plist_tag_value(&plist, "Salt", "data").ok_or_else(|| {
        RecoveryError::InvalidFormat("CoreStorage metadata missing PBKDF2 Salt".to_string())
    })?;
    let wrapped_kek_b64 =
        extract_plist_tag_value(&plist, "WrappedKEK", "data").ok_or_else(|| {
            RecoveryError::InvalidFormat("CoreStorage metadata missing WrappedKEK".to_string())
        })?;
    let wrapped_vk_b64 =
        extract_plist_tag_value(&plist, "WrappedVolumeKey", "data").ok_or_else(|| {
            RecoveryError::InvalidFormat(
                "CoreStorage metadata missing WrappedVolumeKey".to_string(),
            )
        })?;
    let iter_str = extract_plist_tag_value(&plist, "Iterations", "integer").ok_or_else(|| {
        RecoveryError::InvalidFormat("CoreStorage metadata missing PBKDF2 Iterations".to_string())
    })?;
    let iterations = iter_str.trim().parse::<u64>().map_err(|_| {
        RecoveryError::InvalidFormat("invalid CoreStorage PBKDF2 Iterations".to_string())
    })?;

    let salt = decode_base64(salt_b64.trim())?;
    let wrapped_kek = decode_base64(wrapped_kek_b64.trim())?;
    let wrapped_vk = decode_base64(wrapped_vk_b64.trim())?;
    let lv_offset = extract_plist_tag_value(&plist, "ExtentOffset", "integer")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(block_size);
    let lv_size = extract_plist_tag_value(&plist, "ExtentSize", "integer")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or_else(|| total_len.saturating_sub(lv_offset));
    let lv_uuid = extract_plist_tag_value(&plist, "VolumeUUID", "string");

    let pass = Zeroizing::new(credential_bytes(cred));
    let mut pass_kek = Zeroizing::new([0u8; 16]);
    pbkdf2_hmac_sha256(&pass, &salt, iterations, &mut *pass_kek)?;

    let kek =
        aes_key_unwrap(&*pass_kek, &wrapped_kek).map_err(|_| RecoveryError::PermissionDenied {
            path: std::path::PathBuf::from("CoreStorage"),
            hint: "Invalid CoreStorage passphrase or recovery key (KEK unwrap failed).".to_string(),
        })?;
    let raw_vk = aes_key_unwrap(&kek, &wrapped_vk).map_err(|_| {
        RecoveryError::InvalidFormat("CoreStorage LVF WrappedVolumeKey unwrap failed".to_string())
    })?;

    let xts_key = if raw_vk.len() >= 32 {
        Zeroizing::new(raw_vk[..32].to_vec())
    } else if raw_vk.len() >= 16 {
        let mut combined = Zeroizing::new(vec![0u8; 32]);
        combined[..16].copy_from_slice(&raw_vk[..16]);
        let tweak_hash = sha256_bytes(lv_uuid.as_deref().unwrap_or("CoreStorage").as_bytes());
        combined[16..32].copy_from_slice(&tweak_hash[..16]);
        combined
    } else {
        return Err(RecoveryError::InvalidFormat(
            "CoreStorage unwrapped volume key too short".to_string(),
        ));
    };

    let info = UnlockVolumeInfo {
        session_id: None,
        container_kind: EncryptedContainerKind::FileVault,
        cipher: "corestorage-aes-xts-128".to_string(),
        key_bits: 256,
        sector_size: 512,
        volume_size_bytes: lv_size.min(total_len.saturating_sub(lv_offset)),
        volume_uuid: lv_uuid,
        label: None,
        read_only: true,
        warnings: vec!["Unlocked Apple CoreStorage LVF volume in RAM.".to_string()],
    };

    Ok(UnlockedVolumeReadAt {
        inner: reader,
        data_offset: lv_offset,
        info,
        extended_kind: ExtendedContainerKind::CoreStorage,
        cipher_mode: VolumeCipherMode::AesXts { iv_tweak: 0 },
        volume_key: xts_key,
        plaintext_ranges: Vec::new(),
        relocated_header: None,
    })
}

fn extract_plist_tag_value(plist: &str, key_name: &str, value_tag: &str) -> Option<String> {
    let key_marker = format!("<key>{key_name}</key>");
    let key_pos = plist.find(&key_marker)?;
    let after_key = &plist[key_pos + key_marker.len()..];
    let open_tag = format!("<{value_tag}>");
    let close_tag = format!("</{value_tag}>");
    let open_pos = after_key.find(&open_tag)?;
    let val_start = open_pos + open_tag.len();
    let close_pos = after_key[val_start..].find(&close_tag)?;
    Some(after_key[val_start..val_start + close_pos].to_string())
}

fn pbkdf2_by_name(
    hash_name: &str,
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), RecoveryError> {
    match hash_name.to_ascii_lowercase().as_str() {
        "sha256" => pbkdf2_hmac_sha256(password, salt, iterations, out),
        "sha512" => pbkdf2_hmac_sha512(password, salt, iterations, out),
        "sha1" => pbkdf2_hmac_sha1(password, salt, iterations, out),
        other => Err(RecoveryError::UnsupportedFilesystem(format!(
            "unsupported PBKDF2 hash '{other}'"
        ))),
    }
}

fn af_merge_with_hash(
    split_buf: &[u8],
    key_size: usize,
    stripes: usize,
    hash_name: &str,
) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    if hash_name.eq_ignore_ascii_case("sha256") {
        return af_merge(split_buf, key_size, stripes);
    }
    if stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(RecoveryError::InvalidFormat(format!(
            "AF stripes {stripes} outside safe range 1..={MAX_AF_STRIPES}"
        )));
    }
    let expected = key_size
        .checked_mul(stripes)
        .ok_or_else(|| RecoveryError::InvalidFormat("AF merge size overflow".to_string()))?;
    if split_buf.len() != expected {
        return Err(RecoveryError::InvalidFormat(
            "AF split buffer length mismatch".to_string(),
        ));
    }
    let mut acc = Zeroizing::new(vec![0u8; key_size]);
    for stripe in 0..stripes {
        let s_off = stripe * key_size;
        for j in 0..key_size {
            acc[j] ^= split_buf[s_off + j];
        }
        if stripe + 1 < stripes {
            af_diffuse_by_hash(&mut acc, hash_name)?;
        }
    }
    Ok(acc)
}

fn af_diffuse_by_hash(buf: &mut [u8], hash_name: &str) -> Result<(), RecoveryError> {
    let digest_len = if hash_name.eq_ignore_ascii_case("sha512") {
        64
    } else if hash_name.eq_ignore_ascii_case("sha1") {
        20
    } else {
        32
    };
    let blocks = buf.len().div_ceil(digest_len);
    let mut out = Zeroizing::new(Vec::with_capacity(buf.len()));
    for iv in 0..blocks {
        let rem = (buf.len() - iv * digest_len).min(digest_len);
        let mut msg = Zeroizing::new(Vec::with_capacity(4 + rem));
        msg.extend_from_slice(&(iv as u32).to_be_bytes());
        msg.extend_from_slice(&buf[iv * digest_len..iv * digest_len + rem]);
        if digest_len == 64 {
            let d = Zeroizing::new(sha512_bytes(&msg));
            out.extend_from_slice(&d[..rem]);
        } else if digest_len == 20 {
            let d = Zeroizing::new(sha1_bytes(&msg));
            out.extend_from_slice(&d[..rem]);
        } else {
            let d = Zeroizing::new(sha256_bytes(&msg));
            out.extend_from_slice(&d[..rem]);
        }
    }
    buf.copy_from_slice(&out);
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-Rust SHA-512 & SHA-1 + PBKDF2-HMAC-SHA512 / PBKDF2-HMAC-SHA1
// ---------------------------------------------------------------------------

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

fn sha512_bytes(input: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let mut padded = Zeroizing::new(Vec::with_capacity(input.len() + 128));
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 128) != 112 {
        padded.push(0);
    }
    let bit_len = (input.len() as u128).saturating_mul(8);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u64; 80];
    for blk in padded.as_chunks::<128>().0 {
        for (i, wi) in w.iter_mut().enumerate().take(16) {
            *wi = u64::from_be_bytes(arr8(blk, i * 8));
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    w.zeroize();
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha512(key: &[u8], msg1: &[u8], msg2: &[u8]) -> [u8; 64] {
    let mut k_block = Zeroizing::new([0u8; 128]);
    if key.len() > 128 {
        let d = Zeroizing::new(sha512_bytes(key));
        k_block[..64].copy_from_slice(&*d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_buf = Zeroizing::new(Vec::with_capacity(128 + msg1.len() + msg2.len()));
    for &b in k_block.iter() {
        inner_buf.push(b ^ 0x36);
    }
    inner_buf.extend_from_slice(msg1);
    inner_buf.extend_from_slice(msg2);
    let inner_digest = Zeroizing::new(sha512_bytes(&inner_buf));

    let mut outer_buf = Zeroizing::new(Vec::with_capacity(192));
    for &b in k_block.iter() {
        outer_buf.push(b ^ 0x5C);
    }
    outer_buf.extend_from_slice(&*inner_digest);
    sha512_bytes(&outer_buf)
}

/// RFC 8018 PBKDF2-HMAC-SHA512 with strict DoS bound `iterations <= 10_000_000`.
pub fn pbkdf2_hmac_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), RecoveryError> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(RecoveryError::InvalidFormat(format!(
            "PBKDF2-SHA512 iterations {iterations} outside safe range 1..={MAX_PBKDF2_ITERATIONS}"
        )));
    }
    let mut block_idx = 1u32;
    let mut written = 0usize;
    let mut u = Zeroizing::new([0u8; 64]);
    let mut t = Zeroizing::new([0u8; 64]);
    while written < out.len() {
        *u = hmac_sha512(password, salt, &block_idx.to_be_bytes());
        *t = *u;
        for _ in 1..iterations {
            *u = hmac_sha512(password, &*u, &[]);
            for j in 0..64 {
                t[j] ^= u[j];
            }
        }
        let take = (out.len() - written).min(64);
        out[written..written + take].copy_from_slice(&t[..take]);
        written += take;
        block_idx = block_idx.saturating_add(1);
    }
    Ok(())
}

fn sha1_bytes(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut padded = Zeroizing::new(Vec::with_capacity(input.len() + 64));
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    let bit_len = (input.len() as u64).saturating_mul(8);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for blk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    w.zeroize();
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg1: &[u8], msg2: &[u8]) -> [u8; 20] {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let d = Zeroizing::new(sha1_bytes(key));
        k_block[..20].copy_from_slice(&*d);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_buf = Zeroizing::new(Vec::with_capacity(64 + msg1.len() + msg2.len()));
    for &b in k_block.iter() {
        inner_buf.push(b ^ 0x36);
    }
    inner_buf.extend_from_slice(msg1);
    inner_buf.extend_from_slice(msg2);
    let inner_digest = Zeroizing::new(sha1_bytes(&inner_buf));

    let mut outer_buf = Zeroizing::new(Vec::with_capacity(84));
    for &b in k_block.iter() {
        outer_buf.push(b ^ 0x5C);
    }
    outer_buf.extend_from_slice(&*inner_digest);
    sha1_bytes(&outer_buf)
}

fn pbkdf2_hmac_sha1(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), RecoveryError> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(RecoveryError::InvalidFormat(format!(
            "PBKDF2-SHA1 iterations {iterations} outside safe range 1..={MAX_PBKDF2_ITERATIONS}"
        )));
    }
    let mut block_idx = 1u32;
    let mut written = 0usize;
    let mut u = Zeroizing::new([0u8; 20]);
    let mut t = Zeroizing::new([0u8; 20]);
    while written < out.len() {
        *u = hmac_sha1(password, salt, &block_idx.to_be_bytes());
        *t = *u;
        for _ in 1..iterations {
            *u = hmac_sha1(password, &*u, &[]);
            for j in 0..20 {
                t[j] ^= u[j];
            }
        }
        let take = (out.len() - written).min(20);
        out[written..written + take].copy_from_slice(&t[..take]);
        written += take;
        block_idx = block_idx.saturating_add(1);
    }
    Ok(())
}

struct ApfsKeybagEntry {
    uuid: [u8; 16],
    tag: u16,
    data: Vec<u8>,
}

fn decrypt_and_parse_apfs_keybag(
    raw: &[u8],
    byte_off: u64,
    uuid_candidates: &[[u8; 16]],
) -> Result<Vec<ApfsKeybagEntry>, RecoveryError> {
    if raw.len() < 48 {
        return Err(RecoveryError::InvalidFormat(
            "truncated APFS keybag header".to_string(),
        ));
    }
    let start_sec = byte_off / 512;
    for uuid in uuid_candidates {
        let mut xts_key = Zeroizing::new([0u8; 32]);
        xts_key[..16].copy_from_slice(uuid);
        xts_key[16..].copy_from_slice(uuid);

        for base_tweak in [start_sec, 0u64] {
            let mut dec = Zeroizing::new(raw.to_vec());
            let aligned_len = dec.len() - (dec.len() % 512);
            let mut ok = true;
            for (sub, chunk) in dec[..aligned_len]
                .as_chunks_mut::<512>()
                .0
                .iter_mut()
                .enumerate()
            {
                if aes_xts_decrypt_sector(&*xts_key, base_tweak.wrapping_add(sub as u64), chunk)
                    .is_err()
                {
                    ok = false;
                    break;
                }
            }
            if ok
                && looks_like_apfs_keybag(&dec)
                && let Ok(entries) = parse_apfs_keybag_entries(&dec)
            {
                return Ok(entries);
            }
        }
    }

    Err(RecoveryError::InvalidFormat(
        "failed to decrypt APFS FileVault keybag with container/volume UUID".to_string(),
    ))
}

fn looks_like_apfs_keybag(buf: &[u8]) -> bool {
    if buf.len() < 48 {
        return false;
    }
    let otype = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) & 0xFFFF;
    let otype_full = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    // Container keybag object type `'keys'` (0x6B657973) or volume keybag `'recs'` (0x72656373), or synthetic 0.
    let valid_otype = matches!(otype_full, 0 | 0x6B65_7973 | 0x7265_6373) || otype == 0;
    let version = u16::from_le_bytes([buf[32], buf[33]]);
    let nkeys = u16::from_le_bytes([buf[34], buf[35]]);
    let nbytes = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]) as usize;
    valid_otype
        && version == 2
        && nkeys > 0
        && nkeys <= 128
        && nbytes >= 24
        && 48 + nbytes <= buf.len()
}

fn collect_plaintext_apfs_omap_ranges(
    reader: &dyn ReadAt,
    bs_u64: u64,
    block_count: u64,
    omap_paddr: u64,
    plaintext_ranges: &mut Vec<Range<u64>>,
) {
    let Ok(bs_usize) = usize::try_from(bs_u64) else {
        return;
    };
    let mut buf = vec![0u8; bs_usize];
    if reader
        .read_exact_or_eof(omap_paddr.saturating_mul(bs_u64), &mut buf)
        .unwrap_or(0)
        < 56
    {
        return;
    }
    let otype = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) & 0xFFFF;
    if otype != 0x000B {
        return;
    }
    let omap_off = omap_paddr.saturating_mul(bs_u64);
    plaintext_ranges.push(omap_off..omap_off + bs_u64);

    let tree_paddr = u64::from_le_bytes(arr8(&buf, 48));
    if tree_paddr == 0 || tree_paddr >= block_count {
        return;
    }

    let mut stack = vec![tree_paddr];
    let mut visited = std::collections::HashSet::new();
    while let Some(node_paddr) = stack.pop() {
        if visited.len() >= 65_536 || node_paddr == 0 || node_paddr >= block_count {
            continue;
        }
        if !visited.insert(node_paddr) {
            continue;
        }
        let node_off = node_paddr.saturating_mul(bs_u64);
        let got = reader.read_exact_or_eof(node_off, &mut buf).unwrap_or(0);
        if got < 56 {
            continue;
        }
        let ntype = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) & 0xFFFF;
        if ntype != 0x0002 && ntype != 0x0003 {
            continue;
        }
        plaintext_ranges.push(node_off..node_off + bs_u64);

        let flags = u16::from_le_bytes([buf[32], buf[33]]);
        let level = u16::from_le_bytes([buf[34], buf[35]]);
        let is_leaf = level == 0 || (flags & 0x0002) != 0;
        if is_leaf {
            continue;
        }
        let is_fixed = (flags & 0x0004) != 0;
        let is_root = (flags & 0x0001) != 0;
        let nkeys = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]) as usize;
        let toc_off = 56 + usize::from(u16::from_le_bytes([buf[40], buf[41]]));
        let toc_len = usize::from(u16::from_le_bytes([buf[42], buf[43]]));
        let key_base = toc_off + toc_len;
        let val_end = if is_root { got.saturating_sub(40) } else { got };

        for i in 0..nkeys.min(4096) {
            let (v_off, v_len) = if is_fixed {
                let rec = toc_off + i * 4;
                if rec + 4 > key_base || rec + 4 > got {
                    break;
                }
                (
                    usize::from(u16::from_le_bytes([buf[rec + 2], buf[rec + 3]])),
                    8usize,
                )
            } else {
                let rec = toc_off + i * 8;
                if rec + 8 > key_base || rec + 8 > got {
                    break;
                }
                (
                    usize::from(u16::from_le_bytes([buf[rec + 4], buf[rec + 5]])),
                    usize::from(u16::from_le_bytes([buf[rec + 6], buf[rec + 7]])),
                )
            };
            if v_len >= 8
                && let Some(v_start) = val_end.checked_sub(v_off)
                && v_start + 8 <= val_end
            {
                let child = u64::from_le_bytes(arr8(&buf, v_start));
                stack.push(child);
            }
        }
    }
}

fn parse_apfs_keybag_entries(buf: &[u8]) -> Result<Vec<ApfsKeybagEntry>, RecoveryError> {
    if buf.len() < 48 {
        return Err(RecoveryError::InvalidFormat(
            "truncated APFS keybag header".to_string(),
        ));
    }
    let version = u16::from_le_bytes([buf[32], buf[33]]);
    if version != 2 {
        return Err(RecoveryError::InvalidFormat(format!(
            "unsupported APFS keybag version {version}"
        )));
    }
    let nkeys = usize::from(u16::from_le_bytes([buf[34], buf[35]]));
    let nbytes = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]) as usize;
    let end = 48usize.saturating_add(nbytes).min(buf.len());
    let mut pos = 48usize;
    let mut out = Vec::with_capacity(nkeys);

    for _ in 0..nkeys {
        if pos + 24 > end {
            return Err(RecoveryError::InvalidFormat(
                "truncated APFS keybag entry".to_string(),
            ));
        }
        let mut ke_uuid = [0u8; 16];
        ke_uuid.copy_from_slice(&buf[pos..pos + 16]);
        let ke_tag = u16::from_le_bytes([buf[pos + 16], buf[pos + 17]]);
        let ke_len = usize::from(u16::from_le_bytes([buf[pos + 18], buf[pos + 19]]));
        if pos + 24 + ke_len > end {
            return Err(RecoveryError::InvalidFormat(
                "APFS keybag entry length exceeds bounds".to_string(),
            ));
        }
        out.push(ApfsKeybagEntry {
            uuid: ke_uuid,
            tag: ke_tag,
            data: buf[pos + 24..pos + 24 + ke_len].to_vec(),
        });
        let padded = (24 + ke_len + 15) & !15;
        pos = pos.saturating_add(padded);
    }

    Ok(out)
}

struct ApfsKekBlob {
    iterations: u64,
    salt: Vec<u8>,
    wrapped_kek: Vec<u8>,
}

fn parse_apfs_kek_blob(data: &[u8]) -> Result<ApfsKekBlob, RecoveryError> {
    // Parse ASN.1 DER SEQUENCE containing wrapped_kek (24 or 40 bytes), iterations (INTEGER),
    // and salt (OCTET STRING, typically 16 bytes).
    let mut octets: Vec<Vec<u8>> = Vec::new();
    let mut ints: Vec<u64> = Vec::new();
    collect_der_primitives(data, 0, &mut octets, &mut ints);

    let wrapped_kek = octets
        .iter()
        .find(|o| o.len() == 24 || o.len() == 40)
        .cloned()
        .ok_or_else(|| {
            RecoveryError::InvalidFormat("APFS KEK blob missing wrapped key".to_string())
        })?;
    let salt = octets
        .iter()
        .find(|o| o.len() == 16 && *o != &wrapped_kek)
        .or_else(|| octets.iter().rfind(|o| *o != &wrapped_kek && !o.is_empty()))
        .cloned()
        .ok_or_else(|| RecoveryError::InvalidFormat("APFS KEK blob missing salt".to_string()))?;
    let iterations = ints.into_iter().find(|&v| v > 0).ok_or_else(|| {
        RecoveryError::InvalidFormat("APFS KEK blob missing iterations".to_string())
    })?;

    Ok(ApfsKekBlob {
        iterations,
        salt,
        wrapped_kek,
    })
}

fn extract_apfs_wrapped_vek(raw: &[u8]) -> &[u8] {
    if raw.len() == 24 || raw.len() == 40 {
        return raw;
    }
    let mut octets = Vec::new();
    let mut ints = Vec::new();
    collect_der_primitives(raw, 0, &mut octets, &mut ints);
    if let Some(found) = octets.iter().find(|o| o.len() == 24 || o.len() == 40) {
        // Locate slice inside `raw`
        if let Some(pos) = raw.windows(found.len()).position(|w| w == found.as_slice()) {
            return &raw[pos..pos + found.len()];
        }
    }
    raw
}

fn collect_der_primitives(buf: &[u8], depth: u8, octets: &mut Vec<Vec<u8>>, ints: &mut Vec<u64>) {
    if depth > 6 {
        return;
    }
    let mut pos = 0usize;
    while pos + 2 <= buf.len() {
        let tag = buf[pos];
        pos += 1;
        let len_byte = buf[pos];
        pos += 1;
        let len = if (len_byte & 0x80) == 0 {
            usize::from(len_byte)
        } else {
            let n_bytes = usize::from(len_byte & 0x7F);
            if n_bytes == 0 || n_bytes > 4 || pos + n_bytes > buf.len() {
                break;
            }
            let mut l = 0usize;
            for &b in &buf[pos..pos + n_bytes] {
                l = (l << 8) | usize::from(b);
            }
            pos += n_bytes;
            l
        };
        if pos + len > buf.len() {
            break;
        }
        let val = &buf[pos..pos + len];
        let is_constructed = (tag & 0x20) != 0;
        if is_constructed {
            collect_der_primitives(val, depth + 1, octets, ints);
        } else if tag == 0x02 && !val.is_empty() && val.len() <= 8 {
            let mut acc = 0u64;
            for &b in val {
                acc = (acc << 8) | u64::from(b);
            }
            ints.push(acc);
        } else if (tag == 0x04 || (tag & 0xC0) == 0x80) && !val.is_empty() {
            // Accept OCTET STRING (0x04) or context-specific primitive (e.g. [0]/[1]/[2]/[3]).
            if tag == 0x82 && val.len() <= 8 && !val.is_empty() {
                let mut acc = 0u64;
                for &b in val {
                    acc = (acc << 8) | u64::from(b);
                }
                ints.push(acc);
            } else {
                octets.push(val.to_vec());
            }
        }
        pos += len;
    }
}

// ---------------------------------------------------------------------------
// 4. Pure-Rust Cryptographic Primitives (FIPS 197 AES, XTS, CBC, CCM, RFC 3394,
//    HMAC-SHA256, PBKDF2-HMAC-SHA256, BLAKE2b, Argon2id, AFsplitter)
// ---------------------------------------------------------------------------

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const AES_RCON: [u8; 11] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
];

#[inline]
const fn gf_mul2(x: u8) -> u8 {
    let hi = x & 0x80;
    let s = x << 1;
    if hi != 0 { s ^ 0x1B } else { s }
}

#[inline]
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = gf_mul2(a);
        b >>= 1;
        i += 1;
    }
    p
}

/// Expanded FIPS 197 AES-128 / AES-192 / AES-256 key schedule (zeroized on drop).
pub struct AesKey {
    rounds: usize,
    rk: Zeroizing<Vec<[u8; 16]>>,
}

impl AesKey {
    /// Expands a 16-, 24-, or 32-byte AES key.
    pub fn new(key: &[u8]) -> Result<Self, RecoveryError> {
        let (nk, rounds) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            other => {
                return Err(RecoveryError::InvalidFormat(format!(
                    "invalid AES key length {other} bytes (expected 16, 24, or 32)"
                )));
            }
        };
        let total_words = 4 * (rounds + 1);
        let mut w = Zeroizing::new(vec![[0u8; 4]; total_words]);
        for i in 0..nk {
            w[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i.is_multiple_of(nk) {
                temp = [
                    AES_SBOX[usize::from(temp[1])] ^ AES_RCON[i / nk],
                    AES_SBOX[usize::from(temp[2])],
                    AES_SBOX[usize::from(temp[3])],
                    AES_SBOX[usize::from(temp[0])],
                ];
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    AES_SBOX[usize::from(temp[0])],
                    AES_SBOX[usize::from(temp[1])],
                    AES_SBOX[usize::from(temp[2])],
                    AES_SBOX[usize::from(temp[3])],
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ temp[j];
            }
        }

        let mut rk = Zeroizing::new(vec![[0u8; 16]; rounds + 1]);
        for r in 0..=rounds {
            for c in 0..4 {
                rk[r][c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c]);
            }
        }
        Ok(Self { rounds, rk })
    }

    /// Encrypts a single 16-byte block in place (FIPS 197 Cipher).
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut s = *block;
        add_round_key(&mut s, &self.rk[0]);
        for r in 1..self.rounds {
            for b in &mut s {
                *b = AES_SBOX[usize::from(*b)];
            }
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, &self.rk[r]);
        }
        for b in &mut s {
            *b = AES_SBOX[usize::from(*b)];
        }
        shift_rows(&mut s);
        add_round_key(&mut s, &self.rk[self.rounds]);
        *block = s;
    }

    /// Decrypts a single 16-byte block in place (FIPS 197 InvCipher).
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut s = *block;
        add_round_key(&mut s, &self.rk[self.rounds]);
        for r in (1..self.rounds).rev() {
            inv_shift_rows(&mut s);
            for b in &mut s {
                *b = AES_INV_SBOX[usize::from(*b)];
            }
            add_round_key(&mut s, &self.rk[r]);
            inv_mix_columns(&mut s);
        }
        inv_shift_rows(&mut s);
        for b in &mut s {
            *b = AES_INV_SBOX[usize::from(*b)];
        }
        add_round_key(&mut s, &self.rk[0]);
        *block = s;
    }
}

#[inline]
fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

#[inline]
fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[5];
    s[5] = t[9];
    s[9] = t[13];
    s[13] = t[1];

    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];

    s[3] = t[15];
    s[7] = t[3];
    s[11] = t[7];
    s[15] = t[11];
}

#[inline]
fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1] = t[13];
    s[5] = t[1];
    s[9] = t[5];
    s[13] = t[9];

    s[2] = t[10];
    s[6] = t[14];
    s[10] = t[2];
    s[14] = t[6];

    s[3] = t[7];
    s[7] = t[11];
    s[11] = t[15];
    s[15] = t[3];
}

#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        s[i] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
        s[i + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
        s[i + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
        s[i + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
    }
}

#[inline]
fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = s[i];
        let a1 = s[i + 1];
        let a2 = s[i + 2];
        let a3 = s[i + 3];
        s[i] = gf_mul(a0, 0x0E) ^ gf_mul(a1, 0x0B) ^ gf_mul(a2, 0x0D) ^ gf_mul(a3, 0x09);
        s[i + 1] = gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0E) ^ gf_mul(a2, 0x0B) ^ gf_mul(a3, 0x0D);
        s[i + 2] = gf_mul(a0, 0x0D) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0E) ^ gf_mul(a3, 0x0B);
        s[i + 3] = gf_mul(a0, 0x0B) ^ gf_mul(a1, 0x0D) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0E);
    }
}

#[inline]
fn gf128_mul_alpha(t: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in t.iter_mut() {
        let next_carry = (*byte >> 7) & 1;
        *byte = (*byte << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 {
        t[0] ^= 0x87;
    }
}

/// IEEE P1619 AES-XTS sector encryption (`key` is 32 bytes for XTS-128 or 64 bytes for XTS-256).
pub fn aes_xts_encrypt_sector(
    key: &[u8],
    sector_tweak: u64,
    buf: &mut [u8],
) -> Result<(), RecoveryError> {
    if key.len() != 32 && key.len() != 64 {
        return Err(RecoveryError::InvalidFormat(
            "AES-XTS requires 32-byte or 64-byte key".to_string(),
        ));
    }
    if buf.len() < 16 {
        return Err(RecoveryError::InvalidFormat(
            "AES-XTS sector must be at least 16 bytes".to_string(),
        ));
    }
    let half = key.len() / 2;
    let aes1 = AesKey::new(&key[..half])?;
    let aes2 = AesKey::new(&key[half..])?;

    let mut tweak = [0u8; 16];
    tweak[..8].copy_from_slice(&sector_tweak.to_le_bytes());
    aes2.encrypt_block(&mut tweak);

    let full_blocks = buf.len() / 16;
    let tail = buf.len() % 16;
    let main_blocks = if tail == 0 {
        full_blocks
    } else {
        full_blocks - 1
    };

    for i in 0..main_blocks {
        let off = i * 16;
        let mut blk = [0u8; 16];
        for j in 0..16 {
            blk[j] = buf[off + j] ^ tweak[j];
        }
        aes1.encrypt_block(&mut blk);
        for j in 0..16 {
            buf[off + j] = blk[j] ^ tweak[j];
        }
        gf128_mul_alpha(&mut tweak);
    }

    if tail > 0 {
        let m_off = main_blocks * 16;
        let mut blk = [0u8; 16];
        for j in 0..16 {
            blk[j] = buf[m_off + j] ^ tweak[j];
        }
        aes1.encrypt_block(&mut blk);
        let mut c_m = [0u8; 16];
        for j in 0..16 {
            c_m[j] = blk[j] ^ tweak[j];
        }
        gf128_mul_alpha(&mut tweak);

        let last_off = m_off + 16;
        let mut padded = [0u8; 16];
        padded[..tail].copy_from_slice(&buf[last_off..last_off + tail]);
        padded[tail..].copy_from_slice(&c_m[tail..]);
        buf[last_off..last_off + tail].copy_from_slice(&c_m[..tail]);

        for j in 0..16 {
            padded[j] ^= tweak[j];
        }
        aes1.encrypt_block(&mut padded);
        for j in 0..16 {
            buf[m_off + j] = padded[j] ^ tweak[j];
        }
    }

    Ok(())
}

/// IEEE P1619 AES-XTS sector decryption (`key` is 32 bytes for XTS-128 or 64 bytes for XTS-256).
pub fn aes_xts_decrypt_sector(
    key: &[u8],
    sector_tweak: u64,
    buf: &mut [u8],
) -> Result<(), RecoveryError> {
    if key.len() != 32 && key.len() != 64 {
        return Err(RecoveryError::InvalidFormat(
            "AES-XTS requires 32-byte or 64-byte key".to_string(),
        ));
    }
    if buf.len() < 16 {
        return Err(RecoveryError::InvalidFormat(
            "AES-XTS sector must be at least 16 bytes".to_string(),
        ));
    }
    let half = key.len() / 2;
    let aes1 = AesKey::new(&key[..half])?;
    let aes2 = AesKey::new(&key[half..])?;

    let mut tweak = [0u8; 16];
    tweak[..8].copy_from_slice(&sector_tweak.to_le_bytes());
    aes2.encrypt_block(&mut tweak);

    let full_blocks = buf.len() / 16;
    let tail = buf.len() % 16;
    let main_blocks = if tail == 0 {
        full_blocks
    } else {
        full_blocks - 1
    };

    for i in 0..main_blocks {
        let off = i * 16;
        let mut blk = [0u8; 16];
        for j in 0..16 {
            blk[j] = buf[off + j] ^ tweak[j];
        }
        aes1.decrypt_block(&mut blk);
        for j in 0..16 {
            buf[off + j] = blk[j] ^ tweak[j];
        }
        gf128_mul_alpha(&mut tweak);
    }

    if tail > 0 {
        let mut tweak_next = tweak;
        gf128_mul_alpha(&mut tweak_next);

        let m_off = main_blocks * 16;
        let last_off = m_off + 16;
        let mut blk = [0u8; 16];
        for j in 0..16 {
            blk[j] = buf[m_off + j] ^ tweak_next[j];
        }
        aes1.decrypt_block(&mut blk);
        let mut p_last_pad = [0u8; 16];
        for j in 0..16 {
            p_last_pad[j] = blk[j] ^ tweak_next[j];
        }

        let mut c_m = [0u8; 16];
        c_m[..tail].copy_from_slice(&buf[last_off..last_off + tail]);
        c_m[tail..].copy_from_slice(&p_last_pad[tail..]);
        buf[last_off..last_off + tail].copy_from_slice(&p_last_pad[..tail]);

        for j in 0..16 {
            c_m[j] ^= tweak[j];
        }
        aes1.decrypt_block(&mut c_m);
        for j in 0..16 {
            buf[m_off + j] = c_m[j] ^ tweak[j];
        }
    }

    Ok(())
}

/// AES-CBC encryption in place (`buf.len()` must be a multiple of 16).
pub fn aes_cbc_encrypt_in_place(
    key: &[u8],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), RecoveryError> {
    if !buf.len().is_multiple_of(16) {
        return Err(RecoveryError::InvalidFormat(
            "AES-CBC buffer must be 16-byte aligned".to_string(),
        ));
    }
    let aes = AesKey::new(key)?;
    let mut prev = *iv;
    for chunk in buf.as_chunks_mut::<16>().0 {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        aes.encrypt_block(&mut blk);
        chunk.copy_from_slice(&blk);
        prev = blk;
    }
    Ok(())
}

/// AES-CBC decryption in place (`buf.len()` must be a multiple of 16).
pub fn aes_cbc_decrypt_in_place(
    key: &[u8],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), RecoveryError> {
    if !buf.len().is_multiple_of(16) {
        return Err(RecoveryError::InvalidFormat(
            "AES-CBC buffer must be 16-byte aligned".to_string(),
        ));
    }
    let aes = AesKey::new(key)?;
    let mut prev = *iv;
    for chunk in buf.as_chunks_mut::<16>().0 {
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);
        let mut pt = ct;
        aes.decrypt_block(&mut pt);
        for i in 0..16 {
            chunk[i] = pt[i] ^ prev[i];
        }
        prev = ct;
    }
    Ok(())
}

/// RFC 3610 AES-CCM authenticated encryption (`nonce.len()` in `7..=13`, 16-byte tag).
pub fn aes_ccm_encrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), RecoveryError> {
    if !(7..=13).contains(&nonce.len()) {
        return Err(RecoveryError::InvalidFormat(
            "AES-CCM nonce must be 7..=13 bytes".to_string(),
        ));
    }
    let l = 15 - nonce.len();
    let max_len = if l >= 8 {
        u128::MAX
    } else {
        (1u128 << (8 * l)) - 1
    };
    if (plaintext.len() as u128) > max_len {
        return Err(RecoveryError::InvalidFormat(format!(
            "AES-CCM plaintext length {} exceeds 2^(8*{l})-1 maximum for {}-byte nonce",
            plaintext.len(),
            nonce.len()
        )));
    }
    let aes = AesKey::new(key)?;
    let tag_full = ccm_cbc_mac(&aes, nonce, l, 16, aad, plaintext);

    let mut out = plaintext.to_vec();
    ccm_ctr_xor(&aes, nonce, l, &mut out);

    let mut s0 = [0u8; 16];
    s0[0] = (l - 1) as u8;
    s0[1..1 + nonce.len()].copy_from_slice(nonce);
    aes.encrypt_block(&mut s0);

    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = tag_full[i] ^ s0[i];
    }
    Ok((out, tag))
}

/// RFC 3610 AES-CCM authenticated decryption (`nonce.len()` in `7..=13`, 16-byte tag).
pub fn aes_ccm_decrypt(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    if !(7..=13).contains(&nonce.len()) {
        return Err(RecoveryError::InvalidFormat(
            "AES-CCM nonce must be 7..=13 bytes".to_string(),
        ));
    }
    let l = 15 - nonce.len();
    let max_len = if l >= 8 {
        u128::MAX
    } else {
        (1u128 << (8 * l)) - 1
    };
    if (ciphertext.len() as u128) > max_len {
        return Err(RecoveryError::InvalidFormat(format!(
            "AES-CCM ciphertext length {} exceeds 2^(8*{l})-1 maximum for {}-byte nonce",
            ciphertext.len(),
            nonce.len()
        )));
    }
    let aes = AesKey::new(key)?;

    let mut s0 = [0u8; 16];
    s0[0] = (l - 1) as u8;
    s0[1..1 + nonce.len()].copy_from_slice(nonce);
    aes.encrypt_block(&mut s0);

    let mut pt = Zeroizing::new(ciphertext.to_vec());
    ccm_ctr_xor(&aes, nonce, l, &mut pt);

    let mac = ccm_cbc_mac(&aes, nonce, l, 16, aad, &pt);
    let mut expected_tag = [0u8; 16];
    for i in 0..16 {
        expected_tag[i] = mac[i] ^ s0[i];
    }

    if !constant_time_eq(&expected_tag, tag) {
        pt.zeroize();
        return Err(RecoveryError::InvalidFormat(
            "AES-CCM authentication tag mismatch".to_string(),
        ));
    }
    Ok(pt)
}

fn ccm_cbc_mac(
    aes: &AesKey,
    nonce: &[u8],
    l: usize,
    m: usize,
    aad: &[u8],
    plaintext: &[u8],
) -> [u8; 16] {
    let mut b0 = [0u8; 16];
    let has_aad = if aad.is_empty() { 0u8 } else { 0x40 };
    let m_enc = (((m - 2) / 2) as u8) << 3;
    let l_enc = (l - 1) as u8;
    b0[0] = has_aad | m_enc | l_enc;
    b0[1..1 + nonce.len()].copy_from_slice(nonce);

    let q = plaintext.len() as u64;
    for i in 0..l {
        b0[15 - i] = ((q >> (i * 8)) & 0xFF) as u8;
    }

    let mut x = b0;
    aes.encrypt_block(&mut x);

    if !aad.is_empty() {
        let mut aad_stream = Vec::new();
        if aad.len() < 0xFF00 {
            aad_stream.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        } else {
            aad_stream.extend_from_slice(&[0xFF, 0xFE]);
            aad_stream.extend_from_slice(&(aad.len() as u32).to_be_bytes());
        }
        aad_stream.extend_from_slice(aad);
        while !aad_stream.len().is_multiple_of(16) {
            aad_stream.push(0);
        }
        for chunk in aad_stream.as_chunks::<16>().0 {
            for i in 0..16 {
                x[i] ^= chunk[i];
            }
            aes.encrypt_block(&mut x);
        }
    }

    for chunk in plaintext.chunks(16) {
        for (i, &b) in chunk.iter().enumerate() {
            x[i] ^= b;
        }
        aes.encrypt_block(&mut x);
    }
    x
}

fn ccm_ctr_xor(aes: &AesKey, nonce: &[u8], l: usize, buf: &mut [u8]) {
    let mut a = [0u8; 16];
    a[0] = (l - 1) as u8;
    a[1..1 + nonce.len()].copy_from_slice(nonce);

    for (idx, chunk) in buf.chunks_mut(16).enumerate() {
        let ctr = (idx + 1) as u64;
        for i in 0..l {
            a[15 - i] = ((ctr >> (i * 8)) & 0xFF) as u8;
        }
        let mut s = a;
        aes.encrypt_block(&mut s);
        for (dst, &k) in chunk.iter_mut().zip(s.iter()) {
            *dst ^= k;
        }
    }
}

/// RFC 3394 AES Key Wrap (`plaintext_key.len()` must be a multiple of 8, `>= 16`).
pub fn aes_key_wrap(kek: &[u8], plaintext_key: &[u8]) -> Result<Vec<u8>, RecoveryError> {
    if plaintext_key.len() < 16 || !plaintext_key.len().is_multiple_of(8) {
        return Err(RecoveryError::InvalidFormat(
            "RFC 3394 key wrap requires >= 16 bytes multiple of 8".to_string(),
        ));
    }
    let aes = AesKey::new(kek)?;
    let n = plaintext_key.len() / 8;
    let mut a = 0xA6A6_A6A6_A6A6_A6A6u64;
    let mut r: Vec<[u8; 8]> = plaintext_key.as_chunks::<8>().0.to_vec();

    for j in 0..6u64 {
        for i in 1..=n {
            let mut blk = [0u8; 16];
            blk[..8].copy_from_slice(&a.to_be_bytes());
            blk[8..].copy_from_slice(&r[i - 1]);
            aes.encrypt_block(&mut blk);
            let t = n as u64 * j + i as u64;
            a = u64::from_be_bytes(arr8(&blk, 0)) ^ t;
            r[i - 1].copy_from_slice(&blk[8..16]);
        }
    }

    let mut out = Vec::with_capacity((n + 1) * 8);
    out.extend_from_slice(&a.to_be_bytes());
    for block in r {
        out.extend_from_slice(&block);
    }
    Ok(out)
}

/// RFC 3394 AES Key Unwrap (`wrapped.len()` must be a multiple of 8, `>= 24`).
pub fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(RecoveryError::InvalidFormat(
            "RFC 3394 key unwrap requires >= 24 bytes multiple of 8".to_string(),
        ));
    }
    let aes = AesKey::new(kek)?;
    let n = wrapped.len() / 8 - 1;
    let mut a = u64::from_be_bytes(arr8(wrapped, 0));
    let mut r = Zeroizing::new(wrapped[8..].to_vec());

    for j in (0..6u64).rev() {
        for i in (1..=n).rev() {
            let t = n as u64 * j + i as u64;
            let mut blk = [0u8; 16];
            blk[..8].copy_from_slice(&(a ^ t).to_be_bytes());
            let r_off = (i - 1) * 8;
            blk[8..].copy_from_slice(&r[r_off..r_off + 8]);
            aes.decrypt_block(&mut blk);
            a = u64::from_be_bytes(arr8(&blk, 0));
            r[r_off..r_off + 8].copy_from_slice(&blk[8..16]);
        }
    }

    if a != 0xA6A6_A6A6_A6A6_A6A6u64 {
        r.zeroize();
        return Err(RecoveryError::InvalidFormat(
            "RFC 3394 AES Key Unwrap integrity check failed".to_string(),
        ));
    }
    Ok(r)
}

/// RFC 2104 HMAC-SHA256.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let digest = sha256_bytes(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5Cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&*ipad);
    inner.update(message);
    let inner_digest = Zeroizing::new(inner.finalize_bytes());

    let mut outer = Sha256::new();
    outer.update(&*opad);
    outer.update(&*inner_digest);
    outer.finalize_bytes()
}

/// RFC 8018 PBKDF2-HMAC-SHA256 with strict DoS bound `iterations <= 10_000_000`.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    out: &mut [u8],
) -> Result<(), RecoveryError> {
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(RecoveryError::InvalidFormat(format!(
            "PBKDF2 iterations {iterations} outside safe range 1..={MAX_PBKDF2_ITERATIONS}"
        )));
    }
    if out.is_empty() {
        return Ok(());
    }

    // Precompute ipad/opad once for `password`.
    let mut k_block = Zeroizing::new([0u8; 64]);
    if password.len() > 64 {
        let d = sha256_bytes(password);
        k_block[..32].copy_from_slice(&d);
    } else {
        k_block[..password.len()].copy_from_slice(password);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5Cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut block_idx = 1u32;
    let mut written = 0usize;
    let mut u = Zeroizing::new([0u8; 32]);
    let mut t = Zeroizing::new([0u8; 32]);

    while written < out.len() {
        let mut h_in = Sha256::new();
        h_in.update(&*ipad);
        h_in.update(salt);
        h_in.update(&block_idx.to_be_bytes());
        let d_in = h_in.finalize_bytes();

        let mut h_out = Sha256::new();
        h_out.update(&*opad);
        h_out.update(&d_in);
        *u = h_out.finalize_bytes();
        *t = *u;

        for _ in 1..iterations {
            let mut h1 = Sha256::new();
            h1.update(&*ipad);
            h1.update(&*u);
            let d1 = h1.finalize_bytes();

            let mut h2 = Sha256::new();
            h2.update(&*opad);
            h2.update(&d1);
            *u = h2.finalize_bytes();
            for j in 0..32 {
                t[j] ^= u[j];
            }
        }

        let take = (out.len() - written).min(32);
        out[written..written + take].copy_from_slice(&t[..take]);
        written += take;
        block_idx = block_idx.saturating_add(1);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 5. BLAKE2b (RFC 7693) & Argon2id (RFC 9106)
// ---------------------------------------------------------------------------

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// RFC 7693 BLAKE2b unkeyed hash with `out_len` in `1..=64`.
#[must_use]
pub fn blake2b(input: &[u8], out_len: usize) -> Vec<u8> {
    let out_len = out_len.clamp(1, 64);
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ (out_len as u64);

    let mut t0 = 0u64;
    let mut pos = 0usize;

    if input.is_empty() {
        let block = [0u8; 128];
        blake2b_compress(&mut h, &block, 0, true);
    } else {
        while pos + 128 < input.len() {
            t0 = t0.wrapping_add(128);
            blake2b_compress(&mut h, &input[pos..pos + 128], t0, false);
            pos += 128;
        }
        let rem = input.len() - pos;
        t0 = t0.wrapping_add(rem as u64);
        let mut last = [0u8; 128];
        last[..rem].copy_from_slice(&input[pos..]);
        blake2b_compress(&mut h, &last, t0, true);
    }

    let mut out = Vec::with_capacity(out_len);
    for word in h {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(out_len);
    out
}

fn blake2b_compress(h: &mut [u64; 8], block: &[u8], t0: u64, last: bool) {
    let mut m = [0u64; 16];
    for (i, word) in m.iter_mut().enumerate() {
        *word = u64::from_le_bytes(arr8(block, i * 8));
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= t0;
    if last {
        v[14] = !v[14];
    }

    for s in BLAKE2B_SIGMA {
        b2_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        b2_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        b2_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        b2_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        b2_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        b2_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        b2_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        b2_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

#[inline]
fn b2_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blake2b_long(input: &[u8], out_len: usize) -> Zeroizing<Vec<u8>> {
    let mut prefix = Zeroizing::new(Vec::with_capacity(4 + input.len()));
    prefix.extend_from_slice(&(out_len as u32).to_le_bytes());
    prefix.extend_from_slice(input);

    if out_len <= 64 {
        return Zeroizing::new(blake2b(&prefix, out_len));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    let mut v = Zeroizing::new(blake2b(&prefix, 64));
    out.extend_from_slice(&v[..32]);

    while out.len() + 64 < out_len {
        *v = blake2b(&v, 64);
        out.extend_from_slice(&v[..32]);
    }
    let rem = out_len - out.len();
    let final_v = Zeroizing::new(blake2b(&v, rem));
    out.extend_from_slice(&final_v);
    out
}

fn validate_argon2_bounds(
    memory_kib: u64,
    parallel: u32,
    iterations: u32,
) -> Result<(), RecoveryError> {
    if memory_kib == 0 || memory_kib > MAX_ARGON2_MEMORY_KIB {
        return Err(RecoveryError::InvalidFormat(format!(
            "Argon2id memory {memory_kib} KiB outside safe range 1..={MAX_ARGON2_MEMORY_KIB}"
        )));
    }
    if parallel == 0 || parallel > MAX_ARGON2_PARALLEL {
        return Err(RecoveryError::InvalidFormat(format!(
            "Argon2id parallelism {parallel} outside safe range 1..={MAX_ARGON2_PARALLEL}"
        )));
    }
    if iterations == 0 || iterations > MAX_ARGON2_ITERATIONS {
        return Err(RecoveryError::InvalidFormat(format!(
            "Argon2id iterations {iterations} outside safe range 1..={MAX_ARGON2_ITERATIONS}"
        )));
    }
    if memory_kib < 8 * u64::from(parallel) {
        return Err(RecoveryError::InvalidFormat(format!(
            "Argon2id memory {memory_kib} KiB smaller than minimum 8 * parallel ({})",
            8 * u64::from(parallel)
        )));
    }
    Ok(())
}

/// RFC 9106 Argon2id (`type = 2`, version `0x13`) with strict DoS bounds and explicit working
/// memory zeroization.
pub fn argon2id_derive(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    memory_kib: u64,
    parallel: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    argon2id_derive_with_ad(
        password,
        salt,
        &[],
        &[],
        iterations,
        memory_kib,
        parallel,
        out_len,
    )
}

/// RFC 9106 Argon2id with optional secret (`K`) and associated data (`X`).
#[allow(clippy::too_many_arguments)]
pub fn argon2id_derive_with_ad(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    associated_data: &[u8],
    iterations: u32,
    memory_kib: u64,
    parallel: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    validate_argon2_bounds(memory_kib, parallel, iterations)?;
    if out_len < 4 {
        return Err(RecoveryError::InvalidFormat(
            "Argon2id output length must be >= 4 bytes".to_string(),
        ));
    }

    let lanes = parallel as usize;
    let total_blocks_raw = (memory_kib as usize / (4 * lanes)) * (4 * lanes);
    let lane_len = total_blocks_raw / lanes; // q (multiple of 4)
    let seg_len = lane_len / 4; // q / 4
    let block_count = lane_len * lanes;

    // H_0 = H(p || T || m || t || v || y || len(P) || P || len(S) || S || len(K) || K || len(X) || X)
    let mut h0_in = Zeroizing::new(Vec::with_capacity(
        48 + password.len() + salt.len() + secret.len() + associated_data.len(),
    ));
    h0_in.extend_from_slice(&parallel.to_le_bytes());
    h0_in.extend_from_slice(&(out_len as u32).to_le_bytes());
    h0_in.extend_from_slice(&(memory_kib as u32).to_le_bytes());
    h0_in.extend_from_slice(&iterations.to_le_bytes());
    h0_in.extend_from_slice(&0x13u32.to_le_bytes()); // Argon2 v1.3
    h0_in.extend_from_slice(&2u32.to_le_bytes()); // Argon2id = 2
    h0_in.extend_from_slice(&(password.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(password);
    h0_in.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(salt);
    h0_in.extend_from_slice(&(secret.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(secret);
    h0_in.extend_from_slice(&(associated_data.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(associated_data);

    let h0 = Zeroizing::new(blake2b(&h0_in, 64));
    h0_in.zeroize();

    // Allocate working memory (`block_count * 1024` bytes as `[u64; 128]` blocks) inside Zeroizing.
    let mut mem: Zeroizing<Vec<u64>> = Zeroizing::new(vec![0u64; block_count * 128]);

    // Initialize first two blocks of each lane: B[i][0] and B[i][1].
    let mut init_in = Zeroizing::new([0u8; 72]);
    init_in[..64].copy_from_slice(&h0);
    for lane in 0..lanes {
        init_in[68..72].copy_from_slice(&(lane as u32).to_le_bytes());
        for j in 0..2u32 {
            init_in[64..68].copy_from_slice(&j.to_le_bytes());
            let blk_bytes = blake2b_long(&*init_in, 1024);
            let dst = &mut mem
                [(lane * lane_len + j as usize) * 128..(lane * lane_len + j as usize + 1) * 128];
            for (k, word) in dst.iter_mut().enumerate() {
                *word = u64::from_le_bytes(arr8(&blk_bytes, k * 8));
            }
        }
    }
    init_in.zeroize();

    let mut addr_blk = Zeroizing::new([0u64; 128]);
    let mut addr_input = Zeroizing::new([0u64; 128]);
    let mut tmp_blk = Zeroizing::new([0u64; 128]);

    for pass in 0..iterations {
        for slice in 0..4usize {
            let data_independent = pass == 0 && slice < 2;
            for lane in 0..lanes {
                let start_idx = if pass == 0 && slice == 0 {
                    2usize
                } else {
                    0usize
                };
                let mut addr_counter = 0u64;

                for idx in start_idx..seg_len {
                    let cur_offset = slice * seg_len + idx;
                    let prev_offset = if cur_offset == 0 {
                        lane_len - 1
                    } else {
                        cur_offset - 1
                    };

                    let (j1, j2) = if data_independent {
                        if idx == start_idx || idx.is_multiple_of(128) {
                            addr_counter += 1;
                            addr_input.fill(0);
                            addr_input[0] = u64::from(pass);
                            addr_input[1] = lane as u64;
                            addr_input[2] = slice as u64;
                            addr_input[3] = block_count as u64;
                            addr_input[4] = u64::from(iterations);
                            addr_input[5] = 2u64; // Argon2id
                            addr_input[6] = addr_counter;
                            let zero_blk = [0u64; 128];
                            argon2_compress(&zero_blk, &addr_input, &mut addr_blk);
                            let mid = *addr_blk;
                            argon2_compress(&zero_blk, &mid, &mut addr_blk);
                        }
                        let val = addr_blk[idx % 128];
                        ((val & 0xFFFF_FFFF) as u32, (val >> 32) as u32)
                    } else {
                        let prev_base = (lane * lane_len + prev_offset) * 128;
                        let val = mem[prev_base];
                        ((val & 0xFFFF_FFFF) as u32, (val >> 32) as u32)
                    };

                    let ref_lane = if pass == 0 && slice == 0 {
                        lane
                    } else {
                        (j2 as usize) % lanes
                    };

                    // Reference area size |W| per RFC 9106 Section 3.4.
                    let area_size = if pass == 0 {
                        if slice == 0 {
                            idx - 1
                        } else if ref_lane == lane {
                            slice * seg_len + idx - 1
                        } else {
                            slice * seg_len - usize::from(idx == 0)
                        }
                    } else if ref_lane == lane {
                        lane_len - seg_len + idx - 1
                    } else {
                        lane_len - seg_len - usize::from(idx == 0)
                    };

                    let z = (u64::from(j1) * u64::from(j1)) >> 32;
                    let rel_pos = (area_size as u64)
                        .saturating_sub(1)
                        .saturating_sub(((area_size as u64).saturating_mul(z)) >> 32);
                    let start_pos = if pass != 0 && slice != 3 {
                        (slice + 1) * seg_len
                    } else {
                        0
                    };
                    let ref_offset = (start_pos + rel_pos as usize) % lane_len;

                    let prev_base = (lane * lane_len + prev_offset) * 128;
                    let ref_base = (ref_lane * lane_len + ref_offset) * 128;
                    let cur_base = (lane * lane_len + cur_offset) * 128;

                    let mut prev_blk = [0u64; 128];
                    let mut ref_blk = [0u64; 128];
                    prev_blk.copy_from_slice(&mem[prev_base..prev_base + 128]);
                    ref_blk.copy_from_slice(&mem[ref_base..ref_base + 128]);

                    argon2_compress(&prev_blk, &ref_blk, &mut tmp_blk);
                    if pass == 0 {
                        mem[cur_base..cur_base + 128].copy_from_slice(&*tmp_blk);
                    } else {
                        for k in 0..128 {
                            mem[cur_base + k] ^= tmp_blk[k];
                        }
                    }
                    prev_blk.zeroize();
                    ref_blk.zeroize();
                }
            }
        }
    }

    // Finalize: XOR last blocks of all lanes and hash with H'.
    let mut final_blk = Zeroizing::new([0u64; 128]);
    for lane in 0..lanes {
        let base = (lane * lane_len + lane_len - 1) * 128;
        for k in 0..128 {
            final_blk[k] ^= mem[base + k];
        }
    }

    let mut final_bytes = Zeroizing::new([0u8; 1024]);
    for k in 0..128 {
        final_bytes[k * 8..k * 8 + 8].copy_from_slice(&final_blk[k].to_le_bytes());
    }

    let result = blake2b_long(&*final_bytes, out_len);

    // Explicitly zeroize working memory before drop.
    mem.zeroize();
    addr_blk.zeroize();
    addr_input.zeroize();
    tmp_blk.zeroize();
    final_blk.zeroize();
    final_bytes.zeroize();

    Ok(result)
}

#[inline]
fn f_blamka(x: u64, y: u64) -> u64 {
    let x_lo = u64::from(x as u32);
    let y_lo = u64::from(y as u32);
    x.wrapping_add(y)
        .wrapping_add(2u64.wrapping_mul(x_lo).wrapping_mul(y_lo))
}

#[inline]
fn argon2_gb(v: &mut [u64], a: usize, b: usize, c: usize, d: usize) {
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[inline]
fn argon2_p(s: &mut [u64], idxs: [usize; 16]) {
    argon2_gb(s, idxs[0], idxs[4], idxs[8], idxs[12]);
    argon2_gb(s, idxs[1], idxs[5], idxs[9], idxs[13]);
    argon2_gb(s, idxs[2], idxs[6], idxs[10], idxs[14]);
    argon2_gb(s, idxs[3], idxs[7], idxs[11], idxs[15]);
    argon2_gb(s, idxs[0], idxs[5], idxs[10], idxs[15]);
    argon2_gb(s, idxs[1], idxs[6], idxs[11], idxs[12]);
    argon2_gb(s, idxs[2], idxs[7], idxs[8], idxs[13]);
    argon2_gb(s, idxs[3], idxs[4], idxs[9], idxs[14]);
}

fn argon2_compress(x: &[u64; 128], y: &[u64; 128], out: &mut [u64; 128]) {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;

    // 8 row-wise permutations (16 u64s per row)
    for row in 0..8 {
        let b = row * 16;
        argon2_p(
            &mut z,
            [
                b,
                b + 1,
                b + 2,
                b + 3,
                b + 4,
                b + 5,
                b + 6,
                b + 7,
                b + 8,
                b + 9,
                b + 10,
                b + 11,
                b + 12,
                b + 13,
                b + 14,
                b + 15,
            ],
        );
    }

    // 8 column-wise permutations (2 u64s per column across 8 rows)
    for col in 0..8 {
        let c = col * 2;
        argon2_p(
            &mut z,
            [
                c,
                c + 1,
                16 + c,
                16 + c + 1,
                32 + c,
                32 + c + 1,
                48 + c,
                48 + c + 1,
                64 + c,
                64 + c + 1,
                80 + c,
                80 + c + 1,
                96 + c,
                96 + c + 1,
                112 + c,
                112 + c + 1,
            ],
        );
    }

    for i in 0..128 {
        out[i] = r[i] ^ z[i];
    }
    r.zeroize();
    z.zeroize();
}

// ---------------------------------------------------------------------------
// 6. LUKS Anti-Forensic Splitter (AFsplit / AFmerge with SHA-256)
// ---------------------------------------------------------------------------

fn af_diffuse_sha256(buf: &mut [u8]) {
    let blocks = buf.len() / 32;
    let rem = buf.len() % 32;
    let mut out = Zeroizing::new(vec![0u8; buf.len()]);

    for i in 0..blocks {
        let mut h = Sha256::new();
        h.update(&(i as u32).to_be_bytes());
        h.update(&buf[i * 32..(i + 1) * 32]);
        let d = h.finalize_bytes();
        out[i * 32..(i + 1) * 32].copy_from_slice(&d);
    }
    if rem > 0 {
        let mut h = Sha256::new();
        h.update(&(blocks as u32).to_be_bytes());
        h.update(&buf[blocks * 32..]);
        let d = h.finalize_bytes();
        out[blocks * 32..].copy_from_slice(&d[..rem]);
    }

    buf.copy_from_slice(&out);
    out.zeroize();
}

/// Splits `key` into `stripes` anti-forensic stripes using SHA-256 diffusion (`random_bytes` must
/// have length `(stripes - 1) * key.len()`).
pub fn af_split(
    key: &[u8],
    stripes: usize,
    random_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    if stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(RecoveryError::InvalidFormat(format!(
            "AF stripes {stripes} outside safe range 1..={MAX_AF_STRIPES}"
        )));
    }
    let key_len = key.len();
    if random_bytes.len() < (stripes - 1) * key_len {
        return Err(RecoveryError::InvalidFormat(
            "insufficient random bytes for AFsplit".to_string(),
        ));
    }
    let mut dst = Zeroizing::new(vec![0u8; stripes * key_len]);
    let mut block = Zeroizing::new(vec![0u8; key_len]);

    for i in 0..(stripes - 1) {
        let r_slice = &random_bytes[i * key_len..(i + 1) * key_len];
        dst[i * key_len..(i + 1) * key_len].copy_from_slice(r_slice);
        for j in 0..key_len {
            block[j] ^= r_slice[j];
        }
        af_diffuse_sha256(&mut block);
    }

    let last_off = (stripes - 1) * key_len;
    for j in 0..key_len {
        dst[last_off + j] = key[j] ^ block[j];
    }
    block.zeroize();
    Ok(dst)
}

/// Merges `stripes` anti-forensic stripes back into the `key_len`-byte key using SHA-256 diffusion.
pub fn af_merge(
    src: &[u8],
    key_len: usize,
    stripes: usize,
) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
    if stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(RecoveryError::InvalidFormat(format!(
            "AF stripes {stripes} outside safe range 1..={MAX_AF_STRIPES}"
        )));
    }
    let needed = stripes.saturating_mul(key_len);
    if src.len() < needed {
        return Err(RecoveryError::InvalidFormat(
            "truncated AFsplit buffer".to_string(),
        ));
    }

    let mut buf = Zeroizing::new(vec![0u8; key_len]);
    for i in 0..(stripes - 1) {
        let stripe = &src[i * key_len..(i + 1) * key_len];
        for j in 0..key_len {
            buf[j] ^= stripe[j];
        }
        af_diffuse_sha256(&mut buf);
    }

    let last = &src[(stripes - 1) * key_len..stripes * key_len];
    for j in 0..key_len {
        buf[j] ^= last[j];
    }

    Ok(buf)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn credential_bytes(cred: &UnlockCredential) -> Zeroizing<Vec<u8>> {
    match cred {
        UnlockCredential::Passphrase(k) | UnlockCredential::RecoveryPassword(k) => {
            Zeroizing::new(k.expose().as_bytes().to_vec())
        }
        UnlockCredential::KeyfileBytes(b) => b.clone(),
    }
}

#[inline(never)]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

fn decode_base64(input: &str) -> Result<Vec<u8>, RecoveryError> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(RecoveryError::InvalidFormat(
                    "invalid Base64 character in LUKS2 metadata".to_string(),
                ));
            }
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn cstr_lossy(raw: &[u8]) -> String {
    let trimmed = raw.split(|&b| b == 0).next().unwrap_or(raw);
    String::from_utf8_lossy(trimmed).into_owned()
}

fn decode_utf16_le(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn format_uuid(raw: &[u8]) -> String {
    if raw.len() < 16 {
        return String::new();
    }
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

    #[test]
    fn fips197_aes128_and_aes256_test_vectors() {
        // FIPS 197 Appendix C.1 (AES-128)
        let key128 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected128 = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let aes128 = AesKey::new(&key128).ok();
        assert!(aes128.is_some());
        if let Some(a) = aes128 {
            let mut blk = pt;
            a.encrypt_block(&mut blk);
            assert_eq!(blk, expected128);
            a.decrypt_block(&mut blk);
            assert_eq!(blk, pt);
        }

        // FIPS 197 Appendix C.3 (AES-256)
        let key256: [u8; 32] = core::array::from_fn(|i| i as u8);
        let expected256 = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        if let Ok(a) = AesKey::new(&key256) {
            let mut blk = pt;
            a.encrypt_block(&mut blk);
            assert_eq!(blk, expected256);
            a.decrypt_block(&mut blk);
            assert_eq!(blk, pt);
        }
    }

    #[test]
    fn rfc3394_aes_key_wrap_vectors() {
        // RFC 3394 Section 4.1 (128-bit KEK, 128-bit Key Data)
        let kek = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let key = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
            0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];
        if let Ok(wrapped) = aes_key_wrap(&kek, &key) {
            assert_eq!(wrapped, expected);
            if let Ok(unwrapped) = aes_key_unwrap(&kek, &wrapped) {
                assert_eq!(&*unwrapped, &key);
            }
        }
    }

    #[test]
    fn rfc3610_aes_ccm_roundtrip_and_tamper() {
        let key = [0x42u8; 16];
        let nonce = [0x11u8; 12];
        let pt = b"BitLocker FVEK key payload 32B!!";
        if let Ok((ct, tag)) = aes_ccm_encrypt(&key, &nonce, &[], pt) {
            if let Ok(dec) = aes_ccm_decrypt(&key, &nonce, &[], &ct, &tag) {
                assert_eq!(&*dec, pt);
            }
            let mut bad_tag = tag;
            bad_tag[0] ^= 0x01;
            assert!(aes_ccm_decrypt(&key, &nonce, &[], &ct, &bad_tag).is_err());
        }
    }

    #[test]
    fn rfc9106_argon2id_official_test_vector() {
        // RFC 9106 Section 5.3 Argon2id test vector:
        // p = 4, T = 32, m = 32 KiB, t = 3, v = 0x13, y = 2
        // P = [0x01; 32], S = [0x02; 16], K = [0x03; 8], X = [0x04; 12]
        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let ad = [0x04u8; 12];
        let expected = [
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59,
        ];
        let out = argon2id_derive_with_ad(&password, &salt, &secret, &ad, 3, 32, 4, 32);
        assert!(out.is_ok());
        if let Ok(val) = out {
            assert_eq!(&*val, &expected);
        }
    }

    #[test]
    fn af_split_merge_and_dos_bounds() {
        let key = [0xABu8; 32];
        let rng = vec![0x5Au8; 32 * 99];
        if let Ok(split) = af_split(&key, 100, &rng)
            && let Ok(merged) = af_merge(&split, 32, 100)
        {
            assert_eq!(&*merged, &key);
        }
        assert!(af_merge(&[0u8; 64], 32, MAX_AF_STRIPES + 1).is_err());
        assert!(argon2id_derive(b"pw", b"salt", 1, MAX_ARGON2_MEMORY_KIB + 1, 1, 32).is_err());
        assert!(argon2id_derive(b"pw", b"salt", 1, 64, MAX_ARGON2_PARALLEL + 1, 32).is_err());
        assert!(argon2id_derive(b"pw", b"salt", MAX_ARGON2_ITERATIONS + 1, 64, 1, 32).is_err());
        let mut buf = [0u8; 32];
        assert!(pbkdf2_hmac_sha256(b"pw", b"salt", MAX_PBKDF2_ITERATIONS + 1, &mut buf).is_err());
    }

    #[test]
    fn luks2_rejects_empty_digest_invalid_key_size_and_unsupported_kdf() {
        use crate::io_engine::MemorySource;
        use crate::model::SecretRecoveryKey;

        let make_luks = |json: serde_json::Value| {
            let mut img = vec![0u8; 32 * 1024];
            img[0..6].copy_from_slice(b"LUKS\xba\xbe");
            img[6..8].copy_from_slice(&2u16.to_be_bytes());
            img[8..16].copy_from_slice(&16384u64.to_be_bytes());
            if let Ok(jb) = serde_json::to_vec(&json) {
                let n = jb.len().min(12288);
                img[4096..4096 + n].copy_from_slice(&jb[..n]);
            }
            Arc::new(MemorySource::new(img))
        };

        // 1. Empty dig.digest must be rejected with InvalidFormat (never bypass constant_time_eq).
        let empty_dig = make_luks(serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 32,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 1, "salt": "AAAA" },
                    "af": { "type": "luks1", "stripes": 10, "hash": "sha256" }
                }
            },
            "segments": {
                "0": { "type": "crypt", "offset": "16384", "size": "dynamic", "encryption": "aes-xts-plain64", "sector_size": 512 }
            },
            "digests": {
                "0": { "type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256", "iterations": 1, "salt": "AAAA", "digest": "" }
            }
        }));
        assert!(matches!(
            unlock_encrypted_source_in_ram(
                empty_dig,
                &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into()))
            ),
            Err(RecoveryError::InvalidFormat(_))
        ));

        // 2. Unsupported KDF "argon2i" must explicitly fail with UnsupportedFilesystem.
        let argon2i = make_luks(serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 32,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "argon2i", "time": 2, "memory": 64, "cpus": 1, "salt": "AAAA" },
                    "af": { "type": "luks1", "stripes": 10, "hash": "sha256" }
                }
            },
            "segments": {},
            "digests": {}
        }));
        assert!(matches!(
            unlock_encrypted_source_in_ram(
                argon2i,
                &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into()))
            ),
            Err(RecoveryError::UnsupportedFilesystem(_))
        ));

        // 3. Invalid slot.key_size (> 64) and slot.area.key_size (!= 16|32|64) must fail with InvalidFormat.
        let bad_slot_ks = make_luks(serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 128,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 1, "salt": "AAAA" },
                    "af": { "type": "luks1", "stripes": 10, "hash": "sha256" }
                }
            },
            "segments": {},
            "digests": {}
        }));
        assert!(matches!(
            unlock_encrypted_source_in_ram(
                bad_slot_ks,
                &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into()))
            ),
            Err(RecoveryError::InvalidFormat(_))
        ));
    }

    #[test]
    fn rec02_bitlocker_real_fve_datum_key_and_entry_types() -> Result<(), RecoveryError> {
        use crate::io_engine::MemorySource;
        use crate::model::SecretRecoveryKey;

        // Verify libbde/Windows FVE metadata layout:
        // - VMK under entry_type 0x0002 / value_type 0x0008 with 28-byte fixed body
        // - FVEK under entry_type 0x0003 / value_type 0x0005
        // - Description under entry_type 0x0007
        // - Relocated boot sector under entry_type 0x000B
        // - FVE_DATUM_KEY decrypted payload with 12-byte header ([size, role, vtype=1, status, alg, flags])
        let words: [u16; 8] = [1001, 2002, 3003, 4004, 5005, 6006, 7007, 8008];
        let rec_pw = words
            .iter()
            .map(|&w| format!("{:06}", u32::from(w) * 11))
            .collect::<Vec<_>>()
            .join("-");
        let mut rec_bytes = [0u8; 16];
        for (i, w) in words.iter().enumerate() {
            rec_bytes[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
        }
        let initial_hash = sha256_bytes(&rec_bytes);
        let salt = [0xAAu8; 16];
        let stretched = bitlocker_stretch_key(&initial_hash, &salt);
        let vmk = [0x33u8; 32];
        let fvek = [0x55u8; 32];

        let make_key_datum = |alg: u16, key: &[u8]| {
            let mut d = Vec::with_capacity(12 + key.len());
            d.extend_from_slice(&((12 + key.len()) as u16).to_le_bytes());
            d.extend_from_slice(&0u16.to_le_bytes());
            d.extend_from_slice(&0x0001u16.to_le_bytes());
            d.extend_from_slice(&0u16.to_le_bytes());
            d.extend_from_slice(&alg.to_le_bytes());
            d.extend_from_slice(&0u16.to_le_bytes());
            d.extend_from_slice(key);
            d
        };

        let vmk_plain = make_key_datum(0x2000, &vmk);
        let vmk_nonce = [0x11u8; 12];
        let (vmk_ct, vmk_tag) = aes_ccm_encrypt(&*stretched, &vmk_nonce, &[], &vmk_plain)?;
        let mut vmk_entry = vec![0u8; 36]; // 8B header + 28B fixed VMK body
        let mut stretch = vec![0u8; 28];
        stretch[0..2].copy_from_slice(&28u16.to_le_bytes());
        stretch[4..6].copy_from_slice(&0x0006u16.to_le_bytes());
        stretch[12..28].copy_from_slice(&salt);
        vmk_entry.extend_from_slice(&stretch);
        let ccm_len = 36 + vmk_ct.len();
        let mut vmk_ccm = vec![0u8; ccm_len];
        vmk_ccm[0..2].copy_from_slice(&(ccm_len as u16).to_le_bytes());
        vmk_ccm[4..6].copy_from_slice(&0x0005u16.to_le_bytes());
        vmk_ccm[8..20].copy_from_slice(&vmk_nonce);
        vmk_ccm[20..36].copy_from_slice(&vmk_tag);
        vmk_ccm[36..].copy_from_slice(&vmk_ct);
        vmk_entry.extend_from_slice(&vmk_ccm);
        let vmk_total = vmk_entry.len() as u16;
        vmk_entry[0..2].copy_from_slice(&vmk_total.to_le_bytes());
        vmk_entry[2..4].copy_from_slice(&0x0002u16.to_le_bytes());
        vmk_entry[4..6].copy_from_slice(&0x0008u16.to_le_bytes());

        let fvek_plain = make_key_datum(0x8004, &fvek);
        let fvek_nonce = [0x22u8; 12];
        let (fvek_ct, fvek_tag) = aes_ccm_encrypt(&vmk, &fvek_nonce, &[], &fvek_plain)?;
        let fvek_len = 36 + fvek_ct.len();
        let mut fvek_entry = vec![0u8; fvek_len];
        fvek_entry[0..2].copy_from_slice(&(fvek_len as u16).to_le_bytes());
        fvek_entry[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
        fvek_entry[4..6].copy_from_slice(&0x0005u16.to_le_bytes());
        fvek_entry[8..20].copy_from_slice(&fvek_nonce);
        fvek_entry[20..36].copy_from_slice(&fvek_tag);
        fvek_entry[36..].copy_from_slice(&fvek_ct);

        let desc_utf16: Vec<u8> = "WinVol".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut desc_entry = vec![0u8; 8 + desc_utf16.len()];
        let desc_len = desc_entry.len() as u16;
        desc_entry[0..2].copy_from_slice(&desc_len.to_le_bytes());
        desc_entry[2..4].copy_from_slice(&0x0007u16.to_le_bytes());
        desc_entry[8..].copy_from_slice(&desc_utf16);

        let mut hdr_entry = vec![0u8; 24];
        hdr_entry[0..2].copy_from_slice(&24u16.to_le_bytes());
        hdr_entry[2..4].copy_from_slice(&0x000Bu16.to_le_bytes());
        hdr_entry[4..6].copy_from_slice(&0x0001u16.to_le_bytes());
        hdr_entry[8..16].copy_from_slice(&8192u64.to_le_bytes());
        hdr_entry[16..24].copy_from_slice(&512u64.to_le_bytes());

        let mut img = vec![0u8; 16384];
        img[3..11].copy_from_slice(b"-FVE-FS-");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[176..184].copy_from_slice(&4096u64.to_le_bytes());
        img[8192..8198].copy_from_slice(b"ORIG0!");
        aes_xts_encrypt_sector(&fvek, 4, &mut img[2048..2560])?;

        let meta_size =
            112 + vmk_entry.len() + fvek_entry.len() + desc_entry.len() + hdr_entry.len();
        img[4096..4104].copy_from_slice(b"-FVE-FS-");
        img[4096 + 64..4096 + 68].copy_from_slice(&(meta_size as u32).to_le_bytes());
        img[4096 + 68..4096 + 72].copy_from_slice(&1u32.to_le_bytes());
        img[4096 + 72..4096 + 76].copy_from_slice(&48u32.to_le_bytes());
        img[4096 + 100..4096 + 102].copy_from_slice(&0x8004u16.to_le_bytes());
        let mut p = 4096 + 112;
        for chunk in [&vmk_entry, &fvek_entry, &desc_entry, &hdr_entry] {
            img[p..p + chunk.len()].copy_from_slice(chunk);
            p += chunk.len();
        }

        let unlocked = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(img)),
            &UnlockCredential::RecoveryPassword(SecretRecoveryKey::new(rec_pw)),
        )?;
        assert_eq!(unlocked.info().label.as_deref(), Some("WinVol"));
        let mut boot = [0u8; 6];
        unlocked.read_exact_or_eof(0, &mut boot)?;
        assert_eq!(&boot, b"ORIG0!");
        Ok(())
    }

    #[test]
    fn rec03_filevault_encrypted_keybags_512b_xts_and_plaintext_ranges() -> Result<(), RecoveryError>
    {
        use crate::io_engine::MemorySource;
        use crate::model::SecretRecoveryKey;

        let bs = 4096usize;
        let blocks = 12usize;
        let mut img = vec![0u8; blocks * bs];
        let nx_uuid = [0xA1u8; 16];
        let vol_uuid = [0xB2u8; 16];

        // Block 0: NXSB with checkpoint descriptor (blk 1..2), checkpoint data (blk 2..3),
        // container OMAP (blk 3 -> root node blk 4), and keylocker (blk 5..6).
        img[24..28].copy_from_slice(&0x0001u32.to_le_bytes());
        img[32..36].copy_from_slice(b"NXSB");
        img[36..40].copy_from_slice(&(bs as u32).to_le_bytes());
        img[40..48].copy_from_slice(&(blocks as u64).to_le_bytes());
        img[72..88].copy_from_slice(&nx_uuid);
        img[104..108].copy_from_slice(&1u32.to_le_bytes()); // nx_xp_desc_blocks
        img[108..112].copy_from_slice(&1u32.to_le_bytes()); // nx_xp_data_blocks
        img[112..120].copy_from_slice(&1u64.to_le_bytes()); // nx_xp_desc_base
        img[120..128].copy_from_slice(&2u64.to_le_bytes()); // nx_xp_data_base
        img[160..168].copy_from_slice(&3u64.to_le_bytes()); // nx_omap_oid
        img[0x4F0..0x4F8].copy_from_slice(&0x4u64.to_le_bytes());
        img[0x510..0x518].copy_from_slice(&5u64.to_le_bytes());
        img[0x518..0x520].copy_from_slice(&1u64.to_le_bytes());

        // Plaintext checkpoint/OMAP markers at blocks 1..=4 that must stay unencrypted.
        img[bs..bs + 4].copy_from_slice(b"XPD!");
        img[2 * bs..2 * bs + 4].copy_from_slice(b"XPD2");
        img[3 * bs + 24..3 * bs + 28].copy_from_slice(&0x000Bu32.to_le_bytes());
        img[3 * bs + 48..3 * bs + 56].copy_from_slice(&4u64.to_le_bytes());
        img[4 * bs + 24..4 * bs + 28].copy_from_slice(&0x0002u32.to_le_bytes());
        img[4 * bs + 32..4 * bs + 34].copy_from_slice(&0x0007u16.to_le_bytes());
        img[4 * bs + 60..4 * bs + 65].copy_from_slice(b"OMAP!");

        let vek = [0x99u8; 32];
        let kek = [0x44u8; 32];
        let salt = [0x5Au8; 16];
        let mut pbkdf_key = Zeroizing::new(vec![0u8; 32]);
        pbkdf2_hmac_sha256(b"fv-real-pw", &salt, 50, &mut pbkdf_key)?;
        let wrapped_kek = aes_key_wrap(&pbkdf_key, &kek)?;
        let wrapped_vek = aes_key_wrap(&kek, &vek)?;
        let mut der_kek = vec![0x30, 0, 0x04, wrapped_kek.len() as u8];
        der_kek.extend_from_slice(&wrapped_kek);
        der_kek.extend_from_slice(&[0x02, 1, 50, 0x04, 16]);
        der_kek.extend_from_slice(&salt);
        der_kek[1] = (der_kek.len() - 2) as u8;

        let write_kb = |blk: &mut [u8], otype: u32, entries: &[(u16, &[u8])]| {
            blk[24..28].copy_from_slice(&otype.to_le_bytes());
            blk[32..34].copy_from_slice(&2u16.to_le_bytes());
            blk[34..36].copy_from_slice(&(entries.len() as u16).to_le_bytes());
            let mut pos = 48usize;
            for &(tag, data) in entries {
                blk[pos..pos + 16].copy_from_slice(&vol_uuid);
                blk[pos + 16..pos + 18].copy_from_slice(&tag.to_le_bytes());
                blk[pos + 18..pos + 20].copy_from_slice(&(data.len() as u16).to_le_bytes());
                blk[pos + 24..pos + 24 + data.len()].copy_from_slice(data);
                pos += (24 + data.len() + 15) & !15;
            }
            blk[36..40].copy_from_slice(&((pos - 48) as u32).to_le_bytes());
        };

        let prange = [6u64.to_le_bytes(), 1u64.to_le_bytes()].concat();
        write_kb(
            &mut img[5 * bs..6 * bs],
            0x6B65_7973,
            &[(2, &wrapped_vek), (3, &prange)],
        );
        write_kb(&mut img[6 * bs..7 * bs], 0x7265_6373, &[(3, &der_kek)]);

        let mut nx_key = [0u8; 32];
        nx_key[..16].copy_from_slice(&nx_uuid);
        nx_key[16..].copy_from_slice(&nx_uuid);
        for (sub, sec) in img[5 * bs..6 * bs]
            .as_chunks_mut::<512>()
            .0
            .iter_mut()
            .enumerate()
        {
            aes_xts_encrypt_sector(&nx_key, (5 * 8 + sub) as u64, sec)?;
        }

        let mut vol_key = [0u8; 32];
        vol_key[..16].copy_from_slice(&vol_uuid);
        vol_key[16..].copy_from_slice(&vol_uuid);
        for (sub, sec) in img[6 * bs..7 * bs]
            .as_chunks_mut::<512>()
            .0
            .iter_mut()
            .enumerate()
        {
            aes_xts_encrypt_sector(&vol_key, (6 * 8 + sub) as u64, sec)?;
        }

        // Block 8: encrypted volume data encrypted in 512-byte XTS sectors with VEK.
        img[8 * bs..8 * bs + 12].copy_from_slice(b"APFS-512-XTS");
        for (sub, sec) in img[8 * bs..9 * bs]
            .as_chunks_mut::<512>()
            .0
            .iter_mut()
            .enumerate()
        {
            aes_xts_encrypt_sector(&vek, (8 * 8 + sub) as u64, sec)?;
        }

        let unlocked = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(img)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("fv-real-pw".into())),
        )?;
        assert_eq!(unlocked.info().sector_size, 512);

        let mut buf = [0u8; 16];
        unlocked.read_exact_or_eof(bs as u64, &mut buf[..4])?;
        assert_eq!(&buf[..4], b"XPD!");
        unlocked.read_exact_or_eof((2 * bs) as u64, &mut buf[..4])?;
        assert_eq!(&buf[..4], b"XPD2");
        unlocked.read_exact_or_eof((4 * bs + 60) as u64, &mut buf[..5])?;
        assert_eq!(&buf[..5], b"OMAP!");
        unlocked.read_exact_or_eof((8 * bs) as u64, &mut buf[..12])?;
        assert_eq!(&buf[..12], b"APFS-512-XTS");
        Ok(())
    }

    #[test]
    fn rec19_luks2_reencrypt_slot_skipped_and_ccm_length_bounded() {
        use crate::io_engine::MemorySource;
        use crate::model::SecretRecoveryKey;

        // Slot 0 is "reencrypt" without kdf/af/area; slot 1 uses unsupported KDF "argon2i".
        // Should deserialize cleanly and return UnsupportedFilesystem rather than Serde panic/error.
        let json = serde_json::json!({
            "keyslots": {
                "0": { "type": "reencrypt", "mode": "reencrypt", "direction": "forward" },
                "1": {
                    "type": "luks2",
                    "key_size": 32,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "argon2i", "time": 1, "memory": 64, "cpus": 1, "salt": "AAAA" },
                    "af": { "type": "luks1", "stripes": 10, "hash": "sha256" }
                }
            },
            "segments": {},
            "digests": {}
        });
        let mut img = vec![0u8; 32 * 1024];
        img[0..6].copy_from_slice(b"LUKS\xba\xbe");
        img[6..8].copy_from_slice(&2u16.to_be_bytes());
        img[8..16].copy_from_slice(&16384u64.to_be_bytes());
        if let Ok(jb) = serde_json::to_vec(&json) {
            img[4096..4096 + jb.len()].copy_from_slice(&jb);
        }
        assert!(matches!(
            unlock_encrypted_source_in_ram(
                Arc::new(MemorySource::new(img)),
                &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into()))
            ),
            Err(RecoveryError::UnsupportedFilesystem(_))
        ));

        // RFC 3610 AES-CCM: 13-byte nonce -> L=2 -> max length 65535 bytes.
        let too_long = vec![0u8; 65536];
        assert!(aes_ccm_encrypt(&[0x11u8; 16], &[0x22u8; 13], &[], &too_long).is_err());
        assert!(aes_ccm_decrypt(&[0x11u8; 16], &[0x22u8; 13], &[], &too_long, &[0u8; 16]).is_err());
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreu"));
    }
}
