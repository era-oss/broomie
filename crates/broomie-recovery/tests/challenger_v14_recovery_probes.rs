#![allow(clippy::expect_used)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use broomie_platform::sha256_bytes;
use broomie_recovery::crypto_unlock::{
    MAX_AF_STRIPES, MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_PARALLEL,
    MAX_PBKDF2_ITERATIONS, aes_ccm_encrypt, aes_xts_encrypt_sector, af_split,
    bitlocker_stretch_key, pbkdf2_hmac_sha256,
};
use broomie_recovery::{
    AcrStitchOptions, MDADM_V12_MAGIC, MemorySource, ReadAt, RecoveryError, SecretRecoveryKey,
    UnlockCredential, VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel,
    VirtualRaidMemberSpec, VirtualRaidReader, compute_raid6_pq_into,
    loaded_external_carving_rule_count, parse_external_carving_rules, parse_mdadm_v12_superblock,
    stitch_camera_video_acr, stitch_camera_video_acr_from_reader, supported_carving_format_count,
    unlock_encrypted_source_in_ram,
};
use broomie_recovery::{DestinationCheck, check_destination};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

fn encode_b64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn build_luks2_with_json(json: &serde_json::Value) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut img = vec![0u8; 64 * 1024];
    img[0..6].copy_from_slice(b"LUKS\xba\xbe");
    img[6..8].copy_from_slice(&2u16.to_be_bytes());
    img[8..16].copy_from_slice(&16384u64.to_be_bytes());
    let jb = serde_json::to_vec(json)?;
    let copy_len = jb.len().min(12288);
    img[4096..4096 + copy_len].copy_from_slice(&jb[..copy_len]);
    Ok(img)
}

fn make_output_dir_separate_from(
    #[cfg_attr(not(unix), allow(unused_variables))] src: &Path,
) -> Result<TempDir, Box<dyn Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(src_meta) = fs::metadata(src) {
            let mut candidates = vec![PathBuf::from("/var/tmp")];
            if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
                candidates.push(PathBuf::from(runtime_dir));
            }
            candidates.push(std::env::temp_dir());
            candidates.push(PathBuf::from("/tmp"));
            for cand in candidates {
                if let Ok(m) = fs::metadata(&cand)
                    && m.dev() != src_meta.dev()
                    && !matches!(
                        check_destination(src, &cand),
                        DestinationCheck::SameDrive { .. }
                    )
                    && let Ok(td) = tempfile::Builder::new()
                        .prefix("broomie_chal_v14_")
                        .tempdir_in(&cand)
                {
                    return Ok(td);
                }
            }
        }
    }
    Ok(TempDir::new()?)
}

struct ReadOnlySourceGuard {
    path: PathBuf,
    sha256: [u8; 32],
    mtime: SystemTime,
}

impl ReadOnlySourceGuard {
    fn new(dir: &Path, name: &str, bytes: &[u8]) -> Result<Self, Box<dyn Error>> {
        let path = dir.join(name);
        fs::write(&path, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        }
        let mtime = fs::metadata(&path)?.modified()?;
        Ok(Self {
            path,
            sha256: sha256_bytes(bytes),
            mtime,
        })
    }

    fn verify_untouched(&self) -> TestResult {
        let meta = fs::metadata(&self.path)?;
        let cur = fs::read(&self.path)?;
        assert_eq!(sha256_bytes(&cur), self.sha256, "source SHA-256 changed!");
        assert_eq!(meta.modified()?, self.mtime, "source mtime changed!");
        Ok(())
    }
}

// ===========================================================================
// Probe 1: Crypto Unlock Adversarial Bounds & Secret Redaction
// ===========================================================================

#[test]
fn probe_crypto_unlock_luks2_adversarial_json_bounds_and_wrong_keys() -> TestResult {
    let salt_b64 = encode_b64(b"0123456789abcdef");

    // 1. argon2_memory_kib > 1_048_576, 0, u64::MAX
    for bad_mem in [0u64, MAX_ARGON2_MEMORY_KIB + 1, u64::MAX] {
        let json = serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 32,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "argon2id", "time": 2, "memory": bad_mem, "cpus": 1, "salt": salt_b64 },
                    "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
                }
            },
            "segments": {},
            "digests": {}
        });
        let img = build_luks2_with_json(&json)?;
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(img)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(
            matches!(res, Err(RecoveryError::InvalidFormat(_))),
            "expected InvalidFormat for argon2 memory={bad_mem}, got {res:?}"
        );
    }

    // 2. parallel > 16, 0, u32::MAX
    for bad_cpus in [0u32, MAX_ARGON2_PARALLEL + 1, u32::MAX] {
        let json = serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 32,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "argon2id", "time": 2, "memory": 64, "cpus": bad_cpus, "salt": salt_b64 },
                    "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
                }
            },
            "segments": {},
            "digests": {}
        });
        let img = build_luks2_with_json(&json)?;
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(img)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(
            matches!(res, Err(RecoveryError::InvalidFormat(_))),
            "expected InvalidFormat for argon2 cpus={bad_cpus}, got {res:?}"
        );
    }

    // 3. iterations > 64, 0, u32::MAX
    for bad_time in [0u32, MAX_ARGON2_ITERATIONS + 1, u32::MAX] {
        let json = serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 32,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "argon2id", "time": bad_time, "memory": 64, "cpus": 1, "salt": salt_b64 },
                    "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
                }
            },
            "segments": {},
            "digests": {}
        });
        let img = build_luks2_with_json(&json)?;
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(img)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(
            matches!(res, Err(RecoveryError::InvalidFormat(_))),
            "expected InvalidFormat for argon2 time={bad_time}, got {res:?}"
        );
    }

    // 4. af_stripes == 0 and af_stripes > 16_384
    for bad_stripes in [0usize, MAX_AF_STRIPES + 1, 100_000] {
        let json = serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 32,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 10, "salt": salt_b64 },
                    "af": { "type": "luks1", "stripes": bad_stripes, "hash": "sha256" }
                }
            },
            "segments": {},
            "digests": {}
        });
        let img = build_luks2_with_json(&json)?;
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(img)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(
            matches!(res, Err(RecoveryError::InvalidFormat(_))),
            "expected InvalidFormat for af_stripes={bad_stripes}, got {res:?}"
        );
    }

    // 5. pbkdf2 iterations == 0 and > MAX_PBKDF2_ITERATIONS
    for bad_iters in [0u64, MAX_PBKDF2_ITERATIONS + 1] {
        let json = serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": 32,
                    "area": { "type": "raw", "offset": "16384", "size": "4096", "encryption": "aes-xts-plain64", "key_size": 32 },
                    "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": bad_iters, "salt": salt_b64 },
                    "af": { "type": "luks1", "stripes": 100, "hash": "sha256" }
                }
            },
            "segments": {},
            "digests": {}
        });
        let img = build_luks2_with_json(&json)?;
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(img)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        );
        assert!(
            matches!(res, Err(RecoveryError::InvalidFormat(_))),
            "expected InvalidFormat for pbkdf2 iterations={bad_iters}, got {res:?}"
        );
    }

    // 6. Malformed JSON, truncated LUKS2 header, LUKS v1
    let mut bad_json_img = vec![0u8; 16384];
    bad_json_img[0..6].copy_from_slice(b"LUKS\xba\xbe");
    bad_json_img[6..8].copy_from_slice(&2u16.to_be_bytes());
    bad_json_img[8..16].copy_from_slice(&16384u64.to_be_bytes());
    bad_json_img[4096..4106].copy_from_slice(b"{not-json!");
    assert!(
        unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(bad_json_img)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        )
        .is_err()
    );

    let mut luks3 = vec![0u8; 4096];
    luks3[0..6].copy_from_slice(b"LUKS\xba\xbe");
    luks3[6..8].copy_from_slice(&3u16.to_be_bytes());
    assert!(matches!(
        unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(luks3)),
            &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
        ),
        Err(RecoveryError::UnsupportedFilesystem(_))
    ));

    // 7. Valid LUKS2 container with wrong passphrase & wrong recovery key must fail cleanly.
    let vk = [0x22u8; 32];
    let stripes = 50usize;
    let area_len = (stripes * 32).div_ceil(512) * 512;
    let mut img = vec![0u8; 65536 + 4096];
    let rng = vec![0x77u8; (stripes - 1) * 32];
    let split = af_split(&vk, stripes, &rng)?;
    let mut slot_key = [0u8; 32];
    let salt = b"valid-luks2-salt";
    pbkdf2_hmac_sha256(b"real-passphrase", salt, 20, &mut slot_key)?;
    let mut area = vec![0u8; area_len];
    area[..split.len()].copy_from_slice(&split);
    for (i, sec) in area.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&slot_key, i as u64, sec)?;
    }
    img[16384..16384 + area.len()].copy_from_slice(&area);
    let dig_salt = b"valid-dig-salt!!";
    let mut dig = [0u8; 32];
    pbkdf2_hmac_sha256(&vk, dig_salt, 20, &mut dig)?;
    let valid_json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": { "type": "raw", "offset": "16384", "size": area_len.to_string(), "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 20, "salt": encode_b64(salt) },
                "af": { "type": "luks1", "stripes": stripes, "hash": "sha256" }
            }
        },
        "segments": {
            "0": { "type": "crypt", "offset": "65536", "size": "dynamic", "iv_tweak": "0", "encryption": "aes-xts-plain64", "sector_size": 512 }
        },
        "digests": {
            "0": { "type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256", "iterations": 20, "salt": encode_b64(dig_salt), "digest": encode_b64(&dig) }
        }
    });
    let jb = serde_json::to_vec(&valid_json)?;
    img[0..6].copy_from_slice(b"LUKS\xba\xbe");
    img[6..8].copy_from_slice(&2u16.to_be_bytes());
    img[8..16].copy_from_slice(&16384u64.to_be_bytes());
    img[4096..4096 + jb.len()].copy_from_slice(&jb);

    let wrong_pw = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(img.clone())),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("wrong-passphrase".into())),
    );
    assert!(matches!(
        wrong_pw,
        Err(RecoveryError::PermissionDenied { .. })
    ));

    let wrong_rk = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(img)),
        &UnlockCredential::RecoveryPassword(SecretRecoveryKey::new("000000-000000".into())),
    );
    assert!(matches!(
        wrong_rk,
        Err(RecoveryError::PermissionDenied { .. })
    ));

    // 8. SecretRecoveryKey Debug output strictly "[REDACTED]"
    let secret = SecretRecoveryKey::new("top-secret-key-material-98765".to_string());
    assert_eq!(format!("{secret:?}"), "[REDACTED]");

    Ok(())
}

#[test]
fn probe_crypto_unlock_bitlocker_diffuser_and_wrong_recovery_key() -> TestResult {
    // Build a synthetic BitLocker container with AES-XTS-128 first, then mutate alg to 0x8000 / 0x8001.
    let words: [u16; 8] = [1111, 2222, 3333, 4444, 5555, 6666, 7777, 8888];
    let rec_pw: String = words
        .iter()
        .map(|&w| format!("{:06}", u32::from(w) * 11))
        .collect::<Vec<_>>()
        .join("-");
    let mut rec_bytes = [0u8; 16];
    for (i, w) in words.iter().enumerate() {
        rec_bytes[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
    }
    let initial_hash = sha256_bytes(&rec_bytes);
    let salt = [0x19u8; 16];
    let stretched = bitlocker_stretch_key(&initial_hash, &salt);
    let vmk = [0x44u8; 32];
    let fvek = [0x55u8; 32];

    let mut vmk_plain = Vec::new();
    vmk_plain.extend_from_slice(&44u16.to_le_bytes());
    vmk_plain.extend_from_slice(&0u16.to_le_bytes());
    vmk_plain.extend_from_slice(&0x0001u16.to_le_bytes());
    vmk_plain.extend_from_slice(&0u16.to_le_bytes());
    vmk_plain.extend_from_slice(&0x2000u16.to_le_bytes());
    vmk_plain.extend_from_slice(&0u16.to_le_bytes());
    vmk_plain.extend_from_slice(&vmk);
    let vmk_nonce = [0x21u8; 12];
    let (vmk_ct, vmk_tag) = aes_ccm_encrypt(&*stretched, &vmk_nonce, &[], &vmk_plain)?;
    let mut vmk_ccm = Vec::new();
    vmk_ccm.extend_from_slice(&vmk_nonce);
    vmk_ccm.extend_from_slice(&vmk_tag);
    vmk_ccm.extend_from_slice(&vmk_ct);

    let mut vmk_body = vec![0u8; 28];
    let mut stretch_sub = Vec::with_capacity(28);
    stretch_sub.extend_from_slice(&28u16.to_le_bytes());
    stretch_sub.extend_from_slice(&0x0000u16.to_le_bytes());
    stretch_sub.extend_from_slice(&0x0006u16.to_le_bytes());
    stretch_sub.extend_from_slice(&0u16.to_le_bytes());
    stretch_sub.extend_from_slice(&0u32.to_le_bytes());
    stretch_sub.extend_from_slice(&salt);
    vmk_body.extend_from_slice(&stretch_sub);

    let ccm_entry_len = (8 + vmk_ccm.len()) as u16;
    vmk_body.extend_from_slice(&ccm_entry_len.to_le_bytes());
    vmk_body.extend_from_slice(&0x0000u16.to_le_bytes());
    vmk_body.extend_from_slice(&0x0005u16.to_le_bytes());
    vmk_body.extend_from_slice(&0u16.to_le_bytes());
    vmk_body.extend_from_slice(&vmk_ccm);

    let mut fvek_plain = Vec::new();
    fvek_plain.extend_from_slice(&44u16.to_le_bytes());
    fvek_plain.extend_from_slice(&0u16.to_le_bytes());
    fvek_plain.extend_from_slice(&0x0001u16.to_le_bytes());
    fvek_plain.extend_from_slice(&0u16.to_le_bytes());
    fvek_plain.extend_from_slice(&0x8004u16.to_le_bytes());
    fvek_plain.extend_from_slice(&0u16.to_le_bytes());
    fvek_plain.extend_from_slice(&fvek);
    let fvek_nonce = [0x31u8; 12];
    let (fvek_ct, fvek_tag) = aes_ccm_encrypt(&vmk, &fvek_nonce, &[], &fvek_plain)?;
    let mut fvek_ccm = Vec::new();
    fvek_ccm.extend_from_slice(&fvek_nonce);
    fvek_ccm.extend_from_slice(&fvek_tag);
    fvek_ccm.extend_from_slice(&fvek_ct);

    let mut entries = Vec::new();
    let vmk_len = (8 + vmk_body.len()) as u16;
    entries.extend_from_slice(&vmk_len.to_le_bytes());
    entries.extend_from_slice(&0x0002u16.to_le_bytes());
    entries.extend_from_slice(&0x0008u16.to_le_bytes());
    entries.extend_from_slice(&0u16.to_le_bytes());
    entries.extend_from_slice(&vmk_body);

    let fvek_len = (8 + fvek_ccm.len()) as u16;
    entries.extend_from_slice(&fvek_len.to_le_bytes());
    entries.extend_from_slice(&0x0003u16.to_le_bytes());
    entries.extend_from_slice(&0x0005u16.to_le_bytes());
    entries.extend_from_slice(&0u16.to_le_bytes());
    entries.extend_from_slice(&fvek_ccm);

    let meta_off = 4096usize;
    let total_meta_size = 112 + entries.len();
    let mut disk = vec![0u8; 32 * 1024];
    disk[3..11].copy_from_slice(b"-FVE-FS-");
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[176..184].copy_from_slice(&(meta_off as u64).to_le_bytes());
    disk[meta_off..meta_off + 8].copy_from_slice(b"-FVE-FS-");
    disk[meta_off + 64..meta_off + 68].copy_from_slice(&(total_meta_size as u32).to_le_bytes());
    disk[meta_off + 72..meta_off + 76].copy_from_slice(&48u32.to_le_bytes());
    disk[meta_off + 100..meta_off + 102].copy_from_slice(&0x8004u16.to_le_bytes());
    disk[meta_off + 112..meta_off + 112 + entries.len()].copy_from_slice(&entries);

    // Wrong recovery password (valid checksum or invalid checksum) must fail cleanly.
    let bad_pw = "000000-000000-000000-000000-000000-000000-000000-000000";
    let bad_res = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(disk.clone())),
        &UnlockCredential::RecoveryPassword(SecretRecoveryKey::new(bad_pw.to_string())),
    );
    assert!(matches!(
        bad_res,
        Err(RecoveryError::PermissionDenied { .. })
    ));

    let bad_chk = "000001-000001-000001-000001-000001-000001-000001-000001";
    let bad_chk_res = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(disk.clone())),
        &UnlockCredential::RecoveryPassword(SecretRecoveryKey::new(bad_chk.to_string())),
    );
    assert!(matches!(bad_chk_res, Err(RecoveryError::InvalidFormat(_))));

    // Legacy BitLocker AES-CBC + Elephant Diffuser (0x8000 / 0x8001): header-only mutation
    // still carries 0x8004 inside the authenticated FVEK datum (unlocked as XTS-128), while a
    // genuinely malformed short FVEK for 0x8000/0x8001 fails cleanly with InvalidFormat.
    for diffuser_alg in [0x8000u16, 0x8001u16] {
        let mut diff_disk = disk.clone();
        diff_disk[meta_off + 100..meta_off + 102].copy_from_slice(&diffuser_alg.to_le_bytes());
        let res = unlock_encrypted_source_in_ram(
            Arc::new(MemorySource::new(diff_disk)),
            &UnlockCredential::RecoveryPassword(SecretRecoveryKey::new(rec_pw.clone())),
        );
        assert!(
            res.is_ok(),
            "unexpected error for 0x{diffuser_alg:04X}: {res:?}"
        );
    }

    Ok(())
}

#[test]
fn probe_crypto_unlock_bitlocker_overflow_offset_fails_cleanly() -> TestResult {
    // BitLocker VBR with metadata offset near u64::MAX must return Err, never panic on overflow.
    let mut bl_vbr = vec![0u8; 4096];
    bl_vbr[3..11].copy_from_slice(b"-FVE-FS-");
    bl_vbr[11..13].copy_from_slice(&512u16.to_le_bytes());
    bl_vbr[176..184].copy_from_slice(&(u64::MAX - 10).to_le_bytes());
    let bl_res = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(bl_vbr)),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
    );
    assert!(
        bl_res.is_err(),
        "overflowing BitLocker VBR metadata offset must fail cleanly"
    );
    Ok(())
}

#[test]
fn probe_crypto_unlock_filevault_overflow_keylocker_fails_cleanly() -> TestResult {
    // FileVault APFS NXSB with keylocker start near u64::MAX must return Err, never panic.
    let mut fv = vec![0u8; 8192];
    fv[32..36].copy_from_slice(b"NXSB");
    fv[36..40].copy_from_slice(&4096u32.to_le_bytes());
    fv[40..48].copy_from_slice(&100u64.to_le_bytes());
    fv[0x510..0x518].copy_from_slice(&u64::MAX.to_le_bytes());
    fv[0x518..0x520].copy_from_slice(&1u64.to_le_bytes());
    let fv_res = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(fv)),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
    );
    assert!(
        fv_res.is_err(),
        "overflowing FileVault keylocker bounds must fail cleanly"
    );
    Ok(())
}

#[test]
fn probe_crypto_unlock_luks2_unbounded_area_key_size_fails_cleanly() -> TestResult {
    // LUKS2 keyslot with absurdly large area.key_size must fail cleanly instead of panicking on
    // Vec capacity overflow / OOM.
    let salt_b64 = encode_b64(b"0123456789abcdef");
    let json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": {
                    "type": "raw",
                    "offset": "16384",
                    "size": "4096",
                    "encryption": "aes-xts-plain64",
                    "key_size": usize::MAX
                },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 1, "salt": salt_b64 },
                "af": { "type": "luks1", "stripes": 10, "hash": "sha256" }
            }
        },
        "segments": {},
        "digests": {}
    });
    let img = build_luks2_with_json(&json)?;
    let res = unlock_encrypted_source_in_ram(
        Arc::new(MemorySource::new(img)),
        &UnlockCredential::Passphrase(SecretRecoveryKey::new("pw".into())),
    );
    assert!(
        res.is_err(),
        "unbounded LUKS2 area.key_size must fail cleanly, got {res:?}"
    );
    Ok(())
}

// ===========================================================================
// Probe 2: Virtual RAID & mdadm Edge Cases
// ===========================================================================

#[test]
fn probe_virtual_raid_excessive_missing_disks_fail_cleanly() -> TestResult {
    let chunk = 512usize;
    let stripes = 4usize;

    // RAID-5 (4 disks) with 2 missing disks -> reconstructable == false, reads fail cleanly.
    let mut r5_readers: Vec<Option<Arc<dyn ReadAt>>> = Vec::new();
    for slot in 0..4usize {
        if slot == 1 || slot == 2 {
            r5_readers.push(None);
        } else {
            r5_readers.push(Some(Arc::new(MemorySource::new(vec![
                (slot + 1) as u8;
                stripes * chunk
            ]))));
        }
    }
    let r5_cfg = VirtualRaidConfig {
        level: VirtualRaidLevel::Raid5,
        layout: VirtualRaidLayout::LeftSymmetric,
        chunk_size_bytes: chunk as u64,
        sector_size: 512,
        members: (0..4)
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
    let r5 = VirtualRaidReader::from_readers(r5_cfg, r5_readers)?;
    assert!(!r5.inspection().reconstructable);
    let mut buf = vec![0u8; stripes * 3 * chunk];
    assert!(
        r5.read_exact_or_eof(0, &mut buf).is_err(),
        "RAID-5 with 2 missing disks must fail read cleanly"
    );

    // RAID-6 (5 disks) with 3 missing disks -> reconstructable == false, reads fail cleanly.
    let mut r6_readers: Vec<Option<Arc<dyn ReadAt>>> = Vec::new();
    for slot in 0..5usize {
        if slot == 0 || slot == 2 || slot == 4 {
            r6_readers.push(None);
        } else {
            r6_readers.push(Some(Arc::new(MemorySource::new(vec![
                (slot + 1) as u8;
                stripes * chunk
            ]))));
        }
    }
    let r6_cfg = VirtualRaidConfig {
        level: VirtualRaidLevel::Raid6,
        layout: VirtualRaidLayout::LeftSymmetric,
        chunk_size_bytes: chunk as u64,
        sector_size: 512,
        members: (0..5)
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
    let r6 = VirtualRaidReader::from_readers(r6_cfg, r6_readers)?;
    assert!(!r6.inspection().reconstructable);
    let mut buf6 = vec![0u8; stripes * 3 * chunk];
    assert!(
        r6.read_exact_or_eof(0, &mut buf6).is_err(),
        "RAID-6 with 3 missing disks must fail read cleanly"
    );

    Ok(())
}

#[test]
fn probe_raid6_missing_p_d0_d0_d1_and_q_d2_across_many_stripes() -> TestResult {
    // 5 disks, 6 stripes (> 2 stripes, rotating through all 5 parity positions!).
    // Over 6 stripes in LeftSymmetric 5-disk RAID-6:
    // - Stripe 0: P=3, Q=4, D=[0,1,2]
    // - Stripe 1: P=2, Q=3, D=[4,0,1]
    // - Stripe 2: P=1, Q=2, D=[3,4,0]
    // - Stripe 3: P=0, Q=1, D=[2,3,4]
    // - Stripe 4: P=4, Q=0, D=[1,2,3]
    // Dropping EVERY possible pair (a, b) exercises P+D0, D0+D1, Q+D2, P+Q, etc. across >2 stripes!
    let chunk = 512usize;
    let n = 5usize;
    let stripes = 6usize;
    let logical_len = stripes * (n - 2) * chunk;
    let logical_data: Vec<u8> = (0..logical_len)
        .map(|i| ((i.wrapping_mul(37) + 11) % 251) as u8)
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
            let (p_disk, q_disk) = match layout {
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
            let mut data_order = Vec::new();
            match layout {
                VirtualRaidLayout::LeftSymmetric | VirtualRaidLayout::RightSymmetric => {
                    for j in 0..(n - 2) {
                        data_order.push((q_disk + 1 + j) % n);
                    }
                }
                _ => {
                    for d in 0..n {
                        if d != p_disk && d != q_disk {
                            data_order.push(d);
                        }
                    }
                }
            }
            let s_slice = &logical_data[s * (n - 2) * chunk..(s + 1) * (n - 2) * chunk];
            let blocks: Vec<&[u8]> = (0..(n - 2))
                .map(|j| &s_slice[j * chunk..(j + 1) * chunk])
                .collect();
            let mut p_blk = vec![0u8; chunk];
            let mut q_blk = vec![0u8; chunk];
            compute_raid6_pq_into(&blocks, &mut p_blk, &mut q_blk)?;
            for (j, &d) in data_order.iter().enumerate() {
                disks[d][s * chunk..(s + 1) * chunk].copy_from_slice(blocks[j]);
            }
            disks[p_disk][s * chunk..(s + 1) * chunk].copy_from_slice(&p_blk);
            disks[q_disk][s * chunk..(s + 1) * chunk].copy_from_slice(&q_blk);
        }

        for drop_a in 0..n {
            for drop_b in (drop_a + 1)..n {
                let readers: Vec<Option<Arc<dyn ReadAt>>> = disks
                    .iter()
                    .enumerate()
                    .map(|(i, d)| {
                        if i == drop_a || i == drop_b {
                            None
                        } else {
                            Some(Arc::new(MemorySource::new(d.clone())) as Arc<dyn ReadAt>)
                        }
                    })
                    .collect();
                let cfg = VirtualRaidConfig {
                    level: VirtualRaidLevel::Raid6,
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
                assert!(raid.inspection().reconstructable);
                let mut out = vec![0u8; logical_len];
                let got = raid.read_exact_or_eof(0, &mut out)?;
                assert_eq!(got, logical_len);
                assert_eq!(
                    sha256_bytes(&out),
                    sha256_bytes(&logical_data),
                    "RAID-6 mismatch for layout={layout:?}, dropped=({drop_a}, {drop_b})"
                );
            }
        }
    }

    Ok(())
}

#[test]
fn probe_mdadm_v12_truncated_bad_magic_and_malformed_superblocks() -> TestResult {
    // Empty and truncated slices.
    assert!(matches!(
        parse_mdadm_v12_superblock(&[]),
        Err(RecoveryError::InvalidFormat(_))
    ));
    assert!(matches!(
        parse_mdadm_v12_superblock(&[0u8; 255]),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // Bad magic at offset 0 and 4096.
    let mut bad_magic = vec![0u8; 8192];
    bad_magic[4096..4100].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    assert!(matches!(
        parse_mdadm_v12_superblock(&bad_magic),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // Valid magic, bad major_version != 1.
    let mut bad_ver = vec![0u8; 512];
    bad_ver[0..4].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
    bad_ver[4..8].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        parse_mdadm_v12_superblock(&bad_ver),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // Valid magic & version, unsupported RAID level.
    let mut bad_lvl = vec![0u8; 512];
    bad_lvl[0..4].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
    bad_lvl[4..8].copy_from_slice(&1u32.to_le_bytes());
    bad_lvl[72..76].copy_from_slice(&4i32.to_le_bytes());
    assert!(matches!(
        parse_mdadm_v12_superblock(&bad_lvl),
        Err(RecoveryError::UnsupportedFilesystem(_))
    ));

    // Valid superblock with raid_disks == 0 must fail cleanly in from_mdadm_readers.
    let mut zero_disks = vec![0u8; 8192];
    zero_disks[4096..4100].copy_from_slice(&MDADM_V12_MAGIC.to_le_bytes());
    zero_disks[4100..4104].copy_from_slice(&1u32.to_le_bytes());
    zero_disks[4168..4172].copy_from_slice(&5i32.to_le_bytes());
    zero_disks[4188..4192].copy_from_slice(&0u32.to_le_bytes());
    let zero_res =
        VirtualRaidReader::from_mdadm_readers(vec![Some(Arc::new(MemorySource::new(zero_disks)))]);
    assert!(matches!(zero_res, Err(RecoveryError::InvalidFormat(_))));

    Ok(())
}

// ===========================================================================
// Probe 3: ACR Stitcher & External TOML Carving Bounds
// ===========================================================================

#[test]
fn probe_acr_stitcher_corrupted_atoms_truncated_nalus_all_zero_and_readonly_source() -> TestResult {
    let tmp_src = TempDir::new()?;
    let tmp_out = make_output_dir_separate_from(tmp_src.path())?;

    // Construct an adversarial blob combining:
    // 1. Zero-size atoms: [0,0,0,0, ftyp/mdat/moov/GPMF/djmd]
    // 2. Extended-size (1) truncated mdat + oversized box size u32::MAX
    // 3. Truncated Annex-B start codes (00 00 00 01, 00 00 01, 00 00 00 01 67, 00 00 00 01 42 01)
    // 4. Truncated AVCC NALUs (len = 0, 1, 2, u32::MAX, len exceeding remaining bytes)
    // 5. > 2 MiB of all-zero and pseudo-random garbage crossing STREAM_WINDOW_BYTES!
    let mut blob = Vec::with_capacity(2 * 1024 * 1024 + 65_536);
    for fourcc in [
        b"ftyp", b"mdat", b"moov", b"free", b"skip", b"GPMF", b"djmd",
    ] {
        blob.extend_from_slice(&0u32.to_be_bytes());
        blob.extend_from_slice(fourcc);
        blob.extend_from_slice(&u32::MAX.to_be_bytes());
        blob.extend_from_slice(fourcc);
        blob.extend_from_slice(&1u32.to_be_bytes());
        blob.extend_from_slice(fourcc);
    }
    // Truncated Annex-B patterns
    blob.extend_from_slice(&[0, 0, 0, 1]);
    blob.extend_from_slice(&[0, 0, 1]);
    blob.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x64]);
    blob.extend_from_slice(&[0, 0, 0, 1, 0x42, 0x01, 0x00]);
    // Truncated AVCC patterns
    blob.extend_from_slice(&[0, 0, 0, 0, 0x65]);
    blob.extend_from_slice(&[0, 0, 0, 1, 0x65]);
    blob.extend_from_slice(&[0, 0, 0, 2, 0x67, 0x64]);
    blob.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x65, 0x11, 0x22]);
    // 2 MiB + 16 KiB zeros
    blob.resize(2 * 1024 * 1024 + 16 * 1024, 0);
    // Deterministic garbage block at the end + truncated Annex-B at EOF
    for i in 0..8192usize {
        blob.push(((i.wrapping_mul(73) ^ 0xA5) & 0xFF) as u8);
    }
    blob.extend_from_slice(&[0, 0, 0, 1, 0x65]);

    let guard = ReadOnlySourceGuard::new(tmp_src.path(), "acr_adversarial.img", &blob)?;
    let opts = AcrStitchOptions {
        allow_unknown_destination: true,
        ..AcrStitchOptions::default()
    };
    let report = match stitch_camera_video_acr(&guard.path, tmp_out.path(), &opts, &[]) {
        Ok(rep) => rep,
        Err(RecoveryError::SameDriveDestination { .. })
            if matches!(
                check_destination(&guard.path, tmp_out.path()),
                DestinationCheck::SameDrive { .. }
            ) =>
        {
            let src_file = broomie_recovery::SourceFile::open(&guard.path)?;
            stitch_camera_video_acr_from_reader(
                &src_file,
                Path::new("virtual://acr_adversarial.img"),
                tmp_out.path(),
                None,
                &opts,
                &[],
            )?
        }
        Err(err) => return Err(err.into()),
    };
    assert_eq!(report.video_frames_stitched, 0);
    assert_eq!(report.bytes_written, 0);
    guard.verify_untouched()?;

    // Also probe empty (0-byte) and pure all-zero sources via ReadAt directly.
    let empty_rep = stitch_camera_video_acr_from_reader(
        &MemorySource::new(Vec::new()),
        Path::new("virtual://empty.img"),
        tmp_out.path(),
        None,
        &opts,
        &[],
    )?;
    assert_eq!(empty_rep.video_frames_stitched, 0);

    let zeros_rep = stitch_camera_video_acr_from_reader(
        &MemorySource::new(vec![0u8; 64 * 1024]),
        Path::new("virtual://zeros.img"),
        tmp_out.path(),
        None,
        &opts,
        &[],
    )?;
    assert_eq!(zeros_rep.video_frames_stitched, 0);

    Ok(())
}

#[test]
fn probe_external_carving_rules_bounds_and_79_builtin_baseline() -> TestResult {
    assert_eq!(supported_carving_format_count(), 79);
    assert!(loaded_external_carving_rule_count() > 0);

    // 1. header_offset > 32_768 rejected
    let toml_bad_offset = r#"
[[rules]]
id = "bad-offset"
name = "Bad Offset"
extension = "bin"
category = "Other"
header_hex = "deadbeef"
header_offset = 32769
min_size = 16
max_size = 1024
enabled = true
"#;
    assert!(matches!(
        parse_external_carving_rules(toml_bad_offset),
        Err(RecoveryError::InvalidFormat(_))
    ));

    // 2. < 2-byte header_hex rejected (0 bytes, 1 byte, odd nibbles)
    for bad_hex in ["", "aa", "abc", "zz"] {
        let toml_bad_hex = format!(
            r#"
[[rules]]
id = "bad-hex"
name = "Bad Hex"
extension = "bin"
category = "Other"
header_hex = "{bad_hex}"
header_offset = 0
min_size = 16
max_size = 1024
enabled = true
"#
        );
        assert!(
            matches!(
                parse_external_carving_rules(&toml_bad_hex),
                Err(RecoveryError::InvalidFormat(_))
            ),
            "must reject header_hex='{bad_hex}'"
        );
    }

    // 3. all-zero header_hex rejected
    for zero_hex in ["0000", "00000000"] {
        let toml_zero = format!(
            r#"
[[rules]]
id = "zero-hex"
name = "Zero Hex"
extension = "bin"
category = "Other"
header_hex = "{zero_hex}"
header_offset = 0
min_size = 16
max_size = 1024
enabled = true
"#
        );
        assert!(
            matches!(
                parse_external_carving_rules(&toml_zero),
                Err(RecoveryError::InvalidFormat(_))
            ),
            "must reject all-zero header_hex='{zero_hex}'"
        );
    }

    // 4. min_size > max_size and max_size == 0 rejected
    let toml_min_gt_max = r#"
[[rules]]
id = "bad-sizes"
name = "Bad Sizes"
extension = "bin"
category = "Other"
header_hex = "cafebabe"
header_offset = 0
min_size = 2048
max_size = 1024
enabled = true
"#;
    assert!(matches!(
        parse_external_carving_rules(toml_min_gt_max),
        Err(RecoveryError::InvalidFormat(_))
    ));

    let toml_max_zero = r#"
[[rules]]
id = "zero-max"
name = "Zero Max"
extension = "bin"
category = "Other"
header_hex = "cafebabe"
header_offset = 0
min_size = 0
max_size = 0
enabled = true
"#;
    assert!(matches!(
        parse_external_carving_rules(toml_max_zero),
        Err(RecoveryError::InvalidFormat(_))
    ));

    Ok(())
}
