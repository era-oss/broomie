#![allow(clippy::expect_used)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use broomie_core::cleaners::load_rules;
use broomie_core::platform::{StandardPaths, sha256_bytes, sha256_hex};
use broomie_core::recovery::crypto_unlock::{aes_xts_encrypt_sector, af_split, pbkdf2_hmac_sha256};
use broomie_core::recovery::{
    EMBEDDED_CARVING_RULES_TOML, KeywordSearchRequest, RecoveryError, ScanMode, SecretRecoveryKey,
    UnlockCredential, loaded_external_carving_rule_count, supported_carving_format_count,
};
use broomie_core::{BroomieError, CoreBackend, CoreCommand, CoreEvent, RealCoreBackend};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

async fn dispatch(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(256);
    backend.execute(cmd, tx, CancellationToken::new()).await?;
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    Ok(out)
}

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

fn build_synthetic_fat32(payload: &[u8]) -> Vec<u8> {
    let mut disk = vec![0u8; 64 * 1024];
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 1;
    disk[14..16].copy_from_slice(&32u16.to_le_bytes());
    disk[16] = 1;
    disk[32..36].copy_from_slice(&128u32.to_le_bytes());
    disk[36..40].copy_from_slice(&8u32.to_le_bytes());
    disk[44..48].copy_from_slice(&2u32.to_le_bytes());
    disk[71..82].copy_from_slice(b"CHAL_FAT32 ");
    disk[82..90].copy_from_slice(b"FAT32   ");
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let fat_off = 32 * 512;
    disk[fat_off + 8..fat_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    let root_off = 40 * 512;
    let file_off = root_off + 512;
    disk[file_off..file_off + payload.len()].copy_from_slice(payload);

    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(b"\xE5CHAL   TXT");
    ent[11] = 0x20;
    ent[26..28].copy_from_slice(&3u16.to_le_bytes());
    ent[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    disk[root_off..root_off + 32].copy_from_slice(&ent);
    disk
}

fn build_luks2_image(inner_plain: &[u8], passphrase: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let volume_key = [0x4Au8; 32];
    let sector_size = 512usize;
    let data_offset = 65536usize;
    let area0_offset = 16384usize;
    let mut container = vec![0u8; data_offset + inner_plain.len()];

    let mut enc = inner_plain.to_vec();
    for (sec_idx, chunk) in enc.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&volume_key, sec_idx as u64, chunk)?;
    }
    container[data_offset..].copy_from_slice(&enc);

    let stripes = 64usize;
    let area_len = (stripes * volume_key.len()).div_ceil(sector_size) * sector_size;
    let rng = vec![0x5Au8; (stripes - 1) * volume_key.len()];
    let split = af_split(&volume_key, stripes, &rng)?;
    let mut slot_key = [0u8; 32];
    let salt = b"chal-v14-luks-s!";
    pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, 50, &mut slot_key)?;
    let mut area0 = vec![0u8; area_len];
    area0[..split.len()].copy_from_slice(&split);
    for (i, sec) in area0.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&slot_key, i as u64, sec)?;
    }
    container[area0_offset..area0_offset + area0.len()].copy_from_slice(&area0);

    let dig_salt = b"chal-v14-dig-s!!";
    let mut dig_hash = [0u8; 32];
    pbkdf2_hmac_sha256(&volume_key, dig_salt, 25, &mut dig_hash)?;

    let json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": { "type": "raw", "offset": area0_offset.to_string(), "size": area_len.to_string(), "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 50, "salt": encode_b64(salt) },
                "af": { "type": "luks1", "stripes": stripes, "hash": "sha256" }
            }
        },
        "segments": {
            "0": { "type": "crypt", "offset": data_offset.to_string(), "size": "dynamic", "iv_tweak": "0", "encryption": "aes-xts-plain64", "sector_size": 512 }
        },
        "digests": {
            "0": { "type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256", "iterations": 25, "salt": encode_b64(dig_salt), "digest": encode_b64(&dig_hash) }
        }
    });
    let jb = serde_json::to_vec(&json)?;
    container[0..6].copy_from_slice(b"LUKS\xba\xbe");
    container[6..8].copy_from_slice(&2u16.to_be_bytes());
    container[8..16].copy_from_slice(&16384u64.to_be_bytes());
    container[4096..4096 + jb.len()].copy_from_slice(&jb);
    Ok(container)
}

#[test]
fn probe_carving_rules_toml_coexists_with_cleaners_rule_engine_load_rules() -> TestResult {
    assert_eq!(supported_carving_format_count(), 79);
    assert!(loaded_external_carving_rule_count() > 0);

    let tmp = TempDir::new()?;
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let user_rules = paths.broomie_user_rules_dir();
    fs::create_dir_all(user_rules.join("data"))?;
    // Even if carving_rules.toml appears in user rules dir or data subdir, load_rules() must exempt it.
    fs::write(
        user_rules.join("carving_rules.toml"),
        EMBEDDED_CARVING_RULES_TOML,
    )?;
    fs::write(
        user_rules.join("data/carving_rules.toml"),
        EMBEDDED_CARVING_RULES_TOML,
    )?;

    let rules = load_rules(&paths)?;
    assert!(
        !rules.is_empty(),
        "RuleEngine::load_rules() must return built-in cleaner rules"
    );
    Ok(())
}

#[tokio::test]
async fn probe_real_core_backend_unlocked_session_lifecycle_and_redaction() -> TestResult {
    let secret = SecretRecoveryKey::new("super-secret-passphrase-v14".to_string());
    assert_eq!(format!("{secret:?}"), "[REDACTED]");

    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

    let payload = b"CHALLENGER_SESSION_LIFECYCLE_OK";
    let luks_bytes = build_luks2_image(&build_synthetic_fat32(payload), "chal-pass-14")?;
    let pre_sha = sha256_hex(&luks_bytes);
    let img_path = tmp.path().join("chal_luks2.img");
    fs::write(&img_path, &luks_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&img_path, fs::Permissions::from_mode(0o444))?;
    }

    // 1. Unlock
    let unlock_evs = dispatch(
        &backend,
        CoreCommand::UnlockEncryptedVolume {
            source_path: img_path.clone(),
            partition_offset: None,
            partition_length: None,
            credential: UnlockCredential::Passphrase(SecretRecoveryKey::new(
                "chal-pass-14".to_string(),
            )),
        },
    )
    .await?;
    let sid = unlock_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::EncryptedVolumeUnlocked { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .ok_or("missing EncryptedVolumeUnlocked")?;

    // 2. Scan
    let scan_evs = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: Some(sid.clone()),
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let (rec_sid, cand_id) = scan_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                ..
            } => summary
                .candidates
                .first()
                .map(|c| (session_id.clone(), c.id)),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted candidate")?;

    // 3. Close
    let close_evs = dispatch(
        &backend,
        CoreCommand::CloseUnlockedVolume {
            session_id: sid.clone(),
        },
    )
    .await?;
    assert!(matches!(
        close_evs.as_slice(),
        [CoreEvent::UnlockedVolumeClosed { session_id }] if session_id == &sid
    ));

    // 4. Subsequent uses MUST fail cleanly with NotFound (session zeroized & invalidated).
    let post_inspect = dispatch(
        &backend,
        CoreCommand::InspectRecoverySource {
            source_path: img_path.clone(),
            unlocked_session_id: Some(sid.clone()),
        },
    )
    .await;
    assert!(matches!(post_inspect, Err(BroomieError::NotFound(_))));

    let post_scan = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: Some(sid.clone()),
            nsrl_skip_known_good: None,
        },
    )
    .await;
    assert!(matches!(post_scan, Err(BroomieError::NotFound(_))));

    let post_preview = dispatch(
        &backend,
        CoreCommand::PreviewRecoveryCandidate {
            session_id: rec_sid,
            candidate_id: cand_id,
            unlocked_session_id: Some(sid.clone()),
        },
    )
    .await;
    assert!(matches!(post_preview, Err(BroomieError::NotFound(_))));

    let post_kw = dispatch(
        &backend,
        CoreCommand::SearchUnallocatedKeywords {
            source_path: PathBuf::from(format!("unlocked://{sid}")),
            request: KeywordSearchRequest {
                patterns: vec!["CHALLENGER".to_string()],
                is_regex: false,
                case_insensitive: false,
                context_bytes: 16,
                max_hits: 5,
            },
            use_free_map: false,
            unlocked_session_id: None,
        },
    )
    .await;
    assert!(matches!(post_kw, Err(BroomieError::NotFound(_))));

    assert_eq!(sha256_hex(&fs::read(&img_path)?), pre_sha);
    Ok(())
}

#[tokio::test]
async fn probe_emergency_evacuation_same_drive_symlinks_and_readonly_source() -> TestResult {
    // Choose a source root and a distinct-filesystem destination root when available on Unix
    // (e.g. /var/tmp on btrfs vs /tmp on tmpfs), so we can test BOTH same-drive refusal AND
    // real non-dry-run evacuation onto a separate device!
    let src_parent = if Path::new("/var/tmp").is_dir() {
        PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    };
    let tmp_src = tempfile::Builder::new()
        .prefix("broomie_evac_src_")
        .tempdir_in(&src_parent)?;
    let home = tmp_src.path().join("home");
    fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

    let src_mount = tmp_src.path().join("failing_mount");
    fs::create_dir_all(src_mount.join(".ssh"))?;
    fs::create_dir_all(src_mount.join("Documents"))?;

    // Real 0444 source fixtures
    let ssh_key_path = src_mount.join(".ssh/id_ed25519");
    let doc_path = src_mount.join("Documents/notes.txt");
    let env_path = src_mount.join(".env");
    let ssh_bytes = b"SSH-PRIVATE-KEY-CHALLENGER-0444";
    let doc_bytes = b"IMPORTANT-DOC-CHALLENGER-0444";
    let env_bytes = b"API_SECRET=CHALLENGER_0444";
    fs::write(&ssh_key_path, ssh_bytes)?;
    fs::write(&doc_path, doc_bytes)?;
    fs::write(&env_path, env_bytes)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&ssh_key_path, &doc_path, &env_path] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o444))?;
        }
    }

    let ssh_sha = sha256_bytes(ssh_bytes);
    let doc_sha = sha256_bytes(doc_bytes);
    let env_sha = sha256_bytes(env_bytes);
    let ssh_mtime: SystemTime = fs::metadata(&ssh_key_path)?.modified()?;
    let doc_mtime: SystemTime = fs::metadata(&doc_path)?.modified()?;
    let env_mtime: SystemTime = fs::metadata(&env_path)?.modified()?;

    // Symlink targets that MUST be skipped!
    let outside_dir = tmp_src.path().join("outside_secret_dir");
    fs::create_dir_all(&outside_dir)?;
    let outside_file = outside_dir.join("leak.txt");
    fs::write(&outside_file, b"SYMLINK_LEAK_MUST_BE_SKIPPED")?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_file, src_mount.join(".ssh/sym_key"))?;
        std::os::unix::fs::symlink(&outside_file, src_mount.join("Documents/sym_doc.txt"))?;
        std::os::unix::fs::symlink(&outside_file, src_mount.join(".env.sym"))?;
    }

    let plan_evs = dispatch(
        &backend,
        CoreCommand::PlanEmergencyEvacuation {
            device_id: "/dev/sdb".to_string(),
            source_mount: src_mount.clone(),
            dest_dir: None,
        },
    )
    .await?;
    let plan = plan_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::EmergencyEvacuationPlanReady(p) => Some(p.clone()),
            _ => None,
        })
        .ok_or("missing EmergencyEvacuationPlanReady")?;

    // Symlinked files must NOT appear in the evacuation plan!
    for item in &plan.items {
        let s = item.source_path.to_string_lossy();
        assert!(
            !s.contains("sym_key")
                && !s.contains("sym_doc")
                && !s.contains(".env.sym")
                && !s.contains("leak.txt"),
            "symlink source must be skipped in evacuation plan, found: {s}"
        );
    }
    assert_eq!(
        plan.items.len(),
        3,
        "expected only the 3 regular 0444 files, got {:?}",
        plan.items
    );

    // 1. Same-drive refusal (nested inside source_mount and sibling on same filesystem).
    let nested_same = src_mount.join("evac_nested");
    fs::create_dir_all(&nested_same)?;
    let nested_res = dispatch(
        &backend,
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: plan.clone(),
            dest_dir: nested_same,
            allow_unknown_destination: true,
            include_disk_image_fallback: false,
            dry_run: false,
        },
    )
    .await;
    assert!(matches!(
        nested_res,
        Err(BroomieError::Recovery(
            RecoveryError::SameDriveDestination { .. }
        ))
    ));

    let sibling_same = tmp_src.path().join("evac_sibling");
    fs::create_dir_all(&sibling_same)?;
    let sibling_res = dispatch(
        &backend,
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: plan.clone(),
            dest_dir: sibling_same,
            allow_unknown_destination: true,
            include_disk_image_fallback: false,
            dry_run: false,
        },
    )
    .await;
    assert!(matches!(
        sibling_res,
        Err(BroomieError::Recovery(
            RecoveryError::SameDriveDestination { .. }
        ))
    ));

    // 2. Real non-dry-run evacuation onto a distinct filesystem (when available) + 0444 source check.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let src_dev = fs::metadata(&src_mount)?.dev();
        let mut candidates = vec![PathBuf::from("/var/tmp"), PathBuf::from("/tmp")];
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
            candidates.insert(0, PathBuf::from(runtime_dir));
        }
        let dest_td = candidates.into_iter().find_map(|p| {
            let dev = fs::metadata(&p).ok()?.dev();
            if dev == src_dev {
                return None;
            }
            let td = tempfile::Builder::new()
                .prefix("broomie_evac_dst_")
                .tempdir_in(&p)
                .ok()?;
            let probe = td.path().join(".fs_write_probe");
            fs::write(&probe, b"ok").ok()?;
            fs::remove_file(&probe).ok()?;
            Some(td)
        });

        if let Some(dest_td) = dest_td {
            let evs = dispatch(
                &backend,
                CoreCommand::ExecuteEmergencyEvacuation {
                    plan,
                    dest_dir: dest_td.path().to_path_buf(),
                    allow_unknown_destination: true,
                    include_disk_image_fallback: false,
                    dry_run: false,
                },
            )
            .await?;
            let summary = evs
                .iter()
                .find_map(|ev| match ev {
                    CoreEvent::EmergencyEvacuationCompleted(s) => Some(s),
                    _ => None,
                })
                .ok_or("missing EmergencyEvacuationCompleted")?;
            assert_eq!(summary.files_copied, 3);
            assert_eq!(summary.files_failed, 0);
            assert_eq!(
                sha256_bytes(&fs::read(dest_td.path().join(".ssh/id_ed25519"))?),
                ssh_sha
            );
            assert_eq!(
                sha256_bytes(&fs::read(dest_td.path().join("Documents/notes.txt"))?),
                doc_sha
            );
            assert_eq!(
                sha256_bytes(&fs::read(dest_td.path().join(".env"))?),
                env_sha
            );
        }
    }

    // Verify 0444 source fixtures have unchanged SHA-256 and mtime!
    assert_eq!(sha256_bytes(&fs::read(&ssh_key_path)?), ssh_sha);
    assert_eq!(sha256_bytes(&fs::read(&doc_path)?), doc_sha);
    assert_eq!(sha256_bytes(&fs::read(&env_path)?), env_sha);
    assert_eq!(fs::metadata(&ssh_key_path)?.modified()?, ssh_mtime);
    assert_eq!(fs::metadata(&doc_path)?.modified()?, doc_mtime);
    assert_eq!(fs::metadata(&env_path)?.modified()?, env_mtime);

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn probe_emergency_evacuation_skips_symlinked_standard_dirs() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

    let src_mount = tmp.path().join("failing_mount");
    fs::create_dir_all(&src_mount)?;

    let outside_dir = tmp.path().join("outside_secret_dir");
    fs::create_dir_all(&outside_dir)?;
    fs::write(outside_dir.join("leak.txt"), b"SYMLINK_DIR_ESCAPE_SECRET")?;

    // Symlink a standard evacuation directory (`Pictures` -> `outside_dir`).
    std::os::unix::fs::symlink(&outside_dir, src_mount.join("Pictures"))?;
    std::os::unix::fs::symlink(&outside_dir, src_mount.join(".ssh"))?;

    let plan_evs = dispatch(
        &backend,
        CoreCommand::PlanEmergencyEvacuation {
            device_id: "/dev/sdb".to_string(),
            source_mount: src_mount,
            dest_dir: None,
        },
    )
    .await?;
    let plan = plan_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::EmergencyEvacuationPlanReady(p) => Some(p.clone()),
            _ => None,
        })
        .ok_or("missing EmergencyEvacuationPlanReady")?;

    assert!(
        plan.items.is_empty(),
        "symlinked .ssh / Pictures directories must be skipped, found {:?}",
        plan.items
    );

    Ok(())
}
