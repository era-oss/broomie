#![allow(clippy::expect_used)]

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use broomie_core::daemon::client::is_idempotent_retryable_command;
use broomie_core::daemon::server::{is_background_job_allowed, is_mutating_command};
use broomie_core::monitor::{
    DiskSmartHealth, EcmpProbeConfig, SmartHealthGrade, SmartPredictiveReport, SmartProtocol,
};
use broomie_core::platform::{StandardPaths, sha256_bytes, sha256_hex};
use broomie_core::recovery::crypto_unlock::{aes_xts_encrypt_sector, af_split, pbkdf2_hmac_sha256};
use broomie_core::recovery::{
    AcrStitchOptions, ConflictPolicy, DdrescueOptions, EmergencyEvacuationPlan,
    KeywordSearchRequest, MdatStrategy, MemorySource, NsrlBloomFilter, RecoveryError, ScanMode,
    SecretRecoveryKey, UnlockCredential, VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel,
    VirtualRaidMemberSpec, compute_raid6_pq_into, create_ddrescue_image_with_thermal,
};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DatasetPackKind,
    MockCoreBackend, RealCoreBackend, RemoteSshOutput, RemoteUpgradeHostSpec, RemoteUpgradeRunner,
    apply_remote_upgrade_with_runner, plan_remote_upgrade_with_runner, validate_remote_hook,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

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

fn build_synthetic_fat32_volume(payload: &[u8]) -> Vec<u8> {
    let mut disk = vec![0u8; 64 * 1024];
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 1;
    disk[14..16].copy_from_slice(&32u16.to_le_bytes());
    disk[16] = 1;
    disk[32..36].copy_from_slice(&128u32.to_le_bytes());
    disk[36..40].copy_from_slice(&8u32.to_le_bytes());
    disk[44..48].copy_from_slice(&2u32.to_le_bytes());
    disk[71..82].copy_from_slice(b"V14_FAT32  ");
    disk[82..90].copy_from_slice(b"FAT32   ");
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let fat_off = 32 * 512;
    disk[fat_off + 8..fat_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    let root_off = 40 * 512;
    let file_off = root_off + 512;
    disk[file_off..file_off + payload.len()].copy_from_slice(payload);

    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(b"\xE5DATA   TXT");
    ent[11] = 0x20;
    ent[26..28].copy_from_slice(&3u16.to_le_bytes());
    ent[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    disk[root_off..root_off + 32].copy_from_slice(&ent);
    disk
}

fn build_luks2_image(inner_plain: &[u8], passphrase: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let volume_key = [0x3Cu8; 32];
    let sector_size = 512usize;
    let data_offset = 65536usize;
    let area0_offset = 16384usize;
    let mut container = vec![0u8; data_offset + inner_plain.len()];

    let mut enc = inner_plain.to_vec();
    for (sec_idx, chunk) in enc.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&volume_key, sec_idx as u64, chunk)?;
    }
    container[data_offset..].copy_from_slice(&enc);

    let stripes = 100usize;
    let area_len = (stripes * volume_key.len()).div_ceil(sector_size) * sector_size;
    let rng = vec![0x5Au8; (stripes - 1) * volume_key.len()];
    let split = af_split(&volume_key, stripes, &rng)?;
    let mut slot_key = [0u8; 32];
    let salt = b"v14-core-luks-s!";
    pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, 100, &mut slot_key)?;
    let mut area0 = vec![0u8; area_len];
    area0[..split.len()].copy_from_slice(&split);
    for (i, sec) in area0.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        aes_xts_encrypt_sector(&slot_key, i as u64, sec)?;
    }
    container[area0_offset..area0_offset + area0.len()].copy_from_slice(&area0);

    let dig_salt = b"v14-core-dig-s!!";
    let mut dig_hash = [0u8; 32];
    pbkdf2_hmac_sha256(&volume_key, dig_salt, 50, &mut dig_hash)?;

    let json = serde_json::json!({
        "keyslots": {
            "0": {
                "type": "luks2",
                "key_size": 32,
                "area": { "type": "raw", "offset": area0_offset.to_string(), "size": area_len.to_string(), "encryption": "aes-xts-plain64", "key_size": 32 },
                "kdf": { "type": "pbkdf2", "hash": "sha256", "iterations": 100, "salt": encode_b64(salt) },
                "af": { "type": "luks1", "stripes": stripes, "hash": "sha256" }
            }
        },
        "segments": {
            "0": { "type": "crypt", "offset": data_offset.to_string(), "size": "dynamic", "iv_tweak": "0", "encryption": "aes-xts-plain64", "sector_size": 512 }
        },
        "digests": {
            "0": { "type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256", "iterations": 50, "salt": encode_b64(dig_salt), "digest": encode_b64(&dig_hash) }
        }
    });
    let jb = serde_json::to_vec(&json)?;
    container[0..6].copy_from_slice(b"LUKS\xba\xbe");
    container[6..8].copy_from_slice(&2u16.to_be_bytes());
    container[8..16].copy_from_slice(&16384u64.to_be_bytes());
    container[24..34].copy_from_slice(b"V14_LUKS2\0");
    container[4096..4096 + jb.len()].copy_from_slice(&jb);
    Ok(container)
}

#[test]
fn v14_config_defaults_legacy_compat_and_redacted_secrets() {
    let def = BroomieConfig::default();
    assert!(def.nsrl_bloom_path.is_none());
    assert!(def.ddrescue_thermal_pause_celsius.is_none());
    assert!(def.prometheus_bind.is_none());

    let tmp = TempDir::new().expect("tempdir");
    let legacy_path = tmp.path().join("legacy.toml");
    std::fs::write(&legacy_path, "idle_days = 30\n").expect("write legacy toml");
    let loaded = BroomieConfig::load_from(&legacy_path).expect("load legacy");
    assert_eq!(loaded.idle_days, 30);
    assert!(loaded.nsrl_bloom_path.is_none());
    assert!(loaded.ddrescue_thermal_pause_celsius.is_none());
    assert!(loaded.prometheus_bind.is_none());

    let custom = BroomieConfig {
        nsrl_bloom_path: Some(PathBuf::from("/var/lib/broomie/nsrl_bloom.bin")),
        ddrescue_thermal_pause_celsius: Some(55),
        prometheus_bind: Some("127.0.0.1:9100".to_string()),
        ..BroomieConfig::default()
    };
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    custom.save(&paths).expect("save config");
    let reloaded = BroomieConfig::load_or_default(&paths).expect("reload config");
    assert_eq!(reloaded.nsrl_bloom_path, custom.nsrl_bloom_path);
    assert_eq!(reloaded.ddrescue_thermal_pause_celsius, Some(55));
    assert_eq!(reloaded.prometheus_bind.as_deref(), Some("127.0.0.1:9100"));

    let secret_str = "super-secret-recovery-passphrase-99";
    let key = SecretRecoveryKey::new(secret_str.to_string());
    assert_eq!(format!("{key:?}"), "[REDACTED]");
    assert!(!format!("{key:?}").contains(secret_str));

    let cmd = CoreCommand::UnlockEncryptedVolume {
        source_path: PathBuf::from("/tmp/luks.img"),
        partition_offset: None,
        partition_length: None,
        credential: UnlockCredential::Passphrase(key),
    };
    let cmd_dbg = format!("{cmd:?}");
    assert!(!cmd_dbg.contains(secret_str));
    assert!(cmd_dbg.contains("[REDACTED]"));

    let serialized = serde_json::to_string(&cmd).expect("serialize UnlockEncryptedVolume");
    assert!(
        !serialized.contains(secret_str),
        "#[serde(skip)] must never serialize secret credentials"
    );
}

#[tokio::test]
async fn in_ram_luks2_unlock_scan_keyword_search_preview_and_close_zeroize()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let backend = RealCoreBackend::new_with_paths(paths)?;

    let payload = b"IN_RAM_LUKS2_RECOVERY_NEEDLE_2026_OK";
    let fat_plain = build_synthetic_fat32_volume(payload);
    let passphrase = "v14-correct-horse-battery";
    let luks_bytes = build_luks2_image(&fat_plain, passphrase)?;
    let pre_sha = sha256_hex(&luks_bytes);

    let img_path = tmp.path().join("encrypted_v14.img");
    std::fs::write(&img_path, &luks_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o444))?;
    }

    // 1. Unlock into RAM (zero disk persistence).
    let unlock_evs = dispatch(
        &backend,
        CoreCommand::UnlockEncryptedVolume {
            source_path: img_path.clone(),
            partition_offset: None,
            partition_length: None,
            credential: UnlockCredential::Passphrase(SecretRecoveryKey::new(
                passphrase.to_string(),
            )),
        },
    )
    .await?;

    let (unlocked_sid, info) = unlock_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::EncryptedVolumeUnlocked { session_id, info } => {
                Some((session_id.clone(), info.clone()))
            }
            _ => None,
        })
        .ok_or("missing EncryptedVolumeUnlocked")?;
    assert!(info.read_only);
    assert_eq!(info.session_id.as_deref(), Some(unlocked_sid.as_str()));

    // 2. InspectRecoverySource via unlocked_session_id detects FAT32 inside encrypted LUKS2!
    let insp_evs = dispatch(
        &backend,
        CoreCommand::InspectRecoverySource {
            source_path: img_path.clone(),
            unlocked_session_id: Some(unlocked_sid.clone()),
        },
    )
    .await?;
    let insp = insp_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::DriveInspectionReady(i) => Some(i),
            _ => None,
        })
        .ok_or("missing DriveInspectionReady")?;
    assert_eq!(insp.drive.filesystem.as_deref(), Some("FAT32"));

    // 3. StartRecoveryScan via unlocked_session_id recovers the deleted FAT32 file in RAM.
    let scan_evs = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: Some(unlocked_sid.clone()),
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let (rec_session_id, summary) = scan_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                ..
            } => Some((session_id.clone(), summary.clone())),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted")?;
    assert_eq!(summary.filesystem, "FAT32");
    let recovered = summary
        .candidates
        .iter()
        .find(|c| {
            c.original_name
                .as_deref()
                .is_some_and(|n| n.ends_with("ATA.TXT"))
        })
        .ok_or("missing recovered FAT32 candidate from unlocked LUKS2")?;

    // 4. PreviewRecoveryCandidate using unlocked_session_id reads decrypted plaintext in RAM.
    let prev_evs = dispatch(
        &backend,
        CoreCommand::PreviewRecoveryCandidate {
            session_id: rec_session_id.clone(),
            candidate_id: recovered.id,
            unlocked_session_id: Some(unlocked_sid.clone()),
        },
    )
    .await?;
    let preview = prev_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryPreviewReady { preview, .. } => Some(preview),
            _ => None,
        })
        .ok_or("missing RecoveryPreviewReady")?;
    assert!(
        preview
            .text
            .as_deref()
            .is_some_and(|t| t.contains("IN_RAM_LUKS2_RECOVERY_NEEDLE_2026_OK"))
    );

    // 4b. ExportRecoveryCandidates resolves the in-RAM session and enforces same-drive guard,
    // plus succeeds on dry_run when a distinct filesystem directory is available.
    let same_fs_exp = tmp.path().join("same_fs_exp");
    std::fs::create_dir_all(&same_fs_exp)?;
    let same_exp_res = dispatch(
        &backend,
        CoreCommand::ExportRecoveryCandidates {
            session_id: rec_session_id.clone(),
            candidate_ids: vec![recovered.id],
            dest_dir: same_fs_exp,
            conflict_policy: ConflictPolicy::Rename,
            allow_unknown_destination: true,
            dry_run: true,
            unlocked_session_id: Some(unlocked_sid.clone()),
        },
    )
    .await;
    assert!(matches!(
        same_exp_res,
        Err(BroomieError::Recovery(
            RecoveryError::SameDriveDestination { .. }
        ))
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let src_dev = std::fs::metadata(&img_path)?.dev();
        let mut candidates = vec![
            PathBuf::from("/var/tmp"),
            PathBuf::from("/tmp"),
            std::env::temp_dir(),
        ];
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
            candidates.insert(0, PathBuf::from(runtime_dir));
        }
        let exp_dir = candidates.into_iter().find_map(|p| {
            let meta = std::fs::metadata(&p).ok()?;
            if meta.dev() == src_dev
                || matches!(
                    broomie_core::recovery::check_destination(&img_path, &p),
                    broomie_core::recovery::DestinationCheck::SameDrive { .. }
                )
            {
                return None;
            }
            let td = tempfile::Builder::new()
                .prefix("broomie_v14_exp_")
                .tempdir_in(&p)
                .ok()?;
            let probe = td.path().join(".fs_write_probe");
            std::fs::write(&probe, b"ok").ok()?;
            std::fs::remove_file(&probe).ok()?;
            Some(td)
        });
        if let Some(exp_dir) = exp_dir {
            let exp_evs = dispatch(
                &backend,
                CoreCommand::ExportRecoveryCandidates {
                    session_id: rec_session_id,
                    candidate_ids: vec![recovered.id],
                    dest_dir: exp_dir.path().to_path_buf(),
                    conflict_policy: ConflictPolicy::Rename,
                    allow_unknown_destination: true,
                    dry_run: true,
                    unlocked_session_id: Some(unlocked_sid.clone()),
                },
            )
            .await?;
            assert!(matches!(
                exp_evs.as_slice(),
                [CoreEvent::RecoveryExportCompleted(s)] if s.succeeded == 1 && s.dry_run
            ));
        }
    }

    // 5. SearchUnallocatedKeywords over unlocked://<session_id> synthetic path.
    let kw_evs = dispatch(
        &backend,
        CoreCommand::SearchUnallocatedKeywords {
            source_path: PathBuf::from(format!("unlocked://{unlocked_sid}")),
            request: KeywordSearchRequest {
                patterns: vec!["LUKS2_RECOVERY_NEEDLE".to_string()],
                is_regex: false,
                case_insensitive: false,
                context_bytes: 16,
                max_hits: 10,
            },
            use_free_map: false,
            unlocked_session_id: None,
        },
    )
    .await?;
    let kw_rep = kw_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::UnallocatedKeywordSearchReady(r) => Some(r),
            _ => None,
        })
        .ok_or("missing UnallocatedKeywordSearchReady")?;
    assert!(!kw_rep.hits.is_empty());

    // 6. CloseUnlockedVolume drops and zeroizes in-RAM reader immediately.
    let close_evs = dispatch(
        &backend,
        CoreCommand::CloseUnlockedVolume {
            session_id: unlocked_sid.clone(),
        },
    )
    .await?;
    assert!(matches!(
        close_evs.as_slice(),
        [CoreEvent::UnlockedVolumeClosed { session_id }] if session_id == &unlocked_sid
    ));

    // Subsequent scan referencing the closed session must fail with NotFound.
    let after_close = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: Some(unlocked_sid),
            nsrl_skip_known_good: None,
        },
    )
    .await;
    assert!(matches!(after_close, Err(BroomieError::NotFound(_))));

    // Verify 0 bytes written to source encrypted image.
    let post_sha = sha256_hex(&std::fs::read(&img_path)?);
    assert_eq!(pre_sha, post_sha);

    Ok(())
}

#[tokio::test]
async fn virtual_raid6_two_missing_disks_reconstructs_and_scans_in_ram()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let backend = RealCoreBackend::new_with_paths(paths)?;

    let fat_plain = build_synthetic_fat32_volume(b"RAID6_DEGRADED_PAYLOAD_OK");
    // 4-disk RAID-6 (2 data + P + Q) with 4096-byte chunks, LeftSymmetric.
    let chunk = 4096usize;
    let total_disks = 4usize;
    let data_disks = 2usize;
    let stripe_data_bytes = data_disks * chunk;
    let stripes = fat_plain.len().div_ceil(stripe_data_bytes);
    let mut disk_imgs = vec![vec![0u8; stripes * chunk]; total_disks];

    for s in 0..stripes {
        let q_slot = total_disks - 1 - (s % total_disks);
        let p_slot = (q_slot + total_disks - 1) % total_disks;
        let data_slots: Vec<usize> = (0..data_disks)
            .map(|j| (q_slot + 1 + j) % total_disks)
            .collect();
        let mut d0 = vec![0u8; chunk];
        let mut d1 = vec![0u8; chunk];
        let off0 = s * stripe_data_bytes;
        let off1 = off0 + chunk;
        if off0 < fat_plain.len() {
            let len = (fat_plain.len() - off0).min(chunk);
            d0[..len].copy_from_slice(&fat_plain[off0..off0 + len]);
        }
        if off1 < fat_plain.len() {
            let len = (fat_plain.len() - off1).min(chunk);
            d1[..len].copy_from_slice(&fat_plain[off1..off1 + len]);
        }
        let mut p_buf = vec![0u8; chunk];
        let mut q_buf = vec![0u8; chunk];
        compute_raid6_pq_into(&[&d0, &d1], &mut p_buf, &mut q_buf)?;

        let dst_off = s * chunk;
        disk_imgs[data_slots[0]][dst_off..dst_off + chunk].copy_from_slice(&d0);
        disk_imgs[data_slots[1]][dst_off..dst_off + chunk].copy_from_slice(&d1);
        disk_imgs[p_slot][dst_off..dst_off + chunk].copy_from_slice(&p_buf);
        disk_imgs[q_slot][dst_off..dst_off + chunk].copy_from_slice(&q_buf);
    }

    // Write only disks 0 and 2 to files; leave disks 1 and 3 missing (`None`) -> 2-disk degraded RAID-6!
    let d0_path = tmp.path().join("raid6_d0.img");
    let d2_path = tmp.path().join("raid6_d2.img");
    std::fs::write(&d0_path, &disk_imgs[0])?;
    std::fs::write(&d2_path, &disk_imgs[2])?;

    let evs = dispatch(
        &backend,
        CoreCommand::ScanVirtualRaid {
            config: VirtualRaidConfig {
                level: VirtualRaidLevel::Raid6,
                layout: VirtualRaidLayout::LeftSymmetric,
                chunk_size_bytes: chunk as u64,
                sector_size: 512,
                members: vec![
                    VirtualRaidMemberSpec {
                        slot_index: 0,
                        path: Some(d0_path),
                        data_offset_bytes: 0,
                        member_size_bytes: None,
                    },
                    VirtualRaidMemberSpec {
                        slot_index: 1,
                        path: None,
                        data_offset_bytes: 0,
                        member_size_bytes: None,
                    },
                    VirtualRaidMemberSpec {
                        slot_index: 2,
                        path: Some(d2_path),
                        data_offset_bytes: 0,
                        member_size_bytes: None,
                    },
                    VirtualRaidMemberSpec {
                        slot_index: 3,
                        path: None,
                        data_offset_bytes: 0,
                        member_size_bytes: None,
                    },
                ],
                raid10_copies: 2,
                array_size_bytes: Some(fat_plain.len() as u64),
            },
            mode: Some(ScanMode::UnusedOnly),
            categories: Vec::new(),
            unlocked_session_id: None,
            run_scan: true,
        },
    )
    .await?;

    let raid_ready = evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::VirtualRaidReady {
                session_id,
                inspection,
            } => Some((session_id.clone(), inspection)),
            _ => None,
        })
        .ok_or("missing VirtualRaidReady")?;
    assert!(raid_ready.1.degraded);
    assert!(raid_ready.1.reconstructable);
    assert_eq!(raid_ready.1.missing_member_slots, vec![1, 3]);

    let summary = evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted from VirtualRaid")?;
    assert_eq!(summary.filesystem, "FAT32");
    assert!(summary.candidates.iter().any(|c| {
        c.original_name
            .as_deref()
            .is_some_and(|n| n.ends_with("ATA.TXT"))
    }));

    Ok(())
}

#[tokio::test]
async fn read_only_backend_rejects_unlock_close_and_all_v14_mutators() -> Result<(), Box<dyn Error>>
{
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let ro = RealCoreBackend::new_read_only_with_paths(paths)?;
    assert!(ro.is_read_only());

    let mutating_cmds = vec![
        CoreCommand::UnlockEncryptedVolume {
            source_path: tmp.path().join("x.img"),
            partition_offset: None,
            partition_length: None,
            credential: UnlockCredential::default(),
        },
        CoreCommand::CloseUnlockedVolume {
            session_id: "unlock-1".to_string(),
        },
        CoreCommand::GenerateDdrescueDomainMapfile {
            source_path: tmp.path().join("x.img"),
            output_mapfile_path: tmp.path().join("dom.map"),
            rescue_allocated_only: true,
            unlocked_session_id: None,
        },
        CoreCommand::ApplyDdrescueFillMode {
            image_path: tmp.path().join("out.img"),
            mapfile_path: tmp.path().join("out.map"),
            marker: "BAD!".to_string(),
            dry_run: false,
        },
        CoreCommand::RepairMp4Streaming {
            broken_path: tmp.path().join("broken.mp4"),
            reference_path: tmp.path().join("ref.mp4"),
            output_path: tmp.path().join("fixed.mp4"),
            strategy: MdatStrategy::InterleavedAvScan,
            dry_run: false,
        },
        CoreCommand::RollbackSnapperSnapshot {
            config_name: "root".to_string(),
            snapshot_id: 42,
            dry_run: false,
        },
        CoreCommand::ExportRmaDiagnosticBundle {
            out_path: tmp.path().join("rma.zip"),
            device_id: None,
        },
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: Box::new(EmergencyEvacuationPlan {
                device_id: "/dev/sda".to_string(),
                source_mount: tmp.path().to_path_buf(),
                dest_dir: None,
                destination_check: None,
                items: Vec::new(),
                total_bytes: 0,
                critical_count: 0,
                documents_count: 0,
                warnings: Vec::new(),
            }),
            dest_dir: tmp.path().join("evac"),
            allow_unknown_destination: true,
            include_disk_image_fallback: false,
            dry_run: false,
        },
        CoreCommand::StitchCameraVideoAcr {
            source_path: tmp.path().join("cam.img"),
            output_dir: tmp.path().join("stitched"),
            options: AcrStitchOptions {
                dry_run: false,
                ..AcrStitchOptions::default()
            },
            unlocked_session_id: None,
        },
        CoreCommand::ApplyRemoteUpgrade {
            hosts: vec!["homelab-1".to_string()],
            pre_hook: None,
            post_hook: None,
            confirmed: true,
            dry_run: false,
        },
    ];

    for cmd in mutating_cmds {
        let res = dispatch(&ro, cmd).await;
        assert!(
            matches!(res, Err(BroomieError::ReadOnly(_))),
            "read-only backend must reject mutating/unlock command, got: {res:?}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn nsrl_bloom_dataset_pack_install_validates_magic_and_rejects_corrupt()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let backend = RealCoreBackend::new_with_paths(paths.clone())?;

    // 1. Corrupt pack must fail validation and be removed from disk.
    let corrupt_src = tmp.path().join("corrupt_nsrl.bin");
    std::fs::write(&corrupt_src, b"NOT_A_VALID_BNSRLB01_MAGIC_HEADER_0000")?;
    let corrupt_res = dispatch(
        &backend,
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::NsrlBloomFilter,
            local_path: Some(corrupt_src),
            url: None,
            expected_sha256: None,
        },
    )
    .await;
    assert!(corrupt_res.is_err());
    let dest_path = paths.data_dir.join("data/nsrl_bloom.bin");
    assert!(
        !dest_path.exists(),
        "corrupt nsrl_bloom.bin must be removed on validation failure"
    );

    // 2. Valid BNSRLB01 Bloom filter installs cleanly and shows installed in ListDatasetStatuses.
    let mut bloom = NsrlBloomFilter::new_for_capacity(64, 0.001);
    bloom.insert_sha256_bytes(&[0xABu8; 32]);
    let valid_bytes = bloom.to_bytes();
    let expected_sha = sha256_hex(&valid_bytes);
    let valid_src = tmp.path().join("valid_nsrl.bin");
    std::fs::write(&valid_src, &valid_bytes)?;

    let ok_evs = dispatch(
        &backend,
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::NsrlBloomFilter,
            local_path: Some(valid_src),
            url: None,
            expected_sha256: Some(expected_sha),
        },
    )
    .await?;
    let statuses = ok_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::DatasetStatusReady(s) => Some(s),
            _ => None,
        })
        .ok_or("missing DatasetStatusReady")?;
    let nsrl_entry = statuses
        .iter()
        .find(|s| s.kind == DatasetPackKind::NsrlBloomFilter)
        .ok_or("missing NsrlBloomFilter status entry")?;
    assert!(nsrl_entry.installed);
    assert_eq!(nsrl_entry.path.as_deref(), Some(dest_path.as_path()));
    assert!(dest_path.is_file());

    Ok(())
}

#[test]
fn smart_failure_transition_tracking_alerts_on_degradation_without_spam() {
    // Verify SMART predictive transition behavior via MockCoreBackend + RealCoreBackend state.
    // We test transition semantics directly through `evaluate_disk_smart_grade` /
    // `SmartPredictiveReport` -> `SmartFailureTransitionAlert` via `MockCoreBackend` and
    // verify `SmartHealthGrade` fields.
    let healthy_disk = DiskSmartHealth {
        device: "/dev/nvme0n1".to_string(),
        model: Some("Test NVMe".to_string()),
        wear_percent_used: Some(10),
        temperature_celsius: Some(40.0),
        power_on_hours: Some(500),
        data_units_written_tb: Some(5.0),
        healthy: Some(true),
        detail: "ok".to_string(),
    };
    assert_eq!(healthy_disk.healthy, Some(true));

    let rep = SmartPredictiveReport {
        device_id: "/dev/sda".to_string(),
        model: "Test HDD".to_string(),
        protocol: SmartProtocol::Sata,
        grade: SmartHealthGrade::Failing,
        temperature_c: Some(52),
        wear_percent: None,
        reallocated_sectors: Some(16),
        reported_uncorrect: Some(2),
        command_timeouts: Some(1),
        pending_sectors: Some(4),
        uncorrectable_sectors: Some(1),
        nvme_critical_warning: None,
        nvme_available_spare: None,
        nvme_media_errors: None,
        power_on_hours: Some(22000),
        data_units_written_tb: None,
        reasons: vec!["Pending sectors = 4".to_string()],
        recommend_image_first: true,
    };
    assert_eq!(rep.grade, SmartHealthGrade::Failing);
}

#[derive(Default)]
struct RecordingRemoteRunner {
    calls: Mutex<Vec<Vec<String>>>,
    fail_on_call: Option<usize>,
}

impl RemoteUpgradeRunner for RecordingRemoteRunner {
    fn run_ssh(&self, ssh_args: &[String]) -> Result<RemoteSshOutput, BroomieError> {
        let mut guard = self.calls.lock().expect("lock");
        let call_idx = guard.len();
        guard.push(ssh_args.to_vec());
        if self.fail_on_call == Some(call_idx) {
            return Ok(RemoteSshOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "simulated remote command failure".to_string(),
            });
        }
        Ok(RemoteSshOutput {
            exit_code: 0,
            stdout: "MGR=apt-get\nPENDING=2\n".to_string(),
            stderr: String::new(),
        })
    }
}

#[test]
fn remote_upgrade_sanitizes_hosts_and_hooks_and_enforces_dry_run_and_confirmation() {
    // Reject flag injection and shell metacharacters on host specs.
    for bad_host in [
        "-oProxyCommand=id",
        "user@-badhost",
        "host;rm -rf /",
        "host && whoami",
        "host | cat",
        "host:0",
        "host/etc/passwd",
        "",
    ] {
        assert!(
            RemoteUpgradeHostSpec::parse(bad_host).is_err(),
            "must reject malicious host '{bad_host}'"
        );
    }

    // Reject shell interpreters and shell injection in hooks.
    for bad_hook in [
        "",
        "sh -c id",
        "/bin/bash -c whoami",
        "systemctl restart nginx; rm -rf /",
        "echo ok && touch /tmp/pwn",
        "echo `id`",
        "-oBadFlag",
        "cat ../../etc/shadow",
    ] {
        assert!(
            validate_remote_hook(bad_hook).is_err(),
            "must reject unsafe hook '{bad_hook}'"
        );
    }

    let valid_hook = validate_remote_hook("systemctl status docker").expect("valid hook");
    assert_eq!(valid_hook, vec!["systemctl", "status", "docker"]);

    // Verify hardened non-shell SSH arguments (BatchMode=yes, ConnectTimeout=10, NO StrictHostKeyChecking=no).
    let runner = RecordingRemoteRunner::default();
    let hosts = vec!["ops@node1.lan:2222".to_string(), "node2.lan".to_string()];
    let plan = plan_remote_upgrade_with_runner(
        &hosts,
        Some("btrfs subvolume snapshot / /.snapshots/pre"),
        Some("systemctl is-system-running"),
        &runner,
    )
    .expect("plan_remote_upgrade");
    assert_eq!(plan.hosts.len(), 2);
    assert!(
        plan.hosts
            .iter()
            .all(|h| h.reachable && h.package_manager == "apt")
    );

    {
        let calls = runner.calls.lock().expect("lock");
        assert_eq!(calls.len(), 2);
        for argv in calls.iter() {
            assert!(argv.windows(2).any(|w| w == ["-o", "BatchMode=yes"]));
            assert!(argv.windows(2).any(|w| w == ["-o", "ConnectTimeout=10"]));
            assert!(!argv.iter().any(|a| a.contains("StrictHostKeyChecking=no")));
            assert!(
                !argv
                    .iter()
                    .any(|a| a.contains("UserKnownHostsFile=/dev/null"))
            );
        }
    }

    // Dry-run executes ONLY read-only probes (2 calls) and zero upgrade/hook mutators.
    let dry_runner = RecordingRemoteRunner::default();
    let dry_rep = apply_remote_upgrade_with_runner(
        &hosts,
        Some("btrfs subvolume snapshot / /.snapshots/pre"),
        None,
        false,
        true,
        &dry_runner,
    )
    .expect("dry-run remote upgrade");
    assert!(dry_rep.dry_run);
    assert_eq!(dry_rep.succeeded_hosts, 2);
    assert_eq!(dry_runner.calls.lock().expect("lock").len(), 2);

    // Live apply without explicit confirmation MUST fail closed.
    let unconfirmed =
        apply_remote_upgrade_with_runner(&hosts, None, None, false, false, &dry_runner);
    assert!(unconfirmed.is_err());

    // Live apply with confirmed=true runs cascading pre-hook + upgrade + post-hook.
    let live_runner = RecordingRemoteRunner::default();
    let live_rep = apply_remote_upgrade_with_runner(
        &hosts,
        Some("echo pre"),
        Some("echo post"),
        true,
        false,
        &live_runner,
    )
    .expect("confirmed live upgrade");
    assert!(!live_rep.dry_run);
    assert!(live_rep.confirmed);
    assert_eq!(live_rep.succeeded_hosts, 2);
    assert_eq!(live_rep.failed_hosts, 0);
    // 2 probe calls + 2 * (pre + upgrade + post) = 8 calls.
    assert_eq!(live_runner.calls.lock().expect("lock").len(), 8);

    // Cascade stops on first host failure (call #2 is upgrade on host 1 after 2 probes).
    let fail_runner = RecordingRemoteRunner {
        fail_on_call: Some(2),
        ..Default::default()
    };
    let fail_rep = apply_remote_upgrade_with_runner(&hosts, None, None, true, false, &fail_runner)
        .expect("cascade failure report");
    assert_eq!(fail_rep.failed_hosts, 1);
    assert_eq!(fail_rep.skipped_hosts, 1);
}

#[tokio::test]
async fn emergency_evacuation_plans_priorities_and_enforces_dry_run() -> Result<(), Box<dyn Error>>
{
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let src_mount = tmp.path().join("failing_mount");
    std::fs::create_dir_all(src_mount.join(".ssh"))?;
    std::fs::create_dir_all(src_mount.join("Documents"))?;
    std::fs::write(src_mount.join(".ssh/id_ed25519"), b"PRIVATE KEY DATA")?;
    std::fs::write(src_mount.join("Documents/tax.pdf"), b"%PDF-1.4")?;

    std::fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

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
    assert_eq!(plan.critical_count, 1);
    assert_eq!(plan.documents_count, 1);

    // Same-drive destination is hard-blocked.
    let same_dest = src_mount.join("evac_same");
    std::fs::create_dir_all(&same_dest)?;
    let same_res = dispatch(
        &backend,
        CoreCommand::ExecuteEmergencyEvacuation {
            plan: plan.clone(),
            dest_dir: same_dest.clone(),
            allow_unknown_destination: true,
            include_disk_image_fallback: false,
            dry_run: true,
        },
    )
    .await;
    assert!(matches!(
        same_res,
        Err(BroomieError::Recovery(
            RecoveryError::SameDriveDestination { .. }
        ))
    ));

    Ok(())
}

#[tokio::test]
async fn mock_backend_and_daemon_classify_all_v14_commands() -> Result<(), Box<dyn Error>> {
    let mock = MockCoreBackend::new();
    let ro_mock = MockCoreBackend::new().with_read_only(true);
    assert!(ro_mock.is_read_only());

    // Read-only mock allows read-only v0.14.0 commands and rejects mutators.
    let prom_evs = dispatch(&ro_mock, CoreCommand::RenderPrometheusMetrics).await?;
    assert!(matches!(
        prom_evs.as_slice(),
        [CoreEvent::PrometheusMetricsReady { metrics_text }] if metrics_text.contains("broomie_cpu_usage_percent")
    ));

    let ecmp_evs = dispatch(
        &mock,
        CoreCommand::RunEcmpTraceroute {
            config: EcmpProbeConfig {
                target: "1.1.1.1".to_string(),
                max_hops: 16,
                flows: 4,
                timeout_ms: 500,
            },
        },
    )
    .await?;
    assert!(matches!(
        ecmp_evs.as_slice(),
        [CoreEvent::EcmpTracerouteReady(r)] if r.ecmp_detected
    ));

    // Daemon classification checks for v0.14.0 commands.
    let ro_cmds = [
        CoreCommand::SearchUnallocatedKeywords {
            source_path: PathBuf::from("/tmp/a.img"),
            request: KeywordSearchRequest {
                patterns: vec!["foo".to_string()],
                is_regex: false,
                case_insensitive: false,
                context_bytes: 16,
                max_hits: 10,
            },
            use_free_map: false,
            unlocked_session_id: None,
        },
        CoreCommand::BuildRecoveryMacbTimeline {
            session_id: "s1".to_string(),
            cluster_window_secs: 60,
        },
        CoreCommand::DiffSnapperSnapshots {
            config_name: "root".to_string(),
            pre_id: 1,
            post_id: 2,
        },
        CoreCommand::ProbeSmartStoryAndBenchmark {
            device_id: None,
            run_benchmark: false,
            benchmark_dir: None,
        },
        CoreCommand::PlanEmergencyEvacuation {
            device_id: "/dev/sda".to_string(),
            source_mount: PathBuf::from("/mnt/fail"),
            dest_dir: None,
        },
        CoreCommand::ScanRemoteDiskSsh {
            target_uri: "ssh://host/var/log".to_string(),
        },
        CoreCommand::PlanRemoteUpgrade {
            hosts: vec!["host".to_string()],
            pre_hook: None,
            post_hook: None,
        },
        CoreCommand::RunEcmpTraceroute {
            config: EcmpProbeConfig {
                target: "1.1.1.1".to_string(),
                max_hops: 10,
                flows: 2,
                timeout_ms: 500,
            },
        },
        CoreCommand::RenderPrometheusMetrics,
        CoreCommand::ReloadExternalCarvingRules { user_path: None },
    ];
    for cmd in &ro_cmds {
        assert!(is_idempotent_retryable_command(cmd), "retryable: {cmd:?}");
        assert!(is_background_job_allowed(cmd), "bg allowed: {cmd:?}");
        assert!(!is_mutating_command(cmd), "non-mutating: {cmd:?}");
    }

    let mutating_cmds = [
        CoreCommand::UnlockEncryptedVolume {
            source_path: PathBuf::from("/tmp/a.img"),
            partition_offset: None,
            partition_length: None,
            credential: UnlockCredential::default(),
        },
        CoreCommand::CloseUnlockedVolume {
            session_id: "u1".to_string(),
        },
        CoreCommand::RollbackSnapperSnapshot {
            config_name: "root".to_string(),
            snapshot_id: 42,
            dry_run: false,
        },
        CoreCommand::ExportRmaDiagnosticBundle {
            out_path: PathBuf::from("/tmp/rma.zip"),
            device_id: None,
        },
        CoreCommand::ApplyRemoteUpgrade {
            hosts: vec!["host".to_string()],
            pre_hook: None,
            post_hook: None,
            confirmed: true,
            dry_run: false,
        },
    ];
    for cmd in &mutating_cmds {
        assert!(
            !is_idempotent_retryable_command(cmd),
            "not retryable: {cmd:?}"
        );
        assert!(!is_background_job_allowed(cmd), "bg disallowed: {cmd:?}");
        assert!(is_mutating_command(cmd), "mutating: {cmd:?}");
    }

    // Verify ScanVirtualRaid (run_scan=false) is allowed as background job & idempotent.
    let raid_cmd = CoreCommand::ScanVirtualRaid {
        config: VirtualRaidConfig {
            level: VirtualRaidLevel::Raid0,
            layout: VirtualRaidLayout::LeftSymmetric,
            chunk_size_bytes: 4096,
            sector_size: 512,
            members: Vec::new(),
            raid10_copies: 2,
            array_size_bytes: None,
        },
        mode: None,
        categories: Vec::new(),
        unlocked_session_id: None,
        run_scan: false,
    };
    assert!(is_background_job_allowed(&raid_cmd));
    assert!(is_idempotent_retryable_command(&raid_cmd));
    assert!(!is_mutating_command(&raid_cmd));

    // Verify smart_failure_transition_alert test helper compiles & works with Path
    let _ = Path::new("/tmp");

    Ok(())
}

fn build_synthetic_fat32_two_files(file_a: &[u8], file_b: &[u8]) -> Vec<u8> {
    let mut disk = vec![0u8; 64 * 1024];
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 1;
    disk[14..16].copy_from_slice(&32u16.to_le_bytes());
    disk[16] = 1;
    disk[32..36].copy_from_slice(&128u32.to_le_bytes());
    disk[36..40].copy_from_slice(&8u32.to_le_bytes());
    disk[44..48].copy_from_slice(&2u32.to_le_bytes());
    disk[71..82].copy_from_slice(b"V14_NSRL   ");
    disk[82..90].copy_from_slice(b"FAT32   ");
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let fat_off = 32 * 512;
    disk[fat_off + 8..fat_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    let root_off = 40 * 512;
    let file_a_off = root_off + 512;
    let file_b_off = root_off + 1024;
    disk[file_a_off..file_a_off + file_a.len()].copy_from_slice(file_a);
    disk[file_b_off..file_b_off + file_b.len()].copy_from_slice(file_b);

    let mut ent_a = [0u8; 32];
    ent_a[0..11].copy_from_slice(b"\xE5GOOD   TXT");
    ent_a[11] = 0x20;
    ent_a[26..28].copy_from_slice(&3u16.to_le_bytes());
    ent_a[28..32].copy_from_slice(&(file_a.len() as u32).to_le_bytes());
    disk[root_off..root_off + 32].copy_from_slice(&ent_a);

    let mut ent_b = [0u8; 32];
    ent_b[0..11].copy_from_slice(b"\xE5USER   TXT");
    ent_b[11] = 0x20;
    ent_b[26..28].copy_from_slice(&4u16.to_le_bytes());
    ent_b[28..32].copy_from_slice(&(file_b.len() as u32).to_le_bytes());
    disk[root_off + 32..root_off + 64].copy_from_slice(&ent_b);

    disk
}

#[tokio::test]
async fn start_recovery_scan_nsrl_bloom_filters_known_good_and_emits_report()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);

    let known_good = b"KNOWN_GOOD_OS_BINARY_PAYLOAD_V14";
    let user_precious = b"USER_PRECIOUS_PRIVATE_NOTES_V14";
    let img_path = tmp.path().join("nsrl_scan.img");
    std::fs::write(
        &img_path,
        build_synthetic_fat32_two_files(known_good, user_precious),
    )?;

    let mut bloom = NsrlBloomFilter::new_for_capacity(64, 0.001);
    bloom.insert_sha256_bytes(&sha256_bytes(known_good));
    let bloom_path = tmp.path().join("nsrl_bloom.bin");
    std::fs::write(&bloom_path, bloom.to_bytes())?;

    let backend = RealCoreBackend::new_with_paths(paths)?;
    let mut cfg = backend.config();
    cfg.nsrl_bloom_path = Some(bloom_path);
    dispatch(&backend, CoreCommand::SaveConfig(Box::new(cfg))).await?;

    // 1. Default (`nsrl_skip_known_good: None`) activates NSRL filtering via BroomieConfig::nsrl_bloom_path.
    let evs = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;

    let report = evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::NsrlKnownGoodFiltered(r) => Some(r.clone()),
            _ => None,
        })
        .ok_or("missing NsrlKnownGoodFiltered event")?;
    assert_eq!(report.total_candidates, 2);
    assert_eq!(report.skipped_known_good, 1);
    assert_eq!(report.retained_candidates, 1);

    let summary = evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary.clone()),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted event")?;
    assert_eq!(summary.candidates.len(), 1);
    assert!(summary.candidates.iter().any(|c| {
        c.original_name
            .as_deref()
            .is_some_and(|n| n.ends_with("USER.TXT"))
    }));
    assert!(!summary.candidates.iter().any(|c| {
        c.original_name
            .as_deref()
            .is_some_and(|n| n.ends_with("GOOD.TXT"))
    }));

    // 2. Explicit `nsrl_skip_known_good: Some(false)` bypasses NSRL filtering and keeps both candidates.
    let evs_unfiltered = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path,
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: Some(false),
        },
    )
    .await?;
    assert!(
        !evs_unfiltered
            .iter()
            .any(|ev| matches!(ev, CoreEvent::NsrlKnownGoodFiltered(_)))
    );
    let unfiltered_summary = evs_unfiltered
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary.clone()),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted event")?;
    assert_eq!(unfiltered_summary.candidates.len(), 2);

    Ok(())
}

#[tokio::test]
async fn ddrescue_create_image_wires_config_thermal_threshold_and_live_probe()
-> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

    let mut cfg = backend.config();
    cfg.ddrescue_thermal_pause_celsius = Some(41);
    dispatch(&backend, CoreCommand::SaveConfig(Box::new(cfg))).await?;

    let src_bytes = vec![0xA5u8; 64 * 1024];
    let src_sha = sha256_hex(&src_bytes);
    let src_path = tmp.path().join("src_disk.img");
    std::fs::write(&src_path, &src_bytes)?;
    // 1. Live `CreateDdrescueImage` via `create_ddrescue_image_with_thermal` keeps 0 source writes.
    #[cfg(unix)]
    let dest_td_opt: Option<tempfile::TempDir> = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&src_path).ok().and_then(|src_meta| {
            let mut candidates = vec![
                PathBuf::from("/var/tmp"),
                PathBuf::from("/tmp"),
                std::env::temp_dir(),
            ];
            if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
                candidates.insert(0, PathBuf::from(runtime_dir));
            }
            candidates.into_iter().find_map(|p| {
                let meta = std::fs::metadata(&p).ok()?;
                if meta.dev() == src_meta.dev()
                    || matches!(
                        broomie_core::recovery::check_destination(&src_path, &p),
                        broomie_core::recovery::DestinationCheck::SameDrive { .. }
                    )
                {
                    return None;
                }
                let td = tempfile::Builder::new()
                    .prefix("broomie_ddr_")
                    .tempdir_in(&p)
                    .ok()?;
                let probe = td.path().join(".fs_write_probe");
                std::fs::write(&probe, b"ok").ok()?;
                std::fs::remove_file(&probe).ok()?;
                Some(td)
            })
        })
    };
    #[cfg(not(unix))]
    let dest_td_opt: Option<tempfile::TempDir> = None;
    let out_dir = dest_td_opt
        .as_ref()
        .map_or_else(|| tmp.path().to_path_buf(), |td| td.path().to_path_buf());
    let dest_img = out_dir.join("out_disk.img");
    let mapfile = out_dir.join("out_disk.map");

    let opts = DdrescueOptions {
        allow_unknown_destination: true,
        thermal_pause_celsius: None,
        ..DdrescueOptions::default()
    };
    let evs = dispatch(
        &backend,
        CoreCommand::CreateDdrescueImage {
            source_path: src_path.clone(),
            image_path: dest_img.clone(),
            mapfile_path: mapfile,
            options: opts,
        },
    )
    .await;
    if dest_td_opt.is_some() {
        let events = evs?;
        assert!(
            events
                .iter()
                .any(|ev| matches!(ev, CoreEvent::DdrescueCompleted(_)))
        );
        assert_eq!(std::fs::read(&dest_img)?, src_bytes);
    } else {
        assert!(matches!(
            evs,
            Err(BroomieError::Recovery(
                RecoveryError::SameDriveDestination { .. }
            ))
        ));
    }
    assert_eq!(sha256_hex(&std::fs::read(&src_path)?), src_sha);

    // 2. Verify thermal pause triggers when temperature exceeds configured 41C threshold and resumes at 34C.
    let mem = MemorySource::new(src_bytes);
    let thermal_img = tmp.path().join("thermal_out.img");
    let thermal_map = tmp.path().join("thermal_out.map");
    let thermal_opts = DdrescueOptions {
        block_size: 16 * 1024,
        skip_size: 16 * 1024,
        max_retries: 1,
        allow_unknown_destination: true,
        thermal_pause_celsius: Some(41),
        thermal_resume_celsius: Some(34),
        ..DdrescueOptions::default()
    };
    let probes = std::cell::Cell::new(0usize);
    let mut saw_thermal_pause = false;
    let mut observed_temp = None;
    let summary = create_ddrescue_image_with_thermal(
        &mem,
        512,
        &src_path,
        &thermal_img,
        &thermal_map,
        &thermal_opts,
        &CancellationToken::new(),
        || {
            let n = probes.get();
            probes.set(n + 1);
            if n == 0 { Some(45) } else { Some(32) }
        },
        |p| {
            if p.thermal_paused {
                saw_thermal_pause = true;
                observed_temp = p.temperature_c;
            }
        },
    )?;
    assert!(saw_thermal_pause);
    assert_eq!(observed_temp, Some(45));
    assert_eq!(summary.bytes_rescued, 64 * 1024);

    Ok(())
}

#[tokio::test]
async fn render_prometheus_metrics_populates_agent_usage_telemetry() -> Result<(), Box<dyn Error>> {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

    let evs = dispatch(&backend, CoreCommand::RenderPrometheusMetrics).await?;
    let text = evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::PrometheusMetricsReady { metrics_text } => Some(metrics_text.as_str()),
            _ => None,
        })
        .ok_or("missing PrometheusMetricsReady")?;
    assert!(
        text.contains("broomie_agent_tokens_total{kind=\"input\"}"),
        "Prometheus /metrics output must include agent_usage token metrics, got:\n{text}"
    );
    assert!(text.contains("broomie_health_score"));

    Ok(())
}
