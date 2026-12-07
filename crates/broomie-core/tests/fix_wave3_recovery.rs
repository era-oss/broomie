use std::error::Error;
use std::io::Cursor;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

use broomie_core::platform::{
    LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths, sha256_bytes,
};
#[cfg(unix)]
use broomie_core::recovery::check_destination;
use broomie_core::recovery::crypto_unlock::{aes_xts_encrypt_sector, af_split, pbkdf2_hmac_sha256};
use broomie_core::recovery::{
    AcrStitchOptions, ConflictPolicy, DdrescueOptions, DestinationCheck, NsrlBloomFilter,
    RecoveryError, RecoveryScanConfig, RecoverySourceKind, ScanCategories, ScanMode,
    SecretRecoveryKey, UnlockCredential, VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel,
    VirtualRaidMemberSpec, compute_raid6_pq_into,
};
use broomie_core::storage::{RecoveryCandidateRecord, RecoverySessionRecord, StorageDb};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, RealCoreBackend,
};
use chrono::Utc;
use image::{ImageBuffer, ImageFormat, Rgb};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn test_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "wave3-recovery".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

async fn dispatch(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(512);
    backend.execute(cmd, tx, CancellationToken::new()).await?;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    Ok(events)
}

fn build_png(r_seed: u8, g_seed: u8) -> TestResult<Vec<u8>> {
    let img: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::from_fn(28, 28, |x, y| {
        Rgb([
            (x as u8).wrapping_mul(r_seed),
            (y as u8).wrapping_mul(g_seed),
            210,
        ])
    });
    let mut cur = Cursor::new(Vec::new());
    img.write_to(&mut cur, ImageFormat::Png)?;
    Ok(cur.into_inner())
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
    disk[71..82].copy_from_slice(b"WV3_FAT32  ");
    disk[82..90].copy_from_slice(b"FAT32   ");
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let fat_off = 32 * 512;
    disk[fat_off + 8..fat_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    let root_off = 40 * 512;
    let file_off = root_off + 512;
    let copy_len = payload.len().min(disk.len() - file_off);
    disk[file_off..file_off + copy_len].copy_from_slice(&payload[..copy_len]);

    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(b"\xE5DATA   TXT");
    ent[11] = 0x20;
    ent[26..28].copy_from_slice(&3u16.to_le_bytes());
    ent[28..32].copy_from_slice(&(copy_len as u32).to_le_bytes());
    disk[root_off..root_off + 32].copy_from_slice(&ent);
    disk
}

fn build_luks2_image(inner_plain: &[u8], passphrase: &str) -> TestResult<Vec<u8>> {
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
    container[24..34].copy_from_slice(b"WV3_LUKS2\0");
    container[4096..4096 + jb.len()].copy_from_slice(&jb);
    Ok(container)
}

fn build_raid6_4disk_strips(plain: &[u8], chunk: usize) -> TestResult<[Vec<u8>; 4]> {
    let total_disks = 4usize;
    let data_disks = 2usize;
    let stripe_data_bytes = data_disks * chunk;
    let stripes = plain.len().div_ceil(stripe_data_bytes);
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
        if off0 < plain.len() {
            let len = (plain.len() - off0).min(chunk);
            d0[..len].copy_from_slice(&plain[off0..off0 + len]);
        }
        if off1 < plain.len() {
            let len = (plain.len() - off1).min(chunk);
            d1[..len].copy_from_slice(&plain[off1..off1 + len]);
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

    Ok([
        disk_imgs[0].clone(),
        disk_imgs[1].clone(),
        disk_imgs[2].clone(),
        disk_imgs[3].clone(),
    ])
}

fn build_ntfs_mft_record(
    in_use: bool,
    is_dir: bool,
    name_and_parent: Option<(&str, u64)>,
    resident_data: Option<&[u8]>,
    nonresident_run: Option<(u64, u64, u64)>,
) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes());
    rec[6..8].copy_from_slice(&3u16.to_le_bytes());
    let first_attr = 56usize;
    rec[20..22].copy_from_slice(&(first_attr as u16).to_le_bytes());
    let mut flags = 0u16;
    if in_use {
        flags |= 0x0001;
    }
    if is_dir {
        flags |= 0x0002;
    }
    rec[22..24].copy_from_slice(&flags.to_le_bytes());

    let mut pos = first_attr;
    let std_len = 24 + 48;
    rec[pos..pos + 4].copy_from_slice(&0x10u32.to_le_bytes());
    rec[pos + 4..pos + 8].copy_from_slice(&(std_len as u32).to_le_bytes());
    rec[pos + 16..pos + 20].copy_from_slice(&48u32.to_le_bytes());
    rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
    pos += std_len;

    if let Some((name, parent_frn)) = name_and_parent {
        let units: Vec<u16> = name.encode_utf16().collect();
        let val_len = 66 + units.len() * 2;
        let attr_len = (24 + val_len + 7) & !7;
        rec[pos..pos + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(val_len as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 32].copy_from_slice(&parent_frn.to_le_bytes());
        rec[pos + 24 + 64] = u8::try_from(units.len()).unwrap_or(0);
        rec[pos + 24 + 65] = 1;
        for (i, u) in units.iter().enumerate() {
            rec[pos + 24 + 66 + i * 2..pos + 24 + 66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        pos += attr_len;
    }

    if let Some(payload) = resident_data {
        let attr_len = (24 + payload.len() + 7) & !7;
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 24 + payload.len()].copy_from_slice(payload);
        pos += attr_len;
    }

    if let Some((lcn, cluster_len, real_size)) = nonresident_run {
        let attr_len = 72usize;
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 8] = 1;
        rec[pos + 32..pos + 34].copy_from_slice(&64u16.to_le_bytes());
        rec[pos + 48..pos + 56].copy_from_slice(&real_size.to_le_bytes());
        rec[pos + 64] = 0x11;
        rec[pos + 65] = u8::try_from(cluster_len).unwrap_or(1);
        rec[pos + 66] = u8::try_from(lcn).unwrap_or(1);
        rec[pos + 67] = 0x00;
        pos += attr_len;
    }

    rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rec
}

fn apply_usa_encode(rec: &mut [u8]) {
    let usa_off = 48usize;
    let usn = [0x01u8, 0x00];
    rec[usa_off] = usn[0];
    rec[usa_off + 1] = usn[1];
    rec[usa_off + 2] = rec[510];
    rec[usa_off + 3] = rec[511];
    rec[510] = usn[0];
    rec[511] = usn[1];
    rec[usa_off + 4] = rec[1022];
    rec[usa_off + 5] = rec[1023];
    rec[1022] = usn[0];
    rec[1023] = usn[1];
}

#[cfg(unix)]
fn find_separate_fs_tempdir(source_path: &Path) -> Option<TempDir> {
    use std::os::unix::fs::MetadataExt;
    let src_dev = std::fs::metadata(source_path).ok()?.dev();
    let mut candidates = vec![
        std::path::PathBuf::from("/var/tmp"),
        std::path::PathBuf::from("/tmp"),
    ];
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        candidates.insert(0, std::path::PathBuf::from(runtime_dir));
    }
    for root in candidates {
        if let Ok(meta) = std::fs::metadata(&root)
            && meta.dev() != src_dev
            && !matches!(
                check_destination(source_path, &root),
                DestinationCheck::SameDrive { .. }
            )
            && let Ok(td) = TempDir::new_in(&root)
        {
            let probe = td.path().join(".fs_write_probe");
            if std::fs::write(&probe, b"ok").is_ok() && std::fs::remove_file(&probe).is_ok() {
                return Some(td);
            }
        }
    }
    None
}

#[tokio::test]
async fn core21_reload_external_carving_rules_takes_effect_in_live_scans() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

    // Reset default rules first to isolate from any prior state.
    let _ = dispatch(
        &backend,
        CoreCommand::ReloadExternalCarvingRules { user_path: None },
    )
    .await?;

    let mut disk = vec![0u8; 128 * 1024];
    // Custom 24-byte file at offset 4096 inside the disk, and also at offset 65536+4096 for ScanLostPartition.
    let custom_payload = b"WV3CARV!12345678WV3END!!";
    disk[4096..4096 + custom_payload.len()].copy_from_slice(custom_payload);
    let part_off = 65_536usize;
    disk[part_off + 4096..part_off + 4096 + custom_payload.len()].copy_from_slice(custom_payload);
    let img_path = tmp.path().join("custom_rule.img");
    std::fs::write(&img_path, &disk)?;

    // Before reload: custom rule is NOT loaded, so `wv3` must not be carved.
    let before_evs = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::FullRaw,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let before_summary = before_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted before reload")?;
    assert!(
        !before_summary
            .candidates
            .iter()
            .any(|c| c.extension == "wv3"),
        "custom extension must not be carved before ReloadExternalCarvingRules"
    );

    // Reload with custom TOML rule.
    let rules_toml = tmp.path().join("custom_carving_rules.toml");
    std::fs::write(
        &rules_toml,
        r#"
[[rules]]
id = "wave3-custom-wv3"
name = "Wave3 Custom Format"
extension = "wv3"
category = "Other"
header_hex = "5756334341525621"
header_offset = 0
footer_hex = "575633454E442121"
min_size = 16
max_size = 4096
enabled = true
"#,
    )?;
    let reload_evs = dispatch(
        &backend,
        CoreCommand::ReloadExternalCarvingRules {
            user_path: Some(rules_toml),
        },
    )
    .await?;
    assert!(matches!(
        reload_evs.as_slice(),
        [CoreEvent::ExternalCarvingRulesReloaded { count }] if *count >= 1
    ));

    // After reload: StartRecoveryScan carves the new custom rule.
    let after_evs = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path.clone(),
            mode: ScanMode::FullRaw,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let after_summary = after_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted after reload")?;
    assert!(
        after_summary
            .candidates
            .iter()
            .any(|c| c.extension == "wv3" && c.offset == 4096 && c.size_bytes == 24),
        "custom rule must carve after ReloadExternalCarvingRules: {:?}",
        after_summary.candidates
    );

    // ScanLostPartition must also honor the reloaded external matcher.
    let part_evs = dispatch(
        &backend,
        CoreCommand::ScanLostPartition {
            source_path: img_path.clone(),
            partition_offset: part_off as u64,
            partition_length: 65_536,
            config: Box::new(RecoveryScanConfig {
                source_path: img_path,
                source_kind: RecoverySourceKind::Image,
                mode: ScanMode::FullRaw,
                categories: ScanCategories::all(),
                max_candidates: None,
                max_file_size: None,
                include_resident_data: false,
            }),
            unlocked_session_id: None,
        },
    )
    .await?;
    let part_summary = part_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted from ScanLostPartition")?;
    assert!(
        part_summary
            .candidates
            .iter()
            .any(|c| c.extension == "wv3" && c.offset == part_off as u64 + 4096),
        "ScanLostPartition must honor reloaded external carving rules"
    );

    // Restore default rules so process-global state is clean.
    let _ = dispatch(
        &backend,
        CoreCommand::ReloadExternalCarvingRules { user_path: None },
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn core22_same_drive_protection_for_unlocked_raid_stitch_export_and_domain_mapfile()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

    // 1. Unlocked LUKS2 image on tmp dir.
    let fat_plain = build_synthetic_fat32_volume(b"CORE22_LUKS2_PAYLOAD");
    let luks_bytes = build_luks2_image(&fat_plain, "wave3-pass")?;
    let luks_path = tmp.path().join("luks2_core22.img");
    std::fs::write(&luks_path, &luks_bytes)?;

    let unlock_evs = dispatch(
        &backend,
        CoreCommand::UnlockEncryptedVolume {
            source_path: luks_path.clone(),
            partition_offset: None,
            partition_length: None,
            credential: UnlockCredential::Passphrase(SecretRecoveryKey::new(
                "wave3-pass".to_string(),
            )),
        },
    )
    .await?;
    let unlocked_sid = unlock_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::EncryptedVolumeUnlocked { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .ok_or("missing EncryptedVolumeUnlocked")?;

    // CheckRecoveryDestination for unlocked:// URI resolves to SameDrive.
    let chk_evs = dispatch(
        &backend,
        CoreCommand::CheckRecoveryDestination {
            source_path: PathBuf::from(format!("unlocked://{unlocked_sid}")),
            dest_dir: tmp.path().to_path_buf(),
        },
    )
    .await?;
    assert!(matches!(
        chk_evs.as_slice(),
        [CoreEvent::RecoveryDestinationChecked {
            check: DestinationCheck::SameDrive { .. },
            ..
        }]
    ));

    // StitchCameraVideoAcr with unlocked:// URI (even with allow_unknown_destination: true)
    // must detect the real backing path and reject SameDriveDestination.
    let stitch_out = tmp.path().join("acr_same");
    std::fs::create_dir_all(&stitch_out)?;
    let stitch_err = dispatch(
        &backend,
        CoreCommand::StitchCameraVideoAcr {
            source_path: PathBuf::from(format!("unlocked://{unlocked_sid}")),
            output_dir: stitch_out,
            options: AcrStitchOptions {
                allow_unknown_destination: true,
                dry_run: true,
                ..AcrStitchOptions::default()
            },
            unlocked_session_id: None,
        },
    )
    .await
    .expect_err("StitchCameraVideoAcr on unlocked:// must enforce same-drive guard");
    assert!(matches!(
        stitch_err,
        BroomieError::Recovery(RecoveryError::SameDriveDestination { .. })
    ));

    // GenerateDdrescueDomainMapfile must reject SameDriveDestination on both regular and unlocked:// sources.
    let map_same_phys = dispatch(
        &backend,
        CoreCommand::GenerateDdrescueDomainMapfile {
            source_path: luks_path.clone(),
            output_mapfile_path: tmp.path().join("phys_same.map"),
            rescue_allocated_only: true,
            unlocked_session_id: None,
        },
    )
    .await
    .expect_err("GenerateDdrescueDomainMapfile must reject same-drive physical/image destination");
    assert!(matches!(
        map_same_phys,
        BroomieError::Recovery(RecoveryError::SameDriveDestination { .. })
    ));

    let map_same_unlocked = dispatch(
        &backend,
        CoreCommand::GenerateDdrescueDomainMapfile {
            source_path: PathBuf::from(format!("unlocked://{unlocked_sid}")),
            output_mapfile_path: tmp.path().join("unlocked_same.map"),
            rescue_allocated_only: true,
            unlocked_session_id: None,
        },
    )
    .await
    .expect_err("GenerateDdrescueDomainMapfile must reject same-drive unlocked:// destination");
    assert!(matches!(
        map_same_unlocked,
        BroomieError::Recovery(RecoveryError::SameDriveDestination { .. })
    ));

    // 2. Virtual RAID-6 with member 0 in `tmp` and member 2 in another directory/filesystem (if available).
    let strips = build_raid6_4disk_strips(&fat_plain, 4096)?;
    let d0_path = tmp.path().join("raid_d0.img");
    std::fs::write(&d0_path, &strips[0])?;
    #[cfg(unix)]
    let sep_dir_holder = find_separate_fs_tempdir(&d0_path);
    #[cfg(not(unix))]
    let sep_dir_holder: Option<TempDir> = None;
    let d2_dir = sep_dir_holder
        .as_ref()
        .map(|td| td.path().to_path_buf())
        .unwrap_or_else(|| tmp.path().to_path_buf());
    let d2_path = d2_dir.join("raid_d2.img");
    std::fs::write(&d2_path, &strips[2])?;

    let raid_evs = dispatch(
        &backend,
        CoreCommand::ScanVirtualRaid {
            config: VirtualRaidConfig {
                level: VirtualRaidLevel::Raid6,
                layout: VirtualRaidLayout::LeftSymmetric,
                chunk_size_bytes: 4096,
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

    let raid_sid = raid_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::VirtualRaidReady { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .ok_or("missing VirtualRaidReady")?;
    let (scan_session_id, raid_cand_id) = raid_evs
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
        .ok_or("missing candidate from VirtualRaid scan")?;

    // Check against BOTH member 0's drive AND member 2's drive!
    for member_dir in [tmp.path().to_path_buf(), d2_dir.clone()] {
        let export_dir = member_dir.join("raid_exp_same");
        std::fs::create_dir_all(&export_dir)?;
        let exp_err = dispatch(
            &backend,
            CoreCommand::ExportRecoveryCandidates {
                session_id: scan_session_id.clone(),
                candidate_ids: vec![raid_cand_id],
                dest_dir: export_dir,
                conflict_policy: ConflictPolicy::Rename,
                allow_unknown_destination: true,
                dry_run: true,
                unlocked_session_id: None,
            },
        )
        .await
        .expect_err("ExportRecoveryCandidates must reject destination on ANY RAID member drive");
        assert!(
            matches!(
                exp_err,
                BroomieError::Recovery(RecoveryError::SameDriveDestination { .. })
            ),
            "expected SameDriveDestination for ExportRecoveryCandidates, got {exp_err:?}"
        );

        let acr_dir = member_dir.join("raid_acr_same");
        std::fs::create_dir_all(&acr_dir)?;
        let acr_err = dispatch(
            &backend,
            CoreCommand::StitchCameraVideoAcr {
                source_path: PathBuf::from(format!("raid://{raid_sid}")),
                output_dir: acr_dir,
                options: AcrStitchOptions {
                    allow_unknown_destination: true,
                    dry_run: true,
                    ..AcrStitchOptions::default()
                },
                unlocked_session_id: None,
            },
        )
        .await
        .expect_err("StitchCameraVideoAcr on raid:// must reject ANY RAID member drive");
        assert!(
            matches!(
                acr_err,
                BroomieError::Recovery(RecoveryError::SameDriveDestination { .. })
            ),
            "expected SameDriveDestination for StitchCameraVideoAcr, got {acr_err:?}"
        );

        let dom_err = dispatch(
            &backend,
            CoreCommand::GenerateDdrescueDomainMapfile {
                source_path: PathBuf::from(format!("raid://{raid_sid}")),
                output_mapfile_path: member_dir.join("raid_dom.map"),
                rescue_allocated_only: true,
                unlocked_session_id: None,
            },
        )
        .await
        .expect_err("GenerateDdrescueDomainMapfile on raid:// must reject ANY RAID member drive");
        assert!(
            matches!(
                dom_err,
                BroomieError::Recovery(RecoveryError::SameDriveDestination { .. })
            ),
            "expected SameDriveDestination for GenerateDdrescueDomainMapfile, got {dom_err:?}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn core24_fresh_scan_preserves_distinct_resident_candidates_with_same_name_and_size()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open(&paths.broomie_telemetry_db())?;
    let backend =
        RealCoreBackend::with_context(test_profile(), paths, BroomieConfig::default(), Some(db))?;

    // Build an NTFS image with TWO deleted resident files sharing the same name, kind, size, and offset=0
    // inside two different directories (FolderA/report.txt and FolderB/report.txt).
    let mut disk = vec![0u8; 128 * 1024];
    disk[3..11].copy_from_slice(b"NTFS    ");
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 8;
    disk[40..48].copy_from_slice(&256u64.to_le_bytes());
    disk[48..56].copy_from_slice(&4u64.to_le_bytes());
    disk[64] = (-10i8) as u8;

    let mft_off = 4 * 4096usize;
    let mft_bytes_len = 16 * 1024usize;
    let mut rec0 =
        build_ntfs_mft_record(true, false, None, None, Some((4, 4, mft_bytes_len as u64)));
    apply_usa_encode(&mut rec0);
    disk[mft_off..mft_off + 1024].copy_from_slice(&rec0);

    let mut rec6 = build_ntfs_mft_record(true, false, None, Some(&[0xFF, 0x01, 0x00, 0x00]), None);
    apply_usa_encode(&mut rec6);
    disk[mft_off + 6 * 1024..mft_off + 7 * 1024].copy_from_slice(&rec6);

    let mut rec10 = build_ntfs_mft_record(true, true, Some(("FolderA", 5)), None, None);
    apply_usa_encode(&mut rec10);
    disk[mft_off + 10 * 1024..mft_off + 11 * 1024].copy_from_slice(&rec10);

    let mut rec11 = build_ntfs_mft_record(true, true, Some(("FolderB", 5)), None, None);
    apply_usa_encode(&mut rec11);
    disk[mft_off + 11 * 1024..mft_off + 12 * 1024].copy_from_slice(&rec11);

    let payload_a = b"RESIDENT_AAA_001";
    let mut rec12 = build_ntfs_mft_record(
        false,
        false,
        Some(("report.txt", 10)),
        Some(payload_a),
        None,
    );
    apply_usa_encode(&mut rec12);
    disk[mft_off + 12 * 1024..mft_off + 13 * 1024].copy_from_slice(&rec12);

    let payload_b = b"RESIDENT_BBB_002";
    let mut rec13 = build_ntfs_mft_record(
        false,
        false,
        Some(("report.txt", 11)),
        Some(payload_b),
        None,
    );
    apply_usa_encode(&mut rec13);
    disk[mft_off + 13 * 1024..mft_off + 14 * 1024].copy_from_slice(&rec13);

    let img_path = tmp.path().join("dup_resident_ntfs.img");
    std::fs::write(&img_path, &disk)?;

    let scan_evs = dispatch(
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

    let (session_id, summary) = scan_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                ..
            } => Some((session_id.clone(), summary)),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted")?;

    let reports: Vec<_> = summary
        .candidates
        .iter()
        .filter(|c| c.original_name.as_deref() == Some("report.txt"))
        .collect();
    assert_eq!(
        reports.len(),
        2,
        "fresh non-resume scan must preserve both distinct resident report.txt files: {reports:?}"
    );
    assert!(
        reports
            .iter()
            .any(|c| c.resident_data.as_deref() == Some(payload_a))
    );
    assert!(
        reports
            .iter()
            .any(|c| c.resident_data.as_deref() == Some(payload_b))
    );

    // Resuming the already-completed session must deduplicate against persisted rows (still 2).
    let resume_evs = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path,
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: Some(session_id),
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let resume_summary = resume_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary),
            _ => None,
        })
        .ok_or("missing resumed RecoveryScanCompleted")?;
    let resumed_reports: Vec<_> = resume_summary
        .candidates
        .iter()
        .filter(|c| c.original_name.as_deref() == Some("report.txt"))
        .collect();
    assert_eq!(resumed_reports.len(), 2);

    Ok(())
}

#[tokio::test]
async fn core25_scan_lost_partition_filters_nsrl_known_good_candidates() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open(&paths.broomie_telemetry_db())?;

    let png_known_good = build_png(7, 11)?;
    let png_keep = build_png(13, 19)?;

    let mut bloom = NsrlBloomFilter::new_for_capacity(64, 0.001);
    bloom.insert_sha256_bytes(&sha256_bytes(&png_known_good));
    let bloom_path = tmp.path().join("nsrl_core25.bin");
    std::fs::write(&bloom_path, bloom.to_bytes())?;

    let cfg = BroomieConfig {
        nsrl_bloom_path: Some(bloom_path),
        ..BroomieConfig::default()
    };
    let backend = RealCoreBackend::with_context(test_profile(), paths, cfg, Some(db))?;

    let part_offset = 1_048_576u64;
    let part_len = 131_072u64;
    let mut disk = vec![0u8; (part_offset + part_len) as usize];
    let known_off = part_offset as usize + 4096;
    let keep_off = part_offset as usize + 32768;
    disk[known_off..known_off + png_known_good.len()].copy_from_slice(&png_known_good);
    disk[keep_off..keep_off + png_keep.len()].copy_from_slice(&png_keep);
    let img_path = tmp.path().join("lost_part_nsrl.img");
    std::fs::write(&img_path, &disk)?;

    let evs = dispatch(
        &backend,
        CoreCommand::ScanLostPartition {
            source_path: img_path.clone(),
            partition_offset: part_offset,
            partition_length: part_len,
            config: Box::new(RecoveryScanConfig {
                source_path: img_path,
                source_kind: RecoverySourceKind::Image,
                mode: ScanMode::FullRaw,
                categories: ScanCategories::all(),
                max_candidates: None,
                max_file_size: None,
                include_resident_data: false,
            }),
            unlocked_session_id: None,
        },
    )
    .await?;

    let nsrl_rep = evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::NsrlKnownGoodFiltered(r) => Some(r),
            _ => None,
        })
        .ok_or("ScanLostPartition must emit NsrlKnownGoodFiltered when NSRL bloom is configured")?;
    assert_eq!(nsrl_rep.skipped_known_good, 1);
    assert_eq!(nsrl_rep.retained_candidates, 1);

    let summary = evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted from ScanLostPartition")?;
    assert!(
        !summary
            .candidates
            .iter()
            .any(|c| c.offset == known_off as u64),
        "known-good PNG must be filtered out of ScanLostPartition candidates"
    );
    assert!(
        summary
            .candidates
            .iter()
            .any(|c| c.offset == keep_off as u64),
        "non-NSRL PNG must be retained with shifted offset"
    );

    Ok(())
}

#[tokio::test]
async fn core35_hex_lost_partitions_and_ddrescue_route_through_unlocked_and_raid_readers()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let backend = RealCoreBackend::new_with_paths(StandardPaths::for_home(home))?;

    let fat_plain = build_synthetic_fat32_volume(b"CORE35_READER_ROUTING_OK");

    // 1. LUKS2 unlocked:// URI
    let luks_bytes = build_luks2_image(&fat_plain, "core35-secret")?;
    let luks_path = tmp.path().join("core35_luks2.img");
    std::fs::write(&luks_path, &luks_bytes)?;
    let unlock_evs = dispatch(
        &backend,
        CoreCommand::UnlockEncryptedVolume {
            source_path: luks_path.clone(),
            partition_offset: None,
            partition_length: None,
            credential: UnlockCredential::Passphrase(SecretRecoveryKey::new(
                "core35-secret".to_string(),
            )),
        },
    )
    .await?;
    let unlocked_sid = unlock_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::EncryptedVolumeUnlocked { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .ok_or("missing EncryptedVolumeUnlocked")?;

    // 2. Virtual RAID raid:// URI
    let strips = build_raid6_4disk_strips(&fat_plain, 4096)?;
    let d0_path = tmp.path().join("core35_d0.img");
    let d2_path = tmp.path().join("core35_d2.img");
    std::fs::write(&d0_path, &strips[0])?;
    std::fs::write(&d2_path, &strips[2])?;
    let raid_evs = dispatch(
        &backend,
        CoreCommand::ScanVirtualRaid {
            config: VirtualRaidConfig {
                level: VirtualRaidLevel::Raid6,
                layout: VirtualRaidLayout::LeftSymmetric,
                chunk_size_bytes: 4096,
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
            mode: None,
            categories: Vec::new(),
            unlocked_session_id: None,
            run_scan: false,
        },
    )
    .await?;
    let raid_sid = raid_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::VirtualRaidReady { session_id, .. } => Some(session_id.clone()),
            _ => None,
        })
        .ok_or("missing VirtualRaidReady")?;

    for synthetic_uri in [
        PathBuf::from(format!("unlocked://{unlocked_sid}")),
        PathBuf::from(format!("raid://{raid_sid}")),
    ] {
        // ReadRecoverySourceHex reads decrypted / reconstructed plaintext bytes.
        let hex_evs = dispatch(
            &backend,
            CoreCommand::ReadRecoverySourceHex {
                source_path: synthetic_uri.clone(),
                offset: 82,
                length: 8,
            },
        )
        .await?;
        assert!(
            matches!(
                hex_evs.as_slice(),
                [CoreEvent::RecoverySourceHexReady { bytes, .. }] if bytes == b"FAT32   "
            ),
            "expected FAT32 magic from ReadRecoverySourceHex on {}, got {hex_evs:?}",
            synthetic_uri.display()
        );

        // SearchLostPartitions scans the in-RAM reader and finds FAT32.
        let lp_evs = dispatch(
            &backend,
            CoreCommand::SearchLostPartitions {
                source_path: synthetic_uri.clone(),
            },
        )
        .await?;
        let lp_rep = lp_evs
            .iter()
            .find_map(|ev| match ev {
                CoreEvent::LostPartitionsReady(r) => Some(r),
                _ => None,
            })
            .ok_or("missing LostPartitionsReady")?;
        assert!(
            lp_rep.partitions.iter().any(|p| p.filesystem == "FAT32"),
            "SearchLostPartitions on {} must detect FAT32",
            synthetic_uri.display()
        );

        // CreateDdrescueImage must enforce same-drive guard on real backing paths...
        let same_dd_err = dispatch(
            &backend,
            CoreCommand::CreateDdrescueImage {
                source_path: synthetic_uri.clone(),
                image_path: tmp.path().join("dd_same.img"),
                mapfile_path: tmp.path().join("dd_same.map"),
                options: DdrescueOptions {
                    allow_unknown_destination: true,
                    ..DdrescueOptions::default()
                },
            },
        )
        .await
        .expect_err("CreateDdrescueImage on unlocked/raid URI must block same-drive destination");
        assert!(matches!(
            same_dd_err,
            BroomieError::Recovery(RecoveryError::SameDriveDestination { .. })
        ));

        // ...and succeed onto a distinct filesystem directory, rescuing exact plaintext bytes.
        #[cfg(unix)]
        if let Some(sep_tmp) = find_separate_fs_tempdir(&luks_path) {
            let out_img = sep_tmp.path().join("rescued.img");
            let out_map = sep_tmp.path().join("rescued.map");
            let dd_evs = dispatch(
                &backend,
                CoreCommand::CreateDdrescueImage {
                    source_path: synthetic_uri.clone(),
                    image_path: out_img.clone(),
                    mapfile_path: out_map,
                    options: DdrescueOptions {
                        allow_unknown_destination: true,
                        ..DdrescueOptions::default()
                    },
                },
            )
            .await?;
            let dd_sum = dd_evs
                .iter()
                .find_map(|ev| match ev {
                    CoreEvent::DdrescueCompleted(s) => Some(s),
                    _ => None,
                })
                .ok_or("missing DdrescueCompleted")?;
            assert!(dd_sum.completed);
            assert_eq!(std::fs::read(&out_img)?, fat_plain);
        }
    }

    Ok(())
}

#[tokio::test]
async fn core37_pagination_exceeds_100k_and_fill_mode_rejects_symlinks_nonregular_and_huge_mapfile()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open(&paths.broomie_telemetry_db())?;

    let session_id = "core37-100k-session".to_string();
    let total_cands = 100_050usize;
    let total_bytes = (total_cands as u64) * 4096;
    let now = Utc::now();
    db.upsert_recovery_session(&RecoverySessionRecord {
        id: session_id.clone(),
        source_path: tmp.path().join("big.img").display().to_string(),
        source_kind: "Image".to_string(),
        filesystem: "Unknown".to_string(),
        scan_mode: "FullRaw".to_string(),
        tier_mask: 8,
        total_bytes,
        scanned_bytes: total_bytes,
        status: "Completed".to_string(),
        bad_ranges_json: "[]".to_string(),
        candidate_count: 0,
        created_at: now,
        updated_at: now,
        last_scanned_offset: total_bytes,
    })?;

    let ts_json = r#"{"modified":"2026-01-01T00:00:00Z"}"#.to_string();
    let mut records = Vec::with_capacity(total_cands);
    for i in 0..total_cands {
        let offset = (i as u64) * 4096;
        records.push(RecoveryCandidateRecord {
            id: None,
            session_id: session_id.clone(),
            tier: 4,
            offset,
            extents_json: format!(r#"{{"extents":[{{"offset":{offset},"length":512}}]}}"#),
            size_bytes: 512,
            kind: "png".to_string(),
            category: "Image".to_string(),
            original_name: Some(format!("file_{i:06}.png")),
            virtual_path: None,
            validation_level: "Validated".to_string(),
            recoverability: "High".to_string(),
            intact_pct: None,
            timestamps_json: ts_json.clone(),
        });
    }
    db.insert_recovery_candidates(&session_id, &records)?;

    let backend =
        RealCoreBackend::with_context(test_profile(), paths, BroomieConfig::default(), Some(db))?;

    // Place a bad-sector range ONLY on candidate #100_049 (beyond the old 100_000 cap).
    let tail_offset = 100_049u64 * 4096;
    let mapfile_path = tmp.path().join("tail_bad.map");
    std::fs::write(
        &mapfile_path,
        format!(
            "0x00000000 + 1\n0x00000000 0x{tail_offset:08X} +\n0x{tail_offset:08X} 0x00000200 -\n0x{:08X} 0x{:08X} +\n",
            tail_offset + 512,
            total_bytes - (tail_offset + 512)
        ),
    )?;

    let impact_evs = dispatch(
        &backend,
        CoreCommand::AnalyzeDdrescueBadSectorImpact {
            mapfile_path: mapfile_path.clone(),
            session_id: session_id.clone(),
        },
    )
    .await?;
    let impact_reports = impact_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::DdrescueBadSectorImpactReady(r) => Some(r),
            _ => None,
        })
        .ok_or("missing DdrescueBadSectorImpactReady")?;
    assert!(
        impact_reports
            .iter()
            .any(|r| r.label == "file_100049.png" && r.corrupted_bytes == 512),
        "AnalyzeDdrescueBadSectorImpact must paginate past 100_000 candidates"
    );

    let timeline_evs = dispatch(
        &backend,
        CoreCommand::BuildRecoveryMacbTimeline {
            session_id: session_id.clone(),
            cluster_window_secs: 60,
        },
    )
    .await?;
    let timeline_rep = timeline_evs
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryMacbTimelineReady { report, .. } => Some(report),
            _ => None,
        })
        .ok_or("missing RecoveryMacbTimelineReady")?;
    assert_eq!(
        timeline_rep.total_events, total_cands,
        "BuildRecoveryMacbTimeline must include all {total_cands} candidates"
    );

    // ApplyDdrescueFillMode dry_run must reject symlink and non-regular image_path, and bound mapfile reads.
    let real_img = tmp.path().join("fill_target.img");
    std::fs::write(&real_img, vec![0u8; 4096])?;
    let small_map = tmp.path().join("fill.map");
    std::fs::write(&small_map, "0x00000000 + 1\n0x00000000 0x00000200 -\n")?;

    let dir_target = tmp.path().join("dir_target");
    std::fs::create_dir_all(&dir_target)?;
    let dir_err = dispatch(
        &backend,
        CoreCommand::ApplyDdrescueFillMode {
            image_path: dir_target,
            mapfile_path: small_map.clone(),
            marker: "BAD!".to_string(),
            dry_run: true,
        },
    )
    .await
    .expect_err("ApplyDdrescueFillMode dry_run must reject directory image_path");
    assert!(matches!(
        dir_err,
        BroomieError::Recovery(RecoveryError::UnsafeTargetPath { .. })
    ));

    #[cfg(unix)]
    {
        let link_img = tmp.path().join("link_target.img");
        std::os::unix::fs::symlink(&real_img, &link_img)?;
        let link_err = dispatch(
            &backend,
            CoreCommand::ApplyDdrescueFillMode {
                image_path: link_img,
                mapfile_path: small_map,
                marker: "BAD!".to_string(),
                dry_run: true,
            },
        )
        .await
        .expect_err("ApplyDdrescueFillMode dry_run must reject symlink image_path");
        assert!(matches!(
            link_err,
            BroomieError::Recovery(RecoveryError::UnsafeTargetPath { .. })
        ));
    }

    let huge_map = tmp.path().join("oversize_65mib.map");
    let huge_file = std::fs::File::create(&huge_map)?;
    huge_file.set_len(64 * 1024 * 1024 + 1)?;
    let fill_huge_err = dispatch(
        &backend,
        CoreCommand::ApplyDdrescueFillMode {
            image_path: real_img,
            mapfile_path: huge_map.clone(),
            marker: "BAD!".to_string(),
            dry_run: true,
        },
    )
    .await
    .expect_err("ApplyDdrescueFillMode must reject mapfiles > 64 MiB");
    assert!(matches!(
        fill_huge_err,
        BroomieError::Recovery(RecoveryError::InvalidFormat(_))
    ));

    let impact_huge_err = dispatch(
        &backend,
        CoreCommand::AnalyzeDdrescueBadSectorImpact {
            mapfile_path: huge_map,
            session_id,
        },
    )
    .await
    .expect_err("AnalyzeDdrescueBadSectorImpact must reject mapfiles > 64 MiB");
    assert!(matches!(
        impact_huge_err,
        BroomieError::Recovery(RecoveryError::InvalidFormat(_))
    ));

    Ok(())
}
