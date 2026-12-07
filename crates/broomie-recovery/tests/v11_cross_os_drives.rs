#[cfg(not(target_os = "macos"))]
use std::path::Path;
use std::path::PathBuf;

#[cfg(not(target_os = "macos"))]
use broomie_recovery::DestinationCheck;
use broomie_recovery::drives::detect_encryption_from_header;
#[cfg(not(target_os = "macos"))]
use broomie_recovery::drives::macos as mac_drives;
use broomie_recovery::drives::windows::{
    parse_windows_disk_length_info, parse_windows_seek_penalty_descriptor,
    parse_windows_storage_device_descriptor, utf16_nul_to_string,
};
use broomie_recovery::io_engine::{ReadAt, SourceFile, read_at_sector_aligned};
use broomie_recovery::snapshots::{
    parse_macos_apfs_mount_points, parse_tmutil_output_for_volume, parse_vssadmin_output,
    resolve_apfs_snapshot_root_in,
};
use broomie_recovery::trash_undo::{
    list_windows_trash_in_dir, parse_windows_recycle_i, restore_trash_items,
};
use broomie_recovery::{
    ConflictPolicy, EncryptionStatus, RecoveryError, RecoveryScanConfig, RecoverySourceKind,
    ScanCategories, ScanMode, scan_source_with_smart_override,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

// ===========================================================================
// 1. Windows DeviceIoControl, BitLocker -FVE-FS-, Volume Serial / Trash Restore
// ===========================================================================

#[test]
fn windows_device_ioctl_parsers_bitlocker_and_vss() {
    // 1. STORAGE_DEVICE_DESCRIPTOR (36-byte header + vendor/product C-strings)
    let mut sdd = vec![0u8; 64];
    sdd[10] = 1; // RemovableMedia = true
    sdd[12..16].copy_from_slice(&36u32.to_le_bytes()); // VendorIdOffset
    sdd[16..20].copy_from_slice(&44u32.to_le_bytes()); // ProductIdOffset
    sdd[28..32].copy_from_slice(&7u32.to_le_bytes()); // BusTypeUsb = 7
    sdd[36..43].copy_from_slice(b"SanDisk");
    sdd[44..55].copy_from_slice(b"Extreme_Pro");

    let dev_info =
        parse_windows_storage_device_descriptor(&sdd).expect("storage device descriptor");
    assert_eq!(dev_info.vendor.as_deref(), Some("SanDisk"));
    assert_eq!(dev_info.product.as_deref(), Some("Extreme_Pro"));
    assert!(dev_info.removable);
    assert_eq!(dev_info.bus_type, 7);
    assert_eq!(
        dev_info.display_name().as_deref(),
        Some("SanDisk Extreme_Pro")
    );

    // 2. DEVICE_SEEK_PENALTY_DESCRIPTOR (`IncursSeekPenalty == 0` -> SSD = true, `1` -> HDD = false)
    let mut ssd_seek = vec![0u8; 12];
    ssd_seek[4..8].copy_from_slice(&12u32.to_le_bytes());
    ssd_seek[8] = 0;
    assert_eq!(parse_windows_seek_penalty_descriptor(&ssd_seek), Some(true));
    ssd_seek[8] = 1;
    assert_eq!(
        parse_windows_seek_penalty_descriptor(&ssd_seek),
        Some(false)
    );

    // 3. GET_LENGTH_INFORMATION (IOCTL_DISK_GET_LENGTH_INFO)
    let len_bytes = (512u64 * 1024 * 1024 * 1024).to_le_bytes();
    assert_eq!(
        parse_windows_disk_length_info(&len_bytes),
        Some(512 * 1024 * 1024 * 1024)
    );
    assert_eq!(parse_windows_disk_length_info(&(-1i64).to_le_bytes()), None);

    // 4. UTF-16 nul-terminated helper
    let wide: Vec<u16> = "NTFS\0EXTRA".encode_utf16().collect();
    assert_eq!(utf16_nul_to_string(&wide).as_deref(), Some("NTFS"));

    // 5. BitLocker `-FVE-FS-` signature detection & fail-closed recovery scan gate
    let mut bitlocker_hdr = vec![0u8; 8192];
    bitlocker_hdr[3..11].copy_from_slice(b"-FVE-FS-");
    assert_eq!(
        detect_encryption_from_header(&bitlocker_hdr),
        EncryptionStatus::BitLocker
    );

    let tmp = TempDir::new().unwrap();
    let bl_img = tmp.path().join("bitlocker_vol.img");
    std::fs::write(&bl_img, &bitlocker_hdr).unwrap();

    let cfg = RecoveryScanConfig {
        source_path: bl_img.clone(),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let scan_err = scan_source_with_smart_override(&cfg, true, &cancel, |_| {}, |_| {})
        .expect_err("BitLocker volume must fail-closed");
    assert!(matches!(
        scan_err,
        RecoveryError::EncryptedVolume { ref provider, .. } if provider == "BitLocker"
    ));

    // 6. VSS shadow copies parser (`vssadmin list shadows`)
    let vss_raw = "\
Shadow Copy ID: {11111111-2222-3333-4444-555555555555}
   Original Volume: (C:)\\\\?\\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\\
   Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy7
   Creation Time: 2/1/2026 9:00:00 AM
";
    let vss = parse_vssadmin_output(vss_raw);
    assert_eq!(vss.len(), 1);
    assert_eq!(
        vss[0].root_path,
        PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\")
    );
}

#[test]
fn windows_recycle_bin_i_r_parse_and_same_filesystem_restore() {
    let tmp = TempDir::new().unwrap();
    let sid_dir = tmp.path().join("S-1-5-21-1000");
    let restore_dir = tmp.path().join("restored");
    std::fs::create_dir_all(&sid_dir).unwrap();
    std::fs::create_dir_all(&restore_dir).unwrap();

    // Craft Windows $I v2 metadata file + $R payload file.
    let orig_path = restore_dir.join("recovered.txt");
    let orig_utf16: Vec<u16> = orig_path.to_string_lossy().encode_utf16().collect();
    let payload = b"broomie windows recycle bin payload";

    let mut i_bytes = Vec::new();
    i_bytes.extend_from_slice(&2u64.to_le_bytes()); // v2
    i_bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    i_bytes.extend_from_slice(&133_800_000_000_000_000u64.to_le_bytes()); // FILETIME
    i_bytes.extend_from_slice(&(orig_utf16.len() as u32).to_le_bytes());
    for ch in &orig_utf16 {
        i_bytes.extend_from_slice(&ch.to_le_bytes());
    }
    i_bytes.extend_from_slice(&0u16.to_le_bytes());

    let (parsed_size, parsed_dt, parsed_path) = parse_windows_recycle_i(&i_bytes).unwrap();
    assert_eq!(parsed_size, payload.len() as u64);
    assert!(parsed_dt.is_some());
    assert_eq!(parsed_path, orig_path);

    std::fs::write(sid_dir.join("$IABC123.txt"), &i_bytes).unwrap();
    std::fs::write(sid_dir.join("$RABC123.txt"), payload).unwrap();

    let items = list_windows_trash_in_dir(&sid_dir).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].size_bytes, payload.len() as u64);

    // Same-filesystem restore moves/hardlinks intact without losing payload.
    let summary =
        restore_trash_items(&items, Some(&restore_dir), ConflictPolicy::Skip, false, &[]).unwrap();
    assert_eq!(summary.succeeded, 1);
    assert_eq!(std::fs::read(&orig_path).unwrap(), payload);
}

// ===========================================================================
// 2. macOS Multi-Volume APFS Snapshots, FileVault, Sector Alignment & Safe Fallbacks
// ===========================================================================

#[test]
fn macos_multi_volume_apfs_snapshots_filevault_and_sector_alignment() {
    // 1. Multi-volume APFS mount discovery prioritizes `/System/Volumes/Data` & `/Volumes/*`,
    //    skipping `.timemachine` & system helper volumes (Preboot/VM/Update/Recovery).
    let mount_out = "\
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n\
devfs on /dev (devfs, local, nobrowse)\n\
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)\n\
/dev/disk3s6 on /System/Volumes/VM (apfs, local, noexec, journaled, nobrowse)\n\
/dev/disk3s2 on /System/Volumes/Preboot (apfs, local, journaled, nobrowse)\n\
/dev/disk4s1 on /Volumes/ArchiveSSD (apfs, local, journaled)\n\
com.apple.TimeMachine.localsnapshots@/dev/disk3s5 on /Volumes/.timemachine/disk3s5/2026-02-01 (apfs, nobrowse)\n\
";
    let apfs_mounts = parse_macos_apfs_mount_points(mount_out);
    assert_eq!(
        apfs_mounts,
        vec![
            PathBuf::from("/System/Volumes/Data"),
            PathBuf::from("/Volumes/ArchiveSSD"),
            PathBuf::from("/"),
        ]
    );

    let tm_data_out = "\
Snapshots for disk /System/Volumes/Data:\n\
com.apple.TimeMachine.2026-02-01-101500.local\n\
com.apple.TimeMachine.2026-02-01-111500.local\n\
";
    let snaps = parse_tmutil_output_for_volume(tm_data_out, "/System/Volumes/Data");
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].volume, "/System/Volumes/Data");
    assert!(snaps[0].id.contains("/System/Volumes/Data"));

    let tmp = TempDir::new().unwrap();
    let volumes_root = tmp.path().join("Volumes");
    let snap_dir = volumes_root
        .join(".timemachine")
        .join("com.apple.TimeMachine.2026-02-01-101500.local");
    std::fs::create_dir_all(&snap_dir).unwrap();
    assert_eq!(
        resolve_apfs_snapshot_root_in(
            &volumes_root,
            "com.apple.TimeMachine.2026-02-01-101500.local"
        ),
        snap_dir
    );

    // 2. APFS FileVault (`NXSB` + `NX_CRYPTO_SW` / `nx_keylocker`) & CoreStorage detection.
    let mut apfs_fv = vec![0u8; 4096];
    apfs_fv[32..36].copy_from_slice(b"NXSB");
    apfs_fv[0x4F0..0x4F8].copy_from_slice(&0x04u64.to_le_bytes()); // NX_CRYPTO_SW
    assert_eq!(
        detect_encryption_from_header(&apfs_fv),
        EncryptionStatus::FileVault
    );

    let fv_img = tmp.path().join("filevault.img");
    std::fs::write(&fv_img, &apfs_fv).unwrap();
    let cfg = RecoveryScanConfig {
        source_path: fv_img.clone(),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let fv_err = scan_source_with_smart_override(&cfg, true, &cancel, |_| {}, |_| {})
        .expect_err("FileVault image must fail-closed");
    assert!(matches!(
        fv_err,
        RecoveryError::EncryptedVolume { ref provider, .. } if provider == "FileVault"
    ));

    // 3. Sector-aligned read via `SourceFile` (`O_RDONLY` enforced, zero bytes written to source).
    let raw_img = tmp.path().join("sector_test.img");
    let mut img_bytes = vec![0u8; 8192];
    for (i, b) in img_bytes.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    std::fs::write(&raw_img, &img_bytes).unwrap();

    let src = SourceFile::open(&raw_img).unwrap();
    assert!(src.sector_size() >= 512 && src.sector_size().is_power_of_two());
    let mut unaligned_buf = vec![0u8; 777];
    let n = read_at_sector_aligned(4096, 8192, 123, &mut unaligned_buf, |off, out| {
        assert_eq!(off % 4096, 0);
        assert_eq!(out.len() % 4096, 0);
        src.read_at(off, out)
    })
    .unwrap();
    assert_eq!(n, 777);
    assert_eq!(unaligned_buf, img_bytes[123..123 + 777]);
    assert_eq!(std::fs::read(&raw_img).unwrap(), img_bytes);

    // 4. Non-macOS host guards on macOS drive helpers never panic.
    #[cfg(not(target_os = "macos"))]
    {
        assert!(mac_drives::list_drives().unwrap().is_empty());
        assert!(matches!(
            mac_drives::check_destination(Path::new("/tmp"), Path::new("/tmp")),
            DestinationCheck::Unknown { .. }
        ));
    }
}
