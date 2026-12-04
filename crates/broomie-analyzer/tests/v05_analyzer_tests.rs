#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use broomie_analyzer::{
    BasketAddOutcome, BundlePackageChange, BundlePackageEntry, CollectorBasket, DiskColorMode,
    FileAgeBucket, FileVisualCategory, MachineBundle, SUPPORTED_UPGRADE_MANAGERS, SparkleAppInfo,
    UniversalUpgradeCandidate, UpgradeDecision, UpgradePolicy, build_disk_tree_from_mft_records,
    build_upgrade_command_argv, build_upgrade_plan, classify_file_age_bucket,
    classify_file_visual_category, collect_outdated_packages, diff_machine_bundles,
    discover_sparkle_apps_in_dirs, export_machine_bundle, inspect_volume_space_breakdown,
    parse_apt_upgradable, parse_brew_outdated_json, parse_bun_outdated, parse_cargo_install_update,
    parse_choco_outdated, parse_composer_outdated_json, parse_df_pk_line, parse_diskutil_apfs_list,
    parse_dnf_check_update, parse_flatpak_updates, parse_gem_outdated, parse_mas_outdated,
    parse_mft_data_runs, parse_mft_records_from_slice, parse_mise_outdated_json,
    parse_nix_env_dry_run, parse_npm_outdated_json, parse_ntfs_boot_sector, parse_pacman_qu,
    parse_pip_outdated_json, parse_pipx_list_json, parse_pnpm_outdated_json, parse_rustup_check,
    parse_scoop_status, parse_snap_refresh_list, parse_sparkle_appcast_xml,
    parse_sparkle_info_plist, parse_tmutil_local_snapshots, parse_uv_outdated_json,
    parse_winget_upgrade, plan_universal_upgrades, validate_safe_package_name,
};
use broomie_platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn synthetic_profile(os: OsKind) -> PlatformProfile {
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "broomie-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

fn make_mft_record_builder(frn: u32, flags: u16, usn: [u8; 2], attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    let usa_offset: u16 = 0x30;
    let usa_count: u16 = 3; // USN + 2 sectors (1024 / 512)
    rec[4..6].copy_from_slice(&usa_offset.to_le_bytes());
    rec[6..8].copy_from_slice(&usa_count.to_le_bytes());

    let first_attr_off: u16 = 0x38;
    rec[0x14..0x16].copy_from_slice(&first_attr_off.to_le_bytes());
    rec[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    rec[0x2C..0x30].copy_from_slice(&frn.to_le_bytes());

    let mut pos = first_attr_off as usize;
    for attr in attrs {
        rec[pos..pos + attr.len()].copy_from_slice(attr);
        pos += attr.len();
    }
    rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Write USA array and apply USN stamps at sector ends (510..512 and 1022..1024).
    let s0_end = [rec[510], rec[511]];
    let s1_end = [rec[1022], rec[1023]];
    rec[0x30..0x32].copy_from_slice(&usn);
    rec[0x32..0x34].copy_from_slice(&s0_end);
    rec[0x34..0x36].copy_from_slice(&s1_end);
    rec[510..512].copy_from_slice(&usn);
    rec[1022..1024].copy_from_slice(&usn);

    rec
}

fn make_filename_attr(parent_frn: u64, namespace: u8, name: &str) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let content_len = 66 + utf16.len() * 2;
    let total_len = (24 + content_len + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&0x30u32.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 0; // resident
    attr[16..20].copy_from_slice(&(content_len as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());

    attr[24..32].copy_from_slice(&parent_frn.to_le_bytes());
    attr[24 + 64] = utf16.len() as u8;
    attr[24 + 65] = namespace;
    for (i, ch) in utf16.iter().enumerate() {
        let off = 24 + 66 + i * 2;
        attr[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }
    attr
}

fn make_resident_data_attr(payload: &[u8], stream_name: Option<&str>) -> Vec<u8> {
    let name_units: Vec<u16> = stream_name
        .map(|s| s.encode_utf16().collect())
        .unwrap_or_default();
    let name_len = name_units.len();
    let content_off = (24 + name_len * 2 + 7) & !7;
    let total_len = (content_off + payload.len() + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 0; // resident
    attr[9] = name_len as u8;
    attr[10..12].copy_from_slice(&24u16.to_le_bytes());
    attr[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&(content_off as u16).to_le_bytes());
    for (i, ch) in name_units.iter().enumerate() {
        attr[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    attr[content_off..content_off + payload.len()].copy_from_slice(payload);
    attr
}

fn make_nonresident_data_attr(allocated_size: u64, real_size: u64, runlist: &[u8]) -> Vec<u8> {
    let run_off = 0x40usize;
    let total_len = (run_off + runlist.len() + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 1; // non-resident
    attr[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
    attr[0x28..0x30].copy_from_slice(&allocated_size.to_le_bytes());
    attr[0x30..0x38].copy_from_slice(&real_size.to_le_bytes());
    attr[0x38..0x40].copy_from_slice(&real_size.to_le_bytes());
    attr[run_off..run_off + runlist.len()].copy_from_slice(runlist);
    attr
}

#[test]
fn f03_ntfs_boot_sector_and_data_runs_parse_correctly() {
    let mut boot = [0u8; 512];
    boot[0x03..0x0B].copy_from_slice(b"NTFS    ");
    boot[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    boot[0x0D] = 8; // 4096-byte clusters
    boot[0x28..0x30].copy_from_slice(&2_000_000u64.to_le_bytes());
    boot[0x30..0x38].copy_from_slice(&786_432i64.to_le_bytes());
    boot[0x38..0x40].copy_from_slice(&16i64.to_le_bytes());
    boot[0x40] = (-10i8) as u8; // 2^10 = 1024
    boot[0x44] = 1; // 1 cluster = 4096
    boot[0x1FE] = 0x55;
    boot[0x1FF] = 0xAA;

    let parsed = parse_ntfs_boot_sector(&boot).expect("valid NTFS boot sector");
    assert_eq!(parsed.bytes_per_sector, 512);
    assert_eq!(parsed.sectors_per_cluster, 8);
    assert_eq!(parsed.cluster_size, 4096);
    assert_eq!(parsed.mft_lcn, 786_432);
    assert_eq!(parsed.mft_mirr_lcn, 16);
    assert_eq!(parsed.mft_record_size, 1024);
    assert_eq!(parsed.index_block_size, 4096);

    boot[0x03..0x0B].copy_from_slice(b"EXFAT   ");
    assert!(parse_ntfs_boot_sector(&boot).is_none());

    // Run 1: 4 clusters at LCN +100 (0x64) -> header 0x11, len 0x04, off 0x64
    // Run 2: sparse 2 clusters -> header 0x01, len 0x02
    // Run 3: 3 clusters at delta -20 (LCN 80) -> header 0x11, len 0x03, off 0xEC (-20i8)
    // End: 0x00
    let runlist = [0x11u8, 0x04, 0x64, 0x01, 0x02, 0x11, 0x03, 0xEC, 0x00];
    let runs = parse_mft_data_runs(&runlist, 4096);
    assert_eq!(runs.len(), 3);
    assert_eq!(runs[0].lcn, 100);
    assert_eq!(runs[0].cluster_count, 4);
    assert_eq!(runs[0].byte_offset, 100 * 4096);
    assert_eq!(runs[0].byte_len, 4 * 4096);
    assert!(runs[1].is_sparse());
    assert_eq!(runs[1].cluster_count, 2);
    assert_eq!(runs[2].lcn, 80);
    assert_eq!(runs[2].byte_offset, 80 * 4096);
    assert_eq!(runs[2].byte_len, 3 * 4096);
}

#[test]
fn f03_ntfs_mft_slice_parser_handles_fixup_namespaces_data_and_tree() {
    // FRN 5: root directory
    let root_rec =
        make_mft_record_builder(5, 0x0003, [0x11, 0x00], &[make_filename_attr(5, 3, ".")]);
    // FRN 10: subdirectory "Projects"
    let dir_rec = make_mft_record_builder(
        10,
        0x0003,
        [0x22, 0x00],
        &[make_filename_attr(5, 1, "Projects")],
    );
    // FRN 11: DOS 8.3 name appears before Win32 name; also has ADS ":Zone.Identifier" before primary $DATA
    let long_name = "LongProjectReport.tar.zst";
    let file_rec = make_mft_record_builder(
        11,
        0x0001,
        [0x33, 0x00],
        &[
            make_filename_attr(10, 2, "LONGPR~1.ZST"),
            make_filename_attr(10, 1, long_name),
            make_resident_data_attr(b"[ZoneTransfer]\nZoneId=3\n", Some("Zone.Identifier")),
            make_nonresident_data_attr(131_072, 120_000, &[0x11, 0x20, 0x10, 0x00]),
        ],
    );
    // FRN 12: resident small file
    let small_rec = make_mft_record_builder(
        12,
        0x0001,
        [0x44, 0x00],
        &[
            make_filename_attr(10, 0, "notes.txt"),
            make_resident_data_attr(b"hello ntfs", None),
        ],
    );
    // FRN 13: deleted record (flags = 0x0000) -> must be skipped
    let deleted_rec = make_mft_record_builder(
        13,
        0x0000,
        [0x55, 0x00],
        &[
            make_filename_attr(10, 1, "deleted.bin"),
            make_resident_data_attr(b"gone", None),
        ],
    );
    // FRN 14: corrupt USA sector end -> must be skipped
    let mut bad_usa_rec = make_mft_record_builder(
        14,
        0x0001,
        [0x66, 0x00],
        &[make_filename_attr(10, 1, "torn.bin")],
    );
    bad_usa_rec[510] = 0x99;

    let mut raw_mft = Vec::new();
    raw_mft.extend_from_slice(&root_rec);
    raw_mft.extend_from_slice(&dir_rec);
    raw_mft.extend_from_slice(&file_rec);
    raw_mft.extend_from_slice(&small_rec);
    raw_mft.extend_from_slice(&deleted_rec);
    raw_mft.extend_from_slice(&bad_usa_rec);

    let entries = parse_mft_records_from_slice(&raw_mft, 1024);
    assert_eq!(entries.len(), 4);
    let report_entry = entries.iter().find(|e| e.file_ref_number == 11).unwrap();
    assert_eq!(report_entry.name, long_name);
    assert_eq!(report_entry.size_bytes, 120_000);
    assert!(!report_entry.is_dir);

    let small_entry = entries.iter().find(|e| e.file_ref_number == 12).unwrap();
    assert_eq!(small_entry.name, "notes.txt");
    assert_eq!(small_entry.size_bytes, 10);

    let tree = build_disk_tree_from_mft_records(Path::new("C:\\"), 5, &entries).unwrap();
    assert_eq!(tree.size_bytes, 120_010);
    assert_eq!(tree.file_count, 2);
    assert_eq!(tree.dir_count, 1);
    assert_eq!(tree.children[0].name, "Projects");
    assert_eq!(tree.children[0].children[0].name, long_name);
}

#[test]
fn f03_space_lens_classification_apfs_df_and_collector_basket() {
    let _mode = DiskColorMode::ByType;
    assert_eq!(
        classify_file_visual_category(Path::new("/tmp/video.mp4")),
        FileVisualCategory::Media
    );
    assert_eq!(
        classify_file_visual_category(Path::new("/a/backup.tar.zst")),
        FileVisualCategory::Archive
    );
    assert_eq!(
        classify_file_visual_category(Path::new("/src/main.rs")),
        FileVisualCategory::Code
    );
    assert_eq!(
        classify_file_visual_category(Path::new("/docs/spec.pdf")),
        FileVisualCategory::Document
    );
    assert_eq!(
        classify_file_visual_category(Path::new("/Applications/Broomie.app")),
        FileVisualCategory::AppOrBinary
    );
    assert_eq!(
        classify_file_visual_category(Path::new("/var/log/system.log")),
        FileVisualCategory::SystemOrCache
    );

    let now = DateTime::parse_from_rfc3339("2026-12-04T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(classify_file_age_bucket(None, now), FileAgeBucket::Unknown);
    assert_eq!(
        classify_file_age_bucket(Some(now - ChronoDuration::days(5)), now),
        FileAgeBucket::FreshLt30d
    );
    assert_eq!(
        classify_file_age_bucket(Some(now - ChronoDuration::days(90)), now),
        FileAgeBucket::Recent30To180d
    );
    assert_eq!(
        classify_file_age_bucket(Some(now - ChronoDuration::days(240)), now),
        FileAgeBucket::Aging180To365d
    );
    assert_eq!(
        classify_file_age_bucket(Some(now - ChronoDuration::days(400)), now),
        FileAgeBucket::StaleGt1y
    );

    let tmutil_out = "\
Snapshots for disk /:\n\
com.apple.TimeMachine.2026-11-28-140512.local\n\
com.apple.os.update-9A8B7C\n";
    let snaps = parse_tmutil_local_snapshots(tmutil_out);
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].timestamp.as_deref(), Some("2026-11-28-140512"));
    assert_eq!(snaps[1].timestamp, None);

    let diskutil_out = "\
APFS Container (1 found)
|
+-- Container disk3 11111111-2222-3333-4444-555555555555
    ====================================================
    APFS Container Reference:     disk3
    Size (Capacity Ceiling):      500000000000 B (500.0 GB)
    Capacity In Use By Volumes:   350000000000 B (350.0 GB)
    Capacity Not Allocated:       150000000000 B (150.0 GB)
    |
    +-> Volume disk3s1
    |   Mount Point:               /System/Volumes/Data
    |   Capacity Consumed:         300000000000 B (300.0 GB)
    |   Snapshot Size:             12000000000 B (12.0 GB)
    |
    +-> Volume disk3s5
        Mount Point:               /
        Capacity Consumed:         20000000000 B (20.0 GB)
";
    let apfs = parse_diskutil_apfs_list(diskutil_out, Some("/System/Volumes/Data")).unwrap();
    assert_eq!(apfs.container_capacity_bytes, 500_000_000_000);
    assert_eq!(apfs.container_free_bytes, 150_000_000_000);
    assert_eq!(apfs.target_volume_used_bytes, 300_000_000_000);
    assert_eq!(apfs.other_volumes_bytes, 20_000_000_000);
    assert_eq!(apfs.local_snapshots_bytes, 12_000_000_000);

    let df_out = "\
Filesystem   1024-blocks      Used Available Capacity Mounted on\n\
/dev/nvme0n1p2  1000000   400000    600000      40% /mnt/My Drive\n";
    let (fs, total, used, avail, mp) = parse_df_pk_line(df_out).unwrap();
    assert_eq!(fs, "/dev/nvme0n1p2");
    assert_eq!(total, 1_000_000 * 1024);
    assert_eq!(used, 400_000 * 1024);
    assert_eq!(avail, 600_000 * 1024);
    assert_eq!(mp, PathBuf::from("/mnt/My Drive"));

    let tmp = tempdir().unwrap();
    let breakdown = inspect_volume_space_breakdown(tmp.path(), 1024, 4096);
    assert_eq!(breakdown.scanned_bytes, 1024);
    assert_eq!(breakdown.cloud_placeholder_apparent_bytes, 4096);

    // Collector Basket deduplication
    let mut basket = CollectorBasket::new();
    assert!(basket.is_empty());
    assert_eq!(
        basket.add("/data/projects/a.tar.gz", 100, false),
        BasketAddOutcome::Added
    );
    assert_eq!(
        basket.add("/data/projects/sub/b.log", 50, false),
        BasketAddOutcome::Added
    );
    assert_eq!(
        basket.add("/data/projects/a.tar.gz", 100, false),
        BasketAddOutcome::AlreadyPresent
    );
    assert_eq!(basket.total_bytes(), 150);

    // Adding parent directory replaces both children
    assert_eq!(
        basket.add("/data/projects", 200, true),
        BasketAddOutcome::ReplacedChildren(2)
    );
    assert_eq!(basket.len(), 1);
    assert_eq!(basket.total_bytes(), 200);

    // Adding child of staged directory is ignored
    assert_eq!(
        basket.add("/data/projects/new_child.rs", 75, false),
        BasketAddOutcome::AlreadyCoveredByAncestor
    );
    assert_eq!(basket.len(), 1);

    assert!(basket.remove("/data/projects"));
    assert!(basket.is_empty());
    basket.add("/x", 10, false);
    basket.clear();
    assert_eq!(basket.len(), 0);
}

#[test]
fn f11_all_23_package_manager_parsers_and_cancellation() {
    assert!(SUPPORTED_UPGRADE_MANAGERS.len() >= 20);

    assert_eq!(
        parse_brew_outdated_json(
            r#"{"formulae":[{"name":"fd","installed_versions":["9.0.0"],"current_version":"10.1.0"}]}"#
        )
        .len(),
        1
    );
    let mas = parse_mas_outdated("497799835  Xcode (15.4 -> 16.0)\n");
    assert_eq!(mas[0].manager, "mas");
    assert_eq!(mas[0].name, "497799835");
    assert_eq!(mas[0].latest_version, "16.0");

    let sparkle_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleName</key><string>Raycast</string>
    <key>CFBundleShortVersionString</key><string>1.88.0</string>
    <key>SUFeedURL</key><string>https://releases.raycast.com/appcast.xml</string>
</dict></plist>"#;
    let sp =
        parse_sparkle_info_plist(sparkle_plist, Path::new("/Applications/Raycast.app")).unwrap();
    assert_eq!(sp.0, "Raycast");
    assert_eq!(sp.1, "1.88.0");

    assert_eq!(
        parse_winget_upgrade(
            "Name   Id   Version   Available   Source\n------------------------------------------------\nGit    Git.Git   2.47.0   2.48.0   winget\n"
        )
        .len(),
        1
    );
    let scoop = parse_scoop_status(
        "Name   Installed Version   Latest Version\n----   -----------------   --------------\nripgrep  14.0.3   14.1.0\n* fd: 9.0.0 -> 10.1.0\n",
    );
    assert_eq!(scoop.len(), 2);

    let choco = parse_choco_outdated("git|2.44.0|2.45.0|false\npinned|1.0|2.0|true\n");
    assert_eq!(choco.len(), 1);
    assert_eq!(choco[0].name, "git");

    assert_eq!(parse_pacman_qu("ripgrep 14.1.0-1 -> 14.1.1-1\n").len(), 1);

    let apt = parse_apt_upgradable(
        "Listing...\ncurl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]\n",
    );
    assert_eq!(apt[0].name, "curl");
    assert_eq!(apt[0].current_version, "8.5.0-2ubuntu10.5");
    assert_eq!(apt[0].latest_version, "8.5.0-2ubuntu10.6");

    let dnf = parse_dnf_check_update("curl.x86_64   8.6.0-7.fc40   updates\n");
    assert_eq!(dnf[0].name, "curl");
    assert_eq!(dnf[0].latest_version, "8.6.0-7.fc40");

    assert_eq!(parse_flatpak_updates("org.gimp.GIMP\t2.10.38\n").len(), 1);

    let snap = parse_snap_refresh_list(
        "Name Version Rev Size Publisher Notes\nfirefox 128.0-2 4424 272MB mozilla -\n",
    );
    assert_eq!(snap[0].name, "firefox");
    assert_eq!(snap[0].latest_version, "128.0-2");

    let nix = parse_nix_env_dry_run("upgrading 'ripgrep-14.0.3' to 'ripgrep-14.1.0'\n");
    assert_eq!(nix[0].name, "ripgrep");
    assert_eq!(nix[0].current_version, "14.0.3");
    assert_eq!(nix[0].latest_version, "14.1.0");

    let cargo = parse_cargo_install_update(
        "Package  Installed  Latest  Needs update\nbat  v0.24.0  v0.24.0  No\njust  v1.34.0  v1.36.0  Yes\n",
    );
    assert_eq!(cargo.len(), 1);
    assert_eq!(cargo[0].name, "just");

    let rustup = parse_rustup_check(
        "stable-x86_64-unknown-linux-gnu - Update available : 1.79.0 (abc) -> 1.80.0 (def)\nnightly - Up to date : 1.82.0\n",
    );
    assert_eq!(rustup.len(), 1);
    assert_eq!(rustup[0].latest_version, "1.80.0");

    let uv =
        parse_uv_outdated_json(r#"[{"name":"ruff","version":"0.6.0","latest_version":"0.7.1"}]"#);
    assert_eq!(uv[0].manager, "uv");
    let pip = parse_pip_outdated_json(
        r#"[{"name":"requests","version":"2.31.0","latest_version":"2.32.3"}]"#,
    );
    assert_eq!(pip[0].manager, "pip");
    let pipx = parse_pipx_list_json(
        r#"{"venvs":{"black":{"metadata":{"main_package":{"package_version":"24.4.0","latest_version":"24.8.0"}}}}}"#,
    );
    assert_eq!(pipx[0].name, "black");

    let npm = parse_npm_outdated_json(r#"{"typescript":{"current":"5.4.5","latest":"5.5.2"}}"#);
    assert_eq!(npm[0].name, "typescript");
    let pnpm = parse_pnpm_outdated_json(r#"{"turbo":{"current":"1.13.0","latest":"2.0.6"}}"#);
    assert_eq!(pnpm[0].name, "turbo");
    let bun = parse_bun_outdated(
        "| Package | Current | Update | Latest |\n|---|---|---|---|\n| zod | 3.22.4 | 3.23.8 | 3.23.8 |\n",
    );
    assert_eq!(bun[0].name, "zod");
    assert_eq!(
        parse_mise_outdated_json(r#"{"node":{"current":"22.11.0","latest":"22.13.0"}}"#).len(),
        1
    );
    let gem = parse_gem_outdated("rake (13.1.0 < 13.2.1)\n");
    assert_eq!(gem[0].name, "rake");
    let composer = parse_composer_outdated_json(
        r#"{"installed":[{"name":"laravel/installer","version":"v5.7.0","latest":"v5.8.1"}]}"#,
    );
    assert_eq!(composer[0].name, "laravel/installer");

    let cancel = CancellationToken::new();
    cancel.cancel();
    let profile = synthetic_profile(OsKind::Linux(LinuxDistro::Arch));
    let report = collect_outdated_packages(&profile, &cancel);
    assert!(report.packages.is_empty());
    assert!(report.checked_managers.is_empty());
}

#[test]
fn f11_sparkle_discovery_appcast_policy_cooldown_pin_and_safe_argv() {
    let dir = tempdir().unwrap();
    let plist_path = dir
        .path()
        .join("OrbStack.app")
        .join("Contents")
        .join("Info.plist");
    fs::create_dir_all(plist_path.parent().unwrap()).unwrap();
    let mut f = File::create(&plist_path).unwrap();
    writeln!(
        f,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
    <key>CFBundleDisplayName</key><string>OrbStack</string>
    <key>CFBundleIdentifier</key><string>dev.kdrag0n.OrbStack</string>
    <key>CFBundleShortVersionString</key><string>1.7.0</string>
    <key>SUFeedURL</key><string>https://orbstack.dev/appcast.xml</string>
</dict></plist>"#
    )
    .unwrap();

    let apps = discover_sparkle_apps_in_dirs(&[dir.path().to_path_buf()]);
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].app_name, "OrbStack");
    assert_eq!(apps[0].bundle_id.as_deref(), Some("dev.kdrag0n.OrbStack"));

    let appcast_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <item>
      <title>Version 1.7.5</title>
      <pubDate>Tue, 01 Dec 2026 10:00:00 +0000</pubDate>
      <sparkle:releaseNotesLink>https://orbstack.dev/notes/1.7.5</sparkle:releaseNotesLink>
      <enclosure url="https://orbstack.dev/OrbStack-1.7.5.dmg" sparkle:shortVersionString="1.7.5" sparkle:version="1750"/>
    </item>
    <item>
      <title>Version 1.8.0</title>
      <pubDate>Thu, 03 Dec 2026 12:00:00 +0000</pubDate>
      <sparkle:shortVersionString>1.8.0</sparkle:shortVersionString>
      <enclosure url="https://orbstack.dev/OrbStack-1.8.0.dmg"/>
    </item>
  </channel>
</rss>"#;

    let sparkle_cand = parse_sparkle_appcast_xml(&apps[0], appcast_xml).unwrap();
    assert_eq!(sparkle_cand.latest_version, "1.8.0");
    assert!(sparkle_cand.released_at.is_some());
    assert!(sparkle_cand.argv.is_empty());

    let older_app = SparkleAppInfo {
        current_version: "1.8.0".to_string(),
        ..apps[0].clone()
    };
    assert!(parse_sparkle_appcast_xml(&older_app, appcast_xml).is_none());

    // Safe package name & argv builder against injection
    assert!(validate_safe_package_name("@scope/pkg"));
    assert!(validate_safe_package_name("Microsoft.VCRedist.2015+.x64"));
    assert!(!validate_safe_package_name(""));
    assert!(!validate_safe_package_name("-rf"));
    assert!(!validate_safe_package_name("foo; rm -rf /"));
    assert!(!validate_safe_package_name("$(whoami)"));
    assert!(!validate_safe_package_name("`id`"));
    assert!(!validate_safe_package_name("a | b"));
    assert!(!validate_safe_package_name("a\nb"));
    assert!(!validate_safe_package_name("../evil"));

    assert!(build_upgrade_command_argv("brew", "foo; rm -rf /", "").is_none());
    assert!(build_upgrade_command_argv("sparkle", "OrbStack", "").is_none());
    assert_eq!(
        build_upgrade_command_argv("brew", "raycast", "brew upgrade --cask raycast").unwrap(),
        vec!["brew", "upgrade", "--cask", "raycast"]
    );

    // Policy: pinning, cooldown, elevation manual-only, filtering
    let now = DateTime::parse_from_rfc3339("2026-12-04T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let policy = UpgradePolicy {
        pinned_packages: vec!["brew:ripgrep".to_string()],
        min_release_age_days: 7,
        pre_upgrade_snapshot: true,
        included_managers: Vec::new(),
        excluded_managers: vec!["snap".to_string()],
    };
    let candidates = vec![
        UniversalUpgradeCandidate {
            manager: "brew".to_string(),
            name: "ripgrep".to_string(),
            current_version: "14.1.0".to_string(),
            latest_version: "14.1.1".to_string(),
            update_command: "brew upgrade ripgrep".to_string(),
            argv: vec!["brew".into(), "upgrade".into(), "ripgrep".into()],
            released_at: Some(now - ChronoDuration::days(30)),
            release_notes_url: None,
            requires_elevation: false,
        },
        UniversalUpgradeCandidate {
            manager: "npm".to_string(),
            name: "typescript".to_string(),
            current_version: "5.4.5".to_string(),
            latest_version: "5.5.2".to_string(),
            update_command: "npm install -g typescript@latest".to_string(),
            argv: vec![
                "npm".into(),
                "install".into(),
                "-g".into(),
                "typescript@latest".into(),
            ],
            released_at: Some(now - ChronoDuration::days(2)),
            release_notes_url: None,
            requires_elevation: false,
        },
        UniversalUpgradeCandidate {
            manager: "brew".to_string(),
            name: "fd".to_string(),
            current_version: "9.0.0".to_string(),
            latest_version: "10.1.0".to_string(),
            update_command: "brew upgrade fd".to_string(),
            argv: vec!["brew".into(), "upgrade".into(), "fd".into()],
            released_at: Some(now - ChronoDuration::days(14)),
            release_notes_url: None,
            requires_elevation: false,
        },
        UniversalUpgradeCandidate {
            manager: "pacman".to_string(),
            name: "neovim".to_string(),
            current_version: "0.10.2".to_string(),
            latest_version: "0.10.3".to_string(),
            update_command: "sudo pacman -Syu".to_string(),
            argv: vec![
                "pacman".into(),
                "-S".into(),
                "--noconfirm".into(),
                "neovim".into(),
            ],
            released_at: Some(now - ChronoDuration::days(10)),
            release_notes_url: None,
            requires_elevation: true,
        },
        UniversalUpgradeCandidate {
            manager: "snap".to_string(),
            name: "firefox".to_string(),
            current_version: "127".to_string(),
            latest_version: "128".to_string(),
            update_command: "sudo snap refresh firefox".to_string(),
            argv: vec!["snap".into(), "refresh".into(), "firefox".into()],
            released_at: None,
            release_notes_url: None,
            requires_elevation: true,
        },
        sparkle_cand,
    ];

    let plan = build_upgrade_plan(
        candidates,
        vec![
            "brew".into(),
            "npm".into(),
            "pacman".into(),
            "sparkle".into(),
        ],
        &policy,
        now,
    );
    assert_eq!(plan.ready_count, 1); // fd
    assert_eq!(plan.skipped_pinned_count, 1); // ripgrep
    assert_eq!(plan.skipped_cooldown_count, 2); // typescript (2d) + OrbStack (1d)
    assert_eq!(plan.manual_only_count, 1); // pacman neovim (requires_elevation)
    assert!(matches!(
        plan.items[0].decision,
        UpgradeDecision::SkippedPinned
    ));
    assert!(matches!(
        plan.items[1].decision,
        UpgradeDecision::SkippedCooldown {
            age_days: 2,
            required_days: 7
        }
    ));
    assert!(matches!(plan.items[2].decision, UpgradeDecision::Ready));
    assert!(matches!(
        plan.items[3].decision,
        UpgradeDecision::ManualOnly { .. }
    ));
    assert!(matches!(
        plan.items[4].decision,
        UpgradeDecision::SkippedFiltered
    ));

    let cancel = CancellationToken::new();
    cancel.cancel();
    let profile = synthetic_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let cancelled_plan = plan_universal_upgrades(&profile, &UpgradePolicy::default(), &cancel);
    assert!(cancelled_plan.items.is_empty());
}

#[test]
fn f11_machine_bundle_export_and_diff() {
    let profile = synthetic_profile(OsKind::MacOs {
        version: "15.2".to_string(),
    });
    let cancel = CancellationToken::new();
    cancel.cancel();
    let empty_bundle = export_machine_bundle(&profile, &[], &cancel);
    assert_eq!(empty_bundle.schema_version, 1);
    assert!(empty_bundle.packages.is_empty());

    let baseline = MachineBundle {
        schema_version: 1,
        exported_at: Utc::now(),
        os: "macos:15.2".to_string(),
        arch: "aarch64".to_string(),
        hostname: "macbook".to_string(),
        managers: vec!["brew".into(), "cargo".into()],
        packages: vec![
            BundlePackageEntry {
                manager: "brew".into(),
                name: "fd".into(),
                version: "9.0.0".into(),
            },
            BundlePackageEntry {
                manager: "brew".into(),
                name: "ripgrep".into(),
                version: "14.1.0".into(),
            },
            BundlePackageEntry {
                manager: "cargo".into(),
                name: "bat".into(),
                version: "0.24.0".into(),
            },
        ],
        sparkle_apps: Vec::new(),
    };

    let current = MachineBundle {
        packages: vec![
            BundlePackageEntry {
                manager: "brew".into(),
                name: "fd".into(),
                version: "10.1.0".into(),
            },
            BundlePackageEntry {
                manager: "brew".into(),
                name: "ripgrep".into(),
                version: "14.1.0".into(),
            },
            BundlePackageEntry {
                manager: "npm".into(),
                name: "typescript".into(),
                version: "5.5.2".into(),
            },
        ],
        ..baseline.clone()
    };

    let diff = diff_machine_bundles(&baseline, &current);
    assert_eq!(diff.unchanged_count, 1);
    assert_eq!(
        diff.added,
        vec![BundlePackageEntry {
            manager: "npm".into(),
            name: "typescript".into(),
            version: "5.5.2".into(),
        }]
    );
    assert_eq!(
        diff.removed,
        vec![BundlePackageEntry {
            manager: "cargo".into(),
            name: "bat".into(),
            version: "0.24.0".into(),
        }]
    );
    assert_eq!(
        diff.changed,
        vec![BundlePackageChange {
            manager: "brew".into(),
            name: "fd".into(),
            before_version: "9.0.0".into(),
            after_version: "10.1.0".into(),
        }]
    );
}
