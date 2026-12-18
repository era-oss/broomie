#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use broomie_analyzer::{
    BasketAddOutcome, BundlePackageChange, BundlePackageEntry, CollectorBasket, DiskColorMode,
    FileAgeBucket, FileVisualCategory, GoBinaryModule, MachineBundle, SUPPORTED_UPGRADE_MANAGERS,
    SparkleAppInfo, UniversalUpgradeCandidate, UpgradeDecision, UpgradePolicy,
    build_disk_tree_from_mft_records, build_go_outdated_package, build_upgrade_command_argv,
    build_upgrade_plan, classify_file_age_bucket, classify_file_visual_category,
    collect_outdated_packages, collect_outdated_packages_filtered, diff_machine_bundles,
    discover_sparkle_apps_in_dirs, export_machine_bundle, inspect_volume_space_breakdown,
    parse_apt_upgradable, parse_brew_outdated_json, parse_bun_outdated, parse_cargo_install_update,
    parse_choco_outdated, parse_composer_outdated_json, parse_deno_upgrade_dry_run,
    parse_df_pk_line, parse_diskutil_apfs_list, parse_dnf_check_update, parse_flatpak_updates,
    parse_gem_outdated, parse_go_version_m, parse_mas_outdated, parse_mft_data_runs,
    parse_mft_records_from_slice, parse_mise_outdated_json, parse_nix_env_dry_run,
    parse_npm_outdated_json, parse_ntfs_boot_sector, parse_pacman_qu, parse_pip_outdated_json,
    parse_pipx_list_json, parse_pnpm_outdated_json, parse_rustup_check, parse_scoop_status,
    parse_snap_refresh_list, parse_sparkle_appcast_xml, parse_sparkle_info_plist,
    parse_tmutil_local_snapshots, parse_uv_outdated_json, parse_uv_tool_outdated,
    parse_winget_upgrade, parse_yarn_outdated, plan_universal_upgrades, validate_safe_package_name,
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
    assert_eq!(
        composer[0].update_command,
        "composer global update laravel/installer"
    );
    assert_eq!(
        build_upgrade_command_argv("composer", "laravel/installer", &composer[0].update_command)
            .unwrap(),
        vec!["composer", "global", "update", "laravel/installer"]
    );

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
        ..Default::default()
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
            release_notes: None,
            requires_elevation: false,
            semver_bucket: Default::default(),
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
            release_notes: None,
            requires_elevation: false,
            semver_bucket: Default::default(),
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
            release_notes: None,
            requires_elevation: false,
            semver_bucket: Default::default(),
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
            release_notes: None,
            requires_elevation: true,
            semver_bucket: Default::default(),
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
            release_notes: None,
            requires_elevation: true,
            semver_bucket: Default::default(),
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

#[test]
fn universal_dev_managers_parsers_argv_and_policy_filtering() {
    for required in [
        "bun", "npm", "pnpm", "yarn", "go", "rustup", "cargo", "uv", "deno",
    ] {
        assert!(
            SUPPORTED_UPGRADE_MANAGERS.contains(&required),
            "missing supported upgrade manager `{required}`"
        );
    }

    // 1. Bun global outdated (Unicode box-drawing table + spinner prefix)
    let bun_unicode = "bun outdated v1.4.4 (38afee6c8)\n  🔍 Resolving...   ┌────────────┬─────────┬────────┬────────┐\n│ Package    │ Current │ Update │ Latest │\n├────────────┼─────────┼────────┼────────┤\n│ @j178/prek │ 0.5.9   │ 0.5.9  │ 0.6.0  │\n└────────────┴─────────┴────────┴────────┘\n";
    let bun_parsed = parse_bun_outdated(bun_unicode);
    assert_eq!(bun_parsed.len(), 1);
    assert_eq!(bun_parsed[0].manager, "bun");
    assert_eq!(bun_parsed[0].name, "@j178/prek");
    assert_eq!(bun_parsed[0].current_version, "0.5.9");
    assert_eq!(bun_parsed[0].latest_version, "0.6.0");
    assert_eq!(
        bun_parsed[0].update_command,
        "bun update -g --latest @j178/prek"
    );
    assert_eq!(
        build_upgrade_command_argv("bun", "@j178/prek", &bun_parsed[0].update_command).unwrap(),
        vec!["bun", "update", "-g", "--latest", "@j178/prek"]
    );
    assert_eq!(
        build_upgrade_command_argv("bun", "bun", "bun upgrade").unwrap(),
        vec!["bun", "upgrade"]
    );

    // 2. Rustup check (carriage-return spinner + self update vs toolchain update)
    let rustup_raw = "\rstable-aarch64-apple-darwin - Checking...\rstable-aarch64-apple-darwin - Update available : 1.82.0 (f6e511eec) -> 1.83.0 (90b35a623)\nnightly-aarch64-apple-darwin - up to date: 1.85.0\nrustup - Update available: 1.27.0 -> 1.29.3\n";
    let rustup_parsed = parse_rustup_check(rustup_raw);
    assert_eq!(rustup_parsed.len(), 2);
    assert_eq!(rustup_parsed[0].name, "stable-aarch64-apple-darwin");
    assert_eq!(
        rustup_parsed[0].update_command,
        "rustup update stable-aarch64-apple-darwin"
    );
    assert_eq!(
        build_upgrade_command_argv(
            "rustup",
            "stable-aarch64-apple-darwin",
            &rustup_parsed[0].update_command
        )
        .unwrap(),
        vec!["rustup", "update", "stable-aarch64-apple-darwin"]
    );
    assert_eq!(rustup_parsed[1].name, "rustup");
    assert_eq!(rustup_parsed[1].update_command, "rustup self update");
    assert_eq!(
        build_upgrade_command_argv("rustup", "rustup", &rustup_parsed[1].update_command).unwrap(),
        vec!["rustup", "self", "update"]
    );

    // 3. uv tool list --outdated vs uv pip
    let uv_raw = "ruff v0.14.1 [latest: 0.17.6]\n- ruff\ntrafilatura v2.3.1 [latest: 2.4.0]\n- trafilatura\nblack 24.8.0\n- black\n";
    let uv_parsed = parse_uv_tool_outdated(uv_raw);
    assert_eq!(uv_parsed.len(), 2);
    assert_eq!(uv_parsed[0].name, "ruff");
    assert_eq!(uv_parsed[0].current_version, "0.14.1");
    assert_eq!(uv_parsed[0].latest_version, "0.17.6");
    assert_eq!(uv_parsed[0].update_command, "uv tool upgrade ruff");
    assert_eq!(
        build_upgrade_command_argv("uv", "ruff", &uv_parsed[0].update_command).unwrap(),
        vec!["uv", "tool", "upgrade", "ruff"]
    );
    assert_eq!(
        build_upgrade_command_argv("uv", "requests", "uv pip install --upgrade requests").unwrap(),
        vec!["uv", "pip", "install", "--upgrade", "requests"]
    );

    // 4. Yarn Classic NDJSON, text table, and Yarn Berry error resilience
    let yarn_ndjson = "{\"type\":\"info\",\"data\":\"Checking\"}\n{\"type\":\"table\",\"data\":{\"head\":[\"Package\",\"Current\",\"Wanted\",\"Latest\",\"Package Type\",\"URL\"],\"body\":[[\"@angular/cli\",\"18.0.0\",\"18.2.0\",\"19.0.1\",\"dependencies\",\"https://angular.dev\"]]}}\n";
    let yarn_parsed = parse_yarn_outdated(yarn_ndjson);
    assert_eq!(yarn_parsed.len(), 1);
    assert_eq!(yarn_parsed[0].manager, "yarn");
    assert_eq!(yarn_parsed[0].name, "@angular/cli");
    assert_eq!(yarn_parsed[0].latest_version, "19.0.1");
    assert_eq!(
        yarn_parsed[0].update_command,
        "yarn global upgrade @angular/cli"
    );
    assert_eq!(
        build_upgrade_command_argv("yarn", "@angular/cli", &yarn_parsed[0].update_command).unwrap(),
        vec!["yarn", "global", "upgrade", "@angular/cli"]
    );
    let yarn_berry_err =
        "Usage Error: The 'yarn global' commands have been removed in 2.x - consider using dlx\n";
    assert!(parse_yarn_outdated(yarn_berry_err).is_empty());

    // 5. Go binaries (`go version -m`) and `go install <pkg>@latest`
    let go_m = "/home/user/go/bin/go-licenses: go1.27.4\n\tpath\tgithub.com/google/go-licenses\n\tmod\tgithub.com/google/go-licenses\tv1.6.0\th1:abc=\n/home/user/go/bin/gopls: go1.27.4\n\tpath\tgolang.org/x/tools/gopls\n\tmod\tgolang.org/x/tools/gopls\tv0.16.1\th1:xyz=\n/home/user/go/bin/localtool: go1.27.4\n\tpath\texample.com/localtool\n\tmod\texample.com/localtool\t(devel)\n";
    let go_mods = parse_go_version_m(go_m);
    assert_eq!(
        go_mods,
        vec![
            GoBinaryModule {
                pkg_path: "github.com/google/go-licenses".into(),
                mod_path: "github.com/google/go-licenses".into(),
                current_version: "v1.6.0".into(),
            },
            GoBinaryModule {
                pkg_path: "golang.org/x/tools/gopls".into(),
                mod_path: "golang.org/x/tools/gopls".into(),
                current_version: "v0.16.1".into(),
            },
        ]
    );
    assert!(build_go_outdated_package(&go_mods[0], "v1.6.0").is_none());
    let go_out = build_go_outdated_package(&go_mods[1], "v0.17.0").unwrap();
    assert_eq!(go_out.manager, "go");
    assert_eq!(go_out.name, "golang.org/x/tools/gopls");
    assert_eq!(
        go_out.update_command,
        "go install golang.org/x/tools/gopls@latest"
    );
    assert_eq!(
        build_upgrade_command_argv("go", &go_out.name, &go_out.update_command).unwrap(),
        vec!["go", "install", "golang.org/x/tools/gopls@latest"]
    );

    // 6. Deno dry-run + npm + pnpm + safety checks
    let deno_out = parse_deno_upgrade_dry_run("Newer version available: 2.1.4 -> 2.2.0\n");
    assert_eq!(deno_out.len(), 1);
    assert_eq!(deno_out[0].manager, "deno");
    assert_eq!(
        build_upgrade_command_argv("deno", "deno", "deno upgrade").unwrap(),
        vec!["deno", "upgrade"]
    );
    assert!(build_upgrade_command_argv("deno", "other", "deno upgrade").is_none());

    assert_eq!(
        build_upgrade_command_argv("npm", "@scope/pkg", "npm install -g @scope/pkg@latest")
            .unwrap(),
        vec!["npm", "install", "-g", "@scope/pkg@latest"]
    );
    assert_eq!(
        build_upgrade_command_argv("pnpm", "turbo", "pnpm update -g turbo").unwrap(),
        vec!["pnpm", "update", "-g", "--latest", "turbo"]
    );

    // Path/flag injection rejection
    assert!(!validate_safe_package_name("/tmp/local-evil"));
    assert!(!validate_safe_package_name("-rf"));
    assert!(!validate_safe_package_name("foo;sh"));
    assert!(build_upgrade_command_argv("go", "/tmp/local-evil", "").is_none());

    // Policy pre-filter check: non-matching managers are excluded
    let cancel = CancellationToken::new();
    let profile = synthetic_profile(OsKind::Linux(LinuxDistro::Ubuntu));
    let filtered = collect_outdated_packages_filtered(
        &profile,
        &["nonexistent_mgr".to_string()],
        &[],
        &cancel,
    );
    assert!(filtered.checked_managers.is_empty());
    assert!(filtered.packages.is_empty());
}

#[test]
fn btrfs_and_snapper_audit_cross_platform_fixtures() {
    use broomie_analyzer::btrfs::{
        BtrfsBalanceStatus, collect_btrfs_hidden_space_insights_from_audit,
        parse_btrfs_balance_status, parse_btrfs_subvolume_list_output,
        parse_mountinfo_btrfs_mounts, parse_snapper_config, parse_snapper_list_output,
        probe_btrfs_volume_audit_from_roots, read_btrfs_metadata_allocation_at,
        read_snapper_configs_in, resolve_btrfs_sysfs_uuid_in,
    };
    use std::path::{Path, PathBuf};

    let tmp = tempfile::tempdir().expect("tempdir");
    let gib = 1024_u64 * 1024 * 1024;

    // 1. Mountinfo parsing (Arch/Omarchy subvol=@ layout + escaped spaces + nested non-btrfs mounts)
    let mountinfo = "\
24 1 0:22 / /proc rw,nosuid,nodev,noexec - proc proc rw\n\
31 2 0:28 /@ / rw,relatime - btrfs /dev/mapper/root rw,compress=zstd:3,ssd,subvol=/@\n\
32 31 0:28 /@home /home rw,relatime - btrfs /dev/mapper/root rw,subvol=/@home\n\
33 31 0:28 /@\\040snaps /mnt/my\\040pool rw,relatime - btrfs /dev/sda2 rw,subvol=/@\\040snaps\n\
40 31 0:34 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n\
41 31 259:1 / /boot rw,relatime - vfat /dev/nvme0n1p1 rw\n";

    let mounts = parse_mountinfo_btrfs_mounts(mountinfo);
    assert_eq!(mounts.len(), 3);
    assert_eq!(mounts[0].mount_point, PathBuf::from("/"));
    assert_eq!(mounts[0].subvol.as_deref(), Some("/@"));
    assert_eq!(mounts[1].mount_point, PathBuf::from("/home"));
    assert_eq!(mounts[2].mount_point, PathBuf::from("/mnt/my pool"));
    assert_eq!(mounts[2].subvol.as_deref(), Some("/@ snaps"));

    // Nested tmpfs & vfat mounts must NEVER falsely inherit parent Btrfs root audit!
    let sysfs = tmp.path().join("sys_fs_btrfs");
    let snapper_dir = tmp.path().join("etc_snapper_configs");
    assert!(
        probe_btrfs_volume_audit_from_roots(
            mountinfo,
            &sysfs,
            &snapper_dir,
            &[],
            Some(Path::new("/tmp/build")),
            &|_| None,
        )
        .is_none()
    );
    assert!(
        probe_btrfs_volume_audit_from_roots(
            mountinfo,
            &sysfs,
            &snapper_dir,
            &[],
            Some(Path::new("/boot/efi")),
            &|_| None,
        )
        .is_none()
    );

    // 2. Sysfs UUID resolution via canonicalized /dev/mapper/root -> dm-0 + metadata DUP bloat
    let uuid = "11111111-2222-3333-4444-555555555555";
    let uuid_dir = sysfs.join(uuid);
    std::fs::create_dir_all(uuid_dir.join("devices/dm-0")).expect("create device dir");
    std::fs::create_dir_all(uuid_dir.join("allocation/metadata/dup"))
        .expect("create metadata dup dir");
    std::fs::create_dir_all(uuid_dir.join("allocation/data")).expect("create data dir");

    let resolved =
        resolve_btrfs_sysfs_uuid_in(&sysfs, "/dev/mapper/root", Some(Path::new("/dev/dm-0")));
    assert_eq!(resolved.as_deref(), Some(uuid));

    let bytes_used = 18 * gib;
    let total_bytes = 28 * gib + 512 * 1024 * 1024;
    std::fs::write(
        uuid_dir.join("allocation/metadata/bytes_used"),
        format!("{bytes_used}\n"),
    )
    .unwrap();
    std::fs::write(
        uuid_dir.join("allocation/metadata/total_bytes"),
        format!("{total_bytes}\n"),
    )
    .unwrap();
    std::fs::write(
        uuid_dir.join("allocation/metadata/disk_used"),
        format!("{}\n", bytes_used * 2),
    )
    .unwrap();
    std::fs::write(
        uuid_dir.join("allocation/metadata/disk_total"),
        format!("{}\n", total_bytes * 2),
    )
    .unwrap();
    std::fs::write(
        uuid_dir.join("allocation/data/bytes_used"),
        format!("{}\n", 120 * gib),
    )
    .unwrap();
    std::fs::write(
        uuid_dir.join("allocation/data/total_bytes"),
        format!("{}\n", 140 * gib),
    )
    .unwrap();
    std::fs::write(uuid_dir.join("exclusive_operation"), "none\n").unwrap();

    let meta = read_btrfs_metadata_allocation_at(&uuid_dir, Path::new("/"), uuid)
        .expect("read metadata allocation");
    assert_eq!(meta.profile_label, "DUP");
    assert!(meta.is_dup);
    assert_eq!(meta.dup_multiplier, 2);
    assert_eq!(meta.sparse_bytes, total_bytes - bytes_used);
    assert_eq!(meta.physical_sparse_bytes, (total_bytes - bytes_used) * 2);
    assert!(meta.is_bloated());
    assert!(!meta.has_active_exclusive_operation());

    // Healthy allocation check (< 2 GiB slack / high occupancy)
    let healthy_uuid_dir = tmp.path().join("healthy_uuid");
    std::fs::create_dir_all(healthy_uuid_dir.join("allocation/metadata")).unwrap();
    std::fs::write(
        healthy_uuid_dir.join("allocation/metadata/bytes_used"),
        format!("{}\n", 9 * gib),
    )
    .unwrap();
    std::fs::write(
        healthy_uuid_dir.join("allocation/metadata/total_bytes"),
        format!("{}\n", 10 * gib),
    )
    .unwrap();
    std::fs::write(healthy_uuid_dir.join("exclusive_operation"), "balance\n").unwrap();
    let healthy = read_btrfs_metadata_allocation_at(&healthy_uuid_dir, Path::new("/"), "healthy")
        .expect("read healthy meta");
    assert_eq!(healthy.profile_label, "single");
    assert!(!healthy.is_dup);
    assert!(!healthy.is_bloated());
    assert!(healthy.has_active_exclusive_operation());

    // 3. Snapper configs + accessible snapshot dirs + full probe_btrfs_volume_audit_from_roots
    std::fs::create_dir_all(&snapper_dir).unwrap();
    std::fs::write(
        snapper_dir.join("root"),
        "SUBVOLUME=\"/\"\nFSTYPE=\"btrfs\"\nNUMBER_LIMIT=\"5\"\nTIMELINE_CREATE=\"yes\"\n",
    )
    .unwrap();
    std::fs::write(
        snapper_dir.join("home"),
        "SUBVOLUME=\"/home\"\nFSTYPE=\"btrfs\"\nTIMELINE_CREATE=\"no\"\n",
    )
    .unwrap();

    let cfgs = read_snapper_configs_in(&snapper_dir);
    assert_eq!(cfgs.len(), 2);
    assert!(cfgs.iter().any(|c| c.name == "root" && c.timeline_create));
    assert!(parse_snapper_config("root", "SUBVOLUME=\"/\"\n").is_some());

    let extra_snaps = tmp.path().join("mock_snapshots");
    std::fs::create_dir_all(extra_snaps.join("1")).unwrap();
    std::fs::create_dir_all(extra_snaps.join("2")).unwrap();
    std::fs::create_dir_all(extra_snaps.join("info.dir")).unwrap(); // non-numeric ignored

    let audit = probe_btrfs_volume_audit_from_roots(
        mountinfo,
        &sysfs,
        &snapper_dir,
        std::slice::from_ref(&extra_snaps),
        Some(Path::new("/home/user/workspace")),
        &|dev| {
            if dev == Path::new("/dev/mapper/root") {
                Some(PathBuf::from("/dev/dm-0"))
            } else {
                None
            }
        },
    )
    .expect("btrfs audit for /home");
    assert_eq!(audit.mounts.len(), 3);
    assert_eq!(audit.accessible_snapshot_count, Some(2));
    assert!(!audit.cli_hints.is_empty());
    let audit_meta = audit.metadata.as_ref().expect("metadata populated");
    assert_eq!(audit_meta.mount_point, PathBuf::from("/home"));

    let insights = collect_btrfs_hidden_space_insights_from_audit(&audit);
    assert_eq!(insights.len(), 1);
    assert_eq!(insights[0].id, "btrfs_metadata_bloat");
    assert_eq!(insights[0].size_bytes, audit_meta.physical_sparse_bytes);
    assert!(
        insights[0]
            .hint
            .contains("btrfs balance start -musage=50 /home")
    );
    assert!(insights[0].hint.contains("DUP"));

    // 4. Snapper list, btrfs subvolume list, and balance status parsers
    let snapper_out = "\
 # | Type   | Pre # | Date                     | User | Cleanup | Description   | Userdata\n\
---+--------+-------+--------------------------+------+---------+---------------+---------\n\
0  | single |       |                          | root |         | current       |\n\
42*| pre    |       | Mon 01 Dec 2026 10:00:00 | root | number  | pacman -Syu   |\n\
43 | post   |    42 | Mon 01 Dec 2026 10:01:00 | root | number  |               |\n";
    let parsed_snaps = parse_snapper_list_output(snapper_out);
    assert_eq!(parsed_snaps.len(), 2);
    assert_eq!(parsed_snaps[0].id, 42);
    assert_eq!(parsed_snaps[0].snap_type, "pre");
    assert_eq!(parsed_snaps[0].description.as_deref(), Some("pacman -Syu"));

    let subvol_out = "\
ID 256 gen 10 top level 5 path @\n\
ID 257 gen 4500 cgen 400 top level 256 path @/.snapshots/42/snapshot\n";
    let parsed_subvols = parse_btrfs_subvolume_list_output(subvol_out);
    assert_eq!(parsed_subvols.len(), 2);
    assert_eq!(parsed_subvols[1].id, 257);
    assert_eq!(parsed_subvols[1].top_level, 256);
    assert_eq!(parsed_subvols[1].path, "@/.snapshots/42/snapshot");

    assert_eq!(
        parse_btrfs_balance_status("No balance found on '/'\n", "", Some(0)),
        BtrfsBalanceStatus::Idle
    );
    assert!(matches!(
        parse_btrfs_balance_status(
            "Balance on '/' is running\n1 out of about 28 chunks\n",
            "",
            Some(1)
        ),
        BtrfsBalanceStatus::Running { .. }
    ));
    assert!(matches!(
        parse_btrfs_balance_status("Balance on '/' is paused\n", "", Some(1)),
        BtrfsBalanceStatus::Paused { .. }
    ));
    assert_eq!(
        parse_btrfs_balance_status(
            "",
            "ERROR: balance status on '/' failed: Operation not permitted\n",
            Some(2)
        ),
        BtrfsBalanceStatus::PermissionDenied
    );
}

#[test]
fn btrfs_multi_uuid_mounts_and_resize_slack_probe() {
    use broomie_analyzer::btrfs::{
        collect_writable_btrfs_uuid_mounts_from_roots, probe_btrfs_resize_slack_from_roots,
    };
    use std::path::{Path, PathBuf};

    let tmp = tempfile::tempdir().expect("tempdir");
    let sysfs = tmp.path().join("sys_fs_btrfs");
    let sys_block = tmp.path().join("sys_class_block");
    let gib = 1024_u64 * 1024 * 1024;
    let uuid_root = "aaaaaaaa-1111-2222-3333-444444444444";
    let uuid_data = "bbbbbbbb-1111-2222-3333-555555555555";
    let uuid_pool = "cccccccc-1111-2222-3333-666666666666";

    // UUID A: / and /home (dedup -> / chosen), plus a VFS read-only snapshot bind mount (ignored)
    std::fs::create_dir_all(sysfs.join(uuid_root).join("devices/nvme0n1p2")).expect("dev A");
    std::fs::create_dir_all(sysfs.join(uuid_root).join("allocation/metadata/dup")).expect("meta A");
    std::fs::write(
        sysfs.join(uuid_root).join("allocation/metadata/bytes_used"),
        (12 * gib).to_string(),
    )
    .expect("used A");
    std::fs::write(
        sysfs
            .join(uuid_root)
            .join("allocation/metadata/total_bytes"),
        (20 * gib).to_string(),
    )
    .expect("total A");
    std::fs::write(sysfs.join(uuid_root).join("exclusive_operation"), "none\n").expect("excl A");
    std::fs::create_dir_all(sys_block.join("nvme0n1p2")).expect("block A");
    // 100 GiB in 512B sectors
    std::fs::write(
        sys_block.join("nvme0n1p2/size"),
        ((100 * gib) / 512).to_string(),
    )
    .expect("size A");

    // UUID B: /mnt/data mounted rw on /dev/sda1 (plus shorter /var/ro mounted ro via VFS flags)
    std::fs::create_dir_all(sysfs.join(uuid_data).join("devices/sda1")).expect("dev B");
    std::fs::create_dir_all(sys_block.join("sda1")).expect("block B");
    // 250 GiB in 512B sectors
    std::fs::write(sys_block.join("sda1/size"), ((250 * gib) / 512).to_string()).expect("size B");

    // UUID C: multi-device /mnt/pool (dm-0 + dm-1)
    std::fs::create_dir_all(sysfs.join(uuid_pool).join("devices/dm-0")).expect("dev C0");
    std::fs::create_dir_all(sysfs.join(uuid_pool).join("devices/dm-1")).expect("dev C1");
    std::fs::create_dir_all(sys_block.join("dm-0")).expect("block C0");
    std::fs::create_dir_all(sys_block.join("dm-1")).expect("block C1");
    std::fs::write(sys_block.join("dm-0/size"), ((200 * gib) / 512).to_string()).expect("size C0");
    std::fs::write(sys_block.join("dm-1/size"), ((200 * gib) / 512).to_string()).expect("size C1");

    let mountinfo = "\
31 2 0:28 /@ / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw,ssd,subvol=/@\n\
32 31 0:28 /@home /home rw,relatime shared:2 - btrfs /dev/nvme0n1p2 rw,ssd,subvol=/@home\n\
33 31 0:28 /@snaps /.snapshots ro,relatime shared:3 - btrfs /dev/nvme0n1p2 rw,subvol=/@snaps\n\
40 31 8:1 / /mnt/data rw,relatime - btrfs /dev/sda1 rw,space_cache=v2\n\
41 31 8:1 /sub /var/ro ro,relatime - btrfs /dev/sda1 rw,subvol=/sub\n\
50 31 0:45 / /mnt/pool rw,relatime - btrfs /dev/dm-0 rw,space_cache=v2\n\
60 31 0:50 / /ext ext4 rw,relatime - ext4 /dev/sdb1 rw\n";

    let uuid_mounts = collect_writable_btrfs_uuid_mounts_from_roots(mountinfo, &sysfs, &|_| None);
    assert_eq!(uuid_mounts.len(), 3);
    assert_eq!(uuid_mounts[0].uuid.as_deref(), Some(uuid_root));
    assert_eq!(uuid_mounts[0].primary_mount.mount_point, PathBuf::from("/"));
    assert_eq!(
        uuid_mounts[0].mount_points,
        vec![PathBuf::from("/"), PathBuf::from("/home")]
    );
    assert!(uuid_mounts[0].metadata.is_some());

    // Read-only VFS mount `/var/ro` is excluded even though superblock options said `rw`
    assert_eq!(uuid_mounts[1].uuid.as_deref(), Some(uuid_data));
    assert_eq!(
        uuid_mounts[1].primary_mount.mount_point,
        PathBuf::from("/mnt/data")
    );
    assert_eq!(uuid_mounts[2].uuid.as_deref(), Some(uuid_pool));
    assert_eq!(
        uuid_mounts[2].primary_mount.mount_point,
        PathBuf::from("/mnt/pool")
    );

    // Resize slack: single device 100 GiB block vs 80 GiB fs -> 20 GiB slack
    let slack_a = probe_btrfs_resize_slack_from_roots(
        &sysfs,
        &sys_block,
        uuid_root,
        Path::new("/"),
        Some(80 * gib),
    )
    .expect("slack A");
    assert_eq!(slack_a.device_count, 1);
    assert_eq!(slack_a.block_device_bytes, 100 * gib);
    assert_eq!(slack_a.fs_device_bytes, Some(80 * gib));
    assert_eq!(slack_a.slack_bytes(), 20 * gib);

    // Multi-device pool: sums 200 GiB + 200 GiB = 400 GiB, device_count == 2
    let slack_pool = probe_btrfs_resize_slack_from_roots(
        &sysfs,
        &sys_block,
        uuid_pool,
        Path::new("/mnt/pool"),
        Some(350 * gib),
    )
    .expect("slack pool");
    assert_eq!(slack_pool.device_count, 2);
    assert_eq!(slack_pool.device_names, vec!["dm-0", "dm-1"]);
    assert_eq!(slack_pool.block_device_bytes, 400 * gib);
    assert_eq!(slack_pool.slack_bytes(), 50 * gib);

    // Missing block size returns None rather than misreporting 0
    assert!(
        probe_btrfs_resize_slack_from_roots(
            &sysfs,
            tmp.path(),
            uuid_root,
            Path::new("/"),
            Some(80 * gib),
        )
        .is_none()
    );
}
