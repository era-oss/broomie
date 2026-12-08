use std::collections::BTreeSet;
use std::f64::consts::PI;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use broomie_analyzer::{
    BkTree, DedupeAction, DiskSizeBasis, DiskTreeNode, MAX_BLOCK_UNCOMPRESSED_BYTES,
    MAX_NCDU_DEPTH, MAX_NCDU_NODES, MediaDiffBadge, MediaDuplicateGroup, MediaItem, MediaKind,
    NodeProvenanceFlags, OutOfCoreSnapshotReader, SmartSelectStrategy,
    build_disk_tree_from_extended_mft_slice, classify_special_linux_path_owner,
    compute_acoustic_fingerprint_from_pcm, compute_firmlink_twin_set, compute_media_diff_badges,
    compute_squarified_treemap_v3, compute_sunburst_arcs, decode_media_thumbnail,
    deduplicate_group_zero_loss, dynamic_treemap_tile_cap, export_ncdu_binary, fft_radix2_in_place,
    find_media_duplicates, hamming_distance, import_ncdu_binary, import_ncdu_json,
    inspect_windows_dacl_bytes, is_sparse_file_entry, parse_apk_files_map,
    parse_btrfs_qgroup_show_output, parse_compsize_output, parse_flatpak_owner_from_path,
    parse_nix_owner_from_path, parse_snap_owner_from_path, parse_windows_appx_json,
    parse_xbps_files_map, parse_zypper_rpm_map, plan_extent_dedupe_chunks, probe_btrfs_compsize,
    probe_btrfs_qgroups, read_jpeg_sof_dimensions, reconcile_volume_space, scan_disk_tree_full,
    select_media_similars,
};
use broomie_platform::zstd_frame::{compress_zstd_frame, decompress_zstd_frame};
use broomie_platform::{firmlink_twin_exclusions, normalize_usrmerge_path, parse_apfs_firmlinks};
use chrono::{TimeZone, Utc};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

// ===========================================================================
// 1. 100% Hidden Space Reconciler (APFS / NTFS / Btrfs) + [Sparse] Detection
// ===========================================================================

#[test]
fn hidden_space_reconciler_100_percent_across_apfs_ntfs_btrfs_and_sparse() {
    // APFS fixture: 200 GiB volume used = 150 GiB scanned + 22 GiB snapshots + 18 GiB purgeable
    // + 8 GiB sibling volumes + 2 GiB unreadable/permission denied => 100% reconciled.
    let apfs = reconcile_volume_space(
        200 * GIB,
        150 * GIB,
        172 * GIB, // sparse/clones/cloud placeholder apparent delta (+22 GiB)
        22 * GIB,
        18 * GIB,
        8 * GIB,
        14,
        2 * GIB,
        6 * GIB,
    );
    assert!((apfs.reconciled_percent - 100.0).abs() < 1e-4);
    assert_eq!(apfs.unexplained_residual_bytes, 0);
    assert!(apfs.has_significant_discrepancy);
    assert_eq!(apfs.sparse_clone_hardlink_delta_bytes, i128::from(22 * GIB));

    // NTFS fixture: 120 GiB used = 104 GiB scanned + 12 GiB VSS snapshots + 4 GiB System Volume Information
    // Discrepancy = 16 GiB > 12 GiB (10%) and > 1 GiB => flagged.
    let ntfs = reconcile_volume_space(
        120 * GIB,
        104 * GIB,
        128 * GIB,
        12 * GIB,
        0,
        0,
        3,
        4 * GIB,
        20 * GIB,
    );
    assert!((ntfs.reconciled_percent - 100.0).abs() < 1e-4);
    assert_eq!(ntfs.unexplained_residual_bytes, 0);
    assert!(ntfs.has_significant_discrepancy);

    // Btrfs fixture: 80 GiB used = 60 GiB scanned + 20 GiB Snapper snapshots => 100% reconciled.
    let btrfs = reconcile_volume_space(80 * GIB, 60 * GIB, 75 * GIB, 20 * GIB, 0, 0, 0, 0, 0);
    assert!((btrfs.reconciled_percent - 100.0).abs() < 1e-4);
    assert_eq!(btrfs.unexplained_residual_bytes, 0);
    assert!(btrfs.has_significant_discrepancy);

    // Small gap (< 10% or <= 1 GiB) must NOT raise has_significant_discrepancy.
    let minor = reconcile_volume_space(100 * GIB, 96 * GIB, 96 * GIB, 4 * GIB, 0, 0, 0, 0, 0);
    assert!((minor.reconciled_percent - 100.0).abs() < 1e-4);
    assert!(!minor.has_significant_discrepancy);

    // Sparse detection: apparent > physical * 1.5
    assert!(is_sparse_file_entry("vm.vhdx", false, false, 4096, 8192));
    assert!(is_sparse_file_entry(
        "data.img",
        false,
        false,
        0,
        1024 * 1024
    ));
    assert!(!is_sparse_file_entry(
        "cloud.bin",
        false,
        true,
        0,
        1024 * 1024
    ));
    assert!(!is_sparse_file_entry(
        "normal.txt",
        false,
        false,
        4096,
        5000
    ));

    let tmp = tempdir().unwrap();
    let sparse_path = tmp.path().join("disk.qcow2");
    let f = std::fs::File::create(&sparse_path).unwrap();
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

        let mut bytes_returned = 0u32;
        // SAFETY: `f` is an open writable file handle and `FSCTL_SET_SPARSE` takes null buffers.
        let ok = unsafe {
            DeviceIoControl(
                f.as_raw_handle() as _,
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            ok,
            0,
            "FSCTL_SET_SPARSE failed: {}",
            std::io::Error::last_os_error()
        );
    }
    f.set_len(2 * MIB).unwrap();
    let regular_path = tmp.path().join("readme.md");
    std::fs::write(&regular_path, b"hello broomie").unwrap();

    let cancel = CancellationToken::new();
    let (tree, extras) = scan_disk_tree_full(tmp.path(), None, &cancel, None).unwrap();
    assert_eq!(tree.file_count, 2);
    assert!(
        extras
            .provenance_by_path
            .get(&sparse_path)
            .is_some_and(|flags| flags.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
    assert!(
        !extras
            .provenance_by_path
            .get(&regular_path)
            .is_some_and(|flags| flags.contains(NodeProvenanceFlags::SPARSE_FILE))
    );

    // Sunburst, Treemap 3.0, Flat+Ext, Age×MIME over the scanned tree with Allocated vs Apparent.
    let cap = dynamic_treemap_tile_cap(1280.0, 720.0);
    assert!((12..=120).contains(&cap));
    let tm_app = compute_squarified_treemap_v3(&tree, 800.0, 600.0, DiskSizeBasis::Apparent, None);
    assert!(!tm_app.is_empty());
    let arcs = compute_sunburst_arcs(&tree, DiskSizeBasis::Apparent, 4, 1.5);
    assert!(!arcs.is_empty());
}

// ===========================================================================
// 2. /usr/share/firmlinks Parsing & Twin Exclusion
// ===========================================================================

#[test]
fn apfs_firmlinks_parsing_and_twin_exclusions() {
    let raw = "\
# APFS firmlinks table
\n\
Applications\tApplications\n\
/Users\tUsers\n\
usr/local\tusr/local\n\
Library/Preferences\n\
";
    let parsed = parse_apfs_firmlinks(raw);
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].mount_relative, PathBuf::from("Applications"));
    assert_eq!(parsed[0].data_relative, PathBuf::from("Applications"));
    assert_eq!(parsed[1].mount_relative, PathBuf::from("Users"));
    assert_eq!(parsed[2].mount_relative, PathBuf::from("usr/local"));
    assert_eq!(
        parsed[3].mount_relative,
        PathBuf::from("Library/Preferences")
    );
    assert_eq!(
        parsed[3].data_relative,
        PathBuf::from("Library/Preferences")
    );

    // Scanning `/` excludes all `/System/Volumes/Data/<data_rel>` twins.
    let root_excl = firmlink_twin_exclusions(Path::new("/"), &parsed);
    assert_eq!(root_excl.len(), 4);
    assert!(root_excl.contains(&PathBuf::from("/System/Volumes/Data/Users")));
    assert!(root_excl.contains(&PathBuf::from("/System/Volumes/Data/usr/local")));

    // Scanning `/Users` directly does NOT include `/System`, so zero exclusions.
    assert!(firmlink_twin_exclusions(Path::new("/Users"), &parsed).is_empty());

    // Scanning `/System` excludes `/System/Volumes/Data/...` only when firmlink itself is under root,
    // so `/Users` is NOT excluded when scanning `/System` alone (following macdiskmap rule).
    assert!(firmlink_twin_exclusions(Path::new("/System"), &parsed).is_empty());

    let twin_set = compute_firmlink_twin_set(Path::new("/"), raw);
    assert!(twin_set.contains(Path::new("/System/Volumes/Data/Applications")));
    assert!(twin_set.contains(Path::new("/System/Volumes/Data/Users")));
}

// ===========================================================================
// 3. Windows $MFT Synthetic Binary Image Tests
// ===========================================================================

const MFT_ATTR_STD_INFO: u32 = 0x10;
const MFT_ATTR_ATTR_LIST: u32 = 0x20;
const MFT_ATTR_FILE_NAME: u32 = 0x30;
const MFT_ATTR_DATA: u32 = 0x80;
const MFT_ATTR_END: u32 = 0xFFFF_FFFF;
const WIN_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

fn build_synthetic_mft_record(
    frn: u32,
    base_frn: u64,
    flags: u16,
    usn: [u8; 2],
    attrs: &[Vec<u8>],
) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&0x30u16.to_le_bytes()); // UpdateSequenceOffset
    rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // UpdateSequenceSize (USN + 2 sectors)
    rec[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes()); // FirstAttributeOffset
    rec[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    rec[0x20..0x28].copy_from_slice(&base_frn.to_le_bytes());
    rec[0x2C..0x30].copy_from_slice(&frn.to_le_bytes());

    let mut pos = 0x38usize;
    for attr in attrs {
        rec[pos..pos + attr.len()].copy_from_slice(attr);
        pos += attr.len();
    }
    rec[pos..pos + 4].copy_from_slice(&MFT_ATTR_END.to_le_bytes());

    // Apply NTFS multi-sector fixup array.
    let s0 = [rec[510], rec[511]];
    let s1 = [rec[1022], rec[1023]];
    rec[0x30..0x32].copy_from_slice(&usn);
    rec[0x32..0x34].copy_from_slice(&s0);
    rec[0x34..0x36].copy_from_slice(&s1);
    rec[510..512].copy_from_slice(&usn);
    rec[1022..1024].copy_from_slice(&usn);
    rec
}

fn mft_std_info(file_attrs: u32) -> Vec<u8> {
    let len = 24 + 48;
    let mut attr = vec![0u8; len];
    attr[0..4].copy_from_slice(&MFT_ATTR_STD_INFO.to_le_bytes());
    attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    attr[16..20].copy_from_slice(&48u32.to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    attr[24 + 0x20..24 + 0x24].copy_from_slice(&file_attrs.to_le_bytes());
    attr
}

fn mft_attr_list(entries: &[(u32, u64)]) -> Vec<u8> {
    let content_len = entries.len() * 32;
    let total_len = 24 + content_len;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&MFT_ATTR_ATTR_LIST.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[16..20].copy_from_slice(&(content_len as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    for (i, &(atype, target_frn)) in entries.iter().enumerate() {
        let off = 24 + i * 32;
        attr[off..off + 4].copy_from_slice(&atype.to_le_bytes());
        attr[off + 4..off + 6].copy_from_slice(&32u16.to_le_bytes());
        attr[off + 16..off + 24].copy_from_slice(&target_frn.to_le_bytes());
    }
    attr
}

fn mft_filename(parent_frn: u64, namespace: u8, name: &str, file_attrs: u32) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let content_len = 66 + utf16.len() * 2;
    let total_len = (24 + content_len + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&MFT_ATTR_FILE_NAME.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[16..20].copy_from_slice(&(content_len as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    attr[24..32].copy_from_slice(&parent_frn.to_le_bytes());
    attr[24 + 0x38..24 + 0x3C].copy_from_slice(&file_attrs.to_le_bytes());
    attr[24 + 64] = utf16.len() as u8;
    attr[24 + 65] = namespace;
    for (i, ch) in utf16.iter().enumerate() {
        let off = 24 + 66 + i * 2;
        attr[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }
    attr
}

fn mft_nonres_data(starting_vcn: u64, alloc: u64, real: u64, runlist: &[u8]) -> Vec<u8> {
    let run_off = 0x40usize;
    let total_len = (run_off + runlist.len() + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&MFT_ATTR_DATA.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 1; // Non-resident
    attr[0x10..0x18].copy_from_slice(&starting_vcn.to_le_bytes());
    attr[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
    attr[0x28..0x30].copy_from_slice(&alloc.to_le_bytes());
    attr[0x30..0x38].copy_from_slice(&real.to_le_bytes());
    attr[run_off..run_off + runlist.len()].copy_from_slice(runlist);
    attr
}

#[test]
fn synthetic_ntfs_mft_subdir_attr_list_sparse_and_cloud_filter() {
    let r5 = build_synthetic_mft_record(5, 0, 3, [1, 0], &[mft_filename(5, 3, ".", 0)]);
    let r10 = build_synthetic_mft_record(10, 0, 3, [2, 0], &[mft_filename(5, 1, "Users", 0)]);
    let r11 = build_synthetic_mft_record(11, 0, 3, [3, 0], &[mft_filename(10, 1, "Dev", 0)]);

    // Sparse VCN=0 run (8 clusters sparse = 0 physical) + 3 real clusters (12,288 physical)
    // + extension record FRN 13 via $ATTRIBUTE_LIST adding 2 real clusters (8,192 physical).
    let r12 = build_synthetic_mft_record(
        12,
        0,
        1,
        [4, 0],
        &[
            mft_std_info(0),
            mft_attr_list(&[(MFT_ATTR_DATA, 13)]),
            mft_filename(11, 1, "wsl.vhdx", 0),
            mft_nonres_data(0, 45_056, 131_072, &[0x01, 0x08, 0x11, 0x03, 0x40, 0x00]),
        ],
    );
    let r13 = build_synthetic_mft_record(
        13,
        12,
        1,
        [5, 0],
        &[mft_nonres_data(11, 8_192, 0, &[0x11, 0x02, 0x70, 0x00])],
    );
    // Cloud Filter placeholder (0 physical bytes, 64 KiB apparent)
    let r14 = build_synthetic_mft_record(
        14,
        0,
        1,
        [6, 0],
        &[
            mft_std_info(WIN_ATTR_RECALL_ON_DATA_ACCESS),
            mft_filename(11, 1, "onedrive.tar.zst", 0),
            mft_nonres_data(0, 65_536, 65_536, &[0x11, 0x10, 0x20, 0x00]),
        ],
    );

    let mut raw_mft = Vec::new();
    for rec in [&r5, &r10, &r11, &r12, &r13, &r14] {
        raw_mft.extend_from_slice(rec);
    }

    let (tree, extras) = build_disk_tree_from_extended_mft_slice(
        &raw_mft,
        1024,
        4096,
        Path::new(r"C:\Users\Dev"),
        None,
    )
    .expect("resolve subdirectory FRN C:\\Users\\Dev");

    assert_eq!(tree.name, "Dev");
    assert_eq!(tree.file_count, 2);
    // (3 + 2) * 4096 = 20,480 physical bytes; cloud placeholder contributes 0 physical bytes.
    assert_eq!(tree.size_bytes, 20_480);
    assert_eq!(tree.apparent_bytes, 131_072 + 65_536);
    assert_eq!(extras.cloud_stats.placeholder_files, 1);
    assert_eq!(extras.cloud_stats.placeholder_apparent_bytes, 65_536);
    assert!(
        extras
            .provenance_by_path
            .get(&Path::new(r"C:\Users\Dev").join("wsl.vhdx"))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
}

// ===========================================================================
// 4. FIDEDUPERANGE Chunk Planner & Btrfs compsize / qgroup Parsers
// ===========================================================================

#[test]
fn fideduperange_chunk_planner_and_btrfs_compsize_qgroup() {
    assert!(plan_extent_dedupe_chunks(0, 4096).is_empty());

    // 35 MiB splits into 16 MiB + 16 MiB + 3 MiB on 4096-byte page alignment.
    let len = 35 * MIB;
    let chunks = plan_extent_dedupe_chunks(len, 4096);
    assert_eq!(
        chunks,
        vec![(0, 16 * MIB), (16 * MIB, 16 * MIB), (32 * MIB, 3 * MIB)]
    );
    for (off, chunk_len) in &chunks {
        assert_eq!(off % 4096, 0);
        if off + chunk_len < len {
            assert_eq!(chunk_len % 4096, 0);
        }
    }

    // Safe unprivileged/non-btrfs probe behavior on regular files.
    let tmp = tempdir().unwrap();
    let keep = tmp.path().join("keep.bin");
    let dup = tmp.path().join("dup.bin");
    let payload = vec![0xA5u8; 8192];
    std::fs::write(&keep, &payload).unwrap();
    std::fs::write(&dup, &payload).unwrap();

    let dry = deduplicate_group_zero_loss(
        &keep,
        std::slice::from_ref(&dup),
        DedupeAction::ExtentDedupe,
        true,
    );
    assert_eq!(dry.results.len(), 1);
    assert_eq!(dry.results[0].action, DedupeAction::ExtentDedupe);
    assert!(dry.results[0].dry_run);
    // Either passes dry-run preconditions (if host tmpdir is Btrfs/XFS) or skips unsupported cleanly.
    assert!(dry.results[0].succeeded || dry.results[0].skipped_unsupported);

    let live = deduplicate_group_zero_loss(
        &keep,
        std::slice::from_ref(&dup),
        DedupeAction::ExtentDedupe,
        false,
    );
    assert_eq!(live.failed_count, 0);
    assert_eq!(std::fs::read(&dup).unwrap(), payload);

    // Btrfs compsize parser & safe non-btrfs probe.
    let compsize_raw = "\
Processed 42 files, 128 regular extents (128 refs), 10 inline.
Type       Perc     Disk Usage   Uncompressed Referenced
TOTAL       50%      512M         1.0G         1.0G
none       100%      128M         128M         128M
zstd        43%      384M         896M         896M
";
    let report = parse_compsize_output(Path::new("/mnt/btrfs"), compsize_raw).expect("compsize");
    assert_eq!(report.codec_breakdown.len(), 2);
    assert_eq!(report.codec_breakdown[1].codec, "zstd");
    assert!((report.compression_ratio - 0.50).abs() < 0.01);
    // Safe on nonexistent path: returns None without panicking.
    assert!(probe_btrfs_compsize(Path::new("/nonexistent_broomie_btrfs_probe")).is_none());

    // Btrfs qgroup parser & safe non-btrfs probe.
    let qgroup_raw = "\
Qgroupid    Referenced    Exclusive   Max referenced  Max exclusive  Parent  Path
--------    ----------    ---------   --------------  -------------  ------  ----
0/5         16384         16384       none            none           ---     <toplevel>
0/256       2147483648    536870912   10737418240     none           1/0     @home
";
    let qgroups = parse_btrfs_qgroup_show_output(qgroup_raw);
    assert_eq!(qgroups.len(), 2);
    assert_eq!(qgroups[1].qgroupid, "0/256");
    assert_eq!(qgroups[1].rfer_bytes, 2 * GIB);
    assert_eq!(qgroups[1].excl_bytes, 512 * MIB);
    assert_eq!(qgroups[1].max_rfer_bytes, Some(10 * GIB));
    assert_eq!(qgroups[1].max_excl_bytes, None);
    assert_eq!(qgroups[1].subvolume_path.as_deref(), Some("@home"));
    assert!(probe_btrfs_qgroups(Path::new("/nonexistent_broomie_btrfs_probe")).is_empty());
}

// ===========================================================================
// 5. Media Dupes 2.0: BK-Tree Equivalence, Zero Auto-Select, JPEG 1/8, FFT
// ===========================================================================

#[test]
fn media_dupes_2_bktree_equivalence_zero_autoselect_jpeg_thumb_and_fft_acoustic() {
    // 1. BK-Tree 100% equivalence against O(N^2) brute force across d > 3 (4, 6, 8).
    let mut hashes = Vec::with_capacity(200);
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for i in 0..200usize {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let h = if i % 5 == 0 {
            0xAAAA_5555_AAAA_5555u64 ^ ((i as u64) & 0x0F)
        } else {
            seed
        };
        hashes.push(h);
    }

    let mut bkt = BkTree::new();
    for (idx, &h) in hashes.iter().enumerate() {
        bkt.insert(h, idx);
    }
    for max_d in [4u32, 6, 8] {
        for (q_idx, &qh) in hashes.iter().enumerate() {
            let mut got: BTreeSet<usize> = bkt.query_within(qh, max_d).into_iter().collect();
            let mut expected: BTreeSet<usize> = hashes
                .iter()
                .enumerate()
                .filter(|&(_, &cand)| hamming_distance(qh, cand) <= max_d)
                .map(|(idx, _)| idx)
                .collect();
            assert_eq!(
                got, expected,
                "BkTree mismatch at query={q_idx}, max_d={max_d}"
            );
            got.clear();
            expected.clear();
        }
    }

    // 2. End-to-end find_media_duplicates with d=5 + JPEG 1/8 thumbnail decode.
    let tmp = tempdir().unwrap();
    let mut img = image::RgbImage::new(320, 240);
    for y in 0..240u32 {
        for x in 0..320u32 {
            img.put_pixel(
                x,
                y,
                image::Rgb([((x * 255) / 320) as u8, ((y * 255) / 240) as u8, 90]),
            );
        }
    }
    let img_a = tmp.path().join("orig.jpg");
    let img_b = tmp.path().join("copy.jpg");
    image::DynamicImage::ImageRgb8(img.clone())
        .save_with_format(&img_a, image::ImageFormat::Jpeg)
        .unwrap();
    let smaller = image::DynamicImage::ImageRgb8(img).resize_exact(
        160,
        120,
        image::imageops::FilterType::Triangle,
    );
    smaller
        .save_with_format(&img_b, image::ImageFormat::Jpeg)
        .unwrap();

    let raw_jpg = std::fs::read(&img_a).unwrap();
    assert_eq!(read_jpeg_sof_dimensions(&raw_jpg), Some((320, 240)));
    let thumb_png = decode_media_thumbnail(&img_a, 40).expect("JPEG 1/8 thumbnail");
    assert!(thumb_png.starts_with(b"\x89PNG\r\n\x1a\n"));
    let thumb_img = image::load_from_memory(&thumb_png).unwrap();
    assert!(thumb_img.width() <= 40 && thumb_img.height() <= 40);

    let cancel = CancellationToken::new();
    let rep = find_media_duplicates(tmp.path(), 5, false, None, &cancel).unwrap();
    assert_eq!(rep.groups.len(), 1);
    assert_eq!(
        rep.groups[0]
            .items
            .iter()
            .filter(|i| i.is_recommended_keep)
            .count(),
        1
    );

    // Zero auto-select: Smart Select only returns paths when explicitly invoked.
    let dt_early = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
    let dt_late = Utc.with_ymd_and_hms(2025, 1, 1, 10, 0, 0).unwrap();
    let keep = MediaItem {
        path: PathBuf::from("/Photos/keep.dng"),
        kind: MediaKind::Image,
        size_bytes: 8_000_000,
        width: Some(4000),
        height: Some(3000),
        bitrate: None,
        duration_ms: None,
        is_lossless: true,
        dhash: Some(1),
        audio_key: None,
        exif_taken_at: Some(dt_early),
        acoustic_fp: None,
        is_recommended_keep: true,
    };
    let copy = MediaItem {
        path: PathBuf::from("/Downloads/copy.jpg"),
        kind: MediaKind::Image,
        size_bytes: 1_000_000,
        width: Some(1000),
        height: Some(1000),
        bitrate: None,
        duration_ms: None,
        is_lossless: false,
        dhash: Some(2),
        audio_key: None,
        exif_taken_at: Some(dt_late),
        acoustic_fp: None,
        is_recommended_keep: false,
    };
    let badges = compute_media_diff_badges(&keep, &copy);
    assert!(
        badges
            .iter()
            .any(|b| matches!(b, MediaDiffBadge::RawOrLossless { .. }))
    );
    assert!(
        badges
            .iter()
            .any(|b| matches!(b, MediaDiffBadge::EarlierExif { .. }))
    );
    assert!(
        badges
            .iter()
            .any(|b| matches!(b, MediaDiffBadge::HigherResolution { .. }))
    );

    let picked = select_media_similars(
        &[MediaDuplicateGroup {
            group_key: "g".to_string(),
            kind: MediaKind::Image,
            max_hamming_distance: 5,
            wasted_bytes: 1_000_000,
            items: vec![keep.clone(), copy.clone()],
        }],
        SmartSelectStrategy::PathPriority,
        None,
    );
    assert_eq!(picked, vec![PathBuf::from("/Downloads/copy.jpg")]);

    // 3. Pure-Rust radix-2 FFT + acoustic fingerprint.
    let n = 512usize;
    let mut buf: Vec<(f64, f64)> = (0..n)
        .map(|i| ((2.0 * PI * 440.0 * (i as f64) / 8192.0).sin(), 0.0))
        .collect();
    fft_radix2_in_place(&mut buf);
    let peak = (1..n / 2)
        .max_by(|&a, &b| {
            let ma = buf[a].0 * buf[a].0 + buf[a].1 * buf[a].1;
            let mb = buf[b].0 * buf[b].0 + buf[b].1 * buf[b].1;
            ma.total_cmp(&mb)
        })
        .unwrap();
    assert!((26..=29).contains(&peak));

    let sr = 8000u32;
    let len = sr as usize * 2;
    let mk_pcm = |freq: f32, shift: usize| -> Vec<f32> {
        (0..len)
            .map(|i| {
                let t = i as f32 / sr as f32;
                let env = [0.2f32, 0.9, 0.35, 0.85][((i * 29) / len + shift) % 4];
                (2.0 * std::f32::consts::PI * freq * t).sin() * env
            })
            .collect()
    };
    let fp1 = compute_acoustic_fingerprint_from_pcm(&mk_pcm(261.6, 0), sr).unwrap();
    let fp2 = compute_acoustic_fingerprint_from_pcm(&mk_pcm(659.2, 2), sr).unwrap();
    assert!(hamming_distance(fp1, fp2) > 8);
}

// ===========================================================================
// 6. Pure-Rust Zstd Multi-Block Frames & ncdu 2.6+ OutOfCoreSnapshotReader Bounds
// ===========================================================================

#[test]
fn zstd_multiblock_ncdu2_out_of_core_roundtrip_and_safety_bounds() {
    // > 256 KiB payload forces multiple 128 KiB Zstd blocks (repetitive + pseudo-random).
    let mut payload = Vec::with_capacity(320 * 1024);
    for i in 0..(320 * 1024usize) {
        if i % 3 == 0 {
            payload.push(b'A');
        } else {
            payload.push(((i.wrapping_mul(31) ^ (i >> 5)) & 0xFF) as u8);
        }
    }
    let compressed = compress_zstd_frame(&payload);
    assert_eq!(&compressed[0..4], &0xFD2F_B528u32.to_le_bytes());
    let decoded = decompress_zstd_frame(&compressed, payload.len() + 1024).unwrap();
    assert_eq!(decoded, payload);

    // Output-cap & truncated-frame rejection.
    assert!(decompress_zstd_frame(&compressed, 1024).is_err());
    assert!(decompress_zstd_frame(&[0x28, 0xB5, 0x2F, 0xFD], 1024).is_err());

    // Optional `/usr/bin/zstd` interop check when installed on the host.
    let zstd_bin = Path::new("/usr/bin/zstd");
    if zstd_bin.is_file() {
        let mut child = std::process::Command::new(zstd_bin)
            .args(["-q", "-c", "-3", "--check"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn /usr/bin/zstd");
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(&payload).unwrap();
        let out = child.wait_with_output().unwrap();
        if out.status.success() {
            let decompressed = decompress_zstd_frame(&out.stdout, payload.len() + 1024)
                .expect("pure-Rust decoder must decode /usr/bin/zstd multi-block frame");
            assert_eq!(decompressed, payload);
        }
    }

    // ncdu 2.6+ Zstd block snapshot round-trip + OutOfCoreSnapshotReader.
    let ts = Utc.with_ymd_and_hms(2026, 2, 1, 9, 0, 0).unwrap();
    let tree = DiskTreeNode {
        name: "root".to_string(),
        path: PathBuf::from("/scan"),
        size_bytes: 12_288,
        apparent_bytes: 24_576,
        file_count: 2,
        dir_count: 1,
        is_dir: true,
        modified_at: Some(ts),
        children: vec![
            DiskTreeNode {
                name: "sub".to_string(),
                path: PathBuf::from("/scan/sub"),
                size_bytes: 8_192,
                apparent_bytes: 16_384,
                file_count: 1,
                dir_count: 0,
                is_dir: true,
                modified_at: Some(ts),
                children: vec![DiskTreeNode {
                    name: "disk.img".to_string(),
                    path: PathBuf::from("/scan/sub/disk.img"),
                    size_bytes: 8_192,
                    apparent_bytes: 16_384,
                    file_count: 1,
                    dir_count: 0,
                    is_dir: false,
                    modified_at: Some(ts),
                    children: Vec::new(),
                }],
            },
            DiskTreeNode {
                name: "notes.txt".to_string(),
                path: PathBuf::from("/scan/notes.txt"),
                size_bytes: 4_096,
                apparent_bytes: 8_192,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: None,
                children: Vec::new(),
            },
        ],
    };

    let mut bin = Vec::new();
    export_ncdu_binary(&tree, &mut bin).unwrap();
    let mut ooc = OutOfCoreSnapshotReader::open(Cursor::new(&bin)).unwrap();
    assert_eq!(ooc.root_summary().total_nodes, 4);
    let root_kids = ooc
        .read_dir_children(ooc.root_summary().root_dir_ref)
        .unwrap();
    assert_eq!(root_kids.len(), 2);
    let sub_ref = root_kids
        .iter()
        .find(|c| c.name == "sub")
        .unwrap()
        .dir_ref
        .unwrap();
    let sub_kids = ooc.read_dir_children(sub_ref).unwrap();
    assert_eq!(sub_kids[0].name, "disk.img");

    let imported = import_ncdu_binary(&mut Cursor::new(&bin)).unwrap();
    assert_eq!(imported.size_bytes, 12_288);

    // Safety constants & bounds checks: MAX_NCDU_DEPTH, MAX_NCDU_NODES, MAX_BLOCK_UNCOMPRESSED_BYTES.
    assert_eq!(MAX_NCDU_DEPTH, 120);
    assert_eq!(MAX_NCDU_NODES, 500_000);
    assert_eq!(MAX_BLOCK_UNCOMPRESSED_BYTES, 2 * 1024 * 1024);

    // Out-of-bounds trailer offset fails cleanly.
    let mut bad_footer = bin.clone();
    let t_off = bad_footer.len() - 20;
    bad_footer[t_off..t_off + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(OutOfCoreSnapshotReader::open(Cursor::new(bad_footer)).is_err());

    // Path-traversal child name rejection (`../evil`, `a/b`) & depth limit rejection.
    let traversal_json =
        r#"[1,0,{"progname":"test"},[{"name":"/scan"},{"name":"../evil","asize":1,"dsize":1}]]"#;
    assert!(import_ncdu_json(&mut Cursor::new(traversal_json.as_bytes())).is_err());
    let slash_json =
        r#"[1,0,{"progname":"test"},[{"name":"/scan"},{"name":"a/b","asize":1,"dsize":1}]]"#;
    assert!(import_ncdu_json(&mut Cursor::new(slash_json.as_bytes())).is_err());

    let mut deep_json = String::from(r#"[1,0,{"progname":"test"},"#);
    for d in 0..(MAX_NCDU_DEPTH + 2) {
        deep_json.push_str(&format!(r#"[{{"name":"d{d}"}},"#));
    }
    deep_json.push_str(r#"{"name":"leaf","asize":1,"dsize":1}"#);
    for _ in 0..(MAX_NCDU_DEPTH + 2) {
        deep_json.push(']');
    }
    deep_json.push(']');
    assert!(import_ncdu_json(&mut Cursor::new(deep_json.as_bytes())).is_err());
}

// ===========================================================================
// 7. Linux usrmerge + Multi-Distro Packages, Windows DACL, & Windows AppX
// ===========================================================================

#[test]
fn linux_usrmerge_multi_distro_pkg_owners_windows_dacl_and_appx() {
    assert_eq!(
        normalize_usrmerge_path(Path::new("/bin/bash")),
        PathBuf::from("/usr/bin/bash")
    );
    assert_eq!(
        normalize_usrmerge_path(Path::new("/sbin/ip")),
        PathBuf::from("/usr/sbin/ip")
    );
    assert_eq!(
        normalize_usrmerge_path(Path::new("/lib/libc.so.6")),
        PathBuf::from("/usr/lib/libc.so.6")
    );
    assert_eq!(
        normalize_usrmerge_path(Path::new("/lib64/ld-linux-x86-64.so.2")),
        PathBuf::from("/usr/lib64/ld-linux-x86-64.so.2")
    );

    assert_eq!(
        parse_flatpak_owner_from_path(Path::new(
            "/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/active/files/bin/firefox"
        ))
        .as_deref(),
        Some("org.mozilla.firefox")
    );
    assert_eq!(
        parse_snap_owner_from_path(Path::new("/snap/code/175/usr/share/code/bin/code")).as_deref(),
        Some("code")
    );
    assert_eq!(
        parse_nix_owner_from_path(Path::new(
            "/nix/store/0123456789abcdef0123456789abcdef-ripgrep-14.1.0/bin/rg"
        ))
        .as_deref(),
        Some("ripgrep-14.1.0")
    );
    assert_eq!(
        classify_special_linux_path_owner(Path::new("/snap/firefox/4848/firefox")),
        Some(("snap", "firefox".to_string()))
    );

    let zypper = parse_zypper_rpm_map("bash\t/usr/bin/bash\n");
    assert_eq!(
        zypper.get(Path::new("/usr/bin/bash")).map(String::as_str),
        Some("bash")
    );

    let apk = parse_apk_files_map("/usr/bin/busybox is owned by busybox\n");
    assert_eq!(
        apk.get(Path::new("/usr/bin/busybox")).map(String::as_str),
        Some("busybox")
    );

    let xbps = parse_xbps_files_map("/usr/bin/xbps-install: xbps-0.59_1\n");
    assert_eq!(
        xbps.get(Path::new("/usr/bin/xbps-install"))
            .map(String::as_str),
        Some("xbps-0.59_1")
    );

    // Windows DACL weak ACE detection (`Everyone` S-1-1-0 + `BUILTIN\Users` S-1-5-32-545).
    fn make_ace(mask: u32, id_auth: u8, subs: &[u32]) -> Vec<u8> {
        let ace_size = 8 + 8 + subs.len() * 4;
        let mut ace = vec![0u8; ace_size];
        ace[0] = 0; // ACCESS_ALLOWED_ACE_TYPE
        ace[2..4].copy_from_slice(&(ace_size as u16).to_le_bytes());
        ace[4..8].copy_from_slice(&mask.to_le_bytes());
        ace[8] = 1;
        ace[9] = subs.len() as u8;
        ace[15] = id_auth;
        for (idx, sub) in subs.iter().enumerate() {
            let off = 16 + idx * 4;
            ace[off..off + 4].copy_from_slice(&sub.to_le_bytes());
        }
        ace
    }
    let ace_system = make_ace(0x001F_01FF, 5, &[18]);
    let ace_everyone = make_ace(0x0012_0089, 1, &[0]);
    let ace_users = make_ace(0x0012_0089, 5, &[32, 545]);
    let total_size = 8 + ace_system.len() + ace_everyone.len() + ace_users.len();
    let mut acl = vec![0u8; 8];
    acl[0] = 2;
    acl[2..4].copy_from_slice(&(total_size as u16).to_le_bytes());
    acl[4..6].copy_from_slice(&3u16.to_le_bytes());
    acl.extend_from_slice(&ace_system);
    acl.extend_from_slice(&ace_everyone);
    acl.extend_from_slice(&ace_users);

    let weak = inspect_windows_dacl_bytes(&acl);
    assert_eq!(weak.len(), 2);
    assert_eq!(weak[0].sid_string, "S-1-1-0");
    assert_eq!(weak[1].sid_string, "S-1-5-32-545");

    // Windows UWP/MSIX AppX JSON parsing.
    let appx_json = r#"[
        {"Name":"Microsoft.WindowsTerminal","PackageFullName":"Microsoft.WindowsTerminal_1.21.2911.0_x64__8wekyb3d8bbwe","Version":"1.21.2911.0","InstallLocation":"C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal","IsFramework":false},
        {"Name":"Microsoft.VCLibs.140.00","PackageFullName":"Microsoft.VCLibs.140.00_14.0_x64__8wekyb3d8bbwe","Version":"14.0","IsFramework":true}
    ]"#;
    let apps = parse_windows_appx_json(appx_json);
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].name, "Microsoft.WindowsTerminal");
}

#[test]
fn i128_delta_fields_roundtrip_through_tagged_and_flattened_serde_json() {
    use broomie_analyzer::{DiskPathDelta, DiskSnapshotDiff, HiddenSpaceReconciliation};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum TaggedEnvelope {
        Reconcile { inner: HiddenSpaceReconciliation },
        Diff { diff: DiskSnapshotDiff },
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct FlattenedEnvelope {
        label: String,
        #[serde(flatten)]
        diff: DiskSnapshotDiff,
    }

    let extreme_deltas: [i128; 7] = [
        i128::MIN,
        i128::from(i64::MIN) - 1,
        -4096,
        0,
        i128::from(22 * GIB),
        i128::from(u64::MAX) + 1,
        i128::MAX,
    ];

    for delta in extreme_deltas {
        let rec = HiddenSpaceReconciliation {
            volume_used_bytes: 500 * GIB,
            scanned_allocated_bytes: 300 * GIB,
            scanned_apparent_bytes: 322 * GIB,
            sparse_clone_hardlink_delta_bytes: delta,
            ..HiddenSpaceReconciliation::default()
        };
        let tagged_rec = TaggedEnvelope::Reconcile { inner: rec.clone() };
        let rec_json = serde_json::to_string(&tagged_rec).expect("serialize tagged reconcile");
        let rec_parsed: TaggedEnvelope =
            serde_json::from_str(&rec_json).expect("deserialize tagged reconcile");
        assert_eq!(rec_parsed, tagged_rec);

        let rec_val = serde_json::to_value(&rec).expect("reconcile to Value");
        let rec_from_val: HiddenSpaceReconciliation =
            serde_json::from_value(rec_val).expect("reconcile from Value");
        assert_eq!(rec_from_val, rec);

        let diff = DiskSnapshotDiff {
            before_total_bytes: 1000,
            after_total_bytes: 2000,
            net_delta_bytes: delta,
            top_grew: vec![DiskPathDelta {
                relative_path: "a/big.bin".to_string(),
                path: PathBuf::from("/tmp/a/big.bin"),
                before_bytes: 10,
                after_bytes: 20,
                delta_bytes: delta,
                is_dir: false,
            }],
            top_shrunk: vec![DiskPathDelta {
                relative_path: "a/old.bin".to_string(),
                path: PathBuf::from("/tmp/a/old.bin"),
                before_bytes: 500,
                after_bytes: 100,
                delta_bytes: -delta.saturating_abs(),
                is_dir: false,
            }],
            added_paths: Vec::new(),
            removed_paths: Vec::new(),
        };

        let tagged_diff = TaggedEnvelope::Diff { diff: diff.clone() };
        let diff_json = serde_json::to_string(&tagged_diff).expect("serialize tagged diff");
        let diff_parsed: TaggedEnvelope =
            serde_json::from_str(&diff_json).expect("deserialize tagged diff");
        assert_eq!(diff_parsed, tagged_diff);

        let flat = FlattenedEnvelope {
            label: "mcp-diff".to_string(),
            diff: diff.clone(),
        };
        let flat_json = serde_json::to_string(&flat).expect("serialize flattened diff");
        let flat_parsed: FlattenedEnvelope =
            serde_json::from_str(&flat_json).expect("deserialize flattened diff");
        assert_eq!(flat_parsed, flat);
    }
}
