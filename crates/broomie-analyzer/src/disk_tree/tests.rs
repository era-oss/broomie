use super::mft::{
    NTFS_ATTR_ATTRIBUTE_LIST, NTFS_ATTR_DATA, NTFS_ATTR_END, NTFS_ATTR_FILE_NAME,
    NTFS_ATTR_STANDARD_INFORMATION, WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS,
};
use super::policy::FirmlinkWalkPolicy;
#[cfg(target_os = "linux")]
use super::policy::LinuxBtrfsSubvolPolicy;
use super::*;

fn build_test_mft_rec(
    frn: u32,
    base_frn: u64,
    flags: u16,
    usn: [u8; 2],
    attrs: &[Vec<u8>],
) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&0x30u16.to_le_bytes());
    rec[6..8].copy_from_slice(&3u16.to_le_bytes());
    rec[0x14..0x16].copy_from_slice(&0x38u16.to_le_bytes());
    rec[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
    rec[0x20..0x28].copy_from_slice(&base_frn.to_le_bytes());
    rec[0x2C..0x30].copy_from_slice(&frn.to_le_bytes());

    let mut pos = 0x38usize;
    for attr in attrs {
        rec[pos..pos + attr.len()].copy_from_slice(attr);
        pos += attr.len();
    }
    rec[pos..pos + 4].copy_from_slice(&NTFS_ATTR_END.to_le_bytes());

    let s0 = [rec[510], rec[511]];
    let s1 = [rec[1022], rec[1023]];
    rec[0x30..0x32].copy_from_slice(&usn);
    rec[0x32..0x34].copy_from_slice(&s0);
    rec[0x34..0x36].copy_from_slice(&s1);
    rec[510..512].copy_from_slice(&usn);
    rec[1022..1024].copy_from_slice(&usn);
    rec
}

fn mk_std_info(file_attrs: u32) -> Vec<u8> {
    let len = 24 + 48;
    let mut attr = vec![0u8; len];
    attr[0..4].copy_from_slice(&NTFS_ATTR_STANDARD_INFORMATION.to_le_bytes());
    attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    attr[16..20].copy_from_slice(&48u32.to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    attr[24 + 0x20..24 + 0x24].copy_from_slice(&file_attrs.to_le_bytes());
    attr
}

fn mk_attr_list(entries: &[(u32, u64)]) -> Vec<u8> {
    let content_len = entries.len() * 32;
    let total_len = 24 + content_len;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&NTFS_ATTR_ATTRIBUTE_LIST.to_le_bytes());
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

fn mk_filename(parent_frn: u64, namespace: u8, name: &str, file_attrs: u32) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let content_len = 66 + utf16.len() * 2;
    let total_len = (24 + content_len + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&NTFS_ATTR_FILE_NAME.to_le_bytes());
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

fn mk_nonres_data(starting_vcn: u64, alloc: u64, real: u64, runlist: &[u8]) -> Vec<u8> {
    let run_off = 0x40usize;
    let total_len = (run_off + runlist.len() + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&NTFS_ATTR_DATA.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 1;
    attr[0x10..0x18].copy_from_slice(&starting_vcn.to_le_bytes());
    attr[0x20..0x22].copy_from_slice(&(run_off as u16).to_le_bytes());
    attr[0x28..0x30].copy_from_slice(&alloc.to_le_bytes());
    attr[0x30..0x38].copy_from_slice(&real.to_le_bytes());
    attr[run_off..run_off + runlist.len()].copy_from_slice(runlist);
    attr
}

#[test]
fn extended_mft_handles_subdir_root_attr_list_sparse_runs_and_cloud_filter() {
    // FRN 5: C:\
    let r5 = build_test_mft_rec(5, 0, 3, [1, 0], &[mk_filename(5, 3, ".", 0)]);
    // FRN 10: C:\Users
    let r10 = build_test_mft_rec(10, 0, 3, [2, 0], &[mk_filename(5, 1, "Users", 0)]);
    // FRN 11: C:\Users\Work
    let r11 = build_test_mft_rec(11, 0, 3, [3, 0], &[mk_filename(10, 1, "Work", 0)]);
    // FRN 12: C:\Users\Work\vm.vhdx — sparse run (4 clusters sparse + 2 clusters real = 8192 physical, 65536 apparent)
    // Plus extension record FRN 13 referenced by $ATTRIBUTE_LIST adding 1 more real cluster (4096 physical)
    let r12 = build_test_mft_rec(
        12,
        0,
        1,
        [4, 0],
        &[
            mk_std_info(0),
            mk_attr_list(&[(NTFS_ATTR_DATA, 13)]),
            mk_filename(11, 1, "vm.vhdx", 0),
            // Run1: sparse 4 clusters (0x01, 0x04), Run2: 2 clusters at LCN 50 (0x11, 0x02, 0x32), End (0x00)
            mk_nonres_data(0, 24_576, 65_536, &[0x01, 0x04, 0x11, 0x02, 0x32, 0x00]),
        ],
    );
    let r13 = build_test_mft_rec(
        13,
        12,
        1,
        [5, 0],
        &[mk_nonres_data(6, 4096, 0, &[0x11, 0x01, 0x64, 0x00])],
    );
    // FRN 14: Cloud placeholder file with FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS (0x0040_0000)
    let r14 = build_test_mft_rec(
        14,
        0,
        1,
        [6, 0],
        &[
            mk_std_info(WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS),
            mk_filename(11, 1, "cloud.zip", 0),
            mk_nonres_data(0, 40_960, 40_960, &[0x11, 0x0A, 0x10, 0x00]),
        ],
    );

    let mut raw_mft = Vec::new();
    raw_mft.extend_from_slice(&r5);
    raw_mft.extend_from_slice(&r10);
    raw_mft.extend_from_slice(&r11);
    raw_mft.extend_from_slice(&r12);
    raw_mft.extend_from_slice(&r13);
    raw_mft.extend_from_slice(&r14);

    let (tree, extras) = build_disk_tree_from_extended_mft_slice(
        &raw_mft,
        1024,
        4096,
        Path::new(r"C:\Users\Work"),
        None,
    )
    .expect("should resolve subdirectory root FRN");

    assert_eq!(tree.name, "Work");
    assert_eq!(tree.file_count, 2);
    // vm.vhdx: (2 + 1) * 4096 = 12288 physical; cloud.zip: 0 physical
    assert_eq!(tree.size_bytes, 12_288);
    assert_eq!(tree.apparent_bytes, 65_536 + 40_960);
    assert_eq!(extras.cloud_stats.placeholder_files, 1);
    assert_eq!(extras.cloud_stats.placeholder_apparent_bytes, 40_960);
    assert!(
        extras
            .provenance_by_path
            .get(&Path::new(r"C:\Users\Work").join("vm.vhdx"))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
}

#[test]
fn firmlink_twin_set_and_scan_disk_tree_full_capture_sparse_and_precompacted() {
    let firmlinks_raw = "# comment\nApplications\tApplications\nUsers\tUsers\n";
    let twins = compute_firmlink_twin_set(Path::new("/"), firmlinks_raw);
    assert!(twins.contains(Path::new("/System/Volumes/Data/Applications")));
    assert!(twins.contains(Path::new("/System/Volumes/Data/Users")));

    let tmp = tempfile::tempdir().unwrap();
    let big = tmp.path().join("disk.qcow2");
    let f = std::fs::File::create(&big).unwrap();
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
    f.set_len(1024 * 1024).unwrap(); // 1 MiB sparse file with 0 allocated blocks

    let normal = tmp.path().join("hello.txt");
    std::fs::write(&normal, b"hello world").unwrap();

    let cancel = CancellationToken::new();
    let (tree, extras) = scan_disk_tree_full(tmp.path(), None, &cancel, None).unwrap();
    assert_eq!(tree.file_count, 2);
    assert!(
        extras
            .provenance_by_path
            .get(&big)
            .is_some_and(|fl| fl.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
    assert!(!extras.precompacted_apparent_flat.is_empty());
    assert_eq!(extras.precompacted_apparent_flat[0].name, "disk.qcow2");
    assert!(!extras.precompacted_extensions.is_empty());
    assert!(!extras.precompacted_apparent_extensions.is_empty());
    assert_eq!(
        extras.precompacted_apparent_extensions[0].extension,
        "qcow2"
    );
    assert_eq!(
        extras.precompacted_apparent_extensions[0].total_bytes,
        1024 * 1024
    );
    assert!(!extras.precompacted_mime_histogram.is_empty());
}

#[test]
fn firmlink_walk_policy_crosses_firmlinks_and_skips_data_mount_and_usb() {
    let firmlinks_raw = "Applications\tApplications\nUsers\tUsers\nusr/local\tusr/local\n";
    let policy = FirmlinkWalkPolicy::from_firmlinks_raw(
        Path::new("/"),
        Path::new("/"),
        Some(200),
        firmlinks_raw,
    );
    // Normal SSV path stays on dev 100
    assert_eq!(
        policy.next_dev_if_allowed(Path::new("/usr"), 100, Some(100), false),
        Some(100)
    );
    // Nested firmlink /usr/local crosses into Data dev 200 even if macOS marks is_mount_point=true
    assert_eq!(
        policy.next_dev_if_allowed(Path::new("/usr/local"), 100, Some(200), true),
        Some(200)
    );
    // Firmlink /Users crosses into Data dev 200 and children inside keep Data dev 200
    let users_dev = policy
        .next_dev_if_allowed(Path::new("/Users"), 100, Some(200), true)
        .expect("firmlink /Users must cross into Data volume");
    assert_eq!(users_dev, 200);
    assert_eq!(
        policy.next_dev_if_allowed(Path::new("/Users/alice"), users_dev, Some(200), false),
        Some(200)
    );
    // Unrelated USB volume mounted inside /Users/alice is still skipped
    assert_eq!(
        policy.next_dev_if_allowed(Path::new("/Users/alice/USB"), users_dev, Some(300), true),
        None
    );
    // /System/Volumes/Data itself is NOT a firmlink mount -> skipped when scanning /
    assert_eq!(
        policy.next_dev_if_allowed(Path::new("/System/Volumes/Data"), 100, Some(200), true),
        None
    );
    assert!(policy.is_twin(Path::new("/System/Volumes/Data/Users")));
}

#[test]
fn extended_mft_keeps_attr_list_unnamed_base_and_zero_byte_prealloc_apparent() {
    // FRN 5: C:\
    let r5 = build_test_mft_rec(5, 0, 3, [1, 0], &[mk_filename(5, 3, ".", 0)]);
    // FRN 20: base record whose $FILE_NAME spilled into extension record FRN 21,
    // and whose non-resident $DATA is preallocated (alloc=32 KiB) with 0 real_size.
    let r20 = build_test_mft_rec(
        20,
        0,
        1,
        [2, 0],
        &[
            mk_attr_list(&[(NTFS_ATTR_FILE_NAME, 21)]),
            mk_nonres_data(0, 32_768, 0, &[0x11, 0x08, 0x10, 0x00]),
        ],
    );
    // FRN 21: extension record holding the $FILE_NAME ("prealloc.bin")
    let r21 = build_test_mft_rec(21, 20, 1, [3, 0], &[mk_filename(5, 1, "prealloc.bin", 0)]);
    // FRN 22: truly unnamed non-root record with no extension name -> dropped post-merge
    let r22 = build_test_mft_rec(22, 0, 1, [4, 0], &[]);

    let mut raw_mft = Vec::new();
    raw_mft.extend_from_slice(&r5);
    raw_mft.extend_from_slice(&r20);
    raw_mft.extend_from_slice(&r21);
    raw_mft.extend_from_slice(&r22);

    let (tree, _extras) =
        build_disk_tree_from_extended_mft_slice(&raw_mft, 1024, 4096, Path::new(r"C:\"), None)
            .expect("should build tree with attribute-list file");

    assert_eq!(tree.file_count, 1);
    let child = tree
        .children
        .iter()
        .find(|c| c.name == "prealloc.bin")
        .expect("unnamed base record with extension $FILE_NAME must survive merge");
    assert_eq!(child.size_bytes, 32_768);
    assert_eq!(child.apparent_bytes, 0);
}

#[test]
fn cloud_placeholder_sets_provenance_bit_and_excludes_sparse_flag() {
    let root = Path::new(r"C:\Users\Work");
    let r5 = build_test_mft_rec(5, 0, 3, [1, 0], &[mk_filename(5, 3, ".", 0)]);
    let r10 = build_test_mft_rec(10, 0, 3, [2, 0], &[mk_filename(5, 3, "Users", 0)]);
    let r11 = build_test_mft_rec(11, 0, 3, [3, 0], &[mk_filename(10, 3, "Work", 0)]);
    let r12 = build_test_mft_rec(12, 0, 3, [4, 0], &[mk_filename(11, 3, "OneDrive", 0)]);
    // Cloud-only placeholder with `.vhdx` extension (would falsely trigger sparse container if
    // placeholder guard failed).
    let r13 = build_test_mft_rec(
        13,
        0,
        1,
        [5, 0],
        &[
            mk_std_info(WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS),
            mk_filename(11, 1, "invoice.zip", 0),
            mk_nonres_data(0, 50_000, 50_000, &[0x11, 0x0A, 0x10, 0x00]),
        ],
    );
    let r14 = build_test_mft_rec(
        14,
        0,
        1,
        [6, 0],
        &[
            mk_std_info(WIN_FILE_ATTR_RECALL_ON_DATA_ACCESS),
            mk_filename(12, 1, "archive.vhdx", 0),
            mk_nonres_data(0, 81_920, 81_920, &[0x11, 0x0A, 0x10, 0x00]),
        ],
    );

    let mut raw_mft = Vec::new();
    for rec in [&r5, &r10, &r11, &r12, &r13, &r14] {
        raw_mft.extend_from_slice(rec);
    }

    // Kept path
    let (_tree, extras) = build_disk_tree_from_extended_mft_slice(&raw_mft, 1024, 4096, root, None)
        .expect("kept tree");
    for p in [
        root.join("invoice.zip"),
        root.join("OneDrive").join("archive.vhdx"),
    ] {
        let flags = extras
            .provenance_by_path
            .get(&p)
            .copied()
            .expect("placeholder provenance recorded");
        assert!(flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
        assert!(!flags.contains(NodeProvenanceFlags::SPARSE_FILE));
    }

    // Rollup path (`max_depth: Some(0)`)
    let (_rollup_tree, rollup_extras) =
        build_disk_tree_from_extended_mft_slice(&raw_mft, 1024, 4096, root, Some(0))
            .expect("rollup tree");
    let rollup_flags = rollup_extras
        .provenance_by_path
        .get(&root.join("OneDrive").join("archive.vhdx"))
        .copied()
        .expect("rollup placeholder provenance recorded");
    assert!(rollup_flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
    assert!(!rollup_flags.contains(NodeProvenanceFlags::SPARSE_FILE));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_scan_and_large_old_handle_zero_block_cloud_placeholders() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let onedrive = tmp.path().join("OneDrive");
    std::fs::create_dir_all(&onedrive).expect("mkdir onedrive");
    let placeholder = onedrive.join("invoice.zip");
    let f = std::fs::File::create(&placeholder).expect("create placeholder");
    f.set_len(50 * 1024 * 1024).expect("set apparent len");

    let cancel = CancellationToken::new();
    let (_tree, extras) =
        scan_disk_tree_full(tmp.path(), None, &cancel, None).expect("scan succeeds");
    let flags = extras
        .provenance_by_path
        .get(&placeholder)
        .copied()
        .expect("cloud placeholder provenance recorded on macOS");
    assert!(flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
    assert!(!flags.contains(NodeProvenanceFlags::SPARSE_FILE));

    let large = find_large_old_files(
        tmp.path(),
        &LargeOldFilter {
            min_size_bytes: 1024,
            min_age_days: None,
            top: 10,
            include_cloud_placeholders: false,
        },
        &cancel,
    )
    .expect("find_large_old_files succeeds");
    assert!(
        large.iter().all(|entry| entry.path != placeholder),
        "cloud placeholder must not appear in Large & Old Files by default"
    );

    let large_with_cloud = find_large_old_files(
        tmp.path(),
        &LargeOldFilter {
            min_size_bytes: 1024,
            min_age_days: None,
            top: 10,
            include_cloud_placeholders: true,
        },
        &cancel,
    )
    .expect("find_large_old_files with cloud placeholders succeeds");
    let found = large_with_cloud
        .iter()
        .find(|entry| entry.path == placeholder)
        .expect("cloud placeholder included when opted in");
    assert!(found.is_cloud_placeholder);
    assert_eq!(found.allocated_bytes, 0);
    assert_eq!(found.local_bytes(), 0);
    assert_eq!(found.cloud_provider.as_deref(), Some("OneDrive"));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_statx_counts_only_s_isreg_and_btrfs_subvol_policy_allows_same_uuid() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    std::fs::write(root.join("regular.bin"), vec![0x41u8; 8192]).expect("write reg");
    std::os::unix::fs::symlink(root.join("regular.bin"), root.join("link.bin")).expect("symlink");
    nix::unistd::mkfifo(
        &root.join("pipe.fifo"),
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("mkfifo");
    std::fs::create_dir_all(root.join("sub")).expect("mkdir sub");
    std::os::unix::fs::symlink(root.join("regular.bin"), root.join("sub/sub_link.bin"))
        .expect("sub symlink");
    nix::unistd::mkfifo(
        &root.join("sub/sub_pipe.fifo"),
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("sub mkfifo");

    let cancel = CancellationToken::new();
    let (tree, _extras) =
        scan_disk_tree_full(root, Some(1), &cancel, None).expect("scan_disk_tree_full");
    assert_eq!(
        tree.file_count, 1,
        "both kept and rollup statx paths must count ONLY S_ISREG regular files, got {:?}",
        tree
    );
    assert_eq!(tree.apparent_bytes, 8192);

    // Verify Linux Btrfs subvolume policy allows sibling subvolumes sharing the same Btrfs
    // superblock/UUID (`/@home`, `/@log`) while rejecting foreign mounts (`/tmp`, foreign btrfs)
    // and duplicate/ancestor bind mounts (`/@`).
    let sample_mountinfo = "\
33 2 0:30 /@ / rw,noatime shared:1 - btrfs /dev/mapper/root rw,subvol=/@
58 33 0:30 /@home /home rw,noatime shared:199 - btrfs /dev/mapper/root rw,subvol=/@home
60 33 0:30 /@log /var/log rw,noatime shared:152 - btrfs /dev/mapper/root rw,subvol=/@log
31 33 0:28 / /tmp rw,nosuid - tmpfs tmpfs rw
99 33 0:77 /@ext /mnt/usb rw,noatime - btrfs /dev/sdb1 rw,subvol=/@ext
100 33 0:30 /@ /mnt/bind-root rw,noatime - btrfs /dev/mapper/root rw,subvol=/@
101 33 0:30 / /mnt/top-level rw,noatime - btrfs /dev/mapper/root rw,subvol=/
";
    let fsid = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let policy =
        LinuxBtrfsSubvolPolicy::from_mountinfo_raw(Path::new("/"), Some(fsid), sample_mountinfo);
    assert!(policy.allows_subvol_with_probe(Path::new("/home"), 57, Some(fsid), false));
    assert!(policy.allows_subvol_with_probe(Path::new("/var/log"), 58, Some(fsid), false));
    assert!(!policy.allows_subvol_with_probe(Path::new("/tmp"), 53, None, false));
    assert!(!policy.allows_subvol_with_probe(Path::new("/mnt/usb"), 77, Some([9; 8]), false));
    assert!(!policy.allows_subvol_with_probe(Path::new("/mnt/bind-root"), 32, Some(fsid), false));
    assert!(!policy.allows_subvol_with_probe(Path::new("/mnt/top-level"), 5, Some(fsid), false));
    // Unmounted embedded Btrfs subvolume sharing fsid with major == 0 is also allowed.
    assert!(policy.allows_subvol_with_probe(
        Path::new("/var/lib/containers/subvol"),
        200,
        Some(fsid),
        true
    ));
}

#[test]
fn windows_hardlink_identity_and_cluster_rounding_rules() {
    use super::aggregation::{
        resolve_windows_allocated_size, round_up_to_cluster_size, windows_file_identity_from_raw,
    };

    assert_eq!(round_up_to_cluster_size(0, 4096), 0);
    assert_eq!(round_up_to_cluster_size(1, 4096), 4096);
    assert_eq!(round_up_to_cluster_size(4096, 4096), 4096);
    assert_eq!(round_up_to_cluster_size(4097, 4096), 8192);
    assert_eq!(round_up_to_cluster_size(123, 1), 123);

    // Windows BY_HANDLE_FILE_INFORMATION hardlink identity (`dwVolumeSerialNumber`,
    // `nFileIndexHigh`/`nFileIndexLow`, `nNumberOfLinks > 1`).
    assert_eq!(
        windows_file_identity_from_raw(0x1234_ABCD, 0x0001_0000, 0x0000_0042, 1),
        (0x1234_ABCD, (0x0001_0000u64 << 32) | 0x42, false)
    );
    assert_eq!(
        windows_file_identity_from_raw(0x1234_ABCD, 0x0001_0000, 0x0000_0042, 3),
        (0x1234_ABCD, (0x0001_0000u64 << 32) | 0x42, true)
    );
    // Guard against virtual filesystems reporting all-zero serial/file-index.
    assert_eq!(windows_file_identity_from_raw(0, 0, 0, 2), (0, 0, false));

    // Cloud placeholder is always 0 physical bytes.
    assert_eq!(
        resolve_windows_allocated_size(50_000_000, 4096, true, false, None, Some(50_000_000)),
        0
    );
    // Sparse/compressed files honor `GetCompressedFileSizeW` even when 0 bytes allocated.
    assert_eq!(
        resolve_windows_allocated_size(10_485_760, 4096, false, true, Some(0), Some(10_485_760)),
        0
    );
    assert_eq!(
        resolve_windows_allocated_size(1_048_576, 4096, false, true, Some(16_384), Some(1_048_576)),
        16_384
    );
    // Regular non-sparse/non-compressed files cluster-round up.
    assert_eq!(
        resolve_windows_allocated_size(0, 4096, false, false, None, Some(0)),
        0
    );
    assert_eq!(
        resolve_windows_allocated_size(11, 4096, false, false, None, Some(16)),
        4096
    );
    assert_eq!(
        resolve_windows_allocated_size(5_000, 4096, false, false, None, Some(8_192)),
        8_192
    );
    // Preallocated 0-length file retains allocated cluster span.
    assert_eq!(
        resolve_windows_allocated_size(0, 4096, false, false, None, Some(65_536)),
        65_536
    );
}

#[test]
fn find_large_old_files_filters_and_ranks_by_allocated_bytes_and_dedups_hardlinks() {
    use super::large_old::large_file_allocated_bytes;

    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();

    let sparse_big = root.join("sparse_10m.qcow2");
    let sparse_f = std::fs::File::create(&sparse_big).expect("create sparse");
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

        let mut bytes_returned = 0u32;
        // SAFETY: `sparse_f` is an open writable file handle and `FSCTL_SET_SPARSE` takes null buffers.
        let ok = unsafe {
            DeviceIoControl(
                sparse_f.as_raw_handle() as _,
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
    }
    sparse_f.set_len(10 * 1024 * 1024).expect("set sparse len");

    let dense_64k = root.join("dense_64k.bin");
    std::fs::write(&dense_64k, vec![0x11u8; 64 * 1024]).expect("write 64k");

    let hl_a = root.join("hl_a_32k.bin");
    std::fs::write(&hl_a, vec![0x22u8; 32 * 1024]).expect("write 32k");
    let hl_b = root.join("hl_b_32k.bin");
    std::fs::hard_link(&hl_a, &hl_b).expect("create hardlink");

    let sparse_meta = std::fs::metadata(&sparse_big).expect("sparse meta");
    let dense_meta = std::fs::metadata(&dense_64k).expect("dense meta");
    assert_eq!(
        large_file_allocated_bytes(&sparse_big, &sparse_meta, 4096),
        0
    );
    assert!(large_file_allocated_bytes(&dense_64k, &dense_meta, 4096) >= 64 * 1024);

    let cancel = CancellationToken::new();
    // With min_size_bytes = 16 KiB: sparse 10 MiB (0 allocated) is excluded; hardlinks dedup to `hl_a`.
    let filtered = find_large_old_files(
        root,
        &LargeOldFilter {
            min_size_bytes: 16 * 1024,
            min_age_days: None,
            top: 10,
            include_cloud_placeholders: false,
        },
        &cancel,
    )
    .expect("find_large_old_files filtered");
    assert_eq!(filtered.len(), 2, "got {filtered:?}");
    assert_eq!(filtered[0].path, dense_64k);
    assert_eq!(filtered[0].size_bytes, 64 * 1024);
    assert!(filtered[0].allocated_bytes >= 64 * 1024);
    assert_eq!(filtered[1].path, hl_a);
    assert_eq!(filtered[1].size_bytes, 32 * 1024);
    assert!(filtered[1].allocated_bytes >= 32 * 1024);
    assert!(
        filtered
            .iter()
            .all(|e| e.path != hl_b && e.path != sparse_big)
    );

    // With min_size_bytes = 0: allocated files rank BEFORE the 10 MiB sparse file!
    let all_ranked = find_large_old_files(
        root,
        &LargeOldFilter {
            min_size_bytes: 0,
            min_age_days: None,
            top: 10,
            include_cloud_placeholders: false,
        },
        &cancel,
    )
    .expect("find_large_old_files unthrottled");
    assert_eq!(all_ranked.len(), 3, "got {all_ranked:?}");
    assert_eq!(all_ranked[0].path, dense_64k);
    assert_eq!(all_ranked[1].path, hl_a);
    assert_eq!(all_ranked[2].path, sparse_big);
    assert_eq!(all_ranked[2].allocated_bytes, 0);
    assert_eq!(all_ranked[2].size_bytes, 10 * 1024 * 1024);
}

#[test]
fn compact_disk_tree_and_extras_enforce_ipc_entry_and_byte_budgets() {
    use crate::space_lens::{ExtensionBreakdownEntry, FileVisualCategory, FlatFileEntry};

    // 1. Tree with <= MAX_IPC_DISK_TREE_NODES nodes whose very long paths still exceed a byte cap.
    let long_seg = "very_long_segment_".repeat(60); // ~1080 bytes per segment
    let mut children = Vec::new();
    for i in 0..40usize {
        let dir_path = PathBuf::from(format!("/scan/{long_seg}_{i}"));
        let mut leaves = Vec::new();
        for j in 0..10usize {
            let leaf_name = format!("leaf_{i}_{j}_{long_seg}.bin");
            leaves.push(DiskTreeNode {
                name: leaf_name.clone(),
                path: dir_path.join(&leaf_name),
                size_bytes: 1024,
                apparent_bytes: 1024,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: None,
                children: Vec::new(),
            });
        }
        children.push(DiskTreeNode {
            name: format!("{long_seg}_{i}"),
            path: dir_path,
            size_bytes: 10 * 1024,
            apparent_bytes: 10 * 1024,
            file_count: 10,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: leaves,
        });
    }
    let mut tree = DiskTreeNode {
        name: "scan".to_string(),
        path: PathBuf::from("/scan"),
        size_bytes: 400 * 1024,
        apparent_bytes: 400 * 1024,
        file_count: 400,
        dir_count: 40,
        is_dir: true,
        modified_at: None,
        children,
    };
    let raw_tree_bytes = serde_json::to_vec(&tree).unwrap().len();
    assert!(raw_tree_bytes > 150_000, "raw_tree_bytes={raw_tree_bytes}");

    let tree_changed =
        compact_disk_tree_for_ipc_within_bytes(&mut tree, MAX_IPC_DISK_TREE_NODES, 80_000);
    assert!(tree_changed);
    let compacted_tree_bytes = serde_json::to_vec(&tree).unwrap().len();
    assert!(
        compacted_tree_bytes <= 80_000,
        "compacted_tree_bytes={compacted_tree_bytes}"
    );
    // Root rollup totals must remain exact after compaction.
    assert_eq!(tree.size_bytes, 400 * 1024);
    assert_eq!(tree.apparent_bytes, 400 * 1024);
    assert_eq!(tree.file_count, 400);
    assert_eq!(tree.dir_count, 40);

    // 2. Extras with huge unreachable provenance (simulating 100k+ hardlink duplicates /
    //    rolled-up sparse files) plus 3,000 unique extensions.
    let mut extras = DiskTreeScanExtras::default();
    let kept_dir_path = tree.children[0].path.clone();
    extras.record_provenance(
        kept_dir_path.clone(),
        NodeProvenanceFlags::REFLINK_RECLAIMABLE,
    );
    let flat_path = PathBuf::from("/scan/top_sparse.qcow2");
    extras.record_provenance(flat_path.clone(), NodeProvenanceFlags::SPARSE_FILE);
    extras.precompacted_allocated_flat.push(FlatFileEntry {
        name: "top_sparse.qcow2".to_string(),
        path: flat_path.clone(),
        size_bytes: 4096,
        apparent_bytes: 1_000_000,
        extension: "qcow2".to_string(),
        category: FileVisualCategory::Other,
        modified_at: None,
    });
    let denied_path = PathBuf::from("/scan/unreadable_dir");
    extras.record_permission_denied(denied_path.clone());

    for i in 0..25_000usize {
        extras.record_provenance(
            PathBuf::from(format!("/scan/hardlink_dup_bucket_{i}/file_{i}.dat")),
            NodeProvenanceFlags::HARDLINK_DUPLICATE,
        );
    }
    for i in 0..3_000usize {
        let ext_bytes = (3_000 - i) as u64;
        extras
            .precompacted_extensions
            .push(ExtensionBreakdownEntry {
                extension: format!("ext{i:04}"),
                category: FileVisualCategory::Other,
                file_count: 1,
                total_bytes: ext_bytes,
                ratio: 1.0 / 3_000.0,
            });
    }
    let expected_ext_total_bytes: u64 = extras
        .precompacted_extensions
        .iter()
        .map(|e| e.total_bytes)
        .sum();
    let expected_ext_total_files: u64 = extras
        .precompacted_extensions
        .iter()
        .map(|e| e.file_count)
        .sum();

    let extras_changed = compact_disk_extras_for_ipc(&tree, &mut extras, 100, 128, 64 * 1024);
    assert!(extras_changed);
    assert_eq!(extras.provenance_by_path.len(), 3);
    assert!(
        extras
            .provenance_by_path
            .get(&kept_dir_path)
            .is_some_and(|f| f.contains(NodeProvenanceFlags::REFLINK_RECLAIMABLE))
    );
    assert!(
        extras
            .provenance_by_path
            .get(&flat_path)
            .is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
    assert!(
        extras
            .provenance_by_path
            .get(&denied_path)
            .is_some_and(|f| f.contains(NodeProvenanceFlags::PERMISSION_DENIED))
    );

    assert!(extras.precompacted_extensions.len() <= 128);
    assert!(
        extras
            .precompacted_extensions
            .iter()
            .any(|e| e.extension == "(other)")
    );
    let actual_ext_total_bytes: u64 = extras
        .precompacted_extensions
        .iter()
        .map(|e| e.total_bytes)
        .sum();
    let actual_ext_total_files: u64 = extras
        .precompacted_extensions
        .iter()
        .map(|e| e.file_count)
        .sum();
    assert_eq!(actual_ext_total_bytes, expected_ext_total_bytes);
    assert_eq!(actual_ext_total_files, expected_ext_total_files);
    assert!(serde_json::to_vec(&extras).unwrap().len() <= 64 * 1024);
}

#[test]
fn high_priority_provenance_survives_leaf_flood_and_ipc_trimming() {
    let mut extras = DiskTreeScanExtras::default();

    // Flood past MAX_IPC_PROVENANCE_ENTRIES (32_000) with leaf flags.
    let mut leaf_children = Vec::new();
    for i in 0..(MAX_IPC_PROVENANCE_ENTRIES + 500) {
        let flag = if i % 2 == 0 {
            NodeProvenanceFlags::HARDLINK_DUPLICATE
        } else {
            NodeProvenanceFlags::SPARSE_FILE
        };
        let path = PathBuf::from(format!("/scan/leaf_{i:06}.bin"));
        extras.record_provenance(path.clone(), flag);
        if i < 64 {
            leaf_children.push(DiskTreeNode {
                name: format!("leaf_{i:06}.bin"),
                path,
                size_bytes: 4096,
                apparent_bytes: 4096,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: None,
                children: Vec::new(),
            });
        }
    }
    assert_eq!(extras.provenance_by_path.len(), MAX_IPC_PROVENANCE_ENTRIES);

    // High-priority entries added AFTER the leaf cap is reached must never be dropped.
    let denied_path = PathBuf::from("/scan/nested/denied_dir");
    let skipped_mount_path = PathBuf::from("/scan/nested/mnt_other");
    let cloud_path = PathBuf::from("/scan/nested/cloud.bin");
    let reflink_path = PathBuf::from("/scan/nested/worktree_nm");
    extras.record_provenance(denied_path.clone(), NodeProvenanceFlags::PERMISSION_DENIED);
    extras.record_provenance(
        skipped_mount_path.clone(),
        NodeProvenanceFlags::SKIPPED_MOUNT,
    );
    extras.record_provenance(cloud_path.clone(), NodeProvenanceFlags::CLOUD_PLACEHOLDER);
    extras.record_provenance(
        reflink_path.clone(),
        NodeProvenanceFlags::REFLINK_RECLAIMABLE,
    );

    assert_eq!(
        extras.provenance_by_path.get(&denied_path),
        Some(&NodeProvenanceFlags::PERMISSION_DENIED)
    );
    assert_eq!(
        extras.provenance_by_path.get(&skipped_mount_path),
        Some(&NodeProvenanceFlags::SKIPPED_MOUNT)
    );
    assert_eq!(
        extras.provenance_by_path.get(&cloud_path),
        Some(&NodeProvenanceFlags::CLOUD_PLACEHOLDER)
    );
    assert_eq!(
        extras.provenance_by_path.get(&reflink_path),
        Some(&NodeProvenanceFlags::REFLINK_RECLAIMABLE)
    );

    // Merging a worker accumulator with high-priority entries into a saturated destination must
    // also retain them.
    let mut merged = DiskTreeScanExtras::default();
    for i in 0..(MAX_IPC_PROVENANCE_ENTRIES + 10) {
        merged.record_provenance(
            PathBuf::from(format!("/scan/dst_leaf_{i:06}.bin")),
            NodeProvenanceFlags::HARDLINK_DUPLICATE,
        );
    }
    let mut src = DiskTreeScanExtras::default();
    let merged_mount = PathBuf::from("/scan/nested/merged_mount");
    src.record_provenance(merged_mount.clone(), NodeProvenanceFlags::SKIPPED_MOUNT);
    super::aggregation::merge_scan_extras(&mut merged, src);
    assert_eq!(
        merged.provenance_by_path.get(&merged_mount),
        Some(&NodeProvenanceFlags::SKIPPED_MOUNT)
    );

    // Priority-ordered trimming in `compact_disk_extras_for_ipc` must keep deeper high-priority
    // nodes even when shallow leaf nodes exceed the limit.
    let nested_dir = DiskTreeNode {
        name: "nested".to_string(),
        path: PathBuf::from("/scan/nested"),
        size_bytes: 0,
        apparent_bytes: 0,
        file_count: 0,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: [
            denied_path.clone(),
            skipped_mount_path.clone(),
            cloud_path.clone(),
            reflink_path.clone(),
        ]
        .into_iter()
        .map(|p| DiskTreeNode {
            name: p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            path: p,
            size_bytes: 0,
            apparent_bytes: 0,
            file_count: 0,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        })
        .collect(),
    };
    leaf_children.push(nested_dir);
    let tree = DiskTreeNode {
        name: "scan".to_string(),
        path: PathBuf::from("/scan"),
        size_bytes: 0,
        apparent_bytes: 0,
        file_count: 64,
        dir_count: 2,
        is_dir: true,
        modified_at: None,
        children: leaf_children,
    };

    assert!(compact_disk_extras_for_ipc(
        &tree,
        &mut extras,
        6,
        128,
        128 * 1024
    ));
    assert_eq!(extras.provenance_by_path.len(), 6);
    for (path, expected) in [
        (&denied_path, NodeProvenanceFlags::PERMISSION_DENIED),
        (&skipped_mount_path, NodeProvenanceFlags::SKIPPED_MOUNT),
        (&cloud_path, NodeProvenanceFlags::CLOUD_PLACEHOLDER),
        (&reflink_path, NodeProvenanceFlags::REFLINK_RECLAIMABLE),
    ] {
        assert_eq!(
            extras.provenance_by_path.get(path),
            Some(&expected),
            "expected high-priority flag {expected:?} for {}",
            path.display()
        );
    }
}
