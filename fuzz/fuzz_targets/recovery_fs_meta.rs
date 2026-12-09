#![no_main]

use broomie_recovery::MemorySource;
use broomie_recovery::fs_meta::{
    FilesystemKind, FreeExtentMap, apfs, btrfs_meta, detect_filesystem, exfat, ext_journal, fat,
    hfs, ntfs, scan_filesystem_metadata, xfs,
};
use libfuzzer_sys::fuzz_target;
use tokio_util::sync::CancellationToken;

const MAX_FUZZ_DISK_BYTES: usize = 2 * 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > MAX_FUZZ_DISK_BYTES {
        return;
    }

    let source = MemorySource::new(data.to_vec());
    let cancel = CancellationToken::new();

    let _ = detect_filesystem(&source);

    let mut next_id = 1u64;
    let _ = scan_filesystem_metadata(&source, &mut next_id, true, &cancel);

    // Explicitly exercise each filesystem metadata parser directly regardless of boot magic.
    let mut id_ntfs = 1u64;
    let _ = ntfs::scan_ntfs(&source, &mut id_ntfs, true, &cancel);
    let _ = ntfs::decode_data_runs(data, 4096);

    for kind in [
        FilesystemKind::Fat12,
        FilesystemKind::Fat16,
        FilesystemKind::Fat32,
    ] {
        let mut id_fat = 1u64;
        let _ = fat::scan_fat(&source, kind, &mut id_fat, &cancel);
    }
    if data.len() >= 11 {
        let _ = fat::fat_lfn_checksum(&data[..11]);
    }

    let mut id_exfat = 1u64;
    let _ = exfat::scan_exfat(&source, &mut id_exfat, &cancel);

    for kind in [
        FilesystemKind::Ext2,
        FilesystemKind::Ext3,
        FilesystemKind::Ext4,
    ] {
        let mut id_ext = 1u64;
        let _ = ext_journal::scan_ext(&source, kind, &mut id_ext, &cancel);
    }

    let mut id_hfs = 1u64;
    let _ = hfs::scan_hfs(&source, &mut id_hfs, &cancel);

    let mut id_apfs = 1u64;
    let _ = apfs::scan_apfs(&source, &mut id_apfs, &cancel);

    let mut id_btrfs = 1u64;
    let _ = btrfs_meta::scan_btrfs(&source, &mut id_btrfs, &cancel);

    let mut id_xfs = 1u64;
    let _ = xfs::scan_xfs(&source, &mut id_xfs, &cancel);

    let cluster_cap = (data.len() as u64).saturating_mul(8).min(8192);
    let _ = FreeExtentMap::from_bitmap(data, 0, 4096, cluster_cap, 4 * 1024 * 1024, false);
    let _ = FreeExtentMap::from_bitmap(data, 0, 4096, cluster_cap, 4 * 1024 * 1024, true);
});
