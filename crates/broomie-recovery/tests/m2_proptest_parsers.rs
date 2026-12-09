use std::path::Path;

use broomie_recovery::aead::{
    CHACHA20_KEY_LEN, CHACHA20_NONCE_LEN, decrypt_chacha20_poly1305, encrypt_chacha20_poly1305,
};
use broomie_recovery::fs_meta::{
    FilesystemKind, FreeExtentMap, apfs, btrfs_meta, detect_filesystem, exfat, ext_journal, fat,
    hfs, ntfs, scan_filesystem_metadata, xfs,
};
use broomie_recovery::{
    MemorySource, NsrlBloomFilter, extract_metadata_filename, extract_reference_moov_templates,
    lexical_normalize, parse_avc_sps, parse_ds_store, parse_external_carving_rules,
    parse_gnu_mapfile, parse_hevc_sps, parse_isobmff_atoms, parse_trashinfo,
    parse_windows_recycle_i, portable_name, repair_mp4_bytes, scan_mdat_nalu_samples,
};
use proptest::prelude::*;
use proptest::test_runner::Config as ProptestConfig;
use tokio_util::sync::CancellationToken;

fn fast_config() -> ProptestConfig {
    ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(fast_config())]

    #[test]
    fn arbitrary_disk_bytes_never_panic_fs_meta_parsers(data in prop::collection::vec(any::<u8>(), 0..2048)) {
        let source = MemorySource::new(data.clone());
        let cancel = CancellationToken::new();
        drop(detect_filesystem(&source));

        let mut next_id = 1u64;
        drop(scan_filesystem_metadata(&source, &mut next_id, true, &cancel));

        let mut id = 1u64;
        drop(ntfs::scan_ntfs(&source, &mut id, true, &cancel));
        drop(ntfs::decode_data_runs(&data, 4096));
        drop(fat::scan_fat(&source, FilesystemKind::Fat32, &mut id, &cancel));
        drop(exfat::scan_exfat(&source, &mut id, &cancel));
        drop(ext_journal::scan_ext(&source, FilesystemKind::Ext4, &mut id, &cancel));
        drop(hfs::scan_hfs(&source, &mut id, &cancel));
        drop(apfs::scan_apfs(&source, &mut id, &cancel));
        drop(btrfs_meta::scan_btrfs(&source, &mut id, &cancel));
        drop(xfs::scan_xfs(&source, &mut id, &cancel));

        if data.len() >= 11 {
            let cksum = fat::fat_lfn_checksum(&data[..11]);
            prop_assert_eq!(cksum, fat::fat_lfn_checksum(&data[..11]));
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic_carver_mp4_and_trash_parsers(
        data in prop::collection::vec(any::<u8>(), 0..1024),
        ext in prop::sample::select(vec!["jpg", "pdf", "mp3", "zip", "mp4", "png"]),
    ) {
        drop(parse_isobmff_atoms(&data));
        drop(scan_mdat_nalu_samples(&data, 0));
        drop(extract_reference_moov_templates(&data));
        drop(parse_avc_sps(&data));
        drop(parse_hevc_sps(&data));
        drop(extract_metadata_filename(ext, &data, 1));
        drop(parse_windows_recycle_i(&data));
        drop(parse_ds_store(&data));
        drop(NsrlBloomFilter::from_bytes(&data));

        if data.len() >= 2 {
            let mid = data.len() / 2;
            drop(repair_mp4_bytes(&data[..mid], &data[mid..]));
        }
        if let Ok(text) = std::str::from_utf8(&data) {
            drop(parse_external_carving_rules(text));
            drop(parse_trashinfo(text, Path::new("/tmp/trash"), Path::new("/tmp/trash/info/a.trashinfo")));
            drop(parse_gnu_mapfile(text, 4096, 512));
        }
    }

    #[test]
    fn free_extent_map_from_bitmap_preserves_sorted_coalesced_invariants(
        bitmap in prop::collection::vec(any::<u8>(), 0..128),
        data_start in 0u64..8192,
        cluster_shift in 9u32..=13,
        total_clusters in 0u64..2048,
        msb_first in any::<bool>(),
    ) {
        let cluster_size = 1u64 << cluster_shift;
        let source_len = data_start.saturating_add(total_clusters.saturating_mul(cluster_size));
        let map = FreeExtentMap::from_bitmap(
            &bitmap,
            data_start,
            cluster_size,
            total_clusters,
            source_len,
            msb_first,
        );

        let mut prev_end = data_start;
        let mut sum = 0u64;
        for ext in &map.free_ranges {
            prop_assert!(ext.length > 0, "empty extent emitted");
            prop_assert!(ext.offset >= prev_end, "extents must be strictly sorted and coalesced (non-adjacent)");
            let end = ext.offset.saturating_add(ext.length);
            prop_assert!(end <= source_len, "extent end {end} exceeded source_len {source_len}");
            prev_end = end.saturating_add(1);
            sum = sum.saturating_add(ext.length);
        }
        prop_assert_eq!(map.total_free_bytes(), sum);
    }

    #[test]
    fn chacha20_poly1305_roundtrip_and_single_bit_tamper_rejection(
        key in prop::array::uniform32(any::<u8>()),
        nonce in prop::array::uniform12(any::<u8>()),
        aad in prop::collection::vec(any::<u8>(), 0..128),
        plaintext in prop::collection::vec(any::<u8>(), 0..512),
        tamper_idx_seed in any::<usize>(),
        tamper_bit in 0u8..8,
    ) {
        let Ok(ct) = encrypt_chacha20_poly1305(&key, &nonce, &aad, &plaintext) else {
            prop_assert!(false, "encrypt_chacha20_poly1305 must succeed for bounded input");
            unreachable!();
        };
        prop_assert_eq!(ct.len(), plaintext.len() + 16);

        let Ok(pt) = decrypt_chacha20_poly1305(&key, &nonce, &aad, &ct) else {
            prop_assert!(false, "decrypt_chacha20_poly1305 must authenticate valid ciphertext");
            unreachable!();
        };
        prop_assert_eq!(pt, plaintext);

        // Single-bit ciphertext/tag tamper must always fail closed.
        let mut bad_ct = ct.clone();
        let idx = tamper_idx_seed % bad_ct.len();
        bad_ct[idx] ^= 1u8 << tamper_bit;
        prop_assert!(decrypt_chacha20_poly1305(&key, &nonce, &aad, &bad_ct).is_err());

        // Single-bit AAD tamper must fail closed when AAD is non-empty.
        if !aad.is_empty() {
            let mut bad_aad = aad.clone();
            let a_idx = tamper_idx_seed % bad_aad.len();
            bad_aad[a_idx] ^= 1u8 << tamper_bit;
            prop_assert!(decrypt_chacha20_poly1305(&key, &nonce, &bad_aad, &ct).is_err());
        }

        // Single-bit key tamper must fail closed.
        let mut bad_key: [u8; CHACHA20_KEY_LEN] = key;
        bad_key[tamper_idx_seed % CHACHA20_KEY_LEN] ^= 1u8 << tamper_bit;
        prop_assert!(decrypt_chacha20_poly1305(&bad_key, &nonce, &aad, &ct).is_err());

        // Single-bit nonce tamper must fail closed.
        let mut bad_nonce: [u8; CHACHA20_NONCE_LEN] = nonce;
        bad_nonce[tamper_idx_seed % CHACHA20_NONCE_LEN] ^= 1u8 << tamper_bit;
        prop_assert!(decrypt_chacha20_poly1305(&key, &bad_nonce, &aad, &ct).is_err());
    }

    #[test]
    fn nsrl_bloom_roundtrip_and_safety_path_normalizers(
        items in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..64), 1..16),
        raw_name in ".*",
    ) {
        let mut filter = NsrlBloomFilter::new_for_capacity(items.len().max(8), 0.01);
        for item in &items {
            let digest = broomie_recovery::aead::encrypt_chacha20_poly1305(
                &[0u8; 32],
                &[0u8; 12],
                item,
                &[],
            );
            prop_assert!(digest.is_ok());
            filter.insert_sha256_bytes(&broomie_core_hash_stub(item));
        }
        let encoded = filter.to_bytes();
        let decoded = NsrlBloomFilter::from_bytes(&encoded);
        prop_assert!(decoded.is_ok());

        let safe_name = portable_name(&raw_name);
        prop_assert!(!safe_name.is_empty());
        prop_assert!(!safe_name.contains('\0'));
        prop_assert!(!safe_name.contains('/'));
        prop_assert!(!safe_name.contains('\\'));
        prop_assert_ne!(safe_name.as_str(), ".");
        prop_assert_ne!(safe_name.as_str(), "..");

        if !raw_name.contains('\0') {
            drop(lexical_normalize(Path::new(&raw_name)));
        }
    }
}

fn broomie_core_hash_stub(payload: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in payload.iter().enumerate() {
        out[i % 32] ^= b.wrapping_add(i as u8);
    }
    out
}
