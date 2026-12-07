#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use broomie_analyzer::{
    BkTree, MAX_BLOCK_UNCOMPRESSED_BYTES, MAX_NCDU_DEPTH, MAX_NCDU_NODES, MediaDuplicateGroup,
    MediaItem, MediaKind, NodeProvenanceFlags, OutOfCoreSnapshotReader, SmartSelectStrategy,
    build_disk_tree_from_extended_mft_records, build_disk_tree_from_extended_mft_slice,
    export_ncdu_binary, export_ncdu_json, hamming_distance, import_ncdu_binary, import_ncdu_json,
    parse_extended_mft_records_from_slice, plan_extent_dedupe_chunks, select_media_similars,
};
use broomie_platform::zstd_frame::{compress_zstd_frame, decompress_zstd_frame};
use chrono::{TimeZone, Utc};

const MIB: u64 = 1024 * 1024;

// ===========================================================================
// 1. broomie_platform::zstd_frame Adversarial Probes
// ===========================================================================

#[test]
fn challenger_zstd_truncated_frames_and_bad_headers() {
    // Build a multi-block payload (> 256 KiB) with mixed RLE, compressible, and high-entropy data.
    let mut payload = Vec::with_capacity(300 * 1024);
    payload.extend(std::iter::repeat_n(0x42u8, 131_072)); // exact 128 KiB RLE block
    for i in 0..2500usize {
        payload.extend_from_slice(
            format!("record/{i:04}/alpha_beta_gamma_delta_{}\n", i % 37).as_bytes(),
        );
    }
    let mut rng = 0xCAFE_BABE_1234_5678u64;
    for _ in 0..40_000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        payload.push((rng & 0xFF) as u8);
    }

    let comp = compress_zstd_frame(&payload);
    assert_eq!(&comp[..4], &[0x28, 0xB5, 0x2F, 0xFD]);

    // Truncated prefixes: every byte in the frame header/first block, around block boundaries,
    // and the trailing bytes (checksum/end) must fail cleanly without panicking.
    let mut cuts: Vec<usize> = (0..comp.len().min(512)).collect();
    for mid in (512..comp.len().saturating_sub(512)).step_by(256) {
        cuts.push(mid);
    }
    for tail in comp.len().saturating_sub(512)..comp.len() {
        cuts.push(tail);
    }
    for cut in cuts {
        assert!(
            decompress_zstd_frame(&comp[..cut], payload.len() + 1024).is_err(),
            "truncated Zstd frame at byte {cut}/{} must fail",
            comp.len()
        );
    }

    // Corrupt XXH64 checksum: flipping any bit in the last 4 bytes must fail.
    for offset_from_end in 1..=4 {
        let mut bad_crc = comp.clone();
        let idx = bad_crc.len() - offset_from_end;
        bad_crc[idx] ^= 0x01;
        assert!(
            decompress_zstd_frame(&bad_crc, payload.len() + 1024).is_err(),
            "checksum bit flip at -{offset_from_end} must fail"
        );
    }

    // Reserved/unused bits set in Frame_Header_Descriptor (bits 3 or 4).
    let mut bad_fhd = comp.clone();
    bad_fhd[4] |= 0x10;
    assert!(decompress_zstd_frame(&bad_fhd, payload.len() + 1024).is_err());
    let mut bad_fhd2 = comp.clone();
    bad_fhd2[4] |= 0x08;
    assert!(decompress_zstd_frame(&bad_fhd2, payload.len() + 1024).is_err());

    // Unsupported non-zero dictionary ID must fail cleanly.
    let mut with_dict = vec![0x28, 0xB5, 0x2F, 0xFD, 0x21, 0x01, 0x00, 0x01, 0x00, 0x00];
    with_dict.extend_from_slice(&[0u8; 4]);
    assert!(decompress_zstd_frame(&with_dict, 1024).is_err());

    // Reserved block type 3 must fail cleanly.
    // Magic + FHD(single_segment=1, fcs=0) + FCS=0 + BlockHdr(last=1, type=3, size=0)
    let reserved_blk = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x07, 0x00, 0x00];
    assert!(decompress_zstd_frame(&reserved_blk, 1024).is_err());
}

#[test]
fn challenger_zstd_decompression_bomb_and_corrupt_fse_huffman() {
    // 1. Declared Frame_Content_Size > max_output_bytes (u64::MAX bomb).
    // Magic + FHD(fcs_flag=3 -> 8-byte FCS, single_segment=1 -> 0b1110_0000 = 0xE0) + u64::MAX
    let mut fcs_bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0xE0];
    fcs_bomb.extend_from_slice(&u64::MAX.to_le_bytes());
    fcs_bomb.extend_from_slice(&[0x01, 0x00, 0x00]); // empty last raw block
    assert!(decompress_zstd_frame(&fcs_bomb, 1024 * 1024).is_err());

    // 2. Streaming frame without FCS (fcs_flag=0, single_segment=0) containing RLE blocks > max_output_bytes.
    let mut rle_bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x38]; // window=128KiB, no FCS, no crc
    // First block: not last, RLE (type=1), size=65536 (0x10000 << 3 | 0b010 = 0x080002)
    let bh1: u32 = (65_536 << 3) | (1 << 1);
    rle_bomb.extend_from_slice(&bh1.to_le_bytes()[..3]);
    rle_bomb.push(b'Z');
    // Second block: last, RLE, size=65536
    let bh2: u32 = (65_536 << 3) | (1 << 1) | 1;
    rle_bomb.extend_from_slice(&bh2.to_le_bytes()[..3]);
    rle_bomb.push(b'Z');
    assert!(decompress_zstd_frame(&rle_bomb, 100_000).is_err());
    assert_eq!(
        decompress_zstd_frame(&rle_bomb, 131_072).expect("exact 128KiB RLE"),
        vec![b'Z'; 131_072]
    );

    // 3. Corrupt compressed block headers:
    // (a) Treeless literals (lit_type=3) on first block without prior Huffman table.
    let treeless_first = [
        0x28,
        0xB5,
        0x2F,
        0xFD,
        0x20,
        0x04, // single_segment, fcs=4
        (5u32 << 3 | (2 << 1) | 1) as u8,
        0x00,
        0x00, // compressed block len=5, last=1
        0x43, // lit_type=3 (treeless), size_fmt=0 -> 3-byte header
        0x00,
        0x00,
        0x01,
        0x00,
    ];
    assert!(decompress_zstd_frame(&treeless_first, 1024).is_err());

    // (b) Corrupt Huffman header: header_byte = 0 (invalid 0-byte FSE weight payload)
    let bad_huff_zero = [
        0x28,
        0xB5,
        0x2F,
        0xFD,
        0x20,
        0x04,
        (6u32 << 3 | (2 << 1) | 1) as u8,
        0x00,
        0x00,
        0x42, // lit_type=2 (compressed), size_fmt=0, regen=4, comp=1
        0x04,
        0x00,
        0x00, // wait: (4<<4)|(1<<14) = 0x4042 -> 0x42, 0x40, 0x00
        0x00, // huff header_byte = 0
        0x00,
    ];
    assert!(decompress_zstd_frame(&bad_huff_zero, 1024).is_err());

    // (c) Direct Huffman weights summing to non-power-of-two remainder / weight > 11.
    // header_byte = 128 (2 symbols: weight[0] = 15 > 11, weight[1] = 15)
    let bad_huff_direct = [
        0x28,
        0xB5,
        0x2F,
        0xFD,
        0x20,
        0x04,
        (6u32 << 3 | (2 << 1) | 1) as u8,
        0x00,
        0x00,
        0x42,
        0x80,
        0x00, // regen=4, comp=2 -> (4<<4)|(2<<14)|2 = 0x8042
        128,
        0xFF,
        0x00,
    ];
    assert!(decompress_zstd_frame(&bad_huff_direct, 1024).is_err());

    // (d) FSE Repeat_Mode (3) on first block without prior FSE table.
    // Raw literals (len=1, byte='a'), seq_count=1, modes=(3<<6) = 0xC0
    let fse_repeat_first = [
        0x28,
        0xB5,
        0x2F,
        0xFD,
        0x20,
        0x04,
        (6u32 << 3 | (2 << 1) | 1) as u8,
        0x00,
        0x00,
        0x08, // raw lit len=1 (1<<3)
        b'a',
        0x01, // num_sequences = 1
        0xC0, // ll_mode=3 (repeat), of_mode=0, ml_mode=0
        0x01,
        0x01,
    ];
    assert!(decompress_zstd_frame(&fse_repeat_first, 1024).is_err());

    // (e) Corrupt custom FSE table with accuracy_log > max_log (accuracy_log nibble = 15 -> 20 > 9).
    let fse_bad_log = [
        0x28,
        0xB5,
        0x2F,
        0xFD,
        0x20,
        0x04,
        (7u32 << 3 | (2 << 1) | 1) as u8,
        0x00,
        0x00,
        0x08,
        b'a',
        0x01,
        0x80, // ll_mode = 2 (compressed FSE)
        0xFF, // accuracy_log nibble = 15 -> 20
        0x00,
        0x01,
    ];
    assert!(decompress_zstd_frame(&fse_bad_log, 1024).is_err());
}

#[test]
fn challenger_zstd_boundary_sizes_and_multiblock_fidelity() {
    // Test every FCS encoding boundary + single/multi-block transition (128 KiB = 131_072).
    let sizes = [
        0usize, 1, 15, 16, 255, 256, 257, 4095, 4096, 65_791, 65_792, 131_071, 131_072, 131_073,
        262_144, 262_145, 350_000,
    ];
    for &sz in &sizes {
        let mut data = Vec::with_capacity(sz);
        for i in 0..sz {
            // Mix repeating patterns + varying bytes across blocks
            let b = if (i / 4096) % 3 == 0 {
                b'K'
            } else {
                ((i.wrapping_mul(17) ^ (i >> 4)) & 0x7F) as u8
            };
            data.push(b);
        }
        let comp = compress_zstd_frame(&data);
        let dec = decompress_zstd_frame(&comp, sz + 128)
            .unwrap_or_else(|e| panic!("failed roundtrip for size {sz}: {e}"));
        assert_eq!(dec, data, "roundtrip mismatch at size {sz}");

        if sz > 0 {
            assert!(
                decompress_zstd_frame(&comp, sz - 1).is_err(),
                "max_output_bytes={}-1 must reject size {sz}",
                sz
            );
        }
    }

    // Cross-check with system `/usr/bin/zstd` if available on Linux host.
    let zstd_bin = Path::new("/usr/bin/zstd");
    if zstd_bin.is_file() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let mut corpus = Vec::with_capacity(420_000);
        // Block 1: pure RLE
        corpus.extend(std::iter::repeat_n(0x33u8, 131_072));
        // Block 2: highly structured text
        for i in 0..3000usize {
            corpus.extend_from_slice(
                format!("{{\"k\":{i},\"p\":\"/var/log/app/{}.log\"}}\n", i % 29).as_bytes(),
            );
        }
        // Block 3: mixed binary
        let mut s = 0xDEAD_BEEF_1234_5678u64;
        for _ in 0..160_000 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            corpus.push((s & 0xFF) as u8);
            if (s & 7) == 0 {
                corpus.extend_from_slice(b"BROOMIE");
            }
        }

        let pure_comp = compress_zstd_frame(&corpus);
        let mut dec_child = Command::new(zstd_bin)
            .args(["-d", "-c", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn zstd -d");
        dec_child
            .stdin
            .take()
            .unwrap()
            .write_all(&pure_comp)
            .unwrap();
        let dec_out = dec_child.wait_with_output().unwrap();
        assert!(
            dec_out.status.success(),
            "system zstd -d failed on multi-block frame: {}",
            String::from_utf8_lossy(&dec_out.stderr)
        );
        assert_eq!(dec_out.stdout, corpus);

        let mut enc_child = Command::new(zstd_bin)
            .args(["-19", "--check", "-c", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn zstd -19");
        enc_child.stdin.take().unwrap().write_all(&corpus).unwrap();
        let enc_out = enc_child.wait_with_output().unwrap();
        assert!(enc_out.status.success());
        let decoded = decompress_zstd_frame(&enc_out.stdout, corpus.len() + 1024)
            .expect("pure-Rust decoder must decode zstd -19 multi-block frame");
        assert_eq!(decoded, corpus);
    }
}

// ===========================================================================
// 2. ncdu 2.6+ (disk_snapshot.rs) Adversarial Probes
// ===========================================================================

fn make_raw_ncdu_block_entry(dir_id: u64, children: &[(&str, bool, u64, u64)]) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&dir_id.to_le_bytes());
    raw.extend_from_slice(&(children.len() as u32).to_le_bytes());
    for &(name, is_dir, size, child_dir_id) in children {
        raw.extend_from_slice(&(name.len() as u32).to_le_bytes());
        raw.extend_from_slice(name.as_bytes());
        raw.extend_from_slice(&size.to_le_bytes()); // size_bytes
        raw.extend_from_slice(&size.to_le_bytes()); // apparent_bytes
        raw.extend_from_slice(&1u64.to_le_bytes()); // file_count
        raw.extend_from_slice(&0u64.to_le_bytes()); // dir_count
        raw.push(u8::from(is_dir));
        raw.push(0); // has_mtime
        raw.extend_from_slice(&0i64.to_le_bytes()); // mtime
        raw.extend_from_slice(&child_dir_id.to_le_bytes());
    }
    raw
}

fn wrap_ncdu_binary(blocks_raw: &[Vec<u8>], dir_blocks: &[Vec<u32>], total_nodes: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut header = [0u8; 16];
    header[0..8].copy_from_slice(b"NCDU2ZST");
    header[8..10].copy_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&header);

    #[derive(serde::Serialize)]
    struct FakeBlk {
        offset: u64,
        compressed_len: u32,
        uncompressed_len: u32,
    }
    #[derive(serde::Serialize)]
    struct FakeFooter {
        root_name: String,
        root_path: PathBuf,
        size_bytes: u64,
        apparent_bytes: u64,
        file_count: u64,
        dir_count: u64,
        modified_at_secs: Option<i64>,
        total_nodes: u64,
        blocks: Vec<FakeBlk>,
        dir_blocks: Vec<Vec<u32>>,
    }

    let mut blk_entries = Vec::new();
    for raw in blocks_raw {
        let offset = out.len() as u64;
        let comp = compress_zstd_frame(raw);
        out.extend_from_slice(&comp);
        blk_entries.push(FakeBlk {
            offset,
            compressed_len: comp.len() as u32,
            uncompressed_len: raw.len() as u32,
        });
    }

    let footer = FakeFooter {
        root_name: "scan".to_string(),
        root_path: PathBuf::from("/scan"),
        size_bytes: 100,
        apparent_bytes: 100,
        file_count: 1,
        dir_count: dir_blocks.len().saturating_sub(1) as u64,
        modified_at_secs: None,
        total_nodes,
        blocks: blk_entries,
        dir_blocks: dir_blocks.to_vec(),
    };
    let footer_comp = compress_zstd_frame(&serde_json::to_vec(&footer).unwrap());
    let f_off = out.len() as u64;
    let f_len = footer_comp.len() as u64;
    out.extend_from_slice(&footer_comp);

    let mut trailer = [0u8; 20];
    trailer[0..8].copy_from_slice(&f_off.to_le_bytes());
    trailer[8..16].copy_from_slice(&f_len.to_le_bytes());
    trailer[16..20].copy_from_slice(b"NC2F");
    out.extend_from_slice(&trailer);
    out
}

#[test]
fn challenger_ncdu2_path_traversal_cycles_and_overflows() {
    // 1. Path traversal / NUL / separator child names rejected across JSON, binary import, and OOC reader.
    let bad_names = ["../etc", "a/b", "a\\b", ".", "..", "evil\0name", ""];
    for bad in bad_names {
        let json_payload = serde_json::json!([
            1,
            0,
            {"progname": "probe"},
            [{"name": "/scan"}, {"name": bad, "asize": 10, "dsize": 10}]
        ])
        .to_string();
        assert!(
            import_ncdu_json(&mut Cursor::new(json_payload.as_bytes())).is_err(),
            "import_ncdu_json must reject unsafe child name {bad:?}"
        );

        let raw_block = make_raw_ncdu_block_entry(0, &[(bad, false, 10, 0)]);
        let bin = wrap_ncdu_binary(&[raw_block], &[vec![0]], 2);
        let mut ooc = OutOfCoreSnapshotReader::open(Cursor::new(&bin)).expect("open footer");
        let root_ref = ooc.root_summary().root_dir_ref;
        assert!(
            ooc.read_dir_children(root_ref).is_err(),
            "OutOfCoreSnapshotReader must reject unsafe child name {bad:?}"
        );
        assert!(
            import_ncdu_binary(&mut Cursor::new(&bin)).is_err(),
            "import_ncdu_binary must reject unsafe child name {bad:?}"
        );
    }

    // 2. Cyclic directory indices (0 -> 0 and 0 -> 1 -> 2 -> 1).
    let self_cycle = wrap_ncdu_binary(
        &[make_raw_ncdu_block_entry(0, &[("loop", true, 0, 0)])],
        &[vec![0]],
        2,
    );
    assert!(import_ncdu_binary(&mut Cursor::new(&self_cycle)).is_err());

    let two_cycle_b0 = make_raw_ncdu_block_entry(0, &[("d1", true, 0, 1)]);
    let two_cycle_b1 = make_raw_ncdu_block_entry(1, &[("d2", true, 0, 2)]);
    let two_cycle_b2 = make_raw_ncdu_block_entry(2, &[("back", true, 0, 1)]);
    let mut combined = two_cycle_b0;
    combined.extend_from_slice(&two_cycle_b1);
    combined.extend_from_slice(&two_cycle_b2);
    let cycle_bin = wrap_ncdu_binary(&[combined], &[vec![0], vec![0], vec![0]], 4);
    assert!(import_ncdu_binary(&mut Cursor::new(&cycle_bin)).is_err());

    // 3. Truncated files & integer overflow footer/trailer offsets.
    let valid_bin = wrap_ncdu_binary(
        &[make_raw_ncdu_block_entry(0, &[("ok.txt", false, 42, 0)])],
        &[vec![0]],
        2,
    );
    for len in 0..36 {
        assert!(OutOfCoreSnapshotReader::open(Cursor::new(&valid_bin[..len])).is_err());
    }
    // Truncate right before trailer magic
    let trunc_footer = &valid_bin[..valid_bin.len() - 1];
    assert!(OutOfCoreSnapshotReader::open(Cursor::new(trunc_footer)).is_err());

    // Integer overflow in footer_offset + footer_len
    let mut overflow_trailer = valid_bin.clone();
    let t_off = overflow_trailer.len() - 20;
    overflow_trailer[t_off..t_off + 8].copy_from_slice(&(u64::MAX - 5).to_le_bytes());
    overflow_trailer[t_off + 8..t_off + 16].copy_from_slice(&16u64.to_le_bytes());
    assert!(OutOfCoreSnapshotReader::open(Cursor::new(overflow_trailer)).is_err());

    // 4. Decompression bomb block: footer claims uncompressed_len = 64, actual Zstd expands > 2 MiB.
    let bomb_raw = vec![b'A'; MAX_BLOCK_UNCOMPRESSED_BYTES + 4096];
    let bomb_comp = compress_zstd_frame(&bomb_raw);
    let mut bomb_bin = Vec::new();
    let mut hdr = [0u8; 16];
    hdr[0..8].copy_from_slice(b"NCDU2ZST");
    hdr[8..10].copy_from_slice(&1u16.to_le_bytes());
    bomb_bin.extend_from_slice(&hdr);
    let blk_off = bomb_bin.len() as u64;
    bomb_bin.extend_from_slice(&bomb_comp);
    let footer_json = serde_json::json!({
        "root_name": "scan",
        "root_path": "/scan",
        "size_bytes": 1,
        "apparent_bytes": 1,
        "file_count": 1,
        "dir_count": 0,
        "modified_at_secs": null,
        "total_nodes": 1,
        "blocks": [{"offset": blk_off, "compressed_len": bomb_comp.len() as u32, "uncompressed_len": 64u32}],
        "dir_blocks": [[0]]
    });
    let fcomp = compress_zstd_frame(&serde_json::to_vec(&footer_json).unwrap());
    let f_off = bomb_bin.len() as u64;
    let f_len = fcomp.len() as u64;
    bomb_bin.extend_from_slice(&fcomp);
    let mut tr = [0u8; 20];
    tr[0..8].copy_from_slice(&f_off.to_le_bytes());
    tr[8..16].copy_from_slice(&f_len.to_le_bytes());
    tr[16..20].copy_from_slice(b"NC2F");
    bomb_bin.extend_from_slice(&tr);

    let mut ooc_bomb = OutOfCoreSnapshotReader::open(Cursor::new(&bomb_bin)).expect("footer ok");
    let rref = ooc_bomb.root_summary().root_dir_ref;
    assert!(ooc_bomb.read_dir_children(rref).is_err());
    assert!(import_ncdu_binary(&mut Cursor::new(&bomb_bin)).is_err());
}

#[test]
fn challenger_ncdu2_depth_and_node_limits() {
    // Depth == MAX_NCDU_DEPTH (120) must succeed; MAX_NCDU_DEPTH + 1 (121) must fail.
    fn build_chain(depth: usize) -> broomie_analyzer::DiskTreeNode {
        let mut node = broomie_analyzer::DiskTreeNode {
            name: format!("d{depth}"),
            path: PathBuf::from(format!("/scan/d{depth}")),
            size_bytes: 100,
            apparent_bytes: 100,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: None,
            children: Vec::new(),
        };
        for d in (0..depth).rev() {
            node = broomie_analyzer::DiskTreeNode {
                name: if d == 0 {
                    "scan".to_string()
                } else {
                    format!("d{d}")
                },
                path: PathBuf::from(format!("/scan/d{d}")),
                size_bytes: 100,
                apparent_bytes: 100,
                file_count: 1,
                dir_count: (depth - d).saturating_sub(1) as u64,
                is_dir: true,
                modified_at: None,
                children: vec![node],
            };
        }
        node
    }

    let ok_tree = build_chain(MAX_NCDU_DEPTH);
    let mut ok_bin = Vec::new();
    export_ncdu_binary(&ok_tree, &mut ok_bin).expect("depth == MAX_NCDU_DEPTH must export");
    let imported_ok =
        import_ncdu_binary(&mut Cursor::new(&ok_bin)).expect("depth == MAX_NCDU_DEPTH must import");
    assert_eq!(imported_ok.file_count, 1);

    let mut ok_json = Vec::new();
    export_ncdu_json(&ok_tree, &mut ok_json).expect("json depth == MAX_NCDU_DEPTH");
    assert!(import_ncdu_json(&mut Cursor::new(&ok_json)).is_ok());

    let too_deep = build_chain(MAX_NCDU_DEPTH + 1);
    let mut fail_bin = Vec::new();
    assert!(export_ncdu_binary(&too_deep, &mut fail_bin).is_err());
    let mut fail_json = Vec::new();
    assert!(export_ncdu_json(&too_deep, &mut fail_json).is_err());

    // Footer claiming total_nodes > MAX_NCDU_NODES must be rejected on open.
    let over_nodes_bin = wrap_ncdu_binary(
        &[make_raw_ncdu_block_entry(0, &[("a.txt", false, 10, 0)])],
        &[vec![0]],
        (MAX_NCDU_NODES + 1) as u64,
    );
    assert!(OutOfCoreSnapshotReader::open(Cursor::new(&over_nodes_bin)).is_err());

    // Multi-block ncdu2 roundtrip (> 1 MiB raw records across > 16,000 files in 2 blocks).
    let n_files = 18_000u64;
    let mut children = Vec::with_capacity(n_files as usize);
    for i in 0..n_files {
        let fname = format!("artifact_long_filename_padding_{i:06}.bin");
        children.push(broomie_analyzer::DiskTreeNode {
            name: fname.clone(),
            path: PathBuf::from(format!("/scan/{fname}")),
            size_bytes: 64,
            apparent_bytes: 64,
            file_count: 1,
            dir_count: 0,
            is_dir: false,
            modified_at: None,
            children: Vec::new(),
        });
    }
    let big_tree = broomie_analyzer::DiskTreeNode {
        name: "scan".to_string(),
        path: PathBuf::from("/scan"),
        size_bytes: n_files * 64,
        apparent_bytes: n_files * 64,
        file_count: n_files,
        dir_count: 0,
        is_dir: true,
        modified_at: None,
        children,
    };
    let mut big_bin = Vec::new();
    export_ncdu_binary(&big_tree, &mut big_bin).expect("export multi-block ncdu2");
    let mut big_ooc =
        OutOfCoreSnapshotReader::open(Cursor::new(&big_bin)).expect("open multi-block");
    let big_summary = big_ooc.root_summary().clone();
    assert!(
        big_summary.block_count >= 2,
        "expected >= 2 blocks for > 1 MiB directory, got {}",
        big_summary.block_count
    );
    let ooc_children = big_ooc
        .read_dir_children(big_summary.root_dir_ref)
        .expect("read multi-block root children");
    assert_eq!(ooc_children.len(), n_files as usize);
    let reimported = import_ncdu_binary(&mut Cursor::new(&big_bin)).expect("import multi-block");
    assert_eq!(reimported.children.len(), n_files as usize);
    assert_eq!(reimported.size_bytes, n_files * 64);
}

// ===========================================================================
// 3. Windows $MFT Synthetic Parser Adversarial Probes
// ===========================================================================

const MFT_ATTR_STD_INFO: u32 = 0x10;
const MFT_ATTR_ATTR_LIST: u32 = 0x20;
const MFT_ATTR_FILE_NAME: u32 = 0x30;
const MFT_ATTR_DATA: u32 = 0x80;
const MFT_ATTR_END: u32 = 0xFFFF_FFFF;
const WIN_ATTR_OFFLINE: u32 = 0x0000_1000;
const WIN_ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
const WIN_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

fn build_mft_rec(frn: u32, base_frn: u64, flags: u16, usn: [u8; 2], attrs: &[Vec<u8>]) -> Vec<u8> {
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
    rec[pos..pos + 4].copy_from_slice(&MFT_ATTR_END.to_le_bytes());

    let s0 = [rec[510], rec[511]];
    let s1 = [rec[1022], rec[1023]];
    rec[0x30..0x32].copy_from_slice(&usn);
    rec[0x32..0x34].copy_from_slice(&s0);
    rec[0x34..0x36].copy_from_slice(&s1);
    rec[510..512].copy_from_slice(&usn);
    rec[1022..1024].copy_from_slice(&usn);
    rec
}

fn attr_std_info(file_attrs: u32) -> Vec<u8> {
    let len = 24 + 48;
    let mut attr = vec![0u8; len];
    attr[0..4].copy_from_slice(&MFT_ATTR_STD_INFO.to_le_bytes());
    attr[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    attr[16..20].copy_from_slice(&48u32.to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    attr[24 + 0x20..24 + 0x24].copy_from_slice(&file_attrs.to_le_bytes());
    attr
}

fn attr_list(entries: &[(u32, u64)]) -> Vec<u8> {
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

fn attr_filename(parent_frn: u64, namespace: u8, name: &str, file_attrs: u32) -> Vec<u8> {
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

fn attr_nonres_data(starting_vcn: u64, alloc: u64, real: u64, runlist: &[u8]) -> Vec<u8> {
    let run_off = 0x40usize;
    let total_len = (run_off + runlist.len() + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&MFT_ATTR_DATA.to_le_bytes());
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
fn challenger_mft_corrupt_fixup_cycles_missing_ext_sparse_and_cloud_flags() {
    // 1. Corrupt USA fixup array (sector 1 end mismatch, OOB usa_offset, wrong usa_count) must drop record safely.
    let valid_file = build_mft_rec(
        10,
        0,
        1,
        [7, 0],
        &[
            attr_filename(5, 1, "good.bin", 0),
            attr_nonres_data(0, 4096, 4096, &[0x11, 0x01, 0x10, 0x00]),
        ],
    );
    assert_eq!(
        parse_extended_mft_records_from_slice(&valid_file, 1024, 4096).len(),
        1
    );

    let mut bad_sector1 = valid_file.clone();
    bad_sector1[1022] ^= 0xFF;
    assert!(parse_extended_mft_records_from_slice(&bad_sector1, 1024, 4096).is_empty());

    let mut bad_usa_off = valid_file.clone();
    bad_usa_off[4..6].copy_from_slice(&1020u16.to_le_bytes());
    assert!(parse_extended_mft_records_from_slice(&bad_usa_off, 1024, 4096).is_empty());

    let mut bad_usa_count = valid_file.clone();
    bad_usa_count[6..8].copy_from_slice(&4u16.to_le_bytes());
    assert!(parse_extended_mft_records_from_slice(&bad_usa_count, 1024, 4096).is_empty());

    // 2. Cycle in parent FRNs (5 -> 20 -> 21 -> 20, plus self-loop 22 -> 22) must terminate cleanly.
    let r5 = build_mft_rec(5, 0, 3, [1, 0], &[attr_filename(5, 3, ".", 0)]);
    let r20 = build_mft_rec(20, 0, 3, [2, 0], &[attr_filename(5, 1, "loop_a", 0)]);
    let r21 = build_mft_rec(21, 0, 3, [3, 0], &[attr_filename(20, 1, "loop_b", 0)]);
    // Inject another directory pointing back to 20 from 21
    let mut raw_cycle = Vec::new();
    raw_cycle.extend_from_slice(&r5);
    raw_cycle.extend_from_slice(&r20);
    raw_cycle.extend_from_slice(&r21);
    let mut recs = parse_extended_mft_records_from_slice(&raw_cycle, 1024, 4096);
    // Force a cycle: r20's parent = 21 while r21's parent = 20, and r23 attaches r20 under root 5
    if let Some(rec20) = recs.iter_mut().find(|r| r.file_ref_number == 20) {
        rec20.parent_file_ref_number = 21;
    }
    let mut r23_bytes = build_mft_rec(23, 0, 3, [4, 0], &[attr_filename(5, 1, "entry", 0)]);
    let mut r23 = parse_extended_mft_records_from_slice(&r23_bytes, 1024, 4096);
    r23[0].parent_file_ref_number = 5;
    // Also force r21 under r23 so 5 -> 23 -> 21 -> 20 -> 21 is a reachable cycle!
    if let Some(rec21) = recs.iter_mut().find(|r| r.file_ref_number == 21) {
        rec21.parent_file_ref_number = 23;
    }
    recs.extend(r23);
    let (cycle_tree, _) =
        build_disk_tree_from_extended_mft_records(Path::new(r"C:\"), 5, &recs, None)
            .expect("cyclic MFT must not hang or panic");
    assert_eq!(cycle_tree.dir_count, 3);
    let _ = &mut r23_bytes;

    // 3. $ATTRIBUTE_LIST pointing to missing extension record FRN 999 + orphan extension record FRN 50 (base=888).
    let r30 = build_mft_rec(
        30,
        0,
        1,
        [5, 0],
        &[
            attr_list(&[(MFT_ATTR_DATA, 999)]),
            attr_filename(5, 1, "partial.bin", 0),
            attr_nonres_data(0, 8192, 8192, &[0x11, 0x02, 0x30, 0x00]),
        ],
    );
    let r50_orphan_ext = build_mft_rec(
        50,
        888,
        1,
        [6, 0],
        &[attr_nonres_data(0, 4096, 4096, &[0x11, 0x01, 0x40, 0x00])],
    );

    // 4. Sparse VCN=0 (100% sparse hole: 0 physical clusters, 256 KiB apparent) vs non-resident clusters.
    let r31_pure_sparse = build_mft_rec(
        31,
        0,
        1,
        [7, 0],
        &[
            attr_filename(5, 1, "hole.vhdx", 0),
            attr_nonres_data(0, 0, 262_144, &[0x01, 0x40, 0x00]),
        ],
    );
    let r32_mixed_sparse = build_mft_rec(
        32,
        0,
        1,
        [8, 0],
        &[
            attr_filename(5, 1, "mixed.img", 0),
            // 16 sparse clusters (0 phys) + 4 real clusters (16384 phys)
            attr_nonres_data(0, 16_384, 81_920, &[0x01, 0x10, 0x11, 0x04, 0x50, 0x00]),
        ],
    );

    // 5. All 3 Cloud Filter / Offline flags -> 0 allocated bytes & tracked in cloud_stats.
    let r33_cloud_recall = build_mft_rec(
        33,
        0,
        1,
        [9, 0],
        &[
            attr_std_info(WIN_ATTR_RECALL_ON_DATA_ACCESS),
            attr_filename(5, 1, "cloud1.bin", 0),
            attr_nonres_data(0, 32_768, 32_768, &[0x11, 0x08, 0x60, 0x00]),
        ],
    );
    let r34_cloud_open = build_mft_rec(
        34,
        0,
        1,
        [10, 0],
        &[
            attr_filename(5, 1, "cloud2.bin", WIN_ATTR_RECALL_ON_OPEN),
            attr_nonres_data(0, 16_384, 16_384, &[0x11, 0x04, 0x70, 0x00]),
        ],
    );
    let r35_cloud_offline = build_mft_rec(
        35,
        0,
        1,
        [11, 0],
        &[
            attr_std_info(WIN_ATTR_OFFLINE),
            attr_filename(5, 1, "cloud3.bin", 0),
            attr_nonres_data(0, 8192, 8192, &[0x11, 0x02, 0x80, 0x00]),
        ],
    );

    let mut raw_mft = Vec::new();
    for r in [
        &r5,
        &r30,
        &r50_orphan_ext,
        &r31_pure_sparse,
        &r32_mixed_sparse,
        &r33_cloud_recall,
        &r34_cloud_open,
        &r35_cloud_offline,
    ] {
        raw_mft.extend_from_slice(r);
    }

    let (tree, extras) =
        build_disk_tree_from_extended_mft_slice(&raw_mft, 1024, 4096, Path::new(r"C:\"), None)
            .expect("build tree");

    // Physical bytes: r30 (8192) + r31 (0) + r32 (16384) + cloud (0+0+0) = 24_576
    assert_eq!(tree.size_bytes, 8192 + 16_384);
    assert_eq!(
        tree.apparent_bytes,
        8192 + 262_144 + 81_920 + 32_768 + 16_384 + 8192
    );
    assert_eq!(extras.cloud_stats.placeholder_files, 3);
    assert_eq!(
        extras.cloud_stats.placeholder_apparent_bytes,
        32_768 + 16_384 + 8192
    );
    assert!(
        extras
            .provenance_by_path
            .get(&Path::new(r"C:\").join("hole.vhdx"))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
    assert!(
        extras
            .provenance_by_path
            .get(&Path::new(r"C:\").join("mixed.img"))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
    // Cloud placeholders must NOT be marked SPARSE_FILE
    assert!(
        !extras
            .provenance_by_path
            .get(&Path::new(r"C:\").join("cloud1.bin"))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::SPARSE_FILE))
    );
}

// ===========================================================================
// 5. FIDEDUPERANGE Chunk Planner, BK-Tree vs Brute Force, Zero Auto-Select
// ===========================================================================

#[test]
fn challenger_fideduperange_chunk_planner_edge_cases() {
    // 0-byte
    assert!(plan_extent_dedupe_chunks(0, 4096).is_empty());
    assert!(plan_extent_dedupe_chunks(0, 0).is_empty());

    // < 4096
    assert_eq!(plan_extent_dedupe_chunks(1, 4096), vec![(0, 1)]);
    assert_eq!(plan_extent_dedupe_chunks(4095, 4096), vec![(0, 4095)]);

    // Non-aligned tail
    assert_eq!(plan_extent_dedupe_chunks(4097, 4096), vec![(0, 4097)]);

    // 16 MiB exact and +/- 1 byte and multi-chunk boundaries
    let m16 = 16 * MIB;
    assert_eq!(plan_extent_dedupe_chunks(m16 - 1, 4096), vec![(0, m16 - 1)]);
    assert_eq!(plan_extent_dedupe_chunks(m16, 4096), vec![(0, m16)]);
    assert_eq!(
        plan_extent_dedupe_chunks(m16 + 1, 4096),
        vec![(0, m16), (m16, 1)]
    );
    assert_eq!(
        plan_extent_dedupe_chunks(3 * m16 + 777, 4096),
        vec![(0, m16), (m16, m16), (2 * m16, m16), (3 * m16, 777)]
    );

    // Edge block sizes: 0 fallback, 65536 (ARM64 64KiB page), > 16 MiB, u64::MAX
    assert_eq!(
        plan_extent_dedupe_chunks(m16 + 100, 0),
        vec![(0, m16), (m16, 100)]
    );
    assert_eq!(
        plan_extent_dedupe_chunks(m16 + 65537, 65536),
        vec![(0, m16), (m16, 65537)]
    );
    assert_eq!(
        plan_extent_dedupe_chunks(m16 + 100, 32 * MIB),
        vec![(0, m16 + 100)]
    );
    assert_eq!(
        plan_extent_dedupe_chunks(m16 + 100, u64::MAX),
        vec![(0, m16 + 100)]
    );
}

#[test]
fn challenger_bktree_vs_bruteforce_randomized_and_zero_media_autoselect() {
    // Mix random uniform hashes, close Hamming clusters, and duplicate hashes.
    let mut hashes = Vec::with_capacity(350);
    let mut seed = 0x1357_2468_9ABC_DEF0u64;
    for i in 0..350usize {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let h = if i % 7 == 0 {
            0xF0F0_0F0F_5555_AAAAu64 ^ (1u64 << (i % 64))
        } else if i % 11 == 0 {
            // Exact duplicate hashes
            0x0123_4567_89AB_CDEFu64
        } else {
            seed
        };
        hashes.push(h);
    }

    let mut tree = BkTree::new();
    assert!(tree.is_empty());
    assert!(tree.query_within(0, 64).is_empty());

    for (idx, &h) in hashes.iter().enumerate() {
        tree.insert(h, idx);
    }
    assert!(!tree.is_empty());

    for max_d in [0u32, 1, 3, 4, 7, 12, 24, 64] {
        for &qh in hashes.iter().take(60) {
            let got: BTreeSet<usize> = tree.query_within(qh, max_d).into_iter().collect();
            let expected: BTreeSet<usize> = hashes
                .iter()
                .enumerate()
                .filter(|&(_, &cand)| hamming_distance(qh, cand) <= max_d)
                .map(|(idx, _)| idx)
                .collect();
            assert_eq!(got, expected, "BkTree mismatch at max_d={max_d}");
        }
    }

    // Zero auto-select invariant + keeper preservation across all SmartSelectStrategy variants,
    // even when all items have identical metadata.
    let dt = Utc.with_ymd_and_hms(2025, 3, 1, 0, 0, 0).unwrap();
    let item = |name: &str, keep: bool| MediaItem {
        path: PathBuf::from(format!("/Pictures/{name}")),
        kind: MediaKind::Image,
        size_bytes: 500_000,
        width: Some(1920),
        height: Some(1080),
        bitrate: None,
        duration_ms: None,
        is_lossless: false,
        dhash: Some(0xABCD_1234),
        audio_key: None,
        exif_taken_at: Some(dt),
        acoustic_fp: None,
        is_recommended_keep: keep,
    };
    let group = MediaDuplicateGroup {
        kind: MediaKind::Image,
        group_key: "dhash:abcd".to_string(),
        max_hamming_distance: 2,
        items: vec![
            item("a.jpg", true),
            item("b.jpg", false),
            item("c.jpg", false),
        ],
        wasted_bytes: 1_000_000,
    };

    for strategy in [
        SmartSelectStrategy::LowestResolution,
        SmartSelectStrategy::SmallestSize,
        SmartSelectStrategy::OldestModified,
        SmartSelectStrategy::NewestModified,
        SmartSelectStrategy::PathPriority,
    ] {
        let picked = select_media_similars(std::slice::from_ref(&group), strategy, None);
        assert_eq!(
            picked.len(),
            group.items.len() - 1,
            "must preserve exactly 1 keeper under {strategy:?}"
        );
    }
}
