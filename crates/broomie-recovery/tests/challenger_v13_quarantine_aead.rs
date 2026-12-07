#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
#[cfg(unix)]
use broomie_recovery::RecoveryError;
use broomie_recovery::{
    BQV_CHUNK_SIZE, ConflictPolicy, QuarantineMetadata, QuarantineProtectOutcome,
    QuarantineRestoreRequest, quarantine_file, restore_quarantined_file,
};
use tempfile::TempDir;

fn test_paths(temp: &TempDir) -> StandardPaths {
    StandardPaths::for_home(temp.path().join("home"))
}

fn make_restore_req(
    outcome: &QuarantineProtectOutcome,
    dest_override: Option<PathBuf>,
) -> QuarantineRestoreRequest {
    QuarantineRestoreRequest {
        entry_id: outcome.entry_id.clone(),
        original_path: outcome.original_path.clone(),
        quarantine_path: outcome.quarantine_path.clone(),
        blake3_hex: outcome.blake3_hex.clone(),
        size_bytes: outcome.size_bytes,
        unix_mode: outcome.unix_mode,
        dest_override,
    }
}

fn assert_restore_fails_cleanly(
    req: &QuarantineRestoreRequest,
    paths: &StandardPaths,
    dest_dir: &Path,
    label: &str,
) {
    let before_count = fs::read_dir(dest_dir).unwrap().count();
    let res = restore_quarantined_file(req, paths, ConflictPolicy::Rename, false);
    assert!(res.is_err(), "expected failure for {label}, got {res:?}");
    let after_count = fs::read_dir(dest_dir).unwrap().count();
    assert_eq!(
        before_count, after_count,
        "partial or temp file leaked in dest_dir for {label}"
    );
}

#[test]
fn quarantine_aead_one_bit_flips_truncation_append_swap_and_aad_tamper_fail_closed() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_paths(&temp);

    // Build a 2-chunk payload (64 KiB + 1024 bytes) so we can tamper both chunks and swap them.
    let payload_len = BQV_CHUNK_SIZE + 1024;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i.wrapping_mul(73) ^ (i >> 5)) & 0xff) as u8)
        .collect();

    let src_dir = temp.path().join("src");
    fs::create_dir_all(&src_dir).expect("mkdir src");
    let src = src_dir.join("two_chunks.bin");
    fs::write(&src, &payload).expect("write src");

    let outcome = quarantine_file(
        &src,
        &paths,
        QuarantineMetadata {
            entry_id: "challenger-aead-01".to_string(),
            reason: "challenger probe".to_string(),
            rule_id: "CHAL-01".to_string(),
            severity: "high".to_string(),
        },
    )
    .expect("quarantine 2-chunk file");

    let orig_bqv = fs::read(&outcome.quarantine_path).expect("read .bqv");
    let dest_dir = temp.path().join("dest");
    fs::create_dir_all(&dest_dir).expect("mkdir dest");

    // Layout: [4B magic][12B nonce][4B len0][len0 bytes chunk0][4B len1][len1 bytes chunk1]
    let len0 = u32::from_le_bytes(orig_bqv[16..20].try_into().unwrap()) as usize;
    let chunk0_frame_start = 16;
    let chunk0_ct_start = 20;
    let chunk0_tag_start = chunk0_ct_start + BQV_CHUNK_SIZE;
    let chunk1_frame_start = chunk0_ct_start + len0;
    let len1 = u32::from_le_bytes(
        orig_bqv[chunk1_frame_start..chunk1_frame_start + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let chunk1_ct_start = chunk1_frame_start + 4;
    let chunk1_tag_start = chunk1_ct_start + 1024;
    assert_eq!(chunk1_ct_start + len1, orig_bqv.len());

    // 1. 1-bit flip across EVERY byte of magic (0..4)
    for i in 0..4 {
        let mut buf = orig_bqv.clone();
        buf[i] ^= 0x01;
        fs::write(&outcome.quarantine_path, &buf).unwrap();
        let req = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        assert_restore_fails_cleanly(&req, &paths, &dest_dir, &format!("magic byte {i}"));
    }

    // 2. 1-bit flip across EVERY byte of base nonce (4..16)
    for i in 4..16 {
        let mut buf = orig_bqv.clone();
        buf[i] ^= 0x80;
        fs::write(&outcome.quarantine_path, &buf).unwrap();
        let req = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        assert_restore_fails_cleanly(&req, &paths, &dest_dir, &format!("nonce byte {i}"));
    }

    // 3. 1-bit flip across chunk_len bytes (both shrinking/growing within bounds and overflowing)
    for bit in [0x01u8, 0x02, 0x80] {
        for off in 0..4 {
            let mut buf = orig_bqv.clone();
            buf[chunk0_frame_start + off] ^= bit;
            fs::write(&outcome.quarantine_path, &buf).unwrap();
            let req = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
            assert_restore_fails_cleanly(
                &req,
                &paths,
                &dest_dir,
                &format!("chunk0_len byte {off} mask {bit:#x}"),
            );
        }
    }

    // 4. 1-bit flip in chunk0 & chunk1 ciphertext
    for &idx in &[
        chunk0_ct_start,
        chunk0_ct_start + BQV_CHUNK_SIZE / 2,
        chunk0_tag_start - 1,
        chunk1_ct_start,
        chunk1_ct_start + 512,
        chunk1_tag_start - 1,
    ] {
        let mut buf = orig_bqv.clone();
        buf[idx] ^= 0x04;
        fs::write(&outcome.quarantine_path, &buf).unwrap();
        let req = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        assert_restore_fails_cleanly(&req, &paths, &dest_dir, &format!("ct offset {idx}"));
    }

    // 5. 1-bit flip across EVERY byte of Poly1305 tags (chunk 0 and chunk 1)
    for i in 0..16 {
        let mut buf0 = orig_bqv.clone();
        buf0[chunk0_tag_start + i] ^= 0x10;
        fs::write(&outcome.quarantine_path, &buf0).unwrap();
        let req = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        assert_restore_fails_cleanly(&req, &paths, &dest_dir, &format!("chunk0 tag byte {i}"));

        let mut buf1 = orig_bqv.clone();
        buf1[chunk1_tag_start + i] ^= 0x20;
        fs::write(&outcome.quarantine_path, &buf1).unwrap();
        assert_restore_fails_cleanly(&req, &paths, &dest_dir, &format!("chunk1 tag byte {i}"));
    }

    // 6. Swapped chunks (chunk1 frame placed before chunk0 frame)
    {
        let mut swapped = Vec::with_capacity(orig_bqv.len());
        swapped.extend_from_slice(&orig_bqv[..16]);
        swapped.extend_from_slice(&orig_bqv[chunk1_frame_start..]);
        swapped.extend_from_slice(&orig_bqv[chunk0_frame_start..chunk1_frame_start]);
        fs::write(&outcome.quarantine_path, &swapped).unwrap();
        let req = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        assert_restore_fails_cleanly(&req, &paths, &dest_dir, "swapped chunks");
    }

    // 7. Truncated tail chunk (1 byte short, mid-chunk, and exact chunk boundary)
    for trunc_len in [
        orig_bqv.len() - 1,
        chunk1_ct_start + 100,
        chunk1_frame_start,
        16,
    ] {
        fs::write(&outcome.quarantine_path, &orig_bqv[..trunc_len]).unwrap();
        let req = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        assert_restore_fails_cleanly(
            &req,
            &paths,
            &dest_dir,
            &format!("truncated to {trunc_len}"),
        );
    }

    // 8. Extra appended trailing bytes (1 byte and full duplicate chunk1 frame)
    {
        let mut extra1 = orig_bqv.clone();
        extra1.push(0xAA);
        fs::write(&outcome.quarantine_path, &extra1).unwrap();
        let req = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        assert_restore_fails_cleanly(&req, &paths, &dest_dir, "appended 1 byte");

        let mut extra_chunk = orig_bqv.clone();
        extra_chunk.extend_from_slice(&orig_bqv[chunk1_frame_start..]);
        fs::write(&outcome.quarantine_path, &extra_chunk).unwrap();
        assert_restore_fails_cleanly(&req, &paths, &dest_dir, "appended duplicate chunk");
    }

    // 9. Restore intact .bqv and test AAD tampering across entry_id, original_path, blake3_hex, size_bytes
    fs::write(&outcome.quarantine_path, &orig_bqv).unwrap();
    {
        let mut bad_id = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        bad_id.entry_id = "challenger-aead-02".to_string();
        assert_restore_fails_cleanly(&bad_id, &paths, &dest_dir, "AAD entry_id mismatch");

        let mut bad_path = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        bad_path.original_path = src_dir.join("tampered.bin");
        assert_restore_fails_cleanly(&bad_path, &paths, &dest_dir, "AAD original_path mismatch");

        let mut bad_hash = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        let mut chars: Vec<char> = bad_hash.blake3_hex.chars().collect();
        chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
        bad_hash.blake3_hex = chars.into_iter().collect();
        assert_restore_fails_cleanly(&bad_hash, &paths, &dest_dir, "AAD blake3_hex mismatch");

        let mut bad_size = make_restore_req(&outcome, Some(dest_dir.join("out.bin")));
        bad_size.size_bytes += 1;
        assert_restore_fails_cleanly(&bad_size, &paths, &dest_dir, "AAD size_bytes mismatch");
    }

    // Sanity: valid restore still succeeds 100% byte-for-byte after all failed probes.
    let valid_req = make_restore_req(&outcome, Some(dest_dir.join("restored_valid.bin")));
    let restored = restore_quarantined_file(&valid_req, &paths, ConflictPolicy::Rename, false)
        .expect("valid restore must succeed");
    assert_eq!(fs::read(&restored.destination).unwrap(), payload);
}

#[cfg(unix)]
#[test]
fn quarantine_rejects_symlink_src_and_symlink_dest_escapes() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new().expect("tempdir");
    let paths = test_paths(&temp);

    let real_file = temp.path().join("victim.txt");
    fs::write(&real_file, b"sensitive-payload").expect("write victim");

    // 1. Symlink src rejected
    let sym_src = temp.path().join("sym_src.txt");
    symlink(&real_file, &sym_src).expect("symlink src");
    let err_src = quarantine_file(
        &sym_src,
        &paths,
        QuarantineMetadata {
            entry_id: "sym-src".to_string(),
            reason: "probe".to_string(),
            rule_id: "P".to_string(),
            severity: "low".to_string(),
        },
    )
    .expect_err("symlink src must be rejected");
    assert!(matches!(err_src, RecoveryError::UnsafeTargetPath { .. }));
    assert!(real_file.exists());

    // 2. Symlinked parent directory pointing to /etc rejected as src
    let sym_etc_parent = temp.path().join("sym_etc");
    symlink("/etc", &sym_etc_parent).expect("symlink /etc");
    if Path::new("/etc/hosts").exists() {
        let err_parent = quarantine_file(
            &sym_etc_parent.join("hosts"),
            &paths,
            QuarantineMetadata {
                entry_id: "sym-parent-src".to_string(),
                reason: "probe".to_string(),
                rule_id: "P".to_string(),
                severity: "low".to_string(),
            },
        )
        .expect_err("symlinked /etc parent src must be rejected");
        assert!(matches!(err_parent, RecoveryError::UnsafeTargetPath { .. }));
    }

    // Quarantine real_file legitimately for dest escape probes.
    let out = quarantine_file(
        &real_file,
        &paths,
        QuarantineMetadata {
            entry_id: "dest-escape-test".to_string(),
            reason: "probe".to_string(),
            rule_id: "P".to_string(),
            severity: "medium".to_string(),
        },
    )
    .expect("quarantine real_file");

    // 3a. dest_override with symlinked dir -> /etc
    let res_etc = restore_quarantined_file(
        &make_restore_req(&out, Some(sym_etc_parent.join("evil_restore.txt"))),
        &paths,
        ConflictPolicy::Rename,
        false,
    );
    assert!(
        matches!(res_etc, Err(RecoveryError::UnsafeTargetPath { .. })),
        "dest symlink escape to /etc must fail: {res_etc:?}"
    );

    // 3b. dest_override with dangling symlinked intermediate dir -> /etc/nonexistent_dir
    let sym_dangling_dir = temp.path().join("sym_dangling_dir");
    symlink("/etc/broomie_nonexistent_dir_xyz", &sym_dangling_dir).expect("dangling dir symlink");
    let res_dangling_dir = restore_quarantined_file(
        &make_restore_req(&out, Some(sym_dangling_dir.join("sub/evil.txt"))),
        &paths,
        ConflictPolicy::Rename,
        false,
    );
    assert!(
        matches!(
            res_dangling_dir,
            Err(RecoveryError::UnsafeTargetPath { .. })
        ),
        "dangling dir symlink escape must fail: {res_dangling_dir:?}"
    );

    // 3c. dest_override with symlinked dir pointing into quarantine vault
    let sym_vault = temp.path().join("sym_vault");
    symlink(paths.data_dir.join("quarantine"), &sym_vault).expect("symlink vault");
    let res_vault = restore_quarantined_file(
        &make_restore_req(&out, Some(sym_vault.join("evil_in_vault.txt"))),
        &paths,
        ConflictPolicy::Rename,
        false,
    );
    assert!(
        matches!(res_vault, Err(RecoveryError::UnsafeTargetPath { .. })),
        "dest symlink escape into quarantine vault must fail: {res_vault:?}"
    );

    // 3d. dest_override leaf is a symlink to /etc/passwd
    if Path::new("/etc/passwd").exists() {
        let leaf_dir = temp.path().join("leaf_test");
        fs::create_dir_all(&leaf_dir).unwrap();
        let leaf_link = leaf_dir.join("passwd_link");
        symlink("/etc/passwd", &leaf_link).expect("leaf symlink");
        let res_leaf = restore_quarantined_file(
            &make_restore_req(&out, Some(leaf_link)),
            &paths,
            ConflictPolicy::Rename,
            false,
        );
        assert!(
            matches!(res_leaf, Err(RecoveryError::UnsafeTargetPath { .. })),
            "leaf symlink to /etc/passwd must fail: {res_leaf:?}"
        );
    }
}

#[test]
fn quarantine_boundary_sizes_empty_and_64kib_edges_preserve_bytes_and_mode() {
    let temp = TempDir::new().expect("tempdir");
    let paths = test_paths(&temp);
    let src_dir = temp.path().join("boundaries");
    let restore_dir = temp.path().join("restored");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&restore_dir).unwrap();

    let sizes_and_modes: &[(usize, u32)] = &[
        (0, 0o600),
        (1, 0o640),
        (BQV_CHUNK_SIZE - 1, 0o644),
        (BQV_CHUNK_SIZE, 0o750),
        (BQV_CHUNK_SIZE + 1, 0o755),
        (BQV_CHUNK_SIZE * 2, 0o640),
        (BQV_CHUNK_SIZE * 2 + 1, 0o600),
    ];

    for (idx, &(size, _mode)) in sizes_and_modes.iter().enumerate() {
        let payload: Vec<u8> = (0..size)
            .map(|i| ((i.wrapping_mul(131) + idx * 17) & 0xff) as u8)
            .collect();
        let expected_hash = blake3::hash(&payload).to_hex().to_string();

        let src = src_dir.join(format!("boundary_{size}.bin"));
        fs::write(&src, &payload).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&src, fs::Permissions::from_mode(_mode)).unwrap();
        }

        let out = quarantine_file(
            &src,
            &paths,
            QuarantineMetadata {
                entry_id: format!("boundary-{size}"),
                reason: "boundary".to_string(),
                rule_id: "BND".to_string(),
                severity: "low".to_string(),
            },
        )
        .expect("quarantine boundary file");
        assert!(!src.exists());
        assert_eq!(out.size_bytes, size as u64);
        assert_eq!(out.blake3_hex, expected_hash);

        let dest = restore_dir.join(format!("boundary_{size}.bin"));
        let restored = restore_quarantined_file(
            &make_restore_req(&out, Some(dest.clone())),
            &paths,
            ConflictPolicy::Rename,
            false,
        )
        .expect("restore boundary file");
        assert_eq!(restored.bytes_written, size as u64);
        assert_eq!(restored.blake3_hex, expected_hash);
        assert_eq!(fs::read(&restored.destination).unwrap(), payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let got_mode = fs::metadata(&restored.destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(got_mode, _mode, "unix mode mismatch for size {size}");
        }
    }
}
