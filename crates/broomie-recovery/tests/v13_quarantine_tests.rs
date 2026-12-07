use std::error::Error;
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

use broomie_platform::StandardPaths;
use broomie_recovery::{
    BQV_CHUNK_SIZE, BQV_MAGIC, ConflictPolicy, QUARANTINE_CIPHER_SUITE, QuarantineMetadata,
    QuarantineRestoreRequest, RecoveryError, decrypt_chacha20_poly1305, encrypt_chacha20_poly1305,
    purge_quarantined_file, quarantine_file, restore_quarantined_file,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

fn test_paths(temp: &TempDir) -> StandardPaths {
    StandardPaths::for_home(temp.path().join("home"))
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let compact: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(compact.len() % 2, 0);
    let mut out = Vec::with_capacity(compact.len() / 2);
    for i in (0..compact.len()).step_by(2) {
        out.push(u8::from_str_radix(&compact[i..i + 2], 16)?);
    }
    Ok(out)
}

fn make_restore_req(
    outcome: &broomie_recovery::QuarantineProtectOutcome,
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

#[test]
fn test_rfc8439_section_2_8_2_vector() -> TestResult {
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];

    let expected_ct = hex_to_bytes(
        "d31a8d34648e60db7b86afbc53ef7ec2\
         a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b\
         1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58\
         fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b\
         6116",
    )?;
    let expected_tag = hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691")?;

    let sealed = encrypt_chacha20_poly1305(&key, &nonce, &aad, plaintext)?;
    assert_eq!(&sealed[..plaintext.len()], expected_ct.as_slice());
    assert_eq!(&sealed[plaintext.len()..], expected_tag.as_slice());

    let opened = decrypt_chacha20_poly1305(&key, &nonce, &aad, &sealed)?;
    assert_eq!(opened.as_slice(), plaintext);

    // 1-bit tamper across ciphertext, tag, nonce, and AAD
    let mut bad_ct = sealed.clone();
    bad_ct[10] ^= 0x01;
    assert!(decrypt_chacha20_poly1305(&key, &nonce, &aad, &bad_ct).is_err());

    let mut bad_tag = sealed.clone();
    let tag_idx = bad_tag.len() - 1;
    bad_tag[tag_idx] ^= 0x01;
    assert!(decrypt_chacha20_poly1305(&key, &nonce, &aad, &bad_tag).is_err());

    let mut bad_nonce = nonce;
    bad_nonce[11] ^= 0x01;
    assert!(decrypt_chacha20_poly1305(&key, &bad_nonce, &aad, &sealed).is_err());

    let mut bad_aad = aad;
    bad_aad[0] ^= 0x01;
    assert!(decrypt_chacha20_poly1305(&key, &nonce, &bad_aad, &sealed).is_err());

    Ok(())
}

#[test]
fn test_quarantine_and_restore_multi_chunk_binary_and_text_intact() -> TestResult {
    let temp = TempDir::new()?;
    let paths = test_paths(&temp);

    // 1. Multi-chunk binary payload (> 3 chunks = ~200 KiB + odd tail bytes)
    let mut binary_payload = Vec::with_capacity(BQV_CHUNK_SIZE * 3 + 777);
    for i in 0..(BQV_CHUNK_SIZE * 3 + 777) {
        binary_payload.push(((i * 31 + (i >> 8)) & 0xff) as u8);
    }
    let expected_bin_hash = blake3::hash(&binary_payload).to_hex().to_string();

    let src_dir = temp.path().join("downloads");
    fs::create_dir_all(&src_dir)?;
    let bin_path = src_dir.join("suspicious-dropper.bin");
    fs::write(&bin_path, &binary_payload)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o750))?;
    }

    let outcome = quarantine_file(
        &bin_path,
        &paths,
        QuarantineMetadata {
            entry_id: "pup-bin-001".to_string(),
            reason: "Heuristic suspicious dropper".to_string(),
            rule_id: "PUP-001".to_string(),
            severity: "high".to_string(),
        },
    )?;

    assert!(
        !bin_path.exists(),
        "source must be unlinked after quarantine"
    );
    assert!(outcome.quarantine_path.exists(), ".bqv blob must exist");
    assert_eq!(outcome.blake3_hex, expected_bin_hash);
    assert_eq!(outcome.size_bytes, binary_payload.len() as u64);
    assert_eq!(outcome.cipher_suite, QUARANTINE_CIPHER_SUITE);
    assert_eq!(outcome.nonce_hex.len(), 24);

    let raw_bqv = fs::read(&outcome.quarantine_path)?;
    assert_eq!(&raw_bqv[..4], &BQV_MAGIC);
    assert!(
        !raw_bqv.windows(32).any(|w| w == &binary_payload[..32]),
        "plaintext must not appear verbatim in .bqv blob"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(outcome.unix_mode, 0o750);
        let q_dir_mode = fs::metadata(paths.data_dir.join("quarantine"))?
            .permissions()
            .mode()
            & 0o777;
        let key_mode = fs::metadata(paths.data_dir.join("quarantine/master.key"))?
            .permissions()
            .mode()
            & 0o777;
        let blob_mode = fs::metadata(&outcome.quarantine_path)?.permissions().mode() & 0o777;
        assert_eq!(q_dir_mode, 0o700);
        assert_eq!(key_mode, 0o600);
        assert_eq!(blob_mode, 0o600);
    }

    let req = make_restore_req(&outcome, None);
    let restored = restore_quarantined_file(&req, &paths, ConflictPolicy::Rename, false)?;
    assert_eq!(restored.destination, bin_path);
    assert_eq!(restored.bytes_written, binary_payload.len() as u64);
    assert_eq!(restored.blake3_hex, expected_bin_hash);
    assert!(!restored.skipped);
    assert!(!restored.dry_run);

    let restored_bytes = fs::read(&restored.destination)?;
    assert_eq!(restored_bytes, binary_payload);
    assert_eq!(
        blake3::hash(&restored_bytes).to_hex().to_string(),
        expected_bin_hash
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let restored_mode = fs::metadata(&restored.destination)?.permissions().mode() & 0o777;
        assert_eq!(restored_mode, 0o750);
    }

    // 2. Small text file + 0-byte empty file round-trips
    let text_path = src_dir.join("note.sh");
    let text_bytes = b"#!/bin/sh\necho 'quarantined script'\n";
    fs::write(&text_path, text_bytes)?;
    let text_out = quarantine_file(
        &text_path,
        &paths,
        QuarantineMetadata {
            entry_id: String::new(),
            reason: "unsigned script".to_string(),
            rule_id: "PUP-002".to_string(),
            severity: "medium".to_string(),
        },
    )?;
    assert!(!text_path.exists());
    let text_restored = restore_quarantined_file(
        &make_restore_req(&text_out, None),
        &paths,
        ConflictPolicy::Rename,
        false,
    )?;
    assert_eq!(fs::read(&text_restored.destination)?, text_bytes);

    let empty_path = src_dir.join("empty.txt");
    fs::write(&empty_path, b"")?;
    let empty_out = quarantine_file(
        &empty_path,
        &paths,
        QuarantineMetadata {
            entry_id: "empty-001".to_string(),
            reason: "empty marker".to_string(),
            rule_id: "PUP-003".to_string(),
            severity: "low".to_string(),
        },
    )?;
    assert_eq!(empty_out.size_bytes, 0);
    let empty_restored = restore_quarantined_file(
        &make_restore_req(&empty_out, None),
        &paths,
        ConflictPolicy::Rename,
        false,
    )?;
    assert_eq!(fs::read(&empty_restored.destination)?, b"");

    Ok(())
}

#[test]
fn test_tampered_bqv_fails_closed_with_zero_partial_destination_leak() -> TestResult {
    let temp = TempDir::new()?;
    let paths = test_paths(&temp);
    let src_dir = temp.path().join("src");
    fs::create_dir_all(&src_dir)?;
    let src = src_dir.join("multi_chunk.dat");

    // 2 chunks (> 64 KiB) so we verify chunk-0 succeeds tag check while chunk-1 fails,
    // and ensure ZERO partial bytes reach destination.
    let payload = vec![0xA5u8; BQV_CHUNK_SIZE + 4096];
    fs::write(&src, &payload)?;

    let outcome = quarantine_file(
        &src,
        &paths,
        QuarantineMetadata {
            entry_id: "tamper-test-1".to_string(),
            reason: "test".to_string(),
            rule_id: "TEST".to_string(),
            severity: "high".to_string(),
        },
    )?;

    let orig_bqv = fs::read(&outcome.quarantine_path)?;
    let dest_dir = temp.path().join("restore_out");
    fs::create_dir_all(&dest_dir)?;

    // Case 1: 1-bit flip in chunk 1 ciphertext
    let chunk0_len = u32::from_le_bytes(orig_bqv[16..20].try_into()?) as usize;
    let chunk1_ct_offset = 16 + 4 + chunk0_len + 4;
    let mut bad_ct_bqv = orig_bqv.clone();
    bad_ct_bqv[chunk1_ct_offset] ^= 0x01;
    fs::write(&outcome.quarantine_path, &bad_ct_bqv)?;

    let target1 = dest_dir.join("out1.dat");
    let res1 = restore_quarantined_file(
        &make_restore_req(&outcome, Some(target1.clone())),
        &paths,
        ConflictPolicy::Rename,
        false,
    );
    assert!(matches!(res1, Err(RecoveryError::InvalidFormat(_))));
    assert!(
        !target1.exists(),
        "must not leave partial destination file on chunk1 tamper"
    );
    assert_eq!(
        fs::read_dir(&dest_dir)?.count(),
        0,
        "dest_dir must have zero leftover temp or partial files"
    );

    // Case 2: 1-bit flip in final tag
    let mut bad_tag_bqv = orig_bqv.clone();
    let last_idx = bad_tag_bqv.len() - 1;
    bad_tag_bqv[last_idx] ^= 0x80;
    fs::write(&outcome.quarantine_path, &bad_tag_bqv)?;

    let target2 = dest_dir.join("out2.dat");
    assert!(
        restore_quarantined_file(
            &make_restore_req(&outcome, Some(target2.clone())),
            &paths,
            ConflictPolicy::Rename,
            false,
        )
        .is_err()
    );
    assert!(!target2.exists());
    assert_eq!(fs::read_dir(&dest_dir)?.count(), 0);

    // Case 3: 1-bit flip in base nonce
    let mut bad_nonce_bqv = orig_bqv.clone();
    bad_nonce_bqv[6] ^= 0x04;
    fs::write(&outcome.quarantine_path, &bad_nonce_bqv)?;

    let target3 = dest_dir.join("out3.dat");
    assert!(
        restore_quarantined_file(
            &make_restore_req(&outcome, Some(target3.clone())),
            &paths,
            ConflictPolicy::Rename,
            false,
        )
        .is_err()
    );
    assert!(!target3.exists());

    // Case 4: Tail-chunk truncation (drop chunk 1 cleanly on chunk boundary)
    let truncated_bqv = orig_bqv[..(16 + 4 + chunk0_len)].to_vec();
    fs::write(&outcome.quarantine_path, &truncated_bqv)?;

    let target4 = dest_dir.join("out4.dat");
    assert!(
        restore_quarantined_file(
            &make_restore_req(&outcome, Some(target4.clone())),
            &paths,
            ConflictPolicy::Rename,
            false,
        )
        .is_err()
    );
    assert!(!target4.exists());

    // Case 5: Trailing byte appended after valid final chunk
    let mut extended_bqv = orig_bqv.clone();
    extended_bqv.push(0x00);
    fs::write(&outcome.quarantine_path, &extended_bqv)?;
    let target5 = dest_dir.join("out5.dat");
    assert!(
        restore_quarantined_file(
            &make_restore_req(&outcome, Some(target5.clone())),
            &paths,
            ConflictPolicy::Rename,
            false,
        )
        .is_err()
    );
    assert!(!target5.exists());

    // Case 6: AAD mismatch with intact .bqv
    fs::write(&outcome.quarantine_path, &orig_bqv)?;
    let mut bad_aad_req = make_restore_req(&outcome, Some(dest_dir.join("out6.dat")));
    bad_aad_req.original_path = src_dir.join("different_name.dat");
    assert!(restore_quarantined_file(&bad_aad_req, &paths, ConflictPolicy::Rename, false).is_err());
    assert!(!dest_dir.join("out6.dat").exists());

    Ok(())
}

#[test]
fn test_quarantine_rejects_symlinks_non_regular_protected_roots_and_vault_self() -> TestResult {
    let temp = TempDir::new()?;
    let paths = test_paths(&temp);

    let real_file = temp.path().join("real.txt");
    fs::write(&real_file, b"keep me")?;

    // Directory (non-regular) rejected
    let dir_res = quarantine_file(
        temp.path(),
        &paths,
        QuarantineMetadata {
            entry_id: "dir-reject".to_string(),
            reason: "test".to_string(),
            rule_id: "TEST".to_string(),
            severity: "low".to_string(),
        },
    );
    assert!(matches!(
        dir_res,
        Err(RecoveryError::UnsafeTargetPath { .. })
    ));

    // Symlink rejected without touching target
    #[cfg(unix)]
    {
        let link_path = temp.path().join("link.txt");
        std::os::unix::fs::symlink(&real_file, &link_path)?;
        let sym_res = quarantine_file(
            &link_path,
            &paths,
            QuarantineMetadata {
                entry_id: "sym-reject".to_string(),
                reason: "test".to_string(),
                rule_id: "TEST".to_string(),
                severity: "low".to_string(),
            },
        );
        assert!(matches!(
            sym_res,
            Err(RecoveryError::UnsafeTargetPath { .. })
        ));
        assert!(real_file.exists());
        assert!(link_path.is_symlink());
    }

    // OS protected root rejected (if present on host)
    #[cfg(unix)]
    {
        let etc_hosts = Path::new("/etc/hosts");
        if etc_hosts.exists() {
            let prot_res = quarantine_file(
                etc_hosts,
                &paths,
                QuarantineMetadata {
                    entry_id: "prot-reject".to_string(),
                    reason: "test".to_string(),
                    rule_id: "TEST".to_string(),
                    severity: "low".to_string(),
                },
            );
            assert!(matches!(
                prot_res,
                Err(RecoveryError::UnsafeTargetPath { .. })
            ));
        }
    }

    // Quarantining the file creates master.key; trying to quarantine master.key or .bqv fails
    let out = quarantine_file(
        &real_file,
        &paths,
        QuarantineMetadata {
            entry_id: "ok-1".to_string(),
            reason: "test".to_string(),
            rule_id: "TEST".to_string(),
            severity: "low".to_string(),
        },
    )?;

    let master_key_path = paths.data_dir.join("quarantine/master.key");
    assert!(master_key_path.exists());
    assert!(
        quarantine_file(
            &master_key_path,
            &paths,
            QuarantineMetadata {
                entry_id: "key-reject".to_string(),
                reason: "test".to_string(),
                rule_id: "TEST".to_string(),
                severity: "low".to_string(),
            },
        )
        .is_err()
    );
    assert!(
        quarantine_file(
            &out.quarantine_path,
            &paths,
            QuarantineMetadata {
                entry_id: "blob-reject".to_string(),
                reason: "test".to_string(),
                rule_id: "TEST".to_string(),
                severity: "low".to_string(),
            },
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn test_dry_run_conflict_policy_and_purge_validation() -> TestResult {
    let temp = TempDir::new()?;
    let paths = test_paths(&temp);

    let src = temp.path().join("sample.txt");
    let payload = b"important quarantined payload";
    fs::write(&src, payload)?;

    let out = quarantine_file(
        &src,
        &paths,
        QuarantineMetadata {
            entry_id: "dryrun-001".to_string(),
            reason: "test".to_string(),
            rule_id: "TEST".to_string(),
            severity: "medium".to_string(),
        },
    )?;

    // Dry-run verifies integrity without writing destination
    let dry_res = restore_quarantined_file(
        &make_restore_req(&out, None),
        &paths,
        ConflictPolicy::Rename,
        true,
    )?;
    assert!(dry_res.dry_run);
    assert!(!dry_res.skipped);
    assert_eq!(dry_res.bytes_written, payload.len() as u64);
    assert_eq!(dry_res.destination, src);
    assert!(!src.exists(), "dry_run must not write destination");

    // Place conflicting file at original path
    fs::write(&src, b"existing file")?;

    // Skip policy leaves existing file untouched
    let skip_res = restore_quarantined_file(
        &make_restore_req(&out, None),
        &paths,
        ConflictPolicy::Skip,
        false,
    )?;
    assert!(skip_res.skipped);
    assert_eq!(skip_res.bytes_written, 0);
    assert_eq!(fs::read(&src)?, b"existing file");

    // Rename policy writes numbered copy without clobbering
    let rename_res = restore_quarantined_file(
        &make_restore_req(&out, None),
        &paths,
        ConflictPolicy::Rename,
        false,
    )?;
    assert!(!rename_res.skipped);
    assert_ne!(rename_res.destination, src);
    assert_eq!(fs::read(&rename_res.destination)?, payload);
    assert_eq!(fs::read(&src)?, b"existing file");

    // Purge rejects non-.bqv and outside files
    assert!(purge_quarantined_file(&paths.data_dir.join("quarantine/master.key"), &paths).is_err());
    assert!(purge_quarantined_file(&src, &paths).is_err());

    // Purge removes valid .bqv blob
    purge_quarantined_file(&out.quarantine_path, &paths)?;
    assert!(!out.quarantine_path.exists());
    let missing_res = restore_quarantined_file(
        &make_restore_req(&out, Some(temp.path().join("after_purge.txt"))),
        &paths,
        ConflictPolicy::Rename,
        false,
    );
    assert!(matches!(missing_res, Err(RecoveryError::NotFound(_))));

    Ok(())
}
