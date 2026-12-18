//! Comprehensive unit and synthetic disk image integration tests for `broomie-recovery`.

use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use broomie_recovery::carver::formats::FormatId;
use broomie_recovery::carver::validation::{CandidateEnd, validate_candidate};
use broomie_recovery::drives::partition::{format_mixed_endian_guid, parse_gpt, parse_mbr};
use broomie_recovery::fs_meta::fat::fat_lfn_checksum;
use broomie_recovery::fs_meta::{
    FilesystemKind, FreeExtentMap, compute_recoverability, detect_filesystem,
};
use broomie_recovery::io_engine::{MemorySource, ReadAt, ResilientReader};
use broomie_recovery::{
    AuditDeletionRef, ConflictPolicy, DestinationCheck, DiskImageMap, DiskImageRangeState,
    EncryptionStatus, Extent, PreviewKind, Recoverability, RecoveryError, RecoveryScanConfig,
    RecoverySourceKind, RecoveryTier, ScanCategories, ScanMode, SnapshotProvider, ValidationLevel,
    browse_snapshot_dir, check_destination, correlate_audit_undo_sessions, create_disk_image,
    discover_snapshots_in_roots, export_candidates, inspect_source, lexical_normalize,
    list_linux_trash_in_dir, list_macos_trash_in_dir, list_windows_trash_in_dir, parse_ds_store,
    parse_tmutil_output, parse_trashinfo, parse_vssadmin_output, parse_windows_recycle_i,
    portable_name, preview_candidate, read_sector_hex, restore_snapshot_items, restore_trash_items,
    scan_source_reader, validate_safe_restore_target, write_atomic_noclobber,
};
#[cfg(unix)]
use broomie_recovery::{scan_linux_trash_roots, scan_macos_trash_roots};
use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use image::{ImageBuffer, ImageFormat, Rgb};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

// ---------------------------------------------------------------------------
// Safety Guardrails Tests
// ---------------------------------------------------------------------------

#[test]
fn portable_name_strips_bidi_control_and_prefixes_windows_reserved() -> TestResult {
    // RTLO spoofing (`U+202E`) + control characters
    let spoofed = "invoice_\u{202E}gpj.exe\x07\u{061C}\u{2066}";
    let sanitized = portable_name(spoofed);
    assert!(!sanitized.contains('\u{202E}'));
    assert!(!sanitized.contains('\u{061C}'));
    assert!(!sanitized.contains('\u{2066}'));
    assert!(!sanitized.contains('\x07'));
    assert_eq!(sanitized, "invoice_gpj.exe");

    // Windows reserved device names (with & without extensions, mixed case)
    assert_eq!(portable_name("CON"), "_CON");
    assert_eq!(portable_name("con.txt"), "_con.txt");
    assert_eq!(portable_name("NUL"), "_NUL");
    assert_eq!(portable_name("lpt1.log"), "_lpt1.log");
    assert_eq!(portable_name("COM9"), "_COM9");

    // Empty / dot traversal fallback
    assert_eq!(portable_name(".."), "recovered");
    assert_eq!(portable_name("...   "), "recovered");

    // Long UTF-8 filename preserves char boundary and extension
    let long_name = format!("{}.png", "ă".repeat(150));
    let trunc = portable_name(&long_name);
    assert!(trunc.len() <= 200);
    assert!(trunc.ends_with(".png"));
    assert!(std::str::from_utf8(trunc.as_bytes()).is_ok());

    Ok(())
}

#[test]
fn validate_safe_restore_target_blocks_traversal_system_and_symlink_escapes() -> TestResult {
    let tmp = TempDir::new()?;

    // Null byte & parent traversal rejected
    assert!(lexical_normalize(Path::new("/tmp/foo/../bar")).is_err());
    assert!(lexical_normalize(Path::new("/tmp/foo\0bar")).is_err());
    assert!(validate_safe_restore_target(Path::new("relative/path"), &[]).is_err());

    #[cfg(unix)]
    {
        assert!(validate_safe_restore_target(Path::new("/etc/passwd"), &[]).is_err());
        assert!(validate_safe_restore_target(Path::new("/usr/bin/broomie"), &[]).is_err());

        // Symlink escape pointing into `/etc`
        let escape_link = tmp.path().join("sneaky_link");
        std::os::unix::fs::symlink("/etc", &escape_link)?;
        let res = validate_safe_restore_target(&escape_link.join("shadow"), &[]);
        assert!(res.is_err());
    }

    // Normal temp path with custom forbidden prefix check
    let forbidden = tmp.path().join("forbidden_zone");
    fs::create_dir_all(&forbidden)?;
    assert!(
        validate_safe_restore_target(&forbidden.join("out.txt"), std::slice::from_ref(&forbidden))
            .is_err()
    );

    let safe_dir = tmp.path().join("safe_restore");
    let ok = validate_safe_restore_target(&safe_dir, &[forbidden])?;
    assert_eq!(ok, safe_dir);

    Ok(())
}

#[test]
fn write_atomic_noclobber_numbers_conflicts_and_sets_0600() -> TestResult {
    let tmp = TempDir::new()?;
    let p1 = write_atomic_noclobber(tmp.path(), "report.pdf", |f| {
        use std::io::Write;
        f.write_all(b"first")?;
        Ok(())
    })?;
    let p2 = write_atomic_noclobber(tmp.path(), "report.pdf", |f| {
        use std::io::Write;
        f.write_all(b"second")?;
        Ok(())
    })?;
    let p3 = write_atomic_noclobber(tmp.path(), "report.pdf", |f| {
        use std::io::Write;
        f.write_all(b"third")?;
        Ok(())
    })?;

    assert_eq!(p1.file_name().and_then(|s| s.to_str()), Some("report.pdf"));
    assert_eq!(
        p2.file_name().and_then(|s| s.to_str()),
        Some("report (1).pdf")
    );
    assert_eq!(
        p3.file_name().and_then(|s| s.to_str()),
        Some("report (2).pdf")
    );
    assert_eq!(fs::read(&p1)?, b"first");
    assert_eq!(fs::read(&p2)?, b"second");
    assert_eq!(fs::read(&p3)?, b"third");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&p1)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    Ok(())
}

#[test]
fn check_destination_detects_same_drive_for_temp_image_and_dir() -> TestResult {
    let tmp = TempDir::new()?;
    let img = tmp.path().join("disk.img");
    fs::write(&img, vec![0u8; 4096])?;
    let out_dir = tmp.path().join("exports");
    fs::create_dir_all(&out_dir)?;

    let check = check_destination(&img, &out_dir);
    assert!(
        matches!(check, DestinationCheck::SameDrive { .. }),
        "expected SameDrive for image and dir in same temp dir, got {check:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Tier 1 Tests: FreeDesktop Trash, Windows $I v1/v2, macOS .DS_Store, Audit Undo
// ---------------------------------------------------------------------------

#[test]
fn tier1_freedesktop_trashinfo_percent_decoding_and_traversal_guard() -> TestResult {
    let tmp = TempDir::new()?;
    let trash_dir = tmp.path().join("Trash");
    fs::create_dir_all(trash_dir.join("info"))?;
    fs::create_dir_all(trash_dir.join("files"))?;

    let payload_path = trash_dir.join("files").join("my file.txt");
    fs::write(&payload_path, b"hello trash")?;

    let orig_dir = tmp.path().join("restored_home");
    fs::create_dir_all(&orig_dir)?;
    let orig_target = orig_dir.join("my file #1.txt");
    let encoded_orig = orig_target
        .to_string_lossy()
        .replace(' ', "%20")
        .replace('#', "%23");

    let info_content =
        format!("[Trash Info]\nPath={encoded_orig}\nDeletionDate=2026-12-03T10:15:30\n");
    let info_path = trash_dir.join("info").join("my file.txt.trashinfo");
    fs::write(&info_path, &info_content)?;

    let item = parse_trashinfo(&info_content, &trash_dir, &info_path)?;
    assert_eq!(item.original_path.as_ref(), Some(&orig_target));
    assert_eq!(item.name, "my file #1.txt");
    assert_eq!(item.size_bytes, 11);
    assert!(item.deleted_at.is_some());

    // Traversal attack inside .trashinfo must be rejected.
    let evil = "[Trash Info]\nPath=/tmp/safe/../../etc/passwd\nDeletionDate=2026-12-03T10:15:30\n";
    assert!(parse_trashinfo(evil, &trash_dir, &info_path).is_err());

    // Relative path inside mount trash resolves against trash_dir.parent().
    let rel_info = "[Trash Info]\nPath=subdir/photo%201.jpg\n";
    let rel_item = parse_trashinfo(rel_info, &trash_dir, &info_path)?;
    assert_eq!(
        rel_item.original_path,
        Some(tmp.path().join("subdir").join("photo 1.jpg"))
    );

    // Listing directory picks up valid item.
    let listed = list_linux_trash_in_dir(&trash_dir)?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "my file #1.txt");

    Ok(())
}

#[test]
fn tier1_windows_recycle_i_v1_and_v2_binary_fixtures() -> TestResult {
    // 2026-01-01T00:00:00Z in Windows FILETIME:
    // Unix secs = 1767225600; FILETIME = (1767225600 * 10_000_000) + 116_444_736_000_000_000
    let ft: u64 = 1767225600u64 * 10_000_000 + 116_444_736_000_000_000;

    // v1 (544 bytes fixed)
    let mut v1 = vec![0u8; 544];
    v1[0..8].copy_from_slice(&1u64.to_le_bytes());
    v1[8..16].copy_from_slice(&4096u64.to_le_bytes());
    v1[16..24].copy_from_slice(&ft.to_le_bytes());
    let path_v1 = r"C:\Users\alice\Docs\old.txt";
    for (i, unit) in path_v1.encode_utf16().enumerate() {
        v1[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let (sz1, dt1, parsed_p1) = parse_windows_recycle_i(&v1)?;
    assert_eq!(sz1, 4096);
    assert_eq!(parsed_p1, PathBuf::from(path_v1));
    assert_eq!(dt1.map(|d| d.timestamp()), Some(1767225600));

    // v2 (variable length UTF-16LE with null terminator)
    let path_v2 = r"D:\Photos\vacation_2026.jpg";
    let mut units: Vec<u16> = path_v2.encode_utf16().collect();
    units.push(0);
    let mut v2 = Vec::with_capacity(28 + units.len() * 2);
    v2.extend_from_slice(&2u64.to_le_bytes());
    v2.extend_from_slice(&99_123u64.to_le_bytes());
    v2.extend_from_slice(&ft.to_le_bytes());
    v2.extend_from_slice(&u32::try_from(units.len())?.to_le_bytes());
    for u in units {
        v2.extend_from_slice(&u.to_le_bytes());
    }
    let (sz2, dt2, parsed_p2) = parse_windows_recycle_i(&v2)?;
    assert_eq!(sz2, 99_123);
    assert_eq!(parsed_p2, PathBuf::from(path_v2));
    assert_eq!(dt2.map(|d| d.timestamp()), Some(1767225600));

    // Test directory pairing ($I + $R)
    let tmp = TempDir::new()?;
    fs::write(tmp.path().join("$IABCD"), &v2)?;
    fs::write(tmp.path().join("$RABCD"), b"jpegbytes")?;
    let win_items = list_windows_trash_in_dir(tmp.path())?;
    assert_eq!(win_items.len(), 1);
    assert_eq!(win_items[0].name, "vacation_2026.jpg");
    assert_eq!(win_items[0].size_bytes, 99_123);

    Ok(())
}

#[test]
fn tier1_macos_ds_store_bud1_btree_ptbl_ptbn_fixture() -> TestResult {
    let ds_bytes = build_synthetic_ds_store("notes.md", "Users/alice/Desktop/", "notes.md");
    let parsed = parse_ds_store(&ds_bytes)?;
    let pb = parsed
        .get("notes.md")
        .ok_or("missing notes.md in parsed .DS_Store")?;
    assert_eq!(pb.ptb_l.as_deref(), Some("Users/alice/Desktop/"));
    assert_eq!(pb.ptb_n.as_deref(), Some("notes.md"));

    // Verify list_macos_trash_in_dir integrates .DS_Store Put-Back path
    let tmp = TempDir::new()?;
    fs::write(tmp.path().join(".DS_Store"), &ds_bytes)?;
    fs::write(tmp.path().join("notes.md"), b"# My Notes")?;
    let mac_items = list_macos_trash_in_dir(tmp.path())?;
    assert_eq!(mac_items.len(), 1);
    assert_eq!(
        mac_items[0].original_path,
        Some(PathBuf::from("/Users/alice/Desktop/notes.md"))
    );

    Ok(())
}

#[test]
fn tier1_audit_undo_correlation_dry_run_and_live_restore() -> TestResult {
    let tmp = TempDir::new()?;
    let trash_dir = tmp.path().join("Trash");
    fs::create_dir_all(trash_dir.join("info"))?;
    fs::create_dir_all(trash_dir.join("files"))?;

    let restore_home = tmp.path().join("workspace");
    fs::create_dir_all(&restore_home)?;
    let orig_a = restore_home.join("cache_a.bin");
    let orig_b = restore_home.join("cache_b.bin");

    // Put cache_a into live trash, leave cache_b absent (already emptied).
    fs::write(trash_dir.join("files").join("cache_a.bin"), b"payload-A")?;
    let info_a = format!(
        "[Trash Info]\nPath={}\nDeletionDate=2026-12-03T12:00:00\n",
        orig_a.display()
    );
    fs::write(trash_dir.join("info").join("cache_a.bin.trashinfo"), info_a)?;

    let trash_items = list_linux_trash_in_dir(&trash_dir)?;
    let now = Utc::now();
    let audit_refs = vec![
        AuditDeletionRef {
            session_id: "sess-1".to_string(),
            timestamp: now,
            cleaner_id: "dev_caches".to_string(),
            path: orig_a.display().to_string(),
            size_bytes: 9,
            deletion_mode: "Trash".to_string(),
            outcome: "Trashed".to_string(),
        },
        AuditDeletionRef {
            session_id: "sess-1".to_string(),
            timestamp: now,
            cleaner_id: "dev_caches".to_string(),
            path: orig_b.display().to_string(),
            size_bytes: 50,
            deletion_mode: "Trash".to_string(),
            outcome: "Trashed".to_string(),
        },
        AuditDeletionRef {
            session_id: "sess-perm".to_string(),
            timestamp: now,
            cleaner_id: "logs".to_string(),
            path: "/tmp/perm.log".to_string(),
            size_bytes: 12,
            deletion_mode: "Permanent".to_string(),
            outcome: "Deleted".to_string(),
        },
    ];

    let sessions = correlate_audit_undo_sessions(&audit_refs, &trash_items);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].session_id, "sess-1");
    assert_eq!(sessions[0].matched_items.len(), 1);
    assert_eq!(
        sessions[0].unmatched_paths,
        vec![orig_b.display().to_string()]
    );
    assert_eq!(sessions[0].total_bytes, 9);

    // Dry-run does not move the file.
    let dry = restore_trash_items(
        &sessions[0].matched_items,
        None,
        ConflictPolicy::Rename,
        true,
        &[],
    )?;
    assert_eq!(dry.succeeded, 1);
    assert!(!orig_a.exists());
    assert!(trash_dir.join("files").join("cache_a.bin").exists());

    // Pre-create orig_a to verify ConflictPolicy::Rename produces `cache_a (1).bin`.
    fs::write(&orig_a, b"existing")?;
    let live = restore_trash_items(
        &sessions[0].matched_items,
        None,
        ConflictPolicy::Rename,
        false,
        &[],
    )?;
    assert_eq!(live.succeeded, 1);
    assert_eq!(fs::read(&orig_a)?, b"existing");
    assert_eq!(
        fs::read(restore_home.join("cache_a (1).bin"))?,
        b"payload-A"
    );
    assert!(
        !trash_dir
            .join("info")
            .join("cache_a.bin.trashinfo")
            .exists()
    );

    Ok(())
}

#[cfg(unix)]
struct UnixModeRestore(PathBuf);

#[cfg(unix)]
impl Drop for UnixModeRestore {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        drop(fs::set_permissions(
            &self.0,
            fs::Permissions::from_mode(0o755),
        ));
    }
}

#[cfg(unix)]
#[test]
fn scan_macos_trash_roots_preserves_volume_items_and_audit_undo_when_home_trash_denied()
-> TestResult {
    use std::os::unix::fs::PermissionsExt;

    if nix::unistd::Uid::effective().is_root() {
        return Ok(());
    }

    let tmp = TempDir::new()?;
    let home_trash = tmp.path().join(".Trash");
    fs::create_dir_all(&home_trash)?;
    fs::write(home_trash.join("secret.txt"), b"locked")?;

    let vol_trash = tmp.path().join("Volumes/USB/.Trashes/501");
    fs::create_dir_all(&vol_trash)?;
    let ds_bytes = build_synthetic_ds_store("usb_note.txt", "Volumes/USB/Docs/", "usb_note.txt");
    fs::write(vol_trash.join(".DS_Store"), &ds_bytes)?;
    fs::write(vol_trash.join("usb_note.txt"), b"hello-usb")?;

    let denied_vol_trash = tmp.path().join("Volumes/Locked/.Trashes/501");
    fs::create_dir_all(&denied_vol_trash)?;

    let _guard_home = UnixModeRestore(home_trash.clone());
    let _guard_vol = UnixModeRestore(denied_vol_trash.clone());
    fs::set_permissions(&home_trash, fs::Permissions::from_mode(0o000))?;
    fs::set_permissions(&denied_vol_trash, fs::Permissions::from_mode(0o000))?;

    // Direct per-directory probe still returns PermissionDenied with actionable FDA hint.
    let direct_err = list_macos_trash_in_dir(&home_trash)
        .expect_err("expected PermissionDenied on 0o000 ~/.Trash");
    assert!(matches!(
        direct_err,
        RecoveryError::PermissionDenied { ref path, ref hint }
            if path == &home_trash && hint.contains("Full Disk Access")
    ));

    // Resilient scan succeeds, surfaces FDA notice for ~/.Trash, skips unreadable volume trashes,
    // and keeps items from readable volume trashes.
    let report = scan_macos_trash_roots(Some(&home_trash), &[vol_trash, denied_vol_trash])?;
    assert_eq!(report.permission_notices.len(), 1);
    assert_eq!(report.permission_notices[0].path, home_trash);
    assert!(
        report.permission_notices[0]
            .hint
            .contains("Full Disk Access")
    );
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].name, "usb_note.txt");

    // Audit-log Undo correlation still succeeds with both matched volume items and unmatched home items.
    let now = Utc::now();
    let audit_refs = vec![
        AuditDeletionRef {
            session_id: "sess-mixed".to_string(),
            timestamp: now,
            cleaner_id: "external".to_string(),
            path: "/Volumes/USB/Docs/usb_note.txt".to_string(),
            size_bytes: 9,
            deletion_mode: "Trash".to_string(),
            outcome: "Trashed".to_string(),
        },
        AuditDeletionRef {
            session_id: "sess-mixed".to_string(),
            timestamp: now,
            cleaner_id: "system.downloads".to_string(),
            path: "/Users/alice/Downloads/secret.txt".to_string(),
            size_bytes: 6,
            deletion_mode: "Trash".to_string(),
            outcome: "Trashed".to_string(),
        },
    ];
    let sessions = correlate_audit_undo_sessions(&audit_refs, &report.items);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].matched_items.len(), 1);
    assert_eq!(
        sessions[0].unmatched_paths,
        vec!["/Users/alice/Downloads/secret.txt"]
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn scan_linux_trash_roots_records_permission_notice_without_failing() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    if nix::unistd::Uid::effective().is_root() {
        return Ok(());
    }

    let tmp = TempDir::new()?;
    let denied_trash = tmp.path().join("denied_trash");
    fs::create_dir_all(denied_trash.join("info"))?;
    fs::create_dir_all(denied_trash.join("files"))?;

    let ok_trash = tmp.path().join("ok_trash");
    fs::create_dir_all(ok_trash.join("info"))?;
    fs::create_dir_all(ok_trash.join("files"))?;
    fs::write(ok_trash.join("files/a.txt"), b"ok")?;
    fs::write(
        ok_trash.join("info/a.txt.trashinfo"),
        "[Trash Info]\nPath=/tmp/a.txt\nDeletionDate=2026-12-04T12:00:00\n",
    )?;

    let _guard = UnixModeRestore(denied_trash.clone());
    fs::set_permissions(&denied_trash, fs::Permissions::from_mode(0o000))?;

    let report = scan_linux_trash_roots(&[denied_trash.clone(), ok_trash])?;
    assert_eq!(report.permission_notices.len(), 1);
    assert_eq!(report.permission_notices[0].path, denied_trash);
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].name, "a.txt");

    Ok(())
}

#[test]
fn tier1_trash_restore_skip_and_noclobber_preserve_existing_and_trash_source() -> TestResult {
    let tmp = TempDir::new()?;
    let trash_dir = tmp.path().join("Trash");
    fs::create_dir_all(trash_dir.join("info"))?;
    fs::create_dir_all(trash_dir.join("files"))?;

    let restore_home = tmp.path().join("restore_home");
    fs::create_dir_all(&restore_home)?;

    // Existing file & directory at destination
    let orig_file = restore_home.join("report.txt");
    fs::write(&orig_file, b"existing-report")?;
    let orig_dir = restore_home.join("folder");
    fs::create_dir_all(&orig_dir)?;
    fs::write(orig_dir.join("keep.txt"), b"keep-dir-content")?;

    // Trashed file & directory with the same names
    fs::write(
        trash_dir.join("files").join("report.txt"),
        b"trashed-report",
    )?;
    fs::write(
        trash_dir.join("info").join("report.txt.trashinfo"),
        format!("[Trash Info]\nPath={}\n", orig_file.display()),
    )?;

    fs::create_dir_all(trash_dir.join("files").join("folder"))?;
    fs::write(
        trash_dir.join("files").join("folder").join("old.txt"),
        b"trashed-dir-content",
    )?;
    fs::write(
        trash_dir.join("info").join("folder.trashinfo"),
        format!("[Trash Info]\nPath={}\n", orig_dir.display()),
    )?;

    let items = list_linux_trash_in_dir(&trash_dir)?;
    assert_eq!(items.len(), 2);

    // ConflictPolicy::Skip must NOT overwrite, must NOT rename, and must NOT delete trash payload/metadata.
    let skip_sum = restore_trash_items(&items, None, ConflictPolicy::Skip, false, &[])?;
    assert_eq!(skip_sum.skipped, 2);
    assert_eq!(skip_sum.succeeded, 0);
    assert_eq!(skip_sum.failed, 0);
    assert_eq!(fs::read(&orig_file)?, b"existing-report");
    assert_eq!(fs::read(orig_dir.join("keep.txt"))?, b"keep-dir-content");
    assert!(!restore_home.join("report (1).txt").exists());
    assert!(!restore_home.join("folder (1)").exists());
    assert_eq!(
        fs::read(trash_dir.join("files").join("report.txt"))?,
        b"trashed-report"
    );
    assert!(trash_dir.join("info").join("report.txt.trashinfo").exists());
    assert!(
        trash_dir
            .join("files")
            .join("folder")
            .join("old.txt")
            .exists()
    );
    assert!(trash_dir.join("info").join("folder.trashinfo").exists());

    // ConflictPolicy::Rename restores side-by-side without clobbering originals.
    let rename_sum = restore_trash_items(&items, None, ConflictPolicy::Rename, false, &[])?;
    assert_eq!(rename_sum.succeeded, 2);
    assert_eq!(rename_sum.skipped, 0);
    assert_eq!(rename_sum.failed, 0);
    assert_eq!(fs::read(&orig_file)?, b"existing-report");
    assert_eq!(
        fs::read(restore_home.join("report (1).txt"))?,
        b"trashed-report"
    );
    assert_eq!(fs::read(orig_dir.join("keep.txt"))?, b"keep-dir-content");
    assert_eq!(
        fs::read(restore_home.join("folder (1)").join("old.txt"))?,
        b"trashed-dir-content"
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn tier1_trash_restore_dangling_symlink_and_symlink_dir_noclobber() -> TestResult {
    let tmp = TempDir::new()?;
    let trash_dir = tmp.path().join("Trash");
    fs::create_dir_all(trash_dir.join("info"))?;
    fs::create_dir_all(trash_dir.join("files"))?;

    let restore_home = tmp.path().join("restore_home");
    fs::create_dir_all(&restore_home)?;

    // Trashed dangling symlink
    let trashed_link = trash_dir.join("files").join("broken.lnk");
    std::os::unix::fs::symlink("/nonexistent/target/file", &trashed_link)?;
    let orig_link = restore_home.join("broken.lnk");
    fs::write(
        trash_dir.join("info").join("broken.lnk.trashinfo"),
        format!("[Trash Info]\nPath={}\n", orig_link.display()),
    )?;

    // Trashed directory containing a regular file and a dangling symlink
    let trashed_dir = trash_dir.join("files").join("bundle");
    fs::create_dir_all(&trashed_dir)?;
    fs::write(trashed_dir.join("data.txt"), b"bundle-data")?;
    std::os::unix::fs::symlink("/nonexistent/bundle_target", trashed_dir.join("inner_link"))?;
    let orig_dir = restore_home.join("bundle");
    fs::write(
        trash_dir.join("info").join("bundle.trashinfo"),
        format!("[Trash Info]\nPath={}\n", orig_dir.display()),
    )?;

    // Pre-create a dangling symlink at `orig_link` to verify Skip/Rename do not clobber dangling links!
    std::os::unix::fs::symlink("/existing/dangling", &orig_link)?;

    let items = list_linux_trash_in_dir(&trash_dir)?;
    let link_item = items
        .iter()
        .find(|i| i.name == "broken.lnk")
        .ok_or("missing broken.lnk trash item")?;
    let dir_item = items
        .iter()
        .find(|i| i.name == "bundle")
        .ok_or("missing bundle trash item")?;

    // Skip must detect the existing dangling symlink at destination and NOT clobber or delete trash.
    let skip_link = restore_trash_items(
        std::slice::from_ref(link_item),
        None,
        ConflictPolicy::Skip,
        false,
        &[],
    )?;
    assert_eq!(skip_link.skipped, 1);
    assert_eq!(
        fs::read_link(&orig_link)?,
        PathBuf::from("/existing/dangling")
    );
    assert_eq!(
        fs::read_link(&trashed_link)?,
        PathBuf::from("/nonexistent/target/file")
    );

    // Rename must restore dangling symlink as `broken (1).lnk` without failing with NotFound.
    let rename_link = restore_trash_items(
        std::slice::from_ref(link_item),
        None,
        ConflictPolicy::Rename,
        false,
        &[],
    )?;
    assert_eq!(rename_link.succeeded, 1);
    assert_eq!(
        fs::read_link(&orig_link)?,
        PathBuf::from("/existing/dangling")
    );
    assert_eq!(
        fs::read_link(restore_home.join("broken (1).lnk"))?,
        PathBuf::from("/nonexistent/target/file")
    );

    // Restoring directory preserves both regular file and dangling symlink.
    let dir_res = restore_trash_items(
        std::slice::from_ref(dir_item),
        None,
        ConflictPolicy::Rename,
        false,
        &[],
    )?;
    assert_eq!(dir_res.succeeded, 1);
    assert_eq!(fs::read(orig_dir.join("data.txt"))?, b"bundle-data");
    assert_eq!(
        fs::read_link(orig_dir.join("inner_link"))?,
        PathBuf::from("/nonexistent/bundle_target")
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Tier 2 Tests: Snapshots Discovery, Browse Traversal Guard, Copy-Out Restore
// ---------------------------------------------------------------------------

#[test]
fn tier2_snapshots_discovery_browse_traversal_block_and_restore() -> TestResult {
    let tmp = TempDir::new()?;

    // Mock Snapper
    let snapper_dir = tmp.path().join("snapper_root").join(".snapshots");
    let snap42 = snapper_dir.join("42");
    fs::create_dir_all(snap42.join("snapshot").join("docs"))?;
    fs::write(
        snap42.join("info.xml"),
        "<snapshot><date>2026-12-03 10:00:00</date><description>Pre-clean</description></snapshot>",
    )?;
    fs::write(
        snap42.join("snapshot").join("docs").join("budget.csv"),
        b"item,cost\ncoffee,5\n",
    )?;

    // Mock Timeshift
    let ts_dir = tmp.path().join("timeshift_snapshots");
    let ts_snap = ts_dir.join("2026-12-03_09-00-00");
    fs::create_dir_all(ts_snap.join("@").join("etc"))?;

    // Mock ZFS
    let zfs_mount = tmp.path().join("zfs_pool");
    fs::create_dir_all(zfs_mount.join(".zfs").join("snapshot").join("daily-01"))?;

    let snaps = discover_snapshots_in_roots(&[snapper_dir], &[ts_dir], &[zfs_mount]);
    assert_eq!(snaps.len(), 3);
    let snapper_info = snaps
        .iter()
        .find(|s| s.provider == SnapshotProvider::Snapper)
        .ok_or("missing snapper snapshot")?;
    assert_eq!(snapper_info.description.as_deref(), Some("Pre-clean"));

    // Browse root & subpath
    let root_entries = browse_snapshot_dir(&snapper_info.root_path, Path::new(""))?;
    assert_eq!(root_entries.len(), 1);
    assert!(root_entries[0].is_dir);
    assert_eq!(root_entries[0].name, "docs");

    let doc_entries = browse_snapshot_dir(&snapper_info.root_path, Path::new("docs"))?;
    assert_eq!(doc_entries.len(), 1);
    assert_eq!(doc_entries[0].name, "budget.csv");

    // Traversal rejected
    assert!(browse_snapshot_dir(&snapper_info.root_path, Path::new("../info.xml")).is_err());
    assert!(browse_snapshot_dir(&snapper_info.root_path, Path::new("/etc")).is_err());

    // Restore copy-out noclobber
    let restore_dest = tmp.path().join("restored_snap");
    let rel_paths = vec![PathBuf::from("docs/budget.csv")];
    let r1 = restore_snapshot_items(
        &snapper_info.root_path,
        &rel_paths,
        &restore_dest,
        ConflictPolicy::Rename,
        false,
        &[],
    )?;
    assert_eq!(r1.succeeded, 1);
    assert_eq!(
        fs::read(restore_dest.join("budget.csv"))?,
        b"item,cost\ncoffee,5\n"
    );

    let r2 = restore_snapshot_items(
        &snapper_info.root_path,
        &rel_paths,
        &restore_dest,
        ConflictPolicy::Skip,
        false,
        &[],
    )?;
    assert_eq!(r2.skipped, 1);

    // CLI output parsers (macOS tmutil + Windows vssadmin)
    let tm_out = "Snapshots for disk /:\ncom.apple.TimeMachine.2026-12-03-141500.local\n";
    let tm = parse_tmutil_output(tm_out);
    assert_eq!(tm.len(), 1);
    assert_eq!(tm[0].provider, SnapshotProvider::ApfsTimeMachine);

    let vss_out = "\
Shadow Copy ID: {11111111-2222-3333-4444-555555555555}
Original Volume: (C:)\\\\?\\Volume{abc}\\
Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy7
Creation Time: 2026-12-03T12:00:00Z
";
    let vss = parse_vssadmin_output(vss_out);
    assert_eq!(vss.len(), 1);
    assert_eq!(vss[0].provider, SnapshotProvider::WindowsVss);
    assert_eq!(
        vss[0].root_path,
        PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\")
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Partition Tables (MBR & GPT) & Encryption Detection
// ---------------------------------------------------------------------------

#[test]
fn partition_tables_mbr_and_gpt_parsing() -> TestResult {
    // Synthetic MBR
    let mut mbr = vec![0u8; 512];
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    // Partition 1: bootable Linux (0x83), LBA 2048, 4096 sectors
    mbr[446] = 0x80;
    mbr[446 + 4] = 0x83;
    mbr[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());

    let mbr_parts = parse_mbr(&mbr).ok_or("MBR should parse")?;
    assert_eq!(mbr_parts.len(), 1);
    assert!(mbr_parts[0].bootable);
    assert_eq!(mbr_parts[0].start_offset, 2048 * 512);
    assert_eq!(mbr_parts[0].size_bytes, 4096 * 512);
    assert_eq!(mbr_parts[0].filesystem_hint.as_deref(), Some("ext2/3/4"));

    // Synthetic GPT (LBA 0 protective MBR, LBA 1 GPT header, LBA 2.. entries)
    let mut gpt_disk = vec![0u8; 64 * 512];
    let mut entries = vec![0u8; 128 * 4];
    // Linux Filesystem Data GUID: 0FC63DAF-8483-4772-8E79-3D69D8477DE4
    let linux_guid_raw: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];
    assert_eq!(
        format_mixed_endian_guid(&linux_guid_raw),
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
    );
    entries[0..16].copy_from_slice(&linux_guid_raw);
    entries[16..32].copy_from_slice(&[1u8; 16]);
    entries[32..40].copy_from_slice(&2048u64.to_le_bytes());
    entries[40..48].copy_from_slice(&10239u64.to_le_bytes());
    for (i, u) in "RootFS".encode_utf16().enumerate() {
        entries[56 + i * 2..56 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    let arr_crc = crc32fast::hash(&entries);
    gpt_disk[1024..1024 + entries.len()].copy_from_slice(&entries);

    let hdr = &mut gpt_disk[512..512 + 92];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
    hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
    let hdr_crc = crc32fast::hash(hdr);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());

    let gpt_parts = parse_gpt(&gpt_disk, 512)?;
    assert_eq!(gpt_parts.len(), 1);
    assert_eq!(gpt_parts[0].name.as_deref(), Some("RootFS"));
    assert_eq!(gpt_parts[0].type_name, "Linux Filesystem Data");
    assert_eq!(gpt_parts[0].start_offset, 2048 * 512);
    assert_eq!(gpt_parts[0].size_bytes, (10239 - 2048 + 1) * 512);

    // LUKS encryption detection + scan refusal
    let tmp = TempDir::new()?;
    let luks_img = tmp.path().join("locked.img");
    let mut luks_hdr = vec![0u8; 4096];
    luks_hdr[0..6].copy_from_slice(b"LUKS\xba\xbe");
    luks_hdr[6..8].copy_from_slice(&2u16.to_be_bytes());
    fs::write(&luks_img, &luks_hdr)?;

    let insp = inspect_source(&luks_img)?;
    assert_eq!(insp.drive.encryption, EncryptionStatus::Luks { version: 2 });
    let hex = read_sector_hex(&luks_img, 0, 64)?;
    assert!(hex.contains("LUKS"));

    let scan_cfg = RecoveryScanConfig {
        source_path: luks_img,
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    };
    let cancel = CancellationToken::new();
    let res = broomie_recovery::scan_source(&scan_cfg, &cancel, |_| {}, |_| {});
    assert!(matches!(res, Err(RecoveryError::EncryptedVolume { .. })));

    Ok(())
}

// ---------------------------------------------------------------------------
// Tier 3 Tests: Synthetic FAT32 & NTFS Undelete + Virtual Tree + Recoverability
// ---------------------------------------------------------------------------

#[test]
fn tier3_synthetic_fat32_deleted_file_lfn_and_recoverability_states() -> TestResult {
    // Layout: 512B sector, 1 sector/cluster (512B cluster), reserved=32, 1 FAT of 8 sectors,
    // data starts at sector 40 (offset 20480), total 128 sectors (64 KiB).
    let mut disk = vec![0u8; 128 * 512];
    // BPB
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 1; // sectors per cluster
    disk[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved
    disk[16] = 1; // num FATs
    disk[32..36].copy_from_slice(&128u32.to_le_bytes()); // total sectors
    disk[36..40].copy_from_slice(&8u32.to_le_bytes()); // FAT32 sectors per FAT
    disk[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster = 2
    disk[82..90].copy_from_slice(b"FAT32   ");
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let fat_off = 32 * 512;
    let data_off = 40 * 512;
    // Cluster 2 = root dir (EOC)
    set_fat32(&mut disk, fat_off, 2, 0x0FFF_FFFF);
    // Cluster 3 = subdir "DOCS" (EOC)
    set_fat32(&mut disk, fat_off, 3, 0x0FFF_FFFF);
    // Clusters 4..5 = deleted file payload (kept FREE = 0 in FAT!)
    let payload = b"Important deleted FAT32 document payload spanning more than one sector to verify cluster-chain recovery!";
    let file_off = data_off + (4 - 2) * 512;
    disk[file_off..file_off + payload.len()].copy_from_slice(payload);

    // Cluster 6 = overwritten file (marked USED in FAT)
    set_fat32(&mut disk, fat_off, 6, 0x0FFF_FFFF);
    // Cluster 7 = TRIMmed file (FREE in FAT, all 0x00 bytes!)

    // Root directory (cluster 2): entry 0 = subdirectory "DOCS" at cluster 3
    let root_off = data_off;
    disk[root_off..root_off + 11].copy_from_slice(b"DOCS       ");
    disk[root_off + 11] = 0x10; // ATTR_DIRECTORY
    disk[root_off + 26..root_off + 28].copy_from_slice(&3u16.to_le_bytes());

    // Subdirectory "DOCS" (cluster 3):
    let sub_off = data_off + 512;
    // Deleted LFN entry + deleted short entry for `my_secret_notes.txt` at cluster 4
    let short_11 = *b"MY_SEC~1TXT";
    let cksum = fat_lfn_checksum(&short_11);
    // LFN part 2 (deleted 0xE5): "es.txt"
    let mut lfn2 = [0u8; 32];
    lfn2[0] = 0xE5;
    lfn2[11] = 0x0F;
    lfn2[13] = cksum;
    write_lfn_chars(&mut lfn2, "es.txt");
    // LFN part 1 (deleted 0xE5): "my_secret_not"
    let mut lfn1 = [0u8; 32];
    lfn1[0] = 0xE5;
    lfn1[11] = 0x0F;
    lfn1[13] = cksum;
    write_lfn_chars(&mut lfn1, "my_secret_not");

    let mut short_ent = [0u8; 32];
    short_ent[0..11].copy_from_slice(&short_11);
    short_ent[0] = 0xE5; // deleted!
    short_ent[11] = 0x20;
    short_ent[26..28].copy_from_slice(&4u16.to_le_bytes());
    short_ent[28..32].copy_from_slice(&u32::try_from(payload.len())?.to_le_bytes());

    disk[sub_off..sub_off + 32].copy_from_slice(&lfn2);
    disk[sub_off + 32..sub_off + 64].copy_from_slice(&lfn1);
    disk[sub_off + 64..sub_off + 96].copy_from_slice(&short_ent);

    // Also add deleted overwritten file at cluster 6 and deleted zeroed TRIM file at cluster 7
    let mut ov_ent = [0u8; 32];
    ov_ent[0..11].copy_from_slice(b"\xE5VERWRITBIN");
    ov_ent[11] = 0x20;
    ov_ent[26..28].copy_from_slice(&6u16.to_le_bytes());
    ov_ent[28..32].copy_from_slice(&200u32.to_le_bytes());
    disk[sub_off + 96..sub_off + 128].copy_from_slice(&ov_ent);

    let mut trim_ent = [0u8; 32];
    trim_ent[0..11].copy_from_slice(b"\xE5RIMED  TXT");
    trim_ent[11] = 0x20;
    trim_ent[26..28].copy_from_slice(&7u16.to_le_bytes());
    trim_ent[28..32].copy_from_slice(&100u32.to_le_bytes());
    disk[sub_off + 128..sub_off + 160].copy_from_slice(&trim_ent);

    let mem = MemorySource::new(disk);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Fat32);

    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("synthetic_fat32.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    };
    let cancel = CancellationToken::new();
    let summary = scan_source_reader(&mem, 512, &cfg, &cancel, |_| {}, |_| {})?;
    assert_eq!(summary.filesystem, "FAT32");
    assert!(summary.virtual_tree.is_some());

    let secret = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("my_secret_notes.txt"))
        .ok_or("missing my_secret_notes.txt from FAT32 scan")?;
    assert_eq!(secret.tier, RecoveryTier::FilesystemMetadata);
    assert_eq!(secret.recoverability, Recoverability::High);
    assert_eq!(
        secret.virtual_path.as_deref(),
        Some("<Deleted Root>/DOCS/my_secret_notes.txt")
    );
    assert_eq!(secret.size_bytes, payload.len() as u64);

    let ov = summary
        .candidates
        .iter()
        .find(|c| c.offset == data_off as u64 + 4 * 512)
        .ok_or("missing overwritten entry")?;
    assert_eq!(ov.recoverability, Recoverability::Overwritten);

    let trimmed = summary
        .candidates
        .iter()
        .find(|c| c.offset == data_off as u64 + 5 * 512)
        .ok_or("missing trim entry")?;
    assert_eq!(trimmed.recoverability, Recoverability::TrimSuspected);

    // Verify FreeExtentMap partial recoverability calculation
    let fm = FreeExtentMap {
        total_bytes: 8192,
        cluster_size: 512,
        free_ranges: vec![Extent {
            offset: 1024,
            length: 512,
        }],
    };
    let partial = compute_recoverability(
        &[Extent {
            offset: 1024,
            length: 1024,
        }],
        Some(&fm),
        &mem,
        None,
    );
    assert_eq!(partial, Recoverability::Partial { intact_pct: 50 });

    Ok(())
}

#[test]
fn tier3_synthetic_ntfs_mft_deleted_resident_file_and_virtual_tree() -> TestResult {
    // 128 KiB NTFS image, 512B/sector, 4096B/cluster, MFT at cluster 4 (offset 16384),
    // 1024-byte MFT records.
    let mut disk = vec![0u8; 128 * 1024];
    disk[3..11].copy_from_slice(b"NTFS    ");
    disk[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes/sector
    disk[13] = 8; // sectors/cluster => 4096B
    disk[40..48].copy_from_slice(&256u64.to_le_bytes()); // total sectors
    disk[48..56].copy_from_slice(&4u64.to_le_bytes()); // MFT LCN
    disk[64] = (-10i8) as u8; // MFT record size = 2^10 = 1024 bytes

    let mft_off = 4 * 4096usize;
    let mft_bytes_len = 16 * 1024usize;
    // Record 0 ($MFT): nonresident data run for 4 clusters (16 KiB) at LCN 4
    let mut rec0 = build_ntfs_mft_record(
        true,
        false,
        None,
        5,
        None,
        Some((4, 4, mft_bytes_len as u64)),
    );
    apply_usa_encode(&mut rec0);
    disk[mft_off..mft_off + 1024].copy_from_slice(&rec0);

    // Record 6 ($Bitmap): resident 4-byte bitmap (clusters 0..=4 used, rest free)
    let mut rec6 =
        build_ntfs_mft_record(true, false, None, 5, Some(&[0x1F, 0x00, 0x00, 0x00]), None);
    apply_usa_encode(&mut rec6);
    disk[mft_off + 6 * 1024..mft_off + 7 * 1024].copy_from_slice(&rec6);

    // Record 10: Directory "Projects" under root FRN 5
    let mut rec10 = build_ntfs_mft_record(true, true, Some(("Projects", 5)), 5, None, None);
    apply_usa_encode(&mut rec10);
    disk[mft_off + 10 * 1024..mft_off + 11 * 1024].copy_from_slice(&rec10);

    // Record 11: Deleted file "secret.txt" under parent FRN 10 with resident payload!
    let secret_payload = b"Top secret resident NTFS payload";
    let mut rec11 = build_ntfs_mft_record(
        false,
        false,
        Some(("secret.txt", 10)),
        10,
        Some(secret_payload),
        None,
    );
    apply_usa_encode(&mut rec11);
    disk[mft_off + 11 * 1024..mft_off + 12 * 1024].copy_from_slice(&rec11);

    let mem = MemorySource::new(disk);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Ntfs);

    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("synthetic_ntfs.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    };
    let cancel = CancellationToken::new();
    let summary = scan_source_reader(&mem, 512, &cfg, &cancel, |_| {}, |_| {})?;
    assert_eq!(summary.filesystem, "NTFS");

    let found = summary
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("secret.txt"))
        .ok_or("missing deleted NTFS resident file")?;
    assert_eq!(found.recoverability, Recoverability::High);
    assert_eq!(found.validation, ValidationLevel::Validated);
    assert_eq!(
        found.virtual_path.as_deref(),
        Some("<Deleted Root>/Projects/secret.txt")
    );
    assert_eq!(
        found.resident_data.as_deref(),
        Some(secret_payload.as_slice())
    );

    let tree = summary.virtual_tree.ok_or("missing virtual tree")?;
    assert!(tree.children.iter().any(|c| c.name == "Projects"));

    Ok(())
}

// ---------------------------------------------------------------------------
// Tier 4 Tests: Carving, Validation, Preview, Export & DiskImager
// ---------------------------------------------------------------------------

#[test]
fn tier4_carves_validates_previews_and_exports_embedded_formats() -> TestResult {
    let png_bytes = encode_test_image(ImageFormat::Png, 24, 24)?;
    let jpg_bytes = encode_test_image(ImageFormat::Jpeg, 24, 24)?;
    let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Count 0 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n".to_vec();
    let zip_bytes = build_minimal_zip("hello.txt", b"hello zip world");
    let gz_bytes = build_minimal_gzip(b"hello gzip world repeated for compression")?;
    let tar_bytes = build_minimal_tar("readme.txt", b"hello tar world");
    let sqlite_bytes = build_minimal_sqlite();
    let mp4_bytes = build_minimal_isobmff(b"isom", b"moov", b"mdat");
    let heic_bytes = build_minimal_isobmff(b"heic", b"meta", b"mdat");
    let cr2_bytes = build_minimal_cr2();

    // Assemble a 512 KiB raw disk image with sector-aligned embedded files.
    let mut raw = vec![0u8; 512 * 1024];
    let mut cursor = 4096usize;
    let mut offsets: HashMap<&str, usize> = HashMap::new();
    for (tag, blob) in [
        ("png", png_bytes.as_slice()),
        ("jpg", jpg_bytes.as_slice()),
        ("pdf", pdf_bytes.as_slice()),
        ("zip", zip_bytes.as_slice()),
        ("gz", gz_bytes.as_slice()),
        ("tar", tar_bytes.as_slice()),
        ("sqlite", sqlite_bytes.as_slice()),
        ("mp4", mp4_bytes.as_slice()),
        ("heic", heic_bytes.as_slice()),
        ("cr2", cr2_bytes.as_slice()),
    ] {
        raw[cursor..cursor + blob.len()].copy_from_slice(blob);
        offsets.insert(tag, cursor);
        cursor = (cursor + blob.len() + 2048) & !511;
    }

    let mem = MemorySource::new(raw.clone());
    let cancel = CancellationToken::new();

    // 1. Verify UnusedOnly on raw/unknown image does NOT silently fall back to FullRaw.
    let unused_cfg = RecoveryScanConfig {
        source_path: PathBuf::from("raw.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let unused_res = scan_source_reader(&mem, 512, &unused_cfg, &cancel, |_| {}, |_| {})?;
    assert!(unused_res.candidates.is_empty());

    // 2. FullRaw carving finds and structurally validates every embedded format.
    let full_cfg = RecoveryScanConfig {
        mode: ScanMode::FullRaw,
        ..unused_cfg
    };
    let summary = scan_source_reader(&mem, 512, &full_cfg, &cancel, |_| {}, |_| {})?;

    for (expected_ext, expected_blob) in [
        ("png", png_bytes.as_slice()),
        ("jpg", jpg_bytes.as_slice()),
        ("pdf", pdf_bytes.as_slice()),
        ("zip", zip_bytes.as_slice()),
        ("gz", gz_bytes.as_slice()),
        ("tar", tar_bytes.as_slice()),
        ("sqlite", sqlite_bytes.as_slice()),
        ("mp4", mp4_bytes.as_slice()),
        ("heic", heic_bytes.as_slice()),
        ("cr2", cr2_bytes.as_slice()),
    ] {
        let cand = summary
            .candidates
            .iter()
            .find(|c| c.extension == expected_ext)
            .ok_or_else(|| format!("missing carved candidate for {expected_ext}"))?;
        assert_eq!(
            cand.validation,
            ValidationLevel::Validated,
            "{expected_ext}"
        );
        if expected_ext != "cr2" {
            assert_eq!(
                cand.size_bytes,
                expected_blob.len() as u64,
                "{expected_ext}"
            );
        }
    }

    // 3. Preview PNG thumbnail, PDF text snippet, and SQLite hex dump.
    let png_cand = summary
        .candidates
        .iter()
        .find(|c| c.extension == "png")
        .ok_or("missing png")?;
    let png_prev = preview_candidate(&mem, png_cand)?;
    assert_eq!(png_prev.kind, PreviewKind::ImageThumbnailPng);
    assert!(png_prev.data.starts_with(b"\x89PNG"));

    let pdf_cand = summary
        .candidates
        .iter()
        .find(|c| c.extension == "pdf")
        .ok_or("missing pdf")?;
    let pdf_prev = preview_candidate(&mem, pdf_cand)?;
    assert_eq!(pdf_prev.kind, PreviewKind::TextSnippet);
    assert!(
        pdf_prev
            .text
            .as_deref()
            .is_some_and(|t| t.contains("%PDF-1.4"))
    );

    let sqlite_cand = summary
        .candidates
        .iter()
        .find(|c| c.extension == "sqlite")
        .ok_or("missing sqlite")?;
    let sq_prev = preview_candidate(&mem, sqlite_cand)?;
    assert_eq!(sq_prev.kind, PreviewKind::HexDump);
    assert!(
        sq_prev
            .text
            .as_deref()
            .is_some_and(|t| t.contains("SQLite format 3"))
    );

    // 4. Direct Ogg validator check.
    let ogg = build_minimal_ogg();
    let ogg_mem = MemorySource::new(ogg.clone());
    let ogg_out = validate_candidate(&ogg_mem, FormatId::Ogg, 0, ogg.len() as u64, 1024 * 1024);
    assert_eq!(ogg_out.end, CandidateEnd::Complete(ogg.len() as u64));

    // 5. Export guard & actual export (SameDrive rejected when source file is in same temp dir;
    //    allow_unknown_destination works for nonexistent/virtual source path).
    let tmp = TempDir::new()?;
    let src_file = tmp.path().join("source.img");
    fs::write(&src_file, &raw)?;
    // On Windows every drive letter in CI is `C:`, so a temp-dir destination is genuinely on the
    // same volume and the guard correctly allows the export; only POSIX can express the rejection.
    #[cfg(not(windows))]
    {
        let same_dir_dest = tmp.path().join("out_same");
        let blocked = export_candidates(
            &mem,
            &src_file,
            std::slice::from_ref(png_cand),
            &same_dir_dest,
            ConflictPolicy::Rename,
            false,
            false,
            &[],
        );
        assert!(matches!(
            blocked,
            Err(RecoveryError::SameDriveDestination { .. })
        ));
    }

    let virtual_src = PathBuf::from("/nonexistent/virtual_disk.img");
    let out_dir = tmp.path().join("exported");
    let exp = export_candidates(
        &mem,
        &virtual_src,
        &[png_cand.clone(), pdf_cand.clone()],
        &out_dir,
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(exp.succeeded, 2);
    let exported_png = exp.items[0].destination.as_ref().ok_or("missing dest")?;
    assert_eq!(fs::read(exported_png)?, png_bytes);

    Ok(())
}

#[test]
fn resilient_reader_subdivides_and_tracks_bad_sectors() -> TestResult {
    struct FailingSectorSource {
        data: Vec<u8>,
        bad_offset: u64,
    }
    impl ReadAt for FailingSectorSource {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let end = offset.saturating_add(buf.len() as u64);
            if offset < self.bad_offset + 512 && end > self.bad_offset {
                return Err(std::io::Error::other("simulated media read error"));
            }
            let start = usize::try_from(offset).unwrap_or(self.data.len());
            if start >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&self.data[start..start + n]);
            Ok(n)
        }
        fn len(&self) -> std::io::Result<u64> {
            Ok(self.data.len() as u64)
        }
    }

    let mut data = vec![0xAAu8; 4096];
    data[1024..1536].fill(0xBB); // sector 2 (will fail)
    let src = FailingSectorSource {
        data,
        bad_offset: 1024,
    };

    let mut reader = ResilientReader::new(&src, 512)?;
    let mut out = vec![0u8; 4096];
    let (n, had_bad) = reader.read_span(0, &mut out, 4096)?;
    assert_eq!(n, 4096);
    assert!(had_bad);
    assert!(out[0..1024].iter().all(|&b| b == 0xAA));
    assert!(out[1024..1536].iter().all(|&b| b == 0x00)); // zero-filled bad sector
    assert!(out[1536..4096].iter().all(|&b| b == 0xAA));
    assert!(reader.overlaps_bad_range(1200, 100));
    assert!(!reader.overlaps_bad_range(0, 1024));
    assert_eq!(
        reader.bad_extents(),
        vec![Extent {
            offset: 1024,
            length: 512
        }]
    );

    Ok(())
}

#[test]
fn disk_imager_creates_and_resumes_img_plus_map() -> TestResult {
    let tmp = TempDir::new()?;
    let src_path = tmp.path().join("src_disk.img");
    let mut src_bytes = vec![0u8; 2 * 1024 * 1024 + 512];
    for (i, b) in src_bytes.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    fs::write(&src_path, &src_bytes)?;

    let dest_img = tmp.path().join("backup.img");
    let dest_map = tmp.path().join("backup.map");

    // Same-drive check must block imaging onto the same directory when override=false.
    let blocked = create_disk_image(
        &src_path,
        &dest_img,
        &dest_map,
        false,
        &CancellationToken::new(),
        |_| {},
    );
    assert!(matches!(
        blocked,
        Err(RecoveryError::SameDriveDestination { .. })
    ));

    // Use a separate temp dir or test pause/resume by pre-creating a partially-completed map
    // (simulating an interrupted run on block 0 finished, block 1 pending), using a non-matching
    // virtual source? No, `create_disk_image` checks `check_destination(source_path, dest_dir)` —
    // let's check: if `source_path` is on a separate backing disk it returns `Separate`. Here on a
    // single temp filesystem, let's test cancellation + resume by writing a DiskImageMap for
    // a source where `source_path` is a symlink/path in `/dev/shm` if separate, or verify resume
    // logic directly if `/dev/shm` is separate from `/tmp` (tmpfs vs disk)!
    let shm_dir = Path::new("/dev/shm");
    if shm_dir.is_dir()
        && matches!(
            check_destination(&src_path, shm_dir),
            DestinationCheck::Separate
        )
    {
        let shm_tmp = tempfile::Builder::new()
            .prefix("broomie-imager-")
            .tempdir_in(shm_dir)?;
        let out_img = shm_tmp.path().join("out.img");
        let out_map = shm_tmp.path().join("out.map");

        let cancel = CancellationToken::new();
        let cancelled_once = AtomicBool::new(false);
        let c_clone = cancel.clone();
        let part1 = create_disk_image(&src_path, &out_img, &out_map, false, &cancel, |p| {
            if p.bytes_done > 0 && !cancelled_once.swap(true, Ordering::SeqCst) {
                c_clone.cancel();
            }
        })?;
        assert!(part1.cancelled);
        assert!(!part1.completed);
        let map_mid: DiskImageMap = serde_json::from_str(&fs::read_to_string(&out_map)?)?;
        assert!(
            map_mid
                .ranges
                .iter()
                .any(|r| r.state == DiskImageRangeState::Finished)
        );
        assert!(
            map_mid
                .ranges
                .iter()
                .any(|r| r.state == DiskImageRangeState::Pending)
        );

        // Resume to completion.
        let part2 = create_disk_image(
            &src_path,
            &out_img,
            &out_map,
            false,
            &CancellationToken::new(),
            |_| {},
        )?;
        assert!(part2.completed);
        assert!(!part2.cancelled);
        assert_eq!(part2.bytes_written, src_bytes.len() as u64);
        assert_eq!(fs::read(&out_img)?, src_bytes);
    }

    Ok(())
}

#[test]
fn tier3_synthetic_exfat_ext3_journal_hfs_and_refs_rejection() -> TestResult {
    // 1. ReFS v3.x is now recognized; a minimal header-only stub degrades cleanly with a warning
    //    (full ReFS v3.x B+tree recovery is covered in `m4_deep_fs_raid_tests.rs`).
    let mut refs = vec![0u8; 4096];
    refs[3..11].copy_from_slice(b"ReFS\0\0\0\0");
    let refs_mem = MemorySource::new(refs);
    assert_eq!(detect_filesystem(&refs_mem)?, FilesystemKind::Refs);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("refs.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let refs_res = scan_source_reader(&refs_mem, 512, &cfg, &cancel, |_| {}, |_| {})?;
    assert_eq!(refs_res.filesystem, "ReFS");
    assert!(
        refs_res
            .warnings
            .iter()
            .any(|w| w.contains("ReFS VBR incomplete"))
    );

    // 2. Synthetic exFAT with Allocation Bitmap (0x81) and deleted NoFatChain entry set (0x05/0x40/0x41)
    let mut exfat = vec![0u8; 64 * 512];
    exfat[3..11].copy_from_slice(b"EXFAT   ");
    exfat[80..84].copy_from_slice(&4u32.to_le_bytes()); // FatOffset sectors
    exfat[84..88].copy_from_slice(&4u32.to_le_bytes()); // FatLength sectors
    exfat[88..92].copy_from_slice(&8u32.to_le_bytes()); // ClusterHeapOffset sectors
    exfat[92..96].copy_from_slice(&32u32.to_le_bytes()); // ClusterCount
    exfat[96..100].copy_from_slice(&3u32.to_le_bytes()); // Root cluster = 3
    exfat[108] = 9; // 512B/sector
    exfat[109] = 0; // 1 sector/cluster => 512B/cluster
    let heap = 8 * 512;
    // Cluster 2 = Allocation Bitmap (clusters 2, 3 used => bits 0 and 1 set => 0x03)
    exfat[heap] = 0x03;
    // Cluster 3 = Root directory:
    let root_off = heap + 512;
    // Entry 0: Allocation Bitmap (0x81) at cluster 2, len 4 bytes
    exfat[root_off] = 0x81;
    exfat[root_off + 20..root_off + 24].copy_from_slice(&2u32.to_le_bytes());
    exfat[root_off + 24..root_off + 32].copy_from_slice(&4u64.to_le_bytes());
    // Entry 1: Deleted File (0x05, secondary_count=2)
    let f_off = root_off + 32;
    exfat[f_off] = 0x05;
    exfat[f_off + 1] = 2;
    // Entry 2: Deleted Stream Extension (0x40, NoFatChain=0x02, name_len=8, cluster=4, len=18)
    let s_off = root_off + 64;
    exfat[s_off] = 0x40;
    exfat[s_off + 1] = 0x02;
    exfat[s_off + 3] = 8;
    exfat[s_off + 20..s_off + 24].copy_from_slice(&4u32.to_le_bytes());
    exfat[s_off + 24..s_off + 32].copy_from_slice(&18u64.to_le_bytes());
    // Entry 3: Deleted File Name (0x41) = "note.txt"
    let n_off = root_off + 96;
    exfat[n_off] = 0x41;
    for (i, u) in "note.txt".encode_utf16().enumerate() {
        exfat[n_off + 2 + i * 2..n_off + 4 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    // Payload at cluster 4
    let c4_off = heap + (4 - 2) * 512;
    exfat[c4_off..c4_off + 18].copy_from_slice(b"exfat deleted text");

    let exfat_mem = MemorySource::new(exfat);
    let exfat_sum = scan_source_reader(&exfat_mem, 512, &cfg, &cancel, |_| {}, |_| {})?;
    assert_eq!(exfat_sum.filesystem, "exFAT");
    let ex_cand = exfat_sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("note.txt"))
        .ok_or("missing deleted exFAT file")?;
    assert_eq!(ex_cand.recoverability, Recoverability::High);
    assert_eq!(ex_cand.size_bytes, 18);

    // 3. Synthetic HFS+ header + Allocation File bitmap
    let mut hfs = vec![0u8; 32 * 1024];
    hfs[1024..1026].copy_from_slice(b"H+");
    hfs[1024 + 40..1024 + 44].copy_from_slice(&4096u32.to_be_bytes()); // block_size = 4096
    hfs[1024 + 44..1024 + 48].copy_from_slice(&8u32.to_be_bytes()); // total_blocks = 8
    // Allocation file logical_size = 1 byte, extent 0 = start block 2, count 1
    hfs[1024 + 112..1024 + 120].copy_from_slice(&1u64.to_be_bytes());
    hfs[1024 + 128..1024 + 132].copy_from_slice(&2u32.to_be_bytes());
    hfs[1024 + 132..1024 + 136].copy_from_slice(&1u32.to_be_bytes());
    hfs[2 * 4096] = 0b1110_0000; // MSB-first: blocks 0,1,2 used; blocks 3..7 free
    let hfs_mem = MemorySource::new(hfs);
    let hfs_sum = scan_source_reader(&hfs_mem, 512, &cfg, &cancel, |_| {}, |_| {})?;
    assert_eq!(hfs_sum.filesystem, "HFS+");

    // 4. Additional Tier 4 container validators (GIF, WebP, BMP, WAV, 7z, MKV)
    let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x2C\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00;".to_vec();
    assert!(matches!(
        validate_candidate(&MemorySource::new(gif.clone()), FormatId::Gif, 0, gif.len() as u64, 1024 * 1024).end,
        CandidateEnd::Complete(n) if n == gif.len() as u64
    ));

    let mut webp = Vec::new();
    webp.extend_from_slice(b"RIFF");
    webp.extend_from_slice(&16u32.to_le_bytes());
    webp.extend_from_slice(b"WEBPVP8 ");
    webp.extend_from_slice(&4u32.to_le_bytes());
    webp.extend_from_slice(&[0u8; 4]);
    assert_eq!(
        validate_candidate(
            &MemorySource::new(webp.clone()),
            FormatId::Riff,
            0,
            64,
            1024
        )
        .end,
        CandidateEnd::Complete(24)
    );

    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&28u32.to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        validate_candidate(&MemorySource::new(wav.clone()), FormatId::Riff, 0, 64, 1024).end,
        CandidateEnd::Complete(36)
    );

    let mut bmp = vec![0u8; 64];
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&64u32.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&2i32.to_le_bytes());
    bmp[22..26].copy_from_slice(&2i32.to_le_bytes());
    assert_eq!(
        validate_candidate(&MemorySource::new(bmp), FormatId::Bmp, 0, 64, 1024).end,
        CandidateEnd::Complete(64)
    );

    let mut sz = vec![0u8; 48];
    sz[0..6].copy_from_slice(b"\x37\x7A\xBC\xAF\x27\x1C");
    sz[12..20].copy_from_slice(&8u64.to_le_bytes()); // next_off
    sz[20..28].copy_from_slice(&8u64.to_le_bytes()); // next_size => total 48
    let sz_crc = crc32fast::hash(&sz[12..32]);
    sz[8..12].copy_from_slice(&sz_crc.to_le_bytes());
    assert_eq!(
        validate_candidate(&MemorySource::new(sz), FormatId::SevenZip, 0, 64, 1024).end,
        CandidateEnd::Complete(48)
    );

    let mut mkv = Vec::new();
    mkv.extend_from_slice(b"\x1A\x45\xDF\xA3");
    mkv.push(0x88); // 8-byte EBML header body
    mkv.extend_from_slice(b"matroska");
    mkv.extend_from_slice(b"\x18\x53\x80\x67");
    mkv.push(0x90); // 16-byte Segment body
    mkv.extend_from_slice(&[0u8; 16]);
    let mkv_len = mkv.len() as u64;
    assert_eq!(
        validate_candidate(&MemorySource::new(mkv), FormatId::Ebml, 0, mkv_len, 1024).end,
        CandidateEnd::Complete(mkv_len)
    );

    Ok(())
}

#[test]
fn tier3_synthetic_ext3_jbd2_journal_undelete() -> TestResult {
    // 64 blocks * 1024B = 64 KiB ext3 image (`s_log_block_size = 0`, `first_data_block = 1`).
    let bs = 1024usize;
    let mut disk = vec![0u8; 64 * bs];
    // Superblock at offset 1024:
    let sb = &mut disk[1024..2048];
    sb[0x04..0x08].copy_from_slice(&64u32.to_le_bytes()); // total_blocks
    sb[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // first_data_block
    sb[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // s_log_block_size = 0 => 1024B
    sb[0x20..0x24].copy_from_slice(&64u32.to_le_bytes()); // blocks_per_group
    sb[0x28..0x2C].copy_from_slice(&32u32.to_le_bytes()); // inodes_per_group
    sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // rev_level = 1
    sb[0x58..0x5A].copy_from_slice(&128u16.to_le_bytes()); // inode_size = 128
    sb[0x5C..0x60].copy_from_slice(&0x0004u32.to_le_bytes()); // HAS_JOURNAL
    sb[0xE0..0xE4].copy_from_slice(&8u32.to_le_bytes()); // journal_inum = 8

    // Block Group Descriptor Table at block 2 (offset 2048):
    // block_bitmap = 3, inode_table = 4 (4 blocks = 32 inodes * 128B)
    let bgd = &mut disk[2 * bs..2 * bs + 32];
    bgd[0..4].copy_from_slice(&3u32.to_le_bytes());
    bgd[8..12].copy_from_slice(&4u32.to_le_bytes());

    // Block bitmap at block 3: blocks 1..=14 used, blocks 15..63 free (data block 20 is free!).
    disk[3 * bs] = 0xFF;
    disk[3 * bs + 1] = 0x3F; // bits 0..5 of byte 1 used (blocks 9..14)

    // Inode 8 (journal inode) at inode_table block 4, slot 7:
    let j_ino_off = 4 * bs + 7 * 128;
    disk[j_ino_off..j_ino_off + 2].copy_from_slice(&0x8180u16.to_le_bytes());
    disk[j_ino_off + 4..j_ino_off + 8].copy_from_slice(&(4 * bs as u32).to_le_bytes());
    // 4 direct blocks for journal: blocks 10, 11, 12, 13
    for i in 0..4u32 {
        disk[j_ino_off + 40 + (i as usize) * 4..j_ino_off + 44 + (i as usize) * 4]
            .copy_from_slice(&(10 + i).to_le_bytes());
    }

    // Live inode 12 (deleted!) at block 5 (slot 12 - 1 - 8 = slot 3): links=0, dtime=100
    let live_ino_off = 5 * bs + 3 * 128;
    disk[live_ino_off..live_ino_off + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
    disk[live_ino_off + 20..live_ino_off + 24].copy_from_slice(&100u32.to_le_bytes());

    // Journal blocks 10..13:
    // Block 10: JBD2 Superblock v2 with JBD2_FEATURE_INCOMPAT_CSUM_V3 (0x10) => 16-byte tags
    let jb0 = &mut disk[10 * bs..11 * bs];
    jb0[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    jb0[4..8].copy_from_slice(&4u32.to_be_bytes()); // JBD2_SUPERBLOCK_V2
    jb0[0x28..0x2C].copy_from_slice(&0x10u32.to_be_bytes()); // s_feature_incompat = CSUM_V3

    // Block 11: JBD2 Descriptor block tagging fs_blk=5 (inode table block) & fs_blk=30 (dir block)
    let jb1 = &mut disk[11 * bs..12 * bs];
    jb1[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    jb1[4..8].copy_from_slice(&1u32.to_be_bytes()); // JBD2_DESCRIPTOR_BLOCK
    // Tag 1 (16 bytes at +12): fs_blk = 5, flags = 0x02 (SAME_UUID)
    jb1[12..16].copy_from_slice(&5u32.to_be_bytes());
    jb1[18..20].copy_from_slice(&0x0002u16.to_be_bytes());
    // Tag 2 (16 bytes at +28): fs_blk = 30, flags = 0x02 | 0x08 (SAME_UUID | LAST_TAG)
    jb1[28..32].copy_from_slice(&30u32.to_be_bytes());
    jb1[34..36].copy_from_slice(&0x000Au16.to_be_bytes());

    // Block 12: backed-up copy of inode_table block 5 with live inode 12 intact pointing to block 20
    let jb2 = &mut disk[12 * bs..13 * bs];
    let old_ino = &mut jb2[3 * 128..4 * 128];
    old_ino[0..2].copy_from_slice(&0x81A4u16.to_le_bytes());
    old_ino[4..8].copy_from_slice(&32u32.to_le_bytes()); // size = 32 bytes
    old_ino[26..28].copy_from_slice(&1u16.to_le_bytes()); // links = 1
    old_ino[40..44].copy_from_slice(&20u32.to_le_bytes()); // direct block 20

    // Block 13: backed-up directory block naming inode 12 -> "journaled.txt"
    let jb3 = &mut disk[13 * bs..14 * bs];
    jb3[0..4].copy_from_slice(&12u32.to_le_bytes());
    jb3[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
    jb3[6] = 13; // name_len
    jb3[8..21].copy_from_slice(b"journaled.txt");

    // Actual payload at free block 20
    disk[20 * bs..20 * bs + 32].copy_from_slice(b"Recovered from ext3 JBD2 journal");

    let mem = MemorySource::new(disk);
    assert_eq!(detect_filesystem(&mem)?, FilesystemKind::Ext3);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("ext3.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let sum = scan_source_reader(&mem, 512, &cfg, &cancel, |_| {}, |_| {})?;
    assert_eq!(sum.filesystem, "ext3");

    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("journaled.txt"))
        .ok_or("missing journaled.txt from ext3 JBD2 scan")?;
    assert_eq!(cand.recoverability, Recoverability::High);
    assert_eq!(cand.size_bytes, 32);
    assert_eq!(cand.offset, 20 * bs as u64);

    Ok(())
}

// ---------------------------------------------------------------------------
// Synthetic Binary Fixture Builders
// ---------------------------------------------------------------------------

fn build_synthetic_ds_store(entry_name: &str, ptb_l: &str, ptb_n: &str) -> Vec<u8> {
    // Construct a minimal valid Bud1 + DSDB B-tree .DS_Store with 1 leaf node (2 records).
    let mut node = Vec::new();
    node.extend_from_slice(&0u32.to_be_bytes()); // next_mode = 0 (leaf)
    node.extend_from_slice(&2u32.to_be_bytes()); // count = 2
    append_ds_record(&mut node, entry_name, b"ptbL", ptb_l);
    append_ds_record(&mut node, entry_name, b"ptbN", ptb_n);
    node.resize(512, 0); // block size 2^9 = 512

    let mut dsdb = Vec::new();
    dsdb.extend_from_slice(&1u32.to_be_bytes()); // root_node_id = 1
    dsdb.extend_from_slice(&0u32.to_be_bytes()); // tree_height
    dsdb.extend_from_slice(&2u32.to_be_bytes()); // num_records
    dsdb.extend_from_slice(&1u32.to_be_bytes()); // num_nodes
    dsdb.extend_from_slice(&4096u32.to_be_bytes()); // page_size
    dsdb.resize(32, 0); // block size 2^5 = 32

    // Layout inside Bud1 (offsets relative to byte 4):
    // 0x00..0x20: Bud1 header (32 bytes)
    // 0x20..0x40: DSDB (block 0, size 32 => shift 5)
    // 0x200..0x400: leaf node (block 1, size 512 => shift 9)
    // 0x400..0x820: root block (1056 bytes)
    let mut bud = vec![0u8; 0x840];
    bud[0..4].copy_from_slice(b"Bud1");
    let root_off: u32 = 0x400;
    let root_size: u32 = 1056;
    bud[4..8].copy_from_slice(&root_off.to_be_bytes());
    bud[8..12].copy_from_slice(&root_size.to_be_bytes());
    bud[12..16].copy_from_slice(&root_off.to_be_bytes());

    bud[0x20..0x40].copy_from_slice(&dsdb);
    bud[0x200..0x400].copy_from_slice(&node);

    let r = &mut bud[0x400..0x820];
    r[0..4].copy_from_slice(&2u32.to_be_bytes()); // num_blocks = 2
    r[4..8].copy_from_slice(&0u32.to_be_bytes());
    r[8..12].copy_from_slice(&(0x20u32 | 5).to_be_bytes());
    r[12..16].copy_from_slice(&(0x200u32 | 9).to_be_bytes());
    let toc_off = 8 + 256 * 4;
    r[toc_off..toc_off + 4].copy_from_slice(&1u32.to_be_bytes()); // toc_count = 1
    r[toc_off + 4] = 4;
    r[toc_off + 5..toc_off + 9].copy_from_slice(b"DSDB");
    r[toc_off + 9..toc_off + 13].copy_from_slice(&0u32.to_be_bytes());

    let mut full = Vec::with_capacity(4 + bud.len());
    full.extend_from_slice(&1u32.to_be_bytes());
    full.extend_from_slice(&bud);
    full
}

fn append_ds_record(buf: &mut Vec<u8>, filename: &str, struct_id: &[u8; 4], val: &str) {
    let fname_units: Vec<u16> = filename.encode_utf16().collect();
    buf.extend_from_slice(&(fname_units.len() as u32).to_be_bytes());
    for u in fname_units {
        buf.extend_from_slice(&u.to_be_bytes());
    }
    buf.extend_from_slice(struct_id);
    buf.extend_from_slice(b"ustr");
    let val_units: Vec<u16> = val.encode_utf16().collect();
    buf.extend_from_slice(&(val_units.len() as u32).to_be_bytes());
    for u in val_units {
        buf.extend_from_slice(&u.to_be_bytes());
    }
}

fn set_fat32(disk: &mut [u8], fat_off: usize, cluster: usize, val: u32) {
    let off = fat_off + cluster * 4;
    disk[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_lfn_chars(entry: &mut [u8; 32], text: &str) {
    let offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    let units: Vec<u16> = text.encode_utf16().collect();
    for (i, &off) in offsets.iter().enumerate() {
        let code = if i < units.len() {
            units[i]
        } else if i == units.len() {
            0x0000
        } else {
            0xFFFF
        };
        entry[off..off + 2].copy_from_slice(&code.to_le_bytes());
    }
}

fn build_ntfs_mft_record(
    in_use: bool,
    is_dir: bool,
    name_and_parent: Option<(&str, u64)>,
    _parent_fallback: u64,
    resident_data: Option<&[u8]>,
    nonresident_run: Option<(u64, u64, u64)>, // (lcn, cluster_len, real_size)
) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
    rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // USA count (1 USN + 2 sectors)
    let first_attr = 56usize;
    rec[20..22].copy_from_slice(&(first_attr as u16).to_le_bytes());
    let mut flags = 0u16;
    if in_use {
        flags |= 0x0001;
    }
    if is_dir {
        flags |= 0x0002;
    }
    rec[22..24].copy_from_slice(&flags.to_le_bytes());

    let mut pos = first_attr;
    // $STANDARD_INFORMATION (0x10)
    let std_len = 24 + 48;
    rec[pos..pos + 4].copy_from_slice(&0x10u32.to_le_bytes());
    rec[pos + 4..pos + 8].copy_from_slice(&(std_len as u32).to_le_bytes());
    rec[pos + 16..pos + 20].copy_from_slice(&48u32.to_le_bytes());
    rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
    pos += std_len;

    // $FILE_NAME (0x30)
    if let Some((name, parent_frn)) = name_and_parent {
        let units: Vec<u16> = name.encode_utf16().collect();
        let val_len = 66 + units.len() * 2;
        let attr_len = (24 + val_len + 7) & !7;
        rec[pos..pos + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(val_len as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 32].copy_from_slice(&parent_frn.to_le_bytes());
        rec[pos + 24 + 64] = u8::try_from(units.len()).unwrap_or(0);
        rec[pos + 24 + 65] = 1; // Win32 namespace
        for (i, u) in units.iter().enumerate() {
            rec[pos + 24 + 66 + i * 2..pos + 24 + 66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        pos += attr_len;
    }

    // Resident $DATA (0x80)
    if let Some(payload) = resident_data {
        let attr_len = (24 + payload.len() + 7) & !7;
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 24 + payload.len()].copy_from_slice(payload);
        pos += attr_len;
    }

    // Nonresident $DATA (0x80)
    if let Some((lcn, cluster_len, real_size)) = nonresident_run {
        let attr_len = 72usize;
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[pos + 8] = 1; // nonresident
        rec[pos + 32..pos + 34].copy_from_slice(&64u16.to_le_bytes()); // data runs offset
        rec[pos + 48..pos + 56].copy_from_slice(&real_size.to_le_bytes());
        // Run encoding: header 0x11 (1-byte length, 1-byte LCN delta)
        rec[pos + 64] = 0x11;
        rec[pos + 65] = u8::try_from(cluster_len).unwrap_or(1);
        rec[pos + 66] = u8::try_from(lcn).unwrap_or(1);
        rec[pos + 67] = 0x00;
        pos += attr_len;
    }

    rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    rec
}

fn apply_usa_encode(rec: &mut [u8]) {
    let usa_off = 48usize;
    let usn = [0x01u8, 0x00];
    rec[usa_off] = usn[0];
    rec[usa_off + 1] = usn[1];
    // Sector 1 end (510..512)
    rec[usa_off + 2] = rec[510];
    rec[usa_off + 3] = rec[511];
    rec[510] = usn[0];
    rec[511] = usn[1];
    // Sector 2 end (1022..1024)
    rec[usa_off + 4] = rec[1022];
    rec[usa_off + 5] = rec[1023];
    rec[1022] = usn[0];
    rec[1023] = usn[1];
}

fn encode_test_image(fmt: ImageFormat, w: u32, h: u32) -> Result<Vec<u8>, Box<dyn Error>> {
    let img: ImageBuffer<Rgb<u8>, Vec<u8>> =
        ImageBuffer::from_fn(w, h, |x, y| Rgb([(x * 8) as u8, (y * 8) as u8, 128]));
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, fmt)?;
    Ok(out.into_inner())
}

fn build_minimal_zip(name: &str, payload: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let nbytes = name.as_bytes();
    let mut zip = Vec::new();
    // Local file header
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // store
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(nbytes.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(nbytes);
    zip.extend_from_slice(payload);

    let cd_off = zip.len() as u32;
    zip.extend_from_slice(b"PK\x01\x02");
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(nbytes.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(nbytes);
    let cd_size = zip.len() as u32 - cd_off;

    // EOCD
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_off.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

fn build_minimal_gzip(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)?;
    Ok(enc.finish()?)
}

fn build_minimal_tar(name: &str, payload: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len()].copy_from_slice(nb);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0001000\0");
    hdr[116..124].copy_from_slice(b"0001000\0");
    let size_str = format!("{:011o}\0", payload.len());
    hdr[124..136].copy_from_slice(size_str.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let sum_str = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(sum_str.as_bytes());

    let mut out = hdr.to_vec();
    out.extend_from_slice(payload);
    let pad = (512 - (payload.len() % 512)) % 512;
    out.resize(out.len() + pad + 1024, 0);
    out
}

fn build_minimal_sqlite() -> Vec<u8> {
    let mut db = vec![0u8; 1024 * 2]; // 2 pages of 1024 bytes
    db[0..16].copy_from_slice(b"SQLite format 3\0");
    db[16..18].copy_from_slice(&1024u16.to_be_bytes()); // page_size = 1024
    db[28..32].copy_from_slice(&2u32.to_be_bytes()); // page_count = 2
    db[100] = 0x0D; // leaf table B-tree page
    db
}

fn build_minimal_isobmff(brand: &[u8; 4], box2: &[u8; 4], box3: &[u8; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    // ftyp box (20 bytes)
    out.extend_from_slice(&20u32.to_be_bytes());
    out.extend_from_slice(b"ftyp");
    out.extend_from_slice(brand);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(brand);
    // second box (16 bytes)
    out.extend_from_slice(&16u32.to_be_bytes());
    out.extend_from_slice(box2);
    out.extend_from_slice(&[0u8; 8]);
    // third box (16 bytes)
    out.extend_from_slice(&16u32.to_be_bytes());
    out.extend_from_slice(box3);
    out.extend_from_slice(&[1u8; 8]);
    out
}

fn build_minimal_cr2() -> Vec<u8> {
    let mut cr2 = vec![0u8; 128];
    cr2[0..4].copy_from_slice(b"II\x2A\x00");
    cr2[4..8].copy_from_slice(&16u32.to_le_bytes()); // IFD0 at 16
    cr2[8..12].copy_from_slice(b"CR\x02\x00");
    cr2[12..16].copy_from_slice(&64u32.to_le_bytes()); // RAW IFD at 64
    // IFD0 at 16: 1 entry (ImageWidth)
    cr2[16..18].copy_from_slice(&1u16.to_le_bytes());
    cr2[18..20].copy_from_slice(&0x0100u16.to_le_bytes());
    cr2[20..22].copy_from_slice(&4u16.to_le_bytes());
    cr2[22..26].copy_from_slice(&1u32.to_le_bytes());
    cr2[26..30].copy_from_slice(&4000u32.to_le_bytes());
    cr2
}

fn build_minimal_ogg() -> Vec<u8> {
    let mut page = vec![0u8; 32];
    page[0..4].copy_from_slice(b"OggS");
    page[4] = 0;
    page[5] = 0x06; // BOS | EOS
    page[26] = 1; // 1 segment
    page[27] = 4; // 4-byte payload
    page[28..32].copy_from_slice(b"Opus");

    let mut crc = 0u32;
    for &b in &page {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    page[22..26].copy_from_slice(&crc.to_le_bytes());
    page
}

// ---------------------------------------------------------------------------
// Regression Tests: Filesystem Parsers, Large Carving, Snapshots & Verbatim Paths (BUG-07..09)
// ---------------------------------------------------------------------------

#[test]
fn bug07_malformed_ntfs_ext_fat_gpt_bmp_inputs_do_not_panic() -> TestResult {
    let cancel = CancellationToken::new();
    let mut next_id = 1u64;

    // 1. NTFS boot[64] = i8::MIN (-128 = 0x80) and truncated/malformed $STANDARD_INFORMATION,
    // $FILE_NAME, and $DATA attributes with attr.len() < 22 or val_off + val_len > attr.len().
    let mut ntfs = vec![0u8; 64 * 1024];
    ntfs[3..11].copy_from_slice(b"NTFS    ");
    ntfs[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes_per_sector
    ntfs[13] = 1; // sectors_per_cluster = 1
    ntfs[40..48].copy_from_slice(&128u64.to_le_bytes()); // total_sectors
    ntfs[48..56].copy_from_slice(&4u64.to_le_bytes()); // mft_lcn = 4 (offset 2048)
    ntfs[64] = 0x80; // -128i8 (i8::MIN) -> must NOT panic on negate!
    // Record 0 at offset 2048: deleted/malformed record with out-of-bounds resident attributes
    let mft_off = 2048usize;
    ntfs[mft_off..mft_off + 4].copy_from_slice(b"FILE");
    ntfs[mft_off + 20..mft_off + 22].copy_from_slice(&48u16.to_le_bytes()); // first_attr_off
    ntfs[mft_off + 22..mft_off + 24].copy_from_slice(&0u16.to_le_bytes()); // deleted
    // Attr 1: $STANDARD_INFORMATION (0x10) with attr_len=20 (< 22)
    let a1 = mft_off + 48;
    ntfs[a1..a1 + 4].copy_from_slice(&0x10u32.to_le_bytes());
    ntfs[a1 + 4..a1 + 8].copy_from_slice(&20u32.to_le_bytes());
    // Attr 2: $FILE_NAME (0x30) with attr_len=88, val_off=24, val_len=500 (> attr_len)
    let a2 = a1 + 20;
    ntfs[a2..a2 + 4].copy_from_slice(&0x30u32.to_le_bytes());
    ntfs[a2 + 4..a2 + 8].copy_from_slice(&88u32.to_le_bytes());
    ntfs[a2 + 16..a2 + 20].copy_from_slice(&500u32.to_le_bytes());
    ntfs[a2 + 20..a2 + 22].copy_from_slice(&24u16.to_le_bytes());
    // Attr 3: $DATA (0x80) resident with attr_len=20 (< 22)
    let a3 = a2 + 88;
    ntfs[a3..a3 + 4].copy_from_slice(&0x80u32.to_le_bytes());
    ntfs[a3 + 4..a3 + 8].copy_from_slice(&20u32.to_le_bytes());
    ntfs[a3 + 20..a3 + 24].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let ntfs_mem = MemorySource::new(ntfs);
    let _ = broomie_recovery::fs_meta::ntfs::scan_ntfs(&ntfs_mem, &mut next_id, true, &cancel)?;

    // 2. ext4 BGDT with desc_size=64 truncated between 32 and 64 bytes (must not panic).
    let mut ext = vec![0u8; 4096 + 40];
    ext[1024 + 0x38] = 0x53;
    ext[1024 + 0x39] = 0xEF;
    ext[1024 + 0x18..1024 + 0x1C].copy_from_slice(&2u32.to_le_bytes()); // log_bs = 2 -> 4096B
    ext[1024 + 0x04..1024 + 0x08].copy_from_slice(&10u32.to_le_bytes()); // total_blocks
    ext[1024 + 0x20..1024 + 0x24].copy_from_slice(&10u32.to_le_bytes()); // blocks_per_group
    ext[1024 + 0x28..1024 + 0x2C].copy_from_slice(&10u32.to_le_bytes()); // inodes_per_group
    ext[1024 + 0x4C..1024 + 0x50].copy_from_slice(&1u32.to_le_bytes()); // rev_level
    ext[1024 + 0x58..1024 + 0x5A].copy_from_slice(&256u16.to_le_bytes()); // inode_size
    ext[1024 + 0x60..1024 + 0x64].copy_from_slice(&0x00C0u32.to_le_bytes()); // EXTENTS | 64BIT
    ext[1024 + 0xFE..1024 + 0x100].copy_from_slice(&64u16.to_le_bytes()); // desc_size = 64
    let ext_mem = MemorySource::new(ext);
    let _ = broomie_recovery::fs_meta::ext_journal::scan_ext(
        &ext_mem,
        FilesystemKind::Ext4,
        &mut next_id,
        &cancel,
    )?;

    // 3. FAT BPB detection with huge num_fats * fsz (u32 overflow guard in detect_filesystem).
    let mut fat_big = vec![0u8; 4096];
    fat_big[11..13].copy_from_slice(&512u16.to_le_bytes());
    fat_big[13] = 1;
    fat_big[14..16].copy_from_slice(&32u16.to_le_bytes());
    fat_big[16] = 255; // num_fats
    fat_big[36..40].copy_from_slice(&u32::MAX.to_le_bytes()); // fat_sz_32
    fat_big[510] = 0x55;
    fat_big[511] = 0xAA;
    let _ = detect_filesystem(&MemorySource::new(fat_big))?;

    // 4. GPT entry with first_lba = 0, last_lba = u64::MAX (no overflow in last_lba - first_lba + 1).
    let mut gpt = vec![0u8; 4096];
    let mut part = vec![0u8; 128];
    part[0..16].copy_from_slice(&[1u8; 16]);
    part[32..40].copy_from_slice(&0u64.to_le_bytes()); // first_lba
    part[40..48].copy_from_slice(&u64::MAX.to_le_bytes()); // last_lba
    gpt[1024..1024 + 128].copy_from_slice(&part);
    let arr_crc = crc32fast::hash(&gpt[1024..1024 + 128]);
    let hdr = &mut gpt[512..512 + 92];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
    hdr[80..84].copy_from_slice(&1u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
    let hdr_crc = crc32fast::hash(&hdr[..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    let parsed_gpt = parse_gpt(&gpt, 512)?;
    assert_eq!(parsed_gpt.len(), 1);
    assert_eq!(parsed_gpt[0].size_bytes, u64::MAX);

    // 5. BMP with i32::MIN height must return Invalid rather than panicking on .abs().
    let mut bmp = vec![0u8; 64];
    bmp[0..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&64u32.to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&10i32.to_le_bytes());
    bmp[22..26].copy_from_slice(&i32::MIN.to_le_bytes());
    let bmp_out = validate_candidate(&MemorySource::new(bmp), FormatId::Bmp, 0, 64, 64);
    assert_eq!(bmp_out.end, CandidateEnd::Invalid);

    Ok(())
}

#[test]
fn bug08_jbd2_transaction_ordering_non_csum_v3_tags_and_extent_cycle_and_0x8000() -> TestResult {
    let bs = 1024usize;
    // Test 1: JBD2 v2 with 64BIT (0x02) -> 12-byte tags, SAME_UUID unset (16-byte UUID skip),
    // and out-of-order wrapped transactions where seq=20 (deletion/zeroing) appears AFTER seq=15
    // (intact file) and seq=10 (older smaller version). Must recover seq=15 (not wiped by seq=20!).
    let mut disk = vec![0u8; 64 * bs];
    let sb = &mut disk[1024..2048];
    sb[0x04..0x08].copy_from_slice(&64u32.to_le_bytes());
    sb[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    sb[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // 1024B blocks
    sb[0x20..0x24].copy_from_slice(&64u32.to_le_bytes());
    sb[0x28..0x2C].copy_from_slice(&32u32.to_le_bytes());
    sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes());
    sb[0x58..0x5A].copy_from_slice(&128u16.to_le_bytes());
    sb[0x5C..0x60].copy_from_slice(&0x0004u32.to_le_bytes()); // HAS_JOURNAL
    sb[0x60..0x64].copy_from_slice(&0x00C0u32.to_le_bytes()); // EXTENTS | 64BIT
    sb[0xE0..0xE4].copy_from_slice(&8u32.to_le_bytes());

    let bgd = &mut disk[2 * bs..2 * bs + 64];
    bgd[0..4].copy_from_slice(&3u32.to_le_bytes());
    bgd[8..12].copy_from_slice(&4u32.to_le_bytes());

    // Mark blocks 1..=20 used in bitmap, 21..63 free (data block 30 is free).
    disk[3 * bs] = 0xFF;
    disk[3 * bs + 1] = 0xFF;
    disk[3 * bs + 2] = 0x0F;

    // Journal inode 8 (block 4, slot 7): extent at blocks 10..20 (10 blocks)
    let j_ino_off = 4 * bs + 7 * 128;
    disk[j_ino_off..j_ino_off + 2].copy_from_slice(&0x8180u16.to_le_bytes());
    disk[j_ino_off + 4..j_ino_off + 8].copy_from_slice(&(10 * bs as u32).to_le_bytes());
    disk[j_ino_off + 32..j_ino_off + 36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    let j_ib = &mut disk[j_ino_off + 40..j_ino_off + 100];
    j_ib[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    j_ib[2..4].copy_from_slice(&1u16.to_le_bytes());
    j_ib[4..6].copy_from_slice(&4u16.to_le_bytes());
    j_ib[12 + 4..12 + 6].copy_from_slice(&10u16.to_le_bytes());
    j_ib[12 + 8..12 + 12].copy_from_slice(&10u32.to_le_bytes());

    // Live inode 12 (deleted!): block 5, slot 3
    let live_ino_off = 5 * bs + 3 * 128;
    disk[live_ino_off..live_ino_off + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
    disk[live_ino_off + 20..live_ino_off + 24].copy_from_slice(&999u32.to_le_bytes());

    // Block 10: JBD2 Superblock v2 with s_feature_incompat = 0x02 (64BIT, NOT CSUM_V3 -> 12-byte tags!)
    let jb0 = &mut disk[10 * bs..11 * bs];
    jb0[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    jb0[4..8].copy_from_slice(&4u32.to_be_bytes());
    jb0[0x28..0x2C].copy_from_slice(&0x02u32.to_be_bytes());

    // Helper closure to write a 12-byte descriptor block (1 tag -> fs_blk 5, optionally + 16B UUID)
    let write_tx =
        |d: &mut [u8], desc_blk: usize, seq: u32, same_uuid: bool, file_sz: u32, pblk: u32| {
            let db = &mut d[desc_blk * bs..(desc_blk + 1) * bs];
            db[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
            db[4..8].copy_from_slice(&1u32.to_be_bytes());
            db[8..12].copy_from_slice(&seq.to_be_bytes());
            // 12-byte tag at +12: t_blocknr=5, t_flags at +6..+8
            db[12..16].copy_from_slice(&5u32.to_be_bytes());
            let mut fl = 0x08u16; // LAST_TAG
            if same_uuid {
                fl |= 0x02;
            }
            db[18..20].copy_from_slice(&fl.to_be_bytes());
            if same_uuid {
                // Also verify tag parsing if there were a second tag without SAME_UUID:
                // When same_uuid=false, 16-byte UUID sits at +24..+40.
            } else {
                // Put a second tag right after the 16-byte UUID (at +12+12+16 = +40) for dir block 35
                db[18..20].copy_from_slice(&0x0000u16.to_be_bytes()); // neither SAME_UUID nor LAST_TAG
                db[40..44].copy_from_slice(&35u32.to_be_bytes());
                db[46..48].copy_from_slice(&0x000Au16.to_be_bytes()); // SAME_UUID | LAST_TAG
            }

            let data_b = &mut d[(desc_blk + 1) * bs..(desc_blk + 2) * bs];
            let ino = &mut data_b[3 * 128..4 * 128];
            ino[0..2].copy_from_slice(&0x81A4u16.to_le_bytes());
            ino[4..8].copy_from_slice(&file_sz.to_le_bytes());
            ino[26..28].copy_from_slice(&(u16::from(file_sz > 0)).to_le_bytes());
            if pblk > 0 {
                ino[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
                ino[40..42].copy_from_slice(&0xF30Au16.to_le_bytes());
                ino[42..44].copy_from_slice(&1u16.to_le_bytes());
                ino[44..46].copy_from_slice(&4u16.to_le_bytes());
                ino[40 + 12 + 4..40 + 12 + 6].copy_from_slice(&1u16.to_le_bytes());
                ino[40 + 12 + 8..40 + 12 + 12].copy_from_slice(&pblk.to_le_bytes());
            }
            if !same_uuid {
                let dir_b = &mut d[(desc_blk + 2) * bs..(desc_blk + 3) * bs];
                dir_b[0..4].copy_from_slice(&12u32.to_le_bytes());
                dir_b[4..6].copy_from_slice(&(bs as u16).to_le_bytes());
                dir_b[6] = 11;
                dir_b[8..19].copy_from_slice(b"ordered.bin");
            }
        };

    // Physically at blk 11..13: seq=15 (intact 64B at blk 30, SAME_UUID=false -> tests 16B UUID skip!)
    write_tx(&mut disk, 11, 15, false, 64, 30);
    // Physically at blk 14..15: seq=20 (later deletion transaction zeroing size/extents!)
    write_tx(&mut disk, 14, 20, true, 0, 0);
    // Physically at blk 16..17: seq=10 (older stale version size=16 at blk 31!)
    write_tx(&mut disk, 16, 10, true, 16, 31);

    disk[30 * bs..30 * bs + 64].fill(0x5A);

    let mem = MemorySource::new(disk.clone());
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("ext4_jbd2.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::UnusedOnly,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let sum = scan_source_reader(&mem, 512, &cfg, &CancellationToken::new(), |_| {}, |_| {})?;
    let cand = sum
        .candidates
        .iter()
        .find(|c| c.original_name.as_deref() == Some("ordered.bin"))
        .ok_or("missing ordered.bin (12-byte tag + UUID skip + h_sequence ordering)")?;
    assert_eq!(
        cand.size_bytes, 64,
        "must pick seq=15 over seq=10 and not be wiped by seq=20"
    );
    assert_eq!(cand.offset, 30 * bs as u64);

    // Test 2: Cyclic extent tree node & ee_len == 0x8000 (32768 initialized blocks) preservation.
    let mut cyc_disk = vec![0u8; 64 * bs];
    // Block 20 points back to block 20 (self-cycle!)
    let n20 = &mut cyc_disk[20 * bs..21 * bs];
    n20[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    n20[2..4].copy_from_slice(&1u16.to_le_bytes());
    n20[4..6].copy_from_slice(&4u16.to_le_bytes());
    n20[6..8].copy_from_slice(&1u16.to_le_bytes()); // depth = 1
    n20[12 + 4..12 + 8].copy_from_slice(&20u32.to_le_bytes()); // points to itself!

    let cyc_mem = MemorySource::new(cyc_disk);
    let sb_obj = broomie_recovery::fs_meta::ext_journal::ExtSuperblock {
        kind: FilesystemKind::Ext4,
        block_size: 1024,
        total_blocks: 100_000,
        first_data_block: 1,
        blocks_per_group: 8192,
        inodes_per_group: 1024,
        inode_size: 256,
        desc_size: 64,
        journal_inum: 8,
        uses_extents: true,
        groups: Vec::new(),
    };
    let mut raw_inode = vec![0u8; 256];
    raw_inode[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    let ib = &mut raw_inode[40..100];
    ib[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    ib[2..4].copy_from_slice(&1u16.to_le_bytes());
    ib[4..6].copy_from_slice(&4u16.to_le_bytes());
    ib[6..8].copy_from_slice(&2u16.to_le_bytes()); // depth = 2
    ib[12 + 4..12 + 8].copy_from_slice(&20u32.to_le_bytes()); // points to block 20
    let cyc_extents = broomie_recovery::fs_meta::ext_journal::extract_inode_extents(
        &cyc_mem, &sb_obj, &raw_inode,
    );
    assert!(cyc_extents.is_empty());

    // Verify ee_len == 0x8000 (32768 initialized blocks) is NOT masked to 0!
    let mut init_inode = vec![0u8; 256];
    init_inode[32..36].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    let iib = &mut init_inode[40..100];
    iib[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    iib[2..4].copy_from_slice(&1u16.to_le_bytes());
    iib[4..6].copy_from_slice(&4u16.to_le_bytes());
    iib[6..8].copy_from_slice(&0u16.to_le_bytes()); // leaf
    iib[12 + 4..12 + 6].copy_from_slice(&0x8000u16.to_le_bytes()); // EXT_INIT_MAX_LEN = 32768
    iib[12 + 8..12 + 12].copy_from_slice(&100u32.to_le_bytes());
    let init_extents = broomie_recovery::fs_meta::ext_journal::extract_inode_extents(
        &cyc_mem,
        &sb_obj,
        &init_inode,
    );
    assert_eq!(init_extents.len(), 1);
    assert_eq!(init_extents[0].length, 32768 * 1024);

    Ok(())
}

#[test]
fn bug09_large_over_8mib_png_jpeg_pdf_gif_gzip_ogg_and_multistrip_tiff() -> TestResult {
    // 1. >8 MiB PNG (~8.5 MiB)
    let mut big_png = Vec::with_capacity(9 * 1024 * 1024);
    big_png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut push_png_chunk = |ctype: &[u8; 4], payload: &[u8]| {
        big_png.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        big_png.extend_from_slice(ctype);
        big_png.extend_from_slice(payload);
        let mut h = crc32fast::Hasher::new();
        h.update(ctype);
        h.update(payload);
        big_png.extend_from_slice(&h.finalize().to_be_bytes());
    };
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&100u32.to_be_bytes());
    ihdr[4..8].copy_from_slice(&100u32.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 2;
    push_png_chunk(b"IHDR", &ihdr);
    let big_idat = vec![0x42u8; 8 * 1024 * 1024 + 256 * 1024];
    push_png_chunk(b"IDAT", &big_idat);
    push_png_chunk(b"IEND", &[]);
    let png_len = big_png.len() as u64;
    assert!(png_len > 8 * 1024 * 1024);
    let mut png_disk = vec![0u8; 1024];
    png_disk.extend_from_slice(&big_png);
    png_disk.resize(png_disk.len() + 2048, 0);
    let png_mem = MemorySource::new(png_disk);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("big_png.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let png_sum = scan_source_reader(
        &png_mem,
        512,
        &cfg,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    let carved_png = png_sum
        .candidates
        .iter()
        .find(|c| c.extension == "png")
        .ok_or("missing >8 MiB carved PNG")?;
    assert_eq!(carved_png.size_bytes, png_len);
    assert_eq!(carved_png.validation, ValidationLevel::Validated);

    // 2. >8 MiB JPEG (~8.5 MiB)
    let mut big_jpeg = Vec::with_capacity(9 * 1024 * 1024);
    big_jpeg
        .extend_from_slice(b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00");
    big_jpeg.extend_from_slice(b"\xFF\xC0\x00\x0B\x08\x00\x10\x00\x10\x01\x01\x11\x00"); // SOF0
    big_jpeg.extend_from_slice(b"\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00"); // SOS
    big_jpeg.resize(8 * 1024 * 1024 + 512 * 1024, 0x33);
    big_jpeg.extend_from_slice(b"\xFF\x00\x11\xFF\xD9"); // byte-stuffed FF 00 then EOI
    let jpg_len = big_jpeg.len() as u64;
    let jpg_out = validate_candidate(
        &MemorySource::new(big_jpeg),
        FormatId::Jpeg,
        0,
        jpg_len + 4096,
        128 * 1024 * 1024,
    );
    assert_eq!(jpg_out.end, CandidateEnd::Complete(jpg_len));
    assert_eq!(jpg_out.level, ValidationLevel::Validated);

    // 3. >8 MiB PDF (~8.5 MiB before %%EOF)
    let mut big_pdf = b"%PDF-1.7\n1 0 obj\n".to_vec();
    big_pdf.resize(8 * 1024 * 1024 + 512 * 1024, b'A');
    big_pdf.extend_from_slice(b"\nendobj\ntrailer\n<<>>\n%%EOF\n");
    let pdf_len = big_pdf.len() as u64;
    let pdf_out = validate_candidate(
        &MemorySource::new(big_pdf),
        FormatId::Pdf,
        0,
        pdf_len + 4096,
        256 * 1024 * 1024,
    );
    assert_eq!(pdf_out.end, CandidateEnd::Complete(pdf_len));
    assert_eq!(pdf_out.level, ValidationLevel::Validated);

    // 4. >8 MiB GIF (~8.5 MiB sub-blocks)
    let mut big_gif = Vec::with_capacity(9 * 1024 * 1024);
    big_gif.extend_from_slice(b"GIF89a\x10\x00\x10\x00\x00\x00\x00");
    big_gif.extend_from_slice(&[0x2C, 0, 0, 0, 0, 16, 0, 16, 0, 0, 0x08]);
    let mut rem_gif = 8 * 1024 * 1024 + 512 * 1024usize;
    while rem_gif > 0 {
        let block = rem_gif.min(255);
        big_gif.push(block as u8);
        big_gif.resize(big_gif.len() + block, 0x11);
        rem_gif -= block;
    }
    big_gif.push(0x00);
    big_gif.push(0x3B);
    let gif_len = big_gif.len() as u64;
    let gif_out = validate_candidate(
        &MemorySource::new(big_gif),
        FormatId::Gif,
        0,
        gif_len + 1024,
        128 * 1024 * 1024,
    );
    assert_eq!(gif_out.end, CandidateEnd::Complete(gif_len));

    // 5. >8 MiB GZIP (random-ish incompressible payload >8.5 MiB)
    let mut gz_payload = vec![0u8; 8 * 1024 * 1024 + 512 * 1024];
    let mut x = 0x1234_5678u32;
    for chunk in gz_payload.as_chunks_mut::<4>().0 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    let big_gz = build_minimal_gzip(&gz_payload)?;
    let gz_len = big_gz.len() as u64;
    assert!(gz_len > 8 * 1024 * 1024);
    let gz_out = validate_candidate(
        &MemorySource::new(big_gz),
        FormatId::Gzip,
        0,
        gz_len + 4096,
        512 * 1024 * 1024,
    );
    assert_eq!(gz_out.end, CandidateEnd::Complete(gz_len));
    assert_eq!(gz_out.level, ValidationLevel::Validated);

    // 6. >8 MiB OGG (~8.5 MiB across multiple pages ending with EOS)
    let mut big_ogg = Vec::new();
    let total_pages = 140usize; // ~140 * 65KB > 8.5 MiB
    for p_idx in 0..total_pages {
        let mut page = vec![0u8; 27 + 255 + 255 * 255];
        page[0..4].copy_from_slice(b"OggS");
        page[4] = 0;
        page[5] = if p_idx == 0 {
            0x02 // BOS
        } else if p_idx + 1 == total_pages {
            0x04 // EOS
        } else {
            0x00
        };
        page[26] = 255;
        page[27..27 + 255].fill(255);
        let mut crc = 0u32;
        for &b in &page {
            crc ^= u32::from(b) << 24;
            for _ in 0..8 {
                crc = if (crc & 0x8000_0000) != 0 {
                    (crc << 1) ^ 0x04C1_1DB7
                } else {
                    crc << 1
                };
            }
        }
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        big_ogg.extend_from_slice(&page);
    }
    let ogg_len = big_ogg.len() as u64;
    assert!(ogg_len > 8 * 1024 * 1024);
    let ogg_out = validate_candidate(
        &MemorySource::new(big_ogg),
        FormatId::Ogg,
        0,
        ogg_len + 4096,
        1024 * 1024 * 1024,
    );
    assert_eq!(ogg_out.end, CandidateEnd::Complete(ogg_len));
    assert_eq!(ogg_out.level, ValidationLevel::Validated);

    // 7. Multi-strip TIFF with array-valued StripOffsets (0x0111) & StripByteCounts (0x0117)
    // where byte_len > 4 (3 strips -> 12 bytes each).
    let mut tiff = vec![0u8; 16_384];
    tiff[0..4].copy_from_slice(b"II\x2A\x00");
    tiff[4..8].copy_from_slice(&8u32.to_le_bytes()); // IFD0 at 8
    tiff[8..10].copy_from_slice(&2u16.to_le_bytes()); // 2 entries
    // Entry 0: StripOffsets (0x0111), LONG (4), count=3, array at offset 100
    let e0 = 10usize;
    tiff[e0..e0 + 2].copy_from_slice(&0x0111u16.to_le_bytes());
    tiff[e0 + 2..e0 + 4].copy_from_slice(&4u16.to_le_bytes());
    tiff[e0 + 4..e0 + 8].copy_from_slice(&3u32.to_le_bytes());
    tiff[e0 + 8..e0 + 12].copy_from_slice(&100u32.to_le_bytes());
    // Entry 1: StripByteCounts (0x0117), LONG (4), count=3, array at offset 120
    let e1 = 22usize;
    tiff[e1..e1 + 2].copy_from_slice(&0x0117u16.to_le_bytes());
    tiff[e1 + 2..e1 + 4].copy_from_slice(&4u16.to_le_bytes());
    tiff[e1 + 4..e1 + 8].copy_from_slice(&3u32.to_le_bytes());
    tiff[e1 + 8..e1 + 12].copy_from_slice(&120u32.to_le_bytes());
    // Strip offsets: [1000, 2000, 12000], Strip lengths: [500, 500, 2000] -> max_end = 14000
    for (idx, off) in [1000u32, 2000, 12000].iter().enumerate() {
        tiff[100 + idx * 4..104 + idx * 4].copy_from_slice(&off.to_le_bytes());
    }
    for (idx, len) in [500u32, 500, 2000].iter().enumerate() {
        tiff[120 + idx * 4..124 + idx * 4].copy_from_slice(&len.to_le_bytes());
    }
    let tiff_out = validate_candidate(
        &MemorySource::new(tiff),
        FormatId::TiffRaw,
        0,
        16_384,
        256 * 1024 * 1024,
    );
    assert_eq!(tiff_out.end, CandidateEnd::Complete(14_000));
    assert_eq!(tiff_out.extension, "tif");

    Ok(())
}

#[test]
fn bug09_exfat_nofatchain_multicluster_subdir_ntfs_sparse_and_export_truncation() -> TestResult {
    // 1. exFAT multi-cluster subdirectory with NoFatChain = true (FAT entries all 0!).
    let mut exfat = vec![0u8; 64 * 512];
    exfat[3..11].copy_from_slice(b"EXFAT   ");
    exfat[80..84].copy_from_slice(&4u32.to_le_bytes()); // FatOffset sectors
    exfat[84..88].copy_from_slice(&4u32.to_le_bytes()); // FatLength sectors
    exfat[88..92].copy_from_slice(&8u32.to_le_bytes()); // ClusterHeapOffset sectors
    exfat[92..96].copy_from_slice(&32u32.to_le_bytes()); // ClusterCount
    exfat[96..100].copy_from_slice(&3u32.to_le_bytes()); // Root cluster = 3
    exfat[108] = 9; // 512B/sector
    exfat[109] = 0; // 512B/cluster
    let heap = 8 * 512;
    // Root cluster 3: Allocation Bitmap (0x81) at cluster 2 + Subdir "BIGDIR" at cluster 5 with NoFatChain
    let root_off = heap + 512;
    exfat[root_off] = 0x81;
    exfat[root_off + 20..root_off + 24].copy_from_slice(&2u32.to_le_bytes());
    exfat[root_off + 24..root_off + 32].copy_from_slice(&4u64.to_le_bytes());
    // Subdir File entry (0x85, dir attr 0x0010)
    let sd_off = root_off + 32;
    exfat[sd_off] = 0x85;
    exfat[sd_off + 1] = 2; // secondary_count
    exfat[sd_off + 4..sd_off + 6].copy_from_slice(&0x0010u16.to_le_bytes());
    // Subdir Stream entry (0xC0, flags = 0x02 NoFatChain, first_cluster = 5, data_length = 1024 = 2 clusters!)
    exfat[sd_off + 32] = 0xC0;
    exfat[sd_off + 33] = 0x02; // NoFatChain!
    exfat[sd_off + 35] = 6; // name len "BIGDIR"
    exfat[sd_off + 52..sd_off + 56].copy_from_slice(&5u32.to_le_bytes());
    exfat[sd_off + 56..sd_off + 64].copy_from_slice(&1024u64.to_le_bytes());
    // Subdir FileName entry (0xC1)
    exfat[sd_off + 64] = 0xC1;
    for (i, u) in "BIGDIR".encode_utf16().enumerate() {
        exfat[sd_off + 66 + i * 2..sd_off + 68 + i * 2].copy_from_slice(&u.to_le_bytes());
    }

    // Subdir cluster 5 (first 512B): 16 dummy non-matching 32-byte entries (0x83 volume label) so
    // the deleted file lives in cluster 6 (second contiguous cluster, FAT[5] == 0!).
    let sub_c5 = heap + (5 - 2) * 512;
    for i in 0..16 {
        exfat[sub_c5 + i * 32] = 0x83;
    }
    let sub_c6 = heap + (6 - 2) * 512;
    exfat[sub_c6] = 0x05; // deleted File
    exfat[sub_c6 + 1] = 2;
    exfat[sub_c6 + 32] = 0x40; // deleted Stream
    exfat[sub_c6 + 33] = 0x02; // NoFatChain
    exfat[sub_c6 + 35] = 8; // "deep.bin"
    exfat[sub_c6 + 52..sub_c6 + 56].copy_from_slice(&10u32.to_le_bytes());
    exfat[sub_c6 + 56..sub_c6 + 64].copy_from_slice(&64u64.to_le_bytes());
    exfat[sub_c6 + 64] = 0x41;
    for (i, u) in "deep.bin".encode_utf16().enumerate() {
        exfat[sub_c6 + 66 + i * 2..sub_c6 + 68 + i * 2].copy_from_slice(&u.to_le_bytes());
    }

    let exfat_mem = MemorySource::new(exfat);
    let mut next_id = 1u64;
    let ex_scan = broomie_recovery::fs_meta::exfat::scan_exfat(
        &exfat_mem,
        &mut next_id,
        &CancellationToken::new(),
    )?;
    assert!(
        ex_scan
            .candidates
            .iter()
            .any(|c| c.original_name.as_deref() == Some("deep.bin")
                && c.virtual_path.as_deref() == Some("<Deleted Root>/BIGDIR/deep.bin")),
        "must discover deleted file in 2nd cluster of NoFatChain directory"
    );

    // 2. NTFS sparse runs (`off_bytes == 0`): verify Extent::sparse + zero-fill preserves later offsets!
    // Run 1: 1 cluster @ LCN 2 (header 0x11, len=1, off=2)
    // Run 2: 2 sparse clusters (header 0x01, len=2, off_bytes=0)
    // Run 3: 1 cluster @ LCN 5 (delta = +3 from LCN 2, header 0x11, len=1, off=3)
    let runs = [0x11u8, 1, 2, 0x01, 2, 0x11, 1, 3, 0x00];
    let extents = broomie_recovery::fs_meta::ntfs::decode_data_runs(&runs, 512);
    assert_eq!(extents.len(), 3);
    assert_eq!(
        extents[0],
        Extent {
            offset: 1024,
            length: 512
        }
    );
    assert!(extents[1].is_sparse());
    assert_eq!(extents[1].length, 1024);
    assert_eq!(
        extents[2],
        Extent {
            offset: 2560,
            length: 512
        }
    );

    let mut sparse_disk = vec![0u8; 4096];
    sparse_disk[1024..1536].fill(0x11);
    sparse_disk[2560..3072].fill(0x22);
    let sparse_mem = MemorySource::new(sparse_disk);
    let mut streamed = Vec::new();
    let written = broomie_recovery::io_engine::stream_extents_to_writer(
        &sparse_mem,
        &extents,
        2048,
        &mut streamed,
    )?;
    assert_eq!(written, 2048);
    assert!(streamed[0..512].iter().all(|&b| b == 0x11));
    assert!(streamed[512..1536].iter().all(|&b| b == 0x00));
    assert!(streamed[1536..2048].iter().all(|&b| b == 0x22));

    // 3. `export_candidates` truncation reporting (short read / EOF must fail, not fake succeeded=1).
    let tmp = TempDir::new()?;
    let short_src = MemorySource::new(vec![0xABu8; 100]);
    let fake_src_path = PathBuf::from("/nonexistent/virtual_short.img");
    let export_dir = tmp.path().join("out");
    let cand = broomie_recovery::RecoveryCandidate {
        id: 42,
        tier: RecoveryTier::RawCarving,
        kind: "Test".to_string(),
        category: broomie_recovery::MediaCategory::Other,
        extension: "bin".to_string(),
        original_name: Some("truncated.bin".to_string()),
        virtual_path: None,
        offset: 0,
        extents: vec![Extent {
            offset: 0,
            length: 500,
        }],
        size_bytes: 500,
        validation: ValidationLevel::Heuristic,
        recoverability: Recoverability::Unverified,
        timestamps: Default::default(),
        resident_data: None,
    };
    let summary = export_candidates(
        &short_src,
        &fake_src_path,
        &[cand],
        &export_dir,
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(summary.succeeded, 0);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.bytes_written, 100);
    assert_eq!(summary.items[0].bytes_written, 100);
    assert!(
        summary.items[0]
            .error
            .as_deref()
            .is_some_and(|e| e.contains("truncated"))
    );

    // 4. Aligned raw `ReadAt` bounce buffer rejects unaligned raw requests via mock check.
    let mut raw_backing = vec![0u8; 16_384];
    for (i, b) in raw_backing.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let mut out = vec![0u8; 1300];
    let got = broomie_recovery::io_engine::read_at_sector_aligned(
        4096,
        raw_backing.len() as u64,
        4099,
        &mut out,
        |off, buf| {
            assert_eq!(off % 4096, 0, "offset must be 4096-aligned");
            assert_eq!(buf.len() % 4096, 0, "length must be 4096-aligned");
            let s = off as usize;
            let n = (raw_backing.len() - s).min(buf.len());
            buf[..n].copy_from_slice(&raw_backing[s..s + n]);
            Ok(n)
        },
    )?;
    assert_eq!(got, 1300);
    assert_eq!(&out[..], &raw_backing[4099..4099 + 1300]);

    Ok(())
}

#[test]
fn snapshots_vss_apfs_and_windows_verbatim_prefix_containment() -> TestResult {
    // 1. VSS trailing backslash normalization and real vssadmin Creation Time parsing.
    let vss_out = "\
Shadow Copy ID: {aaaa-bbbb}
Original Volume: (C:)\\\\?\\Volume{xyz}\\
Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy12
Creation Time: 12/3/2026 2:30:00 PM
";
    let vss = parse_vssadmin_output(vss_out);
    assert_eq!(vss.len(), 1);
    assert_eq!(
        vss[0].root_path,
        PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy12\")
    );
    assert!(vss[0].created_at.is_some());
    assert_eq!(
        broomie_recovery::snapshots::normalize_vss_root(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\"
        ),
        r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\"
    );

    // 2. macOS APFS Time Machine `.backup` directory resolution.
    let tmp = TempDir::new()?;
    let backup_dir = tmp
        .path()
        .join(".timemachine")
        .join("11111111-2222-3333-4444-555555555555")
        .join("2026-12-03-141500.backup");
    fs::create_dir_all(backup_dir.join("Users"))?;
    let resolved_apfs = broomie_recovery::snapshots::resolve_apfs_snapshot_root_in(
        tmp.path(),
        "com.apple.TimeMachine.2026-12-03-141500.local",
    );
    assert_eq!(resolved_apfs, backup_dir);

    // 3. Windows `\\?\` & `\\?\UNC\` verbatim prefix containment checks.
    use broomie_recovery::safety::windows_path_starts_with_ci;
    assert!(windows_path_starts_with_ci(
        r"\\?\C:\Windows\System32",
        r"C:\Windows"
    ));
    assert!(windows_path_starts_with_ci(
        r"C:\Users\Alice\.ssh\id_rsa",
        r"\\?\c:\users\alice\.ssh"
    ));
    assert!(windows_path_starts_with_ci(
        r"\\?\UNC\fileserver\share\docs",
        r"\\fileserver\share"
    ));
    assert!(!windows_path_starts_with_ci(
        r"\\?\C:\Windows_Backup\file",
        r"C:\Windows"
    ));

    Ok(())
}

// ---------------------------------------------------------------------------
// Performance & Correctness Regression Tests: Carver, Imager, MFT & Preview (PERF-01, PERF-02)
// ---------------------------------------------------------------------------

struct CountingReadSource {
    data: Vec<u8>,
    reported_len: Option<u64>,
    bad_sectors: Vec<(u64, u64)>,
    read_calls: std::sync::atomic::AtomicUsize,
    bytes_read: std::sync::atomic::AtomicU64,
}

impl CountingReadSource {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            reported_len: None,
            bad_sectors: Vec::new(),
            read_calls: std::sync::atomic::AtomicUsize::new(0),
            bytes_read: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.read_calls.load(Ordering::SeqCst)
    }

    fn total_bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::SeqCst)
    }
}

impl ReadAt for CountingReadSource {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        let end = offset.saturating_add(buf.len() as u64);
        for &(bad_s, bad_e) in &self.bad_sectors {
            if offset < bad_e && end > bad_s {
                return Err(std::io::Error::other("simulated bad sector"));
            }
        }
        let start = usize::try_from(offset).unwrap_or(self.data.len());
        if start >= self.data.len() {
            return Ok(0);
        }
        let n = (self.data.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        self.bytes_read.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }

    fn len(&self) -> std::io::Result<u64> {
        Ok(self.reported_len.unwrap_or(self.data.len() as u64))
    }
}

#[test]
fn perf01_bm_false_positives_and_jump_skip_avoid_read_amplification() -> TestResult {
    // 1. 4 MiB buffer packed with ~16,000 false-positive "BM" signatures (every 256B),
    //    plus one valid BMP at the end. Must NOT trigger 1 MiB/hit read amplification!
    let total_size = 4 * 1024 * 1024usize;
    let mut disk = vec![0xAAu8; total_size];
    for off in (0..total_size - 4096).step_by(256) {
        disk[off..off + 2].copy_from_slice(b"BM");
        // Corrupt size / DIB so it fails pre-validation in-window.
        disk[off + 2..off + 6].copy_from_slice(&u32::MAX.to_le_bytes());
    }
    let bmp_off = total_size - 2048;
    disk[bmp_off..bmp_off + 2].copy_from_slice(b"BM");
    disk[bmp_off + 2..bmp_off + 6].copy_from_slice(&512u32.to_le_bytes());
    disk[bmp_off + 10..bmp_off + 14].copy_from_slice(&54u32.to_le_bytes());
    disk[bmp_off + 14..bmp_off + 18].copy_from_slice(&40u32.to_le_bytes());
    disk[bmp_off + 18..bmp_off + 22].copy_from_slice(&8i32.to_le_bytes());
    disk[bmp_off + 22..bmp_off + 26].copy_from_slice(&8i32.to_le_bytes());

    let src = CountingReadSource::new(disk);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("bm_storm.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let mut next_id = 1u64;
    let out = broomie_recovery::carver::carve_source(
        &src,
        512,
        &cfg,
        None,
        &std::collections::HashSet::new(),
        &mut next_id,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(out.candidates.len(), 1);
    assert_eq!(out.candidates[0].offset, bmp_off as u64);
    assert_eq!(out.candidates[0].size_bytes, 512);
    // Only the ~4 sequential 1 MiB windows should be read (plus at most tiny boundary checks),
    // nowhere near 16,000 * 1 MiB.
    assert!(
        src.total_bytes_read() <= (total_size as u64) + 64 * 1024,
        "unexpected read amplification: read {} bytes on 4 MiB image",
        src.total_bytes_read()
    );
    assert!(
        src.calls() <= 32,
        "too many read_at calls on BM false positives: {}",
        src.calls()
    );

    // 2. Jump-skipping: a 30 MiB BMP at offset 0 inside a 40 MiB area must skip the
    //    jumped-over middle payload directly instead of reading every 8 MiB window.
    //    (Window 0 [0..8 MiB) + at most 1 speculative double-buffered prefetch [8..16 MiB)
    //     + tail [30..40 MiB) <= 27 MiB, skipping >= 13 MiB of the 30 MiB payload.)
    let jump_total = 40 * 1024 * 1024usize;
    let mut jump_disk = vec![0u8; jump_total];
    let bmp_len = 30 * 1024 * 1024u32;
    jump_disk[0..2].copy_from_slice(b"BM");
    jump_disk[2..6].copy_from_slice(&bmp_len.to_le_bytes());
    jump_disk[10..14].copy_from_slice(&54u32.to_le_bytes());
    jump_disk[14..18].copy_from_slice(&40u32.to_le_bytes());
    jump_disk[18..22].copy_from_slice(&1024i32.to_le_bytes());
    jump_disk[22..26].copy_from_slice(&1024i32.to_le_bytes());

    let jump_src = CountingReadSource::new(jump_disk);
    let mut jump_id = 1u64;
    let jump_out = broomie_recovery::carver::carve_source(
        &jump_src,
        512,
        &cfg,
        None,
        &std::collections::HashSet::new(),
        &mut jump_id,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    assert_eq!(jump_out.candidates.len(), 1);
    assert_eq!(jump_out.candidates[0].size_bytes, u64::from(bmp_len));
    assert_eq!(jump_out.bytes_scanned, jump_total as u64);
    assert!(
        jump_src.total_bytes_read() <= 27 * 1024 * 1024,
        "expected jump_to to skip reading middle payload, actually read {} bytes",
        jump_src.total_bytes_read()
    );

    Ok(())
}

#[test]
fn perf02_resilient_bad_range_count_ranges_in_and_source_reader_cache() -> TestResult {
    let data = vec![0x33u8; 1024 * 1024];
    let mut src = CountingReadSource::new(data);
    src.bad_sectors = vec![(4096, 4608), (16_384, 16_896)];

    let mut sr = broomie_recovery::io_engine::SourceReader::new(&src, 512)?;
    let mut buf = [0u8; 4096];
    // First read populates 1 MiB cache around bad sectors via subdivision.
    let n1 = sr.read_at(0, &mut buf)?;
    assert_eq!(n1, 4096);
    let calls_after_fill = src.calls();

    // Subsequent reads of good sub-ranges inside the same 1 MiB window must hit cache (0 new calls!).
    let n2 = sr.read_at(4608, &mut buf)?;
    assert_eq!(n2, 4096);
    let n3 = sr.read_at(32_768, &mut buf)?;
    assert_eq!(n3, 4096);
    assert_eq!(
        src.calls(),
        calls_after_fill,
        "good sub-ranges in window with bad sector should hit SourceReader cache"
    );
    // Reading the bad sector itself must return Err immediately from cached sector bitmap.
    assert!(sr.read_at(4096, &mut buf[..512]).is_err());
    assert_eq!(src.calls(), calls_after_fill);

    // ResilientReader::bad_range_count & bad_ranges_in
    let mut rr = ResilientReader::new(&src, 512)?;
    let mut span = vec![0u8; 32_768];
    let (got, had_bad) = rr.read_span(0, &mut span, 1024 * 1024)?;
    assert_eq!(got, 32_768);
    assert!(had_bad);
    assert_eq!(rr.bad_range_count(), 2);
    assert_eq!(
        rr.bad_ranges_in(4200..10_000),
        vec![Extent {
            offset: 4096,
            length: 512,
        }]
    );
    assert_eq!(
        rr.bad_ranges_in(16_000..20_000),
        vec![Extent {
            offset: 16_384,
            length: 512,
        }]
    );

    Ok(())
}

#[test]
fn perf02_disk_imager_block_size_cap_and_unexpected_eof_incomplete() -> TestResult {
    let tmp = TempDir::new()?;

    // 1. Corrupt map with absurd block_size (u64::MAX) must be capped (<= 64 MiB), not OOM.
    let src_bytes = vec![0x7Au8; 64 * 1024];
    let src_path = tmp.path().join("src.img");
    let img_path = tmp.path().join("out.img");
    let map_path = tmp.path().join("out.map");
    let corrupt_map = DiskImageMap {
        version: 1,
        source_path: src_path.clone(),
        image_path: img_path.clone(),
        total_bytes: src_bytes.len() as u64,
        sector_size: 512,
        block_size: u64::MAX,
        ranges: vec![broomie_recovery::DiskImageMapRange {
            offset: 0,
            length: src_bytes.len() as u64,
            state: DiskImageRangeState::Pending,
        }],
    };
    fs::write(&map_path, serde_json::to_vec(&corrupt_map)?)?;

    let src = MemorySource::new(src_bytes.clone());
    let summary = broomie_recovery::io_engine::create_disk_image_from_reader(
        &src,
        512,
        &src_path,
        &img_path,
        &map_path,
        &CancellationToken::new(),
        |_| {},
    )?;
    assert!(summary.completed);
    assert_eq!(summary.bytes_written, src_bytes.len() as u64);
    let saved_map: DiskImageMap = serde_json::from_str(&fs::read_to_string(&map_path)?)?;
    assert!(saved_map.block_size <= 64 * 1024 * 1024);

    // 2. Unexpected EOF (`read_n == 0` when source reports 2 MiB but ends at 1 MiB) must preserve
    //    remaining Pending range and report `completed == false`.
    let mut eof_src = CountingReadSource::new(vec![0x55u8; 1024 * 1024]);
    eof_src.reported_len = Some(2 * 1024 * 1024);
    let eof_img = tmp.path().join("eof.img");
    let eof_map = tmp.path().join("eof.map");
    let eof_summary = broomie_recovery::io_engine::create_disk_image_from_reader(
        &eof_src,
        512,
        &src_path,
        &eof_img,
        &eof_map,
        &CancellationToken::new(),
        |_| {},
    )?;
    assert!(
        !eof_summary.completed,
        "unexpected EOF must not report completed"
    );
    assert!(!eof_summary.cancelled);
    assert_eq!(eof_summary.bytes_written, 1024 * 1024);
    let persisted_eof_map: DiskImageMap = serde_json::from_str(&fs::read_to_string(&eof_map)?)?;
    assert!(
        persisted_eof_map
            .ranges
            .iter()
            .any(|r| r.state == DiskImageRangeState::Pending
                && r.offset == 1024 * 1024
                && r.length == 1024 * 1024),
        "remaining Pending range must be preserved on unexpected EOF: {:?}",
        persisted_eof_map.ranges
    );

    Ok(())
}

#[test]
fn perf02_ntfs_buffered_mft_survives_bad_sector_and_fat_exfat_o1_fallback() -> TestResult {
    // 1. NTFS MFT with 64 records where record 10 sits on a bad sector (`Err` on read):
    //    buffered ResilientReader scan must survive and still recover deleted record 11!
    let mut disk = vec![0u8; 256 * 1024];
    disk[3..11].copy_from_slice(b"NTFS    ");
    disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    disk[13] = 8; // 4096B cluster
    disk[40..48].copy_from_slice(&(512u64).to_le_bytes());
    disk[48..56].copy_from_slice(&4u64.to_le_bytes()); // $MFT at cluster 4 (offset 16384)
    disk[64] = (-10i8) as u8; // 1024B MFT record

    let mft_off = 4 * 4096usize;
    let write_mft_rec = |buf: &mut [u8], rec_idx: usize, in_use: bool, name: &str, data: &[u8]| {
        let base = mft_off + rec_idx * 1024;
        let rec = &mut buf[base..base + 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA off
        rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // USA count
        rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first attr
        rec[22..24].copy_from_slice(&(u16::from(in_use)).to_le_bytes());
        rec[48..50].copy_from_slice(&1u16.to_le_bytes());
        rec[510..512].copy_from_slice(&1u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&1u16.to_le_bytes());

        // $FILE_NAME (0x30)
        let mut pos = 56usize;
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let fn_val_len = 66 + name_u16.len() * 2;
        let fn_attr_len = (24 + fn_val_len).div_ceil(8) * 8;
        rec[pos..pos + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(fn_attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(fn_val_len as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 32].copy_from_slice(&5u64.to_le_bytes()); // parent = root
        rec[pos + 24 + 64] = name_u16.len() as u8;
        rec[pos + 24 + 65] = 1;
        for (i, u) in name_u16.iter().enumerate() {
            rec[pos + 24 + 66 + i * 2..pos + 24 + 68 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        pos += fn_attr_len;

        // $DATA (0x80) resident
        let d_attr_len = (24 + data.len()).div_ceil(8) * 8;
        rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(d_attr_len as u32).to_le_bytes());
        rec[pos + 16..pos + 20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[pos + 24..pos + 24 + data.len()].copy_from_slice(data);
        pos += d_attr_len;
        rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    };

    // Record 0 ($MFT) with non-resident run covering 64 KiB (16 clusters = 64 records)
    let r0 = &mut disk[mft_off..mft_off + 1024];
    r0[0..4].copy_from_slice(b"FILE");
    r0[4..6].copy_from_slice(&48u16.to_le_bytes());
    r0[6..8].copy_from_slice(&3u16.to_le_bytes());
    r0[20..22].copy_from_slice(&56u16.to_le_bytes());
    r0[22..24].copy_from_slice(&1u16.to_le_bytes());
    r0[48..50].copy_from_slice(&1u16.to_le_bytes());
    r0[510..512].copy_from_slice(&1u16.to_le_bytes());
    r0[1022..1024].copy_from_slice(&1u16.to_le_bytes());
    r0[56..60].copy_from_slice(&0x80u32.to_le_bytes());
    r0[60..64].copy_from_slice(&72u32.to_le_bytes());
    r0[64] = 1;
    r0[56 + 32..56 + 34].copy_from_slice(&64u16.to_le_bytes());
    r0[56 + 48..56 + 56].copy_from_slice(&(64 * 1024u64).to_le_bytes());
    r0[56 + 64..56 + 68].copy_from_slice(&[0x11, 16, 4, 0x00]); // 16 clusters @ LCN 4
    r0[56 + 72..56 + 76].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    // Record 11 (deleted file after bad sector at record 10)
    write_mft_rec(
        &mut disk,
        11,
        false,
        "survivor.txt",
        b"survived bad mft sector",
    );

    let mut ntfs_src = CountingReadSource::new(disk);
    let bad_rec10 = (mft_off + 10 * 1024) as u64;
    ntfs_src.bad_sectors = vec![(bad_rec10, bad_rec10 + 512)];

    let mut next_id = 1u64;
    let ntfs_scan = broomie_recovery::fs_meta::ntfs::scan_ntfs(
        &ntfs_src,
        &mut next_id,
        true,
        &CancellationToken::new(),
    )?;
    assert!(
        ntfs_scan
            .candidates
            .iter()
            .any(|c| c.original_name.as_deref() == Some("survivor.txt")
                && c.resident_data.as_deref() == Some(b"survived bad mft sector")),
        "buffered NTFS $MFT scan must survive bad sector and recover record 11"
    );

    // 2. FAT32 O(1) contiguous fallback run with huge u32::MAX file size must complete instantly.
    let mut fat_disk = vec![0u8; 64 * 512];
    fat_disk[11..13].copy_from_slice(&512u16.to_le_bytes());
    fat_disk[13] = 1; // 512B/cluster
    fat_disk[14..16].copy_from_slice(&4u16.to_le_bytes()); // reserved
    fat_disk[16] = 1; // 1 FAT
    fat_disk[32..36].copy_from_slice(&64u32.to_le_bytes()); // total sectors
    fat_disk[36..40].copy_from_slice(&4u32.to_le_bytes()); // FAT sectors
    fat_disk[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster = 2
    fat_disk[510] = 0x55;
    fat_disk[511] = 0xAA;
    let fat_off = 4 * 512;
    fat_disk[fat_off + 8..fat_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes()); // root EOC
    let root_off = 8 * 512;
    fat_disk[root_off..root_off + 11].copy_from_slice(b"\xE5UGEFILEBIN");
    fat_disk[root_off + 11] = 0x20;
    fat_disk[root_off + 26..root_off + 28].copy_from_slice(&3u16.to_le_bytes()); // cluster 3 (FAT[3] == 0)
    fat_disk[root_off + 28..root_off + 32].copy_from_slice(&u32::MAX.to_le_bytes());
    let fat_mem = MemorySource::new(fat_disk);
    let mut fat_id = 1u64;
    let fat_scan = broomie_recovery::fs_meta::fat::scan_fat(
        &fat_mem,
        FilesystemKind::Fat32,
        &mut fat_id,
        &CancellationToken::new(),
    )?;
    assert_eq!(fat_scan.candidates.len(), 1);
    assert_eq!(fat_scan.candidates[0].extents.len(), 1);

    Ok(())
}

#[test]
fn preview_header_first_bounds_reads_for_non_images_and_dimension_bombs() -> TestResult {
    // 1. 4 MiB non-image (PDF) candidate: preview must read <= 16 KiB (8 KiB text snippet), NOT 4 MiB.
    let mut pdf_bytes = b"%PDF-1.7\n% header text\n".to_vec();
    pdf_bytes.resize(4 * 1024 * 1024, b'A');
    let pdf_src = CountingReadSource::new(pdf_bytes);
    let pdf_cand = broomie_recovery::RecoveryCandidate {
        id: 1,
        tier: RecoveryTier::RawCarving,
        kind: "PDF Document".to_string(),
        category: broomie_recovery::MediaCategory::Document,
        extension: "pdf".to_string(),
        original_name: None,
        virtual_path: None,
        offset: 0,
        extents: vec![Extent {
            offset: 0,
            length: 4 * 1024 * 1024,
        }],
        size_bytes: 4 * 1024 * 1024,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::Unverified,
        timestamps: Default::default(),
        resident_data: None,
    };
    let pdf_prev = preview_candidate(&pdf_src, &pdf_cand)?;
    assert_eq!(pdf_prev.kind, PreviewKind::TextSnippet);
    assert!(pdf_prev.truncated);
    assert!(
        pdf_src.total_bytes_read() <= 16 * 1024,
        "non-image preview read {} bytes instead of <= 8 KiB prefix",
        pdf_src.total_bytes_read()
    );

    // 2. 4 MiB PNG dimension-bomb (IHDR claims 50,000 x 50,000): `into_dimensions` + `Limits`
    //    must reject from the <= 64 KiB header probe and fall back to HexDump without reading 4 MiB.
    let mut bomb = Vec::with_capacity(4 * 1024 * 1024);
    bomb.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&50_000u32.to_be_bytes());
    ihdr[4..8].copy_from_slice(&50_000u32.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 2;
    bomb.extend_from_slice(&13u32.to_be_bytes());
    bomb.extend_from_slice(b"IHDR");
    bomb.extend_from_slice(&ihdr);
    let mut h = crc32fast::Hasher::new();
    h.update(b"IHDR");
    h.update(&ihdr);
    bomb.extend_from_slice(&h.finalize().to_be_bytes());
    bomb.resize(4 * 1024 * 1024, 0x11);

    let bomb_src = CountingReadSource::new(bomb);
    let bomb_cand = broomie_recovery::RecoveryCandidate {
        id: 2,
        tier: RecoveryTier::RawCarving,
        kind: "PNG Image".to_string(),
        category: broomie_recovery::MediaCategory::Image,
        extension: "png".to_string(),
        original_name: None,
        virtual_path: None,
        offset: 0,
        extents: vec![Extent {
            offset: 0,
            length: 4 * 1024 * 1024,
        }],
        size_bytes: 4 * 1024 * 1024,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::Unverified,
        timestamps: Default::default(),
        resident_data: None,
    };
    let bomb_prev = preview_candidate(&bomb_src, &bomb_cand)?;
    assert_eq!(bomb_prev.kind, PreviewKind::HexDump);
    assert!(
        bomb_src.total_bytes_read() <= 64 * 1024,
        "dimension-bomb preview read {} bytes instead of stopping after <= 64 KiB header probe",
        bomb_src.total_bytes_read()
    );

    Ok(())
}

#[test]
fn inspect_source_raw_block_device_permission_denied_returns_graceful_notice() -> TestResult {
    use broomie_recovery::drives::partition::inspect_source_with;
    use broomie_recovery::{DriveEntry, PartitionScheme, is_raw_block_device_path};

    assert!(is_raw_block_device_path(Path::new("/dev/disk0")));
    assert!(is_raw_block_device_path(Path::new("/dev/rdisk0")));
    assert!(is_raw_block_device_path(Path::new("/dev/sda")));
    assert!(is_raw_block_device_path(Path::new("/dev/nvme0n1")));
    assert!(is_raw_block_device_path(Path::new(r"\\.\PhysicalDrive0")));
    assert!(!is_raw_block_device_path(Path::new("/tmp/backup.img")));
    assert!(!is_raw_block_device_path(Path::new(r"C:\backups\disk.img")));

    let disk0 = PathBuf::from("/dev/disk0");
    let listed = DriveEntry {
        id: "disk0".to_string(),
        name: "Apple Fabric SSD".to_string(),
        device_path: disk0.clone(),
        mount_points: vec![PathBuf::from("/")],
        total_bytes: 512_000_000_000,
        sector_size: 4096,
        filesystem: Some("APFS".to_string()),
        removable: false,
        is_ssd: Some(true),
        is_system_volume: true,
        encryption: EncryptionStatus::FileVault,
        scheme: PartitionScheme::Gpt,
    };

    let hint = "Raw disk nodes on macOS (/dev/disk* and /dev/rdisk*) require root elevation (sudo), and System Integrity Protection (SIP) restricts direct raw access to the active boot disk.".to_string();
    let insp = inspect_source_with(
        &disk0,
        |p| {
            Err(RecoveryError::PermissionDenied {
                path: p.to_path_buf(),
                hint: hint.clone(),
            })
        },
        || Ok(vec![listed.clone()]),
    )?;

    assert_eq!(insp.drive, listed);
    assert!(insp.partitions.is_empty());
    assert!(insp.header_hex.is_none());
    assert!(insp.requires_elevation());
    assert!(
        insp.access_denied_reason()
            .is_some_and(|r| r.contains("/dev/disk0"))
    );
    let notice = insp
        .permission_notice
        .as_ref()
        .expect("permission_notice must be populated");
    assert_eq!(notice.path, disk0);
    assert!(notice.requires_elevation);
    assert_eq!(notice.hint, hint);
    // Hardware/safety warnings from non-privileged metadata are still preserved.
    assert!(insp.warnings.iter().any(|w| w.contains("SSD/NVMe")));
    assert!(
        insp.warnings
            .iter()
            .any(|w| w.contains("Active system volume"))
    );

    // Non-raw .img files must still propagate PermissionDenied as an error.
    let img_path = PathBuf::from("/tmp/unreadable_backup.img");
    let err = inspect_source_with(
        &img_path,
        |p| {
            Err(RecoveryError::PermissionDenied {
                path: p.to_path_buf(),
                hint: "chmod 000".to_string(),
            })
        },
        || Ok(Vec::new()),
    )
    .expect_err("non-raw image PermissionDenied must remain an error");
    assert!(matches!(err, RecoveryError::PermissionDenied { .. }));

    // Serde backward compatibility: legacy DriveInspection JSON without `permission_notice`
    // deserializes cleanly with `permission_notice: None`.
    let legacy_json = serde_json::json!({
        "drive": listed,
        "partitions": [],
        "header_hex": null,
        "warnings": [],
        "free_bytes_estimate": null
    });
    let decoded: broomie_recovery::DriveInspection = serde_json::from_value(legacy_json)?;
    assert!(decoded.permission_notice.is_none());
    assert!(!decoded.requires_elevation());

    Ok(())
}
