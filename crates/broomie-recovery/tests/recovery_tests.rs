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
        PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7")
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
    // 1. ReFS explicitly rejected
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
    let refs_res = scan_source_reader(&refs_mem, 512, &cfg, &cancel, |_| {}, |_| {});
    assert!(matches!(
        refs_res,
        Err(RecoveryError::UnsupportedFilesystem(_))
    ));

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
    // Block 10: JBD2 Superblock v2
    let jb0 = &mut disk[10 * bs..11 * bs];
    jb0[0..4].copy_from_slice(&0xC03B_3998u32.to_be_bytes());
    jb0[4..8].copy_from_slice(&4u32.to_be_bytes()); // JBD2_SUPERBLOCK_V2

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
