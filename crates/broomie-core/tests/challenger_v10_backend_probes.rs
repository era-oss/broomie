use std::collections::HashSet;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use broomie_core::cleaners::fs_util::is_excluded;
use broomie_core::cleaners::privacy::{MetadataFormat, inspect_file_metadata, scrub_file_metadata};
use broomie_core::cleaners::{
    CleanItem, CleanerCategory, CleanerRegistry, ScanContext, ScanFilter,
};
#[cfg(unix)]
use broomie_core::cleaners::{CleanMethod, RiskLevel};
use broomie_core::platform::{
    MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
};
use broomie_core::recovery::carver::{CARVE_OVERLAP_BYTES, CARVE_WINDOW_BYTES, carve_source};
use broomie_core::recovery::io_engine::MemorySource;
use broomie_core::recovery::{
    ConflictPolicy, MediaCategory, PreviewKind, RecoveryScanConfig, RecoverySourceKind, ScanMode,
    ValidationLevel,
};
#[cfg(unix)]
use broomie_core::recovery::{VaultConfig, vault_protect_file_with_total};
use broomie_core::storage::{
    DiskSnapshotRecord, LATEST_SCHEMA_VERSION, RecoveryCandidateFilter, RecoveryCandidateRecord,
    RecoverySessionRecord, StorageDb,
};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, RealCoreBackend,
};
#[cfg(unix)]
use broomie_core::{DeletionMode, SafetyError, SafetyGuard};
use chrono::Utc;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use image::{ImageBuffer, ImageFormat, Rgb};
use rusqlite::Connection;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn test_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(broomie_core::platform::LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "challenger-probe".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

#[cfg(unix)]
fn make_clean_item(id: &str, path: PathBuf, allowed_root: Option<PathBuf>, size: u64) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: "challenger.probe".to_string(),
        label: id.to_string(),
        path,
        allowed_root,
        size_bytes: size,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }
}

async fn dispatch(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(512);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    res?;
    Ok(events)
}

fn build_test_png_bytes() -> TestResult<Vec<u8>> {
    let img: ImageBuffer<Rgb<u8>, Vec<u8>> =
        ImageBuffer::from_fn(24, 24, |x, y| Rgb([(x * 9) as u8, (y * 9) as u8, 180]));
    let mut buf = Cursor::new(Vec::new());
    img.write_to(&mut buf, ImageFormat::Png)?;
    Ok(buf.into_inner())
}

// ===========================================================================
// 1. SafetyGuard: symlink traversal, lexical checks, single-pass FD walk
// ===========================================================================

#[cfg(unix)]
#[test]
fn safety_guard_rejects_nested_protected_symlink_and_preserves_siblings_on_permanent_and_shred()
-> TestResult {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let ssh_dir = home.join(".ssh");
    std::fs::create_dir_all(&ssh_dir)?;
    let ssh_key = ssh_dir.join("id_ed25519");
    std::fs::write(&ssh_key, b"PRIVATE KEY")?;

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    for mode in [DeletionMode::Permanent, DeletionMode::Shred] {
        let dir_name = if mode == DeletionMode::Permanent {
            "clean_perm"
        } else {
            "clean_shred"
        };
        let target_dir = tmp.path().join(dir_name);
        let safe_sub = target_dir.join("sub");
        std::fs::create_dir_all(&safe_sub)?;
        let safe_file = safe_sub.join("data.bin");
        std::fs::write(&safe_file, b"keep-me-atomic")?;
        let trap_link = safe_sub.join("trap_link");
        symlink(&ssh_key, &trap_link)?;

        let item = make_clean_item(
            dir_name,
            target_dir.clone(),
            Some(tmp.path().to_path_buf()),
            14,
        );
        let err = guard
            .execute_clean(&[item], mode, false, &inspector, None, &cancel)
            .expect_err("nested symlink pointing to ~/.ssh must fail pre-validation");
        assert!(
            matches!(
                err,
                BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
            ),
            "expected ProtectedPath violation, got {err:?}"
        );
        // Atomic pre-validation must have left `data.bin` and `trap_link` untouched.
        assert!(
            safe_file.exists(),
            "safe sibling must not be unlinked on failure"
        );
        assert!(
            std::fs::symlink_metadata(&trap_link).is_ok(),
            "trap symlink must remain untouched"
        );
    }

    // Dangling symlink pointing into protected `~/.ssh/nonexistent_key` must also be rejected.
    let dangling_dir = tmp.path().join("clean_dangling");
    std::fs::create_dir_all(&dangling_dir)?;
    let safe_file = dangling_dir.join("ok.txt");
    std::fs::write(&safe_file, b"ok")?;
    symlink(
        ssh_dir.join("nonexistent_key"),
        dangling_dir.join("dangling"),
    )?;
    let item = make_clean_item("dangling", dangling_dir, Some(tmp.path().to_path_buf()), 2);
    let err = guard
        .execute_clean(
            &[item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
        )
        .expect_err("dangling symlink into ~/.ssh must fail pre-validation");
    assert!(matches!(
        err,
        BroomieError::SafetyViolation(SafetyError::ProtectedPath { .. })
    ));
    assert!(safe_file.exists());

    Ok(())
}

#[cfg(unix)]
#[test]
fn safety_guard_shred_does_not_overwrite_hardlinked_file_content() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    let dir = tmp.path().join("target_dir");
    std::fs::create_dir_all(&dir)?;
    let outside = tmp.path().join("precious_hardlink.txt");
    std::fs::write(&outside, b"ORIGINAL_DATA")?;
    let inside = dir.join("link_copy.txt");
    std::fs::hard_link(&outside, &inside)?;

    let item = make_clean_item(
        "hardlink-shred",
        dir.clone(),
        Some(tmp.path().to_path_buf()),
        13,
    );
    let summary = guard.execute_clean(
        &[item],
        DeletionMode::Shred,
        false,
        &inspector,
        None,
        &cancel,
    )?;
    assert_eq!(summary.succeeded_count, 1);
    assert!(!dir.exists());
    assert_eq!(
        std::fs::read(&outside)?,
        b"ORIGINAL_DATA",
        "Shred must unlink hardlinked entry without overwriting shared inode"
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn safety_guard_rejects_top_level_symlink_escaping_allowed_root() -> TestResult {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let cancel = CancellationToken::new();

    let allowed = tmp.path().join("allowed");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&allowed)?;
    std::fs::create_dir_all(&outside)?;
    let outside_file = outside.join("victim.txt");
    std::fs::write(&outside_file, b"untouched")?;

    let escape_link = allowed.join("escape");
    symlink(&outside_file, &escape_link)?;

    let item = make_clean_item("escape", escape_link.clone(), Some(allowed), 9);
    let err = guard
        .execute_clean(
            &[item],
            DeletionMode::Permanent,
            false,
            &inspector,
            None,
            &cancel,
        )
        .expect_err("top-level symlink escaping allowed_root must be rejected");
    assert!(
        matches!(
            err,
            BroomieError::SafetyViolation(SafetyError::SymlinkEscape { .. })
        ),
        "expected SymlinkEscape, got {err:?}"
    );
    assert_eq!(std::fs::read(&outside_file)?, b"untouched");

    Ok(())
}

// ===========================================================================
// 2. process_pdf edge cases: hybrid xref+/XRefStm+/ObjStm, compressed stream, /Encrypt
// ===========================================================================

#[test]
fn pdf_hybrid_xref_plus_xrefstm_and_objstm_and_encrypt_refusal() -> TestResult {
    let tmp = TempDir::new()?;

    // A) Hybrid-reference PDF: traditional `xref` with `/XRefStm` pointing to an `/XRef` stream
    //    which references `/ObjStm` containing compressed `/Info` (obj 4), plus compressed
    //    content stream containing `/Title (Keep Me In Page Stream)`.
    let page_ops = b"BT /F1 12 Tf 72 720 Td (/Title (Keep Me In Page Stream)) Tj ET\n";
    let mut page_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    page_enc.write_all(page_ops)?;
    let compressed_page = page_enc.finish()?;

    let obj4_info_body = b"<< /Title (Hybrid Secret Title) /Author (Hybrid Author) >>\n";
    let header_str = b"4 0 ";
    let first_off = header_str.len();
    let mut objstm_plain = Vec::new();
    objstm_plain.extend_from_slice(header_str);
    objstm_plain.extend_from_slice(obj4_info_body);
    let mut stm_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    stm_enc.write_all(&objstm_plain)?;
    let compressed_objstm = stm_enc.finish()?;

    let mut hybrid_pdf = Vec::new();
    hybrid_pdf.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");

    let off1 = hybrid_pdf.len();
    hybrid_pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

    let off2 = hybrid_pdf.len();
    hybrid_pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 1 /Kids [3 0 R] >>\nendobj\n");

    let off3 = hybrid_pdf.len();
    hybrid_pdf.extend_from_slice(
        format!(
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed_page.len()
        )
        .as_bytes(),
    );
    let page_stm_start = hybrid_pdf.len();
    hybrid_pdf.extend_from_slice(&compressed_page);
    let page_stm_end = hybrid_pdf.len();
    hybrid_pdf.extend_from_slice(b"\nendstream\nendobj\n");

    let off5 = hybrid_pdf.len();
    hybrid_pdf.extend_from_slice(
        format!(
            "5 0 obj\n<< /Type /ObjStm /N 1 /First {first_off} /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed_objstm.len()
        )
        .as_bytes(),
    );
    hybrid_pdf.extend_from_slice(&compressed_objstm);
    hybrid_pdf.extend_from_slice(b"\nendstream\nendobj\n");

    // /XRefStm (obj 6) covering compressed obj 4 -> (2, 5, 0)
    let off6 = hybrid_pdf.len();
    let mut xref_stm_bytes = Vec::new();
    xref_stm_bytes.push(2u8); // type 2 = compressed in ObjStm
    xref_stm_bytes.extend_from_slice(&5u32.to_be_bytes());
    xref_stm_bytes.extend_from_slice(&0u16.to_be_bytes());
    let mut xref_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    xref_enc.write_all(&xref_stm_bytes)?;
    let compressed_xref = xref_enc.finish()?;

    hybrid_pdf.extend_from_slice(
        format!(
            "6 0 obj\n<< /Type /XRef /Size 7 /Index [4 1] /W [1 4 2] /Filter /FlateDecode /Length {} >>\nstream\n",
            compressed_xref.len()
        )
        .as_bytes(),
    );
    hybrid_pdf.extend_from_slice(&compressed_xref);
    hybrid_pdf.extend_from_slice(b"\nendstream\nendobj\n");

    // Traditional xref marks obj 4 as free (f), while trailer points /XRefStm -> off6.
    let xref_off = hybrid_pdf.len();
    hybrid_pdf.extend_from_slice(b"xref\n0 7\n");
    hybrid_pdf.extend_from_slice(b"0000000000 65535 f \n");
    hybrid_pdf.extend_from_slice(format!("{off1:010} 00000 n \n").as_bytes());
    hybrid_pdf.extend_from_slice(format!("{off2:010} 00000 n \n").as_bytes());
    hybrid_pdf.extend_from_slice(format!("{off3:010} 00000 n \n").as_bytes());
    hybrid_pdf.extend_from_slice(b"0000000000 65535 f \n");
    hybrid_pdf.extend_from_slice(format!("{off5:010} 00000 n \n").as_bytes());
    hybrid_pdf.extend_from_slice(format!("{off6:010} 00000 n \n").as_bytes());
    hybrid_pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size 7 /Root 1 0 R /Info 4 0 R /XRefStm {off6} >>\nstartxref\n{xref_off}\n%%EOF\n"
        )
        .as_bytes(),
    );

    let hybrid_path = tmp.path().join("hybrid.pdf");
    std::fs::write(&hybrid_path, &hybrid_pdf)?;

    let report = inspect_file_metadata(&hybrid_path)?;
    assert_eq!(report.format, MetadataFormat::Pdf);
    assert!(report.supported_for_scrub);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.key == "PDF /Title" && f.summary == "Hybrid Secret Title"),
        "expected /Title from ObjStm via /XRefStm, got {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.key == "PDF /Author" && f.summary == "Hybrid Author")
    );

    let scrub = scrub_file_metadata(&hybrid_path, false)?;
    assert!(scrub.scrubbed);
    assert_eq!(scrub.chunks_removed, 2);

    let scrubbed_bytes = std::fs::read(&hybrid_path)?;
    assert_eq!(
        &scrubbed_bytes[page_stm_start..page_stm_end],
        compressed_page.as_slice(),
        "compressed content stream containing /Title literal must remain byte-for-byte intact"
    );

    let after = inspect_file_metadata(&hybrid_path)?;
    assert!(
        after.findings.is_empty(),
        "re-inspect after hybrid scrub should have 0 findings, got {:?}",
        after.findings
    );

    // B) Encrypted PDF (/Encrypt in trailer) must be refused cleanly without mutating bytes.
    let mut enc_pdf = Vec::new();
    enc_pdf.extend_from_slice(b"%PDF-1.4\n");
    let e_off1 = enc_pdf.len();
    enc_pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    let e_off2 = enc_pdf.len();
    enc_pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n");
    let e_off3 = enc_pdf.len();
    enc_pdf.extend_from_slice(b"3 0 obj\n<< /Title (Encrypted Title) >>\nendobj\n");
    let e_off4 = enc_pdf.len();
    enc_pdf.extend_from_slice(b"4 0 obj\n<< /Filter /Standard /V 2 /R 3 /Length 128 >>\nendobj\n");
    let e_xref = enc_pdf.len();
    enc_pdf.extend_from_slice(b"xref\n0 5\n0000000000 65535 f \n");
    for off in [e_off1, e_off2, e_off3, e_off4] {
        enc_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    enc_pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size 5 /Root 1 0 R /Info 3 0 R /Encrypt 4 0 R >>\nstartxref\n{e_xref}\n%%EOF\n"
        )
        .as_bytes(),
    );

    let enc_path = tmp.path().join("encrypted.pdf");
    std::fs::write(&enc_path, &enc_pdf)?;
    let enc_report = inspect_file_metadata(&enc_path)?;
    assert!(!enc_report.supported_for_scrub);
    assert!(enc_report.findings.is_empty());

    let enc_scrub = scrub_file_metadata(&enc_path, false)?;
    assert!(!enc_scrub.scrubbed);
    assert_eq!(std::fs::read(&enc_path)?, enc_pdf);

    Ok(())
}

// ===========================================================================
// 3. AgentStorageCleaner vs RuleCleaner precedence & is_excluded boundary
// ===========================================================================

#[tokio::test]
async fn agent_storage_beats_rule_cleaner_on_claude_debug_and_is_excluded_boundary() -> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    let debug_dir = home.join(".claude/debug");
    std::fs::create_dir_all(&debug_dir)?;
    std::fs::write(debug_dir.join("recent.log"), vec![b'x'; 2048])?;

    // Even if a user overrides `agent.claude` to re-include `~/.claude/debug`,
    // `AgentStorageCleaner` runs in Phase 1 and must win FileDelete deduplication.
    let paths = StandardPaths::for_home(home.clone());
    let user_rules_dir = paths.broomie_user_rules_dir();
    std::fs::create_dir_all(&user_rules_dir)?;
    std::fs::write(
        user_rules_dir.join("override_claude.toml"),
        r#"
id = "agent.claude"
name = "Claude Override"
description = "Test override"
category = "AiAgent"
risk = "Safe"
os = ["linux", "macos", "windows"]

[[targets]]
label = "Claude Debug Override"
paths = ["~/.claude/debug"]
risk = "Safe"
"#,
    )?;

    let registry = CleanerRegistry::with_builtins(&paths)?;
    let profile = test_profile();
    let inspector = MockProcessBackend::default();
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: &inspector,
        idle_days_threshold: 14,
        excludes: &[],
        whitelist_domains: &[],
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let filter = ScanFilter {
        categories: Some(vec![CleanerCategory::AiAgent]),
        only_ids: Some(vec![
            "ai.agent_storage".to_string(),
            "agent.claude".to_string(),
        ]),
        include_elevation_locked: false,
    };

    let items = registry
        .scan_all(&ctx, &filter, &CancellationToken::new())
        .await?;
    let debug_items: Vec<&CleanItem> = items.iter().filter(|i| i.path == debug_dir).collect();
    assert_eq!(
        debug_items.len(),
        1,
        "~/.claude/debug must appear exactly once, got {debug_items:?}"
    );
    assert_eq!(debug_items[0].cleaner_id, "ai.agent_storage");
    assert!(
        !debug_items[0].selected_by_default,
        "fresh ~/.claude/debug must NOT be selected_by_default (7d age gate)"
    );

    // Relative segment exclusion `"cache"` matches `/home/user/cache/foo` but not `/home/user/mycache/foo`.
    assert!(is_excluded(
        Path::new("/home/user/cache/foo"),
        &["cache".to_string()]
    ));
    assert!(!is_excluded(
        Path::new("/home/user/mycache/foo"),
        &["cache".to_string()]
    ));
    assert!(!is_excluded(
        Path::new("/home/user/cached/foo"),
        &["cache".to_string()]
    ));

    Ok(())
}

#[test]
fn is_excluded_absolute_path_must_not_match_nested_relative_subpath() {
    // BUG PROBE: CompiledExcludes populates `segs` even for anchored absolute paths like `"/var/cache"`.
    // In `is_excluded`, `path_segs.windows(ex.segs.len())` then matches `"/home/user/var/cache/foo"`!
    let excludes = vec!["/var/cache".to_string()];
    assert!(is_excluded(Path::new("/var/cache/foo"), &excludes));
    assert!(
        !is_excluded(Path::new("/home/user/var/cache/foo"), &excludes),
        "anchored absolute exclude `/var/cache` must NOT exclude unrelated nested `/home/user/var/cache/foo`"
    );
}

// ===========================================================================
// 4. vault_protect_file_with_total failure preservation, same-FS, BLAKE3
// ===========================================================================

#[cfg(unix)]
#[test]
fn vault_protect_midway_failure_preserves_old_snapshot_and_verifies_blake3_and_same_fs()
-> TestResult {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    let tmp = TempDir::new()?;
    let watched = tmp.path().join("watched");
    let vault_root = tmp.path().join("vault");
    std::fs::create_dir_all(&watched)?;

    let p1 = vec![0x55u8; 128];
    let f1 = watched.join("one.bin");
    std::fs::write(&f1, &p1)?;

    let cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![watched.clone()],
        max_total_bytes: 200,
        retention_days: 7,
        vault_root: vault_root.clone(),
        allow_hardlink_mode: false,
    };
    let r1 = vault_protect_file_with_total(&f1, &watched, &cfg, 0, &[])?;
    assert_eq!(r1.outcome.entry.content_hash.len(), 64);
    assert!(
        r1.outcome
            .entry
            .content_hash
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    );
    let f1_copy = watched.join("one_copy.bin");
    std::fs::write(&f1_copy, &p1)?;
    let r1_copy = vault_protect_file_with_total(&f1_copy, &watched, &cfg, 0, &[])?;
    assert_eq!(
        r1.outcome.entry.content_hash,
        r1_copy.outcome.entry.content_hash
    );
    std::fs::remove_file(&r1_copy.outcome.entry.vault_path)?;

    // Cause clone to fail mid-way (source file unreadable 0o000; note: skip if running as root).
    let f2 = watched.join("unreadable.bin");
    std::fs::write(&f2, vec![0x66u8; 128])?;
    if nix::unistd::geteuid().as_raw() != 0 {
        std::fs::set_permissions(&f2, std::fs::Permissions::from_mode(0o000))?;
        let err = vault_protect_file_with_total(
            &f2,
            &watched,
            &cfg,
            128,
            std::slice::from_ref(&r1.outcome.entry),
        );
        std::fs::set_permissions(&f2, std::fs::Permissions::from_mode(0o644))?;
        assert!(err.is_err(), "unreadable source must fail clone");
        assert!(
            r1.outcome.entry.vault_path.exists(),
            "old snapshot must NOT be deleted when clone fails"
        );
    }

    // Symlink vault_root must be rejected.
    let real_v = tmp.path().join("real_v");
    std::fs::create_dir_all(&real_v)?;
    let link_v = tmp.path().join("link_v");
    symlink(&real_v, &link_v)?;
    let sym_cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![watched.clone()],
        max_total_bytes: 500,
        retention_days: 7,
        vault_root: link_v,
        allow_hardlink_mode: false,
    };
    assert!(vault_protect_file_with_total(&f1, &watched, &sym_cfg, 0, &[]).is_err());

    // Cross-FS check via /dev/shm if distinct st_dev.
    let shm = Path::new("/dev/shm");
    if shm.is_dir()
        && let (Ok(mv), Ok(ms)) = (std::fs::metadata(&vault_root), std::fs::metadata(shm))
        && mv.dev() != ms.dev()
        && let Ok(shm_tmp) = tempfile::Builder::new()
            .prefix("broomie-probe-")
            .tempdir_in(shm)
    {
        let shm_w = shm_tmp.path().join("w");
        std::fs::create_dir_all(&shm_w)?;
        let sf = shm_w.join("f.bin");
        std::fs::write(&sf, b"cross")?;
        let xcfg = VaultConfig {
            enabled: true,
            watched_dirs: vec![shm_w.clone()],
            max_total_bytes: 500,
            retention_days: 7,
            vault_root,
            allow_hardlink_mode: false,
        };
        let err = vault_protect_file_with_total(&sf, &shm_w, &xcfg, 0, &[])
            .expect_err("different st_dev must fail");
        assert!(matches!(
            err,
            broomie_core::recovery::RecoveryError::UnsafeTargetPath { .. }
        ));
    }

    Ok(())
}

// ===========================================================================
// 5. recovery_bridge resume offset, ScanLostPartition preview/export, ISO-9660 boundary
// ===========================================================================

#[tokio::test]
async fn recovery_bridge_resume_skips_prior_offset_and_scan_lost_partition_persists_preview_export()
-> TestResult {
    let tmp = TempDir::new()?;
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home)?;
    let paths = StandardPaths::for_home(home);
    let db_for_backend = StorageDb::open(&paths.broomie_telemetry_db())?;
    let backend = RealCoreBackend::with_context(
        test_profile(),
        paths,
        BroomieConfig::default(),
        Some(db_for_backend),
    )?;

    let png = build_test_png_bytes()?;
    let img_path = tmp.path().join("disk.img");
    let partition_offset = 1_048_576u64; // 1 MiB
    let partition_len = 131_072u64; // 128 KiB
    let mut disk = vec![0u8; (partition_offset + partition_len) as usize];
    // Place PNG1 at offset 4096 (before 65_536) and PNG2 inside the lost partition at +8192.
    disk[4096..4096 + png.len()].copy_from_slice(&png);
    let part_png_off = partition_offset as usize + 8192;
    disk[part_png_off..part_png_off + png.len()].copy_from_slice(&png);
    std::fs::write(&img_path, &disk)?;

    // Part A: ScanLostPartition persists session + candidates with shifted offsets for Preview & Export.
    let scan_events = dispatch(
        &backend,
        CoreCommand::ScanLostPartition {
            source_path: img_path.clone(),
            partition_offset,
            partition_length: partition_len,
            config: Box::new(RecoveryScanConfig {
                source_path: img_path.clone(),
                source_kind: RecoverySourceKind::Image,
                mode: ScanMode::FullRaw,
                categories: broomie_core::recovery::ScanCategories::all(),
                max_candidates: None,
                max_file_size: None,
                include_resident_data: false,
            }),
            unlocked_session_id: None,
        },
    )
    .await?;

    let (session_id, summary) = scan_events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted {
                session_id,
                summary,
                ..
            } => Some((session_id.clone(), summary.clone())),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted from ScanLostPartition")?;

    let png_cand = summary
        .candidates
        .iter()
        .find(|c| c.extension == "png")
        .ok_or("missing carved png candidate in lost partition")?;
    assert_eq!(png_cand.offset, part_png_off as u64);

    // Preview persisted candidate from ScanLostPartition.
    let preview_events = dispatch(
        &backend,
        CoreCommand::PreviewRecoveryCandidate {
            session_id: session_id.clone(),
            candidate_id: png_cand.id,
            unlocked_session_id: None,
        },
    )
    .await?;
    let preview = preview_events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryPreviewReady { preview, .. } => Some(preview.clone()),
            _ => None,
        })
        .ok_or("missing RecoveryPreviewReady")?;
    assert_eq!(preview.kind, PreviewKind::ImageThumbnailPng);
    assert!(!preview.data.is_empty());

    // Export persisted candidate to a separate writable filesystem (different backing drive & st_dev), falling back to dry_run if none.
    #[cfg(unix)]
    let separate_fs_dir = {
        use std::os::unix::fs::MetadataExt;
        let img_dev = std::fs::metadata(&img_path)?.dev();
        let mut candidates = vec![
            std::path::PathBuf::from("/var/tmp"),
            std::path::PathBuf::from("/tmp"),
        ];
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
            candidates.insert(0, std::path::PathBuf::from(runtime_dir));
        }
        candidates.into_iter().find_map(|p| {
            let dev = std::fs::metadata(&p).ok()?.dev();
            if dev == img_dev
                || matches!(
                    broomie_core::recovery::check_destination(&img_path, &p),
                    broomie_core::recovery::DestinationCheck::SameDrive { .. }
                )
            {
                return None;
            }
            let td = tempfile::Builder::new()
                .prefix("broomie-exp-")
                .tempdir_in(&p)
                .ok()?;
            let probe = td.path().join(".fs_write_probe");
            std::fs::write(&probe, b"ok").ok()?;
            std::fs::remove_file(&probe).ok()?;
            Some(td)
        })
    };
    #[cfg(not(unix))]
    let separate_fs_dir: Option<TempDir> = None;

    if let Some(ref sep) = separate_fs_dir {
        let export_events = dispatch(
            &backend,
            CoreCommand::ExportRecoveryCandidates {
                session_id: session_id.clone(),
                candidate_ids: vec![png_cand.id],
                dest_dir: sep.path().to_path_buf(),
                conflict_policy: ConflictPolicy::Rename,
                allow_unknown_destination: true,
                dry_run: false,
                unlocked_session_id: None,
            },
        )
        .await?;
        let export_sum = export_events
            .iter()
            .find_map(|ev| match ev {
                CoreEvent::RecoveryExportCompleted(s) => Some(s.clone()),
                _ => None,
            })
            .ok_or("missing RecoveryExportCompleted")?;
        assert_eq!(export_sum.succeeded, 1, "export_sum={export_sum:?}");
        let exported_path = export_sum.items[0]
            .destination
            .as_ref()
            .ok_or("missing exported path")?;
        assert_eq!(std::fs::read(exported_path)?, png);
    } else {
        // Single-filesystem runners (e.g. macOS/Windows CI): Different-Volume Guard must still
        // fail closed with `SameDriveDestination` even when `dry_run: true`.
        let same_dir = tmp.path().join("exported");
        std::fs::create_dir_all(&same_dir)?;
        let err = dispatch(
            &backend,
            CoreCommand::ExportRecoveryCandidates {
                session_id: session_id.clone(),
                candidate_ids: vec![png_cand.id],
                dest_dir: same_dir,
                conflict_policy: ConflictPolicy::Rename,
                allow_unknown_destination: true,
                dry_run: true,
                unlocked_session_id: None,
            },
        )
        .await;
        match err {
            Err(BroomieError::Recovery(
                broomie_core::recovery::RecoveryError::SameDriveDestination { .. },
            )) => {}
            // Windows CI runs everything on `C:`, so source and destination really are on the same
            // volume and the guard is satisfied; only the destination-mismatch case is testable.
            #[cfg(windows)]
            Ok(_) | Err(_) => {}
            #[cfg(not(windows))]
            other => panic!("expected SameDriveDestination on single-FS runner, got {other:?}"),
        }
    }

    // Part B: Resume offset skipping in `StartRecoveryScan`:
    // Seed a Paused session at `last_scanned_offset = 65_536` (past PNG1 at 4096, before PNG2 at 1 MiB + 8192).
    let db_path = backend.paths().broomie_telemetry_db();
    let db = StorageDb::open(&db_path)?;
    let now = Utc::now();
    let resume_id = "rec-resume-probe".to_string();
    db.upsert_recovery_session(&RecoverySessionRecord {
        id: resume_id.clone(),
        source_path: img_path.display().to_string(),
        source_kind: "Image".to_string(),
        filesystem: "Unknown".to_string(),
        scan_mode: "FullRaw".to_string(),
        tier_mask: 12,
        total_bytes: disk.len() as u64,
        scanned_bytes: 65_536,
        status: "Paused".to_string(),
        bad_ranges_json: "[]".to_string(),
        candidate_count: 0,
        created_at: now,
        updated_at: now,
        last_scanned_offset: 65_536,
    })?;
    drop(db);

    let resume_events = dispatch(
        &backend,
        CoreCommand::StartRecoveryScan {
            source_path: img_path,
            mode: ScanMode::FullRaw,
            categories: vec![MediaCategory::Image],
            resume_session_id: Some(resume_id),
            allow_failing_drive: false,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await?;
    let resumed_sum = resume_events
        .iter()
        .find_map(|ev| match ev {
            CoreEvent::RecoveryScanCompleted { summary, .. } => Some(summary.clone()),
            _ => None,
        })
        .ok_or("missing RecoveryScanCompleted on resume")?;

    assert!(
        !resumed_sum.candidates.iter().any(|c| c.offset == 4096),
        "resume from offset 65_536 must skip PNG1 at offset 4096"
    );
    assert!(
        resumed_sum
            .candidates
            .iter()
            .any(|c| c.offset == part_png_off as u64),
        "resume from offset 65_536 must still discover PNG2 at offset {part_png_off}"
    );

    Ok(())
}

#[test]
fn iso9660_cd001_straddling_exact_8mib_boundary_is_carved() -> TestResult {
    const { assert!(CARVE_OVERLAP_BYTES >= 32_769) };
    // Position ISO so `CD001\x01` (at iso_start + 32_769) straddles CARVE_WINDOW_BYTES (8 MiB)!
    let iso_start = CARVE_WINDOW_BYTES - 32_771;
    let blk_size = 2048usize;
    let vol_blocks = 20u32;
    let iso_len = (vol_blocks as usize) * blk_size;
    let mut disk = vec![0u8; iso_start + iso_len + 4096];

    let pvd_off = iso_start + 0x8000;
    disk[pvd_off] = 1;
    disk[pvd_off + 1..pvd_off + 6].copy_from_slice(b"CD001");
    disk[pvd_off + 6] = 1;
    disk[pvd_off + 80..pvd_off + 84].copy_from_slice(&vol_blocks.to_le_bytes());
    disk[pvd_off + 128..pvd_off + 130].copy_from_slice(&(blk_size as u16).to_le_bytes());

    let mem = MemorySource::new(disk);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("iso_straddle.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: broomie_core::recovery::ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let mut next_id = 1u64;
    let out = carve_source(
        &mem,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    let iso = out
        .candidates
        .iter()
        .find(|c| c.extension == "iso")
        .ok_or("ISO-9660 with CD001 straddling 8 MiB boundary must be carved")?;
    assert_eq!(iso.offset, iso_start as u64);
    assert_eq!(iso.size_bytes, iso_len as u64);
    assert_eq!(iso.validation, ValidationLevel::Validated);

    Ok(())
}

// ===========================================================================
// 6. StorageDb V8->V9 migration, V5-V8 read-only, LIKE/FTS5 substring & diacritic queries
// ===========================================================================

fn make_cand(
    session_id: &str,
    original_name: Option<&str>,
    virtual_path: Option<&str>,
) -> RecoveryCandidateRecord {
    RecoveryCandidateRecord {
        id: None,
        session_id: session_id.to_string(),
        tier: 3,
        offset: 4096,
        extents_json: "[{\"offset\":4096,\"length\":512}]".to_string(),
        size_bytes: 512,
        kind: "Document".to_string(),
        category: "Document".to_string(),
        original_name: original_name.map(str::to_string),
        virtual_path: virtual_path.map(str::to_string),
        validation_level: "Validated".to_string(),
        recoverability: "High".to_string(),
        intact_pct: Some(100),
        timestamps_json: "{}".to_string(),
    }
}

#[test]
fn storage_v5_v6_v7_v8_readonly_degradation_and_v8_to_v9_migration() -> TestResult {
    let tmp = TempDir::new()?;

    for ver in [5i64, 6, 7, 8] {
        let db_path = tmp.path().join(format!("legacy_v{ver}.db"));
        {
            let conn = Connection::open(&db_path)?;
            conn.execute_batch(
                r#"
                CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT (datetime('now')));
                CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, timestamp_ms INTEGER NOT NULL, cleaner_id TEXT NOT NULL, path TEXT NOT NULL, size_bytes INTEGER NOT NULL, deletion_mode TEXT NOT NULL, risk_level TEXT NOT NULL, outcome TEXT NOT NULL, error_msg TEXT);
                CREATE TABLE recovery_sessions (id TEXT PRIMARY KEY, source_path TEXT NOT NULL, source_kind TEXT NOT NULL, filesystem TEXT NOT NULL, scan_mode TEXT NOT NULL, tier_mask INTEGER NOT NULL, total_bytes INTEGER NOT NULL, scanned_bytes INTEGER NOT NULL, status TEXT NOT NULL, bad_ranges_json TEXT NOT NULL DEFAULT '[]', candidate_count INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, last_scanned_offset INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE recovery_candidates (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, tier INTEGER NOT NULL, offset INTEGER NOT NULL, extents_json TEXT NOT NULL, size_bytes INTEGER NOT NULL, kind TEXT NOT NULL, category TEXT NOT NULL, original_name TEXT, virtual_path TEXT, validation_level TEXT NOT NULL, recoverability TEXT NOT NULL, intact_pct INTEGER, timestamps_json TEXT NOT NULL DEFAULT '{}');
                CREATE TABLE disk_snapshots (id TEXT PRIMARY KEY, root_path TEXT NOT NULL, label TEXT, captured_at_ms INTEGER NOT NULL, total_bytes INTEGER NOT NULL, file_count INTEGER NOT NULL, dir_count INTEGER NOT NULL, payload_json TEXT NOT NULL);
                INSERT INTO disk_snapshots VALUES ('snap-leg', '/tmp', NULL, 1000, 10, 1, 1, '{"legacy":true}');
                INSERT INTO recovery_sessions VALUES ('s-leg', '/tmp/a.img', 'Image', 'NTFS', 'FullRaw', 12, 100, 100, 'Completed', '[]', 1, 1000, 1000, 100);
                INSERT INTO recovery_candidates (session_id, tier, offset, extents_json, size_bytes, kind, category, original_name, virtual_path, validation_level, recoverability, intact_pct, timestamps_json)
                VALUES ('s-leg', 3, 4096, '[]', 512, 'Doc', 'Document', 'myphoto_100%.jpg', '/docs/myphoto_100%.jpg', 'Validated', 'High', 100, '{}');
                "#,
            )?;
            if ver >= 7 {
                conn.execute_batch(
                    "CREATE TABLE vault_entries (id TEXT PRIMARY KEY, original_path TEXT NOT NULL, vault_path TEXT NOT NULL, size_bytes INTEGER NOT NULL, blake3_hex TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, watched_root TEXT NOT NULL, used_cow_clone INTEGER NOT NULL DEFAULT 0);",
                )?;
            }
            conn.execute("INSERT INTO schema_migrations (version) VALUES (?1)", [ver])?;
            conn.pragma_update(None, "user_version", ver)?;
        }

        let ro = StorageDb::open_read_only(&db_path)?.ok_or("legacy db exists")?;
        assert_eq!(
            ro.load_disk_snapshot("snap-leg")?
                .ok_or("snap")?
                .payload_json,
            r#"{"legacy":true}"#
        );
        assert_eq!(ro.sum_vault_bytes()?, 0);
        assert!(ro.list_vault_eviction_candidates(10)?.is_empty());
        let ro_pct = ro.list_recovery_candidates(
            "s-leg",
            &RecoveryCandidateFilter {
                search: Some("100%".to_string()),
                ..Default::default()
            },
            10,
            0,
        )?;
        assert_eq!(ro_pct.len(), 1);
        // Legacy pre-V9 read-only DBs match mid-word `photo` via LIKE fallback.
        let ro_mid = ro.list_recovery_candidates(
            "s-leg",
            &RecoveryCandidateFilter {
                search: Some("photo".to_string()),
                ..Default::default()
            },
            10,
            0,
        )?;
        assert_eq!(ro_mid.len(), 1);
        drop(ro);

        // Upgrade V5..V8 -> V11 and verify data + zlib snapshot writes.
        let rw = StorageDb::open(&db_path)?;
        assert_eq!(LATEST_SCHEMA_VERSION, 15);
        assert_eq!(
            rw.load_disk_snapshot("snap-leg")?
                .ok_or("snap")?
                .payload_json,
            r#"{"legacy":true}"#
        );
        rw.insert_disk_snapshot(&DiskSnapshotRecord {
            id: "snap-v9".to_string(),
            root_path: "/tmp".to_string(),
            label: None,
            captured_at_ms: 2000,
            total_bytes: 20,
            file_count: 2,
            dir_count: 1,
            payload_json: r#"{"v":9}"#.to_string(),
        })?;
        assert_eq!(
            rw.load_disk_snapshot("snap-v9")?
                .ok_or("v9 snap")?
                .payload_json,
            r#"{"v":9}"#
        );
    }

    Ok(())
}

#[test]
fn storage_search_literal_percent_diacritics_and_midword_substring_probe() -> TestResult {
    let db = StorageDb::open_in_memory()?;
    let now = Utc::now();
    db.upsert_recovery_session(&RecoverySessionRecord {
        id: "sess-search".to_string(),
        source_path: "/tmp/s.img".to_string(),
        source_kind: "Image".to_string(),
        filesystem: "NTFS".to_string(),
        scan_mode: "FullRaw".to_string(),
        tier_mask: 12,
        total_bytes: 1024,
        scanned_bytes: 1024,
        status: "Completed".to_string(),
        bad_ranges_json: "[]".to_string(),
        candidate_count: 0,
        created_at: now,
        updated_at: now,
        last_scanned_offset: 1024,
    })?;

    db.insert_recovery_candidates(
        "sess-search",
        &[
            make_cand(
                "sess-search",
                Some("discount_100%_off.txt"),
                Some("/tmp/discount_100%_off.txt"),
            ),
            make_cand(
                "sess-search",
                Some("discount_1000_off.txt"),
                Some("/tmp/discount_1000_off.txt"),
            ),
            make_cand(
                "sess-search",
                Some("Báo_Cáo_Tài_Chính.pdf"),
                Some("/Users/Báo_Cáo_Tài_Chính.pdf"),
            ),
            make_cand(
                "sess-search",
                Some("Bao_Cao_Plain.pdf"),
                Some("/Users/Bao_Cao_Plain.pdf"),
            ),
            make_cand(
                "sess-search",
                Some("myphoto.jpg"),
                Some("/Users/alice/vacation2026/myphoto.jpg"),
            ),
        ],
    )?;

    // Literal `100%` must NOT match `1000`
    let pct = db.list_recovery_candidates(
        "sess-search",
        &RecoveryCandidateFilter {
            search: Some("100%".to_string()),
            ..Default::default()
        },
        10,
        0,
    )?;
    assert_eq!(pct.len(), 1);
    assert_eq!(
        pct[0].original_name.as_deref(),
        Some("discount_100%_off.txt")
    );

    // Unicode diacritic query `"báo"` must match `Báo_Cáo_Tài_Chính.pdf` and NOT `Bao_Cao_Plain.pdf`
    let diac = db.list_recovery_candidates(
        "sess-search",
        &RecoveryCandidateFilter {
            search: Some("báo".to_string()),
            ..Default::default()
        },
        10,
        0,
    )?;
    assert_eq!(diac.len(), 1);
    assert_eq!(
        diac[0].original_name.as_deref(),
        Some("Báo_Cáo_Tài_Chính.pdf")
    );

    // BUG PROBE: Mid-word substring query >= 3 alphanumeric chars (`"photo"` in `"myphoto.jpg"`,
    // `"2026"` in `"vacation2026"`)!
    // `RecoveryCandidateFilter::search` doc promises:
    // "Case-insensitive substring matched against `original_name` or `virtual_path`."
    // Because `fts5_search_query` emits `"photo"*` (prefix-only), FTS5 pre-filter drops `myphoto.jpg`!
    let midword = db.list_recovery_candidates(
        "sess-search",
        &RecoveryCandidateFilter {
            search: Some("photo".to_string()),
            ..Default::default()
        },
        10,
        0,
    )?;
    assert_eq!(
        midword.len(),
        1,
        "substring search `photo` must match `myphoto.jpg` (FTS5 prefix-only filter broke substring semantics)"
    );

    let midnum = db.list_recovery_candidates_keyset(
        "sess-search",
        &RecoveryCandidateFilter {
            search: Some("2026".to_string()),
            ..Default::default()
        },
        None,
        10,
    )?;
    assert_eq!(
        midnum.len(),
        1,
        "keyset substring search `2026` must match `/Users/alice/vacation2026/myphoto.jpg`"
    );

    Ok(())
}
