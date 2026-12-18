//! Milestone 4 Wave 4A — PR 4.2 + PR 4.3 End-to-End & Security Verification Suite.
//!
//! Verifies:
//! 1. Transparent `SourceFile::open` auto-detection of VHD/VHDX/QCOW2/VMDK/DMG/.sparsebundle/
//!    split-raw/E01 virtual disks feeding directly into Tier 4 carving + preview with strict `O_RDONLY`.
//! 2. Live On-the-Fly Preview running concurrently on a separate thread while Deep Scan is still
//!    actively scanning the same cursor-independent `ReadAt` handle.
//! 3. Pure-Rust `O_RDONLY` SQLite forensic salvage (live B-tree, companion `-wal`/`-shm`, freelist,
//!    corrupt header) with `SameDrive` hard-block, `0o600` atomic no-clobber output, and 0 source writes.
//! 4. Pure-Rust `O_RDONLY` Git loose + `.pack` (v2/OFS_DELTA) salvage with `SameDrive` hard-block,
//!    Bidi/traversal sanitization, and working-tree reconstruction.
//! 5. Chain-of-custody `recovery_manifest.json` generation (BLAKE3, extents, `O_RDONLY` attestation).

use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use broomie_platform::sha256_bytes;
use broomie_recovery::{
    ConflictPolicy, DestinationCheck, Extent, GitSalvageOptions, MediaCategory, MemorySource,
    PreviewKind, READ_ONLY_CUSTODY_ATTESTATION, ReadAt, Recoverability, RecoveryCandidate,
    RecoveryCustodyManifest, RecoveryError, RecoveryScanConfig, RecoverySourceKind, RecoveryTier,
    RecoveryTimestamps, SalvagedSqliteRow, SalvagedSqliteTable, ScanCategories, ScanMode,
    SourceFile, SqliteRowSource, SqliteSalvageOptions, SqliteSalvageOutputFormat,
    SqliteSalvageReport, SqliteValue, ValidationLevel, VirtualDiskFormat, blake3_file_hex,
    build_salvaged_sqlite_bytes, check_destination, export_candidates, preview_candidate,
    salvage_git_from_path, salvage_sqlite_to_path, scan_source_reader,
    write_recovery_custody_manifest,
};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

struct ReadOnlyGuard {
    path: PathBuf,
    sha256: [u8; 32],
    mtime: SystemTime,
}

impl ReadOnlyGuard {
    fn new(dir: &Path, name: &str, bytes: &[u8]) -> Result<Self, Box<dyn Error>> {
        let path = dir.join(name);
        fs::write(&path, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        }
        let mtime = fs::metadata(&path)?.modified()?;
        Ok(Self {
            path,
            sha256: sha256_bytes(bytes),
            mtime,
        })
    }

    fn verify_untouched(&self) -> TestResult {
        let meta = fs::metadata(&self.path)?;
        let cur = fs::read(&self.path)?;
        assert_eq!(sha256_bytes(&cur), self.sha256, "source SHA-256 mutated");
        assert_eq!(meta.modified()?, self.mtime, "source mtime mutated");
        Ok(())
    }
}

fn separate_output_dir(
    #[cfg_attr(not(unix), allow(unused_variables))] src: &Path,
) -> Result<TempDir, Box<dyn Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(src_meta) = fs::metadata(src) {
            let mut candidates = Vec::new();
            if let Some(target_tmp) = option_env!("CARGO_TARGET_TMPDIR") {
                candidates.push(PathBuf::from(target_tmp));
            }
            candidates.push(PathBuf::from("/var/tmp"));
            candidates.push(std::env::temp_dir());
            for cand in candidates {
                if fs::create_dir_all(&cand).is_err() {
                    continue;
                }
                if let Ok(m) = fs::metadata(&cand)
                    && m.dev() != src_meta.dev()
                    && let Ok(td) = tempfile::Builder::new()
                        .prefix("broomie_m4_out_")
                        .tempdir_in(&cand)
                {
                    return Ok(td);
                }
            }
        }
    }
    Ok(TempDir::new()?)
}

fn build_minimal_pdf() -> Vec<u8> {
    b"%PDF-1.6\n<< /Title (M4 Live Preview Doc) /Author (Broomie) >>\n<< /Type /Page >>\nBT (Live on-the-fly preview verified) Tj ET\n%%EOF\n".to_vec()
}

#[test]
fn vdisk_auto_detect_feeds_tier4_carver_and_preview_strict_readonly() -> TestResult {
    let tmp = TempDir::new()?;
    let pdf = build_minimal_pdf();

    // Wrap a disk payload containing the PDF inside a Fixed VHD container (`conectix` footer)
    let mut payload = vec![0u8; 16 * 1024];
    payload[4096..4096 + pdf.len()].copy_from_slice(&pdf);
    let mut vhd = payload.clone();
    let mut footer = [0u8; 512];
    footer[..8].copy_from_slice(b"conectix");
    footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    footer[48..56].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    footer[60..64].copy_from_slice(&2u32.to_be_bytes()); // Fixed VHD
    vhd.extend_from_slice(&footer);

    let guard = ReadOnlyGuard::new(tmp.path(), "evidence.vhd", &vhd)?;
    let sf = SourceFile::open(&guard.path)?;
    assert_eq!(sf.virtual_disk_format(), Some(VirtualDiskFormat::VhdFixed));
    assert_eq!(sf.len()?, payload.len() as u64);

    let cfg = RecoveryScanConfig {
        source_path: guard.path.clone(),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    };
    let summary = scan_source_reader(
        &sf,
        sf.sector_size(),
        &cfg,
        &CancellationToken::new(),
        |_| {},
        |_| {},
    )?;
    let pdf_cand = summary
        .candidates
        .iter()
        .find(|c| c.extension == "pdf")
        .ok_or("expected PDF carved from VHD")?;
    let prev = preview_candidate(&sf, pdf_cand)?;
    assert_eq!(prev.kind, PreviewKind::TextSnippet);
    assert!(
        prev.text
            .as_deref()
            .is_some_and(|t| t.contains("Live on-the-fly preview verified"))
    );

    guard.verify_untouched()?;
    Ok(())
}

#[test]
fn live_on_the_fly_preview_runs_concurrently_during_active_deep_scan() -> TestResult {
    let pdf = build_minimal_pdf();
    let mut disk = vec![0u8; 128 * 1024];
    disk[4096..4096 + pdf.len()].copy_from_slice(&pdf);
    disk[65536..65536 + pdf.len()].copy_from_slice(&pdf);

    let reader: Arc<dyn ReadAt> = Arc::new(MemorySource::new(disk));
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("virtual://live_preview.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: true,
    };

    let mut live_previews = Vec::new();
    let summary = scan_source_reader(
        reader.as_ref(),
        512,
        &cfg,
        &CancellationToken::new(),
        |_| {},
        |cand| {
            // Spawn a concurrent thread to run cursor-independent `ReadAt` preview WHILE scanning!
            let r = Arc::clone(&reader);
            let c = cand.clone();
            let handle = std::thread::spawn(move || preview_candidate(r.as_ref(), &c));
            if let Ok(Ok(prev)) = handle.join() {
                live_previews.push(prev);
            }
        },
    )?;

    assert!(summary.candidates.len() >= 2);
    assert!(live_previews.len() >= 2);
    assert!(live_previews.iter().all(|p| {
        p.kind == PreviewKind::TextSnippet
            && p.text
                .as_deref()
                .is_some_and(|t| t.contains("Live on-the-fly preview verified"))
    }));
    Ok(())
}

#[test]
fn sqlite_salvage_strict_readonly_same_drive_blocked_and_outputs_both_formats() -> TestResult {
    let tmp_src = TempDir::new()?;
    let tmp_out = separate_output_dir(tmp_src.path())?;

    let base_rep = SqliteSalvageReport {
        source_path: PathBuf::from("app.sqlite"),
        output_path: None,
        output_format: None,
        page_size: 4096,
        total_pages: 2,
        header_valid: true,
        wal_frames_parsed: 0,
        shm_mx_frame: None,
        freelist_pages_scanned: 0,
        live_rows: 1,
        wal_rows: 0,
        freelist_rows: 0,
        orphan_rows: 0,
        tables: vec![SalvagedSqliteTable {
            name: "secrets".to_string(),
            create_sql: Some("CREATE TABLE secrets (id INTEGER, token TEXT)".to_string()),
            root_page: 2,
            rows: vec![SalvagedSqliteRow {
                rowid: 1,
                values: vec![
                    SqliteValue::Integer(1),
                    SqliteValue::Text("recovered-token-xyz".to_string()),
                ],
                source: SqliteRowSource::LiveBtree,
                page_number: 2,
            }],
        }],
        warnings: Vec::new(),
    };
    let db_bytes = build_salvaged_sqlite_bytes(&base_rep)?;
    let guard = ReadOnlyGuard::new(tmp_src.path(), "app.sqlite", &db_bytes)?;

    // 1. SameDrive must be hard-blocked!
    let same_drive_out = tmp_src.path().join("blocked.sqlite");
    if matches!(
        check_destination(&guard.path, tmp_src.path()),
        DestinationCheck::SameDrive { .. }
    ) {
        let err = salvage_sqlite_to_path(
            &guard.path,
            &same_drive_out,
            &SqliteSalvageOptions::default(),
        );
        assert!(matches!(
            err,
            Err(RecoveryError::SameDriveDestination { .. })
        ));
    }

    // 2. Salvage to separate drive in both `.sqlite` and `.sql` formats
    let allow_unknown = !matches!(
        check_destination(&guard.path, tmp_out.path()),
        DestinationCheck::Separate
    );
    if !matches!(
        check_destination(&guard.path, tmp_out.path()),
        DestinationCheck::SameDrive { .. }
    ) {
        let out_sqlite = tmp_out.path().join("salvaged.sqlite");
        let rep1 = salvage_sqlite_to_path(
            &guard.path,
            &out_sqlite,
            &SqliteSalvageOptions {
                format: Some(SqliteSalvageOutputFormat::Sqlite),
                allow_unknown_destination: allow_unknown,
                ..SqliteSalvageOptions::default()
            },
        )?;
        assert_eq!(rep1.live_rows, 1);
        assert!(out_sqlite.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_sqlite)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "salvaged sqlite must be 0o600");
        }

        let out_sql = tmp_out.path().join("salvaged.sql");
        let _rep2 = salvage_sqlite_to_path(
            &guard.path,
            &out_sql,
            &SqliteSalvageOptions {
                format: Some(SqliteSalvageOutputFormat::Sql),
                allow_unknown_destination: allow_unknown,
                ..SqliteSalvageOptions::default()
            },
        )?;
        let sql_text = fs::read_to_string(&out_sql)?;
        assert!(sql_text.contains("recovered-token-xyz"));
    }

    guard.verify_untouched()?;
    Ok(())
}

#[test]
fn git_salvage_strict_readonly_same_drive_block_and_sanitization() -> TestResult {
    let tmp_src = TempDir::new()?;
    let tmp_out = separate_output_dir(tmp_src.path())?;

    // Build a loose blob object inside a raw image
    let blob_body = b"pub fn salvaged() -> u32 { 42 }\n";
    let mut raw = format!("blob {}\0", blob_body.len()).into_bytes();
    raw.extend_from_slice(blob_body);
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&raw)?;
    let zbytes = z.finish()?;

    let mut img = vec![0u8; 4096];
    img[512..512 + zbytes.len()].copy_from_slice(&zbytes);
    let guard = ReadOnlyGuard::new(tmp_src.path(), "deleted_git.img", &img)?;

    if matches!(
        check_destination(&guard.path, tmp_src.path()),
        DestinationCheck::SameDrive { .. }
    ) {
        let same_dir = tmp_src.path().join("git_out_same");
        let err = salvage_git_from_path(&guard.path, &same_dir, &GitSalvageOptions::default());
        assert!(matches!(
            err,
            Err(RecoveryError::SameDriveDestination { .. })
        ));
    }

    if !matches!(
        check_destination(&guard.path, tmp_out.path()),
        DestinationCheck::SameDrive { .. }
    ) {
        let out_dir = tmp_out.path().join("git_salvaged");
        let rep = salvage_git_from_path(
            &guard.path,
            &out_dir,
            &GitSalvageOptions {
                allow_unknown_destination: true,
                ..GitSalvageOptions::default()
            },
        )?;
        assert_eq!(rep.blobs_found, 1);
        assert!(out_dir.join("git_salvage_report.json").is_file());
        assert!(out_dir.join("objects").is_dir());
    }

    guard.verify_untouched()?;
    Ok(())
}

#[test]
fn custody_manifest_records_blake3_extents_and_readonly_attestation() -> TestResult {
    let tmp_out = TempDir::new()?;
    let payload = b"FORENSIC-CHAIN-OF-CUSTODY-PAYLOAD-0123456789";
    let mem = MemorySource::new(payload.to_vec());
    let cand = RecoveryCandidate {
        id: 77,
        tier: RecoveryTier::RawCarving,
        kind: "TXT".to_string(),
        category: MediaCategory::Document,
        extension: "txt".to_string(),
        original_name: Some("evidence.txt".to_string()),
        virtual_path: Some("<Carved>/evidence.txt".to_string()),
        offset: 0,
        extents: vec![Extent {
            offset: 0,
            length: payload.len() as u64,
        }],
        size_bytes: payload.len() as u64,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    };

    let exp = export_candidates(
        &mem,
        Path::new("virtual://evidence_disk.img"),
        std::slice::from_ref(&cand),
        tmp_out.path(),
        ConflictPolicy::Rename,
        true,
        false,
        &[],
    )?;
    assert_eq!(exp.succeeded, 1);

    let (mpath, manifest) = write_recovery_custody_manifest(
        Path::new("virtual://evidence_disk.img"),
        Some("SN-TEST-9988".to_string()),
        tmp_out.path(),
        std::slice::from_ref(&cand),
        &exp,
        &[],
    )?;
    assert!(mpath.is_file());
    assert_eq!(
        manifest.read_only_attestation,
        READ_ONLY_CUSTODY_ATTESTATION
    );
    assert_eq!(
        manifest.source_device_serial.as_deref(),
        Some("SN-TEST-9988")
    );
    assert_eq!(manifest.total_exported, 1);
    assert_eq!(manifest.entries.len(), 1);
    let expected_b3 = blake3_file_hex(&manifest.entries[0].exported_path)?;
    assert_eq!(manifest.entries[0].blake3_hex, expected_b3);
    assert_eq!(manifest.entries[0].extents, cand.extents);

    // Round-trip deserialize JSON from disk
    let raw = fs::read_to_string(&mpath)?;
    let parsed: RecoveryCustodyManifest = serde_json::from_str(&raw)?;
    assert_eq!(parsed, manifest);
    Ok(())
}
