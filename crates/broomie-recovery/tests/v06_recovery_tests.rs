//! Comprehensive tests for v0.6.0 features F18 and F19:
//! - F18: Opt-In Zero-Copy CoW Recovery Vault (`VaultConfig`, `try_cow_clone_file`,
//!   `vault_protect_file`, `vault_restore_entry`, `vault_prune_entries`)
//! - F19: 50+ Carving Formats (`FLAC`, `RAR5`, `ZSTD`, `KDBX`, `ELF`, `PARQUET`, `RTF`),
//!   Metadata Auto-Naming (`extract_metadata_filename` + carver integration)
//! - F19: Pure-Rust `untrunc` MP4/MOV `moov` Atom Repair (`parse_isobmff_atoms`,
//!   `extract_reference_moov_templates`, `scan_mdat_nalu_samples`, `repair_mp4_bytes`,
//!   `repair_mp4_file`)

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

use broomie_recovery::carver::carve_source;
#[cfg(unix)]
use broomie_recovery::try_cow_clone_file;
use broomie_recovery::{
    ConflictPolicy, MemorySource, RecoveryError, RecoveryScanConfig, RecoverySourceKind,
    ScanCategories, ScanMode, ValidationLevel, VaultConfig, VaultSnapshotItem,
    extract_metadata_filename, extract_reference_moov_templates, parse_isobmff_atoms,
    repair_mp4_bytes, repair_mp4_file, scan_mdat_nalu_samples, supported_carving_format_count,
    supported_carving_formats, vault_protect_file, vault_prune_entries, vault_restore_entry,
};
use chrono::{Duration, Utc};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn Error>>;

// ===========================================================================
// F18 — Recovery Vault Tests
// ===========================================================================

#[test]
fn vault_defaults_opt_in_and_rejects_disabled_or_unwatched() -> TestResult {
    let tmp = TempDir::new()?;
    let watched = tmp.path().join("watched");
    let unwatched = tmp.path().join("other");
    let vault_root = tmp.path().join("vault");
    fs::create_dir_all(&watched)?;
    fs::create_dir_all(&unwatched)?;

    let file_in_watched = watched.join("doc.txt");
    fs::write(&file_in_watched, b"hello vault")?;
    let file_in_other = unwatched.join("other.txt");
    fs::write(&file_in_other, b"unwatched")?;

    let default_cfg = VaultConfig::default();
    assert!(!default_cfg.enabled);
    assert_eq!(default_cfg.max_total_bytes, 5 * 1024 * 1024 * 1024);
    assert_eq!(default_cfg.retention_days, 14);

    // Disabled config must reject protection.
    let disabled_cfg = VaultConfig {
        enabled: false,
        watched_dirs: vec![watched.clone()],
        max_total_bytes: 1024 * 1024,
        retention_days: 14,
        vault_root: vault_root.clone(),
        allow_hardlink_mode: false,
    };
    assert!(matches!(
        vault_protect_file(&file_in_watched, &watched, &disabled_cfg, &[]),
        Err(RecoveryError::UnsafeTargetPath { .. })
    ));

    // Enabled config must still reject directories not listed in watched_dirs.
    let enabled_cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![watched.clone()],
        max_total_bytes: 1024 * 1024,
        retention_days: 14,
        vault_root,
        allow_hardlink_mode: false,
    };
    assert!(matches!(
        vault_protect_file(&file_in_other, &unwatched, &enabled_cfg, &[]),
        Err(RecoveryError::UnsafeTargetPath { .. })
    ));
    assert!(matches!(
        vault_protect_file(&file_in_other, &watched, &enabled_cfg, &[]),
        Err(RecoveryError::UnsafeTargetPath { .. })
    ));

    Ok(())
}

#[test]
fn vault_protects_rejects_symlink_evicts_quota_prunes_and_restores_noclobber() -> TestResult {
    let tmp = TempDir::new()?;
    let watched = tmp.path().join("watched");
    let vault_root = tmp.path().join("vault");
    let restore_dir = tmp.path().join("restore");
    fs::create_dir_all(&watched)?;
    fs::create_dir_all(&restore_dir)?;

    let f1 = watched.join("first.bin");
    let f2 = watched.join("second.bin");
    let f3 = watched.join("third.bin");
    fs::write(&f1, vec![0x11u8; 100])?;
    fs::write(&f2, vec![0x22u8; 100])?;
    fs::write(&f3, vec![0x33u8; 120])?;

    // Symlink rejection in both try_cow_clone_file and vault_protect_file.
    #[cfg(unix)]
    {
        let link_path = watched.join("link.bin");
        std::os::unix::fs::symlink(&f1, &link_path)?;
        assert!(try_cow_clone_file(&link_path, &tmp.path().join("cloned_link")).is_err());

        let cfg = VaultConfig {
            enabled: true,
            watched_dirs: vec![watched.clone()],
            max_total_bytes: 250,
            retention_days: 14,
            vault_root: vault_root.clone(),
            allow_hardlink_mode: false,
        };
        assert!(matches!(
            vault_protect_file(&link_path, &watched, &cfg, &[]),
            Err(RecoveryError::UnsafeTargetPath { .. })
        ));
    }

    let cfg = VaultConfig {
        enabled: true,
        watched_dirs: vec![watched.clone()],
        max_total_bytes: 250,
        retention_days: 14,
        vault_root: vault_root.clone(),
        allow_hardlink_mode: false,
    };

    let out1 = vault_protect_file(&f1, &watched, &cfg, &[])?;
    assert_eq!(out1.evicted_count, 0);
    assert_eq!(out1.entry.size_bytes, 100);
    assert_eq!(out1.entry.content_hash.len(), 64);
    assert!(out1.entry.vault_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&vault_root)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    let out2 = vault_protect_file(&f2, &watched, &cfg, std::slice::from_ref(&out1.entry))?;
    assert_eq!(out2.evicted_count, 0);

    // Adding 120 bytes to 200 existing bytes exceeds 250 max_total_bytes -> must evict oldest (out1).
    let existing = vec![out1.entry.clone(), out2.entry.clone()];
    let out3 = vault_protect_file(&f3, &watched, &cfg, &existing)?;
    assert_eq!(out3.evicted_count, 1);
    assert_eq!(out3.evicted_bytes, 100);
    assert!(!out1.entry.vault_path.exists());
    assert!(out2.entry.vault_path.exists());
    assert!(out3.entry.vault_path.exists());

    // Prune helper: expired + quota partitioning.
    let now = Utc::now();
    let mut expired = out2.entry.clone();
    expired.id = "expired".to_string();
    expired.expires_at = now - Duration::hours(1);

    let mut old_valid = out2.entry.clone();
    old_valid.id = "old_valid".to_string();
    old_valid.created_at = now - Duration::hours(2);
    old_valid.expires_at = now + Duration::days(7);
    old_valid.size_bytes = 100;

    let mut new_valid = out3.entry.clone();
    new_valid.id = "new_valid".to_string();
    new_valid.created_at = now - Duration::minutes(5);
    new_valid.expires_at = now + Duration::days(7);
    new_valid.size_bytes = 120;

    let (kept, evicted): (Vec<VaultSnapshotItem>, Vec<VaultSnapshotItem>) =
        vault_prune_entries(&[expired, old_valid, new_valid], now, 150);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id, "new_valid");
    assert_eq!(evicted.len(), 2);

    // Restore: dry-run, ConflictPolicy::Rename (no-clobber), ConflictPolicy::Skip, and forbidden check.
    let restore_target = restore_dir.join("restored.bin");
    let dry = vault_restore_entry(
        &out3.entry,
        Some(&restore_target),
        ConflictPolicy::Rename,
        true,
        &[],
    )?;
    assert!(dry.dry_run);
    assert_eq!(dry.bytes_written, 120);
    assert!(!restore_target.exists());

    let live1 = vault_restore_entry(
        &out3.entry,
        Some(&restore_target),
        ConflictPolicy::Rename,
        false,
        &[],
    )?;
    assert!(!live1.dry_run);
    assert_eq!(live1.destination, restore_target);
    assert_eq!(fs::read(&restore_target)?, vec![0x33u8; 120]);

    // Pre-existing file with ConflictPolicy::Rename must create `restored (1).bin`.
    fs::write(&restore_target, b"existing-do-not-clobber")?;
    let live2 = vault_restore_entry(
        &out3.entry,
        Some(&restore_target),
        ConflictPolicy::Rename,
        false,
        &[],
    )?;
    assert_eq!(live2.destination, restore_dir.join("restored (1).bin"));
    assert_eq!(fs::read(&restore_target)?, b"existing-do-not-clobber");
    assert_eq!(fs::read(&live2.destination)?, vec![0x33u8; 120]);

    // ConflictPolicy::Skip must leave existing file untouched and write 0 bytes.
    let skipped = vault_restore_entry(
        &out3.entry,
        Some(&restore_target),
        ConflictPolicy::Skip,
        false,
        &[],
    )?;
    assert_eq!(skipped.bytes_written, 0);

    // Forbidden prefix must be rejected.
    let blocked_dir = tmp.path().join("forbidden");
    fs::create_dir_all(&blocked_dir)?;
    assert!(matches!(
        vault_restore_entry(
            &out3.entry,
            Some(&blocked_dir.join("evil.bin")),
            ConflictPolicy::Rename,
            false,
            &[blocked_dir],
        ),
        Err(RecoveryError::UnsafeTargetPath { .. })
    ));

    Ok(())
}

// ===========================================================================
// F19 — 50+ Carving Formats & Metadata Auto-Naming Tests
// ===========================================================================

#[test]
fn carver_supports_at_least_52_formats_and_carves_new_v06_formats() -> TestResult {
    let formats = supported_carving_formats();
    assert!(supported_carving_format_count() >= 52);
    assert!(formats.len() >= 50);
    assert_eq!(formats.len(), supported_carving_format_count());
    let uniq: HashSet<&str> = formats.iter().copied().collect();
    assert_eq!(uniq.len(), formats.len());

    // Build synthetic fixtures for FLAC, RAR5, ZSTD, KDBX, ELF, PARQUET, RTF.
    let flac = build_synthetic_flac();
    let rar5 = build_synthetic_rar5();
    let zstd = build_synthetic_zstd();
    let kdbx = build_synthetic_kdbx();
    let elf = build_synthetic_elf64();
    let parquet = build_synthetic_parquet();
    let rtf = br"{\rtf1\ansi\deff0 {\fonttbl {\f0 Courier;}} Hello Broomie!}".to_vec();

    let mut disk = vec![0u8; 64 * 1024];
    let placements: &[(&[u8], usize)] = &[
        (&flac, 512),
        (&rar5, 4096),
        (&zstd, 8192),
        (&kdbx, 12_288),
        (&elf, 16_384),
        (&parquet, 20_480),
        (&rtf, 24_576),
    ];
    for &(blob, off) in placements {
        disk[off..off + blob.len()].copy_from_slice(blob);
    }

    let reader = MemorySource::new(disk);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("v06_carve.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let mut next_id = 1u64;
    let out = carve_source(
        &reader,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id,
        &cancel,
        |_| {},
        |_| {},
    )?;

    let found_exts: Vec<&str> = out
        .candidates
        .iter()
        .map(|c| c.extension.as_str())
        .collect();
    for expected in ["flac", "rar", "zst", "kdbx", "elf", "parquet", "rtf"] {
        assert!(
            found_exts.contains(&expected),
            "expected carved extension '{expected}' in {found_exts:?}"
        );
    }
    for cand in &out.candidates {
        assert_eq!(cand.validation, ValidationLevel::Validated);
    }

    Ok(())
}

#[test]
fn metadata_auto_naming_extracts_exif_pdf_id3_zip_and_carves_with_original_name() -> TestResult {
    // 1. JPEG EXIF DateTimeOriginal + Model
    let jpeg = build_synthetic_exif_jpeg("2025:08:14 10:20:30", "Canon EOS R5");
    let jpg_name =
        extract_metadata_filename("jpg", &jpeg, 1).ok_or("expected JPEG EXIF auto-name")?;
    assert_eq!(jpg_name, "2025-08-14_Canon_EOS_R5_001.jpg");

    // 2. PDF /Title
    let pdf = b"%PDF-1.7\n1 0 obj\n<< /Title (Quarterly Report) >>\nendobj\n2 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    let pdf_name =
        extract_metadata_filename("pdf", pdf, 2).ok_or("expected PDF /Title auto-name")?;
    assert_eq!(pdf_name, "Quarterly_Report_002.pdf");

    // 3. MP3 ID3v2 TIT2 / TPE1
    let mp3 = build_synthetic_id3_mp3("Boards of Canada", "Dayvan Cowboy");
    let mp3_name =
        extract_metadata_filename("mp3", &mp3, 3).ok_or("expected MP3 ID3v2 auto-name")?;
    assert_eq!(mp3_name, "Boards_of_Canada_-_Dayvan_Cowboy.mp3");

    // 4. DOCX docProps/core.xml <dc:title>
    let docx = build_synthetic_stored_docx("Annual Budget");
    let docx_name =
        extract_metadata_filename("docx", &docx, 4).ok_or("expected DOCX dc:title auto-name")?;
    assert_eq!(docx_name, "Annual_Budget_004.docx");

    // 5. Verify carve_source wires metadata auto-naming automatically into RecoveryCandidate.original_name!
    let mut disk = vec![0u8; 16 * 1024];
    disk[512..512 + jpeg.len()].copy_from_slice(&jpeg);
    disk[4096..4096 + pdf.len()].copy_from_slice(pdf);
    let reader = MemorySource::new(disk);
    let cfg = RecoveryScanConfig {
        source_path: PathBuf::from("meta_names.img"),
        source_kind: RecoverySourceKind::Image,
        mode: ScanMode::FullRaw,
        categories: ScanCategories::all(),
        max_candidates: None,
        max_file_size: None,
        include_resident_data: false,
    };
    let cancel = CancellationToken::new();
    let mut next_id = 1u64;
    let out = carve_source(
        &reader,
        512,
        &cfg,
        None,
        &HashSet::new(),
        &mut next_id,
        &cancel,
        |_| {},
        |_| {},
    )?;
    let jpg_cand = out
        .candidates
        .iter()
        .find(|c| c.extension == "jpg")
        .ok_or("missing carved JPEG")?;
    assert_eq!(
        jpg_cand.original_name.as_deref(),
        Some("2025-08-14_Canon_EOS_R5_001.jpg")
    );
    let pdf_cand = out
        .candidates
        .iter()
        .find(|c| c.extension == "pdf")
        .ok_or("missing carved PDF")?;
    assert_eq!(
        pdf_cand.original_name.as_deref(),
        Some("Quarterly_Report_002.pdf")
    );

    Ok(())
}

// ===========================================================================
// F19 — Pure-Rust untrunc MP4/MOV moov Atom Repair Tests
// ===========================================================================

#[test]
fn mp4_repair_end_to_end_reconstructs_valid_moov_and_sample_offsets() -> TestResult {
    // 1. Construct a valid synthetic MP4 (`ftyp` + `mdat` with 5 AVCC NAL samples + `moov`).
    let samples_payloads: Vec<Vec<u8>> = vec![
        vec![0x67, 0x42, 0x00, 0x1E, 0xAA, 0xBB],             // SPS
        vec![0x68, 0xCE, 0x3C, 0x80],                         // PPS
        vec![0x65, 0x88, 0x84, 0x21, 0x11, 0x22, 0x33, 0x44], // IDR
        vec![0x41, 0x9A, 0x01, 0x02, 0x03],                   // P-frame 1
        vec![0x41, 0x9A, 0x04, 0x05, 0x06, 0x07],             // P-frame 2
    ];
    let (reference_mp4, ftyp_plus_mdat) = build_synthetic_mp4(&samples_payloads);

    // 2. Verify parse_isobmff_atoms handles 32-bit, 64-bit largesize, and size==0 EOF boxes.
    let mut special_boxes = Vec::new();
    special_boxes.extend_from_slice(&16u32.to_be_bytes());
    special_boxes.extend_from_slice(b"free");
    special_boxes.extend_from_slice(&[0u8; 8]);
    special_boxes.extend_from_slice(&1u32.to_be_bytes());
    special_boxes.extend_from_slice(b"uuid");
    special_boxes.extend_from_slice(&20u64.to_be_bytes());
    special_boxes.extend_from_slice(&[0xAAu8; 4]);
    special_boxes.extend_from_slice(&0u32.to_be_bytes());
    special_boxes.extend_from_slice(b"mdat");
    special_boxes.extend_from_slice(&[0x11, 0x22, 0x33]);
    let parsed_special = parse_isobmff_atoms(&special_boxes);
    assert_eq!(parsed_special.len(), 3);
    assert_eq!(&parsed_special[0].fourcc, b"free");
    assert_eq!(parsed_special[0].size, 16);
    assert_eq!(&parsed_special[1].fourcc, b"uuid");
    assert_eq!(parsed_special[1].size, 20);
    assert_eq!(&parsed_special[2].fourcc, b"mdat");
    assert_eq!(parsed_special[2].size, 11);

    // 3. Verify template extraction & mdat NALU scanning directly.
    let templates = extract_reference_moov_templates(&reference_mp4)?;
    assert_eq!(templates.len(), 1);
    assert_eq!(&templates[0].handler_type, b"vide");

    let ref_atoms = parse_isobmff_atoms(&reference_mp4);
    let mdat_atom = ref_atoms
        .iter()
        .find(|a| &a.fourcc == b"mdat")
        .ok_or("missing mdat in reference")?;
    let mdat_data_off = mdat_atom.offset + 8;
    let mdat_payload =
        &reference_mp4[mdat_data_off as usize..(mdat_atom.offset + mdat_atom.size) as usize];
    let scanned = scan_mdat_nalu_samples(mdat_payload, mdat_data_off);
    assert_eq!(scanned.len(), samples_payloads.len());

    // 4. Repair in-memory bytes and validate resulting atom tree + exact sample count + stco offsets.
    let (repaired_bytes, mem_report) = repair_mp4_bytes(&ftyp_plus_mdat, &reference_mp4)?;
    assert_eq!(mem_report.reference_tracks, 1);
    assert_eq!(
        mem_report.reconstructed_video_samples,
        samples_payloads.len()
    );
    assert!(mem_report.estimated_duration_secs > 0.0);

    let repaired_atoms = parse_isobmff_atoms(&repaired_bytes);
    let top_fourccs: Vec<[u8; 4]> = repaired_atoms.iter().map(|a| a.fourcc).collect();
    assert_eq!(top_fourccs, vec![*b"ftyp", *b"mdat", *b"moov"]);

    let moov_atom = repaired_atoms[2];
    let moov_body = &repaired_bytes
        [moov_atom.offset as usize + 8..(moov_atom.offset + moov_atom.size) as usize];
    let moov_children = parse_isobmff_atoms(moov_body);
    assert!(moov_children.iter().any(|a| &a.fourcc == b"mvhd"));
    let trak_atom = moov_children
        .iter()
        .find(|a| &a.fourcc == b"trak")
        .ok_or("missing trak in repaired moov")?;
    let trak_body =
        &moov_body[trak_atom.offset as usize + 8..(trak_atom.offset + trak_atom.size) as usize];
    let mdia_atom = parse_isobmff_atoms(trak_body)
        .into_iter()
        .find(|a| &a.fourcc == b"mdia")
        .ok_or("missing mdia")?;
    let mdia_body =
        &trak_body[mdia_atom.offset as usize + 8..(mdia_atom.offset + mdia_atom.size) as usize];
    let minf_atom = parse_isobmff_atoms(mdia_body)
        .into_iter()
        .find(|a| &a.fourcc == b"minf")
        .ok_or("missing minf")?;
    let minf_body =
        &mdia_body[minf_atom.offset as usize + 8..(minf_atom.offset + minf_atom.size) as usize];
    let stbl_atom = parse_isobmff_atoms(minf_body)
        .into_iter()
        .find(|a| &a.fourcc == b"stbl")
        .ok_or("missing stbl")?;
    let stbl_body =
        &minf_body[stbl_atom.offset as usize + 8..(stbl_atom.offset + stbl_atom.size) as usize];
    let stbl_children = parse_isobmff_atoms(stbl_body);
    assert!(stbl_children.iter().any(|a| &a.fourcc == b"stsd"));
    let stsz_atom = stbl_children
        .iter()
        .find(|a| &a.fourcc == b"stsz")
        .ok_or("missing stsz")?;
    let stco_atom = stbl_children
        .iter()
        .find(|a| &a.fourcc == b"stco")
        .ok_or("missing stco")?;

    let stsz_body =
        &stbl_body[stsz_atom.offset as usize + 8..(stsz_atom.offset + stsz_atom.size) as usize];
    let stsz_count =
        u32::from_be_bytes([stsz_body[8], stsz_body[9], stsz_body[10], stsz_body[11]]) as usize;
    assert_eq!(stsz_count, samples_payloads.len());

    let stco_body =
        &stbl_body[stco_atom.offset as usize + 8..(stco_atom.offset + stco_atom.size) as usize];
    let stco_count =
        u32::from_be_bytes([stco_body[4], stco_body[5], stco_body[6], stco_body[7]]) as usize;
    assert_eq!(stco_count, samples_payloads.len());

    // Verify each stco offset points directly to the corresponding NALU in repaired_bytes!
    for (idx, expected_nalu) in samples_payloads.iter().enumerate() {
        let off_pos = 8 + idx * 4;
        let sample_off = u32::from_be_bytes([
            stco_body[off_pos],
            stco_body[off_pos + 1],
            stco_body[off_pos + 2],
            stco_body[off_pos + 3],
        ]) as usize;
        let nal_len = u32::from_be_bytes([
            repaired_bytes[sample_off],
            repaired_bytes[sample_off + 1],
            repaired_bytes[sample_off + 2],
            repaired_bytes[sample_off + 3],
        ]) as usize;
        assert_eq!(nal_len, expected_nalu.len());
        assert_eq!(
            &repaired_bytes[sample_off + 4..sample_off + 4 + nal_len],
            expected_nalu.as_slice()
        );
    }

    // 5. File-based repair_mp4_file: non-destructive + dry_run + atomic no-clobber.
    let tmp = TempDir::new()?;
    let broken_path = tmp.path().join("broken.mp4");
    let ref_path = tmp.path().join("reference.mp4");
    let out_path = tmp.path().join("repaired.mp4");
    fs::write(&broken_path, &ftyp_plus_mdat)?;
    fs::write(&ref_path, &reference_mp4)?;

    let dry = repair_mp4_file(&broken_path, &ref_path, &out_path, true, &[])?;
    assert!(dry.dry_run);
    assert!(!out_path.exists());

    let live = repair_mp4_file(&broken_path, &ref_path, &out_path, false, &[])?;
    assert!(!live.dry_run);
    assert_eq!(live.output_path, out_path);
    assert_eq!(fs::read(&out_path)?, repaired_bytes);
    assert_eq!(fs::read(&broken_path)?, ftyp_plus_mdat);
    assert_eq!(fs::read(&ref_path)?, reference_mp4);

    Ok(())
}

// ===========================================================================
// Synthetic Binary Fixture Builders
// ===========================================================================

fn build_synthetic_flac() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"fLaC");
    out.push(0x80); // last_metadata_block = 1, type = 0 (STREAMINFO)
    out.extend_from_slice(&[0x00, 0x00, 34]); // 34 bytes
    let mut streaminfo = [0u8; 34];
    // Sample rate 44100 Hz (0x0AC44) encoded in bits at bytes 10..13
    streaminfo[10] = 0x0A;
    streaminfo[11] = 0xC4;
    streaminfo[12] = 0x40;
    out.extend_from_slice(&streaminfo);
    // Minimal FLAC frame bytes
    out.extend_from_slice(&[0xFF, 0xF8, 0x69, 0x00, 0x11, 0x22, 0x33, 0x44]);
    out
}

fn build_synthetic_rar5() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Rar!\x1A\x07\x01\x00");
    // Main archive header block (type = 1, flags = 0x0001 extra area, extra_size = 4)
    let main_hdr = [0x01u8, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00];
    out.extend_from_slice(&[0u8; 4]); // placeholder CRC
    out.push(main_hdr.len() as u8);
    out.extend_from_slice(&main_hdr);
    // End-of-archive block (type = 5)
    let end_hdr = [0x05u8, 0x00];
    out.extend_from_slice(&[0u8; 4]);
    out.push(end_hdr.len() as u8);
    out.extend_from_slice(&end_hdr);
    out
}

fn build_synthetic_zstd() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x28\xB5\x2F\xFD");
    out.push(0x20); // single_segment = 1, no dict, no checksum, 1-byte FCS
    out.push(5); // FCS = 5 bytes
    // Raw uncompressed last block of 5 bytes: header = (5 << 3) | (0 << 1) | 1 = 41
    out.extend_from_slice(&[41, 0, 0]);
    out.extend_from_slice(b"hello");
    out
}

fn build_synthetic_kdbx() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5");
    out.extend_from_slice(&1u16.to_le_bytes()); // minor version
    out.extend_from_slice(&4u16.to_le_bytes()); // major version = 4
    // Field 2 (CipherID), 16 bytes
    out.push(2);
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&[0x31; 16]);
    // Field 0 (EndOfHeader)
    out.push(0);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0xAA; 16]); // encrypted body
    out
}

fn build_synthetic_elf64() -> Vec<u8> {
    let mut out = vec![0u8; 128];
    out[0..4].copy_from_slice(b"\x7FELF");
    out[4] = 2; // 64-bit
    out[5] = 1; // little-endian
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    // One program header at offset 64
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    out
}

fn build_synthetic_parquet() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PAR1");
    out.extend_from_slice(&[0x15, 0x00, 0x15, 0x02]); // dummy row group
    let meta = b"parquet-meta";
    out.extend_from_slice(meta);
    out.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    out.extend_from_slice(b"PAR1");
    out
}

fn build_synthetic_exif_jpeg(date_orig: &str, model: &str) -> Vec<u8> {
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II\x2A\x00");
    tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at 8

    // IFD0: 2 entries (Model 0x0110, ExifIFD 0x8769) -> 2 + 2*12 + 4 = 30 bytes (at 8..38)
    let model_bytes = format!("{model}\0");
    let date_bytes = format!("{date_orig}\0");
    let model_off = 38u32;
    let exif_ifd_off = model_off + model_bytes.len() as u32;
    let date_off = exif_ifd_off + 2 + 12 + 4;

    tiff.extend_from_slice(&2u16.to_le_bytes());
    // Tag 0x0110 Model (ASCII = 2)
    tiff.extend_from_slice(&0x0110u16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&(model_bytes.len() as u32).to_le_bytes());
    tiff.extend_from_slice(&model_off.to_le_bytes());
    // Tag 0x8769 ExifIFDPointer (LONG = 4)
    tiff.extend_from_slice(&0x8769u16.to_le_bytes());
    tiff.extend_from_slice(&4u16.to_le_bytes());
    tiff.extend_from_slice(&1u32.to_le_bytes());
    tiff.extend_from_slice(&exif_ifd_off.to_le_bytes());
    tiff.extend_from_slice(&0u32.to_le_bytes()); // next IFD

    tiff.extend_from_slice(model_bytes.as_bytes());

    // Exif IFD: 1 entry (DateTimeOriginal 0x9003)
    tiff.extend_from_slice(&1u16.to_le_bytes());
    tiff.extend_from_slice(&0x9003u16.to_le_bytes());
    tiff.extend_from_slice(&2u16.to_le_bytes());
    tiff.extend_from_slice(&(date_bytes.len() as u32).to_le_bytes());
    tiff.extend_from_slice(&date_off.to_le_bytes());
    tiff.extend_from_slice(&0u32.to_le_bytes());
    tiff.extend_from_slice(date_bytes.as_bytes());

    let mut app1 = Vec::new();
    app1.extend_from_slice(b"Exif\0\0");
    app1.extend_from_slice(&tiff);
    let app1_len = (app1.len() + 2) as u16;

    let mut jpg = Vec::new();
    jpg.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE1]);
    jpg.extend_from_slice(&app1_len.to_be_bytes());
    jpg.extend_from_slice(&app1);
    // Minimal SOF0 + SOS + EOI so validate_jpeg_stream marks Validated.
    jpg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8, 0, 16, 0, 16, 1, 1, 0x11, 0]);
    jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 63, 0]);
    jpg.extend_from_slice(&[0x12, 0x34, 0x56, 0xFF, 0xD9]);
    // Pad to >= 128 bytes (JPEG min_size) if needed via APP0 comment before EOI? Wait: insert COM before SOF0.
    if jpg.len() < 140 {
        let pad_len = 140 - jpg.len();
        let mut padded = Vec::new();
        padded.extend_from_slice(&jpg[..4]);
        padded.extend_from_slice(&app1_len.to_be_bytes());
        padded.extend_from_slice(&app1);
        padded.extend_from_slice(&[0xFF, 0xFE]);
        padded.extend_from_slice(&((pad_len + 2) as u16).to_be_bytes());
        padded.extend_from_slice(&vec![b'A'; pad_len]);
        padded.extend_from_slice(&jpg[4 + 2 + app1.len()..]);
        return padded;
    }
    jpg
}

fn build_synthetic_id3_mp3(artist: &str, title: &str) -> Vec<u8> {
    let mut frames = Vec::new();
    for (fid, val) in [(b"TPE1", artist), (b"TIT2", title)] {
        let mut body = vec![3u8]; // UTF-8
        body.extend_from_slice(val.as_bytes());
        frames.extend_from_slice(fid);
        frames.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frames.extend_from_slice(&[0, 0]);
        frames.extend_from_slice(&body);
    }
    let sz = frames.len() as u32;
    let synch = [
        ((sz >> 21) & 0x7F) as u8,
        ((sz >> 14) & 0x7F) as u8,
        ((sz >> 7) & 0x7F) as u8,
        (sz & 0x7F) as u8,
    ];
    let mut out = Vec::new();
    out.extend_from_slice(b"ID3\x03\x00\x00");
    out.extend_from_slice(&synch);
    out.extend_from_slice(&frames);
    // Append one valid MPEG-1 Layer III 128kbps 44.1kHz frame (417 bytes).
    out.extend_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    out.extend_from_slice(&vec![0x55; 413]);
    out
}

fn build_synthetic_stored_docx(title: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    let entries: &[(&str, &[u8])] = &[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<w:document/>"),
    ];
    let xml = format!("<cp:coreProperties><dc:title>{title}</dc:title></cp:coreProperties>");
    let mut all_entries: Vec<(&str, &[u8])> = entries.to_vec();
    all_entries.push(("docProps/core.xml", xml.as_bytes()));

    let mut cd_records = Vec::new();
    for &(name, data) in &all_entries {
        let lfh_off = buf.len() as u32;
        buf.extend_from_slice(b"PK\x03\x04");
        buf.extend_from_slice(&20u16.to_le_bytes()); // version
        buf.extend_from_slice(&0u16.to_le_bytes()); // flags
        buf.extend_from_slice(&0u16.to_le_bytes()); // stored
        buf.extend_from_slice(&0u32.to_le_bytes()); // time/date
        buf.extend_from_slice(&0u32.to_le_bytes()); // crc
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(data);

        cd_records.extend_from_slice(b"PK\x01\x02");
        cd_records.extend_from_slice(&20u16.to_le_bytes());
        cd_records.extend_from_slice(&20u16.to_le_bytes());
        cd_records.extend_from_slice(&0u16.to_le_bytes());
        cd_records.extend_from_slice(&0u16.to_le_bytes());
        cd_records.extend_from_slice(&0u32.to_le_bytes());
        cd_records.extend_from_slice(&0u32.to_le_bytes());
        cd_records.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd_records.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd_records.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd_records.extend_from_slice(&0u16.to_le_bytes());
        cd_records.extend_from_slice(&0u16.to_le_bytes());
        cd_records.extend_from_slice(&0u16.to_le_bytes());
        cd_records.extend_from_slice(&0u16.to_le_bytes());
        cd_records.extend_from_slice(&0u32.to_le_bytes());
        cd_records.extend_from_slice(&lfh_off.to_le_bytes());
        cd_records.extend_from_slice(name.as_bytes());
    }

    let cd_off = buf.len() as u32;
    let cd_size = cd_records.len() as u32;
    buf.extend_from_slice(&cd_records);
    buf.extend_from_slice(b"PK\x05\x06");
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&(all_entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&(all_entries.len() as u16).to_le_bytes());
    buf.extend_from_slice(&cd_size.to_le_bytes());
    buf.extend_from_slice(&cd_off.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf
}

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn mp4_full_box(fourcc: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + body.len());
    payload.push(version);
    payload.push(((flags >> 16) & 0xFF) as u8);
    payload.push(((flags >> 8) & 0xFF) as u8);
    payload.push((flags & 0xFF) as u8);
    payload.extend_from_slice(body);
    mp4_box(fourcc, &payload)
}

fn build_synthetic_mp4(nalus: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let mut ftyp_body = Vec::new();
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(&512u32.to_be_bytes());
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(b"avc1");
    let ftyp = mp4_box(b"ftyp", &ftyp_body);

    let mut mdat_body = Vec::new();
    let mut offsets = Vec::new();
    let mut sizes = Vec::new();
    let mdat_data_start = ftyp.len() + 8;
    for nalu in nalus {
        offsets.push((mdat_data_start + mdat_body.len()) as u32);
        sizes.push((4 + nalu.len()) as u32);
        mdat_body.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
        mdat_body.extend_from_slice(nalu);
    }
    let mdat = mp4_box(b"mdat", &mdat_body);

    let mut ftyp_plus_mdat = Vec::with_capacity(ftyp.len() + mdat.len());
    ftyp_plus_mdat.extend_from_slice(&ftyp);
    ftyp_plus_mdat.extend_from_slice(&mdat);

    // Build minimal valid moov -> trak -> mdia -> (mdhd, hdlr, minf -> stbl -> (stsd, stts, stsc, stsz, stco)).
    let mut avc1_body = vec![0u8; 78];
    avc1_body[6..8].copy_from_slice(&1u16.to_be_bytes()); // data_ref_index
    avc1_body[24..26].copy_from_slice(&1280u16.to_be_bytes()); // width
    avc1_body[26..28].copy_from_slice(&720u16.to_be_bytes()); // height
    let avc1 = mp4_box(b"avc1", &avc1_body);
    let mut stsd_body = Vec::new();
    stsd_body.extend_from_slice(&1u32.to_be_bytes());
    stsd_body.extend_from_slice(&avc1);
    let stsd = mp4_full_box(b"stsd", 0, 0, &stsd_body);

    let mut stts_body = Vec::new();
    stts_body.extend_from_slice(&1u32.to_be_bytes());
    stts_body.extend_from_slice(&(nalus.len() as u32).to_be_bytes());
    stts_body.extend_from_slice(&3000u32.to_be_bytes());
    let stts = mp4_full_box(b"stts", 0, 0, &stts_body);

    let mut stsc_body = Vec::new();
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    let stsc = mp4_full_box(b"stsc", 0, 0, &stsc_body);

    let mut stsz_body = Vec::new();
    stsz_body.extend_from_slice(&0u32.to_be_bytes());
    stsz_body.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
    for sz in sizes {
        stsz_body.extend_from_slice(&sz.to_be_bytes());
    }
    let stsz = mp4_full_box(b"stsz", 0, 0, &stsz_body);

    let mut stco_body = Vec::new();
    stco_body.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
    for off in offsets {
        stco_body.extend_from_slice(&off.to_be_bytes());
    }
    let stco = mp4_full_box(b"stco", 0, 0, &stco_body);

    let mut stbl_body = Vec::new();
    stbl_body.extend_from_slice(&stsd);
    stbl_body.extend_from_slice(&stts);
    stbl_body.extend_from_slice(&stsc);
    stbl_body.extend_from_slice(&stsz);
    stbl_body.extend_from_slice(&stco);
    let stbl = mp4_box(b"stbl", &stbl_body);

    let minf = mp4_box(b"minf", &stbl);

    let mut mdhd_body = vec![0u8; 20];
    mdhd_body[8..12].copy_from_slice(&90_000u32.to_be_bytes());
    mdhd_body[12..16].copy_from_slice(&((nalus.len() as u32) * 3000).to_be_bytes());
    let mdhd = mp4_full_box(b"mdhd", 0, 0, &mdhd_body);

    let mut hdlr_body = vec![0u8; 24];
    hdlr_body[4..8].copy_from_slice(b"vide");
    let hdlr = mp4_full_box(b"hdlr", 0, 0, &hdlr_body);

    let mut mdia_body = Vec::new();
    mdia_body.extend_from_slice(&mdhd);
    mdia_body.extend_from_slice(&hdlr);
    mdia_body.extend_from_slice(&minf);
    let mdia = mp4_box(b"mdia", &mdia_body);

    let mut tkhd_body = vec![0u8; 80];
    tkhd_body[8..12].copy_from_slice(&1u32.to_be_bytes());
    let tkhd = mp4_full_box(b"tkhd", 0, 7, &tkhd_body);

    let mut trak_body = Vec::new();
    trak_body.extend_from_slice(&tkhd);
    trak_body.extend_from_slice(&mdia);
    let trak = mp4_box(b"trak", &trak_body);

    let mut mvhd_body = vec![0u8; 96];
    mvhd_body[8..12].copy_from_slice(&1000u32.to_be_bytes());
    let mvhd = mp4_full_box(b"mvhd", 0, 0, &mvhd_body);

    let mut moov_body = Vec::new();
    moov_body.extend_from_slice(&mvhd);
    moov_body.extend_from_slice(&trak);
    let moov = mp4_box(b"moov", &moov_body);

    let mut full = ftyp_plus_mdat.clone();
    full.extend_from_slice(&moov);
    (full, ftyp_plus_mdat)
}
