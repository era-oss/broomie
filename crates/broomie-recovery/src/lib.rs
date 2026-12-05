//! Layer 1 data recovery engine for Broomie.
//!
//! Implements 4-tier data recovery with strict fail-closed safety guardrails:
//! - **Tier 1 (`trash_undo`)**: Linux FreeDesktop `.trashinfo`, Windows `$I`/`$R`, macOS `.DS_Store`
//!   (`Bud1` `ptbL`/`ptbN`) + Broomie audit-log 1-Click Undo correlation.
//! - **Tier 2 (`snapshots`)**: Read-only Btrfs Snapper/Timeshift, ZFS `.zfs/snapshot`,
//!   macOS `tmutil`, and Windows VSS snapshot discovery, browsing, and restore.
//! - **Tier 3 (`fs_meta`)**: Filesystem metadata undelete (NTFS `$MFT`, FAT12/16/32, exFAT,
//!   ext2/3/4 JBD2 journal & indirect maps, HFS+), virtual directory tree, and Recoverability
//!   scoring.
//! - **Tier 4 (`carver`, `io_engine`, `preview`)**: Sector-aligned resilient I/O, byte-to-byte
//!   `.img` + `.map` pause/resume disk imaging, unused-space signature carving, structural
//!   container validation, independent-offset preview, and Different-Volume Destination Guard.

pub mod carver;
pub mod drives;
pub mod fs_meta;
pub mod io_engine;
pub mod model;
pub mod mp4_repair;
pub mod partitions;
pub mod preview;
pub mod safety;
pub mod snapshots;
pub mod trash_undo;
pub mod vault;

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;

pub use carver::{
    export_candidates, extract_metadata_filename, supported_carving_format_count,
    supported_carving_formats,
};
pub use drives::{
    check_destination, enforce_smart_recovery_gate, evaluate_smartctl_json_status, inspect_source,
    is_raw_block_device_path, list_drives, open_source_readonly, probe_source_smart_status,
    read_sector_hex,
};
pub use io_engine::{
    MemorySource, ReadAt, ResilientReader, SliceReadAt, SourceFile, SourceReader,
    build_bad_sector_heatmap, create_ddrescue_image, create_ddrescue_image_from_reader,
    create_disk_image, format_gnu_mapfile, parse_gnu_mapfile,
};
pub use model::*;
pub use mp4_repair::{
    Mp4AtomInfo, Mp4RepairReport, Mp4TrackTemplate, extract_reference_moov_templates,
    parse_isobmff_atoms, repair_mp4_bytes, repair_mp4_file, scan_mdat_nalu_samples,
};
pub use partitions::{search_lost_partitions, search_lost_partitions_from_reader};
pub use preview::preview_candidate;
pub use safety::{
    lexical_normalize, portable_name, validate_safe_restore_target, write_atomic_noclobber,
};
pub use snapshots::{
    browse_snapshot_dir, discover_snapshots_in_roots, list_snapshots, parse_tmutil_output,
    parse_vssadmin_output, restore_snapshot_items,
};
pub use trash_undo::{
    DsStorePutBack, MACOS_TRASH_FDA_HINT, correlate_audit_undo_sessions, empty_linux_trash_roots,
    empty_macos_trash_roots, empty_trash, empty_windows_trash_roots, list_linux_trash_in_dir,
    list_macos_trash_in_dir, list_trash_items, list_windows_trash_in_dir, parse_ds_store,
    parse_trashinfo, parse_windows_recycle_i, restore_trash_items, scan_linux_trash_roots,
    scan_macos_trash_roots, scan_trash_items,
};
pub use vault::{
    VaultConfig, VaultProtectOutcome, VaultPruneSummary, VaultRestoreOutcome, VaultSnapshotItem,
    try_cow_clone_file, vault_protect_file, vault_prune_entries, vault_restore_entry,
};

use drives::detect_encryption_from_header;
use fs_meta::{FilesystemKind, finalize_metadata_candidates, scan_filesystem_metadata};

/// Runs a full Tier 3 (filesystem metadata undelete) + Tier 4 (unused-space or full-raw carving)
/// recovery scan over `config.source_path`, enforcing the mandatory S.M.A.R.T. safety gate on
/// physical volumes (`allow_failing_drive = false`).
pub fn scan_source<P, C>(
    config: &RecoveryScanConfig,
    cancel: &CancellationToken,
    on_progress: P,
    on_candidate: C,
) -> Result<RecoveryScanSummary, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    scan_source_with_smart_override(config, false, cancel, on_progress, on_candidate)
}

/// Runs a full Tier 3 + Tier 4 recovery scan over `config.source_path`, enforcing the mandatory
/// S.M.A.R.T. safety gate on physical volumes unless `allow_failing_drive` is `true`.
pub fn scan_source_with_smart_override<P, C>(
    config: &RecoveryScanConfig,
    allow_failing_drive: bool,
    cancel: &CancellationToken,
    on_progress: P,
    on_candidate: C,
) -> Result<RecoveryScanSummary, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    if config.source_kind == RecoverySourceKind::Volume {
        let smart_status = probe_source_smart_status(&config.source_path);
        enforce_smart_recovery_gate(&config.source_path, &smart_status, allow_failing_drive)?;
    }

    let source = SourceFile::open(&config.source_path)?;
    let sector_size = source.sector_size();

    // Fail-closed encryption guardrail before scanning ciphertext.
    let mut head = [0u8; 8192];
    let n = source.read_exact_or_eof(0, &mut head)?;
    match detect_encryption_from_header(&head[..n]) {
        EncryptionStatus::Luks { version } => {
            return Err(RecoveryError::EncryptedVolume {
                provider: format!("LUKS{version}"),
                hint: "Unlock the LUKS container first (e.g. `cryptsetup open`) and scan the unlocked /dev/mapper/<name> device.".to_string(),
            });
        }
        EncryptionStatus::BitLocker => {
            return Err(RecoveryError::EncryptedVolume {
                provider: "BitLocker".to_string(),
                hint: "Unlock the BitLocker volume in Windows/dislocker first and scan the decrypted volume.".to_string(),
            });
        }
        EncryptionStatus::FileVault => {
            return Err(RecoveryError::EncryptedVolume {
                provider: "FileVault".to_string(),
                hint: "Unlock the APFS FileVault volume before scanning.".to_string(),
            });
        }
        EncryptionStatus::Unencrypted | EncryptionStatus::DmCrypt | EncryptionStatus::Unknown => {}
    }

    scan_source_reader(
        &source,
        sector_size,
        config,
        cancel,
        on_progress,
        on_candidate,
    )
}

/// Runs Tier 3 + Tier 4 recovery scanning against any [`ReadAt`] source (block device, `.img`
/// file, or in-memory synthetic disk fixture).
pub fn scan_source_reader<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    cancel: &CancellationToken,
    mut on_progress: P,
    mut on_candidate: C,
) -> Result<RecoveryScanSummary, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    let total_bytes = reader.len()?;
    let mut next_id = 1u64;

    on_progress(RecoveryScanProgress {
        phase: "metadata".to_string(),
        bytes_scanned: 0,
        total_bytes,
        candidates_found: 0,
        bad_sector_ranges: 0,
    });

    let mut meta_scan =
        scan_filesystem_metadata(reader, &mut next_id, config.include_resident_data, cancel)?;

    let virtual_tree = finalize_metadata_candidates(&mut meta_scan, reader);

    // Filter Tier 3 metadata candidates by requested category set.
    let mut candidates: Vec<RecoveryCandidate> = meta_scan
        .candidates
        .into_iter()
        .filter(|c| config.categories.contains(c.category))
        .collect();

    if let Some(cap) = config.max_candidates {
        candidates.truncate(cap);
    }

    let mut existing_offsets = HashSet::with_capacity(candidates.len());
    for cand in &candidates {
        if cand.offset > 0 {
            existing_offsets.insert(cand.offset);
        }
        on_candidate(cand);
    }

    let mut warnings = meta_scan.warnings;
    if config.mode == ScanMode::UnusedOnly
        && meta_scan.free_map.is_none()
        && meta_scan.filesystem != FilesystemKind::Unknown
    {
        warnings.push(
            "Allocation bitmap unavailable; UnusedOnly mode refused to fall back to FullRaw."
                .to_string(),
        );
    } else if config.mode == ScanMode::UnusedOnly && meta_scan.filesystem == FilesystemKind::Unknown
    {
        warnings.push(
            "Raw/unformatted image in UnusedOnly mode: choose ScanMode::FullRaw to carve raw signatures."
                .to_string(),
        );
    }

    let remaining_cap = config
        .max_candidates
        .map(|cap| cap.saturating_sub(candidates.len()));
    let mut carve_config = config.clone();
    carve_config.max_candidates = remaining_cap;

    let carve_out = carver::carve_source(
        reader,
        sector_size,
        &carve_config,
        meta_scan.free_map.as_ref(),
        &existing_offsets,
        &mut next_id,
        cancel,
        &mut on_progress,
        &mut on_candidate,
    )?;

    candidates.extend(carve_out.candidates);

    Ok(RecoveryScanSummary {
        source_path: config.source_path.clone(),
        source_kind: config.source_kind,
        filesystem: meta_scan.filesystem.to_string(),
        mode: config.mode,
        total_bytes,
        bytes_scanned: carve_out.bytes_scanned,
        candidates,
        virtual_tree,
        bad_ranges: carve_out.bad_ranges,
        warnings,
        cancelled: cancel.is_cancelled() || carve_out.cancelled,
    })
}

/// Convenience wrapper that opens `source_path` strictly read-only and generates a preview for
/// `candidate`.
pub fn preview_candidate_from_path(
    source_path: &Path,
    candidate: &RecoveryCandidate,
) -> Result<PreviewPayload, RecoveryError> {
    if candidate.resident_data.is_some() {
        let empty = MemorySource::new(Vec::new());
        return preview_candidate(&empty, candidate);
    }
    let source = SourceFile::open(source_path)?;
    preview_candidate(&source, candidate)
}

/// Convenience wrapper that opens `source_path` strictly read-only and exports `candidates` to
/// `dest_dir` with full Different-Volume Guard and no-clobber atomic writes.
pub fn export_candidates_from_path(
    source_path: &Path,
    candidates: &[RecoveryCandidate],
    dest_dir: &Path,
    conflict_policy: ConflictPolicy,
    allow_unknown_destination: bool,
    dry_run: bool,
    forbidden_prefixes: &[std::path::PathBuf],
) -> Result<RecoveryExportSummary, RecoveryError> {
    let source = SourceFile::open(source_path)?;
    export_candidates(
        &source,
        source_path,
        candidates,
        dest_dir,
        conflict_policy,
        allow_unknown_destination,
        dry_run,
        forbidden_prefixes,
    )
}

/// Virtually mounts `[partition_offset, partition_offset + partition_length)` from `source_path`
/// using a strictly read-only [`SliceReadAt`] window and runs a Tier 3 + Tier 4 recovery scan
/// bounded exclusively inside that partition.
pub fn scan_partition_slice<P, C>(
    source_path: &Path,
    partition_offset: u64,
    partition_length: u64,
    config: &RecoveryScanConfig,
    cancel: &CancellationToken,
    on_progress: P,
    on_candidate: C,
) -> Result<RecoveryScanSummary, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    let source = SourceFile::open(source_path)?;
    let sector_size = source.sector_size();
    let slice = SliceReadAt::new(Arc::new(source), partition_offset, partition_length)?;

    let mut head = [0u8; 8192];
    let n = slice.read_exact_or_eof(0, &mut head)?;
    match detect_encryption_from_header(&head[..n]) {
        EncryptionStatus::Luks { version } => {
            return Err(RecoveryError::EncryptedVolume {
                provider: format!("LUKS{version}"),
                hint: "Unlock the LUKS partition first and scan the unlocked /dev/mapper/<name> device.".to_string(),
            });
        }
        EncryptionStatus::BitLocker => {
            return Err(RecoveryError::EncryptedVolume {
                provider: "BitLocker".to_string(),
                hint: "Unlock the BitLocker partition first and scan the decrypted volume."
                    .to_string(),
            });
        }
        EncryptionStatus::FileVault => {
            return Err(RecoveryError::EncryptedVolume {
                provider: "FileVault".to_string(),
                hint: "Unlock the APFS FileVault volume before scanning.".to_string(),
            });
        }
        EncryptionStatus::Unencrypted | EncryptionStatus::DmCrypt | EncryptionStatus::Unknown => {}
    }

    scan_source_reader(
        &slice,
        sector_size,
        config,
        cancel,
        on_progress,
        on_candidate,
    )
}
