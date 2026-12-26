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

pub mod acr_stitcher;
pub mod aead;
pub mod bscan;
pub mod carver;
pub mod crypto_unlock;
pub mod drives;
pub mod forensics;
pub mod fs_meta;
pub mod git_salvage;
pub mod hex_inspector;
pub mod io_engine;
pub mod model;
pub mod mp4_repair;
pub mod nsrl;
pub mod partitions;
pub mod preview;
pub mod quarantine;
pub mod raid_solver;
pub mod remote_ssh;
pub mod safety;
pub mod snapshots;
pub mod sqlite_salvage;
pub mod surface_scan;
pub mod trash_undo;
pub mod vault;
pub mod vdisk;
pub mod virtual_raid;
pub mod volume_layers;

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;

pub use acr_stitcher::{
    AcrVideoCodec, ParsedAvcSps, ParsedHevcSps, parse_avc_sps, parse_hevc_sps,
    stitch_camera_video_acr, stitch_camera_video_acr_from_reader,
    stitch_camera_video_acr_from_reader_with_cancel, stitch_camera_video_acr_with_cancel,
    synthesize_avcc_stsd_payload, synthesize_hvcc_stsd_payload, synthesize_mp4a_stsd_payload,
};
pub use aead::{
    CHACHA20_KEY_LEN, CHACHA20_NONCE_LEN, POLY1305_TAG_LEN, decrypt_chacha20_poly1305,
    encrypt_chacha20_poly1305, fill_os_csprng,
};
pub use bscan::{
    BSCAN_FLAG_GZIP, BSCAN_FORMAT_VERSION, BSCAN_HEADER_LEN, BSCAN_MAGIC, BscanExportReceipt,
    BscanImportReport, BscanSessionBundle, MAX_BSCAN_COMPRESSED_BYTES,
    MAX_BSCAN_UNCOMPRESSED_BYTES, decode_bscan_bytes, encode_bscan_bytes, export_bscan_file,
    import_bscan_file,
};
pub use carver::{
    CarveOptions, CompiledExternalRule, EMBEDDED_CARVING_RULES_TOML, ExternalCarvingMatcher,
    MAX_EXTERNAL_HEADER_OFFSET, carve_source, carve_source_from_offset, carve_source_unaligned,
    carve_source_with_external_matcher, carve_source_with_options, export_candidates,
    extract_metadata_filename, load_external_carving_rules, loaded_external_carving_rule_count,
    parse_external_carving_rules, supported_carving_format_count, supported_carving_formats,
};
pub use crypto_unlock::{
    ExtendedContainerKind, UnlockedVolumeReadAt, VeraCryptUnlockOptions,
    elephant_diffuser_decrypt_sector, elephant_diffuser_encrypt_sector, unlock_corestorage_in_ram,
    unlock_encrypted_source_in_ram, unlock_extended_container_in_ram, unlock_luks1_in_ram,
    unlock_veracrypt_in_ram,
};
pub use drives::{
    check_destination, enforce_smart_recovery_gate, evaluate_smartctl_json_status, inspect_source,
    is_raw_block_device_path, list_drives, open_source_readonly, probe_source_smart_status,
    read_sector_hex,
};
pub use forensics::{
    READ_ONLY_CUSTODY_ATTESTATION, RecoveryCustodyEntry, RecoveryCustodyManifest, blake3_file_hex,
    build_macb_timeline, format_mactime_csv, search_unallocated_keywords,
    write_recovery_custody_manifest,
};
pub use fs_meta::f2fs_meta::{F2FS_SUPER_MAGIC, F2fsSuperblock, parse_f2fs_superblock, scan_f2fs};
pub use fs_meta::refs_meta::{RefsVbr, parse_refs_vbr, scan_refs};
pub use fs_meta::zfs_meta::{
    MAX_ZFS_BLOCK_BYTES, RaidZParity, VirtualRaidZReader, ZFS_COMP_LZ4, ZFS_COMP_LZJB,
    ZFS_COMP_OFF, ZFS_UBERBLOCK_ARRAY_OFFSET, ZFS_UBERBLOCK_MAGIC, ZFS_VDEV_LABEL_SIZE,
    ZFS_VDEV_LABEL_START_SIZE, ZfsBlkptr, ZfsDva, ZfsUberblock, ZfsVdevLabelInfo,
    compress_zfs_lz4_for_test, compute_raidz_parity_into, decompress_raw_lz4_block,
    decompress_zfs_lz4, decompress_zfs_lzjb, is_zfs_volume, list_zfs_uberblocks, parse_blkptr,
    parse_zfs_vdev_label_nvlist, reconstruct_raidz_stripe, scan_zfs, scan_zfs_at_txg,
    select_zfs_uberblock,
};
pub use git_salvage::{
    GitObjectKind, GitSalvageOptions, GitSalvageOrigin, GitSalvageReport, SalvagedGitObject,
    salvage_git_from_path, salvage_git_from_reader,
};
pub use hex_inspector::{
    EntropyBin, EntropyClass, HexSearchHit, HexSearchQuery, HexWindow, MAX_HEX_SEARCH_HITS,
    MAX_HEX_SEARCH_SPAN_BYTES, MAX_HEX_WINDOW_BYTES, StructureField, StructureOverlay,
    classify_entropy, compute_entropy_sparkline, decode_structure_overlays,
    format_entropy_sparkline, inspect_hex_window, parse_hex_pattern, search_hex_or_ascii,
    shannon_entropy_bytes,
};
pub use io_engine::{
    MemorySource, ReadAt, ResilientReader, SliceReadAt, SourceFile, SourceReader,
    analyze_bad_sector_impact, build_bad_sector_heatmap, create_ddrescue_image,
    create_ddrescue_image_from_reader, create_ddrescue_image_with_thermal,
    create_ddrescue_image_with_thermal_and_interval, create_disk_image, fill_bad_sectors_in_image,
    format_gnu_mapfile, generate_domain_mapfile_from_free_map, intersect_domain_mapfile,
    parse_gnu_mapfile,
};
pub use model::*;
pub use mp4_repair::{
    Mp4AtomInfo, Mp4RepairReport, Mp4TrackTemplate, extract_reference_moov_templates,
    parse_isobmff_atoms, repair_mp4_bytes, repair_mp4_file, repair_mp4_streaming,
    scan_mdat_nalu_samples,
};
pub use nsrl::{
    NSRL_BLOOM_HEADER_LEN, NSRL_BLOOM_MAGIC, NsrlBloomFilter, filter_known_good_candidates,
};
pub use partitions::{search_lost_partitions, search_lost_partitions_from_reader};
pub use preview::preview_candidate;
pub use quarantine::{
    BQV_CHUNK_SIZE, BQV_MAGIC, QUARANTINE_CIPHER_SUITE, QuarantineMetadata,
    QuarantineProtectOutcome, QuarantineRestoreOutcome, QuarantineRestoreRequest,
    purge_quarantined_file, quarantine_file, restore_quarantined_file,
};
pub use raid_solver::{
    BlindRaidCandidate, BlindRaidSolveReport, BlindRaidSolverConfig, DEFAULT_MAX_PERMUTATIONS,
    DEFAULT_SOLVER_CHUNK_SIZES, solve_blind_raid,
};
pub use remote_ssh::{
    DEFAULT_SSH_CHUNK_BYTES, DEFAULT_SSH_CONNECT_TIMEOUT_SECS, MAX_SSH_CHUNK_BYTES, SshBlockReader,
    SshSourceSpec, SshTransport, SystemSshTransport, build_hardened_ssh_args,
    build_readonly_dd_command, build_readonly_size_command, export_remote_candidates,
    validate_remote_export_destination, validate_remote_path,
};
pub use safety::{
    lexical_normalize, portable_name, validate_safe_restore_target, write_atomic_noclobber,
};
pub use snapshots::{
    DetectedTargetFs, PreMutationCommandRunner, PreMutationRollbackResult,
    PreMutationSnapshotProvider, PreMutationSnapshotRequest, SnapperCsvListRow,
    SnapshotCommandOutput, SnapshotFileVersion, SnapshotHistoryQuery, SnapshotHistoryReport,
    SnapshotPruneReport, SnapshotRef, SnapshotRetentionPolicy, SystemPreMutationRunner,
    UnifiedSnapshotDiffEntry, UnifiedSnapshotDiffReport, WindowsCimShadowInfo, browse_snapshot_dir,
    create_pre_mutation_snapshot, create_pre_mutation_snapshot_with_runner, diff_snapper_snapshots,
    diff_snapshot_trees_pure, diff_unified_snapshots, discover_snapshots_in_roots,
    is_valid_windows_guid, list_snapshots, parse_linux_mountinfo_fs_for_path,
    parse_mount_output_fs_for_path, parse_snapper_csv_configs, parse_snapper_csv_list,
    parse_snapper_status_output, parse_tmutil_localsnapshot_output, parse_tmutil_output,
    parse_vssadmin_output, parse_windows_cim_shadow_create_json,
    parse_windows_cim_shadow_list_json, parse_zfs_list_snapshots, prune_broomie_snapshots,
    prune_broomie_snapshots_with_runner, restore_snapshot_file_version, restore_snapshot_items,
    rollback_pre_mutation_snapshot, rollback_pre_mutation_snapshot_with_runner,
    rollback_snapper_snapshot, search_snapshot_file_history, validate_tmutil_date_stem,
    validate_tmutil_snapshot_name, validate_windows_drive_root, validate_zfs_dataset_name,
    validate_zfs_snapshot_name, validate_zfs_snapshot_spec,
};
pub use sqlite_salvage::{
    SalvagedSqliteRow, SalvagedSqliteTable, SqlitePreviewSummary, SqliteRowSource,
    SqliteSalvageOptions, SqliteSalvageOutputFormat, SqliteSalvageReport, SqliteValue,
    build_salvaged_sqlite_bytes, preview_sqlite_bytes, preview_sqlite_reader, render_salvage_sql,
    salvage_sqlite_readers, salvage_sqlite_to_path,
};
pub use surface_scan::{
    DEFAULT_SURFACE_SCAN_BINS, DEFAULT_SURFACE_SCAN_CHUNK_BYTES, DEFAULT_SURFACE_THERMAL_PAUSE_C,
    DEFAULT_SURFACE_THERMAL_RESUME_C, SurfaceLatencyBucket, SurfaceScanBin, SurfaceScanOptions,
    SurfaceScanReport, profile_surface_read_latency, profile_surface_read_latency_path,
    profile_surface_read_latency_with_hooks,
};
pub use trash_undo::{
    DsStorePutBack, MACOS_TRASH_FDA_HINT, correlate_audit_undo_sessions, empty_linux_trash_roots,
    empty_macos_trash_roots, empty_trash, empty_windows_trash_roots, list_linux_trash_in_dir,
    list_macos_trash_in_dir, list_trash_items, list_windows_trash_in_dir, parse_ds_store,
    parse_trashinfo, parse_windows_recycle_i, restore_trash_items, scan_linux_trash_roots,
    scan_macos_trash_roots, scan_trash_items,
};
pub use vault::{
    PreMutationVaultIndex, PreMutationVaultManifest, VaultConfig, VaultProtectOutcome,
    VaultProtectWithEvictions, VaultPruneSummary, VaultRestoreOutcome, VaultSnapshotItem,
    VaultThinningPreview, try_cow_clone_file, vault_preview_thinning, vault_protect_file,
    vault_protect_file_with_total, vault_protect_paths_with_quota, vault_prune_entries,
    vault_prune_root, vault_restore_batch, vault_restore_entry,
};
pub use vdisk::{VirtualDiskFormat, VirtualDiskReader};
pub use virtual_raid::{
    Lvm2LogicalVolume, Lvm2LogicalVolumeReader, Lvm2PvLabel, Lvm2Segment, Lvm2SegmentType,
    Lvm2StripeLeg, Lvm2VgMetadata, Lvm2VgPhysicalVolume, MDADM_V12_MAGIC, MDADM_V12_OFFSET,
    MdadmSuperblockVersion, MdadmV12Superblock, ShrSliceBand, SynologyShrLayer, SynologyShrMember,
    VirtualRaidIoCursor, VirtualRaidReader, compute_raid6_pq_into, parse_lvm2_mda_ascii,
    parse_lvm2_pv_label, parse_mdadm_superblock_from_reader, parse_mdadm_v1_superblock_slice,
    parse_mdadm_v12_superblock, parse_mdadm_v12_superblock_from_reader,
    parse_mdadm_v090_superblock, read_lvm2_mda_text,
};
pub use volume_layers::{
    DM_THIN_METADATA_BLOCK_SIZE, DM_THIN_SUPERBLOCK_MAGIC, DmThinSuperblock, Lvm2ThinDeviceDetails,
    Lvm2ThinPoolReader, STORAGE_SPACES_DEFAULT_META_OFFSET, STORAGE_SPACES_SDBC_MAGIC,
    StorageSpacesLayout, StorageSpacesMetadata, StorageSpacesReader, StorageSpacesSlabColumn,
    list_dm_thin_devices, parse_dm_thin_superblock, parse_storage_spaces_sdbc,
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
    scan_source_with_smart_override_from_offset(
        config,
        allow_failing_drive,
        0,
        cancel,
        on_progress,
        on_candidate,
    )
}

/// Resumable variant of [`scan_source_with_smart_override`] starting Tier 4 carving from
/// `start_offset`.
pub fn scan_source_with_smart_override_from_offset<P, C>(
    config: &RecoveryScanConfig,
    allow_failing_drive: bool,
    start_offset: u64,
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

    scan_source_reader_from_offset(
        &source,
        sector_size,
        config,
        start_offset,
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
    on_progress: P,
    on_candidate: C,
) -> Result<RecoveryScanSummary, RecoveryError>
where
    P: FnMut(RecoveryScanProgress),
    C: FnMut(&RecoveryCandidate),
{
    scan_source_reader_from_offset(
        reader,
        sector_size,
        config,
        0,
        cancel,
        on_progress,
        on_candidate,
    )
}

/// Resumable variant of [`scan_source_reader`] starting Tier 4 carving at `start_offset`.
pub fn scan_source_reader_from_offset<P, C>(
    reader: &dyn ReadAt,
    sector_size: u32,
    config: &RecoveryScanConfig,
    start_offset: u64,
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
        if start_offset == 0 || cand.offset >= start_offset {
            on_candidate(cand);
        }
    }

    if start_offset > 0 {
        candidates.retain(|c| c.offset >= start_offset);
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

    let carve_out = carver::carve_source_from_offset(
        reader,
        sector_size,
        &carve_config,
        meta_scan.free_map.as_ref(),
        &existing_offsets,
        &mut next_id,
        start_offset,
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
