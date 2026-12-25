//! Disk space analyzer, BLAKE3 duplicate finder, media deduplication, treemap, deep hygiene,
//! uninstaller remnants, and startup manager.

pub mod browser_extensions;
pub mod btrfs;
pub mod disk_snapshot;
pub mod disk_tree;
pub mod dropper_detect;
pub mod duplicates;
pub mod error;
pub mod fleet;
pub mod hygiene_deep;
pub mod install_trace;
pub mod malware_scan;
pub mod mcp_security;
pub mod media_dedupe;
pub mod media_quality;
pub mod outdated;
pub mod persistence;
pub mod pkg_lens;
pub mod privacy_audit;
pub mod rclone_lens;
pub mod reflink;
pub mod remote_ssh;
pub mod secret_hygiene;
pub(crate) mod serde_i128_compat {
    //! Serde helper encoding `i128` as JSON integer (`i64`/`u64`) when in range and as a decimal
    //! string otherwise so internally-tagged (`#[serde(tag = "...")]`) and `#[serde(flatten)]`
    //! containers never hit `serde`'s `ContentDeserializer` `"i128 is not supported"` error.

    use serde::{Deserializer, Serializer, de};

    pub(crate) fn serialize<S>(value: &i128, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if let Ok(v) = i64::try_from(*value) {
            serializer.serialize_i64(v)
        } else if let Ok(v) = u64::try_from(*value) {
            serializer.serialize_u64(v)
        } else {
            serializer.serialize_str(&value.to_string())
        }
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<i128, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct I128CompatVisitor;

        impl<'de> de::Visitor<'de> for I128CompatVisitor {
            type Value = i128;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a signed 128-bit integer or decimal string")
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(i128::from(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(i128::from(v))
            }

            fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
                i128::try_from(v).map_err(|_| E::custom("u128 value out of i128 range"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.trim().parse::<i128>().map_err(E::custom)
            }
        }

        deserializer.deserialize_any(I128CompatVisitor)
    }
}
pub mod space_lens;
pub mod space_query;
pub mod startup;
pub mod treemap;
pub mod uninstaller;
pub mod upgrade;

pub use browser_extensions::{BrowserExtensionInfo, list_browser_extensions};
pub use btrfs::{
    BtrfsBalanceStatus, BtrfsCompressionCodecStats, BtrfsCompsizeReport, BtrfsMetadataAllocation,
    BtrfsMountEntry, BtrfsParsedFileExtent, BtrfsQgroupEntry, BtrfsResizeSlack,
    BtrfsSubvolumeEntry, BtrfsUsageMetrics, BtrfsUuidMount, BtrfsVolumeAudit, SnapperConfigSummary,
    SnapperSnapshotEntry, collect_btrfs_hidden_space_insights_from_audit,
    collect_live_btrfs_hidden_space_insights, collect_writable_btrfs_uuid_mounts,
    collect_writable_btrfs_uuid_mounts_from_roots, decode_btrfs_compression_codec,
    format_btrfs_binary_bytes, format_btrfs_qgroupid, parse_btrfs_balance_status,
    parse_btrfs_file_extent_item, parse_btrfs_qgroup_info_item, parse_btrfs_qgroup_limit_item,
    parse_btrfs_qgroup_show_output, parse_btrfs_subvolume_list_output, parse_btrfs_usage_bytes,
    parse_compsize_output, parse_mountinfo_btrfs_mounts, parse_snapper_config,
    parse_snapper_list_output, probe_btrfs_compsize, probe_btrfs_qgroups, probe_btrfs_resize_slack,
    probe_btrfs_resize_slack_from_roots, probe_btrfs_volume_audit,
    probe_btrfs_volume_audit_from_roots, read_btrfs_metadata_allocation_at,
    read_snapper_configs_in, resolve_btrfs_sysfs_uuid_in,
};
pub use disk_snapshot::{
    BROOMIE_SNAP_MAGIC, BinarySnapshotFormat, CborValue, DiskPathDelta, DiskSnapshotDiff,
    MAX_BLOCK_UNCOMPRESSED_BYTES, MAX_CBOR_DEPTH, MAX_NCDU_DEPTH, MAX_NCDU_NODES,
    NCDU_26_EX1_MAGIC, NcduChildEntry, NcduDirRef, NcduExportError, NcduSnapshotSummary,
    OutOfCoreSnapshotReader, decode_cbor_value, detect_binary_snapshot_format, diff_disk_snapshots,
    export_broomie_snapshot, export_ncdu_binary, export_ncdu_json, import_broomie_snapshot,
    import_ncdu_binary, import_ncdu_json, import_ncdu26_cbor,
};
#[cfg(target_os = "macos")]
pub use disk_tree::query_apfs_clone_info;
pub use disk_tree::{
    ApfsCloneInfo, ApfsCloneTracker, DiskScanProgress, DiskTreeCloudStats, DiskTreeNode,
    DiskTreeScanExtras, HiddenSpaceInsight, LargeFileEntry, LargeOldFilter,
    MAX_IPC_DISK_EXTRAS_BYTES, MAX_IPC_DISK_TREE_BYTES, MAX_IPC_DISK_TREE_NODES,
    MAX_IPC_EXTENSION_ENTRIES, MAX_IPC_PROVENANCE_ENTRIES, MAX_UNREADABLE_PATHS, MftExtendedRecord,
    MftRecordEntry, NodeProvenanceFlags, NtfsBootSector, NtfsDataRun,
    build_disk_tree_from_extended_mft_records, build_disk_tree_from_extended_mft_slice,
    build_disk_tree_from_mft_records, build_disk_tree_from_mft_records_with_max_depth,
    collect_hidden_space_insights, compact_disk_extras_for_ipc, compact_disk_tree_for_ipc,
    compact_disk_tree_for_ipc_within_bytes, compute_firmlink_twin_set, count_disk_tree_nodes,
    find_large_old_files, is_sparse_container_ext, is_sparse_file_entry,
    merge_extended_mft_records, parse_extended_mft_records_from_slice, parse_mft_data_runs,
    parse_mft_records_from_slice, parse_ntfs_boot_sector, resolve_mft_root_frn, scan_disk_tree,
    scan_disk_tree_full, scan_disk_tree_with_cloud_stats, scan_disk_tree_with_progress,
};
pub use dropper_detect::{detect_shell_dropper, is_shell_dropper_command};
pub use duplicates::{
    DuplicateGroup, DuplicateReport, HygieneScanReport, find_duplicates, find_empty_and_broken,
};
pub use error::AnalyzerError;
pub use fleet::{
    DEFAULT_FLEET_MAX_CONCURRENCY, DEFAULT_FLEET_TIMEOUT_SECS, DEFAULT_REMOTE_BROOMIE_BIN,
    FleetBackupDrillSummary, FleetBackupFreshnessSummary, FleetCleanupProposalSummary,
    FleetContainerStat, FleetDiskEtaSummary, FleetExecOutput, FleetGpuStat, FleetHost,
    FleetInventory, FleetNodeProposal, FleetNodeStatus, FleetProposalsReport,
    FleetRemoteDiskSummary, FleetSmartZfsSummary, FleetStatusReport, FleetStoragePoolSummary,
    FleetTransport, FleetTransportMode, MAX_FLEET_CONFIG_BYTES, MAX_FLEET_MAX_CONCURRENCY,
    MAX_FLEET_STDOUT_BYTES, SshStdioFleetTransport, import_ssh_config,
    import_tailscale_status_json, parse_ssh_config, run_fleet_proposals, run_fleet_status,
    validate_fleet_tag, validate_ssh_target,
};
pub use hygiene_deep::{
    BadExtensionEntry, BrokenFileEntry, BrokenFilesReport, CorruptedVideoEntry,
    CorruptedVideoReport, ElfDebugInfo, FilenameSanitizeApplyResult, FilenameSanitizeCandidate,
    FilenameSanitizeOptions, FilenameSanitizeOutcome, FilenameSanitizeReport,
    MediaElfHygieneReport, NonStrippedElfEntry, NonStrippedElfReport, apply_filename_sanitization,
    find_broken_and_mismatched_files, inspect_elf_debug_sections, plan_filename_sanitization,
    sanitize_filename_str, scan_corrupted_videos, scan_corrupted_videos_and_elf,
    scan_non_stripped_elf_binaries,
};
pub use install_trace::{
    InstallDiffReport, InstallSnapshot, TracedFileMeta, TracedPathEntry, capture_install_snapshot,
    default_install_trace_roots, diff_install_snapshots,
};
pub use malware_scan::{
    PUP_SIGNATURE_PACK_FILENAME, PupFinding, PupFindingCategory, PupScanReport, PupSeverity,
    PupSignatureCatalog, PupSignatureEntry, PupSignaturePackValidation, scan_local_pup_threats,
    validate_pup_signature_entry, validate_pup_signature_pack,
};
pub use mcp_security::{
    McpBaselineStatus, McpCapabilityTag, McpFindingCategory, McpManifestInput, McpPinnedBaseline,
    McpPoisoningRuleset, McpSecretMigrationResult, McpSecurityAuditOptions, McpSecurityFinding,
    McpSecurityReport, McpSecuritySeverity, McpServerDiscovered, McpToolDescriptor,
    ToxicDataFlowAlert, UnicodeStegoHit, audit_mcp_security, canonicalize_json_value,
    classify_server_capabilities, compute_adjacent_lockfile_blake3, compute_entrypoint_blake3,
    compute_manifest_schema_blake3, detect_unicode_steganography, discover_mcp_configs,
    discover_skill_and_instruction_files, evaluate_toxic_data_flow_matrix,
    extract_tool_descriptors, make_mcp_server_id, migrate_mcp_secrets_to_keychain,
    probe_mcp_stdio_manifest, scan_manifest_for_poisoning, scan_text_for_poisoning,
    validate_env_var_name,
};
pub use media_dedupe::{
    BkTree, CachedMediaHash, DEFAULT_MEDIA_PATH_PRIORITY, MediaDiffBadge, MediaDuplicateGroup,
    MediaDuplicateReport, MediaHashCache, MediaItem, MediaKind, SmartSelectStrategy,
    build_ffmpeg_multiframe_vf, compute_acoustic_fingerprint_from_pcm, compute_audio_fingerprint,
    compute_audio_fingerprint_from_bytes, compute_group_media_diff_badges, compute_image_dhash,
    compute_media_diff_badges, decode_media_thumbnail, fft_radix2_in_place, find_media_duplicates,
    hamming_distance, media_path_priority_rank, parse_exif_taken_at, read_jpeg_sof_dimensions,
    select_media_similars, split_png_stream,
};
pub use media_quality::{
    DEFAULT_BLUR_VARIANCE_THRESHOLD, DEFAULT_EXIF_BURST_WINDOW_SECS, DEFAULT_EXPOSURE_CLIP_RATIO,
    ExifBurstCluster, MediaQualityMetrics, analyze_image_quality_from_path, cluster_exif_bursts,
    compute_group_media_diff_badges_with_quality, compute_laplacian_sharpness_and_exposure,
};
pub use outdated::{
    GoBinaryModule, OutdatedPackage, OutdatedPackageMeta, OutdatedReport,
    SUPPORTED_UPGRADE_MANAGERS, build_go_outdated_package, collect_outdated_packages,
    collect_outdated_packages_filtered, collect_outdated_packages_with_meta, parse_apt_upgradable,
    parse_brew_outdated_json, parse_bun_outdated, parse_cargo_install_update, parse_choco_outdated,
    parse_composer_outdated_json, parse_deno_upgrade_dry_run, parse_dnf_check_update,
    parse_flatpak_updates, parse_gem_outdated, parse_go_version_m, parse_mas_outdated,
    parse_mise_outdated_json, parse_nix_env_dry_run, parse_npm_outdated_json, parse_pacman_qu,
    parse_pip_outdated_json, parse_pipx_list_json, parse_pnpm_outdated_json, parse_rustup_check,
    parse_scoop_status, parse_snap_refresh_list, parse_sparkle_info_plist, parse_uv_outdated_json,
    parse_uv_tool_outdated, parse_winget_upgrade, parse_yarn_outdated,
};
pub use persistence::{
    PersistenceAuditOptions, PersistenceAuditReport, PersistenceCategory, PersistenceEntry,
    PersistenceScope, audit_persistence, audit_persistence_with_options, build_persistence_report,
    evaluate_persistence_risk_notes, extract_executable_path, parse_agent_hooks_json,
    parse_cron_entries, parse_launch_plist_persistence, parse_macos_system_extensions_plist,
    parse_sfltool_dumpbtm, parse_systemd_unit_persistence, parse_windows_schtasks_csv,
    parse_windows_services_text, parse_windows_shell_context_menu_text,
};
pub use pkg_lens::{
    PackageDiskBucket, PackageOwnershipReport, UnpackagedPathEntry,
    classify_special_linux_path_owner, classify_special_macos_path_owner,
    classify_special_windows_path_owner, classify_tree_package_ownership,
    collect_files_from_disk_tree, inspect_package_disk_ownership,
    inspect_package_disk_ownership_from_tree, normalize_macos_private_prefix,
    normalize_usrmerge_path, parse_apk_files_map, parse_dpkg_s_map, parse_flatpak_installed_ids,
    parse_flatpak_owner_from_path, parse_homebrew_cellar_owner_from_path,
    parse_msix_appx_install_locations, parse_msix_owner_from_path, parse_nix_owner_from_path,
    parse_pacman_qql_map, parse_pkgutil_files_map, parse_pkgutil_pkg_info_prefix,
    parse_pkgutil_pkgs, parse_rpm_qal_map, parse_scoop_owner_from_path, parse_snap_installed_names,
    parse_snap_owner_from_path, parse_winget_list_ids, parse_winget_owner_from_path,
    parse_xbps_files_map, parse_zypper_rpm_map,
};
pub use privacy_audit::{
    AppPermissionEntry, PermissionCategory, PrivacyPermissionsReport, audit_privacy_permissions,
    map_tcc_service_to_category, parse_flatpak_override, parse_tcc_access_lines,
    parse_windows_consent_store,
};
pub use rclone_lens::{
    MAX_RCLONE_STDOUT_BYTES, RcloneCommandOutput, RcloneRunner, RcloneScanReport, RcloneTarget,
    SystemRcloneRunner, parse_rclone_lsjson, scan_rclone_disk, scan_rclone_disk_with_runner,
};
pub use reflink::{
    DedupeAction, WORKTREE_DEPENDENCY_DIR_NAMES, WorktreeReflinkClusterSummary,
    WorktreeReflinkReport, ZeroLossDedupeItemResult, ZeroLossDedupeReport,
    deduplicate_group_zero_loss, deduplicate_worktree_dependency_dirs,
    deduplicate_worktree_dependency_dirs_live, is_sysfs_rotational_zero, plan_extent_dedupe_chunks,
    query_file_physical_offset, resolve_git_common_dir,
};
pub use remote_ssh::{
    MAX_REMOTE_SSH_STDOUT_BYTES, RemoteSshScanReport, RemoteSshTarget, SshCommandOutput,
    SshCommandRunner, SystemSshRunner, parse_remote_ssh_listing, scan_remote_disk_ssh,
    scan_remote_disk_ssh_with_runner,
};
pub use secret_hygiene::{
    LiveSecretVerificationResult, LiveVerificationStatus, MIN_GENERIC_SECRET_EFFICIENCY_SCORE,
    SecretAuditOptions, SecretFilterExpr, SecretFindingKind, SecretHygieneAdvancedReport,
    SecretHygieneFinding, SecretHygieneReport, SecretSeverity, WindowsWeakDaclEntry,
    audit_agent_config_content, audit_secret_hygiene, audit_secret_hygiene_advanced,
    audit_secret_hygiene_with_options, audit_secret_hygiene_with_roots, inspect_windows_dacl_bytes,
    redact_secret, scan_text_redacted_tokens, token_efficiency_score, verify_live_secret,
    verify_live_secret_curl,
};
pub use space_lens::{
    AgeMatrixCell, ApfsContainerAccounting, ApfsLocalSnapshotEntry, BasketAddOutcome, BasketItem,
    CollectorBasket, DiskColorMode, DiskSizeBasis, ExtensionBreakdownEntry, FileAgeBucket,
    FileVisualCategory, FlatFileEntry, HiddenSpaceReconciliation, LvmThinLvEntry,
    LvmThinVolumeAudit, MimeHistogramEntry, SunburstArc, SystemVolumeProbeRunner,
    VolumeGeometryOverride, VolumeProbeCommandOutput, VolumeProbeRunner, VolumeSpaceBreakdown,
    WindowsVolumeAccounting, WorktreeReflinkDirSummary, WorktreeReflinkOverlay, ZfsArcStats,
    ZfsDatasetAccounting, ZfsPoolAccounting, ZfsVolumeAudit, build_age_matrix_and_mime_histogram,
    build_flat_file_index, classify_file_age_bucket, classify_file_visual_category,
    compute_sunburst_arcs, estimate_worktree_reflink_overlay, inspect_volume_space_breakdown,
    inspect_volume_space_breakdown_from_scan, inspect_volume_space_breakdown_with_runner,
    normalize_windows_filesystem_name, parse_df_pk_line, parse_diskutil_apfs_list, parse_lvs_json,
    parse_tmutil_local_snapshots, parse_vssadmin_shadowstorage, parse_zfs_arcstats,
    parse_zfs_list_datasets, parse_zfs_snapshots, parse_zpool_list, path_supports_cow_reflinks,
    probe_lvm_thin_volume_audit_with, probe_windows_volume_accounting_with,
    probe_zfs_volume_audit_with, reconcile_volume_space,
};
pub use space_query::{
    QueryCompareOp, QueryEntryType, QueryProvenanceKind, SpaceQuery, SpaceQueryPredicate,
    SpaceQueryStats, SpaceQueryTerm, filter_disk_tree, filter_disk_tree_with_provenance,
    glob_matches_ascii_case, summarize_filtered_disk_tree,
};
pub use startup::{StartupBackend, StartupEntry, list_startup_entries, set_startup_enabled};
pub use treemap::{
    NestedBarRow, NestedTreemapRect, TreemapRect, build_nested_bar_rows,
    compute_squarified_treemap, compute_squarified_treemap_v3, dynamic_treemap_tile_cap,
};
pub use uninstaller::blueprints::HOMEBREW_CASK_ZAP_PACK_FILENAME;
pub use uninstaller::{
    AppBlueprintCatalog, AppBlueprintEntry, AppRemnant, AppSource, BatchUninstallItem,
    BatchUninstallItemResult, BatchUninstallQueuePlan, BatchUninstallReport, BatchUninstallStatus,
    ConfigReference, InstalledApp, OrphanedAppEntry, RemnantConfidence, RemnantKind,
    SilentUninstallPlan, WindowsEntryKind, WindowsUninstallEntry, build_windows_reg_backup_command,
    classify_remnant_kind, execute_batch_uninstall_queue,
    execute_batch_uninstall_queue_with_progress, expand_blueprint_template,
    find_app_factory_reset_remnants, find_app_leftovers, find_app_remnants,
    find_forced_uninstall_remnants, find_orphaned_app_data, find_orphaned_app_data_with_traces,
    find_orphaned_windows_entries, find_orphaned_windows_entries_with_traces,
    infer_windows_silent_uninstall_plan, is_personal_user_data_remnant, is_system_app,
    is_system_scoped_path, list_installed_apps, matches_bundle_id_dot_boundary,
    official_uninstaller_warning, parse_info_plist_strings_name, parse_lsbom_paths,
    parse_windows_appx_json, parse_windows_display_icon_path, parse_windows_silent_uninstall_plan,
    parse_windows_uninstall_entries, plan_batch_uninstall_queue, resolve_linux_icon_in_roots,
    resolve_macos_bundle_icon_path, scan_config_references, system_app_reason,
};
pub use upgrade::{
    BundlePackageChange, BundlePackageEntry, MachineBundle, MachineBundleDiff, SemverUpgradeGroups,
    SparkleAppInfo, UniversalUpgradeCandidate, UpgradeDecision, UpgradePlan, UpgradePlanItem,
    UpgradePolicy, UpgradeSemverBucket, build_upgrade_command_argv, build_upgrade_plan,
    classify_semver_upgrade, diff_machine_bundles, discover_sparkle_apps_in_dirs,
    export_machine_bundle, group_upgrade_plan_by_semver, is_package_version_skipped,
    normalize_version_for_skip, package_skip_key, parse_github_release_notes_json,
    parse_sparkle_appcast_xml, plan_universal_upgrade_with_meta, plan_universal_upgrades,
    sanitize_release_notes_text, validate_safe_package_name, verify_machine_bundle_live,
};

static SHARED_WALK_POOL: std::sync::OnceLock<Option<std::sync::Arc<rayon::ThreadPool>>> =
    std::sync::OnceLock::new();

/// Returns a lazily initialized, bounded (2–4 thread) Rayon pool shared across analyzer
/// filesystem walkers and media workers so scans avoid spawning/destroying OS threads per call.
pub(crate) fn shared_walk_pool() -> Option<&'static std::sync::Arc<rayon::ThreadPool>> {
    SHARED_WALK_POOL
        .get_or_init(|| {
            let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|idx| format!("broomie-analyze-{idx}"))
                .build()
                .map(std::sync::Arc::new)
                .ok()
        })
        .as_ref()
}
