//! Disk space analyzer, BLAKE3 duplicate finder, media deduplication, treemap, deep hygiene,
//! uninstaller remnants, and startup manager.

pub mod browser_extensions;
pub mod btrfs;
pub mod disk_snapshot;
pub mod disk_tree;
pub mod duplicates;
pub mod error;
pub mod hygiene_deep;
pub mod install_trace;
pub mod media_dedupe;
pub mod outdated;
pub mod persistence;
pub mod pkg_lens;
pub mod privacy_audit;
pub mod reflink;
pub mod secret_hygiene;
pub mod space_lens;
pub mod startup;
pub mod treemap;
pub mod uninstaller;
pub mod upgrade;

pub use browser_extensions::{BrowserExtensionInfo, list_browser_extensions};
pub use btrfs::{
    BtrfsBalanceStatus, BtrfsMetadataAllocation, BtrfsMountEntry, BtrfsResizeSlack,
    BtrfsSubvolumeEntry, BtrfsUsageMetrics, BtrfsUuidMount, BtrfsVolumeAudit, SnapperConfigSummary,
    SnapperSnapshotEntry, collect_btrfs_hidden_space_insights_from_audit,
    collect_live_btrfs_hidden_space_insights, collect_writable_btrfs_uuid_mounts,
    collect_writable_btrfs_uuid_mounts_from_roots, format_btrfs_binary_bytes,
    parse_btrfs_balance_status, parse_btrfs_subvolume_list_output, parse_btrfs_usage_bytes,
    parse_mountinfo_btrfs_mounts, parse_snapper_config, parse_snapper_list_output,
    probe_btrfs_resize_slack, probe_btrfs_resize_slack_from_roots, probe_btrfs_volume_audit,
    probe_btrfs_volume_audit_from_roots, read_btrfs_metadata_allocation_at,
    read_snapper_configs_in, resolve_btrfs_sysfs_uuid_in,
};
pub use disk_snapshot::{
    DiskPathDelta, DiskSnapshotDiff, NcduExportError, diff_disk_snapshots, export_ncdu_json,
    import_ncdu_json,
};
#[cfg(target_os = "macos")]
pub use disk_tree::query_apfs_clone_info;
pub use disk_tree::{
    ApfsCloneInfo, ApfsCloneTracker, DiskScanProgress, DiskTreeCloudStats, DiskTreeNode,
    HiddenSpaceInsight, LargeFileEntry, LargeOldFilter, MAX_IPC_DISK_TREE_NODES, MftRecordEntry,
    NtfsBootSector, NtfsDataRun, build_disk_tree_from_mft_records, collect_hidden_space_insights,
    compact_disk_tree_for_ipc, count_disk_tree_nodes, find_large_old_files, parse_mft_data_runs,
    parse_mft_records_from_slice, parse_ntfs_boot_sector, scan_disk_tree,
    scan_disk_tree_with_cloud_stats, scan_disk_tree_with_progress,
};
pub use duplicates::{
    DuplicateGroup, DuplicateReport, HygieneScanReport, find_duplicates, find_empty_and_broken,
};
pub use error::AnalyzerError;
pub use hygiene_deep::{
    BadExtensionEntry, BrokenFileEntry, BrokenFilesReport, find_broken_and_mismatched_files,
};
pub use install_trace::{
    InstallDiffReport, InstallSnapshot, TracedFileMeta, TracedPathEntry, capture_install_snapshot,
    default_install_trace_roots, diff_install_snapshots,
};
pub use media_dedupe::{
    CachedMediaHash, MediaDuplicateGroup, MediaDuplicateReport, MediaHashCache, MediaItem,
    MediaKind, compute_audio_fingerprint, compute_audio_fingerprint_from_bytes,
    compute_image_dhash, find_media_duplicates, hamming_distance,
};
pub use outdated::{
    GoBinaryModule, OutdatedPackage, OutdatedReport, SUPPORTED_UPGRADE_MANAGERS,
    build_go_outdated_package, collect_outdated_packages, collect_outdated_packages_filtered,
    parse_apt_upgradable, parse_brew_outdated_json, parse_bun_outdated, parse_cargo_install_update,
    parse_choco_outdated, parse_composer_outdated_json, parse_deno_upgrade_dry_run,
    parse_dnf_check_update, parse_flatpak_updates, parse_gem_outdated, parse_go_version_m,
    parse_mas_outdated, parse_mise_outdated_json, parse_nix_env_dry_run, parse_npm_outdated_json,
    parse_pacman_qu, parse_pip_outdated_json, parse_pipx_list_json, parse_pnpm_outdated_json,
    parse_rustup_check, parse_scoop_status, parse_snap_refresh_list, parse_sparkle_info_plist,
    parse_uv_outdated_json, parse_uv_tool_outdated, parse_winget_upgrade, parse_yarn_outdated,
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
    classify_tree_package_ownership, inspect_package_disk_ownership, parse_dpkg_s_map,
    parse_pacman_qql_map, parse_rpm_qal_map,
};
pub use privacy_audit::{
    AppPermissionEntry, PermissionCategory, PrivacyPermissionsReport, audit_privacy_permissions,
    map_tcc_service_to_category, parse_flatpak_override, parse_tcc_access_lines,
    parse_windows_consent_store,
};
pub use reflink::{
    DedupeAction, ZeroLossDedupeItemResult, ZeroLossDedupeReport, deduplicate_group_zero_loss,
    query_file_physical_offset,
};
pub use secret_hygiene::{
    SecretFindingKind, SecretHygieneFinding, SecretHygieneReport, SecretSeverity,
    audit_agent_config_content, audit_secret_hygiene, audit_secret_hygiene_with_roots,
    redact_secret, scan_text_redacted_tokens,
};
pub use space_lens::{
    ApfsContainerAccounting, ApfsLocalSnapshotEntry, BasketAddOutcome, BasketItem, CollectorBasket,
    DiskColorMode, FileAgeBucket, FileVisualCategory, VolumeSpaceBreakdown,
    classify_file_age_bucket, classify_file_visual_category, inspect_volume_space_breakdown,
    parse_df_pk_line, parse_diskutil_apfs_list, parse_tmutil_local_snapshots,
};
pub use startup::{StartupBackend, StartupEntry, list_startup_entries, set_startup_enabled};
pub use treemap::{NestedBarRow, TreemapRect, build_nested_bar_rows, compute_squarified_treemap};
pub use uninstaller::{
    AppRemnant, AppSource, ConfigReference, InstalledApp, OrphanedAppEntry, RemnantConfidence,
    RemnantKind, SilentUninstallPlan, WindowsEntryKind, WindowsUninstallEntry,
    build_windows_reg_backup_command, find_app_factory_reset_remnants, find_app_leftovers,
    find_app_remnants, find_forced_uninstall_remnants, find_orphaned_app_data,
    find_orphaned_windows_entries, infer_windows_silent_uninstall_plan,
    is_personal_user_data_remnant, is_system_app, is_system_scoped_path, list_installed_apps,
    matches_bundle_id_dot_boundary, official_uninstaller_warning, parse_info_plist_strings_name,
    parse_lsbom_paths, parse_windows_display_icon_path, parse_windows_silent_uninstall_plan,
    parse_windows_uninstall_entries, resolve_linux_icon_in_roots, resolve_macos_bundle_icon_path,
    scan_config_references, system_app_reason,
};
pub use upgrade::{
    BundlePackageChange, BundlePackageEntry, MachineBundle, MachineBundleDiff, SparkleAppInfo,
    UniversalUpgradeCandidate, UpgradeDecision, UpgradePlan, UpgradePlanItem, UpgradePolicy,
    build_upgrade_command_argv, build_upgrade_plan, diff_machine_bundles,
    discover_sparkle_apps_in_dirs, export_machine_bundle, parse_sparkle_appcast_xml,
    plan_universal_upgrades, validate_safe_package_name,
};
