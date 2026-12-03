//! Disk space analyzer, BLAKE3 duplicate finder, media deduplication, treemap, deep hygiene,
//! uninstaller remnants, and startup manager.

pub mod browser_extensions;
pub mod disk_snapshot;
pub mod disk_tree;
pub mod duplicates;
pub mod error;
pub mod hygiene_deep;
pub mod media_dedupe;
pub mod outdated;
pub mod persistence;
pub mod privacy_audit;
pub mod reflink;
pub mod secret_hygiene;
pub mod startup;
pub mod treemap;
pub mod uninstaller;

pub use browser_extensions::{BrowserExtensionInfo, list_browser_extensions};
pub use disk_snapshot::{
    DiskPathDelta, DiskSnapshotDiff, NcduExportError, diff_disk_snapshots, export_ncdu_json,
    import_ncdu_json,
};
#[cfg(target_os = "macos")]
pub use disk_tree::query_apfs_clone_info;
pub use disk_tree::{
    ApfsCloneInfo, ApfsCloneTracker, DiskTreeCloudStats, DiskTreeNode, HiddenSpaceInsight,
    LargeFileEntry, LargeOldFilter, MftRecordEntry, build_disk_tree_from_mft_records,
    collect_hidden_space_insights, find_large_old_files, scan_disk_tree,
    scan_disk_tree_with_cloud_stats,
};
pub use duplicates::{
    DuplicateGroup, DuplicateReport, HygieneScanReport, find_duplicates, find_empty_and_broken,
};
pub use error::AnalyzerError;
pub use hygiene_deep::{
    BadExtensionEntry, BrokenFileEntry, BrokenFilesReport, find_broken_and_mismatched_files,
};
pub use media_dedupe::{
    CachedMediaHash, MediaDuplicateGroup, MediaDuplicateReport, MediaHashCache, MediaItem,
    MediaKind, compute_audio_fingerprint, compute_audio_fingerprint_from_bytes,
    compute_image_dhash, find_media_duplicates, hamming_distance,
};
pub use outdated::{
    OutdatedPackage, OutdatedReport, collect_outdated_packages, parse_brew_outdated_json,
    parse_flatpak_updates, parse_mise_outdated_json, parse_pacman_qu, parse_winget_upgrade,
};
pub use persistence::{
    PersistenceAuditReport, PersistenceCategory, PersistenceEntry, PersistenceScope,
    audit_persistence, build_persistence_report, evaluate_persistence_risk_notes,
    extract_executable_path, parse_cron_entries, parse_launch_plist_persistence,
    parse_macos_system_extensions_plist, parse_sfltool_dumpbtm, parse_systemd_unit_persistence,
    parse_windows_schtasks_csv, parse_windows_services_text, parse_windows_shell_context_menu_text,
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
    audit_secret_hygiene, audit_secret_hygiene_with_roots, redact_secret,
    scan_text_redacted_tokens,
};
pub use startup::{StartupBackend, StartupEntry, list_startup_entries, set_startup_enabled};
pub use treemap::{NestedBarRow, TreemapRect, build_nested_bar_rows, compute_squarified_treemap};
pub use uninstaller::{
    AppRemnant, AppSource, ConfigReference, InstalledApp, OrphanedAppEntry, RemnantConfidence,
    RemnantKind, SilentUninstallPlan, WindowsEntryKind, WindowsUninstallEntry,
    build_windows_reg_backup_command, find_app_factory_reset_remnants, find_app_remnants,
    find_forced_uninstall_remnants, find_orphaned_app_data, find_orphaned_windows_entries,
    infer_windows_silent_uninstall_plan, is_personal_user_data_remnant, is_system_scoped_path,
    list_installed_apps, matches_bundle_id_dot_boundary, official_uninstaller_warning,
    parse_info_plist_strings_name, parse_lsbom_paths, parse_windows_silent_uninstall_plan,
    parse_windows_uninstall_entries, scan_config_references,
};
