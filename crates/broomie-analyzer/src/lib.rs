//! Disk space analyzer, BLAKE3 duplicate finder, uninstaller remnants, and startup manager.

pub mod disk_tree;
pub mod duplicates;
pub mod error;
pub mod outdated;
pub mod startup;
pub mod uninstaller;

#[cfg(target_os = "macos")]
pub use disk_tree::query_apfs_clone_info;
pub use disk_tree::{
    ApfsCloneInfo, ApfsCloneTracker, DiskTreeNode, HiddenSpaceInsight, LargeFileEntry,
    LargeOldFilter, collect_hidden_space_insights, find_large_old_files, scan_disk_tree,
};
pub use duplicates::{
    DuplicateGroup, DuplicateReport, HygieneScanReport, find_duplicates, find_empty_and_broken,
};
pub use error::AnalyzerError;
pub use outdated::{
    OutdatedPackage, OutdatedReport, collect_outdated_packages, parse_brew_outdated_json,
    parse_flatpak_updates, parse_mise_outdated_json, parse_pacman_qu, parse_winget_upgrade,
};
pub use startup::{StartupBackend, StartupEntry, list_startup_entries, set_startup_enabled};
pub use uninstaller::{
    AppRemnant, AppSource, ConfigReference, InstalledApp, OrphanedAppEntry, RemnantConfidence,
    RemnantKind, WindowsEntryKind, WindowsUninstallEntry, find_app_remnants,
    find_orphaned_app_data, find_orphaned_windows_entries, is_personal_user_data_remnant,
    is_system_scoped_path, list_installed_apps, matches_bundle_id_dot_boundary,
    official_uninstaller_warning, parse_info_plist_strings_name, parse_lsbom_paths,
    parse_windows_uninstall_entries, scan_config_references,
};
