//! Disk space analyzer, BLAKE3 duplicate finder, uninstaller remnants, and startup manager.

pub mod disk_tree;
pub mod duplicates;
pub mod error;
pub mod startup;
pub mod uninstaller;

pub use disk_tree::{
    DiskTreeNode, LargeFileEntry, LargeOldFilter, find_large_old_files, scan_disk_tree,
};
pub use duplicates::{
    DuplicateGroup, DuplicateReport, HygieneScanReport, find_duplicates, find_empty_and_broken,
};
pub use error::AnalyzerError;
pub use startup::{StartupBackend, StartupEntry, list_startup_entries, set_startup_enabled};
pub use uninstaller::{
    AppRemnant, AppSource, InstalledApp, RemnantKind, find_app_remnants, list_installed_apps,
};
