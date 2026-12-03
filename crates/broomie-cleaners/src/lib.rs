//! Hybrid modular cleaner system, TOML rule engine, and single-pass dev cache scanner.

pub mod browser;
pub mod cloud;
pub mod dev;
pub mod error;
pub mod fs_util;
pub mod privacy;
pub mod registry;
pub mod rule_engine;
pub mod system;
pub mod traits;

pub use browser::{PROTECTED_SW_DOMAINS, ServiceWorkerCacheCleaner, is_protected_sw_origin};
pub use cloud::{
    CloudDehydrationCleaner, CloudProviderSummary, CloudStorageSummary,
    DEFAULT_CLOUD_DEHYDRATE_MIN_AGE_DAYS, DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES,
    scan_cloud_storage_summary, scan_hydratable_cloud_files_in,
};
pub use dev::HomeProjectScanner;
pub use dev::jvm_mobile::{SimulatorDeviceInfo, parse_simulator_device_plist};
pub use dev::rust::{
    CargoSweepCandidate, DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS, cargo_sweep_items_for_target,
    cargo_sweep_items_for_target_with_cancel, scan_cargo_sweep_candidates,
};
pub use dev::vm_compact::{
    VmDiskImage, VmDiskKind, discover_vm_disk_images, parse_wslconfig_sparse_vhd,
};
pub use error::CleanerError;
pub use privacy::{
    BrowserPrivacyCleaner, DomainStorageEntry, SUGGESTED_LOGIN_DOMAINS, SqliteVacuumCleaner,
    execute_sqlite_domain_prune, execute_sqlite_vacuum, inspect_browser_domain_storage,
    inspect_browser_domain_storage_with_cancel,
};
pub use registry::CleanerRegistry;
pub use rule_engine::{RuleCleaner, RuleDefinition, RuleTarget, load_rules};
pub use system::{
    DEFAULT_MIN_ATTACHMENT_AGE_DAYS, DEFAULT_MIN_ATTACHMENT_BYTES, MailAttachmentsCleaner,
    WinSxSComponentStoreInfo, parse_dism_component_store_output, probe_winsxs_component_store,
    scan_external_volume, scan_heavy_attachments_in,
};
pub use traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, CleanerProgress,
    ProjectActivityStatus, RiskLevel, ScanContext, ScanFilter,
};
