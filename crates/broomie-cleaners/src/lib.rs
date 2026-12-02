//! Hybrid modular cleaner system, TOML rule engine, and single-pass dev cache scanner.

pub mod browser;
pub mod dev;
pub mod error;
pub mod fs_util;
pub mod privacy;
pub mod registry;
pub mod rule_engine;
pub mod system;
pub mod traits;

pub use browser::{PROTECTED_SW_DOMAINS, ServiceWorkerCacheCleaner, is_protected_sw_origin};
pub use dev::HomeProjectScanner;
pub use dev::jvm_mobile::{SimulatorDeviceInfo, parse_simulator_device_plist};
pub use error::CleanerError;
pub use privacy::{
    BrowserPrivacyCleaner, SqliteVacuumCleaner, execute_sqlite_domain_prune, execute_sqlite_vacuum,
};
pub use registry::CleanerRegistry;
pub use rule_engine::{RuleCleaner, RuleDefinition, RuleTarget, load_rules};
pub use system::scan_external_volume;
pub use traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, CleanerProgress,
    ProjectActivityStatus, RiskLevel, ScanContext, ScanFilter,
};
