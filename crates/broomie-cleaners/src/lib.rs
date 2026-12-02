//! Hybrid modular cleaner system, TOML rule engine, and single-pass dev cache scanner.

pub mod dev;
pub mod error;
pub mod fs_util;
pub mod privacy;
pub mod registry;
pub mod rule_engine;
pub mod system;
pub mod traits;

pub use dev::HomeProjectScanner;
pub use error::CleanerError;
pub use privacy::{
    BrowserPrivacyCleaner, SqliteVacuumCleaner, execute_sqlite_domain_prune, execute_sqlite_vacuum,
};
pub use registry::CleanerRegistry;
pub use rule_engine::{RuleCleaner, RuleDefinition, RuleTarget, load_rules};
pub use traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, CleanerProgress,
    ProjectActivityStatus, RiskLevel, ScanContext, ScanFilter,
};
