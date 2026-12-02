//! UI-agnostic async engine, [`SafetyGuard`], configuration, and `CoreCommand`/`CoreEvent` bus.

pub mod config;
pub mod diagnostics;
pub mod engine;
pub mod error;
pub mod events;
pub mod optimizer;
pub mod safety;
pub mod slim;
pub mod touchid;

pub use broomie_analyzer as analyzer;
pub use broomie_cleaners as cleaners;
pub use broomie_monitor as monitor;
pub use broomie_platform as platform;
pub use broomie_storage as storage;

pub use config::{BroomieConfig, DeletionMode, IconSet, Language, ScanProfile, ThemeKind};
pub use diagnostics::{
    DEFAULT_DIAGNOSTIC_CAPACITY, DiagnosticCounts, DiagnosticEntry, DiagnosticLevel,
    DiagnosticLogStore, TracingDiagnosticLayer, format_bug_report, global_diagnostics,
    read_recent_log_file, record_diagnostic,
};
pub use engine::{MockCoreBackend, RealCoreBackend};
pub use error::{BroomieError, SafetyError};
pub use events::{
    CleanItemOutcome, CleanSummary, CoreBackend, CoreCommand, CoreEvent, ScanSummary,
};
pub use optimizer::{
    BtrfsMountInfo, BtrfsUsageMetrics, LuksDiscardFinding, OptimizationAction,
    OptimizationApplyResult, OptimizationCategory, OptimizationOutcome, OptimizationRecommendation,
    OptimizationRegistry, OptimizationReport, OptimizationRisk, OptimizationRule,
    OptimizationSeverity, OptimizationSummary, OptimizeContext, OversizedMacosDb,
};
pub use safety::{
    SafetyGuard, clean_item_from_duplicate_path, clean_item_from_hygiene_path,
    clean_item_from_large_file, clean_item_from_remnant,
};
pub use slim::{
    CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64, MachoSliceInfo, SlimCandidate,
    parse_macho_fat_slices, reclaimable_x86_64_bytes, scan_universal_apps,
    slim_binary_command_plan, slim_verification_description, slim_verify_codesign_command,
};
pub use touchid::{
    TouchIdStatus, build_touchid_elevation_plan, inspect_touchid_status, inspect_touchid_status_at,
    parse_pam_tid_enabled, render_sudo_local_with_tid,
};
