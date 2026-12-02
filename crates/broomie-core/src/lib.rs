//! UI-agnostic async engine, [`SafetyGuard`], configuration, and `CoreCommand`/`CoreEvent` bus.

pub mod config;
pub mod diagnostics;
pub mod engine;
pub mod error;
pub mod events;
pub mod optimizer;
pub mod safety;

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
    OptimizationSeverity, OptimizationSummary, OptimizeContext,
};
pub use safety::{
    SafetyGuard, clean_item_from_duplicate_path, clean_item_from_hygiene_path,
    clean_item_from_large_file, clean_item_from_remnant,
};
