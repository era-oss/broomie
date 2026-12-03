use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use broomie_core::analyzer::{
    BrokenFilesReport, ConfigReference, DiskTreeNode, HiddenSpaceInsight, LargeFileEntry,
    MediaDuplicateReport, MediaKind, OrphanedAppEntry, OutdatedReport, RemnantConfidence,
    RemnantKind, TreemapRect, compute_squarified_treemap,
};
use broomie_core::cleaners::dev::docker::{
    conflicting_prune_item_ids, deduplicate_overlapping_prune_items,
};
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel,
};
use broomie_core::monitor::{
    AgentNode, AgentRole, AgentState, AgentTreeSnapshot, HardwareHealthSnapshot, JunkReport,
    ProcessSocketSummary, ReapReport, ResourceSnapshot, SentinelStatus, SystemHealthScore,
    compute_health_score_with_hardware,
};
use broomie_core::platform::{ElevationPlan, LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel};
use broomie_core::storage::SentinelEventRecord;
use broomie_core::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, BackendMode, BackendRuntimeInfo,
    BroomieConfig, CleanSummary, CoreBackend, CoreEvent, DeletionMode, DiagnosticCounts,
    DiagnosticEntry, DiagnosticLevel, OptimizationAction, OptimizationApplyResult,
    OptimizationCategory, OptimizationOutcome, OptimizationRecommendation, OptimizationReport,
    OptimizationRisk, ScanProfile, ScanSummary, SmartCareApplyResult, SmartCareReport,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};

/// Preset minimum file size thresholds (in MiB) offered in the Disk & Large Files view.
pub const GUI_LARGE_FILE_THRESHOLDS_MB: [u64; 4] = [50, 100, 500, 1024];

const MAX_DIAGNOSTIC_LOGS: usize = 500;
const MAX_ACTIVE_TOASTS: usize = 6;
const SYNTHETIC_DIAG_ID_BIT: u64 = 1u64 << 63;

/// Severity level for a floating GUI toast notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuiToastLevel {
    Info,
    Success,
    Warn,
    Error,
}

/// Floating toast notification rendered in the GUI overlay stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiToast {
    pub id: u64,
    pub level: GuiToastLevel,
    pub source: String,
    pub message: String,
    pub detail: Option<String>,
    pub repeat_count: u32,
    pub created_at_ms: u64,
    pub ttl_ms: u64,
}

/// Severity filter applied to the Error Logs view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GuiLogFilter {
    #[default]
    All,
    Errors,
    Warnings,
}

/// Top-level navigation sections rendered in the `broomie` desktop GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GuiSection {
    Dashboard,
    Cleaner,
    DevCaches,
    Disk,
    Monitor,
    Agents,
    JunkRadar,
    Optimize,
    Logs,
}

impl GuiSection {
    /// Ordered list of all GUI navigation sections.
    pub const ALL: [GuiSection; 9] = [
        GuiSection::Dashboard,
        GuiSection::Cleaner,
        GuiSection::DevCaches,
        GuiSection::Disk,
        GuiSection::Monitor,
        GuiSection::Agents,
        GuiSection::JunkRadar,
        GuiSection::Optimize,
        GuiSection::Logs,
    ];

    /// Human-readable section title shown in the sidebar and content header.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Cleaner => "Cleaner",
            Self::DevCaches => "Dev Caches",
            Self::Disk => "Disk & Large",
            Self::Monitor => "Monitor",
            Self::Agents => "Agents",
            Self::JunkRadar => "Junk Radar",
            Self::Optimize => "Optimize",
            Self::Logs => "Error Logs",
        }
    }

    /// Stable Rune element key for this section's navigation item.
    pub const fn nav_key(self) -> &'static str {
        match self {
            Self::Dashboard => "nav-dashboard",
            Self::Cleaner => "nav-cleaner",
            Self::DevCaches => "nav-dev-caches",
            Self::Disk => "nav-disk",
            Self::Monitor => "nav-monitor",
            Self::Agents => "nav-agents",
            Self::JunkRadar => "nav-junk-radar",
            Self::Optimize => "nav-optimize",
            Self::Logs => "nav-logs",
        }
    }
}

/// Flattened coding-agent row used for rendering the agent tree in a table.
#[derive(Debug, Clone)]
pub struct FlatAgentRow {
    pub depth: usize,
    pub pid: u32,
    pub name: String,
    pub harness_id: String,
    pub role_label: String,
    pub state: AgentState,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub git_branch: Option<String>,
    pub listening_ports: Vec<u16>,
    pub reason: String,
}

/// State for the per-action administrator elevation prompt modal.
///
/// Plaintext passwords are never stored in this struct or anywhere in [`GuiState`].
#[derive(Debug, Clone)]
pub struct GuiElevationPrompt {
    pub items: Vec<CleanItem>,
    pub elevated_items: Vec<(CleanItem, ElevationPlan)>,
    pub optimization: Option<OptimizationRecommendation>,
    pub mode: DeletionMode,
    pub password_supported: bool,
    pub error: Option<String>,
    pub attempts: u8,
    pub submitting: bool,
}

/// Decision returned by [`GuiState::begin_clean_section`].
#[derive(Debug, Clone)]
pub enum GuiCleanAction {
    NothingSelected,
    Ready(Vec<CleanItem>),
    NeedsElevation,
}

/// Decision returned by [`GuiState::request_apply_optimization`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiOptimizeAction {
    NotFound,
    AdvisoryOnly,
    NeedsConfirmation,
}

/// Outcome returned by [`GuiState::confirm_pending_optimization`].
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum GuiOptimizeConfirmOutcome {
    NonePending,
    NeedsElevation,
    Ready(OptimizationRecommendation),
}

/// UI-framework-agnostic state model synchronized from `broomie-core` [`CoreEvent`]s.
#[derive(Debug, Clone)]
pub struct GuiState {
    pub section: GuiSection,
    pub profile: PlatformProfile,
    pub config: BroomieConfig,
    pub runtime_info: BackendRuntimeInfo,
    pub scan_summary: Option<ScanSummary>,
    pub clean_summary: Option<CleanSummary>,
    pub selected_clean_ids: BTreeSet<String>,
    pub elevation_prompt: Option<GuiElevationPrompt>,
    pub resources: Option<ResourceSnapshot>,
    pub hardware_health: Option<HardwareHealthSnapshot>,
    pub process_network: Vec<ProcessSocketSummary>,
    pub agents: Option<AgentTreeSnapshot>,
    pub junk_report: Option<JunkReport>,
    pub last_reap: Option<ReapReport>,
    pub disk_tree: Option<DiskTreeNode>,
    pub large_files: Vec<LargeFileEntry>,
    pub hidden_space_insights: Vec<HiddenSpaceInsight>,
    pub orphaned_app_data: Vec<OrphanedAppEntry>,
    pub outdated_report: Option<OutdatedReport>,
    pub last_uninstall_refs: Option<(String, Vec<ConfigReference>, Option<String>)>,
    pub large_min_size_mb: u64,
    pub selected_large_paths: BTreeSet<PathBuf>,
    pub media_duplicates: Option<MediaDuplicateReport>,
    pub selected_media_paths: BTreeSet<PathBuf>,
    pub broken_files: Option<BrokenFilesReport>,
    pub sentinel_status: Option<SentinelStatus>,
    pub sentinel_events: Vec<SentinelEventRecord>,
    pub auto_start_status: Option<AutoStartStatus>,
    pub optimizations: Option<OptimizationReport>,
    pub selected_opt_id: Option<String>,
    pub pending_opt_confirm: Option<OptimizationRecommendation>,
    pub last_opt_result: Option<OptimizationApplyResult>,
    pub smart_care_report: Option<SmartCareReport>,
    pub last_smart_care_result: Option<SmartCareApplyResult>,
    pub diagnostic_logs: Vec<DiagnosticEntry>,
    pub log_filter: GuiLogFilter,
    pub selected_log_id: Option<u64>,
    pub unread_error_count: usize,
    pub toasts: Vec<GuiToast>,
    next_toast_id: u64,
    next_synthetic_diag_id: u64,
    pub status_message: String,
    pub busy: bool,
}

impl GuiState {
    /// Creates an initial [`GuiState`] from a detected [`PlatformProfile`] and [`BroomieConfig`].
    pub fn new(profile: PlatformProfile, config: BroomieConfig) -> Self {
        Self {
            section: GuiSection::Dashboard,
            profile,
            config,
            runtime_info: BackendRuntimeInfo {
                mode: BackendMode::Standalone,
                build_id: broomie_core::daemon::build_id().to_string(),
            },
            scan_summary: None,
            clean_summary: None,
            selected_clean_ids: BTreeSet::new(),
            elevation_prompt: None,
            resources: None,
            hardware_health: None,
            process_network: Vec::new(),
            agents: None,
            junk_report: None,
            last_reap: None,
            disk_tree: None,
            large_files: Vec::new(),
            hidden_space_insights: Vec::new(),
            orphaned_app_data: Vec::new(),
            outdated_report: None,
            last_uninstall_refs: None,
            large_min_size_mb: 50,
            selected_large_paths: BTreeSet::new(),
            media_duplicates: None,
            selected_media_paths: BTreeSet::new(),
            broken_files: None,
            sentinel_status: None,
            sentinel_events: Vec::new(),
            auto_start_status: None,
            optimizations: None,
            selected_opt_id: None,
            pending_opt_confirm: None,
            last_opt_result: None,
            smart_care_report: None,
            last_smart_care_result: None,
            diagnostic_logs: Vec::new(),
            log_filter: GuiLogFilter::default(),
            selected_log_id: None,
            unread_error_count: 0,
            toasts: Vec::new(),
            next_toast_id: 1,
            next_synthetic_diag_id: 1,
            status_message: "Ready".to_string(),
            busy: false,
        }
    }

    /// Creates an initial [`GuiState`] from an existing [`CoreBackend`].
    pub fn from_backend(backend: &dyn CoreBackend) -> Self {
        let mut state = Self::new(backend.profile(), backend.config());
        state.runtime_info = backend.runtime_info();
        state
    }

    /// Applies a single [`CoreEvent`] emitted by [`CoreBackend::execute`] to this state.
    pub fn apply_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::PlatformDetected(profile) => {
                self.status_message = format!("Platform detected: {}", format_os(&profile.os));
                self.profile = profile;
            }
            CoreEvent::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            } => {
                self.status_message = format!(
                    "Scanning {module_id}: {scanned_files} files ({})",
                    format_bytes(found_bytes)
                );
            }
            CoreEvent::ScanCompleted(summary) => {
                let merged = merge_scan_summary(self.scan_summary.take(), summary);
                self.sync_scan_summary(merged);
                if let Some(scan) = &self.scan_summary {
                    self.status_message = format!(
                        "Scan complete ({}): {} items, {} reclaimable",
                        format_scan_profile(scan.profile),
                        scan.items.len(),
                        format_bytes(scan.total_bytes)
                    );
                }
                self.busy = false;
            }
            CoreEvent::CleanProgress {
                completed,
                total,
                freed_bytes,
            } => {
                self.status_message = format!(
                    "Cleaning {completed}/{total} ({} freed)",
                    format_bytes(freed_bytes)
                );
            }
            CoreEvent::CleanCompleted(summary) => {
                self.elevation_prompt = None;
                if summary.mode != DeletionMode::DryRun {
                    self.prune_cleaned_outcomes(&summary);
                }
                if summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::clean",
                        &format!("Clean completed with {} failure(s)", summary.failed_count),
                        &summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        "Cleaner",
                        format!(
                            "Clean completed with {} failure(s) ({} succeeded)",
                            summary.failed_count, summary.succeeded_count
                        ),
                        None,
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Success,
                        "Cleaner",
                        format!(
                            "Cleaned {} item(s) ({} freed)",
                            summary.succeeded_count,
                            format_bytes(summary.freed_bytes)
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Clean complete ({}): {} freed, {} succeeded, {} skipped, {} failed",
                    format_deletion_mode(summary.mode),
                    format_bytes(summary.freed_bytes),
                    summary.succeeded_count,
                    summary.skipped_count,
                    summary.failed_count
                );
                self.clean_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::ElevationAuthFailed(msg) => {
                if let Some(prompt) = &mut self.elevation_prompt {
                    prompt.submitting = false;
                    prompt.attempts = prompt.attempts.saturating_add(1);
                    prompt.error = Some(msg.clone());
                }
                let entry = self.make_diagnostic(
                    DiagnosticLevel::Warn,
                    "broomie_gui::elevation",
                    format!("Authentication failed: {msg}"),
                    None,
                );
                self.push_diagnostic(entry, true);
                self.status_message = format!("Authentication failed: {msg}");
                self.busy = false;
            }
            CoreEvent::ResourceTick(snapshot) => {
                self.status_message = format!(
                    "Resources: CPU {:.1}%, RAM {}/{}",
                    snapshot.cpu_total_percent,
                    format_bytes(snapshot.mem_used_bytes),
                    format_bytes(snapshot.mem_total_bytes)
                );
                self.resources = Some(snapshot);
                self.busy = false;
            }
            CoreEvent::AgentTick(snapshot) => {
                let anomalies =
                    snapshot.zombie_count + snapshot.orphan_count + snapshot.runaway_count;
                self.status_message = format!(
                    "Agents: {} total ({} active, {anomalies} anomalies)",
                    snapshot.total_agents, snapshot.active_count
                );
                self.agents = Some(snapshot);
                self.busy = false;
            }
            CoreEvent::AgentsReaped(report) => {
                if !report.failed.is_empty() {
                    for (pid, err) in &report.failed {
                        let entry = self.make_diagnostic(
                            DiagnosticLevel::Error,
                            "broomie_gui::agents",
                            format!("Failed to reap agent PID {pid}: {err}"),
                            None,
                        );
                        self.push_diagnostic(entry, false);
                    }
                    self.push_toast(
                        GuiToastLevel::Error,
                        "Agents",
                        format!(
                            "Agent reap had {} failure(s) ({} reaped)",
                            report.failed.len(),
                            report.reaped_pids.len()
                        ),
                        None,
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Success,
                        "Agents",
                        format!(
                            "Reaped {} agent(s){}",
                            report.reaped_pids.len(),
                            if report.dry_run { " (dry-run)" } else { "" }
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Agent reap{}: {} reaped, {} skipped, {} failed",
                    if report.dry_run { " (dry-run)" } else { "" },
                    report.reaped_pids.len(),
                    report.skipped_protected_pids.len(),
                    report.failed.len()
                );
                self.last_reap = Some(report);
                self.busy = false;
            }
            CoreEvent::JunkSnapshotSaved { count } => {
                self.status_message = format!("Saved {count} hot directory snapshots");
                self.busy = false;
            }
            CoreEvent::JunkReportReady(report) => {
                self.status_message = format!(
                    "Junk Radar: {} top writers, {} tracked dirs ({} net growth)",
                    report.top_writers.len(),
                    report.dir_growth.len(),
                    format_signed_bytes(report.total_growth_bytes)
                );
                self.junk_report = Some(report);
                self.busy = false;
            }
            CoreEvent::ConfigUpdated(config) => {
                self.status_message = format!(
                    "Configuration saved (idle threshold {}d, profile {})",
                    config.idle_days,
                    format_scan_profile(config.default_profile)
                );
                self.config = config;
                self.busy = false;
            }
            CoreEvent::AutoStartStatusReady(status) => {
                self.config.start_with_system = status.enabled;
                let state_label = if status.enabled {
                    "enabled"
                } else {
                    "disabled"
                };
                self.status_message = format!(
                    "Start with System {state_label} ({} • {})",
                    format_autostart_backend(status.backend),
                    format_autostart_mode(status.mode),
                );
                self.auto_start_status = Some(status);
                self.busy = false;
            }
            CoreEvent::DiskTreeReady(tree) => {
                self.status_message = format!(
                    "Disk scan ready: {} ({})",
                    tree.name,
                    format_bytes(tree.size_bytes)
                );
                self.disk_tree = Some(tree);
                self.busy = false;
            }
            CoreEvent::HiddenSpaceInsightsReady(insights) => {
                self.status_message = format!("Found {} hidden space insight(s)", insights.len());
                self.hidden_space_insights = insights;
                self.busy = false;
            }
            CoreEvent::LargeOldReady(entries) => {
                self.status_message = format!("Found {} large/old files", entries.len());
                self.large_files = entries;
                let present: BTreeSet<PathBuf> =
                    self.large_files.iter().map(|e| e.path.clone()).collect();
                self.selected_large_paths
                    .retain(|path| present.contains(path));
                self.busy = false;
            }
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => {
                self.status_message = format!(
                    "Duplicates: {} groups ({} wasted), {} empty dirs, {} broken symlinks",
                    duplicates.groups.len(),
                    format_bytes(duplicates.total_wasted_bytes),
                    hygiene.empty_dirs.len(),
                    hygiene.broken_symlinks.len()
                );
                self.busy = false;
            }
            CoreEvent::RadarTimerUpdated(status) => {
                self.status_message =
                    format!("Radar timer ({}): {}", status.backend, status.detail);
                self.busy = false;
            }
            CoreEvent::AuditLogsReady(logs) => {
                self.status_message = format!("Loaded {} audit records", logs.len());
                self.busy = false;
            }
            CoreEvent::DiagnosticLogsReady(entries) => {
                let count = entries.len();
                self.merge_diagnostic_logs(entries);
                self.status_message = format!("Loaded {count} diagnostic entries");
                self.busy = false;
            }
            CoreEvent::StartupListReady(entries) => {
                self.status_message = format!("Loaded {} startup entries", entries.len());
                self.busy = false;
            }
            CoreEvent::StartupUpdated { id, enabled } => {
                self.status_message = format!(
                    "Startup entry {id} {}",
                    if enabled { "enabled" } else { "disabled" }
                );
                self.busy = false;
            }
            CoreEvent::UninstallerReady { apps, remnants } => {
                self.status_message = format!(
                    "Uninstaller: {} apps, {} remnants",
                    apps.len(),
                    remnants.len()
                );
                self.busy = false;
            }
            CoreEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            } => {
                if let Some(warning) = &official_warning {
                    self.push_toast(
                        GuiToastLevel::Warn,
                        "Uninstaller",
                        format!("{app_identifier}: {warning}"),
                        None,
                    );
                    self.status_message =
                        format!("Uninstaller warning ({app_identifier}): {warning}");
                }
                if !refs.is_empty() {
                    let first = &refs[0];
                    let detail = refs
                        .iter()
                        .map(|r| format!("{}:{} ({})", r.file.display(), r.line, r.matched_token))
                        .collect::<Vec<_>>()
                        .join("\n");
                    self.push_toast(
                        GuiToastLevel::Info,
                        "Uninstaller",
                        format!(
                            "{app_identifier}: {} config reference(s) remain (e.g. {}:{})",
                            refs.len(),
                            first.file.display(),
                            first.line
                        ),
                        Some(detail),
                    );
                    if official_warning.is_none() {
                        self.status_message = format!(
                            "Found {} config reference(s) for {app_identifier}",
                            refs.len()
                        );
                    }
                }
                self.last_uninstall_refs = Some((app_identifier, refs, official_warning));
                self.busy = false;
            }
            CoreEvent::OptimizationsReady(report) => {
                let keep_selected = self
                    .selected_opt_id
                    .as_ref()
                    .is_some_and(|id| report.recommendations.iter().any(|r| &r.id == id));
                if !keep_selected {
                    self.selected_opt_id = report.recommendations.first().map(|r| r.id.clone());
                }
                if let Some(pending) = &self.pending_opt_confirm
                    && !report.recommendations.iter().any(|r| r.id == pending.id)
                {
                    self.pending_opt_confirm = None;
                }
                self.status_message = format!(
                    "Optimization scan complete: {} recommendation(s) ({} rules scanned)",
                    report.recommendations.len(),
                    report.scanned_rules
                );
                self.optimizations = Some(report);
                self.busy = false;
            }
            CoreEvent::OptimizationApplied(res) => {
                self.pending_opt_confirm = None;
                self.elevation_prompt = None;
                match res.outcome {
                    OptimizationOutcome::Applied => {
                        self.push_toast(
                            GuiToastLevel::Success,
                            "Optimize",
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::DryRun => {
                        self.push_toast(
                            GuiToastLevel::Info,
                            "Optimize",
                            format!("Dry-run: {} — {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Unchanged | OptimizationOutcome::Skipped => {
                        self.push_toast(
                            GuiToastLevel::Info,
                            "Optimize",
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Attention | OptimizationOutcome::Unavailable => {
                        self.push_toast(
                            GuiToastLevel::Warn,
                            "Optimize",
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Failed => {
                        let entry = self.make_diagnostic(
                            DiagnosticLevel::Error,
                            "broomie_gui::optimize",
                            format!("Optimization '{}' failed: {}", res.title, res.detail),
                            Some(format!(
                                "id={}\noutcome={}\ndry_run={}\ndetail={}",
                                res.id,
                                format_optimization_outcome(res.outcome),
                                res.dry_run,
                                res.detail
                            )),
                        );
                        self.push_diagnostic(entry, false);
                        self.push_toast(
                            GuiToastLevel::Error,
                            "Optimize",
                            format!("Failed: {} — {}", res.title, res.detail),
                            None,
                        );
                    }
                }
                self.status_message = format!(
                    "Optimization {} ({}): {}",
                    res.title,
                    format_optimization_outcome(res.outcome),
                    res.detail
                );
                self.last_opt_result = Some(res);
                self.busy = false;
            }
            CoreEvent::SmartCareReady(report) => {
                self.status_message = format!(
                    "Smart Care scan ready: {} safe item(s) ({}), {} skipped, {} optimization(s)",
                    report.safe_clean_items.len(),
                    format_bytes(report.safe_reclaimable_bytes),
                    report.skipped_non_safe_count,
                    report.optimizations.recommendations.len(),
                );
                self.smart_care_report = Some(report);
                self.busy = false;
            }
            CoreEvent::SmartCareApplied(res) => {
                if !res.dry_run && res.clean_summary.mode != DeletionMode::DryRun {
                    self.prune_cleaned_outcomes(&res.clean_summary);
                }
                let pre_score = self
                    .smart_care_report
                    .as_ref()
                    .and_then(|r| r.pre_health.as_ref().map(|h| h.score))
                    .or_else(|| self.health_score().map(|h| h.score));
                let post_score = res.post_health.as_ref().map(|h| h.score);
                let health_label = match (pre_score, post_score) {
                    (Some(pre), Some(post)) => format!("Health {pre} -> {post}"),
                    (None, Some(post)) => format!("Health -> {post}"),
                    (Some(pre), None) => format!("Health {pre} -> n/a"),
                    (None, None) => "Health n/a".to_string(),
                };
                if res.clean_summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::smart_care",
                        &format!(
                            "Smart Care completed with {} failure(s)",
                            res.clean_summary.failed_count
                        ),
                        &res.clean_summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        "Smart Care",
                        format!(
                            "Smart Care completed with {} failure(s) ({} succeeded, {} freed) • {health_label}",
                            res.clean_summary.failed_count,
                            res.clean_summary.succeeded_count,
                            format_bytes(res.clean_summary.freed_bytes),
                        ),
                        None,
                    );
                } else {
                    let dry_tag = if res.dry_run { " (dry-run)" } else { "" };
                    self.push_toast(
                        GuiToastLevel::Success,
                        "Smart Care",
                        format!(
                            "Smart Care{dry_tag}: {} freed ({} item(s), {} skipped) • {health_label}",
                            format_bytes(res.clean_summary.freed_bytes),
                            res.clean_summary.succeeded_count,
                            res.skipped_non_safe_or_elevated,
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Smart Care applied ({}): {} freed, {} succeeded, {} skipped, {} failed • {health_label}",
                    format_deletion_mode(res.clean_summary.mode),
                    format_bytes(res.clean_summary.freed_bytes),
                    res.clean_summary.succeeded_count,
                    res.skipped_non_safe_or_elevated,
                    res.clean_summary.failed_count,
                );
                self.last_smart_care_result = Some(res);
                self.busy = false;
            }
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => {
                if summary.mode != DeletionMode::DryRun {
                    self.prune_cleaned_outcomes(&summary);
                }
                if summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::hygiene",
                        &format!(
                            "Hygiene profile '{profile_name}' completed with {} failure(s)",
                            summary.failed_count
                        ),
                        &summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        "Hygiene",
                        format!(
                            "Profile '{profile_name}' had {} failure(s) ({} succeeded)",
                            summary.failed_count, summary.succeeded_count
                        ),
                        None,
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Success,
                        "Hygiene",
                        format!(
                            "Profile '{profile_name}': cleaned {} item(s) ({} freed)",
                            summary.succeeded_count,
                            format_bytes(summary.freed_bytes)
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Hygiene profile '{profile_name}' complete ({}): {} freed, {} succeeded, {} skipped, {} failed",
                    format_deletion_mode(summary.mode),
                    format_bytes(summary.freed_bytes),
                    summary.succeeded_count,
                    summary.skipped_count,
                    summary.failed_count
                );
                self.clean_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::OrphanedAppDataReady(entries) => {
                let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
                self.status_message = format!(
                    "Orphaned app data: {} entry(s) ({})",
                    entries.len(),
                    format_bytes(total_bytes)
                );
                self.orphaned_app_data = entries;
                self.busy = false;
            }
            CoreEvent::OutdatedPackagesReady(report) => {
                self.status_message = format!(
                    "Outdated packages: {} update(s) across {} manager(s)",
                    report.packages.len(),
                    report.checked_managers.len()
                );
                self.outdated_report = Some(report);
                self.busy = false;
            }
            CoreEvent::HardwareHealthReady(snapshot) => {
                let battery_summary = snapshot
                    .battery
                    .as_ref()
                    .map(|b| format!("battery {}", b.detail))
                    .unwrap_or_else(|| "no battery".to_string());
                self.status_message = format!(
                    "Hardware health: {} SMART disk(s), {battery_summary}",
                    snapshot.smart_disks.len()
                );
                self.hardware_health = Some(snapshot);
                self.busy = false;
            }
            CoreEvent::ProcessNetworkReady(summaries) => {
                self.status_message =
                    format!("Process network: {} active process(es)", summaries.len());
                self.process_network = summaries;
                self.busy = false;
            }
            CoreEvent::MediaDuplicatesReady(report) => {
                self.status_message = format!(
                    "Media duplicates: {} group(s) ({} reclaimable across {} image(s), {} audio, {} video)",
                    report.groups.len(),
                    format_bytes(report.total_wasted_bytes),
                    report.scanned_images,
                    report.scanned_audio,
                    report.scanned_video
                );
                self.media_duplicates = Some(report);
                self.prune_media_selection();
                self.busy = false;
            }
            CoreEvent::BrokenFilesReady(report) => {
                self.status_message = format!(
                    "Integrity scan: {} broken file(s), {} mismatched extension(s) ({} scanned)",
                    report.broken_files.len(),
                    report.bad_extensions.len(),
                    report.scanned_files
                );
                self.broken_files = Some(report);
                self.busy = false;
            }
            CoreEvent::SentinelEventsReady(events) => {
                self.status_message = format!("Sentinel: {} recent event(s)", events.len());
                self.sentinel_events = events;
                self.busy = false;
            }
            CoreEvent::SentinelStatusReady(status) => {
                self.status_message = format!("Sentinel ({}): {}", status.backend, status.detail);
                self.sentinel_status = Some(status);
                self.busy = false;
            }
            CoreEvent::Error(msg) => {
                if let Some(prompt) = &mut self.elevation_prompt
                    && prompt.submitting
                {
                    prompt.submitting = false;
                    prompt.error = Some(msg.clone());
                }
                let entry = self.make_diagnostic(
                    DiagnosticLevel::Error,
                    "broomie_gui::core",
                    msg.clone(),
                    None,
                );
                self.push_diagnostic(entry, true);
                self.status_message = format!("Error: {msg}");
                self.busy = false;
            }
        }
    }

    /// Returns items belonging to general cleaner categories (System, Browser, App, Privacy, etc.).
    pub fn cleaner_items(&self) -> Vec<&CleanItem> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .items
                    .iter()
                    .filter(|item| !is_dev_category(item.category))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns items belonging to developer caches and AI agent caches.
    pub fn dev_cache_items(&self) -> Vec<&CleanItem> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .items
                    .iter()
                    .filter(|item| is_dev_category(item.category))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Flattens the current [`AgentTreeSnapshot`] into display rows preserving tree depth.
    pub fn flattened_agents(&self) -> Vec<FlatAgentRow> {
        let mut rows = Vec::new();
        if let Some(snapshot) = &self.agents {
            for root in &snapshot.roots {
                push_agent_rows(root, 0, &mut rows);
            }
        }
        rows
    }

    /// Replaces `self.scan_summary` with `incoming`, pruning vanished IDs from
    /// [`Self::selected_clean_ids`] and seeding newly discovered `selected_by_default` items
    /// while respecting Docker/Podman Full-vs-Granular prune mutual exclusion.
    pub fn sync_scan_summary(&mut self, mut incoming: ScanSummary) {
        let prev_ids: BTreeSet<String> = self
            .scan_summary
            .as_ref()
            .map(|scan| scan.items.iter().map(|item| item.id.clone()).collect())
            .unwrap_or_default();
        let present_ids: BTreeSet<String> =
            incoming.items.iter().map(|item| item.id.clone()).collect();

        self.selected_clean_ids
            .retain(|id| present_ids.contains(id));

        for item in &incoming.items {
            if !prev_ids.contains(&item.id)
                && item.selected_by_default
                && !conflicting_prune_item_ids(&item.id)
                    .iter()
                    .any(|conflict| self.selected_clean_ids.contains(*conflict))
            {
                self.selected_clean_ids.insert(item.id.clone());
            }
        }

        recompute_scan_bytes(&mut incoming, &self.selected_clean_ids);
        self.scan_summary = Some(incoming);
    }

    /// Toggles selection of `item_id`, enforcing Docker/Podman Full-vs-Granular mutual exclusion.
    pub fn toggle_item_selection(&mut self, item_id: &str) {
        if !self.selected_clean_ids.remove(item_id) {
            for &conflict in conflicting_prune_item_ids(item_id) {
                self.selected_clean_ids.remove(conflict);
            }
            self.selected_clean_ids.insert(item_id.to_string());
        }
        if let Some(scan) = &mut self.scan_summary {
            recompute_scan_bytes(scan, &self.selected_clean_ids);
        }
    }

    /// Returns `true` if `item_id` is currently selected for cleaning.
    pub fn is_item_selected(&self, item_id: &str) -> bool {
        self.selected_clean_ids.contains(item_id)
    }

    /// Returns selected [`CleanItem`]s belonging to `section`, deduplicating overlapping
    /// container-runtime prune items.
    pub fn selected_items_for_section(&self, section: GuiSection) -> Vec<CleanItem> {
        let mut items: Vec<CleanItem> = match section {
            GuiSection::Cleaner => self
                .cleaner_items()
                .into_iter()
                .filter(|item| self.is_item_selected(&item.id))
                .cloned()
                .collect(),
            GuiSection::DevCaches => self
                .dev_cache_items()
                .into_iter()
                .filter(|item| self.is_item_selected(&item.id))
                .cloned()
                .collect(),
            GuiSection::Disk => self.selected_large_file_clean_items(),
            GuiSection::Dashboard
            | GuiSection::Monitor
            | GuiSection::Agents
            | GuiSection::JunkRadar
            | GuiSection::Optimize
            | GuiSection::Logs => Vec::new(),
        };
        deduplicate_overlapping_prune_items(&mut items);
        items
    }

    /// Initiates cleaning for `section`, opening [`Self::elevation_prompt`] when non-dry-run
    /// unprivileged execution encounters items requiring elevation.
    pub fn begin_clean_section(
        &mut self,
        section: GuiSection,
        mode: DeletionMode,
    ) -> GuiCleanAction {
        let items = self.selected_items_for_section(section);
        self.resolve_clean_action(items, mode)
    }

    fn resolve_clean_action(
        &mut self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
    ) -> GuiCleanAction {
        if items.is_empty() {
            return GuiCleanAction::NothingSelected;
        }
        let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
            .iter()
            .filter_map(|item| {
                item.requires_elevation
                    .as_ref()
                    .map(|plan| (item.clone(), plan.clone()))
            })
            .collect();
        if mode != DeletionMode::DryRun
            && self.profile.privilege == PrivilegeLevel::User
            && !elevated_items.is_empty()
        {
            self.elevation_prompt = Some(GuiElevationPrompt {
                items,
                elevated_items,
                optimization: None,
                mode,
                password_supported: self.profile.supports_password_elevation(),
                error: None,
                attempts: 0,
                submitting: false,
            });
            GuiCleanAction::NeedsElevation
        } else {
            GuiCleanAction::Ready(items)
        }
    }

    /// Opens [`Self::elevation_prompt`] for a single `item_id` if present and requiring elevation.
    pub fn request_elevate_item(&mut self, item_id: &str, mode: DeletionMode) -> bool {
        let Some(item) = self
            .scan_summary
            .as_ref()
            .and_then(|summary| summary.items.iter().find(|i| i.id == item_id))
            .cloned()
        else {
            return false;
        };
        let Some(plan) = item.requires_elevation.clone() else {
            return false;
        };
        self.elevation_prompt = Some(GuiElevationPrompt {
            items: vec![item.clone()],
            elevated_items: vec![(item, plan)],
            optimization: None,
            mode,
            password_supported: self.profile.supports_password_elevation(),
            error: None,
            attempts: 0,
            submitting: false,
        });
        true
    }

    /// Computes a deterministic 0–100 [`SystemHealthScore`] from [`Self::resources`],
    /// coding-agent anomalies (`zombie + orphan + runaway`), and optional
    /// [`Self::hardware_health`] telemetry.
    pub fn health_score(&self) -> Option<SystemHealthScore> {
        let res = self.resources.as_ref()?;
        let anomalies = self
            .agents
            .as_ref()
            .map(|ag| ag.zombie_count + ag.orphan_count + ag.runaway_count)
            .unwrap_or(0);
        Some(compute_health_score_with_hardware(
            res,
            anomalies,
            self.hardware_health.as_ref(),
        ))
    }

    /// Selects an optimization recommendation by `id` for detail inspection.
    pub fn select_optimization(&mut self, id: &str) {
        self.selected_opt_id = Some(id.to_string());
        if self
            .pending_opt_confirm
            .as_ref()
            .is_some_and(|pending| pending.id != id)
        {
            self.pending_opt_confirm = None;
        }
    }

    /// Returns the currently selected [`OptimizationRecommendation`], falling back to the first
    /// scanned recommendation when no explicit selection is active.
    pub fn selected_optimization(&self) -> Option<&OptimizationRecommendation> {
        let report = self.optimizations.as_ref()?;
        if let Some(id) = &self.selected_opt_id
            && let Some(found) = report.recommendations.iter().find(|r| &r.id == id)
        {
            return Some(found);
        }
        report.recommendations.first()
    }

    /// Initiates the explicit-consent gate for an optimization recommendation without executing it.
    pub fn request_apply_optimization(&mut self, id: &str) -> GuiOptimizeAction {
        let Some(rec) = self
            .optimizations
            .as_ref()
            .and_then(|report| report.recommendations.iter().find(|r| r.id == id))
            .cloned()
        else {
            return GuiOptimizeAction::NotFound;
        };

        self.selected_opt_id = Some(rec.id.clone());
        match &rec.action {
            OptimizationAction::Advisory { .. } => {
                self.pending_opt_confirm = None;
                GuiOptimizeAction::AdvisoryOnly
            }
            OptimizationAction::Command { .. } => {
                self.pending_opt_confirm = Some(rec);
                GuiOptimizeAction::NeedsConfirmation
            }
        }
    }

    /// Confirms the currently pending optimization after explicit user consent, opening
    /// [`Self::elevation_prompt`] when admin privileges are required on a `User` profile.
    pub fn confirm_pending_optimization(&mut self) -> GuiOptimizeConfirmOutcome {
        let Some(rec) = self.pending_opt_confirm.clone() else {
            return GuiOptimizeConfirmOutcome::NonePending;
        };

        let OptimizationAction::Command {
            requires_elevation, ..
        } = &rec.action
        else {
            self.pending_opt_confirm = None;
            return GuiOptimizeConfirmOutcome::NonePending;
        };

        if requires_elevation.is_some() && self.profile.privilege == PrivilegeLevel::User {
            self.elevation_prompt = Some(GuiElevationPrompt {
                items: Vec::new(),
                elevated_items: Vec::new(),
                optimization: Some(rec),
                mode: DeletionMode::Permanent,
                password_supported: self.profile.supports_password_elevation(),
                error: None,
                attempts: 0,
                submitting: false,
            });
            GuiOptimizeConfirmOutcome::NeedsElevation
        } else {
            GuiOptimizeConfirmOutcome::Ready(rec)
        }
    }

    /// Cancels any pending optimization confirmation without executing it.
    pub fn cancel_pending_optimization(&mut self) {
        self.pending_opt_confirm = None;
    }

    /// Closes any active elevation prompt without authenticating.
    pub fn cancel_elevation_prompt(&mut self) {
        self.elevation_prompt = None;
    }

    /// Updates the minimum file size threshold (in MiB) used by the Disk & Large Files view.
    pub fn set_large_min_size_mb(&mut self, mb: u64) {
        self.large_min_size_mb = mb;
    }

    /// Toggles selection of a large file path for cleaning.
    pub fn toggle_large_file_selection(&mut self, path: &Path) {
        if !self.selected_large_paths.remove(path) {
            self.selected_large_paths.insert(path.to_path_buf());
        }
    }

    /// Returns `true` if `path` is currently selected in the Disk & Large Files list.
    pub fn is_large_file_selected(&self, path: &Path) -> bool {
        self.selected_large_paths.contains(path)
    }

    /// Converts selected large files into [`CleanItem`]s routed through [`broomie_core::SafetyGuard`].
    pub fn selected_large_file_clean_items(&self) -> Vec<CleanItem> {
        self.large_files
            .iter()
            .filter(|entry| self.selected_large_paths.contains(&entry.path))
            .map(|entry| {
                let file_name = entry
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| entry.path.to_string_lossy().into_owned());
                CleanItem {
                    id: format!("large_file:{}", entry.path.to_string_lossy()),
                    cleaner_id: "analyzer.large_old".to_string(),
                    label: format!("Large File ({}d old): {file_name}", entry.age_days),
                    path: entry.path.clone(),
                    allowed_root: entry.path.parent().map(Path::to_path_buf),
                    size_bytes: entry.size_bytes,
                    file_count: 1,
                    category: CleanerCategory::Disk,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(format!("Modified at {}", entry.modified_at.to_rfc3339())),
                }
            })
            .collect()
    }

    /// Computes squarified treemap layout rectangles for [`Self::disk_tree`].
    ///
    /// Returns an empty `Vec` when no disk tree has been scanned yet.
    pub fn disk_treemap_rects(
        &self,
        width: f32,
        height: f32,
        max_items: usize,
    ) -> Vec<TreemapRect> {
        self.disk_tree
            .as_ref()
            .map(|tree| compute_squarified_treemap(tree, width, height, max_items))
            .unwrap_or_default()
    }

    /// Toggles selection of a perceptual media duplicate `path`, strictly protecting
    /// recommended `[Keep]` items and enforcing the keep-≥1-copy invariant per
    /// [`broomie_core::analyzer::MediaDuplicateGroup`].
    ///
    /// Returns `false` and refuses selection if any matching item has
    /// `is_recommended_keep == true`, if selecting `path` would leave zero unselected
    /// copies in any group containing `path`, or if `path` is not present in
    /// [`Self::media_duplicates`].
    pub fn toggle_media_duplicate_selection(&mut self, path: &Path) -> bool {
        if self.selected_media_paths.remove(path) {
            return true;
        }
        let Some(report) = &self.media_duplicates else {
            return false;
        };
        let mut found_in_group = false;
        for group in &report.groups {
            if let Some(target_item) = group.items.iter().find(|item| item.path == path) {
                if target_item.is_recommended_keep {
                    return false;
                }
                found_in_group = true;
                let remaining_unselected = group
                    .items
                    .iter()
                    .filter(|item| {
                        item.path != path && !self.selected_media_paths.contains(&item.path)
                    })
                    .count();
                if remaining_unselected == 0 {
                    return false;
                }
            }
        }
        if !found_in_group {
            return false;
        }
        self.selected_media_paths.insert(path.to_path_buf());
        true
    }

    /// Returns `true` if `path` is currently selected in [`Self::selected_media_paths`].
    pub fn is_media_duplicate_selected(&self, path: &Path) -> bool {
        self.selected_media_paths.contains(path)
    }

    /// Converts [`Self::selected_media_paths`] into [`RiskLevel::Moderate`] [`CleanItem`]s for
    /// Trash-by-default deletion, re-verifying the keep-≥1-copy invariant per group so all
    /// copies of a group can never be returned.
    pub fn selected_media_clean_items(&self) -> Vec<CleanItem> {
        let Some(report) = &self.media_duplicates else {
            return Vec::new();
        };

        // Re-verify keep-≥1-copy invariant even if `selected_media_paths` was edited directly.
        let mut protected_keep_paths = BTreeSet::new();
        for group in &report.groups {
            let unselected_count = group
                .items
                .iter()
                .filter(|item| !self.selected_media_paths.contains(&item.path))
                .count();
            if unselected_count == 0
                && let Some(keep_item) = group
                    .items
                    .iter()
                    .find(|item| item.is_recommended_keep)
                    .or_else(|| group.items.first())
            {
                protected_keep_paths.insert(keep_item.path.clone());
            }
        }

        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        for group in &report.groups {
            let kind_label = match group.kind {
                MediaKind::Image => "Image",
                MediaKind::Audio => "Audio",
                MediaKind::Video => "Video",
            };
            for item in &group.items {
                if !self.selected_media_paths.contains(&item.path)
                    || protected_keep_paths.contains(&item.path)
                    || !seen.insert(item.path.clone())
                {
                    continue;
                }
                let file_name = item
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| item.path.to_string_lossy().into_owned());
                items.push(CleanItem {
                    id: format!("media_duplicate:{}", item.path.to_string_lossy()),
                    cleaner_id: "analyzer.media_duplicates".to_string(),
                    label: format!("Media Duplicate ({kind_label}): {file_name}"),
                    path: item.path.clone(),
                    allowed_root: item.path.parent().map(Path::to_path_buf),
                    size_bytes: item.size_bytes,
                    file_count: 1,
                    category: CleanerCategory::Duplicate,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(format!("Group {}", group.group_key)),
                });
            }
        }
        items
    }

    /// Initiates Trash-by-default cleaning for selected perceptual media duplicates.
    pub fn begin_clean_media_duplicates(&mut self, mode: DeletionMode) -> GuiCleanAction {
        let items = self.selected_media_clean_items();
        self.resolve_clean_action(items, mode)
    }

    /// Prunes paths no longer present in [`Self::media_duplicates`] and enforces the
    /// keep-≥1-copy invariant across every group.
    pub fn prune_media_selection(&mut self) {
        let Some(report) = &self.media_duplicates else {
            self.selected_media_paths.clear();
            return;
        };
        let present: BTreeSet<PathBuf> = report
            .groups
            .iter()
            .flat_map(|g| g.items.iter().map(|i| i.path.clone()))
            .collect();
        self.selected_media_paths
            .retain(|path| present.contains(path));

        for group in &report.groups {
            let unselected_count = group
                .items
                .iter()
                .filter(|item| !self.selected_media_paths.contains(&item.path))
                .count();
            if unselected_count == 0
                && let Some(keep_item) = group
                    .items
                    .iter()
                    .find(|item| item.is_recommended_keep)
                    .or_else(|| group.items.first())
            {
                self.selected_media_paths.remove(&keep_item.path);
            }
        }
    }

    /// Records a [`DiagnosticEntry`] into [`Self::diagnostic_logs`], deduplicating by live
    /// `id > 0` or recent `(level, source, message)`, keeping up to 500 newest-first entries,
    /// tracking unread errors when away from [`GuiSection::Logs`], and optionally emitting a
    /// [`GuiToast`] for warnings and errors.
    pub fn push_diagnostic(&mut self, entry: DiagnosticEntry, emit_toast: bool) {
        if entry.id > 0 && self.diagnostic_logs.iter().any(|e| e.id == entry.id) {
            return;
        }
        if let Some(existing) = self.diagnostic_logs.iter_mut().take(20).find(|e| {
            e.level == entry.level
                && e.source == entry.source
                && e.message == entry.message
                && (entry.timestamp - e.timestamp).num_seconds().abs() <= 5
        }) {
            if existing.id == 0 && entry.id > 0 {
                existing.id = entry.id;
            }
            if existing.detail.is_none() && entry.detail.is_some() {
                existing.detail = entry.detail;
            }
            return;
        }

        let level = entry.level;
        let source = entry.source.clone();
        let message = entry.message.clone();
        let detail = entry.detail.clone();

        self.diagnostic_logs.push(entry);
        sort_and_cap_diagnostics(&mut self.diagnostic_logs);

        if level == DiagnosticLevel::Error && self.section != GuiSection::Logs {
            self.unread_error_count = self.unread_error_count.saturating_add(1);
        }

        if emit_toast {
            match level {
                DiagnosticLevel::Error => {
                    self.push_toast(GuiToastLevel::Error, source, message, detail);
                }
                DiagnosticLevel::Warn => {
                    self.push_toast(GuiToastLevel::Warn, source, message, detail);
                }
                DiagnosticLevel::Info => {}
            }
        }
    }

    /// Merges historical [`DiagnosticEntry`] records (e.g. from `CoreEvent::DiagnosticLogsReady`)
    /// without spamming toast notifications or inflating unread counts.
    pub fn merge_diagnostic_logs(&mut self, entries: Vec<DiagnosticEntry>) {
        for entry in entries {
            if entry.id > 0 && self.diagnostic_logs.iter().any(|e| e.id == entry.id) {
                continue;
            }
            if let Some(existing) = self.diagnostic_logs.iter_mut().find(|e| {
                e.level == entry.level && e.source == entry.source && e.message == entry.message
            }) {
                if (existing.id == 0 || existing.id >= SYNTHETIC_DIAG_ID_BIT)
                    && entry.id > 0
                    && entry.id < SYNTHETIC_DIAG_ID_BIT
                {
                    if self.selected_log_id == Some(existing.id) {
                        self.selected_log_id = Some(entry.id);
                    }
                    existing.id = entry.id;
                }
                if existing.detail.is_none() && entry.detail.is_some() {
                    existing.detail = entry.detail;
                }
                continue;
            }
            self.diagnostic_logs.push(entry);
        }
        sort_and_cap_diagnostics(&mut self.diagnostic_logs);
    }

    /// Pushes a floating toast notification, deduplicating active toasts with the same
    /// `(level, message)` by bumping `repeat_count` and refreshing `created_at_ms`.
    pub fn push_toast(
        &mut self,
        level: GuiToastLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) {
        let source = source.into();
        let message = message.into();
        let now_ms = now_epoch_ms();

        if let Some(existing) = self
            .toasts
            .iter_mut()
            .find(|toast| toast.level == level && toast.message == message)
        {
            existing.repeat_count = existing.repeat_count.saturating_add(1);
            existing.created_at_ms = now_ms;
            if detail.is_some() {
                existing.detail = detail;
            }
            return;
        }

        let ttl_ms = match level {
            GuiToastLevel::Info | GuiToastLevel::Success => 4_000,
            GuiToastLevel::Warn => 6_000,
            GuiToastLevel::Error => 8_000,
        };
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.saturating_add(1);
        self.toasts.push(GuiToast {
            id,
            level,
            source,
            message,
            detail,
            repeat_count: 1,
            created_at_ms: now_ms,
            ttl_ms,
        });
        while self.toasts.len() > MAX_ACTIVE_TOASTS {
            self.toasts.remove(0);
        }
    }

    /// Dismisses the active toast matching `id`.
    pub fn dismiss_toast(&mut self, id: u64) {
        self.toasts.retain(|toast| toast.id != id);
    }

    /// Dismisses all active toasts.
    pub fn dismiss_all_toasts(&mut self) {
        self.toasts.clear();
    }

    /// Prunes toasts whose TTL has elapsed as of `now_ms`.
    pub fn prune_expired_toasts(&mut self, now_ms: u64) {
        self.toasts
            .retain(|toast| now_ms.saturating_sub(toast.created_at_ms) < toast.ttl_ms);
    }

    /// Sets the active severity filter for the Error Logs view.
    pub fn set_log_filter(&mut self, filter: GuiLogFilter) {
        self.log_filter = filter;
    }

    /// Selects a diagnostic log entry by `id` for detail inspection.
    pub fn select_log(&mut self, id: u64) {
        self.selected_log_id = Some(id);
    }

    /// Clears all retained diagnostic logs, selection, and unread error badge count.
    pub fn clear_diagnostics(&mut self) {
        self.diagnostic_logs.clear();
        self.selected_log_id = None;
        self.unread_error_count = 0;
    }

    /// Marks all unread diagnostic errors as read.
    pub fn mark_logs_read(&mut self) {
        self.unread_error_count = 0;
    }

    /// Returns diagnostic entries matching [`Self::log_filter`].
    pub fn filtered_diagnostics(&self) -> Vec<&DiagnosticEntry> {
        self.diagnostic_logs
            .iter()
            .filter(|entry| match self.log_filter {
                GuiLogFilter::All => true,
                GuiLogFilter::Errors => entry.level == DiagnosticLevel::Error,
                GuiLogFilter::Warnings => entry.level == DiagnosticLevel::Warn,
            })
            .collect()
    }

    /// Computes severity counts across [`Self::diagnostic_logs`].
    pub fn diagnostic_counts(&self) -> DiagnosticCounts {
        let mut counts = DiagnosticCounts::default();
        for entry in &self.diagnostic_logs {
            match entry.level {
                DiagnosticLevel::Error => counts.errors += 1,
                DiagnosticLevel::Warn => counts.warnings += 1,
                DiagnosticLevel::Info => counts.infos += 1,
            }
        }
        counts
    }

    fn prune_cleaned_outcomes(&mut self, summary: &CleanSummary) {
        let pruned_ids: BTreeSet<String> = summary
            .outcomes
            .iter()
            .filter(|outcome| {
                outcome.error.is_none() && matches!(outcome.outcome.as_str(), "Deleted" | "Trashed")
            })
            .map(|outcome| outcome.item_id.clone())
            .collect();
        if !pruned_ids.is_empty() {
            self.selected_clean_ids
                .retain(|id| !pruned_ids.contains(id));
            if let Some(scan) = &mut self.scan_summary {
                scan.items.retain(|item| !pruned_ids.contains(&item.id));
                recompute_scan_bytes(scan, &self.selected_clean_ids);
            }
            if let Some(report) = &mut self.smart_care_report {
                report
                    .safe_clean_items
                    .retain(|item| !pruned_ids.contains(&item.id));
                let mut dedup_safe = report.safe_clean_items.clone();
                deduplicate_overlapping_prune_items(&mut dedup_safe);
                report.safe_reclaimable_bytes = dedup_safe
                    .iter()
                    .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            }
        }

        let pruned_paths: BTreeSet<PathBuf> = summary
            .outcomes
            .iter()
            .filter(|outcome| {
                outcome.error.is_none() && matches!(outcome.outcome.as_str(), "Deleted" | "Trashed")
            })
            .map(|outcome| outcome.path.clone())
            .collect();
        if !pruned_paths.is_empty() {
            self.large_files
                .retain(|entry| !pruned_paths.contains(&entry.path));
            self.selected_large_paths
                .retain(|path| !pruned_paths.contains(path));
            self.selected_media_paths
                .retain(|path| !pruned_paths.contains(path));
            if let Some(report) = &mut self.media_duplicates {
                for group in &mut report.groups {
                    group
                        .items
                        .retain(|item| !pruned_paths.contains(&item.path));
                    if !group.items.is_empty()
                        && !group.items.iter().any(|item| item.is_recommended_keep)
                    {
                        group.items[0].is_recommended_keep = true;
                    }
                    group.wasted_bytes = group
                        .items
                        .iter()
                        .filter(|item| !item.is_recommended_keep)
                        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
                }
                report.groups.retain(|group| group.items.len() >= 2);
                report.total_wasted_bytes = report
                    .groups
                    .iter()
                    .fold(0u64, |acc, group| acc.saturating_add(group.wasted_bytes));
            }
            self.prune_media_selection();
        }
    }

    fn record_clean_failures(
        &mut self,
        source: &str,
        fallback_message: &str,
        summary: &CleanSummary,
    ) {
        let mut recorded_any = false;
        for outcome in &summary.outcomes {
            if outcome.error.is_some() || outcome.outcome.eq_ignore_ascii_case("failed") {
                recorded_any = true;
                let err_text = outcome.error.as_deref().unwrap_or("Unknown clean failure");
                let entry = self.make_diagnostic(
                    DiagnosticLevel::Error,
                    source,
                    format!("Failed to clean {}: {err_text}", outcome.path.display()),
                    Some(format!(
                        "item_id={}\noutcome={}\nerror={err_text}",
                        outcome.item_id, outcome.outcome
                    )),
                );
                self.push_diagnostic(entry, false);
            }
        }
        if !recorded_any {
            let entry = self.make_diagnostic(
                DiagnosticLevel::Error,
                source,
                fallback_message.to_string(),
                None,
            );
            self.push_diagnostic(entry, false);
        }
    }

    fn make_diagnostic(
        &mut self,
        level: DiagnosticLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) -> DiagnosticEntry {
        let seq = self.next_synthetic_diag_id;
        self.next_synthetic_diag_id = self.next_synthetic_diag_id.saturating_add(1);
        DiagnosticEntry {
            id: SYNTHETIC_DIAG_ID_BIT | seq,
            timestamp: Utc::now(),
            level,
            source: source.into(),
            message: message.into(),
            detail,
        }
    }
}

fn sort_and_cap_diagnostics(entries: &mut Vec<DiagnosticEntry>) {
    entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    entries.truncate(MAX_DIAGNOSTIC_LOGS);
}

/// Returns the current UNIX epoch timestamp in milliseconds.
pub fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn recompute_scan_bytes(scan: &mut ScanSummary, selected_ids: &BTreeSet<String>) {
    let mut dedup_all = scan.items.clone();
    deduplicate_overlapping_prune_items(&mut dedup_all);
    scan.total_bytes = dedup_all
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut dedup_selected: Vec<CleanItem> = scan
        .items
        .iter()
        .filter(|item| selected_ids.contains(&item.id))
        .cloned()
        .collect();
    deduplicate_overlapping_prune_items(&mut dedup_selected);
    scan.selected_bytes = dedup_selected
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
}

fn merge_scan_summary(existing: Option<ScanSummary>, incoming: ScanSummary) -> ScanSummary {
    let Some(prev) = existing else {
        return incoming;
    };

    let mut merged_items = match incoming.profile {
        ScanProfile::Deep => return incoming,
        ScanProfile::Quick => {
            let mut kept: Vec<CleanItem> = prev
                .items
                .into_iter()
                .filter(|item| is_dev_category(item.category))
                .collect();
            kept.extend(incoming.items);
            kept
        }
        ScanProfile::Dev => {
            let mut kept: Vec<CleanItem> = prev
                .items
                .into_iter()
                .filter(|item| !is_dev_category(item.category))
                .collect();
            kept.extend(incoming.items);
            kept
        }
    };

    let mut dedup_all = merged_items.clone();
    deduplicate_overlapping_prune_items(&mut dedup_all);
    let total_bytes = dedup_all
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut dedup_selected: Vec<CleanItem> = merged_items
        .iter()
        .filter(|item| item.selected_by_default)
        .cloned()
        .collect();
    deduplicate_overlapping_prune_items(&mut dedup_selected);
    let selected_bytes = dedup_selected
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    merged_items.sort_by(|a, b| a.id.cmp(&b.id));

    ScanSummary {
        profile: incoming.profile,
        items: merged_items,
        total_bytes,
        selected_bytes,
        duration_ms: incoming.duration_ms,
    }
}

fn is_dev_category(category: CleanerCategory) -> bool {
    matches!(
        category,
        CleanerCategory::DevGlobal | CleanerCategory::DevProject | CleanerCategory::AiAgent
    )
}

fn push_agent_rows(node: &AgentNode, depth: usize, out: &mut Vec<FlatAgentRow>) {
    out.push(FlatAgentRow {
        depth,
        pid: node.pid,
        name: node.name.clone(),
        harness_id: node.harness_id.clone(),
        role_label: format_agent_role(node.role).to_string(),
        state: node.state,
        cpu_percent: node.cpu_percent,
        memory_bytes: node.memory_bytes,
        git_branch: node.git_branch.clone(),
        listening_ports: node.listening_ports.clone(),
        reason: node.reason.clone(),
    });
    for child in &node.children {
        push_agent_rows(child, depth + 1, out);
    }
}

/// Formats an OS kind into a concise human-readable label.
pub fn format_os(os: &OsKind) -> String {
    match os {
        OsKind::Linux(distro) => match distro {
            LinuxDistro::Arch => "Linux (Arch Linux)".to_string(),
            LinuxDistro::Omarchy => "Linux (Omarchy)".to_string(),
            LinuxDistro::Debian => "Linux (Debian)".to_string(),
            LinuxDistro::Ubuntu => "Linux (Ubuntu)".to_string(),
            LinuxDistro::Fedora => "Linux (Fedora)".to_string(),
            LinuxDistro::NixOs => "Linux (NixOS)".to_string(),
            LinuxDistro::OpenSuse => "Linux (openSUSE)".to_string(),
            LinuxDistro::Alpine => "Linux (Alpine Linux)".to_string(),
            LinuxDistro::Other(name) => format!("Linux ({name})"),
        },
        OsKind::MacOs { version } => {
            if version.is_empty() {
                "macOS".to_string()
            } else {
                format!("macOS {version}")
            }
        }
        OsKind::Windows { build } => {
            if build.is_empty() {
                "Windows".to_string()
            } else {
                format!("Windows {build}")
            }
        }
    }
}

/// Formats a [`PrivilegeLevel`] into a human-readable label.
pub fn format_privilege_level(privilege: PrivilegeLevel) -> &'static str {
    match privilege {
        PrivilegeLevel::User => "Standard User",
        PrivilegeLevel::Root => "Root (Elevated)",
        PrivilegeLevel::Administrator => "Administrator",
    }
}

/// Formats a [`ScanProfile`] into a human-readable label.
pub fn format_scan_profile(profile: ScanProfile) -> &'static str {
    match profile {
        ScanProfile::Quick => "Quick",
        ScanProfile::Dev => "Developer",
        ScanProfile::Deep => "Deep",
    }
}

/// Formats a [`DeletionMode`] into a human-readable label.
pub fn format_deletion_mode(mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => "Dry Run",
        DeletionMode::Trash => "Trash",
        DeletionMode::Permanent => "Permanent",
        DeletionMode::Shred => "Shred",
    }
}

/// Formats a [`CleanerCategory`] into a human-readable label.
pub fn format_cleaner_category(category: CleanerCategory) -> &'static str {
    match category {
        CleanerCategory::System => "System",
        CleanerCategory::Browser => "Browser",
        CleanerCategory::App => "Application",
        CleanerCategory::DevGlobal => "Dev Toolchain",
        CleanerCategory::DevProject => "Project Artifact",
        CleanerCategory::Privacy => "Privacy",
        CleanerCategory::AiAgent => "AI Agent",
        CleanerCategory::Remnant => "App Remnant",
        CleanerCategory::Duplicate => "Duplicate",
        CleanerCategory::Disk => "Disk",
    }
}

/// Formats a [`RiskLevel`] into a human-readable label.
pub fn format_risk_level(risk: RiskLevel) -> &'static str {
    match risk {
        RiskLevel::Safe => "Safe",
        RiskLevel::Moderate => "Moderate",
        RiskLevel::Caution => "Caution",
    }
}

/// Formats an [`AgentRole`] into a human-readable label.
pub fn format_agent_role(role: AgentRole) -> &'static str {
    match role {
        AgentRole::Harness => "Agent Harness",
        AgentRole::McpServer => "MCP Server",
        AgentRole::HeadlessBrowser => "Headless Browser",
        AgentRole::Lsp => "Language Server",
        AgentRole::DevServer => "Dev Server",
        AgentRole::Helper => "Helper",
    }
}

/// Formats an [`OptimizationCategory`] into a human-readable label.
pub fn format_optimization_category(category: OptimizationCategory) -> &'static str {
    match category {
        OptimizationCategory::Storage => "Storage",
        OptimizationCategory::Filesystem => "Filesystem",
        OptimizationCategory::Virtualization => "Virtualization",
        OptimizationCategory::System => "System",
        OptimizationCategory::Memory => "Memory",
        OptimizationCategory::Container => "Container",
        OptimizationCategory::Developer => "Developer",
    }
}

/// Formats an [`OptimizationRisk`] into a human-readable label.
pub fn format_optimization_risk(risk: OptimizationRisk) -> &'static str {
    match risk {
        OptimizationRisk::Safe => "Safe",
        OptimizationRisk::Moderate => "Moderate",
        OptimizationRisk::Caution => "Caution",
    }
}

/// Formats an [`OptimizationOutcome`] into a human-readable label.
pub fn format_optimization_outcome(outcome: OptimizationOutcome) -> &'static str {
    match outcome {
        OptimizationOutcome::Applied => "Applied",
        OptimizationOutcome::DryRun => "Dry Run",
        OptimizationOutcome::Unchanged => "Unchanged",
        OptimizationOutcome::Skipped => "Skipped",
        OptimizationOutcome::Unavailable => "Unavailable",
        OptimizationOutcome::Attention => "Attention",
        OptimizationOutcome::Failed => "Failed",
    }
}

/// Formats a [`RemnantKind`] into a human-readable label.
pub fn format_remnant_kind(kind: RemnantKind) -> &'static str {
    match kind {
        RemnantKind::Config => "Config",
        RemnantKind::Cache => "Cache",
        RemnantKind::Data => "Data",
        RemnantKind::Log => "Log",
        RemnantKind::LaunchAgent => "LaunchAgent",
    }
}

/// Formats a [`RemnantConfidence`] into a human-readable label.
pub fn format_remnant_confidence(confidence: RemnantConfidence) -> &'static str {
    match confidence {
        RemnantConfidence::Low => "Low",
        RemnantConfidence::Medium => "Medium",
        RemnantConfidence::High => "High",
    }
}

/// Formats a byte count into human-readable IEC units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let value = bytes as f64;
    if value >= TIB {
        format!("{:.2} TiB", value / TIB)
    } else if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a signed byte delta with explicit sign prefix.
pub fn format_signed_bytes(delta: i64) -> String {
    if delta < 0 {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    } else if delta > 0 {
        format!("+{}", format_bytes(delta.unsigned_abs()))
    } else {
        "0 B".to_string()
    }
}

/// Formats a byte rate per second into human-readable units.
pub fn format_rate(bytes_per_sec: f64) -> String {
    let clamped = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    format!("{}/s", format_bytes(clamped as u64))
}

/// Formats a [`ProjectActivityStatus`] badge when present.
pub fn format_activity(activity: Option<&ProjectActivityStatus>) -> &'static str {
    match activity {
        Some(ProjectActivityStatus::Stale { .. }) => "Stale",
        Some(ProjectActivityStatus::Recent { .. }) => "Recent",
        Some(ProjectActivityStatus::Active { .. }) => "Active",
        None => "Standard",
    }
}

/// Formats an [`AgentState`] into a readable badge string.
pub fn format_agent_state(state: AgentState) -> &'static str {
    match state {
        AgentState::Active => "Active",
        AgentState::TrueZombie => "TrueZombie",
        AgentState::OrphanedHelper => "OrphanedHelper",
        AgentState::Runaway => "Runaway",
    }
}

/// Formats an [`AutoStartBackend`] into an OS-native human-readable mechanism label.
pub fn format_autostart_backend(backend: AutoStartBackend) -> &'static str {
    match backend {
        AutoStartBackend::LinuxXdgAutostart => "Linux XDG Autostart",
        AutoStartBackend::MacOsLaunchAgent => "macOS LaunchAgent",
        AutoStartBackend::WindowsRegistryRun => "Windows Registry Run",
    }
}

/// Formats an [`AutoStartMode`] into a human-readable launch mode label.
pub fn format_autostart_mode(mode: AutoStartMode) -> &'static str {
    match mode {
        AutoStartMode::Daemon => "Daemon (Background)",
        AutoStartMode::Gui => "Desktop App",
        AutoStartMode::Sentinel => "Sentinel Watcher",
    }
}

/// Formats a [`BackendMode`] into a compact human-readable runtime mode badge label.
pub fn format_runtime_mode_badge(mode: &BackendMode) -> String {
    match mode {
        BackendMode::Standalone => "Standalone".to_string(),
        BackendMode::Daemon {
            pid, active_jobs, ..
        } => {
            if *active_jobs == 0 {
                format!("Daemon • PID {pid}")
            } else {
                let job_word = if *active_jobs == 1 { "job" } else { "jobs" };
                format!("Daemon • PID {pid} • {active_jobs} {job_word}")
            }
        }
    }
}

/// Computes the `(enabled, mode)` arguments for toggling OS login auto-start from `state`.
///
/// Enabling from a disabled state defaults to [`AutoStartMode::Daemon`]; disabling preserves the
/// currently configured mode when known.
pub fn next_autostart_toggle_target(state: &GuiState) -> (bool, AutoStartMode) {
    let enabled = state
        .auto_start_status
        .as_ref()
        .map(|st| st.enabled)
        .unwrap_or(state.config.start_with_system);
    let next_enabled = !enabled;
    let mode = match &state.auto_start_status {
        Some(st) if st.enabled => st.mode,
        _ => AutoStartMode::Daemon,
    };
    (next_enabled, mode)
}
