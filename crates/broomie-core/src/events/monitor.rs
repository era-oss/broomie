//! Monitor domain commands, events, and DTOs.

#[allow(unused_imports)]
use broomie_analyzer::*;
#[allow(unused_imports)]
use broomie_cleaners::*;
#[allow(unused_imports)]
use broomie_monitor::*;
#[allow(unused_imports)]
use broomie_platform::*;
#[allow(unused_imports)]
use broomie_recovery::*;
#[allow(unused_imports)]
use broomie_storage::*;
#[allow(unused_imports)]
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[allow(unused_imports)]
use std::path::PathBuf;

use super::{CoreCommand, CoreEvent};
#[allow(unused_imports)]
use crate::autostart::{AutoStartMode, AutoStartStatus};
use crate::backup_drill::{BackupDrillReport, BackupDrillRequest};
#[allow(unused_imports)]
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
#[allow(unused_imports)]
use crate::diagnostics::DiagnosticEntry;
#[allow(unused_imports)]
use crate::explainer::{ExplainerKind, PlainEnglishExplanation};
#[allow(unused_imports)]
use crate::hidden_insights::{HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult};
#[allow(unused_imports)]
use crate::optimizer::{OptimizationApplyResult, OptimizationRecommendation, OptimizationReport};
#[allow(unused_imports)]
use crate::plan::CleanupPlan;
#[allow(unused_imports)]
use crate::proposal::{SignedCleanupProposal, VerifiedProposalInspection};
#[allow(unused_imports)]
use crate::remote_upgrade::{RemoteUpgradePlan, RemoteUpgradeReport};
#[allow(unused_imports)]
use crate::slim::{SlimCandidate, SlimExecutionOutcome};
#[allow(unused_imports)]
use crate::smart_care::{SmartCareApplyResult, SmartCareReport};
#[allow(unused_imports)]
use crate::touchid::TouchIdStatus;
#[allow(unused_imports)]
use crate::update::{UpdateApplyResult, UpdateCheckResult, UpdatePackage};
#[allow(unused_imports)]
use crate::update_install::UpdateProgress;
#[allow(unused_imports)]
use crate::upgrade::UniversalUpgradeApplyResult;

/// Result returned when executing an on-demand OTLP/HTTP metrics test push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpPushReport {
    /// Whether the OTLP collector responded with a 2xx status.
    pub succeeded: bool,
    /// Collector HTTP status code when an HTTP response was received.
    pub status_code: Option<u16>,
    /// Number of OTLP metric families serialized into the batch.
    pub metrics_sent: usize,
    /// Secret-free display summary of the configured OTLP endpoint.
    pub endpoint: String,
    /// Human-readable status or error reason (secret-free).
    pub message: String,
    /// Timestamp when the push completed.
    pub pushed_at: DateTime<Utc>,
}

/// Per-sink outcome returned by an on-demand alert sink test send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSinkTestStatus {
    /// Zero-based index inside `config.alert_sinks`.
    pub sink_index: usize,
    /// Sink backend kind (`"ntfy"`, `"gotify"`, `"discord"`, `"telegram"`, `"slack"`, `"generic_webhook"`).
    pub sink_kind: String,
    /// Secret-free redacted endpoint/target summary.
    pub redacted_target: String,
    /// Whether delivery succeeded (`true` on HTTP 2xx).
    pub succeeded: bool,
    /// HTTP status code returned by the sink when available.
    pub status_code: Option<u16>,
    /// Concise status/error detail.
    pub message: String,
}

/// On-demand live Wi-Fi, network interface & LAN neighbor snapshot sampled when inspecting Monitor > Network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkContextSnapshot {
    /// Active wireless link observations (SSID, BSSID, security, RSSI dBm, channel).
    #[serde(default)]
    pub wifi: Vec<WifiConnectionObservation>,
    /// Discovered LAN ARP / neighbor cache entries (`IP`, `MAC`, `Interface`).
    #[serde(default)]
    pub lan_neighbors: Vec<LanNeighborEntry>,
    /// Active host network interface summaries (IPv4/IPv6, gateway, DNS, link speed).
    #[serde(default)]
    pub interfaces: Vec<NetworkInterfaceSummary>,
    /// DNS Encryption Posture Audit (plaintext UDP:53 vs DoH/DoT/DoQ + resolver ASN/country).
    #[serde(default)]
    pub dns_posture: Option<broomie_monitor::DnsPostureAuditReport>,
    /// Active Tailscale Serve / Funnel port exposures for `Dev Listening Ports` badges.
    #[serde(default)]
    pub tailscale_exposures: Vec<broomie_monitor::TailscaleServeExposure>,
    /// Cached external public IP address when sampled via `SamplePublicIp`.
    #[serde(default)]
    pub public_ip: Option<String>,
    /// UTC timestamp when `public_ip` was last sampled.
    #[serde(default)]
    pub public_ip_updated_at: Option<DateTime<Utc>>,
    /// Cached lightweight TCP connect latency probe result.
    #[serde(default)]
    pub latency: Option<broomie_monitor::NetworkLatencySnapshot>,
    /// Capture timestamp.
    pub sampled_at: DateTime<Utc>,
}

/// Bounded maximum number of automation/anomaly events kept in GUI/TUI timelines.
pub const MAX_AUTOMATION_TIMELINE_LEN: usize = 200;

/// Unified chronological automation/telemetry event recorded for Monitor timelines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomationEvent {
    /// UTC timestamp when the event occurred.
    pub timestamp: DateTime<Utc>,
    /// Source category (`"trigger"`, `"probalance"`, `"anomaly"`, `"app_sleep"`).
    pub kind: String,
    /// Concise human-readable title.
    pub title: String,
    /// Explanatory detail line.
    pub detail: String,
    /// Severity level (`Info`, `Warning`, `Critical`).
    pub severity: AlertSeverity,
}

/// Monitor-scoped subset of [`CoreCommand`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MonitorCommand {
    SampleResources,
    SampleResourcesLite,
    ListSentinelEvents {
        limit: usize,
    },
    SentinelStatus,
    InstallSentinelService,
    UninstallSentinelService,
    TakeJunkSnapshot,
    GenerateJunkReport {
        since_hours: i64,
    },
    InstallRadarTimer {
        interval_minutes: u64,
    },
    UninstallRadarTimer,
    RadarTimerStatus,
    AcknowledgeSentinelEvent {
        id: i64,
    },
    SampleHardwareHealth,
    SampleProcessNetwork {
        top: usize,
    },
    SamplePredictiveSmart,
    SampleProcessBandwidth {
        enable_packet_probe: Option<bool>,
    },
    SampleDeepSensors,
    ProfileBootTime,
    BuildCausalForensicsGraph {
        since_hours: i64,
    },
    ListTriggerRules,
    UpsertTriggerRule {
        rule: TriggerRuleRecord,
    },
    DeleteTriggerRule {
        id: String,
    },
    EvaluateTriggersNow,
    SampleNetworkTimeline {
        since_hours: i64,
        bucket_secs: u32,
        process_filter: Option<String>,
        country_filter: Option<String>,
    },
    SampleNetworkAnomalies,
    ExportNetworkPcap {
        out_path: PathBuf,
        max_packets: usize,
    },
    InspectNetworkPcap {
        path: PathBuf,
        limit: usize,
    },
    ProbeSmartStoryAndBenchmark {
        #[serde(default)]
        device_id: Option<String>,
        #[serde(default)]
        run_benchmark: bool,
        #[serde(default)]
        benchmark_dir: Option<PathBuf>,
    },
    ExportRmaDiagnosticBundle {
        out_path: PathBuf,
        #[serde(default)]
        device_id: Option<String>,
    },
    AuditBackups,
    InspectProcessDetail {
        pid: u32,
    },
    QuitProcess {
        pid: u32,
        force: bool,
    },
    ExportMonitorSnapshot {
        path: PathBuf,
        format: MonitorExportFormat,
    },
    PushOtlpMetricsNow,
    TestAlertSinksNow,
    SampleNetworkContext,
    SamplePublicIp {
        force: bool,
    },
    GetNetworkUsage,
    ResetNetworkUsage,
    ExportNetworkUsageReport {
        path: PathBuf,
        format: broomie_monitor::NetworkUsageExportFormat,
    },
    SampleSleepBlockers,
    SampleSocketInspection,
    SampleBootProfileDeltas,
    ExportBootProfileCsv {
        path: PathBuf,
    },
    InspectLiveLocalLlms,
    UnloadLocalLlmModel {
        runtime: LocalLlmRuntimeKind,
        model_name: String,
        dry_run: bool,
    },
    RunBackupDrill(BackupDrillRequest),
    ListBackupDrillRuns {
        #[serde(default)]
        tool_kind: Option<String>,
        limit: usize,
    },
    AuditBackupCoverage,
    QuerySmartHistory {
        #[serde(default)]
        device_id: Option<String>,
        limit: usize,
    },
    RunSmartSurfaceScan {
        source_path: PathBuf,
        #[serde(default)]
        options: SurfaceScanOptions,
    },
}

impl From<MonitorCommand> for CoreCommand {
    fn from(cmd: MonitorCommand) -> Self {
        match cmd {
            MonitorCommand::SampleResources => Self::SampleResources,
            MonitorCommand::SampleResourcesLite => Self::SampleResourcesLite,
            MonitorCommand::ListSentinelEvents { limit } => Self::ListSentinelEvents { limit },
            MonitorCommand::SentinelStatus => Self::SentinelStatus,
            MonitorCommand::InstallSentinelService => Self::InstallSentinelService,
            MonitorCommand::UninstallSentinelService => Self::UninstallSentinelService,
            MonitorCommand::TakeJunkSnapshot => Self::TakeJunkSnapshot,
            MonitorCommand::GenerateJunkReport { since_hours } => {
                Self::GenerateJunkReport { since_hours }
            }
            MonitorCommand::InstallRadarTimer { interval_minutes } => {
                Self::InstallRadarTimer { interval_minutes }
            }
            MonitorCommand::UninstallRadarTimer => Self::UninstallRadarTimer,
            MonitorCommand::RadarTimerStatus => Self::RadarTimerStatus,
            MonitorCommand::AcknowledgeSentinelEvent { id } => {
                Self::AcknowledgeSentinelEvent { id }
            }
            MonitorCommand::SampleHardwareHealth => Self::SampleHardwareHealth,
            MonitorCommand::SampleProcessNetwork { top } => Self::SampleProcessNetwork { top },
            MonitorCommand::SamplePredictiveSmart => Self::SamplePredictiveSmart,
            MonitorCommand::SampleProcessBandwidth {
                enable_packet_probe,
            } => Self::SampleProcessBandwidth {
                enable_packet_probe,
            },
            MonitorCommand::SampleDeepSensors => Self::SampleDeepSensors,
            MonitorCommand::ProfileBootTime => Self::ProfileBootTime,
            MonitorCommand::BuildCausalForensicsGraph { since_hours } => {
                Self::BuildCausalForensicsGraph { since_hours }
            }
            MonitorCommand::ListTriggerRules => Self::ListTriggerRules,
            MonitorCommand::UpsertTriggerRule { rule } => Self::UpsertTriggerRule { rule },
            MonitorCommand::DeleteTriggerRule { id } => Self::DeleteTriggerRule { id },
            MonitorCommand::EvaluateTriggersNow => Self::EvaluateTriggersNow,
            MonitorCommand::SampleNetworkTimeline {
                since_hours,
                bucket_secs,
                process_filter,
                country_filter,
            } => Self::SampleNetworkTimeline {
                since_hours,
                bucket_secs,
                process_filter,
                country_filter,
            },
            MonitorCommand::SampleNetworkAnomalies => Self::SampleNetworkAnomalies,
            MonitorCommand::ExportNetworkPcap {
                out_path,
                max_packets,
            } => Self::ExportNetworkPcap {
                out_path,
                max_packets,
            },
            MonitorCommand::InspectNetworkPcap { path, limit } => {
                Self::InspectNetworkPcap { path, limit }
            }
            MonitorCommand::ProbeSmartStoryAndBenchmark {
                device_id,
                run_benchmark,
                benchmark_dir,
            } => Self::ProbeSmartStoryAndBenchmark {
                device_id,
                run_benchmark,
                benchmark_dir,
            },
            MonitorCommand::ExportRmaDiagnosticBundle {
                out_path,
                device_id,
            } => Self::ExportRmaDiagnosticBundle {
                out_path,
                device_id,
            },
            MonitorCommand::AuditBackups => Self::AuditBackups,
            MonitorCommand::InspectProcessDetail { pid } => Self::InspectProcessDetail { pid },
            MonitorCommand::QuitProcess { pid, force } => Self::QuitProcess { pid, force },
            MonitorCommand::ExportMonitorSnapshot { path, format } => {
                Self::ExportMonitorSnapshot { path, format }
            }
            MonitorCommand::PushOtlpMetricsNow => Self::PushOtlpMetricsNow,
            MonitorCommand::TestAlertSinksNow => Self::TestAlertSinksNow,
            MonitorCommand::SampleNetworkContext => Self::SampleNetworkContext,
            MonitorCommand::SamplePublicIp { force } => Self::SamplePublicIp { force },
            MonitorCommand::GetNetworkUsage => Self::GetNetworkUsage,
            MonitorCommand::ResetNetworkUsage => Self::ResetNetworkUsage,
            MonitorCommand::ExportNetworkUsageReport { path, format } => {
                Self::ExportNetworkUsageReport { path, format }
            }
            MonitorCommand::SampleSleepBlockers => Self::SampleSleepBlockers,
            MonitorCommand::SampleSocketInspection => Self::SampleSocketInspection,
            MonitorCommand::SampleBootProfileDeltas => Self::SampleBootProfileDeltas,
            MonitorCommand::ExportBootProfileCsv { path } => Self::ExportBootProfileCsv { path },
            MonitorCommand::InspectLiveLocalLlms => Self::InspectLiveLocalLlms,
            MonitorCommand::UnloadLocalLlmModel {
                runtime,
                model_name,
                dry_run,
            } => Self::UnloadLocalLlmModel {
                runtime,
                model_name,
                dry_run,
            },
            MonitorCommand::RunBackupDrill(req) => Self::RunBackupDrill(req),
            MonitorCommand::ListBackupDrillRuns { tool_kind, limit } => {
                Self::ListBackupDrillRuns { tool_kind, limit }
            }
            MonitorCommand::AuditBackupCoverage => Self::AuditBackupCoverage,
            MonitorCommand::QuerySmartHistory { device_id, limit } => {
                Self::QuerySmartHistory { device_id, limit }
            }
            MonitorCommand::RunSmartSurfaceScan {
                source_path,
                options,
            } => Self::RunSmartSurfaceScan {
                source_path,
                options,
            },
        }
    }
}

impl TryFrom<CoreCommand> for MonitorCommand {
    type Error = CoreCommand;

    fn try_from(cmd: CoreCommand) -> Result<Self, Self::Error> {
        match cmd {
            CoreCommand::SampleResources => Ok(Self::SampleResources),
            CoreCommand::SampleResourcesLite => Ok(Self::SampleResourcesLite),
            CoreCommand::ListSentinelEvents { limit } => Ok(Self::ListSentinelEvents { limit }),
            CoreCommand::SentinelStatus => Ok(Self::SentinelStatus),
            CoreCommand::InstallSentinelService => Ok(Self::InstallSentinelService),
            CoreCommand::UninstallSentinelService => Ok(Self::UninstallSentinelService),
            CoreCommand::TakeJunkSnapshot => Ok(Self::TakeJunkSnapshot),
            CoreCommand::GenerateJunkReport { since_hours } => {
                Ok(Self::GenerateJunkReport { since_hours })
            }
            CoreCommand::InstallRadarTimer { interval_minutes } => {
                Ok(Self::InstallRadarTimer { interval_minutes })
            }
            CoreCommand::UninstallRadarTimer => Ok(Self::UninstallRadarTimer),
            CoreCommand::RadarTimerStatus => Ok(Self::RadarTimerStatus),
            CoreCommand::AcknowledgeSentinelEvent { id } => {
                Ok(Self::AcknowledgeSentinelEvent { id })
            }
            CoreCommand::SampleHardwareHealth => Ok(Self::SampleHardwareHealth),
            CoreCommand::SampleProcessNetwork { top } => Ok(Self::SampleProcessNetwork { top }),
            CoreCommand::SamplePredictiveSmart => Ok(Self::SamplePredictiveSmart),
            CoreCommand::SampleProcessBandwidth {
                enable_packet_probe,
            } => Ok(Self::SampleProcessBandwidth {
                enable_packet_probe,
            }),
            CoreCommand::SampleDeepSensors => Ok(Self::SampleDeepSensors),
            CoreCommand::ProfileBootTime => Ok(Self::ProfileBootTime),
            CoreCommand::BuildCausalForensicsGraph { since_hours } => {
                Ok(Self::BuildCausalForensicsGraph { since_hours })
            }
            CoreCommand::ListTriggerRules => Ok(Self::ListTriggerRules),
            CoreCommand::UpsertTriggerRule { rule } => Ok(Self::UpsertTriggerRule { rule }),
            CoreCommand::DeleteTriggerRule { id } => Ok(Self::DeleteTriggerRule { id }),
            CoreCommand::EvaluateTriggersNow => Ok(Self::EvaluateTriggersNow),
            CoreCommand::SampleNetworkTimeline {
                since_hours,
                bucket_secs,
                process_filter,
                country_filter,
            } => Ok(Self::SampleNetworkTimeline {
                since_hours,
                bucket_secs,
                process_filter,
                country_filter,
            }),
            CoreCommand::SampleNetworkAnomalies => Ok(Self::SampleNetworkAnomalies),
            CoreCommand::ExportNetworkPcap {
                out_path,
                max_packets,
            } => Ok(Self::ExportNetworkPcap {
                out_path,
                max_packets,
            }),
            CoreCommand::InspectNetworkPcap { path, limit } => {
                Ok(Self::InspectNetworkPcap { path, limit })
            }
            CoreCommand::ProbeSmartStoryAndBenchmark {
                device_id,
                run_benchmark,
                benchmark_dir,
            } => Ok(Self::ProbeSmartStoryAndBenchmark {
                device_id,
                run_benchmark,
                benchmark_dir,
            }),
            CoreCommand::ExportRmaDiagnosticBundle {
                out_path,
                device_id,
            } => Ok(Self::ExportRmaDiagnosticBundle {
                out_path,
                device_id,
            }),
            CoreCommand::AuditBackups => Ok(Self::AuditBackups),
            CoreCommand::InspectProcessDetail { pid } => Ok(Self::InspectProcessDetail { pid }),
            CoreCommand::QuitProcess { pid, force } => Ok(Self::QuitProcess { pid, force }),
            CoreCommand::ExportMonitorSnapshot { path, format } => {
                Ok(Self::ExportMonitorSnapshot { path, format })
            }
            CoreCommand::PushOtlpMetricsNow => Ok(Self::PushOtlpMetricsNow),
            CoreCommand::TestAlertSinksNow => Ok(Self::TestAlertSinksNow),
            CoreCommand::SampleNetworkContext => Ok(Self::SampleNetworkContext),
            CoreCommand::SamplePublicIp { force } => Ok(Self::SamplePublicIp { force }),
            CoreCommand::GetNetworkUsage => Ok(Self::GetNetworkUsage),
            CoreCommand::ResetNetworkUsage => Ok(Self::ResetNetworkUsage),
            CoreCommand::ExportNetworkUsageReport { path, format } => {
                Ok(Self::ExportNetworkUsageReport { path, format })
            }
            CoreCommand::SampleSleepBlockers => Ok(Self::SampleSleepBlockers),
            CoreCommand::SampleSocketInspection => Ok(Self::SampleSocketInspection),
            CoreCommand::SampleBootProfileDeltas => Ok(Self::SampleBootProfileDeltas),
            CoreCommand::ExportBootProfileCsv { path } => Ok(Self::ExportBootProfileCsv { path }),
            CoreCommand::InspectLiveLocalLlms => Ok(Self::InspectLiveLocalLlms),
            CoreCommand::UnloadLocalLlmModel {
                runtime,
                model_name,
                dry_run,
            } => Ok(Self::UnloadLocalLlmModel {
                runtime,
                model_name,
                dry_run,
            }),
            CoreCommand::RunBackupDrill(req) => Ok(Self::RunBackupDrill(req)),
            CoreCommand::ListBackupDrillRuns { tool_kind, limit } => {
                Ok(Self::ListBackupDrillRuns { tool_kind, limit })
            }
            CoreCommand::AuditBackupCoverage => Ok(Self::AuditBackupCoverage),
            CoreCommand::QuerySmartHistory { device_id, limit } => {
                Ok(Self::QuerySmartHistory { device_id, limit })
            }
            CoreCommand::RunSmartSurfaceScan {
                source_path,
                options,
            } => Ok(Self::RunSmartSurfaceScan {
                source_path,
                options,
            }),
            other => Err(other),
        }
    }
}

/// Monitor-scoped subset of [`CoreEvent`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MonitorEvent {
    ResourceTick(Box<ResourceSnapshot>),
    SentinelEventsReady(Vec<SentinelEventRecord>),
    SentinelStatusReady(SentinelStatus),
    JunkSnapshotSaved {
        count: usize,
    },
    JunkReportReady(JunkReport),
    RadarTimerUpdated(TimerStatus),
    HardwareHealthReady(HardwareHealthSnapshot),
    ProcessNetworkReady(Vec<ProcessSocketSummary>),
    SentinelEventAcknowledged {
        id: i64,
    },
    PredictiveSmartReady {
        reports: Vec<SmartPredictiveReport>,
        trends: Vec<SmartTrendDelta>,
    },
    ProcessBandwidthReady(Box<ProcessBandwidthSnapshot>),
    DeepSensorsReady(Box<DeepSensorsSnapshot>),
    BootProfileReady(Box<BootProfileReport>),
    CausalForensicsReady(Box<CausalForensicsGraph>),
    TriggerRulesReady(Vec<TriggerRuleRecord>),
    TriggersEvaluated(Vec<TriggerAlertEvent>),
    NetworkTimelineReady(Box<NetworkTimelineReport>),
    NetworkAnomaliesReady(Vec<NetworkAnomalyAlert>),
    NetworkPcapExported {
        out_path: PathBuf,
        packet_count: usize,
        bytes_written: u64,
    },
    NetworkPcapInspected(Box<PcapInspectReport>),
    SmartStoryAndBenchmarkReady {
        stories: Vec<SmartStoryReport>,
        benchmark: Option<SsdTrimAndBenchmarkReport>,
    },
    SmartFailureTransitionAlert {
        device_id: String,
        previous_grade: SmartHealthGrade,
        new_grade: SmartHealthGrade,
        reasons: Vec<String>,
    },
    RmaDiagnosticBundleExported {
        out_path: PathBuf,
        device_count: usize,
    },
    BackupsAudited(Box<BackupHealthReport>),
    ProcessDetailReady(Box<ProcessDetailSnapshot>),
    ProcessQuitResult {
        pid: u32,
        force: bool,
        succeeded: bool,
        message: String,
    },
    MonitorSnapshotExported {
        path: PathBuf,
        format: MonitorExportFormat,
        bytes_written: u64,
    },
    OtlpPushCompleted(OtlpPushReport),
    AlertSinksTested {
        results: Vec<AlertSinkTestStatus>,
        tested_at: DateTime<Utc>,
    },
    NetworkContextReady(Box<NetworkContextSnapshot>),
    PublicIpReady {
        ip: Option<String>,
        sampled_at: DateTime<Utc>,
    },
    NetworkUsageUpdated(broomie_monitor::NetworkUsageSnapshot),
    NetworkUsageExported {
        path: PathBuf,
        format: broomie_monitor::NetworkUsageExportFormat,
    },
    SleepBlockersReady(Vec<SleepBlockerEntry>),
    SocketInspectionReady(Box<SocketInspectionSnapshot>),
    BootProfileDeltasReady(Vec<BootServiceDelta>),
    BootProfileCsvExported {
        path: PathBuf,
        bytes_written: u64,
    },
    LiveLocalLlmsReady(Box<LiveLocalLlmSnapshot>),
    LocalLlmModelUnloaded(Box<LlmUnloadOutcome>),
    BackupDrillCompleted(Box<BackupDrillReport>),
    BackupDrillRunsListed(Vec<BackupDrillRunRecord>),
    BackupCoverageAudited(Box<BackupCoverageAuditReport>),
    SmartHistoryReady {
        samples: Vec<SmartHistorySampleRecord>,
        velocities: Vec<SmartDegradationVelocity>,
        extended: Vec<SmartExtendedDiagnostics>,
    },
    SmartSurfaceScanReady(Box<SurfaceScanReport>),
    AutomationEventRecorded(AutomationEvent),
}

impl From<MonitorEvent> for CoreEvent {
    fn from(ev: MonitorEvent) -> Self {
        match ev {
            MonitorEvent::ResourceTick(v0) => Self::ResourceTick(v0),
            MonitorEvent::SentinelEventsReady(v0) => Self::SentinelEventsReady(v0),
            MonitorEvent::SentinelStatusReady(v0) => Self::SentinelStatusReady(v0),
            MonitorEvent::JunkSnapshotSaved { count } => Self::JunkSnapshotSaved { count },
            MonitorEvent::JunkReportReady(v0) => Self::JunkReportReady(v0),
            MonitorEvent::RadarTimerUpdated(v0) => Self::RadarTimerUpdated(v0),
            MonitorEvent::HardwareHealthReady(v0) => Self::HardwareHealthReady(v0),
            MonitorEvent::ProcessNetworkReady(v0) => Self::ProcessNetworkReady(v0),
            MonitorEvent::SentinelEventAcknowledged { id } => {
                Self::SentinelEventAcknowledged { id }
            }
            MonitorEvent::PredictiveSmartReady { reports, trends } => {
                Self::PredictiveSmartReady { reports, trends }
            }
            MonitorEvent::ProcessBandwidthReady(v0) => Self::ProcessBandwidthReady(v0),
            MonitorEvent::DeepSensorsReady(v0) => Self::DeepSensorsReady(v0),
            MonitorEvent::BootProfileReady(v0) => Self::BootProfileReady(v0),
            MonitorEvent::CausalForensicsReady(v0) => Self::CausalForensicsReady(v0),
            MonitorEvent::TriggerRulesReady(v0) => Self::TriggerRulesReady(v0),
            MonitorEvent::TriggersEvaluated(v0) => Self::TriggersEvaluated(v0),
            MonitorEvent::NetworkTimelineReady(v0) => Self::NetworkTimelineReady(v0),
            MonitorEvent::NetworkAnomaliesReady(v0) => Self::NetworkAnomaliesReady(v0),
            MonitorEvent::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            } => Self::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            },
            MonitorEvent::NetworkPcapInspected(v0) => Self::NetworkPcapInspected(v0),
            MonitorEvent::SmartStoryAndBenchmarkReady { stories, benchmark } => {
                Self::SmartStoryAndBenchmarkReady { stories, benchmark }
            }
            MonitorEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            } => Self::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            },
            MonitorEvent::RmaDiagnosticBundleExported {
                out_path,
                device_count,
            } => Self::RmaDiagnosticBundleExported {
                out_path,
                device_count,
            },
            MonitorEvent::BackupsAudited(v0) => Self::BackupsAudited(v0),
            MonitorEvent::ProcessDetailReady(v0) => Self::ProcessDetailReady(v0),
            MonitorEvent::ProcessQuitResult {
                pid,
                force,
                succeeded,
                message,
            } => Self::ProcessQuitResult {
                pid,
                force,
                succeeded,
                message,
            },
            MonitorEvent::MonitorSnapshotExported {
                path,
                format,
                bytes_written,
            } => Self::MonitorSnapshotExported {
                path,
                format,
                bytes_written,
            },
            MonitorEvent::OtlpPushCompleted(v0) => Self::OtlpPushCompleted(v0),
            MonitorEvent::AlertSinksTested { results, tested_at } => {
                Self::AlertSinksTested { results, tested_at }
            }
            MonitorEvent::NetworkContextReady(v0) => Self::NetworkContextReady(v0),
            MonitorEvent::PublicIpReady { ip, sampled_at } => {
                Self::PublicIpReady { ip, sampled_at }
            }
            MonitorEvent::NetworkUsageUpdated(v0) => Self::NetworkUsageUpdated(v0),
            MonitorEvent::NetworkUsageExported { path, format } => {
                Self::NetworkUsageExported { path, format }
            }
            MonitorEvent::SleepBlockersReady(v0) => Self::SleepBlockersReady(v0),
            MonitorEvent::SocketInspectionReady(v0) => Self::SocketInspectionReady(v0),
            MonitorEvent::BootProfileDeltasReady(v0) => Self::BootProfileDeltasReady(v0),
            MonitorEvent::BootProfileCsvExported {
                path,
                bytes_written,
            } => Self::BootProfileCsvExported {
                path,
                bytes_written,
            },
            MonitorEvent::LiveLocalLlmsReady(v0) => Self::LiveLocalLlmsReady(v0),
            MonitorEvent::LocalLlmModelUnloaded(v0) => Self::LocalLlmModelUnloaded(v0),
            MonitorEvent::BackupDrillCompleted(v0) => Self::BackupDrillCompleted(v0),
            MonitorEvent::BackupDrillRunsListed(v0) => Self::BackupDrillRunsListed(v0),
            MonitorEvent::BackupCoverageAudited(v0) => Self::BackupCoverageAudited(v0),
            MonitorEvent::SmartHistoryReady {
                samples,
                velocities,
                extended,
            } => Self::SmartHistoryReady {
                samples,
                velocities,
                extended,
            },
            MonitorEvent::SmartSurfaceScanReady(v0) => Self::SmartSurfaceScanReady(v0),
            MonitorEvent::AutomationEventRecorded(v0) => Self::AutomationEventRecorded(v0),
        }
    }
}

impl TryFrom<CoreEvent> for MonitorEvent {
    type Error = CoreEvent;

    fn try_from(ev: CoreEvent) -> Result<Self, Self::Error> {
        match ev {
            CoreEvent::ResourceTick(v0) => Ok(Self::ResourceTick(v0)),
            CoreEvent::SentinelEventsReady(v0) => Ok(Self::SentinelEventsReady(v0)),
            CoreEvent::SentinelStatusReady(v0) => Ok(Self::SentinelStatusReady(v0)),
            CoreEvent::JunkSnapshotSaved { count } => Ok(Self::JunkSnapshotSaved { count }),
            CoreEvent::JunkReportReady(v0) => Ok(Self::JunkReportReady(v0)),
            CoreEvent::RadarTimerUpdated(v0) => Ok(Self::RadarTimerUpdated(v0)),
            CoreEvent::HardwareHealthReady(v0) => Ok(Self::HardwareHealthReady(v0)),
            CoreEvent::ProcessNetworkReady(v0) => Ok(Self::ProcessNetworkReady(v0)),
            CoreEvent::SentinelEventAcknowledged { id } => {
                Ok(Self::SentinelEventAcknowledged { id })
            }
            CoreEvent::PredictiveSmartReady { reports, trends } => {
                Ok(Self::PredictiveSmartReady { reports, trends })
            }
            CoreEvent::ProcessBandwidthReady(v0) => Ok(Self::ProcessBandwidthReady(v0)),
            CoreEvent::DeepSensorsReady(v0) => Ok(Self::DeepSensorsReady(v0)),
            CoreEvent::BootProfileReady(v0) => Ok(Self::BootProfileReady(v0)),
            CoreEvent::CausalForensicsReady(v0) => Ok(Self::CausalForensicsReady(v0)),
            CoreEvent::TriggerRulesReady(v0) => Ok(Self::TriggerRulesReady(v0)),
            CoreEvent::TriggersEvaluated(v0) => Ok(Self::TriggersEvaluated(v0)),
            CoreEvent::NetworkTimelineReady(v0) => Ok(Self::NetworkTimelineReady(v0)),
            CoreEvent::NetworkAnomaliesReady(v0) => Ok(Self::NetworkAnomaliesReady(v0)),
            CoreEvent::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            } => Ok(Self::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            }),
            CoreEvent::NetworkPcapInspected(v0) => Ok(Self::NetworkPcapInspected(v0)),
            CoreEvent::SmartStoryAndBenchmarkReady { stories, benchmark } => {
                Ok(Self::SmartStoryAndBenchmarkReady { stories, benchmark })
            }
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            } => Ok(Self::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            }),
            CoreEvent::RmaDiagnosticBundleExported {
                out_path,
                device_count,
            } => Ok(Self::RmaDiagnosticBundleExported {
                out_path,
                device_count,
            }),
            CoreEvent::BackupsAudited(v0) => Ok(Self::BackupsAudited(v0)),
            CoreEvent::ProcessDetailReady(v0) => Ok(Self::ProcessDetailReady(v0)),
            CoreEvent::ProcessQuitResult {
                pid,
                force,
                succeeded,
                message,
            } => Ok(Self::ProcessQuitResult {
                pid,
                force,
                succeeded,
                message,
            }),
            CoreEvent::MonitorSnapshotExported {
                path,
                format,
                bytes_written,
            } => Ok(Self::MonitorSnapshotExported {
                path,
                format,
                bytes_written,
            }),
            CoreEvent::OtlpPushCompleted(v0) => Ok(Self::OtlpPushCompleted(v0)),
            CoreEvent::AlertSinksTested { results, tested_at } => {
                Ok(Self::AlertSinksTested { results, tested_at })
            }
            CoreEvent::NetworkContextReady(v0) => Ok(Self::NetworkContextReady(v0)),
            CoreEvent::PublicIpReady { ip, sampled_at } => {
                Ok(Self::PublicIpReady { ip, sampled_at })
            }
            CoreEvent::NetworkUsageUpdated(v0) => Ok(Self::NetworkUsageUpdated(v0)),
            CoreEvent::NetworkUsageExported { path, format } => {
                Ok(Self::NetworkUsageExported { path, format })
            }
            CoreEvent::SleepBlockersReady(v0) => Ok(Self::SleepBlockersReady(v0)),
            CoreEvent::SocketInspectionReady(v0) => Ok(Self::SocketInspectionReady(v0)),
            CoreEvent::BootProfileDeltasReady(v0) => Ok(Self::BootProfileDeltasReady(v0)),
            CoreEvent::BootProfileCsvExported {
                path,
                bytes_written,
            } => Ok(Self::BootProfileCsvExported {
                path,
                bytes_written,
            }),
            CoreEvent::LiveLocalLlmsReady(v0) => Ok(Self::LiveLocalLlmsReady(v0)),
            CoreEvent::LocalLlmModelUnloaded(v0) => Ok(Self::LocalLlmModelUnloaded(v0)),
            CoreEvent::BackupDrillCompleted(v0) => Ok(Self::BackupDrillCompleted(v0)),
            CoreEvent::BackupDrillRunsListed(v0) => Ok(Self::BackupDrillRunsListed(v0)),
            CoreEvent::BackupCoverageAudited(v0) => Ok(Self::BackupCoverageAudited(v0)),
            CoreEvent::SmartHistoryReady {
                samples,
                velocities,
                extended,
            } => Ok(Self::SmartHistoryReady {
                samples,
                velocities,
                extended,
            }),
            CoreEvent::SmartSurfaceScanReady(v0) => Ok(Self::SmartSurfaceScanReady(v0)),
            CoreEvent::AutomationEventRecorded(v0) => Ok(Self::AutomationEventRecorded(v0)),
            other => Err(other),
        }
    }
}
