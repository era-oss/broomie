//! Agents domain commands, events, and DTOs.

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
use crate::agent_ingest::AgentIngestReport;
#[allow(unused_imports)]
use crate::autostart::{AutoStartMode, AutoStartStatus};
#[allow(unused_imports)]
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
#[allow(unused_imports)]
use crate::diagnostics::DiagnosticEntry;
#[allow(unused_imports)]
use crate::explainer::{ExplainerKind, PlainEnglishExplanation};
#[allow(unused_imports)]
use crate::hidden_insights::{HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult};
use crate::mcp_install::{McpClientTargetStatus, McpInstallReport, McpInstallRequest};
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

/// Summary DTO for a recorded Agent Flight Recorder session (`agent_flight_sessions`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentFlightSessionSummary {
    pub session_id: String,
    pub pid: u32,
    pub harness_id: String,
    pub autonomy_flags: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub status: String,
    pub checkpoint_file_count: usize,
    pub checkpoint_total_bytes: u64,
    pub total_tokens: u64,
    pub estimated_usd: f64,
    pub disk_written_bytes: u64,
    pub outbound_sockets: u64,
    pub files_mutated: u64,
    pub summary: String,
}

/// Summary report emitted after rewinding (or dry-run previewing) an Agent Flight Recorder session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlightRewindReport {
    pub session_id: String,
    pub dry_run: bool,
    pub terminated_agent: bool,
    pub restored_count: usize,
    pub skipped_count: usize,
    pub restored_paths: Vec<PathBuf>,
    pub blocked_paths: Vec<String>,
    pub notes: Vec<String>,
}

/// Active eBPF / fallback telemetry probe mode reported by `broomie-helper`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperEbpfMode {
    CoreEbpfActive,
    UserSpaceFallback { reason: String },
}

/// Capabilities reported by `broomie-helper` without exposing `broomie-helper` types in public DTOs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelperServiceCapabilities {
    pub platform: String,
    pub ebpf_mode: HelperEbpfMode,
    pub priority_adjust_supported: bool,
    pub lock_inspection_supported: bool,
    pub sensor_read_supported: bool,
}

#[cfg(feature = "mutating-engine")]
impl From<broomie_helper::HelperCapabilities> for HelperServiceCapabilities {
    fn from(caps: broomie_helper::HelperCapabilities) -> Self {
        Self {
            platform: caps.platform,
            ebpf_mode: match caps.ebpf_mode {
                broomie_helper::EbpfProbeMode::CoreEbpfActive => HelperEbpfMode::CoreEbpfActive,
                broomie_helper::EbpfProbeMode::UserSpaceFallback { reason } => {
                    HelperEbpfMode::UserSpaceFallback { reason }
                }
            },
            priority_adjust_supported: caps.priority_adjust_supported,
            lock_inspection_supported: caps.lock_inspection_supported,
            sensor_read_supported: caps.sensor_read_supported,
        }
    }
}

/// Status and lifecycle metadata for the opt-in `broomie-helper` privileged system service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperServiceStatus {
    pub opt_in_enabled: bool,
    pub binary_path: Option<PathBuf>,
    pub socket_endpoint: String,
    pub service_name: String,
    pub installed: bool,
    pub running: bool,
    pub protocol_version: Option<u32>,
    pub ebpf_mode: String,
    pub capabilities: Option<HelperServiceCapabilities>,
    pub rendered_service_template: Option<String>,
    pub notes: Vec<String>,
}

/// Agents-scoped subset of [`CoreCommand`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum AgentsCommand {
    ScanAgents,
    ReapAgents {
        action: ReapAction,
        dry_run: bool,
    },
    ScanAgentStorage,
    ScanAgentUsage {
        persist_offsets: bool,
    },
    AuditMcpSecurity {
        probe_live_schemas: bool,
        #[serde(default)]
        project_roots: Vec<PathBuf>,
    },
    PinMcpBaseline {
        server_id: String,
        approve: bool,
    },
    MigrateMcpSecretToKeychain {
        config_path: PathBuf,
        server_name: String,
        env_var: String,
        dry_run: bool,
    },
    DetectMcpClientTargets,
    InstallMcpClientConfigs {
        request: McpInstallRequest,
    },
    SampleMcpFirewall,
    ListAgentFlightSessions {
        limit: usize,
    },
    CaptureAgentFlightCheckpoint {
        pid: u32,
    },
    RewindAgentFlightSession {
        session_id: String,
        terminate_agent: bool,
        dry_run: bool,
    },
    DeduplicateWorktreeReflinks {
        #[serde(default)]
        repo_root: Option<PathBuf>,
        dry_run: bool,
    },
    GetHelperStatus,
    InstallHelperService {
        dry_run: bool,
    },
    UninstallHelperService {
        dry_run: bool,
    },
    SleepApp {
        app_id: String,
        display_name: String,
        pids: Vec<u32>,
        unit_names: Vec<String>,
        dry_run: bool,
    },
    WakeApp {
        app_id: String,
        dry_run: bool,
    },
    RestoreAllAppSleep {
        dry_run: bool,
    },
    ListAppSleepStates,
    RunProBalancePass {
        dry_run: bool,
    },
    SampleAggregatedApps {
        include_background_services: bool,
    },
    EvaluateAgentQuotas,
    ListAgentIngestSessions {
        limit: usize,
    },
}

impl From<AgentsCommand> for CoreCommand {
    fn from(cmd: AgentsCommand) -> Self {
        match cmd {
            AgentsCommand::ScanAgents => Self::ScanAgents,
            AgentsCommand::ReapAgents { action, dry_run } => Self::ReapAgents { action, dry_run },
            AgentsCommand::ScanAgentStorage => Self::ScanAgentStorage,
            AgentsCommand::ScanAgentUsage { persist_offsets } => {
                Self::ScanAgentUsage { persist_offsets }
            }
            AgentsCommand::AuditMcpSecurity {
                probe_live_schemas,
                project_roots,
            } => Self::AuditMcpSecurity {
                probe_live_schemas,
                project_roots,
            },
            AgentsCommand::PinMcpBaseline { server_id, approve } => {
                Self::PinMcpBaseline { server_id, approve }
            }
            AgentsCommand::MigrateMcpSecretToKeychain {
                config_path,
                server_name,
                env_var,
                dry_run,
            } => Self::MigrateMcpSecretToKeychain {
                config_path,
                server_name,
                env_var,
                dry_run,
            },
            AgentsCommand::DetectMcpClientTargets => Self::DetectMcpClientTargets,
            AgentsCommand::InstallMcpClientConfigs { request } => {
                Self::InstallMcpClientConfigs { request }
            }
            AgentsCommand::SampleMcpFirewall => Self::SampleMcpFirewall,
            AgentsCommand::ListAgentFlightSessions { limit } => {
                Self::ListAgentFlightSessions { limit }
            }
            AgentsCommand::CaptureAgentFlightCheckpoint { pid } => {
                Self::CaptureAgentFlightCheckpoint { pid }
            }
            AgentsCommand::RewindAgentFlightSession {
                session_id,
                terminate_agent,
                dry_run,
            } => Self::RewindAgentFlightSession {
                session_id,
                terminate_agent,
                dry_run,
            },
            AgentsCommand::DeduplicateWorktreeReflinks { repo_root, dry_run } => {
                Self::DeduplicateWorktreeReflinks { repo_root, dry_run }
            }
            AgentsCommand::GetHelperStatus => Self::GetHelperStatus,
            AgentsCommand::InstallHelperService { dry_run } => {
                Self::InstallHelperService { dry_run }
            }
            AgentsCommand::UninstallHelperService { dry_run } => {
                Self::UninstallHelperService { dry_run }
            }
            AgentsCommand::SleepApp {
                app_id,
                display_name,
                pids,
                unit_names,
                dry_run,
            } => Self::SleepApp {
                app_id,
                display_name,
                pids,
                unit_names,
                dry_run,
            },
            AgentsCommand::WakeApp { app_id, dry_run } => Self::WakeApp { app_id, dry_run },
            AgentsCommand::RestoreAllAppSleep { dry_run } => Self::RestoreAllAppSleep { dry_run },
            AgentsCommand::ListAppSleepStates => Self::ListAppSleepStates,
            AgentsCommand::RunProBalancePass { dry_run } => Self::RunProBalancePass { dry_run },
            AgentsCommand::SampleAggregatedApps {
                include_background_services,
            } => Self::SampleAggregatedApps {
                include_background_services,
            },
            AgentsCommand::EvaluateAgentQuotas => Self::EvaluateAgentQuotas,
            AgentsCommand::ListAgentIngestSessions { limit } => {
                Self::ListAgentIngestSessions { limit }
            }
        }
    }
}

impl TryFrom<CoreCommand> for AgentsCommand {
    type Error = CoreCommand;

    fn try_from(cmd: CoreCommand) -> Result<Self, Self::Error> {
        match cmd {
            CoreCommand::ScanAgents => Ok(Self::ScanAgents),
            CoreCommand::ReapAgents { action, dry_run } => Ok(Self::ReapAgents { action, dry_run }),
            CoreCommand::ScanAgentStorage => Ok(Self::ScanAgentStorage),
            CoreCommand::ScanAgentUsage { persist_offsets } => {
                Ok(Self::ScanAgentUsage { persist_offsets })
            }
            CoreCommand::AuditMcpSecurity {
                probe_live_schemas,
                project_roots,
            } => Ok(Self::AuditMcpSecurity {
                probe_live_schemas,
                project_roots,
            }),
            CoreCommand::PinMcpBaseline { server_id, approve } => {
                Ok(Self::PinMcpBaseline { server_id, approve })
            }
            CoreCommand::MigrateMcpSecretToKeychain {
                config_path,
                server_name,
                env_var,
                dry_run,
            } => Ok(Self::MigrateMcpSecretToKeychain {
                config_path,
                server_name,
                env_var,
                dry_run,
            }),
            CoreCommand::DetectMcpClientTargets => Ok(Self::DetectMcpClientTargets),
            CoreCommand::InstallMcpClientConfigs { request } => {
                Ok(Self::InstallMcpClientConfigs { request })
            }
            CoreCommand::SampleMcpFirewall => Ok(Self::SampleMcpFirewall),
            CoreCommand::ListAgentFlightSessions { limit } => {
                Ok(Self::ListAgentFlightSessions { limit })
            }
            CoreCommand::CaptureAgentFlightCheckpoint { pid } => {
                Ok(Self::CaptureAgentFlightCheckpoint { pid })
            }
            CoreCommand::RewindAgentFlightSession {
                session_id,
                terminate_agent,
                dry_run,
            } => Ok(Self::RewindAgentFlightSession {
                session_id,
                terminate_agent,
                dry_run,
            }),
            CoreCommand::DeduplicateWorktreeReflinks { repo_root, dry_run } => {
                Ok(Self::DeduplicateWorktreeReflinks { repo_root, dry_run })
            }
            CoreCommand::GetHelperStatus => Ok(Self::GetHelperStatus),
            CoreCommand::InstallHelperService { dry_run } => {
                Ok(Self::InstallHelperService { dry_run })
            }
            CoreCommand::UninstallHelperService { dry_run } => {
                Ok(Self::UninstallHelperService { dry_run })
            }
            CoreCommand::SleepApp {
                app_id,
                display_name,
                pids,
                unit_names,
                dry_run,
            } => Ok(Self::SleepApp {
                app_id,
                display_name,
                pids,
                unit_names,
                dry_run,
            }),
            CoreCommand::WakeApp { app_id, dry_run } => Ok(Self::WakeApp { app_id, dry_run }),
            CoreCommand::RestoreAllAppSleep { dry_run } => Ok(Self::RestoreAllAppSleep { dry_run }),
            CoreCommand::ListAppSleepStates => Ok(Self::ListAppSleepStates),
            CoreCommand::RunProBalancePass { dry_run } => Ok(Self::RunProBalancePass { dry_run }),
            CoreCommand::SampleAggregatedApps {
                include_background_services,
            } => Ok(Self::SampleAggregatedApps {
                include_background_services,
            }),
            CoreCommand::EvaluateAgentQuotas => Ok(Self::EvaluateAgentQuotas),
            CoreCommand::ListAgentIngestSessions { limit } => {
                Ok(Self::ListAgentIngestSessions { limit })
            }
            other => Err(other),
        }
    }
}

/// Agents-scoped subset of [`CoreEvent`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum AgentsEvent {
    AgentTick(AgentTreeSnapshot),
    AgentsReaped(ReapReport),
    AgentStorageReady(Box<broomie_cleaners::AgentStorageReport>),
    AgentUsageReady(Box<AgentUsageReport>),
    McpSecurityAuditReady(Box<McpSecurityReport>),
    McpBaselineUpdated { server_id: String, pinned: bool },
    McpSecretMigrated(Box<McpSecretMigrationResult>),
    McpClientTargetsReady(Vec<McpClientTargetStatus>),
    McpClientConfigsInstalled(Box<McpInstallReport>),
    McpFirewallReady(Box<McpFirewallReport>),
    AgentFlightSessionsReady(Vec<AgentFlightSessionSummary>),
    AgentFlightSessionUpdated(Box<AgentFlightSessionSummary>),
    AgentFlightRewound(Box<FlightRewindReport>),
    WorktreeReflinkDedupeCompleted(Box<WorktreeReflinkReport>),
    HelperStatusReady(Box<HelperServiceStatus>),
    AggregatedAppsReady(Vec<AggregatedAppGroup>),
    AppSleepUpdated(Box<AppSleepStateRecord>),
    AppSleepStatesReady(Vec<AppSleepStateRecord>),
    AppSleepRestoreAllReady(Box<crate::sleep_mode::AppSleepRestoreAllReport>),
    ProBalancePassReady(Box<ProBalancePassReport>),
    AgentQuotasEvaluated(Box<AgentQuotaReport>),
    AgentIngestSessionsReady(Box<AgentIngestReport>),
}

impl From<AgentsEvent> for CoreEvent {
    fn from(ev: AgentsEvent) -> Self {
        match ev {
            AgentsEvent::AgentTick(v0) => Self::AgentTick(v0),
            AgentsEvent::AgentsReaped(v0) => Self::AgentsReaped(v0),
            AgentsEvent::AgentStorageReady(v0) => Self::AgentStorageReady(v0),
            AgentsEvent::AgentUsageReady(v0) => Self::AgentUsageReady(v0),
            AgentsEvent::McpSecurityAuditReady(v0) => Self::McpSecurityAuditReady(v0),
            AgentsEvent::McpBaselineUpdated { server_id, pinned } => {
                Self::McpBaselineUpdated { server_id, pinned }
            }
            AgentsEvent::McpSecretMigrated(v0) => Self::McpSecretMigrated(v0),
            AgentsEvent::McpClientTargetsReady(v0) => Self::McpClientTargetsReady(v0),
            AgentsEvent::McpClientConfigsInstalled(v0) => Self::McpClientConfigsInstalled(v0),
            AgentsEvent::McpFirewallReady(v0) => Self::McpFirewallReady(v0),
            AgentsEvent::AgentFlightSessionsReady(v0) => Self::AgentFlightSessionsReady(v0),
            AgentsEvent::AgentFlightSessionUpdated(v0) => Self::AgentFlightSessionUpdated(v0),
            AgentsEvent::AgentFlightRewound(v0) => Self::AgentFlightRewound(v0),
            AgentsEvent::WorktreeReflinkDedupeCompleted(v0) => {
                Self::WorktreeReflinkDedupeCompleted(v0)
            }
            AgentsEvent::HelperStatusReady(v0) => Self::HelperStatusReady(v0),
            AgentsEvent::AggregatedAppsReady(v0) => Self::AggregatedAppsReady(v0),
            AgentsEvent::AppSleepUpdated(v0) => Self::AppSleepUpdated(v0),
            AgentsEvent::AppSleepStatesReady(v0) => Self::AppSleepStatesReady(v0),
            AgentsEvent::AppSleepRestoreAllReady(v0) => Self::AppSleepRestoreAllReady(v0),
            AgentsEvent::ProBalancePassReady(v0) => Self::ProBalancePassReady(v0),
            AgentsEvent::AgentQuotasEvaluated(v0) => Self::AgentQuotasEvaluated(v0),
            AgentsEvent::AgentIngestSessionsReady(v0) => Self::AgentIngestSessionsReady(v0),
        }
    }
}

impl TryFrom<CoreEvent> for AgentsEvent {
    type Error = CoreEvent;

    fn try_from(ev: CoreEvent) -> Result<Self, Self::Error> {
        match ev {
            CoreEvent::AgentTick(v0) => Ok(Self::AgentTick(v0)),
            CoreEvent::AgentsReaped(v0) => Ok(Self::AgentsReaped(v0)),
            CoreEvent::AgentStorageReady(v0) => Ok(Self::AgentStorageReady(v0)),
            CoreEvent::AgentUsageReady(v0) => Ok(Self::AgentUsageReady(v0)),
            CoreEvent::McpSecurityAuditReady(v0) => Ok(Self::McpSecurityAuditReady(v0)),
            CoreEvent::McpBaselineUpdated { server_id, pinned } => {
                Ok(Self::McpBaselineUpdated { server_id, pinned })
            }
            CoreEvent::McpSecretMigrated(v0) => Ok(Self::McpSecretMigrated(v0)),
            CoreEvent::McpClientTargetsReady(v0) => Ok(Self::McpClientTargetsReady(v0)),
            CoreEvent::McpClientConfigsInstalled(v0) => Ok(Self::McpClientConfigsInstalled(v0)),
            CoreEvent::McpFirewallReady(v0) => Ok(Self::McpFirewallReady(v0)),
            CoreEvent::AgentFlightSessionsReady(v0) => Ok(Self::AgentFlightSessionsReady(v0)),
            CoreEvent::AgentFlightSessionUpdated(v0) => Ok(Self::AgentFlightSessionUpdated(v0)),
            CoreEvent::AgentFlightRewound(v0) => Ok(Self::AgentFlightRewound(v0)),
            CoreEvent::WorktreeReflinkDedupeCompleted(v0) => {
                Ok(Self::WorktreeReflinkDedupeCompleted(v0))
            }
            CoreEvent::HelperStatusReady(v0) => Ok(Self::HelperStatusReady(v0)),
            CoreEvent::AggregatedAppsReady(v0) => Ok(Self::AggregatedAppsReady(v0)),
            CoreEvent::AppSleepUpdated(v0) => Ok(Self::AppSleepUpdated(v0)),
            CoreEvent::AppSleepStatesReady(v0) => Ok(Self::AppSleepStatesReady(v0)),
            CoreEvent::AppSleepRestoreAllReady(v0) => Ok(Self::AppSleepRestoreAllReady(v0)),
            CoreEvent::ProBalancePassReady(v0) => Ok(Self::ProBalancePassReady(v0)),
            CoreEvent::AgentQuotasEvaluated(v0) => Ok(Self::AgentQuotasEvaluated(v0)),
            CoreEvent::AgentIngestSessionsReady(v0) => Ok(Self::AgentIngestSessionsReady(v0)),
            other => Err(other),
        }
    }
}
