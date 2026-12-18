//! Homelab domain commands, events, and DTOs.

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

/// Source for importing fleet inventory targets (`ImportFleetTargets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetImportSource {
    /// Import host definitions from `~/.ssh/config` (or explicit `path`).
    SshConfig {
        #[serde(default)]
        path: Option<PathBuf>,
    },
    /// Import Tailscale peers from `tailscale status --json` (or explicit JSON file `json_path`).
    TailscaleStatus {
        #[serde(default)]
        json_path: Option<PathBuf>,
    },
}

/// Summary emitted after importing targets into `fleet.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetImportReport {
    pub inventory_path: PathBuf,
    pub imported_count: usize,
    pub total_hosts: usize,
    pub hosts: Vec<FleetHost>,
}

/// Summary emitted after verifying and installing (or dry-run checking) a signed community rule pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommunityRulePackSyncReport {
    pub manifest: CommunityRulePackManifest,
    pub installed_path: Option<PathBuf>,
    pub rules_installed: usize,
    pub warnings: Vec<String>,
    pub dry_run: bool,
}

/// Homelab-scoped subset of [`CoreCommand`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum HomelabCommand {
    ScanRemoteDiskSsh {
        target_uri: String,
    },
    ScanRcloneDisk {
        target_uri: String,
    },
    PlanRemoteUpgrade {
        hosts: Vec<String>,
        #[serde(default)]
        pre_hook: Option<String>,
        #[serde(default)]
        post_hook: Option<String>,
    },
    ApplyRemoteUpgrade {
        hosts: Vec<String>,
        #[serde(default)]
        pre_hook: Option<String>,
        #[serde(default)]
        post_hook: Option<String>,
        #[serde(default)]
        confirmed: bool,
        dry_run: bool,
    },
    RunEcmpTraceroute {
        config: EcmpProbeConfig,
    },
    RenderPrometheusMetrics,
    RunFleetStatus {
        #[serde(default)]
        inventory_path: Option<PathBuf>,
        #[serde(default)]
        tag: Option<String>,
    },
    RunFleetProposals {
        #[serde(default)]
        inventory_path: Option<PathBuf>,
        #[serde(default)]
        tag: Option<String>,
    },
    ImportFleetTargets {
        source: FleetImportSource,
        #[serde(default)]
        inventory_path: Option<PathBuf>,
    },
}

impl From<HomelabCommand> for CoreCommand {
    fn from(cmd: HomelabCommand) -> Self {
        match cmd {
            HomelabCommand::ScanRemoteDiskSsh { target_uri } => {
                Self::ScanRemoteDiskSsh { target_uri }
            }
            HomelabCommand::ScanRcloneDisk { target_uri } => Self::ScanRcloneDisk { target_uri },
            HomelabCommand::PlanRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
            } => Self::PlanRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
            },
            HomelabCommand::ApplyRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
                confirmed,
                dry_run,
            } => Self::ApplyRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
                confirmed,
                dry_run,
            },
            HomelabCommand::RunEcmpTraceroute { config } => Self::RunEcmpTraceroute { config },
            HomelabCommand::RenderPrometheusMetrics => Self::RenderPrometheusMetrics,
            HomelabCommand::RunFleetStatus {
                inventory_path,
                tag,
            } => Self::RunFleetStatus {
                inventory_path,
                tag,
            },
            HomelabCommand::RunFleetProposals {
                inventory_path,
                tag,
            } => Self::RunFleetProposals {
                inventory_path,
                tag,
            },
            HomelabCommand::ImportFleetTargets {
                source,
                inventory_path,
            } => Self::ImportFleetTargets {
                source,
                inventory_path,
            },
        }
    }
}

impl TryFrom<CoreCommand> for HomelabCommand {
    type Error = CoreCommand;

    fn try_from(cmd: CoreCommand) -> Result<Self, Self::Error> {
        match cmd {
            CoreCommand::ScanRemoteDiskSsh { target_uri } => {
                Ok(Self::ScanRemoteDiskSsh { target_uri })
            }
            CoreCommand::ScanRcloneDisk { target_uri } => Ok(Self::ScanRcloneDisk { target_uri }),
            CoreCommand::PlanRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
            } => Ok(Self::PlanRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
            }),
            CoreCommand::ApplyRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
                confirmed,
                dry_run,
            } => Ok(Self::ApplyRemoteUpgrade {
                hosts,
                pre_hook,
                post_hook,
                confirmed,
                dry_run,
            }),
            CoreCommand::RunEcmpTraceroute { config } => Ok(Self::RunEcmpTraceroute { config }),
            CoreCommand::RenderPrometheusMetrics => Ok(Self::RenderPrometheusMetrics),
            CoreCommand::RunFleetStatus {
                inventory_path,
                tag,
            } => Ok(Self::RunFleetStatus {
                inventory_path,
                tag,
            }),
            CoreCommand::RunFleetProposals {
                inventory_path,
                tag,
            } => Ok(Self::RunFleetProposals {
                inventory_path,
                tag,
            }),
            CoreCommand::ImportFleetTargets {
                source,
                inventory_path,
            } => Ok(Self::ImportFleetTargets {
                source,
                inventory_path,
            }),
            other => Err(other),
        }
    }
}

/// Homelab-scoped subset of [`CoreEvent`] variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum HomelabEvent {
    RemoteDiskSshReady(Box<RemoteSshScanReport>),
    RcloneDiskScanReady(Box<RcloneScanReport>),
    RemoteUpgradePlanReady(Box<RemoteUpgradePlan>),
    RemoteUpgradeApplied(Box<RemoteUpgradeReport>),
    EcmpTracerouteReady(Box<EcmpTracerouteReport>),
    PrometheusMetricsReady { metrics_text: String },
    FleetStatusReady(Box<FleetStatusReport>),
    FleetProposalsReady(Box<FleetProposalsReport>),
    FleetTargetsImported(Box<FleetImportReport>),
}

impl From<HomelabEvent> for CoreEvent {
    fn from(ev: HomelabEvent) -> Self {
        match ev {
            HomelabEvent::RemoteDiskSshReady(v0) => Self::RemoteDiskSshReady(v0),
            HomelabEvent::RcloneDiskScanReady(v0) => Self::RcloneDiskScanReady(v0),
            HomelabEvent::RemoteUpgradePlanReady(v0) => Self::RemoteUpgradePlanReady(v0),
            HomelabEvent::RemoteUpgradeApplied(v0) => Self::RemoteUpgradeApplied(v0),
            HomelabEvent::EcmpTracerouteReady(v0) => Self::EcmpTracerouteReady(v0),
            HomelabEvent::PrometheusMetricsReady { metrics_text } => {
                Self::PrometheusMetricsReady { metrics_text }
            }
            HomelabEvent::FleetStatusReady(v0) => Self::FleetStatusReady(v0),
            HomelabEvent::FleetProposalsReady(v0) => Self::FleetProposalsReady(v0),
            HomelabEvent::FleetTargetsImported(v0) => Self::FleetTargetsImported(v0),
        }
    }
}

impl TryFrom<CoreEvent> for HomelabEvent {
    type Error = CoreEvent;

    fn try_from(ev: CoreEvent) -> Result<Self, Self::Error> {
        match ev {
            CoreEvent::RemoteDiskSshReady(v0) => Ok(Self::RemoteDiskSshReady(v0)),
            CoreEvent::RcloneDiskScanReady(v0) => Ok(Self::RcloneDiskScanReady(v0)),
            CoreEvent::RemoteUpgradePlanReady(v0) => Ok(Self::RemoteUpgradePlanReady(v0)),
            CoreEvent::RemoteUpgradeApplied(v0) => Ok(Self::RemoteUpgradeApplied(v0)),
            CoreEvent::EcmpTracerouteReady(v0) => Ok(Self::EcmpTracerouteReady(v0)),
            CoreEvent::PrometheusMetricsReady { metrics_text } => {
                Ok(Self::PrometheusMetricsReady { metrics_text })
            }
            CoreEvent::FleetStatusReady(v0) => Ok(Self::FleetStatusReady(v0)),
            CoreEvent::FleetProposalsReady(v0) => Ok(Self::FleetProposalsReady(v0)),
            CoreEvent::FleetTargetsImported(v0) => Ok(Self::FleetTargetsImported(v0)),
            other => Err(other),
        }
    }
}
