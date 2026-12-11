use std::sync::Arc;
use std::time::Instant;

use broomie_core::monitor::{BackupHealthReport, DiskForecastReport};
use broomie_core::recovery::SnapshotInfo;
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DiagnosticEntry,
    PROPOSAL_URI_PREFIX, VerifiedProposalInspection, redact_diagnostic_text,
};
use serde::Serialize;
use serde_json::{Map, Value};
use tokio_util::sync::CancellationToken;

use crate::error::McpError;
use crate::protocol::{
    ReadResourceResult, ResourceContents, ResourceDefinition, ResourceTemplateDefinition,
};
use crate::tools::{
    McpExecutionOptions, collect_system_health_output, run_command, run_optional_command,
};

pub const RESOURCE_HEALTH: &str = "broomie://health";
pub const RESOURCE_CONFIG: &str = "broomie://config";
pub const RESOURCE_LOGS_RECENT: &str = "broomie://logs/recent";
pub const RESOURCE_SNAPSHOTS: &str = "broomie://snapshots";
pub const RESOURCE_BACKUPS_STATUS: &str = "broomie://backups/status";
pub const RESOURCE_FORECAST: &str = "broomie://forecast";
pub const RESOURCE_TEMPLATE_PLAN: &str = "broomie://plan/{hash}";

const DEFAULT_RECENT_LOGS_LIMIT: usize = 100;
const DEFAULT_DISK_SNAPSHOTS_LIMIT: usize = 200;
const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Returns the static strictly read-only MCP resources advertised by `resources/list`.
pub fn list_resources() -> Vec<ResourceDefinition> {
    vec![
        ResourceDefinition {
            uri: RESOURCE_HEALTH.to_string(),
            name: "system-health".to_string(),
            title: Some("System Health & Backup Readiness".to_string()),
            description: "Live system telemetry, SystemHealthScore, hidden-space insights, hardware/SMART state, Sentinel status, and backup readiness summary (read-only).".to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDefinition {
            uri: RESOURCE_CONFIG.to_string(),
            name: "redacted-config".to_string(),
            title: Some("Redacted Broomie Configuration".to_string()),
            description: "Current BroomieConfig JSON with all API keys, alert-sink credentials, webhook URLs, and custom auth headers strictly redacted.".to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDefinition {
            uri: RESOURCE_LOGS_RECENT.to_string(),
            name: "recent-diagnostic-logs".to_string(),
            title: Some("Recent Redacted Diagnostic Logs".to_string()),
            description: "Up to 100 recent diagnostic log entries with sensitive paths, tokens, and credentials redacted.".to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDefinition {
            uri: RESOURCE_SNAPSHOTS.to_string(),
            name: "snapshots".to_string(),
            title: Some("Available Recovery & Disk Snapshots".to_string()),
            description: "Combined listing of available OS/CoW recovery snapshots (Btrfs, ZFS, APFS, VSS) and saved disk space snapshots.".to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDefinition {
            uri: RESOURCE_BACKUPS_STATUS.to_string(),
            name: "backups-status".to_string(),
            title: Some("Backup Readiness Report".to_string()),
            description: "BackupHealthReport JSON across detected backup providers, freshness age, stale locks, and readiness score.".to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDefinition {
            uri: RESOURCE_FORECAST.to_string(),
            name: "disk-forecast".to_string(),
            title: Some("Disk Exhaustion Forecast".to_string()),
            description: "Current predictive disk-exhaustion forecast (Theil-Sen + EWMA ETA, confidence, top Junk Radar culprits, and Buy +N Days reclaim impact; read-only).".to_string(),
            mime_type: "application/json".to_string(),
        },
    ]
}

/// Returns the MCP resource templates advertised by `resources/templates/list`.
pub fn list_resource_templates() -> Vec<ResourceTemplateDefinition> {
    vec![ResourceTemplateDefinition {
        uri_template: RESOURCE_TEMPLATE_PLAN.to_string(),
        name: "cleanup-plan".to_string(),
        title: Some("Signed Cleanup Plan Proposal".to_string()),
        description: "Resolve persisted and verified signed cleanup proposal metadata by BLAKE3 proposal hash (read-only).".to_string(),
        mime_type: "application/json".to_string(),
    }]
}

/// Reads a strictly read-only MCP resource URI against `backend` with timeout and cancellation.
pub async fn read_resource(
    uri: &str,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
    options: &McpExecutionOptions,
) -> Result<ReadResourceResult, McpError> {
    let started = Instant::now();
    if cancel.is_cancelled() {
        return Err(McpError::Core(BroomieError::Cancelled));
    }

    let exec_cancel = cancel.child_token();
    let fut = dispatch_resource_read(uri, backend, exec_cancel.clone());
    let outcome = match options.tool_timeout {
        Some(limit) => match tokio::time::timeout(limit, fut).await {
            Ok(res) => res,
            Err(_) => {
                exec_cancel.cancel();
                Err(McpError::Timeout {
                    tool: format!("resources/read:{uri}"),
                    timeout_secs: limit.as_secs().max(1),
                })
            }
        },
        None => fut.await,
    };

    tracing::info!(
        target: "broomie_mcp::audit",
        resource_uri = %uri,
        read_only_backend = backend.is_read_only(),
        ok = outcome.is_ok(),
        duration_ms = started.elapsed().as_millis() as u64,
        "mcp_resource_read"
    );

    outcome
}

async fn dispatch_resource_read(
    uri: &str,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<ReadResourceResult, McpError> {
    let text = match uri {
        RESOURCE_HEALTH => Box::pin(read_health_resource(backend, cancel)).await?,
        RESOURCE_CONFIG => read_config_resource(backend)?,
        RESOURCE_LOGS_RECENT => Box::pin(read_recent_logs_resource(backend, cancel)).await?,
        RESOURCE_SNAPSHOTS => Box::pin(read_snapshots_resource(backend, cancel)).await?,
        RESOURCE_BACKUPS_STATUS => Box::pin(read_backups_status_resource(backend, cancel)).await?,
        RESOURCE_FORECAST => Box::pin(read_forecast_resource(backend, cancel)).await?,
        _ if uri.starts_with(PROPOSAL_URI_PREFIX) => {
            Box::pin(read_plan_proposal_resource(uri, backend, cancel)).await?
        }
        _ => return Err(McpError::ResourceNotFound(uri.to_string())),
    };

    Ok(ReadResourceResult {
        contents: vec![ResourceContents {
            uri: uri.to_string(),
            mime_type: "application/json".to_string(),
            text,
        }],
    })
}

#[derive(Debug, Serialize)]
struct HealthResourceOutput {
    #[serde(flatten)]
    system_health: crate::tools::SystemHealthOutput,
    backup_readiness: Option<BackupHealthReport>,
}

async fn read_health_resource(
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<String, McpError> {
    let health_fut = collect_system_health_output(backend, cancel.clone());
    let backup_fut = run_optional_command(
        backend,
        CoreCommand::AuditBackups,
        cancel,
        "backup readiness",
        |ev| match ev {
            CoreEvent::BackupsAudited(report) => Some(*report),
            _ => None,
        },
    );
    let (system_health, backup_readiness) = tokio::try_join!(health_fut, backup_fut)?;
    let payload = HealthResourceOutput {
        system_health,
        backup_readiness,
    };
    Ok(serde_json::to_string(&payload)?)
}

fn read_config_resource(backend: &Arc<dyn CoreBackend>) -> Result<String, McpError> {
    let cfg = backend.config();
    let redacted = redact_config_json(&cfg)?;
    Ok(serde_json::to_string(&redacted)?)
}

/// Serializes [`BroomieConfig`] to JSON and scrubs every API key, token, webhook URL,
/// auth credential, and sensitive header so zero secrets are ever exposed via MCP.
pub(crate) fn redact_config_json(cfg: &BroomieConfig) -> Result<Value, serde_json::Error> {
    let mut val = serde_json::to_value(cfg)?;
    if let Value::Object(ref mut map) = val {
        map.insert(
            "virustotal_api_key".to_string(),
            secret_presence_value(cfg.virustotal_api_key.as_deref()),
        );
        map.insert(
            "explainer_byok_api_key".to_string(),
            secret_presence_value(cfg.explainer_byok_api_key.as_deref()),
        );
        if let Some(Value::String(endpoint)) = map.get_mut("explainer_ollama_endpoint") {
            *endpoint = scrub_url_userinfo(endpoint);
        }
        if let Some(Value::Array(sinks)) = map.get_mut("alert_sinks") {
            for sink in sinks.iter_mut() {
                redact_alert_sink_value(sink);
            }
        }
        if let Some(Value::Object(llm_obj)) = map.get_mut("llm")
            && let Some(Value::Array(profiles)) = llm_obj.get_mut("profiles")
        {
            for prof in profiles.iter_mut() {
                redact_llm_profile_value(prof);
            }
        }
    }
    scrub_json_strings_and_sensitive_keys(&mut val);
    Ok(val)
}

fn secret_presence_value(raw: Option<&str>) -> Value {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(_) => Value::String(REDACTED_PLACEHOLDER.to_string()),
        None => Value::Null,
    }
}

fn redact_alert_sink_value(sink: &mut Value) {
    let Value::Object(map) = sink else {
        return;
    };
    for sensitive_key in [
        "topic_url",
        "server_url",
        "app_token",
        "webhook_url",
        "bot_token",
        "url",
        "auth",
        "headers",
    ] {
        if let Some(slot) = map.get_mut(sensitive_key)
            && !slot.is_null()
        {
            *slot = Value::String(REDACTED_PLACEHOLDER.to_string());
        }
    }
}

fn redact_llm_profile_value(prof: &mut Value) {
    let Value::Object(map) = prof else {
        return;
    };
    if let Some(Value::String(endpoint)) = map.get_mut("endpoint") {
        *endpoint = scrub_url_userinfo(endpoint);
    }
    if let Some(Value::Array(headers)) = map.get_mut("extra_headers") {
        for pair in headers.iter_mut() {
            if let Value::Array(items) = pair
                && items.len() >= 2
            {
                items[1] = Value::String(REDACTED_PLACEHOLDER.to_string());
            }
        }
    }
}

fn scrub_url_userinfo(raw: &str) -> String {
    let Some(scheme_idx) = raw.find("://") else {
        return redact_diagnostic_text(raw, false);
    };
    let after_scheme = scheme_idx + 3;
    let rest = &raw[after_scheme..];
    let authority_end = rest
        .find(['/', '?', '#'])
        .map_or(raw.len(), |idx| after_scheme + idx);
    let authority = &raw[after_scheme..authority_end];
    if let Some(at_idx) = authority.rfind('@') {
        format!(
            "{}{}@{}",
            &raw[..after_scheme],
            REDACTED_PLACEHOLDER,
            &raw[after_scheme + at_idx + 1..]
        )
    } else {
        redact_diagnostic_text(raw, false)
    }
}

fn scrub_json_strings_and_sensitive_keys(val: &mut Value) {
    match val {
        Value::String(s) => {
            *s = redact_diagnostic_text(s, false);
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                scrub_json_strings_and_sensitive_keys(item);
            }
        }
        Value::Object(map) => {
            scrub_map_entries(map);
        }
        _ => {}
    }
}

fn scrub_map_entries(map: &mut Map<String, Value>) {
    for (key, value) in map.iter_mut() {
        let lower = key.to_ascii_lowercase();
        let is_secret_field = matches!(
            lower.as_str(),
            "api_key"
                | "app_token"
                | "bot_token"
                | "webhook_url"
                | "virustotal_api_key"
                | "explainer_byok_api_key"
                | "secret"
                | "password"
                | "auth"
                | "bearer_token"
                | "authorization"
        );
        if is_secret_field {
            if !value.is_null() {
                *value = Value::String(REDACTED_PLACEHOLDER.to_string());
            }
        } else {
            scrub_json_strings_and_sensitive_keys(value);
        }
    }
}

#[derive(Debug, Serialize)]
struct RecentLogsResourceOutput {
    limit: usize,
    count: usize,
    entries: Vec<DiagnosticEntry>,
}

async fn read_recent_logs_resource(
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<String, McpError> {
    let events = run_command(
        backend,
        CoreCommand::ListDiagnosticLogs {
            limit: DEFAULT_RECENT_LOGS_LIMIT,
        },
        cancel,
    )
    .await?;
    let mut entries = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DiagnosticLogsReady(entries) => Some(entries),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("DiagnosticLogsReady"))?;

    for entry in &mut entries {
        entry.message = redact_diagnostic_text(&entry.message, true);
        entry.source = redact_diagnostic_text(&entry.source, true);
        if let Some(ref mut code) = entry.error_code {
            *code = redact_diagnostic_text(code, true);
        }
    }

    let payload = RecentLogsResourceOutput {
        limit: DEFAULT_RECENT_LOGS_LIMIT,
        count: entries.len(),
        entries,
    };
    Ok(serde_json::to_string(&payload)?)
}

#[derive(Debug, Serialize)]
struct SnapshotsResourceOutput {
    recovery_count: usize,
    disk_count: usize,
    recovery_snapshots: Vec<SnapshotInfo>,
    disk_snapshots: Vec<DiskSnapshotSummary>,
}

async fn read_snapshots_resource(
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<String, McpError> {
    let recovery_fut = async {
        let events = run_command(backend, CoreCommand::ListSnapshots, cancel.clone()).await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::SnapshotsReady(snaps) => Some(snaps),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("SnapshotsReady"))
    };
    let disk_fut = async {
        let events = run_command(
            backend,
            CoreCommand::ListDiskSnapshots {
                root: None,
                limit: DEFAULT_DISK_SNAPSHOTS_LIMIT,
            },
            cancel.clone(),
        )
        .await?;
        events
            .into_iter()
            .find_map(|ev| match ev {
                CoreEvent::DiskSnapshotsReady(snaps) => Some(snaps),
                _ => None,
            })
            .ok_or(McpError::MissingEvent("DiskSnapshotsReady"))
    };

    let (recovery_snapshots, disk_snapshots) = tokio::try_join!(recovery_fut, disk_fut)?;
    let payload = SnapshotsResourceOutput {
        recovery_count: recovery_snapshots.len(),
        disk_count: disk_snapshots.len(),
        recovery_snapshots,
        disk_snapshots,
    };
    Ok(serde_json::to_string(&payload)?)
}

async fn read_backups_status_resource(
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<String, McpError> {
    let events = run_command(backend, CoreCommand::AuditBackups, cancel).await?;
    let report: BackupHealthReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::BackupsAudited(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("BackupsAudited"))?;
    Ok(serde_json::to_string(&report)?)
}

#[derive(Debug, Serialize)]
struct PlanResourceOutput {
    uri: String,
    proposal_hash: String,
    status: broomie_core::ProposalVerifyStatus,
    mac_verified: bool,
    expired: bool,
    can_apply: bool,
    hard_blocked_count: usize,
    nested_marker_count: usize,
    summary: String,
    deletion_mode: broomie_core::DeletionMode,
    created_at: String,
    expires_at: String,
    source_tool: String,
    plan_sha256: String,
    item_count: usize,
    total_bytes: u64,
    signature_kind: String,
    warnings: Vec<String>,
    verify_command_hint: String,
    apply_command_hint: String,
    inspection: VerifiedProposalInspection,
}

async fn read_plan_proposal_resource(
    uri: &str,
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<String, McpError> {
    let raw_hash = uri
        .strip_prefix(PROPOSAL_URI_PREFIX)
        .unwrap_or_default()
        .trim();
    if raw_hash.is_empty()
        || raw_hash.len() > 128
        || !raw_hash
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(McpError::InvalidParams(format!(
            "Invalid cleanup plan URI '{uri}': expected '{PROPOSAL_URI_PREFIX}<hash>' with 1..=128 ASCII [A-Za-z0-9_-] characters"
        )));
    }

    let events = match run_command(
        backend,
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: format!("{PROPOSAL_URI_PREFIX}{raw_hash}"),
            raw_json: None,
        },
        cancel,
    )
    .await
    {
        Ok(events) => events,
        Err(McpError::Core(BroomieError::NotFound(_))) => {
            return Err(McpError::ResourceNotFound(uri.to_string()));
        }
        Err(err) => return Err(err),
    };

    let inspection: VerifiedProposalInspection = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SignedCleanupProposalVerified(inspection) => Some(*inspection),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("SignedCleanupProposalVerified"))?;

    let payload = PlanResourceOutput {
        uri: inspection.proposal.uri.clone(),
        proposal_hash: inspection.proposal.proposal_hash.clone(),
        status: inspection.status,
        mac_verified: inspection.mac_verified,
        expired: inspection.expired,
        can_apply: inspection.can_apply,
        hard_blocked_count: inspection.hard_blocked_count,
        nested_marker_count: inspection.nested_marker_count,
        summary: inspection.proposal.summary.clone(),
        deletion_mode: inspection.proposal.deletion_mode,
        created_at: inspection.proposal.created_at.to_rfc3339(),
        expires_at: inspection.proposal.expires_at.to_rfc3339(),
        source_tool: inspection.proposal.source_tool.clone(),
        plan_sha256: inspection.proposal.plan.plan_sha256.clone(),
        item_count: inspection.proposal.plan.items.len(),
        total_bytes: inspection.proposal.plan.total_bytes,
        signature_kind: inspection.proposal.signature_kind.clone(),
        warnings: inspection.warnings.clone(),
        verify_command_hint: format!("broomie plan verify {}", inspection.proposal.uri),
        apply_command_hint: format!("broomie plan apply {}", inspection.proposal.uri),
        inspection,
    };

    Ok(serde_json::to_string(&payload)?)
}

async fn read_forecast_resource(
    backend: &Arc<dyn CoreBackend>,
    cancel: CancellationToken,
) -> Result<String, McpError> {
    let events = run_command(
        backend,
        CoreCommand::ForecastDiskExhaustion {
            mount: None,
            lookback_days: None,
        },
        cancel,
    )
    .await?;
    let report: DiskForecastReport = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DiskForecastReady(report) => Some(*report),
            _ => None,
        })
        .ok_or(McpError::MissingEvent("DiskForecastReady"))?;
    Ok(serde_json::to_string(&report)?)
}
