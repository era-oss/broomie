use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use broomie_cleaners::{
    AiModelDuplicateCluster, AiModelEntry, AiModelReflinkDedupeReport, AiModelReflinkStatus,
    CleanItem, CleanMethod, CleanerCategory, HostMemoryBudget, RiskLevel, VramCalculationOptions,
    assess_gguf_file, assess_gguf_inventory, dedupe_ai_model_weights_reflink,
    detect_redundant_quantizations, scan_ai_models,
};
use broomie_monitor::{
    AgentQuotaReport, AlertSeverity, DeepSensorsSnapshot, LiveLocalLlmSnapshot, LlmUnloadOutcome,
    LocalLlmRuntimeKind, audit_backup_coverage, audit_backups, evaluate_agent_quotas,
    inspect_live_local_llms, sample_deep_sensors, unload_local_llm_model,
};
use broomie_platform::{KeychainBackend, OsKeychainBackend};
use broomie_recovery::SnapshotRef;
use broomie_storage::{AuditRecord, BackupDrillRunRecord};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::backup_drill::{
    BackupDrillRequest, SystemBackupDrillRunner, run_backup_drill_with_runner,
};
use crate::config::{BroomieConfig, DeletionMode, ScanProfile};
use crate::error::BroomieError;
use crate::events::{AiModelsVramReport, CoreEvent};
use crate::explainer::{LegacyFallbackKeychain, resolve_effective_llm_config};
use crate::llm::{
    LlmClient, LlmConfig, LlmError, LlmModelDescriptor, LlmProbeResult, LlmWireTransport,
    PlatformLlmTransport,
};
use crate::plan::{CleanupPlan, build_cleanup_plan};
use crate::pre_mutation::{PreMutationOperationKind, PreMutationPlan};
use crate::proposal::{
    SignedCleanupProposal, build_signed_cleanup_proposal, proposal_to_storage_record,
};

use super::RealCoreBackend;

const AGENT_QUOTA_PROPOSAL_SOURCE: &str = "daemon_agent_quota_guard";
const AGENT_QUOTA_PROPOSAL_TTL_SECS: i64 = 24 * 3600;

/// Resolves the effective runtime [`LlmConfig`], including lazy in-memory synthesis from legacy
/// `explainer_*` fields when explicit BYOK profiles have not been saved yet.
#[must_use]
pub fn resolve_runtime_llm_config(config: &BroomieConfig) -> LlmConfig {
    resolve_effective_llm_config(config).unwrap_or_else(|| config.llm.clone())
}

fn map_llm_error(err: LlmError) -> BroomieError {
    match err {
        LlmError::Cancelled => BroomieError::Cancelled,
        LlmError::ProfileNotFound(id) => {
            BroomieError::NotFound(format!("LLM profile '{id}' not found"))
        }
        other => BroomieError::Other(other.to_string()),
    }
}

fn resolve_target_profile_id(llm_cfg: &LlmConfig, requested: &str) -> String {
    let trimmed = requested.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    llm_cfg
        .active_profile()
        .map(|p| p.id.clone())
        .or_else(|| llm_cfg.profiles.first().map(|p| p.id.clone()))
        .unwrap_or_default()
}

/// Tests an external BYOK LLM profile using caller-supplied keychain and HTTP transport seams.
pub fn test_llm_profile_with(
    config: &BroomieConfig,
    profile_id: &str,
    keychain: &dyn KeychainBackend,
    transport: &dyn LlmWireTransport,
    cancel: &CancellationToken,
) -> Result<LlmProbeResult, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    let llm_cfg = resolve_runtime_llm_config(config);
    let target_id = resolve_target_profile_id(&llm_cfg, profile_id);
    let fallback_kc = LegacyFallbackKeychain::new(keychain, config);
    let client = LlmClient::new(&fallback_kc, transport);
    client
        .test_profile(&llm_cfg, &target_id, cancel)
        .map_err(map_llm_error)
}

/// Lists models advertised by a BYOK LLM profile using caller-supplied keychain & transport seams.
pub fn list_llm_models_with(
    config: &BroomieConfig,
    profile_id: &str,
    keychain: &dyn KeychainBackend,
    transport: &dyn LlmWireTransport,
    cancel: &CancellationToken,
) -> Result<(String, Vec<LlmModelDescriptor>), BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }
    let llm_cfg = resolve_runtime_llm_config(config);
    let target_id = resolve_target_profile_id(&llm_cfg, profile_id);
    let fallback_kc = LegacyFallbackKeychain::new(keychain, config);
    let client = LlmClient::new(&fallback_kc, transport);
    let models = client
        .list_models(&llm_cfg, &target_id, cancel)
        .map_err(map_llm_error)?;
    Ok((target_id, models))
}

/// Joins local AI model inventory metadata with host GPU VRAM / Apple Unified Memory telemetry.
#[must_use]
pub fn assess_ai_models_vram_from_parts(
    models: &[AiModelEntry],
    sensors: &DeepSensorsSnapshot,
    system_ram_bytes: Option<u64>,
) -> AiModelsVramReport {
    assess_ai_models_vram_from_parts_with_options(
        models,
        sensors,
        system_ram_bytes,
        None,
        VramCalculationOptions::default(),
    )
}

/// Joins local AI model inventory metadata with host GPU VRAM / Apple Unified Memory telemetry,
/// wired-memory headroom, selectable context length, KV-cache quantization, and parallel slots.
#[must_use]
pub fn assess_ai_models_vram_from_parts_with_options(
    models: &[AiModelEntry],
    sensors: &DeepSensorsSnapshot,
    system_ram_bytes: Option<u64>,
    wired_memory_bytes: Option<u64>,
    options: VramCalculationOptions,
) -> AiModelsVramReport {
    let budget = build_vram_budget(sensors, system_ram_bytes, wired_memory_bytes, options);
    let assessments = assess_gguf_inventory(models, &budget);
    let redundant_groups = detect_redundant_quantizations(models, &assessments);

    AiModelsVramReport {
        budget,
        assessments,
        redundant_groups,
    }
}

fn build_vram_budget(
    sensors: &DeepSensorsSnapshot,
    system_ram_bytes: Option<u64>,
    wired_memory_bytes: Option<u64>,
    options: VramCalculationOptions,
) -> HostMemoryBudget {
    let is_unified_memory = sensors.apple_silicon.is_some();
    let dedicated_vram = sensors
        .gpus
        .iter()
        .filter_map(|gpu| gpu.vram_total_bytes)
        .filter(|&bytes| bytes > 0)
        .max();
    let vram_bytes = dedicated_vram.or(if is_unified_memory {
        system_ram_bytes
    } else {
        None
    });

    HostMemoryBudget::from_telemetry(vram_bytes, system_ram_bytes, is_unified_memory)
        .with_wired_memory(is_unified_memory.then_some(wired_memory_bytes).flatten())
        .with_options(options)
}

fn collect_cluster_target_paths(clusters: &[AiModelDuplicateCluster]) -> (Vec<PathBuf>, u64) {
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    let mut total_bytes = 0u64;

    for cluster in clusters {
        if cluster.entries.len() < 2 {
            continue;
        }
        let mut member_paths = Vec::new();
        let mut cluster_seen = HashSet::new();
        for entry in &cluster.entries {
            let p = if entry.blob_paths.len() == 1 {
                entry.blob_paths[0].clone()
            } else {
                entry.path.clone()
            };
            if cluster_seen.insert(p.clone()) {
                member_paths.push(p);
            }
        }
        if member_paths.len() < 2 {
            continue;
        }
        for target in member_paths.into_iter().skip(1) {
            if seen.insert(target.clone()) {
                let sz = std::fs::symlink_metadata(&target)
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
                    .unwrap_or(0);
                total_bytes = total_bytes.saturating_add(sz);
                targets.push(target);
            }
        }
    }

    (targets, total_bytes)
}

fn record_ai_dedupe_audits(
    storage: &broomie_storage::StorageDb,
    report: &AiModelReflinkDedupeReport,
    snapshot_ref_json: Option<&str>,
) -> Result<(), BroomieError> {
    if report.outcomes.is_empty() {
        return Ok(());
    }
    let session_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let session_id = format!("ai-dedupe-{session_ms}");
    let audits: Vec<AuditRecord> = report
        .outcomes
        .iter()
        .map(|outcome| {
            let (outcome_str, error_msg) = match outcome.status {
                AiModelReflinkStatus::CowCloned => ("Deduplicated".to_string(), None),
                AiModelReflinkStatus::DryRunVerified => ("DryRun".to_string(), None),
                AiModelReflinkStatus::SkippedAlreadyLinked
                | AiModelReflinkStatus::SkippedDigestMismatch
                | AiModelReflinkStatus::SkippedCowUnsupported
                | AiModelReflinkStatus::SkippedProtected
                | AiModelReflinkStatus::SkippedCancelled => {
                    ("Skipped".to_string(), Some(outcome.detail.clone()))
                }
                AiModelReflinkStatus::Failed => {
                    ("Failed".to_string(), Some(outcome.detail.clone()))
                }
            };
            AuditRecord {
                id: None,
                session_id: session_id.clone(),
                timestamp: Utc::now(),
                cleaner_id: "dev.ai_models_reflink".to_string(),
                path: outcome.target_path.to_string_lossy().into_owned(),
                size_bytes: outcome.size_bytes,
                deletion_mode: "Permanent".to_string(),
                risk_level: "Safe".to_string(),
                outcome: outcome_str,
                error_msg,
            }
        })
        .collect();

    if snapshot_ref_json.is_some() {
        let pairs: Vec<(&AuditRecord, Option<&str>)> =
            audits.iter().map(|rec| (rec, snapshot_ref_json)).collect();
        storage.record_audits_batch_with_snapshots(&pairs)?;
    } else {
        storage.record_audits_batch(&audits)?;
    }
    Ok(())
}

fn quota_candidates_to_clean_items(report: &AgentQuotaReport) -> Vec<CleanItem> {
    report
        .reclaim_candidates
        .iter()
        .map(|cand| CleanItem {
            id: cand.id.clone(),
            cleaner_id: format!("agent_quota:{}", cand.harness_id),
            label: format!(
                "{} ({:?}): {}",
                cand.harness_id,
                cand.resource_kind,
                cand.path.display()
            ),
            path: cand.path.clone(),
            allowed_root: cand.path.parent().map(Path::to_path_buf),
            size_bytes: cand.size_bytes,
            file_count: 1,
            category: CleanerCategory::AiAgent,
            risk: RiskLevel::Caution,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: Some(cand.harness_id.clone()),
            notes: Some(format!("age={}h; {}", cand.age_hours, cand.reason)),
        })
        .collect()
}

fn has_matching_pending_quota_proposal(
    storage: &broomie_storage::StorageDb,
    plan_sha256: &str,
) -> bool {
    let Ok(existing) = storage.list_signed_cleanup_proposals(25) else {
        return false;
    };
    let now = Utc::now();
    existing.into_iter().any(|row| {
        if row.status != "pending"
            || row.source_tool != AGENT_QUOTA_PROPOSAL_SOURCE
            || row.expires_at <= now
        {
            return false;
        }
        serde_json::from_str::<CleanupPlan>(&row.plan_json)
            .is_ok_and(|existing_plan| existing_plan.plan_sha256 == plan_sha256)
    })
}

fn format_bytes_human(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

impl RealCoreBackend {
    pub(super) async fn cmd_rollback_pre_mutation_snapshot(
        &self,
        snapshot_ref: SnapshotRef,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot rollback pre-mutation snapshot in read-only mode".to_string(),
            ));
        }
        let guard = self.pre_mutation_guard();
        let report = tokio::task::spawn_blocking(move || guard.rollback(&snapshot_ref))
            .await
            .map_err(|e| BroomieError::Other(format!("pre-mutation rollback join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::PreMutationSnapshotRolledBack(Box::new(report)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_test_llm_profile(
        &self,
        profile_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cfg = self.read_config();
        let probe = tokio::task::spawn_blocking(move || {
            test_llm_profile_with(
                &cfg,
                &profile_id,
                &OsKeychainBackend,
                &PlatformLlmTransport,
                &cancel,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("LLM profile test join error: {e}")))??;
        Self::emit(&events, CoreEvent::LlmProfileTested(Box::new(probe))).await;
        Ok(())
    }

    pub(super) async fn cmd_list_llm_models(
        &self,
        profile_id: String,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cfg = self.read_config();
        let (resolved_id, models) = tokio::task::spawn_blocking(move || {
            list_llm_models_with(
                &cfg,
                &profile_id,
                &OsKeychainBackend,
                &PlatformLlmTransport,
                &cancel,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("LLM list models join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::LlmModelsListed {
                profile_id: resolved_id,
                models,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_audit_backups(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || audit_backups(&paths))
            .await
            .map_err(|e| BroomieError::Other(format!("backup audit join error: {e}")))?;
        Self::emit(&events, CoreEvent::BackupsAudited(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_run_backup_drill(
        &self,
        request: BackupDrillRequest,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only && !request.dry_run {
            return Err(BroomieError::ReadOnly(
                "cannot execute live backup restore drill in read-only mode".to_string(),
            ));
        }
        let storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let read_only = self.read_only;

        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let db = if read_only {
                super::open_storage_ro_graceful(&db_path, Some(&blocked))?.map(std::sync::Arc::new)
            } else {
                storage
            };
            run_backup_drill_with_runner(
                &request,
                &SystemBackupDrillRunner,
                if read_only { None } else { db.as_deref() },
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("backup drill join error: {e}")))??;

        Self::emit(&events, CoreEvent::BackupDrillCompleted(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_list_backup_drill_runs(
        &self,
        tool_kind: Option<String>,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let runs = tokio::task::spawn_blocking(
            move || -> Result<Vec<BackupDrillRunRecord>, BroomieError> {
                let Some(db) = super::open_storage_or_read_only(storage, &db_path, &blocked)?
                else {
                    return Ok(Vec::new());
                };
                Ok(db.list_backup_drill_runs(tool_kind.as_deref(), limit)?)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("list backup drills join error: {e}")))??;
        Self::emit(&events, CoreEvent::BackupDrillRunsListed(runs)).await;
        Ok(())
    }

    pub(super) async fn cmd_audit_backup_coverage(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || audit_backup_coverage(&paths))
            .await
            .map_err(|e| BroomieError::Other(format!("backup coverage audit join error: {e}")))?;
        Self::emit(&events, CoreEvent::BackupCoverageAudited(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_assess_ai_models_vram_fit(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        self.cmd_assess_ai_models_vram_fit_with_options(
            VramCalculationOptions::default(),
            None,
            events,
            cancel,
        )
        .await
    }

    pub(super) async fn cmd_assess_ai_models_vram_fit_with_options(
        &self,
        options: VramCalculationOptions,
        model_path: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let paths = self.paths.clone();
        let inspector = self.inspector.clone();
        let res_snap = self.sample_resources_snapshot().await.ok();
        let system_ram_bytes = res_snap
            .as_ref()
            .map(|r| r.mem_total_bytes)
            .filter(|&b| b > 0);
        let wired_memory_bytes = res_snap
            .as_ref()
            .and_then(|r| r.memory_composition.as_ref())
            .map(|c| c.wired_bytes)
            .filter(|&b| b > 0);
        let report =
            tokio::task::spawn_blocking(move || -> Result<AiModelsVramReport, BroomieError> {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let sensors = sample_deep_sensors(inspector.as_ref());
                if let Some(target_path) = model_path {
                    let budget =
                        build_vram_budget(&sensors, system_ram_bytes, wired_memory_bytes, options);
                    let assessment = assess_gguf_file(&target_path, &budget).map_err(|e| {
                        BroomieError::Other(format!(
                            "failed to inspect model path '{}': {e}",
                            target_path.display()
                        ))
                    })?;
                    return Ok(AiModelsVramReport {
                        budget,
                        assessments: vec![assessment],
                        redundant_groups: Vec::new(),
                    });
                }
                let inventory = scan_ai_models(&paths, &cancel);
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                Ok(assess_ai_models_vram_from_parts_with_options(
                    &inventory.models,
                    &sensors,
                    system_ram_bytes,
                    wired_memory_bytes,
                    options,
                ))
            })
            .await
            .map_err(|e| BroomieError::Other(format!("AI VRAM assessment join error: {e}")))??;

        Self::emit(&events, CoreEvent::AiModelsVramAssessed(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_live_local_llms(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let inspector = self.inspector.clone();
        let snapshot: LiveLocalLlmSnapshot = tokio::task::spawn_blocking(move || {
            let sensors = sample_deep_sensors(inspector.as_ref());
            inspect_live_local_llms(Some(&sensors))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("live local LLM inspect join error: {e}")))?;
        Self::emit(&events, CoreEvent::LiveLocalLlmsReady(Box::new(snapshot))).await;
        Ok(())
    }

    pub(super) async fn cmd_unload_local_llm_model(
        &self,
        runtime: LocalLlmRuntimeKind,
        model_name: String,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if !dry_run && self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot unload resident LLM models in read-only mode".to_string(),
            ));
        }
        let outcome: LlmUnloadOutcome = tokio::task::spawn_blocking(move || {
            unload_local_llm_model(runtime, &model_name, dry_run)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("LLM unload join error: {e}")))?
        .map_err(|e| BroomieError::Other(e.to_string()))?;
        Self::emit(&events, CoreEvent::LocalLlmModelUnloaded(Box::new(outcome))).await;
        Ok(())
    }

    pub(super) async fn cmd_dedupe_ai_model_weights(
        &self,
        clusters: Option<Vec<AiModelDuplicateCluster>>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if !dry_run && self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot deduplicate AI model weights in read-only mode".to_string(),
            ));
        }

        let paths = self.paths.clone();
        let storage = self.storage.clone();
        let pre_mutation_guard = self.pre_mutation_guard();

        let report = tokio::task::spawn_blocking(
            move || -> Result<AiModelReflinkDedupeReport, BroomieError> {
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                let effective_clusters = match clusters {
                    Some(explicit) => explicit,
                    None => scan_ai_models(&paths, &cancel).duplicate_clusters,
                };
                if cancel.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }

                let (target_paths, total_bytes) = collect_cluster_target_paths(&effective_clusters);
                let snapshot_ref_json = if !dry_run && !target_paths.is_empty() {
                    let plan = PreMutationPlan {
                        operation: PreMutationOperationKind::Deduplicate,
                        label: format!("ai-model-dedupe-{}", effective_clusters.len()),
                        target_paths,
                        total_bytes,
                        deletion_mode: Some(DeletionMode::Permanent),
                        has_caution_or_high_risk: false,
                        dry_run: false,
                        allow_cow_vault_for_plan: true,
                        smart_default_vault_paths: None,
                    };
                    pre_mutation_guard.protect(&plan)?.snapshot_ref_json
                } else {
                    None
                };

                let report = dedupe_ai_model_weights_reflink(&effective_clusters, dry_run, &cancel);
                if cancel.is_cancelled() && report.outcomes.is_empty() {
                    return Err(BroomieError::Cancelled);
                }
                if !dry_run && let Some(ref db) = storage {
                    record_ai_dedupe_audits(db, &report, snapshot_ref_json.as_deref())?;
                }
                Ok(report)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("AI weight dedupe join error: {e}")))??;

        if !report.dry_run && report.cloned_files > 0 {
            self.invalidate_disk_scan_metrics();
        }
        Self::emit(&events, CoreEvent::AiModelWeightsDeduped(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_verify_audit_chain(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let db = self.storage.clone().ok_or_else(|| {
            BroomieError::Other(
                "telemetry database is unavailable; cannot verify audit log hash chain".to_string(),
            )
        })?;
        let report = tokio::task::spawn_blocking(move || db.verify_audit_log_chain())
            .await
            .map_err(|e| BroomieError::Other(format!("verify audit chain join error: {e}")))??;
        Self::emit(&events, CoreEvent::AuditChainVerified(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_evaluate_agent_quotas(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let policy = cfg.agent_quota_policy;
        let paths = self.paths.clone();
        let inspector = self.inspector.clone();
        let report = tokio::task::spawn_blocking(move || {
            evaluate_agent_quotas(&paths, &policy, inspector.as_ref())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("agent quota eval join error: {e}")))?;
        Self::emit(&events, CoreEvent::AgentQuotasEvaluated(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_list_agent_ingest_sessions(
        &self,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.storage.clone();
        let report = tokio::task::spawn_blocking(move || match storage {
            Some(ref db) => crate::agent_ingest::build_agent_ingest_report(
                db,
                limit,
                &crate::agent_ingest::StuckLoopDetectorConfig::default(),
            ),
            None => Ok(crate::agent_ingest::AgentIngestReport::default()),
        })
        .await
        .map_err(|e| BroomieError::Other(format!("agent ingest list join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::AgentIngestSessionsReady(Box::new(report)),
        )
        .await;
        Ok(())
    }

    /// Evaluates configured coding-agent storage quotas and, under the strict **Two-Tier
    /// Autonomous Model**, persists a signed review proposal (`broomie://plan/...`) and
    /// pushes an alert via `alert_sinks` without ever deleting a single byte automatically.
    pub async fn run_m3_agent_quota_tick(
        &self,
    ) -> Result<Option<SignedCleanupProposal>, BroomieError> {
        if self.read_only {
            return Ok(None);
        }
        let cfg = self.read_config();
        let policy = cfg.agent_quota_policy.clone();
        let paths = self.paths.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();

        let report = tokio::task::spawn_blocking(move || {
            evaluate_agent_quotas(&paths, &policy, inspector.as_ref())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("agent quota daemon tick join error: {e}")))?;

        if report.reclaim_candidates.is_empty() {
            return Ok(None);
        }

        let items = quota_candidates_to_clean_items(&report);
        let candidate_count = items.len();
        let violation_count = report.violations.len();
        let plan = build_cleanup_plan(ScanProfile::Dev, DeletionMode::Trash, items)?;

        if let Some(ref db) = storage
            && has_matching_pending_quota_proposal(db, &plan.plan_sha256)
        {
            return Ok(None);
        }

        let summary = report.alert_summary.clone().unwrap_or_else(|| {
            format!(
                "Agent Quota Guard: {violation_count} quota violation(s), {candidate_count} guarded reclaim candidate(s) totaling {} (review proposal generated; 0 bytes auto-deleted)",
                format_bytes_human(report.total_reclaimable_bytes)
            )
        });

        let proposal_paths = self.paths.clone();
        let proposal =
            tokio::task::spawn_blocking(move || -> Result<SignedCleanupProposal, BroomieError> {
                let prop = build_signed_cleanup_proposal(
                    &proposal_paths,
                    plan,
                    DeletionMode::Trash,
                    AGENT_QUOTA_PROPOSAL_SOURCE,
                    summary,
                    AGENT_QUOTA_PROPOSAL_TTL_SECS,
                )?;
                if let Some(ref db) = storage {
                    let rec = proposal_to_storage_record(&prop, "pending")?;
                    db.upsert_signed_cleanup_proposal(&rec)?;
                }
                Ok(prop)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("agent quota proposal join error: {e}")))??;

        let message = format!(
            "{} Proposal: {} (review and approve via `broomie proposal apply`; 0 bytes auto-deleted).",
            proposal.summary, proposal.uri
        );
        self.dispatch_core_alert_with_options(
            "Agent Quota Guard Proposal Ready".to_string(),
            message,
            AlertSeverity::Warning,
            "agent_quota_guard",
            vec!["agent_quota".to_string(), "two_tier_proposal".to_string()],
            false,
        );

        Ok(Some(proposal))
    }
}
