#![cfg(feature = "rune-ui")]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::{
    AiModelDuplicateCluster, AiModelEntry, AiModelInventory, AiModelReflinkDedupeReport,
    AiModelRuntime, GgufMetadata, GgufVramAssessment, HostMemoryBudget, RedundantQuantGroup,
    VramFitStatus, VramFootprintEstimate,
};
use broomie_core::monitor::{
    AgentQuotaProtectedItem, AgentQuotaReport, AgentQuotaResourceKind, AgentQuotaViolation,
    BackupHealthReport, BackupProviderKind, BackupProviderStatus, GuardExclusionReason,
};
use broomie_core::storage::{AuditChainVerificationReport, AuditRecord};
use broomie_core::{
    AiModelsVramReport, CoreBackend, CoreEvent, LlmModelDescriptor, LlmNetworkPolicy,
    LlmProbeResult, LlmProtocol, MockCoreBackend, PreMutationMode, PreMutationSnapshotProvider,
    SnapshotRef, UpdateChannel, UpdateCheckResult,
};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{
    DevCachesSubView, GuiAction, GuiSection, GuiState, RadarSubView, RecoverySubTab, SettingsTab,
};
use broomie_gui::{GuiHost, new_headless_runtime};
use chrono::Utc;

fn mk_release(latest: &str, notes: &str) -> UpdateCheckResult {
    UpdateCheckResult {
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        latest_version: latest.to_string(),
        update_available: true,
        release_url: format!("https://github.com/test/broomie/releases/tag/v{latest}"),
        asset_name: Some("broomie.tar.gz".to_string()),
        asset_url: Some(format!(
            "https://github.com/test/broomie/releases/download/v{latest}/broomie.tar.gz"
        )),
        sha256_url: None,
        notes_excerpt: Some(notes.to_string()),
        checked_at: Some(Utc::now()),
        from_cache: false,
        next_check_at: None,
        assets: Vec::new(),
        etag: None,
    }
}

#[test]
fn m3_updater_modal_and_settings_download_restart_and_channel_selector() {
    let backend = Arc::new(MockCoreBackend::new());
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(mk_release(
        "9.9.9",
        "- Pure-Rust trampoline",
    ))));
    assert!(state.update_available_modal.is_some());

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    assert!(rt.find("update-available-modal").is_some());
    assert!(rt.find("update-popup-channel-seg").is_some());
    assert!(rt.find("update-popup-update-btn").is_some());

    // Switch channel to Beta & click Download & Restart -> modal stays open with inline progress + Cancel.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetUpdateChannel(UpdateChannel::Beta));
        GuiHost::dispatch_action(s, tx, GuiAction::DownloadAndRestartUpdate);
    });
    rt.frame(0.0);
    assert_eq!(rt.state.config.update_channel, UpdateChannel::Beta);
    assert!(rt.state.auto_restart_after_update);
    assert!(rt.state.update_applying);
    assert!(rt.find("update-popup-progress-bar").is_some());
    assert!(rt.find("update-popup-cancel-btn").is_some());

    // Update section shows BOTH Download & Restart + Update Now + Stable/Beta selector cleanly.
    rt.update(|s, tx| {
        s.update_applying = false;
        s.auto_restart_after_update = false;
        s.update_progress = None;
        s.update_available_modal = None;
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Update));
    });
    rt.frame(0.0);
    assert!(rt.find("update-channel-seg").is_some());
    assert!(rt.find("update-download-restart-btn").is_some());
    assert!(rt.find("update-apply-btn").is_some());
    let layout = audit_runtime_layout(&rt, (1280.0, 900.0));
    assert!(layout.overflow_elements.is_empty(), "{layout:#?}");
}

#[test]
fn m3_byok_llm_settings_card_presets_ssrf_models_keychain_and_a11y() {
    let backend = Arc::new(MockCoreBackend::new());
    let state = GuiState::new(backend.profile(), backend.config());
    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::OpenSettingsTab(SettingsTab::DaemonStartup),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("settings-llm-byok-card").is_some());
    assert!(rt.find("settings-explainer-ai-switch").is_some());

    // Add OpenRouter preset -> select protocol/policy/ZDR -> API key save zeroizes draft -> test/fetch pills render.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleExplainerAiOptIn);
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::AddLlmPresetProfile("openrouter-zdr".into()),
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetLlmApiKeyDraft("sk-or-test-secret".into()),
        );
        GuiHost::dispatch_action(s, tx, GuiAction::SaveLlmProfileApiKey);
    });
    assert!(rt.state.config.llm.enabled);
    assert!(rt.state.llm_api_key_draft.is_empty());
    let pid = rt.state.llm_selected_profile_id.clone().unwrap_or_default();
    assert!(!pid.is_empty());

    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetLlmProfileProtocol {
                id: pid.clone(),
                protocol: LlmProtocol::OpenAiResponses,
            },
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetLlmProfileNetworkPolicy {
                id: pid.clone(),
                policy: LlmNetworkPolicy::TrustedCloudHttps,
            },
        );
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleLlmProfileZeroRetention(pid.clone()));
        s.apply_event(CoreEvent::LlmModelsListed {
            profile_id: pid.clone(),
            models: vec![LlmModelDescriptor {
                id: "anthropic/claude-3.5-sonnet".into(),
                display_name: Some("Claude 3.5 Sonnet".into()),
                provider: "openrouter".into(),
            }],
        });
        s.apply_event(CoreEvent::LlmProfileTested(Box::new(LlmProbeResult {
            profile_id: pid,
            ok: true,
            protocol: LlmProtocol::OpenAiResponses,
            model: "anthropic/claude-3.5-sonnet".into(),
            latency_ms: 42,
            structured_supported: true,
            detail: "OK".into(),
        })));
    });
    rt.frame(0.0);
    assert!(rt.find("settings-llm-ssrf-badge").is_some());
    assert!(rt.find("settings-llm-zdr-btn").is_some());
    assert!(rt.find("settings-llm-fetched-model-0").is_some());
    assert!(rt.find("settings-llm-probe-pill").is_some());
    assert!(rt.find("settings-llm-test-btn").is_some());
    assert!(rt.find("settings-llm-fetch-models-btn").is_some());
    assert!(rt.find("settings-llm-api-key-input").is_some());

    // CleaningVault also renders Pre-Mutation Snapshot Policy segmented selector.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::OpenSettingsTab(SettingsTab::CleaningVault),
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetPreMutationMode(PreMutationMode::ForceSnapshot),
        );
    });
    rt.frame(0.0);
    assert_eq!(
        rt.state.config.pre_mutation_policy.mode,
        PreMutationMode::ForceSnapshot
    );
    assert!(rt.find("settings-pre-mutation-card").is_some());
    assert!(rt.find("settings-pre-mutation-mode-seg").is_some());
}

#[test]
fn m3_track_ab_dashboard_audit_recovery_ai_vram_and_agents_quota_surfaces() {
    let backend = Arc::new(MockCoreBackend::new());
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.post_update_rollback_banner =
        Some(("1.1.0".into(), "1.2.0".into(), "exit status 1".into()));
    state.apply_event(CoreEvent::BackupsAudited(Box::new(BackupHealthReport {
        audited_at: Utc::now(),
        providers: vec![BackupProviderStatus {
            provider: BackupProviderKind::TimeMachine,
            detected: true,
            config_or_repo_path: Some(PathBuf::from("/Volumes/TM")),
            cache_path: None,
            cache_bytes: 0,
            latest_backup_at: Some(Utc::now()),
            latest_backup_age_hours: Some(200.0),
            is_stale: true,
            stale_locks: Vec::new(),
            notes: vec!["Latest backup > 7d old".into()],
        }],
        freshest_backup_age_hours: Some(200.0),
        stale_providers: vec![BackupProviderKind::TimeMachine],
        stale_locks: Vec::new(),
        oversized_caches: Vec::new(),
        readiness_score: 42,
        pre_clean_warning: Some("Time Machine snapshot is stale (200h old)".into()),
        coverage_audit: None,
    })));
    state.apply_event(CoreEvent::AuditChainVerified(
        AuditChainVerificationReport {
            valid: true,
            verified_entries: 12,
            legacy_unhashed_entries: 0,
            first_broken_id: None,
            reason: None,
        },
    ));
    state.audit_logs.push(AuditRecord {
        id: Some(77),
        session_id: "sess-1".into(),
        timestamp: Utc::now(),
        cleaner_id: "dev.caches".into(),
        path: "/tmp/old-build".into(),
        size_bytes: 4096,
        deletion_mode: "Permanent".into(),
        risk_level: "Caution".into(),
        outcome: "Deleted".into(),
        error_msg: None,
    });
    state.selected_audit_id = Some(77);
    state.audit_snapshot_refs.insert(
        77,
        SnapshotRef {
            provider: PreMutationSnapshotProvider::CowVault,
            id: "snap-77".into(),
            created_at_ms: 1_700_000_000_000,
            label: "pre-clean".into(),
            target_root: PathBuf::from("/tmp/old-build"),
            rollback_supported: true,
        },
    );

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    assert!(rt.find("post-update-rollback-banner").is_some());
    assert!(rt.find("dashboard-backup-stale-warning").is_some());
    assert!(rt.find("backup-readiness-card").is_some());
    assert!(rt.find("backup-readiness-score-pill").is_some());

    // JunkRadar -> Audit surfaces BLAKE3 Chain pill + 1-Click SnapshotRef Rollback button.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::JunkRadar));
        GuiHost::dispatch_action(s, tx, GuiAction::SetRadarSubView(RadarSubView::Audit));
    });
    rt.frame(0.0);
    assert!(rt.find("audit-chain-status-bar").is_some());
    assert!(rt.find("audit-verify-chain-btn").is_some());
    assert!(rt.find("pre-mutation-rollback-btn-snap-77").is_some());

    // Recovery -> Snapshots surfaces Backup Readiness, SnapshotRef rollback & compact jump chip to canonical Audit Chain.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Recovery));
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetRecoverySubTab(RecoverySubTab::Snapshots),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("backup-readiness-card").is_some());
    assert!(rt.find("recovery-audit-chain-jump-btn").is_some());
    assert!(rt.find("pre-mutation-rollback-btn-snap-77").is_some());

    // DevCaches -> AiModels renders VRAM fit rows + redundant quant banner + CoW Reflink Dedupe CTA.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::DevCaches));
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::AiModels),
        );
        s.apply_event(CoreEvent::AiModelsReady(Box::new(AiModelInventory {
            models: Vec::new(),
            orphan_blobs: Vec::new(),
            duplicate_clusters: vec![AiModelDuplicateCluster {
                sha256_or_key: "deadbeef".into(),
                size_bytes: 2_000_000_000,
                reclaimable_bytes: 2_000_000_000,
                entries: vec![AiModelEntry {
                    id: "m-dup".into(),
                    runtime: AiModelRuntime::Ollama,
                    model_name: "llama3".into(),
                    quant: None,
                    size_bytes: 2_000_000_000,
                    last_used: None,
                    path: PathBuf::from("/tmp/a.gguf"),
                    blob_paths: Vec::new(),
                    sha256: None,
                    is_orphan: false,
                }],
            }],
            total_bytes: 4_000_000_000,
            orphan_bytes: 0,
            duplicate_reclaimable_bytes: 2_000_000_000,
        })));
        s.apply_event(CoreEvent::AiModelsVramAssessed(Box::new(
            AiModelsVramReport {
                budget: HostMemoryBudget::from_telemetry(
                    Some(16 * 1024 * 1024 * 1024),
                    Some(32 * 1024 * 1024 * 1024),
                    false,
                ),
                assessments: vec![GgufVramAssessment {
                    path: PathBuf::from("/tmp/llama3-q4.gguf"),
                    metadata: GgufMetadata::default(),
                    footprint: VramFootprintEstimate::default(),
                    fit_status: VramFitStatus::FitsInVram,
                    summary: "4.8 GiB fits in 16 GiB VRAM".into(),
                }],
                redundant_groups: vec![RedundantQuantGroup {
                    base_model_key: "llama3-8b".into(),
                    entries: Vec::new(),
                    total_bytes: 9_000_000_000,
                    reclaimable_bytes: 4_500_000_000,
                    recommended_keep: None,
                }],
            },
        )));
        s.apply_event(CoreEvent::AiModelWeightsDeduped(Box::new(
            AiModelReflinkDedupeReport {
                dry_run: false,
                clusters_inspected: 1,
                cloned_files: 1,
                dry_run_verified_files: 0,
                skipped_files: 0,
                failed_files: 0,
                reclaimed_bytes: 2_000_000_000,
                outcomes: Vec::new(),
            },
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("dev-ai-vram-hub").is_some());
    assert!(rt.find("dev-ai-vram-budget-pill").is_some());
    assert!(rt.find("dev-ai-redundant-quants-banner").is_some());
    assert!(rt.find("dev-ai-vram-row-0").is_some());
    assert!(rt.find("dev-ai-cow-dedupe-btn").is_some());

    // Agents renders Quota Guard violations + protected items cleanly.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Agents));
        s.apply_event(CoreEvent::AgentQuotasEvaluated(Box::new(
            AgentQuotaReport {
                evaluated_at: Utc::now(),
                harness_usages: Vec::new(),
                violations: vec![AgentQuotaViolation {
                    harness_id: "codex".into(),
                    resource_kind: AgentQuotaResourceKind::IdleWorktrees,
                    observed_value: 14,
                    limit_value: 8,
                    reclaimable_bytes: 3_000_000_000,
                    candidate_paths: Vec::new(),
                    summary: "14 worktrees exceed limit 8".into(),
                }],
                reclaim_candidates: Vec::new(),
                protected_items: vec![AgentQuotaProtectedItem {
                    harness_id: "claude-code".into(),
                    resource_kind: AgentQuotaResourceKind::IdleWorktrees,
                    path: PathBuf::from("/tmp/wt-dirty"),
                    size_bytes: 500_000,
                    active_pids: vec![1234],
                    reason: GuardExclusionReason::DirtyGitWorktree,
                    detail: "PID 1234 + uncommitted changes".into(),
                }],
                total_reclaimable_bytes: 3_000_000_000,
                alert_summary: None,
            },
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("agents-quota-guard-card").is_some());
    assert!(rt.find("agents-quota-violations-pill").is_some());
    assert!(rt.find("agents-quota-protected-pill").is_some());
    assert!(rt.find("agents-quota-violation-0").is_some());
    assert!(rt.find("agents-quota-protected-0").is_some());
}
