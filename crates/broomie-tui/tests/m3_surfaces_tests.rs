#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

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
    AiModelsVramReport, CoreBackend, CoreCommand, CoreEvent, LlmModelDescriptor, LlmProbeResult,
    LlmProtocol, MockCoreBackend, PreMutationMode, PreMutationSnapshotProvider, SnapshotRef,
    UpdateApplyResult, UpdateChannel, UpdateCheckResult, UpdateMethod,
};
use broomie_tui::{
    Action, AppState, ConfirmAction, ConfirmModal, DevSubView, PromptAction, RadarSubView,
    RecoverySubView, TabId, ToolsSubView, TuiEffect, map_key_event, render_app,
};
use chrono::Utc;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn shift_key(ch: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(ch), KeyModifiers::SHIFT)
}

fn buffer_text(buf: &Buffer) -> String {
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn draw_to_string(state: &mut AppState, w: u16, h: u16) -> String {
    let backend = TestBackend::new(w, h);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    let frame_buf = terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw must succeed")
        .buffer
        .clone();
    buffer_text(&frame_buf)
}

fn mk_state() -> AppState {
    let backend = MockCoreBackend::new();
    AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    )
}

#[test]
fn m3_tui_normal_apply_update_routes_via_local_backend_and_supports_update_restart() {
    let mut state = mk_state();
    state.active_tab = TabId::SystemSettings;
    state.tools_subview = ToolsSubView::Update;
    state.update_check = Some(UpdateCheckResult {
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        latest_version: "9.9.9".to_string(),
        update_available: true,
        release_url: "https://example.invalid/rel".into(),
        asset_name: Some("broomie.tar.gz".into()),
        asset_url: Some("https://example.invalid/rel/broomie.tar.gz".into()),
        sha256_url: None,
        notes_excerpt: None,
        checked_at: Some(Utc::now()),
        from_cache: false,
        next_check_at: None,
        assets: Vec::new(),
        etag: None,
    });

    // Normal ApplyUpdate confirmation routes through PrepareAndApplyNormalUpdate (never daemon IPC).
    state.confirm_modal = Some(ConfirmModal {
        title: "Confirm".into(),
        message: "Apply".into(),
        action: ConfirmAction::ApplyUpdate,
    });
    let eff = state.apply_action(Action::Confirm);
    assert!(
        eff.iter()
            .any(|e| matches!(e, TuiEffect::PrepareAndApplyNormalUpdate { .. }))
    );
    assert!(
        !eff.iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ApplyUpdate { .. })))
    );

    // `[c]` cycles Stable <-> Beta channel cleanly.
    assert_eq!(state.config.update_channel, UpdateChannel::Stable);
    assert_eq!(
        map_key_event(key(KeyCode::Char('c')), &state),
        Action::CycleUpdateChannel
    );
    let _ = state.apply_action(Action::CycleUpdateChannel);
    assert_eq!(state.config.update_channel, UpdateChannel::Beta);

    // `[R]` triggers UpdateAndRestart and queues post-apply restart handoff.
    assert_eq!(
        map_key_event(shift_key('R'), &state),
        Action::UpdateAndRestart
    );
    let eff_r = state.apply_action(Action::UpdateAndRestart);
    assert!(state.auto_restart_after_update);
    assert!(
        eff_r
            .iter()
            .any(|e| matches!(e, TuiEffect::PrepareAndApplyNormalUpdate { .. }))
    );

    state.apply_event(CoreEvent::UpdateApplied(UpdateApplyResult {
        previous_version: "1.1.0".into(),
        new_version: "9.9.9".into(),
        binary_path: PathBuf::from("/tmp/broomie"),
        sha256_verified: "abc".into(),
        backup_path: None,
        method: UpdateMethod::BinarySwap,
        restart_required: true,
        relaunch_path: Some(PathBuf::from("/tmp/broomie")),
        pending_installer: None,
        macos_signing_outcome: None,
        tcc_regrant_hint: None,
    }));
    assert!(!state.auto_restart_after_update);
    assert!(state.pending_restart_after_update.is_some());

    let screen = draw_to_string(&mut state, 120, 36);
    assert!(screen.contains("[R]") || screen.contains("Channel") || screen.contains("Beta"));
}

#[test]
fn m3_tui_byok_llm_overlay_workflow_and_settings_row_43() {
    let mut state = mk_state();
    state.active_tab = TabId::SystemSettings;
    state.tools_subview = ToolsSubView::Settings;
    // Expand all settings groups in Power mode and jump to row id 43 (External AI).
    state.config.ui_mode = broomie_core::UiMode::Power;
    state.settings_expanded_groups = [true, true, true, true];
    let rows = state.visible_settings_rows();
    let idx43 = rows
        .iter()
        .position(|r| matches!(r, broomie_tui::SettingsRow::Item(43)))
        .expect("setting row 43 must exist");
    state.settings_selected = idx43;

    // Pressing Enter opens LLM Profiles Overlay.
    let _ = state.apply_action(Action::EnterItem);
    assert!(state.show_llm_overlay);

    // `[o]` toggles opt-in, `[a]` + `[Enter]` adds a preset, `[K]` opens masked Keychain prompt.
    assert_eq!(
        map_key_event(key(KeyCode::Char('o')), &state),
        Action::LlmOverlayToggleOptIn
    );
    let _ = state.apply_action(Action::LlmOverlayToggleOptIn);
    assert!(state.config.llm.enabled);

    let _ = state.apply_action(Action::LlmOverlayOpenPresetPicker);
    assert!(state.llm_overlay_preset_picker);
    let _ = state.apply_action(Action::LlmOverlayConfirm);
    assert!(!state.llm_overlay_preset_picker);
    assert_eq!(state.config.llm.profiles.len(), 1);
    let pid = state.config.llm.profiles[0].id.clone();

    assert_eq!(
        map_key_event(shift_key('K'), &state),
        Action::LlmOverlayPromptApiKey
    );
    let _ = state.apply_action(Action::LlmOverlayPromptApiKey);
    assert!(matches!(
        state.prompt_modal.as_ref().map(|m| &m.action),
        Some(PromptAction::SetLlmProfileApiKey { .. })
    ));
    state.prompt_modal = None;

    // `[m]` emits ListLlmModels and `[t]` emits TestLlmProfile.
    let eff_m = state.apply_action(Action::LlmOverlayFetchModels);
    assert!(eff_m.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ListLlmModels { .. })
    )));
    let eff_t = state.apply_action(Action::LlmOverlayTestConnection);
    assert!(eff_t.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::TestLlmProfile { .. })
    )));

    state.apply_event(CoreEvent::LlmModelsListed {
        profile_id: pid.clone(),
        models: vec![LlmModelDescriptor {
            id: "gpt-4o-mini".into(),
            display_name: Some("GPT-4o mini".into()),
            provider: "openai".into(),
        }],
    });
    state.apply_event(CoreEvent::LlmProfileTested(Box::new(LlmProbeResult {
        profile_id: pid,
        ok: true,
        protocol: LlmProtocol::OpenAiChat,
        model: "gpt-4o-mini".into(),
        latency_ms: 35,
        structured_supported: true,
        detail: "OK".into(),
    })));
    assert!(state.llm_overlay_models_picker);
    let _ = state.apply_action(Action::LlmOverlayConfirm);
    assert!(!state.llm_overlay_models_picker);

    let frame_str = draw_to_string(&mut state, 120, 36);
    assert!(frame_str.contains("BYOK"));
    assert!(frame_str.contains("[K]"));

    let _ = state.apply_action(Action::LlmOverlayDeleteProfile);
    assert!(state.config.llm.profiles.is_empty());
    let _ = state.apply_action(Action::CloseLlmOverlay);
    assert!(!state.show_llm_overlay);
}

#[test]
fn m3_tui_track_ab_surfaces_audit_backup_vram_cow_and_quotas() {
    let mut state = mk_state();
    state.apply_event(CoreEvent::BackupsAudited(Box::new(BackupHealthReport {
        audited_at: Utc::now(),
        providers: vec![BackupProviderStatus {
            provider: BackupProviderKind::Restic,
            detected: true,
            config_or_repo_path: None,
            cache_path: None,
            cache_bytes: 0,
            latest_backup_at: Some(Utc::now()),
            latest_backup_age_hours: Some(150.0),
            is_stale: true,
            stale_locks: Vec::new(),
            notes: vec!["Stale restic repo".into()],
        }],
        freshest_backup_age_hours: Some(150.0),
        stale_providers: vec![BackupProviderKind::Restic],
        stale_locks: Vec::new(),
        oversized_caches: Vec::new(),
        readiness_score: 55,
        pre_clean_warning: Some("Stale backup 150h".into()),
    })));
    let dash_out = draw_to_string(&mut state, 120, 36);
    assert!(dash_out.contains("55/100") && dash_out.contains("Stale backup 150h"));

    // PreMutationMode cycles `[G]` in Cleaner.
    state.active_tab = TabId::Cleaner;
    assert_eq!(
        map_key_event(shift_key('G'), &state),
        Action::CyclePreMutationMode
    );
    let _ = state.apply_action(Action::CyclePreMutationMode);
    assert_eq!(
        state.config.pre_mutation_policy.mode,
        PreMutationMode::ForceSnapshot
    );

    // JunkRadar -> Audit renders BLAKE3 Chain badge + `[V]` verify + `[X]` snapshot rollback.
    state.active_tab = TabId::Agents;
    state.agents_subview = broomie_tui::AgentsSubView::JunkRadar;
    state.radar_subview = RadarSubView::Audit;
    state.audit_logs.push(AuditRecord {
        id: Some(9),
        session_id: "s".into(),
        timestamp: Utc::now(),
        cleaner_id: "c".into(),
        path: "/tmp/file".into(),
        size_bytes: 128,
        deletion_mode: "Permanent".into(),
        risk_level: "Caution".into(),
        outcome: "Deleted".into(),
        error_msg: None,
    });
    state.audit_snapshot_refs.insert(
        9,
        SnapshotRef {
            provider: PreMutationSnapshotProvider::CowVault,
            id: "snap-9".into(),
            created_at_ms: 1_700_000_000_000,
            label: "pre-clean".into(),
            target_root: PathBuf::from("/tmp/file"),
            rollback_supported: true,
        },
    );
    state.apply_event(CoreEvent::AuditChainVerified(
        AuditChainVerificationReport {
            valid: true,
            verified_entries: 9,
            legacy_unhashed_entries: 0,
            first_broken_id: None,
            reason: None,
        },
    ));
    let audit_out = draw_to_string(&mut state, 130, 36);
    assert!(audit_out.contains("BLAKE3 Valid (9)"));
    assert_eq!(
        map_key_event(shift_key('X'), &state),
        Action::RollbackAuditSnapshot
    );
    let rb_eff = state.apply_action(Action::RollbackAuditSnapshot);
    assert!(rb_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::RollbackPreMutationSnapshot { .. })
    )));

    // Recovery -> Snapshots renders audit/guard/backup line too.
    state.active_tab = TabId::Recovery;
    state.recovery_subview = RecoverySubView::Snapshots;
    let snap_out = draw_to_string(&mut state, 130, 36);
    assert!(snap_out.contains("BLAKE3 Valid (9)"));

    // DevCaches -> AiModels renders VRAM fit badges, redundant quant warning, and `[D]` CoW dedupe.
    state.active_tab = TabId::DevCaches;
    state.dev_subview = DevSubView::AiModels;
    state.apply_event(CoreEvent::AiModelsReady(Box::new(AiModelInventory {
        models: vec![AiModelEntry {
            id: "m1".into(),
            runtime: AiModelRuntime::Ollama,
            model_name: "qwen".into(),
            quant: Some("Q4_K_M".into()),
            size_bytes: 1_000_000,
            last_used: None,
            path: PathBuf::from("/tmp/qwen.gguf"),
            blob_paths: Vec::new(),
            sha256: None,
            is_orphan: false,
        }],
        orphan_blobs: Vec::new(),
        duplicate_clusters: vec![AiModelDuplicateCluster {
            sha256_or_key: "dead".into(),
            size_bytes: 1_000_000,
            reclaimable_bytes: 1_000_000,
            entries: vec![AiModelEntry {
                id: "m1".into(),
                runtime: AiModelRuntime::Ollama,
                model_name: "qwen".into(),
                quant: Some("Q4_K_M".into()),
                size_bytes: 1_000_000,
                last_used: None,
                path: PathBuf::from("/tmp/qwen.gguf"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            }],
        }],
        total_bytes: 2_000_000,
        orphan_bytes: 0,
        duplicate_reclaimable_bytes: 1_000_000,
    })));
    state.apply_event(CoreEvent::AiModelsVramAssessed(Box::new(
        AiModelsVramReport {
            budget: HostMemoryBudget::from_telemetry(Some(16_000_000_000), None, false),
            assessments: vec![GgufVramAssessment {
                path: PathBuf::from("/tmp/qwen.gguf"),
                metadata: GgufMetadata::default(),
                footprint: VramFootprintEstimate::default(),
                fit_status: VramFitStatus::FitsInVram,
                summary: "Fits".into(),
            }],
            redundant_groups: vec![RedundantQuantGroup {
                base_model_key: "qwen".into(),
                entries: Vec::new(),
                total_bytes: 3_000_000,
                reclaimable_bytes: 1_500_000,
                recommended_keep: None,
            }],
        },
    )));
    let ai_out = draw_to_string(&mut state, 130, 36);
    assert!(ai_out.contains("VRAM:Fits") && ai_out.contains("CoW Reflink Dedupe"));
    assert_eq!(
        map_key_event(shift_key('D'), &state),
        Action::DedupeAiWeightsCow
    );
    let cow_eff = state.apply_action(Action::DedupeAiWeightsCow);
    assert!(cow_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::DedupeAiModelWeights { .. })
    )));
    state.apply_event(CoreEvent::AiModelWeightsDeduped(Box::new(
        AiModelReflinkDedupeReport {
            dry_run: false,
            clusters_inspected: 1,
            cloned_files: 1,
            dry_run_verified_files: 0,
            skipped_files: 0,
            failed_files: 0,
            reclaimed_bytes: 1_000_000,
            outcomes: Vec::new(),
        },
    )));

    // Agents renders Quota Guard violations + protected count.
    state.active_tab = TabId::Agents;
    state.agents_subview = broomie_tui::AgentsSubView::Agents;
    state.apply_event(CoreEvent::AgentQuotasEvaluated(Box::new(
        AgentQuotaReport {
            evaluated_at: Utc::now(),
            harness_usages: Vec::new(),
            violations: vec![AgentQuotaViolation {
                harness_id: "codex".into(),
                resource_kind: AgentQuotaResourceKind::IdleWorktrees,
                observed_value: 10,
                limit_value: 5,
                reclaimable_bytes: 1_000,
                candidate_paths: Vec::new(),
                summary: "10 > 5".into(),
            }],
            reclaim_candidates: Vec::new(),
            protected_items: vec![AgentQuotaProtectedItem {
                harness_id: "codex".into(),
                resource_kind: AgentQuotaResourceKind::IdleWorktrees,
                path: PathBuf::from("/tmp/active"),
                size_bytes: 500,
                active_pids: vec![101],
                reason: GuardExclusionReason::ActiveAgentPid,
                detail: "PID 101".into(),
            }],
            total_reclaimable_bytes: 1_000,
            alert_summary: None,
        },
    )));
    let ag_out = draw_to_string(&mut state, 140, 36);
    assert!(ag_out.contains("Agent Quota Guard") && ag_out.contains("1 violation"));
}
