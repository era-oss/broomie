//! M3 Wave 3C action dispatch (trampoline updater, BYOK LLM profiles + OS keychain, Track A/B).

use broomie_core::config::BROOMIE_KEYCHAIN_SERVICE;
use broomie_core::platform::{KeychainBackend, OsKeychainBackend};
use broomie_core::{
    CoreCommand, LlmConfig, UpdateChannel, UpdateMethod, delete_profile_api_key, find_llm_preset,
    llm_profile_keychain_account, store_profile_api_key, validate_profile_id,
};
use broomie_i18n::{tr, tr_fmt};
use rune::Tx;
use zeroize::Zeroize;

use crate::app::tasks::{SpawnOutcome, TaskSlot};
use crate::app::tray_poll::RuneAppState;
use crate::state::{GuiAction, GuiState, GuiToastLevel};

use super::DispatchOutcome;
use super::system::{
    build_manual_update_check_cmd, open_update_confirm_if_available, prepare_manual_update_check,
    restart_after_update, start_local_normal_self_update,
};

fn build_unique_profile_id(llm: &LlmConfig, base: &str) -> String {
    let sanitized: String = base
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let seed = if sanitized.is_empty() {
        "custom".to_string()
    } else {
        sanitized
    };
    if llm.profile(&seed).is_none() && validate_profile_id(&seed).is_ok() {
        return seed;
    }
    for idx in 2..=99 {
        let candidate = format!("{seed}-{idx}");
        if llm.profile(&candidate).is_none() && validate_profile_id(&candidate).is_ok() {
            return candidate;
        }
    }
    format!("profile-{}", chrono::Utc::now().timestamp_millis())
}

fn target_llm_profile_id(gui: &GuiState) -> Option<String> {
    gui.llm_selected_profile_id
        .clone()
        .or_else(|| gui.settings_draft.llm.active_profile_id.clone())
        .or_else(|| {
            gui.settings_draft
                .llm
                .profiles
                .first()
                .map(|p| p.id.clone())
        })
}

fn sync_llm_widgets_from_state(gui: &mut GuiState) {
    gui.sync_llm_drafts_from_active();
    gui.v14_edits.llm_endpoint = rune::TextEdit::new(&gui.llm_base_url_draft);
    gui.v14_edits.llm_model = rune::TextEdit::new(&gui.llm_model_draft);
}

fn refresh_keychain_presence_for_id(gui: &mut GuiState, profile_id: &str) {
    let keychain = OsKeychainBackend::new();
    let has_key = if keychain.is_available() {
        llm_profile_keychain_account(profile_id)
            .ok()
            .and_then(|acct| {
                keychain
                    .get_secret(BROOMIE_KEYCHAIN_SERVICE, &acct)
                    .ok()
                    .flatten()
            })
            .is_some_and(|mut s| {
                let present = !s.trim().is_empty();
                s.zeroize();
                present
            })
    } else {
        false
    };
    gui.llm_keychain_presence
        .insert(profile_id.to_string(), has_key);
}

/// Applies the synchronous portion of M3 actions shared by headless and live dispatchers.
pub(super) fn try_dispatch_sync(gui: &mut GuiState, action: &GuiAction) -> bool {
    match action {
        GuiAction::SetUpdateChannel(channel) => {
            gui.config.update_channel = *channel;
            gui.settings_draft.update_channel = *channel;
            true
        }
        GuiAction::DismissPostUpdateRollbackBanner => {
            gui.post_update_rollback_banner = None;
            true
        }
        GuiAction::SelectLlmProfile(id) => {
            if gui.settings_draft.llm.profile(id).is_some() {
                gui.settings_draft.llm.active_profile_id = Some(id.clone());
                gui.config.llm.active_profile_id = Some(id.clone());
                gui.llm_last_probe = None;
                gui.llm_fetched_models.clear();
                gui.llm_models_error = None;
                sync_llm_widgets_from_state(gui);
            }
            true
        }
        GuiAction::AddLlmPresetProfile(preset_id) => {
            if let Some(preset) = find_llm_preset(preset_id) {
                let id = build_unique_profile_id(&gui.settings_draft.llm, preset.id);
                let prof = preset.to_profile(id.clone(), None);
                if gui.settings_draft.llm.upsert_profile(prof).is_ok() {
                    gui.settings_draft.llm.active_profile_id = Some(id.clone());
                    gui.config.llm = gui.settings_draft.llm.clone();
                    gui.llm_last_probe = None;
                    gui.llm_fetched_models.clear();
                    gui.llm_models_error = None;
                    sync_llm_widgets_from_state(gui);
                }
            }
            true
        }
        GuiAction::DeleteLlmProfile(id) => {
            gui.settings_draft
                .llm
                .profiles
                .retain(|p| !p.id.eq_ignore_ascii_case(id));
            if gui
                .settings_draft
                .llm
                .active_profile_id
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(id))
            {
                gui.settings_draft.llm.active_profile_id = gui
                    .settings_draft
                    .llm
                    .profiles
                    .first()
                    .map(|p| p.id.clone());
            }
            gui.config.llm = gui.settings_draft.llm.clone();
            gui.llm_keychain_presence.remove(id);
            gui.llm_last_probe = None;
            gui.llm_fetched_models.clear();
            gui.llm_models_error = None;
            sync_llm_widgets_from_state(gui);
            true
        }
        GuiAction::SetLlmProfileProtocol { id, protocol } => {
            if let Some(prof) = gui
                .settings_draft
                .llm
                .profiles
                .iter_mut()
                .find(|p| p.id.eq_ignore_ascii_case(id))
            {
                prof.protocol = *protocol;
                gui.config.llm = gui.settings_draft.llm.clone();
            }
            true
        }
        GuiAction::SetLlmProfileBaseUrlDraft(val) => {
            gui.llm_base_url_draft = val.clone();
            true
        }
        GuiAction::ApplyLlmProfileBaseUrl => {
            if let Some(id) = target_llm_profile_id(gui)
                && let Some(prof) = gui
                    .settings_draft
                    .llm
                    .profiles
                    .iter_mut()
                    .find(|p| p.id.eq_ignore_ascii_case(&id))
            {
                let trimmed = gui.llm_base_url_draft.trim();
                if !trimmed.is_empty() {
                    prof.endpoint = trimmed.to_string();
                    gui.config.llm = gui.settings_draft.llm.clone();
                }
            }
            true
        }
        GuiAction::SetLlmProfileModelDraft(val) => {
            gui.llm_model_draft = val.clone();
            true
        }
        GuiAction::ApplyLlmProfileModel => {
            if let Some(id) = target_llm_profile_id(gui)
                && let Some(prof) = gui
                    .settings_draft
                    .llm
                    .profiles
                    .iter_mut()
                    .find(|p| p.id.eq_ignore_ascii_case(&id))
            {
                let trimmed = gui.llm_model_draft.trim();
                if !trimmed.is_empty() {
                    prof.model = trimmed.to_string();
                    gui.config.llm = gui.settings_draft.llm.clone();
                }
            }
            true
        }
        GuiAction::PickLlmFetchedModel(model_id) => {
            gui.llm_model_draft = model_id.clone();
            gui.v14_edits.llm_model = rune::TextEdit::new(model_id);
            if let Some(id) = target_llm_profile_id(gui)
                && let Some(prof) = gui
                    .settings_draft
                    .llm
                    .profiles
                    .iter_mut()
                    .find(|p| p.id.eq_ignore_ascii_case(&id))
            {
                prof.model = model_id.clone();
                gui.config.llm = gui.settings_draft.llm.clone();
            }
            true
        }
        GuiAction::SetLlmProfileNetworkPolicy { id, policy } => {
            if let Some(prof) = gui
                .settings_draft
                .llm
                .profiles
                .iter_mut()
                .find(|p| p.id.eq_ignore_ascii_case(id))
            {
                prof.network_policy = *policy;
                gui.config.llm = gui.settings_draft.llm.clone();
            }
            true
        }
        GuiAction::ToggleLlmProfileZeroRetention(id) => {
            if let Some(prof) = gui
                .settings_draft
                .llm
                .profiles
                .iter_mut()
                .find(|p| p.id.eq_ignore_ascii_case(id))
            {
                prof.openrouter_zdr = !prof.openrouter_zdr;
                gui.config.llm = gui.settings_draft.llm.clone();
            }
            true
        }
        GuiAction::SetLlmApiKeyDraft(secret) => {
            gui.llm_api_key_draft.zeroize();
            gui.llm_api_key_draft = secret.clone();
            true
        }
        GuiAction::SetPreMutationMode(mode) => {
            gui.config.pre_mutation_policy.mode = *mode;
            gui.settings_draft.pre_mutation_policy.mode = *mode;
            true
        }
        GuiAction::SetFleetTagFilter(tag) => {
            gui.fleet_tag_filter = tag.clone();
            true
        }
        GuiAction::SetPolicyCodePath(path) => {
            gui.policy_code_path = path.clone();
            true
        }
        GuiAction::SetPolicyEnvelopeIdDraft(id) => {
            gui.policy_envelope_id_draft = id.clone();
            true
        }
        GuiAction::SetPolicyEnvelopeCategoriesDraft(cats) => {
            gui.policy_envelope_categories_draft = cats.clone();
            true
        }
        GuiAction::SetPolicyEnvelopeMaxMbDraft(mb) => {
            gui.policy_envelope_max_mb_draft = mb.clone();
            true
        }
        GuiAction::SetPolicyEnvelopeDaysDraft(days) => {
            gui.policy_envelope_days_draft = days.clone();
            true
        }
        GuiAction::TogglePolicyEnvelopeRequireSnapshot => {
            gui.policy_envelope_require_snapshot_draft =
                !gui.policy_envelope_require_snapshot_draft;
            true
        }
        GuiAction::SetCommunityRulePackSource(src) => {
            gui.community_rule_pack_source = src.clone();
            true
        }
        GuiAction::SetCommunityRulePackPubkey(pk) => {
            gui.community_rule_pack_pubkey = pk.clone();
            true
        }
        _ => false,
    }
}

pub(super) fn try_dispatch_headless(
    gui: &mut GuiState,
    _tx: &mut Tx,
    action: GuiAction,
) -> DispatchOutcome {
    if try_dispatch_sync(gui, &action) {
        if let GuiAction::SetUpdateChannel(channel) = action {
            let label = match channel {
                UpdateChannel::Stable => tr(gui.active_lang(), "gui_m.update.channel_stable"),
                UpdateChannel::Beta => tr(gui.active_lang(), "gui_m.update.channel_beta"),
            };
            gui.status_message = label.to_string();
        }
        return DispatchOutcome::Handled;
    }
    match action {
        GuiAction::DownloadAndRestartUpdate => {
            if gui.update_method != UpdateMethod::ExternalPackageManager && !gui.update_applying {
                if gui.active_background_work_for_update().is_empty() {
                    gui.auto_restart_after_update = true;
                    gui.update_applying = true;
                    gui.update_progress = Some(broomie_core::UpdateProgress::stage(
                        broomie_core::UpdateStage::Checking,
                        tr(gui.active_lang(), "update.stage.checking"),
                    ));
                } else {
                    gui.auto_restart_after_update = true;
                    open_update_confirm_if_available(gui, false);
                }
            }
            DispatchOutcome::Handled
        }
        GuiAction::SaveLlmProfileApiKey => {
            if let Some(id) = target_llm_profile_id(gui) {
                let empty = gui.llm_api_key_draft.trim().is_empty();
                gui.llm_keychain_presence.insert(id, !empty);
            }
            gui.llm_api_key_draft.zeroize();
            gui.v14_edits.llm_api_key.text.zeroize();
            gui.v14_edits.llm_api_key.clear();
            DispatchOutcome::Handled
        }
        GuiAction::ClearLlmProfileApiKey => {
            if let Some(id) = target_llm_profile_id(gui) {
                gui.llm_keychain_presence.insert(id, false);
            }
            gui.llm_api_key_draft.zeroize();
            gui.v14_edits.llm_api_key.text.zeroize();
            gui.v14_edits.llm_api_key.clear();
            DispatchOutcome::Handled
        }
        GuiAction::FetchLlmProfileModels | GuiAction::TestLlmProfileConnection => {
            gui.llm_testing = true;
            DispatchOutcome::Handled
        }
        GuiAction::VerifyAuditChain
        | GuiAction::RollbackPreMutationSnapshot { .. }
        | GuiAction::RefreshBackupAudit
        | GuiAction::RefreshBackupCoverageAndDrills
        | GuiAction::RunBackupDrillDryRun { .. }
        | GuiAction::QuerySmartHistory { .. }
        | GuiAction::RunSmartSurfaceScan { .. }
        | GuiAction::AssessAiModelsVramFit
        | GuiAction::SetVramAdvisorContext(_)
        | GuiAction::SetVramAdvisorKvQuant(_)
        | GuiAction::SetVramAdvisorParallel(_)
        | GuiAction::InspectLiveLocalLlms
        | GuiAction::UnloadLocalLlmModel { .. }
        | GuiAction::DedupeAllAiModelWeights
        | GuiAction::EvaluateAgentQuotas
        | GuiAction::RefreshAgentIngestSessions
        | GuiAction::ForecastDiskExhaustion
        | GuiAction::InspectStoragePools
        | GuiAction::InspectNixGcRoots
        | GuiAction::RunFleetStatus
        | GuiAction::RunFleetProposals
        | GuiAction::InspectPolicyEnvelopes
        | GuiAction::EvaluatePolicyEnvelopeDryRun { .. }
        | GuiAction::RevokePolicyEnvelope { .. }
        | GuiAction::ValidatePolicyCode
        | GuiAction::DiffPolicyCode
        | GuiAction::SignPolicyEnvelopeDraft
        | GuiAction::ImportFleetTargetsSsh
        | GuiAction::ImportFleetTargetsTailscale
        | GuiAction::SyncCommunityRulePack { .. } => DispatchOutcome::Handled,
        GuiAction::SetSurfaceScanSourceDraft(src) => {
            gui.surface_scan_source_draft = src.clone();
            DispatchOutcome::Handled
        }
        GuiAction::ToggleFleetDiskMute { host_id, device_id } => {
            let key = format!("{host_id}::{device_id}");
            if !gui.fleet_muted_disks.remove(&key) {
                gui.fleet_muted_disks.insert(key);
            }
            DispatchOutcome::Handled
        }
        GuiAction::ToggleFleetDiskArchive { host_id, device_id } => {
            let key = format!("{host_id}::{device_id}");
            if !gui.fleet_archived_disks.remove(&key) {
                gui.fleet_archived_disks.insert(key);
            }
            DispatchOutcome::Handled
        }
        other => DispatchOutcome::Unhandled(other),
    }
}

pub(super) fn try_dispatch_live(
    s: &mut RuneAppState,
    tx: &mut Tx,
    action: GuiAction,
) -> DispatchOutcome {
    if try_dispatch_sync(&mut s.gui, &action) {
        match &action {
            GuiAction::SetUpdateChannel(_) => {
                let cfg = s.gui.settings_draft.clone();
                s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
                if s.try_spawn_scan_cmd(TaskSlot::Update, build_manual_update_check_cmd(), true)
                    == SpawnOutcome::Spawned
                {
                    prepare_manual_update_check(&mut s.gui, false, false);
                }
            }
            GuiAction::SelectLlmProfile(id) => {
                refresh_keychain_presence_for_id(&mut s.gui, id);
                let cfg = s.gui.settings_draft.clone();
                s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            }
            GuiAction::AddLlmPresetProfile(_) => {
                if let Some(id) = s.gui.llm_selected_profile_id.clone() {
                    refresh_keychain_presence_for_id(&mut s.gui, &id);
                }
                let cfg = s.gui.settings_draft.clone();
                s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            }
            GuiAction::DeleteLlmProfile(id) => {
                let keychain = OsKeychainBackend::new();
                if let Err(err) = delete_profile_api_key(&keychain, id) {
                    tracing::debug!(%err, "failed removing LLM API key from OS keychain");
                }
                let cfg = s.gui.settings_draft.clone();
                s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            }
            GuiAction::SetLlmProfileProtocol { .. }
            | GuiAction::ApplyLlmProfileBaseUrl
            | GuiAction::ApplyLlmProfileModel
            | GuiAction::PickLlmFetchedModel(_)
            | GuiAction::SetLlmProfileNetworkPolicy { .. }
            | GuiAction::ToggleLlmProfileZeroRetention(_)
            | GuiAction::SetPreMutationMode(_) => {
                let cfg = s.gui.settings_draft.clone();
                s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            }
            _ => {}
        }
        return DispatchOutcome::Handled;
    }

    let lang = s.gui.active_lang();
    match action {
        GuiAction::DownloadAndRestartUpdate => {
            if s.gui.update_method == UpdateMethod::ExternalPackageManager {
                return DispatchOutcome::Handled;
            }
            let already_staged_same_ver = s.gui.last_update_apply.as_ref().is_some_and(|applied| {
                s.gui
                    .update_check
                    .as_ref()
                    .is_none_or(|chk| chk.latest_version == applied.new_version)
            });
            if already_staged_same_ver {
                restart_after_update(s, tx);
                return DispatchOutcome::Handled;
            }
            if !s.gui.update_applying {
                s.gui.auto_restart_after_update = true;
                if s.gui.active_background_work_for_update().is_empty() {
                    // Keep update_available_modal open so inline progress + Cancel remain interactive.
                    start_local_normal_self_update(s);
                } else {
                    open_update_confirm_if_available(&mut s.gui, false);
                }
            }
            DispatchOutcome::Handled
        }
        GuiAction::SaveLlmProfileApiKey => {
            if let Some(id) = target_llm_profile_id(&s.gui) {
                let mut secret = std::mem::take(&mut s.gui.llm_api_key_draft);
                s.gui.v14_edits.llm_api_key.text.zeroize();
                s.gui.v14_edits.llm_api_key.clear();
                let keychain = OsKeychainBackend::new();
                if secret.trim().is_empty() {
                    let res = delete_profile_api_key(&keychain, &id);
                    s.gui.llm_keychain_presence.insert(id.clone(), false);
                    let msg = match res {
                        Ok(()) => tr_fmt(lang, "gui_m.llm.key_cleared_toast", &[("id", &id)]),
                        Err(err) => err.to_string(),
                    };
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "gui_m.llm.card_title"),
                        msg,
                        None,
                    );
                } else {
                    let res = store_profile_api_key(&keychain, &id, &secret);
                    secret.zeroize();
                    match res {
                        Ok(()) => {
                            s.gui.llm_keychain_presence.insert(id.clone(), true);
                            let msg = tr_fmt(lang, "gui_m.llm.key_saved_toast", &[("id", &id)]);
                            s.gui.push_toast(
                                GuiToastLevel::Success,
                                tr(lang, "gui_m.llm.card_title"),
                                msg,
                                None,
                            );
                        }
                        Err(err) => {
                            s.gui.push_toast(
                                GuiToastLevel::Error,
                                tr(lang, "gui_m.llm.card_title"),
                                err.to_string(),
                                None,
                            );
                        }
                    }
                }
            } else {
                s.gui.llm_api_key_draft.zeroize();
                s.gui.v14_edits.llm_api_key.text.zeroize();
                s.gui.v14_edits.llm_api_key.clear();
            }
            DispatchOutcome::Handled
        }
        GuiAction::ClearLlmProfileApiKey => {
            s.gui.llm_api_key_draft.zeroize();
            s.gui.v14_edits.llm_api_key.text.zeroize();
            s.gui.v14_edits.llm_api_key.clear();
            if let Some(id) = target_llm_profile_id(&s.gui) {
                let keychain = OsKeychainBackend::new();
                if let Err(err) = delete_profile_api_key(&keychain, &id) {
                    tracing::debug!(%err, "failed removing LLM API key from OS keychain");
                }
                s.gui.llm_keychain_presence.insert(id.clone(), false);
                let msg = tr_fmt(lang, "gui_m.llm.key_cleared_toast", &[("id", &id)]);
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "gui_m.llm.card_title"),
                    msg,
                    None,
                );
            }
            DispatchOutcome::Handled
        }
        GuiAction::FetchLlmProfileModels => {
            if let Some(profile_id) = target_llm_profile_id(&s.gui) {
                s.gui.llm_testing = true;
                let cfg = s.gui.settings_draft.clone();
                s.spawn_commands(
                    TaskSlot::Plan,
                    vec![
                        CoreCommand::SaveConfig(Box::new(cfg)),
                        CoreCommand::ListLlmModels { profile_id },
                    ],
                );
            }
            DispatchOutcome::Handled
        }
        GuiAction::TestLlmProfileConnection => {
            if let Some(profile_id) = target_llm_profile_id(&s.gui) {
                s.gui.llm_testing = true;
                let cfg = s.gui.settings_draft.clone();
                s.spawn_commands(
                    TaskSlot::Plan,
                    vec![
                        CoreCommand::SaveConfig(Box::new(cfg)),
                        CoreCommand::TestLlmProfile { profile_id },
                    ],
                );
            }
            DispatchOutcome::Handled
        }
        GuiAction::VerifyAuditChain => {
            s.gui.busy = true;
            s.spawn_command(TaskSlot::Plan, CoreCommand::VerifyAuditChain);
            DispatchOutcome::Handled
        }
        GuiAction::RollbackPreMutationSnapshot { snapshot_id } => {
            if let Some(snap) = s
                .gui
                .audit_snapshot_refs
                .values()
                .find(|snap| snap.id == snapshot_id)
                .cloned()
            {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::RollbackPreMutationSnapshot { snapshot_ref: snap },
                );
            }
            DispatchOutcome::Handled
        }
        GuiAction::RefreshBackupAudit => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::Plan, CoreCommand::AuditBackups, true);
            DispatchOutcome::Handled
        }
        GuiAction::RefreshBackupCoverageAndDrills => {
            let _ = s.try_spawn_scan(
                TaskSlot::Plan,
                vec![
                    CoreCommand::AuditBackupCoverage,
                    CoreCommand::ListBackupDrillRuns {
                        tool_kind: None,
                        limit: 10,
                    },
                ],
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::RunBackupDrillDryRun { tool, repo } => {
            let repo_or_volume = if repo.trim().is_empty() {
                s.home_dir.display().to_string()
            } else {
                repo
            };
            s.spawn_command(
                TaskSlot::Plan,
                CoreCommand::RunBackupDrill(broomie_core::BackupDrillRequest {
                    tool,
                    repo_or_volume,
                    snapshot_id: None,
                    dry_run: true,
                }),
            );
            DispatchOutcome::Handled
        }
        GuiAction::QuerySmartHistory { device_id } => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::DiskMeta,
                CoreCommand::QuerySmartHistory {
                    device_id,
                    limit: 90,
                },
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::RunSmartSurfaceScan { source_path } => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::DiskMeta,
                CoreCommand::RunSmartSurfaceScan {
                    source_path,
                    options: broomie_core::recovery::SurfaceScanOptions::default(),
                },
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::AssessAiModelsVramFit => {
            let options = broomie_core::cleaners::VramCalculationOptions {
                context_length: Some(s.gui.vram_advisor_ctx),
                kv_cache_quant: s.gui.vram_advisor_kv_quant,
                parallel_slots: s.gui.vram_advisor_parallel.max(1),
            };
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::DevAiModels,
                CoreCommand::AssessAiModelsVramFitWithOptions {
                    options,
                    model_path: None,
                },
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::SetVramAdvisorContext(ctx) => {
            s.gui.vram_advisor_ctx = ctx.max(1);
            let options = broomie_core::cleaners::VramCalculationOptions {
                context_length: Some(s.gui.vram_advisor_ctx),
                kv_cache_quant: s.gui.vram_advisor_kv_quant,
                parallel_slots: s.gui.vram_advisor_parallel.max(1),
            };
            s.spawn_command(
                TaskSlot::DevAiModels,
                CoreCommand::AssessAiModelsVramFitWithOptions {
                    options,
                    model_path: None,
                },
            );
            DispatchOutcome::Handled
        }
        GuiAction::SetVramAdvisorKvQuant(kv_quant) => {
            s.gui.vram_advisor_kv_quant = kv_quant;
            let options = broomie_core::cleaners::VramCalculationOptions {
                context_length: Some(s.gui.vram_advisor_ctx),
                kv_cache_quant: s.gui.vram_advisor_kv_quant,
                parallel_slots: s.gui.vram_advisor_parallel.max(1),
            };
            s.spawn_command(
                TaskSlot::DevAiModels,
                CoreCommand::AssessAiModelsVramFitWithOptions {
                    options,
                    model_path: None,
                },
            );
            DispatchOutcome::Handled
        }
        GuiAction::SetVramAdvisorParallel(parallel) => {
            s.gui.vram_advisor_parallel = parallel.clamp(1, 64);
            let options = broomie_core::cleaners::VramCalculationOptions {
                context_length: Some(s.gui.vram_advisor_ctx),
                kv_cache_quant: s.gui.vram_advisor_kv_quant,
                parallel_slots: s.gui.vram_advisor_parallel.max(1),
            };
            s.spawn_command(
                TaskSlot::DevAiModels,
                CoreCommand::AssessAiModelsVramFitWithOptions {
                    options,
                    model_path: None,
                },
            );
            DispatchOutcome::Handled
        }
        GuiAction::InspectLiveLocalLlms => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::DevAiModels,
                CoreCommand::InspectLiveLocalLlms,
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::UnloadLocalLlmModel {
            runtime,
            model_name,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::DevAiModels,
                CoreCommand::UnloadLocalLlmModel {
                    runtime,
                    model_name,
                    dry_run: false,
                },
            );
            DispatchOutcome::Handled
        }
        GuiAction::DedupeAllAiModelWeights => {
            s.gui.busy = true;
            let clusters = s
                .gui
                .ai_models
                .as_ref()
                .map(|inv| inv.duplicate_clusters.clone())
                .filter(|v| !v.is_empty());
            s.spawn_command(
                TaskSlot::DevAiModels,
                CoreCommand::DedupeAiModelWeights {
                    clusters,
                    dry_run: false,
                },
            );
            DispatchOutcome::Handled
        }
        GuiAction::EvaluateAgentQuotas => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::Agents, CoreCommand::EvaluateAgentQuotas, true);
            DispatchOutcome::Handled
        }
        GuiAction::RefreshAgentIngestSessions => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Agents,
                CoreCommand::ListAgentIngestSessions { limit: 25 },
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::ForecastDiskExhaustion => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::ForecastDiskExhaustion {
                    mount: None,
                    lookback_days: None,
                },
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::InspectStoragePools => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::InspectStoragePools,
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::InspectNixGcRoots => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::DevInfra, CoreCommand::InspectNixGcRoots, true);
            DispatchOutcome::Handled
        }
        GuiAction::RunFleetStatus => {
            let tag = (!s.gui.fleet_tag_filter.trim().is_empty())
                .then(|| s.gui.fleet_tag_filter.trim().to_string());
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::DiskMeta,
                CoreCommand::RunFleetStatus {
                    inventory_path: s.gui.config.fleet_inventory_path.clone(),
                    tag,
                },
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::RunFleetProposals => {
            let tag = (!s.gui.fleet_tag_filter.trim().is_empty())
                .then(|| s.gui.fleet_tag_filter.trim().to_string());
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::DiskMeta,
                CoreCommand::RunFleetProposals {
                    inventory_path: s.gui.config.fleet_inventory_path.clone(),
                    tag,
                },
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::InspectPolicyEnvelopes => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::Plan, CoreCommand::InspectPolicyEnvelopes, true);
            DispatchOutcome::Handled
        }
        GuiAction::EvaluatePolicyEnvelopeDryRun { envelope_id } => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Plan,
                CoreCommand::EvaluatePolicyEnvelopeDryRun { envelope_id },
                true,
            );
            DispatchOutcome::Handled
        }
        GuiAction::RevokePolicyEnvelope { envelope_id } => {
            s.gui.busy = true;
            s.spawn_commands(
                TaskSlot::Mutation,
                vec![
                    CoreCommand::RevokePolicyEnvelope { envelope_id },
                    CoreCommand::InspectPolicyEnvelopes,
                ],
            );
            DispatchOutcome::Handled
        }
        GuiAction::ValidatePolicyCode => {
            let path = std::path::PathBuf::from(s.gui.policy_code_path.trim());
            if !path.as_os_str().is_empty() {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::Plan,
                    CoreCommand::ValidatePolicyCode {
                        path,
                        repo_root: None,
                    },
                    true,
                );
            }
            DispatchOutcome::Handled
        }
        GuiAction::DiffPolicyCode => {
            let path = std::path::PathBuf::from(s.gui.policy_code_path.trim());
            if !path.as_os_str().is_empty() {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::Plan,
                    CoreCommand::DiffPolicyCode {
                        path,
                        repo_root: None,
                    },
                    true,
                );
            }
            DispatchOutcome::Handled
        }
        GuiAction::SignPolicyEnvelopeDraft => {
            let envelope_id = s.gui.policy_envelope_id_draft.trim().to_string();
            let allowed_categories: Vec<String> = s
                .gui
                .policy_envelope_categories_draft
                .split(',')
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect();
            let max_mb: u64 = s
                .gui
                .policy_envelope_max_mb_draft
                .trim()
                .parse::<u64>()
                .unwrap_or(2048)
                .max(1);
            let expires_days: u32 = s
                .gui
                .policy_envelope_days_draft
                .trim()
                .parse::<u32>()
                .unwrap_or(30)
                .clamp(1, 365);
            if !envelope_id.is_empty() && !allowed_categories.is_empty() {
                let draft = broomie_core::PolicyEnvelopeDraft {
                    envelope_id,
                    enabled: true,
                    allowed_categories,
                    max_bytes_per_day: max_mb.saturating_mul(1024 * 1024),
                    expires_at_utc: None,
                    expires_days: Some(expires_days),
                    require_snapshot: s.gui.policy_envelope_require_snapshot_draft,
                    description: None,
                };
                s.gui.busy = true;
                s.spawn_commands(
                    TaskSlot::Mutation,
                    vec![
                        CoreCommand::SignPolicyEnvelope(draft),
                        CoreCommand::InspectPolicyEnvelopes,
                    ],
                );
            }
            DispatchOutcome::Handled
        }
        GuiAction::ImportFleetTargetsSsh => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ImportFleetTargets {
                    source: broomie_core::events::FleetImportSource::SshConfig { path: None },
                    inventory_path: s.gui.config.fleet_inventory_path.clone(),
                },
            );
            DispatchOutcome::Handled
        }
        GuiAction::ImportFleetTargetsTailscale => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ImportFleetTargets {
                    source: broomie_core::events::FleetImportSource::TailscaleStatus {
                        json_path: None,
                    },
                    inventory_path: s.gui.config.fleet_inventory_path.clone(),
                },
            );
            DispatchOutcome::Handled
        }
        GuiAction::SyncCommunityRulePack { dry_run } => {
            let source = s.gui.community_rule_pack_source.trim().to_string();
            let pinned_pubkey_hex = (!s.gui.community_rule_pack_pubkey.trim().is_empty())
                .then(|| s.gui.community_rule_pack_pubkey.trim().to_string());
            if !source.is_empty() {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SyncCommunityRulePack {
                        source,
                        pinned_pubkey_hex,
                        dry_run,
                    },
                );
            }
            DispatchOutcome::Handled
        }
        GuiAction::SetSurfaceScanSourceDraft(_)
        | GuiAction::ToggleFleetDiskMute { .. }
        | GuiAction::ToggleFleetDiskArchive { .. } => DispatchOutcome::Handled,
        other => DispatchOutcome::Unhandled(other),
    }
}
