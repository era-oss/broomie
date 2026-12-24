use broomie_core::platform::{KeychainBackend, OsKeychainBackend};
use broomie_core::{
    CoreCommand, DEFAULT_UPDATE_REPO, LLM_PRESETS, LlmConfig, PreMutationMode, UpdateChannel,
    UpdatePackage, config::BROOMIE_KEYCHAIN_SERVICE, delete_profile_api_key,
    llm_profile_keychain_account, validate_profile_id,
};
use zeroize::Zeroize;

use crate::action::Action;
use crate::app::state::{
    AppState, BusyOp, PromptAction, PromptModal, StatusLevel, TuiEffect, clamp_index,
};
use crate::i18n::{tr, tr_fmt};

use super::ActionDispatch;

pub(crate) fn refresh_tui_llm_keychain_presence(state: &mut AppState) {
    let keychain = OsKeychainBackend::new();
    let available = keychain.is_available();
    for prof in &state.config.llm.profiles {
        let present = if available {
            llm_profile_keychain_account(&prof.id)
                .ok()
                .and_then(|acct| {
                    keychain
                        .get_secret(BROOMIE_KEYCHAIN_SERVICE, &acct)
                        .ok()
                        .flatten()
                })
                .is_some_and(|mut s| {
                    let ok = !s.trim().is_empty();
                    s.zeroize();
                    ok
                })
        } else {
            false
        };
        state.llm_keychain_presence.insert(prof.id.clone(), present);
    }
}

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

fn selected_llm_profile_id(state: &AppState) -> Option<String> {
    let len = state.config.llm.profiles.len();
    if len == 0 {
        return None;
    }
    let idx = clamp_index(state.llm_overlay_selected, len);
    state.config.llm.profiles.get(idx).map(|p| p.id.clone())
}

impl AppState {
    pub(super) fn apply_m3_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::UpdateAndRestart => {
                if let Some(applied) = self.last_update_apply.clone() {
                    self.pending_restart_after_update = Some(applied);
                    effects.push(TuiEffect::Quit);
                } else if self
                    .update_check
                    .as_ref()
                    .is_some_and(|u| u.update_available)
                {
                    self.auto_restart_after_update = true;
                    let label = tr(self.language, "update.applying").to_string();
                    self.start_busy(BusyOp::UpdateApply, Some(label));
                    effects.push(TuiEffect::PrepareAndApplyNormalUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Cli,
                    });
                } else {
                    effects.extend(self.request_apply_update());
                }
            }
            Action::CycleUpdateChannel => {
                let next = match self.config.update_channel {
                    UpdateChannel::Stable => UpdateChannel::Beta,
                    UpdateChannel::Beta => UpdateChannel::Stable,
                };
                self.config.update_channel = next;
                self.config_dirty = true;
                let ch_name = match next {
                    UpdateChannel::Stable => tr(self.language, "tui_m.update.channel_stable"),
                    UpdateChannel::Beta => tr(self.language, "tui_m.update.channel_beta"),
                };
                self.set_banner(
                    StatusLevel::Info,
                    format!(
                        "{}: {ch_name}",
                        tr(self.language, "tui_m.update.channel_label")
                    ),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                    self.config.clone(),
                ))));
                effects.push(TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Cli,
                    force: false,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                }));
            }
            Action::ToggleAutoCheckUpdates => {
                self.config.auto_check_updates = !self.config.auto_check_updates;
                self.config_dirty = true;
                let state_lbl = if self.config.auto_check_updates {
                    tr(self.language, "tui.agents.on")
                } else {
                    tr(self.language, "tui.agents.off")
                };
                self.set_banner(
                    StatusLevel::Info,
                    format!(
                        "{}: {state_lbl}",
                        tr(self.language, "settings.auto_check_updates")
                    ),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                    self.config.clone(),
                ))));
            }
            Action::ResetSkippedUpdateVersion => {
                if self.config.skipped_update_version.take().is_some() {
                    self.config_dirty = true;
                    self.set_banner(
                        StatusLevel::Info,
                        format!(
                            "{}: —",
                            tr(self.language, "settings.skipped_update_version")
                        ),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                        self.config.clone(),
                    ))));
                }
            }
            Action::CopySystemInfo => {
                let info = crate::views::about::format_system_info_clipboard(self);
                effects.push(TuiEffect::CopyClipboard(info));
                self.set_banner_only(
                    StatusLevel::Success,
                    tr(self.language, "about.sysinfo_copied"),
                );
                self.push_toast(
                    StatusLevel::Success,
                    tr(self.language, "nav.section.about"),
                    tr(self.language, "about.sysinfo_copied"),
                );
            }
            Action::CloseLlmOverlay => {
                if self.llm_overlay_preset_picker {
                    self.llm_overlay_preset_picker = false;
                } else if self.llm_overlay_models_picker {
                    self.llm_overlay_models_picker = false;
                } else {
                    self.show_llm_overlay = false;
                }
            }
            Action::LlmOverlayToggleOptIn => {
                let next = !(self.config.llm.enabled || self.config.explainer_ai_opt_in);
                self.config.llm.enabled = next;
                self.config.explainer_ai_opt_in = next;
                self.config_dirty = true;
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                    self.config.clone(),
                ))));
            }
            Action::LlmOverlayOpenPresetPicker => {
                self.llm_overlay_models_picker = false;
                self.llm_overlay_preset_picker = !self.llm_overlay_preset_picker;
                self.llm_overlay_preset_selected = 0;
            }
            Action::LlmOverlayConfirm => {
                if self.llm_overlay_preset_picker {
                    let idx = clamp_index(self.llm_overlay_preset_selected, LLM_PRESETS.len());
                    if let Some(preset) = LLM_PRESETS.get(idx) {
                        let id = build_unique_profile_id(&self.config.llm, preset.id);
                        let prof = preset.to_profile(id.clone(), None);
                        if self.config.llm.upsert_profile(prof).is_ok() {
                            self.config.llm.active_profile_id = Some(id);
                            self.config_dirty = true;
                            self.llm_overlay_selected =
                                self.config.llm.profiles.len().saturating_sub(1);
                            refresh_tui_llm_keychain_presence(self);
                            effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(
                                Box::new(self.config.clone()),
                            )));
                        }
                    }
                    self.llm_overlay_preset_picker = false;
                } else if self.llm_overlay_models_picker {
                    if let Some(model) = self
                        .llm_fetched_models
                        .get(clamp_index(
                            self.llm_overlay_model_selected,
                            self.llm_fetched_models.len(),
                        ))
                        .cloned()
                        && let Some(pid) = selected_llm_profile_id(self)
                        && let Some(prof) = self
                            .config
                            .llm
                            .profiles
                            .iter_mut()
                            .find(|p| p.id.eq_ignore_ascii_case(&pid))
                    {
                        prof.model = model.id;
                        self.config_dirty = true;
                        effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                            self.config.clone(),
                        ))));
                    }
                    self.llm_overlay_models_picker = false;
                } else if let Some(pid) = selected_llm_profile_id(self) {
                    self.config.llm.active_profile_id = Some(pid);
                    self.config_dirty = true;
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                        self.config.clone(),
                    ))));
                }
            }
            Action::LlmOverlayPromptApiKey => {
                if let Some(profile_id) = selected_llm_profile_id(self) {
                    self.prompt_modal = Some(PromptModal::new(
                        tr(self.language, "tui_m.llm.key_prompt_title"),
                        tr(self.language, "tui_m.llm.key_prompt_hint"),
                        "",
                        true,
                        PromptAction::SetLlmProfileApiKey { profile_id },
                    ));
                }
            }
            Action::LlmOverlayFetchModels => {
                if let Some(profile_id) = selected_llm_profile_id(self) {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                        self.config.clone(),
                    ))));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListLlmModels {
                        profile_id,
                    }));
                }
            }
            Action::LlmOverlayTestConnection => {
                if let Some(profile_id) = selected_llm_profile_id(self) {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                        self.config.clone(),
                    ))));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::TestLlmProfile {
                        profile_id,
                    }));
                }
            }
            Action::LlmOverlayDeleteProfile => {
                if let Some(pid) = selected_llm_profile_id(self) {
                    self.config
                        .llm
                        .profiles
                        .retain(|p| !p.id.eq_ignore_ascii_case(&pid));
                    if self
                        .config
                        .llm
                        .active_profile_id
                        .as_deref()
                        .is_some_and(|a| a.eq_ignore_ascii_case(&pid))
                    {
                        self.config.llm.active_profile_id =
                            self.config.llm.profiles.first().map(|p| p.id.clone());
                    }
                    self.llm_keychain_presence.remove(&pid);
                    let keychain = OsKeychainBackend::new();
                    if let Err(err) = delete_profile_api_key(&keychain, &pid) {
                        tracing::debug!(profile_id = %pid, %err, "failed removing LLM key from keychain");
                    }
                    self.llm_overlay_selected =
                        clamp_index(self.llm_overlay_selected, self.config.llm.profiles.len());
                    self.config_dirty = true;
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                        self.config.clone(),
                    ))));
                }
            }
            Action::VerifyAuditChain => {
                effects.push(TuiEffect::DispatchCore(CoreCommand::VerifyAuditChain));
            }
            Action::RollbackAuditSnapshot => {
                let audit_logs = self.filtered_audit_logs();
                let target_snap = audit_logs
                    .get(clamp_index(self.radar_selected, audit_logs.len()))
                    .and_then(|rec| rec.id)
                    .and_then(|id| self.audit_snapshot_refs.get(&id).cloned())
                    .or_else(|| self.audit_snapshot_refs.values().next().cloned());
                if let Some(snapshot_ref) = target_snap {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::RollbackPreMutationSnapshot { snapshot_ref },
                    ));
                }
            }
            Action::CyclePreMutationMode => {
                let next = match self.config.pre_mutation_policy.mode {
                    PreMutationMode::SmartDefault => PreMutationMode::ForceSnapshot,
                    PreMutationMode::ForceSnapshot => PreMutationMode::NoSnapshot,
                    PreMutationMode::NoSnapshot => PreMutationMode::SmartDefault,
                };
                self.config.pre_mutation_policy.mode = next;
                self.config_dirty = true;
                let mode_str = match next {
                    PreMutationMode::SmartDefault => tr(self.language, "tui_m.pm.mode_smart"),
                    PreMutationMode::ForceSnapshot => tr(self.language, "tui_m.pm.mode_force"),
                    PreMutationMode::NoSnapshot => tr(self.language, "tui_m.pm.mode_none"),
                };
                self.set_banner(
                    StatusLevel::Info,
                    format!("{}: {mode_str}", tr(self.language, "tui_m.pm.policy_badge")),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                    self.config.clone(),
                ))));
            }
            Action::RefreshBackupAudit => {
                effects.push(TuiEffect::DispatchCore(CoreCommand::AuditBackups));
            }
            Action::DedupeAiWeightsCow => {
                let clusters = self
                    .ai_models
                    .as_ref()
                    .map(|inv| inv.duplicate_clusters.clone())
                    .filter(|v| !v.is_empty());
                effects.push(TuiEffect::DispatchCore(CoreCommand::DedupeAiModelWeights {
                    clusters,
                    dry_run: false,
                }));
            }
            Action::EvaluateAgentQuotas => {
                effects.push(TuiEffect::DispatchCore(CoreCommand::EvaluateAgentQuotas));
            }
            Action::OpenPolicyEnvelopeOverlay => {
                self.show_policy_envelope_overlay = true;
                self.policy_envelope_selected = 0;
                effects.push(TuiEffect::DispatchCore(CoreCommand::InspectPolicyEnvelopes));
            }
            Action::ClosePolicyEnvelopeOverlay => {
                self.show_policy_envelope_overlay = false;
            }
            Action::PolicyEnvelopeRefresh => {
                effects.push(TuiEffect::DispatchCore(CoreCommand::InspectPolicyEnvelopes));
            }
            Action::PolicyEnvelopeDryRunSelected => {
                if let Some(env_id) = self.selected_policy_envelope_id() {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::EvaluatePolicyEnvelopeDryRun {
                            envelope_id: env_id,
                        },
                    ));
                }
            }
            Action::PolicyEnvelopeRevokeSelected => {
                if let Some(env_id) = self.selected_policy_envelope_id() {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RevokePolicyEnvelope {
                        envelope_id: env_id,
                    }));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectPolicyEnvelopes));
                }
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn move_llm_overlay_selection(&mut self, delta: isize) -> bool {
        if !self.show_llm_overlay {
            return false;
        }
        let step = delta.unsigned_abs();
        if self.llm_overlay_preset_picker {
            let len = LLM_PRESETS.len();
            if len > 0 {
                self.llm_overlay_preset_selected = if delta < 0 {
                    self.llm_overlay_preset_selected.saturating_sub(step)
                } else {
                    (self.llm_overlay_preset_selected + step).min(len - 1)
                };
            }
        } else if self.llm_overlay_models_picker {
            let len = self.llm_fetched_models.len();
            if len > 0 {
                self.llm_overlay_model_selected = if delta < 0 {
                    self.llm_overlay_model_selected.saturating_sub(step)
                } else {
                    (self.llm_overlay_model_selected + step).min(len - 1)
                };
            }
        } else {
            let len = self.config.llm.profiles.len();
            if len > 0 {
                self.llm_overlay_selected = if delta < 0 {
                    self.llm_overlay_selected.saturating_sub(step)
                } else {
                    (self.llm_overlay_selected + step).min(len - 1)
                };
            }
        }
        true
    }

    pub(super) fn selected_policy_envelope_id(&self) -> Option<String> {
        let envs = self
            .policy_envelopes
            .as_ref()
            .map(|r| r.envelopes.as_slice())?;
        envs.get(
            self.policy_envelope_selected
                .min(envs.len().saturating_sub(1)),
        )
        .map(|e| e.envelope_id.clone())
    }

    pub(super) fn move_policy_envelope_overlay_selection(&mut self, delta: isize) -> bool {
        if !self.show_policy_envelope_overlay {
            return false;
        }
        let len = self
            .policy_envelopes
            .as_ref()
            .map_or(0, |r| r.envelopes.len());
        if len > 0 {
            let step = delta.unsigned_abs();
            self.policy_envelope_selected = if delta < 0 {
                self.policy_envelope_selected.saturating_sub(step)
            } else {
                (self.policy_envelope_selected + step).min(len - 1)
            };
        }
        true
    }
}

/// Formats a compact status line for `LlmOverlay` profile probe result cleanly.
#[allow(dead_code)]
pub(crate) fn format_llm_probe_banner(state: &AppState) -> Option<String> {
    let (pid, probe) = state.llm_last_probe.as_ref()?;
    Some(tr_fmt(
        state.language,
        "tui_m.llm.probe_result",
        &[
            ("id", pid),
            ("ok", if probe.ok { "true" } else { "false" }),
            ("ms", &probe.latency_ms.to_string()),
            ("detail", &probe.detail),
        ],
    ))
}
