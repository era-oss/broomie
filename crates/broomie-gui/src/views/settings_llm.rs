//! Modular Settings cards for External AI / LLM (BYOK + OS Keychain) and Pre-Mutation Snapshot Policy.

use broomie_core::{LLM_PRESETS, LlmNetworkPolicy, LlmProtocol, PreMutationMode, find_llm_preset};
use broomie_i18n::{tr, tr_fmt};
use rune::{El, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, SegmentedControl, Switch, TextInput, glyphs};
use zeroize::Zeroize;

use crate::components::inspector::{bento_card, neutral_badge, section_card, status_pill};
use crate::state::{GuiAction, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn ssrf_badge_spec(policy: LlmNetworkPolicy) -> (&'static str, bool) {
    match policy {
        LlmNetworkPolicy::LocalOnly => ("gui_m.llm.ssrf_local", true),
        LlmNetworkPolicy::TrustedCloudHttps => ("gui_m.llm.ssrf_trusted_cloud", true),
        LlmNetworkPolicy::PrivateNetworkHttps => ("gui_m.llm.ssrf_private_lan", false),
        LlmNetworkPolicy::CustomCidrs => ("gui_m.llm.ssrf_custom_cidrs", false),
    }
}

fn protocol_label(protocol: LlmProtocol) -> &'static str {
    match protocol {
        LlmProtocol::OpenAiChat => "OpenAI Chat",
        LlmProtocol::OpenAiResponses => "Responses",
        LlmProtocol::AnthropicMessages => "Anthropic",
        LlmProtocol::GeminiGenerateContent => "Gemini",
        LlmProtocol::OllamaChat => "Ollama",
    }
}

const ALL_PROTOCOLS: [LlmProtocol; 5] = [
    LlmProtocol::OpenAiChat,
    LlmProtocol::OpenAiResponses,
    LlmProtocol::AnthropicMessages,
    LlmProtocol::GeminiGenerateContent,
    LlmProtocol::OllamaChat,
];

const ALL_POLICIES: [LlmNetworkPolicy; 4] = [
    LlmNetworkPolicy::LocalOnly,
    LlmNetworkPolicy::TrustedCloudHttps,
    LlmNetworkPolicy::PrivateNetworkHttps,
    LlmNetworkPolicy::CustomCidrs,
];

/// Renders the **External AI / LLM (BYOK)** Settings card with master opt-in switch,
/// profile CRUD, 15-preset quick-add strip, protocol & SSRF badges, Keychain secret box,
/// model list fetcher, and live `[Test Connection]` probe status.
pub(crate) fn render_llm_byok_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let llm = &state.settings_draft.llm;
    let ai_enabled = llm.enabled || state.config.explainer_ai_opt_in;

    let opt_in_switch = Switch::new(ai_enabled)
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleExplainerAiOptIn);
        })
        .build(k)
        .label(tr(lang, "explainer.ai_opt_in_badge"))
        .key("settings-explainer-ai-switch");

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(
        row()
            .key("settings-row-explainer-ai")
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(tr(lang, "gui_m.llm.master_opt_in"))
                    .font(k.ty.body_medium)
                    .color(k.c.text_base),
            )
            .child(status_pill(
                theme,
                tr(lang, "gui_m.llm.badge_pii_redacted"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ))
            .child(spacer())
            .child(opt_in_switch),
    );

    // Quick 1-click preset selector across all 15 built-in providers
    let mut preset_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(tr(lang, "gui_m.llm.add_preset"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for preset in LLM_PRESETS.iter() {
        let preset_id = preset.id.to_string();
        preset_row = preset_row.child(
            Button::new(preset.display_name)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AddLlmPresetProfile(preset_id.clone()));
                })
                .build(k)
                .key(format!("settings-llm-preset-{}", preset.id)),
        );
    }
    body = body.child(preset_row);

    // Active profile selector bar + Delete
    let active_id = state
        .llm_selected_profile_id
        .clone()
        .or_else(|| llm.active_profile_id.clone())
        .or_else(|| llm.profiles.first().map(|p| p.id.clone()));

    if llm.profiles.is_empty() {
        body = body.child(
            text(tr(lang, "gui_m.llm.no_profiles"))
                .key("settings-llm-empty")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    } else {
        let mut prof_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(
                text(tr(lang, "gui_m.llm.active_profile"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
        for prof in &llm.profiles {
            let pid = prof.id.clone();
            let selected = active_id.as_deref() == Some(prof.id.as_str());
            prof_row = prof_row.child(
                Button::new(format!("{} ({})", prof.display_name, prof.id))
                    .variant(if selected {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectLlmProfile(pid.clone()));
                    })
                    .build(k)
                    .key(format!("settings-llm-profile-{}", prof.id)),
            );
        }
        if let Some(del_id) = active_id.clone() {
            prof_row = prof_row.child(spacer()).child(
                Button::new(tr(lang, "gui_m.llm.delete_profile"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DeleteLlmProfile(del_id.clone()));
                    })
                    .build(k)
                    .key("settings-llm-delete-profile-btn"),
            );
        }
        body = body.child(prof_row);
    }

    if let Some(prof) = active_id
        .as_deref()
        .and_then(|id| llm.profile(id))
        .or_else(|| llm.profiles.first())
    {
        let prof_id = prof.id.clone();
        let (ssrf_key, is_strict_ssrf) = ssrf_badge_spec(prof.network_policy);
        let ssrf_role = if is_strict_ssrf {
            k.c.success
        } else {
            k.c.warning
        };
        let keychain_saved = state
            .llm_keychain_presence
            .get(&prof.id)
            .copied()
            .unwrap_or(false);

        // Badges row: live SSRF pill + ZDR toggle pill + preset tag
        let mut badge_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(
                status_pill(
                    theme,
                    tr(lang, ssrf_key),
                    ssrf_role.fg,
                    ssrf_role.bg,
                    ssrf_role.border,
                )
                .key("settings-llm-ssrf-badge"),
            );
        let is_openrouter = prof.preset_id.as_deref() == Some("openrouter")
            || prof.endpoint.contains("openrouter.ai");
        if is_openrouter || prof.openrouter_zdr {
            let zdr_id = prof.id.clone();
            let zdr_lbl = tr(
                lang,
                if prof.openrouter_zdr {
                    "gui_m.llm.badge_zdr"
                } else {
                    "gui_m.llm.badge_zdr_off"
                },
            );
            badge_row = badge_row.child(
                Button::new(zdr_lbl)
                    .variant(if prof.openrouter_zdr {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::ToggleLlmProfileZeroRetention(zdr_id.clone()),
                        );
                    })
                    .build(k)
                    .key("settings-llm-zdr-btn"),
            );
        }
        if let Some(pid) = prof.preset_id.as_deref()
            && find_llm_preset(pid).is_some_and(|p| p.is_local)
        {
            badge_row = badge_row.child(neutral_badge(theme, "Local"));
        }
        body = body.child(badge_row);

        // Protocol & Network policy segmented controls
        let proto_labels: Vec<&str> = ALL_PROTOCOLS.iter().map(|&p| protocol_label(p)).collect();
        let proto_idx = ALL_PROTOCOLS.iter().position(|&p| p == prof.protocol);
        let proto_pid = prof_id.clone();
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(tr(lang, "gui_m.llm.protocol"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    SegmentedControl::new(&proto_labels, proto_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&protocol) = ALL_PROTOCOLS.get(idx) {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::SetLlmProfileProtocol {
                                        id: proto_pid.clone(),
                                        protocol,
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key("settings-llm-protocol-seg"),
                ),
        );

        let policy_labels: Vec<&str> = ALL_POLICIES
            .iter()
            .map(|&p| tr(lang, ssrf_badge_spec(p).0))
            .collect();
        let policy_idx = ALL_POLICIES.iter().position(|&p| p == prof.network_policy);
        let policy_pid = prof_id.clone();
        body = body.child(
            SegmentedControl::new(&policy_labels, policy_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&policy) = ALL_POLICIES.get(idx) {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetLlmProfileNetworkPolicy {
                                id: policy_pid.clone(),
                                policy,
                            },
                        );
                    }
                })
                .build(k)
                .key("settings-llm-ssrf-policy-seg"),
        );

        // Base URL input
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "gui_m.llm.base_url"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    el().grow(1.0).shrink().min_w(200.0).child(
                        TextInput::new(&state.v14_edits.llm_endpoint)
                            .placeholder(prof.endpoint.as_str())
                            .label(tr(lang, "gui_m.llm.base_url"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.llm_endpoint)
                            .on_submit(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().v14_edits.llm_endpoint.text.clone();
                                dispatch(s, tx, GuiAction::SetLlmProfileBaseUrlDraft(val));
                                dispatch(s, tx, GuiAction::ApplyLlmProfileBaseUrl);
                            })
                            .build(k)
                            .key("settings-llm-base-url-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "key.apply"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.llm_endpoint.text.clone();
                            dispatch(s, tx, GuiAction::SetLlmProfileBaseUrlDraft(val));
                            dispatch(s, tx, GuiAction::ApplyLlmProfileBaseUrl);
                        })
                        .build(k)
                        .key("settings-llm-base-url-apply-btn"),
                ),
        );

        // Model input + Fetch Models button + fetched models chips
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "gui_m.llm.model"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    el().grow(1.0).shrink().min_w(180.0).child(
                        TextInput::new(&state.v14_edits.llm_model)
                            .placeholder(prof.model.as_str())
                            .label(tr(lang, "gui_m.llm.model"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.llm_model)
                            .on_submit(move |s: &mut S, tx: &mut Tx| {
                                let val = s.gui().v14_edits.llm_model.text.clone();
                                dispatch(s, tx, GuiAction::SetLlmProfileModelDraft(val));
                                dispatch(s, tx, GuiAction::ApplyLlmProfileModel);
                            })
                            .build(k)
                            .key("settings-llm-model-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "gui_m.llm.fetch_models"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(state.llm_testing)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::FetchLlmProfileModels);
                        })
                        .build(k)
                        .key("settings-llm-fetch-models-btn"),
                ),
        );

        if !state.llm_fetched_models.is_empty() {
            let mut models_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap();
            for (idx, desc) in state.llm_fetched_models.iter().take(10).enumerate() {
                let mid = desc.id.clone();
                let is_curr = prof.model == desc.id;
                let lbl = desc.display_name.as_deref().unwrap_or(&desc.id);
                models_row = models_row.child(
                    Button::new(lbl)
                        .variant(if is_curr {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Ghost
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickLlmFetchedModel(mid.clone()));
                        })
                        .build(k)
                        .key(format!("settings-llm-fetched-model-{idx}")),
                );
            }
            body = body.child(models_row);
        }

        // Secure OS Keychain API key input (zeroized on submit)
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(tr(lang, "gui_m.llm.api_key"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    el().grow(1.0).shrink().min_w(200.0).child(
                        TextInput::new(&state.v14_edits.llm_api_key)
                            .placeholder(tr(lang, "gui_m.llm.api_key_placeholder"))
                            .label(tr(lang, "gui_m.llm.api_key"))
                            .secure()
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.llm_api_key)
                            .on_submit(move |s: &mut S, tx: &mut Tx| {
                                let mut val = s.gui().v14_edits.llm_api_key.text.clone();
                                s.gui_mut().v14_edits.llm_api_key.text.zeroize();
                                s.gui_mut().v14_edits.llm_api_key.clear();
                                dispatch(s, tx, GuiAction::SetLlmApiKeyDraft(val.clone()));
                                val.zeroize();
                                dispatch(s, tx, GuiAction::SaveLlmProfileApiKey);
                            })
                            .build(k)
                            .key("settings-llm-api-key-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "gui_m.llm.save_key"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let mut val = s.gui().v14_edits.llm_api_key.text.clone();
                            s.gui_mut().v14_edits.llm_api_key.text.zeroize();
                            s.gui_mut().v14_edits.llm_api_key.clear();
                            dispatch(s, tx, GuiAction::SetLlmApiKeyDraft(val.clone()));
                            val.zeroize();
                            dispatch(s, tx, GuiAction::SaveLlmProfileApiKey);
                        })
                        .build(k)
                        .key("settings-llm-save-key-btn"),
                )
                .child(
                    Button::new(tr(lang, "gui_m.llm.clear_key"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(!keychain_saved)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ClearLlmProfileApiKey);
                        })
                        .build(k)
                        .key("settings-llm-clear-key-btn"),
                ),
        );

        // Test connection row + inline latency/capability pill
        let mut test_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                Button::new(if state.llm_testing {
                    tr(lang, "gui_m.llm.testing")
                } else {
                    tr(lang, "gui_m.llm.test_connection")
                })
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.llm_testing)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TestLlmProfileConnection);
                })
                .build(k)
                .key("settings-llm-test-btn"),
            );
        if let Some((pid, probe)) = &state.llm_last_probe
            && pid == &prof.id
        {
            let role = if probe.ok { k.c.success } else { k.c.danger };
            let txt = if probe.ok {
                let mode = if probe.structured_supported {
                    "JSON"
                } else {
                    "Prompt"
                };
                tr_fmt(
                    lang,
                    "gui_m.llm.probe_ok",
                    &[("ms", &probe.latency_ms.to_string()), ("mode", mode)],
                )
            } else {
                tr_fmt(
                    lang,
                    "gui_m.llm.probe_fail",
                    &[
                        ("ms", &probe.latency_ms.to_string()),
                        ("detail", &probe.detail),
                    ],
                )
            };
            test_row = test_row.child(
                status_pill(theme, txt, role.fg, role.bg, role.border)
                    .key("settings-llm-probe-pill"),
            );
        }
        body = body.child(test_row);
    }

    bento_card(
        theme,
        "settings-llm-byok-card",
        tr(lang, "gui_m.llm.card_title"),
        Some(tr(lang, "gui_m.llm.card_desc").to_string()),
        Some(if ai_enabled {
            k.c.success.fg
        } else {
            k.c.text_muted
        }),
        Some(&glyphs::SPARKLE),
        vec![],
        body,
    )
}

/// Renders the Pre-Mutation Snapshot Policy card inside Cleaning & Vault Settings.
pub(crate) fn render_pre_mutation_policy_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let mode = state.settings_draft.pre_mutation_policy.mode;
    let modes = [
        (
            PreMutationMode::SmartDefault,
            tr(lang, "gui_m.pm.mode_smart"),
        ),
        (
            PreMutationMode::ForceSnapshot,
            tr(lang, "gui_m.pm.mode_force"),
        ),
        (PreMutationMode::NoSnapshot, tr(lang, "gui_m.pm.mode_none")),
    ];
    let labels: Vec<&str> = modes.iter().map(|(_, lbl)| *lbl).collect();
    let active_idx = modes.iter().position(|(m, _)| *m == mode);

    let body = SegmentedControl::new(&labels, active_idx)
        .fit()
        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
            if let Some(&(next_mode, _)) = modes.get(idx) {
                dispatch(s, tx, GuiAction::SetPreMutationMode(next_mode));
            }
        })
        .build(k)
        .key("settings-pre-mutation-mode-seg");

    section_card(
        theme,
        "settings-pre-mutation-card",
        tr(lang, "gui_m.pm.policy_title"),
        Some(tr(lang, "gui_m.pm.policy_desc").to_string()),
        Some(k.c.info.fg),
        None,
        vec![],
        body,
    )
}
