//! GUI parity cards for Policy-as-Code (`ValidatePolicyCode`, `DiffPolicyCode`),
//! Policy Envelope Signing (`SignPolicyEnvelope`), and Community Rule Pack Sync
//! (`SyncCommunityRulePack`).

use broomie_i18n::{tr, tr_fmt};
use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Switch, TextInput};

use crate::components::inspector::{bento_card, kv_row, neutral_badge, status_pill};
use crate::state::{GuiAction, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the Policy-as-Code validation & active-config diff card.
pub(crate) fn render_policy_as_code_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let path_input = TextInput::new(&state.v14_edits.policy_code_path)
        .placeholder(tr(lang, "gui_m.policy_code.path_placeholder"))
        .label(tr(lang, "gui_m.policy_code.path_label"))
        .width(Some(220.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.policy_code_path)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().v14_edits.policy_code_path.text.clone();
            dispatch(s, tx, GuiAction::SetPolicyCodePath(val));
        })
        .build(k)
        .key("policy-code-path-input");

    let validate_btn = Button::new(tr(lang, "gui_m.policy_code.validate_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.policy_code_path.trim().is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ValidatePolicyCode);
        })
        .build(k)
        .key("policy-code-validate-btn");

    let diff_btn = Button::new(tr(lang, "gui_m.policy_code.diff_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.policy_code_path.trim().is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::DiffPolicyCode);
        })
        .build(k)
        .key("policy-code-diff-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .shrink()
            .child(path_input)
            .child(validate_btn)
            .child(diff_btn),
    );

    if let Some(val) = &state.policy_code_validation {
        let tone = if val.valid { k.c.success } else { k.c.danger };
        let status_lbl = if val.valid {
            tr(lang, "gui_m.policy_code.status_valid")
        } else {
            tr(lang, "gui_m.policy_code.status_invalid")
        };
        let mut val_col = col()
            .key("policy-code-validation-result")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, tone.border)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .shrink()
                    .child(status_pill(
                        theme,
                        status_lbl,
                        tone.fg,
                        tone.bg,
                        tone.border,
                    ))
                    .child(
                        text(val.path.display().to_string())
                            .font(theme.ty_mono_path)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        for err in val.errors.iter().take(4) {
            val_col = val_col.child(
                text(format!("• {err}"))
                    .font(k.ty.small)
                    .color(k.c.danger.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        for warn in val.warnings.iter().take(4) {
            val_col = val_col.child(
                text(format!("• {warn}"))
                    .font(k.ty.small)
                    .color(k.c.warning.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        body = body.child(val_col);
    }

    if let Some(diff) = &state.policy_code_diff {
        let mut diff_col = col()
            .key("policy-code-diff-result")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(
                text(tr_fmt(
                    lang,
                    "gui_m.policy_code.diff_done",
                    &[("count", &diff.changes.len().to_string())],
                ))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        for (idx, ch) in diff.changes.iter().take(6).enumerate() {
            diff_col = diff_col.child(
                kv_row(
                    theme,
                    &ch.field,
                    format!("{} -> {}", ch.current_value, ch.proposed_value),
                    true,
                )
                .key(format!("policy-code-diff-row-{idx}")),
            );
        }
        body = body.child(diff_col);
    }

    bento_card(
        theme,
        "policy-as-code-card",
        tr(lang, "gui_m.policy_code.title"),
        Some(tr(lang, "gui_m.policy_code.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

/// Renders the Sign Policy Envelope draft card (`SignPolicyEnvelope`) alongside existing envelope
/// inspection controls.
pub(crate) fn render_sign_policy_envelope_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let id_input = TextInput::new(&state.v14_edits.policy_envelope_id)
        .placeholder(tr(lang, "gui_m.envelope.sign_id_placeholder"))
        .label(tr(lang, "gui_m.envelope.sign_id_label"))
        .width(Some(160.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.policy_envelope_id)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().v14_edits.policy_envelope_id.text.clone();
            dispatch(s, tx, GuiAction::SetPolicyEnvelopeIdDraft(val));
        })
        .build(k)
        .key("policy-envelope-sign-id-input");

    let cats_input = TextInput::new(&state.v14_edits.policy_envelope_categories)
        .placeholder(tr(lang, "gui_m.envelope.sign_cats_placeholder"))
        .label(tr(lang, "gui_m.envelope.sign_cats_label"))
        .width(Some(180.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.policy_envelope_categories)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().v14_edits.policy_envelope_categories.text.clone();
            dispatch(s, tx, GuiAction::SetPolicyEnvelopeCategoriesDraft(val));
        })
        .build(k)
        .key("policy-envelope-sign-cats-input");

    let max_mb_input = TextInput::new(&state.v14_edits.policy_envelope_max_mb)
        .placeholder("2048")
        .label(tr(lang, "gui_m.envelope.sign_max_mb_label"))
        .width(Some(92.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.policy_envelope_max_mb)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().v14_edits.policy_envelope_max_mb.text.clone();
            dispatch(s, tx, GuiAction::SetPolicyEnvelopeMaxMbDraft(val));
        })
        .build(k)
        .key("policy-envelope-sign-mb-input");

    let days_input = TextInput::new(&state.v14_edits.policy_envelope_days)
        .placeholder("30")
        .label(tr(lang, "gui_m.envelope.sign_days_label"))
        .width(Some(72.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.policy_envelope_days)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().v14_edits.policy_envelope_days.text.clone();
            dispatch(s, tx, GuiAction::SetPolicyEnvelopeDaysDraft(val));
        })
        .build(k)
        .key("policy-envelope-sign-days-input");

    let snap_switch = row()
        .gap(6.0)
        .center_y()
        .child(
            Switch::new(state.policy_envelope_require_snapshot_draft)
                .label(tr(lang, "gui_m.envelope.sign_require_snap"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePolicyEnvelopeRequireSnapshot);
                })
                .build(k)
                .key("policy-envelope-sign-snap-switch"),
        )
        .child(
            text(tr(lang, "gui_m.envelope.sign_require_snap"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );

    let sign_btn = Button::new(tr(lang, "gui_m.envelope.sign_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(
            state.backend_read_only
                || state.policy_envelope_id_draft.trim().is_empty()
                || state.policy_envelope_categories_draft.trim().is_empty(),
        )
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SignPolicyEnvelopeDraft);
        })
        .build(k)
        .key("policy-envelope-sign-btn");

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .child(id_input)
                .child(cats_input)
                .child(max_mb_input)
                .child(days_input),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .child(snap_switch)
                .child(sign_btn),
        );

    if let Some(signed) = &state.last_signed_policy_envelope {
        body = body.child(
            status_pill(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.envelope.signed_status",
                    &[("id", &signed.payload.envelope_id)],
                ),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("policy-envelope-signed-pill"),
        );
    }

    bento_card(
        theme,
        "policy-envelope-sign-card",
        tr(lang, "gui_m.envelope.sign_title"),
        Some(tr(lang, "gui_m.envelope.sign_subtitle").to_string()),
        Some(k.c.bg_accent),
        None,
        Vec::new(),
        body,
    )
}

/// Renders the Community Rule Pack Sync card (`SyncCommunityRulePack`) with dry-run verification
/// and pinned Ed25519 public key support.
pub(crate) fn render_community_rule_pack_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let src_input = TextInput::new(&state.v14_edits.community_rule_pack_source)
        .placeholder(tr(lang, "gui_m.rules_pack.source_placeholder"))
        .label(tr(lang, "gui_m.rules_pack.source_label"))
        .width(Some(210.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.community_rule_pack_source)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().v14_edits.community_rule_pack_source.text.clone();
            dispatch(s, tx, GuiAction::SetCommunityRulePackSource(val));
        })
        .build(k)
        .key("community-rule-pack-source-input");

    let pubkey_input = TextInput::new(&state.v14_edits.community_rule_pack_pubkey)
        .placeholder(tr(lang, "gui_m.rules_pack.pubkey_placeholder"))
        .label(tr(lang, "gui_m.rules_pack.pubkey_label"))
        .width(Some(180.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.community_rule_pack_pubkey)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().v14_edits.community_rule_pack_pubkey.text.clone();
            dispatch(s, tx, GuiAction::SetCommunityRulePackPubkey(val));
        })
        .build(k)
        .key("community-rule-pack-pubkey-input");

    let dry_btn = Button::new(tr(lang, "gui_m.rules_pack.dry_run_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only || state.community_rule_pack_source.trim().is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SyncCommunityRulePack { dry_run: true });
        })
        .build(k)
        .key("community-rule-pack-dry-btn");

    let sync_btn = Button::new(tr(lang, "gui_m.rules_pack.sync_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only || state.community_rule_pack_source.trim().is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SyncCommunityRulePack { dry_run: false });
        })
        .build(k)
        .key("community-rule-pack-sync-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .shrink()
            .child(src_input)
            .child(pubkey_input)
            .child(dry_btn)
            .child(sync_btn),
    );

    if let Some(rep) = &state.last_community_rule_pack_sync {
        body = body.child(
            row()
                .key("community-rule-pack-result")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .child(status_pill(
                    theme,
                    tr_fmt(
                        lang,
                        "gui_m.rules_pack.sync_done",
                        &[
                            ("name", &rep.manifest.name),
                            ("count", &rep.rules_installed.to_string()),
                        ],
                    ),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ))
                .child(neutral_badge(theme, format!("v{}", rep.manifest.version))),
        );
    }

    bento_card(
        theme,
        "community-rule-pack-card",
        tr(lang, "gui_m.rules_pack.title"),
        Some(tr(lang, "gui_m.rules_pack.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}
