//! Track B Agent Quota Guard card for Agents overview: surfaces quota violations and
//! protected active-PID / dirty-Git workspaces (0 B auto-deleted).

use broomie_i18n::{tr, tr_plural_fmt};
use rune::{El, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::{neutral_badge, section_card, status_pill};
use crate::state::{GuiAction, GuiState, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the **Agent Quota Guard** card displaying quota violations & protected items.
pub(crate) fn render_agent_quota_guard_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    let mut accent = Some(k.c.info.fg);
    let mut summary_badges = row().w_full().min_w(0.0).gap(6.0).flex_wrap().center_y();

    if let Some(report) = &state.agent_quotas {
        let viol_count = report.violations.len();
        let prot_count = report.protected_items.len();
        let viol_role = if viol_count > 0 {
            accent = Some(k.c.warning.fg);
            k.c.warning
        } else {
            accent = Some(k.c.success.fg);
            k.c.success
        };
        summary_badges = summary_badges
            .child(
                status_pill(
                    theme,
                    tr_plural_fmt(lang, "gui_p.quota.violations_count", viol_count, &[]),
                    viol_role.fg,
                    viol_role.bg,
                    viol_role.border,
                )
                .key("agents-quota-violations-pill"),
            )
            .child(
                status_pill(
                    theme,
                    tr_plural_fmt(lang, "gui_p.quota.protected_count", prot_count, &[]),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                )
                .key("agents-quota-protected-pill"),
            )
            .child(neutral_badge(
                theme,
                tr(lang, "gui_m.quota.protected_badge"),
            ));
        body = body.child(summary_badges);

        if report.violations.is_empty() {
            body = body.child(
                text(tr(lang, "gui_m.quota.no_violations"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (idx, viol) in report.violations.iter().take(6).enumerate() {
                body = body.child(
                    row()
                        .key(format!("agents-quota-violation-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .radius(k.radius.xs)
                        .fill(k.c.warning.bg)
                        .border(1.0, k.c.warning.border)
                        .child(
                            text(format!("{} · {:?}", viol.harness_id, viol.resource_kind))
                                .font(k.ty.small_medium)
                                .color(k.c.warning.fg)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(&viol.summary)
                                .font(k.ty.small)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(spacer())
                        .child(
                            text(format_bytes_localized(lang, viol.reclaimable_bytes))
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        ),
                );
            }
        }

        for (idx, prot) in report.protected_items.iter().take(6).enumerate() {
            body = body.child(
                row()
                    .key(format!("agents-quota-protected-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(status_pill(
                        theme,
                        format!("{:?}", prot.reason),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    ))
                    .child(
                        text(format!("{} — {}", prot.harness_id, prot.path.display()))
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(spacer())
                    .child(
                        text(&prot.detail)
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        }
    } else {
        body = body.child(
            text(tr(lang, "gui_m.quota.no_violations"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    section_card(
        theme,
        "agents-quota-guard-card",
        tr(lang, "gui_m.quota.card_title"),
        None,
        accent,
        Some(&glyphs::LOCK),
        vec![
            Button::new(tr(lang, "gui_m.quota.refresh_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::EvaluateAgentQuotas);
                })
                .build(k)
                .key("agents-quota-refresh-btn"),
        ],
        body,
    )
}
