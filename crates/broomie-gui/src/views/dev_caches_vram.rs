//! Track B Local AI Model Hub VRAM-Fit assessment, KV-Cache & MLX calculator, and CoW Dedupe.

use broomie_core::Language;
use broomie_core::cleaners::{KvCacheQuant, VramFitStatus};
use broomie_i18n::{tr, tr_fmt};
use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::{
    callout_banner, kv_row, neutral_badge, section_card, status_pill,
};
use crate::state::{GuiAction, GuiState, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

const CTX_PRESETS: &[(u64, &str)] = &[(8192, "8K"), (32768, "32K"), (131_072, "128K")];
const PARALLEL_PRESETS: &[u64] = &[1, 2, 4, 8];

fn vram_fit_badge(lang: Language, theme: &BroomieTheme, fit: VramFitStatus) -> El {
    let k = &theme.kit;
    let (key, role) = match fit {
        VramFitStatus::FitsInVram => ("gui_m.ai.vram_fits", k.c.success),
        VramFitStatus::PartialCpuOffload => ("gui_m.ai.vram_partial", k.c.warning),
        VramFitStatus::Oversized => ("gui_m.ai.vram_oversized", k.c.danger),
        VramFitStatus::Unknown => ("gui_m.ai.vram_unknown", k.c.info),
    };
    status_pill(theme, tr(lang, key), role.fg, role.bg, role.border)
}

/// Renders the GGUF / MLX KV-Cache VRAM-Fit Hub + CoW Reflink Dedupe actions inside `DevCaches > AiModels`.
pub(crate) fn render_ai_models_vram_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let has_dup_clusters = state
        .ai_models
        .as_ref()
        .is_some_and(|inv| !inv.duplicate_clusters.is_empty());

    let header_actions = vec![
        Button::new(tr(lang, "gui_m.ai.dedupe_weights_btn"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .disabled(!has_dup_clusters)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::DedupeAllAiModelWeights);
            })
            .build(k)
            .key("dev-ai-cow-dedupe-btn"),
    ];

    let mut ctx_bar = row()
        .key("dev-ai-vram-ctx-bar")
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            text(tr(lang, "gui_m.ai.vram_ctx_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for &(ctx_val, label) in CTX_PRESETS {
        let active = state.vram_advisor_ctx == ctx_val;
        ctx_bar = ctx_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetVramAdvisorContext(ctx_val));
                })
                .build(k)
                .key(format!("dev-ai-ctx-{ctx_val}")),
        );
    }

    let mut kv_bar = row()
        .key("dev-ai-vram-kv-bar")
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            text(tr(lang, "gui_m.ai.vram_kv_quant_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for &quant in &KvCacheQuant::ALL {
        let active = state.vram_advisor_kv_quant == quant;
        kv_bar = kv_bar.child(
            Button::new(quant.display_name())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetVramAdvisorKvQuant(quant));
                })
                .build(k)
                .key(format!("dev-ai-kv-{}", quant.as_str())),
        );
    }

    let mut par_bar = row()
        .key("dev-ai-vram-parallel-bar")
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .shrink()
        .min_w(0.0)
        .child(
            text(tr(lang, "gui_m.ai.vram_parallel_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for &slots in PARALLEL_PRESETS {
        let active = state.vram_advisor_parallel == slots;
        par_bar = par_bar.child(
            Button::new(format!("{slots}x"))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetVramAdvisorParallel(slots));
                })
                .build(k)
                .key(format!("dev-ai-par-{slots}")),
        );
    }

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .key("dev-ai-vram-controls")
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .flex_wrap()
            .shrink()
            .child(ctx_bar)
            .child(kv_bar)
            .child(par_bar),
    );

    if let Some(report) = &state.ai_models_vram {
        let mut pills = row().w_full().min_w(0.0).gap(6.0).flex_wrap().shrink();
        if let Some(vram) = report.budget.vram_bytes {
            pills = pills.child(
                neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "gui_m.ai.vram_budget_pill",
                        &[("vram", &format_bytes_localized(lang, vram))],
                    ),
                )
                .key("dev-ai-vram-budget-pill"),
            );
        }
        if let Some(headroom) = report.budget.wired_headroom_bytes() {
            pills = pills.child(
                neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "gui_m.ai.wired_headroom_pill",
                        &[("bytes", &format_bytes_localized(lang, headroom))],
                    ),
                )
                .key("dev-ai-wired-headroom-pill"),
            );
        }
        body = body.child(pills);

        if !report.redundant_groups.is_empty() {
            let summary_lines: Vec<String> = report
                .redundant_groups
                .iter()
                .take(4)
                .map(|g| {
                    format!(
                        "{}: {}",
                        g.base_model_key,
                        format_bytes_localized(lang, g.reclaimable_bytes)
                    )
                })
                .collect();
            body = body.child(callout_banner(
                theme,
                "dev-ai-redundant-quants-banner",
                tr(lang, "gui_m.ai.redundant_quants_title"),
                summary_lines.join(" · "),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                Vec::new(),
            ));
        }

        for (idx, item) in report.assessments.iter().take(12).enumerate() {
            body = body.child(
                row()
                    .key(format!("dev-ai-vram-row-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(vram_fit_badge(lang, theme, item.fit_status))
                    .child(neutral_badge(
                        theme,
                        item.metadata.model_format.display_name(),
                    ))
                    .child(
                        text(
                            item.path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("model.gguf"),
                        )
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                    )
                    .child(
                        text(item.summary.as_str())
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                    ),
            );
        }
    }

    if let Some(dedupe) = &state.last_ai_dedupe_report {
        body = body.child(kv_row(
            theme,
            tr(lang, "gui_m.ai.dedupe_weights_btn"),
            tr_fmt(
                lang,
                "gui_m.ai.dedupe_weights_done",
                &[
                    ("cloned", &dedupe.cloned_files.to_string()),
                    (
                        "saved",
                        &format_bytes_localized(lang, dedupe.reclaimed_bytes),
                    ),
                ],
            ),
            true,
        ));
    }

    section_card(
        theme,
        "dev-ai-vram-hub",
        tr(lang, "gui_m.ai.vram_advisor_title"),
        None,
        Some(k.c.info.fg),
        Some(&glyphs::SPARKLE),
        header_actions,
        body,
    )
}
