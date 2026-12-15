use broomie_core::analyzer::FileVisualCategory;
use broomie_core::{CleanItemOutcome, DeletionMode, Language};
use broomie_i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, RollingText, ScrollBar, glyphs};

use crate::components::celebration::render_section_post_clean_impact;
use crate::components::inspector::{
    StickyActionDock, bento_card, deletion_mode_bar_for_mode, neutral_badge,
    render_trash_pending_callout, status_pill,
};
use crate::state::{DiskSubView, GuiAction, GuiState, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

use super::{localized_deletion_mode, localized_outcome_label};

pub(super) fn format_basket_kind(lang: Language, is_dir: bool) -> &'static str {
    if is_dir {
        tr(lang, "gui.disk.folder_short")
    } else {
        tr(lang, "gui.disk.file_short")
    }
}

fn format_basket_category(lang: Language, category: FileVisualCategory) -> &'static str {
    match category {
        FileVisualCategory::Media => tr(lang, "gui.disk.media"),
        FileVisualCategory::Archive => tr(lang, "gui.disk.archive"),
        FileVisualCategory::Code => tr(lang, "gui.disk.code"),
        FileVisualCategory::Document => tr(lang, "gui.disk.docs"),
        FileVisualCategory::AppOrBinary => tr(lang, "gui.disk.app_bin"),
        FileVisualCategory::SystemOrCache => tr(lang, "gui.disk.cache_short"),
        FileVisualCategory::Other => tr(lang, "gui.disk.other_short"),
    }
}

pub(super) fn render_basket_clean_summary_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    let summary = state.basket_clean_summary.as_ref()?;
    let k = &theme.kit;
    let lang = state.active_lang();
    let role = if summary.failed_count > 0 {
        k.c.danger
    } else if summary.skipped_count > 0 || summary.mode == DeletionMode::DryRun {
        k.c.warning
    } else {
        k.c.success
    };
    let headline = tr_args(
        lang,
        "gui.disk.freed_cleaned_skipped_failed",
        &[
            tr(lang, "space_lens.basket_summary_title"),
            localized_deletion_mode(lang, summary.mode),
            &format_bytes_localized(lang, summary.freed_bytes),
            &summary.succeeded_count.to_string(),
            &summary.skipped_count.to_string(),
            &summary.failed_count.to_string(),
        ],
    );
    let mut box_el = col()
        .key("disk-basket-clean-summary")
        .role("status")
        .label(headline.clone())
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(role.bg)
        .border(1.0, role.border)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(headline)
                        .font(k.ty.small_medium)
                        .color(role.fg)
                        .wrap()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    Button::new(tr(lang, "gui.modal.btn_close"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::DismissBasketCleanSummary);
                        })
                        .build(k)
                        .key("disk-basket-summary-dismiss"),
                ),
        );

    let failed_or_skipped: Vec<&CleanItemOutcome> = summary
        .outcomes
        .iter()
        .filter(|o| o.error.is_some() || matches!(o.outcome.as_str(), "Failed" | "Skipped"))
        .take(5)
        .collect();
    for outcome in failed_or_skipped {
        let err_detail = outcome.error.as_deref().unwrap_or(outcome.outcome.as_str());
        box_el = box_el.child(
            text(format!(
                "[{}] {} — {}",
                outcome.outcome,
                outcome.path.display(),
                err_detail
            ))
            .font(k.ty.mono)
            .color(k.c.text_base)
            .wrap()
            .w_full(),
        );
    }
    Some(box_el)
}

fn render_basket_items_list<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    max_height: Option<f32>,
    item_key_prefix: &str,
    remove_key_prefix: &str,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let mut list_col = col().w_full().min_w(0.0).gap(6.0);
    for (idx, item) in state.collector_basket.items().iter().enumerate() {
        let rm_path = item.path.clone();
        let outcome = state.basket_item_outcomes.get(&item.path);
        let mut top = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(neutral_badge(theme, format_basket_kind(lang, item.is_dir)))
            .child(neutral_badge(
                theme,
                format_basket_category(lang, item.category),
            ));
        if state.is_basket_item_cloud_placeholder(item) {
            top = top.child(status_pill(
                theme,
                tr(lang, "space_lens.basket_badge_cloud_only"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }
        let top = top
            .child(
                text(item.path.display().to_string())
                    .font(theme.ty_mono_path)
                    .color(k.c.text_base)
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .truncate(),
            )
            .child(
                text(format_bytes_localized(lang, item.size_bytes))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
            )
            .child(
                Button::new("")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::CLOSE)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RemoveFromCollectorBasket(rm_path.clone()));
                    })
                    .build(k)
                    .label(tr(lang, "settings.remove_item"))
                    .key(format!("{remove_key_prefix}-{idx}")),
            );

        let mut item_box = col()
            .key(format!("{item_key_prefix}-{idx}"))
            .role("group")
            .label(format!(
                "{} ({})",
                item.path.display(),
                format_bytes_localized(lang, item.size_bytes)
            ))
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.xs)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(
                1.0,
                if outcome.is_some_and(|o| o.error.is_some()) {
                    k.c.danger.border
                } else {
                    k.c.border_muted
                },
            )
            .child(top);

        if let Some(o) = outcome {
            let role = if o.outcome == "Failed" {
                k.c.danger
            } else {
                k.c.warning
            };
            let detail = o.error.as_deref().unwrap_or(o.outcome.as_str());
            item_box = item_box.child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(status_pill(
                        theme,
                        localized_outcome_label(lang, &o.outcome),
                        role.fg,
                        role.bg,
                        role.border,
                    ))
                    .child(
                        text(detail)
                            .font(k.ty.small)
                            .color(role.fg)
                            .wrap()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    ),
            );
        }
        list_col = list_col.child(item_box);
    }

    if let Some(mh) = max_height {
        col()
            .w_full()
            .min_w(0.0)
            .max_h(mh)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .scroll_bar(k)
            .child(list_col)
    } else {
        list_col
    }
}

/// Floating Glass Sticky Collector Basket Dock pinned to the bottom of `SpaceLens` & `LargeOld`.
/// Preserves `"disk-collector-basket-card"`, `"disk-basket-empty"`, `"disk-basket-item-{idx}"`,
/// `"disk-basket-open-tab-btn"`, `"disk-basket-clear-btn"`, `"disk-basket-execute-btn"`.
/// Chains `.role("region")` so `audit_runtime_layout` keeps `toolbar_count == 1`.
pub fn render_sticky_collector_basket_dock<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let count = state.collector_basket.len();
    let total = state.collector_basket.total_bytes();
    let is_danger = matches!(
        state.deletion_mode,
        DeletionMode::Permanent | DeletionMode::Shred
    );

    let open_tab_btn = Button::new(tr(lang, "gui.disk.tab_basket"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetDiskSubView(DiskSubView::Basket));
        })
        .build(k)
        .key("disk-basket-open-tab-btn");

    let clear_btn = Button::new(tr(lang, "space_lens.basket_clear"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ClearCollectorBasket);
        })
        .build(k)
        .key("disk-basket-clear-btn");

    let execute_btn = Button::new(tr(lang, "space_lens.basket_review_clean"))
        .variant(if is_danger {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Submit
        })
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanCollectorBasket);
        })
        .build(k)
        .key("disk-basket-execute-btn");

    if state.collector_basket.is_empty() {
        return StickyActionDock::new("disk-collector-basket-card")
            .danger(false)
            .leading(
                text(tr(lang, "space_lens.basket_title"))
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base),
            )
            .center(
                text(tr(lang, "space_lens.basket_empty"))
                    .key("disk-basket-empty")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate(),
            )
            .trailing(open_tab_btn)
            .trailing(clear_btn)
            .trailing(execute_btn)
            .build(theme)
            .role("region")
            .label(tr(lang, "space_lens.basket_title"));
    }

    let total_rolling = RollingText::new(
        "disk-basket-total-rolling",
        format_bytes_localized(lang, total),
    )
    .font(theme.ty_mono_num)
    .color(if is_danger {
        k.c.danger.fg
    } else {
        k.c.warning.fg
    })
    .duration(0.36)
    .reduced_motion(reduced_motion)
    .build(k);

    let summary_lead = row()
        .gap(8.0)
        .center_y()
        .child(status_pill(
            theme,
            tr_fmt(lang, "gui.disk.staged", &[("count", &count.to_string())]),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ))
        .child(total_rolling);

    let max_chips = 4usize;
    let items = state.collector_basket.items();
    let mut chips = row().gap(6.0).center_y().flex_wrap().min_w(0.0);
    for (idx, item) in items.iter().take(max_chips).enumerate() {
        let rm_path = item.path.clone();
        let short_name = item
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| item.path.display().to_string());
        let chip_text = if item.is_dir {
            format!("{short_name}/")
        } else {
            short_name
        };
        let chip = row()
            .key(format!("disk-basket-item-{idx}"))
            .role("group")
            .label(format!(
                "{} ({})",
                item.path.display(),
                format_bytes_localized(lang, item.size_bytes)
            ))
            .h(24.0)
            .pl(8.0)
            .pr(2.0)
            .gap(4.0)
            .center_y()
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(
                text(chip_text)
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .max_w(140.0),
            )
            .child(
                Button::new("")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::CLOSE)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RemoveFromCollectorBasket(rm_path.clone()));
                    })
                    .build(k)
                    .label(tr(lang, "settings.remove_item"))
                    .key(format!("disk-basket-remove-{idx}")),
            );
        chips = chips.child(chip);
    }
    if items.len() > max_chips {
        chips = chips.child(neutral_badge(
            theme,
            tr_args(
                lang,
                "gui.disk.more",
                &[&(items.len() - max_chips).to_string()],
            ),
        ));
    }

    StickyActionDock::new("disk-collector-basket-card")
        .danger(is_danger)
        .leading(summary_lead)
        .center(chips)
        .trailing(open_tab_btn)
        .trailing(clear_btn)
        .trailing(execute_btn)
        .build(theme)
        .role("region")
        .label(tr(lang, "space_lens.basket_title"))
}

pub(super) fn render_collector_basket_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let count = state.collector_basket.len();
    let total = state.collector_basket.total_bytes();

    let clear_btn = Button::new(tr(lang, "space_lens.basket_clear"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ClearCollectorBasket);
        })
        .build(k)
        .key("disk-basket-tab-clear-btn");

    let execute_btn = Button::new(tr(lang, "space_lens.basket_review_clean"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.collector_basket.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanCollectorBasket);
        })
        .build(k)
        .key("disk-basket-tab-execute-btn");

    let total_rolling = RollingText::new(
        "disk-basket-tab-total-rolling",
        format_bytes_localized(lang, total),
    )
    .font(theme.ty_kpi)
    .color(k.c.warning.fg)
    .duration(0.40)
    .reduced_motion(reduced_motion)
    .build(k);

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .child(total_rolling)
                .child(neutral_badge(
                    theme,
                    tr_plural_fmt(lang, "gui_p.disk.items_staged", count, &[]),
                )),
        )
        .child(deletion_mode_bar_for_mode(
            theme,
            lang,
            state.deletion_mode,
            state.ui_mode.is_power(),
            dispatch,
        ));

    if let Some(banner) = render_basket_clean_summary_banner(state, theme, dispatch) {
        body = body.child(banner);
    }
    if let Some(trash_banner) = render_trash_pending_callout(state, theme, dispatch) {
        body = body.child(trash_banner);
    }
    if state.post_clean_trash_pending_bytes > 0
        && let Some(impact) = render_section_post_clean_impact(
            state,
            theme,
            "disk-post-clean-impact",
            state
                .basket_clean_summary
                .as_ref()
                .or(state.clean_summary.as_ref()),
            reduced_motion,
            dispatch,
        )
    {
        body = body.child(impact);
    }

    if state.collector_basket.is_empty() {
        let empty_card = col()
            .key("disk-basket-tab-empty")
            .w_full()
            .min_w(0.0)
            .padding(24.0)
            .gap(10.0)
            .center()
            .radius(k.radius.lg)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(
                text(tr(lang, "space_lens.basket_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base),
            )
            .child(
                text(tr(lang, "space_lens.basket_empty_hint"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .child(
                row()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        Button::new(tr(lang, "space_lens.basket_browse_lens"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetDiskSubView(DiskSubView::SpaceLens));
                            })
                            .build(k)
                            .key("disk-basket-goto-lens-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "gui.disk.tab_large"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetDiskSubView(DiskSubView::LargeOld));
                            })
                            .build(k)
                            .key("disk-basket-goto-large-btn"),
                    ),
            );
        body = body.child(empty_card);
    } else {
        body = body.child(render_basket_items_list(
            state,
            theme,
            None,
            "disk-basket-tab-item",
            "disk-basket-tab-remove",
            dispatch,
        ));
    }

    let subtitle = tr_plural_fmt(
        lang,
        "gui_p.disk.items_staged_bytes",
        count,
        &[("bytes", &format_bytes_localized(lang, total))],
    );

    col()
        .key("disk-collector-basket-tab")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(bento_card(
            theme,
            "disk-collector-basket-card",
            tr(lang, "space_lens.basket_title"),
            Some(subtitle),
            Some(k.c.warning.fg),
            None,
            vec![clear_btn, execute_btn],
            body,
        ))
}
