//! Unified single bottom progress bar (`34px` active height, `0px` when idle).
//!
//! Surfaces the highest-priority active local task or detached daemon background job across
//! the entire workspace, with a `+N` drawer pill for concurrent jobs, tabular monospace
//! percentage and elapsed time, single-job Cancel button, and a calm `2.5s` completion flash.
//! Strictly `.role("status")` (never `.role("toolbar")`), and strictly gates backdrop blur
//! and looping motion on `theme.allows_glass()` / `reduced_motion` / `HighContrast`.

use broomie_core::Language;
use broomie_i18n::{tr, tr_fmt};
use rune::{El, Tx, col, el, icon, row, text};
use rune_kit::{ControlSize, IconButton, IconButtonVariant, Loader, glyphs};

use crate::components::toasts::{ICON_CHECK_CIRCLE, ICON_INFO_CIRCLE, ICON_OCTAGON_X};
use crate::state::{
    BottomProgressSource, BottomProgressView, GuiAction, GuiState, format_elapsed_secs_localized,
    now_epoch_ms,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the unified bottom progress bar when active work or a recent completion notice exists.
/// Returns `None` (`0px`) when idle so zero layout nodes or animations are emitted.
pub fn render_bottom_progress_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    let snapshot = state.bottom_progress_snapshot(now_epoch_ms())?;
    let k = &theme.kit;
    let hc = theme.is_high_contrast();
    let border_col = if hc {
        k.c.border_strong
    } else {
        k.c.border_weak
    };
    let track_bg = if hc { k.c.layer_03 } else { k.c.layer_02 };

    match snapshot {
        BottomProgressView::Running {
            source,
            title,
            detail,
            progress_fraction,
            elapsed_secs,
            total_active,
            cancellable,
        } => {
            let a11y_label = tr_fmt(lang, "progress.bar.a11y_running", &[("label", &title)]);
            let accent_fg = k.c.info.fg;
            let accent_fill = k.c.border_active;

            let fill_el = match progress_fraction {
                Some(frac) => el()
                    .key("bottom-progress-fill")
                    .h_full()
                    .w_frac(frac.clamp(0.0, 1.0))
                    .fill(accent_fill),
                None if !reduced_motion && !hc => el()
                    .key("bottom-progress-fill")
                    .h_full()
                    .w_frac(0.25)
                    .fill(accent_fill)
                    .looping(rune::LoopSpec::slide(1.4, [-1.0, 0.0], [4.0, 0.0])),
                None => el()
                    .key("bottom-progress-fill")
                    .h_full()
                    .w_frac(0.35)
                    .fill(accent_fill),
            };

            let track = row()
                .key("bottom-progress-track")
                .w_full()
                .h(2.5)
                .fill(track_bg)
                .clip_soft(0.0)
                .a11y_hidden()
                .child(fill_el);

            let mut open_region = row()
                .key("bottom-progress-open-drawer")
                .role("button")
                .label(tr(lang, "progress.bar.open_jobs_hint"))
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .h(31.0)
                .px(16.0)
                .gap(8.0)
                .center_y()
                .hover_fill(k.c.layer_02)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenJobsDrawer);
                })
                .child(
                    Loader::new()
                        .size(13.0)
                        .color(accent_fg)
                        .paused(reduced_motion || hc)
                        .build(k)
                        .a11y_hidden(),
                )
                .child(
                    text(title)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .a11y_hidden(),
                );

            if !detail.is_empty() {
                open_region = open_region.child(
                    text(detail)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .a11y_hidden(),
                );
            }

            let mut right_controls = row().pr(12.0).gap(6.0).center_y().shrink();
            if let Some(frac) = progress_fraction {
                right_controls = right_controls.child(
                    text(format!("{:.0}%", (frac.clamp(0.0, 1.0) * 100.0).round()))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .nowrap(),
                );
            }
            right_controls = right_controls.child(
                text(format_elapsed_secs_localized(lang, elapsed_secs))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_faint)
                    .nowrap(),
            );

            if total_active >= 2 {
                let more_count = (total_active - 1).to_string();
                let pill_text = tr_fmt(lang, "progress.bar.more_jobs", &[("count", &more_count)]);
                let pill_tip = tr_fmt(
                    lang,
                    "progress.bar.more_jobs_tooltip",
                    &[("count", &more_count)],
                );
                right_controls = right_controls.child(
                    row()
                        .key("bottom-progress-more-pill")
                        .role("button")
                        .label(pill_tip)
                        .px(6.0)
                        .py(2.0)
                        .radius(999.0)
                        .fill(k.c.info.bg)
                        .border(1.0, k.c.info.border)
                        .center_y()
                        .shrink()
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenJobsDrawer);
                        })
                        .child(
                            text(pill_text)
                                .font(theme.ty_mono_num)
                                .color(k.c.info.fg)
                                .nowrap()
                                .a11y_hidden(),
                        ),
                );
            }

            if cancellable {
                let cancel_action_slot = match &source {
                    BottomProgressSource::LocalGuiSlot(slot) => Some(*slot),
                    _ => None,
                };
                let cancel_job_id = match &source {
                    BottomProgressSource::DaemonJob(id) => Some(id.clone()),
                    _ => None,
                };
                right_controls = right_controls.child(
                    IconButton::new(&glyphs::CLOSE)
                        .variant(IconButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .label(tr(lang, "progress.bar.cancel_hint"))
                        .help(tr(lang, "progress.bar.cancel_hint"))
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            if let Some(slot) = cancel_action_slot {
                                dispatch(s, tx, GuiAction::CancelRunningTask(slot));
                            } else if let Some(job_id) = &cancel_job_id {
                                dispatch(s, tx, GuiAction::CancelBackgroundJob(job_id.clone()));
                            }
                        })
                        .build(k)
                        .key("bottom-progress-cancel-btn"),
                );
            }

            let body = row()
                .w_full()
                .min_w(0.0)
                .h(31.0)
                .gap(8.0)
                .center_y()
                .child(open_region)
                .child(right_controls);

            let mut bar = col()
                .key("bottom-progress-bar")
                .role("status")
                .label(a11y_label)
                .w_full()
                .min_w(0.0)
                .shrink()
                .border_sides([1.0, 0.0, 0.0, 0.0], border_col);
            bar = if theme.allows_glass() && !hc {
                bar.fill(theme.surface_glass).backdrop_blur(14.0)
            } else {
                bar.fill(k.c.layer_01)
            };
            Some(bar.child(track).child(body))
        }
        BottomProgressView::Completed(notice) => {
            let (accent_fg, status_glyph, summary_text) = if notice.cancelled {
                (
                    k.c.text_muted,
                    &ICON_INFO_CIRCLE,
                    tr_fmt(
                        lang,
                        "progress.bar.cancelled_fmt",
                        &[("label", &notice.label)],
                    ),
                )
            } else if notice.failed {
                (
                    k.c.danger.fg,
                    &ICON_OCTAGON_X,
                    tr_fmt(lang, "progress.bar.failed_fmt", &[("label", &notice.label)]),
                )
            } else {
                let elapsed = format_elapsed_secs_localized(lang, notice.duration_secs);
                (
                    k.c.success.fg,
                    &ICON_CHECK_CIRCLE,
                    tr_fmt(
                        lang,
                        "progress.bar.done_fmt",
                        &[("label", &notice.label), ("elapsed", &elapsed)],
                    ),
                )
            };

            let track = row()
                .key("bottom-progress-track")
                .w_full()
                .h(2.5)
                .fill(track_bg)
                .clip_soft(0.0)
                .a11y_hidden()
                .child(
                    el().key("bottom-progress-fill")
                        .h_full()
                        .w_frac(1.0)
                        .fill(accent_fg),
                );

            let body = row()
                .key("bottom-progress-open-drawer")
                .role("button")
                .label(summary_text.clone())
                .w_full()
                .min_w(0.0)
                .h(31.0)
                .px(16.0)
                .gap(8.0)
                .center_y()
                .hover_fill(k.c.layer_02)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenJobsDrawer);
                })
                .child(icon(status_glyph, 13.0).color(accent_fg).a11y_hidden())
                .child(
                    text(summary_text.clone())
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .a11y_hidden(),
                );

            let mut bar = col()
                .key("bottom-progress-bar")
                .role("status")
                .label(summary_text)
                .w_full()
                .min_w(0.0)
                .shrink()
                .border_sides([1.0, 0.0, 0.0, 0.0], border_col);
            bar = if theme.allows_glass() && !hc {
                bar.fill(theme.surface_glass).backdrop_blur(14.0)
            } else {
                bar.fill(k.c.layer_01)
            };
            Some(bar.child(track).child(body))
        }
    }
}
