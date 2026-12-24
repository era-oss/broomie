//! Junk Radar & Sentinel 2.0 view:
//! - Writers & Dir Growth (window selector, Take Snapshot, Radar Background Timer, horizontal
//!   `BroomieBarChart` for Top Disk Writers & Growth, `InteractiveRow` details — no internal SplitPane)
//! - Sentinel Trash-Watcher (read-only safety banner, Watch Paths, status, `InteractiveRow` events)
//! - Audit History (Mode/Outcome filter pills, full-width virtualized Table + clean Detail Bento Card)

use std::borrow::Cow;
use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::monitor::{ForensicsRemediationAction, JunkReport};
use broomie_core::storage::{AuditRecord, SentinelEventRecord};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::{Align, Cx, El, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, ControlSize, Placement, SegmentedControl, Table, TableColumn,
    TableStyle, glyphs,
};

use crate::components::charts::BroomieBarChart;
use crate::components::filter_bar::{
    ActiveFilterChip, FilterMenuOption, FilterToolbar, active_filter_chips_bar, filter_count_label,
    filter_dropdown_menu, is_filter_menu_open,
};
use crate::components::inspector::{
    HubTabItem, InteractiveRow, MetricTile, MetricTileSize, apply_card_surface, bento_card,
    copyable_command_box_localized, hub_tabs_bar_with_badges, kv_row, neutral_badge, status_pill,
    unified_empty_state,
};
use crate::state::{
    GuiAction, GuiListKind, GuiSection, GuiState, RadarSubView, RadarWindow,
    format_bytes_localized, format_rate_localized, format_signed_bytes_localized,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

/// Renders the Junk Radar & Sentinel view.
pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();
    let top_bar = render_top_bar(state, theme, lang, reduced_motion, dispatch);
    let content = match state.radar_subview {
        RadarSubView::WritersGrowth => render_writers_growth(state, theme, lang, dispatch),
        RadarSubView::Sentinel => render_sentinel(state, theme, lang, dispatch),
        RadarSubView::Audit => render_audit(host, state, theme, lang, layer, dispatch),
        RadarSubView::CausalForensics => render_causal_forensics(state, theme, lang, dispatch),
    };

    col()
        .key("view-junk-radar")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(top_bar)
        .child(content)
}

fn render_top_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let unack_sentinel = state
        .sentinel_events
        .iter()
        .filter(|e| !e.acknowledged)
        .count();
    let audit_count = state.audit_logs.len();

    let tab_specs: Vec<HubTabItem<'_>> = RadarSubView::ALL
        .iter()
        .copied()
        .filter(|s| s.visible_in(state.ui_mode))
        .map(|s| {
            let mut item = HubTabItem::new(
                tr(lang, s.i18n_key()),
                state.radar_subview == s,
                GuiAction::SetRadarSubView(s),
            );
            match s {
                RadarSubView::Sentinel if unack_sentinel > 0 => {
                    item = item
                        .badge(unack_sentinel.to_string())
                        .badge_color(k.c.warning.fg);
                }
                RadarSubView::Audit if audit_count > 0 => {
                    item = item.badge(audit_count.to_string());
                }
                _ => {}
            }
            item
        })
        .collect();

    let hidden_power = RadarSubView::ALL
        .iter()
        .filter(|s| !s.visible_in(state.ui_mode))
        .count();
    let power_chip = crate::components::inspector::show_power_tools_chip(
        theme,
        lang,
        "radar-show-power-chip",
        hidden_power,
        state.ui_mode.is_power(),
        dispatch,
    );

    let mut bar = row()
        .key("junk-summary")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .center_y()
        .child(hub_tabs_bar_with_badges(
            theme,
            "radar-subview-tabs",
            &tab_specs,
            power_chip,
            reduced_motion,
            dispatch,
        ));

    match state.radar_subview {
        RadarSubView::WritersGrowth => {
            let win_labels: Vec<&str> = RadarWindow::ALL
                .iter()
                .map(|w| tr(lang, w.i18n_key()))
                .collect();
            let win_idx = RadarWindow::ALL
                .iter()
                .position(|&w| w == state.radar_window);
            bar = bar
                .child(
                    SegmentedControl::new(&win_labels, win_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&w) = RadarWindow::ALL.get(idx) {
                                dispatch(s, tx, GuiAction::SetRadarWindow(w));
                            }
                        })
                        .build(k)
                        .key("radar-window-tabs"),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "gui.radar.take_snapshot"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .icon(&glyphs::SPARKLE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::TakeJunkSnapshot);
                        })
                        .build(k)
                        .key("radar-take-snapshot-btn"),
                );
        }
        RadarSubView::Sentinel => {
            let installed = state
                .sentinel_status
                .as_ref()
                .is_some_and(|s| s.service_installed);
            bar = bar.child(spacer()).child(status_pill(
                theme,
                if installed {
                    tr(lang, "gui.radar.sentinel_installed")
                } else {
                    tr(lang, "gui.radar.sentinel_off")
                },
                if installed {
                    k.c.success.fg
                } else {
                    k.c.text_muted
                },
                k.c.layer_02,
                k.c.border_muted,
            ));
        }
        RadarSubView::Audit => {
            bar = bar.child(spacer()).child(
                Button::new(tr(lang, "gui.monitor.refresh_now"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshAuditLogs);
                    })
                    .build(k)
                    .key("radar-audit-refresh-btn"),
            );
        }
        RadarSubView::CausalForensics => {
            let since_hours = state.radar_since_hours;
            bar = bar.child(spacer()).child(
                Button::new(tr(lang, "forensics.build_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::BuildCausalForensicsGraph { since_hours });
                    })
                    .build(k)
                    .key("radar-forensics-top-build-btn"),
            );
        }
    }

    bar
}

fn render_writers_growth<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let timer_card = render_timer_card(state, theme, lang, dispatch);

    let Some(report) = &state.junk_report else {
        let cta = Button::new(tr(lang, "gui.radar.take_snapshot"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .icon(&glyphs::SPARKLE)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::TakeJunkSnapshot);
            })
            .build(k);
        return col()
            .w_full()
            .min_w(0.0)
            .min_h(0.0)
            .gap(12.0)
            .child(timer_card)
            .child(unified_empty_state(
                theme,
                "radar-empty",
                &glyphs::SPARKLE,
                Some(theme.chart_palette[0]),
                tr(lang, "nav.section.radar"),
                tr(lang, "gui.radar.empty_report"),
                Some(cta),
            ));
    };

    let summary_strip = render_radar_summary_strip(theme, lang, report);

    // Top Disk Writers: Horizontal Phase 1 BroomieBarChart + crisp InteractiveRows.
    let mut writers_col = col().w_full().min_w(0.0).gap(8.0);
    if report.top_writers.is_empty() {
        writers_col = writers_col.child(
            text(tr(lang, "gui.radar.no_writers"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        let chart_bars: Vec<(String, f32)> = report
            .top_writers
            .iter()
            .take(8)
            .map(|w| {
                let mib = (w.total_written_bytes as f64 / (1024.0 * 1024.0)) as f32;
                (w.process_name.clone(), mib.max(0.01))
            })
            .collect();
        let writers_chart = BroomieBarChart::new("radar-writers-bar-chart")
            .label(tr(lang, "radar.writers"))
            .bars(chart_bars)
            .horizontal()
            .color(theme.chart_palette[0])
            .format(move |mib| {
                format_bytes_localized(lang, (mib.max(0.0) as f64 * 1024.0 * 1024.0) as u64)
            })
            .build(theme);
        writers_col = writers_col.child(
            el().w_full()
                .min_w(0.0)
                .padding(10.0)
                .radius(k.radius.md)
                .continuous_corners()
                .fill(k.c.bg_base)
                .border(1.0, k.c.border_weak)
                .child(writers_chart),
        );

        let max_written = report
            .top_writers
            .iter()
            .map(|w| w.total_written_bytes)
            .max()
            .unwrap_or(1)
            .max(1);

        for (i, w) in report.top_writers.iter().enumerate() {
            let share = (w.total_written_bytes as f32 / max_written as f32).clamp(0.02, 1.0);
            let a11y_label = format!(
                "{} ({}) — {} • {} {}",
                w.process_name,
                w.app_group,
                format_bytes_localized(lang, w.total_written_bytes),
                tr(lang, "gui.radar.peak_label"),
                format_rate_localized(lang, w.peak_rate_bytes_per_sec)
            );
            let body = col()
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text(&w.process_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(neutral_badge(theme, &w.app_group))
                        .child(
                            text(format!(
                                "{} {}",
                                w.sample_count,
                                tr(lang, "gui.radar.samples_label")
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_faint)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .h(4.0)
                        .radius(2.0)
                        .continuous_corners()
                        .fill(k.c.layer_03)
                        .a11y_hidden()
                        .child(
                            el().grow(share)
                                .min_w(0.0)
                                .h_full()
                                .radius(2.0)
                                .fill(theme.chart_palette[0]),
                        )
                        .child(el().grow((1.0 - share).max(0.0)).min_w(0.0).h_full()),
                );

            let trailing = col()
                .min_w(0.0)
                .shrink()
                .gap(2.0)
                .child(
                    text(format_bytes_localized(lang, w.total_written_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(format!(
                        "{} {}",
                        tr(lang, "gui.radar.peak_label"),
                        format_rate_localized(lang, w.peak_rate_bytes_per_sec)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
                );

            writers_col = writers_col.child(
                InteractiveRow::new(format!("writer-{i}"), a11y_label, body)
                    .accent(theme.chart_palette[0])
                    .trailing(trailing)
                    .build(theme),
            );
        }
    }

    let writers_card = bento_card(
        theme,
        "radar-writers-card",
        tr(lang, "radar.writers"),
        Some(tr_plural_fmt(
            lang,
            "gui_p.radar.active_writers",
            report.top_writers.len(),
            &[],
        )),
        Some(theme.chart_palette[0]),
        None,
        vec![],
        writers_col,
    );

    // Fastest Growing Directories: Horizontal BarChart + InteractiveRows with hover Reveal/Copy.
    let mut growth_col = col().w_full().min_w(0.0).gap(8.0);
    if report.dir_growth.is_empty() {
        growth_col = growth_col.child(
            text(tr(lang, "gui.radar.empty_growth"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        let growing_bars: Vec<(String, f32)> = report
            .dir_growth
            .iter()
            .filter(|g| g.delta_bytes > 0)
            .take(6)
            .map(|g| {
                let short_name = PathBuf::from(&g.dir_path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| g.dir_path.clone());
                let mib = (g.delta_bytes as f64 / (1024.0 * 1024.0)) as f32;
                (short_name, mib.max(0.01))
            })
            .collect();
        if !growing_bars.is_empty() {
            let growth_chart = BroomieBarChart::new("radar-growth-bar-chart")
                .label(tr(lang, "radar.growth"))
                .bars(growing_bars)
                .horizontal()
                .color(k.c.warning.fg)
                .format(move |mib| {
                    format!(
                        "+{}",
                        format_bytes_localized(
                            lang,
                            (mib.max(0.0) as f64 * 1024.0 * 1024.0) as u64
                        )
                    )
                })
                .build(theme);
            growth_col = growth_col.child(
                el().w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .radius(k.radius.md)
                    .continuous_corners()
                    .fill(k.c.bg_base)
                    .border(1.0, k.c.border_weak)
                    .child(growth_chart),
            );
        }

        for (i, g) in report.dir_growth.iter().enumerate() {
            let delta_color = if g.delta_bytes > 0 {
                k.c.warning.fg
            } else if g.delta_bytes < 0 {
                k.c.success.fg
            } else {
                k.c.text_muted
            };
            let p_copy = PathBuf::from(&g.dir_path);
            let p_reveal = PathBuf::from(&g.dir_path);
            let p_lens = PathBuf::from(&g.dir_path);
            let p_clean = PathBuf::from(&g.dir_path);
            let cat_lower = g.category.to_ascii_lowercase();
            let clean_sec = if cat_lower.contains("dev")
                || cat_lower.contains("docker")
                || cat_lower.contains("ai")
                || cat_lower.contains("cargo")
                || cat_lower.contains("npm")
            {
                GuiSection::DevCaches
            } else {
                GuiSection::Cleaner
            };
            let body = col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(&g.dir_path)
                        .font(theme.ty_mono_path)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .flex_wrap()
                        .shrink()
                        .child(neutral_badge(theme, &g.category))
                        .child(
                            text(format!(
                                "{} → {}",
                                format_bytes_localized(lang, g.baseline_bytes),
                                format_bytes_localized(lang, g.current_bytes)
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_muted)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                        ),
                );

            let lens_btn = Button::new(tr(lang, "gui.deeplink.open_space_lens"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::navigate_with_context(
                            GuiSection::Disk,
                            crate::state::GuiNavContext::default().with_path(p_lens.clone()),
                        ),
                    );
                })
                .build(k)
                .key(format!("growth-dir-lens-{i}"));
            let clean_btn = Button::new(tr(lang, "gui.deeplink.filter_in_cleaner"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::navigate_with_context(
                            clean_sec,
                            crate::state::GuiNavContext::default().with_path(p_clean.clone()),
                        ),
                    );
                })
                .build(k)
                .key(format!("growth-dir-clean-{i}"));
            let copy_btn = Button::new(tr(lang, "gui.common.copy"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyPathToClipboard(p_copy.clone()));
                })
                .build(k);
            let reveal_btn = Button::new(tr(lang, "gui.cleaner_storage.reveal"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RevealPath(p_reveal.clone()));
                })
                .build(k);

            growth_col = growth_col.child(
                InteractiveRow::new(
                    format!("growth-dir-{i}"),
                    format!(
                        "{} — {}",
                        g.dir_path,
                        format_signed_bytes_localized(lang, g.delta_bytes)
                    ),
                    body,
                )
                .accent(delta_color)
                .hover_action(lens_btn)
                .hover_action(clean_btn)
                .hover_action(copy_btn)
                .hover_action(reveal_btn)
                .trailing(
                    text(format_signed_bytes_localized(lang, g.delta_bytes))
                        .font(theme.ty_mono_num)
                        .color(delta_color)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .build(theme),
            );
        }
    }

    let growth_card = bento_card(
        theme,
        "radar-growth-card",
        tr(lang, "radar.growth"),
        None,
        Some(k.c.warning.fg),
        None,
        vec![],
        growth_col,
    );

    let inspector_card = render_radar_inspector(theme, lang, report);

    // Clean full-width shell flow (no redundant internal SplitPane).
    col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(timer_card)
        .child(summary_strip)
        .child(writers_card)
        .child(growth_card)
        .child(inspector_card)
}

fn render_radar_summary_strip(theme: &BroomieTheme, lang: Language, report: &JunkReport) -> El {
    let k = &theme.kit;
    let delta_color = if report.total_growth_bytes > 0 {
        k.c.warning.fg
    } else if report.total_growth_bytes < 0 {
        k.c.success.fg
    } else {
        k.c.text_muted
    };
    let top_writer_val = report
        .top_writers
        .first()
        .map(|w| w.process_name.clone())
        .unwrap_or_else(|| "—".to_string());
    let top_writer_detail = report
        .top_writers
        .first()
        .map(|w| {
            format!(
                "{} • {}",
                format_bytes_localized(lang, w.total_written_bytes),
                format_rate_localized(lang, w.peak_rate_bytes_per_sec)
            )
        })
        .unwrap_or_default();
    let fastest_val = report
        .dir_growth
        .first()
        .map(|d| format_signed_bytes_localized(lang, d.delta_bytes))
        .unwrap_or_else(|| "—".to_string());
    let fastest_detail = report
        .dir_growth
        .first()
        .map(|d| d.dir_path.clone())
        .unwrap_or_default();

    row()
        .key("radar-kpi-strip")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .flex_wrap()
        .child(
            MetricTile::new(
                "radar-kpi-delta",
                tr(lang, "radar.col_delta"),
                format_signed_bytes_localized(lang, report.total_growth_bytes),
            )
            .size(MetricTileSize::Compact)
            .accent(delta_color)
            .detail(format!(
                "{} → {}",
                broomie_i18n::format_datetime(lang, report.since),
                broomie_i18n::format_datetime(lang, report.generated_at)
            ))
            .build(theme),
        )
        .child(
            MetricTile::new(
                "radar-kpi-top-writer",
                tr(lang, "gui.radar.top_writer"),
                top_writer_val,
            )
            .size(MetricTileSize::Compact)
            .accent(theme.chart_palette[0])
            .detail(top_writer_detail)
            .build(theme),
        )
        .child(
            MetricTile::new(
                "radar-kpi-fastest-dir",
                tr(lang, "gui.radar.fastest_dir"),
                fastest_val,
            )
            .size(MetricTileSize::Compact)
            .accent(k.c.warning.fg)
            .detail(fastest_detail)
            .build(theme),
        )
}

fn render_timer_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let timer_installed = state.radar_timer.as_ref().is_some_and(|t| t.installed);
    let timer_detail = state
        .radar_timer
        .as_ref()
        .map(|t| format!("{} — {}", t.backend, t.detail))
        .unwrap_or_else(|| tr(lang, "gui.radar.timer_inactive").to_string());

    let timer_btn = Button::new(if timer_installed {
        tr(lang, "gui.radar.timer_uninstall")
    } else {
        tr(lang, "gui.radar.timer_install")
    })
    .variant(if timer_installed {
        ButtonVariant::Outline
    } else {
        ButtonVariant::Submit
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        if timer_installed {
            dispatch(s, tx, GuiAction::UninstallRadarTimer);
        } else {
            dispatch(s, tx, GuiAction::InstallRadarTimer);
        }
    })
    .build(k)
    .key("radar-timer-toggle-btn");

    let mut body = col().w_full().gap(6.0).child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(status_pill(
                theme,
                if timer_installed {
                    tr(lang, "gui.radar.timer_active")
                } else {
                    tr(lang, "gui.radar.timer_inactive")
                },
                if timer_installed {
                    k.c.success.fg
                } else {
                    k.c.text_muted
                },
                k.c.layer_02,
                k.c.border_base,
            ))
            .child(
                text(
                    state
                        .radar_timer
                        .as_ref()
                        .and_then(|t| t.interval_minutes)
                        .map(|m| format!("{} {m}m", tr(lang, "gui.radar.every_mins")))
                        .unwrap_or_else(|| tr(lang, "gui.radar.periodic_schedule").to_string()),
                )
                .font(k.ty.small)
                .color(k.c.text_muted),
            ),
    );
    if let Some(unit) = state
        .radar_timer
        .as_ref()
        .and_then(|t| t.unit_path.as_ref())
    {
        body = body.child(kv_row(
            theme,
            tr(lang, "gui.radar.unit_plist"),
            unit.display().to_string(),
            true,
        ));
    }

    bento_card(
        theme,
        "radar-timer-card",
        tr(lang, "gui.radar.timer_card"),
        Some(timer_detail),
        None,
        None,
        vec![timer_btn],
        body,
    )
}

fn render_radar_inspector(theme: &BroomieTheme, lang: Language, report: &JunkReport) -> El {
    let mut body = col()
        .w_full()
        .gap(8.0)
        .child(kv_row(
            theme,
            tr(lang, "radar.field_generated"),
            broomie_i18n::format_datetime(lang, report.generated_at),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.field_window_start"),
            broomie_i18n::format_datetime(lang, report.since),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.col_delta"),
            format_signed_bytes_localized(lang, report.total_growth_bytes),
            true,
        ));

    if let Some(top_writer) = report.top_writers.first() {
        body = body
            .child(kv_row(
                theme,
                tr(lang, "gui.radar.top_writer"),
                format!("{} ({})", top_writer.process_name, top_writer.app_group),
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.radar.written_peak"),
                format!(
                    "{} • {}",
                    format_bytes_localized(lang, top_writer.total_written_bytes),
                    format_rate_localized(lang, top_writer.peak_rate_bytes_per_sec)
                ),
                true,
            ));
    }
    if let Some(top_dir) = report.dir_growth.first() {
        body = body
            .child(kv_row(
                theme,
                tr(lang, "gui.radar.fastest_dir"),
                &top_dir.dir_path,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "radar.field_captured"),
                format!(
                    "{} -> {}",
                    broomie_i18n::format_datetime(lang, top_dir.baseline_at),
                    broomie_i18n::format_datetime(lang, top_dir.current_at)
                ),
                true,
            ));
    }

    bento_card(
        theme,
        "radar-detail-inspector",
        tr(lang, "radar.inspector_title"),
        None,
        Some(theme.chart_palette[1]),
        None,
        vec![],
        body,
    )
}

fn render_sentinel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let installed = state
        .sentinel_status
        .as_ref()
        .is_some_and(|st| st.service_installed);

    let toggle_btn = Button::new(if installed {
        tr(lang, "gui.radar.sentinel_uninstall")
    } else {
        tr(lang, "gui.radar.sentinel_install")
    })
    .variant(if installed {
        ButtonVariant::Outline
    } else {
        ButtonVariant::Submit
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleSentinelService);
    })
    .build(k)
    .key("sentinel-toggle-btn");

    let status_text = state
        .sentinel_status
        .as_ref()
        .map(|s| {
            format!(
                "{} • {}: {} • {}",
                s.backend,
                tr(lang, "gui.radar.status_prefix"),
                if s.service_installed {
                    tr(lang, "gui.radar.status_installed")
                } else {
                    tr(lang, "gui.radar.status_off")
                },
                s.detail
            )
        })
        .unwrap_or_else(|| {
            format!(
                "{}: {}",
                tr(lang, "gui.radar.status_prefix"),
                tr(lang, "gui.radar.status_off")
            )
        });

    let sentinel_note = tr(lang, "gui.radar.sentinel_readonly_note");
    let mut status_box = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .key("sentinel-notice")
                .role("note")
                .label(sentinel_note)
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(
                    text(sentinel_note)
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg)
                        .wrap(),
                ),
        )
        .child(
            text(status_text.clone())
                .key("sentinel-status")
                .role("status")
                .label(status_text)
                .font(k.ty.ui_medium)
                .color(k.c.text_base),
        );

    if let Some(st) = &state.sentinel_status {
        if let Some(unit) = &st.unit_path {
            status_box = status_box.child(kv_row(
                theme,
                tr(lang, "gui.radar.service_unit"),
                unit.display().to_string(),
                true,
            ));
        }
        let watch_list = if st.watch_paths.is_empty() {
            "—".to_string()
        } else {
            st.watch_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        status_box = status_box.child(kv_row(
            theme,
            tr(lang, "gui.radar.watch_paths"),
            watch_list,
            true,
        ));
    }

    let mut events_col = col().key("sentinel-events").w_full().gap(6.0);
    if state.sentinel_events.is_empty() {
        events_col = events_col.child(
            text(tr(lang, "gui.radar.sentinel_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        let (start, end, page_bar) = pagination_bar(
            theme,
            "sentinel-events-pagination",
            GuiListKind::RadarSentinelEvents,
            state.sentinel_events.len(),
            state,
            dispatch,
        );
        for (offset, ev) in state.sentinel_events[start..end].iter().enumerate() {
            events_col = events_col.child(render_sentinel_event_row(
                theme,
                lang,
                start + offset,
                ev,
                dispatch,
            ));
        }
        if let Some(bar) = page_bar {
            events_col = events_col.child(bar);
        }
    }

    status_box = status_box.child(events_col);

    bento_card(
        theme,
        "sentinel-watcher",
        tr(lang, "gui.radar.sentinel_title"),
        None,
        Some(k.c.info.fg),
        Some(&glyphs::EYE),
        vec![toggle_btn],
        status_box,
    )
}

fn render_sentinel_event_row<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    idx: usize,
    ev: &SentinelEventRecord,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let ev_id = ev.id;
    let app_name = ev.app_name.clone();
    let mut actions = row().gap(6.0).center_y();

    if ev.acknowledged {
        actions = actions.child(status_pill(
            theme,
            tr(lang, "gui.radar.sentinel_acknowledged"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ));
    } else if let Some(id) = ev_id {
        actions = actions.child(
            Button::new(tr(lang, "gui.radar.sentinel_ack"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AcknowledgeSentinelEvent(id));
                })
                .build(k)
                .key(format!("sentinel-ack-{idx}")),
        );
    }

    if let Some(id) = ev_id
        && ev.remnant_count > 0
    {
        actions = actions.child(
            Button::new(tr(lang, "apps.sentinel_clean_leftovers"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::BuildSentinelLeftoverItems(id));
                })
                .build(k)
                .key(format!("sentinel-clean-leftovers-{idx}")),
        );
    }

    actions = actions.child(
        Button::new(tr(lang, "gui.radar.sentinel_open_apps"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::InspectSentinelAppInUninstaller(app_name.clone()),
                );
            })
            .build(k)
            .key(format!("sentinel-open-apps-{idx}")),
    );

    let body = col()
        .w_full()
        .min_w(0.0)
        .gap(2.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(text(&ev.app_name).font(k.ty.ui_medium).color(k.c.text_base))
                .child(neutral_badge(theme, &ev.event_kind))
                .child(
                    text(broomie_i18n::format_datetime(lang, ev.captured_at))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_faint),
                ),
        )
        .child(
            text(format!(
                "{} • {} • {}",
                ev.trigger_path,
                tr_plural_fmt(
                    lang,
                    "gui_p.core.remnants_count",
                    usize::try_from(ev.remnant_count).unwrap_or(usize::MAX),
                    &[],
                ),
                format_bytes_localized(lang, ev.remnant_bytes)
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .truncate(),
        );

    InteractiveRow::new(
        format!("sentinel-event-{idx}"),
        format!(
            "{} • {} • {}",
            ev.app_name,
            tr_plural_fmt(
                lang,
                "gui_p.core.remnants_count",
                usize::try_from(ev.remnant_count).unwrap_or(usize::MAX),
                &[],
            ),
            format_bytes_localized(lang, ev.remnant_bytes)
        ),
        body,
    )
    .accent(if ev.acknowledged {
        k.c.success.fg
    } else {
        k.c.warning.fg
    })
    .trailing(actions)
    .build(theme)
}

fn render_audit<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let all_label = tr(lang, "gui.cleaner.cat_all");
    let modes: [(&str, Option<&str>); 5] = [
        (all_label, None),
        ("DryRun", Some("DryRun")),
        ("Trash", Some("Trash")),
        ("Permanent", Some("Permanent")),
        ("Shred", Some("Shred")),
    ];
    let outcomes: [(&str, Option<&str>); 6] = [
        (all_label, None),
        ("Trashed", Some("Trashed")),
        ("Deleted", Some("Deleted")),
        ("DryRun", Some("DryRun")),
        ("Skipped", Some("Skipped")),
        ("Failed", Some("Failed")),
    ];

    let mode_opts: Vec<FilterMenuOption> = modes
        .iter()
        .enumerate()
        .map(|(idx, &(label, val))| FilterMenuOption {
            key: format!("radar-audit-mode-{idx}"),
            label: label.to_string(),
            badge: None,
            active: state.audit_mode_filter.as_deref() == val,
            action: GuiAction::SetAuditModeFilter(val.map(str::to_string)),
        })
        .collect();
    let mode_lbl = format!(
        "{}: {}",
        tr(lang, "gui.radar.audit_filter_mode"),
        state.audit_mode_filter.as_deref().unwrap_or(all_label)
    );
    let mode_menu = filter_dropdown_menu(
        theme,
        "radar-audit-mode-menu",
        "radar-audit-mode-trigger",
        &mode_lbl,
        tr(lang, "gui.radar.audit_filter_mode"),
        None,
        usize::from(state.audit_mode_filter.is_some()),
        mode_opts,
        is_filter_menu_open(state, "radar-audit-mode-menu"),
        Placement::BottomStart,
        layer,
        dispatch,
    );

    let outcome_opts: Vec<FilterMenuOption> = outcomes
        .iter()
        .enumerate()
        .map(|(idx, &(label, val))| FilterMenuOption {
            key: format!("radar-audit-outcome-{idx}"),
            label: label.to_string(),
            badge: None,
            active: state.audit_outcome_filter.as_deref() == val,
            action: GuiAction::SetAuditOutcomeFilter(val.map(str::to_string)),
        })
        .collect();
    let outcome_lbl = format!(
        "{}: {}",
        tr(lang, "gui.radar.audit_filter_outcome"),
        state.audit_outcome_filter.as_deref().unwrap_or(all_label)
    );
    let outcome_menu = filter_dropdown_menu(
        theme,
        "radar-audit-outcome-menu",
        "radar-audit-outcome-trigger",
        &outcome_lbl,
        tr(lang, "gui.radar.audit_filter_outcome"),
        None,
        usize::from(state.audit_outcome_filter.is_some()),
        outcome_opts,
        is_filter_menu_open(state, "radar-audit-outcome-menu"),
        Placement::BottomStart,
        layer,
        dispatch,
    );

    let mut audit_chips = Vec::new();
    if let Some(ref m) = state.audit_mode_filter {
        audit_chips.push(ActiveFilterChip {
            key: "radar-audit-chip-mode".to_string(),
            facet: tr(lang, "gui.radar.audit_filter_mode").to_string(),
            value: m.clone(),
            dot_color: None,
            remove_action: GuiAction::SetAuditModeFilter(None),
        });
    }
    if let Some(ref o) = state.audit_outcome_filter {
        audit_chips.push(ActiveFilterChip {
            key: "radar-audit-chip-outcome".to_string(),
            facet: tr(lang, "gui.radar.audit_filter_outcome").to_string(),
            value: o.clone(),
            dot_color: None,
            remove_action: GuiAction::SetAuditOutcomeFilter(None),
        });
    }
    let active_chips_el = active_filter_chips_bar(
        theme,
        "radar-audit-active-chips",
        audit_chips,
        tr(lang, "gui.filter.reset_all"),
        None,
        dispatch,
    );

    let records_len = state.filtered_audit_logs_len();
    let filter_card = FilterToolbar::new("radar-audit-filters", tr(lang, "gui.filter.title"))
        .leading(mode_menu)
        .leading(outcome_menu)
        .trailing(filter_count_label(
            theme,
            lang,
            records_len,
            state.audit_logs.len().max(records_len),
        ))
        .active_chips(active_chips_el)
        .build(theme);
    let chain_bar_empty =
        crate::views::recovery::backup_audit::render_audit_chain_bar(state, theme, dispatch);
    if records_len == 0 {
        let cta = Button::new(tr(lang, "gui.monitor.refresh_now"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshAuditLogs);
            })
            .build(k);
        return col()
            .w_full()
            .min_w(0.0)
            .min_h(0.0)
            .gap(10.0)
            .child(chain_bar_empty)
            .child(filter_card)
            .child(unified_empty_state(
                theme,
                "audit-empty",
                &glyphs::SPARKLE,
                Some(k.c.info.fg),
                tr(lang, "radar.audit"),
                tr(lang, "gui.radar.audit_empty"),
                Some(cta),
            ));
    }

    let selected = state
        .selected_audit_id
        .and_then(|id| state.audit_logs.iter().find(|r| r.id == Some(id)))
        .or_else(|| state.filtered_audit_log_at(0));

    let col_time = tr(lang, "radar.col_time");
    let col_cleaner = tr(lang, "radar.col_cleaner");
    let col_path = tr(lang, "radar.col_path");
    let col_outcome = tr(lang, "gui.radar.audit_filter_outcome");
    let col_size = tr(lang, "radar.col_size");

    let theme_cell = crate::app::clone_theme_arc(theme);
    let table = Table::new(
        |s: &S| &s.gui().widgets.audit_table,
        |s: &mut S| &mut s.gui_mut().widgets.audit_table,
        |s: &S| s.gui().filtered_audit_logs_len(),
        |s: &S, i| {
            s.gui()
                .filtered_audit_log_at(i)
                .map(|r| Cow::Owned(r.id.map_or_else(|| i.to_string(), |id| id.to_string())))
                .unwrap_or(Cow::Borrowed(""))
        },
    )
    .column(TableColumn::new("time", col_time).width(128.0).min(104.0))
    .column(
        TableColumn::new("cleaner", col_cleaner)
            .width(126.0)
            .min(96.0),
    )
    .column(TableColumn::new("path", col_path).flex(2.0).min(150.0))
    .column(
        TableColumn::new("outcome", col_outcome)
            .width(128.0)
            .min(96.0),
    )
    .column(
        TableColumn::new("size", col_size)
            .width(92.0)
            .min(72.0)
            .align(Align::End),
    )
    .style(TableStyle {
        row_height: 36.0,
        ..TableStyle::from_kit(k)
    })
    .scroll_bar(true)
    .cell(move |s: &S, i, col_id| {
        let Some(rec) = s.gui().filtered_audit_log_at(i) else {
            return Cell::text("");
        };
        let kc = &theme_cell.kit;
        match col_id {
            "time" => Cell::text(broomie_i18n::format_datetime(lang, rec.timestamp))
                .muted()
                .mono(),
            "cleaner" => Cell::el(
                text(&rec.cleaner_id)
                    .key(format!("audit-row-{i}"))
                    .font(kc.ty.small)
                    .color(kc.c.text_base)
                    .truncate(),
            ),
            "path" => Cell::text(&rec.path).mono().muted(),
            "outcome" => {
                let outcome_color = match rec.outcome.as_str() {
                    "Failed" => kc.c.danger.fg,
                    "Skipped" => kc.c.warning.fg,
                    "DryRun" => kc.c.info.fg,
                    _ => kc.c.success.fg,
                };
                Cell::el(status_pill(
                    &theme_cell,
                    format!("{} ({})", rec.outcome, rec.deletion_mode),
                    outcome_color,
                    kc.c.layer_02,
                    outcome_color.alpha(0.45),
                ))
            }
            _ => Cell::text(format_bytes_localized(lang, rec.size_bytes)).mono(),
        }
    })
    .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
        if let Ok(parsed) = row_id.parse::<i64>() {
            dispatch(s, tx, GuiAction::SelectAuditRecord(Some(parsed)));
        }
    })
    .build(host, k);

    let table_h = (records_len as f32 * 36.0 + 38.0).clamp(180.0, 420.0);
    let list = apply_card_surface(
        el().key("radar-audit-list")
            .w_full()
            .min_w(0.0)
            .h(table_h)
            .min_h(0.0)
            .child(table.h_full()),
        theme,
        k.radius.lg,
    );

    let detail_panel = match selected {
        Some(rec) => render_audit_inspector(state, theme, lang, rec, dispatch),
        None => unified_empty_state(
            theme,
            "audit-inspector-empty",
            &glyphs::SPARKLE,
            Some(k.c.text_muted),
            tr(lang, "radar.inspector_title"),
            tr(lang, "gui.radar.audit_select_hint"),
            None,
        ),
    };

    // Clean full-width flow (no redundant internal SplitPane).
    col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(chain_bar_empty)
        .child(filter_card)
        .child(list)
        .child(detail_panel)
}

fn render_audit_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    rec: &AuditRecord,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut body = col()
        .key("audit-detail-panel")
        .w_full()
        .gap(8.0)
        .child(kv_row(
            theme,
            tr(lang, "radar.field_timestamp"),
            broomie_i18n::format_datetime_secs(lang, rec.timestamp),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.col_cleaner"),
            &rec.cleaner_id,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.radar.audit_filter_mode"),
            &rec.deletion_mode,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.field_risk"),
            &rec.risk_level,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.radar.audit_filter_outcome"),
            &rec.outcome,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.col_size"),
            format_bytes_localized(lang, rec.size_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.field_session"),
            &rec.session_id,
            true,
        ))
        .child(
            text(tr(lang, "radar.field_full_path"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(copyable_command_box_localized(
            theme,
            lang,
            "audit-full-path-copy",
            &rec.path,
            tr(lang, "gui.radar.path_copied"),
            dispatch,
        ));

    if let Some(err) = &rec.error_msg {
        body = body.child(kv_row(theme, tr(lang, "radar.field_error"), err, false));
    }
    if let Some(snap) = rec.id.and_then(|id| state.audit_snapshot_refs.get(&id)) {
        body = body.child(
            crate::views::recovery::backup_audit::render_snapshot_ref_rollback_row(
                theme, lang, snap, dispatch,
            ),
        );
    }

    bento_card(
        theme,
        "audit-detail-inspector",
        tr(lang, "radar.inspector_title"),
        None,
        None,
        None,
        vec![],
        body,
    )
}

fn render_causal_forensics<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let since_hours = state.radar_since_hours;
    let build_btn = Button::new(tr(lang, "forensics.build_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::BuildCausalForensicsGraph { since_hours });
        })
        .build(k)
        .key("radar-forensics-build-btn");

    let mut out = col()
        .key("radar-subview-causal-forensics")
        .w_full()
        .min_w(0.0)
        .gap(12.0);

    let Some(graph) = &state.causal_forensics else {
        return out.child(bento_card(
            theme,
            "radar-forensics-graph-card",
            tr(lang, "forensics.title"),
            None,
            Some(k.c.info.fg),
            None,
            vec![build_btn],
            unified_empty_state(
                theme,
                "radar-forensics-empty",
                &glyphs::SEARCH,
                Some(k.c.text_muted),
                tr(lang, "forensics.title"),
                tr(lang, "forensics.empty"),
                None,
            ),
        ));
    };

    let mut graph_col = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(kv_row(
            theme,
            tr(lang, "forensics.window_hours"),
            format!("{}h", graph.window_hours),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "forensics.causal_graph_title"),
            tr_fmt(
                lang,
                "gui_m.forensics.graph_stats",
                &[
                    (
                        "nodes",
                        &tr_plural_fmt(lang, "gui_p.forensics.nodes", graph.nodes.len(), &[]),
                    ),
                    (
                        "edges",
                        &tr_plural_fmt(lang, "gui_p.forensics.edges", graph.edges.len(), &[]),
                    ),
                    (
                        "bytes",
                        format_bytes_localized(lang, graph.total_attributed_growth_bytes).as_str(),
                    ),
                ],
            ),
            true,
        ));

    for (idx, edge) in graph.edges.iter().take(12).enumerate() {
        let from_lbl = graph
            .nodes
            .iter()
            .find(|n| n.id == edge.from_id)
            .map(|n| n.label.as_str())
            .unwrap_or(&edge.from_id);
        let to_lbl = graph
            .nodes
            .iter()
            .find(|n| n.id == edge.to_id)
            .map(|n| n.label.as_str())
            .unwrap_or(&edge.to_id);
        graph_col = graph_col.child(
            row()
                .key(format!("radar-forensics-edge-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(neutral_badge(theme, format!("{from_lbl} -> {to_lbl}")))
                .child(
                    text(&edge.label)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    text(format!(
                        "{} ({:.0}%)",
                        format_bytes_localized(lang, edge.weight_bytes),
                        edge.confidence * 100.0
                    ))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
                ),
        );
    }

    out = out.child(bento_card(
        theme,
        "radar-forensics-graph-card",
        tr(lang, "forensics.causal_graph_title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![build_btn],
        graph_col,
    ));

    let mut spikes_col = col().w_full().min_w(0.0).gap(8.0);
    if graph.spikes.is_empty() {
        spikes_col = spikes_col.child(
            text(tr(lang, "forensics.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (sidx, spike) in graph.spikes.iter().enumerate() {
            let cause_lbl = spike
                .primary_cause_node_id
                .as_deref()
                .and_then(|cid| graph.nodes.iter().find(|n| n.id == cid))
                .map(|n| n.label.as_str())
                .unwrap_or("—");

            let mut rem_row = row().w_full().min_w(0.0).gap(6.0).flex_wrap();
            for (ridx, rem) in spike.remediations.iter().enumerate() {
                let btn_label = match rem {
                    ForensicsRemediationAction::CleanCachePath { .. } => {
                        tr(lang, "forensics.remediate_cache_btn")
                    }
                    ForensicsRemediationAction::ReapOrphanMcp { .. } => {
                        tr(lang, "forensics.remediate_orphan_btn")
                    }
                    ForensicsRemediationAction::PruneWorktree { .. } => {
                        tr(lang, "forensics.remediate_worktree_btn")
                    }
                };
                let rem_owned = rem.clone();
                rem_row = rem_row.child(
                    Button::new(btn_label)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestForensicsRemediate(rem_owned.clone()),
                            );
                        })
                        .build(k)
                        .key(format!("radar-forensics-rem-{sidx}-{ridx}")),
                );
            }

            spikes_col = spikes_col.child(
                col()
                    .key(format!("radar-forensics-spike-{sidx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.warning.border)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(8.0)
                            .center_y()
                            .flex_wrap()
                            .child(status_pill(
                                theme,
                                format_bytes_localized(lang, spike.spike_bytes),
                                k.c.warning.fg,
                                k.c.warning.bg,
                                k.c.warning.border,
                            ))
                            .child(neutral_badge(
                                theme,
                                format!("{}: {cause_lbl}", tr(lang, "forensics.root_cause_label")),
                            ))
                            .child(neutral_badge(
                                theme,
                                format!("{:.0}%", spike.confidence * 100.0),
                            ))
                            .child(spacer())
                            .child(
                                text(format!(
                                    "{} -> {}",
                                    broomie_i18n::format_time(spike.bucket_start),
                                    broomie_i18n::format_time(spike.bucket_end)
                                ))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        text(&spike.explanation)
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full(),
                    )
                    .child(rem_row),
            );
        }
    }

    out.child(bento_card(
        theme,
        "radar-forensics-spikes-card",
        tr(lang, "forensics.spike_timeline_title"),
        None,
        Some(k.c.warning.fg),
        None,
        vec![],
        spikes_col,
    ))
}
