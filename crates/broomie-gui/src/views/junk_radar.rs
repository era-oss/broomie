//! Junk Radar & Sentinel view:
//! - Writers & Dir Growth (window selector, Take Snapshot, Radar Background Timer, proportional peak bars, Inspector)
//! - Sentinel Trash-Watcher (read-only safety banner, Watch Paths, status, Acknowledge, Inspect in Apps)
//! - Audit History (Mode/Outcome filter pills, clickable audit rows, Detail Inspector)

use broomie_core::Language;
use broomie_core::monitor::JunkReport;
use broomie_core::storage::{AuditRecord, SentinelEventRecord};
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, SegmentedControl, SplitPane, glyphs};

use crate::components::inspector::{
    copyable_command_box, empty_state, kv_row, section_card, status_pill,
};
use crate::state::{
    GuiAction, GuiState, RadarSubView, RadarWindow, format_bytes, format_rate, format_signed_bytes,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the Junk Radar & Sentinel view.
pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let lang = state.config.lang;
    let top_bar = render_top_bar(state, theme, lang, dispatch);
    let content = match state.radar_subview {
        RadarSubView::WritersGrowth => render_writers_growth(state, theme, lang, dispatch),
        RadarSubView::Sentinel => render_sentinel(state, theme, lang, dispatch),
        RadarSubView::Audit => render_audit(state, theme, lang, dispatch),
    };

    col()
        .key("view-junk-radar")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(top_bar)
        .child(content)
}

fn render_top_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sub_labels: Vec<&str> = RadarSubView::ALL
        .iter()
        .map(|s| tr(lang, s.i18n_key()))
        .collect();
    let sub_idx = RadarSubView::ALL
        .iter()
        .position(|&s| s == state.radar_subview);

    let mut bar = row()
        .key("junk-summary")
        .w_full()
        .padding(10.0)
        .gap(10.0)
        .flex_wrap()
        .center_y()
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(
            SegmentedControl::new(&sub_labels, sub_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&sv) = RadarSubView::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetRadarSubView(sv));
                    }
                })
                .build(k)
                .key("radar-subview-tabs"),
        );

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
        return col()
            .w_full()
            .min_h(0.0)
            .gap(12.0)
            .child(timer_card)
            .child(empty_state(
                theme,
                "radar-empty",
                tr(lang, "nav.section.radar"),
                tr(lang, "gui.radar.empty_report"),
            ));
    };

    let max_peak = report
        .top_writers
        .iter()
        .map(|w| w.peak_rate_bytes_per_sec)
        .fold(0.0_f64, f64::max)
        .max(1.0);

    let mut writers_col = col().w_full().gap(6.0);
    if report.top_writers.is_empty() {
        writers_col = writers_col.child(
            text(tr(lang, "gui.radar.no_writers"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, w) in report.top_writers.iter().enumerate() {
            let peak_frac = (w.peak_rate_bytes_per_sec / max_peak).clamp(0.0, 1.0) as f32;
            writers_col = writers_col.child(
                col()
                    .key(format!("writer-{i}"))
                    .role("group")
                    .label(format!(
                        "{} ({}) — {} • {} {}",
                        w.process_name,
                        w.app_group,
                        format_bytes(w.total_written_bytes),
                        tr(lang, "gui.radar.peak_label"),
                        format_rate(w.peak_rate_bytes_per_sec)
                    ))
                    .w_full()
                    .padding(8.0)
                    .gap(4.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                text(&w.process_name)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base),
                            )
                            .child(
                                text(format!("[{}]", w.app_group))
                                    .font(k.ty.mono)
                                    .color(k.c.text_faint),
                            )
                            .child(spacer())
                            .child(
                                text(format!(
                                    "{} • {} {}",
                                    format_bytes(w.total_written_bytes),
                                    tr(lang, "gui.radar.peak_label"),
                                    format_rate(w.peak_rate_bytes_per_sec)
                                ))
                                .font(k.ty.mono)
                                .color(k.c.text_accent),
                            ),
                    )
                    .child(
                        Progress::new(Some(peak_frac))
                            .label(format!(
                                "{} {}",
                                w.sample_count,
                                tr(lang, "gui.radar.samples_label")
                            ))
                            .build(k),
                    ),
            );
        }
    }

    let writers_card = section_card(
        theme,
        "radar-writers-card",
        tr(lang, "radar.writers"),
        None,
        Some(theme.chart_palette[0]),
        None,
        vec![],
        writers_col,
    );

    let mut growth_col = col().w_full().gap(6.0);
    if report.dir_growth.is_empty() {
        growth_col = growth_col.child(
            text(tr(lang, "gui.radar.empty_growth"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, g) in report.dir_growth.iter().enumerate() {
            let delta_color = if g.delta_bytes > 0 {
                k.c.warning.fg
            } else if g.delta_bytes < 0 {
                k.c.success.fg
            } else {
                k.c.text_muted
            };
            growth_col = growth_col.child(
                row()
                    .key(format!("growth-dir-{i}"))
                    .role("group")
                    .label(format!(
                        "{} — {}",
                        g.dir_path,
                        format_signed_bytes(g.delta_bytes)
                    ))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(&g.dir_path)
                                    .font(k.ty.mono)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(format!(
                                    "{} • {} -> {}",
                                    g.category,
                                    format_bytes(g.baseline_bytes),
                                    format_bytes(g.current_bytes)
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        text(format_signed_bytes(g.delta_bytes))
                            .font(k.ty.mono)
                            .color(delta_color),
                    ),
            );
        }
    }

    let growth_card = section_card(
        theme,
        "radar-growth-card",
        tr(lang, "radar.growth"),
        None,
        Some(k.c.warning.fg),
        None,
        vec![],
        growth_col,
    );

    let left_col = col()
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(writers_card)
        .child(growth_card);
    let inspector_col = render_radar_inspector(theme, lang, report);

    let split = SplitPane::horizontal(state.widgets.split_radar_ratio, left_col, inspector_col)
        .key("radar-writers-split")
        .min_sizes(320.0, 260.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_radar_ratio = r;
        })
        .build(k);

    col()
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(timer_card)
        .child(split)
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

    section_card(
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
            report.generated_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.field_window_start"),
            report.since.format("%Y-%m-%d %H:%M UTC").to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.col_delta"),
            format_signed_bytes(report.total_growth_bytes),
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
                    format_bytes(top_writer.total_written_bytes),
                    format_rate(top_writer.peak_rate_bytes_per_sec)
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
                    top_dir.baseline_at.format("%m-%d %H:%M"),
                    top_dir.current_at.format("%m-%d %H:%M")
                ),
                true,
            ));
    }

    section_card(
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
        for (i, ev) in state.sentinel_events.iter().enumerate() {
            events_col = events_col.child(render_sentinel_event_row(theme, lang, i, ev, dispatch));
        }
    }

    status_box = status_box.child(events_col);

    section_card(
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

    row()
        .key(format!("sentinel-event-{idx}"))
        .role("group")
        .label(format!(
            "{} • {} {} • {}",
            ev.app_name,
            ev.remnant_count,
            tr(lang, "gui.radar.remnants_unit"),
            format_bytes(ev.remnant_bytes)
        ))
        .w_full()
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .child(
            col()
                .grow(1.0)
                .shrink()
                .gap(2.0)
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .child(text(&ev.app_name).font(k.ty.ui_medium).color(k.c.text_base))
                        .child(
                            text(format!(
                                "[{}] {}",
                                ev.event_kind,
                                ev.captured_at.format("%Y-%m-%d %H:%M")
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_faint),
                        ),
                )
                .child(
                    text(format!(
                        "{} • {} {} • {}",
                        ev.trigger_path,
                        ev.remnant_count,
                        tr(lang, "gui.radar.remnants_unit"),
                        format_bytes(ev.remnant_bytes)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate(),
                ),
        )
        .child(actions)
}

fn render_audit<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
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

    let mut filter_bar = row()
        .key("radar-audit-filters")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(format!("{}:", tr(lang, "gui.radar.audit_filter_mode")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for (label, val) in modes {
        let active = state.audit_mode_filter.as_deref() == val;
        let next = val.map(str::to_string);
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAuditModeFilter(next.clone()));
                })
                .build(k),
        );
    }

    filter_bar = filter_bar.child(
        text(format!("  {}:", tr(lang, "gui.radar.audit_filter_outcome")))
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
    );
    for (label, val) in outcomes {
        let active = state.audit_outcome_filter.as_deref() == val;
        let next = val.map(str::to_string);
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAuditOutcomeFilter(next.clone()));
                })
                .build(k),
        );
    }

    let records = state.filtered_audit_logs();
    if records.is_empty() {
        return col()
            .w_full()
            .min_h(0.0)
            .gap(10.0)
            .child(filter_bar)
            .child(empty_state(
                theme,
                "audit-empty",
                tr(lang, "radar.audit"),
                tr(lang, "gui.radar.audit_empty"),
            ));
    }

    let selected = state
        .selected_audit_id
        .and_then(|id| records.iter().copied().find(|r| r.id == Some(id)))
        .or_else(|| records.first().copied());

    let mut list = col().key("radar-audit-list").w_full().min_h(0.0).gap(6.0);
    for (i, rec) in records.iter().take(60).enumerate() {
        let rec_id = rec.id;
        let is_selected = selected.is_some_and(|s| s.id == rec.id && s.path == rec.path);
        let outcome_color = match rec.outcome.as_str() {
            "Failed" => k.c.danger.fg,
            "Skipped" => k.c.warning.fg,
            "DryRun" => k.c.info.fg,
            _ => k.c.success.fg,
        };
        list = list.child(
            row()
                .key(format!("audit-row-{i}"))
                .role("button")
                .label(format!(
                    "{} • {} • {} • {}",
                    rec.cleaner_id,
                    rec.outcome,
                    format_bytes(rec.size_bytes),
                    rec.path
                ))
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(if is_selected {
                    k.c.layer_02
                } else {
                    k.c.layer_01
                })
                .border(
                    1.0,
                    if is_selected {
                        k.c.border_focus
                    } else {
                        k.c.border_muted
                    },
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectAuditRecord(rec_id));
                })
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(2.0)
                        .child(
                            text(format!(
                                "{} • {}",
                                rec.timestamp.format("%Y-%m-%d %H:%M"),
                                rec.cleaner_id
                            ))
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base),
                        )
                        .child(
                            text(&rec.path)
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .truncate(),
                        ),
                )
                .child(
                    text(format_bytes(rec.size_bytes))
                        .font(k.ty.mono)
                        .color(k.c.text_base),
                )
                .child(status_pill(
                    theme,
                    format!("{} ({})", rec.outcome, rec.deletion_mode),
                    outcome_color,
                    k.c.layer_02,
                    outcome_color.alpha(0.45),
                )),
        );
    }

    let detail_panel = match selected {
        Some(rec) => render_audit_inspector(theme, lang, rec, dispatch),
        None => empty_state(
            theme,
            "audit-inspector-empty",
            tr(lang, "radar.inspector_title"),
            tr(lang, "gui.radar.audit_select_hint"),
        ),
    };

    let split = SplitPane::horizontal(
        state.widgets.split_radar_ratio,
        list,
        col().w_full().min_h(0.0).child(detail_panel),
    )
    .key("radar-audit-split")
    .min_sizes(320.0, 260.0)
    .on_change(|s: &mut S, r: f32| {
        s.gui_mut().widgets.split_radar_ratio = r;
    })
    .build(k);

    col()
        .w_full()
        .min_h(0.0)
        .gap(10.0)
        .child(filter_bar)
        .child(split)
}

fn render_audit_inspector<S: GuiHost>(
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
            rec.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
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
            format_bytes(rec.size_bytes),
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
        .child(copyable_command_box(
            theme,
            "audit-full-path-copy",
            &rec.path,
            tr(lang, "gui.radar.path_copied"),
            dispatch,
        ));

    if let Some(err) = &rec.error_msg {
        body = body.child(kv_row(theme, tr(lang, "radar.field_error"), err, false));
    }

    section_card(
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
