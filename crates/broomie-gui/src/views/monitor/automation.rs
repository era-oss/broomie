use std::borrow::Cow;
use std::path::PathBuf;

use broomie_core::monitor::{
    AlertSeverity, BootPhaseKind, BootProfileReport, BootServiceDelta, TriggerActionKind,
    TriggerComparator, TriggerMetric,
};
use broomie_i18n::{format_decimal, format_number, tr, tr_fmt};
use rune::{Align, Color, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, ControlSize, Placement, Table, TableColumn, TableStyle, TextInput,
};

use super::*;
use crate::components::filter_bar::{
    FilterMenuOption, FilterSegmentOption, filter_dropdown_menu, filter_segment_track,
    is_filter_menu_open,
};
use crate::components::inspector::{
    InteractiveRow, MetricTile, MetricTileSize, callout_banner, empty_state, kv_row, neutral_badge,
    section_card, status_pill,
};
use crate::state::{AutomationSubTab, GuiSection, RadarSubView};

pub(super) fn render_automation_subview<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let tab_opts: Vec<FilterSegmentOption> = AutomationSubTab::ALL
        .iter()
        .map(|&tab| FilterSegmentOption {
            key: format!("monitor-auto-tab-{}", tab.key_slug()),
            label: tr(lang, tab.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active: state.automation_subtab == tab,
            action: GuiAction::SetAutomationSubTab(tab),
        })
        .collect();

    let mut root = col()
        .key("monitor-automation-root")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(filter_segment_track(
            theme,
            "monitor-auto-subtab-track",
            tr(lang, "monitor.tab.automation_boot"),
            tab_opts,
            dispatch,
        ));

    match state.automation_subtab {
        AutomationSubTab::TriggersProBalance => {
            root = root
                .child(render_triggers_panel(state, theme, lang, layer, dispatch))
                .child(render_automation_timeline_card(
                    state, theme, lang, dispatch,
                ))
                .child(render_alert_sinks_card(state, theme, lang, dispatch))
                .child(crate::views::optimize::render_probalance_card(
                    state, theme, lang, dispatch,
                ));
        }
        AutomationSubTab::LocksSleep => {
            root = root
                .child(render_file_locksmith_section(
                    host, state, theme, lang, dispatch,
                ))
                .child(render_app_sleep_section(state, theme, lang, dispatch));
        }
        AutomationSubTab::BootProfiler => {
            root = root.child(render_boot_profile_section(
                state,
                theme,
                lang,
                state.boot_profile.as_ref(),
                dispatch,
            ));
        }
        AutomationSubTab::Exporters => {
            root = root
                .child(render_prometheus_metrics_section(
                    state, theme, lang, dispatch,
                ))
                .child(render_otlp_exporter_section(state, theme, lang, dispatch));
        }
        AutomationSubTab::FleetRemote => {
            root = root
                .child(super::fleet::render_fleet_overview_card(
                    state, theme, dispatch,
                ))
                .child(super::fleet::render_remote_ssh_card(state, theme, dispatch))
                .child(super::fleet::render_remote_upgrade_card(
                    state, theme, dispatch,
                ));
        }
    }

    root
}

fn format_boot_ms(lang: Language, ms: u64) -> String {
    if ms >= 1000 {
        tr_fmt(
            lang,
            "gui_m.monitor.boot_sec_ms",
            &[
                ("sec", &format_decimal(lang, ms as f64 / 1000.0, 2)),
                ("ms", &format_number(lang, ms)),
            ],
        )
    } else {
        format!("{} ms", format_number(lang, ms))
    }
}

fn format_boot_compact_ms(lang: Language, ms: u64) -> String {
    if ms >= 1000 {
        format!("{}s", format_decimal(lang, ms as f64 / 1000.0, 2))
    } else {
        format!("{} ms", format_number(lang, ms))
    }
}

fn boot_kind_color(theme: &BroomieTheme, kind: BootPhaseKind, critical: bool) -> Color {
    let k = &theme.kit;
    match kind {
        BootPhaseKind::Firmware | BootPhaseKind::Bootloader => k.c.info.fg,
        BootPhaseKind::Kernel | BootPhaseKind::Initrd => k.c.warning.fg,
        BootPhaseKind::Userspace | BootPhaseKind::Graphical => k.c.success.fg,
        BootPhaseKind::Service if critical => k.c.danger.fg,
        BootPhaseKind::Service | BootPhaseKind::Other => theme.chart_palette[0],
    }
}

pub(super) fn render_boot_profile_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    boot: Option<&BootProfileReport>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let export_csv_btn = Button::new(tr(lang, "telemetry.boot.export_csv"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(boot.is_none() || state.backend_read_only)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ExportBootProfileCsv);
        })
        .build(k)
        .key("monitor-boot-export-csv-btn");
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshBootProfile);
        })
        .build(k)
        .key("monitor-boot-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(12.0);
    if let Some(rep) = boot {
        let mut kpi_strip = el()
            .w_full()
            .min_w(0.0)
            .auto_fit_columns(145.0)
            .gap(8.0)
            .child(
                MetricTile::new(
                    "monitor-boot-total-badge",
                    tr(lang, "telemetry.boot.total"),
                    format_boot_compact_ms(lang, rep.total_boot_ms),
                )
                .accent(theme.chart_palette[0])
                .size(MetricTileSize::Compact)
                .build(theme),
            );
        let stage_title = |key: &'static str| {
            tr_fmt(lang, key, &[("dur", "")])
                .trim_end_matches([':', '：', ' '])
                .to_string()
        };
        if let Some(fw) = rep.firmware_ms {
            kpi_strip = kpi_strip.child(
                MetricTile::new(
                    "monitor-boot-fw-tile",
                    stage_title("gui_m.monitor.boot_firmware"),
                    format_boot_compact_ms(lang, fw),
                )
                .size(MetricTileSize::Compact)
                .build(theme),
            );
        }
        if let Some(ldr) = rep.loader_ms {
            kpi_strip = kpi_strip.child(
                MetricTile::new(
                    "monitor-boot-ldr-tile",
                    stage_title("gui_m.monitor.boot_loader"),
                    format_boot_compact_ms(lang, ldr),
                )
                .size(MetricTileSize::Compact)
                .build(theme),
            );
        }
        if let Some(kern) = rep.kernel_ms {
            kpi_strip = kpi_strip.child(
                MetricTile::new(
                    "monitor-boot-kern-tile",
                    stage_title("gui_m.monitor.boot_kernel"),
                    format_boot_compact_ms(lang, kern),
                )
                .size(MetricTileSize::Compact)
                .build(theme),
            );
        }
        if let Some(usr) = rep.userspace_ms {
            kpi_strip = kpi_strip.child(
                MetricTile::new(
                    "monitor-boot-usr-tile",
                    stage_title("gui_m.monitor.boot_userspace"),
                    format_boot_compact_ms(lang, usr),
                )
                .size(MetricTileSize::Compact)
                .build(theme),
            );
        }
        body = body.child(kpi_strip);

        let total_ms = rep.total_boot_ms.max(1) as f32;
        let mut gantt = col().key("monitor-boot-gantt").w_full().min_w(0.0).gap(6.0);
        for (idx, span) in rep.phases.iter().take(12).enumerate() {
            let lead_frac = (span.start_ms as f32 / total_ms).clamp(0.0, 0.96);
            let bar_frac = (span.duration_ms as f32 / total_ms).clamp(0.02, 1.0 - lead_frac);
            let trail_frac = (1.0 - lead_frac - bar_frac).max(0.0);
            let bar_color = boot_kind_color(theme, span.kind, span.is_critical_path);
            let dur_txt = format_boot_compact_ms(lang, span.duration_ms);

            // Strict 3-column non-overlapping Gantt grid:
            // Col 1 (150px fixed, truncated name + kind dot) | Col 2 (flexible track) | Col 3 (68px compact duration)
            let mut track_row = row()
                .w_full()
                .min_w(0.0)
                .h(14.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02);
            if lead_frac > 0.001 {
                track_row = track_row.child(el().grow(lead_frac).min_w(0.0).h(12.0));
            }
            track_row = track_row.child(
                el().key(format!("boot-gantt-bar-{idx}"))
                    .grow(bar_frac)
                    .min_w(4.0)
                    .h(10.0)
                    .radius(3.0)
                    .fill(bar_color),
            );
            if trail_frac > 0.001 {
                track_row = track_row.child(el().grow(trail_frac).min_w(0.0).h(12.0));
            }

            gantt = gantt.child(
                row()
                    .key(format!("boot-gantt-phase-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        row()
                            .w(150.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .child(
                                el().size(7.0, 7.0)
                                    .radius(3.5)
                                    .fill(bar_color)
                                    .a11y_hidden(),
                            )
                            .child(
                                text(&span.name)
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .grow(1.0)
                                    .shrink()
                                    .min_w(0.0)
                                    .help_when_truncated(span.name.clone()),
                            ),
                    )
                    .child(el().grow(1.0).shrink().min_w(70.0).child(track_row))
                    .child(
                        el().w(68.0).shrink().min_w(0.0).child(
                            text(dur_txt)
                                .font(theme.ty_mono_num)
                                .color(k.c.text_muted)
                                .align(Align::End)
                                .w_full(),
                        ),
                    ),
            );
        }
        body = body.child(gantt);

        if !rep.slowest_services.is_empty() {
            let mut svc_col = col()
                .key("monitor-boot-slowest")
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text(tr(lang, "telemetry.boot.slowest"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                );
            for (si, svc) in rep.slowest_services.iter().take(6).enumerate() {
                let delta_opt: Option<&BootServiceDelta> = state
                    .boot_profile_deltas
                    .iter()
                    .find(|d| d.name == svc.name);
                let mut svc_row = row()
                    .key(format!("boot-slowest-svc-{si}"))
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .padding(6.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(
                        text(&svc.name)
                            .font(theme.ty_mono_path)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .help_when_truncated(svc.name.clone()),
                    )
                    .child(neutral_badge(theme, format_boot_phase_kind(svc.kind, lang)));
                if let Some(d) = delta_opt {
                    let (tone, prefix) = if d.delta_ms > 50 {
                        (k.c.warning, "+")
                    } else if d.delta_ms < -50 {
                        (k.c.success, "")
                    } else {
                        (k.c.info, if d.delta_ms > 0 { "+" } else { "" })
                    };
                    svc_row = svc_row.child(status_pill(
                        theme,
                        format!("{prefix}{} ms", d.delta_ms),
                        tone.fg,
                        tone.bg,
                        tone.border,
                    ));
                }
                svc_row = svc_row.child(
                    text(format_boot_compact_ms(lang, svc.duration_ms))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted),
                );
                svc_col = svc_col.child(svc_row);
            }
            body = body.child(svc_col);
        }
    } else {
        body = body.child(empty_state(
            theme,
            "monitor-boot-empty",
            tr(lang, "telemetry.boot.title"),
            tr(lang, "telemetry.boot.empty"),
        ));
    }

    let subtitle = boot.map(|b| {
        format!(
            "{}: {}",
            tr(lang, "telemetry.boot.total"),
            format_boot_ms(lang, b.total_boot_ms)
        )
    });

    section_card(
        theme,
        "monitor-boot-profile-card",
        tr(lang, "telemetry.boot.title"),
        subtitle,
        Some(theme.chart_palette[0]),
        None,
        vec![export_csv_btn, refresh_btn],
        body,
    )
}

fn render_automation_timeline_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let forensics_btn = Button::new(tr(lang, "automation.open_causal_forensics"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::Navigate(GuiSection::JunkRadar));
            dispatch(
                s,
                tx,
                GuiAction::SetRadarSubView(RadarSubView::CausalForensics),
            );
        })
        .build(k)
        .key("automation-timeline-forensics-btn");

    let mut body = col().w_full().min_w(0.0).gap(6.0);
    if state.automation_timeline.is_empty() {
        body = body.child(empty_state(
            theme,
            "automation-timeline-empty",
            tr(lang, "automation.timeline_title"),
            tr(lang, "automation.timeline_empty"),
        ));
    } else {
        for (idx, ev) in state.automation_timeline.iter().rev().take(25).enumerate() {
            let tone = match ev.severity {
                AlertSeverity::Critical => k.c.danger,
                AlertSeverity::Warning => k.c.warning,
                AlertSeverity::Info => k.c.info,
            };
            let ts_str = ev.timestamp.format("%H:%M:%S").to_string();
            let item = col()
                .key(format!("automation-timeline-row-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(text(ts_str).font(theme.ty_mono_num).color(k.c.text_faint))
                        .child(status_pill(
                            theme,
                            ev.kind.to_ascii_uppercase(),
                            tone.fg,
                            tone.bg,
                            tone.border,
                        ))
                        .child(
                            text(&ev.title)
                                .font(k.ty.small_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        ),
                )
                .child(
                    text(&ev.detail)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                );
            body = body.child(item);
        }
    }

    section_card(
        theme,
        "automation-timeline-card",
        tr(lang, "automation.timeline_title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![forensics_btn],
        body,
    )
}

pub(super) fn render_file_locksmith_section<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let controls = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            el().grow(1.0).shrink().min_w(160.0).child(
                TextInput::new(&state.v13_edits.file_lock_path)
                    .placeholder(tr(lang, "locks.path_placeholder"))
                    .label(tr(lang, "locks.path_placeholder"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.file_lock_path)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().v13_edits.file_lock_path.text.clone();
                        dispatch(s, tx, GuiAction::SetFileLockInspectPath(val));
                    })
                    .build(k)
                    .key("monitor-locksmith-path-input"),
            ),
        )
        .child(
            Button::new(tr(lang, "locks.inspect_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.file_lock_inspect_path.trim().is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let raw = s.gui().file_lock_inspect_path.trim().to_string();
                    if !raw.is_empty() {
                        dispatch(s, tx, GuiAction::InspectFileLocks(vec![PathBuf::from(raw)]));
                    }
                })
                .build(k)
                .key("monitor-locksmith-inspect-btn"),
        );

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(controls);

    if let Some(report) = state.file_lock_report.as_deref() {
        let badge_key = if report.used_helper {
            "locks.badge_helper"
        } else {
            "locks.badge_userspace"
        };
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(neutral_badge(theme, tr(lang, badge_key))),
        );
        if let Some(warn_msg) = &report.partial_permission_warning {
            body = body.child(callout_banner(
                theme,
                "locks-perm-warn",
                tr(lang, "locks.title"),
                format!("{}: {warn_msg}", tr(lang, "locks.partial_permission_warn")),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                Vec::new(),
            ));
        }

        if report.holders.is_empty() {
            body = body.child(
                text(tr(lang, "locks.no_locks_found"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            let holder_count = report.holders.len().min(40);
            let theme_cell = crate::app::clone_theme_arc(theme);

            let table = Table::new(
                |s: &S| &s.gui().widgets.file_locksmith_table,
                |s: &mut S| &mut s.gui_mut().widgets.file_locksmith_table,
                |s: &S| {
                    s.gui()
                        .file_lock_report
                        .as_deref()
                        .map_or(0, |r| r.holders.len().min(40))
                },
                |s: &S, i| {
                    s.gui()
                        .file_lock_report
                        .as_deref()
                        .and_then(|r| r.holders.get(i))
                        .map(|h| Cow::Owned(h.pid.to_string()))
                        .unwrap_or(Cow::Borrowed(""))
                },
            )
            .column(
                TableColumn::new("process", tr(lang, "monitor.col_process"))
                    .flex(1.6)
                    .min(120.0),
            )
            .column(
                TableColumn::new("pid", tr(lang, "gui.monitor.col_pid"))
                    .width(60.0)
                    .min(50.0)
                    .align(Align::End),
            )
            .column(
                TableColumn::new("handle", tr(lang, "locks.col_handle"))
                    .width(92.0)
                    .min(76.0),
            )
            .column(
                TableColumn::new("mode", tr(lang, "locks.col_mode"))
                    .width(86.0)
                    .min(72.0),
            )
            .column(
                TableColumn::new("path", tr(lang, "locks.col_path"))
                    .flex(2.0)
                    .min(140.0),
            )
            .style(TableStyle {
                row_height: 34.0,
                ..TableStyle::from_kit(k)
            })
            .scroll_wide(true)
            .scroll_bar(true)
            .cell(move |s: &S, i, col_id| {
                let Some(h) = s
                    .gui()
                    .file_lock_report
                    .as_deref()
                    .and_then(|r| r.holders.get(i))
                else {
                    return Cell::text("");
                };
                match col_id {
                    "process" => Cell::el(
                        text(&h.process_name)
                            .key(format!("lock-holder-{i}"))
                            .font(theme_cell.kit.ty.small_medium)
                            .color(theme_cell.kit.c.text_base)
                            .truncate()
                            .w_full(),
                    ),
                    "pid" => Cell::text(h.pid.to_string()).muted().mono(),
                    "handle" => Cell::text(&h.fd_or_handle).muted().mono(),
                    "mode" => Cell::text(&h.access_mode).muted(),
                    _ => Cell::el(
                        text(h.matched_path.display().to_string())
                            .font(theme_cell.ty_mono_path)
                            .color(theme_cell.kit.c.text_muted)
                            .truncate_middle()
                            .w_full(),
                    ),
                }
            })
            .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
                if let Ok(pid) = row_id.parse::<u32>() {
                    dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                }
            })
            .build(host, k);

            let table_h = (holder_count as f32 * 34.0 + 38.0).clamp(140.0, 320.0);
            body = body.child(
                el().w_full()
                    .min_w(0.0)
                    .h(table_h)
                    .radius(k.radius.sm)
                    .border(1.0, k.c.border_weak)
                    .child(table.h_full()),
            );
        }
    }

    section_card(
        theme,
        "monitor-file-locksmith-card",
        tr(lang, "locks.title"),
        Some(tr(lang, "locks.subtitle").to_string()),
        Some(k.c.warning.fg),
        None,
        vec![],
        body,
    )
}

pub(super) fn render_app_sleep_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshAppSleepStates);
        })
        .build(k)
        .key("monitor-app-sleep-refresh");
    let restore_all_btn = Button::new(tr(lang, "sleep.restore_all_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RestoreAllAppSleep);
        })
        .build(k)
        .key("monitor-app-sleep-restore-all");

    let mut body = col().w_full().min_w(0.0).gap(6.0);
    if state.app_sleep_states.is_empty() {
        body = body.child(empty_state(
            theme,
            "app-sleep-empty",
            tr(lang, "sleep.title"),
            tr(lang, "sleep.empty"),
        ));
    } else {
        for (i, rec) in state.app_sleep_states.iter().enumerate() {
            let is_sleeping = rec.state == "sleeping";
            let status_txt = tr(
                lang,
                if is_sleeping {
                    "sleep.status_sleeping"
                } else {
                    "sleep.status_awake"
                },
            );
            let tone = if is_sleeping { k.c.info } else { k.c.success };
            let app_id = rec.app_id.clone();

            let row_body = col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(&rec.display_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(status_pill(
                            theme,
                            status_txt,
                            tone.fg,
                            tone.bg,
                            tone.border,
                        )),
                )
                .child(
                    text(tr_fmt(
                        lang,
                        "sleep.ram_reclaimed",
                        &[(
                            "bytes",
                            &format_bytes_localized(lang, rec.estimated_ram_bytes),
                        )],
                    ))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted),
                );
            let units: Vec<String> =
                serde_json::from_str(&rec.disabled_units_json).unwrap_or_default();
            let row_body = if units.is_empty() {
                row_body
            } else {
                row_body.child(
                    text(format!("OS units: {}", units.join(", ")))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
            };

            let mut item = InteractiveRow::new(
                format!("app-sleep-row-{i}"),
                rec.display_name.clone(),
                row_body,
            );
            if is_sleeping {
                item = item.trailing(
                    Button::new(tr(lang, "sleep.wake_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Mini)
                        .disabled(state.backend_read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::WakeApp(app_id.clone()));
                        })
                        .build(k)
                        .key(format!("app-sleep-wake-{i}")),
                );
            }
            body = body.child(item.build(theme));
        }
    }

    section_card(
        theme,
        "monitor-app-sleep-card",
        tr(lang, "sleep.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![restore_all_btn, refresh_btn],
        body,
    )
}

pub(super) fn render_triggers_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let eval_btn = Button::new(tr(lang, "triggers.evaluate_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::EvaluateTriggersNow);
        })
        .build(k)
        .key("triggers-eval-btn");

    let next_modal = !state.triggers_modal_open;
    let new_rule_btn = Button::new(tr(
        lang,
        if state.triggers_modal_open {
            "triggers.close_builder_btn"
        } else {
            "triggers.new_rule_btn"
        },
    ))
    .variant(if state.triggers_modal_open {
        ButtonVariant::Ghost
    } else {
        ButtonVariant::Submit
    })
    .control_size(ControlSize::Small)
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleTriggersModal(next_modal));
    })
    .build(k)
    .key("triggers-new-rule-btn");

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    for (i, alert) in state.trigger_alerts.iter().rev().take(5).enumerate() {
        let metric_lbl = format_trigger_metric_label(lang, alert.metric.as_str());
        body = body.child(callout_banner(
            theme,
            &format!("trigger-alert-{i}"),
            tr(lang, "triggers.title"),
            tr_fmt(
                lang,
                "triggers.alert_banner",
                &[
                    ("name", &alert.rule_name),
                    ("metric", &metric_lbl),
                    ("value", &format!("{:.1}", alert.observed_value)),
                ],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    if state.triggers_modal_open {
        let metrics = [
            (
                TriggerMetric::CpuPercent,
                tr(lang, "triggers.metric_cpu_percent"),
            ),
            (
                TriggerMetric::RamPercent,
                tr(lang, "triggers.metric_ram_percent"),
            ),
            (
                TriggerMetric::SwapPercent,
                tr(lang, "triggers.metric_swap_percent"),
            ),
            (
                TriggerMetric::DiskFreeGib,
                tr(lang, "triggers.metric_disk_free_gib"),
            ),
            (
                TriggerMetric::DiskDaysRemaining,
                tr(lang, "gui_m.triggers.metric_disk_days_remaining"),
            ),
            (
                TriggerMetric::NvmeTempCelsius,
                tr(lang, "triggers.metric_nvme_temp_c"),
            ),
            (
                TriggerMetric::IdleLlmVramPressurePercent,
                tr(lang, "gui_m.triggers.metric_idle_llm_vram"),
            ),
        ];
        let cur_metric_lbl = metrics
            .iter()
            .find(|&&(m, _)| m == state.trigger_draft.metric)
            .map(|&(_, l)| l)
            .unwrap_or("");
        let metric_opts: Vec<FilterMenuOption> = metrics
            .iter()
            .enumerate()
            .map(|(idx, &(m, lbl))| FilterMenuOption {
                key: format!("trigger-metric-opt-{idx}"),
                label: lbl.to_string(),
                badge: None,
                active: state.trigger_draft.metric == m,
                action: GuiAction::SetTriggerDraftMetric(m),
            })
            .collect();
        let metric_dropdown = filter_dropdown_menu(
            theme,
            "trigger-metric-menu",
            "trigger-draft-metric",
            &format!("{}: {cur_metric_lbl}", tr(lang, "triggers.metric_label")),
            tr(lang, "triggers.metric_label"),
            None,
            0,
            metric_opts,
            is_filter_menu_open(state, "trigger-metric-menu"),
            Placement::BottomStart,
            layer,
            dispatch,
        );

        let cmps = [
            (TriggerComparator::Gt, tr(lang, "triggers.comparator_gt")),
            (TriggerComparator::Gte, tr(lang, "triggers.comparator_gte")),
            (TriggerComparator::Lt, tr(lang, "triggers.comparator_lt")),
            (TriggerComparator::Lte, tr(lang, "triggers.comparator_lte")),
        ];
        let cur_cmp_lbl = cmps
            .iter()
            .find(|&&(c, _)| c == state.trigger_draft.comparator)
            .map(|&(_, l)| l)
            .unwrap_or("");
        let cmp_opts: Vec<FilterMenuOption> = cmps
            .iter()
            .enumerate()
            .map(|(idx, &(c, lbl))| FilterMenuOption {
                key: format!("trigger-cmp-opt-{idx}"),
                label: lbl.to_string(),
                badge: None,
                active: state.trigger_draft.comparator == c,
                action: GuiAction::SetTriggerDraftComparator(c),
            })
            .collect();
        let cmp_dropdown = filter_dropdown_menu(
            theme,
            "trigger-cmp-menu",
            "trigger-draft-cmp",
            &format!("{}: {cur_cmp_lbl}", tr(lang, "triggers.comparator_label")),
            tr(lang, "triggers.comparator_label"),
            None,
            0,
            cmp_opts,
            is_filter_menu_open(state, "trigger-cmp-menu"),
            Placement::BottomStart,
            layer,
            dispatch,
        );

        let acts = [
            (
                TriggerActionKind::OsNotification,
                tr(lang, "triggers.action_os_notification"),
            ),
            (
                TriggerActionKind::DryRunCleanPreview,
                tr(lang, "triggers.action_dry_run_clean"),
            ),
            (
                TriggerActionKind::ProBalanceRestrain,
                tr(lang, "triggers.action_probalance_restrain"),
            ),
            (TriggerActionKind::Hook, tr(lang, "triggers.action_hook")),
        ];
        let cur_act_lbl = acts
            .iter()
            .find(|&&(a, _)| a == state.trigger_draft.action_kind)
            .map(|&(_, l)| l)
            .unwrap_or("");
        let act_opts: Vec<FilterMenuOption> = acts
            .iter()
            .enumerate()
            .map(|(idx, &(a, lbl))| FilterMenuOption {
                key: format!("trigger-action-opt-{idx}"),
                label: lbl.to_string(),
                badge: None,
                active: state.trigger_draft.action_kind == a,
                action: GuiAction::SetTriggerDraftActionKind(a),
            })
            .collect();
        let act_dropdown = filter_dropdown_menu(
            theme,
            "trigger-action-menu",
            "trigger-draft-action",
            &format!("{}: {cur_act_lbl}", tr(lang, "triggers.action_label")),
            tr(lang, "triggers.action_label"),
            None,
            0,
            act_opts,
            is_filter_menu_open(state, "trigger-action-menu"),
            Placement::BottomStart,
            layer,
            dispatch,
        );

        let fields_grid = el()
            .w_full()
            .min_w(0.0)
            .auto_fit_columns(160.0)
            .gap(8.0)
            .child(
                TextInput::new(&state.v13_edits.trigger_name)
                    .placeholder(tr(lang, "triggers.rule_name"))
                    .label(tr(lang, "triggers.rule_name"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_name)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let v = s.gui().v13_edits.trigger_name.text.clone();
                        dispatch(s, tx, GuiAction::SetTriggerDraftName(v));
                    })
                    .build(k)
                    .key("trigger-draft-name"),
            )
            .child(
                TextInput::new(&state.v13_edits.trigger_threshold)
                    .placeholder(tr(lang, "triggers.threshold_label"))
                    .label(tr(lang, "triggers.threshold_label"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_threshold)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let v = s.gui().v13_edits.trigger_threshold.text.clone();
                        dispatch(s, tx, GuiAction::SetTriggerDraftThreshold(v));
                    })
                    .build(k)
                    .key("trigger-draft-threshold"),
            )
            .child(
                TextInput::new(&state.v13_edits.trigger_sustained)
                    .placeholder(tr(lang, "triggers.sustained_secs"))
                    .label(tr(lang, "triggers.sustained_secs"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_sustained)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let v = s.gui().v13_edits.trigger_sustained.text.clone();
                        dispatch(s, tx, GuiAction::SetTriggerDraftSustainedSecs(v));
                    })
                    .build(k)
                    .key("trigger-draft-sustained"),
            )
            .child(
                TextInput::new(&state.v13_edits.trigger_cooldown)
                    .placeholder(tr(lang, "triggers.cooldown_secs"))
                    .label(tr(lang, "triggers.cooldown_secs"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_cooldown)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let v = s.gui().v13_edits.trigger_cooldown.text.clone();
                        dispatch(s, tx, GuiAction::SetTriggerDraftCooldownSecs(v));
                    })
                    .build(k)
                    .key("trigger-draft-cooldown"),
            )
            .child(
                TextInput::new(&state.v13_edits.trigger_target)
                    .placeholder(tr(lang, "triggers.action_target"))
                    .label(tr(lang, "triggers.action_target"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.trigger_target)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let v = s.gui().v13_edits.trigger_target.text.clone();
                        dispatch(s, tx, GuiAction::SetTriggerDraftActionTarget(v));
                    })
                    .build(k)
                    .key("trigger-draft-target"),
            );

        let selectors_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(metric_dropdown)
            .child(cmp_dropdown)
            .child(act_dropdown)
            .child(spacer())
            .child(
                Button::new(tr(lang, "triggers.save_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SaveTriggerRuleDraft);
                    })
                    .build(k)
                    .key("trigger-save-rule-btn"),
            );

        body = body.child(
            col()
                .key("triggers-builder")
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(fields_grid)
                .child(selectors_row)
                .child(
                    text(tr(lang, "triggers.hook_allowlist_note"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        );
    }

    if state.trigger_rules.is_empty() {
        body = body.child(empty_state(
            theme,
            "triggers-empty",
            tr(lang, "triggers.title"),
            tr(lang, "triggers.empty"),
        ));
    } else {
        for (i, rule) in state.trigger_rules.iter().enumerate() {
            let metric_lbl = format_trigger_metric_label(lang, &rule.metric);
            let rule_id = rule.id.clone();
            let rule_desc = format!(
                "{metric_lbl} {} {:.1} · {}s",
                rule.comparator, rule.threshold_value, rule.sustained_secs
            );
            let row_body = col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(&rule.name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .w_full(),
                )
                .child(
                    text(rule_desc)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                );
            body = body.child(
                InteractiveRow::new(format!("trigger-rule-{i}"), rule.name.clone(), row_body)
                    .trailing(
                        Button::new(tr(lang, "triggers.delete_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .disabled(state.backend_read_only)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::DeleteTriggerRule(rule_id.clone()));
                            })
                            .build(k)
                            .key(format!("trigger-delete-{i}")),
                    )
                    .build(theme),
            );
        }
    }

    section_card(
        theme,
        "monitor-triggers-card",
        tr(lang, "triggers.title"),
        Some(tr(lang, "triggers.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        vec![eval_btn, new_rule_btn],
        body,
    )
}

pub(super) fn render_prometheus_metrics_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let controls = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            text(tr(lang, "prometheus.bind_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        )
        .child(
            el().w(190.0).shrink().min_w(130.0).child(
                TextInput::new(&state.v14_edits.prometheus_bind)
                    .placeholder("127.0.0.1:9100")
                    .label(tr(lang, "prometheus.bind_label"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.prometheus_bind)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().v14_edits.prometheus_bind.text.clone();
                        dispatch(s, tx, GuiAction::SetPrometheusBindDraft(val));
                    })
                    .build(k)
                    .key("monitor-prometheus-bind-input"),
            ),
        )
        .child(
            Button::new(tr(lang, "settings.save"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.backend_read_only)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ApplyPrometheusBindSetting);
                })
                .build(k)
                .key("monitor-prometheus-apply-btn"),
        )
        .child(
            Button::new(tr(lang, "prometheus.preview_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RenderPrometheusMetrics);
                })
                .build(k)
                .key("monitor-prometheus-preview-btn"),
        );

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(controls);
    if let Some(metrics_text) = &state.prometheus_metrics_text {
        let preview_txt = metrics_text.clone();
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(el().grow(1.0).shrink().min_w(0.0).child(kv_row(
                    theme,
                    tr(lang, "prometheus.bind_label"),
                    &state.prometheus_bind_draft,
                    true,
                )))
                .child(
                    Button::new(tr(lang, "key.copy"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::CopyText {
                                    text: preview_txt.clone(),
                                    toast_message: tr(s.gui().active_lang(), "prometheus.title")
                                        .to_string(),
                                },
                            );
                        })
                        .build(k)
                        .key("monitor-prometheus-copy-btn"),
                ),
        );
        body = body.child(
            el().key("monitor-prometheus-preview-box")
                .w_full()
                .min_w(0.0)
                .max_h(260.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .scroll_bar(k)
                .padding(10.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    text(metrics_text)
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .wrap_anywhere()
                        .w_full(),
                ),
        );
    }

    section_card(
        theme,
        "monitor-prometheus-card",
        tr(lang, "prometheus.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![],
        body,
    )
}

fn render_otlp_exporter_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let otlp = &state.config.otlp;
    let endpoint_display = if otlp.endpoint.trim().is_empty() {
        "—".to_string()
    } else {
        broomie_core::monitor::redact_url_for_display(&otlp.endpoint)
    };
    let status_badge = status_pill(
        theme,
        tr(
            lang,
            if otlp.enabled {
                "otlp.status_enabled"
            } else {
                "otlp.status_disabled"
            },
        ),
        if otlp.enabled {
            k.c.success.fg
        } else {
            k.c.text_muted
        },
        if otlp.enabled {
            k.c.success.bg
        } else {
            k.c.layer_02
        },
        if otlp.enabled {
            k.c.success.border
        } else {
            k.c.border_weak
        },
    )
    .key("monitor-otlp-status-badge");

    let push_btn = Button::new(tr(lang, "otlp.push_now_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::PushOtlpMetricsNow);
        })
        .build(k)
        .key("monitor-otlp-push-btn");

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
                .child(status_badge)
                .child(neutral_badge(
                    theme,
                    format!("{}s", otlp.push_interval_secs),
                )),
        )
        .child(kv_row(
            theme,
            tr(lang, "otlp.endpoint_label"),
            endpoint_display,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "otlp.service_name"),
            &otlp.service_name,
            true,
        ));

    if let Some(last) = &state.otlp_last_push {
        let receipt_txt = if let Some(code) = last.status_code {
            format!("HTTP {code} · {} — {}", last.metrics_sent, last.message)
        } else {
            last.message.clone()
        };
        body = body.child(kv_row(
            theme,
            tr(lang, "otlp.last_push_label"),
            receipt_txt,
            false,
        ));
    }

    section_card(
        theme,
        "monitor-otlp-card",
        tr(lang, "otlp.card_title"),
        Some(tr(lang, "otlp.subtitle").to_string()),
        Some(theme.chart_palette[1]),
        None,
        vec![push_btn],
        body,
    )
}

fn render_alert_sinks_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sinks = &state.config.alert_sinks;
    let test_btn = Button::new(tr(lang, "alert_sinks.test_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only || sinks.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::TestAlertSinksNow);
        })
        .build(k)
        .key("monitor-alert-sinks-test-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    if sinks.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-alert-sinks-empty",
            tr(lang, "alert_sinks.title"),
            tr(lang, "alert_sinks.empty"),
        ));
    } else {
        for (si, sink) in sinks.iter().enumerate() {
            let status_entry = state
                .alert_sink_tests
                .as_ref()
                .and_then(|(res, _)| res.iter().find(|r| r.sink_index == si));
            let target = sink.redacted_target();
            let mut row_el = row()
                .key(format!("monitor-alert-sink-{si}"))
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .py(8.0)
                .px(10.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .center_y()
                .flex_wrap()
                .child(neutral_badge(theme, sink.kind_name()))
                .child(
                    text(target)
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base)
                        .wrap_anywhere()
                        .grow(1.0)
                        .shrink()
                        .min_w(100.0),
                );
            if let Some(res) = status_entry {
                let tone = if res.succeeded {
                    k.c.success
                } else {
                    k.c.danger
                };
                row_el = row_el.child(status_pill(
                    theme,
                    res.message.clone(),
                    tone.fg,
                    tone.bg,
                    tone.border,
                ));
            }
            body = body.child(row_el);
        }
    }

    section_card(
        theme,
        "monitor-alert-sinks-card",
        tr(lang, "alert_sinks.title"),
        Some(tr(lang, "alert_sinks.subtitle").to_string()),
        Some(k.c.warning.fg),
        None,
        vec![test_btn],
        body,
    )
}
