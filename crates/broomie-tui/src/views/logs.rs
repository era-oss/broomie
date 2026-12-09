use broomie_core::{DiagnosticCategory, DiagnosticLevel};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::action::Action;
use crate::app::{AppState, FocusPane, LogFilter, LogSessionFilter};
use crate::components::widgets::{
    compute_viewport_window, format_os_label, format_privilege_label, glyphs,
    render_inline_search_bar, render_subview_strip, render_windowed_table,
};
use crate::i18n::{tr, tr_fmt};

/// Renders `[9] Logs`: 1-row borderless filter strip (`All (N) │ Errors (E) │ Warnings (W)`),
/// inline `/search`, responsive Master-Detail split with `FocusPane` highlight, and scrollable Detail pane.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }

    let palette = state.palette();
    let has_saved_bar = state.last_saved_diagnostic_report_path.is_some() && area.height >= 7;
    let (subview_area, action_bar_area, saved_bar_area, body_area) = if has_saved_bar {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(3),
            ])
            .split(area);
        (rows[0], Some(rows[1]), Some(rows[2]), rows[3])
    } else if area.height >= 6 {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(3),
            ])
            .split(area);
        (rows[0], Some(rows[1]), None, rows[2])
    } else {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(3)])
            .split(area);
        (rows[0], None, None, rows[1])
    };

    let counts = state.diagnostic_counts();
    let all_label = format!(
        "{} ({})",
        tr(state.language, "logs.filter_all"),
        state.diagnostic_logs.len()
    );
    let err_label = format!(
        "{} ({})",
        tr(state.language, "logs.filter_errors"),
        counts.errors
    );
    let warn_label = format!(
        "{} ({})",
        tr(state.language, "logs.filter_warnings"),
        counts.warnings
    );
    let filter_labels = [all_label.as_str(), err_label.as_str(), warn_label.as_str()];
    let active_idx = match state.log_filter {
        LogFilter::All => 0,
        LogFilter::Errors => 1,
        LogFilter::Warnings => 2,
    };

    let log_path = state.paths.broomie_log_file();
    let log_name = log_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "broomie.log".to_string());
    let (live_count, history_count) = state.diagnostic_origin_counts();
    let session_key = match state.log_session_filter {
        LogSessionFilter::All => "gui.logs.session_all",
        LogSessionFilter::CurrentSession => "gui.logs.session_live",
        LogSessionFilter::History => "gui.logs.session_history",
    };
    let badge_text = if area.width >= 100 {
        format!(
            " [o] {} ({live_count} {} / {history_count} {}) · {log_name} ",
            tr(state.language, session_key),
            tr(state.language, "gui.logs.summary_live"),
            tr(state.language, "gui.logs.summary_history"),
        )
    } else {
        format!(
            " [o] {} ({live_count}/{history_count}) ",
            tr(state.language, session_key),
        )
    };
    let right_badge = Some(Span::styled(badge_text, palette.pill_secondary_style()));

    let mut subview_areas = std::mem::take(&mut state.subview_bar_areas);
    render_subview_strip(
        frame,
        subview_area,
        &filter_labels,
        active_idx,
        right_badge,
        &palette,
        &mut subview_areas,
    );
    state.subview_bar_areas = subview_areas;

    let filtered = state.filtered_diagnostic_logs();
    let row_count = filtered.len();
    let selected_idx = if row_count == 0 {
        0
    } else {
        state.logs_selected.min(row_count - 1)
    };
    let selected_entry = filtered.get(selected_idx).copied().cloned();
    drop(filtered);

    if let Some(action_area) = action_bar_area {
        render_logs_action_bar(frame, action_area, state, row_count);
    }
    if let (Some(saved_area), Some(saved_path)) =
        (saved_bar_area, &state.last_saved_diagnostic_report_path)
    {
        let label = tr(state.language, "logs.saved_path_label");
        let full_path = saved_path.display().to_string();
        let prefix = format!(" {label}: ");
        let max_path_w = (saved_area.width as usize).saturating_sub(prefix.chars().count());
        let display_path = if full_path.chars().count() <= max_path_w {
            full_path
        } else {
            let keep = max_path_w.saturating_sub(3);
            let tail: String = full_path
                .chars()
                .rev()
                .take(keep)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("...{tail}")
        };
        let saved_line = Line::from(vec![
            Span::styled(prefix, palette.muted_style()),
            Span::styled(
                display_path,
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(saved_line).style(palette.base_style()),
            saved_area,
        );
    }

    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_detail_pane(frame, body_area, state, selected_entry.as_ref(), true);
        } else {
            render_master_pane(frame, body_area, state, selected_idx);
        }
        return;
    }

    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(body_area);

    render_master_pane(frame, panes[0], state, selected_idx);
    render_detail_pane(frame, panes[1], state, selected_entry.as_ref(), false);
}

fn render_logs_action_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    visible_count: usize,
) {
    if area.width < 8 || area.height == 0 {
        return;
    }

    let palette = state.palette();
    let has_rows = visible_count > 0;
    let copy_one_label = tr(state.language, "tui.logs.y_copy_report").to_string();
    let copy_all_label = tr_fmt(
        state.language,
        "tui.logs.y_copy_all",
        &[("visible_count", &visible_count.to_string())],
    );
    let save_label = format!(" [e] {} ", tr(state.language, "logs.save_report"));
    let session_label = tr(state.language, "tui.logs.o_session").to_string();
    let clear_label = tr(state.language, "tui.logs.x_clear").to_string();
    let reload_label = tr(state.language, "tui.logs.r_reload").to_string();

    let primary_style = if has_rows {
        palette.pill_accent_style()
    } else {
        palette.pill_secondary_style()
    };
    let secondary_style = if has_rows {
        palette.elevated_surface_style()
    } else {
        palette.pill_secondary_style()
    };

    let buttons = [
        (copy_one_label, primary_style, Action::CopyBugReport),
        (copy_all_label, secondary_style, Action::CopyAllBugReports),
        (save_label, secondary_style, Action::SaveDiagnosticReport),
        (
            session_label,
            palette.pill_secondary_style(),
            Action::CycleLogSessionFilter,
        ),
        (
            clear_label,
            palette.pill_secondary_style(),
            Action::ClearDiagnosticLogs,
        ),
        (
            reload_label,
            palette.pill_secondary_style(),
            Action::TriggerScan,
        ),
    ];

    let mut spans = vec![Span::raw(" ")];
    let mut cursor_x = area.x.saturating_add(1);
    let max_x = area.right();

    for (idx, (label, style, action)) in buttons.into_iter().enumerate() {
        let disp_w = Span::raw(label.as_str()).width() as u16;
        let gap = if idx > 0 { 1 } else { 0 };
        if cursor_x.saturating_add(gap).saturating_add(disp_w) > max_x {
            break;
        }
        if gap > 0 {
            spans.push(Span::raw(" "));
            cursor_x = cursor_x.saturating_add(1);
        }
        let rect = Rect::new(cursor_x, area.y, disp_w, 1);
        state.logs_action_areas.push((action, rect));
        spans.push(Span::styled(label, style));
        cursor_x = cursor_x.saturating_add(disp_w);
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.base_style()),
        area,
    );
}

fn render_master_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    selected_idx: usize,
) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.diagnostic_logs.len();

    let filtered = state.filtered_diagnostic_logs();
    let row_count = filtered.len();
    drop(filtered);

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let master_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ({row_count}) ", tr(state.language, "logs.title")),
            palette.title_style(),
        )));
    let inner = master_block.inner(area);
    frame.render_widget(master_block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let table_area = if searching && inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            row_count,
            total_count,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.logs_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "logs.empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            table_area,
        );
        return;
    }

    state.list_body_area = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let sel = selected_idx.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.logs_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let filtered = state.filtered_diagnostic_logs();
    let table_rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| filtered.get(i))
        .map(|entry| {
            let (lvl_badge, lvl_style) = match entry.level {
                DiagnosticLevel::Error => (
                    format!("{} ERR", g.error),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                ),
                DiagnosticLevel::Warn => (
                    format!("{} WRN", g.warn),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ),
                DiagnosticLevel::Info => {
                    (format!("{} INF", g.info), Style::default().fg(palette.info))
                }
            };
            let (origin_badge, origin_style) = if entry.is_persisted_history() {
                (
                    tr(state.language, "gui.logs.badge_history"),
                    palette.muted_style(),
                )
            } else {
                (
                    tr(state.language, "gui.logs.badge_live"),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                )
            };
            let ts = entry.timestamp.format("%H:%M:%S").to_string();
            let base_msg = entry.message.replace(['\n', '\r'], " ");
            let one_line_msg = if entry.occurrence_count > 1 {
                format!("[×{}] {base_msg}", entry.occurrence_count)
            } else {
                base_msg
            };
            Row::new(vec![
                Cell::from(Span::styled(lvl_badge, lvl_style)),
                Cell::from(Span::styled(origin_badge, origin_style)),
                Cell::from(Span::styled(ts, palette.muted_style())),
                Cell::from(entry.source.clone()),
                Cell::from(one_line_msg),
            ])
        })
        .collect();
    let materialized_count = table_rows.len();
    drop(filtered);

    let table = Table::new(
        table_rows,
        [
            Constraint::Length(7),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(19),
            Constraint::Min(12),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "logs.col_level"),
            tr(state.language, "gui.logs.origin_label"),
            tr(state.language, "logs.col_time"),
            tr(state.language, "logs.col_source"),
            tr(state.language, "logs.col_message"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(sel),
        &mut state.logs_table_state,
    );
}

fn render_detail_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    selected_entry: Option<&broomie_core::DiagnosticEntry>,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "logs.detail_title")),
            palette.title_style(),
        )));
    let detail_inner = detail_block.inner(area);
    frame.render_widget(detail_block, area);

    if detail_inner.width == 0 || detail_inner.height == 0 {
        return;
    }

    if let Some(entry) = selected_entry {
        let lvl_style = match entry.level {
            DiagnosticLevel::Error => Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
            DiagnosticLevel::Warn => Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
            DiagnosticLevel::Info => Style::default().fg(palette.info),
        };
        let os_label = format_os_label(&state.profile.os);
        let priv_label = format_privilege_label(state.profile.privilege, state.language);

        let mut lines: Vec<Line<'static>> = Vec::new();
        if compact_back_hint {
            lines.push(Line::from(Span::styled(
                tr(state.language, "cleaner.back_list_hint"),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(""));
        }
        let cat_key = match entry.category {
            DiagnosticCategory::General => "logs.cat.general",
            DiagnosticCategory::Ipc => "logs.cat.ipc",
            DiagnosticCategory::FsWalk => "logs.cat.fs_walk",
            DiagnosticCategory::TccPermission => "logs.cat.tcc_permission",
            DiagnosticCategory::CloudPlaceholder => "logs.cat.cloud_placeholder",
            DiagnosticCategory::Update => "logs.cat.update",
            DiagnosticCategory::Database => "logs.cat.database",
            DiagnosticCategory::Cleaner => "logs.cat.cleaner",
            DiagnosticCategory::Recovery => "logs.cat.recovery",
            DiagnosticCategory::Daemon => "logs.cat.daemon",
            DiagnosticCategory::Elevation => "logs.cat.elevation",
            DiagnosticCategory::Security => "logs.cat.security",
        };
        lines.extend([
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "radar.field_timestamp")),
                    palette.muted_style(),
                ),
                Span::raw(entry.timestamp.to_rfc3339()),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.col_level")),
                    palette.muted_style(),
                ),
                Span::styled(entry.level.as_str(), lvl_style),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_category")),
                    palette.muted_style(),
                ),
                Span::raw(tr(state.language, cat_key)),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "gui.logs.origin_label")),
                    palette.muted_style(),
                ),
                if entry.is_persisted_history() {
                    Span::styled(
                        tr(state.language, "gui.logs.origin_history_detail"),
                        palette.muted_style(),
                    )
                } else {
                    Span::styled(
                        tr(state.language, "gui.logs.origin_live_detail"),
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD),
                    )
                },
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.col_source")),
                    palette.muted_style(),
                ),
                Span::styled(entry.source.clone(), Style::default().fg(palette.accent)),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_host")),
                    palette.muted_style(),
                ),
                Span::raw(format!(
                    "{os_label} / {} ({priv_label})",
                    state.profile.arch
                )),
            ]),
        ]);
        if let Some(code) = &entry.error_code {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_error_code")),
                    palette.muted_style(),
                ),
                Span::styled(code.clone(), Style::default().fg(palette.warning)),
            ]));
        }
        if let Some(errno) = entry.os_errno {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_os_errno")),
                    palette.muted_style(),
                ),
                Span::raw(errno.to_string()),
            ]));
        }
        if let Some(callsite) = &entry.callsite {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_callsite")),
                    palette.muted_style(),
                ),
                Span::raw(callsite.clone()),
            ]));
        }
        if let Some(thread) = &entry.thread_name {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_thread")),
                    palette.muted_style(),
                ),
                Span::raw(thread.clone()),
            ]));
        }
        if entry.session_id.is_some()
            || entry.app_version.is_some()
            || entry.schema_version.is_some()
        {
            let sess = entry.session_id.as_deref().unwrap_or("-");
            let ver = entry.app_version.as_deref().unwrap_or("-");
            let sch = entry
                .schema_version
                .map_or_else(|| "-".to_string(), |v| format!("v{v}"));
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_session_ver")),
                    palette.muted_style(),
                ),
                Span::raw(tr_fmt(
                    state.language,
                    "tui_m.logs_session_schema",
                    &[("sess", sess), ("ver", ver), ("sch", &sch)],
                )),
            ]));
        }
        if entry.occurrence_count > 1 {
            let first = entry
                .first_seen_at
                .unwrap_or(entry.timestamp)
                .format("%H:%M:%S")
                .to_string();
            let last = entry
                .last_seen_at
                .unwrap_or(entry.timestamp)
                .format("%H:%M:%S")
                .to_string();
            let range = tr_fmt(
                state.language,
                "logs.occurrences_range",
                &[
                    ("count", &entry.occurrence_count.to_string()),
                    ("first", &first),
                    ("last", &last),
                ],
            );
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_occurrences")),
                    palette.muted_style(),
                ),
                Span::styled(range, Style::default().fg(palette.warning)),
            ]));
        }
        if !entry.span_trace.is_empty() {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "logs.field_spans")),
                    palette.muted_style(),
                ),
                Span::raw(entry.span_trace.join(" → ")),
            ]));
        }
        lines.extend([
            Line::from(""),
            Line::from(Span::styled(
                format!("{}:", tr(state.language, "logs.col_message")),
                palette.title_style(),
            )),
            Line::from(entry.message.clone()),
        ]);

        if let Some(detail) = &entry.detail
            && !detail.trim().is_empty()
        {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("{}:", tr(state.language, "logs.field_detail")),
                palette.title_style(),
            )));
            for d_line in detail.lines() {
                lines.push(Line::from(d_line.to_string()));
            }
        }

        super::render_inspector_paragraph(frame, detail_inner, lines, state, None);
    } else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "logs.no_selection"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            detail_inner,
        );
    }
}
