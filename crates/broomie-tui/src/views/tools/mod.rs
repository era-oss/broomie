use broomie_core::Language;
use broomie_core::analyzer::{
    BatchUninstallStatus, RemnantConfidence, official_uninstaller_warning,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table, Wrap};

use crate::app::permissions::PermissionStatus;
use crate::app::{
    APPS_UPGRADES_SUBVIEWS, AppSortBy, AppState, FocusPane, SYSTEM_SETTINGS_SUBVIEWS, TabId,
    ToolsSubView,
};
use crate::components::widgets::{
    compute_viewport_window, format_app_source_label, format_bytes_for, format_remnant_kind_label,
    format_startup_backend_label, glyphs, render_inline_search_bar, render_subview_strip,
    render_windowed_table,
};
use crate::i18n::{format_date, tr, tr_fmt, tr_plural_fmt};

pub mod llm_overlay;
mod optimize_security;
pub mod policy_envelope_overlay;
mod settings;
mod upgrades_orphans_perms;

use optimize_security::{render_optimize, render_persistence, render_privacy, render_secrets};
use settings::render_settings;
use upgrades_orphans_perms::{
    format_upgrade_filter_label, render_extensions, render_orphans, render_permissions,
    render_upgrades, semver_diff_badge,
};

pub(super) fn tools_subview_label(
    sub: ToolsSubView,
    state: &AppState,
    opt_label: &str,
    upgrades_lbl: &str,
    wide: bool,
) -> String {
    match sub {
        ToolsSubView::Apps => tr(state.language, "tools.sub_apps").to_string(),
        ToolsSubView::Startup => tr(state.language, "tools.sub_startup").to_string(),
        ToolsSubView::Optimize => opt_label.to_string(),
        ToolsSubView::Persistence => tr(state.language, "tui.tools.persistence").to_string(),
        ToolsSubView::Secrets => tr(state.language, "tui.tools.secrets").to_string(),
        ToolsSubView::Privacy => tr(state.language, "tui_m.subview_privacy").to_string(),
        ToolsSubView::Settings => tr(state.language, "tools.sub_settings").to_string(),
        ToolsSubView::Upgrades => upgrades_lbl.to_string(),
        ToolsSubView::Orphans => tr(state.language, "tui_m.subview_orphans").to_string(),
        ToolsSubView::Extensions => {
            if wide {
                tr(state.language, "tui.tools.extensions").to_string()
            } else {
                tr(state.language, "tui.tools.ext").to_string()
            }
        }
        ToolsSubView::Permissions => {
            if wide {
                tr(state.language, "tui_m.subview_permissions").to_string()
            } else {
                tr(state.language, "tui.tools.perms").to_string()
            }
        }
        ToolsSubView::Update => tr(state.language, "tab.update").to_string(),
    }
}

/// Renders `[9] Apps & Upgrades` and `[0] System & Settings`: 1-row borderless subview strip,
/// correlated Installed Apps & App Remnants, Startup Services, 4-group collapsible Settings,
/// Optimization, Privacy, Permissions, and Updates.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }

    let palette = state.palette();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(3)])
        .split(area);

    let opt_count = state.optimizations_total_count();
    let opt_label = if opt_count > 0 {
        format!("{} ({opt_count})", tr(state.language, "tools.sub_optimize"))
    } else {
        tr(state.language, "tools.sub_optimize").to_string()
    };
    let upgrades_lbl = if area.width >= 135 {
        tr(state.language, "upgrade.title")
    } else {
        tr(state.language, "tui.tools.upgrades")
    };
    let wide = area.width >= 135;
    let mode = state.ui_mode();
    let active_order: Vec<ToolsSubView> = if state.active_tab == TabId::AppsUpgrades {
        APPS_UPGRADES_SUBVIEWS
            .iter()
            .copied()
            .filter(|s| s.visible_in(mode))
            .collect()
    } else {
        SYSTEM_SETTINGS_SUBVIEWS
            .iter()
            .copied()
            .filter(|s| s.visible_in(mode))
            .collect()
    };
    let label_strings: Vec<String> = active_order
        .iter()
        .map(|&sub| tools_subview_label(sub, state, &opt_label, upgrades_lbl, wide))
        .collect();
    let sub_labels: Vec<&str> = label_strings.iter().map(String::as_str).collect();
    let active_idx = active_order
        .iter()
        .position(|&s| s == state.tools_subview)
        .unwrap_or(0);

    let right_badge = if state.tools_subview == ToolsSubView::Persistence {
        let on_off = if state.persistence_hide_verified_os {
            "ON"
        } else {
            "OFF"
        };
        Some(Span::styled(
            format!(
                " [v] {}: {on_off} ",
                tr(state.language, "persistence.hide_verified_os")
            ),
            if state.persistence_hide_verified_os {
                palette.pill_success_style()
            } else {
                palette.pill_secondary_style()
            },
        ))
    } else if state.tools_subview == ToolsSubView::Orphans {
        Some(Span::styled(
            format!(
                " [f] {} ",
                state.orphan_confidence_filter.label(state.language)
            ),
            palette.pill_secondary_style(),
        ))
    } else if state.tools_subview == ToolsSubView::Extensions {
        Some(Span::styled(
            format!(" [f] {} ", state.extension_filter.label(state.language)),
            palette.pill_secondary_style(),
        ))
    } else if state.tools_subview == ToolsSubView::Upgrades {
        if state.upgrade_dry_run {
            Some(Span::styled(
                tr(state.language, "tui.tools.d_dry_run"),
                palette.pill_warning_style(),
            ))
        } else {
            Some(Span::styled(
                format!(
                    " [f] {} ",
                    format_upgrade_filter_label(&state.upgrade_manager_filter, state.language)
                ),
                palette.pill_secondary_style(),
            ))
        }
    } else if state.tools_subview == ToolsSubView::Permissions {
        let missing = state
            .system_permissions
            .entries
            .iter()
            .filter(|e| e.status == PermissionStatus::ActionRequired)
            .count();
        if missing > 0 {
            Some(Span::styled(
                tr_fmt(
                    state.language,
                    "tui.tools.needs_action",
                    &[("missing", &missing.to_string())],
                ),
                palette.pill_warning_style(),
            ))
        } else {
            Some(Span::styled(
                tr(state.language, "tui.tools.permissions_ok"),
                palette.pill_success_style(),
            ))
        }
    } else if state.config_dirty {
        Some(Span::styled(
            format!(" {} ", tr(state.language, "tools.unsaved_short")),
            palette.pill_warning_style(),
        ))
    } else {
        None
    };

    let mut subview_areas = std::mem::take(&mut state.subview_bar_areas);
    render_subview_strip(
        frame,
        rows[0],
        &sub_labels,
        active_idx,
        right_badge,
        &palette,
        &mut subview_areas,
    );
    state.subview_bar_areas = subview_areas;

    match state.tools_subview {
        ToolsSubView::Apps => render_apps_and_remnants(frame, rows[1], state),
        ToolsSubView::Startup => render_startup(frame, rows[1], state),
        ToolsSubView::Optimize => render_optimize(frame, rows[1], state),
        ToolsSubView::Persistence => render_persistence(frame, rows[1], state),
        ToolsSubView::Secrets => render_secrets(frame, rows[1], state),
        ToolsSubView::Privacy => render_privacy(frame, rows[1], state),
        ToolsSubView::Settings => render_settings(frame, rows[1], state),
        ToolsSubView::Upgrades => render_upgrades(frame, rows[1], state),
        ToolsSubView::Orphans => render_orphans(frame, rows[1], state),
        ToolsSubView::Extensions => render_extensions(frame, rows[1], state),
        ToolsSubView::Permissions => render_permissions(frame, rows[1], state),
        ToolsSubView::Update => crate::views::update::render(frame, rows[1], state),
    }
}

pub(super) fn render_apps_and_remnants(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_remnants_pane(frame, area, state, true);
        } else {
            render_apps_pane(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    render_apps_pane(frame, cols[0], state);
    render_remnants_pane(frame, cols[1], state, false);
}

pub(super) fn format_app_sort_label(sort_by: AppSortBy, lang: Language) -> &'static str {
    match sort_by {
        AppSortBy::Name => tr(lang, "disk.name_label"),
        AppSortBy::Size => tr(lang, "cleaner.size"),
        AppSortBy::InstallDate => tr(lang, "tui.tools.install_date"),
        AppSortBy::Source => tr(lang, "gui.filter.source"),
    }
}

fn format_batch_uninstall_status(status: BatchUninstallStatus, lang: Language) -> &'static str {
    match status {
        BatchUninstallStatus::Pending => tr(lang, "uninstaller.batch_status_pending"),
        BatchUninstallStatus::Running => tr(lang, "uninstaller.batch_status_running"),
        BatchUninstallStatus::Succeeded => tr(lang, "uninstaller.batch_status_succeeded"),
        BatchUninstallStatus::Failed => tr(lang, "uninstaller.batch_status_failed"),
        BatchUninstallStatus::ManualRequired => tr(lang, "uninstaller.batch_status_manual"),
    }
}

pub(super) fn render_apps_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.installed_apps.len();

    let filtered_apps = state.filtered_installed_apps();
    let row_count = filtered_apps.len();
    drop(filtered_apps);

    let sort_lbl = format_app_sort_label(state.apps_sort_by, state.language);
    let sort_dir = if state.apps_sort_desc { "↓" } else { "↑" };
    let search_hint = tr(state.language, "tui.tools.search");

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let mut title_spans = vec![
        Span::styled(
            format!(" {} ({row_count}) ", tr(state.language, "tools.apps")),
            palette.title_style(),
        ),
        Span::styled(
            format!(" [o] {sort_lbl} {sort_dir} [O] "),
            palette.pill_secondary_style(),
        ),
        Span::raw(" "),
        Span::styled(search_hint, palette.muted_style()),
    ];
    if state.install_baseline.is_some() {
        title_spans.push(Span::raw(" "));
        title_spans.push(Span::styled(
            format!(" [D] {} ", tr(state.language, "install_trace.diff_after")),
            palette.pill_accent_style(),
        ));
    }
    title_spans.push(Span::raw(" "));
    let apps_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(title_spans));
    let inner = apps_block.inner(area);
    frame.render_widget(apps_block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut content_area = inner;
    if searching && content_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(content_area);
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
        content_area = chunks[1];
    }

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_apps_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "tools.apps_empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            content_area,
        );
        return;
    }

    let (table_area, window_area_opt) = if content_area.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(1)])
            .split(content_area);
        (chunks[0], Some(chunks[1]))
    } else {
        (content_area, None)
    };

    state.list_body_area = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.tools_selected.min(row_count - 1);
    let installed_hdr = tr(state.language, "gui.apps.col_installed");
    let show_version_col = table_area.width >= 66;
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_apps_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let filtered_apps = state.filtered_installed_apps();
    let rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| filtered_apps.get(i))
        .map(|app| {
            let installed_str = app
                .installed_at
                .map(|dt| format_date(state.language, dt))
                .unwrap_or_else(|| "—".to_string());
            let size_str = app
                .estimated_size_bytes
                .map(|b| format_bytes_for(state.language, b))
                .unwrap_or_else(|| "—".to_string());
            if show_version_col {
                Row::new(vec![
                    Cell::from(app.name.clone()),
                    Cell::from(app.version.clone().unwrap_or_else(|| "—".to_string())),
                    Cell::from(format_app_source_label(app.source)),
                    Cell::from(installed_str),
                    Cell::from(size_str),
                ])
            } else {
                Row::new(vec![
                    Cell::from(app.name.clone()),
                    Cell::from(format_app_source_label(app.source)),
                    Cell::from(installed_str),
                    Cell::from(size_str),
                ])
            }
        })
        .collect();
    let materialized_count = rows.len();
    drop(filtered_apps);

    let table = if show_version_col {
        Table::new(
            rows,
            [
                Constraint::Min(14),
                Constraint::Length(9),
                Constraint::Length(10),
                Constraint::Length(10),
                Constraint::Length(10),
            ],
        )
        .header(
            Row::new(vec![
                tr(state.language, "tools.col_app"),
                tr(state.language, "tools.col_version"),
                tr(state.language, "tools.col_source"),
                installed_hdr,
                tr(state.language, "cleaner.size"),
            ])
            .style(palette.title_style()),
        )
    } else {
        Table::new(
            rows,
            [
                Constraint::Min(14),
                Constraint::Length(9),
                Constraint::Length(10),
                Constraint::Length(10),
            ],
        )
        .header(
            Row::new(vec![
                tr(state.language, "tools.col_app"),
                tr(state.language, "tools.col_source"),
                installed_hdr,
                tr(state.language, "cleaner.size"),
            ])
            .style(palette.title_style()),
        )
    }
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.tools_apps_table_state,
    );

    if let Some(window_area) = window_area_opt {
        let body_h = (table_area.height.saturating_sub(1) as usize).max(1);
        let offset = state
            .tools_apps_table_state
            .offset()
            .min(row_count.saturating_sub(1));
        let first_row = offset + 1;
        let last_row = (offset + body_h).min(row_count);
        let window_text = tr_fmt(
            state.language,
            "tui.tools.rows_of",
            &[
                ("first_row", &first_row.to_string()),
                ("last_row", &last_row.to_string()),
                ("row_count", &row_count.to_string()),
                ("search_hint", search_hint),
            ],
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(window_text, palette.muted_style()))),
            window_area,
        );
    }
}

pub(super) fn render_remnants_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let selected_app = state.selected_installed_app().cloned();
    let (matched, others) = state.correlate_app_remnants(selected_app.as_ref());

    let matched_bytes: u64 = matched
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
    let other_bytes: u64 = others
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));

    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let rem_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({} · {}) ",
                tr(state.language, "tools.remnants_title"),
                state.app_remnants.len(),
                format_bytes_for(state.language, matched_bytes.saturating_add(other_bytes))
            ),
            palette.title_style(),
        )));
    let inner = rem_block.inner(area);
    frame.render_widget(rem_block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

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

    if let Some(app) = &selected_app {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} ", app.name),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "({} · {})",
                    app.identifier,
                    format_app_source_label(app.source)
                ),
                palette.muted_style(),
            ),
        ]));
        if let Some(install_path) = &app.install_path {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "tools.install_path")),
                    palette.muted_style(),
                ),
                Span::raw(install_path.display().to_string()),
            ]));
        }
        let app_size_str = app
            .estimated_size_bytes
            .map(|b| format_bytes_for(state.language, b))
            .unwrap_or_else(|| "—".to_string());
        let remnants_size_str = format_bytes_for(state.language, matched_bytes);
        let total_footprint_str = format_bytes_for(
            state.language,
            app.estimated_size_bytes
                .unwrap_or(0)
                .saturating_add(matched_bytes),
        );
        let installed_date_str = app
            .installed_at
            .map(|dt| format_date(state.language, dt))
            .unwrap_or_else(|| "—".to_string());
        let (lbl_app_sz, lbl_rem_sz, lbl_total_fp, lbl_inst_dt) = (
            tr(state.language, "tui.tools.app_size"),
            tr(state.language, "tui.tools.remnants_size"),
            tr(state.language, "tui.tools.total_footprint"),
            tr(state.language, "tui.tools.installed_date"),
        );
        lines.push(Line::from(vec![
            Span::styled(format!("{lbl_app_sz}: "), palette.muted_style()),
            Span::styled(
                app_size_str,
                Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  │  ", palette.subtle_border_style()),
            Span::styled(format!("{lbl_rem_sz}: "), palette.muted_style()),
            Span::styled(
                remnants_size_str,
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled(format!("{lbl_total_fp}: "), palette.muted_style()),
            Span::styled(
                total_footprint_str,
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  │  ", palette.subtle_border_style()),
            Span::styled(format!("{lbl_inst_dt}: "), palette.muted_style()),
            Span::raw(installed_date_str),
        ]));
        lines.push(Line::from(""));

        if let Some(warning) =
            official_uninstaller_warning(&app.name, Some(app.identifier.as_str()))
        {
            let g = glyphs(state.icon_set);
            lines.push(Line::from(Span::styled(
                format!(
                    " {} {} ",
                    g.warn,
                    tr(state.language, "tools.official_uninstaller_title")
                ),
                palette.pill_warning_style(),
            )));
            lines.push(Line::from(Span::styled(
                warning.to_string(),
                Style::default().fg(palette.warning),
            )));
            lines.push(Line::from(""));
        }

        lines.push(Line::from(vec![Span::styled(
            format!(
                "{} ({} · {})",
                tr(state.language, "tools.remnants_for_app"),
                matched.len(),
                format_bytes_for(state.language, matched_bytes)
            ),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )]));
        if matched.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(state.language, "tools.no_matching_remnants"),
                palette.muted_style(),
            )));
        } else {
            for r in &matched {
                let kind_lbl = format_remnant_kind_label(r.kind, state.language);
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("[{kind_lbl}] "),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{} ", format_bytes_for(state.language, r.size_bytes)),
                        Style::default().fg(palette.info),
                    ),
                    Span::raw(r.path.display().to_string()),
                ]));
            }
            lines.push(Line::from(Span::styled(
                tr(state.language, "tools.remnants_enter_hint"),
                Style::default().fg(palette.success),
            )));
        }
        lines.push(Line::from(Span::styled(
            format!(
                "[f] {} · [x] {} · [u]",
                tr(state.language, "apps.factory_reset"),
                tr(state.language, "apps.forced_uninstall"),
            ),
            Style::default().fg(palette.info),
        )));
        lines.push(Line::from(""));
    }

    // F12 Install Trace Snapshots section
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({})",
            tr(state.language, "install_trace.title"),
            state.install_traces.len()
        ),
        palette.title_style(),
    )));
    lines.push(Line::from(Span::styled(
        format!(
            "[b] {} · [D] {} · [K] · [X]",
            tr(state.language, "install_trace.capture_before"),
            tr(state.language, "install_trace.diff_after"),
        ),
        Style::default().fg(palette.info),
    )));
    if let Some(baseline) = &state.install_baseline {
        lines.push(Line::from(vec![
            Span::styled("  ● ", Style::default().fg(palette.success)),
            Span::styled(
                format!(
                    "{}: {} ({} entries)",
                    tr(state.language, "install_trace.capture_before"),
                    baseline.label,
                    baseline.entries.len()
                ),
                Style::default().fg(palette.success),
            ),
        ]));
    }
    if let Some(diff) = &state.last_install_diff {
        lines.push(Line::from(vec![
            Span::styled("  • ", Style::default().fg(palette.accent)),
            Span::styled(
                format!(
                    "{} — {} (+{} / ~{}, {})",
                    tr(state.language, "install_trace.clean_traced"),
                    diff.app_name,
                    diff.added_paths.len(),
                    diff.modified_paths.len(),
                    format_bytes_for(state.language, diff.total_added_bytes)
                ),
                Style::default().fg(palette.warning),
            ),
        ]));
    }
    lines.push(Line::from(Span::styled(
        format!("{}:", tr(state.language, "install_trace.saved_traces")),
        palette.muted_style(),
    )));
    if state.install_traces.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(state.language, "install_trace.empty"),
            palette.muted_style(),
        )));
    } else {
        for (idx, trace) in state.install_traces.iter().take(5).enumerate() {
            let marker = if idx == state.install_trace_selected {
                "▶ "
            } else {
                "  • "
            };
            lines.push(Line::from(vec![
                Span::styled(marker, Style::default().fg(palette.accent)),
                Span::styled(
                    format!("{} ", trace.app_name),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "(+{} paths · {} · {})",
                        trace.added_paths.len(),
                        format_bytes_for(state.language, trace.total_added_bytes),
                        format_date(state.language, trace.created_at)
                    ),
                    palette.muted_style(),
                ),
            ]));
        }
    }
    lines.push(Line::from(""));

    if let Some((app_id, refs, _warn)) = &state.last_uninstall_refs
        && !refs.is_empty()
    {
        let matches_selected = selected_app.as_ref().is_some_and(|app| {
            app.identifier.eq_ignore_ascii_case(app_id) || app.name.eq_ignore_ascii_case(app_id)
        });
        let header = if matches_selected {
            format!(
                "{} ({})",
                tr(state.language, "tools.config_refs_title"),
                refs.len()
            )
        } else {
            format!(
                "{} — {} ({})",
                tr(state.language, "tools.config_refs_title"),
                app_id,
                refs.len()
            )
        };
        lines.push(Line::from(Span::styled(
            header,
            Style::default()
                .fg(palette.info)
                .add_modifier(Modifier::BOLD),
        )));
        for cref in refs {
            lines.push(Line::from(vec![
                Span::styled("  • ", palette.muted_style()),
                Span::styled(
                    format!("{}:{}", cref.file.display(), cref.line),
                    Style::default().fg(palette.fg),
                ),
                Span::styled(
                    format!("  [{}]", cref.matched_token),
                    Style::default().fg(palette.accent),
                ),
            ]));
        }
        lines.push(Line::from(""));
    }

    if !state.orphaned_app_data.is_empty() {
        let orphan_bytes: u64 = state
            .orphaned_app_data
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
        lines.push(Line::from(Span::styled(
            format!(
                "{} ({} · {})",
                tr(state.language, "tools.orphaned_title"),
                state.orphaned_app_data.len(),
                format_bytes_for(state.language, orphan_bytes)
            ),
            palette.title_style(),
        )));
        for entry in state.orphaned_app_data.iter().take(4) {
            let (conf_lbl, conf_style) = match entry.confidence {
                RemnantConfidence::Definite => (
                    tr(state.language, "uninstaller.bcu_definite"),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
                RemnantConfidence::High => (
                    tr(state.language, "tools.confidence_high"),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                ),
                RemnantConfidence::Medium => (
                    tr(state.language, "tools.confidence_med"),
                    Style::default().fg(palette.warning),
                ),
                RemnantConfidence::Low => (
                    tr(state.language, "tools.confidence_low"),
                    palette.muted_style(),
                ),
            };
            let kind_lbl = format_remnant_kind_label(entry.kind, state.language);
            lines.push(Line::from(vec![
                Span::styled(format!("[{conf_lbl}] "), conf_style),
                Span::styled(format!("[{kind_lbl}] "), palette.muted_style()),
                Span::styled(
                    format!("{} ", entry.app_guess),
                    Style::default().fg(palette.fg),
                ),
                Span::styled(
                    format!(
                        "({}) — {}",
                        format_bytes_for(state.language, entry.size_bytes),
                        entry.path.display()
                    ),
                    palette.muted_style(),
                ),
            ]));
        }
        if state.orphaned_app_data.len() > 4 {
            lines.push(Line::from(Span::styled(
                format!(
                    "  +{} {}",
                    state.orphaned_app_data.len() - 4,
                    tr(state.language, "tools.more_suffix")
                ),
                palette.muted_style(),
            )));
        }
        lines.push(Line::from(""));
    }

    // v0.13.0 Uninstaller 2.0: 4-tier counts, Batch Queue, Hunter Mode, App Sleep & Explainer
    let (mut c_def, mut c_high, mut c_med, mut c_low) = (0usize, 0usize, 0usize, 0usize);
    for r in &state.orphaned_app_data {
        match r.confidence {
            RemnantConfidence::Definite => c_def += 1,
            RemnantConfidence::High => c_high += 1,
            RemnantConfidence::Medium => c_med += 1,
            RemnantConfidence::Low => c_low += 1,
        }
    }
    if !state.orphaned_app_data.is_empty() {
        lines.push(Line::from(Span::styled(
            crate::i18n::tr_fmt(
                state.language,
                "uninstaller.bcu_counts",
                &[
                    ("definite", &c_def.to_string()),
                    ("high", &c_high.to_string()),
                    ("medium", &c_med.to_string()),
                    ("low", &c_low.to_string()),
                ],
            ),
            Style::default().fg(palette.accent),
        )));
    }
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({})  ·  [a] {}  ·  [Q] {}  ·  [C] {}",
            tr(state.language, "uninstaller.batch_title"),
            state.batch_uninstall_queue.len(),
            tr(state.language, "uninstaller.batch_add_btn"),
            tr(state.language, "uninstaller.batch_run_btn"),
            tr(state.language, "uninstaller.batch_clear_btn"),
        ),
        Style::default().fg(palette.info),
    )));
    if let Some(batch) = &state.last_batch_uninstall {
        for item in batch.results.iter().take(4) {
            lines.push(Line::from(format!(
                "  {} [{}] — {}",
                item.app_name,
                format_batch_uninstall_status(item.status, state.language),
                item.message
            )));
        }
    }
    lines.push(Line::from(format!(
        "[H] {}  ·  [z] {}  ·  [Z] {}  ·  [N] {}",
        tr(state.language, "uninstaller.hunter_btn"),
        tr(state.language, "sleep.sleep_btn"),
        tr(state.language, "sleep.wake_btn"),
        tr(state.language, "explainer.explain_btn"),
    )));
    if let Some(picked) = &state.last_picked_window {
        lines.push(Line::from(Span::styled(
            crate::i18n::tr_fmt(
                state.language,
                "uninstaller.hunter_result",
                &[
                    ("name", &picked.process_name),
                    ("pid", &picked.pid.to_string()),
                ],
            ),
            Style::default().fg(palette.success),
        )));
    }
    if let Some(exp) = &state.last_explanation {
        lines.push(Line::from(format!(
            "{}: {} — {}",
            tr(state.language, "explainer.title"),
            exp.title,
            exp.summary
        )));
    }
    lines.push(Line::from(""));

    if let Some(report) = &state.outdated_report {
        let count = report.packages.len();
        let unit = if count == 1 {
            tr(state.language, "tools.outdated_update_sg")
        } else {
            tr(state.language, "tools.outdated_update_pl")
        };
        lines.push(Line::from(Span::styled(
            format!(
                "{} ({} {unit})",
                tr(state.language, "tools.outdated_title"),
                count
            ),
            palette.title_style(),
        )));
        if count == 0 {
            let mgrs = if report.checked_managers.is_empty() {
                "—".to_string()
            } else {
                report.checked_managers.join(", ")
            };
            lines.push(Line::from(Span::styled(
                format!("{} ({mgrs})", tr(state.language, "tools.outdated_none")),
                Style::default().fg(palette.success),
            )));
        } else {
            for pkg in report.packages.iter().take(4) {
                let ver_text = if pkg.current_version.trim().is_empty() {
                    format!("-> {}", pkg.latest_version)
                } else {
                    format!("{} -> {}", pkg.current_version, pkg.latest_version)
                };
                let mut pkg_spans = vec![
                    Span::styled("  • ", palette.muted_style()),
                    Span::styled(
                        format!("[{}] ", pkg.manager),
                        Style::default().fg(palette.accent),
                    ),
                    Span::styled(
                        format!("{}: ", pkg.name),
                        Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(ver_text, Style::default().fg(palette.info)),
                ];
                if let Some((badge, color)) =
                    semver_diff_badge(&pkg.current_version, &pkg.latest_version, &palette)
                {
                    pkg_spans.push(Span::raw(" "));
                    pkg_spans.push(Span::styled(
                        format!("[{badge}]"),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ));
                }
                lines.push(Line::from(pkg_spans));
            }
            if count > 4 {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  +{} {} · {}",
                        count - 4,
                        tr(state.language, "tools.more_suffix"),
                        tr(state.language, "upgrade.title")
                    ),
                    palette.muted_style(),
                )));
            }
            if !report.checked_managers.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  {}: {}",
                        tr(state.language, "tools.outdated_checked"),
                        report.checked_managers.join(", ")
                    ),
                    palette.muted_style(),
                )));
            }
        }
        lines.push(Line::from(""));
    }

    if state.sentinel_status.is_some() || !state.sentinel_events.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(state.language, "tools.sentinel_title"),
            palette.title_style(),
        )));
        lines.push(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "tools.sentinel_readonly")),
            palette.pill_secondary_style(),
        )));
        if let Some(status) = &state.sentinel_status {
            let (status_lbl, status_style) = if status.service_installed {
                (
                    tr(state.language, "tools.sentinel_installed"),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                (
                    tr(state.language, "tools.sentinel_off"),
                    palette.muted_style(),
                )
            };
            lines.push(Line::from(vec![
                Span::styled(format!("[{status_lbl}] "), status_style),
                Span::styled(status.backend.clone(), Style::default().fg(palette.accent)),
            ]));
            lines.push(Line::from(Span::styled(
                format!(
                    "{} {}",
                    status.watch_paths.len(),
                    tr(state.language, "tools.sentinel_watched")
                ),
                palette.muted_style(),
            )));
        }
        if state.sentinel_events.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(state.language, "tools.sentinel_events_empty"),
                palette.muted_style(),
            )));
        } else {
            let unit = tr(state.language, "tools.sentinel_remnants_unit");
            for ev in state.sentinel_events.iter().take(4) {
                lines.push(Line::from(vec![
                    Span::styled("  • ", palette.muted_style()),
                    Span::styled(
                        format!("{} ", ev.app_name),
                        Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "— {} {unit} ({})",
                            ev.remnant_count,
                            format_bytes_for(state.language, ev.remnant_bytes)
                        ),
                        Style::default().fg(palette.warning),
                    ),
                ]));
            }
            if state.sentinel_events.len() > 4 {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  +{} {}",
                        state.sentinel_events.len() - 4,
                        tr(state.language, "tools.more_suffix")
                    ),
                    palette.muted_style(),
                )));
            }
        }
        lines.push(Line::from(Span::styled(
            tr(state.language, "tools.sentinel_toggle_hint"),
            Style::default().fg(palette.info),
        )));
        lines.push(Line::from(""));
    }

    if !state.browser_extensions.is_empty() {
        lines.push(Line::from(Span::styled(
            format!(
                "{} ({})",
                tr(state.language, "privacy.extensions"),
                state.browser_extensions.len()
            ),
            palette.title_style(),
        )));
        for ext in state.browser_extensions.iter().take(6) {
            let state_tag = match ext.enabled {
                Some(true) => tr(state.language, "tools.on"),
                Some(false) => tr(state.language, "tools.off"),
                None => "—",
            };
            lines.push(Line::from(vec![
                Span::styled("  • ", palette.muted_style()),
                Span::styled(
                    format!("[{}] ", ext.browser),
                    Style::default().fg(palette.accent),
                ),
                Span::styled(
                    format!("{} ", ext.name),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "v{} · {} · {state_tag}",
                        ext.version,
                        format_bytes_for(state.language, ext.size_bytes)
                    ),
                    palette.muted_style(),
                ),
            ]));
            if !ext.risk_flags.is_empty() {
                lines.push(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(
                        format!(
                            "[{}] ({})",
                            tr(state.language, "privacy.extension_high_risk"),
                            ext.risk_flags.join(", ")
                        ),
                        Style::default()
                            .fg(palette.danger)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
            }
        }
        if state.browser_extensions.len() > 6 {
            lines.push(Line::from(Span::styled(
                format!(
                    "  +{} {}",
                    state.browser_extensions.len() - 6,
                    tr(state.language, "tools.more_suffix")
                ),
                palette.muted_style(),
            )));
        }
        lines.push(Line::from(""));
    }

    if !state.browser_domains.is_empty() {
        lines.push(Line::from(Span::styled(
            format!(
                "{} ({})",
                tr(state.language, "privacy.domains"),
                state.browser_domains.len()
            ),
            palette.title_style(),
        )));
        for entry in state.browser_domains.iter().take(5) {
            lines.push(Line::from(vec![
                Span::styled("  • ", palette.muted_style()),
                Span::styled(
                    format!("{} ", entry.domain),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "{} ({})",
                        format_bytes_for(state.language, entry.total_bytes),
                        tr_plural_fmt(
                            state.language,
                            "tui_p.count_cookies",
                            usize::try_from(entry.cookie_count).unwrap_or(usize::MAX),
                            &[],
                        )
                    ),
                    Style::default().fg(palette.info),
                ),
            ]));
            if entry.is_allowlisted {
                lines.push(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(
                        format!("[{}]", tr(state.language, "privacy.allowlist")),
                        Style::default()
                            .fg(palette.success)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
            } else if entry.is_suggested_login {
                lines.push(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(
                        format!("[{}]", tr(state.language, "privacy.suggest_logins")),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]));
            }
        }
        if state.browser_domains.len() > 5 {
            lines.push(Line::from(Span::styled(
                format!(
                    "  +{} {}",
                    state.browser_domains.len() - 5,
                    tr(state.language, "tools.more_suffix")
                ),
                palette.muted_style(),
            )));
        }
        lines.push(Line::from(""));
    }

    if !others.is_empty() {
        lines.push(Line::from(Span::styled(
            format!(
                "{} ({} · {})",
                tr(state.language, "tools.other_remnants"),
                others.len(),
                format_bytes_for(state.language, other_bytes)
            ),
            palette.title_style(),
        )));
        for r in &others {
            let kind_lbl = format_remnant_kind_label(r.kind, state.language);
            lines.push(Line::from(vec![
                Span::styled(
                    format!("[{kind_lbl}] "),
                    Style::default().fg(palette.warning),
                ),
                Span::styled(format!("{} ", r.app_name), Style::default().fg(palette.fg)),
                Span::styled(
                    format!(
                        "({}) — {}",
                        format_bytes_for(state.language, r.size_bytes),
                        r.path.display()
                    ),
                    palette.muted_style(),
                ),
            ]));
        }
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_startup(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.startup_entries.len();

    let filtered = state.filtered_startup_entries();
    let row_count = filtered.len();
    drop(filtered);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ({row_count}) ", tr(state.language, "tools.startup")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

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
        state.tools_startup_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "tools.startup_empty"))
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
    let selected_idx = state.tools_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_startup_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let filtered = state.filtered_startup_entries();
    let rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| filtered.get(i))
        .map(|entry| {
            let status = if entry.enabled {
                Span::styled(
                    format!("{} {}", g.ok, tr(state.language, "tui.agents.on")),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    format!("{} {}", g.unchecked, tr(state.language, "tui.agents.off")),
                    palette.muted_style(),
                )
            };
            Row::new(vec![
                Cell::from(Line::from(status)),
                Cell::from(format_startup_backend_label(entry.backend, state.language)),
                Cell::from(entry.name.clone()),
                Cell::from(entry.command.clone()),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(filtered);

    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(18),
            Constraint::Percentage(26),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "tools.col_state"),
            tr(state.language, "tools.col_backend"),
            tr(state.language, "tools.col_service"),
            tr(state.language, "tools.col_command"),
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
        Some(selected_idx),
        &mut state.tools_startup_table_state,
    );
}
