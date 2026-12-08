use broomie_core::analyzer::{
    PermissionCategory, PersistenceCategory, PersistenceScope, RemnantConfidence,
    SecretFindingKind, SecretSeverity, UpgradeDecision, official_uninstaller_warning,
};
use broomie_core::cleaners::privacy::MetadataFormat;
use broomie_core::daemon::BackgroundJobState;
use broomie_core::platform::{OsKind, PrivilegeLevel, TrustStatus};
use broomie_core::{
    AutoStartMode, BackendMode, Language, MacosSigningKind, OptimizationAction,
    OptimizationSeverity, parse_semver_triple,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, ListItem, Paragraph, Row, Table, Wrap};

use crate::action::Action;
use crate::app::permissions::{PermissionRequirement, PermissionStatus};
use crate::app::{
    APPS_UPGRADES_SUBVIEWS, AppSortBy, AppState, FocusPane, OrphanConfidenceFilter,
    SYSTEM_SETTINGS_SUBVIEWS, SettingsGroup, SettingsRow, TabId, ToolsSubView,
    UpgradeManagerFilter, clamp_index,
};
use crate::components::widgets::{
    FilterPillSpec, SortBarSpec, compute_viewport_window, display_width, format_app_source_label,
    format_autostart_backend_label, format_autostart_mode_label, format_bytes,
    format_default_autostart_backend_label, format_optimization_category_label,
    format_optimization_risk_label, format_optimization_severity_tag, format_profile_label,
    format_remnant_kind_label, format_startup_backend_label, glyphs, icon_set_name,
    render_filter_and_sort_strip, render_inline_search_bar, render_scrollable_paragraph,
    render_subview_strip, render_windowed_list, render_windowed_table, truncate_display,
};
use crate::i18n::{language_name, tr, tr_fmt, tr_pick};
use crate::theme::theme_name;

fn tools_subview_label(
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
        ToolsSubView::Persistence => {
            tr_pick(state.language, "Persistence", "Tiến trình nền").to_string()
        }
        ToolsSubView::Secrets => tr_pick(state.language, "Secrets", "Bí mật").to_string(),
        ToolsSubView::Privacy => tr_pick(state.language, "Privacy", "Riêng tư").to_string(),
        ToolsSubView::Settings => tr(state.language, "tools.sub_settings").to_string(),
        ToolsSubView::Upgrades => upgrades_lbl.to_string(),
        ToolsSubView::Orphans => tr_pick(state.language, "Orphans", "Mồ côi").to_string(),
        ToolsSubView::Extensions => {
            if wide {
                tr_pick(state.language, "Extensions", "Tiện ích").to_string()
            } else {
                tr_pick(state.language, "Ext", "Tiện ích").to_string()
            }
        }
        ToolsSubView::Permissions => {
            if wide {
                tr_pick(state.language, "Permissions", "Quyền hạn").to_string()
            } else {
                tr_pick(state.language, "Perms", "Quyền").to_string()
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
        tr_pick(state.language, "Upgrades", "Nâng cấp")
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
                tr_pick(state.language, " [D] DRY-RUN ", " [D] CHẠY THỬ "),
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
                tr_pick(
                    state.language,
                    &format!(" {missing} needs action "),
                    &format!(" {missing} cần cấp "),
                )
                .to_string(),
                palette.pill_warning_style(),
            ))
        } else {
            Some(Span::styled(
                tr_pick(state.language, " Permissions OK ", " Quyền ổn định "),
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

fn render_apps_and_remnants(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

fn format_app_sort_label(sort_by: AppSortBy, lang: Language) -> &'static str {
    match sort_by {
        AppSortBy::Name => tr_pick(lang, "Name", "Tên"),
        AppSortBy::Size => tr_pick(lang, "Size", "Kích thước"),
        AppSortBy::InstallDate => tr_pick(lang, "Install Date", "Ngày cài"),
        AppSortBy::Source => tr_pick(lang, "Source", "Nguồn"),
    }
}

fn render_apps_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.installed_apps.len();

    let filtered_apps = state.filtered_installed_apps();
    let row_count = filtered_apps.len();
    drop(filtered_apps);

    let sort_lbl = format_app_sort_label(state.apps_sort_by, state.language);
    let sort_dir = if state.apps_sort_desc { "↓" } else { "↑" };
    let search_hint = tr_pick(state.language, "[/] Search", "[/] Tìm");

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
    let installed_hdr = tr_pick(state.language, "Installed", "Ngày cài");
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
                .map(|dt| dt.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "—".to_string());
            let size_str = app
                .estimated_size_bytes
                .map(format_bytes)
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
        let window_text = tr_pick(
            state.language,
            &format!(" Rows {first_row}–{last_row} of {row_count}  ·  {search_hint}"),
            &format!(" Hàng {first_row}–{last_row} / {row_count}  ·  {search_hint}"),
        )
        .to_string();
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(window_text, palette.muted_style()))),
            window_area,
        );
    }
}

fn render_remnants_pane(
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
                format_bytes(matched_bytes.saturating_add(other_bytes))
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
            .map(format_bytes)
            .unwrap_or_else(|| "—".to_string());
        let remnants_size_str = format_bytes(matched_bytes);
        let total_footprint_str = format_bytes(
            app.estimated_size_bytes
                .unwrap_or(0)
                .saturating_add(matched_bytes),
        );
        let installed_date_str = app
            .installed_at
            .map(|dt| dt.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "—".to_string());
        let (lbl_app_sz, lbl_rem_sz, lbl_total_fp, lbl_inst_dt) = (
            tr_pick(state.language, "App Size", "Kích thước ứng dụng"),
            tr_pick(state.language, "Remnants Size", "Dữ liệu thừa"),
            tr_pick(state.language, "Total Footprint", "Tổng dung lượng"),
            tr_pick(state.language, "Installed Date", "Ngày cài đặt"),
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
                format_bytes(matched_bytes)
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
                        format!("{} ", format_bytes(r.size_bytes)),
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
                    format_bytes(diff.total_added_bytes)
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
                        format_bytes(trace.total_added_bytes),
                        trace.created_at.format("%Y-%m-%d")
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
                format_bytes(orphan_bytes)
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
                        format_bytes(entry.size_bytes),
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
                "  {} [{:?}] — {}",
                item.app_name, item.status, item.message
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
                            format_bytes(ev.remnant_bytes)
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
                        format_bytes(ext.size_bytes)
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
                        "{} ({} cookies)",
                        format_bytes(entry.total_bytes),
                        entry.cookie_count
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
                format_bytes(other_bytes)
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
                    format!("({}) — {}", format_bytes(r.size_bytes), r.path.display()),
                    palette.muted_style(),
                ),
            ]));
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_startup(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
                    format!("{} ON", g.ok),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(format!("{} OFF", g.unchecked), palette.muted_style())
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

fn render_settings(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let title = if state.config_dirty {
        format!(
            " {} · {} ",
            tr(state.language, "tools.settings"),
            tr(state.language, "tools.unsaved_short")
        )
    } else {
        format!(" {} ", tr(state.language, "tools.settings"))
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let list_area = if state.config_dirty && inner.height >= 3 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        frame.render_widget(
            Paragraph::new(Line::from(vec![Span::styled(
                format!(" {} ", tr(state.language, "tools.unsaved_badge")),
                palette.pill_warning_style(),
            )])),
            chunks[0],
        );
        chunks[1]
    } else {
        inner
    };

    let visible_rows = state.visible_settings_rows();
    let visible_count = visible_rows.len();
    let (list_rect, detail_rect) = if list_area.height >= visible_count as u16 + 6 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length((visible_count as u16).max(4)),
                Constraint::Min(6),
            ])
            .split(list_area);
        (chunks[0], Some(chunks[1]))
    } else if list_area.height >= 14 {
        let detail_h = (list_area.height / 3).clamp(5, 8);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(detail_h)])
            .split(list_area);
        (chunks[0], Some(chunks[1]))
    } else {
        (list_area, None)
    };

    state.list_body_area = list_rect;
    let key_w = if list_rect.width < 58 {
        24
    } else if list_rect.width < 90 {
        30
    } else {
        34
    };

    let (as_enabled, as_backend, as_mode, as_location) = match &state.auto_start_status {
        Some(status) => (
            status.enabled,
            format_autostart_backend_label(status.backend),
            format_autostart_mode_label(status.mode, state.language),
            Some(status.location.as_str()),
        ),
        None => (
            state.config.start_with_system,
            format_default_autostart_backend_label(&state.profile.os),
            format_autostart_mode_label(AutoStartMode::Daemon, state.language),
            None,
        ),
    };
    let (as_badge_lbl, as_badge_style) = if as_enabled {
        (
            tr(state.language, "tools.autostart_enabled"),
            palette.pill_success_style(),
        )
    } else {
        (
            tr(state.language, "tools.autostart_disabled"),
            palette.pill_secondary_style(),
        )
    };

    let selected_idx = state.settings_selected.min(visible_count.saturating_sub(1));
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_settings_list_state.offset(),
        list_rect.height as usize,
        visible_count,
    );
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| visible_rows.get(i))
        .map(|row| match row {
            SettingsRow::GroupHeader(group) => {
                let expanded = state.settings_expanded_groups[group.index()];
                let arrow = if expanded { "▾" } else { "▸" };
                let mode = state.ui_mode();
                let count = group
                    .setting_ids()
                    .iter()
                    .filter(|&&id| SettingsGroup::is_setting_visible_in(id, mode))
                    .count();
                let header_style = Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD);
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{arrow} "), header_style),
                    Span::styled(tr(state.language, group.i18n_key()), header_style),
                    Span::styled(format!("  ({count})"), palette.muted_style()),
                ]))
            }
            SettingsRow::Item(id) => render_setting_item_by_id(
                state,
                *id,
                key_w,
                &palette,
                as_badge_lbl,
                as_badge_style,
                as_mode,
                as_backend,
                as_location,
            ),
        })
        .collect();

    render_windowed_list(
        frame,
        list_rect,
        items,
        start,
        Some(selected_idx),
        &mut state.tools_settings_list_state,
        palette.highlight_style(),
        "▶ ",
    );

    if let Some(detail_area) = detail_rect {
        let sep = "─".repeat(detail_area.width as usize);
        let mut detail_lines = vec![
            Line::from(Span::styled(sep, palette.subtle_border_style())),
            Line::from(vec![
                Span::styled(
                    format!("{} ", tr(state.language, "tools.start_with_system")),
                    palette.title_style(),
                ),
                Span::styled(format!(" {as_badge_lbl} "), as_badge_style),
                Span::styled(
                    format!("  {as_backend} · {as_mode}"),
                    Style::default().fg(palette.info),
                ),
            ]),
        ];
        if let Some(loc) = as_location {
            detail_lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "tools.autostart_location_label")),
                    palette.muted_style(),
                ),
                Span::styled(loc.to_string(), Style::default().fg(palette.fg)),
            ]));
        } else {
            detail_lines.push(Line::from(Span::styled(
                tr(state.language, "tools.autostart_checking"),
                palette.muted_style(),
            )));
        }
        let runtime_line = match &state.runtime_info.mode {
            BackendMode::Daemon {
                pid,
                active_jobs,
                socket_path,
                ..
            } => {
                let mut spans = vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "tools.runtime_label")),
                        palette.muted_style(),
                    ),
                    Span::styled(format!(" Daemon #{pid} "), palette.pill_success_style()),
                ];
                if *active_jobs > 0 {
                    spans.push(Span::styled(
                        format!(" • {active_jobs} {}", tr(state.language, "hud.jobs")),
                        Style::default().fg(palette.info),
                    ));
                }
                spans.push(Span::styled(
                    format!(" · {socket_path}"),
                    Style::default().fg(palette.fg),
                ));
                Line::from(spans)
            }
            BackendMode::Standalone => Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "tools.runtime_label")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!(" {} ", tr(state.language, "hud.mode_standalone")),
                    palette.elevated_surface_style(),
                ),
            ]),
        };
        detail_lines.push(runtime_line);

        // F22b CleanerML & Community Rule Pack linter summary
        detail_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "rules.community_packs")),
                palette.muted_style(),
            ),
            Span::raw(state.paths.broomie_user_rules_dir().display().to_string()),
        ]));
        if let Some((path, rule_id, warnings, dry_run)) = &state.last_community_rule_install {
            let dry_tag = if *dry_run { " [dry-run]" } else { "" };
            detail_lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "rules.community_packs")),
                    Style::default().fg(palette.success),
                ),
                Span::raw(format!(
                    "{rule_id}{dry_tag} -> {} ({} warn)",
                    path.display(),
                    warnings.len()
                )),
            ]));
        }
        if let Some(ml) = &state.last_cleanerml_import {
            detail_lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "rules.import_cleanerml")),
                    Style::default().fg(palette.info),
                ),
                Span::raw(format!(
                    "{} ({} rules, {} warn)",
                    ml.source_label,
                    ml.imported_rules.len(),
                    ml.warnings.len()
                )),
            ]));
            if !ml.rejected_entries.is_empty() {
                detail_lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            " {} ({}) ",
                            tr(state.language, "rules.linter_rejected"),
                            ml.rejected_entries.len()
                        ),
                        palette.pill_warning_style(),
                    ),
                    Span::raw(format!(" {}", ml.rejected_entries[0])),
                ]));
            }
        }

        let pref_label = state.elevation_preference_label(state.config.elevation_preference);
        let pref_desc = state.elevation_preference_description(state.config.elevation_preference);
        let elev_insert_idx = if selected_idx + 2 >= visible_count {
            0
        } else {
            detail_lines.len()
        };
        let mut elev_lines = vec![Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "elevation.pref.label")),
                palette.title_style(),
            ),
            Span::styled(format!(" {pref_label} "), palette.pill_accent_style()),
            Span::styled(format!(" · {pref_desc}"), palette.muted_style()),
        ])];
        if state.is_power_mode() && !state.dataset_statuses.is_empty() {
            detail_lines.push(Line::from(Span::styled(
                tr(state.language, "datasets.title"),
                palette.title_style(),
            )));
            for ds in &state.dataset_statuses {
                let status_str = if ds.installed {
                    tr(state.language, "datasets.status_installed")
                } else {
                    tr(state.language, "datasets.status_not_installed")
                };
                let sz = ds
                    .size_bytes
                    .map(|b| format!(" ({})", format_bytes(b)))
                    .unwrap_or_default();
                let p_str = ds
                    .path
                    .as_ref()
                    .map(|p| format!(" · {}", p.display()))
                    .unwrap_or_default();
                detail_lines.push(Line::from(format!(
                    "  • {}: [{status_str}]{sz}{p_str}",
                    ds.name
                )));
            }
        }
        if state.profile.supports_password_elevation() {
            let (sudo_text, sudo_style) = if state.passwordless_elevation_active {
                (
                    tr(state.language, "elevation.badge.sudo_active"),
                    palette.pill_success_style(),
                )
            } else {
                (
                    tr(state.language, "elevation.permissions.pref_status_inactive"),
                    palette.muted_style(),
                )
            };
            elev_lines.push(Line::from(vec![
                Span::styled(format!(" {sudo_text} "), sudo_style),
                Span::styled(
                    format!(" · {}", state.elevation_platform_hint()),
                    palette.muted_style(),
                ),
            ]));
            if state.has_cached_session_elevation_password() {
                elev_lines.push(Line::from(vec![
                    Span::styled(
                        format!(
                            " ✓ {} ",
                            tr(state.language, "elevation.badge.session_cached")
                        ),
                        palette.pill_success_style(),
                    ),
                    Span::styled(
                        format!(
                            " · [K] {}",
                            tr(state.language, "elevation.session.lock_btn")
                        ),
                        Style::default().fg(palette.warning),
                    ),
                ]));
            }
        } else {
            elev_lines.push(Line::from(Span::styled(
                state.elevation_platform_hint(),
                palette.muted_style(),
            )));
        }
        detail_lines.splice(elev_insert_idx..elev_insert_idx, elev_lines);

        if let Some(status) = &state.daemon_status_info {
            let sentinel_lbl = if status.sentinel_embedded {
                "sentinel"
            } else {
                "no-sentinel"
            };
            detail_lines.push(Line::from(Span::styled(
                format!(
                    "Daemon v{} · PID {} · uptime {}s · {} jobs · {sentinel_lbl}",
                    status.binary_version, status.pid, status.uptime_secs, status.active_jobs
                ),
                Style::default().fg(palette.info),
            )));
        }
        let selected_row = visible_rows.get(selected_idx).copied();
        let helper_insert_idx = if matches!(selected_row, Some(SettingsRow::Item(37))) {
            0
        } else {
            detail_lines.len()
        };
        let mut helper_lines = Vec::new();
        let helper_status_badge = match &state.helper_status {
            Some(st) if st.running => tr(state.language, "helper.status_running"),
            Some(st) if st.installed => tr(state.language, "helper.status_installed"),
            Some(_) => tr(state.language, "helper.status_not_installed"),
            None => tr(state.language, "helper.status_not_installed"),
        };
        let ebpf_mode = state
            .helper_status
            .as_ref()
            .map_or("UserSpaceFallback", |st| st.ebpf_mode.as_str());
        helper_lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "helper.title")),
                palette.title_style(),
            ),
            Span::styled(
                format!(" {helper_status_badge} ({ebpf_mode}) "),
                if state.helper_status.as_ref().is_some_and(|s| s.running) {
                    palette.pill_success_style()
                } else {
                    palette.elevated_surface_style()
                },
            ),
        ]));
        if matches!(selected_row, Some(SettingsRow::Item(37))) {
            helper_lines.push(Line::from(Span::styled(
                tr(state.language, "helper.opt_in_desc"),
                palette.muted_style(),
            )));
            helper_lines.push(Line::from(Span::styled(
                format!(
                    "[Enter] {} · [H] {} · [D] {} · [i] {} · [u] {}",
                    tr(state.language, "helper.opt_in_label"),
                    tr(state.language, "helper.refresh_btn"),
                    tr(state.language, "helper.dry_run_btn"),
                    tr(state.language, "helper.install_btn"),
                    tr(state.language, "helper.uninstall_btn"),
                ),
                Style::default().fg(palette.info),
            )));
            helper_lines.push(Line::from(Span::styled(
                tr(state.language, "helper.zero_destructive_guarantee"),
                palette.muted_style(),
            )));
        }
        detail_lines.splice(helper_insert_idx..helper_insert_idx, helper_lines);
        if !state.daemon_background_jobs.is_empty() {
            detail_lines.push(Line::from(Span::styled(
                tr_pick(
                    state.language,
                    "Background Jobs ([x] Cancel selected · [X] Shutdown daemon):",
                    "Tác vụ nền ([x] Hủy tác vụ chọn · [X] Tắt daemon):",
                ),
                palette.title_style(),
            )));
            let sel = clamp_index(
                state.daemon_job_selected,
                state.daemon_background_jobs.len(),
            );
            for (idx, job) in state.daemon_background_jobs.iter().take(4).enumerate() {
                let marker = if idx == sel { "▶ " } else { "  • " };
                let state_lbl = match job.state {
                    BackgroundJobState::Running => "RUNNING",
                    BackgroundJobState::Completed => "OK",
                    BackgroundJobState::Failed => "FAIL",
                    BackgroundJobState::Cancelled => "CANCELLED",
                };
                detail_lines.push(Line::from(vec![
                    Span::styled(marker, Style::default().fg(palette.accent)),
                    Span::styled(
                        format!("[{state_lbl}] "),
                        Style::default().fg(palette.warning),
                    ),
                    Span::raw(format!("{} ({})", job.label, job.job_id)),
                ]));
            }
        }

        frame.render_widget(
            Paragraph::new(detail_lines)
                .wrap(Wrap { trim: false })
                .style(palette.base_style()),
            detail_area,
        );
    }
}

fn render_optimize(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_optimize_inspector(frame, area, state, true);
        } else {
            render_optimize_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    render_optimize_master(frame, cols[0], state);
    render_optimize_inspector(frame, cols[1], state, false);
}

fn render_optimize_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.optimizations_total_count();

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };

    let filtered = state.filtered_optimizations();
    let row_count = filtered.len();
    let inner_w = area.width.saturating_sub(2) as usize;
    let content_w = inner_w.saturating_sub(2);

    let list_items: Vec<ListItem<'_>> = filtered
        .iter()
        .map(|rec| {
            let sev_tag = format_optimization_severity_tag(rec.severity);
            let sev_style = match rec.severity {
                OptimizationSeverity::Critical => Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
                OptimizationSeverity::Warning => Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
                OptimizationSeverity::Info => Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD),
            };
            let cat_lbl = format_optimization_category_label(rec.category, state.language);
            let (pill_text, pill_style) = match &rec.action {
                OptimizationAction::Advisory { .. } => (
                    format!(" {} ", tr(state.language, "tools.pill_advisory")),
                    palette.pill_secondary_style(),
                ),
                OptimizationAction::Command {
                    requires_elevation: Some(_),
                    ..
                } => (
                    format!(" {} ", tr(state.language, "tools.pill_admin")),
                    palette.pill_warning_style(),
                ),
                OptimizationAction::Command {
                    requires_elevation: None,
                    ..
                } => (
                    format!(" {} ", tr(state.language, "tools.pill_auto")),
                    palette.pill_success_style(),
                ),
            };
            let fixed_w = display_width(sev_tag)
                + 1
                + display_width(cat_lbl)
                + 3
                + display_width(&pill_text)
                + 1;
            let title_avail = content_w.saturating_sub(fixed_w).max(8);
            let title_trim = truncate_display(&rec.title, title_avail);
            ListItem::new(Line::from(vec![
                Span::styled(sev_tag, sev_style),
                Span::raw(" "),
                Span::styled(format!("[{cat_lbl}] "), palette.muted_style()),
                Span::styled(title_trim, Style::default().fg(palette.fg)),
                Span::raw(" "),
                Span::styled(pill_text, pill_style),
            ]))
        })
        .collect();
    drop(filtered);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({row_count}) ",
                tr(state.language, "tools.optimize_title")
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let list_area = if searching && inner.height >= 2 {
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
        state.tools_optimize_list_state.select(None);
        let empty_msg = if state.optimizations.is_none() {
            tr(state.language, "tools.optimize_empty")
        } else if total_count == 0 {
            tr(state.language, "tools.optimize_none")
        } else {
            tr(state.language, "tools.optimize_no_selection")
        };
        frame.render_widget(
            Paragraph::new(empty_msg)
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            list_area,
        );
        return;
    }

    state.list_body_area = list_area;
    let selected_idx = state.tools_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_optimize_list_state.offset(),
        list_area.height as usize,
        row_count,
    );
    let windowed_items: Vec<ListItem<'_>> = list_items
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .collect();
    render_windowed_list(
        frame,
        list_area,
        windowed_items,
        start,
        Some(selected_idx),
        &mut state.tools_optimize_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_optimize_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "tools.optimize_inspector")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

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

    let Some(rec) = state.selected_optimization() else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "tools.optimize_no_selection"),
            palette.muted_style(),
        )));
        lines.push(Line::from(""));
        append_optimize_extra_sections(&mut lines, state, &palette);
        let max_scroll =
            render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
        state.inspector_max_scroll = Some(max_scroll);
        return;
    };

    let sev_tag = format_optimization_severity_tag(rec.severity);
    let sev_style = match rec.severity {
        OptimizationSeverity::Critical => Style::default()
            .fg(palette.danger)
            .add_modifier(Modifier::BOLD),
        OptimizationSeverity::Warning => Style::default()
            .fg(palette.warning)
            .add_modifier(Modifier::BOLD),
        OptimizationSeverity::Info => Style::default()
            .fg(palette.info)
            .add_modifier(Modifier::BOLD),
    };
    lines.push(Line::from(vec![
        Span::styled(format!("{sev_tag} "), sev_style),
        Span::styled(
            rec.title.clone(),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    let cat_lbl = format_optimization_category_label(rec.category, state.language);
    let risk_lbl = format_optimization_risk_label(rec.risk, state.language);
    let rev_lbl = if rec.reversible {
        tr(state.language, "opt.yes")
    } else {
        tr(state.language, "opt.no")
    };
    lines.push(Line::from(Span::styled(
        format!(
            "{}: {cat_lbl}  ·  {}: {risk_lbl}  ·  {}: {rev_lbl}",
            tr(state.language, "opt.category"),
            tr(state.language, "opt.risk"),
            tr(state.language, "opt.reversible"),
        ),
        palette.muted_style(),
    )));
    lines.push(Line::from(""));

    // 1. Root Cause
    lines.push(Line::from(Span::styled(
        tr(state.language, "opt.root_cause"),
        Style::default()
            .fg(palette.accent)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::raw(rec.summary.root_cause.clone())));
    lines.push(Line::from(""));

    // 2. Evidence (bulleted list)
    lines.push(Line::from(Span::styled(
        tr(state.language, "opt.evidence"),
        Style::default()
            .fg(palette.info)
            .add_modifier(Modifier::BOLD),
    )));
    for ev in &rec.summary.evidence {
        lines.push(Line::from(vec![
            Span::styled("  • ", Style::default().fg(palette.info)),
            Span::raw(ev.clone()),
        ]));
    }
    lines.push(Line::from(""));

    // 3. Why It Matters
    lines.push(Line::from(Span::styled(
        tr(state.language, "opt.why_it_matters"),
        Style::default()
            .fg(palette.warning)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::raw(rec.summary.why_it_matters.clone())));
    lines.push(Line::from(""));

    // 4. Expected Outcome
    lines.push(Line::from(Span::styled(
        tr(state.language, "opt.expected_outcome"),
        Style::default()
            .fg(palette.success)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::raw(rec.summary.expected_outcome.clone())));

    // 5. Rollback / Safety Note (if present)
    if let Some(rollback) = &rec.summary.rollback_note {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(state.language, "opt.rollback"),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::raw(rollback.clone())));
    }

    // 6. Action (Command preview OR numbered manual steps)
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr(state.language, "opt.action"),
        Style::default()
            .fg(palette.accent)
            .add_modifier(Modifier::BOLD),
    )));
    match &rec.action {
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            let cmd_preview = if let Some(plan) = requires_elevation
                && state.profile.privilege == PrivilegeLevel::User
            {
                plan.display_command()
            } else if args.is_empty() {
                program.clone()
            } else {
                format!("{program} {}", args.join(" "))
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {}: ", tr(state.language, "opt.command")),
                    palette.muted_style(),
                ),
                Span::styled(
                    cmd_preview,
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                tr(state.language, "opt.apply_hint"),
                Style::default().fg(palette.success),
            )));
            lines.push(Line::from(Span::styled(
                tr(state.language, "opt.dry_run_hint"),
                Style::default().fg(palette.info),
            )));
            if rec.id == "opt.storage.btrfs_metadata_balance"
                || rec.id.starts_with("opt.storage.btrfs_metadata_balance:")
            {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "opt.btrfs_metadata_balance.explain"),
                    Style::default().fg(palette.warning),
                )));
            } else if rec.id == "opt.storage.btrfs_health"
                || rec.id.starts_with("opt.storage.btrfs_health:")
            {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "opt.btrfs_health.explain"),
                    Style::default().fg(palette.warning),
                )));
            } else if rec.id == "opt.storage.btrfs_resize_max"
                || rec.id.starts_with("opt.storage.btrfs_resize_max:")
            {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "opt.btrfs_resize_max.explain"),
                    Style::default().fg(palette.info),
                )));
            } else if rec.id == "opt.system.paccache_keep1"
                || rec.id == "opt.system.paccache_uninstalled"
            {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "opt.paccache.explain"),
                    Style::default().fg(palette.info),
                )));
            }
        }
        OptimizationAction::Advisory {
            manual_steps,
            docs_hint,
        } => {
            lines.push(Line::from(Span::styled(
                format!("{}:", tr(state.language, "opt.manual_steps")),
                palette.muted_style(),
            )));
            for (i, step) in manual_steps.iter().enumerate() {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {}. ", i + 1),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(step.clone()),
                ]));
            }
            if let Some(hint) = docs_hint {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {}: ", tr(state.language, "opt.docs_hint")),
                        palette.muted_style(),
                    ),
                    Span::styled(hint.clone(), palette.muted_style()),
                ]));
            }
            lines.push(Line::from(Span::styled(
                tr(state.language, "opt.advisory_note"),
                Style::default().fg(palette.info),
            )));
        }
    }

    lines.push(Line::from(""));
    append_optimize_extra_sections(&mut lines, state, &palette);

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn format_trust_status(status: TrustStatus, lang: Language) -> &'static str {
    match status {
        TrustStatus::VerifiedOs => tr(lang, "persistence.verified_os"),
        TrustStatus::VerifiedThirdParty => tr(lang, "persistence.verified_3p"),
        TrustStatus::Unsigned => tr(lang, "persistence.unsigned"),
        TrustStatus::InvalidSignature => tr(lang, "persistence.invalid_sig"),
        TrustStatus::MissingBinary => tr(lang, "persistence.missing"),
        TrustStatus::Unknown => "Unknown",
    }
}

fn format_persistence_category(cat: PersistenceCategory) -> &'static str {
    match cat {
        PersistenceCategory::LoginItem => "Login Item",
        PersistenceCategory::LaunchAgent => "LaunchAgent",
        PersistenceCategory::LaunchDaemon => "LaunchDaemon",
        PersistenceCategory::SystemExtension => "System Extension",
        PersistenceCategory::BackgroundTaskBtm => "Background Task",
        PersistenceCategory::WindowsRunKey => "Run Key",
        PersistenceCategory::WindowsScheduledTask => "Scheduled Task",
        PersistenceCategory::WindowsService => "Windows Service",
        PersistenceCategory::WindowsShellContextMenu => "Shell Context Menu",
        PersistenceCategory::SystemdUserUnit => "systemd --user",
        PersistenceCategory::SystemdSystemUnit => "systemd",
        PersistenceCategory::SystemdTimer => "systemd timer",
        PersistenceCategory::XdgAutostart => "XDG Autostart",
        PersistenceCategory::CronJob => "Cron Job",
        PersistenceCategory::AgentHook => "Agent Hook",
    }
}

fn format_persistence_scope(scope: PersistenceScope) -> &'static str {
    match scope {
        PersistenceScope::User => "User",
        PersistenceScope::System => "System",
    }
}

fn render_persistence(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_persistence_inspector(frame, area, state, true);
        } else {
            render_persistence_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(area);

    render_persistence_master(frame, cols[0], state);
    render_persistence_inspector(frame, cols[1], state, false);
}

fn render_persistence_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let entries = state.filtered_persistence_entries();
    let row_count = entries.len();
    drop(entries);

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({row_count}) ",
                tr(state.language, "persistence.title")
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let Some(report) = &state.persistence_audit else {
        state.list_body_area = Rect::default();
        state.tools_persistence_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            inner,
        );
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    let summary_line = Line::from(vec![Span::styled(
        format!(
            "{}: {}  {}: {}  {}: {}  {}: {}",
            tr(state.language, "persistence.verified_os"),
            report.verified_os_count,
            tr(state.language, "persistence.verified_3p"),
            report.verified_third_party_count,
            tr(state.language, "persistence.unsigned"),
            report.unsigned_count,
            tr(state.language, "persistence.invalid_sig"),
            report.invalid_sig_count,
        ),
        palette.muted_style(),
    )]);
    frame.render_widget(Paragraph::new(summary_line), chunks[0]);

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_persistence_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "tools.startup_empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            chunks[1],
        );
        return;
    }

    state.list_body_area = Rect::new(
        chunks[1].x,
        chunks[1].y.saturating_add(1),
        chunks[1].width,
        chunks[1].height.saturating_sub(1),
    );
    let sel = state.persistence_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.tools_persistence_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let entries = state.filtered_persistence_entries();
    let rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| entries.get(i))
        .map(|entry| {
            let trust_lbl = format_trust_status(entry.trust.status, state.language);
            let trust_style = match entry.trust.status {
                TrustStatus::VerifiedOs | TrustStatus::VerifiedThirdParty => {
                    Style::default().fg(palette.success)
                }
                TrustStatus::Unsigned => Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
                TrustStatus::InvalidSignature | TrustStatus::MissingBinary => Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
                TrustStatus::Unknown => palette.muted_style(),
            };
            Row::new(vec![
                Cell::from(Span::styled(trust_lbl, trust_style)),
                Cell::from(format_persistence_scope(entry.scope)),
                Cell::from(entry.name.clone()),
                Cell::from(format_persistence_category(entry.category)),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(entries);

    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Length(8),
            Constraint::Min(14),
            Constraint::Length(16),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "tools.col_state"),
            "Scope",
            tr(state.language, "tools.col_service"),
            tr(state.language, "tools.col_source"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        chunks[1],
        table,
        materialized_count,
        start,
        Some(sel),
        &mut state.tools_persistence_table_state,
    );
}

fn render_persistence_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "persistence.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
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

    let entries = state.filtered_persistence_entries();
    let Some(entry) = entries
        .get(
            state
                .persistence_selected
                .min(entries.len().saturating_sub(1)),
        )
        .copied()
    else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cleaner.no_selection"),
            palette.muted_style(),
        )));
        let max_scroll =
            render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
        state.inspector_max_scroll = Some(max_scroll);
        return;
    };

    lines.push(Line::from(Span::styled(
        entry.name.clone(),
        palette.title_style(),
    )));
    lines.push(Line::from(format!(
        "{}: {} · {} · {}",
        tr(state.language, "tools.col_state"),
        format_trust_status(entry.trust.status, state.language),
        format_persistence_scope(entry.scope),
        format_persistence_category(entry.category)
    )));
    if let Some(exe) = &entry.executable_path {
        lines.push(Line::from(format!("Exe: {}", exe.display())));
    }
    if let Some(def) = &entry.definition_path {
        lines.push(Line::from(format!("Unit: {}", def.display())));
    }
    if let Some(cmd) = &entry.command_line {
        lines.push(Line::from(format!("Cmd: {cmd}")));
    }
    if let Some(pub_name) = &entry.trust.publisher {
        lines.push(Line::from(format!("Publisher: {pub_name}")));
    }
    if let Some(sha) = &entry.trust.sha256 {
        lines.push(Line::from(format!("SHA-256: {sha}")));
    }
    lines.push(Line::from(format!("Trust: {}", entry.trust.detail)));
    for note in &entry.risk_notes {
        lines.push(Line::from(Span::styled(
            format!("• {note}"),
            Style::default().fg(palette.warning),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("[V] {}", tr(state.language, "persistence.vt_lookup")),
        Style::default().fg(palette.info),
    )));
    if let Some(vt) = &state.last_vt_verdict {
        lines.push(Line::from(format!(
            "VT ({}): malicious={}, suspicious={}, harmless={}, undetected={}",
            vt.sha256.chars().take(12).collect::<String>(),
            vt.malicious,
            vt.suspicious,
            vt.harmless,
            vt.undetected
        )));
        lines.push(Line::from(vt.detail.clone()));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn format_secret_severity(sev: SecretSeverity) -> &'static str {
    match sev {
        SecretSeverity::High => "HIGH",
        SecretSeverity::Medium => "MEDIUM",
        SecretSeverity::Low => "LOW",
    }
}

fn format_secret_kind(kind: SecretFindingKind, lang: Language) -> &'static str {
    match kind {
        SecretFindingKind::ShellHistoryToken => "Shell History Token",
        SecretFindingKind::WeakSshKeyPermissions => "Weak SSH Key Permissions",
        SecretFindingKind::StaleEnvBackup => "Stale .env Backup",
        SecretFindingKind::PlaintextCloudCredentialCache => "Plaintext Cloud Credential",
        SecretFindingKind::AgentMcpPlaintextSecret => tr(lang, "security.agent_mcp_secret"),
        SecretFindingKind::WeakAgentAuthPermissions => tr(lang, "security.agent_auth_perms"),
        SecretFindingKind::AgentDangerousAutoApprove => tr(lang, "security.agent_yolo_flag"),
        SecretFindingKind::UntrustedAgentMcpOrHook => tr(lang, "security.agent_untrusted_hook"),
    }
}

fn render_secrets(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_secrets_inspector(frame, area, state, true);
        } else {
            render_secrets_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(area);

    render_secrets_master(frame, cols[0], state);
    render_secrets_inspector(frame, cols[1], state, false);
}

fn render_secrets_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let findings = state.filtered_secret_findings();
    let row_count = findings.len();
    drop(findings);

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({row_count}) ",
                tr(state.language, "privacy.secret_audit")
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(state.language, "privacy.secret_redacted_note"),
            Style::default().fg(palette.info),
        ))),
        chunks[0],
    );

    if state.secret_hygiene.is_none() {
        state.list_body_area = Rect::default();
        state.tools_secrets_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            chunks[1],
        );
        return;
    }
    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_secrets_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_selection"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            chunks[1],
        );
        return;
    }

    state.list_body_area = Rect::new(
        chunks[1].x,
        chunks[1].y.saturating_add(1),
        chunks[1].width,
        chunks[1].height.saturating_sub(1),
    );
    let sel = state.secret_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.tools_secrets_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let findings = state.filtered_secret_findings();
    let rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| findings.get(i))
        .map(|f| {
            let sev_style = match f.severity {
                SecretSeverity::High => Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
                SecretSeverity::Medium => Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
                SecretSeverity::Low => Style::default().fg(palette.info),
            };
            Row::new(vec![
                Cell::from(Span::styled(format_secret_severity(f.severity), sev_style)),
                Cell::from(format_secret_kind(f.kind, state.language).to_string()),
                Cell::from(f.redacted_preview.clone()),
                Cell::from(f.path.display().to_string()),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(findings);

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Min(28),
            Constraint::Length(14),
            Constraint::Min(12),
        ],
    )
    .header(
        Row::new(vec!["Severity", "Rule", "Redacted Preview", "Path"]).style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        chunks[1],
        table,
        materialized_count,
        start,
        Some(sel),
        &mut state.tools_secrets_table_state,
    );
}

fn render_secrets_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "privacy.secret_audit")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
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
    lines.push(Line::from(Span::styled(
        tr(state.language, "privacy.secret_redacted_note"),
        Style::default().fg(palette.info),
    )));
    lines.push(Line::from(Span::styled(
        format!(
            "[V] {} (CEL / Entropy)",
            tr(state.language, "privacy.secret_audit")
        ),
        Style::default().fg(palette.accent),
    )));
    lines.push(Line::from(""));

    let findings = state.filtered_secret_findings();
    let Some(f) = findings
        .get(state.secret_selected.min(findings.len().saturating_sub(1)))
        .copied()
    else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cleaner.no_selection"),
            palette.muted_style(),
        )));
        let max_scroll =
            render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
        state.inspector_max_scroll = Some(max_scroll);
        return;
    };

    lines.push(Line::from(Span::styled(
        format!("{} [{}]", f.rule_id, format_secret_severity(f.severity)),
        palette.title_style(),
    )));
    lines.push(Line::from(format!(
        "Kind: {}",
        format_secret_kind(f.kind, state.language)
    )));
    lines.push(Line::from(format!("Path: {}", f.path.display())));
    if let Some(ln) = f.line_number {
        lines.push(Line::from(format!("Line: {ln}")));
    }
    lines.push(Line::from(format!("Preview: {}", f.redacted_preview)));
    lines.push(Line::from(format!("Remediation: {}", f.remediation)));
    if f.can_fix_permissions {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("[f] {}", tr(state.language, "privacy.fix_ssh_perms")),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        )));
    }
    if let Some(fix) = &state.last_ssh_perm_fix {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("SSH Fix ({}): {}", fix.path.display(), fix.detail),
            Style::default().fg(palette.success),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn format_permission_category(cat: PermissionCategory) -> &'static str {
    match cat {
        PermissionCategory::FullDiskAccess => "Full Disk Access",
        PermissionCategory::Camera => "Camera",
        PermissionCategory::Microphone => "Microphone",
        PermissionCategory::ScreenRecording => "Screen Recording",
        PermissionCategory::Accessibility => "Accessibility",
        PermissionCategory::Location => "Location",
        PermissionCategory::FilesAndFolders => "Files & Folders",
        PermissionCategory::Network => "Network",
        PermissionCategory::Background => "Background",
    }
}

fn format_metadata_format(fmt: MetadataFormat) -> &'static str {
    match fmt {
        MetadataFormat::Jpeg => "JPEG",
        MetadataFormat::Png => "PNG",
        MetadataFormat::WebP => "WebP",
        MetadataFormat::Pdf => "PDF",
        MetadataFormat::Unknown => "Unknown",
    }
}

fn render_privacy(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_privacy_inspector(frame, area, state, true);
        } else {
            render_privacy_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(area);

    render_privacy_master(frame, cols[0], state);
    render_privacy_inspector(frame, cols[1], state, false);
}

fn render_privacy_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let entries = state.filtered_privacy_permissions();
    let row_count = entries.len();
    let rows: Vec<Row<'_>> = entries
        .iter()
        .map(|e| {
            let status_span = if e.granted {
                Span::styled(
                    "Granted",
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled("Denied", Style::default().fg(palette.success))
            };
            Row::new(vec![
                Cell::from(e.app_name.clone()),
                Cell::from(format_permission_category(e.category)),
                Cell::from(status_span),
                Cell::from(e.detail.clone()),
            ])
        })
        .collect();
    drop(entries);

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({row_count}) ",
                tr(state.language, "privacy.permissions_audit")
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    if state.privacy_permissions.is_none() {
        state.list_body_area = Rect::default();
        state.tools_privacy_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            inner,
        );
        return;
    }
    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_privacy_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_selection"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            inner,
        );
        return;
    }

    state.list_body_area = Rect::new(
        inner.x,
        inner.y.saturating_add(1),
        inner.width,
        inner.height.saturating_sub(1),
    );
    let sel = state.privacy_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.tools_privacy_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let entries = state.filtered_privacy_permissions();
    let windowed_rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| entries.get(i))
        .map(|e| {
            let status_span = if e.granted {
                Span::styled(
                    "Granted",
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled("Denied", Style::default().fg(palette.success))
            };
            Row::new(vec![
                Cell::from(e.app_name.clone()),
                Cell::from(format_permission_category(e.category)),
                Cell::from(status_span),
                Cell::from(e.detail.clone()),
            ])
        })
        .collect();
    let materialized_count = windowed_rows.len();
    drop(entries);
    drop(rows);
    let table = Table::new(
        windowed_rows,
        [
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(9),
            Constraint::Min(14),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "tools.col_app"),
            "Permission",
            tr(state.language, "tools.col_state"),
            "Detail",
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        inner,
        table,
        materialized_count,
        start,
        Some(sel),
        &mut state.tools_privacy_table_state,
    );
}

fn render_privacy_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "privacy.permissions_audit")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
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

    let entries = state.filtered_privacy_permissions();
    if let Some(e) = entries
        .get(state.privacy_selected.min(entries.len().saturating_sub(1)))
        .copied()
    {
        lines.push(Line::from(Span::styled(
            e.app_name.clone(),
            palette.title_style(),
        )));
        lines.push(Line::from(format!("App ID: {}", e.app_id)));
        lines.push(Line::from(format!(
            "Category: {}",
            format_permission_category(e.category)
        )));
        lines.push(Line::from(format!("Source: {}", e.source)));
        lines.push(Line::from(format!("Detail: {}", e.detail)));
    }
    if let Some(rep) = &state.privacy_permissions
        && !rep.source_notes.is_empty()
    {
        lines.push(Line::from(""));
        for note in &rep.source_notes {
            lines.push(Line::from(Span::styled(
                format!("• {note}"),
                palette.muted_style(),
            )));
        }
    }

    if let Some(meta) = &state.last_metadata_report {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(state.language, "privacy.scrub_metadata"),
            palette.title_style(),
        )));
        lines.push(Line::from(format!(
            "{} ({}) · {}",
            meta.path.display(),
            format_metadata_format(meta.format),
            format_bytes(meta.removable_bytes)
        )));
        if meta.has_gps {
            lines.push(Line::from(Span::styled(
                tr(state.language, "privacy.scrub_gps_found"),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        for finding in &meta.findings {
            lines.push(Line::from(format!(
                "  • {}: {}",
                finding.key, finding.summary
            )));
        }
        if meta.supported_for_scrub {
            lines.push(Line::from(Span::styled(
                format!("[x] {}", tr(state.language, "privacy.scrub_metadata")),
                Style::default().fg(palette.success),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "{} ([F] {} · [A] {})",
            tr(state.language, "hygiene.sanitizer_title"),
            tr(state.language, "hygiene.sanitizer_preview_btn"),
            tr(state.language, "hygiene.sanitizer_apply_btn"),
        ),
        palette.title_style(),
    )));
    if let Some(san) = &state.filename_sanitize_report {
        lines.push(Line::from(format!(
            "  {} (collisions: {})",
            tr_fmt(
                state.language,
                "hygiene.sanitizer_candidates",
                &[("count", &san.candidates.len().to_string())],
            ),
            san.collision_count,
        )));
        for c in san.candidates.iter().take(4) {
            lines.push(Line::from(format!(
                "  • {} -> {}",
                c.original_name, c.sanitized_name
            )));
        }
    } else if let Some(res) = &state.last_filename_sanitize_apply {
        lines.push(Line::from(Span::styled(
            format!(
                "  {}: {}",
                tr(state.language, "hygiene.sanitizer_apply_btn"),
                res.renamed_count
            ),
            Style::default().fg(palette.success),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "[V] Corrupted Video & ELF Strip Probe",
        palette.title_style(),
    )));
    if let Some(hyg) = &state.media_elf_hygiene {
        lines.push(Line::from(format!(
            "  Videos: {} corrupted / {} scanned · {}",
            hyg.videos.corrupted_videos.len(),
            hyg.videos.scanned_videos,
            tr_fmt(
                state.language,
                "hygiene.elf_savings_fmt",
                &[
                    ("count", &hyg.elf.non_stripped_binaries.len().to_string()),
                    ("bytes", &format_bytes(hyg.elf.total_strippable_bytes)),
                ],
            ),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_upgrades(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_upgrades_inspector(frame, area, state, true);
        } else {
            render_upgrades_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_upgrades_master(frame, cols[0], state);
    render_upgrades_inspector(frame, cols[1], state, false);
}

fn render_upgrades_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state
        .universal_upgrade_plan
        .as_ref()
        .map_or(0, |p| p.items.len());
    let items = state.filtered_upgrade_items();
    let row_count = items.len();

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let outdated_suffix = state
        .outdated_report
        .as_ref()
        .map(|r| {
            let unit = if r.packages.len() == 1 {
                tr(lang, "tools.outdated_update_sg")
            } else {
                tr(lang, "tools.outdated_update_pl")
            };
            format!(" · {} {unit}", r.packages.len())
        })
        .unwrap_or_default();
    let summary_suffix = state
        .universal_upgrade_plan
        .as_ref()
        .map(|p| {
            format!(
                " ({} {} / {}{outdated_suffix}) ",
                p.ready_count,
                tr(lang, "upgrade.status_ready"),
                p.items.len()
            )
        })
        .unwrap_or_else(|| {
            if outdated_suffix.is_empty() {
                " ".to_string()
            } else {
                format!(" ({}) ", outdated_suffix.trim_start_matches(" · "))
            }
        });
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {}{summary_suffix}", tr(lang, "upgrade.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut content_area = inner;
    if content_area.height >= 5 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(1)])
            .split(content_area);
        let checked_str = state
            .universal_upgrade_plan
            .as_ref()
            .map(|p| p.checked_managers.join(", "))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "—".to_string());
        let (mut patch_cnt, mut minor_cnt, mut major_cnt) = (0usize, 0usize, 0usize);
        for it in &items {
            match it.candidate.semver_bucket {
                broomie_core::analyzer::UpgradeSemverBucket::Patch => patch_cnt += 1,
                broomie_core::analyzer::UpgradeSemverBucket::Minor => minor_cnt += 1,
                broomie_core::analyzer::UpgradeSemverBucket::Major => major_cnt += 1,
                broomie_core::analyzer::UpgradeSemverBucket::Unknown => {}
            }
        }
        let snap_badge = if state
            .universal_upgrade_plan
            .as_ref()
            .is_some_and(|p| p.policy.pre_upgrade_snapshot)
        {
            Span::styled(
                format!(" {} ", tr(lang, "upgrade.snapshot_hook")),
                palette.pill_success_style(),
            )
        } else {
            Span::styled(
                format!(" [r] {} ", tr(lang, "upgrade.preview_plan")),
                palette.pill_secondary_style(),
            )
        };
        let dry_badge = if state.upgrade_dry_run {
            Span::styled(
                tr_pick(lang, " [D] DRY-RUN ", " [D] CHẠY THỬ "),
                palette.pill_warning_style(),
            )
        } else {
            Span::styled(
                tr_pick(lang, " [D] LIVE ", " [D] CHẠY THẬT "),
                palette.pill_secondary_style(),
            )
        };
        let filter_badge = Span::styled(
            format!(
                " [f] {} ",
                format_upgrade_filter_label(&state.upgrade_manager_filter, lang)
            ),
            palette.pill_secondary_style(),
        );
        let hdr_lines = vec![
            Line::from(vec![
                snap_badge,
                Span::raw(" "),
                dry_badge,
                Span::raw(" "),
                filter_badge,
                Span::raw(" "),
                Span::styled(
                    tr_pick(
                        lang,
                        "[Enter] Apply · [p] Pin · [e] Bundle · [b] Diff",
                        "[Enter] Nâng · [p] Ghim · [e] Gói · [b] So sánh",
                    ),
                    Style::default().fg(palette.info),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: {checked_str} · ", tr(lang, "tools.outdated_checked")),
                    palette.muted_style(),
                ),
                Span::styled(tr(lang, "upgrade.cooldown_note"), palette.muted_style()),
            ]),
            Line::from(Span::styled(
                format!(
                    "{}: {patch_cnt} · {}: {minor_cnt} · {}: {major_cnt}",
                    tr(lang, "upgrade.bucket_patch"),
                    tr(lang, "upgrade.bucket_minor"),
                    tr(lang, "upgrade.bucket_major"),
                ),
                Style::default().fg(palette.accent),
            )),
        ];
        frame.render_widget(Paragraph::new(hdr_lines), chunks[0]);
        content_area = chunks[1];
    }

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
            lang,
            &palette,
        );
        content_area = chunks[1];
    }

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_upgrades_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "upgrade.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            content_area,
        );
        return;
    }

    let table_rows: Vec<Row<'_>> = items
        .iter()
        .map(|item| {
            let (badge, style) = match &item.decision {
                UpgradeDecision::Ready => (
                    tr(lang, "upgrade.status_ready").to_string(),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
                UpgradeDecision::SkippedPinned => (
                    tr(lang, "upgrade.status_pinned").to_string(),
                    Style::default().fg(palette.info),
                ),
                UpgradeDecision::SkippedCooldown {
                    age_days,
                    required_days,
                } => (
                    format!(
                        "{} ({age_days}/{required_days}d)",
                        tr(lang, "upgrade.status_cooldown")
                    ),
                    Style::default().fg(palette.warning),
                ),
                UpgradeDecision::SkippedFiltered => (
                    tr_pick(lang, "Filtered", "Đã lọc").to_string(),
                    palette.muted_style(),
                ),
                UpgradeDecision::ManualOnly { .. } => (
                    tr(lang, "upgrade.status_manual").to_string(),
                    Style::default().fg(palette.warning),
                ),
            };
            let ver = if item.candidate.current_version.trim().is_empty() {
                format!("-> {}", item.candidate.latest_version)
            } else {
                format!(
                    "{} -> {}",
                    item.candidate.current_version, item.candidate.latest_version
                )
            };
            let mut ver_spans = vec![Span::raw(ver)];
            if let Some((semver_lbl, semver_col)) = semver_diff_badge(
                &item.candidate.current_version,
                &item.candidate.latest_version,
                &palette,
            ) {
                ver_spans.push(Span::raw(" "));
                ver_spans.push(Span::styled(
                    format!("[{semver_lbl}]"),
                    Style::default().fg(semver_col).add_modifier(Modifier::BOLD),
                ));
            } else {
                let bucket_lbl = match item.candidate.semver_bucket {
                    broomie_core::analyzer::UpgradeSemverBucket::Patch => {
                        Some(("Patch", palette.success))
                    }
                    broomie_core::analyzer::UpgradeSemverBucket::Minor => {
                        Some(("Minor", palette.info))
                    }
                    broomie_core::analyzer::UpgradeSemverBucket::Major => {
                        Some(("Major", palette.warning))
                    }
                    broomie_core::analyzer::UpgradeSemverBucket::Unknown => None,
                };
                if let Some((b_lbl, b_col)) = bucket_lbl {
                    ver_spans.push(Span::raw(" "));
                    ver_spans.push(Span::styled(
                        format!("[{b_lbl}]"),
                        Style::default().fg(b_col).add_modifier(Modifier::BOLD),
                    ));
                }
            }
            let scoped_key = format!("{}:{}", item.candidate.manager, item.candidate.name);
            let is_pinned = state.config.pinned_packages.iter().any(|p| {
                p.eq_ignore_ascii_case(&scoped_key) || p.eq_ignore_ascii_case(&item.candidate.name)
            });
            let pkg_cell = if is_pinned {
                Line::from(vec![
                    Span::styled(
                        "[PIN] ",
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(item.candidate.name.clone()),
                ])
            } else {
                Line::from(item.candidate.name.clone())
            };
            Row::new(vec![
                Cell::from(item.candidate.manager.clone()),
                Cell::from(pkg_cell),
                Cell::from(Line::from(ver_spans)),
                Cell::from(Span::styled(badge, style)),
            ])
        })
        .collect();
    drop(items);

    state.list_body_area = Rect::new(
        content_area.x,
        content_area.y.saturating_add(1),
        content_area.width,
        content_area.height.saturating_sub(1),
    );
    let selected_idx = state.tools_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_upgrades_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let windowed_rows: Vec<Row<'_>> = table_rows
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .collect();
    let materialized_count = windowed_rows.len();
    let (hdr_mgr, hdr_status) = (
        tr_pick(lang, "Manager", "Trình quản lý"),
        tr_pick(lang, "Status", "Trạng thái"),
    );
    let table = Table::new(
        windowed_rows,
        [
            Constraint::Length(10),
            Constraint::Min(12),
            Constraint::Length(24),
            Constraint::Length(14),
        ],
    )
    .header(
        Row::new(vec![
            hdr_mgr,
            tr(lang, "tools.col_app"),
            tr(lang, "tools.col_version"),
            hdr_status,
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        content_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.tools_upgrades_table_state,
    );
}

fn render_upgrades_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let focused = state.focus_pane == FocusPane::Inspector;
    let border_style = if focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "upgrade.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    let filtered = state.filtered_upgrade_items();
    if let Some(item) = filtered
        .get(state.tools_selected.min(filtered.len().saturating_sub(1)))
        .copied()
    {
        lines.push(Line::from(Span::styled(
            format!("[{}] {}", item.candidate.manager, item.candidate.name),
            palette.title_style(),
        )));
        let mut ver_line = vec![Span::raw(format!(
            "{}: {} -> {}",
            tr(lang, "tools.col_version"),
            item.candidate.current_version,
            item.candidate.latest_version
        ))];
        if let Some((semver_lbl, semver_col)) = semver_diff_badge(
            &item.candidate.current_version,
            &item.candidate.latest_version,
            &palette,
        ) {
            ver_line.push(Span::raw(" "));
            ver_line.push(Span::styled(
                format!("[{semver_lbl}]"),
                Style::default().fg(semver_col).add_modifier(Modifier::BOLD),
            ));
        }
        let bucket_key = match item.candidate.semver_bucket {
            broomie_core::analyzer::UpgradeSemverBucket::Patch => "upgrade.bucket_patch",
            broomie_core::analyzer::UpgradeSemverBucket::Minor => "upgrade.bucket_minor",
            broomie_core::analyzer::UpgradeSemverBucket::Major => "upgrade.bucket_major",
            broomie_core::analyzer::UpgradeSemverBucket::Unknown => "upgrade.bucket_unknown",
        };
        ver_line.push(Span::raw(format!(" · {}", tr(lang, bucket_key))));
        lines.push(Line::from(ver_line));
        let (lbl_cmd, lbl_released, lbl_notes, lbl_filtered) = (
            tr_pick(lang, "Command", "Lệnh"),
            tr_pick(lang, "Released", "Phát hành"),
            tr_pick(lang, "Notes", "Ghi chú"),
            tr_pick(lang, "Filtered", "Đã lọc"),
        );
        lines.push(Line::from(format!(
            "{lbl_cmd}: {}",
            item.candidate.update_command
        )));
        if let Some(released_at) = item.candidate.released_at {
            lines.push(Line::from(format!(
                "{lbl_released}: {}",
                released_at.format("%Y-%m-%d")
            )));
        }
        if let Some(url) = &item.candidate.release_notes_url {
            lines.push(Line::from(format!("{lbl_notes}: {url}")));
        }
        match &item.decision {
            UpgradeDecision::Ready => {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{} — [Enter] {}",
                        tr(lang, "upgrade.status_ready"),
                        tr(lang, "upgrade.apply_ready")
                    ),
                    Style::default().fg(palette.success),
                )));
            }
            UpgradeDecision::SkippedPinned => {
                lines.push(Line::from(Span::styled(
                    tr(lang, "upgrade.status_pinned"),
                    Style::default().fg(palette.info),
                )));
            }
            UpgradeDecision::SkippedCooldown {
                age_days,
                required_days,
            } => {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: {age_days}d < {required_days}d — {}",
                        tr(lang, "upgrade.status_cooldown"),
                        tr(lang, "upgrade.cooldown_note")
                    ),
                    Style::default().fg(palette.warning),
                )));
            }
            UpgradeDecision::SkippedFiltered => {
                lines.push(Line::from(Span::styled(
                    lbl_filtered,
                    palette.muted_style(),
                )));
            }
            UpgradeDecision::ManualOnly { reason } => {
                lines.push(Line::from(Span::styled(
                    format!("{}: {reason}", tr(lang, "upgrade.status_manual")),
                    Style::default().fg(palette.warning),
                )));
            }
        }
        lines.push(Line::from(format!(
            "[p] {} · [D] {} · [b] {} · [V] Verify Bundle",
            tr(lang, "upgrade.status_pinned"),
            tr(lang, "key.dry_run"),
            tr(lang, "upgrade.bundle_diff"),
        )));
        lines.push(Line::from(""));
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "upgrade.empty"),
            palette.muted_style(),
        )));
        lines.push(Line::from(""));
    }

    if let Some(res) = &state.universal_upgrade_result {
        lines.push(Line::from(Span::styled(
            tr(lang, "upgrade.apply_ready"),
            palette.title_style(),
        )));
        lines.push(Line::from(
            tr_pick(
                lang,
                &format!(
                    "Attempted: {} · Succeeded: {} · Failed: {} · Skipped: {}",
                    res.attempted, res.succeeded, res.failed, res.skipped
                ),
                &format!(
                    "Đã thử: {} · Thành công: {} · Lỗi: {} · Bỏ qua: {}",
                    res.attempted, res.succeeded, res.failed, res.skipped
                ),
            )
            .to_string(),
        ));
        if let Some(snap) = &res.snapshot {
            lines.push(Line::from(format!(
                "{} ({}): {}",
                tr(lang, "upgrade.snapshot_hook"),
                snap.provider,
                snap.detail
            )));
        }
        for outcome in res.outcomes.iter().take(6) {
            let tag = if outcome.succeeded {
                "OK"
            } else if outcome.skipped_reason.is_some() {
                "SKIP"
            } else {
                "ERR"
            };
            let detail = outcome
                .skipped_reason
                .as_deref()
                .unwrap_or(outcome.output_snippet.as_str());
            lines.push(Line::from(format!(
                "  [{tag}] {}:{} — {detail}",
                outcome.manager, outcome.name
            )));
        }
        lines.push(Line::from(""));
    }

    if let Some(bundle) = &state.machine_bundle {
        lines.push(Line::from(Span::styled(
            tr(lang, "upgrade.bundle_export"),
            palette.title_style(),
        )));
        let pkgs_lbl = tr_pick(lang, "pkgs", "gói");
        let mgrs_lbl = tr_pick(lang, "managers", "trình quản lý");
        lines.push(Line::from(format!(
            "{} · {} ({} {pkgs_lbl}, {} {mgrs_lbl})",
            bundle.hostname,
            bundle.os,
            bundle.packages.len(),
            bundle.managers.len()
        )));
        if let Some(path) = &state.machine_bundle_saved_path {
            let path_lbl = tr_pick(lang, "Path", "Đường dẫn");
            lines.push(Line::from(format!("{path_lbl}: {}", path.display())));
        }
    }
    if let Some(diff) = &state.machine_bundle_diff {
        let unchanged_lbl = tr_pick(lang, "unchanged", "không đổi");
        lines.push(Line::from(Span::styled(
            format!(
                "{}: +{} -{} ~{} (={} {unchanged_lbl})",
                tr(lang, "upgrade.bundle_diff"),
                diff.added.len(),
                diff.removed.len(),
                diff.changed.len(),
                diff.unchanged_count
            ),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        for a in diff.added.iter().take(4) {
            lines.push(Line::from(Span::styled(
                format!("  + {}:{} ({})", a.manager, a.name, a.version),
                Style::default().fg(palette.success),
            )));
        }
        for r in diff.removed.iter().take(4) {
            lines.push(Line::from(Span::styled(
                format!("  - {}:{} ({})", r.manager, r.name, r.version),
                Style::default().fg(palette.danger),
            )));
        }
        for c in diff.changed.iter().take(4) {
            lines.push(Line::from(Span::styled(
                format!(
                    "  ~ {}:{} ({} -> {})",
                    c.manager, c.name, c.before_version, c.after_version
                ),
                Style::default().fg(palette.warning),
            )));
        }
    }
    if let Some((_, vdiff)) = &state.last_bundle_verify {
        let verdict =
            if vdiff.added.is_empty() && vdiff.removed.is_empty() && vdiff.changed.is_empty() {
                Style::default().fg(palette.success)
            } else {
                Style::default().fg(palette.warning)
            };
        lines.push(Line::from(Span::styled(
            format!(
                "Verify: {}",
                tr_fmt(
                    lang,
                    "upgrade.bundle_diff_summary",
                    &[
                        ("added", &vdiff.added.len().to_string()),
                        ("removed", &vdiff.removed.len().to_string()),
                        ("changed", &vdiff.changed.len().to_string()),
                        ("unchanged", &vdiff.unchanged_count.to_string()),
                    ],
                )
            ),
            verdict,
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn format_upgrade_filter_label(filter: &UpgradeManagerFilter, lang: Language) -> String {
    match filter {
        UpgradeManagerFilter::All => tr_pick(lang, "All", "Tất cả").to_string(),
        UpgradeManagerFilter::Os => "OS".to_string(),
        UpgradeManagerFilter::Dev => "Dev".to_string(),
        UpgradeManagerFilter::Named(name) => name.clone(),
    }
}

fn hygiene_profile_title(lang: Language, profile_name: &str) -> String {
    match profile_name {
        "daily-safe" => tr(lang, "hygiene.profile_daily_safe").to_string(),
        "weekly-dev" => tr(lang, "hygiene.profile_weekly_dev").to_string(),
        "privacy-safe" => tr(lang, "hygiene.profile_privacy_safe").to_string(),
        "dev-cache-sweep" => tr(lang, "hygiene.profile_dev_cache_sweep").to_string(),
        _ => profile_name.to_string(),
    }
}

fn hygiene_cadence_label(lang: Language, interval_hours: u64) -> String {
    match interval_hours {
        24 => tr(lang, "hygiene.cadence_daily").to_string(),
        72 => tr(lang, "hygiene.cadence_every_3d").to_string(),
        168 => tr(lang, "hygiene.cadence_weekly").to_string(),
        other => format!("{other}h"),
    }
}

fn format_hygiene_timestamp(raw: Option<&str>, fallback: &str) -> String {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ts) => {
            if ts.len() >= 16 && ts.contains('T') {
                format!("{} UTC", ts[..16].replace('T', " "))
            } else {
                ts.to_string()
            }
        }
        None => fallback.to_string(),
    }
}

fn hygiene_step_label(lang: Language, step_id: &str) -> &'static str {
    match step_id {
        "mise_prune" => tr(lang, "hygiene.step_mise"),
        "go_clean_cache" => tr(lang, "hygiene.step_go"),
        "cargo_sweep" => tr(lang, "hygiene.step_cargo"),
        "zig_moon_caches" => tr(lang, "hygiene.step_zig_moon"),
        "agent_scratch_and_global" => tr(lang, "hygiene.step_agent_global"),
        _ => tr(lang, "hygiene.included_steps"),
    }
}

fn append_optimize_extra_sections(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &crate::theme::ThemePalette,
) {
    let lang = state.language;
    let profiles = state.hygiene_profiles_list();
    let total = profiles.len();
    let sel_idx = clamp_index(state.hygiene_profile_selected, total);
    let active_prof = profiles.get(sel_idx);

    lines.push(Line::from(vec![
        Span::styled(
            tr_pick(
                lang,
                "Auto-Hygiene Profiles & Scheduled Timers",
                "Hồ sơ Tự động dọn & Hẹn giờ nền",
            ),
            palette.title_style(),
        ),
        Span::styled(
            format!("  [{}/{}]", sel_idx + usize::from(total > 0), total),
            palette.muted_style(),
        ),
    ]));
    if let Some(prof) = active_prof {
        let timer = state.hygiene_timer_statuses.get(&prof.name);
        let title = hygiene_profile_title(lang, &prof.name);
        let perm = prof.uses_permanent_delete();
        let mode_badge = if perm {
            Span::styled(
                format!("[{}]", tr(lang, "hygiene.permanent_delete_badge")),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(
                format!("[{}]", tr(lang, "delete_mode.trash")),
                Style::default().fg(palette.info),
            )
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {title} "),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("({})", prof.name), palette.muted_style()),
        ]));

        let (timer_lbl, timer_style) = match timer {
            Some(t) if t.installed && t.active == Some(true) => (
                format!("{} ({})", tr(lang, "hygiene.schedule_active"), t.backend),
                Style::default().fg(palette.success),
            ),
            Some(t) if t.installed => (
                tr_pick(
                    lang,
                    &format!("Timer ON ({})", t.backend),
                    &format!("Hẹn giờ BẬT ({})", t.backend),
                )
                .to_string(),
                Style::default().fg(palette.success),
            ),
            _ => (
                tr_pick(lang, "Timer OFF", "Hẹn giờ TẮT").to_string(),
                palette.muted_style(),
            ),
        };
        let cadence_lbl = hygiene_cadence_label(lang, prof.interval_hours);
        lines.push(Line::from(vec![
            Span::raw("  "),
            mode_badge,
            Span::styled(
                format!(" · {cadence_lbl} · "),
                Style::default().fg(palette.info),
            ),
            Span::styled(timer_lbl, timer_style),
        ]));

        let last_ts = timer
            .and_then(|t| t.last_run_at.as_deref())
            .or_else(|| state.hygiene_last_runs.get(&prof.name).map(String::as_str));
        let next_ts = timer
            .filter(|t| t.installed)
            .and_then(|t| t.next_run_at.as_deref());
        let last_lbl = format_hygiene_timestamp(last_ts, tr(lang, "hygiene.never_run"));
        let next_lbl = format_hygiene_timestamp(next_ts, tr(lang, "hygiene.not_scheduled"));
        lines.push(Line::from(vec![Span::styled(
            format!(
                "  {}: {last_lbl} · {}: {next_lbl}",
                tr(lang, "hygiene.last_run"),
                tr(lang, "hygiene.next_run")
            ),
            palette.muted_style(),
        )]));

        if prof.is_dev_cache_sweep() {
            lines.push(Line::from(Span::styled(
                format!("  {}", tr(lang, "hygiene.permanent_delete_note")),
                Style::default().fg(palette.warning),
            )));
            let step_rows: Vec<(String, Option<bool>)> = if state.dev_sweep_steps.is_empty() {
                [
                    "mise_prune",
                    "go_clean_cache",
                    "cargo_sweep",
                    "zig_moon_caches",
                    "agent_scratch_and_global",
                ]
                .into_iter()
                .map(|id| (id.to_string(), None))
                .collect()
            } else {
                state
                    .dev_sweep_steps
                    .iter()
                    .map(|s| {
                        (
                            s.id.clone(),
                            s.tool_program.as_ref().map(|_| s.tool_available),
                        )
                    })
                    .collect()
            };
            lines.push(Line::from(Span::styled(
                format!(
                    "  {} ({} · {}d):",
                    tr(lang, "hygiene.included_steps"),
                    tr(lang, "hygiene.stale_days_label"),
                    prof.effective_stale_days(state.config.idle_days)
                ),
                Style::default().fg(palette.info),
            )));
            for (step_id, tool_ready) in step_rows {
                let mut row = vec![Span::styled(
                    format!("    • {}", hygiene_step_label(lang, &step_id)),
                    Style::default().fg(palette.fg),
                )];
                if let Some(ready) = tool_ready {
                    let (badge, style) = if ready {
                        (
                            format!(" [{}]", tr(lang, "hygiene.tool_ready")),
                            Style::default().fg(palette.success),
                        )
                    } else {
                        (
                            format!(" [{}]", tr(lang, "hygiene.tool_skipped")),
                            palette.muted_style(),
                        )
                    };
                    row.push(Span::styled(badge, style));
                }
                lines.push(Line::from(row));
            }
        }
    }
    lines.push(Line::from(Span::styled(
        tr_pick(
            lang,
            "[g] Cycle Profile · [G] Cadence · [p] Run Live · [P] Dry-Run · [n] Toggle Timer",
            "[g] Đổi hồ sơ · [G] Chu kỳ · [p] Chạy thật · [P] Chạy thử · [n] Bật/tắt hẹn giờ",
        ),
        Style::default().fg(palette.info),
    )));
    if let Some((prof_name, summary)) = &state.last_hygiene_summary {
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                &format!(
                    "  Last ({prof_name}): {} item(s) · {}",
                    summary.succeeded_count,
                    format_bytes(summary.freed_bytes)
                ),
                &format!(
                    "  Gần nhất ({prof_name}): {} mục · {}",
                    summary.succeeded_count,
                    format_bytes(summary.freed_bytes)
                ),
            )
            .to_string(),
            Style::default().fg(palette.success),
        )));
    }

    if matches!(state.profile.os, OsKind::MacOs { .. }) {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "macOS Touch ID sudo (pam_tid.so)",
                "macOS Touch ID cho sudo (pam_tid.so)",
            ),
            palette.title_style(),
        )));
        let tid_line = match &state.touchid_status {
            Some(st) if st.enabled => tr_pick(
                lang,
                "  Enabled in /etc/pam.d/sudo_local",
                "  Đã bật trong /etc/pam.d/sudo_local",
            ),
            Some(_) => tr_pick(
                lang,
                "  Disabled (press [u] to enable / [U] dry-run)",
                "  Đang tắt (nhấn [u] để bật / [U] chạy thử)",
            ),
            None => tr_pick(
                lang,
                "  Press [u] Toggle Touch ID · [U] Dry-Run",
                "  Nhấn [u] Bật/tắt Touch ID · [U] Chạy thử",
            ),
        };
        lines.push(Line::from(Span::styled(
            tid_line,
            Style::default().fg(palette.info),
        )));
        if let Some(detail) = &state.last_touchid_detail {
            lines.push(Line::from(Span::styled(
                format!("  {detail}"),
                palette.muted_style(),
            )));
        }

        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "macOS Universal App Slimmer (arm64-only lipo strip)",
                "macOS Thu gọn Universal App (lọc kiến trúc x86_64)",
            ),
            palette.title_style(),
        )));
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "[z] Scan .app Bundles · [o] Set Root · [Z] Slim Selected",
                "[z] Quét gói .app · [o] Đổi thư mục · [Z] Thu gọn",
            ),
            Style::default().fg(palette.info),
        )));
        if !state.slim_candidates.is_empty() {
            let total_reclaim: u64 = state
                .slim_candidates
                .iter()
                .filter(|c| c.skipped_reason.is_none())
                .fold(0u64, |acc, c| acc.saturating_add(c.reclaimable_bytes));
            lines.push(Line::from(Span::styled(
                tr_pick(
                    lang,
                    &format!(
                        "  {} candidate(s) · ~{} reclaimable",
                        state.slim_candidates.len(),
                        format_bytes(total_reclaim)
                    ),
                    &format!(
                        "  {} ứng dụng · có thể thu hồi ~{}",
                        state.slim_candidates.len(),
                        format_bytes(total_reclaim)
                    ),
                )
                .to_string(),
                Style::default().fg(palette.warning),
            )));
            for cand in state.slim_candidates.iter().take(4) {
                lines.push(Line::from(format!(
                    "  • {} ({})",
                    cand.app_name,
                    format_bytes(cand.reclaimable_bytes)
                )));
            }
        }
        if !state.last_slim_outcomes.is_empty() {
            let ok = state
                .last_slim_outcomes
                .iter()
                .filter(|o| o.error.is_none() && !o.rolled_back)
                .count();
            let bins: usize = state
                .last_slim_outcomes
                .iter()
                .map(|o| o.binaries_slimmed)
                .sum();
            lines.push(Line::from(Span::styled(
                tr_pick(
                    lang,
                    &format!("  Slimmed {ok} app(s) ({bins} binaries)"),
                    &format!("  Đã thu gọn {ok} app ({bins} tệp nhị phân)"),
                )
                .to_string(),
                Style::default().fg(palette.success),
            )));
        }
    }
}

fn render_orphans(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_orphans_inspector(frame, area, state, true);
        } else {
            render_orphans_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_orphans_master(frame, cols[0], state);
    render_orphans_inspector(frame, cols[1], state, false);
}

fn render_orphans_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.orphaned_app_data.len();
    let filtered = state.filtered_orphaned_app_data();
    let row_count = filtered.len();
    let selected_count = state.selected_orphan_ids.len();

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(vec![
            Span::styled(
                format!(" {} ({row_count}) ", tr(lang, "tools.orphaned_title")),
                palette.title_style(),
            ),
            Span::styled(
                format!("[f] {} ", state.orphan_confidence_filter.label(lang)),
                palette.pill_secondary_style(),
            ),
            Span::styled(
                tr_pick(
                    lang,
                    &format!("· {selected_count} sel · [a] High · [c] Clean "),
                    &format!("· {selected_count} chọn · [a] Cao · [c] Dọn "),
                )
                .to_string(),
                palette.muted_style(),
            ),
        ]));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut content_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        let filter_specs: Vec<FilterPillSpec> = [
            OrphanConfidenceFilter::All,
            OrphanConfidenceFilter::Definite,
            OrphanConfidenceFilter::High,
            OrphanConfidenceFilter::Medium,
            OrphanConfidenceFilter::Low,
        ]
        .into_iter()
        .map(|conf| FilterPillSpec {
            label: conf.label(lang).to_string(),
            active: conf == state.orphan_confidence_filter,
            action: Action::SetOrphanConfidenceFilter(conf),
        })
        .collect();
        let sort_spec = SortBarSpec {
            cycle_key: "o",
            sort_label: state.orphan_sort_by.label(lang).to_string(),
            desc: state.orphan_sort_desc,
            cycle_action: Action::CycleOrphanSort,
            toggle_dir_action: Action::ToggleOrphanSortDir,
        };
        drop(filtered);
        let mut action_areas = std::mem::take(&mut state.view_action_areas);
        render_filter_and_sort_strip(
            frame,
            chunks[0],
            &filter_specs,
            sort_spec,
            lang,
            &palette,
            &mut action_areas,
        );
        state.view_action_areas = action_areas;
        chunks[1]
    } else {
        drop(filtered);
        inner
    };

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
            lang,
            &palette,
        );
        content_area = chunks[1];
    }

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_orphans_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr_pick(
                lang,
                "No orphaned app data found. Press [r] to re-scan.",
                "Không thấy dữ liệu ứng dụng mồ côi. Nhấn [r] để quét lại.",
            ))
            .style(palette.muted_style())
            .wrap(Wrap { trim: false }),
            content_area,
        );
        return;
    }

    let filtered = state.filtered_orphaned_app_data();

    let table_rows: Vec<Row<'_>> = filtered
        .iter()
        .map(|entry| {
            let checked = if state.selected_orphan_ids.contains(&entry.id) {
                g.checked
            } else {
                g.unchecked
            };
            let (conf_lbl, conf_style) = match entry.confidence {
                RemnantConfidence::Definite => (
                    tr(lang, "uninstaller.bcu_definite"),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
                RemnantConfidence::High => (
                    tr(lang, "tools.confidence_high"),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                ),
                RemnantConfidence::Medium => (
                    tr(lang, "tools.confidence_med"),
                    Style::default().fg(palette.warning),
                ),
                RemnantConfidence::Low => (tr(lang, "tools.confidence_low"), palette.muted_style()),
            };
            let kind_lbl = format_remnant_kind_label(entry.kind, lang);
            Row::new(vec![
                Cell::from(checked),
                Cell::from(Span::styled(conf_lbl, conf_style)),
                Cell::from(entry.app_guess.clone()),
                Cell::from(kind_lbl),
                Cell::from(format_bytes(entry.size_bytes)),
            ])
        })
        .collect();
    drop(filtered);

    state.list_body_area = Rect::new(
        content_area.x,
        content_area.y.saturating_add(1),
        content_area.width,
        content_area.height.saturating_sub(1),
    );
    let selected_idx = clamp_index(state.orphan_selected, row_count);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_orphans_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let windowed_rows: Vec<Row<'_>> = table_rows
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .collect();
    let materialized_count = windowed_rows.len();
    let (hdr_conf, hdr_kind, hdr_size) = (
        tr_pick(lang, "Conf", "Độ tin cậy"),
        tr_pick(lang, "Kind", "Loại"),
        tr_pick(lang, "Size", "Dung lượng"),
    );
    let table = Table::new(
        windowed_rows,
        [
            Constraint::Length(3),
            Constraint::Length(8),
            Constraint::Min(14),
            Constraint::Length(14),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new(vec![
            "",
            hdr_conf,
            tr(lang, "tools.col_app"),
            hdr_kind,
            hdr_size,
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        content_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.tools_orphans_table_state,
    );
}

fn render_orphans_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "tools.orphaned_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    let filtered = state.filtered_orphaned_app_data();
    if let Some(entry) = filtered
        .get(clamp_index(state.orphan_selected, filtered.len()))
        .copied()
    {
        lines.push(Line::from(Span::styled(
            entry.app_guess.clone(),
            palette.title_style(),
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr_pick(lang, "Path", "Đường dẫn"),
            entry.path.display()
        )));
        lines.push(Line::from(format!(
            "{}: {} · {}: {}",
            tr_pick(lang, "Kind", "Loại"),
            format_remnant_kind_label(entry.kind, lang),
            tr_pick(lang, "Size", "Dung lượng"),
            format_bytes(entry.size_bytes)
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr_pick(lang, "Reason", "Lý do"),
            entry.reason
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "[Space] Toggle · [a] Select High · [Enter]/[c] Clean Selected",
                "[Space] Chọn · [a] Chọn độ tin cậy cao · [Enter]/[c] Dọn",
            ),
            Style::default().fg(palette.info),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "Select an orphaned folder or preference file to inspect.",
                "Chọn thư mục hoặc tệp mồ côi để xem chi tiết.",
            ),
            palette.muted_style(),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_extensions(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_extensions_inspector(frame, area, state, true);
        } else {
            render_extensions_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_extensions_master(frame, cols[0], state);
    render_extensions_inspector(frame, cols[1], state, false);
}

fn render_extensions_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.browser_extensions.len();
    let filtered = state.filtered_browser_extensions();
    let row_count = filtered.len();

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(vec![
            Span::styled(
                format!(" {} ({row_count}) ", tr(lang, "privacy.extensions")),
                palette.title_style(),
            ),
            Span::styled(
                format!(" [f] {} ", state.extension_filter.label(lang)),
                palette.pill_secondary_style(),
            ),
            Span::raw(" "),
        ]));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let content_area = if searching && inner.height >= 2 {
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
            lang,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_extensions_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr_pick(
                lang,
                "No browser extensions found. Press [r] to scan browsers.",
                "Không tìm thấy tiện ích trình duyệt. Nhấn [r] để quét lại.",
            ))
            .style(palette.muted_style())
            .wrap(Wrap { trim: false }),
            content_area,
        );
        return;
    }

    let table_rows: Vec<Row<'_>> = filtered
        .iter()
        .map(|ext| {
            let state_lbl = match ext.enabled {
                Some(true) => tr(lang, "tools.on"),
                Some(false) => tr(lang, "tools.off"),
                None => "—",
            };
            let risk_cell = if ext.risk_flags.is_empty() {
                Span::styled("OK", Style::default().fg(palette.success))
            } else {
                Span::styled(
                    format!("{}!", ext.risk_flags.len()),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                )
            };
            Row::new(vec![
                Cell::from(ext.browser.clone()),
                Cell::from(ext.name.clone()),
                Cell::from(ext.version.clone()),
                Cell::from(format_bytes(ext.size_bytes)),
                Cell::from(state_lbl),
                Cell::from(risk_cell),
            ])
        })
        .collect();
    drop(filtered);

    state.list_body_area = Rect::new(
        content_area.x,
        content_area.y.saturating_add(1),
        content_area.width,
        content_area.height.saturating_sub(1),
    );
    let selected_idx = clamp_index(state.extension_selected, row_count);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_extensions_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let windowed_rows: Vec<Row<'_>> = table_rows
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .collect();
    let materialized_count = windowed_rows.len();
    let (hdr_browser, hdr_name, hdr_size, hdr_risk) = (
        tr_pick(lang, "Browser", "Trình duyệt"),
        tr_pick(lang, "Extension", "Tiện ích"),
        tr_pick(lang, "Size", "Dung lượng"),
        tr_pick(lang, "Risk", "Rủi ro"),
    );
    let table = Table::new(
        windowed_rows,
        [
            Constraint::Length(10),
            Constraint::Min(14),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(5),
            Constraint::Length(5),
        ],
    )
    .header(
        Row::new(vec![
            hdr_browser,
            hdr_name,
            tr(lang, "tools.col_version"),
            hdr_size,
            tr(lang, "tools.col_state"),
            hdr_risk,
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        content_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.tools_extensions_table_state,
    );
}

fn render_extensions_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "privacy.extensions")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    let filtered = state.filtered_browser_extensions();
    if let Some(ext) = filtered
        .get(clamp_index(state.extension_selected, filtered.len()))
        .copied()
    {
        lines.push(Line::from(Span::styled(
            format!("[{}] {} v{}", ext.browser, ext.name, ext.version),
            palette.title_style(),
        )));
        lines.push(Line::from(format!(
            "ID: {} · Profile: {}",
            ext.id, ext.profile
        )));
        lines.push(Line::from(format!("Path: {}", ext.path.display())));
        if let Some(desc) = &ext.description {
            lines.push(Line::from(desc.clone()));
        }
        lines.push(Line::from(""));
        if !ext.risk_flags.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(lang, "privacy.extension_high_risk"),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )));
            for flag in &ext.risk_flags {
                lines.push(Line::from(Span::styled(
                    format!("  • {flag}"),
                    Style::default().fg(palette.danger),
                )));
            }
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                &format!("Permissions ({}):", ext.permissions.len()),
                &format!("Quyền API ({}):", ext.permissions.len()),
            )
            .to_string(),
            palette.title_style(),
        )));
        for perm in ext.permissions.iter().take(12) {
            lines.push(Line::from(format!("  • {perm}")));
        }
        if !ext.host_permissions.is_empty() {
            lines.push(Line::from(Span::styled(
                tr_pick(
                    lang,
                    &format!("Host Origins ({}):", ext.host_permissions.len()),
                    &format!("Tên miền truy cập ({}):", ext.host_permissions.len()),
                )
                .to_string(),
                palette.title_style(),
            )));
            for host in ext.host_permissions.iter().take(10) {
                lines.push(Line::from(format!("  • {host}")));
            }
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "Select an extension to inspect its permissions and host origins.",
                "Chọn tiện ích để kiểm tra quyền và tên miền truy cập.",
            ),
            palette.muted_style(),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_permissions(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_permissions_inspector(frame, area, state, true);
        } else {
            render_permissions_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
        .split(area);
    render_permissions_master(frame, cols[0], state);
    render_permissions_inspector(frame, cols[1], state, false);
}

fn render_permissions_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let entries = &state.system_permissions.entries;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            tr_pick(
                lang,
                &format!(
                    " System Permissions ({}) · [r] Probe · [g] Grant ",
                    entries.len()
                ),
                &format!(
                    " Quyền hệ thống ({}) · [r] Kiểm tra · [g] Cấp quyền ",
                    entries.len()
                ),
            )
            .to_string(),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }
    if entries.is_empty() {
        state.list_body_area = Rect::default();
        state.tools_permissions_list_state.select(None);
        return;
    }

    state.list_body_area = inner;
    let total_entries = entries.len();
    let sel = clamp_index(state.permissions_selected, total_entries);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.tools_permissions_list_state.offset(),
        inner.height as usize,
        total_entries,
    );
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| entries.get(i))
        .map(|entry| {
            let status_style = match entry.status {
                PermissionStatus::Granted => Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
                PermissionStatus::ActionRequired => Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
                PermissionStatus::PromptOnRequest => Style::default().fg(palette.warning),
                PermissionStatus::NotRequired => palette.muted_style(),
            };
            let req_style = match entry.requirement {
                PermissionRequirement::Required => Style::default().fg(palette.accent),
                PermissionRequirement::Recommended => Style::default().fg(palette.info),
                PermissionRequirement::Optional => palette.muted_style(),
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("[{}] ", entry.status.label(lang)), status_style),
                Span::styled(format!("[{}] ", entry.requirement.label(lang)), req_style),
                Span::styled(entry.id.title(lang), Style::default().fg(palette.fg)),
            ]))
        })
        .collect();
    render_windowed_list(
        frame,
        inner,
        items,
        start,
        Some(sel),
        &mut state.tools_permissions_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_permissions_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            tr_pick(lang, " Permission Inspector ", " Chi tiết quyền "),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    let entries = &state.system_permissions.entries;
    if let Some(entry) = entries.get(clamp_index(state.permissions_selected, entries.len())) {
        lines.push(Line::from(Span::styled(
            entry.id.title(lang),
            palette.title_style(),
        )));
        lines.push(Line::from(format!(
            "{} · {}",
            entry.status.label(lang),
            entry.requirement.label(lang)
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(entry.id.description(lang)));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            entry.detail.clone(),
            Style::default().fg(palette.info),
        )));
        if let Some(url) = entry.settings_url {
            lines.push(Line::from(Span::styled(
                format!("URL: {url}"),
                palette.muted_style(),
            )));
        }
        if entry.id == crate::app::permissions::PermissionId::AdminElevation {
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(lang, "elevation.pref.label")),
                    palette.title_style(),
                ),
                Span::styled(
                    state.elevation_preference_label(state.config.elevation_preference),
                    Style::default().fg(palette.accent),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                state.elevation_platform_hint(),
                palette.muted_style(),
            )));
            if state.has_cached_session_elevation_password() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!("✓ {}", tr(lang, "elevation.badge.session_cached")),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(Span::styled(
                    format!("[x / K] {}", tr(lang, "elevation.session.lock_btn")),
                    Style::default().fg(palette.warning),
                )));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "[g] Grant / Open Settings · [r] Re-probe Status",
                "[g] Cấp quyền / Mở Cài đặt · [r] Kiểm tra lại",
            ),
            Style::default().fg(palette.success),
        )));
    }
    if let Some(note) = &state.system_permissions.last_action_note {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            note.clone(),
            Style::default().fg(palette.warning),
        )));
    }
    if matches!(state.profile.os, OsKind::MacOs { .. }) {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "permissions.signing_title"),
            palette.title_style(),
        )));
        if let Some(sig) = &state.system_permissions.macos_signature {
            match &sig.kind {
                MacosSigningKind::AppleDeveloperId { .. } => {
                    lines.push(Line::from(Span::styled(
                        tr(lang, "permissions.signing_stable_dev_id"),
                        Style::default().fg(palette.success),
                    )));
                }
                MacosSigningKind::LocalCertificate { authority, .. } => {
                    lines.push(Line::from(Span::styled(
                        tr_fmt(
                            lang,
                            "permissions.signing_stable_local",
                            &[("authority", authority)],
                        ),
                        Style::default().fg(palette.success),
                    )));
                }
                MacosSigningKind::AdHoc { .. } | MacosSigningKind::Unsigned => {
                    lines.push(Line::from(Span::styled(
                        tr(lang, "permissions.signing_adhoc_warn"),
                        Style::default().fg(palette.warning),
                    )));
                    lines.push(Line::from(Span::styled(
                        format!("[b] {}", tr(lang, "permissions.signing_stabilize_btn")),
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD),
                    )));
                    lines.push(Line::from(Span::styled(
                        tr(lang, "permissions.stale_tcc_hint"),
                        palette.muted_style(),
                    )));
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                format!("[b] {}", tr(lang, "permissions.signing_stabilize_btn")),
                Style::default().fg(palette.accent),
            )));
        }
        if state.signing_stabilizing {
            lines.push(Line::from(Span::styled(
                tr(lang, "permissions.signing_stabilizing"),
                Style::default().fg(palette.info),
            )));
        } else if state.last_signing_report.is_some() {
            lines.push(Line::from(Span::styled(
                tr(lang, "permissions.signing_stabilized_ok"),
                Style::default().fg(palette.success),
            )));
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn semver_diff_badge(
    current: &str,
    latest: &str,
    palette: &crate::theme::ThemePalette,
) -> Option<(&'static str, Color)> {
    let (c_maj, c_min, c_pat) = parse_semver_triple(current)?;
    let (l_maj, l_min, l_pat) = parse_semver_triple(latest)?;
    if l_maj > c_maj {
        Some(("Major", palette.warning))
    } else if l_maj == c_maj && l_min > c_min {
        Some(("Minor", palette.info))
    } else if l_maj == c_maj && l_min == c_min && l_pat > c_pat {
        Some(("Patch", palette.success))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn render_setting_item_by_id(
    state: &AppState,
    id: usize,
    key_w: usize,
    palette: &crate::theme::ThemePalette,
    as_badge_lbl: &'static str,
    as_badge_style: Style,
    as_mode: &str,
    as_backend: &'static str,
    as_location: Option<&str>,
) -> ListItem<'static> {
    let lang = state.language;
    let on_off = |b: bool| -> String {
        if b {
            tr(lang, "tools.on").to_string()
        } else {
            tr(lang, "tools.off").to_string()
        }
    };
    let simple_row = |k: &str, v: String| -> ListItem<'static> {
        ListItem::new(Line::from(vec![
            Span::styled(format!("  {k:<key_w$}: "), palette.muted_style()),
            Span::styled(
                v,
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        ]))
    };
    match id {
        0 => simple_row(
            tr(lang, "tools.theme"),
            theme_name(state.theme_kind).to_string(),
        ),
        1 => simple_row(tr(lang, "tools.lang"), language_name(lang).to_string()),
        2 => simple_row(
            tr(lang, "tools.idle_days"),
            format!("{} {}", state.config.idle_days, tr(lang, "tools.days_unit")),
        ),
        3 => simple_row(
            tr(lang, "tools.icon_set"),
            icon_set_name(state.icon_set).to_string(),
        ),
        4 => simple_row(
            tr(lang, "tools.default_profile"),
            format_profile_label(state.config.default_profile, lang).to_string(),
        ),
        5 => simple_row(
            tr(lang, "tools.runaway_cpu"),
            format!("{:.0}%", state.config.runaway_cpu_percent),
        ),
        6 => simple_row(
            tr(lang, "tools.runaway_ram"),
            format!("{} MiB", state.config.runaway_rss_mb),
        ),
        7 => simple_row(
            tr(lang, "tools.radar_interval"),
            format!(
                "{} {}",
                state.config.radar_interval_minutes,
                tr(lang, "tools.min_unit")
            ),
        ),
        8 => {
            let mut autostart_spans = vec![
                Span::styled(
                    format!("  {:<key_w$}: ", tr(lang, "tools.start_with_system")),
                    palette.muted_style(),
                ),
                Span::styled(format!(" {as_badge_lbl} "), as_badge_style),
                Span::styled(
                    format!("  {as_mode} · {as_backend}"),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ];
            if let Some(loc) = as_location {
                autostart_spans.push(Span::styled(format!(" — {loc}"), palette.muted_style()));
            }
            ListItem::new(Line::from(autostart_spans))
        }
        9 => simple_row(
            tr(lang, "tools.daemon_auto_start"),
            on_off(state.config.daemon_auto_start),
        ),
        10 => simple_row(
            tr(lang, "tools.daemon_idle_timeout"),
            if state.config.daemon_idle_timeout_secs == 0 {
                tr(lang, "tools.daemon_timeout_persistent").to_string()
            } else {
                format!("{}s", state.config.daemon_idle_timeout_secs)
            },
        ),
        11 => simple_row(
            tr(lang, "tools.excludes"),
            if state.config.excludes.is_empty() {
                tr(lang, "tools.none_config").to_string()
            } else {
                format!("{} (config.toml)", state.config.excludes.join(", "))
            },
        ),
        12 => simple_row(
            tr(lang, "tools.whitelist"),
            if state.config.whitelist_domains.is_empty() {
                tr(lang, "tools.none_config").to_string()
            } else {
                format!(
                    "{} (config.toml)",
                    state.config.whitelist_domains.join(", ")
                )
            },
        ),
        13 => simple_row(
            tr_pick(lang, "Auto-Start Mode", "Chế độ tự khởi động"),
            as_mode.to_string(),
        ),
        14 => simple_row(
            tr_pick(lang, "Recovery Vault", "Kho khôi phục (Vault)"),
            on_off(state.config.vault_config.enabled),
        ),
        15 => simple_row(
            tr_pick(lang, "Vault Max Capacity", "Giới hạn dung lượng Kho"),
            format!(
                "{} MiB",
                state.config.vault_config.max_total_bytes / (1024 * 1024)
            ),
        ),
        16 => simple_row(
            tr_pick(lang, "Vault Retention", "Thời gian giữ Kho"),
            format!("{}d", state.config.vault_config.retention_days),
        ),
        17 => simple_row(
            tr_pick(lang, "Smart Care Schedule", "Lịch Smart Care"),
            on_off(state.config.smart_care_schedule.enabled),
        ),
        18 => simple_row(
            tr_pick(lang, "Smart Care Quiet Hours", "Giờ yên tĩnh Smart Care"),
            match (
                state.config.smart_care_schedule.quiet_hours_start,
                state.config.smart_care_schedule.quiet_hours_end,
            ) {
                (Some(s), Some(e)) => format!("{s:02}:00–{e:02}:00"),
                _ => tr_pick(lang, "Off", "Tắt").to_string(),
            },
        ),
        19 => simple_row(
            tr_pick(
                lang,
                "Low Disk Alert Free %",
                "Cảnh báo ổ đĩa đầy (% trống)",
            ),
            if state.config.smart_care_schedule.low_disk_alert_free_percent == 0 {
                tr(lang, "tools.off").to_string()
            } else {
                format!(
                    "{}%",
                    state.config.smart_care_schedule.low_disk_alert_free_percent
                )
            },
        ),
        20 => simple_row(
            tr_pick(lang, "Defer Schedule On Battery", "Hoãn lịch khi dùng pin"),
            on_off(state.config.smart_care_schedule.defer_on_battery),
        ),
        21 => simple_row(
            tr_pick(lang, "Defer When Agents Active", "Hoãn khi Agent đang chạy"),
            on_off(state.config.smart_care_schedule.defer_when_agents_active),
        ),
        22 => simple_row(
            tr_pick(lang, "Upgrade Release Cooldown", "Chờ phát hành nâng cấp"),
            format!("{}d", state.config.min_release_age_days),
        ),
        23 => simple_row(
            tr_pick(lang, "Pre-Upgrade Snapshot Hook", "Snapshot trước nâng cấp"),
            on_off(state.config.pre_upgrade_snapshot),
        ),
        24 => simple_row(
            tr_pick(lang, "Packet Bandwidth Probe", "Đo băng thông theo gói tin"),
            on_off(state.config.enable_packet_bandwidth_probe),
        ),
        25 => simple_row(
            tr_pick(lang, "VirusTotal v3 API Key", "Khóa API VirusTotal v3"),
            if state
                .config
                .virustotal_api_key
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty())
            {
                tr_pick(lang, "Configured (masked)", "Đã cấu hình (được ẩn)").to_string()
            } else {
                tr_pick(lang, "Not set ([Enter] edit)", "Chưa đặt ([Enter] nhập)").to_string()
            },
        ),
        26 => simple_row(
            tr_pick(lang, "Edit Scan Excludes", "Sửa danh sách loại trừ quét"),
            tr_pick(
                lang,
                &format!(
                    "{} rule(s) ([Enter] + / CLEAR)",
                    state.config.excludes.len()
                ),
                &format!(
                    "{} quy tắc ([Enter] + / CLEAR)",
                    state.config.excludes.len()
                ),
            )
            .to_string(),
        ),
        27 => simple_row(
            tr_pick(lang, "Edit Domain Allowlist", "Sửa tên miền được phép"),
            tr_pick(
                lang,
                &format!(
                    "{} domain(s) ([Enter] + / CLEAR)",
                    state.config.whitelist_domains.len()
                ),
                &format!(
                    "{} miền ([Enter] + / CLEAR)",
                    state.config.whitelist_domains.len()
                ),
            )
            .to_string(),
        ),
        28 => simple_row(
            tr_pick(
                lang,
                "Embed Sentinel In Daemon",
                "Nhúng Sentinel vào Daemon",
            ),
            on_off(state.config.daemon_embed_sentinel),
        ),
        29 => simple_row(
            tr_pick(lang, "Minimize To Tray", "Thu nhỏ xuống khay"),
            on_off(state.config.minimize_to_tray),
        ),
        30 => simple_row(
            tr(lang, "rules.import_cleanerml"),
            tr_pick(lang, "[Enter] Import .xml", "[Enter] Nhập tệp .xml").to_string(),
        ),
        31 => simple_row(
            tr(lang, "rules.community_packs"),
            tr_pick(lang, "[Enter] Install .toml", "[Enter] Cài gói .toml").to_string(),
        ),
        32 => simple_row(
            tr_pick(lang, "Daemon Control & Jobs", "Điều khiển Daemon & Tác vụ"),
            tr_pick(
                lang,
                &format!(
                    "{} job(s) · [Enter] Refresh · [x] Cancel · [X] Stop",
                    state.daemon_background_jobs.len()
                ),
                &format!(
                    "{} tác vụ · [Enter] Làm mới · [x] Hủy · [X] Tắt",
                    state.daemon_background_jobs.len()
                ),
            )
            .to_string(),
        ),
        33 => simple_row(
            tr(lang, "elevation.pref.label"),
            state
                .elevation_preference_label(state.config.elevation_preference)
                .to_string(),
        ),
        34 => simple_row(
            tr(lang, "elevation.session.label"),
            if state.has_cached_session_elevation_password() {
                format!(
                    "{} ([Enter/K] {})",
                    tr(lang, "elevation.session.active"),
                    tr(lang, "elevation.session.lock_btn")
                )
            } else {
                tr(lang, "elevation.session.inactive").to_string()
            },
        ),
        35 => simple_row(
            tr(lang, "settings.auto_check_updates"),
            on_off(state.config.auto_check_updates),
        ),
        36 => simple_row(
            tr(lang, "settings.skipped_update_version"),
            state
                .config
                .skipped_update_version
                .as_deref()
                .map(|v| {
                    format!(
                        "v{v} ([Enter] {})",
                        tr(lang, "settings.clear_skipped_version_btn")
                    )
                })
                .unwrap_or_else(|| tr(lang, "tools.none_config").to_string()),
        ),
        37 => {
            let status_txt = match &state.helper_status {
                Some(st) if st.running => tr(lang, "helper.status_running"),
                Some(st) if st.installed => tr(lang, "helper.status_installed"),
                _ => tr(lang, "helper.status_not_installed"),
            };
            simple_row(
                tr(lang, "helper.tab_label"),
                format!(
                    "{} · {status_txt}",
                    on_off(state.config.helper_opt_in_enabled)
                ),
            )
        }
        38 => simple_row(
            tr(lang, "ui_mode.label"),
            tr(
                lang,
                if state.is_power_mode() {
                    "ui_mode.settings_summary_power"
                } else {
                    "ui_mode.settings_summary_standard"
                },
            )
            .to_string(),
        ),
        39 => simple_row(
            tr(lang, "tui.settings.custom_hooks"),
            format!("{} hook(s)", state.config.custom_disk_hooks.len()),
        ),
        40 => simple_row(
            tr(lang, "tui.settings.ddrescue_thermal"),
            state
                .config
                .ddrescue_thermal_pause_celsius
                .map(|c| format!("{c}°C"))
                .unwrap_or_else(|| tr(lang, "tui.agents.off").to_string()),
        ),
        41 => simple_row(
            tr(lang, "tui.settings.flight_recorder"),
            on_off(state.config.agent_flight_recorder_enabled),
        ),
        42 => simple_row(
            tr(lang, "tui.settings.mcp_firewall"),
            on_off(state.config.mcp_firewall_enabled),
        ),
        43 => simple_row(
            tr(lang, "tui.settings.explainer_ai"),
            on_off(state.config.explainer_ai_opt_in),
        ),
        44 => simple_row(
            tr(lang, "tui.settings.prometheus_bind"),
            state
                .config
                .prometheus_bind
                .as_deref()
                .map(str::to_string)
                .unwrap_or_else(|| tr(lang, "tui.agents.off").to_string()),
        ),
        45 => {
            let installed = state
                .dataset_statuses
                .iter()
                .filter(|d| d.installed)
                .count();
            let total = state.dataset_statuses.len().max(4);
            simple_row(
                tr(lang, "tui.settings.datasets"),
                format!(
                    "{installed}/{total} {}",
                    tr(lang, "datasets.status_installed")
                ),
            )
        }
        _ => simple_row("?", String::new()),
    }
}
