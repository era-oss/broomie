use broomie_core::analyzer::{
    PermissionCategory, PersistenceCategory, PersistenceScope, SecretFindingKind, SecretSeverity,
};
use broomie_core::cleaners::privacy::MetadataFormat;
use broomie_core::platform::{OsKind, PrivilegeLevel, TrustStatus};
use broomie_core::{Language, OptimizationAction, OptimizationSeverity};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, ListItem, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane, clamp_index};
use crate::components::widgets::{
    compute_viewport_window, display_width, format_bytes_for, format_category_label,
    format_optimization_category_label, format_optimization_risk_label,
    format_optimization_severity_tag, render_inline_search_bar, render_windowed_list,
    render_windowed_table, truncate_display,
};
use crate::i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};

pub(super) fn render_optimize(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_optimize_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.optimizations_total_count();

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };

    let row_count = state.filtered_optimizations().len();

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
    let inner_w = area.width.saturating_sub(2) as usize;
    let content_w = inner_w.saturating_sub(2);
    let filtered = state.filtered_optimizations();
    let windowed_items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| filtered.get(i))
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

pub(super) fn render_optimize_inspector(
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
        crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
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
            } else if matches!(
                rec.id.as_str(),
                "opt.system.apt_cache_clean"
                    | "opt.system.dnf_cache_clean"
                    | "opt.system.flatpak_unused_cleanup"
            ) {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "opt.linux_pkg_cache.explain"),
                    Style::default().fg(palette.info),
                )));
            } else if rec.id == "win.delivery_optimization_cache" {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "opt.win_delivery_optimization.explain"),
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

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn format_trust_status(status: TrustStatus, lang: Language) -> &'static str {
    match status {
        TrustStatus::VerifiedOs => tr(lang, "persistence.verified_os"),
        TrustStatus::VerifiedThirdParty => tr(lang, "persistence.verified_3p"),
        TrustStatus::Unsigned => tr(lang, "persistence.unsigned"),
        TrustStatus::InvalidSignature => tr(lang, "persistence.invalid_sig"),
        TrustStatus::MissingBinary => tr(lang, "persistence.missing"),
        TrustStatus::Unknown => "Unknown",
    }
}

pub(super) fn format_persistence_category(cat: PersistenceCategory) -> &'static str {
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

pub(super) fn format_persistence_scope(scope: PersistenceScope) -> &'static str {
    match scope {
        PersistenceScope::User => "User",
        PersistenceScope::System => "System",
    }
}

pub(super) fn render_persistence(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_persistence_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_persistence_inspector(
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
        crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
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
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_pers_exe",
            &[("path", &exe.display().to_string())],
        )));
    }
    if let Some(def) = &entry.definition_path {
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_pers_unit",
            &[("path", &def.display().to_string())],
        )));
    }
    if let Some(cmd) = &entry.command_line {
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_pers_cmd",
            &[("cmd", cmd)],
        )));
    }
    if let Some(pub_name) = &entry.trust.publisher {
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_pers_publisher",
            &[("name", pub_name)],
        )));
    }
    if let Some(sha) = &entry.trust.sha256 {
        lines.push(Line::from(format!("SHA-256: {sha}")));
    }
    lines.push(Line::from(tr_fmt(
        state.language,
        "tui_m.tools_pers_trust",
        &[("detail", &entry.trust.detail)],
    )));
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
    if state.last_explanation.is_some() {
        crate::views::append_explainer_section(&mut lines, state, &palette);
    } else {
        lines.push(Line::from(Span::styled(
            format!(
                "[N] {}  ·  [Alt+N] {}",
                tr(state.language, "explainer.explain_btn"),
                tr(state.language, "explainer.ask_ai_btn"),
            ),
            palette.muted_style(),
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn format_secret_severity(sev: SecretSeverity) -> &'static str {
    match sev {
        SecretSeverity::High => "HIGH",
        SecretSeverity::Medium => "MEDIUM",
        SecretSeverity::Low => "LOW",
    }
}

pub(super) fn format_secret_kind(kind: SecretFindingKind, lang: Language) -> &'static str {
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

pub(super) fn render_secrets(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_secrets_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_secrets_inspector(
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
        crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
        return;
    };

    lines.push(Line::from(Span::styled(
        format!("{} [{}]", f.rule_id, format_secret_severity(f.severity)),
        palette.title_style(),
    )));
    lines.push(Line::from(tr_fmt(
        state.language,
        "tui_m.tools_field_line",
        &[
            ("lbl", tr(state.language, "tui_m.col_kind")),
            ("val", format_secret_kind(f.kind, state.language)),
        ],
    )));
    lines.push(Line::from(tr_fmt(
        state.language,
        "tui_m.tools_field_line",
        &[
            ("lbl", tr(state.language, "cleaner.path")),
            ("val", &f.path.display().to_string()),
        ],
    )));
    if let Some(ln) = f.line_number {
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_secret_line",
            &[("ln", &ln.to_string())],
        )));
    }
    lines.push(Line::from(tr_fmt(
        state.language,
        "tui_m.tools_secret_preview",
        &[("preview", &f.redacted_preview)],
    )));
    lines.push(Line::from(tr_fmt(
        state.language,
        "tui_m.tools_secret_remediation",
        &[("rem", &f.remediation)],
    )));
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
            tr_fmt(
                state.language,
                "tui_m.tools_ssh_fix_line",
                &[
                    ("path", &fix.path.display().to_string()),
                    ("detail", &fix.detail),
                ],
            ),
            Style::default().fg(palette.success),
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn format_permission_category(cat: PermissionCategory) -> &'static str {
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

pub(super) fn format_metadata_format(fmt: MetadataFormat) -> &'static str {
    match fmt {
        MetadataFormat::Jpeg => "JPEG",
        MetadataFormat::Png => "PNG",
        MetadataFormat::WebP => "WebP",
        MetadataFormat::Pdf => "PDF",
        MetadataFormat::Unknown => "Unknown",
    }
}

pub(super) fn render_privacy(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_privacy_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let row_count = state.filtered_privacy_permissions().len();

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
                    tr(state.language, "gui.modal.granted"),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    tr(state.language, "gui.cleaner.denied"),
                    Style::default().fg(palette.success),
                )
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

pub(super) fn render_privacy_inspector(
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
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_perm_app_id",
            &[("id", &e.app_id)],
        )));
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_field_line",
            &[
                ("lbl", tr(state.language, "opt.category")),
                ("val", format_permission_category(e.category)),
            ],
        )));
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_field_line",
            &[
                ("lbl", tr(state.language, "gui.filter.source")),
                ("val", &e.source),
            ],
        )));
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_perm_detail",
            &[("detail", &e.detail)],
        )));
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
            format_bytes_for(state.language, meta.removable_bytes)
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
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_sanitizer_row",
            &[
                (
                    "candidates",
                    &tr_plural_fmt(
                        state.language,
                        "tui_p.sanitizer_candidates",
                        san.candidates.len(),
                        &[],
                    ),
                ),
                ("collisions", &san.collision_count.to_string()),
            ],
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
        tr(state.language, "tui_m.tools_video_elf_probe"),
        palette.title_style(),
    )));
    if let Some(hyg) = &state.media_elf_hygiene {
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui_m.tools_video_scan_summary",
            &[
                ("corrupt", &hyg.videos.corrupted_videos.len().to_string()),
                ("scanned", &hyg.videos.scanned_videos.to_string()),
                (
                    "elf",
                    &tr_plural_fmt(
                        state.language,
                        "tui_p.hygiene_elf_savings",
                        hyg.elf.non_stripped_binaries.len(),
                        &[(
                            "bytes",
                            &format_bytes_for(state.language, hyg.elf.total_strippable_bytes),
                        )],
                    ),
                ),
            ],
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn hygiene_profile_title(lang: Language, profile_name: &str) -> String {
    match profile_name {
        "daily-safe" => tr(lang, "hygiene.profile_daily_safe").to_string(),
        "weekly-dev" => tr(lang, "hygiene.profile_weekly_dev").to_string(),
        "privacy-safe" => tr(lang, "hygiene.profile_privacy_safe").to_string(),
        "dev-cache-sweep" => tr(lang, "hygiene.profile_dev_cache_sweep").to_string(),
        _ => profile_name.to_string(),
    }
}

pub(super) fn hygiene_cadence_label(lang: Language, interval_hours: u64) -> String {
    match interval_hours {
        24 => tr(lang, "hygiene.cadence_daily").to_string(),
        72 => tr(lang, "hygiene.cadence_every_3d").to_string(),
        168 => tr(lang, "hygiene.cadence_weekly").to_string(),
        other => tr_fmt(
            lang,
            "tui_m.tools_hours_short",
            &[("hours", &other.to_string())],
        ),
    }
}

pub(super) fn format_hygiene_timestamp(raw: Option<&str>, fallback: &str) -> String {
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

pub(super) fn hygiene_step_label(lang: Language, step_id: &str) -> &'static str {
    match step_id {
        "mise_prune" => tr(lang, "hygiene.step_mise"),
        "go_clean_cache" => tr(lang, "hygiene.step_go"),
        "zig_moon_caches" => tr(lang, "hygiene.step_zig_moon"),
        "agent_scratch_and_global" => tr(lang, "hygiene.step_agent_global"),
        _ => tr(lang, "hygiene.included_steps"),
    }
}

pub(super) fn append_optimize_extra_sections(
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
            tr(lang, "tui.tools.auto_hygiene_profiles_scheduled_time"),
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
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "hygiene.safe_only_note")),
            Style::default().fg(palette.info),
        )));
        let cats = &broomie_core::HYGIENE_SCHEDULE_CATEGORIES;
        let cat_idx = clamp_index(state.hygiene_category_selected, cats.len());
        let mut cat_spans = vec![Span::styled(
            format!("  {}: ", tr(lang, "hygiene.categories_label")),
            palette.muted_style(),
        )];
        for (idx, &cat) in cats.iter().enumerate() {
            let active = prof.categories.contains(&cat);
            let marker = if active { "☑" } else { "☐" };
            let label = format!("{marker} {}", format_category_label(cat, lang));
            let style = if idx == cat_idx {
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
            } else if active {
                Style::default().fg(palette.success)
            } else {
                palette.muted_style()
            };
            cat_spans.push(Span::styled(label, style));
            cat_spans.push(Span::raw("  "));
        }
        lines.push(Line::from(cat_spans));
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "hygiene.tui_cat_hint")),
            Style::default().fg(palette.info),
        )));

        let (timer_lbl, timer_style) = match timer {
            Some(t) if t.installed && t.active == Some(true) => (
                format!("{} ({})", tr(lang, "hygiene.schedule_active"), t.backend),
                Style::default().fg(palette.success),
            ),
            Some(t) if t.installed => (
                tr_args(lang, "tui.tools.timer_on", &[&t.backend]),
                Style::default().fg(palette.success),
            ),
            _ => (
                tr(lang, "tui.tools.timer_off").to_string(),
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
        tr(lang, "tui.tools.g_cycle_profile_g_cadence"),
        Style::default().fg(palette.info),
    )));
    if let Some((prof_name, summary)) = &state.last_hygiene_summary {
        lines.push(Line::from(Span::styled(
            tr_plural_fmt(
                lang,
                "tui_p.tools_hygiene_last",
                summary.succeeded_count,
                &[
                    ("prof", prof_name),
                    ("bytes", &format_bytes_for(lang, summary.freed_bytes)),
                ],
            ),
            Style::default().fg(palette.success),
        )));
    }

    if matches!(state.profile.os, OsKind::MacOs { .. }) {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "tui.tools.macos_touch_id_sudo_pam"),
            palette.title_style(),
        )));
        let tid_line = match &state.touchid_status {
            Some(st) if st.enabled => tr(lang, "tui.tools.enabled_in_etc_pam_d"),
            Some(_) => tr(lang, "tui.tools.disabled_press_u_to_enable"),
            None => tr(lang, "tui.tools.press_u_toggle_touch_id"),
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
            tr(lang, "tui.tools.macos_universal_app_slimmer_arm64"),
            palette.title_style(),
        )));
        lines.push(Line::from(Span::styled(
            tr(lang, "tui.tools.z_scan_app_bundles_o"),
            Style::default().fg(palette.info),
        )));
        if !state.slim_candidates.is_empty() {
            let total_reclaim: u64 = state
                .slim_candidates
                .iter()
                .filter(|c| c.skipped_reason.is_none())
                .fold(0u64, |acc, c| acc.saturating_add(c.reclaimable_bytes));
            lines.push(Line::from(Span::styled(
                tr_plural_fmt(
                    lang,
                    "tui_p.tools_slim_candidates",
                    state.slim_candidates.len(),
                    &[("bytes", &format_bytes_for(lang, total_reclaim))],
                ),
                Style::default().fg(palette.warning),
            )));
            for cand in state.slim_candidates.iter().take(4) {
                lines.push(Line::from(format!(
                    "  • {} ({})",
                    cand.app_name,
                    format_bytes_for(lang, cand.reclaimable_bytes)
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
                tr_plural_fmt(
                    lang,
                    "tui_p.tools_slimmed_apps",
                    ok,
                    &[(
                        "bins",
                        &tr_plural_fmt(lang, "tui_p.count_binaries", bins, &[]),
                    )],
                ),
                Style::default().fg(palette.success),
            )));
        }
    }
}
