use broomie_core::analyzer::{McpBaselineStatus, McpFindingCategory, McpSecuritySeverity};
use broomie_core::monitor::{AgentNode, AgentState, McpAlertSeverity, McpViolationKind};
use broomie_core::{Language, ProposalVerifyStatus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Wrap};
use tui_tree_widget::{Tree, TreeItem};

use crate::app::{
    AgentTreeItemsCache, AgentTreeItemsCacheKey, AgentsSubView, AppState, FocusPane,
    agent_node_or_descendant_matches, clamp_index,
};
use crate::components::widgets::{
    agent_state_badge, compute_viewport_window, format_agent_role_label, format_bytes_for,
    format_compact_bytes, format_pids_label, format_ports_label, glyphs, render_inline_search_bar,
    render_subview_strip, render_windowed_list,
};
use crate::i18n::{format_datetime, tr, tr_args, tr_fmt, tr_plural_fmt};
use crate::theme::ThemePalette;

/// Renders `[9] Agents`: Command Center 2.0 (`Live Tree`, `Usage & Cost`, `MCP Security`,
/// `Flight & Firewall`, `Proposals`), plus toggleable `[g]` Supported Agents (40+) overlay.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }

    let body_area = if area.height >= 8 {
        let palette = state.palette();
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(3)])
            .split(area);
        let visible = AgentsSubView::visible_list(state.ui_mode());
        let sub_labels: Vec<&str> = visible
            .iter()
            .map(|s| match s {
                AgentsSubView::Agents => tr(state.language, "agents.tab_live_tree"),
                AgentsSubView::UsageCost => tr(state.language, "agents.tab_usage_cost"),
                AgentsSubView::McpSecurity => tr(state.language, "agents.tab_mcp_security"),
                AgentsSubView::FlightRecorder => tr(state.language, "agents.tab_flight_recorder"),
                AgentsSubView::Proposals => tr(state.language, "agents.tab_proposals"),
            })
            .collect();
        let active_idx = visible
            .iter()
            .position(|&s| s == state.agents_subview)
            .unwrap_or(0);
        let right_badge = {
            let lbl = if state.agents_catalog_open {
                format!(
                    " [g] {} ",
                    tr(state.language, "agents.supported_catalog_close")
                )
            } else {
                format!(
                    " [g] {} ",
                    tr(state.language, "agents.supported_catalog_btn")
                )
            };
            Some(Span::styled(
                lbl,
                if state.agents_catalog_open {
                    palette.pill_accent_style()
                } else {
                    palette.elevated_surface_style()
                },
            ))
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
        rows[1]
    } else {
        area
    };

    let show_split_inspector = state.last_layout_tier.shows_inspector();
    if state.agents_catalog_open {
        if !show_split_inspector {
            if state.focus_pane == FocusPane::Inspector {
                state.list_body_area = Rect::default();
                render_inspector_pane(frame, body_area, state, true);
            } else {
                render_catalog_pane(frame, body_area, state);
            }
            return;
        }
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(body_area);
        render_catalog_pane(frame, cols[0], state);
        render_inspector_pane(frame, cols[1], state, false);
        return;
    }

    match state.agents_subview {
        AgentsSubView::Agents => {
            if !show_split_inspector {
                if state.focus_pane == FocusPane::Inspector {
                    state.list_body_area = Rect::default();
                    render_inspector_pane(frame, body_area, state, true);
                } else {
                    render_tree_pane(frame, body_area, state);
                }
                return;
            }

            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
                .split(body_area);

            render_tree_pane(frame, cols[0], state);
            render_inspector_pane(frame, cols[1], state, false);
        }
        AgentsSubView::UsageCost => {
            render_usage_cost(frame, body_area, state, show_split_inspector)
        }
        AgentsSubView::McpSecurity => {
            render_mcp_security(frame, body_area, state, show_split_inspector)
        }
        AgentsSubView::FlightRecorder => {
            render_flight_recorder(frame, body_area, state, show_split_inspector)
        }
        AgentsSubView::Proposals => render_proposals(frame, body_area, state, show_split_inspector),
    }
}

fn render_tree_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    if state.agents_catalog_open {
        render_catalog_pane(frame, area, state);
        return;
    }
    let total_nodes = state.agent_total_count();
    let matched_nodes = if searching {
        state.flattened_agents().len()
    } else {
        total_nodes
    };

    let total_lbl = tr(state.language, "gui.monitor.total_short");
    let catalog_lbl = tr(state.language, "tui_m.agents_catalog");
    let dry_reap_lbl = tr(state.language, "tui_m.agents_dry_reap");
    let title = if let Some(snap) = &state.agents {
        tr_fmt(
            state.language,
            "tui_m.agents_header_summary",
            &[
                ("title", tr(state.language, "agents.title")),
                ("total_val", &snap.total_agents.to_string()),
                ("total_lbl", total_lbl),
                ("a", &snap.active_count.to_string()),
                ("z", &snap.zombie_count.to_string()),
                ("o", &snap.orphan_count.to_string()),
                ("r", &snap.runaway_count.to_string()),
                ("catalog", catalog_lbl),
                ("dry_reap", dry_reap_lbl),
            ],
        )
    } else {
        format!(" {} [g] {catalog_lbl} ", tr(state.language, "agents.title"))
    };

    let border_style = if state.focus_pane == FocusPane::Master && !state.flight_firewall_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };

    let tree_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = tree_block.inner(area);
    frame.render_widget(tree_block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let body_area = if searching && inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            matched_nodes,
            total_nodes,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    let body_area = if body_area.height >= 4 {
        let dir = state.resolved_supported_agents();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let summary_spans = vec![
            Span::styled(
                format!("{}: ", tr(state.language, "agents.supported.title")),
                palette.muted_style(),
            ),
            Span::styled(
                format!(
                    "{} {}",
                    dir.total_supported,
                    tr(state.language, "agents.supported.summary_supported")
                ),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" · ", palette.muted_style()),
            Span::styled(
                format!(
                    "{} {}",
                    dir.active_count,
                    tr(state.language, "agents.supported.summary_active")
                ),
                Style::default().fg(palette.success),
            ),
            Span::styled(" · ", palette.muted_style()),
            Span::styled(
                format!(
                    "{} {}",
                    dir.running_count,
                    tr(state.language, "agents.supported.summary_running")
                ),
                Style::default().fg(palette.info),
            ),
        ];
        let supported_line = Line::from(summary_spans);
        frame.render_widget(Paragraph::new(supported_line), chunks[0]);
        chunks[1]
    } else {
        body_area
    };

    let body_area = if let Some(q) = &state.agent_quotas
        && body_area.height >= 4
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let v_str = crate::i18n::tr_plural_fmt(
            state.language,
            "tui_p.quota.violations",
            q.violations.len(),
            &[],
        );
        let p_cnt = q.protected_items.len();
        let style = if q.violations.is_empty() {
            palette.pill_success_style()
        } else {
            palette.pill_warning_style()
        };
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(
                    " {}: {v_str} · {p_cnt} {} · [Q] ",
                    tr(state.language, "tui_m.quota.title"),
                    tr(state.language, "tui_m.quota.protected_label"),
                ),
                style,
            ))),
            chunks[0],
        );
        chunks[1]
    } else {
        body_area
    };

    let storm_alerts = state
        .agents
        .as_ref()
        .map(|s| s.duplicate_mcp_alerts.as_slice())
        .unwrap_or(&[]);
    let body_area = if !storm_alerts.is_empty() && body_area.height >= 3 {
        let first = &storm_alerts[0];
        let storm_txt = if storm_alerts.len() > 1 {
            format!(
                " {} {} ({}): {} x{} ({}) +{} ",
                g.warn,
                tr(state.language, "agents.duplicate_mcp_storm"),
                storm_alerts.len(),
                first.server_signature,
                first.pids.len(),
                format_compact_bytes(first.total_rss_bytes),
                storm_alerts.len() - 1
            )
        } else {
            format!(
                " {} {}: {} x{} ({}) ",
                g.warn,
                tr(state.language, "agents.duplicate_mcp_storm"),
                first.server_signature,
                first.pids.len(),
                format_compact_bytes(first.total_rss_bytes),
            )
        };
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                storm_txt,
                palette.pill_warning_style(),
            ))),
            chunks[0],
        );
        chunks[1]
    } else {
        body_area
    };

    let needle = state.search_input.value().trim().to_ascii_lowercase();
    let lang = state.language;
    let has_tree_items = if let Some(snap) = &state.agents {
        let key = AgentTreeItemsCacheKey {
            roots_ptr: snap.roots.as_ptr() as usize,
            roots_len: snap.roots.len(),
            captured_nanos: snap.captured_at.timestamp_nanos_opt().unwrap_or(0),
            total_agents: snap.total_agents,
            active_count: snap.active_count,
            zombie_count: snap.zombie_count,
            orphan_count: snap.orphan_count,
            runaway_count: snap.runaway_count,
            search_needle: needle.clone(),
            language: lang,
            theme_kind: state.theme_kind,
            no_color: state.no_color,
        };
        let mut cache = state.cached_agent_tree_items.borrow_mut();
        let hit = cache.as_ref().is_some_and(|c| c.key == key);
        if !hit {
            let items = build_agent_tree_items(&snap.roots, &needle, lang, &palette);
            #[cfg(test)]
            let rebuilds = cache.as_ref().map_or(0, |c| c.rebuilds).saturating_add(1);
            *cache = Some(AgentTreeItemsCache {
                key,
                items,
                #[cfg(test)]
                rebuilds,
            });
        }
        !cache.as_ref().is_some_and(|c| c.items.is_empty())
    } else {
        *state.cached_agent_tree_items.borrow_mut() = None;
        false
    };

    if !has_tree_items {
        state.list_body_area = Rect::default();
        frame.render_widget(
            Paragraph::new(tr(state.language, "agents.empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            body_area,
        );
        return;
    }

    state.list_body_area = body_area;
    if let Some((path, _)) = state.selected_agent_tree_path() {
        state.agent_tree_state.select(path);
    }
    let cache_ref = state.cached_agent_tree_items.borrow();
    let tree_items = cache_ref
        .as_ref()
        .map(|c| c.items.as_slice())
        .unwrap_or(&[]);
    if let Ok(tree) = Tree::new(tree_items) {
        let highlight_sym = format!("{} ", g.arrow);
        let tree = tree
            .highlight_style(palette.highlight_style())
            .highlight_symbol(&highlight_sym);
        frame.render_stateful_widget(tree, body_area, &mut state.agent_tree_state);
    }
}

fn render_inspector_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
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
            format!(" {} ", tr(state.language, "agents.detail")),
            palette.title_style(),
        )));
    let detail_inner = detail_block.inner(area);
    frame.render_widget(detail_block, area);

    if detail_inner.width == 0 || detail_inner.height == 0 {
        return;
    }

    let flat = state.flattened_agents();
    if state.agents_catalog_open {
        let catalog = state.filtered_agent_catalog();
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
        if let Some(entry) = catalog.get(
            state
                .agents_catalog_selected
                .min(catalog.len().saturating_sub(1)),
        ) {
            let cat_lbl = tr(state.language, entry.agent.category.i18n_key());
            let status_lbl = tr(state.language, entry.status.i18n_key());
            let caps: Vec<&str> = entry
                .agent
                .capabilities
                .iter()
                .map(|c| tr(state.language, c.i18n_key()))
                .collect();
            let hint = tr(state.language, &entry.agent.hint_key);
            let stats_line = tr_args(
                state.language,
                "tui.agents.running_storage_entries",
                &[
                    &entry.running_process_count.to_string(),
                    &entry.detected_storage_count.to_string(),
                    &format_bytes_for(state.language, entry.detected_storage_bytes),
                ],
            );
            let caps_line = tr_args(
                state.language,
                "tui.agents.capabilities",
                &[&caps.join(", ")],
            );
            lines.extend([
                Line::from(Span::styled(
                    entry.agent.display_name.to_string(),
                    palette.title_style(),
                )),
                Line::from(format!(
                    "ID: {} · {} · {}",
                    entry.agent.id, cat_lbl, status_lbl
                )),
                Line::from(stats_line),
                Line::from(caps_line),
                Line::from(hint.to_string()),
            ]);
        } else {
            let empty_msg = tr(state.language, "tui.agents.no_matching_coding_agents");
            lines.push(Line::from(Span::styled(empty_msg, palette.muted_style())));
        }
        super::render_inspector_paragraph(frame, detail_inner, lines, state, None);
        return;
    }
    if let Some((_, node)) = flat.get(state.agent_selected.min(flat.len().saturating_sub(1))) {
        let role_label = format_agent_role_label(node.role, state.language);
        let ports_label = format_ports_label(&node.listening_ports);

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

        // Anomaly callout banner + state-scoped action hints
        match node.state {
            AgentState::TrueZombie => {
                let msg = tr_args(
                    state.language,
                    "tui.agents.truezombie_defunct_child_awaiting_pa",
                    &[g.error],
                );
                lines.push(Line::from(Span::styled(msg, palette.pill_danger_style())));
                let hint_z = tr(state.language, "tui.agents.z_reap_parent_x_graceful");
                lines.push(Line::from(Span::styled(
                    hint_z,
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(""));
            }
            AgentState::OrphanedHelper => {
                let msg = tr_args(
                    state.language,
                    "tui.agents.orphanedhelper_parent_process_exited",
                    &[g.warn],
                );
                lines.push(Line::from(Span::styled(msg, palette.pill_warning_style())));
                let hint_o = tr(state.language, "tui.agents.x_graceful_kill_x_force");
                lines.push(Line::from(Span::styled(
                    hint_o,
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(""));
            }
            AgentState::Runaway => {
                let msg = tr_args(
                    state.language,
                    "tui.agents.runaway_exceeded_cpu_ram_safety",
                    &[g.error],
                );
                lines.push(Line::from(Span::styled(msg, palette.pill_danger_style())));
                let hint_r = tr(state.language, "tui.agents.x_graceful_kill_x_force");
                lines.push(Line::from(Span::styled(
                    hint_r,
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(""));
            }
            AgentState::Active => {
                let msg = tr_args(
                    state.language,
                    "tui.agents.active_healthy_agent_process",
                    &[g.active],
                );
                lines.push(Line::from(Span::styled(
                    msg,
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )));
                let hint_a = tr(state.language, "tui.agents.x_graceful_kill_x_force_2");
                lines.push(Line::from(Span::styled(hint_a, palette.muted_style())));
                lines.push(Line::from(""));
            }
        }

        let (lbl_harness, lbl_proc, lbl_state, lbl_reason, lbl_ports, lbl_res, age_lbl, wt_lbl) = (
            tr(state.language, "tui.agents.harness"),
            tr(state.language, "tui.agents.process"),
            tr(state.language, "tui.agents.state"),
            tr(state.language, "tui.agents.reason"),
            tr(state.language, "tui.agents.ports"),
            tr(state.language, "tui.agents.resources"),
            tr(state.language, "tui.agents.age"),
            tr(state.language, "tui.agents.worktree"),
        );
        lines.extend([
            Line::from(vec![
                Span::styled(lbl_harness, palette.muted_style()),
                Span::raw(format!("{} ({role_label})", node.harness_id)),
            ]),
            Line::from(vec![
                Span::styled(lbl_proc, palette.muted_style()),
                Span::styled(
                    node.name.clone(),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    tr(state.language, "tui_m.agents_pid_ppid_label"),
                    palette.muted_style(),
                ),
                Span::raw(format!(
                    "{} / {}",
                    node.pid,
                    node.ppid.map_or("—".to_string(), |p| p.to_string())
                )),
            ]),
            Line::from(vec![
                Span::styled(lbl_state, palette.muted_style()),
                agent_state_badge(node.state, state.language, &palette),
            ]),
            Line::from(vec![
                Span::styled(lbl_reason, palette.muted_style()),
                Span::raw(node.reason.clone()),
            ]),
            Line::from(vec![
                Span::styled(
                    tr(state.language, "tui_m.agents_cwd_label"),
                    palette.muted_style(),
                ),
                Span::raw(
                    node.cwd
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "—".to_string()),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    tr(state.language, "tui_m.agents_git_label"),
                    palette.muted_style(),
                ),
                Span::raw(format!(
                    "{}{}",
                    node.git_branch.as_deref().unwrap_or("—"),
                    if node.is_git_worktree { wt_lbl } else { "" }
                )),
            ]),
            Line::from(vec![
                Span::styled(lbl_ports, palette.muted_style()),
                Span::raw(ports_label),
            ]),
            Line::from(vec![
                Span::styled(lbl_res, palette.muted_style()),
                Span::raw(tr_fmt(
                    state.language,
                    "tui_m.agents_res_line",
                    &[
                        ("cpu", &format!("{:.1}", node.cpu_percent)),
                        ("mem", &format_bytes_for(state.language, node.memory_bytes)),
                        ("age_lbl", age_lbl),
                        ("secs", &node.age_secs.to_string()),
                    ],
                )),
            ]),
        ]);

        if let Some(snap) = &state.agents
            && !snap.duplicate_mcp_alerts.is_empty()
        {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    " {} {} ({}) ",
                    g.warn,
                    tr(state.language, "agents.duplicate_mcp_storm"),
                    snap.duplicate_mcp_alerts.len()
                ),
                palette.pill_warning_style(),
            )));
            for alert in &snap.duplicate_mcp_alerts {
                lines.push(Line::from(vec![
                    Span::styled("  • ", Style::default().fg(palette.warning)),
                    Span::styled(
                        format!("{} x{} ", alert.server_signature, alert.pids.len()),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "({}, {})",
                            format_bytes_for(state.language, alert.total_rss_bytes),
                            alert.harnesses.join(", ")
                        ),
                        palette.muted_style(),
                    ),
                ]));
            }
        }

        if let Some(report) = &state.last_reap_report {
            lines.push(Line::from(""));
            let reap_msg = tr_args(
                state.language,
                "tui.agents.last_reap_attempted_reaped_protected",
                &[
                    &format_pids_label(&report.attempted_pids),
                    &format_pids_label(&report.reaped_pids),
                    &format_pids_label(&report.skipped_protected_pids),
                ],
            );
            lines.push(Line::from(Span::styled(
                reap_msg,
                Style::default().fg(palette.info),
            )));
        }

        super::render_inspector_paragraph(frame, detail_inner, lines, state, None);
    } else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "agents.empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            detail_inner,
        );
    }
}

fn build_agent_tree_items<'a>(
    nodes: &[AgentNode],
    needle: &str,
    lang: Language,
    palette: &ThemePalette,
) -> Vec<TreeItem<'a, u32>> {
    let mut out = Vec::new();
    for node in nodes {
        if !agent_node_or_descendant_matches(node, needle) {
            continue;
        }
        let children = build_agent_tree_items(&node.children, needle, lang, palette);
        let ports = if node.listening_ports.is_empty() {
            String::new()
        } else {
            format!(" · :{}", format_ports_label(&node.listening_ports))
        };
        let role_label = format_agent_role_label(node.role, lang);
        let line = Line::from(vec![
            agent_state_badge(node.state, lang, palette),
            Span::raw(" "),
            Span::styled(format!("{} ", node.name), Style::default().fg(palette.fg)),
            Span::styled(
                format!(
                    "({} · {} · {:.1}% · {}{})",
                    node.pid,
                    role_label,
                    node.cpu_percent,
                    format_compact_bytes(node.memory_bytes),
                    ports
                ),
                palette.muted_style(),
            ),
        ]);
        if children.is_empty() {
            out.push(TreeItem::new_leaf(node.pid, line));
        } else if let Ok(item) = TreeItem::new(node.pid, line, children) {
            out.push(item);
        }
    }
    out
}

fn render_catalog_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let entries = state.filtered_agent_catalog();
    let total_supported = state.supported_agent_catalog_total();
    let row_count = entries.len();
    let border_style = if state.focus_pane == FocusPane::Master && !state.flight_firewall_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(
        " {} ({row_count}/{total_supported}) · [g] {} ",
        tr(state.language, "agents.supported_catalog_title"),
        tr(state.language, "agents.supported_catalog_close"),
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }
    let body_area = if searching && inner.height >= 2 {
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
            total_supported,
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
        state.agents_catalog_list_state.select(None);
        return;
    }
    state.list_body_area = body_area;
    let selected_idx = state.agents_catalog_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.agents_catalog_list_state.offset(),
        body_area.height as usize,
        row_count,
    );
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| entries.get(i))
        .map(|entry| {
            let run_tag = if entry.running_process_count > 0 {
                tr_fmt(
                    state.language,
                    "tui_m.agents_run_tag",
                    &[("count", &entry.running_process_count.to_string())],
                )
            } else if entry.detected_storage_bytes > 0 {
                format!("[{}] ", format_compact_bytes(entry.detected_storage_bytes))
            } else {
                "[—] ".to_string()
            };
            let cat_lbl = tr(state.language, entry.agent.category.i18n_key());
            ListItem::new(Line::from(vec![
                Span::styled(
                    run_tag,
                    if entry.running_process_count > 0 {
                        Style::default().fg(palette.success)
                    } else {
                        palette.muted_style()
                    },
                ),
                Span::raw(format!("{} ({cat_lbl})", entry.agent.display_name)),
            ]))
        })
        .collect();
    drop(entries);
    render_windowed_list(
        frame,
        body_area,
        items,
        start,
        Some(selected_idx),
        &mut state.agents_catalog_list_state,
        palette.highlight_style(),
        "▶ ",
    );
    let _ = row_count;
}

fn render_usage_cost(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    show_split_inspector: bool,
) {
    if !show_split_inspector {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_usage_inspector(frame, area, state, true);
        } else {
            render_usage_master(frame, area, state);
        }
        return;
    }
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_usage_master(frame, cols[0], state);
    render_usage_inspector(frame, cols[1], state, false);
}

fn render_usage_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Master && !state.flight_firewall_focused {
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
            format!(" {} ", tr(lang, "agent_usage.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }
    let Some(report) = &state.agent_usage else {
        state.list_body_area = Rect::default();
        state.agent_usage_list_state.select(None);
        frame.render_widget(
            Paragraph::new(format!(
                "{} ([s] {})",
                tr(lang, "agent_usage.empty"),
                tr(lang, "agent_usage.scan_btn")
            ))
            .wrap(Wrap { trim: false })
            .style(palette.muted_style()),
            inner,
        );
        return;
    };

    let mut summary_lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "agent_usage.estimated_usd")),
                palette.muted_style(),
            ),
            Span::styled(
                format!("${:.4} ", report.totals.estimated_usd),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("· "),
            Span::styled(
                format!("{}: ", tr(lang, "agent_usage.total_tokens")),
                palette.muted_style(),
            ),
            Span::raw(format!("{} ", report.totals.total_tokens)),
            Span::raw("· "),
            Span::styled(
                format!("{}: ", tr(lang, "agent_usage.cache_hit_pct")),
                palette.muted_style(),
            ),
            Span::styled(
                format!("{:.1}%", report.totals.prompt_cache_hit_ratio_pct),
                Style::default().fg(palette.info),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "agent_usage.rolling_window_title")),
                palette.muted_style(),
            ),
            Span::raw(tr_fmt(
                lang,
                "tui_m.agents_rolling_window_line",
                &[
                    ("win", &format!("{:.4}", report.rolling_window.window_usd)),
                    (
                        "usd_hr",
                        &format!("{:.2}", report.rolling_window.burn_rate_usd_per_hour),
                    ),
                    (
                        "tok_min",
                        &format!("{:.0}", report.rolling_window.burn_rate_tokens_per_min),
                    ),
                ],
            )),
            Span::raw(" · "),
            Span::styled(
                if report.mcp_bloat_alerts.is_empty() {
                    tr(lang, "agent_usage.widget_bloat_none").to_string()
                } else {
                    tr_plural_fmt(
                        lang,
                        "tui_p.mcp_bloat_alerts",
                        report.mcp_bloat_alerts.len(),
                        &[],
                    )
                },
                if report.mcp_bloat_alerts.is_empty() {
                    palette.muted_style()
                } else {
                    palette.pill_warning_style()
                },
            ),
        ]),
    ];

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(1)])
        .split(inner);
    summary_lines.push(Line::from(Span::styled(
        format!("{}:", tr(lang, "agent_usage.by_harness")),
        palette.title_style(),
    )));
    frame.render_widget(Paragraph::new(summary_lines), chunks[0]);

    let row_count = report.by_harness.len();
    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.agent_usage_list_state.select(None);
        return;
    }
    state.list_body_area = chunks[1];
    let selected = state.agent_usage_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.agent_usage_list_state.offset(),
        chunks[1].height as usize,
        row_count,
    );
    let rows: Vec<ListItem<'_>> = state
        .agent_usage
        .as_ref()
        .map(|rep| {
            (start..end)
                .filter_map(|i| rep.by_harness.get(i))
                .map(|h| {
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!("{:<12} ", h.harness_id),
                            Style::default()
                                .fg(palette.accent)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("${:.4} ", h.totals.estimated_usd),
                            Style::default().fg(palette.success),
                        ),
                        Span::raw(tr_fmt(
                            lang,
                            "tui_m.agents_harness_usage_stats",
                            &[
                                ("tok", &h.totals.total_tokens.to_string()),
                                (
                                    "cache",
                                    &format!("{:.1}", h.totals.prompt_cache_hit_ratio_pct),
                                ),
                                (
                                    "files",
                                    &tr_plural_fmt(lang, "tui_p.count_files", h.file_count, &[]),
                                ),
                            ],
                        )),
                    ]))
                })
                .collect()
        })
        .unwrap_or_default();
    render_windowed_list(
        frame,
        chunks[1],
        rows,
        start,
        Some(selected),
        &mut state.agent_usage_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_usage_inspector(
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
            format!(" {} ", tr(lang, "agent_usage.rolling_window_title")),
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
    let Some(report) = &state.agent_usage else {
        lines.push(Line::from(Span::styled(
            tr(lang, "agent_usage.empty"),
            palette.muted_style(),
        )));
        super::render_inspector_paragraph(frame, inner, lines, state, None);
        return;
    };
    lines.extend([
        Line::from(format!(
            "{}: {} · {}: {}",
            tr(lang, "agent_usage.input_tokens"),
            report.totals.input_tokens,
            tr(lang, "agent_usage.output_tokens"),
            report.totals.output_tokens,
        )),
        Line::from(format!(
            "{}: {} · {}: {}",
            tr(lang, "agent_usage.cache_create_tokens"),
            report.totals.cache_create_tokens,
            tr(lang, "agent_usage.cache_read_tokens"),
            report.totals.cache_read_tokens,
        )),
        Line::from(format!(
            "{}: {} · {}",
            tr(lang, "agent_usage.eta_limit"),
            report
                .rolling_window
                .estimated_minutes_to_limit
                .map_or_else(
                    || "—".to_string(),
                    |m| tr_fmt(lang, "tui_m.agents_eta_mins", &[("m", &m.to_string())]),
                ),
            tr_plural_fmt(
                lang,
                "tui_p.unpriced_models_count",
                usize::try_from(report.unpriced_model_count).unwrap_or(usize::MAX),
                &[],
            ),
        )),
    ]);
    if !report.by_project.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "agent_usage.by_project"),
            palette.title_style(),
        )));
        for p in report.by_project.iter().take(6) {
            lines.push(Line::from(tr_fmt(
                lang,
                "tui_m.agents_project_usage_line",
                &[
                    ("path", &p.project_path),
                    ("harness", &p.harness_id),
                    ("usd", &format!("{:.4}", p.totals.estimated_usd)),
                    ("tok", &p.totals.total_tokens.to_string()),
                ],
            )));
        }
    }
    if !report.by_day.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "agent_usage.by_day"),
            palette.title_style(),
        )));
        for d in report.by_day.iter().take(5) {
            lines.push(Line::from(tr_fmt(
                lang,
                "tui_m.agents_day_usage_line",
                &[
                    ("day", &d.day),
                    ("usd", &format!("{:.4}", d.totals.estimated_usd)),
                    ("tok", &d.totals.total_tokens.to_string()),
                    (
                        "cache",
                        &format!("{:.1}", d.totals.prompt_cache_hit_ratio_pct),
                    ),
                ],
            )));
        }
    }
    if !report.mcp_bloat_alerts.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "agent_usage.mcp_bloat_title"),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )));
        for a in report.mcp_bloat_alerts.iter().take(5) {
            lines.push(Line::from(format!(
                "  • {} ({}): {}",
                a.harness_id, a.session_id, a.reason
            )));
        }
    }
    if !report.mcp_context_tax.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "mcp_tax.title"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        for srv in report.mcp_context_tax.iter().take(8) {
            lines.push(Line::from(format!(
                "  • [{}] {}: {} tools · {} tok ({:.0}%) · ${:.2}/wk",
                srv.harness_id,
                srv.server_name,
                srv.tools_count,
                srv.turn1_schema_tokens,
                srv.share_of_harness_pct,
                srv.estimated_weekly_usd,
            )));
        }
    }
    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn render_mcp_security(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    show_split_inspector: bool,
) {
    if !show_split_inspector {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_mcp_inspector(frame, area, state, true);
        } else {
            render_mcp_master(frame, area, state);
        }
        return;
    }
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_mcp_master(frame, cols[0], state);
    render_mcp_inspector(frame, cols[1], state, false);
}

fn render_mcp_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Master && !state.flight_firewall_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let live_tag = if state.mcp_probe_live_schemas {
        tr(lang, "tui.agents.on")
    } else {
        tr(lang, "tui.agents.off")
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} · [v] {}: {live_tag} ",
                tr(lang, "mcp_sec.title"),
                tr(lang, "tui.agents.live_schema"),
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }
    let Some(report) = &state.mcp_security else {
        state.list_body_area = Rect::default();
        state.mcp_sec_list_state.select(None);
        frame.render_widget(
            Paragraph::new(format!(
                "{} ([s] {})",
                tr(lang, "mcp_sec.empty"),
                tr(lang, "mcp_sec.audit_btn")
            ))
            .wrap(Wrap { trim: false })
            .style(palette.muted_style()),
            inner,
        );
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(1)])
        .split(inner);
    let summary = Line::from(vec![
        Span::styled(
            tr_fmt(
                lang,
                "tui.agents.mcp_summary_crit_high",
                &[
                    ("crit", &report.critical_count.to_string()),
                    ("high", &report.high_count.to_string()),
                ],
            ),
            if report.critical_count > 0 || report.high_count > 0 {
                palette.pill_danger_style()
            } else {
                palette.pill_success_style()
            },
        ),
        Span::raw(tr_fmt(
            lang,
            "tui.agents.mcp_summary_rest",
            &[
                ("med", &report.medium_count.to_string()),
                ("low", &report.low_count.to_string()),
                ("servers", &report.servers.len().to_string()),
                ("skills", &report.scanned_skill_files.to_string()),
            ],
        )),
    ]);
    let hint_line = Line::from(Span::styled(
        format!(
            "[p] {} · [m] {} · [v] {}",
            tr(lang, "mcp_sec.pin_approve_btn"),
            tr(lang, "mcp_sec.keychain_migrate_btn"),
            tr(lang, "mcp_sec.probe_live_toggle")
        ),
        palette.muted_style(),
    ));
    frame.render_widget(Paragraph::new(vec![summary, hint_line]), chunks[0]);

    let (use_findings, row_count) = if !report.findings.is_empty() {
        (true, report.findings.len())
    } else {
        (false, report.servers.len())
    };
    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.mcp_sec_list_state.select(None);
        return;
    }
    state.list_body_area = chunks[1];
    let selected = state.mcp_sec_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.mcp_sec_list_state.offset(),
        chunks[1].height as usize,
        row_count,
    );
    let items: Vec<ListItem<'_>> = state
        .mcp_security
        .as_ref()
        .map(|rep| {
            if use_findings {
                (start..end)
                    .filter_map(|i| rep.findings.get(i))
                    .map(|f| {
                        let (sev_lbl, sev_style) = match f.severity {
                            McpSecuritySeverity::Critical => {
                                (tr(lang, "tui_m.mcp_sev_crit"), palette.pill_danger_style())
                            }
                            McpSecuritySeverity::High => {
                                (tr(lang, "tui_m.mcp_sev_high"), palette.pill_warning_style())
                            }
                            McpSecuritySeverity::Medium => (
                                tr(lang, "tui_m.mcp_sev_med"),
                                Style::default().fg(palette.warning),
                            ),
                            McpSecuritySeverity::Low => {
                                (tr(lang, "tui_m.mcp_sev_low"), palette.muted_style())
                            }
                        };
                        let cat_lbl = match f.category {
                            McpFindingCategory::RugPullDrift => tr(lang, "mcp_sec.rug_pull_badge"),
                            McpFindingCategory::UnpinnedDynamicLauncher => {
                                tr(lang, "mcp_sec.unpinned_launcher_badge")
                            }
                            McpFindingCategory::UnicodeSteganography => {
                                tr(lang, "mcp_sec.unicode_bidi_badge")
                            }
                            McpFindingCategory::ToolPoisoning
                            | McpFindingCategory::SkillPoisoning => {
                                tr(lang, "mcp_sec.prompt_injection_badge")
                            }
                            McpFindingCategory::ToxicDataFlowAlert => {
                                tr(lang, "mcp_sec.toxic_alert_badge")
                            }
                            McpFindingCategory::PlaintextSecretInConfig => {
                                tr(lang, "mcp_sec.keychain_migrate_btn")
                            }
                        };
                        ListItem::new(Line::from(vec![
                            Span::styled(format!(" {sev_lbl} "), sev_style),
                            Span::raw(format!(
                                " [{cat_lbl}] {} — {}",
                                f.server_name.as_deref().unwrap_or(&f.rule_id),
                                f.detail
                            )),
                        ]))
                    })
                    .collect()
            } else {
                (start..end)
                    .filter_map(|i| rep.servers.get(i))
                    .map(|srv| {
                        let (badge, style) = match srv.baseline_status {
                            McpBaselineStatus::PinnedMatch => (
                                tr(lang, "mcp_sec.baseline_pinned"),
                                palette.pill_success_style(),
                            ),
                            McpBaselineStatus::Drifted => (
                                tr(lang, "mcp_sec.rug_pull_badge"),
                                palette.pill_danger_style(),
                            ),
                            McpBaselineStatus::Unpinned => {
                                (tr(lang, "mcp_sec.baseline_unpinned"), palette.muted_style())
                            }
                        };
                        ListItem::new(Line::from(vec![
                            Span::styled(format!(" {badge} "), style),
                            Span::raw(tr_fmt(
                                lang,
                                "tui_m.mcp_server_tools_line",
                                &[
                                    ("name", &srv.server_name),
                                    ("source", &srv.harness_source),
                                    (
                                        "tools",
                                        &tr_plural_fmt(
                                            lang,
                                            "tui_p.count_tools",
                                            usize::try_from(srv.tools_count).unwrap_or(usize::MAX),
                                            &[],
                                        ),
                                    ),
                                ],
                            )),
                        ]))
                    })
                    .collect()
            }
        })
        .unwrap_or_default();
    render_windowed_list(
        frame,
        chunks[1],
        items,
        start,
        Some(selected),
        &mut state.mcp_sec_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_mcp_inspector(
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
            format!(" {} ", tr(lang, "mcp_sec.rug_pull_title")),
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
    let Some(report) = &state.mcp_security else {
        lines.push(Line::from(Span::styled(
            tr(lang, "mcp_sec.empty"),
            palette.muted_style(),
        )));
        super::render_inspector_paragraph(frame, inner, lines, state, None);
        return;
    };
    if !report.findings.is_empty() {
        let idx = state
            .mcp_sec_selected
            .min(report.findings.len().saturating_sub(1));
        let f = &report.findings[idx];
        lines.extend([
            Line::from(Span::styled(
                f.detail.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(format!(
                "{}: {} · {}",
                tr(lang, "quarantine.rule_label"),
                f.rule_id,
                f.path.display()
            )),
            Line::from(format!(
                "{}: {}",
                tr(lang, "tui.agents.fix_label"),
                f.remediation
            )),
        ]);
    }
    if let Some(srv_id) = state.selected_mcp_server_id()
        && let Some(srv) = report.servers.iter().find(|s| s.server_id == srv_id)
    {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "mcp_sec.entrypoint_blake3"),
            srv.entrypoint_blake3
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "mcp_sec.schema_blake3"),
            srv.schema_blake3.as_deref().unwrap_or("—")
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "mcp_sec.lockfile_blake3"),
            srv.lockfile_blake3.as_deref().unwrap_or("—")
        )));
    }
    if !report.toxic_flows.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "mcp_sec.toxic_matrix_title"),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )));
        for tf in &report.toxic_flows {
            lines.push(Line::from(format!(
                "  [{}] {}: {}",
                tf.profile_scope, tf.attack_chain_summary, tf.remediation
            )));
        }
    }
    if let Some(mig) = &state.last_mcp_migration {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "{}: {} -> {} ({})",
                mig.server_name, mig.env_var, mig.keychain_service, mig.rewritten_command
            ),
            Style::default().fg(palette.success),
        )));
        lines.push(Line::from(Span::styled(
            tr(lang, "mcp_sec.secret_run_note"),
            palette.muted_style(),
        )));
    }
    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn render_flight_recorder(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    show_split_inspector: bool,
) {
    if !show_split_inspector {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_flight_inspector(frame, area, state, true);
        } else {
            render_flight_master(frame, area, state);
        }
        return;
    }
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_flight_master(frame, cols[0], state);
    render_flight_inspector(frame, cols[1], state, false);
}

fn render_flight_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Master && !state.flight_firewall_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let term_tag = if state.flight_terminate_on_rewind {
        tr(lang, "tui.agents.on")
    } else {
        tr(lang, "tui.agents.off")
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} · [v] {}: {term_tag} ",
                tr(lang, "flight.title"),
                tr(lang, "tui.agents.terminate_on_rewind"),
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
        .constraints([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(6),
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                tr(lang, "flight.recorder_desc"),
                palette.muted_style(),
            )),
            Line::from(Span::styled(
                format!(
                    "[p] {} · [R] {} · [f] {} · [x] {}",
                    tr(lang, "flight.cow_checkpoint_btn"),
                    tr(lang, "flight.rewind_btn"),
                    tr(lang, "firewall.sample_btn"),
                    tr(lang, "firewall.isolate_reap_btn"),
                ),
                Style::default().fg(palette.info),
            )),
        ]),
        chunks[0],
    );

    if state.flight_sessions.is_empty() {
        state.list_body_area = Rect::default();
        state.flight_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "flight.empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            chunks[1],
        );
    } else {
        state.list_body_area = chunks[1];
        let total = state.flight_sessions.len();
        let selected = clamp_index(state.flight_selected, total);
        let (start, end) = compute_viewport_window(
            Some(selected),
            state.flight_list_state.offset(),
            chunks[1].height as usize,
            total,
        );
        let items: Vec<ListItem<'_>> = (start..end)
            .filter_map(|i| state.flight_sessions.get(i))
            .map(|s| {
                let status_lbl = match s.status.as_str() {
                    "rewound" => tr(lang, "flight.status_rewound"),
                    "closed" => tr(lang, "flight.status_closed"),
                    _ => tr(lang, "flight.status_recording"),
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{status_lbl}] "),
                        Style::default().fg(palette.accent),
                    ),
                    Span::raw(tr_fmt(
                        lang,
                        "tui_m.flight_session_row",
                        &[
                            ("harness", &s.harness_id),
                            ("pid", &s.pid.to_string()),
                            (
                                "files",
                                &tr_plural_fmt(
                                    lang,
                                    "tui_p.count_files",
                                    s.checkpoint_file_count,
                                    &[],
                                ),
                            ),
                            ("bytes", &format_compact_bytes(s.checkpoint_total_bytes)),
                            ("usd", &format!("{:.3}", s.estimated_usd)),
                        ],
                    )),
                ]))
            })
            .collect();
        render_windowed_list(
            frame,
            chunks[1],
            items,
            start,
            Some(selected),
            &mut state.flight_list_state,
            palette.highlight_style(),
            "▶ ",
        );
    }

    let fw_len = state.mcp_firewall.as_ref().map_or(0, |r| r.alerts.len());
    let fw_title = format!(" {} ({fw_len}) ", tr(lang, "firewall.title"));
    let fw_border_style = if state.focus_pane == FocusPane::Master && state.flight_firewall_focused
    {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let fw_block = Block::default()
        .borders(Borders::TOP)
        .border_style(fw_border_style)
        .title(Line::from(Span::styled(fw_title, palette.title_style())));
    let fw_inner = fw_block.inner(chunks[2]);
    frame.render_widget(fw_block, chunks[2]);
    if fw_len > 0 && fw_inner.width > 0 && fw_inner.height > 0 {
        state.flight_firewall_body_area = fw_inner;
        let fw_sel = clamp_index(state.firewall_selected, fw_len);
        let (fw_start, fw_end) = compute_viewport_window(
            Some(fw_sel),
            state.firewall_list_state.offset(),
            fw_inner.height as usize,
            fw_len,
        );
        let fw_items: Vec<ListItem<'_>> = state
            .mcp_firewall
            .as_ref()
            .map(|fw| {
                (fw_start..fw_end)
                    .filter_map(|i| fw.alerts.get(i))
                    .map(|a| {
                        let sev_style = match a.severity {
                            McpAlertSeverity::Critical => palette.pill_danger_style(),
                            McpAlertSeverity::High => palette.pill_warning_style(),
                            McpAlertSeverity::Medium => Style::default().fg(palette.warning),
                        };
                        let kind_lbl = match a.violation_kind {
                            McpViolationKind::SensitiveCredentialRead => {
                                tr(lang, "firewall.cred_read_alert")
                            }
                            McpViolationKind::UnexpectedPublicOutboundSocket => {
                                tr(lang, "firewall.outbound_socket_alert")
                            }
                            McpViolationKind::UnexpectedShellSpawn => {
                                tr(lang, "firewall.shell_spawn_alert")
                            }
                        };
                        ListItem::new(Line::from(vec![
                            Span::styled(
                                format!(" {} ", tr(lang, "firewall.alert_badge")),
                                sev_style,
                            ),
                            Span::raw(format!(
                                " {} (PID {}) [{kind_lbl}] -> {}",
                                a.server_name, a.mcp_pid, a.target
                            )),
                        ]))
                    })
                    .collect()
            })
            .unwrap_or_default();
        render_windowed_list(
            frame,
            fw_inner,
            fw_items,
            fw_start,
            Some(fw_sel),
            &mut state.firewall_list_state,
            palette.highlight_style(),
            "▶ ",
        );
    } else {
        state.flight_firewall_body_area = Rect::default();
        state.firewall_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "firewall.empty")).style(palette.muted_style()),
            fw_inner,
        );
    }
}

fn render_flight_inspector(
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
            format!(" {} ", tr(lang, "flight.blast_radius_title")),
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
    if let Some(sess) = state.flight_sessions.get(
        state
            .flight_selected
            .min(state.flight_sessions.len().saturating_sub(1)),
    ) {
        lines.extend([
            Line::from(Span::styled(
                format!("{} ({})", sess.session_id, sess.harness_id),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(format!(
                "{}: {} · {}: ${:.4}",
                tr(lang, "flight.blast_tokens"),
                sess.total_tokens,
                tr(lang, "flight.blast_usd"),
                sess.estimated_usd
            )),
            Line::from(format!(
                "{}: {} · {}: {} · {}: {}",
                tr(lang, "flight.blast_disk"),
                format_bytes_for(lang, sess.disk_written_bytes),
                tr(lang, "flight.blast_sockets"),
                sess.outbound_sockets,
                tr(lang, "flight.blast_files"),
                sess.files_mutated
            )),
            Line::from(format!(
                "{}: {}",
                tr(lang, "flight.autonomy_flags_label"),
                if sess.autonomy_flags.is_empty() {
                    "—".to_string()
                } else {
                    sess.autonomy_flags.join(", ")
                }
            )),
            Line::from(format!(
                "{}: {}",
                tr(lang, "tui_m.agents_cwd_label")
                    .trim_end()
                    .trim_end_matches(':'),
                sess.cwd
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "—".to_string())
            )),
            Line::from(sess.summary.clone()),
        ]);
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "flight.empty"),
            palette.muted_style(),
        )));
    }
    if let Some(rw) = &state.last_flight_rewind {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_plural_fmt(
                lang,
                "tui_p.flight_rewind_done",
                rw.restored_count,
                &[("id", &rw.session_id)],
            ),
            Style::default().fg(palette.success),
        )));
    }
    if let Some(fw) = &state.mcp_firewall
        && let Some(alert) = fw.alerts.get(
            state
                .firewall_selected
                .min(fw.alerts.len().saturating_sub(1)),
        )
    {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "firewall.title"),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(format!(
            "{} (PID {}) · {}",
            alert.server_name, alert.mcp_pid, alert.detail
        )));
        lines.push(Line::from(Span::styled(
            format!(
                "{}: {}",
                tr(lang, "tui.agents.hint_label"),
                alert.remediation_hint
            ),
            palette.muted_style(),
        )));
    }
    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn render_proposals(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    show_split_inspector: bool,
) {
    if !show_split_inspector {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_proposals_inspector(frame, area, state, true);
        } else {
            render_proposals_master(frame, area, state);
        }
        return;
    }
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_proposals_master(frame, cols[0], state);
    render_proposals_inspector(frame, cols[1], state, false);
}

fn render_proposals_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Master && !state.flight_firewall_focused {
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
            format!(" {} ", tr(lang, "proposal.title")),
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
        .constraints([Constraint::Length(2), Constraint::Min(1)])
        .split(inner);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                tr(lang, "proposal.readonly_mcp_hint"),
                palette.muted_style(),
            )),
            Line::from(Span::styled(
                format!(
                    "[n] {} · [v] {} · [D] {} · [Enter/p] {}",
                    tr(lang, "proposal.create_btn"),
                    tr(lang, "proposal.verify_btn"),
                    tr(lang, "proposal.dry_run_btn"),
                    tr(lang, "proposal.approve_apply_btn"),
                ),
                Style::default().fg(palette.info),
            )),
        ]),
        chunks[0],
    );

    if state.signed_proposals.is_empty() {
        state.list_body_area = Rect::default();
        state.proposal_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "proposal.empty"))
                .wrap(Wrap { trim: false })
                .style(palette.muted_style()),
            chunks[1],
        );
        return;
    }
    state.list_body_area = chunks[1];
    let total = state.signed_proposals.len();
    let selected = clamp_index(state.proposal_selected, total);
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.proposal_list_state.offset(),
        chunks[1].height as usize,
        total,
    );
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| state.signed_proposals.get(i))
        .map(|p| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("[{}] ", p.signature_kind),
                    Style::default().fg(palette.accent),
                ),
                Span::raw(tr_fmt(
                    lang,
                    "tui_m.proposal_row",
                    &[
                        ("uri", &p.uri),
                        (
                            "items",
                            &tr_plural_fmt(lang, "tui_p.count_items", p.plan.items.len(), &[]),
                        ),
                        ("bytes", &format_bytes_for(lang, p.plan.total_bytes)),
                        ("summary", &p.summary),
                    ],
                )),
            ]))
        })
        .collect();
    render_windowed_list(
        frame,
        chunks[1],
        items,
        start,
        Some(selected),
        &mut state.proposal_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_proposals_inspector(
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
            format!(" {} ", tr(lang, "proposal.uri_label")),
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
    if let Some(p) = state.signed_proposals.get(
        state
            .proposal_selected
            .min(state.signed_proposals.len().saturating_sub(1)),
    ) {
        lines.extend([
            Line::from(Span::styled(
                p.uri.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(format!(
                "{}: {} · {}: {}",
                tr(lang, "proposal.signature_kind"),
                p.signature_kind,
                tr(lang, "proposal.source_tool"),
                p.source_tool
            )),
            Line::from(tr_fmt(
                lang,
                "tui_m.proposal_expires_line",
                &[
                    ("label", tr(lang, "proposal.expires_at")),
                    ("exp", &format_datetime(lang, p.expires_at)),
                    (
                        "items",
                        &tr_plural_fmt(lang, "tui_p.count_items", p.plan.items.len(), &[]),
                    ),
                    ("bytes", &format_bytes_for(lang, p.plan.total_bytes)),
                ],
            )),
            Line::from(p.summary.clone()),
        ]);
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "proposal.empty"),
            palette.muted_style(),
        )));
    }
    if let Some(insp) = &state.last_proposal_inspection {
        lines.push(Line::from(""));
        let (verdict, style) = match insp.status {
            ProposalVerifyStatus::Verified => (
                tr(lang, "proposal.mac_verified"),
                palette.pill_success_style(),
            ),
            ProposalVerifyStatus::UnsignedNoDeviceKey => (
                tr(lang, "proposal.mac_unverified_readonly"),
                palette.pill_warning_style(),
            ),
            ProposalVerifyStatus::Expired => (
                tr(lang, "proposal.expired_warning"),
                palette.pill_warning_style(),
            ),
            ProposalVerifyStatus::SignatureMismatch | ProposalVerifyStatus::HashMismatch => (
                tr(lang, "proposal.tampered_warning"),
                palette.pill_danger_style(),
            ),
        };
        lines.push(Line::from(Span::styled(format!(" {verdict} "), style)));
    }
    super::render_inspector_paragraph(frame, inner, lines, state, None);
}
