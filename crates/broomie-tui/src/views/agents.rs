use broomie_core::monitor::{AgentNode, AgentState};
use broomie_core::{Language, resolve_supported_coding_agents};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph, Wrap};
use tui_tree_widget::{Tree, TreeItem};

use crate::app::{AppState, FocusPane, agent_node_or_descendant_matches};
use crate::components::widgets::{
    agent_state_badge, format_agent_role_label, format_bytes, format_compact_bytes,
    format_pids_label, format_ports_label, glyphs, render_inline_search_bar,
    render_scrollable_paragraph,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders `[6] Agents`: Coding Agent Harness tree + MCP/Browser/LSP children,
/// inline `/search`, responsive Inspector with anomaly callouts and state-scoped `[x]`/`[X]`/`[z]`/`[R]` hints.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        return;
    }

    let show_split_inspector = state.last_layout_tier.shows_inspector();
    if !show_split_inspector {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_inspector_pane(frame, area, state, true);
        } else {
            render_tree_pane(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    render_tree_pane(frame, cols[0], state);
    render_inspector_pane(frame, cols[1], state, false);
}

fn render_tree_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_nodes = state.agent_total_count();
    let matched_nodes = state.flattened_agents().len();

    if state.agents_catalog_open {
        render_catalog_pane(frame, area, state);
        return;
    }

    let total_lbl = match state.language {
        Language::En => "total",
        Language::Vi => "tổng",
    };
    let title = if let Some(snap) = &state.agents {
        format!(
            " {} ({} {total_lbl} · A:{} Z:{} O:{} R:{}) [g] Catalog [D] Dry-Reap ",
            tr(state.language, "agents.title"),
            snap.total_agents,
            snap.active_count,
            snap.zombie_count,
            snap.orphan_count,
            snap.runaway_count
        )
    } else {
        format!(" {} [g] Catalog ", tr(state.language, "agents.title"))
    };

    let border_style = if state.focus_pane == FocusPane::Master {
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
        let clean_items = state
            .scan_summary
            .as_ref()
            .map_or(&[][..], |s| s.items.as_slice());
        let dir = resolve_supported_coding_agents(
            state.agents.as_ref(),
            state.agent_storage.as_ref(),
            clean_items,
            state.secret_hygiene.as_ref(),
        );
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let supported_line = Line::from(vec![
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
        ]);
        frame.render_widget(Paragraph::new(supported_line), chunks[0]);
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
    let tree_items = state
        .agents
        .as_ref()
        .map(|snap| build_agent_tree_items(&snap.roots, &needle, lang, &palette))
        .unwrap_or_default();

    if tree_items.is_empty() {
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
    if let Ok(tree) = Tree::new(&tree_items) {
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
            let hint = match state.language {
                broomie_core::Language::En => entry.agent.hint_en.as_str(),
                broomie_core::Language::Vi => entry.agent.hint_vi.as_str(),
            };
            let stats_line = match state.language {
                broomie_core::Language::En => format!(
                    "Running: {} · Storage entries: {} ({})",
                    entry.running_process_count,
                    entry.detected_storage_count,
                    format_bytes(entry.detected_storage_bytes)
                ),
                broomie_core::Language::Vi => format!(
                    "Đang chạy: {} · Mục lưu trữ: {} ({})",
                    entry.running_process_count,
                    entry.detected_storage_count,
                    format_bytes(entry.detected_storage_bytes)
                ),
            };
            let caps_line = match state.language {
                broomie_core::Language::En => format!("Capabilities: {}", caps.join(", ")),
                broomie_core::Language::Vi => format!("Khả năng: {}", caps.join(", ")),
            };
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
            let empty_msg = match state.language {
                broomie_core::Language::En => "No matching coding agents.",
                broomie_core::Language::Vi => "Không có coding agent phù hợp.",
            };
            lines.push(Line::from(Span::styled(empty_msg, palette.muted_style())));
        }
        let max_scroll = render_scrollable_paragraph(
            frame,
            detail_inner,
            lines,
            &mut state.inspector_scroll,
            None,
        );
        state.inspector_max_scroll = Some(max_scroll);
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
                let msg = match state.language {
                    Language::En => format!(
                        " {} TrueZombie — defunct child awaiting parent reap ",
                        g.error
                    ),
                    Language::Vi => format!(
                        " {} TrueZombie — tiến trình chết chờ tiến trình cha thu hồi ",
                        g.error
                    ),
                };
                lines.push(Line::from(Span::styled(msg, palette.pill_danger_style())));
                let hint_z = match state.language {
                    Language::En => "[z] Reap Parent  [x] Graceful Kill  [X] Force Tree",
                    Language::Vi => "[z] Thu hồi tiến trình cha  [x] Dừng êm  [X] Buộc dừng cây",
                };
                lines.push(Line::from(Span::styled(
                    hint_z,
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(""));
            }
            AgentState::OrphanedHelper => {
                let msg = match state.language {
                    Language::En => format!(" {} OrphanedHelper — parent process exited ", g.warn),
                    Language::Vi => {
                        format!(" {} Tiến trình mồ côi — tiến trình cha đã thoát ", g.warn)
                    }
                };
                lines.push(Line::from(Span::styled(msg, palette.pill_warning_style())));
                let hint_o = match state.language {
                    Language::En => "[x] Graceful Kill  [X] Force Tree  [R] Reap All Orphans",
                    Language::Vi => "[x] Dừng êm  [X] Buộc dừng cây  [R] Dọn toàn bộ mồ côi",
                };
                lines.push(Line::from(Span::styled(
                    hint_o,
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(""));
            }
            AgentState::Runaway => {
                let msg = match state.language {
                    Language::En => {
                        format!(" {} Runaway — exceeded CPU/RAM safety threshold ", g.error)
                    }
                    Language::Vi => format!(" {} Quá tải — vượt ngưỡng CPU/RAM an toàn ", g.error),
                };
                lines.push(Line::from(Span::styled(msg, palette.pill_danger_style())));
                let hint_r = match state.language {
                    Language::En => "[x] Graceful Kill  [X] Force Tree  [R] Reap All Orphans",
                    Language::Vi => "[x] Dừng êm  [X] Buộc dừng cây  [R] Dọn toàn bộ mồ côi",
                };
                lines.push(Line::from(Span::styled(
                    hint_r,
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(""));
            }
            AgentState::Active => {
                let msg = match state.language {
                    Language::En => format!("{} Active — healthy agent process", g.active),
                    Language::Vi => {
                        format!("{} Đang chạy — tiến trình hoạt động bình thường", g.active)
                    }
                };
                lines.push(Line::from(Span::styled(
                    msg,
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )));
                let hint_a = match state.language {
                    Language::En => "[x] Graceful Kill  [X] Force Tree",
                    Language::Vi => "[x] Dừng êm  [X] Buộc dừng cây",
                };
                lines.push(Line::from(Span::styled(hint_a, palette.muted_style())));
                lines.push(Line::from(""));
            }
        }

        let (lbl_harness, lbl_proc, lbl_state, lbl_reason, lbl_ports, lbl_res, age_lbl, wt_lbl) =
            match state.language {
                Language::En => (
                    "Harness:    ",
                    "Process:    ",
                    "State:      ",
                    "Reason:     ",
                    "Ports:      ",
                    "Resources:  ",
                    "age",
                    " (worktree)",
                ),
                Language::Vi => (
                    "Công cụ:    ",
                    "Tiến trình: ",
                    "Trạng thái: ",
                    "Lý do:      ",
                    "Cổng mạng:  ",
                    "Tài nguyên: ",
                    "tuổi",
                    " (worktree)",
                ),
            };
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
                Span::styled("PID / PPID: ", palette.muted_style()),
                Span::raw(format!(
                    "{} / {}",
                    node.pid,
                    node.ppid.map_or("—".to_string(), |p| p.to_string())
                )),
            ]),
            Line::from(vec![
                Span::styled(lbl_state, palette.muted_style()),
                agent_state_badge(node.state, &palette),
            ]),
            Line::from(vec![
                Span::styled(lbl_reason, palette.muted_style()),
                Span::raw(node.reason.clone()),
            ]),
            Line::from(vec![
                Span::styled("CWD:        ", palette.muted_style()),
                Span::raw(
                    node.cwd
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "—".to_string()),
                ),
            ]),
            Line::from(vec![
                Span::styled("Git:        ", palette.muted_style()),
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
                Span::raw(format!(
                    "{:.1}% CPU · {} · {age_lbl} {}s",
                    node.cpu_percent,
                    format_bytes(node.memory_bytes),
                    node.age_secs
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
                            format_bytes(alert.total_rss_bytes),
                            alert.harnesses.join(", ")
                        ),
                        palette.muted_style(),
                    ),
                ]));
            }
        }

        if let Some(report) = &state.last_reap_report {
            lines.push(Line::from(""));
            let reap_msg = match state.language {
                Language::En => format!(
                    "Last Reap: attempted {}, reaped {}, protected {}",
                    format_pids_label(&report.attempted_pids),
                    format_pids_label(&report.reaped_pids),
                    format_pids_label(&report.skipped_protected_pids),
                ),
                Language::Vi => format!(
                    "Thu hồi gần nhất: đã thử {}, thu hồi {}, được bảo vệ {}",
                    format_pids_label(&report.attempted_pids),
                    format_pids_label(&report.reaped_pids),
                    format_pids_label(&report.skipped_protected_pids),
                ),
            };
            lines.push(Line::from(Span::styled(
                reap_msg,
                Style::default().fg(palette.info),
            )));
        }

        let max_scroll = render_scrollable_paragraph(
            frame,
            detail_inner,
            lines,
            &mut state.inspector_scroll,
            None,
        );
        state.inspector_max_scroll = Some(max_scroll);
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
            agent_state_badge(node.state, palette),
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
    let row_count = entries.len();
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(
        " {} ({row_count}/41) · [g] Live Tree ",
        tr(state.language, "agents.supported.title")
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
            41,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };
    if entries.is_empty() {
        state.list_body_area = Rect::default();
        state.agents_catalog_list_state.select(None);
        return;
    }
    state.list_body_area = body_area;
    let selected_idx = state.agents_catalog_selected.min(row_count - 1);
    let items: Vec<ListItem<'_>> = entries
        .iter()
        .map(|entry| {
            let run_tag = if entry.running_process_count > 0 {
                format!("[RUN {}] ", entry.running_process_count)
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
    let mut ls = std::mem::take(&mut state.agents_catalog_list_state);
    ls.select(Some(selected_idx));
    frame.render_stateful_widget(
        List::new(items)
            .highlight_style(palette.highlight_style())
            .highlight_symbol("▶ "),
        body_area,
        &mut ls,
    );
    state.agents_catalog_list_state = ls;
}
