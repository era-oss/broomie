use broomie_core::monitor::AgentNode;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use tui_tree_widget::{Tree, TreeItem};

use crate::app::{AppState, agent_node_or_descendant_matches};
use crate::components::widgets::{agent_state_badge, format_bytes};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders `[6] Agents`: Coding Agent Harness tree + MCP/Browser/LSP children,
/// CWD/Git branch/Port/4-state badge/CPU/RAM, `[k]`/`[K]`/`[z]`/`[R]` reap actions.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(2)])
        .split(area);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(rows[0]);

    let title = if let Some(snap) = &state.agents {
        format!(
            " {} ({} total · A:{} Z:{} O:{} R:{}) ",
            tr(state.language, "agents.title"),
            snap.total_agents,
            snap.active_count,
            snap.zombie_count,
            snap.orphan_count,
            snap.runaway_count
        )
    } else {
        format!(" {} ", tr(state.language, "agents.title"))
    };

    let tree_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));

    let needle = state.search_input.value().trim().to_ascii_lowercase();
    let tree_items = state
        .agents
        .as_ref()
        .map(|snap| build_agent_tree_items(&snap.roots, &needle, &palette))
        .unwrap_or_default();

    if tree_items.is_empty() {
        let inner = tree_block.inner(cols[0]);
        state.list_body_area = Rect::default();
        frame.render_widget(tree_block, cols[0]);
        frame.render_widget(
            Paragraph::new(tr(state.language, "agents.empty")).style(palette.muted_style()),
            inner,
        );
    } else {
        state.list_body_area = tree_block.inner(cols[0]);
        if let Some((path, _)) = state.selected_agent_tree_path() {
            state.agent_tree_state.select(path);
        }
        if let Ok(tree) = Tree::new(&tree_items) {
            let tree = tree
                .block(tree_block)
                .highlight_style(palette.highlight_style())
                .highlight_symbol("▶ ");
            frame.render_stateful_widget(tree, cols[0], &mut state.agent_tree_state);
        } else {
            frame.render_widget(tree_block, cols[0]);
        }
    }

    // Inspector pane
    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "agents.detail")),
            palette.title_style(),
        )));
    let detail_inner = detail_block.inner(cols[1]);
    frame.render_widget(detail_block, cols[1]);

    let flat = state.flattened_agents();
    if let Some((_, node)) = flat.get(state.agent_selected.min(flat.len().saturating_sub(1))) {
        let mut lines = vec![
            Line::from(vec![
                Span::styled("Harness: ", palette.muted_style()),
                Span::raw(format!("{} ({:?})", node.harness_id, node.role)),
            ]),
            Line::from(vec![
                Span::styled("PID / PPID: ", palette.muted_style()),
                Span::raw(format!(
                    "{} / {}",
                    node.pid,
                    node.ppid.map_or("?".to_string(), |p| p.to_string())
                )),
            ]),
            Line::from(vec![
                Span::styled("State: ", palette.muted_style()),
                agent_state_badge(node.state, &palette),
            ]),
            Line::from(vec![
                Span::styled("Reason: ", palette.muted_style()),
                Span::raw(node.reason.clone()),
            ]),
            Line::from(vec![
                Span::styled("CWD: ", palette.muted_style()),
                Span::raw(
                    node.cwd
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "—".to_string()),
                ),
            ]),
            Line::from(vec![
                Span::styled("Git: ", palette.muted_style()),
                Span::raw(format!(
                    "{}{}",
                    node.git_branch.as_deref().unwrap_or("—"),
                    if node.is_git_worktree {
                        " (worktree)"
                    } else {
                        ""
                    }
                )),
            ]),
            Line::from(vec![
                Span::styled("Ports: ", palette.muted_style()),
                Span::raw(format!("{:?}", node.listening_ports)),
            ]),
            Line::from(vec![
                Span::styled("Resources: ", palette.muted_style()),
                Span::raw(format!(
                    "{:.1}% CPU · {} · age {}s",
                    node.cpu_percent,
                    format_bytes(node.memory_bytes),
                    node.age_secs
                )),
            ]),
        ];
        if let Some(report) = &state.last_reap_report {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "Last Reap: attempted {:?}, reaped {:?}, protected {:?}",
                    report.attempted_pids, report.reaped_pids, report.skipped_protected_pids
                ),
                Style::default().fg(palette.info),
            )));
        }
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }),
            detail_inner,
        );
    } else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "agents.empty")).style(palette.muted_style()),
            detail_inner,
        );
    }

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(state.language, "agents.actions"),
            palette.muted_style(),
        ))),
        rows[1],
    );
}

fn build_agent_tree_items<'a>(
    nodes: &[AgentNode],
    needle: &str,
    palette: &ThemePalette,
) -> Vec<TreeItem<'a, u32>> {
    let mut out = Vec::new();
    for node in nodes {
        if !agent_node_or_descendant_matches(node, needle) {
            continue;
        }
        let children = build_agent_tree_items(&node.children, needle, palette);
        let ports = if node.listening_ports.is_empty() {
            String::new()
        } else {
            format!(" :{:?}", node.listening_ports)
        };
        let line = Line::from(vec![
            agent_state_badge(node.state, palette),
            Span::raw(" "),
            Span::styled(format!("{} ", node.name), Style::default().fg(palette.fg)),
            Span::styled(
                format!(
                    "(PID {} · {:?} · {:.1}% CPU · {}{})",
                    node.pid,
                    node.role,
                    node.cpu_percent,
                    format_bytes(node.memory_bytes),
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
