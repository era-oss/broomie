use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, List, ListItem, Paragraph, Row, Table};

use crate::app::{AppState, DiskSubView};
use crate::components::widgets::format_bytes;
use crate::i18n::tr;

/// Renders `[4] Disk`: `ncdu`-style Disk Tree drill-down + Large/Old Files + BLAKE3 Duplicates & Hygiene.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(area);

    // Subview tabs
    let sub_tabs = [
        (DiskSubView::Tree, tr(state.language, "disk.tree")),
        (DiskSubView::LargeOld, tr(state.language, "disk.large_old")),
        (
            DiskSubView::Duplicates,
            tr(state.language, "disk.duplicates"),
        ),
    ];
    let sub_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style());
    let sub_inner = sub_block.inner(rows[0]);
    let mut sub_spans = Vec::new();
    let mut cursor_x = sub_inner.x;
    state.subview_bar_areas.clear();
    for (idx, (sub, label)) in sub_tabs.into_iter().enumerate() {
        let text = format!(" {label} ");
        let w = text.chars().count() as u16;
        if cursor_x < sub_inner.right() && sub_inner.height > 0 {
            let vis_w = w.min(sub_inner.right().saturating_sub(cursor_x));
            if vis_w > 0 {
                state
                    .subview_bar_areas
                    .push((idx, Rect::new(cursor_x, sub_inner.y, vis_w, 1)));
            }
        }
        cursor_x = cursor_x.saturating_add(w + 2);
        let style = if sub == state.disk_subview {
            Style::default()
                .fg(palette.highlight_fg)
                .bg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        sub_spans.push(Span::styled(text, style));
        sub_spans.push(Span::raw("  "));
    }
    frame.render_widget(
        Paragraph::new(Line::from(sub_spans)).block(sub_block),
        rows[0],
    );

    match state.disk_subview {
        DiskSubView::Tree => render_disk_tree(frame, rows[1], state),
        DiskSubView::LargeOld => render_large_old(frame, rows[1], state),
        DiskSubView::Duplicates => render_duplicates(frame, rows[1], state),
    }

    let hint_key = if state.disk_subview == DiskSubView::LargeOld {
        "disk.large_subview_hint"
    } else {
        "disk.subview_hint"
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(state.language, hint_key),
            palette.muted_style(),
        ))),
        rows[2],
    );
}

fn render_disk_tree(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let title = if let Some(node) = state.current_disk_node() {
        format!(
            " {} — {} ({}) ",
            tr(state.language, "disk.tree"),
            node.path.display(),
            format_bytes(node.size_bytes)
        )
    } else {
        format!(" {} ", tr(state.language, "disk.tree"))
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));

    let Some(node) = state.current_disk_node() else {
        let inner = block.inner(area);
        state.list_body_area = Rect::default();
        state.disk_tree_table_state.select(None);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new("No disk tree scanned yet. Press [s] to analyze.")
                .style(palette.muted_style()),
            inner,
        );
        return;
    };

    let total = node.size_bytes.max(1);
    let node_path_disp = node.path.display().to_string();
    let node_size = node.size_bytes;
    let node_files = node.file_count;
    let table_rows: Vec<Row<'_>> = state
        .filtered_disk_children()
        .iter()
        .map(|child| {
            let pct = (child.size_bytes as f64 / total as f64) * 100.0;
            let bar_len = ((pct / 100.0) * 16.0).round() as usize;
            let bar = format!(
                "[{}{}] {:5.1}%",
                "#".repeat(bar_len),
                " ".repeat(16usize.saturating_sub(bar_len)),
                pct
            );
            let kind = if child.is_dir { "/" } else { "" };
            Row::new(vec![
                Cell::from(format!("{}{}", child.name, kind)),
                Cell::from(format_bytes(child.size_bytes)),
                Cell::from(bar),
                Cell::from(format!("{} files", child.file_count)),
            ])
        })
        .collect();
    let row_count = table_rows.len();

    if row_count == 0 {
        let inner = block.inner(area);
        state.list_body_area = Rect::default();
        state.disk_tree_table_state.select(None);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(format!(
                "Leaf node: {} ({}, {} files)",
                node_path_disp,
                format_bytes(node_size),
                node_files
            )),
            inner,
        );
        return;
    }

    let inner = block.inner(area);
    state.list_body_area = Rect::new(
        inner.x,
        inner.y.saturating_add(1),
        inner.width,
        inner.height.saturating_sub(1),
    );
    let selected_idx = state.disk_selected.min(row_count - 1);

    let mut table_state = std::mem::take(&mut state.disk_tree_table_state);
    table_state.select(Some(selected_idx));
    let table = Table::new(
        table_rows,
        [
            Constraint::Percentage(38),
            Constraint::Length(12),
            Constraint::Length(26),
            Constraint::Min(12),
        ],
    )
    .header(Row::new(vec!["Entry", "Size", "Usage", "Files"]).style(palette.title_style()))
    .block(block)
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, area, &mut table_state);
    state.disk_tree_table_state = table_state;
}

fn format_threshold_label(mb: u64) -> String {
    if mb >= 1024 && mb.is_multiple_of(1024) {
        format!("{} GiB", mb / 1024)
    } else {
        format!("{mb} MiB")
    }
}

fn render_large_old(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let threshold_str = format_threshold_label(state.large_threshold_mb());
    let rows: Vec<Row<'_>> = state
        .filtered_large_files()
        .iter()
        .map(|entry| {
            let is_sel = state.selected_large_paths.contains(&entry.path);
            let check_cell = if is_sel {
                Cell::from(Span::styled(
                    "[✓]",
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ))
            } else {
                Cell::from(Span::styled("[ ]", palette.muted_style()))
            };
            Row::new(vec![
                check_cell,
                Cell::from(format_bytes(entry.size_bytes)),
                Cell::from(format!("{}d", entry.age_days)),
                Cell::from(entry.path.display().to_string()),
            ])
        })
        .collect();
    let row_count = rows.len();
    let sel_count = state.selected_large_paths.len();
    let sel_suffix = if sel_count > 0 {
        format!(", {sel_count} selected")
    } else {
        String::new()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" Large/Old (>= {threshold_str}) — [m] Cycle ({row_count}{sel_suffix}) "),
            palette.title_style(),
        )));

    if row_count == 0 {
        let inner = block.inner(area);
        state.list_body_area = Rect::default();
        state.disk_large_table_state.select(None);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(
                "No large/old files loaded. Press [s] to scan or [m] to cycle threshold.",
            )
            .style(palette.muted_style()),
            inner,
        );
        return;
    }

    let inner = block.inner(area);
    state.list_body_area = Rect::new(
        inner.x,
        inner.y.saturating_add(1),
        inner.width,
        inner.height.saturating_sub(1),
    );
    let selected_idx = state.disk_selected.min(row_count - 1);

    let mut table_state = std::mem::take(&mut state.disk_large_table_state);
    table_state.select(Some(selected_idx));
    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Length(12),
            Constraint::Length(8),
            Constraint::Min(20),
        ],
    )
    .header(Row::new(vec!["", "Size", "Age", "Path"]).style(palette.title_style()))
    .block(block)
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, area, &mut table_state);
    state.disk_large_table_state = table_state;
}

fn render_duplicates(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(area);

    let dup_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "disk.duplicates")),
            palette.title_style(),
        )));

    let items: Vec<ListItem<'_>> = state
        .filtered_duplicate_groups()
        .iter()
        .map(|g| {
            let short_hash: String = g.hash_hex.chars().take(10).collect();
            let first_path = g
                .paths
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("[{short_hash}] "),
                    Style::default().fg(palette.info),
                ),
                Span::raw(format!(
                    "{} x{} (wasted {}) ",
                    format_bytes(g.file_size),
                    g.paths.len(),
                    format_bytes(g.wasted_bytes)
                )),
                Span::styled(first_path, palette.muted_style()),
            ]))
        })
        .collect();
    if !items.is_empty() {
        state.list_body_area = dup_block.inner(cols[0]);
        let selected_idx = state.disk_selected.min(items.len() - 1);
        let mut list_state = std::mem::take(&mut state.disk_dupes_list_state);
        list_state.select(Some(selected_idx));
        let list = List::new(items)
            .block(dup_block)
            .highlight_style(palette.highlight_style())
            .highlight_symbol("▶ ");
        frame.render_stateful_widget(list, cols[0], &mut list_state);
        state.disk_dupes_list_state = list_state;
    } else {
        let inner = dup_block.inner(cols[0]);
        state.list_body_area = Rect::default();
        state.disk_dupes_list_state.select(None);
        frame.render_widget(dup_block, cols[0]);
        frame.render_widget(
            Paragraph::new("No duplicate groups found yet. Press [s] to scan.")
                .style(palette.muted_style()),
            inner,
        );
    }

    let hyg_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "disk.empty_broken")),
            palette.title_style(),
        )));
    let hyg_inner = hyg_block.inner(cols[1]);
    frame.render_widget(hyg_block, cols[1]);

    if let Some(hyg) = &state.hygiene {
        let mut lines = vec![
            Line::from(Span::styled(
                format!("Empty Dirs: {}", hyg.empty_dirs.len()),
                Style::default().fg(palette.warning),
            )),
            Line::from(Span::styled(
                format!("Broken Symlinks: {}", hyg.broken_symlinks.len()),
                Style::default().fg(palette.danger),
            )),
            Line::from(""),
        ];
        for p in hyg.empty_dirs.iter().take(5) {
            lines.push(Line::from(format!("  [empty] {}", p.display())));
        }
        for p in hyg.broken_symlinks.iter().take(5) {
            lines.push(Line::from(format!("  [broken] {}", p.display())));
        }
        frame.render_widget(Paragraph::new(lines), hyg_inner);
    }
}
