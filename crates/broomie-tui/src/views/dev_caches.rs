use broomie_core::cleaners::CleanerCategory;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, Paragraph, Row, Table};

use crate::app::AppState;
use crate::components::widgets::{activity_badge, checkbox_span, format_bytes, risk_badge};
use crate::i18n::tr;

/// Renders `[3] Dev Caches`: Global Toolchain Caches & `$HOME` Project Artifacts
/// with `[Stale]`/`[Recent]`/`[Active]` activity badges and `Select Safe` shortcut.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(2)])
        .split(area);

    let items = state.dev_items();
    let items_len = items.len();
    let global_cnt = items
        .iter()
        .filter(|i| {
            matches!(
                i.category,
                CleanerCategory::DevGlobal | CleanerCategory::AiAgent
            )
        })
        .count();
    let proj_cnt = items
        .iter()
        .filter(|i| i.category == CleanerCategory::DevProject)
        .count();
    let table_rows: Vec<Row<'_>> = items
        .iter()
        .map(|item| {
            let is_sel = state.selected_item_ids.contains(&item.id);
            let is_locked = item.requires_elevation.is_some();
            let label = if is_locked {
                format!("{} [Admin]", item.label)
            } else {
                item.label.clone()
            };
            Row::new(vec![
                Cell::from(Line::from(checkbox_span(is_sel, is_locked, &palette))),
                Cell::from(Line::from(activity_badge(
                    item.activity.as_ref(),
                    state.language,
                    &palette,
                ))),
                Cell::from(Line::from(risk_badge(item.risk, &palette))),
                Cell::from(label),
                Cell::from(format_bytes(item.size_bytes)),
                Cell::from(item.path.display().to_string()),
            ])
        })
        .collect();

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({items_len} · {}: {global_cnt}, {}: {proj_cnt}) ",
                tr(state.language, "dev.title"),
                tr(state.language, "dev.global"),
                tr(state.language, "dev.projects"),
            ),
            palette.title_style(),
        )));

    if items_len == 0 {
        let inner = block.inner(rows[0]);
        state.list_body_area = Rect::default();
        state.dev_table_state.select(None);
        frame.render_widget(block, rows[0]);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan")).style(palette.muted_style()),
            inner,
        );
    } else {
        let inner = block.inner(rows[0]);
        state.list_body_area = Rect::new(
            inner.x,
            inner.y.saturating_add(1),
            inner.width,
            inner.height.saturating_sub(1),
        );
        let selected_idx = state.dev_selected.min(items_len - 1);
        let header = Row::new(vec![
            Cell::from("Sel"),
            Cell::from("Status"),
            Cell::from("Risk"),
            Cell::from("Artifact"),
            Cell::from("Size"),
            Cell::from("Path"),
        ])
        .style(palette.title_style());

        let mut table_state = std::mem::take(&mut state.dev_table_state);
        table_state.select(Some(selected_idx));

        let table = Table::new(
            table_rows,
            [
                Constraint::Length(5),
                Constraint::Length(18),
                Constraint::Length(11),
                Constraint::Percentage(28),
                Constraint::Length(11),
                Constraint::Min(20),
            ],
        )
        .header(header)
        .block(block)
        .row_highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
        frame.render_stateful_widget(table, rows[0], &mut table_state);
        state.dev_table_state = table_state;
    }

    let hint = Paragraph::new(Line::from(Span::styled(
        tr(state.language, "dev.select_safe"),
        Style::default().fg(palette.fg_muted),
    )));
    frame.render_widget(hint, rows[1]);
}
