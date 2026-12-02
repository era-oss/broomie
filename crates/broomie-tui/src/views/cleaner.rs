use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph, Wrap};

use crate::app::AppState;
use crate::components::widgets::{checkbox_span, format_bytes, risk_badge};
use crate::i18n::tr;

/// Renders `[2] Cleaner`: System, Browser, App & Privacy cleaner tree/list with checkboxes,
/// risk badges, elevation lock badges, and live safety preview panel.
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

    let items = state.cleaner_items();
    let items_len = items.len();
    let list_items: Vec<ListItem<'_>> = items
        .iter()
        .map(|item| {
            let is_sel = state.selected_item_ids.contains(&item.id);
            let is_locked = item.requires_elevation.is_some();
            let admin_tag = if is_locked {
                Span::styled(
                    " [Admin]",
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::raw("")
            };
            let active_tag = if !item.active_pids.is_empty() {
                Span::styled(" [ACTIVE] ", Style::default().fg(palette.danger))
            } else {
                Span::raw("")
            };
            ListItem::new(Line::from(vec![
                checkbox_span(is_sel, is_locked, &palette),
                risk_badge(item.risk, &palette),
                Span::raw(" "),
                Span::styled(
                    format!("[{:?}] ", item.category),
                    Style::default().fg(palette.info),
                ),
                Span::raw(item.label.clone()),
                admin_tag,
                active_tag,
                Span::styled(
                    format!(" ({})", format_bytes(item.size_bytes)),
                    palette.muted_style(),
                ),
            ]))
        })
        .collect();

    let list_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(
                " {} ({items_len}) ",
                tr(state.language, "cleaner.items_title"),
            ),
            palette.title_style(),
        )));

    // Preview panel lines computed before mutably borrowing `state`
    let preview_lines = items
        .get(state.cleaner_selected.min(items_len.saturating_sub(1)))
        .map(|item| {
            let mut lines = vec![
                Line::from(vec![
                    Span::styled("ID: ", palette.muted_style()),
                    Span::raw(item.id.clone()),
                ]),
                Line::from(vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "cleaner.path")),
                        palette.muted_style(),
                    ),
                    Span::raw(item.path.display().to_string()),
                ]),
                Line::from(vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "cleaner.size")),
                        palette.muted_style(),
                    ),
                    Span::styled(
                        format!(
                            "{} ({} {}: {})",
                            format_bytes(item.size_bytes),
                            item.file_count,
                            tr(state.language, "cleaner.files"),
                            item.cleaner_id
                        ),
                        Style::default().fg(palette.warning),
                    ),
                ]),
                Line::from(vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "cleaner.risk")),
                        palette.muted_style(),
                    ),
                    risk_badge(item.risk, &palette),
                ]),
                Line::from(vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "cleaner.method")),
                        palette.muted_style(),
                    ),
                    Span::raw(format!("{:?}", item.method)),
                ]),
            ];
            if let Some(plan) = &item.requires_elevation {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: {}",
                        tr(state.language, "cleaner.elevation_required"),
                        plan.display_command()
                    ),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )));
            }
            if !item.active_pids.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: PIDs {:?}",
                        tr(state.language, "cleaner.active_guard"),
                        item.active_pids
                    ),
                    Style::default().fg(palette.danger),
                )));
            }
            if let Some(notes) = &item.notes {
                lines.push(Line::from(vec![
                    Span::styled("Notes: ", palette.muted_style()),
                    Span::raw(notes.clone()),
                ]));
            }
            lines
        });
    drop(items);

    if items_len == 0 {
        let inner = list_block.inner(cols[0]);
        state.list_body_area = Rect::default();
        state.cleaner_list_state.select(None);
        frame.render_widget(list_block, cols[0]);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan")).style(palette.muted_style()),
            inner,
        );
    } else {
        state.list_body_area = list_block.inner(cols[0]);
        let selected_idx = state.cleaner_selected.min(items_len - 1);
        let mut list_state = std::mem::take(&mut state.cleaner_list_state);
        list_state.select(Some(selected_idx));
        let list = List::new(list_items)
            .block(list_block)
            .highlight_style(palette.highlight_style())
            .highlight_symbol("▶ ");
        frame.render_stateful_widget(list, cols[0], &mut list_state);
        state.cleaner_list_state = list_state;
    }

    // Preview panel
    let preview_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "cleaner.preview_title")),
            palette.title_style(),
        )));
    let preview_inner = preview_block.inner(cols[1]);
    frame.render_widget(preview_block, cols[1]);

    if let Some(lines) = preview_lines {
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }),
            preview_inner,
        );
    } else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan")).style(palette.muted_style()),
            preview_inner,
        );
    }

    let hint = Paragraph::new(Line::from(Span::styled(
        tr(state.language, "cleaner.select_hint"),
        palette.muted_style(),
    )));
    frame.render_widget(hint, rows[1]);
}
