use broomie_core::Language;
use broomie_core::cleaners::{
    AgentStorageKind, AndroidGradleKind, CleanItem, CleanerCategory, ContainerRuntimeKind,
    ProjectActivityStatus, ToolchainStoreKind, VmDiskRuntime, XcodeArtifactKind,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph, Wrap};

use crate::app::{AiModelListRow, AppState, DevInfraRow, DevSubView, FocusPane, GitHygieneRow};
use crate::components::widgets::{
    activity_badge, checkbox_span_with, display_width, format_bytes, format_category_label,
    format_elevation_tool_label, format_method_label, fractional_bar, glyphs,
    render_inline_search_bar, render_scrollable_paragraph, render_subview_strip, risk_badge,
    truncate_display,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders `[3] Dev Caches`: 1-row subview strip (`Caches`, `AI Models`, `Agent Storage`,
/// `Git Hygiene`, `Dev Infra`) with responsive master-detail inspector panes.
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

    let (lbl_caches, lbl_ai, lbl_agents, lbl_git, lbl_infra) = match state.language {
        Language::En => (
            "Caches",
            "AI Models",
            "Agents Data",
            "Git Hygiene",
            "Dev Infra",
        ),
        Language::Vi => (
            "Cache Dev",
            "Mô hình AI",
            "Dữ liệu Agent",
            "Vệ sinh Git",
            "Hạ tầng Dev",
        ),
    };
    let sub_labels = [lbl_caches, lbl_ai, lbl_agents, lbl_git, lbl_infra];
    let active_idx = match state.dev_subview {
        DevSubView::Caches => 0,
        DevSubView::AiModels => 1,
        DevSubView::AgentStorage => 2,
        DevSubView::GitHygiene => 3,
        DevSubView::DevInfra => 4,
    };

    let right_badge = match state.dev_subview {
        DevSubView::Caches => None,
        DevSubView::AiModels => state.ai_models.as_ref().and_then(|inv| {
            let reclaim = inv
                .orphan_bytes
                .saturating_add(inv.duplicate_reclaimable_bytes);
            (reclaim > 0).then(|| {
                Span::styled(
                    format!(" {} ", format_bytes(reclaim)),
                    palette.pill_warning_style(),
                )
            })
        }),
        DevSubView::AgentStorage => state.agent_storage.as_ref().and_then(|rep| {
            (rep.total_bytes > 0).then(|| {
                Span::styled(
                    format!(" {} ", format_bytes(rep.total_bytes)),
                    palette.pill_secondary_style(),
                )
            })
        }),
        DevSubView::GitHygiene => state.git_hygiene.as_ref().and_then(|rep| {
            (rep.total_orphaned_worktree_bytes > 0).then(|| {
                Span::styled(
                    format!(" {} ", format_bytes(rep.total_orphaned_worktree_bytes)),
                    palette.pill_warning_style(),
                )
            })
        }),
        DevSubView::DevInfra => state.dev_infra.as_ref().and_then(|inv| {
            let total = inv
                .xcode
                .reclaimable_bytes
                .saturating_add(inv.containers.total_reclaimable_bytes);
            (total > 0).then(|| {
                Span::styled(
                    format!(" {} ", format_bytes(total)),
                    palette.pill_secondary_style(),
                )
            })
        }),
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

    let body = rows[1];
    let term_w = state.last_terminal_width.max(body.width);
    let show_split = term_w >= 136 || (state.focus_pane == FocusPane::Inspector && term_w >= 100);

    if show_split {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(body);
        render_master_for_subview(frame, cols[0], state);
        render_inspector_for_subview(frame, cols[1], state, false);
    } else if state.focus_pane == FocusPane::Inspector {
        state.list_body_area = Rect::default();
        render_inspector_for_subview(frame, body, state, true);
    } else {
        render_master_for_subview(frame, body, state);
    }
}

fn render_master_for_subview(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    match state.dev_subview {
        DevSubView::Caches => render_list_pane(frame, area, state),
        DevSubView::AiModels => render_ai_models_master(frame, area, state),
        DevSubView::AgentStorage => render_agent_storage_master(frame, area, state),
        DevSubView::GitHygiene => render_git_hygiene_master(frame, area, state),
        DevSubView::DevInfra => render_dev_infra_master(frame, area, state),
    }
}

fn render_inspector_for_subview(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    match state.dev_subview {
        DevSubView::Caches => render_inspector_pane(frame, area, state, compact_fullscreen),
        DevSubView::AiModels => render_ai_models_inspector(frame, area, state, compact_fullscreen),
        DevSubView::AgentStorage => {
            render_agent_storage_inspector(frame, area, state, compact_fullscreen)
        }
        DevSubView::GitHygiene => {
            render_git_hygiene_inspector(frame, area, state, compact_fullscreen)
        }
        DevSubView::DevInfra => render_dev_infra_inspector(frame, area, state, compact_fullscreen),
    }
}

fn render_list_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.dev_total_count();

    let (items_len, sel_count, sel_bytes, list_items, row_map, item_to_row) = {
        let items = state.dev_items();
        let items_len = items.len();
        let mut sel_count = 0usize;
        let mut sel_bytes = 0u64;
        let mut max_size = 1u64;
        for item in &items {
            max_size = max_size.max(item.size_bytes);
            if state.selected_item_ids.contains(&item.id) {
                sel_count += 1;
                sel_bytes = sel_bytes.saturating_add(item.size_bytes);
            }
        }

        let inner_w = area.width.saturating_sub(2) as usize;
        let content_w = inner_w.saturating_sub(2);

        let mut list_items = Vec::new();
        let mut row_map: Vec<Option<usize>> = Vec::new();
        let mut item_to_row: Vec<usize> = vec![0; items_len];

        let global_end = items
            .iter()
            .take_while(|i| {
                matches!(
                    i.category,
                    CleanerCategory::DevGlobal | CleanerCategory::AiAgent
                )
            })
            .count();

        let groups = [
            (tr(state.language, "dev.global"), 0usize, global_end),
            (tr(state.language, "dev.projects"), global_end, items_len),
        ];

        for (group_title, start, end) in groups {
            if end <= start {
                continue;
            }
            let slice = &items[start..end];
            let group_bytes: u64 = slice
                .iter()
                .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
            let header_text = format!(
                " {} {} — {} {} • {}",
                g.expanded,
                group_title,
                slice.len(),
                tr(state.language, "dash.items"),
                format_bytes(group_bytes),
            );
            list_items.push(ListItem::new(Line::from(Span::styled(
                truncate_display(&header_text, inner_w),
                Style::default()
                    .fg(palette.accent_secondary)
                    .bg(palette.surface)
                    .add_modifier(Modifier::BOLD),
            ))));
            row_map.push(None);

            for (local_idx, item) in slice.iter().enumerate() {
                let item_idx = start + local_idx;
                item_to_row[item_idx] = list_items.len();
                row_map.push(Some(item_idx));
                list_items.push(build_dev_row(item, max_size, content_w, state, &palette));
            }
        }

        (
            items_len,
            sel_count,
            sel_bytes,
            list_items,
            row_map,
            item_to_row,
        )
    };
    state.dev_row_map = row_map;

    let title = format!(
        " {} ({items_len}) · {}: {sel_count} ({}) ",
        tr(state.language, "dev.title"),
        tr(state.language, "cleaner.selected"),
        format_bytes(sel_bytes),
    );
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
        .title(Line::from(Span::styled(title, palette.title_style())));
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
            items_len,
            total_count,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    if items_len == 0 {
        state.list_body_area = Rect::default();
        state.dev_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
    } else {
        state.list_body_area = list_area;
        let selected_idx = state.dev_selected.min(items_len - 1);
        let visual_row = item_to_row.get(selected_idx).copied().unwrap_or(0);
        let mut list_state = std::mem::take(&mut state.dev_list_state);
        list_state.select(Some(visual_row));
        let list = List::new(list_items)
            .highlight_style(palette.highlight_style())
            .highlight_symbol("▶ ");
        frame.render_stateful_widget(list, list_area, &mut list_state);
        state.dev_list_state = list_state;
    }
}

fn build_dev_row(
    item: &CleanItem,
    max_size: u64,
    content_w: usize,
    state: &AppState,
    palette: &ThemePalette,
) -> ListItem<'static> {
    let is_sel = state.selected_item_ids.contains(&item.id);
    let is_locked = item.requires_elevation.is_some();
    let check_span = checkbox_span_with(is_sel, is_locked, state.icon_set, palette);
    let act_badge = activity_badge(item.activity.as_ref(), state.language, palette);
    let act_w = act_badge.width();
    let act_col_w = 14usize.max(act_w);
    let act_pad = act_col_w.saturating_sub(act_w);

    let show_risk = content_w >= 88;
    let risk_span = if show_risk {
        Some(risk_badge(item.risk, palette))
    } else {
        None
    };
    let risk_col_w = if show_risk { 11 } else { 0 };

    let bar_w = if content_w >= 78 {
        8usize
    } else if content_w >= 64 {
        5usize
    } else {
        0usize
    };
    let size_str = format!("{:>9}", format_bytes(item.size_bytes));
    let ratio = if max_size > 0 {
        (item.size_bytes as f64 / max_size as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let bar_str = fractional_bar(ratio, bar_w, state.icon_set);
    let right_w = 1 + display_width(&size_str) + if bar_w > 0 { 1 + bar_w } else { 0 };

    let fixed_left_w = check_span.width() + act_col_w + 1 + risk_col_w;
    let label_avail = content_w
        .saturating_sub(fixed_left_w)
        .saturating_sub(right_w)
        .max(6);
    let label_trim = truncate_display(&item.label, label_avail);
    let label_pad = content_w.saturating_sub(fixed_left_w + display_width(&label_trim) + right_w);

    let mut spans = vec![check_span, act_badge, Span::raw(" ".repeat(act_pad + 1))];
    if let Some(risk) = risk_span {
        let rw = risk.width();
        spans.push(risk);
        spans.push(Span::raw(" ".repeat(11usize.saturating_sub(rw))));
    }
    spans.push(Span::styled(label_trim, Style::default().fg(palette.fg)));
    if label_pad > 0 {
        spans.push(Span::raw(" ".repeat(label_pad)));
    }
    spans.push(Span::raw(" "));
    spans.push(Span::styled(size_str, palette.muted_style()));
    if bar_w > 0 {
        spans.push(Span::raw(" "));
        spans.push(Span::styled(bar_str, Style::default().fg(palette.accent)));
    }
    ListItem::new(Line::from(spans))
}

fn render_inspector_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let is_focused = state.focus_pane == FocusPane::Inspector;
    let border_style = if is_focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };

    let title = if compact_fullscreen {
        format!(
            " {} · {} ",
            tr(state.language, "dev.inspector_title"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(state.language, "dev.inspector_title"))
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let items = state.dev_items();
    let Some(item) = items
        .get(state.dev_selected.min(items.len().saturating_sub(1)))
        .copied()
    else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("ID: ", palette.muted_style()),
            Span::raw(item.id.clone()),
        ]),
        Line::from(vec![
            Span::styled("Cleaner ID: ", palette.muted_style()),
            Span::styled(item.cleaner_id.clone(), Style::default().fg(palette.info)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.category")),
                palette.muted_style(),
            ),
            Span::styled(
                format_category_label(item.category, state.language),
                Style::default().fg(palette.accent_secondary),
            ),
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
                    "{} ({} {})",
                    format_bytes(item.size_bytes),
                    item.file_count,
                    tr(state.language, "cleaner.files")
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
            Span::raw("  "),
            activity_badge(item.activity.as_ref(), state.language, &palette),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.method")),
                palette.muted_style(),
            ),
            Span::raw(format_method_label(&item.method, state.language)),
        ]),
    ];

    if let Some(activity) = &item.activity {
        match activity {
            ProjectActivityStatus::Stale { idle_days }
            | ProjectActivityStatus::Recent { idle_days } => {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "dev.idle_days")),
                        palette.muted_style(),
                    ),
                    Span::raw(format!("{idle_days}d")),
                ]));
            }
            ProjectActivityStatus::Active { pids } => {
                let pid_str = pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: PIDs {pid_str}",
                        tr(state.language, "cleaner.active_guard")
                    ),
                    Style::default().fg(palette.danger),
                )));
            }
        }
    }

    if !item.active_pids.is_empty() {
        let pid_str = item
            .active_pids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(Line::from(Span::styled(
            format!(
                "{}: PIDs {pid_str}",
                tr(state.language, "cleaner.active_guard")
            ),
            Style::default().fg(palette.danger),
        )));
    }

    if let Some(plan) = &item.requires_elevation {
        lines.push(Line::from(Span::styled(
            format!(
                "{} ({}): {}",
                tr(state.language, "cleaner.elevation_required"),
                format_elevation_tool_label(plan.tool),
                plan.display_command()
            ),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )));
    }

    if let Some(notes) = &item.notes {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.notes")),
                palette.muted_style(),
            ),
            Span::raw(notes.clone()),
        ]));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn inspector_block<'a>(
    title: &str,
    compact_fullscreen: bool,
    state: &AppState,
    palette: &ThemePalette,
) -> Block<'a> {
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let full_title = if compact_fullscreen {
        format!(
            " {title} · {} ",
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {title} ")
    };
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(full_title, palette.title_style())))
}

fn render_ai_models_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let rows = state.ai_model_rows();
    let total_bytes = state.ai_models.as_ref().map_or(0, |i| i.total_bytes);
    let title = format!(
        " {} ({}) · {} ",
        tr(state.language, "ai_models.title"),
        rows.len(),
        format_bytes(total_bytes),
    );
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
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let Some(inv) = &state.ai_models else {
        state.list_body_area = Rect::default();
        state.dev_ai_models_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    if rows.is_empty() {
        state.list_body_area = Rect::default();
        state.dev_ai_models_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "ai_models.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    let items: Vec<ListItem<'_>> = rows
        .iter()
        .map(|row| match *row {
            AiModelListRow::DuplicateCluster(idx) => {
                let c = &inv.duplicate_clusters[idx];
                let runtimes: Vec<_> = c.entries.iter().map(|e| e.runtime.display_name()).collect();
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", tr(state.language, "ai_models.duplicates")),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "{} ({}) · {} · [f] {}",
                            runtimes.join(" + "),
                            c.entries.len(),
                            format_bytes(c.reclaimable_bytes),
                            tr(state.language, "ai_models.dedupe_reflink"),
                        ),
                        Style::default().fg(palette.fg),
                    ),
                ]))
            }
            AiModelListRow::Orphan(idx) => {
                let o = &inv.orphan_blobs[idx];
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", tr(state.language, "ai_models.orphans")),
                        Style::default()
                            .fg(palette.danger)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(
                            "{}: {} ({})",
                            o.runtime.display_name(),
                            o.model_name,
                            format_bytes(o.size_bytes)
                        ),
                        Style::default().fg(palette.fg),
                    ),
                ]))
            }
            AiModelListRow::Model(idx) => {
                let m = &inv.models[idx];
                let quant = m
                    .quant
                    .as_deref()
                    .map(|q| format!(" [{q}]"))
                    .unwrap_or_default();
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", m.runtime.display_name()),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{}{quant} ", m.model_name),
                        Style::default().fg(palette.fg),
                    ),
                    Span::styled(format_bytes(m.size_bytes), palette.muted_style()),
                ]))
            }
        })
        .collect();

    state.list_body_area = inner;
    let sel = state.ai_model_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.dev_ai_models_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, inner, &mut list_state);
    state.dev_ai_models_list_state = list_state;
}

fn render_ai_models_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let block = inspector_block(
        tr(state.language, "ai_models.title"),
        compact_fullscreen,
        state,
        &palette,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(inv) = &state.ai_models else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let rows = state.ai_model_rows();
    let Some(row) = rows
        .get(state.ai_model_selected.min(rows.len().saturating_sub(1)))
        .copied()
    else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "ai_models.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let mut lines = Vec::new();
    match row {
        AiModelListRow::DuplicateCluster(idx) => {
            let c = &inv.duplicate_clusters[idx];
            lines.push(Line::from(Span::styled(
                tr(state.language, "ai_models.duplicates"),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "SHA-256: {}",
                c.sha256_or_key.chars().take(16).collect::<String>()
            )));
            lines.push(Line::from(format!(
                "Reclaimable: {} (per copy {})",
                format_bytes(c.reclaimable_bytes),
                format_bytes(c.size_bytes)
            )));
            lines.push(Line::from(""));
            for e in &c.entries {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", e.runtime.display_name()),
                        Style::default().fg(palette.info),
                    ),
                    Span::raw(e.path.display().to_string()),
                ]));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("[f] {}", tr(state.language, "ai_models.dedupe_reflink")),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        AiModelListRow::Orphan(idx) => {
            let o = &inv.orphan_blobs[idx];
            lines.push(Line::from(Span::styled(
                tr(state.language, "ai_models.orphans"),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(format!("Runtime: {}", o.runtime.display_name())));
            lines.push(Line::from(format!("Blob: {}", o.model_name)));
            lines.push(Line::from(format!("Size: {}", format_bytes(o.size_bytes))));
            lines.push(Line::from(format!("Path: {}", o.path.display())));
        }
        AiModelListRow::Model(idx) => {
            let m = &inv.models[idx];
            lines.push(Line::from(Span::styled(
                m.model_name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(format!("Runtime: {}", m.runtime.display_name())));
            if let Some(q) = &m.quant {
                lines.push(Line::from(format!("Quant: {q}")));
            }
            lines.push(Line::from(format!("Size: {}", format_bytes(m.size_bytes))));
            lines.push(Line::from(format!("Path: {}", m.path.display())));
            for b in &m.blob_paths {
                lines.push(Line::from(format!("  blob: {}", b.display())));
            }
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn format_agent_storage_kind(kind: AgentStorageKind) -> &'static str {
    match kind {
        AgentStorageKind::CursorStateDb => "SQLite State DB",
        AgentStorageKind::ClaudeTranscripts => "Claude Transcripts",
        AgentStorageKind::ClaudeFileHistory => "Claude File History",
        AgentStorageKind::ClineCheckpoints => "Cline Checkpoints",
        AgentStorageKind::RooCheckpoints => "Roo Checkpoints",
        AgentStorageKind::CodexLogs => "Codex Logs",
        AgentStorageKind::AiderCache => "Aider Cache",
        AgentStorageKind::Other => "Agent Storage",
    }
}

fn render_agent_storage_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let entries = state.filtered_agent_storage_entries();
    let total_bytes = state.agent_storage.as_ref().map_or(0, |r| r.total_bytes);
    let title = format!(
        " {} ({}) · {} ",
        tr(state.language, "agent_storage.title"),
        entries.len(),
        format_bytes(total_bytes),
    );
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
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    if state.agent_storage.is_none() {
        state.list_body_area = Rect::default();
        state.dev_agent_storage_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    if entries.is_empty() {
        state.list_body_area = Rect::default();
        state.dev_agent_storage_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "agent_storage.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    let items: Vec<ListItem<'_>> = entries
        .iter()
        .map(|e| {
            let is_sel = state.selected_agent_storage_ids.contains(&e.id);
            let check = checkbox_span_with(is_sel, false, state.icon_set, &palette);
            let action_lbl = if e.can_vacuum {
                tr(state.language, "agent_storage.vacuum_db")
            } else {
                tr(state.language, "agent_storage.clean_stale")
            };
            let badge_style = if e.can_vacuum {
                Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD)
            };
            ListItem::new(Line::from(vec![
                check,
                Span::styled(
                    format!("{} ", e.agent_name),
                    Style::default().fg(palette.fg),
                ),
                Span::styled(
                    format!("[{}] ", format_agent_storage_kind(e.kind)),
                    badge_style,
                ),
                Span::styled(
                    format!(
                        "{} · {}d · {action_lbl}",
                        format_bytes(e.size_bytes),
                        e.age_days
                    ),
                    palette.muted_style(),
                ),
            ]))
        })
        .collect();

    state.list_body_area = inner;
    let sel = state.agent_storage_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.dev_agent_storage_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, inner, &mut list_state);
    state.dev_agent_storage_list_state = list_state;
}

fn render_agent_storage_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let block = inspector_block(
        tr(state.language, "agent_storage.title"),
        compact_fullscreen,
        state,
        &palette,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(report) = &state.agent_storage else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let entries = state.filtered_agent_storage_entries();
    let Some(entry) = entries
        .get(
            state
                .agent_storage_selected
                .min(entries.len().saturating_sub(1)),
        )
        .copied()
    else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "agent_storage.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let mut lines = vec![
        Line::from(Span::styled(
            entry.agent_name.clone(),
            palette.title_style(),
        )),
        Line::from(format!("Kind: {}", format_agent_storage_kind(entry.kind))),
        Line::from(format!("Path: {}", entry.path.display())),
        Line::from(format!(
            "Size: {} ({} items, {}d)",
            format_bytes(entry.size_bytes),
            entry.item_count,
            entry.age_days
        )),
        Line::from(format!("Action: {}", entry.safe_action_hint)),
        Line::from(Span::styled(
            if entry.can_vacuum {
                format!("[c] {}", tr(state.language, "agent_storage.vacuum_db"))
            } else {
                format!("[c] {}", tr(state.language, "agent_storage.clean_stale"))
            },
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    if !report.advisories.is_empty() {
        lines.push(Line::from(""));
        for adv in &report.advisories {
            lines.push(Line::from(Span::styled(
                format!("• {adv}"),
                Style::default().fg(palette.warning),
            )));
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_git_hygiene_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let rows = state.git_hygiene_rows();
    let title = format!(
        " {} ({}) ",
        tr(state.language, "git_hygiene.title"),
        rows.len(),
    );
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
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let Some(report) = &state.git_hygiene else {
        state.list_body_area = Rect::default();
        state.dev_git_hygiene_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    if rows.is_empty() {
        state.list_body_area = Rect::default();
        state.dev_git_hygiene_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "git_hygiene.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    let items: Vec<ListItem<'_>> = rows
        .iter()
        .map(|row| match *row {
            GitHygieneRow::Worktree(idx) => {
                let wt = &report.worktrees[idx];
                let badge = if wt.is_orphaned && wt.is_prunable {
                    Span::styled(
                        format!(
                            "[{}] ",
                            tr(state.language, "git_hygiene.orphaned_worktrees")
                        ),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled("[Worktree] ", Style::default().fg(palette.info))
                };
                let branch = wt.branch.as_deref().unwrap_or("detached");
                let agent_stale_lbl = match state.language {
                    broomie_core::Language::En => "[Agent Stale] ",
                    broomie_core::Language::Vi => "[Worktree Agent cũ] ",
                };
                let mut spans = vec![badge];
                if wt.is_stale_agent_worktree {
                    spans.push(Span::styled(
                        agent_stale_lbl,
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(
                    format!("{} ({branch}) ", wt.worktree_name),
                    Style::default().fg(palette.fg),
                ));
                spans.push(Span::styled(
                    format_bytes(wt.size_bytes),
                    palette.muted_style(),
                ));
                ListItem::new(Line::from(spans))
            }
            GitHygieneRow::Repo(idx) => {
                let repo = &report.repos[idx];
                let dirty_span = if repo.is_dirty {
                    Span::styled(
                        "[DIRTY] ",
                        Style::default()
                            .fg(palette.danger)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::styled(
                        format!("[{}] ", tr(state.language, "git_hygiene.repo_bloat")),
                        Style::default().fg(palette.info),
                    )
                };
                ListItem::new(Line::from(vec![
                    dirty_span,
                    Span::styled(
                        format!("{} ", repo.repo_root.display()),
                        Style::default().fg(palette.fg),
                    ),
                    Span::styled(
                        format!(
                            "(.git {}, {} loose)",
                            format_bytes(repo.git_dir_bytes),
                            repo.loose_objects_estimate
                        ),
                        palette.muted_style(),
                    ),
                ]))
            }
        })
        .collect();

    state.list_body_area = inner;
    let sel = state.git_hygiene_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.dev_git_hygiene_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, inner, &mut list_state);
    state.dev_git_hygiene_list_state = list_state;
}

fn render_git_hygiene_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let block = inspector_block(
        tr(state.language, "git_hygiene.title"),
        compact_fullscreen,
        state,
        &palette,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(report) = &state.git_hygiene else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let rows = state.git_hygiene_rows();
    let Some(row) = rows
        .get(state.git_hygiene_selected.min(rows.len().saturating_sub(1)))
        .copied()
    else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "git_hygiene.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let mut lines = Vec::new();
    match row {
        GitHygieneRow::Worktree(idx) => {
            let wt = &report.worktrees[idx];
            lines.push(Line::from(Span::styled(
                tr(state.language, "git_hygiene.orphaned_worktrees"),
                palette.title_style(),
            )));
            lines.push(Line::from(format!("Name: {}", wt.worktree_name)));
            lines.push(Line::from(format!("Repo: {}", wt.repo_root.display())));
            lines.push(Line::from(format!(
                "Worktree: {}",
                wt.worktree_path.display()
            )));
            lines.push(Line::from(format!(
                "Admin: {}",
                wt.gitdir_admin_path.display()
            )));
            if let Some(branch) = &wt.branch {
                lines.push(Line::from(format!("Branch: {branch}")));
            }
            lines.push(Line::from(format!("Size: {}", format_bytes(wt.size_bytes))));
            if wt.is_stale_agent_worktree {
                let stale_msg = match state.language {
                    broomie_core::Language::En => {
                        "Stale coding-agent worktree (merged/clean and idle)"
                    }
                    broomie_core::Language::Vi => {
                        "Worktree của coding-agent đã cũ (đã gộp/sạch và nhàn rỗi)"
                    }
                };
                lines.push(Line::from(Span::styled(
                    stale_msg,
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )));
            }
            if !wt.is_orphaned || !wt.is_prunable {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "git_hygiene.dirty_guard"),
                    Style::default().fg(palette.danger),
                )));
            }
        }
        GitHygieneRow::Repo(idx) => {
            let repo = &report.repos[idx];
            lines.push(Line::from(Span::styled(
                tr(state.language, "git_hygiene.repo_bloat"),
                palette.title_style(),
            )));
            lines.push(Line::from(format!("Repo: {}", repo.repo_root.display())));
            if let Some(branch) = &repo.branch {
                lines.push(Line::from(format!("Branch: {branch}")));
            }
            lines.push(Line::from(format!(
                ".git: {} (objects {}, LFS {}, loose {})",
                format_bytes(repo.git_dir_bytes),
                format_bytes(repo.objects_bytes),
                format_bytes(repo.lfs_bytes),
                repo.loose_objects_estimate
            )));
            lines.push(Line::from(format!(
                "Untracked: {} · Stashes: {}",
                repo.untracked_count, repo.stash_count
            )));
            if repo.is_dirty {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "git_hygiene.dirty_guard"),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                )));
            }
            for rec in &repo.recommendations {
                lines.push(Line::from(format!("• {rec}")));
            }
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn format_xcode_kind(kind: XcodeArtifactKind) -> &'static str {
    match kind {
        XcodeArtifactKind::CoreSimulatorRuntimeDmg => "Simulator Runtime DMG",
        XcodeArtifactKind::UnavailableSimulator => "Unavailable Simulator",
        XcodeArtifactKind::SwiftUiPreviews => "SwiftUI Previews",
        XcodeArtifactKind::DeviceSupport => "DeviceSupport",
        XcodeArtifactKind::Archives => "Xcode Archives",
        XcodeArtifactKind::DerivedData => "DerivedData",
        XcodeArtifactKind::CoreSimulatorCaches => "Simulator Caches",
    }
}

fn format_android_kind(kind: AndroidGradleKind) -> &'static str {
    match kind {
        AndroidGradleKind::AndroidNdk => "Android NDK",
        AndroidGradleKind::AndroidAvd => "Android AVD",
        AndroidGradleKind::GradleWrapperDist => "Gradle Wrapper",
        AndroidGradleKind::GradleCaches => "Gradle Caches",
        AndroidGradleKind::AndroidBuildCache => "Android Build Cache",
    }
}

fn format_toolchain_kind(kind: ToolchainStoreKind) -> &'static str {
    match kind {
        ToolchainStoreKind::Cargo => "Cargo",
        ToolchainStoreKind::Rustup => "Rustup",
        ToolchainStoreKind::Nix => "Nix",
        ToolchainStoreKind::Mise => "mise",
        ToolchainStoreKind::Pnpm => "pnpm CAS",
        ToolchainStoreKind::Uv => "uv CAS",
        ToolchainStoreKind::Other => "Toolchain",
    }
}

fn format_container_runtime(kind: ContainerRuntimeKind) -> &'static str {
    match kind {
        ContainerRuntimeKind::Docker => "Docker",
        ContainerRuntimeKind::Podman => "Podman",
    }
}

fn format_vm_runtime(kind: VmDiskRuntime) -> &'static str {
    match kind {
        VmDiskRuntime::Wsl2 => "WSL2",
        VmDiskRuntime::DockerDesktop => "Docker Desktop",
        VmDiskRuntime::OrbStack => "OrbStack",
        VmDiskRuntime::Colima => "Colima",
        VmDiskRuntime::Lima => "Lima",
    }
}

fn render_dev_infra_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let rows = state.dev_infra_rows();
    let title = format!(
        " {} ({}) ",
        tr(state.language, "dev_infra.mobile_sdk"),
        rows.len(),
    );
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
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let Some(inv) = &state.dev_infra else {
        state.list_body_area = Rect::default();
        state.dev_infra_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    if rows.is_empty() {
        state.list_body_area = Rect::default();
        state.dev_infra_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    let items: Vec<ListItem<'_>> = rows
        .iter()
        .map(|row| match *row {
            DevInfraRow::Xcode(idx) => {
                let e = &inv.xcode.entries[idx];
                ListItem::new(Line::from(vec![
                    Span::styled("[Xcode] ", Style::default().fg(palette.info)),
                    Span::raw(format!("{} ({})", e.name, format_bytes(e.size_bytes))),
                ]))
            }
            DevInfraRow::AndroidGradle(idx) => {
                let e = &inv.android_gradle.entries[idx];
                ListItem::new(Line::from(vec![
                    Span::styled("[Android/Gradle] ", Style::default().fg(palette.info)),
                    Span::raw(format!("{} ({})", e.name, format_bytes(e.size_bytes))),
                ]))
            }
            DevInfraRow::Toolchain(idx) => {
                let t = &inv.toolchains.entries[idx];
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", format_toolchain_kind(t.kind)),
                        Style::default().fg(palette.accent_secondary),
                    ),
                    Span::raw(format!(
                        "{}: dedup {} (saved {})",
                        t.name,
                        format_bytes(t.dedup_bytes),
                        format_bytes(t.hardlink_saved_bytes)
                    )),
                ]))
            }
            DevInfraRow::ContainerSummary => {
                let rt = inv
                    .containers
                    .runtime
                    .map(format_container_runtime)
                    .unwrap_or("Container");
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", tr(state.language, "dev_infra.containers")),
                        Style::default().fg(palette.warning),
                    ),
                    Span::raw(format!(
                        "{rt}: {} reclaimable",
                        format_bytes(inv.containers.total_reclaimable_bytes)
                    )),
                ]))
            }
            DevInfraRow::ContainerImage(idx) => {
                let img = &inv.containers.images[idx];
                ListItem::new(Line::from(vec![
                    Span::styled("[Image] ", palette.muted_style()),
                    Span::raw(format!(
                        "{}:{} ({})",
                        img.repository,
                        img.tag,
                        format_bytes(img.size_bytes)
                    )),
                ]))
            }
            DevInfraRow::ContainerVolume(idx) => {
                let vol = &inv.containers.volumes[idx];
                ListItem::new(Line::from(vec![
                    Span::styled("[Volume] ", palette.muted_style()),
                    Span::raw(format!(
                        "{} ({}, links={})",
                        vol.name,
                        format_bytes(vol.size_bytes),
                        vol.links
                    )),
                ]))
            }
            DevInfraRow::VmDisk(idx) => {
                let disk = &inv.vm_disks.disks[idx];
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", format_vm_runtime(disk.runtime)),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(
                        "{}: phys {} / virt {}",
                        disk.label,
                        format_bytes(disk.physical_bytes),
                        format_bytes(disk.apparent_bytes)
                    )),
                ]))
            }
        })
        .collect();

    state.list_body_area = inner;
    let sel = state.dev_infra_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.dev_infra_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, inner, &mut list_state);
    state.dev_infra_list_state = list_state;
}

fn render_dev_infra_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let block = inspector_block(
        tr(state.language, "dev_infra.mobile_sdk"),
        compact_fullscreen,
        state,
        &palette,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let Some(inv) = &state.dev_infra else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let rows = state.dev_infra_rows();
    let Some(row) = rows
        .get(state.dev_infra_selected.min(rows.len().saturating_sub(1)))
        .copied()
    else {
        return;
    };

    let mut lines = Vec::new();
    match row {
        DevInfraRow::Xcode(idx) => {
            let e = &inv.xcode.entries[idx];
            lines.push(Line::from(Span::styled(
                e.name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(format!("Kind: {}", format_xcode_kind(e.kind))));
            lines.push(Line::from(format!("Path: {}", e.path.display())));
            lines.push(Line::from(format!(
                "Size: {} ({} files)",
                format_bytes(e.size_bytes),
                e.file_count
            )));
            lines.push(Line::from(e.note.clone()));
        }
        DevInfraRow::AndroidGradle(idx) => {
            let e = &inv.android_gradle.entries[idx];
            lines.push(Line::from(Span::styled(
                e.name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(format!("Kind: {}", format_android_kind(e.kind))));
            if let Some(v) = &e.version {
                lines.push(Line::from(format!("Version: {v}")));
            }
            lines.push(Line::from(format!("Path: {}", e.path.display())));
            lines.push(Line::from(format!(
                "Size: {} ({} files)",
                format_bytes(e.size_bytes),
                e.file_count
            )));
            lines.push(Line::from(e.note.clone()));
        }
        DevInfraRow::Toolchain(idx) => {
            let t = &inv.toolchains.entries[idx];
            lines.push(Line::from(Span::styled(
                t.name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "Store: {}",
                format_toolchain_kind(t.kind)
            )));
            lines.push(Line::from(format!("Path: {}", t.path.display())));
            lines.push(Line::from(format!(
                "Apparent: {} · Dedup: {} · Hardlink Saved: {}",
                format_bytes(t.apparent_bytes),
                format_bytes(t.dedup_bytes),
                format_bytes(t.hardlink_saved_bytes)
            )));
            lines.push(Line::from(t.note.clone()));
        }
        DevInfraRow::ContainerSummary => {
            lines.push(Line::from(Span::styled(
                tr(state.language, "dev_infra.containers"),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "Images: {} · Containers: {} · Volumes: {} · BuildCache: {}",
                format_bytes(inv.containers.images_reclaimable_bytes),
                format_bytes(inv.containers.containers_reclaimable_bytes),
                format_bytes(inv.containers.volumes_reclaimable_bytes),
                format_bytes(inv.containers.buildx_reclaimable_bytes),
            )));
            if !inv.containers.inactive_buildx_builders.is_empty() {
                lines.push(Line::from(format!(
                    "Inactive buildx: {}",
                    inv.containers.inactive_buildx_builders.join(", ")
                )));
            }
        }
        DevInfraRow::ContainerImage(idx) => {
            let img = &inv.containers.images[idx];
            lines.push(Line::from(Span::styled(
                format!("{}:{}", img.repository, img.tag),
                palette.title_style(),
            )));
            lines.push(Line::from(format!("Image ID: {}", img.image_id)));
            lines.push(Line::from(format!(
                "Size: {} · Dangling: {}",
                format_bytes(img.size_bytes),
                img.dangling
            )));
        }
        DevInfraRow::ContainerVolume(idx) => {
            let vol = &inv.containers.volumes[idx];
            lines.push(Line::from(Span::styled(
                vol.name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(format!("Driver: {}", vol.driver)));
            lines.push(Line::from(format!(
                "Size: {} · Links: {} · Dangling: {}",
                format_bytes(vol.size_bytes),
                vol.links,
                vol.dangling
            )));
        }
        DevInfraRow::VmDisk(idx) => {
            let disk = &inv.vm_disks.disks[idx];
            lines.push(Line::from(Span::styled(
                tr(state.language, "dev_infra.vm_disks"),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "Runtime: {}",
                format_vm_runtime(disk.runtime)
            )));
            lines.push(Line::from(format!("Path: {}", disk.path.display())));
            lines.push(Line::from(format!(
                "Physical: {} · Virtual: {} · Est. Reclaimable: {}",
                format_bytes(disk.physical_bytes),
                format_bytes(disk.apparent_bytes),
                format_bytes(disk.reclaimable_estimate_bytes)
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                tr(state.language, "dev_infra.compact_guide"),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(format!("Tool: {}", disk.compaction_plan.tool)));
            for cmd in &disk.compaction_plan.commands {
                lines.push(Line::from(format!("  $ {cmd}")));
            }
            lines.push(Line::from(disk.compaction_plan.note.clone()));
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}
