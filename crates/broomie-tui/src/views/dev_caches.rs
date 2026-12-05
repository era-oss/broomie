use broomie_core::cleaners::{
    AgentStorageKind, AndroidGradleKind, CleanItem, ContainerRuntimeKind, ProjectActivityStatus,
    ToolchainStoreKind, VmDiskRuntime, XcodeArtifactKind,
};
use broomie_core::{DeletionMode, Language};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, List, ListItem, Paragraph, Wrap};

use crate::action::Action;
use crate::app::{
    AiModelListRow, AppState, DevEcosystem, DevInfraRow, DevSortBy, DevSubView, FocusPane,
    GitHygieneRow, classify_dev_ecosystem,
};
use crate::components::widgets::{
    FilterPillSpec, SortBarSpec, activity_badge, checkbox_span_with, display_width, format_bytes,
    format_category_label, format_elevation_tool_label, format_method_label, fractional_bar,
    render_filter_and_sort_strip, render_inline_search_bar, render_scrollable_paragraph,
    render_sort_options_strip, render_subview_strip, risk_badge, truncate_display,
};
use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Renders `[3] Developer Cleanup`: 1-row subview strip (`Caches`, `AI Models`, `Agents Data`,
/// `Git Hygiene`, `Dev Infra`), ecosystem filter pills, and responsive master-detail inspector panes.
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
            "Bộ nhớ đệm",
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
        DevSubView::Caches => {
            let idle = state
                .cleaner_idle_days_override
                .unwrap_or(state.config.idle_days);
            let sweep = state.cargo_sweep_option.label(state.language);
            let eco = state
                .dev_ecosystem_filter
                .map(|e| tr(state.language, e.i18n_key()))
                .unwrap_or_else(|| tr(state.language, "dev.eco.all"));
            let active_mode = state.active_deletion_mode();
            let mode_lbl = state.deletion_mode_short_label(active_mode);
            let badge_style = if active_mode == DeletionMode::Shred {
                palette.pill_danger_style()
            } else {
                palette.pill_accent_style()
            };
            Some(Span::styled(
                format!(" [f]{eco} [i]{idle}d [W]{sweep} [M]{mode_lbl} "),
                badge_style,
            ))
        }
        DevSubView::AiModels => {
            let mode_lbl = state.deletion_mode_short_label(state.active_deletion_mode());
            let reclaim = state
                .ai_models
                .as_ref()
                .map(|inv| {
                    inv.orphan_bytes
                        .saturating_add(inv.duplicate_reclaimable_bytes)
                })
                .unwrap_or(0);
            if reclaim > 0 {
                Some(Span::styled(
                    format!(" {} · [M]{mode_lbl} ", format_bytes(reclaim)),
                    palette.pill_warning_style(),
                ))
            } else {
                Some(Span::styled(
                    format!(" [M]{mode_lbl} "),
                    palette.pill_secondary_style(),
                ))
            }
        }
        DevSubView::AgentStorage => {
            let mode_lbl = state.deletion_mode_short_label(state.active_deletion_mode());
            let total = state
                .agent_storage
                .as_ref()
                .map(|rep| rep.total_bytes)
                .unwrap_or(0);
            if total > 0 {
                Some(Span::styled(
                    format!(" {} · [M]{mode_lbl} ", format_bytes(total)),
                    palette.pill_secondary_style(),
                ))
            } else {
                Some(Span::styled(
                    format!(" [M]{mode_lbl} "),
                    palette.pill_secondary_style(),
                ))
            }
        }
        DevSubView::GitHygiene => {
            let mode_lbl = state.deletion_mode_short_label(state.active_deletion_mode());
            let total = state
                .git_hygiene
                .as_ref()
                .map(|rep| rep.total_orphaned_worktree_bytes)
                .unwrap_or(0);
            if total > 0 {
                Some(Span::styled(
                    format!(" {} · [M]{mode_lbl} ", format_bytes(total)),
                    palette.pill_warning_style(),
                ))
            } else {
                Some(Span::styled(
                    format!(" [M]{mode_lbl} "),
                    palette.pill_secondary_style(),
                ))
            }
        }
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

        for (item_idx, item) in items.iter().enumerate() {
            item_to_row[item_idx] = list_items.len();
            row_map.push(Some(item_idx));
            list_items.push(build_dev_row(item, max_size, content_w, state, &palette));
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

    let eco_filter_lbl = match state.dev_ecosystem_filter {
        Some(eco) => tr(state.language, eco.i18n_key()),
        None => tr(state.language, "dev.eco.all"),
    };
    let title = format!(
        " {} · [f] {eco_filter_lbl} ({items_len}) · {}: {sel_count} ({}) ",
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

    let detected_ecosystems = state.detected_dev_ecosystems();
    let body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_dev_ecosystem_strip(frame, chunks[0], state, &detected_ecosystems, &palette);
        chunks[1]
    } else {
        inner
    };

    let list_area = if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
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
        body_area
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

    let eco = classify_dev_ecosystem(item);
    let eco_tag = format!("[{}] ", eco.short_tag());
    let eco_w = display_width(&eco_tag);

    let bar_w = if content_w >= 86 {
        8usize
    } else if content_w >= 72 {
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

    let fixed_left_w = check_span.width() + eco_w + act_col_w + 1 + risk_col_w;
    let label_avail = content_w
        .saturating_sub(fixed_left_w)
        .saturating_sub(right_w)
        .max(6);
    let label_trim = truncate_display(&item.label, label_avail);
    let label_pad = content_w.saturating_sub(fixed_left_w + display_width(&label_trim) + right_w);

    let mut spans = vec![
        check_span,
        Span::styled(eco_tag, Style::default().fg(palette.info)),
        act_badge,
        Span::raw(" ".repeat(act_pad + 1)),
    ];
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

    let eco = classify_dev_ecosystem(item);
    let mut lines = vec![
        Line::from(vec![
            Span::styled("ID: ", palette.muted_style()),
            Span::raw(item.id.clone()),
        ]),
        Line::from(vec![
            Span::styled(
                match state.language {
                    Language::En => "Cleaner ID: ",
                    Language::Vi => "Mã dọn dẹp: ",
                },
                palette.muted_style(),
            ),
            Span::styled(item.cleaner_id.clone(), Style::default().fg(palette.info)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "dev.hero.ecosystems")),
                palette.muted_style(),
            ),
            Span::styled(
                tr(state.language, eco.i18n_key()),
                Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD),
            ),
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

fn render_dev_ecosystem_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    detected: &[(DevEcosystem, usize, u64)],
    palette: &ThemePalette,
) {
    let mut filter_specs = vec![FilterPillSpec {
        label: tr(state.language, "dev.filter.all").to_string(),
        active: state.dev_ecosystem_filter.is_none(),
        action: Action::SetDevEcosystemFilter(None),
    }];
    for &(eco, _count, _bytes) in detected {
        filter_specs.push(FilterPillSpec {
            label: tr(state.language, eco.i18n_key()).to_string(),
            active: state.dev_ecosystem_filter == Some(eco),
            action: Action::SetDevEcosystemFilter(Some(eco)),
        });
    }
    let sort_spec = SortBarSpec {
        cycle_key: "o",
        sort_label: state.dev_sort_by.label(state.language).to_string(),
        desc: state.dev_sort_desc,
        cycle_action: Action::CycleDevSort,
        toggle_dir_action: Action::ToggleDevSortDir,
    };
    let mut action_areas = std::mem::take(&mut state.view_action_areas);
    render_filter_and_sort_strip(
        frame,
        area,
        &filter_specs,
        sort_spec,
        state.language,
        palette,
        &mut action_areas,
    );
    state.view_action_areas = action_areas;
}

fn render_dev_sort_only_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    palette: &ThemePalette,
) {
    let options: Vec<(String, bool, Action)> = DevSortBy::ALL
        .into_iter()
        .map(|sort| {
            (
                sort.label(state.language).to_string(),
                sort == state.dev_sort_by,
                Action::SetDevSort(sort),
            )
        })
        .collect();
    let mut action_areas = std::mem::take(&mut state.view_action_areas);
    render_sort_options_strip(
        frame,
        area,
        "o",
        &options,
        state.dev_sort_desc,
        Action::CycleDevSort,
        Action::ToggleDevSortDir,
        state.language,
        palette,
        &mut action_areas,
    );
    state.view_action_areas = action_areas;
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

    let body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_dev_sort_only_strip(frame, chunks[0], state, &palette);
        chunks[1]
    } else {
        inner
    };

    let Some(inv) = &state.ai_models else {
        state.list_body_area = Rect::default();
        state.dev_ai_models_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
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
            body_area,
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

    state.list_body_area = body_area;
    let sel = state.ai_model_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.dev_ai_models_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, body_area, &mut list_state);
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
            lines.push(Line::from(match state.language {
                Language::En => format!(
                    "Reclaimable: {} (per copy {})",
                    format_bytes(c.reclaimable_bytes),
                    format_bytes(c.size_bytes)
                ),
                Language::Vi => format!(
                    "Có thể thu hồi: {} (mỗi bản {})",
                    format_bytes(c.reclaimable_bytes),
                    format_bytes(c.size_bytes)
                ),
            }));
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
            let (lbl_rt, lbl_sz, lbl_path) = match state.language {
                Language::En => ("Runtime", "Size", "Path"),
                Language::Vi => ("Trình chạy", "Kích thước", "Đường dẫn"),
            };
            lines.push(Line::from(format!(
                "{lbl_rt}: {}",
                o.runtime.display_name()
            )));
            lines.push(Line::from(format!("Blob: {}", o.model_name)));
            lines.push(Line::from(format!(
                "{lbl_sz}: {}",
                format_bytes(o.size_bytes)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", o.path.display())));
        }
        AiModelListRow::Model(idx) => {
            let m = &inv.models[idx];
            lines.push(Line::from(Span::styled(
                m.model_name.clone(),
                palette.title_style(),
            )));
            let (lbl_rt, lbl_sz, lbl_path) = match state.language {
                Language::En => ("Runtime", "Size", "Path"),
                Language::Vi => ("Trình chạy", "Kích thước", "Đường dẫn"),
            };
            lines.push(Line::from(format!(
                "{lbl_rt}: {}",
                m.runtime.display_name()
            )));
            if let Some(q) = &m.quant {
                lines.push(Line::from(format!("Quant: {q}")));
            }
            lines.push(Line::from(format!(
                "{lbl_sz}: {}",
                format_bytes(m.size_bytes)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", m.path.display())));
            for b in &m.blob_paths {
                lines.push(Line::from(format!("  blob: {}", b.display())));
            }
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn format_agent_storage_kind(kind: AgentStorageKind, lang: Language) -> &'static str {
    match (kind, lang) {
        (AgentStorageKind::CursorStateDb, Language::En) => "SQLite State DB",
        (AgentStorageKind::CursorStateDb, Language::Vi) => "CSDL trạng thái SQLite",
        (AgentStorageKind::ClaudeTranscripts, Language::En) => "Claude Transcripts",
        (AgentStorageKind::ClaudeTranscripts, Language::Vi) => "Nhật ký hội thoại Claude",
        (AgentStorageKind::ClaudeFileHistory, Language::En) => "Claude File History",
        (AgentStorageKind::ClaudeFileHistory, Language::Vi) => "Lịch sử tệp Claude",
        (AgentStorageKind::ClineCheckpoints, Language::En) => "Cline Checkpoints",
        (AgentStorageKind::ClineCheckpoints, Language::Vi) => "Điểm lưu Cline",
        (AgentStorageKind::RooCheckpoints, Language::En) => "Roo Checkpoints",
        (AgentStorageKind::RooCheckpoints, Language::Vi) => "Điểm lưu Roo",
        (AgentStorageKind::CodexLogs, Language::En) => "Codex Logs",
        (AgentStorageKind::CodexLogs, Language::Vi) => "Nhật ký Codex",
        (AgentStorageKind::AiderCache, Language::En) => "Aider Cache",
        (AgentStorageKind::AiderCache, Language::Vi) => "Bộ nhớ đệm Aider",
        (AgentStorageKind::Other, Language::En) => "Agent Storage",
        (AgentStorageKind::Other, Language::Vi) => "Lưu trữ Agent",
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
                    format!("[{}] ", format_agent_storage_kind(e.kind, state.language)),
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
    let has_entries = !items.is_empty();

    let body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_dev_sort_only_strip(frame, chunks[0], state, &palette);
        chunks[1]
    } else {
        inner
    };

    if state.agent_storage.is_none() {
        state.list_body_area = Rect::default();
        state.dev_agent_storage_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    if !has_entries {
        state.list_body_area = Rect::default();
        state.dev_agent_storage_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "agent_storage.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    state.list_body_area = body_area;
    let sel = state.agent_storage_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.dev_agent_storage_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, body_area, &mut list_state);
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

    let (lbl_kind, lbl_path, lbl_sz, lbl_action, items_word) = match state.language {
        Language::En => ("Kind", "Path", "Size", "Action", "items"),
        Language::Vi => ("Loại", "Đường dẫn", "Kích thước", "Hành động", "mục"),
    };
    let mut lines = vec![
        Line::from(Span::styled(
            entry.agent_name.clone(),
            palette.title_style(),
        )),
        Line::from(format!(
            "{lbl_kind}: {}",
            format_agent_storage_kind(entry.kind, state.language)
        )),
        Line::from(format!("{lbl_path}: {}", entry.path.display())),
        Line::from(format!(
            "{lbl_sz}: {} ({} {items_word}, {}d)",
            format_bytes(entry.size_bytes),
            entry.item_count,
            entry.age_days
        )),
        Line::from(format!("{lbl_action}: {}", entry.safe_action_hint)),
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
    let sel_count = state.selected_worktree_ids.len();
    let title = format!(
        " {} ({}) · {}: {sel_count} ",
        tr(state.language, "git_hygiene.title"),
        rows.len(),
        tr(state.language, "cleaner.selected"),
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

    let body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_dev_sort_only_strip(frame, chunks[0], state, &palette);
        chunks[1]
    } else {
        inner
    };

    let Some(report) = &state.git_hygiene else {
        state.list_body_area = Rect::default();
        state.dev_git_hygiene_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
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
            body_area,
        );
        return;
    }

    let items: Vec<ListItem<'_>> = rows
        .iter()
        .map(|row| match *row {
            GitHygieneRow::Worktree(idx) => {
                let wt = &report.worktrees[idx];
                let clean_id = wt.clean_item_id();
                let is_sel = state.selected_worktree_ids.contains(&clean_id);
                let check =
                    checkbox_span_with(is_sel, !wt.is_removable(), state.icon_set, &palette);
                let mut spans = vec![check];
                if wt.is_primary_worktree() {
                    spans.push(Span::styled(
                        format!("[{}] ", tr(state.language, "git_hygiene.badge_primary")),
                        Style::default()
                            .fg(palette.success)
                            .add_modifier(Modifier::BOLD),
                    ));
                } else if wt.is_locked {
                    spans.push(Span::styled(
                        format!("[{}] ", tr(state.language, "git_hygiene.badge_locked")),
                        palette.muted_style(),
                    ));
                } else if wt.is_orphaned && wt.is_prunable {
                    spans.push(Span::styled(
                        format!(
                            "[{}] ",
                            tr(state.language, "git_hygiene.orphaned_worktrees")
                        ),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if wt.is_stale_agent_worktree {
                    let agent_stale_lbl = match state.language {
                        Language::En => "[Agent Stale] ",
                        Language::Vi => "[Worktree Agent cũ] ",
                    };
                    spans.push(Span::styled(
                        agent_stale_lbl,
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if wt.is_dirty {
                    spans.push(Span::styled(
                        format!(
                            "[{} +{}] ",
                            tr(state.language, "git_hygiene.badge_dirty"),
                            wt.dirty_count + wt.untracked_count
                        ),
                        Style::default()
                            .fg(palette.danger)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if wt.is_unmerged {
                    spans.push(Span::styled(
                        format!("[{}] ", tr(state.language, "git_hygiene.badge_unmerged")),
                        Style::default().fg(palette.warning),
                    ));
                }
                let branch = wt.branch.as_deref().unwrap_or("detached");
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

    state.list_body_area = body_area;
    let sel = state.git_hygiene_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.dev_git_hygiene_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, body_area, &mut list_state);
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
            let header_key = if wt.is_orphaned {
                "git_hygiene.orphaned_worktrees"
            } else {
                "git_hygiene.worktrees_card"
            };
            let (lbl_name, lbl_repo, lbl_wt, lbl_admin, lbl_branch, lbl_size) = match state.language
            {
                Language::En => ("Name", "Repo", "Worktree", "Admin", "Branch", "Size"),
                Language::Vi => ("Tên", "Kho", "Worktree", "Quản trị", "Nhánh", "Kích thước"),
            };
            lines.push(Line::from(Span::styled(
                tr(state.language, header_key),
                palette.title_style(),
            )));
            lines.push(Line::from(format!("{lbl_name}: {}", wt.worktree_name)));
            lines.push(Line::from(format!(
                "{lbl_repo}: {}",
                wt.repo_root.display()
            )));
            lines.push(Line::from(format!(
                "{lbl_wt}: {}",
                wt.worktree_path.display()
            )));
            lines.push(Line::from(format!(
                "{lbl_admin}: {}",
                wt.gitdir_admin_path.display()
            )));
            if let Some(branch) = &wt.branch {
                lines.push(Line::from(format!("{lbl_branch}: {branch}")));
            }
            lines.push(Line::from(format!(
                "{lbl_size}: {}",
                format_bytes(wt.size_bytes)
            )));
            if wt.is_primary_worktree() {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "git_hygiene.badge_primary"),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )));
            }
            if wt.is_locked {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "git_hygiene.badge_locked"),
                    palette.muted_style(),
                )));
            }
            if wt.is_stale_agent_worktree {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "git_hygiene.badge_stale_agent"),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                )));
            }
            if wt.is_dirty {
                let dirty_detail = match state.language {
                    Language::En => format!(
                        "{} ({} modified, {} untracked)",
                        tr(state.language, "git_hygiene.badge_dirty"),
                        wt.dirty_count,
                        wt.untracked_count
                    ),
                    Language::Vi => format!(
                        "{} ({} đã sửa, {} chưa theo dõi)",
                        tr(state.language, "git_hygiene.badge_dirty"),
                        wt.dirty_count,
                        wt.untracked_count
                    ),
                };
                lines.push(Line::from(Span::styled(
                    dirty_detail,
                    Style::default().fg(palette.danger),
                )));
            }
            if wt.is_unmerged {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "git_hygiene.badge_unmerged"),
                    Style::default().fg(palette.warning),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "[Space] {}  ·  [a] {}  ·  [c] {}",
                    tr(state.language, "key.select"),
                    tr(state.language, "git_hygiene.select_all_safe"),
                    tr(state.language, "git_hygiene.remove_selected"),
                ),
                Style::default().fg(palette.info),
            )));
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

fn format_xcode_kind(kind: XcodeArtifactKind, lang: Language) -> &'static str {
    match (kind, lang) {
        (XcodeArtifactKind::CoreSimulatorRuntimeDmg, Language::En) => "Simulator Runtime DMG",
        (XcodeArtifactKind::CoreSimulatorRuntimeDmg, Language::Vi) => "Ảnh DMG Simulator Runtime",
        (XcodeArtifactKind::UnavailableSimulator, Language::En) => "Unavailable Simulator",
        (XcodeArtifactKind::UnavailableSimulator, Language::Vi) => "Simulator không khả dụng",
        (XcodeArtifactKind::SwiftUiPreviews, _) => "SwiftUI Previews",
        (XcodeArtifactKind::DeviceSupport, _) => "DeviceSupport",
        (XcodeArtifactKind::Archives, _) => "Xcode Archives",
        (XcodeArtifactKind::DerivedData, _) => "DerivedData",
        (XcodeArtifactKind::CoreSimulatorCaches, Language::En) => "Simulator Caches",
        (XcodeArtifactKind::CoreSimulatorCaches, Language::Vi) => "Bộ nhớ đệm Simulator",
    }
}

fn format_android_kind(kind: AndroidGradleKind, lang: Language) -> &'static str {
    match (kind, lang) {
        (AndroidGradleKind::AndroidNdk, _) => "Android NDK",
        (AndroidGradleKind::AndroidAvd, _) => "Android AVD",
        (AndroidGradleKind::GradleWrapperDist, _) => "Gradle Wrapper",
        (AndroidGradleKind::GradleCaches, Language::En) => "Gradle Caches",
        (AndroidGradleKind::GradleCaches, Language::Vi) => "Bộ nhớ đệm Gradle",
        (AndroidGradleKind::AndroidBuildCache, Language::En) => "Android Build Cache",
        (AndroidGradleKind::AndroidBuildCache, Language::Vi) => "Bộ nhớ đệm Build Android",
    }
}

fn format_toolchain_kind(kind: ToolchainStoreKind, lang: Language) -> &'static str {
    match (kind, lang) {
        (ToolchainStoreKind::Cargo, _) => "Cargo",
        (ToolchainStoreKind::Rustup, _) => "Rustup",
        (ToolchainStoreKind::Nix, _) => "Nix",
        (ToolchainStoreKind::Mise, _) => "mise",
        (ToolchainStoreKind::Pnpm, _) => "pnpm CAS",
        (ToolchainStoreKind::Uv, _) => "uv CAS",
        (ToolchainStoreKind::Other, Language::En) => "Toolchain",
        (ToolchainStoreKind::Other, Language::Vi) => "Bộ công cụ",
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

    let body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_dev_sort_only_strip(frame, chunks[0], state, &palette);
        chunks[1]
    } else {
        inner
    };

    let Some(inv) = &state.dev_infra else {
        state.list_body_area = Rect::default();
        state.dev_infra_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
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
            body_area,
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
                        format!("[{}] ", format_toolchain_kind(t.kind, state.language)),
                        Style::default().fg(palette.accent_secondary),
                    ),
                    Span::raw(match state.language {
                        Language::En => format!(
                            "{}: dedup {} (saved {})",
                            t.name,
                            format_bytes(t.dedup_bytes),
                            format_bytes(t.hardlink_saved_bytes)
                        ),
                        Language::Vi => format!(
                            "{}: khử trùng {} (tiết kiệm {})",
                            t.name,
                            format_bytes(t.dedup_bytes),
                            format_bytes(t.hardlink_saved_bytes)
                        ),
                    }),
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

    state.list_body_area = body_area;
    let sel = state.dev_infra_selected.min(items.len() - 1);
    let mut list_state = std::mem::take(&mut state.dev_infra_list_state);
    list_state.select(Some(sel));
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, body_area, &mut list_state);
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
    let (lbl_kind, lbl_ver, lbl_path, lbl_sz, lbl_store, lbl_rt, lbl_tool, files_word) =
        match state.language {
            Language::En => (
                "Kind", "Version", "Path", "Size", "Store", "Runtime", "Tool", "files",
            ),
            Language::Vi => (
                "Loại",
                "Phiên bản",
                "Đường dẫn",
                "Kích thước",
                "Kho lưu",
                "Trình chạy",
                "Công cụ",
                tr(Language::Vi, "cleaner.files"),
            ),
        };
    match row {
        DevInfraRow::Xcode(idx) => {
            let e = &inv.xcode.entries[idx];
            lines.push(Line::from(Span::styled(
                e.name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "{lbl_kind}: {}",
                format_xcode_kind(e.kind, state.language)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", e.path.display())));
            lines.push(Line::from(format!(
                "{lbl_sz}: {} ({} {files_word})",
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
            lines.push(Line::from(format!(
                "{lbl_kind}: {}",
                format_android_kind(e.kind, state.language)
            )));
            if let Some(v) = &e.version {
                lines.push(Line::from(format!("{lbl_ver}: {v}")));
            }
            lines.push(Line::from(format!("{lbl_path}: {}", e.path.display())));
            lines.push(Line::from(format!(
                "{lbl_sz}: {} ({} {files_word})",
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
                "{lbl_store}: {}",
                format_toolchain_kind(t.kind, state.language)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", t.path.display())));
            lines.push(Line::from(match state.language {
                Language::En => format!(
                    "Apparent: {} · Dedup: {} · Hardlink Saved: {}",
                    format_bytes(t.apparent_bytes),
                    format_bytes(t.dedup_bytes),
                    format_bytes(t.hardlink_saved_bytes)
                ),
                Language::Vi => format!(
                    "Biểu kiến: {} · Khử trùng: {} · Tiết kiệm Hardlink: {}",
                    format_bytes(t.apparent_bytes),
                    format_bytes(t.dedup_bytes),
                    format_bytes(t.hardlink_saved_bytes)
                ),
            }));
            lines.push(Line::from(t.note.clone()));
        }
        DevInfraRow::ContainerSummary => {
            lines.push(Line::from(Span::styled(
                tr(state.language, "dev_infra.containers"),
                palette.title_style(),
            )));
            lines.push(Line::from(match state.language {
                Language::En => format!(
                    "Images: {} · Containers: {} · Volumes: {} · BuildCache: {}",
                    format_bytes(inv.containers.images_reclaimable_bytes),
                    format_bytes(inv.containers.containers_reclaimable_bytes),
                    format_bytes(inv.containers.volumes_reclaimable_bytes),
                    format_bytes(inv.containers.buildx_reclaimable_bytes),
                ),
                Language::Vi => format!(
                    "Image: {} · Container: {} · Volume: {} · Bộ nhớ Build: {}",
                    format_bytes(inv.containers.images_reclaimable_bytes),
                    format_bytes(inv.containers.containers_reclaimable_bytes),
                    format_bytes(inv.containers.volumes_reclaimable_bytes),
                    format_bytes(inv.containers.buildx_reclaimable_bytes),
                ),
            }));
            if !inv.containers.inactive_buildx_builders.is_empty() {
                let bld_lbl = match state.language {
                    Language::En => "Inactive buildx",
                    Language::Vi => "Buildx không hoạt động",
                };
                lines.push(Line::from(format!(
                    "{bld_lbl}: {}",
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
            let dang_lbl = match state.language {
                Language::En => "Dangling",
                Language::Vi => "Treo",
            };
            lines.push(Line::from(format!(
                "{lbl_sz}: {} · {dang_lbl}: {}",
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
            let (links_lbl, dang_lbl) = match state.language {
                Language::En => ("Links", "Dangling"),
                Language::Vi => ("Liên kết", "Treo"),
            };
            lines.push(Line::from(format!(
                "{lbl_sz}: {} · {links_lbl}: {} · {dang_lbl}: {}",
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
                "{lbl_rt}: {}",
                format_vm_runtime(disk.runtime)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", disk.path.display())));
            lines.push(Line::from(match state.language {
                Language::En => format!(
                    "Physical: {} · Virtual: {} · Est. Reclaimable: {}",
                    format_bytes(disk.physical_bytes),
                    format_bytes(disk.apparent_bytes),
                    format_bytes(disk.reclaimable_estimate_bytes)
                ),
                Language::Vi => format!(
                    "Vật lý: {} · Ảo: {} · Ước tính thu hồi: {}",
                    format_bytes(disk.physical_bytes),
                    format_bytes(disk.apparent_bytes),
                    format_bytes(disk.reclaimable_estimate_bytes)
                ),
            }));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                tr(state.language, "dev_infra.compact_guide"),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(format!(
                "{lbl_tool}: {}",
                disk.compaction_plan.tool
            )));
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
