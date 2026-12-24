use broomie_core::cleaners::dev::docker::{
    DockerRiskTier, deduplicate_overlapping_prune_items, docker_risk_tier,
    extract_docker_runtime_label, extract_unused_volumes_from_clean_items,
    is_docker_system_prune_item,
};
use broomie_core::cleaners::{
    AgentStorageKind, AndroidGradleKind, CleanItem, CleanMethod, ContainerRuntimeKind,
    NixGcRootPinKind, ProjectActivityStatus, ToolchainStoreKind, VmDiskRuntime, XcodeArtifactKind,
};
use broomie_core::{DeletionMode, Language};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Wrap};

use crate::action::Action;
use crate::app::{
    AgentStorageAgeFilter, AiModelListRow, AppState, DevEcosystem, DevInfraRow, DevSortBy,
    DevSubView, FocusPane, GitHygieneRow, UiModelLabelExt, classify_dev_ecosystem,
};
use crate::components::widgets::{
    FilterPillSpec, SortBarSpec, activity_badge, checkbox_span_with, compute_viewport_window,
    display_width, format_bytes_for, format_category_label, format_elevation_tool_label,
    format_method_label, fractional_bar, render_filter_and_sort_strip, render_inline_search_bar,
    render_sort_options_strip, render_subview_strip, render_windowed_list, risk_badge,
    truncate_display,
};
use crate::i18n::{format_number, tr, tr_fmt, tr_plural_args};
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

    let visible = DevSubView::visible_list(state.ui_mode());
    let sub_labels: Vec<&str> = visible
        .iter()
        .map(|s| match s {
            DevSubView::Caches => tr(state.language, "tui.dev.caches"),
            DevSubView::Docker => tr(state.language, "docker.title"),
            DevSubView::AiModels => tr(state.language, "tui.dev.ai_models"),
            DevSubView::AgentStorage => tr(state.language, "tui_m.dev_sub_agents_data"),
            DevSubView::GitHygiene => tr(state.language, "tui.dev.git_hygiene"),
            DevSubView::DevInfra => tr(state.language, "tui.dev.dev_infra"),
        })
        .collect();
    let active_idx = visible
        .iter()
        .position(|&s| s == state.dev_subview)
        .unwrap_or(0);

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
                tr_fmt(
                    state.language,
                    "tui_m.dev_badge_for_ms",
                    &[
                        ("eco", eco),
                        ("idle", &idle.to_string()),
                        ("sweep", sweep),
                        ("mode", mode_lbl),
                    ],
                ),
                badge_style,
            ))
        }
        DevSubView::Docker => {
            let rt_lbl = state
                .docker_runtime_filter
                .as_deref()
                .unwrap_or_else(|| tr(state.language, "docker.runtime_all"));
            let active_mode = state.active_deletion_mode();
            let mode_lbl = if active_mode == DeletionMode::DryRun {
                tr(state.language, "docker.tui_mode_dry_run")
            } else {
                tr(state.language, "docker.tui_mode_cli_prune")
            };
            let badge_style = if active_mode == DeletionMode::DryRun {
                palette.pill_accent_style()
            } else {
                palette.pill_warning_style()
            };
            Some(Span::styled(
                format!(" [f] {rt_lbl} · [T] {mode_lbl} "),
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
                    format!(
                        " {} · [M]{mode_lbl} ",
                        format_bytes_for(state.language, reclaim)
                    ),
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
            let filtered_bytes: u64 = state
                .filtered_agent_storage_entries()
                .into_iter()
                .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
            let is_filtered = state.agent_storage_age_filter != AgentStorageAgeFilter::All
                || !state.search_input.value().trim().is_empty();
            if is_filtered && total > 0 {
                Some(Span::styled(
                    format!(
                        " [f]{} · {} / {} · [M]{mode_lbl} ",
                        state.agent_storage_age_filter.pill_label(state.language),
                        format_bytes_for(state.language, filtered_bytes),
                        format_bytes_for(state.language, total)
                    ),
                    palette.pill_accent_style(),
                ))
            } else if total > 0 {
                Some(Span::styled(
                    format!(
                        " {} · [M]{mode_lbl} ",
                        format_bytes_for(state.language, total)
                    ),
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
                    format!(
                        " {} · [M]{mode_lbl} ",
                        format_bytes_for(state.language, total)
                    ),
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
                    format!(" {} ", format_bytes_for(state.language, total)),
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
        DevSubView::Docker => render_docker_master(frame, area, state),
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
        DevSubView::Docker => render_docker_inspector(frame, area, state, compact_fullscreen),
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

    let (items_len, sel_count, sel_bytes, max_size) = {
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
        (items_len, sel_count, sel_bytes, max_size)
    };
    let inner_w = area.width.saturating_sub(2) as usize;
    let content_w = inner_w.saturating_sub(2);
    state.dev_row_map = (0..items_len).map(Some).collect();

    let eco_filter_lbl = match state.dev_ecosystem_filter {
        Some(eco) => tr(state.language, eco.i18n_key()),
        None => tr(state.language, "dev.eco.all"),
    };
    let title = format!(
        " {} · [f] {eco_filter_lbl} ({items_len}) · {}: {sel_count} ({}) ",
        tr(state.language, "dev.title"),
        tr(state.language, "cleaner.selected"),
        format_bytes_for(state.language, sel_bytes),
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
        let visual_row = selected_idx;
        let (start, end) = compute_viewport_window(
            Some(visual_row),
            state.dev_list_state.offset(),
            list_area.height as usize,
            items_len,
        );
        let windowed_items: Vec<ListItem<'_>> = {
            let items = state.dev_items();
            items[start..end]
                .iter()
                .map(|item| build_dev_row(item, max_size, content_w, state, &palette))
                .collect()
        };
        let mut list_state = std::mem::take(&mut state.dev_list_state);
        render_windowed_list(
            frame,
            list_area,
            windowed_items,
            start,
            Some(visual_row),
            &mut list_state,
            palette.highlight_style(),
            "▶ ",
        );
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
        Some(risk_badge(item.risk, state.language, palette))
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
    let size_str = format!("{:>9}", format_bytes_for(state.language, item.size_bytes));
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
                tr(state.language, "tui.dev.cleaner_id"),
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
                    "{} ({})",
                    format_bytes_for(state.language, item.size_bytes),
                    tr_plural_args(
                        state.language,
                        "tui_p.count_files",
                        usize::try_from(item.file_count).unwrap_or(usize::MAX),
                        &[],
                    ),
                ),
                Style::default().fg(palette.warning),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.risk")),
                palette.muted_style(),
            ),
            risk_badge(item.risk, state.language, &palette),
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
                    Span::raw(tr_fmt(
                        state.language,
                        "tui_m.days_short",
                        &[("days", &idle_days.to_string())],
                    )),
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

    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

#[derive(Clone)]
struct DockerUnusedVolSummary {
    runtime: String,
    name: String,
    driver: String,
    size_bytes: u64,
    is_agent_sandbox: bool,
}

fn collect_docker_unused_volumes(state: &AppState) -> Vec<DockerUnusedVolSummary> {
    let rt_filter = state.docker_runtime_filter.as_deref();
    if let Some(inv) = &state.dev_infra
        && !inv.containers.volumes.is_empty()
    {
        let mut out = Vec::new();
        for vol in inv.containers.volumes.iter().filter(|v| v.links == 0) {
            let rt = vol.runtime_label.as_deref().unwrap_or("Docker").to_string();
            if rt_filter.is_some_and(|f| !rt.eq_ignore_ascii_case(f)) {
                continue;
            }
            let is_agent_sandbox = vol.name.to_ascii_lowercase().contains("agent")
                || vol.name.to_ascii_lowercase().contains("sandbox")
                || vol.name.to_ascii_lowercase().contains("kiri")
                || vol.name.to_ascii_lowercase().contains("claude");
            out.push(DockerUnusedVolSummary {
                runtime: rt,
                name: vol.name.clone(),
                driver: vol.driver.clone(),
                size_bytes: vol.size_bytes,
                is_agent_sandbox,
            });
        }
        return out;
    }

    let docker_owned: Vec<CleanItem> = state.docker_items().into_iter().cloned().collect();
    let (vols, _) = extract_unused_volumes_from_clean_items(
        &docker_owned,
        state.dev_infra.as_ref().map(|i| &i.containers),
    );
    vols.into_iter()
        .map(|vol| {
            let name_lc = vol.name.to_ascii_lowercase();
            let is_agent_sandbox = name_lc.contains("agent")
                || name_lc.contains("sandbox")
                || name_lc.contains("kiri")
                || name_lc.contains("claude");
            DockerUnusedVolSummary {
                runtime: vol.runtime_label.unwrap_or_else(|| "Docker".to_string()),
                name: vol.name,
                driver: vol.driver,
                size_bytes: vol.size_bytes,
                is_agent_sandbox,
            }
        })
        .collect()
}

fn docker_tier_header_line<'a>(
    tier: DockerRiskTier,
    state: &AppState,
    palette: &ThemePalette,
) -> ListItem<'a> {
    let (title_key, desc_key, color) = match tier {
        DockerRiskTier::Safe => ("docker.tier1_title", "docker.tier1_desc", palette.success),
        DockerRiskTier::Moderate => ("docker.tier2_title", "docker.tier2_desc", palette.warning),
        DockerRiskTier::DangerVolumes => {
            ("docker.tier3_title", "docker.tier3_desc", palette.danger)
        }
    };
    ListItem::new(Line::from(vec![
        Span::styled(
            format!("── {} ", tr(state.language, title_key)),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("({})", tr(state.language, desc_key)),
            palette.muted_style(),
        ),
    ]))
}

fn build_docker_row<'a>(
    item: &CleanItem,
    max_size: u64,
    content_w: usize,
    state: &AppState,
    palette: &ThemePalette,
) -> ListItem<'a> {
    let selected = state.selected_item_ids.contains(&item.id);
    let check_span = checkbox_span_with(
        selected,
        item.requires_elevation.is_some(),
        state.icon_set,
        palette,
    );
    let rt_tag = format!("[{}] ", extract_docker_runtime_label(item));
    let rt_w = display_width(&rt_tag);

    let tier = docker_risk_tier(item);
    let (tier_lbl, tier_style) = match tier {
        DockerRiskTier::Safe => (
            tr(state.language, "docker.badge_safe"),
            palette.pill_success_style(),
        ),
        DockerRiskTier::Moderate => (
            tr(state.language, "docker.badge_moderate"),
            palette.pill_warning_style(),
        ),
        DockerRiskTier::DangerVolumes => (
            tr(state.language, "docker.badge_danger"),
            palette.pill_danger_style(),
        ),
    };
    let show_tier = content_w >= 68;
    let tier_span = show_tier.then(|| Span::styled(format!(" {tier_lbl} "), tier_style));
    let tier_col_w = tier_span.as_ref().map_or(0, |s| s.width() + 1);

    let preserves_vol = is_docker_system_prune_item(&item.id) && content_w >= 92;
    let preserves_lbl = tr(state.language, "docker.badge_preserves_volumes");
    let preserves_span = preserves_vol.then(|| {
        Span::styled(
            format!(" [{preserves_lbl}]"),
            Style::default().fg(palette.success),
        )
    });
    let preserves_w = preserves_span.as_ref().map_or(0, |s| s.width());

    let bar_w = if content_w >= 88 { 6usize } else { 0usize };
    let size_str = format!("{:>9}", format_bytes_for(state.language, item.size_bytes));
    let ratio = if max_size > 0 {
        (item.size_bytes as f64 / max_size as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let bar_str = fractional_bar(ratio, bar_w, state.icon_set);
    let right_w = 1 + display_width(&size_str) + if bar_w > 0 { 1 + bar_w } else { 0 };

    let fixed_left_w = check_span.width() + rt_w + tier_col_w + preserves_w;
    let label_avail = content_w
        .saturating_sub(fixed_left_w)
        .saturating_sub(right_w)
        .max(6);
    let label_trim = truncate_display(&item.label, label_avail);
    let label_pad = content_w.saturating_sub(fixed_left_w + display_width(&label_trim) + right_w);

    let mut spans = vec![
        check_span,
        Span::styled(
            rt_tag,
            Style::default()
                .fg(palette.info)
                .add_modifier(Modifier::BOLD),
        ),
    ];
    if let Some(t_span) = tier_span {
        spans.push(t_span);
        spans.push(Span::raw(" "));
    }
    let label_style = if tier == DockerRiskTier::DangerVolumes {
        Style::default().fg(palette.danger)
    } else {
        Style::default().fg(palette.fg)
    };
    spans.push(Span::styled(label_trim, label_style));
    if let Some(p_span) = preserves_span {
        spans.push(p_span);
    }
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

fn render_docker_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.docker_total_count();

    enum DockerVisualRow {
        Header(DockerRiskTier),
        Item(usize),
    }

    let (items_len, sel_count, sel_bytes, max_size, visual_rows, row_map, item_to_row) = {
        let items = state.docker_items();
        let items_len = items.len();
        let mut selected_owned: Vec<CleanItem> = items
            .iter()
            .filter(|i| state.selected_item_ids.contains(&i.id))
            .copied()
            .cloned()
            .collect();
        deduplicate_overlapping_prune_items(&mut selected_owned);
        let sel_count = selected_owned.len();
        let sel_bytes = selected_owned
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        let max_size = items.iter().map(|i| i.size_bytes).max().unwrap_or(1).max(1);

        let mut visual_rows = Vec::with_capacity(items_len + 4);
        let mut row_map: Vec<Option<usize>> = Vec::with_capacity(items_len + 4);
        let mut item_to_row: Vec<usize> = vec![0; items_len];
        let mut prev_tier: Option<DockerRiskTier> = None;

        for (item_idx, item) in items.iter().enumerate() {
            let tier = docker_risk_tier(item);
            if prev_tier != Some(tier) {
                row_map.push(None);
                visual_rows.push(DockerVisualRow::Header(tier));
                prev_tier = Some(tier);
            }
            item_to_row[item_idx] = visual_rows.len();
            row_map.push(Some(item_idx));
            visual_rows.push(DockerVisualRow::Item(item_idx));
        }

        (
            items_len,
            sel_count,
            sel_bytes,
            max_size,
            visual_rows,
            row_map,
            item_to_row,
        )
    };
    let inner_w = area.width.saturating_sub(2) as usize;
    let content_w = inner_w.saturating_sub(2);
    state.docker_row_map = row_map;

    let rt_lbl = state
        .docker_runtime_filter
        .as_deref()
        .unwrap_or_else(|| tr(state.language, "docker.runtime_all"));
    let title = format!(
        " {} · [f] {rt_lbl} ({items_len}) · {}: {sel_count} ({}) ",
        tr(state.language, "docker.title"),
        tr(state.language, "cleaner.selected"),
        format_bytes_for(state.language, sel_bytes),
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

    let runtimes = state.docker_runtime_labels();
    let body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        let mut pill_spans = vec![
            Span::styled(
                format!("{}: ", tr(state.language, "docker.runtime_filter")),
                palette.muted_style(),
            ),
            Span::styled(
                format!(" {} ", tr(state.language, "docker.runtime_all")),
                if state.docker_runtime_filter.is_none() {
                    palette.pill_accent_style()
                } else {
                    palette.pill_secondary_style()
                },
            ),
        ];
        for rt in &runtimes {
            let active = state
                .docker_runtime_filter
                .as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(rt));
            pill_spans.push(Span::raw(" "));
            pill_spans.push(Span::styled(
                format!(" {rt} "),
                if active {
                    palette.pill_accent_style()
                } else {
                    palette.pill_secondary_style()
                },
            ));
        }
        frame.render_widget(Paragraph::new(Line::from(pill_spans)), chunks[0]);
        chunks[1]
    } else {
        inner
    };

    let after_search_area = if searching && body_area.height >= 2 {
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

    let unused_vols = collect_docker_unused_volumes(state);
    let (list_area, preview_area) = if !unused_vols.is_empty() && after_search_area.height >= 10 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(5), Constraint::Length(2)])
            .split(after_search_area);
        (chunks[0], Some(chunks[1]))
    } else {
        (after_search_area, None)
    };

    if items_len == 0 {
        state.list_body_area = Rect::default();
        state.dev_docker_list_state.select(None);
        frame.render_widget(
            Paragraph::new(format!(
                "{}\n{}",
                tr(state.language, "docker.empty_title"),
                tr(state.language, "docker.empty_desc")
            ))
            .style(palette.muted_style())
            .wrap(Wrap { trim: false }),
            list_area,
        );
    } else {
        state.list_body_area = list_area;
        let selected_idx = state.docker_selected.min(items_len - 1);
        let visual_row = item_to_row.get(selected_idx).copied().unwrap_or(0);
        let total_visual = visual_rows.len();
        let (start, end) = compute_viewport_window(
            Some(visual_row),
            state.dev_docker_list_state.offset(),
            list_area.height as usize,
            total_visual,
        );
        let windowed_items: Vec<ListItem<'_>> = {
            let items = state.docker_items();
            visual_rows[start..end]
                .iter()
                .map(|row| match row {
                    DockerVisualRow::Header(tier) => {
                        docker_tier_header_line(*tier, state, &palette)
                    }
                    DockerVisualRow::Item(idx) => {
                        build_docker_row(items[*idx], max_size, content_w, state, &palette)
                    }
                })
                .collect()
        };
        let mut list_state = std::mem::take(&mut state.dev_docker_list_state);
        render_windowed_list(
            frame,
            list_area,
            windowed_items,
            start,
            Some(visual_row),
            &mut list_state,
            palette.highlight_style(),
            "▶ ",
        );
        state.dev_docker_list_state = list_state;
    }

    if let Some(p_area) = preview_area {
        let hdr = format!(
            "! {} ({}):",
            tr(state.language, "docker.unused_volumes_hdr"),
            unused_vols.len()
        );
        let first = &unused_vols[0];
        let sandbox = if first.is_agent_sandbox {
            format!(" [{}]", tr(state.language, "docker.badge_agent_sandbox"))
        } else {
            String::new()
        };
        let extra = if unused_vols.len() > 1 {
            format!(
                " · {}",
                tr_fmt(
                    state.language,
                    "docker.unused_volumes_more",
                    &[("count", &(unused_vols.len() - 1).to_string())],
                )
            )
        } else {
            String::new()
        };
        let lines = vec![
            Line::from(Span::styled(
                hdr,
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(vec![
                Span::raw("  • "),
                Span::styled(
                    format!("[{}]", first.runtime),
                    Style::default()
                        .fg(palette.info)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    " {} ({}){sandbox}{extra}",
                    first.name,
                    format_bytes_for(state.language, first.size_bytes)
                )),
            ]),
        ];
        frame.render_widget(Paragraph::new(lines), p_area);
    }
}

fn render_docker_inspector(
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
            tr(state.language, "docker.title"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(state.language, "docker.title"))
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

    let items = state.docker_items();
    let mut lines = Vec::new();
    if let Some(item) = items
        .get(state.docker_selected.min(items.len().saturating_sub(1)))
        .copied()
    {
        let rt = extract_docker_runtime_label(item);
        let tier = docker_risk_tier(item);
        let (tier_key, tier_color) = match tier {
            DockerRiskTier::Safe => ("docker.badge_safe", palette.success),
            DockerRiskTier::Moderate => ("docker.badge_moderate", palette.warning),
            DockerRiskTier::DangerVolumes => ("docker.badge_danger", palette.danger),
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("[{rt}] "),
                Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(item.label.clone(), palette.title_style()),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {} ", tr(state.language, tier_key)),
                Style::default().fg(tier_color).add_modifier(Modifier::BOLD),
            ),
            if is_docker_system_prune_item(&item.id) {
                Span::styled(
                    format!(
                        "  [{}]",
                        tr(state.language, "docker.badge_preserves_volumes")
                    ),
                    Style::default().fg(palette.success),
                )
            } else {
                Span::raw("")
            },
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.size")),
                palette.muted_style(),
            ),
            Span::raw(format_bytes_for(state.language, item.size_bytes)),
        ]));
        if let CleanMethod::CliCommand { program, args } = &item.method {
            lines.push(Line::from(Span::styled(
                tr(state.language, "docker.modal_commands_hdr"),
                palette.muted_style(),
            )));
            lines.push(Line::from(Span::styled(
                format!("  $ {program} {}", args.join(" ")),
                Style::default().fg(palette.accent),
            )));
        }
        if let Some(notes) = &item.notes {
            lines.push(Line::from(Span::styled(
                notes.clone(),
                palette.muted_style(),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "docker.empty_title"),
            palette.muted_style(),
        )));
    }

    lines.push(Line::from(""));
    let unused_vols = collect_docker_unused_volumes(state);
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({})",
            tr(state.language, "docker.unused_volumes_hdr"),
            unused_vols.len()
        ),
        if unused_vols.is_empty() {
            palette.muted_style().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD)
        },
    )));
    for vol in unused_vols.iter().take(6) {
        let sandbox = if vol.is_agent_sandbox {
            format!(" [{}]", tr(state.language, "docker.badge_agent_sandbox"))
        } else {
            String::new()
        };
        lines.push(Line::from(vec![
            Span::raw("  • "),
            Span::styled(
                format!("[{}]", vol.runtime),
                Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                " {} ({}, {}){sandbox}",
                vol.name,
                vol.driver,
                format_bytes_for(state.language, vol.size_bytes)
            )),
        ]));
    }
    if unused_vols.len() > 6 {
        lines.push(Line::from(Span::styled(
            format!(
                "  {}",
                tr_fmt(
                    state.language,
                    "docker.unused_volumes_more",
                    &[("count", &(unused_vols.len() - 6).to_string())],
                )
            ),
            palette.muted_style(),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr(state.language, "docker.vm_card_title"),
        palette.title_style(),
    )));
    if let Some(inv) = &state.dev_infra
        && !inv.vm_disks.disks.is_empty()
    {
        lines.push(Line::from(tr_fmt(
            state.language,
            "docker.vm_card_summary",
            &[
                ("count", &inv.vm_disks.disks.len().to_string()),
                (
                    "physical",
                    &format_bytes_for(state.language, inv.vm_disks.total_physical_bytes),
                ),
                (
                    "apparent",
                    &format_bytes_for(state.language, inv.vm_disks.total_apparent_bytes),
                ),
            ],
        )));
        lines.push(Line::from(Span::styled(
            format!("[V] {}", tr(state.language, "docker.vm_card_link")),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "docker.vm_card_empty"),
            palette.muted_style(),
        )));
    }

    super::render_inspector_paragraph(frame, inner, lines, state, None);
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
        format_bytes_for(state.language, total_bytes),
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

    state.list_body_area = body_area;
    let sel = state.ai_model_selected.min(rows.len() - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.dev_ai_models_list_state.offset(),
        body_area.height as usize,
        rows.len(),
    );
    let items: Vec<ListItem<'_>> = rows[start..end]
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
                            "{} ({}) · {} · [f/D] {}",
                            runtimes.join(" + "),
                            c.entries.len(),
                            format_bytes_for(state.language, c.reclaimable_bytes),
                            tr(state.language, "tui_m.ai.dedupe_weights"),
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
                            format_bytes_for(state.language, o.size_bytes)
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
                let mut row_spans = vec![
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
                    Span::styled(
                        format_bytes_for(state.language, m.size_bytes),
                        palette.muted_style(),
                    ),
                ];
                if let Some(vram) = &state.ai_models_vram
                    && let Some(assess) = vram.assessments.iter().find(|a| a.path == m.path)
                {
                    let (v_key, v_style) = match assess.fit_status {
                        broomie_core::cleaners::VramFitStatus::FitsInVram => {
                            ("tui_m.ai.vram_fits", palette.pill_success_style())
                        }
                        broomie_core::cleaners::VramFitStatus::PartialCpuOffload => {
                            ("tui_m.ai.vram_partial", palette.pill_warning_style())
                        }
                        broomie_core::cleaners::VramFitStatus::Oversized => {
                            ("tui_m.ai.vram_oversized", palette.pill_danger_style())
                        }
                        broomie_core::cleaners::VramFitStatus::Unknown => {
                            ("tui_m.ai.vram_unknown", palette.pill_secondary_style())
                        }
                    };
                    row_spans.push(Span::raw(" "));
                    row_spans.push(Span::styled(
                        format!(" {} ", tr(state.language, v_key)),
                        v_style,
                    ));
                }
                ListItem::new(Line::from(row_spans))
            }
        })
        .collect();

    let mut list_state = std::mem::take(&mut state.dev_ai_models_list_state);
    render_windowed_list(
        frame,
        body_area,
        items,
        start,
        Some(sel),
        &mut list_state,
        palette.highlight_style(),
        "▶ ",
    );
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
    if let Some(vram) = &state.ai_models_vram
        && !vram.redundant_groups.is_empty()
    {
        for group in vram.redundant_groups.iter().take(2) {
            let saved = format_bytes_for(state.language, group.reclaimable_bytes);
            lines.push(Line::from(Span::styled(
                tr_fmt(
                    state.language,
                    "tui_m.ai.redundant_quant_warn",
                    &[("key", &group.base_model_key), ("saved", &saved)],
                ),
                Style::default().fg(palette.warning),
            )));
        }
    }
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
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui.dev.reclaimable_per_copy",
                &[
                    ("0", &format_bytes_for(state.language, c.reclaimable_bytes)),
                    ("1", &format_bytes_for(state.language, c.size_bytes)),
                ],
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
            let (lbl_rt, lbl_sz, lbl_path) = (
                tr(state.language, "tui_m.dev_runtime_label"),
                tr(state.language, "cleaner.size"),
                tr(state.language, "cleaner.path"),
            );
            lines.push(Line::from(format!(
                "{lbl_rt}: {}",
                o.runtime.display_name()
            )));
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui_m.dev_ai_blob_line",
                &[("name", &o.model_name)],
            )));
            lines.push(Line::from(format!(
                "{lbl_sz}: {}",
                format_bytes_for(state.language, o.size_bytes)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", o.path.display())));
        }
        AiModelListRow::Model(idx) => {
            let m = &inv.models[idx];
            lines.push(Line::from(Span::styled(
                m.model_name.clone(),
                palette.title_style(),
            )));
            let (lbl_rt, lbl_sz, lbl_path) = (
                tr(state.language, "tui_m.dev_runtime_label"),
                tr(state.language, "cleaner.size"),
                tr(state.language, "cleaner.path"),
            );
            lines.push(Line::from(format!(
                "{lbl_rt}: {}",
                m.runtime.display_name()
            )));
            if let Some(q) = &m.quant {
                lines.push(Line::from(tr_fmt(
                    state.language,
                    "tui_m.dev_ai_quant_line",
                    &[("q", q)],
                )));
            }
            lines.push(Line::from(format!(
                "{lbl_sz}: {}",
                format_bytes_for(state.language, m.size_bytes)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", m.path.display())));
            for b in &m.blob_paths {
                lines.push(Line::from(format!("  blob: {}", b.display())));
            }
        }
    }

    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn format_agent_storage_kind(kind: AgentStorageKind, lang: Language) -> &'static str {
    match kind {
        AgentStorageKind::CursorStateDb => tr(lang, "tui.dev.sqlite_state_db"),
        AgentStorageKind::ClaudeTranscripts => tr(lang, "tui_m.dev_claude_transcripts"),
        AgentStorageKind::ClaudeFileHistory => tr(lang, "gui.dev.claude_file_history"),
        AgentStorageKind::ClineCheckpoints => tr(lang, "gui.state.cline_checkpoints"),
        AgentStorageKind::RooCheckpoints => tr(lang, "gui.state.roo_checkpoints"),
        AgentStorageKind::CodexLogs => tr(lang, "gui.state.codex_logs"),
        AgentStorageKind::AiderCache => tr(lang, "gui.state.aider_cache"),
        AgentStorageKind::Other => tr(lang, "tui_m.dev_agent_storage_lbl"),
    }
}

fn render_agent_storage_filter_and_sort_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    palette: &ThemePalette,
) {
    let mut filter_specs: Vec<FilterPillSpec> = AgentStorageAgeFilter::PRESETS
        .into_iter()
        .map(|preset| FilterPillSpec {
            label: preset.pill_label(state.language),
            active: state.agent_storage_age_filter == preset,
            action: Action::SetAgentStorageAgeFilter(preset),
        })
        .collect();
    if let AgentStorageAgeFilter::Custom(days) = state.agent_storage_age_filter {
        filter_specs.push(FilterPillSpec {
            label: format!(">{days}d"),
            active: true,
            action: Action::SetAgentStorageAgeFilter(AgentStorageAgeFilter::Custom(days)),
        });
    }
    let sort_spec = SortBarSpec {
        cycle_key: "o",
        sort_label: state
            .agent_storage_sort_by
            .label(state.language)
            .to_string(),
        desc: state.agent_storage_sort_desc,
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

fn render_agent_storage_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let (entries_len, filtered_bytes, sel_filtered_count, sel_filtered_bytes) = {
        let filtered = state.filtered_agent_storage_entries();
        let len = filtered.len();
        let bytes = filtered
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
        let mut sel_c = 0usize;
        let mut sel_b = 0u64;
        for e in &filtered {
            if state.selected_agent_storage_ids.contains(&e.id) {
                sel_c += 1;
                sel_b = sel_b.saturating_add(e.size_bytes);
            }
        }
        (len, bytes, sel_c, sel_b)
    };
    let total_entries = state.agent_storage.as_ref().map_or(0, |r| r.entries.len());
    let total_bytes = state.agent_storage.as_ref().map_or(0, |r| r.total_bytes);
    let is_filtered = state.agent_storage_age_filter != AgentStorageAgeFilter::All
        || !state.search_input.value().trim().is_empty();
    let sel_suffix = if sel_filtered_count > 0 {
        format!(
            " · {}: {sel_filtered_count} ({})",
            tr(state.language, "hud.selected"),
            format_bytes_for(state.language, sel_filtered_bytes)
        )
    } else {
        String::new()
    };
    let title = if is_filtered {
        format!(
            " {} ({entries_len}/{total_entries}) · {} / {} · [{}]{sel_suffix} ",
            tr(state.language, "agent_storage.title"),
            format_bytes_for(state.language, filtered_bytes),
            format_bytes_for(state.language, total_bytes),
            state.agent_storage_age_filter.pill_label(state.language),
        )
    } else {
        format!(
            " {} ({entries_len}) · {}{sel_suffix} ",
            tr(state.language, "agent_storage.title"),
            format_bytes_for(state.language, total_bytes),
        )
    };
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

    let has_entries = entries_len > 0;

    let body_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_agent_storage_filter_and_sort_strip(frame, chunks[0], state, &palette);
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
        let empty_key = if total_entries > 0 {
            "agent_storage.filter_empty"
        } else {
            "agent_storage.empty"
        };
        frame.render_widget(
            Paragraph::new(tr(state.language, empty_key))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    state.list_body_area = body_area;
    let sel = state.agent_storage_selected.min(entries_len - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.dev_agent_storage_list_state.offset(),
        body_area.height as usize,
        entries_len,
    );
    let entries = state.filtered_agent_storage_entries();
    let items: Vec<ListItem<'_>> = entries[start..end]
        .iter()
        .map(|e| {
            let is_sel = state.selected_agent_storage_ids.contains(&e.id);
            let check = checkbox_span_with(is_sel, false, state.icon_set, &palette);
            let cleanup_mode = e.cleanup_mode();
            let (action_lbl, badge_style) = match cleanup_mode {
                broomie_core::cleaners::AgentCleanupMode::NativeCli { .. } => (
                    cleanup_mode.badge_label(),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
                broomie_core::cleaners::AgentCleanupMode::SqliteVacuum => (
                    tr(state.language, "agent_storage.vacuum_db"),
                    Style::default()
                        .fg(palette.info)
                        .add_modifier(Modifier::BOLD),
                ),
                broomie_core::cleaners::AgentCleanupMode::TrashFiles => (
                    tr(state.language, "agent_storage.clean_stale"),
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ),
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
                    tr_fmt(
                        state.language,
                        "tui_m.dev_agent_storage_row_meta",
                        &[
                            ("bytes", &format_bytes_for(state.language, e.size_bytes)),
                            ("age", &e.age_days.to_string()),
                            ("action", action_lbl),
                        ],
                    ),
                    palette.muted_style(),
                ),
            ]))
        })
        .collect();
    let mut list_state = std::mem::take(&mut state.dev_agent_storage_list_state);
    render_windowed_list(
        frame,
        body_area,
        items,
        start,
        Some(sel),
        &mut list_state,
        palette.highlight_style(),
        "▶ ",
    );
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
        let empty_key = if report.entries.is_empty() {
            "agent_storage.empty"
        } else {
            "agent_storage.filter_empty"
        };
        frame.render_widget(
            Paragraph::new(tr(state.language, empty_key))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let (lbl_kind, lbl_path, lbl_sz, lbl_action) = (
        tr(state.language, "tui_m.col_kind"),
        tr(state.language, "cleaner.path"),
        tr(state.language, "cleaner.size"),
        tr(state.language, "opt.action"),
    );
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
        Line::from(tr_fmt(
            state.language,
            "tui_m.dev_agent_storage_detail_size",
            &[
                ("label", lbl_sz),
                ("bytes", &format_bytes_for(state.language, entry.size_bytes)),
                (
                    "items",
                    &tr_plural_args(
                        state.language,
                        "tui_p.count_items",
                        usize::try_from(entry.item_count).unwrap_or(usize::MAX),
                        &[],
                    ),
                ),
                ("age", &entry.age_days.to_string()),
            ],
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

    super::render_inspector_paragraph(frame, inner, lines, state, None);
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

    state.list_body_area = body_area;
    let sel = state.git_hygiene_selected.min(rows.len() - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.dev_git_hygiene_list_state.offset(),
        body_area.height as usize,
        rows.len(),
    );
    let items: Vec<ListItem<'_>> = rows[start..end]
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
                    let agent_stale_lbl = tr(state.language, "tui.dev.agent_stale");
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
                let branch = wt
                    .branch
                    .as_deref()
                    .unwrap_or_else(|| tr(state.language, "tui_m.dev_wt_detached"));
                spans.push(Span::styled(
                    format!("{} ({branch}) ", wt.worktree_name),
                    Style::default().fg(palette.fg),
                ));
                spans.push(Span::styled(
                    format_bytes_for(state.language, wt.size_bytes),
                    palette.muted_style(),
                ));
                ListItem::new(Line::from(spans))
            }
            GitHygieneRow::Repo(idx) => {
                let repo = &report.repos[idx];
                let dirty_span = if repo.is_dirty {
                    Span::styled(
                        tr(state.language, "tui_m.dev_repo_dirty_badge"),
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
                        tr_fmt(
                            state.language,
                            "tui_m.dev_repo_git_loose",
                            &[
                                (
                                    "bytes",
                                    &format_bytes_for(state.language, repo.git_dir_bytes),
                                ),
                                (
                                    "loose",
                                    &format_number(state.language, repo.loose_objects_estimate),
                                ),
                            ],
                        ),
                        palette.muted_style(),
                    ),
                ]))
            }
        })
        .collect();

    let mut list_state = std::mem::take(&mut state.dev_git_hygiene_list_state);
    render_windowed_list(
        frame,
        body_area,
        items,
        start,
        Some(sel),
        &mut list_state,
        palette.highlight_style(),
        "▶ ",
    );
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
            let (lbl_name, lbl_repo, lbl_wt, lbl_admin, lbl_branch, lbl_size) = (
                tr(state.language, "disk.name_label"),
                tr(state.language, "tui.dev.repo"),
                tr(state.language, "tui.dev.worktree"),
                tr(state.language, "tui_m.dev_admin_lbl"),
                tr(state.language, "tui.dev.branch"),
                tr(state.language, "cleaner.size"),
            );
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
                format_bytes_for(state.language, wt.size_bytes)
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
                let dirty_detail = tr_fmt(
                    state.language,
                    "tui.dev.modified_untracked",
                    &[
                        ("0", tr(state.language, "git_hygiene.badge_dirty")),
                        ("1", &wt.dirty_count.to_string()),
                        ("2", &wt.untracked_count.to_string()),
                    ],
                );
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
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui_m.dev_repo_root_line",
                &[("path", &repo.repo_root.display().to_string())],
            )));
            if let Some(branch) = &repo.branch {
                lines.push(Line::from(tr_fmt(
                    state.language,
                    "tui_m.dev_repo_branch_line",
                    &[("branch", branch)],
                )));
            }
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui_m.dev_repo_git_detail",
                &[
                    ("git", &format_bytes_for(state.language, repo.git_dir_bytes)),
                    ("obj", &format_bytes_for(state.language, repo.objects_bytes)),
                    ("lfs", &format_bytes_for(state.language, repo.lfs_bytes)),
                    (
                        "loose",
                        &format_number(state.language, repo.loose_objects_estimate),
                    ),
                ],
            )));
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui_m.dev_repo_untracked_stashes",
                &[
                    ("untracked", &repo.untracked_count.to_string()),
                    ("stashes", &repo.stash_count.to_string()),
                ],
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
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "[g] {}",
                    tr(state.language, "git_hygiene.repo.optimize_selected_btn")
                ),
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            )));
            if let Some(opt) = &state.last_git_optimize {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: {}/{} ({})",
                        tr(state.language, "git_hygiene.repo.summary_title"),
                        opt.succeeded,
                        opt.attempted,
                        format_bytes_for(state.language, opt.total_reclaimed_bytes),
                    ),
                    Style::default().fg(palette.success),
                )));
            }
        }
    }

    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn format_xcode_kind(kind: XcodeArtifactKind, lang: Language) -> &'static str {
    match kind {
        XcodeArtifactKind::CoreSimulatorRuntimeDmg => tr(lang, "tui.dev.simulator_runtime_dmg"),
        XcodeArtifactKind::UnavailableSimulator => tr(lang, "tui.dev.unavailable_simulator"),
        XcodeArtifactKind::SwiftUiPreviews => "SwiftUI Previews",
        XcodeArtifactKind::DeviceSupport => "DeviceSupport",
        XcodeArtifactKind::Archives => "Xcode Archives",
        XcodeArtifactKind::DerivedData => "DerivedData",
        XcodeArtifactKind::CoreSimulatorCaches => tr(lang, "tui.dev.simulator_caches"),
    }
}

fn format_android_kind(kind: AndroidGradleKind, lang: Language) -> &'static str {
    match kind {
        AndroidGradleKind::AndroidNdk => "Android NDK",
        AndroidGradleKind::AndroidAvd => "Android AVD",
        AndroidGradleKind::GradleWrapperDist => "Gradle Wrapper",
        AndroidGradleKind::GradleCaches => tr(lang, "tui.dev.gradle_caches"),
        AndroidGradleKind::AndroidBuildCache => tr(lang, "tui.dev.android_build_cache"),
    }
}

fn format_toolchain_kind(kind: ToolchainStoreKind, lang: Language) -> &'static str {
    match kind {
        ToolchainStoreKind::Cargo => "Cargo",
        ToolchainStoreKind::Rustup => "Rustup",
        ToolchainStoreKind::Nix => "Nix",
        ToolchainStoreKind::Mise => "mise",
        ToolchainStoreKind::Pnpm => "pnpm CAS",
        ToolchainStoreKind::Uv => "uv CAS",
        ToolchainStoreKind::Other => tr(lang, "tui.dev.toolchain"),
    }
}

fn format_container_runtime(kind: ContainerRuntimeKind) -> &'static str {
    match kind {
        ContainerRuntimeKind::Docker => "Docker",
        ContainerRuntimeKind::Podman => "Podman",
        ContainerRuntimeKind::AppleContainer => "Apple container",
        ContainerRuntimeKind::Nerdctl => "nerdctl / containerd",
        ContainerRuntimeKind::Finch => "Finch",
    }
}

fn format_vm_runtime(kind: VmDiskRuntime) -> &'static str {
    match kind {
        VmDiskRuntime::Wsl2 => "WSL2",
        VmDiskRuntime::DockerDesktop => "Docker Desktop",
        VmDiskRuntime::OrbStack => "OrbStack",
        VmDiskRuntime::Colima => "Colima",
        VmDiskRuntime::Lima => "Lima",
        VmDiskRuntime::AppleContainer => "Apple Container",
        VmDiskRuntime::DockerSandbox => "Docker Sandbox",
        VmDiskRuntime::Kiri => "Kiri",
        VmDiskRuntime::RancherDesktop => "Rancher Desktop",
        VmDiskRuntime::PodmanMachine => "Podman Machine",
        VmDiskRuntime::Finch => "Finch",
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

    if state.dev_infra.is_none() && state.nix_gc_roots.is_none() {
        state.list_body_area = Rect::default();
        state.dev_infra_list_state.select(None);
        frame.render_widget(
            Paragraph::new(format!(
                "{}\n[N] {}",
                tr(state.language, "cleaner.no_scan"),
                tr(state.language, "tui_m.nix.empty")
            ))
            .style(palette.muted_style())
            .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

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

    state.list_body_area = body_area;
    let sel = state.dev_infra_selected.min(rows.len() - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.dev_infra_list_state.offset(),
        body_area.height as usize,
        rows.len(),
    );
    let items: Vec<ListItem<'_>> = rows[start..end]
        .iter()
        .filter_map(|row| match *row {
            DevInfraRow::Xcode(idx) => {
                let e = state.dev_infra.as_ref()?.xcode.entries.get(idx)?;
                Some(ListItem::new(Line::from(vec![
                    Span::styled("[Xcode] ", Style::default().fg(palette.info)),
                    Span::raw(format!(
                        "{} ({})",
                        e.name,
                        format_bytes_for(state.language, e.size_bytes)
                    )),
                ])))
            }
            DevInfraRow::AndroidGradle(idx) => {
                let e = state.dev_infra.as_ref()?.android_gradle.entries.get(idx)?;
                Some(ListItem::new(Line::from(vec![
                    Span::styled("[Android/Gradle] ", Style::default().fg(palette.info)),
                    Span::raw(format!(
                        "{} ({})",
                        e.name,
                        format_bytes_for(state.language, e.size_bytes)
                    )),
                ])))
            }
            DevInfraRow::Toolchain(idx) => {
                let t = state.dev_infra.as_ref()?.toolchains.entries.get(idx)?;
                Some(ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", format_toolchain_kind(t.kind, state.language)),
                        Style::default().fg(palette.accent_secondary),
                    ),
                    Span::raw(tr_fmt(
                        state.language,
                        "tui.dev.dedup_saved",
                        &[
                            ("0", &t.name),
                            ("1", &format_bytes_for(state.language, t.dedup_bytes)),
                            (
                                "2",
                                &format_bytes_for(state.language, t.hardlink_saved_bytes),
                            ),
                        ],
                    )),
                ])))
            }
            DevInfraRow::ContainerSummary => {
                let inv = state.dev_infra.as_ref()?;
                let rt = inv
                    .containers
                    .runtime
                    .map(format_container_runtime)
                    .unwrap_or_else(|| tr(state.language, "tui.widget.container"));
                Some(ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", tr(state.language, "dev_infra.containers")),
                        Style::default().fg(palette.warning),
                    ),
                    Span::raw(tr_fmt(
                        state.language,
                        "tui_m.dev_container_reclaim",
                        &[
                            ("rt", rt),
                            (
                                "bytes",
                                &format_bytes_for(
                                    state.language,
                                    inv.containers.total_reclaimable_bytes,
                                ),
                            ),
                        ],
                    )),
                ])))
            }
            DevInfraRow::ContainerImage(idx) => {
                let img = state.dev_infra.as_ref()?.containers.images.get(idx)?;
                Some(ListItem::new(Line::from(vec![
                    Span::styled(
                        tr(state.language, "tui_m.dev_container_img_tag"),
                        palette.muted_style(),
                    ),
                    Span::raw(format!(
                        "{}:{} ({})",
                        img.repository,
                        img.tag,
                        format_bytes_for(state.language, img.size_bytes)
                    )),
                ])))
            }
            DevInfraRow::ContainerVolume(idx) => {
                let vol = state.dev_infra.as_ref()?.containers.volumes.get(idx)?;
                Some(ListItem::new(Line::from(vec![
                    Span::styled(
                        tr(state.language, "tui_m.dev_container_vol_tag"),
                        palette.muted_style(),
                    ),
                    Span::raw(tr_fmt(
                        state.language,
                        "tui_m.dev_container_vol_row",
                        &[
                            ("name", &vol.name),
                            ("bytes", &format_bytes_for(state.language, vol.size_bytes)),
                            ("links", &vol.links.to_string()),
                        ],
                    )),
                ])))
            }
            DevInfraRow::VmDisk(idx) => {
                let disk = state.dev_infra.as_ref()?.vm_disks.disks.get(idx)?;
                Some(ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[{}] ", format_vm_runtime(disk.runtime)),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(tr_fmt(
                        state.language,
                        "tui_m.dev_vm_phys_virt_row",
                        &[
                            ("label", &disk.label),
                            (
                                "phys",
                                &format_bytes_for(state.language, disk.physical_bytes),
                            ),
                            (
                                "virt",
                                &format_bytes_for(state.language, disk.apparent_bytes),
                            ),
                        ],
                    )),
                ])))
            }
            DevInfraRow::NixGcRoot(idx) => {
                let pin = state.nix_gc_roots.as_ref()?.pins.get(idx)?;
                let kind_lbl = format_nix_pin_kind(pin.pin_kind);
                let label = pin
                    .project_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| pin.target_path.display().to_string());
                let dangling_tag = if !pin.target_exists {
                    format!(" [{}]", tr(state.language, "tui_m.nix.dangling"))
                } else {
                    String::new()
                };
                Some(ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("[Nix:{kind_lbl}] "),
                        Style::default().fg(if pin.target_exists {
                            palette.info
                        } else {
                            palette.warning
                        }),
                    ),
                    Span::raw(format!(
                        "{label} ({}){dangling_tag}",
                        format_bytes_for(state.language, pin.store_bytes)
                    )),
                ])))
            }
        })
        .collect();

    let mut list_state = std::mem::take(&mut state.dev_infra_list_state);
    render_windowed_list(
        frame,
        body_area,
        items,
        start,
        Some(sel),
        &mut list_state,
        palette.highlight_style(),
        "▶ ",
    );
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

    if state.dev_infra.is_none() && state.nix_gc_roots.is_none() {
        frame.render_widget(
            Paragraph::new(tr(state.language, "cleaner.no_scan"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    let rows = state.dev_infra_rows();
    let Some(row) = rows
        .get(state.dev_infra_selected.min(rows.len().saturating_sub(1)))
        .copied()
    else {
        return;
    };

    let mut lines = Vec::new();
    let (lbl_kind, lbl_ver, lbl_path, lbl_sz, lbl_store, lbl_rt, lbl_tool) = (
        tr(state.language, "tui_m.col_kind"),
        tr(state.language, "tools.col_version"),
        tr(state.language, "cleaner.path"),
        tr(state.language, "cleaner.size"),
        tr(state.language, "tui.dev.store"),
        tr(state.language, "tui_m.dev_runtime_label"),
        tr(state.language, "modal.elevate_tool"),
    );
    match row {
        DevInfraRow::Xcode(idx) => {
            let Some(e) = state
                .dev_infra
                .as_ref()
                .and_then(|inv| inv.xcode.entries.get(idx))
            else {
                return;
            };
            lines.push(Line::from(Span::styled(
                e.name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "{lbl_kind}: {}",
                format_xcode_kind(e.kind, state.language)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", e.path.display())));
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui_m.dev_size_with_files",
                &[
                    ("label", lbl_sz),
                    ("bytes", &format_bytes_for(state.language, e.size_bytes)),
                    (
                        "files",
                        &tr_plural_args(
                            state.language,
                            "tui_p.count_files",
                            usize::try_from(e.file_count).unwrap_or(usize::MAX),
                            &[],
                        ),
                    ),
                ],
            )));
            lines.push(Line::from(e.note.clone()));
        }
        DevInfraRow::AndroidGradle(idx) => {
            let Some(e) = state
                .dev_infra
                .as_ref()
                .and_then(|inv| inv.android_gradle.entries.get(idx))
            else {
                return;
            };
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
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui_m.dev_size_with_files",
                &[
                    ("label", lbl_sz),
                    ("bytes", &format_bytes_for(state.language, e.size_bytes)),
                    (
                        "files",
                        &tr_plural_args(
                            state.language,
                            "tui_p.count_files",
                            usize::try_from(e.file_count).unwrap_or(usize::MAX),
                            &[],
                        ),
                    ),
                ],
            )));
            lines.push(Line::from(e.note.clone()));
        }
        DevInfraRow::Toolchain(idx) => {
            let Some(t) = state
                .dev_infra
                .as_ref()
                .and_then(|inv| inv.toolchains.entries.get(idx))
            else {
                return;
            };
            lines.push(Line::from(Span::styled(
                t.name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "{lbl_store}: {}",
                format_toolchain_kind(t.kind, state.language)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", t.path.display())));
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui.dev.apparent_dedup_hardlink_saved",
                &[
                    ("0", &format_bytes_for(state.language, t.apparent_bytes)),
                    ("1", &format_bytes_for(state.language, t.dedup_bytes)),
                    (
                        "2",
                        &format_bytes_for(state.language, t.hardlink_saved_bytes),
                    ),
                ],
            )));
            lines.push(Line::from(t.note.clone()));
        }
        DevInfraRow::ContainerSummary => {
            let Some(inv) = state.dev_infra.as_ref() else {
                return;
            };
            lines.push(Line::from(Span::styled(
                tr(state.language, "dev_infra.containers"),
                palette.title_style(),
            )));
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui.dev.images_containers_volumes_buildcache",
                &[
                    (
                        "0",
                        &format_bytes_for(state.language, inv.containers.images_reclaimable_bytes),
                    ),
                    (
                        "1",
                        &format_bytes_for(
                            state.language,
                            inv.containers.containers_reclaimable_bytes,
                        ),
                    ),
                    (
                        "2",
                        &format_bytes_for(state.language, inv.containers.volumes_reclaimable_bytes),
                    ),
                    (
                        "3",
                        &format_bytes_for(state.language, inv.containers.buildx_reclaimable_bytes),
                    ),
                ],
            )));
            if !inv.containers.inactive_buildx_builders.is_empty() {
                let bld_lbl = tr(state.language, "tui.dev.inactive_buildx");
                lines.push(Line::from(format!(
                    "{bld_lbl}: {}",
                    inv.containers.inactive_buildx_builders.join(", ")
                )));
            }
        }
        DevInfraRow::ContainerImage(idx) => {
            let Some(img) = state
                .dev_infra
                .as_ref()
                .and_then(|inv| inv.containers.images.get(idx))
            else {
                return;
            };
            lines.push(Line::from(Span::styled(
                format!("{}:{}", img.repository, img.tag),
                palette.title_style(),
            )));
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui_m.dev_image_id_line",
                &[("id", &img.image_id)],
            )));
            let dang_lbl = tr(state.language, "tui.dev.dangling");
            lines.push(Line::from(format!(
                "{lbl_sz}: {} · {dang_lbl}: {}",
                format_bytes_for(state.language, img.size_bytes),
                img.dangling
            )));
        }
        DevInfraRow::ContainerVolume(idx) => {
            let Some(vol) = state
                .dev_infra
                .as_ref()
                .and_then(|inv| inv.containers.volumes.get(idx))
            else {
                return;
            };
            lines.push(Line::from(Span::styled(
                vol.name.clone(),
                palette.title_style(),
            )));
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui_m.dev_driver_line",
                &[("driver", &vol.driver)],
            )));
            let (links_lbl, dang_lbl) = (
                tr(state.language, "tui.dev.links"),
                tr(state.language, "tui.dev.dangling"),
            );
            lines.push(Line::from(format!(
                "{lbl_sz}: {} · {links_lbl}: {} · {dang_lbl}: {}",
                format_bytes_for(state.language, vol.size_bytes),
                vol.links,
                vol.dangling
            )));
        }
        DevInfraRow::VmDisk(idx) => {
            let Some(disk) = state
                .dev_infra
                .as_ref()
                .and_then(|inv| inv.vm_disks.disks.get(idx))
            else {
                return;
            };
            lines.push(Line::from(Span::styled(
                tr(state.language, "dev_infra.vm_disks"),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "{lbl_rt}: {}",
                format_vm_runtime(disk.runtime)
            )));
            lines.push(Line::from(format!("{lbl_path}: {}", disk.path.display())));
            lines.push(Line::from(tr_fmt(
                state.language,
                "tui.dev.physical_virtual_est_reclaimable",
                &[
                    ("0", &format_bytes_for(state.language, disk.physical_bytes)),
                    ("1", &format_bytes_for(state.language, disk.apparent_bytes)),
                    (
                        "2",
                        &format_bytes_for(state.language, disk.reclaimable_estimate_bytes),
                    ),
                ],
            )));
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
            if disk.runtime == VmDiskRuntime::Wsl2 {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!("[K] {}", tr(state.language, "wsl_compact.compact_btn")),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                )));
            }
        }
        DevInfraRow::NixGcRoot(idx) => {
            let Some(nix) = state.nix_gc_roots.as_ref() else {
                return;
            };
            let Some(pin) = nix.pins.get(idx) else {
                return;
            };
            lines.push(Line::from(Span::styled(
                tr(state.language, "tui_m.nix.title"),
                palette.title_style(),
            )));
            lines.push(Line::from(Span::styled(
                tr_fmt(
                    state.language,
                    "tui_m.nix.summary",
                    &[
                        ("count", &nix.pins.len().to_string()),
                        (
                            "bytes",
                            &format_bytes_for(state.language, nix.total_pinned_store_bytes),
                        ),
                        ("dangling", &nix.dangling_pins.to_string()),
                    ],
                ),
                palette.muted_style(),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "{lbl_kind}: {}",
                format_nix_pin_kind(pin.pin_kind)
            )));
            if let Some(proj) = &pin.project_dir {
                lines.push(Line::from(format!("{lbl_path}: {}", proj.display())));
            }
            lines.push(Line::from(format!(
                "GC Root: {} -> {}",
                pin.gcroot_link.display(),
                pin.target_path.display()
            )));
            if let Some(store) = &pin.store_path {
                lines.push(Line::from(format!("{lbl_store}: {}", store.display())));
            }
            lines.push(Line::from(format!(
                "{lbl_sz}: {}",
                format_bytes_for(state.language, pin.store_bytes)
            )));
            if !pin.target_exists {
                lines.push(Line::from(Span::styled(
                    format!("! {}", tr(state.language, "tui_m.nix.dangling")),
                    Style::default().fg(palette.warning),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(pin.explanation.clone()));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("[N] {}", tr(state.language, "tui_m.nix.empty")),
                palette.muted_style(),
            )));
        }
    }

    super::render_inspector_paragraph(frame, inner, lines, state, None);
}

fn format_nix_pin_kind(kind: NixGcRootPinKind) -> &'static str {
    match kind {
        NixGcRootPinKind::Direnv => ".direnv",
        NixGcRootPinKind::Devenv => ".devenv",
        NixGcRootPinKind::Devbox => ".devbox",
        NixGcRootPinKind::Lorri => "lorri",
        NixGcRootPinKind::ResultSymlink => "result",
        NixGcRootPinKind::Other => "other",
    }
}
