use broomie_core::analyzer::{
    DiskColorMode, DiskSizeBasis, NodeProvenanceFlags, is_sparse_file_entry,
};
use broomie_core::platform::OsKind;
use broomie_core::{DeletionMode, Language};
use chrono::Utc;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, ListItem, Paragraph, Row, Table, Wrap};

use crate::app::{
    AppState, DiskSubView, FocusPane, LargeFileCategory, LargeSortBy, SpaceLensViewMode,
};
use crate::components::widgets::{
    compute_viewport_window, format_bytes_for, fractional_bar, glyphs, render_inline_search_bar,
    render_subview_strip, render_windowed_list, render_windowed_table, truncate_display,
};
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};
use crate::theme::ThemePalette;

mod dupes_basket;
mod space_lens;

use dupes_basket::{
    append_age_matrix_lines, append_btrfs_compsize_lines, append_remote_ssh_lines,
    render_collector_basket_view, render_duplicates, render_insights_view,
};
use space_lens::{
    append_cloud_storage_lines, append_collector_basket_lines, append_disk_snapshots_lines,
    append_hidden_space_insights_lines, append_package_ownership_lines,
    append_volume_space_breakdown_lines, basket_status_badge, disk_node_color_tag,
    format_threshold_label, render_hidden_insights_compact_bar, render_large_old,
    render_space_lens_summary_strip,
};

/// Renders `[4] Space Lens & Disk`: Tree, Large/Old, Duplicates & Hygiene, Basket, Insights.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        state.hygiene_body_area = Rect::default();
        return;
    }

    let palette = state.palette();
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(3)])
        .split(area);

    let basket_lbl = if !state.collector_basket.is_empty() {
        format!(
            "{} ({})",
            if area.width >= 115 {
                tr(state.language, "gui.disk.tab_basket")
            } else {
                tr(state.language, "tui_m.disk_sub_basket_short")
            },
            state.collector_basket.len()
        )
    } else if area.width >= 115 {
        tr(state.language, "gui.disk.tab_basket").to_string()
    } else {
        tr(state.language, "tui_m.disk_sub_basket_short").to_string()
    };
    let insights_lbl = tr(state.language, "tui.disk.insights");
    let dupes_lbl = if area.width >= 135 {
        tr(state.language, "disk.sub_dupes")
    } else {
        tr(state.language, "key.dupes")
    };
    let effective_subview = state.disk_subview;
    let sub_labels_owned: Vec<&str> = if area.width >= 135 {
        vec![
            tr(state.language, "disk.sub_tree"),
            tr(state.language, "disk.sub_large"),
            dupes_lbl,
            basket_lbl.as_str(),
            insights_lbl,
        ]
    } else {
        vec![
            tr(state.language, "tui_m.disk_sub_tree_short"),
            tr(state.language, "tui.disk.large"),
            dupes_lbl,
            basket_lbl.as_str(),
            insights_lbl,
        ]
    };
    let active_idx = match effective_subview {
        DiskSubView::Tree => 0,
        DiskSubView::LargeOld => 1,
        DiskSubView::Duplicates => 2,
        DiskSubView::Basket => 3,
        DiskSubView::Insights => 4,
    };

    let right_badge = match effective_subview {
        DiskSubView::LargeOld => {
            let threshold_str = format_threshold_label(state.large_threshold_mb());
            let age_lbl = state.large_age_filter.label(state.language);
            let cat_lbl = match state.large_category_filter {
                None => tr(state.language, "upgrade.filter_all"),
                Some(LargeFileCategory::Archives) => tr(state.language, "gui.disk.cat_archives"),
                Some(LargeFileCategory::Videos) => tr(state.language, "gui.disk.cat_videos"),
                Some(LargeFileCategory::DiskImages) => {
                    tr(state.language, "gui.disk.cat_disk_images")
                }
                Some(LargeFileCategory::VirtualMachines) => tr(state.language, "gui.disk.cat_vms"),
                Some(LargeFileCategory::ModelsData) => {
                    tr(state.language, "gui.disk.cat_models_data")
                }
                Some(LargeFileCategory::Other) => tr(state.language, "gui.disk.cat_other"),
            };
            let sort_lbl = match state.large_sort_by {
                LargeSortBy::Size => tr(state.language, "radar.col_size"),
                LargeSortBy::Age => tr(state.language, "disk.age_days"),
                LargeSortBy::Name => tr(state.language, "disk.col_entry"),
                LargeSortBy::Category => tr(state.language, "cleaner.category"),
            };
            let cloud_flag = if state.large_include_cloud_placeholders {
                tr(state.language, "tui.agents.on")
            } else {
                tr(state.language, "tui.agents.off")
            };
            let cloud_str = tr_fmt(
                state.language,
                "tui_m.disk_large_cloud_flag",
                &[("flag", cloud_flag)],
            );
            let mode_suffix = if state.cleaner_deletion_mode == DeletionMode::Trash {
                String::new()
            } else {
                format!(
                    " │ [T] {}",
                    state.deletion_mode_label(state.cleaner_deletion_mode)
                )
            };
            Some(Span::styled(
                format!(
                    " >= {threshold_str} [m] │ {age_lbl} [A] │ {cat_lbl} [f] │ {sort_lbl} [O] │ {cloud_str} [C]{mode_suffix} "
                ),
                palette.pill_accent_style(),
            ))
        }
        DiskSubView::Duplicates => {
            if state.media_dupe_mode {
                let vid_lbl = if state.media_include_video {
                    tr(state.language, "tui.agents.on")
                } else {
                    tr(state.language, "tui.agents.off")
                };
                let vid_str = tr_fmt(state.language, "tui_m.disk_vid_flag", &[("flag", vid_lbl)]);
                let wasted = state
                    .media_duplicates
                    .as_ref()
                    .map_or(0, |r| r.total_wasted_bytes);
                Some(Span::styled(
                    format!(
                        " {} │ [g] dHash<={} │ [V] {vid_str} ",
                        format_bytes_for(state.language, wasted),
                        state.media_hamming_distance,
                    ),
                    palette.pill_accent_style(),
                ))
            } else {
                state.duplicates.as_ref().map(|r| {
                    Span::styled(
                        format!(
                            " {} ",
                            format_bytes_for(state.language, r.total_wasted_bytes)
                        ),
                        Style::default()
                            .fg(palette.warning)
                            .add_modifier(Modifier::BOLD),
                    )
                })
            }
        }
        DiskSubView::Tree => {
            let color_lbl = match state.disk_color_mode {
                DiskColorMode::ByType => tr(state.language, "space_lens.color_by_type"),
                DiskColorMode::ByAge => tr(state.language, "space_lens.color_by_age"),
                DiskColorMode::BySize => tr(state.language, "space_lens.color_by_size"),
            };
            let view_lbl = match state.disk_view_mode {
                SpaceLensViewMode::Tree => tr(state.language, "space_lens.view_tree"),
                SpaceLensViewMode::MillerColumns => tr(state.language, "space_lens.view_miller"),
                SpaceLensViewMode::FlatFiles => tr(state.language, "space_lens.view_flat"),
            };
            let basis_lbl = match state.disk_size_basis {
                DiskSizeBasis::Allocated => tr(state.language, "space_lens.basis_allocated"),
                DiskSizeBasis::Apparent => tr(state.language, "space_lens.basis_apparent"),
            };
            let root_name = state
                .disk_root
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| state.disk_root.display().to_string());
            let root_hint = format!("[o] {}", truncate_display(&root_name, 14));
            let vols = state.filtered_mounted_volumes();
            let vol_hint = if vols.len() > 1 {
                format!(
                    " │ [K] {} ({}/{})",
                    tr(state.language, "tui.disk.volume_label"),
                    state.disk_volume_idx.min(vols.len().saturating_sub(1)) + 1,
                    vols.len()
                )
            } else {
                String::new()
            };
            if !state.collector_basket.is_empty() {
                Some(Span::styled(
                    format!(
                        " {root_hint}{vol_hint} │ [c] {color_lbl} │ {}: {} • {} ",
                        tr(state.language, "gui.disk.tab_basket"),
                        state.collector_basket.len(),
                        format_bytes_for(state.language, state.collector_basket.total_bytes())
                    ),
                    palette.pill_accent_style(),
                ))
            } else if !state.is_power_mode() {
                Some(Span::styled(
                    format!(" {root_hint}{vol_hint} │ [c] {color_lbl} "),
                    palette.pill_secondary_style(),
                ))
            } else if state.disk_bar_mode {
                Some(Span::styled(
                    format!(
                        " {root_hint}{vol_hint} │ [b] {} │ [u] {basis_lbl} │ [c] {color_lbl} ",
                        tr(state.language, "disk.tree_bars_badge")
                    ),
                    palette.pill_accent_style(),
                ))
            } else {
                let ro_hint = if state.disk_include_readonly_mounts {
                    tr(state.language, "tui_m.disk_ro_flag")
                } else {
                    ""
                };
                Some(Span::styled(
                    format!(
                        " {root_hint}{vol_hint}{ro_hint} │ [m] {view_lbl} │ [u] {basis_lbl} │ [c] {color_lbl} "
                    ),
                    palette.pill_secondary_style(),
                ))
            }
        }
        DiskSubView::Basket => {
            if !state.collector_basket.is_empty() {
                Some(Span::styled(
                    format!(
                        " {} • {} ",
                        state.collector_basket.len(),
                        format_bytes_for(state.language, state.collector_basket.total_bytes())
                    ),
                    palette.pill_accent_style(),
                ))
            } else {
                None
            }
        }
        DiskSubView::Insights => (!state.hidden_space_insights.is_empty()).then(|| {
            Span::styled(
                format!(" {} ", state.hidden_space_insights.len()),
                palette.pill_secondary_style(),
            )
        }),
    };

    let mut subview_areas = std::mem::take(&mut state.subview_bar_areas);
    render_subview_strip(
        frame,
        rows[0],
        &sub_labels_owned,
        active_idx,
        right_badge,
        &palette,
        &mut subview_areas,
    );
    state.subview_bar_areas = subview_areas;

    match effective_subview {
        DiskSubView::Tree => render_disk_tree(frame, rows[1], state),
        DiskSubView::LargeOld => render_large_old(frame, rows[1], state),
        DiskSubView::Duplicates => render_duplicates(frame, rows[1], state),
        DiskSubView::Basket => render_collector_basket_view(frame, rows[1], state),
        DiskSubView::Insights => render_insights_view(frame, rows[1], state),
    }
}

pub(super) fn should_show_split_inspector(area: Rect, state: &AppState) -> (bool, bool) {
    let term_w = state.last_terminal_width.max(area.width);
    if term_w >= 136 {
        (true, false)
    } else if state.focus_pane == FocusPane::Inspector {
        if term_w >= 100 {
            (true, false)
        } else {
            (false, true)
        }
    } else {
        (false, false)
    }
}

pub(super) fn render_disk_tree(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_split_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_tree_inspector(frame, area, state, true);
        return;
    }

    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
            .split(area);
        render_tree_master(frame, cols[0], state, false);
        render_tree_inspector(frame, cols[1], state, false);
    } else {
        let show_compact_insights = !state.hidden_space_insights.is_empty();
        render_tree_master(frame, area, state, show_compact_insights);
    }
}

pub(super) fn disk_children_sorted_desc(
    children: &[broomie_core::analyzer::DiskTreeNode],
    basis: DiskSizeBasis,
) -> bool {
    let mut prev = u64::MAX;
    for c in children {
        let sz = basis.node_bytes(c);
        if sz > prev {
            return false;
        }
        prev = sz;
    }
    true
}

pub(super) fn format_provenance_badges(
    flags: NodeProvenanceFlags,
    power_mode: bool,
    palette: &ThemePalette,
) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let specs: [(NodeProvenanceFlags, &str, Color, bool); 8] = [
        (
            NodeProvenanceFlags::SKIPPED_MOUNT,
            "[Mnt]",
            palette.info,
            true,
        ),
        (
            NodeProvenanceFlags::FIRMLINK_TWIN,
            "[Firm]",
            palette.info,
            true,
        ),
        (
            NodeProvenanceFlags::CLOUD_PLACEHOLDER,
            "[Cloud]",
            palette.info,
            false,
        ),
        (
            NodeProvenanceFlags::HARDLINK_DUPLICATE,
            "[HL]",
            palette.accent_secondary,
            true,
        ),
        (
            NodeProvenanceFlags::APFS_CLONE,
            "[Clone]",
            palette.accent_secondary,
            true,
        ),
        (
            NodeProvenanceFlags::REFLINK_RECLAIMABLE,
            "[Reflink]",
            palette.success,
            false,
        ),
        (
            NodeProvenanceFlags::SPARSE_FILE,
            "[Sparse]",
            palette.warning,
            true,
        ),
        (
            NodeProvenanceFlags::PERMISSION_DENIED,
            "[Perm]",
            palette.danger,
            false,
        ),
    ];
    for (flag, label, color, power_only) in specs {
        if (!power_only || power_mode) && flags.contains(flag) {
            spans.push(Span::raw(" "));
            spans.push(Span::styled(
                label.to_string(),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ));
        }
    }
    spans
}

pub(super) fn render_bar_color_legend(
    frame: &mut Frame<'_>,
    area: Rect,
    mode: DiskColorMode,
    lang: Language,
    palette: &ThemePalette,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let mut spans = vec![Span::styled(
        format!(" [c] {}: ", tr(lang, "space_lens.legend_label")),
        palette.muted_style(),
    )];
    let entries: &[(&str, Color)] = match mode {
        DiskColorMode::ByType => &[
            ("[Media]", palette.accent),
            ("[Archive]", palette.warning),
            ("[Code]", palette.info),
            ("[Doc]", palette.success),
            ("[App]", palette.accent_secondary),
            ("[Cache]", palette.danger),
            ("[Dir]", palette.info),
        ],
        DiskColorMode::ByAge => &[
            ("[<30d]", palette.success),
            ("[30-180d]", palette.info),
            ("[180-365d]", palette.warning),
            ("[>1y]", palette.danger),
            ("[?age]", palette.fg_muted),
        ],
        DiskColorMode::BySize => &[
            ("[>=50%]", palette.danger),
            ("[>=20%]", palette.warning),
            ("[>=5%]", palette.accent),
            ("[<5%]", palette.fg_muted),
        ],
    };
    for (idx, (tag, color)) in entries.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::raw(" "));
        }
        spans.push(Span::styled(*tag, Style::default().fg(*color)));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.surface_style()),
        area,
    );
}

pub(super) fn render_tree_master(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    show_compact_insights: bool,
) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();

    let basis = state.disk_size_basis;
    let basis_label = match basis {
        DiskSizeBasis::Allocated => tr(state.language, "space_lens.basis_allocated"),
        DiskSizeBasis::Apparent => tr(state.language, "space_lens.basis_apparent"),
    };
    let title = if let Some(node) = state.current_disk_node() {
        let mode_suffix = match state.disk_view_mode {
            SpaceLensViewMode::MillerColumns => {
                format!(" · {}", tr(state.language, "space_lens.view_miller"))
            }
            SpaceLensViewMode::FlatFiles => {
                format!(" · {}", tr(state.language, "space_lens.view_flat"))
            }
            SpaceLensViewMode::Tree => {
                if state.disk_bar_mode {
                    format!(" · {}", tr(state.language, "disk.tree_bars_badge"))
                } else {
                    String::new()
                }
            }
        };
        format!(
            " {}{mode_suffix} [{basis_label}] — {} ({}) ",
            tr(state.language, "disk.tree"),
            node.path.display(),
            format_bytes_for(state.language, basis.node_bytes(node))
        )
    } else {
        format!(" {} ", tr(state.language, "disk.tree"))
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

    if state.current_disk_node().is_none() {
        state.list_body_area = Rect::default();
        state.disk_tree_table_state.select(None);
        let msg_area = if show_compact_insights && inner.height >= 2 {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(1), Constraint::Length(1)])
                .split(inner);
            render_hidden_insights_compact_bar(frame, chunks[1], state, &palette);
            chunks[0]
        } else {
            inner
        };
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.tree_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            msg_area,
        );
        return;
    }

    let view_mode = state.disk_view_mode;
    let perm_denied_count = state
        .disk_scan_extras
        .as_ref()
        .map_or(0, |e| e.permission_denied_count);

    // Optional clickable breadcrumb bar + optional inline search bar
    let mut body_area = inner;
    if body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        render_breadcrumb_bar(frame, chunks[0], state, &palette);
        body_area = chunks[1];
    }
    if searching && body_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let (matched, total_items) = if view_mode == SpaceLensViewMode::FlatFiles {
            let (files, indices) = state.cached_filtered_flat_file_indices();
            (indices.len(), files.len())
        } else if let Some(node) = state.current_disk_node() {
            let total_children = node.children.len();
            let fast_sorted = state.search_input.value().trim().is_empty()
                && disk_children_sorted_desc(&node.children, basis);
            let matched = if fast_sorted {
                total_children
            } else {
                state.filtered_disk_children().len()
            };
            (matched, total_children)
        } else {
            (0, 0)
        };
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            matched,
            total_items,
            state.icon_set,
            state.language,
            &palette,
        );
        body_area = chunks[1];
    }

    if show_compact_insights && body_area.height >= 8 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(2), Constraint::Length(1)])
            .split(body_area);
        render_hidden_insights_compact_bar(frame, chunks[1], state, &palette);
        body_area = chunks[0];
    }

    if body_area.width >= 95
        && body_area.height >= 10
        && (state.volume_space_breakdown.is_some()
            || state.package_ownership.is_some()
            || !state.collector_basket.is_empty())
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(2)])
            .split(body_area);
        render_space_lens_summary_strip(frame, chunks[0], state, &palette);
        body_area = chunks[1];
    }

    if perm_denied_count > 0 && body_area.height >= 5 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(2)])
            .split(body_area);
        let mut perm_spans = vec![
            Span::styled(
                "[Perm] ",
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "{}: {perm_denied_count}",
                    tr(state.language, "space_lens.perm_denied_dirs")
                ),
                palette.muted_style(),
            ),
        ];
        if matches!(state.profile.os, OsKind::MacOs { .. }) {
            perm_spans.push(Span::raw(" · "));
            perm_spans.push(Span::styled(
                tr(state.language, "tui.disk.open_fda_hint"),
                Style::default().fg(palette.accent),
            ));
        }
        let perm_line = Line::from(perm_spans);
        frame.render_widget(
            Paragraph::new(perm_line).style(palette.surface_style()),
            chunks[0],
        );
        body_area = chunks[1];
    }

    if view_mode == SpaceLensViewMode::FlatFiles {
        render_flat_files_table(frame, body_area, state, &palette);
        return;
    }

    if view_mode == SpaceLensViewMode::MillerColumns {
        render_miller_columns(frame, body_area, state, &palette);
        return;
    }

    let Some(node) = state.current_disk_node() else {
        return;
    };
    let node_path_disp = node.path.display().to_string();
    let basis_total = basis.node_bytes(node).max(1);
    let node_size = basis.node_bytes(node);
    let node_files = node.file_count;
    let has_parent = !state.disk_breadcrumb.is_empty();
    let filter_trimmed = state.search_input.value().trim().is_empty();
    let fast_sorted = filter_trimmed && disk_children_sorted_desc(&node.children, basis);
    let children_len = if fast_sorted {
        node.children.len()
    } else {
        state.filtered_disk_children().len()
    };

    if state.disk_bar_mode {
        if body_area.height >= 3 {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Min(1)])
                .split(body_area);
            render_bar_color_legend(
                frame,
                chunks[0],
                state.disk_color_mode,
                state.language,
                &palette,
            );
            body_area = chunks[1];
        }
        let bar_w = if body_area.width >= 100 {
            20
        } else if body_area.width >= 70 {
            14
        } else if body_area.width >= 50 {
            10
        } else {
            6
        };
        let bar_rows = state.disk_nested_bar_rows(bar_w);
        let parent_offset = usize::from(has_parent);
        let total_bar_rows = bar_rows.len() + parent_offset;
        if total_bar_rows == 0 {
            state.list_body_area = Rect::default();
            state.disk_bar_list_state.select(None);
            frame.render_widget(
                Paragraph::new(format!(
                    "{} ({}, {})",
                    node_path_disp,
                    format_bytes_for(state.language, node_size),
                    tr_plural_fmt(
                        state.language,
                        "tui_p.count_files",
                        usize::try_from(node_files).unwrap_or(usize::MAX),
                        &[],
                    )
                ))
                .wrap(Wrap { trim: false }),
                body_area,
            );
            return;
        }

        state.list_body_area = body_area;
        let selected_idx = state.disk_selected.min(total_bar_rows - 1);
        let (start, end) = compute_viewport_window(
            Some(selected_idx),
            state.disk_bar_list_state.offset(),
            body_area.height as usize,
            total_bar_rows,
        );
        let now = Utc::now();
        let mut list_items: Vec<ListItem<'_>> = Vec::with_capacity(end.saturating_sub(start));
        for vis_idx in start..end {
            if has_parent && vis_idx == 0 {
                list_items.push(ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{} .. ", g.folder),
                        Style::default()
                            .fg(palette.accent_secondary)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(tr(state.language, "disk.parent_dir"), palette.muted_style()),
                ])));
                continue;
            }
            let row = &bar_rows[vis_idx - parent_offset];
            let pct = f64::from(row.ratio) * 100.0;
            let (color_tag, bar_color) = disk_node_color_tag(
                state.disk_color_mode,
                &row.path,
                row.is_dir,
                None,
                f64::from(row.ratio),
                now,
                &palette,
            );
            let basket_status = state.basket_path_status(&row.path);
            let prov_flags = state
                .disk_scan_extras
                .as_ref()
                .and_then(|e| e.provenance_by_path.get(&row.path).copied())
                .unwrap_or(NodeProvenanceFlags::NONE);
            let indent = if row.depth == 0 {
                String::new()
            } else {
                let prefix = "  ".repeat(row.depth.saturating_sub(1));
                let branch = if row.is_last_sibling {
                    "└─"
                } else {
                    "├─"
                };
                format!("{prefix}{branch}")
            };
            let label = if row.depth == 0 {
                row.path.display().to_string()
            } else if row.is_dir {
                format!("{}/", row.name)
            } else {
                row.name.clone()
            };
            let name_style = if row.depth == 0 {
                Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD)
            } else if row.is_dir {
                Style::default().fg(palette.fg).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(palette.fg)
            };
            let mut spans = vec![
                Span::styled(
                    format!("{:>9} ", format_bytes_for(state.language, row.size_bytes)),
                    Style::default().fg(palette.warning),
                ),
                Span::styled(format!("{pct:5.1}% "), palette.muted_style()),
                Span::styled(format!("{} ", row.bar), Style::default().fg(bar_color)),
                Span::styled(indent, palette.subtle_border_style()),
                Span::styled(label, name_style),
                Span::styled(format!(" {color_tag}"), Style::default().fg(bar_color)),
            ];
            spans.extend(format_provenance_badges(
                prov_flags,
                state.is_power_mode(),
                &palette,
            ));
            if let Some((badge, style)) = basket_status_badge(basket_status, &palette) {
                spans.push(Span::raw(" "));
                spans.push(Span::styled(badge, style));
            }
            list_items.push(ListItem::new(Line::from(spans)));
        }

        render_windowed_list(
            frame,
            body_area,
            list_items,
            start,
            Some(selected_idx),
            &mut state.disk_bar_list_state,
            palette.highlight_style(),
            "▶ ",
        );
        return;
    }

    let bar_w = if body_area.width >= 78 {
        10
    } else if body_area.width >= 58 {
        8
    } else {
        6
    };
    let parent_offset = usize::from(has_parent);
    let list_body_rect = Rect::new(
        body_area.x,
        body_area.y.saturating_add(1),
        body_area.width,
        body_area.height.saturating_sub(1),
    );
    state.list_body_area = list_body_rect;
    let row_count = parent_offset + children_len;
    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_tree_table_state.select(None);
        frame.render_widget(
            Paragraph::new(format!(
                "{} ({}, {})",
                node_path_disp,
                format_bytes_for(state.language, node_size),
                tr_plural_fmt(
                    state.language,
                    "tui_p.count_files",
                    usize::try_from(node_files).unwrap_or(usize::MAX),
                    &[],
                )
            ))
            .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    let selected_idx = state.disk_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_tree_table_state.offset(),
        list_body_rect.height as usize,
        row_count,
    );

    let cached_children = if fast_sorted {
        None
    } else {
        Some(state.filtered_disk_children())
    };
    let now = Utc::now();
    let mut table_rows: Vec<Row<'_>> = Vec::with_capacity(end.saturating_sub(start));
    for vis_idx in start..end {
        if has_parent && vis_idx == 0 {
            table_rows.push(Row::new(vec![
                Cell::from(Span::styled(
                    format!("{} ..", g.folder),
                    Style::default()
                        .fg(palette.accent_secondary)
                        .add_modifier(Modifier::BOLD),
                )),
                Cell::from("—"),
                Cell::from(Span::styled(
                    tr(state.language, "disk.parent_dir"),
                    palette.muted_style(),
                )),
                Cell::from(""),
            ]));
            continue;
        }
        let child = if let Some(children) = cached_children.as_ref() {
            children[vis_idx - parent_offset]
        } else if let Some(node) = state.current_disk_node() {
            &node.children[vis_idx - parent_offset]
        } else {
            continue;
        };
        let child_bytes = basis.node_bytes(child);
        let ratio = (child_bytes as f64 / basis_total as f64).clamp(0.0, 1.0);
        let pct = ratio * 100.0;
        let bar = fractional_bar(ratio, bar_w, state.icon_set);
        let kind = if child.is_dir { "/" } else { "" };
        let icon = if child.is_dir { g.folder } else { g.file };
        let (color_tag, bar_color) = disk_node_color_tag(
            state.disk_color_mode,
            &child.path,
            child.is_dir,
            child.modified_at,
            ratio,
            now,
            &palette,
        );
        let basket_status = state.basket_path_status(&child.path);
        let prov_flags = state.provenance_flags_for_node(child);
        let mut entry_spans = vec![Span::raw(format!("{icon} {}{kind}", child.name))];
        entry_spans.extend(format_provenance_badges(
            prov_flags,
            state.is_power_mode(),
            &palette,
        ));
        entry_spans.push(Span::raw(" "));
        entry_spans.push(Span::styled(color_tag, Style::default().fg(bar_color)));
        if let Some((badge, style)) = basket_status_badge(basket_status, &palette) {
            entry_spans.push(Span::raw(" "));
            entry_spans.push(Span::styled(badge, style));
        }
        table_rows.push(Row::new(vec![
            Cell::from(Line::from(entry_spans)),
            Cell::from(format!(
                "{:>9}",
                format_bytes_for(state.language, child_bytes)
            )),
            Cell::from(Line::from(vec![
                Span::styled(bar, Style::default().fg(bar_color)),
                Span::styled(format!(" {:5.1}%", pct), palette.muted_style()),
            ])),
            Cell::from(tr_plural_fmt(
                state.language,
                "tui_p.count_files",
                usize::try_from(child.file_count).unwrap_or(usize::MAX),
                &[],
            )),
        ]));
    }
    let materialized_count = table_rows.len();
    drop(cached_children);

    let table = Table::new(
        table_rows,
        [
            Constraint::Min(24),
            Constraint::Length(10),
            Constraint::Length((bar_w + 8) as u16),
            Constraint::Length(9),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "disk.col_entry"),
            tr(state.language, "cleaner.size"),
            tr(state.language, "disk.col_usage"),
            tr(state.language, "cleaner.files"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        body_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.disk_tree_table_state,
    );
}

pub(super) fn render_flat_files_table(
    frame: &mut Frame<'_>,
    body_area: Rect,
    state: &mut AppState,
    palette: &ThemePalette,
) {
    let (files, indices) = state.cached_filtered_flat_file_indices();
    if indices.is_empty() {
        state.list_body_area = Rect::default();
        state.disk_flat_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "space_lens.flat_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            body_area,
        );
        return;
    }

    let list_body_rect = Rect::new(
        body_area.x,
        body_area.y.saturating_add(1),
        body_area.width,
        body_area.height.saturating_sub(1),
    );
    state.list_body_area = list_body_rect;
    let row_count = indices.len();
    let selected_idx = state.disk_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_flat_table_state.offset(),
        list_body_rect.height as usize,
        row_count,
    );
    let power_mode = state.is_power_mode();
    let g = glyphs(state.icon_set);
    let table_rows: Vec<Row<'_>> = indices[start..end]
        .iter()
        .map(|&idx| {
            let entry = &files[idx];
            let mut spans = vec![Span::raw(format!("{} {} ", g.file, entry.name))];
            let prov_flags = state
                .disk_scan_extras
                .as_ref()
                .and_then(|e| e.provenance_by_path.get(&entry.path).copied())
                .unwrap_or(NodeProvenanceFlags::NONE);
            let is_cloud = prov_flags.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER);
            if is_cloud {
                spans.push(Span::styled(
                    "[Cloud]",
                    Style::default()
                        .fg(palette.info)
                        .add_modifier(Modifier::BOLD),
                ));
            } else if power_mode
                && (prov_flags.contains(NodeProvenanceFlags::SPARSE_FILE)
                    || is_sparse_file_entry(
                        &entry.name,
                        false,
                        false,
                        entry.size_bytes,
                        entry.apparent_bytes,
                    ))
            {
                spans.push(Span::styled(
                    "[Sparse]",
                    Style::default()
                        .fg(palette.warning)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            Row::new(vec![
                Cell::from(Line::from(spans)),
                Cell::from(format!(
                    "{:>10}",
                    format_bytes_for(state.language, entry.size_bytes)
                )),
                Cell::from(format!(
                    "{:>10}",
                    format_bytes_for(state.language, entry.apparent_bytes)
                )),
                Cell::from(entry.extension.clone()),
                Cell::from(Span::styled(
                    entry.path.display().to_string(),
                    palette.muted_style(),
                )),
            ])
        })
        .collect();
    let materialized_count = table_rows.len();

    let table = Table::new(
        table_rows,
        [
            Constraint::Percentage(30),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(8),
            Constraint::Min(14),
        ],
    )
    .header(
        Row::new(vec![
            tr(state.language, "disk.col_entry"),
            tr(state.language, "space_lens.flat_col_allocated"),
            tr(state.language, "space_lens.flat_col_apparent"),
            tr(state.language, "space_lens.flat_col_ext"),
            tr(state.language, "cleaner.path"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        body_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.disk_flat_table_state,
    );
}

pub(super) fn render_miller_columns(
    frame: &mut Frame<'_>,
    body_area: Rect,
    state: &mut AppState,
    palette: &ThemePalette,
) {
    if body_area.width < 12 || body_area.height < 3 {
        state.list_body_area = Rect::default();
        return;
    }
    let g = glyphs(state.icon_set);
    let basis = state.disk_size_basis;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(42),
            Constraint::Percentage(33),
        ])
        .split(body_area);

    // Left column: Parent directory siblings
    let parent_block = Block::default()
        .borders(Borders::RIGHT)
        .border_style(palette.subtle_border_style())
        .title(Span::styled(
            format!(" {} ", tr(state.language, "space_lens.miller_parent")),
            palette.muted_style(),
        ));
    let parent_inner = parent_block.inner(cols[0]);
    frame.render_widget(parent_block, cols[0]);
    if let Some(parent) = state.parent_disk_node() {
        let cur_name = state.disk_breadcrumb.last().map(String::as_str);
        let parent_items: Vec<ListItem<'_>> = parent
            .children
            .iter()
            .take(parent_inner.height as usize)
            .map(|c| {
                let active = cur_name == Some(c.name.as_str());
                let prefix = if active { "▶ " } else { "  " };
                let style = if active {
                    palette.highlight_style()
                } else {
                    Style::default().fg(palette.fg)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{prefix}{}", c.name), style),
                    Span::styled(
                        format!(" {}", format_bytes_for(state.language, basis.node_bytes(c))),
                        palette.muted_style(),
                    ),
                ]))
            })
            .collect();
        frame.render_widget(ratatui::widgets::List::new(parent_items), parent_inner);
    } else if let Some(cur) = state.current_disk_node() {
        frame.render_widget(
            Paragraph::new(cur.path.display().to_string())
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            parent_inner,
        );
    }

    // Middle column: Current directory children (interactive)
    let cur_block = Block::default()
        .borders(Borders::RIGHT)
        .border_style(palette.subtle_border_style())
        .title(Span::styled(
            format!(" {} ", tr(state.language, "space_lens.miller_current")),
            palette.title_style(),
        ));
    let cur_inner = cur_block.inner(cols[1]);
    frame.render_widget(cur_block, cols[1]);

    let has_parent = !state.disk_breadcrumb.is_empty();
    let parent_offset = usize::from(has_parent);
    let children = state.filtered_disk_children();
    let row_count = children.len() + parent_offset;
    let prev_block = Block::default().title(Span::styled(
        format!(" {} ", tr(state.language, "space_lens.miller_preview")),
        palette.muted_style(),
    ));
    let prev_inner = prev_block.inner(cols[2]);
    frame.render_widget(prev_block, cols[2]);

    if row_count == 0 {
        drop(children);
        state.list_body_area = Rect::default();
        return;
    }

    let selected_idx = state.disk_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_bar_list_state.offset(),
        cur_inner.height as usize,
        row_count,
    );
    let mut items: Vec<ListItem<'_>> = Vec::with_capacity(end.saturating_sub(start));
    for vis_idx in start..end {
        if has_parent && vis_idx == 0 {
            items.push(ListItem::new(Line::from(Span::styled(
                format!("{} ..", g.folder),
                Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD),
            ))));
        } else {
            let child = children[vis_idx - parent_offset];
            let icon = if child.is_dir { g.folder } else { g.file };
            let kind = if child.is_dir { "/" } else { "" };
            let mut spans = vec![
                Span::raw(format!("{icon} {}{kind} ", child.name)),
                Span::styled(
                    format_bytes_for(state.language, basis.node_bytes(child)),
                    Style::default().fg(palette.warning),
                ),
            ];
            spans.extend(format_provenance_badges(
                state.provenance_flags_for_node(child),
                state.is_power_mode(),
                palette,
            ));
            items.push(ListItem::new(Line::from(spans)));
        }
    }

    let selected_child = if has_parent && selected_idx == 0 {
        None
    } else {
        children
            .get(selected_idx.saturating_sub(parent_offset))
            .copied()
    };
    if let Some(child) = selected_child {
        if child.is_dir && !child.children.is_empty() {
            let preview_items: Vec<ListItem<'_>> = child
                .children
                .iter()
                .take(prev_inner.height as usize)
                .map(|grand| {
                    let icon = if grand.is_dir { g.folder } else { g.file };
                    ListItem::new(Line::from(vec![
                        Span::raw(format!("{icon} {} ", grand.name)),
                        Span::styled(
                            format_bytes_for(state.language, basis.node_bytes(grand)),
                            palette.muted_style(),
                        ),
                    ]))
                })
                .collect();
            frame.render_widget(ratatui::widgets::List::new(preview_items), prev_inner);
        } else {
            let summary = tr_fmt(
                state.language,
                "tui_m.disk_child_file_summary",
                &[
                    ("path", &child.path.display().to_string()),
                    (
                        "bytes",
                        &format_bytes_for(state.language, basis.node_bytes(child)),
                    ),
                    (
                        "files",
                        &tr_plural_fmt(
                            state.language,
                            "tui_p.count_files",
                            usize::try_from(child.file_count).unwrap_or(usize::MAX),
                            &[],
                        ),
                    ),
                ],
            );
            frame.render_widget(
                Paragraph::new(summary)
                    .style(palette.muted_style())
                    .wrap(Wrap { trim: false }),
                prev_inner,
            );
        }
    }
    drop(children);

    state.list_body_area = cur_inner;
    render_windowed_list(
        frame,
        cur_inner,
        items,
        start,
        Some(selected_idx),
        &mut state.disk_bar_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

pub(super) fn render_breadcrumb_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    palette: &ThemePalette,
) {
    state.disk_breadcrumb_areas.clear();
    if area.width == 0 || area.height == 0 {
        return;
    }

    let mut spans = Vec::new();
    let mut cursor_x = area.x;
    let max_x = area.right();

    let root_label = format!(" {} ", tr(state.language, "disk.root_label"));
    let root_w = Span::raw(root_label.as_str()).width() as u16;
    let root_vis = root_w.min(max_x.saturating_sub(cursor_x));
    if root_vis > 0 {
        state
            .disk_breadcrumb_areas
            .push((0, Rect::new(cursor_x, area.y, root_vis, 1)));
        cursor_x = cursor_x.saturating_add(root_vis);
        let style = if state.disk_breadcrumb.is_empty() {
            palette.pill_secondary_style()
        } else {
            Style::default()
                .fg(palette.info)
                .add_modifier(Modifier::BOLD)
        };
        spans.push(Span::styled(root_label, style));
    }

    let total_segs = state.disk_breadcrumb.len();
    for (idx, seg) in state.disk_breadcrumb.iter().enumerate() {
        if cursor_x.saturating_add(3) >= max_x {
            break;
        }
        spans.push(Span::styled(" › ", palette.subtle_border_style()));
        cursor_x = cursor_x.saturating_add(3);

        let text = format!(" {seg} ");
        let w = Span::raw(text.as_str()).width() as u16;
        let vis = w.min(max_x.saturating_sub(cursor_x));
        if vis == 0 {
            break;
        }
        state
            .disk_breadcrumb_areas
            .push((idx + 1, Rect::new(cursor_x, area.y, vis, 1)));
        cursor_x = cursor_x.saturating_add(vis);
        let style = if idx + 1 == total_segs {
            palette.pill_secondary_style()
        } else {
            palette.muted_style()
        };
        spans.push(Span::styled(text, style));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.surface_style()),
        area,
    );
}

pub(super) fn render_tree_inspector(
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
            tr(state.language, "disk.sub_tree"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(state.language, "cleaner.preview_title"))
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

    let mut lines: Vec<Line<'static>> = Vec::new();
    let basis = state.disk_size_basis;
    if state.disk_view_mode == SpaceLensViewMode::FlatFiles {
        let (files, indices) = state.cached_filtered_flat_file_indices();
        if let Some(&file_idx) =
            indices.get(state.disk_selected.min(indices.len().saturating_sub(1)))
        {
            let entry = &files[file_idx];
            let is_cloud = state
                .disk_scan_extras
                .as_ref()
                .and_then(|e| e.provenance_by_path.get(&entry.path).copied())
                .is_some_and(|f| f.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
            let mut name_spans = vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "disk.name_label")),
                    palette.muted_style(),
                ),
                Span::styled(
                    entry.name.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
            ];
            if is_cloud {
                name_spans.push(Span::styled(
                    format!(
                        " [Cloud · {}]",
                        tr(state.language, "gui.disk.cloud_only_local_zero")
                    ),
                    Style::default()
                        .fg(palette.info)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            lines.extend([
                Line::from(name_spans),
                Line::from(vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "cleaner.path")),
                        palette.muted_style(),
                    ),
                    Span::raw(entry.path.display().to_string()),
                ]),
                Line::from(vec![
                    Span::styled(
                        format!("{}: ", tr(state.language, "space_lens.flat_col_allocated")),
                        palette.muted_style(),
                    ),
                    Span::styled(
                        if is_cloud {
                            tr(state.language, "gui.disk.cloud_only_local_zero").to_string()
                        } else {
                            format_bytes_for(state.language, entry.size_bytes)
                        },
                        Style::default().fg(palette.warning),
                    ),
                    Span::raw(" · "),
                    Span::styled(
                        format!("{}: ", tr(state.language, "space_lens.flat_col_apparent")),
                        palette.muted_style(),
                    ),
                    Span::styled(
                        format_bytes_for(state.language, entry.apparent_bytes),
                        Style::default().fg(palette.info),
                    ),
                ]),
            ]);
        }
        let exts = state.cached_disk_extension_breakdown();
        if !exts.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                tr(state.language, "space_lens.ext_breakdown_title"),
                Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD),
            )));
            for ext in exts.iter().take(6) {
                lines.push(Line::from(format!(
                    "  .{:<10} {} ({} · {:.1}%)",
                    ext.extension,
                    format_bytes_for(state.language, ext.total_bytes),
                    ext.file_count,
                    ext.ratio * 100.0
                )));
            }
        }
        let age_mime = state.cached_disk_age_and_mime();
        let (age, mime) = (&age_mime.0, &age_mime.1);
        append_age_matrix_lines(&mut lines, age, state.language, &palette);
        if !mime.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                tr(state.language, "space_lens.mime_histogram_title"),
                Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD),
            )));
            for m in mime.iter().take(6) {
                lines.push(Line::from(format!(
                    "  [{:<10}] {} ({} · {:.1}%)",
                    m.mime_group,
                    format_bytes_for(state.language, m.bytes),
                    m.file_count,
                    m.ratio * 100.0
                )));
            }
        }
    } else if let Some(parent) = state.current_disk_node() {
        if state.disk_bar_mode {
            let has_parent = !state.disk_breadcrumb.is_empty();
            let parent_offset = usize::from(has_parent);
            let bar_rows = state.disk_nested_bar_rows(12);
            let total_rows = bar_rows.len() + parent_offset;
            if total_rows == 0 {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "cleaner.no_selection"),
                    palette.muted_style(),
                )));
            } else {
                let idx = state.disk_selected.min(total_rows - 1);
                if has_parent && idx == 0 {
                    lines.extend([
                        Line::from(Span::styled(
                            tr(state.language, "disk.parent_dir"),
                            Style::default()
                                .fg(palette.accent_secondary)
                                .add_modifier(Modifier::BOLD),
                        )),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "cleaner.path")),
                                palette.muted_style(),
                            ),
                            Span::raw(parent.path.display().to_string()),
                        ]),
                    ]);
                } else {
                    let row = &bar_rows[idx - parent_offset];
                    let pct = f64::from(row.ratio) * 100.0;
                    let kind = if row.is_dir {
                        tr(state.language, "disk.kind_dir")
                    } else {
                        tr(state.language, "disk.kind_file")
                    };
                    lines.extend([
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "disk.name_label")),
                                palette.muted_style(),
                            ),
                            Span::styled(
                                row.name.clone(),
                                Style::default().add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(format!(" ({kind})"), palette.muted_style()),
                        ]),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "cleaner.path")),
                                palette.muted_style(),
                            ),
                            Span::raw(row.path.display().to_string()),
                        ]),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "disk.exact_size")),
                                palette.muted_style(),
                            ),
                            Span::styled(
                                format!(
                                    "{} ({} B)",
                                    format_bytes_for(state.language, row.size_bytes),
                                    row.size_bytes
                                ),
                                Style::default().fg(palette.warning),
                            ),
                        ]),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "disk.pct_parent")),
                                palette.muted_style(),
                            ),
                            Span::styled(format!("{pct:.2}%"), Style::default().fg(palette.accent)),
                        ]),
                    ]);
                }
            }
        } else {
            let has_parent = !state.disk_breadcrumb.is_empty();
            let fast_sorted = state.search_input.value().trim().is_empty()
                && disk_children_sorted_desc(&parent.children, basis);
            let filtered_children = if fast_sorted {
                None
            } else {
                Some(state.filtered_disk_children())
            };
            let children_len = filtered_children
                .as_ref()
                .map_or(parent.children.len(), Vec::len);
            let total_rows = if has_parent {
                children_len + 1
            } else {
                children_len
            };
            if total_rows == 0 {
                lines.push(Line::from(Span::styled(
                    tr(state.language, "cleaner.no_selection"),
                    palette.muted_style(),
                )));
            } else {
                let idx = state.disk_selected.min(total_rows - 1);
                if has_parent && idx == 0 {
                    lines.extend([
                        Line::from(Span::styled(
                            tr(state.language, "disk.parent_dir"),
                            Style::default()
                                .fg(palette.accent_secondary)
                                .add_modifier(Modifier::BOLD),
                        )),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "cleaner.path")),
                                palette.muted_style(),
                            ),
                            Span::raw(parent.path.display().to_string()),
                        ]),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "disk.exact_size")),
                                palette.muted_style(),
                            ),
                            Span::raw(format!(
                                "{} ({} B)",
                                format_bytes_for(state.language, basis.node_bytes(parent)),
                                basis.node_bytes(parent)
                            )),
                        ]),
                    ]);
                } else {
                    let child_idx = if has_parent { idx - 1 } else { idx };
                    let child = if let Some(children) = filtered_children.as_ref() {
                        children[child_idx]
                    } else {
                        &parent.children[child_idx]
                    };
                    let child_bytes = basis.node_bytes(child);
                    let pct = (child_bytes as f64 / basis.node_bytes(parent).max(1) as f64) * 100.0;
                    let kind = if child.is_dir {
                        tr(state.language, "disk.kind_dir")
                    } else {
                        tr(state.language, "disk.kind_file")
                    };
                    let prov_flags = state.provenance_flags_for_node(child);
                    let prov_spans =
                        format_provenance_badges(prov_flags, state.is_power_mode(), &palette);
                    let mut name_line = vec![
                        Span::styled(
                            format!("{}: ", tr(state.language, "disk.name_label")),
                            palette.muted_style(),
                        ),
                        Span::styled(
                            child.name.clone(),
                            Style::default().add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(format!(" ({kind})"), palette.muted_style()),
                    ];
                    name_line.extend(prov_spans);
                    lines.extend([
                        Line::from(name_line),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "cleaner.path")),
                                palette.muted_style(),
                            ),
                            Span::raw(child.path.display().to_string()),
                        ]),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "disk.exact_size")),
                                palette.muted_style(),
                            ),
                            Span::styled(
                                format!(
                                    "{} ({} B) · {}: {}",
                                    format_bytes_for(state.language, child_bytes),
                                    child_bytes,
                                    tr(state.language, "space_lens.flat_col_apparent"),
                                    format_bytes_for(state.language, child.apparent_bytes),
                                ),
                                Style::default().fg(palette.warning),
                            ),
                        ]),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "disk.pct_parent")),
                                palette.muted_style(),
                            ),
                            Span::styled(format!("{pct:.2}%"), Style::default().fg(palette.accent)),
                        ]),
                        Line::from(vec![
                            Span::styled(
                                format!("{}: ", tr(state.language, "cleaner.files")),
                                palette.muted_style(),
                            ),
                            Span::raw(child.file_count.to_string()),
                        ]),
                    ]);
                    if prov_flags.contains(NodeProvenanceFlags::REFLINK_RECLAIMABLE) {
                        lines.push(Line::from(Span::styled(
                            format!(
                                "{} — [W] {} · [V] {}",
                                tr(state.language, "worktree.reflink_badge"),
                                tr(state.language, "worktree.dedupe_btn"),
                                tr(state.language, "key.dry_run")
                            ),
                            Style::default()
                                .fg(palette.success)
                                .add_modifier(Modifier::BOLD),
                        )));
                        lines.push(Line::from(Span::styled(
                            tr(state.language, "worktree.reflink_tip"),
                            palette.muted_style(),
                        )));
                    }
                }
            }
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "disk.tree_empty"),
            palette.muted_style(),
        )));
    }

    if let Some(extras) = &state.disk_scan_extras
        && extras.permission_denied_count > 0
    {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "[Perm] {}: {}",
                tr(state.language, "space_lens.perm_denied_dirs"),
                extras.permission_denied_count
            ),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )));
        for unreadable in extras.unreadable_paths.iter().take(5) {
            lines.push(Line::from(Span::styled(
                format!("  • {}", unreadable.display()),
                palette.muted_style(),
            )));
        }
        if matches!(state.profile.os, OsKind::MacOs { .. }) {
            lines.push(Line::from(Span::styled(
                tr(state.language, "tui.disk.open_fda_hint"),
                Style::default().fg(palette.accent),
            )));
        }
    }

    append_cloud_storage_lines(&mut lines, state, &palette);
    append_collector_basket_lines(&mut lines, state, &palette);
    if state.is_power_mode() {
        let age_mime = state.cached_disk_age_and_mime();
        let (age, mime) = (&age_mime.0, &age_mime.1);
        append_age_matrix_lines(&mut lines, age, state.language, &palette);
        if !mime.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                tr(state.language, "space_lens.mime_histogram_title"),
                Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD),
            )));
            for m in mime.iter().take(4) {
                lines.push(Line::from(format!(
                    "  [{:<10}] {} ({} · {:.1}%)",
                    m.mime_group,
                    format_bytes_for(state.language, m.bytes),
                    m.file_count,
                    m.ratio * 100.0
                )));
            }
        }
        if !state.config.custom_disk_hooks.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("[H] {}", tr(state.language, "tui.settings.custom_hooks")),
                Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD),
            )));
            for hook in state.config.custom_disk_hooks.iter().take(3) {
                lines.push(Line::from(format!(
                    "  • {}: {}",
                    hook.label, hook.command_template
                )));
            }
        }
        append_btrfs_compsize_lines(&mut lines, state, &palette);
        append_remote_ssh_lines(&mut lines, state, &palette);
    }
    append_hidden_space_insights_lines(&mut lines, state, &palette);
    append_disk_snapshots_lines(&mut lines, state, &palette);
    append_volume_space_breakdown_lines(&mut lines, state, &palette);
    append_package_ownership_lines(&mut lines, state, &palette);
    let reflink_reclaimable = state
        .disk_scan_extras
        .as_ref()
        .map_or(0, |e| e.reflink_reclaimable_bytes);
    if reflink_reclaimable > 0 || state.last_worktree_reflink.is_some() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(state.language, "worktree.title"),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        )));
        if reflink_reclaimable > 0 {
            lines.push(Line::from(format!(
                "  {}: {} ([W] {})",
                tr(state.language, "worktree.reflink_badge"),
                format_bytes_for(state.language, reflink_reclaimable),
                tr(state.language, "worktree.dedupe_btn"),
            )));
        }
        if let Some(wt) = &state.last_worktree_reflink {
            lines.push(Line::from(format!(
                "  {} ({}): {} / {}",
                tr(state.language, "worktree.reflink_badge"),
                if wt.dry_run {
                    tr(state.language, "tui_m.disk_wt_dry_run")
                } else {
                    tr(state.language, "tui_m.disk_wt_applied")
                },
                wt.files_deduplicated,
                format_bytes_for(state.language, wt.total_reclaimed_bytes)
            )));
        }
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}
