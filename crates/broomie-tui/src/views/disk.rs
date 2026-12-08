use std::collections::HashMap;

use broomie_core::analyzer::{
    AgeMatrixCell, DiskColorMode, DiskSizeBasis, FileAgeBucket, FileVisualCategory, MediaKind,
    NodeProvenanceFlags, classify_file_age_bucket, classify_file_visual_category,
    compute_group_media_diff_badges, is_sparse_file_entry,
};
use broomie_core::platform::OsKind;
use broomie_core::{
    DeletionMode, HiddenSpaceInsightGuidance, Language, SafetyGuard, classify_hidden_space_insight,
};
use chrono::{DateTime, Datelike, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, ListItem, Paragraph, Row, Table, Wrap};

use crate::app::{
    AppState, BasketPathStatus, DiskSubView, DupeListRow, FocusPane, LargeFileCategory,
    LargeSortBy, MediaDupeListRow, SpaceLensViewMode, TabId,
};
use crate::components::widgets::{
    checkbox_span_with, compute_viewport_window, display_width, format_bytes, fractional_bar,
    glyphs, render_inline_search_bar, render_scrollable_paragraph, render_subview_strip,
    render_windowed_list, render_windowed_table, truncate_display,
};
use crate::i18n::{tr, tr_fmt, tr_pick};
use crate::theme::ThemePalette;

/// Renders `[4] Disk` (Tree, Large/Old, Basket, Insights) and `[5] Dupes` (Duplicates & Hygiene).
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
                tr_pick(state.language, "Basket", "Giỏ thu")
            },
            state.collector_basket.len()
        )
    } else if area.width >= 115 {
        tr(state.language, "gui.disk.tab_basket").to_string()
    } else {
        tr_pick(state.language, "Basket", "Giỏ thu").to_string()
    };
    let insights_lbl = tr_pick(state.language, "Insights", "Phân tích");
    let effective_subview = if state.active_tab == TabId::Dupes {
        DiskSubView::Duplicates
    } else {
        state.disk_subview
    };
    let (sub_labels_owned, active_idx): (Vec<&str>, usize) = if state.active_tab == TabId::Dupes {
        (vec![tr(state.language, "disk.sub_dupes")], 0)
    } else {
        let labels = if area.width >= 115 {
            vec![
                tr(state.language, "disk.sub_tree"),
                tr(state.language, "disk.sub_large"),
                basket_lbl.as_str(),
                insights_lbl,
            ]
        } else {
            vec![
                tr_pick(state.language, "Tree", "Cây đĩa"),
                tr_pick(state.language, "Large", "Lớn/Cũ"),
                basket_lbl.as_str(),
                insights_lbl,
            ]
        };
        let idx = match effective_subview {
            DiskSubView::Tree => 0,
            DiskSubView::LargeOld => 1,
            DiskSubView::Basket => 2,
            DiskSubView::Insights => 3,
            DiskSubView::Duplicates => 0,
        };
        (labels, idx)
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
                "ON"
            } else {
                "OFF"
            };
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
                    " >= {threshold_str} [m] │ {age_lbl} [A] │ {cat_lbl} [f] │ {sort_lbl} [O] │ Cloud:{cloud_flag} [C]{mode_suffix} "
                ),
                palette.pill_accent_style(),
            ))
        }
        DiskSubView::Duplicates => {
            if state.media_dupe_mode {
                let vid_lbl = if state.media_include_video {
                    "ON"
                } else {
                    "OFF"
                };
                let wasted = state
                    .media_duplicates
                    .as_ref()
                    .map_or(0, |r| r.total_wasted_bytes);
                Some(Span::styled(
                    format!(
                        " {} │ [g] dHash<={} │ [V] Vid:{vid_lbl} ",
                        format_bytes(wasted),
                        state.media_hamming_distance,
                    ),
                    palette.pill_accent_style(),
                ))
            } else {
                state.duplicates.as_ref().map(|r| {
                    Span::styled(
                        format!(" {} ", format_bytes(r.total_wasted_bytes)),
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
            let vol_hint = if !vols.is_empty() {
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
                        format_bytes(state.collector_basket.total_bytes())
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
                    " │ [Y] RO"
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
                        format_bytes(state.collector_basket.total_bytes())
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
    if state.active_tab != TabId::Dupes {
        state.subview_bar_areas = subview_areas;
    }

    match effective_subview {
        DiskSubView::Tree => render_disk_tree(frame, rows[1], state),
        DiskSubView::LargeOld => render_large_old(frame, rows[1], state),
        DiskSubView::Duplicates => render_duplicates(frame, rows[1], state),
        DiskSubView::Basket => render_collector_basket_view(frame, rows[1], state),
        DiskSubView::Insights => render_insights_view(frame, rows[1], state),
    }
}

fn should_show_split_inspector(area: Rect, state: &AppState) -> (bool, bool) {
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

fn render_disk_tree(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

fn disk_children_sorted_desc(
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

fn format_provenance_badges(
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

fn render_bar_color_legend(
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

fn render_tree_master(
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
            format_bytes(basis.node_bytes(node))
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

    let Some(node) = state.current_disk_node() else {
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
    };

    let node_path_disp = node.path.display().to_string();
    let basis_total = basis.node_bytes(node).max(1);
    let node_size = basis.node_bytes(node);
    let node_files = node.file_count;
    let total_children = state.disk_tree_total_count();
    let has_parent = !state.disk_breadcrumb.is_empty();

    let filter_trimmed = state.search_input.value().trim().is_empty();
    let fast_sorted = filter_trimmed && disk_children_sorted_desc(&node.children, basis);
    let children_len = if fast_sorted {
        node.children.len()
    } else {
        state.filtered_disk_children().len()
    };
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
        let matched = children_len;
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            matched,
            total_children,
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

    if state.disk_view_mode == SpaceLensViewMode::FlatFiles {
        render_flat_files_table(frame, body_area, state, &palette);
        return;
    }

    if state.disk_view_mode == SpaceLensViewMode::MillerColumns {
        render_miller_columns(frame, body_area, state, &palette);
        return;
    }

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
                    "{} ({}, {} {})",
                    node_path_disp,
                    format_bytes(node_size),
                    node_files,
                    tr(state.language, "cleaner.files")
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
                    format!("{:>9} ", format_bytes(row.size_bytes)),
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
                "{} ({}, {} {})",
                node_path_disp,
                format_bytes(node_size),
                node_files,
                tr(state.language, "cleaner.files")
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
        let mut entry_spans = vec![
            Span::raw(format!("{icon} {}{kind} ", child.name)),
            Span::styled(color_tag, Style::default().fg(bar_color)),
        ];
        entry_spans.extend(format_provenance_badges(
            prov_flags,
            state.is_power_mode(),
            &palette,
        ));
        if let Some((badge, style)) = basket_status_badge(basket_status, &palette) {
            entry_spans.push(Span::raw(" "));
            entry_spans.push(Span::styled(badge, style));
        }
        table_rows.push(Row::new(vec![
            Cell::from(Line::from(entry_spans)),
            Cell::from(format!("{:>9}", format_bytes(child_bytes))),
            Cell::from(Line::from(vec![
                Span::styled(bar, Style::default().fg(bar_color)),
                Span::styled(format!(" {:5.1}%", pct), palette.muted_style()),
            ])),
            Cell::from(format!(
                "{} {}",
                child.file_count,
                tr(state.language, "cleaner.files")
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

fn render_flat_files_table(
    frame: &mut Frame<'_>,
    body_area: Rect,
    state: &mut AppState,
    palette: &ThemePalette,
) {
    let files = state.filtered_flat_files();
    if files.is_empty() {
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
    let row_count = files.len();
    let selected_idx = state.disk_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_flat_table_state.offset(),
        list_body_rect.height as usize,
        row_count,
    );
    let power_mode = state.is_power_mode();
    let g = glyphs(state.icon_set);
    let table_rows: Vec<Row<'_>> = files[start..end]
        .iter()
        .map(|entry| {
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
                Cell::from(format!("{:>10}", format_bytes(entry.size_bytes))),
                Cell::from(format!("{:>10}", format_bytes(entry.apparent_bytes))),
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

fn render_miller_columns(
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
                        format!(" {}", format_bytes(basis.node_bytes(c))),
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
                    format_bytes(basis.node_bytes(child)),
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
                        Span::styled(format_bytes(basis.node_bytes(grand)), palette.muted_style()),
                    ]))
                })
                .collect();
            frame.render_widget(ratatui::widgets::List::new(preview_items), prev_inner);
        } else {
            let summary = format!(
                "{}\n{} ({} files)",
                child.path.display(),
                format_bytes(basis.node_bytes(child)),
                child.file_count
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

fn render_breadcrumb_bar(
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

fn render_tree_inspector(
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
        let files = state.filtered_flat_files();
        if let Some(entry) = files.get(state.disk_selected.min(files.len().saturating_sub(1))) {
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
                            format_bytes(entry.size_bytes)
                        },
                        Style::default().fg(palette.warning),
                    ),
                    Span::raw(" · "),
                    Span::styled(
                        format!("{}: ", tr(state.language, "space_lens.flat_col_apparent")),
                        palette.muted_style(),
                    ),
                    Span::styled(
                        format_bytes(entry.apparent_bytes),
                        Style::default().fg(palette.info),
                    ),
                ]),
            ]);
        }
        let exts = state.disk_extension_breakdown();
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
                    format_bytes(ext.total_bytes),
                    ext.file_count,
                    ext.ratio * 100.0
                )));
            }
        }
        let (age, mime) = state.disk_age_and_mime();
        append_age_matrix_lines(&mut lines, &age, state.language, &palette);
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
                    format_bytes(m.bytes),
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
                                format!("{} ({} B)", format_bytes(row.size_bytes), row.size_bytes),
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
                                format_bytes(basis.node_bytes(parent)),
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
                                    format_bytes(child_bytes),
                                    child_bytes,
                                    tr(state.language, "space_lens.flat_col_apparent"),
                                    format_bytes(child.apparent_bytes),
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
        let (age, mime) = state.disk_age_and_mime();
        append_age_matrix_lines(&mut lines, &age, state.language, &palette);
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
                    format_bytes(m.bytes),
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
                format_bytes(reflink_reclaimable),
                tr(state.language, "worktree.dedupe_btn"),
            )));
        }
        if let Some(wt) = &state.last_worktree_reflink {
            lines.push(Line::from(format!(
                "  {} ({}): {} / {}",
                tr(state.language, "worktree.reflink_badge"),
                if wt.dry_run { "dry-run" } else { "applied" },
                wt.files_deduplicated,
                format_bytes(wt.total_reclaimed_bytes)
            )));
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn disk_node_color_tag(
    mode: DiskColorMode,
    path: &std::path::Path,
    is_dir: bool,
    modified_at: Option<DateTime<Utc>>,
    ratio: f64,
    now: DateTime<Utc>,
    palette: &ThemePalette,
) -> (&'static str, Color) {
    match mode {
        DiskColorMode::ByType => {
            let cat = classify_file_visual_category(path);
            match cat {
                FileVisualCategory::Media => ("[Media]", palette.accent),
                FileVisualCategory::Archive => ("[Archive]", palette.warning),
                FileVisualCategory::Code => ("[Code]", palette.info),
                FileVisualCategory::Document => ("[Doc]", palette.success),
                FileVisualCategory::AppOrBinary => ("[App]", palette.accent_secondary),
                FileVisualCategory::SystemOrCache => ("[Cache]", palette.danger),
                FileVisualCategory::Other => {
                    if is_dir {
                        ("[Dir]", palette.info)
                    } else {
                        ("[Other]", palette.fg_muted)
                    }
                }
            }
        }
        DiskColorMode::ByAge => match classify_file_age_bucket(modified_at, now) {
            FileAgeBucket::FreshLt30d => ("[<30d]", palette.success),
            FileAgeBucket::Recent30To180d => ("[30-180d]", palette.info),
            FileAgeBucket::Aging180To365d => ("[180-365d]", palette.warning),
            FileAgeBucket::StaleGt1y => ("[>1y]", palette.danger),
            FileAgeBucket::Unknown => ("[?age]", palette.fg_muted),
        },
        DiskColorMode::BySize => {
            let pct = ratio * 100.0;
            if pct >= 50.0 {
                ("[>=50%]", palette.danger)
            } else if pct >= 20.0 {
                ("[>=20%]", palette.warning)
            } else if pct >= 5.0 {
                ("[>=5%]", palette.accent)
            } else {
                ("[<5%]", palette.fg_muted)
            }
        }
    }
}

fn render_space_lens_summary_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &ThemePalette,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let lang = state.language;
    let mut spans = Vec::new();
    if let Some(bd) = &state.volume_space_breakdown {
        spans.push(Span::styled(
            format!(
                "{}: {} ",
                tr(lang, "space_lens.scanned"),
                format_bytes(bd.scanned_bytes)
            ),
            Style::default().fg(palette.info),
        ));
        spans.push(Span::styled(
            format!(
                "│ {}: {} ",
                tr(lang, "space_lens.purgeable"),
                format_bytes(bd.purgeable_bytes)
            ),
            Style::default().fg(palette.success),
        ));
        spans.push(Span::styled(
            format!(
                "│ {}: {} ",
                tr(lang, "space_lens.apfs_snapshots"),
                format_bytes(bd.apfs_local_snapshots_bytes)
            ),
            Style::default().fg(palette.warning),
        ));
        spans.push(Span::styled(
            format!(
                "│ {}: {} ",
                tr(lang, "space_lens.other_volumes"),
                format_bytes(bd.container_other_volumes_bytes)
            ),
            palette.muted_style(),
        ));
        spans.push(Span::styled(
            format!(
                "│ {}: {} ",
                tr(lang, "space_lens.unreadable_hidden"),
                format_bytes(bd.unreadable_or_hidden_bytes)
            ),
            Style::default().fg(palette.danger),
        ));
        if let Some(ref rec) = bd.reconciliation {
            spans.push(Span::styled(
                format!(
                    "│ {}: {:.1}% ",
                    tr(lang, "space_lens.reconciled_pct"),
                    rec.reconciled_percent
                ),
                Style::default().fg(if rec.has_significant_discrepancy {
                    palette.warning
                } else {
                    palette.success
                }),
            ));
        }
    }
    if let Some(pkg) = &state.package_ownership {
        if !spans.is_empty() {
            spans.push(Span::raw(" │ "));
        }
        spans.push(Span::styled(
            format!(
                "{}: {} · {}: {} ",
                tr(lang, "pkg_lens.packaged"),
                pkg.pkg_owned_files,
                tr(lang, "pkg_lens.unpackaged"),
                pkg.unpackaged_files
            ),
            Style::default().fg(palette.info),
        ));
    }
    let basket_badge = format!(
        "Basket: {} items • {}",
        state.collector_basket.len(),
        format_bytes(state.collector_basket.total_bytes())
    );
    if !spans.is_empty() {
        spans.push(Span::raw(" │ "));
    }
    spans.push(Span::styled(
        basket_badge,
        if state.collector_basket.is_empty() {
            palette.muted_style()
        } else {
            palette.pill_accent_style()
        },
    ));
    let reflink_reclaimable = state
        .disk_scan_extras
        .as_ref()
        .map_or(0, |e| e.reflink_reclaimable_bytes);
    if reflink_reclaimable > 0 {
        spans.push(Span::raw(" │ "));
        spans.push(Span::styled(
            format!(
                "[Reflink] {}: {} [W]",
                tr(lang, "worktree.reflink_badge"),
                format_bytes(reflink_reclaimable)
            ),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(palette.surface_style()),
        area,
    );
}

fn append_volume_space_breakdown_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let Some(bd) = &state.volume_space_breakdown else {
        return;
    };
    let lang = state.language;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        tr(lang, "space_lens.breakdown_title"),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(format!(
        "  {} ({}) — {} / {} free",
        bd.mount_point.display(),
        bd.filesystem,
        format_bytes(bd.used_bytes),
        format_bytes(bd.available_bytes)
    )));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.scanned")),
            palette.muted_style(),
        ),
        Span::styled(
            format_bytes(bd.scanned_bytes),
            Style::default().fg(palette.info),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.purgeable")),
            palette.muted_style(),
        ),
        Span::styled(
            format_bytes(bd.purgeable_bytes),
            Style::default().fg(palette.success),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.apfs_snapshots")),
            palette.muted_style(),
        ),
        Span::styled(
            format_bytes(bd.apfs_local_snapshots_bytes),
            Style::default().fg(palette.warning),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.other_volumes")),
            palette.muted_style(),
        ),
        Span::raw(format_bytes(bd.container_other_volumes_bytes)),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "space_lens.unreadable_hidden")),
            palette.muted_style(),
        ),
        Span::styled(
            format_bytes(bd.unreadable_or_hidden_bytes),
            Style::default().fg(palette.danger),
        ),
    ]));
    if let Some(ref rec) = bd.reconciliation {
        lines.push(Line::from(Span::styled(
            format!("  ▸ {}", tr(lang, "space_lens.reconciliation_title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(vec![
            Span::styled(
                format!("    • {}: ", tr(lang, "space_lens.reconciled_pct")),
                palette.muted_style(),
            ),
            Span::styled(
                format!("{:.1}%", rec.reconciled_percent),
                Style::default().fg(if rec.has_significant_discrepancy {
                    palette.warning
                } else {
                    palette.success
                }),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("    • {}: ", tr(lang, "space_lens.unexplained_residual")),
                palette.muted_style(),
            ),
            Span::raw(format_bytes(rec.unexplained_residual_bytes)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("    • {}: ", tr(lang, "space_lens.perm_denied_dirs")),
                palette.muted_style(),
            ),
            Span::raw(format!(
                "{} ({})",
                rec.permission_denied_count,
                format_bytes(rec.permission_denied_estimated_bytes)
            )),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("    • {}: ", tr(lang, "space_lens.sparse_clone_delta")),
                palette.muted_style(),
            ),
            Span::raw(format_signed_i128_bytes(
                rec.sparse_clone_hardlink_delta_bytes,
            )),
        ]));
        if rec.has_significant_discrepancy {
            lines.push(Line::from(Span::styled(
                format!("    ! {}", tr(lang, "space_lens.discrepancy_warn")),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )));
        }
    }
    if let Some(ref btrfs) = bd.btrfs_audit {
        lines.push(Line::from(Span::styled(
            format!("  ▸ {}", tr(lang, "btrfs.audit_title")),
            Style::default().fg(palette.info),
        )));
        if let Some(ref meta) = btrfs.metadata {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("    • {}: ", tr(lang, "btrfs.metadata_alloc")),
                    palette.muted_style(),
                ),
                Span::styled(
                    format!(
                        "{} / {} ({:.1}%, {} sparse — {})",
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.bytes_used),
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.total_bytes),
                        meta.usage_percent(),
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.sparse_bytes),
                        meta.profile_label,
                    ),
                    Style::default().fg(if meta.is_bloated() {
                        palette.warning
                    } else {
                        palette.accent
                    }),
                ),
            ]));
            if meta.is_dup {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("    • {}: ", tr(lang, "btrfs.metadata_dup_impact")),
                        palette.muted_style(),
                    ),
                    Span::raw(format!(
                        "{} / {} ({}x, {} sparse physical)",
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.disk_used),
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.disk_total),
                        meta.dup_multiplier,
                        broomie_core::analyzer::format_btrfs_binary_bytes(
                            meta.physical_sparse_bytes,
                        ),
                    )),
                ]));
            }
            if let Some(ref ex) = meta.exclusive_operation {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("    • {}: ", tr(lang, "btrfs.balance_status")),
                        palette.muted_style(),
                    ),
                    Span::raw(ex.clone()),
                ]));
            }
        }
        if !btrfs.snapper_configs.is_empty() {
            let cfgs: Vec<String> = btrfs
                .snapper_configs
                .iter()
                .map(|c| format!("{} ({})", c.name, c.subvolume.display()))
                .collect();
            lines.push(Line::from(vec![
                Span::styled(
                    format!("    • {}: ", tr(lang, "btrfs.snapper_configs")),
                    palette.muted_style(),
                ),
                Span::raw(cfgs.join(", ")),
            ]));
        }
        if let Some(cnt) = btrfs.accessible_snapshot_count {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("    • {}: ", tr(lang, "btrfs.snapper_snapshots")),
                    palette.muted_style(),
                ),
                Span::raw(format!(
                    "{cnt} (subvolumes: {})",
                    btrfs.btrfs_subvolumes.len()
                )),
            ]));
        } else if btrfs.root_required_for_snapshots {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("    • {}: ", tr(lang, "btrfs.snapper_snapshots")),
                    palette.muted_style(),
                ),
                Span::styled(
                    "Root privileges required",
                    Style::default().fg(palette.warning),
                ),
            ]));
        }
        if !btrfs.qgroups.is_empty() {
            lines.push(Line::from(Span::styled(
                format!(
                    "    • {} ({})",
                    tr(lang, "btrfs.qgroups_title"),
                    btrfs.qgroups.len()
                ),
                palette.muted_style(),
            )));
            for qg in btrfs.qgroups.iter().take(6) {
                let sub = qg.subvolume_path.as_deref().unwrap_or("-");
                lines.push(Line::from(format!(
                    "      {} rfer={} excl={} ({})",
                    qg.qgroupid,
                    format_bytes(qg.rfer_bytes),
                    format_bytes(qg.excl_bytes),
                    sub
                )));
            }
        }
        for hint in &btrfs.cli_hints {
            lines.push(Line::from(Span::styled(
                format!("    • {}: {hint}", tr(lang, "btrfs.root_hint")),
                palette.muted_style(),
            )));
        }
    }
}

fn append_package_ownership_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", tr(lang, "pkg_lens.title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("[P]", palette.muted_style()),
    ]));
    let Some(rep) = &state.package_ownership else {
        lines.push(Line::from(Span::styled(
            tr(lang, "pkg_lens.empty"),
            palette.muted_style(),
        )));
        return;
    };
    let mgr_label = rep.package_manager.as_deref().unwrap_or("—");
    lines.push(Line::from(format!(
        "  {} ({mgr_label} · {} files)",
        rep.root.display(),
        rep.total_files
    )));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "pkg_lens.packaged")),
            palette.muted_style(),
        ),
        Span::styled(
            format!(
                "{} files ({})",
                rep.pkg_owned_files,
                format_bytes(rep.pkg_owned_bytes)
            ),
            Style::default().fg(palette.success),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::styled(
            format!("  • {}: ", tr(lang, "pkg_lens.unpackaged")),
            palette.muted_style(),
        ),
        Span::styled(
            format!(
                "{} files ({})",
                rep.unpackaged_files,
                format_bytes(rep.unpackaged_bytes)
            ),
            Style::default().fg(palette.warning),
        ),
    ]));
    for pkg in rep.top_packages.iter().take(4) {
        lines.push(Line::from(vec![
            Span::styled("    • ", Style::default().fg(palette.success)),
            Span::styled(
                format!("[{}] {} ", pkg.manager, pkg.package_name),
                Style::default().fg(palette.fg),
            ),
            Span::styled(
                format!("({} · {})", pkg.file_count, format_bytes(pkg.total_bytes)),
                palette.muted_style(),
            ),
        ]));
    }
    for entry in rep.top_unpackaged.iter().take(3) {
        lines.push(Line::from(vec![
            Span::styled("    • ", Style::default().fg(palette.warning)),
            Span::styled(
                format!("{} ", format_bytes(entry.size_bytes)),
                Style::default().fg(palette.info),
            ),
            Span::raw(entry.path.display().to_string()),
        ]));
    }
    for note in &rep.notes {
        lines.push(Line::from(Span::styled(
            format!("  • {note}"),
            palette.muted_style(),
        )));
    }
}

fn append_collector_basket_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", tr(lang, "space_lens.basket_title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "({} items • {})",
                state.collector_basket.len(),
                format_bytes(state.collector_basket.total_bytes())
            ),
            Style::default().fg(palette.accent),
        ),
    ]));
    lines.push(Line::from(Span::styled(
        format!(
            "[a] {} · [B] {} · [X] {}",
            tr(lang, "space_lens.basket_add"),
            tr(lang, "space_lens.basket_execute"),
            tr(lang, "space_lens.basket_clear"),
        ),
        palette.muted_style(),
    )));
    if state.collector_basket.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(lang, "space_lens.basket_empty"),
            palette.muted_style(),
        )));
    } else {
        for item in state.collector_basket.items().iter().take(6) {
            lines.push(Line::from(vec![
                Span::styled("  • ", Style::default().fg(palette.accent)),
                Span::styled(
                    format!("{} ", format_bytes(item.size_bytes)),
                    Style::default().fg(palette.warning),
                ),
                Span::raw(item.path.display().to_string()),
            ]));
        }
        if state.collector_basket.len() > 6 {
            lines.push(Line::from(Span::styled(
                format!(
                    "  +{} {}",
                    state.collector_basket.len() - 6,
                    tr(lang, "tools.more_suffix")
                ),
                palette.muted_style(),
            )));
        }
    }
}

fn format_signed_i128_bytes(bytes: i128) -> String {
    let sign = if bytes > 0 {
        "+"
    } else if bytes < 0 {
        "-"
    } else {
        ""
    };
    let abs = u64::try_from(bytes.unsigned_abs()).unwrap_or(u64::MAX);
    format!("{sign}{}", format_bytes(abs))
}

fn append_cloud_storage_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let Some(cs) = &state.cloud_storage else {
        return;
    };
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        tr(state.language, "cloud.title"),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    if cs.providers.is_empty()
        && cs.total_hydrated_bytes == 0
        && cs.total_dataless_placeholders == 0
    {
        lines.push(Line::from(Span::styled(
            tr(state.language, "cloud.empty"),
            palette.muted_style(),
        )));
        return;
    }
    lines.push(Line::from(vec![
        Span::styled("• ", Style::default().fg(palette.accent)),
        Span::styled(
            format!(
                "{} ({} {})",
                format_bytes(cs.total_hydrated_bytes),
                cs.total_hydrated_files,
                tr(state.language, "cleaner.files")
            ),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                " · {} {}",
                cs.total_dataless_placeholders,
                tr_pick(
                    state.language,
                    "placeholders",
                    tr(state.language, "cloud.placeholders"),
                )
            ),
            palette.muted_style(),
        ),
    ]));
    if cs.total_cache_bytes > 0 {
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(
                format!(
                    "{}: {}",
                    tr(state.language, "cloud.reclaim_local"),
                    format_bytes(cs.total_cache_bytes)
                ),
                palette.muted_style(),
            ),
        ]));
    }
}

fn append_disk_snapshots_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({})",
            tr(state.language, "snapshot.list"),
            state.disk_snapshots.len()
        ),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(Span::styled(
        format!(
            "[n] {} · [N] Label · [D] {} · [g] Diff Pair · [x] Del · [E]{} {}",
            tr(state.language, "snapshot.save"),
            tr(state.language, "snapshot.diff"),
            if state.is_power_mode() { "/[J]" } else { "" },
            tr(state.language, "snapshot.export_ncdu"),
        ),
        palette.muted_style(),
    )));

    if state.disk_snapshots.is_empty() {
        lines.push(Line::from(Span::styled(
            tr(state.language, "snapshot.empty"),
            palette.muted_style(),
        )));
    } else {
        for (idx, snap) in state.disk_snapshots.iter().take(5).enumerate() {
            let ts = DateTime::<Utc>::from_timestamp_millis(snap.captured_at_ms)
                .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| snap.captured_at_ms.to_string());
            let label = snap
                .label
                .as_deref()
                .filter(|l| !l.is_empty())
                .unwrap_or(&snap.id);
            let marker = if idx == state.disk_snapshot_selected {
                "▶ "
            } else {
                "• "
            };
            lines.push(Line::from(vec![
                Span::styled(marker, Style::default().fg(palette.accent)),
                Span::styled(
                    format!("{label} "),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{} ", format_bytes(snap.total_bytes)),
                    Style::default().fg(palette.warning),
                ),
                Span::styled(
                    format!("({ts} · {})", snap.root_path),
                    palette.muted_style(),
                ),
            ]));
        }
        if state.disk_snapshots.len() > 5 {
            lines.push(Line::from(Span::styled(
                format!(
                    "  +{} {}",
                    state.disk_snapshots.len() - 5,
                    tr(state.language, "tools.more_suffix")
                ),
                palette.muted_style(),
            )));
        }
    }

    if let Some((path, written)) = &state.last_disk_snapshot_export {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "snapshot.export_ncdu")),
                palette.muted_style(),
            ),
            Span::styled(
                format!("{} ({})", path.display(), format_bytes(*written)),
                Style::default().fg(palette.success),
            ),
        ]));
    }

    if let Some(diff) = &state.disk_snapshot_diff {
        lines.push(Line::from(""));
        let net_style = if diff.net_delta_bytes > 0 {
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD)
        } else if diff.net_delta_bytes < 0 {
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "snapshot.diff")),
                palette.title_style(),
            ),
            Span::styled(format_signed_i128_bytes(diff.net_delta_bytes), net_style),
            Span::styled(
                format!(
                    " ({} -> {})",
                    format_bytes(diff.before_total_bytes),
                    format_bytes(diff.after_total_bytes)
                ),
                palette.muted_style(),
            ),
        ]));
        if !diff.top_grew.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("{}:", tr(state.language, "snapshot.grew")),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )));
            for delta in diff.top_grew.iter().take(5) {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {} ", format_signed_i128_bytes(delta.delta_bytes)),
                        Style::default().fg(palette.warning),
                    ),
                    Span::raw(delta.relative_path.clone()),
                ]));
            }
        }
        if !diff.top_shrunk.is_empty() {
            lines.push(Line::from(Span::styled(
                format!("{}:", tr(state.language, "snapshot.shrunk")),
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            )));
            for delta in diff.top_shrunk.iter().take(5) {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {} ", format_signed_i128_bytes(delta.delta_bytes)),
                        Style::default().fg(palette.success),
                    ),
                    Span::raw(delta.relative_path.clone()),
                ]));
            }
        }
    }
}

fn render_hidden_insights_compact_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &ThemePalette,
) {
    let total_bytes: u64 = state
        .hidden_space_insights
        .iter()
        .fold(0u64, |acc, ins| acc.saturating_add(ins.size_bytes));
    let items_preview: Vec<String> = state
        .hidden_space_insights
        .iter()
        .take(2)
        .map(|ins| format!("{} ({})", ins.label, format_bytes(ins.size_bytes)))
        .collect();
    let extra = if state.hidden_space_insights.len() > 2 {
        format!(" +{}", state.hidden_space_insights.len() - 2)
    } else {
        String::new()
    };
    let line = Line::from(vec![
        Span::styled(
            format!(" {} ", tr(state.language, "disk.hidden_insights_title")),
            palette.pill_secondary_style(),
        ),
        Span::styled(
            format!(
                " {} · {}: {}{}",
                state.hidden_space_insights.len(),
                format_bytes(total_bytes),
                items_preview.join(", "),
                extra,
            ),
            palette.muted_style(),
        ),
    ]);
    frame.render_widget(Paragraph::new(line).style(palette.surface_style()), area);
}

fn append_hidden_space_insights_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    if state.hidden_space_insights.is_empty() {
        return;
    }
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    let total_bytes: u64 = state
        .hidden_space_insights
        .iter()
        .fold(0u64, |acc, ins| acc.saturating_add(ins.size_bytes));
    lines.push(Line::from(Span::styled(
        format!(
            "{} ({} · {})",
            tr(state.language, "disk.hidden_insights_title"),
            state.hidden_space_insights.len(),
            format_bytes(total_bytes),
        ),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    for insight in &state.hidden_space_insights {
        lines.push(Line::from(vec![
            Span::styled("• ", Style::default().fg(palette.accent)),
            Span::styled(
                insight.label.clone(),
                Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  {}", format_bytes(insight.size_bytes)),
                Style::default().fg(palette.warning),
            ),
        ]));
        if !insight.hint.is_empty() {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(insight.hint.clone(), palette.muted_style()),
            ]));
        }
    }
}

fn format_threshold_label(mb: u64) -> String {
    if mb >= 1024 && mb.is_multiple_of(1024) {
        format!("{} GiB", mb / 1024)
    } else {
        format!("{mb} MiB")
    }
}

fn render_large_old(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_split_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_large_inspector(frame, area, state, true);
        return;
    }

    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
            .split(area);
        render_large_master(frame, cols[0], state);
        render_large_inspector(frame, cols[1], state, false);
    } else {
        render_large_master(frame, area, state);
    }
}

fn render_large_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let threshold_str = format_threshold_label(state.large_threshold_mb());
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.large_files.len();

    let (sel_count, sel_bytes, cloud_sel_count) = {
        let mut c = 0usize;
        let mut b = 0u64;
        let mut cloud_c = 0usize;
        for entry in &state.large_files {
            if state.selected_large_paths.contains(&entry.path) {
                c += 1;
                b = b.saturating_add(entry.local_bytes());
                if entry.is_cloud_placeholder {
                    cloud_c += 1;
                }
            }
        }
        (c, b, cloud_c)
    };

    let filtered = state.filtered_large_files();
    let row_count = filtered.len();
    let max_size = filtered
        .iter()
        .map(|e| e.local_bytes())
        .max()
        .unwrap_or(1)
        .max(1);
    drop(filtered);

    let bar_w = if area.width >= 76 { 8 } else { 5 };

    let cloud_pill = if cloud_sel_count > 0 {
        format!(
            " ({})",
            tr_fmt(
                state.language,
                "gui.disk.cloud_selected_pill",
                &[("count", &cloud_sel_count.to_string())],
            )
        )
    } else {
        String::new()
    };
    let title = format!(
        " {} (>= {threshold_str}) ({row_count}) · {}: {sel_count} ({}){cloud_pill} ",
        tr(state.language, "disk.large_old"),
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

    let table_area = if searching && inner.height >= 2 {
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
            total_count,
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
        state.disk_large_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.large_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            table_area,
        );
        return;
    }

    state.list_body_area = Rect::new(
        table_area.x,
        table_area.y.saturating_add(1),
        table_area.width,
        table_area.height.saturating_sub(1),
    );
    let selected_idx = state.disk_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_large_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let guard = SafetyGuard::new(&state.paths, state.profile.privilege);
    let filtered = state.filtered_large_files();
    let rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| filtered.get(i))
        .map(|entry| {
            let is_sel = state.selected_large_paths.contains(&entry.path);
            let is_protected = guard.is_protected_path(&entry.path);
            let check_cell = Cell::from(Line::from(checkbox_span_with(
                is_sel,
                false,
                state.icon_set,
                &palette,
            )));
            let age_style = if entry.age_days >= 90 {
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD)
            } else if entry.age_days >= 30 {
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD)
            } else {
                palette.muted_style()
            };
            let (cat_tag, cat_color) =
                format_large_file_badge(&entry.path, state.language, &palette);
            let local = entry.local_bytes();
            let bucket_tag = format_size_bucket_tag(if entry.is_cloud_placeholder {
                entry.size_bytes
            } else {
                local
            });
            let ratio = (local as f64 / max_size as f64).clamp(0.0, 1.0);
            let bar = fractional_bar(ratio, bar_w, state.icon_set);
            let mut path_spans = vec![
                Span::styled(format!("[{cat_tag}] "), Style::default().fg(cat_color)),
                Span::styled(format!("[{bucket_tag}] "), palette.muted_style()),
            ];
            if entry.is_cloud_placeholder {
                let cloud_sz = tr_fmt(
                    state.language,
                    "gui.disk.cloud_size_suffix",
                    &[("size", &format_bytes(entry.size_bytes))],
                );
                path_spans.push(Span::styled(
                    format!("[Cloud · {cloud_sz}] "),
                    Style::default()
                        .fg(palette.info)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            if is_protected {
                path_spans.push(Span::styled(
                    format!("[{}] ", tr(state.language, "gui.disk.protected_badge")),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            path_spans.push(Span::raw(entry.path.display().to_string()));
            let path_line = Line::from(path_spans);
            let size_cell = if entry.is_cloud_placeholder {
                Cell::from(Span::styled(
                    format!(
                        "{:>9}",
                        tr(state.language, "gui.disk.cloud_only_local_zero")
                    ),
                    Style::default().fg(palette.info),
                ))
            } else {
                Cell::from(format!("{:>9}", format_bytes(local)))
            };
            Row::new(vec![
                check_cell,
                size_cell,
                Cell::from(Span::styled(bar, Style::default().fg(palette.accent))),
                Cell::from(Span::styled(format!("{:>4}d", entry.age_days), age_style)),
                Cell::from(path_line),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(filtered);

    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length((bar_w + 1) as u16),
            Constraint::Length(6),
            Constraint::Min(16),
        ],
    )
    .header(
        Row::new(vec![
            "",
            tr(state.language, "cleaner.size"),
            "",
            tr(state.language, "disk.age_days"),
            tr(state.language, "cleaner.path"),
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        table_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.disk_large_table_state,
    );
}

fn render_large_inspector(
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
            tr(state.language, "disk.large_old"),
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

    let entries = state.filtered_large_files();
    let Some(entry) = entries
        .get(state.disk_selected.min(entries.len().saturating_sub(1)))
        .copied()
    else {
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.large_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    };

    let age_color = if entry.age_days >= 90 {
        palette.danger
    } else if entry.age_days >= 30 {
        palette.warning
    } else {
        palette.fg_muted
    };

    let (cat_tag, cat_color) = format_large_file_badge(&entry.path, state.language, &palette);
    let bucket_tag = format_size_bucket_tag(entry.size_bytes);
    let type_lbl = tr_pick(state.language, "Category", "Phân loại");

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "cleaner.path")),
                palette.muted_style(),
            ),
            Span::raw(entry.path.display().to_string()),
        ]),
        Line::from(vec![
            Span::styled(format!("{type_lbl}: "), palette.muted_style()),
            Span::styled(
                format!("[{cat_tag}] "),
                Style::default().fg(cat_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("[{bucket_tag}]"), palette.muted_style()),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "disk.exact_size")),
                palette.muted_style(),
            ),
            Span::styled(
                if entry.is_cloud_placeholder {
                    let cloud_sz = tr_fmt(
                        state.language,
                        "gui.disk.cloud_size_suffix",
                        &[("size", &format_bytes(entry.size_bytes))],
                    );
                    format!(
                        "{} · {cloud_sz}",
                        tr(state.language, "gui.disk.cloud_only_local_zero")
                    )
                } else {
                    format!(
                        "{} ({} B)",
                        format_bytes(entry.local_bytes()),
                        entry.local_bytes()
                    )
                },
                Style::default()
                    .fg(if entry.is_cloud_placeholder {
                        palette.info
                    } else {
                        palette.warning
                    })
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "disk.age_days")),
                palette.muted_style(),
            ),
            Span::styled(
                format!("{}d", entry.age_days),
                Style::default().fg(age_color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "disk.modified")),
                palette.muted_style(),
            ),
            Span::raw(entry.modified_at.format("%Y-%m-%d %H:%M").to_string()),
        ]),
    ];
    if let Some(provider) = &entry.cloud_provider {
        lines.push(Line::from(vec![
            Span::styled("Cloud: ", palette.muted_style()),
            Span::styled(provider.clone(), Style::default().fg(palette.info)),
        ]));
    }
    lines.extend([
        Line::from(""),
        Line::from(Span::styled(
            tr(state.language, "disk.trash_safety_note"),
            Style::default().fg(palette.success),
        )),
    ]);

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn basket_status_badge(
    status: BasketPathStatus,
    palette: &ThemePalette,
) -> Option<(String, Style)> {
    match status {
        BasketPathStatus::Unstaged => None,
        BasketPathStatus::StagedDirect => Some(("[✓]".to_string(), palette.pill_accent_style())),
        BasketPathStatus::CoveredByAncestor => {
            Some(("[↑]".to_string(), Style::default().fg(palette.info)))
        }
        BasketPathStatus::ContainsStagedDescendants(n) => {
            Some((format!("[+{n}]"), Style::default().fg(palette.warning)))
        }
    }
}

fn format_large_file_badge(
    path: &std::path::Path,
    lang: Language,
    palette: &ThemePalette,
) -> (&'static str, Color) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "flv"
    ) {
        return ("Video", palette.accent);
    }
    if matches!(
        ext.as_str(),
        "iso" | "dmg" | "img" | "vhd" | "vhdx" | "qcow2" | "vmdk"
    ) {
        return (tr_pick(lang, "Disk Image", "Ảnh đĩa"), palette.warning);
    }
    if matches!(
        ext.as_str(),
        "gguf" | "onnx" | "safetensors" | "pt" | "pth" | "bin" | "parquet" | "sqlite" | "db"
    ) {
        return (
            tr_pick(lang, "Model/Data", "Mô hình/Dữ liệu"),
            palette.accent_secondary,
        );
    }
    match classify_file_visual_category(path) {
        FileVisualCategory::Media => (tr_pick(lang, "Media", "Đa phương tiện"), palette.accent),
        FileVisualCategory::Archive => (tr_pick(lang, "Archive", "Lưu trữ"), palette.warning),
        FileVisualCategory::Code => (tr_pick(lang, "Code", "Mã nguồn"), palette.info),
        FileVisualCategory::Document => (tr_pick(lang, "Docs", "Tài liệu"), palette.success),
        FileVisualCategory::AppOrBinary => (
            tr_pick(lang, "App/Bin", "Ứng dụng"),
            palette.accent_secondary,
        ),
        FileVisualCategory::SystemOrCache => (tr_pick(lang, "Cache", "Bộ nhớ đệm"), palette.danger),
        FileVisualCategory::Other => (tr_pick(lang, "Other", "Khác"), palette.fg_muted),
    }
}

fn format_size_bucket_tag(size_bytes: u64) -> &'static str {
    const MIB: u64 = 1024 * 1024;
    if size_bytes >= 1024 * MIB {
        ">=1G"
    } else if size_bytes >= 500 * MIB {
        ">=500M"
    } else if size_bytes >= 100 * MIB {
        ">=100M"
    } else {
        ">=50M"
    }
}

fn render_collector_basket_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_split_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_basket_inspector(frame, area, state, true);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_basket_master(frame, cols[0], state);
        render_basket_inspector(frame, cols[1], state, false);
    } else {
        render_basket_master(frame, area, state);
    }
}

fn render_basket_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let items = state.collector_basket.items();
    let row_count = items.len();
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(
        " {} ({} · {}) ",
        tr(lang, "gui.disk.tab_basket"),
        row_count,
        format_bytes(state.collector_basket.total_bytes()),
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

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_basket_list_state.select(None);
        let hint = format!(
            "{}\n\n{}",
            tr(lang, "space_lens.basket_empty"),
            tr(lang, "space_lens.basket_empty_hint"),
        );
        frame.render_widget(
            Paragraph::new(hint)
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    state.list_body_area = inner;
    let selected = state.disk_basket_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.disk_basket_list_state.offset(),
        inner.height as usize,
        row_count,
    );
    let content_w = inner.width.saturating_sub(2) as usize;
    let list_items: Vec<ListItem<'_>> = items[start..end]
        .iter()
        .map(|item| {
            let (cat_lbl, cat_color) = format_large_file_badge(&item.path, lang, &palette);
            let kind_lbl = if item.is_dir {
                tr(lang, "disk.kind_dir")
            } else {
                tr(lang, "disk.kind_file")
            };
            let cloud_tag = if state.is_basket_item_cloud_placeholder(item) {
                format!(" · {}", tr(lang, "space_lens.basket_badge_cloud_only"))
            } else {
                String::new()
            };
            let right = format!("{:>9}", format_bytes(item.size_bytes));
            let badge = format!("[{cat_lbl} · {kind_lbl}{cloud_tag}] ");
            let fixed = display_width(&badge) + display_width(&right) + 2;
            let path_s = truncate_display(
                &item.path.display().to_string(),
                content_w.saturating_sub(fixed).max(8),
            );
            let pad = content_w.saturating_sub(fixed + display_width(&path_s));
            ListItem::new(Line::from(vec![
                Span::styled(badge, Style::default().fg(cat_color)),
                Span::styled(path_s, Style::default().fg(palette.fg)),
                Span::raw(" ".repeat(pad.max(1))),
                Span::styled(right, Style::default().fg(palette.warning)),
            ]))
        })
        .collect();

    render_windowed_list(
        frame,
        inner,
        list_items,
        start,
        Some(selected),
        &mut state.disk_basket_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_basket_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = if compact_fullscreen {
        format!(
            " {} · {} ",
            tr(lang, "gui.disk.tab_basket"),
            tr(lang, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(lang, "gui.disk.tab_basket"))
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

    let mut lines = Vec::new();
    append_collector_basket_lines(&mut lines, state, &palette);
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr(lang, "disk.trash_safety_note"),
        Style::default().fg(palette.success),
    )));
    if let Some(item) = state.collector_basket.items().get(
        state
            .disk_basket_selected
            .min(state.collector_basket.len().saturating_sub(1)),
    ) {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "cleaner.path"),
            item.path.display()
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(lang, "disk.exact_size"),
            format_bytes(item.size_bytes)
        )));
        if state.is_basket_item_cloud_placeholder(item) {
            lines.push(Line::from(Span::styled(
                format!("[{}]", tr(lang, "space_lens.basket_badge_cloud_only")),
                Style::default().fg(palette.info),
            )));
        }
    }
    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_insights_view(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = should_show_split_inspector(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_insights_inspector(frame, area, state, true);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);
        render_insights_master(frame, cols[0], state);
        render_insights_inspector(frame, cols[1], state, false);
    } else {
        render_insights_master(frame, area, state);
    }
}

fn render_insights_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let row_count = state.hidden_space_insights.len();
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(" {} ({row_count}) ", tr(lang, "disk.hidden_insights_title"));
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

    let list_area = if (state.volume_space_breakdown.is_some() || state.package_ownership.is_some())
        && inner.height >= 4
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        render_space_lens_summary_strip(frame, chunks[0], state, &palette);
        chunks[1]
    } else {
        inner
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_insights_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "disk.tree_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
        return;
    }

    state.list_body_area = list_area;
    let selected = state.disk_insights_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.disk_insights_list_state.offset(),
        list_area.height as usize,
        row_count,
    );
    let content_w = list_area.width.saturating_sub(2) as usize;
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| state.hidden_space_insights.get(i))
        .map(|ins| {
            let guidance_tag = match classify_hidden_space_insight(ins) {
                HiddenSpaceInsightGuidance::Actionable(_) => {
                    (tr_pick(lang, "[Clean]", "[Dọn]"), palette.success)
                }
                HiddenSpaceInsightGuidance::ReviewInLargeOld { .. } => {
                    (tr_pick(lang, "[Review]", "[Xem]"), palette.info)
                }
                HiddenSpaceInsightGuidance::ManualOnly { .. } => {
                    (tr_pick(lang, "[Manual]", "[Thủ công]"), palette.warning)
                }
            };
            let right = format!("{:>9}", format_bytes(ins.size_bytes));
            let fixed = display_width(guidance_tag.0) + display_width(&right) + 3;
            let lbl = truncate_display(&ins.label, content_w.saturating_sub(fixed).max(8));
            let pad = content_w.saturating_sub(fixed + display_width(&lbl));
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{} ", guidance_tag.0),
                    Style::default()
                        .fg(guidance_tag.1)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(lbl, Style::default().fg(palette.fg)),
                Span::raw(" ".repeat(pad.max(1))),
                Span::styled(right, Style::default().fg(palette.warning)),
            ]))
        })
        .collect();

    render_windowed_list(
        frame,
        list_area,
        items,
        start,
        Some(selected),
        &mut state.disk_insights_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_insights_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_fullscreen: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = if compact_fullscreen {
        format!(
            " {} · {} ",
            tr(lang, "disk.hidden_insights_title"),
            tr(lang, "cleaner.back_list_hint")
        )
    } else {
        format!(" {} ", tr(lang, "disk.hidden_insights_title"))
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
    append_hidden_space_insights_lines(&mut lines, state, &palette);
    append_volume_space_breakdown_lines(&mut lines, state, &palette);
    append_package_ownership_lines(&mut lines, state, &palette);
    append_disk_snapshots_lines(&mut lines, state, &palette);
    append_btrfs_compsize_lines(&mut lines, state, &palette);
    append_cloud_storage_lines(&mut lines, state, &palette);
    append_remote_ssh_lines(&mut lines, state, &palette);
    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    state.inspector_max_scroll = Some(max_scroll);
}

fn render_duplicates(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let is_compact = !state.last_layout_tier.shows_inspector();
    if is_compact {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_hygiene_pane(frame, area, state, true);
        } else {
            state.hygiene_body_area = Rect::default();
            render_dupes_pane(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    render_dupes_pane(frame, cols[0], state);
    render_hygiene_pane(frame, cols[1], state, false);
}

fn render_dupes_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if state.media_dupe_mode {
        render_media_dupes_pane(frame, area, state);
        return;
    }
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_groups = state.duplicates_total_count();
    let matched_groups = state.filtered_duplicate_groups().len();

    // Precompute unselected copy counts per group so protected copy markers are clear
    let mut unselected_counts: HashMap<String, usize> = HashMap::new();
    let mut selected_counts: HashMap<String, usize> = HashMap::new();
    let mut sel_dupe_bytes = 0u64;
    if let Some(report) = &state.duplicates {
        for group in &report.groups {
            let mut unsel = 0usize;
            let mut sel = 0usize;
            for p in &group.paths {
                if state.selected_dupe_paths.contains(p) {
                    sel += 1;
                    sel_dupe_bytes = sel_dupe_bytes.saturating_add(group.file_size);
                } else {
                    unsel += 1;
                }
            }
            unselected_counts.insert(group.hash_hex.clone(), unsel);
            selected_counts.insert(group.hash_hex.clone(), sel);
        }
    }

    let rows = state.flattened_dupe_rows();
    let row_count = rows.len();
    let sel_dupe_count = state.selected_dupe_paths.len();
    let dup_title = if sel_dupe_count > 0 {
        format!(
            " {} ({matched_groups}) · {}: {sel_dupe_count} ({}) ",
            tr(state.language, "disk.duplicates"),
            tr(state.language, "cleaner.selected"),
            format_bytes(sel_dupe_bytes),
        )
    } else {
        format!(
            " {} ({matched_groups}) ",
            tr(state.language, "disk.duplicates")
        )
    };

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let dup_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(dup_title, palette.title_style())));
    let inner = dup_block.inner(area);
    frame.render_widget(dup_block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut body_area = inner;
    if body_area.height >= 3 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let hint_line = Line::from(vec![
            Span::styled(
                "[f] ",
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                tr(state.language, "dedupe.action_reflink"),
                palette.muted_style(),
            ),
            Span::styled(" · ", palette.subtle_border_style()),
            Span::styled(
                "[H] ",
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                tr(state.language, "dedupe.action_hardlink"),
                palette.muted_style(),
            ),
            Span::styled(" · ", palette.subtle_border_style()),
            Span::styled(
                "[c] ",
                Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                tr_pick(state.language, "Trash", "Thùng rác"),
                palette.muted_style(),
            ),
            Span::styled(" · ", palette.subtle_border_style()),
            Span::styled(
                "[z] ",
                Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                tr(state.language, "dedupe.action_extent"),
                palette.muted_style(),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(hint_line).style(palette.surface_style()),
            chunks[0],
        );
        body_area = chunks[1];
    }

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
            matched_groups,
            total_groups,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        body_area
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_dupes_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.dupes_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
        return;
    }

    state.list_body_area = list_area;
    let selected_idx = state.disk_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_dupes_list_state.offset(),
        list_area.height as usize,
        row_count,
    );
    let list_items: Vec<ListItem<'_>> = rows
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .map(|row| match row {
            DupeListRow::GroupHeader {
                hash_hex,
                file_size,
                copy_count,
                wasted_bytes,
                first_path,
                expanded,
            } => {
                let arrow = if expanded { g.expanded } else { g.collapsed };
                let short_hash: String = hash_hex.chars().take(10).collect();
                let sel_in_grp = selected_counts.get(&hash_hex).copied().unwrap_or(0);
                let mut spans = vec![
                    Span::styled(
                        format!("{arrow} [{short_hash}] "),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(
                        "{} x{copy_count} ({}) ",
                        format_bytes(file_size),
                        format_bytes(wasted_bytes)
                    )),
                ];
                if sel_in_grp > 0 {
                    spans.push(Span::styled(
                        format!("[{sel_in_grp} {}] ", tr(state.language, "disk.sel_short")),
                        Style::default()
                            .fg(palette.success)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(
                    first_path.display().to_string(),
                    palette.muted_style(),
                ));
                ListItem::new(Line::from(spans))
            }
            DupeListRow::FileCopy {
                hash_hex,
                path,
                copy_index,
                ..
            } => {
                let is_sel = state.selected_dupe_paths.contains(&path);
                let unsel_left = unselected_counts.get(&hash_hex).copied().unwrap_or(1);
                let is_protected_keep = !is_sel && (unsel_left <= 1 || copy_index == 0);
                let mut spans = vec![
                    Span::raw("  "),
                    checkbox_span_with(is_sel, false, state.icon_set, &palette),
                ];
                if is_protected_keep {
                    spans.push(Span::styled(
                        format!("{} ", tr(state.language, "disk.dupe_keep_tag")),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(
                    path.display().to_string(),
                    if is_sel {
                        Style::default().fg(palette.warning)
                    } else {
                        Style::default().fg(palette.fg)
                    },
                ));
                ListItem::new(Line::from(spans))
            }
        })
        .collect();

    render_windowed_list(
        frame,
        list_area,
        list_items,
        start,
        Some(selected_idx),
        &mut state.disk_dupes_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn format_media_item_meta(item: &broomie_core::analyzer::MediaItem, lang: Language) -> String {
    let mut parts = Vec::new();
    if item.acoustic_fp.is_some() {
        parts.push(format!("[{}]", tr(lang, "tui.media.acoustic_badge")));
    }
    if let (Some(w), Some(h)) = (item.width, item.height) {
        parts.push(format!("{w}x{h}"));
    }
    if item.is_lossless {
        parts.push("lossless".to_string());
    }
    if let Some(bitrate) = item.bitrate {
        parts.push(format!("{bitrate}kbps"));
    }
    if let Some(dur_ms) = item.duration_ms {
        parts.push(format!("{:.1}s", dur_ms as f64 / 1000.0));
    }
    parts.push(format_bytes(item.size_bytes));
    parts.join(" · ")
}

fn append_age_matrix_lines(
    lines: &mut Vec<Line<'static>>,
    age: &[AgeMatrixCell],
    lang: Language,
    palette: &ThemePalette,
) {
    if age.is_empty() {
        return;
    }
    let now = Utc::now();
    let now_months = now.year() * 12 + now.month() as i32;
    let mut b_lt_30d = (0u64, 0u64);
    let mut b_30_90d = (0u64, 0u64);
    let mut b_90_1y = (0u64, 0u64);
    let mut b_gt_1y = (0u64, 0u64);
    for cell in age {
        let cell_months = cell.year * 12 + cell.month as i32;
        let diff_months = now_months.saturating_sub(cell_months);
        let slot = if diff_months <= 1 {
            &mut b_lt_30d
        } else if diff_months <= 3 {
            &mut b_30_90d
        } else if diff_months <= 12 {
            &mut b_90_1y
        } else {
            &mut b_gt_1y
        };
        slot.0 = slot.0.saturating_add(cell.file_count);
        slot.1 = slot.1.saturating_add(cell.bytes);
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        tr(lang, "tui.disk.age_matrix_title"),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    for (label, (count, bytes)) in [
        ("<30d", b_lt_30d),
        ("30–90d", b_30_90d),
        ("90d–1y", b_90_1y),
        (">1y", b_gt_1y),
    ] {
        lines.push(Line::from(format!(
            "  [{:<6}] {} ({})",
            label,
            format_bytes(bytes),
            count
        )));
    }
}

fn append_btrfs_compsize_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let Some(rep) = &state.btrfs_compsize_report else {
        return;
    };
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("Btrfs compsize ({:.1}%)", rep.compression_ratio * 100.0),
        Style::default()
            .fg(palette.accent_secondary)
            .add_modifier(Modifier::BOLD),
    )));
    lines.push(Line::from(format!(
        "  {} -> {} ({})",
        format_bytes(rep.uncompressed_bytes),
        format_bytes(rep.disk_compressed_bytes),
        rep.target_path.display()
    )));
}

fn render_media_dupes_pane(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_groups = state.media_duplicates_total_count();
    let matched_groups = state.filtered_media_duplicate_groups().len();

    let mut unselected_counts: HashMap<String, usize> = HashMap::new();
    let mut selected_counts: HashMap<String, usize> = HashMap::new();
    let mut sel_bytes = 0u64;
    if let Some(report) = &state.media_duplicates {
        for group in &report.groups {
            let mut unsel = 0usize;
            let mut sel = 0usize;
            for item in &group.items {
                if state.media_selected.contains(&item.path) {
                    sel += 1;
                    sel_bytes = sel_bytes.saturating_add(item.size_bytes);
                } else {
                    unsel += 1;
                }
            }
            unselected_counts.insert(group.group_key.clone(), unsel);
            selected_counts.insert(group.group_key.clone(), sel);
        }
    }

    let mut diff_badges_by_key_path: HashMap<(String, std::path::PathBuf), Vec<String>> =
        HashMap::new();
    for group in state.paged_media_duplicate_groups() {
        let group_badges = compute_group_media_diff_badges(group);
        for (item, badges) in group.items.iter().zip(group_badges) {
            if !badges.is_empty() {
                let labels = badges.into_iter().map(|b| b.label().to_string()).collect();
                diff_badges_by_key_path
                    .insert((group.group_key.clone(), item.path.clone()), labels);
            }
        }
    }

    let total_pages = state.media_total_pages();
    let cur_page = state.media_page.min(total_pages.saturating_sub(1)) + 1;
    let rows = state.flattened_media_dupe_rows();
    let row_count = rows.len();
    let sel_count = state.media_selected.len();
    let dup_title = if sel_count > 0 {
        format!(
            " {} ({matched_groups}) · {} {cur_page}/{total_pages} · {}: {sel_count} ({}) ",
            tr(state.language, "disk.media_duplicates"),
            tr(state.language, "disk.media_page_label"),
            tr(state.language, "cleaner.selected"),
            format_bytes(sel_bytes),
        )
    } else {
        format!(
            " {} ({matched_groups}) · {} {cur_page}/{total_pages} ",
            tr(state.language, "disk.media_duplicates"),
            tr(state.language, "disk.media_page_label"),
        )
    };

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let dup_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(dup_title, palette.title_style())));
    let inner = dup_block.inner(area);
    frame.render_widget(dup_block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut body_area = inner;
    if let Some(report) = &state.media_duplicates
        && body_area.height >= 2
    {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(body_area);
        let mut stats_spans = vec![
            Span::styled(
                format!("IMG:{} ", report.scanned_images),
                Style::default().fg(palette.info),
            ),
            Span::styled(
                format!("AUD:{} ", report.scanned_audio),
                Style::default().fg(palette.accent_secondary),
            ),
            Span::styled(
                format!("VID:{} ", report.scanned_video),
                Style::default().fg(palette.muted_style().fg.unwrap_or(palette.fg_muted)),
            ),
            Span::styled("· ", palette.subtle_border_style()),
            Span::styled(
                format!(
                    "{}: {} {}",
                    tr(state.language, "disk.cache_hits_label"),
                    report.cache_hits,
                    tr(state.language, "disk.hits_unit"),
                ),
                Style::default().fg(palette.success),
            ),
        ];
        if report.video_skipped_no_ffmpeg {
            stats_spans.push(Span::styled(
                format!(" · {}", tr(state.language, "disk.video_skipped_no_ffmpeg")),
                palette.muted_style(),
            ));
        }
        let strategy_lbl = tr(
            state.language,
            crate::app::media_strategy_i18n_key(state.media_select_strategy),
        );
        stats_spans.push(Span::styled(
            format!(
                " · [a] {} ([A]: {strategy_lbl}) · [ / ] {cur_page}/{total_pages}",
                tr(state.language, "disk.media_select_similars")
            ),
            palette.muted_style(),
        ));
        frame.render_widget(Paragraph::new(Line::from(stats_spans)), chunks[0]);
        body_area = chunks[1];
    }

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
            matched_groups,
            total_groups,
            state.icon_set,
            state.language,
            &palette,
        );
        chunks[1]
    } else {
        body_area
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.disk_media_dupes_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "disk.media_dupes_empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
        return;
    }

    state.list_body_area = list_area;
    let selected_idx = state.media_cursor.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.disk_media_dupes_list_state.offset(),
        list_area.height as usize,
        row_count,
    );
    let list_items: Vec<ListItem<'_>> = rows
        .into_iter()
        .skip(start)
        .take(end.saturating_sub(start))
        .map(|row| match row {
            MediaDupeListRow::GroupHeader {
                group_key,
                kind,
                max_hamming_distance,
                item_count,
                wasted_bytes,
                expanded,
            } => {
                let arrow = if expanded { g.expanded } else { g.collapsed };
                let kind_tag = match kind {
                    MediaKind::Image => "IMG",
                    MediaKind::Audio => "AUD",
                    MediaKind::Video => "VID",
                };
                let sel_in_grp = selected_counts.get(&group_key).copied().unwrap_or(0);
                let mut spans = vec![
                    Span::styled(
                        format!("{arrow} [{kind_tag}] "),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("d≤{max_hamming_distance} "),
                        Style::default().fg(palette.accent_secondary),
                    ),
                    Span::raw(format!("x{item_count} ({}) ", format_bytes(wasted_bytes))),
                ];
                if sel_in_grp > 0 {
                    spans.push(Span::styled(
                        format!("[{sel_in_grp} {}] ", tr(state.language, "disk.sel_short")),
                        Style::default()
                            .fg(palette.success)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(group_key, palette.muted_style()));
                ListItem::new(Line::from(spans))
            }
            MediaDupeListRow::MediaFile { group_key, item } => {
                let is_sel = state.media_selected.contains(&item.path);
                let unsel_left = unselected_counts.get(&group_key).copied().unwrap_or(1);
                let is_protected_keep = !is_sel && (item.is_recommended_keep || unsel_left <= 1);
                let meta_summary = format_media_item_meta(&item, state.language);
                let mut spans = vec![
                    Span::raw("  "),
                    checkbox_span_with(is_sel, false, state.icon_set, &palette),
                ];
                if is_protected_keep {
                    spans.push(Span::styled(
                        format!("{} ", tr(state.language, "disk.dupe_keep_tag")),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                spans.push(Span::styled(
                    format!("{meta_summary}  "),
                    palette.muted_style(),
                ));
                if let Some(badges) = diff_badges_by_key_path.get(&(group_key, item.path.clone())) {
                    for badge_lbl in badges {
                        spans.push(Span::styled(
                            format!("[{badge_lbl}] "),
                            Style::default()
                                .fg(palette.accent)
                                .add_modifier(Modifier::BOLD),
                        ));
                    }
                }
                spans.push(Span::styled(
                    item.path.display().to_string(),
                    if is_sel {
                        Style::default().fg(palette.warning)
                    } else {
                        Style::default().fg(palette.fg)
                    },
                ));
                ListItem::new(Line::from(spans))
            }
        })
        .collect();

    render_windowed_list(
        frame,
        list_area,
        list_items,
        start,
        Some(selected_idx),
        &mut state.disk_media_dupes_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_hygiene_pane(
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

    let sel_hyg = state.selected_hygiene_paths.len();
    let title = if compact_fullscreen {
        format!(
            " {} ({sel_hyg}) · {} ",
            tr(state.language, "disk.empty_broken"),
            tr(state.language, "cleaner.back_list_hint")
        )
    } else if sel_hyg > 0 {
        format!(
            " {} · {}: {sel_hyg} ",
            tr(state.language, "disk.empty_broken"),
            tr(state.language, "cleaner.selected")
        )
    } else {
        format!(" {} ", tr(state.language, "disk.empty_broken"))
    };

    let hyg_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let hyg_inner = hyg_block.inner(area);
    frame.render_widget(hyg_block, area);

    if hyg_inner.width == 0 || hyg_inner.height == 0 {
        state.hygiene_body_area = Rect::default();
        state.hygiene_row_map.clear();
        return;
    }

    let (empty_count, broken_count) = state
        .hygiene
        .as_ref()
        .map(|h| (h.empty_dirs.len(), h.broken_symlinks.len()))
        .unwrap_or((0, 0));
    let (broken_files_count, bad_ext_count) = state
        .broken_files
        .as_ref()
        .map(|b| (b.broken_files.len(), b.bad_extensions.len()))
        .unwrap_or((0, 0));

    let list_area = if state.broken_files.is_some() && hyg_inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(1),
            ])
            .split(hyg_inner);
        let summary_line = Line::from(vec![
            Span::styled(
                format!(
                    "{}: {empty_count}",
                    tr(state.language, "disk.empty_dirs_label")
                ),
                Style::default().fg(palette.warning),
            ),
            Span::styled("  •  ", palette.subtle_border_style()),
            Span::styled(
                format!(
                    "{}: {broken_count}",
                    tr(state.language, "disk.broken_links_label")
                ),
                Style::default().fg(palette.danger),
            ),
        ]);
        let deep_line = Line::from(vec![
            Span::styled(
                format!(
                    "{}: {broken_files_count}",
                    tr(state.language, "disk.broken_files_label")
                ),
                Style::default().fg(palette.danger),
            ),
            Span::styled("  •  ", palette.subtle_border_style()),
            Span::styled(
                format!(
                    "{}: {bad_ext_count}",
                    tr(state.language, "disk.bad_exts_label")
                ),
                Style::default().fg(palette.warning),
            ),
            Span::styled(
                tr_pick(
                    state.language,
                    "  ([x] Clean broken/bad)",
                    "  ([x] Dọn tệp lỗi/sai đuôi)",
                ),
                palette.muted_style(),
            ),
        ]);
        frame.render_widget(Paragraph::new(summary_line), chunks[0]);
        frame.render_widget(Paragraph::new(deep_line), chunks[1]);
        chunks[2]
    } else if hyg_inner.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(hyg_inner);
        let summary_line = Line::from(vec![
            Span::styled(
                format!(
                    "{}: {empty_count}",
                    tr(state.language, "disk.empty_dirs_label")
                ),
                Style::default().fg(palette.warning),
            ),
            Span::styled("  •  ", palette.subtle_border_style()),
            Span::styled(
                format!(
                    "{}: {broken_count}",
                    tr(state.language, "disk.broken_links_label")
                ),
                Style::default().fg(palette.danger),
            ),
        ]);
        frame.render_widget(Paragraph::new(summary_line), chunks[0]);
        chunks[1]
    } else {
        hyg_inner
    };

    let hygiene_entries = state.hygiene_entries();
    let broken_files = state.filtered_broken_files();
    let bad_exts = state.filtered_bad_extensions();
    let total_hyg = hygiene_entries.len() + broken_files.len() + bad_exts.len();

    if total_hyg == 0 {
        drop(hygiene_entries);
        drop(broken_files);
        drop(bad_exts);
        state.hygiene_body_area = Rect::default();
        state.hygiene_row_map.clear();
        state.hygiene_list_state.select(None);
        let empty_key = if state.broken_files.is_some() {
            "disk.broken_files_empty"
        } else {
            "disk.hygiene_empty"
        };
        frame.render_widget(
            Paragraph::new(tr(state.language, empty_key))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            list_area,
        );
    } else {
        let selected_idx = state.hygiene_selected.min(total_hyg - 1);
        let (start, end) = compute_viewport_window(
            Some(selected_idx),
            state.hygiene_list_state.offset(),
            list_area.height as usize,
            total_hyg,
        );
        let mut row_map: Vec<usize> = Vec::with_capacity(total_hyg * 2);
        let mut items: Vec<ListItem<'_>> = Vec::with_capacity(end.saturating_sub(start));
        let mut cur_idx = 0usize;

        for (is_broken, path) in hygiene_entries {
            row_map.push(cur_idx);
            if cur_idx >= start && cur_idx < end {
                let is_sel = state.selected_hygiene_paths.contains(path);
                let (tag, tag_color) = if is_broken {
                    (tr(state.language, "disk.broken_link_tag"), palette.danger)
                } else {
                    (tr(state.language, "disk.empty_dir_tag"), palette.warning)
                };
                items.push(ListItem::new(Line::from(vec![
                    checkbox_span_with(is_sel, false, state.icon_set, &palette),
                    Span::styled(format!("{tag} "), Style::default().fg(tag_color)),
                    Span::styled(path.display().to_string(), Style::default().fg(palette.fg)),
                ])));
            }
            cur_idx += 1;
        }

        for entry in broken_files {
            row_map.push(cur_idx);
            row_map.push(cur_idx);
            if cur_idx >= start && cur_idx < end {
                let fmt_tag = entry.format.to_ascii_uppercase();
                let is_sel = state.selected_broken_paths.contains(&entry.path);
                items.push(ListItem::new(vec![
                    Line::from(vec![
                        checkbox_span_with(is_sel, false, state.icon_set, &palette),
                        Span::styled(
                            format!("{} ", tr(state.language, "disk.broken_file_tag")),
                            Style::default()
                                .fg(palette.danger)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("[{fmt_tag}] "),
                            Style::default().fg(palette.accent_secondary),
                        ),
                        Span::styled(
                            format!("{} ", format_bytes(entry.size_bytes)),
                            Style::default().fg(palette.info),
                        ),
                        Span::styled(
                            entry.path.display().to_string(),
                            Style::default().fg(palette.fg),
                        ),
                    ]),
                    Line::from(vec![
                        Span::raw("  "),
                        Span::styled(entry.reason.clone(), palette.muted_style()),
                    ]),
                ]));
            }
            cur_idx += 1;
        }

        for entry in bad_exts {
            row_map.push(cur_idx);
            row_map.push(cur_idx);
            if cur_idx >= start && cur_idx < end {
                let is_sel = state.selected_broken_paths.contains(&entry.path);
                items.push(ListItem::new(vec![
                    Line::from(vec![
                        checkbox_span_with(is_sel, false, state.icon_set, &palette),
                        Span::styled(
                            format!("{} ", tr(state.language, "disk.bad_ext_tag")),
                            Style::default()
                                .fg(palette.warning)
                                .add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!(
                                "{} -> {} ({}) ",
                                entry.current_extension,
                                entry.detected_extension,
                                entry.detected_mime
                            ),
                            Style::default().fg(palette.info),
                        ),
                        Span::styled(format_bytes(entry.size_bytes), palette.muted_style()),
                    ]),
                    Line::from(vec![
                        Span::raw("  "),
                        Span::styled(
                            entry.path.display().to_string(),
                            Style::default().fg(palette.fg),
                        ),
                    ]),
                ]));
            }
            cur_idx += 1;
        }

        state.hygiene_body_area = list_area;
        state.hygiene_row_map = row_map;
        render_windowed_list(
            frame,
            list_area,
            items,
            start,
            Some(selected_idx),
            &mut state.hygiene_list_state,
            palette.highlight_style(),
            "▶ ",
        );
    }
}

fn append_remote_ssh_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "[U] {} ({})",
            tr(lang, "homelab.ssh_analyze_title"),
            tr(lang, "homelab.ssh_scan_btn")
        ),
        palette.title_style(),
    )));
    lines.push(Line::from(Span::styled(
        format!("  {}", tr(lang, "homelab.ssh_readonly_note")),
        palette.muted_style(),
    )));
    if let Some(rep) = &state.remote_ssh_report {
        let user_part = rep
            .target
            .user
            .as_deref()
            .map(|u| format!("{u}@"))
            .unwrap_or_default();
        let port_part = rep.target.port.map(|p| format!(":{p}")).unwrap_or_default();
        lines.push(Line::from(Span::styled(
            format!(
                "  ssh://{user_part}{}{port_part}{} — {} entries ({})",
                rep.target.host,
                rep.target.remote_path,
                rep.entry_count,
                format_bytes(rep.tree.size_bytes)
            ),
            Style::default().fg(palette.success),
        )));
    }
}
