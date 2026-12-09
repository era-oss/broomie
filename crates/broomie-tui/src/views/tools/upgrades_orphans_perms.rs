use broomie_core::analyzer::{RemnantConfidence, UpgradeDecision};
use broomie_core::platform::OsKind;
use broomie_core::{Language, parse_semver_triple};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, ListItem, Paragraph, Row, Table, Wrap};

use crate::action::Action;
use crate::app::permissions::{MacosSigningKindSummary, PermissionRequirement, PermissionStatus};
use crate::app::{
    AppState, FocusPane, OrphanConfidenceFilter, UiModelLabelExt, UpgradeManagerFilter, clamp_index,
};
use crate::components::widgets::{
    FilterPillSpec, SortBarSpec, compute_viewport_window, format_bytes, format_remnant_kind_label,
    glyphs, render_filter_and_sort_strip, render_inline_search_bar, render_windowed_list,
    render_windowed_table,
};
use crate::i18n::{tr, tr_fmt, tr_pick};

pub(super) fn render_upgrades(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_upgrades_inspector(frame, area, state, true);
        } else {
            render_upgrades_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_upgrades_master(frame, cols[0], state);
    render_upgrades_inspector(frame, cols[1], state, false);
}

pub(super) fn render_upgrades_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state
        .universal_upgrade_plan
        .as_ref()
        .map_or(0, |p| p.items.len());
    let items = state.filtered_upgrade_items();
    let row_count = items.len();

    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let outdated_suffix = state
        .outdated_report
        .as_ref()
        .map(|r| {
            let unit = if r.packages.len() == 1 {
                tr(lang, "tools.outdated_update_sg")
            } else {
                tr(lang, "tools.outdated_update_pl")
            };
            format!(" · {} {unit}", r.packages.len())
        })
        .unwrap_or_default();
    let summary_suffix = state
        .universal_upgrade_plan
        .as_ref()
        .map(|p| {
            format!(
                " ({} {} / {}{outdated_suffix}) ",
                p.ready_count,
                tr(lang, "upgrade.status_ready"),
                p.items.len()
            )
        })
        .unwrap_or_else(|| {
            if outdated_suffix.is_empty() {
                " ".to_string()
            } else {
                format!(" ({}) ", outdated_suffix.trim_start_matches(" · "))
            }
        });
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {}{summary_suffix}", tr(lang, "upgrade.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut content_area = inner;
    if content_area.height >= 5 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(1)])
            .split(content_area);
        let checked_str = state
            .universal_upgrade_plan
            .as_ref()
            .map(|p| p.checked_managers.join(", "))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "—".to_string());
        let (mut patch_cnt, mut minor_cnt, mut major_cnt) = (0usize, 0usize, 0usize);
        for it in &items {
            match it.candidate.semver_bucket {
                broomie_core::analyzer::UpgradeSemverBucket::Patch => patch_cnt += 1,
                broomie_core::analyzer::UpgradeSemverBucket::Minor => minor_cnt += 1,
                broomie_core::analyzer::UpgradeSemverBucket::Major => major_cnt += 1,
                broomie_core::analyzer::UpgradeSemverBucket::Unknown => {}
            }
        }
        let snap_badge = if state
            .universal_upgrade_plan
            .as_ref()
            .is_some_and(|p| p.policy.pre_upgrade_snapshot)
        {
            Span::styled(
                format!(" {} ", tr(lang, "upgrade.snapshot_hook")),
                palette.pill_success_style(),
            )
        } else {
            Span::styled(
                format!(" [r] {} ", tr(lang, "upgrade.preview_plan")),
                palette.pill_secondary_style(),
            )
        };
        let dry_badge = if state.upgrade_dry_run {
            Span::styled(
                tr_pick(lang, " [D] DRY-RUN ", " [D] CHẠY THỬ "),
                palette.pill_warning_style(),
            )
        } else {
            Span::styled(
                tr_pick(lang, " [D] LIVE ", " [D] CHẠY THẬT "),
                palette.pill_secondary_style(),
            )
        };
        let filter_badge = Span::styled(
            format!(
                " [f] {} ",
                format_upgrade_filter_label(&state.upgrade_manager_filter, lang)
            ),
            palette.pill_secondary_style(),
        );
        let hdr_lines = vec![
            Line::from(vec![
                snap_badge,
                Span::raw(" "),
                dry_badge,
                Span::raw(" "),
                filter_badge,
                Span::raw(" "),
                Span::styled(
                    tr_pick(
                        lang,
                        "[Enter] Apply · [p] Pin · [e] Bundle · [b] Diff",
                        "[Enter] Nâng · [p] Ghim · [e] Gói · [b] So sánh",
                    ),
                    Style::default().fg(palette.info),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("{}: {checked_str} · ", tr(lang, "tools.outdated_checked")),
                    palette.muted_style(),
                ),
                Span::styled(tr(lang, "upgrade.cooldown_note"), palette.muted_style()),
            ]),
            Line::from(Span::styled(
                format!(
                    "{}: {patch_cnt} · {}: {minor_cnt} · {}: {major_cnt}",
                    tr(lang, "upgrade.bucket_patch"),
                    tr(lang, "upgrade.bucket_minor"),
                    tr(lang, "upgrade.bucket_major"),
                ),
                Style::default().fg(palette.accent),
            )),
        ];
        frame.render_widget(Paragraph::new(hdr_lines), chunks[0]);
        content_area = chunks[1];
    }

    if searching && content_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(content_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            row_count,
            total_count,
            state.icon_set,
            lang,
            &palette,
        );
        content_area = chunks[1];
    }

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_upgrades_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "upgrade.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            content_area,
        );
        return;
    }

    drop(items);
    state.list_body_area = Rect::new(
        content_area.x,
        content_area.y.saturating_add(1),
        content_area.width,
        content_area.height.saturating_sub(1),
    );
    let selected_idx = state.tools_selected.min(row_count - 1);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_upgrades_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let items = state.filtered_upgrade_items();
    let windowed_rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| items.get(i))
        .map(|item| {
            let (badge, style) = match &item.decision {
                UpgradeDecision::Ready => (
                    tr(lang, "upgrade.status_ready").to_string(),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
                UpgradeDecision::SkippedPinned => (
                    tr(lang, "upgrade.status_pinned").to_string(),
                    Style::default().fg(palette.info),
                ),
                UpgradeDecision::SkippedCooldown {
                    age_days,
                    required_days,
                } => (
                    format!(
                        "{} ({age_days}/{required_days}d)",
                        tr(lang, "upgrade.status_cooldown")
                    ),
                    Style::default().fg(palette.warning),
                ),
                UpgradeDecision::SkippedFiltered => (
                    tr_pick(lang, "Filtered", "Đã lọc").to_string(),
                    palette.muted_style(),
                ),
                UpgradeDecision::ManualOnly { .. } => (
                    tr(lang, "upgrade.status_manual").to_string(),
                    Style::default().fg(palette.warning),
                ),
            };
            let ver = if item.candidate.current_version.trim().is_empty() {
                format!("-> {}", item.candidate.latest_version)
            } else {
                format!(
                    "{} -> {}",
                    item.candidate.current_version, item.candidate.latest_version
                )
            };
            let mut ver_spans = vec![Span::raw(ver)];
            if let Some((semver_lbl, semver_col)) = semver_diff_badge(
                &item.candidate.current_version,
                &item.candidate.latest_version,
                &palette,
            ) {
                ver_spans.push(Span::raw(" "));
                ver_spans.push(Span::styled(
                    format!("[{semver_lbl}]"),
                    Style::default().fg(semver_col).add_modifier(Modifier::BOLD),
                ));
            } else {
                let bucket_lbl = match item.candidate.semver_bucket {
                    broomie_core::analyzer::UpgradeSemverBucket::Patch => {
                        Some(("Patch", palette.success))
                    }
                    broomie_core::analyzer::UpgradeSemverBucket::Minor => {
                        Some(("Minor", palette.info))
                    }
                    broomie_core::analyzer::UpgradeSemverBucket::Major => {
                        Some(("Major", palette.warning))
                    }
                    broomie_core::analyzer::UpgradeSemverBucket::Unknown => None,
                };
                if let Some((b_lbl, b_col)) = bucket_lbl {
                    ver_spans.push(Span::raw(" "));
                    ver_spans.push(Span::styled(
                        format!("[{b_lbl}]"),
                        Style::default().fg(b_col).add_modifier(Modifier::BOLD),
                    ));
                }
            }
            let scoped_key = format!("{}:{}", item.candidate.manager, item.candidate.name);
            let is_pinned = state.config.pinned_packages.iter().any(|p| {
                p.eq_ignore_ascii_case(&scoped_key) || p.eq_ignore_ascii_case(&item.candidate.name)
            });
            let pkg_cell = if is_pinned {
                Line::from(vec![
                    Span::styled(
                        "[PIN] ",
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(item.candidate.name.clone()),
                ])
            } else {
                Line::from(item.candidate.name.clone())
            };
            Row::new(vec![
                Cell::from(item.candidate.manager.clone()),
                Cell::from(pkg_cell),
                Cell::from(Line::from(ver_spans)),
                Cell::from(Span::styled(badge, style)),
            ])
        })
        .collect();
    drop(items);
    let materialized_count = windowed_rows.len();
    let (hdr_mgr, hdr_status) = (
        tr_pick(lang, "Manager", "Trình quản lý"),
        tr_pick(lang, "Status", "Trạng thái"),
    );
    let table = Table::new(
        windowed_rows,
        [
            Constraint::Length(10),
            Constraint::Min(12),
            Constraint::Length(24),
            Constraint::Length(14),
        ],
    )
    .header(
        Row::new(vec![
            hdr_mgr,
            tr(lang, "tools.col_app"),
            tr(lang, "tools.col_version"),
            hdr_status,
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        content_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.tools_upgrades_table_state,
    );
}

pub(super) fn render_upgrades_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let focused = state.focus_pane == FocusPane::Inspector;
    let border_style = if focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "upgrade.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    let filtered = state.filtered_upgrade_items();
    if let Some(item) = filtered
        .get(state.tools_selected.min(filtered.len().saturating_sub(1)))
        .copied()
    {
        lines.push(Line::from(Span::styled(
            format!("[{}] {}", item.candidate.manager, item.candidate.name),
            palette.title_style(),
        )));
        let mut ver_line = vec![Span::raw(format!(
            "{}: {} -> {}",
            tr(lang, "tools.col_version"),
            item.candidate.current_version,
            item.candidate.latest_version
        ))];
        if let Some((semver_lbl, semver_col)) = semver_diff_badge(
            &item.candidate.current_version,
            &item.candidate.latest_version,
            &palette,
        ) {
            ver_line.push(Span::raw(" "));
            ver_line.push(Span::styled(
                format!("[{semver_lbl}]"),
                Style::default().fg(semver_col).add_modifier(Modifier::BOLD),
            ));
        }
        let bucket_key = match item.candidate.semver_bucket {
            broomie_core::analyzer::UpgradeSemverBucket::Patch => "upgrade.bucket_patch",
            broomie_core::analyzer::UpgradeSemverBucket::Minor => "upgrade.bucket_minor",
            broomie_core::analyzer::UpgradeSemverBucket::Major => "upgrade.bucket_major",
            broomie_core::analyzer::UpgradeSemverBucket::Unknown => "upgrade.bucket_unknown",
        };
        ver_line.push(Span::raw(format!(" · {}", tr(lang, bucket_key))));
        lines.push(Line::from(ver_line));
        let (lbl_cmd, lbl_released, lbl_notes, lbl_filtered) = (
            tr_pick(lang, "Command", "Lệnh"),
            tr_pick(lang, "Released", "Phát hành"),
            tr_pick(lang, "Notes", "Ghi chú"),
            tr_pick(lang, "Filtered", "Đã lọc"),
        );
        lines.push(Line::from(format!(
            "{lbl_cmd}: {}",
            item.candidate.update_command
        )));
        if let Some(released_at) = item.candidate.released_at {
            lines.push(Line::from(format!(
                "{lbl_released}: {}",
                released_at.format("%Y-%m-%d")
            )));
        }
        if let Some(url) = &item.candidate.release_notes_url {
            lines.push(Line::from(format!("{lbl_notes}: {url}")));
        }
        match &item.decision {
            UpgradeDecision::Ready => {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{} — [Enter] {}",
                        tr(lang, "upgrade.status_ready"),
                        tr(lang, "upgrade.apply_ready")
                    ),
                    Style::default().fg(palette.success),
                )));
            }
            UpgradeDecision::SkippedPinned => {
                lines.push(Line::from(Span::styled(
                    tr(lang, "upgrade.status_pinned"),
                    Style::default().fg(palette.info),
                )));
            }
            UpgradeDecision::SkippedCooldown {
                age_days,
                required_days,
            } => {
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}: {age_days}d < {required_days}d — {}",
                        tr(lang, "upgrade.status_cooldown"),
                        tr(lang, "upgrade.cooldown_note")
                    ),
                    Style::default().fg(palette.warning),
                )));
            }
            UpgradeDecision::SkippedFiltered => {
                lines.push(Line::from(Span::styled(
                    lbl_filtered,
                    palette.muted_style(),
                )));
            }
            UpgradeDecision::ManualOnly { reason } => {
                lines.push(Line::from(Span::styled(
                    format!("{}: {reason}", tr(lang, "upgrade.status_manual")),
                    Style::default().fg(palette.warning),
                )));
            }
        }
        lines.push(Line::from(format!(
            "[p] {} · [D] {} · [b] {} · [V] Verify Bundle",
            tr(lang, "upgrade.status_pinned"),
            tr(lang, "key.dry_run"),
            tr(lang, "upgrade.bundle_diff"),
        )));
        lines.push(Line::from(""));
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "upgrade.empty"),
            palette.muted_style(),
        )));
        lines.push(Line::from(""));
    }

    if let Some(res) = &state.universal_upgrade_result {
        lines.push(Line::from(Span::styled(
            tr(lang, "upgrade.apply_ready"),
            palette.title_style(),
        )));
        lines.push(Line::from(
            tr_pick(
                lang,
                &format!(
                    "Attempted: {} · Succeeded: {} · Failed: {} · Skipped: {}",
                    res.attempted, res.succeeded, res.failed, res.skipped
                ),
                &format!(
                    "Đã thử: {} · Thành công: {} · Lỗi: {} · Bỏ qua: {}",
                    res.attempted, res.succeeded, res.failed, res.skipped
                ),
            )
            .to_string(),
        ));
        if let Some(snap) = &res.snapshot {
            lines.push(Line::from(format!(
                "{} ({}): {}",
                tr(lang, "upgrade.snapshot_hook"),
                snap.provider,
                snap.detail
            )));
        }
        for outcome in res.outcomes.iter().take(6) {
            let tag = if outcome.succeeded {
                "OK"
            } else if outcome.skipped_reason.is_some() {
                "SKIP"
            } else {
                "ERR"
            };
            let detail = outcome
                .skipped_reason
                .as_deref()
                .unwrap_or(outcome.output_snippet.as_str());
            lines.push(Line::from(format!(
                "  [{tag}] {}:{} — {detail}",
                outcome.manager, outcome.name
            )));
        }
        lines.push(Line::from(""));
    }

    if let Some(bundle) = &state.machine_bundle {
        lines.push(Line::from(Span::styled(
            tr(lang, "upgrade.bundle_export"),
            palette.title_style(),
        )));
        let pkgs_lbl = tr_pick(lang, "pkgs", "gói");
        let mgrs_lbl = tr_pick(lang, "managers", "trình quản lý");
        lines.push(Line::from(format!(
            "{} · {} ({} {pkgs_lbl}, {} {mgrs_lbl})",
            bundle.hostname,
            bundle.os,
            bundle.packages.len(),
            bundle.managers.len()
        )));
        if let Some(path) = &state.machine_bundle_saved_path {
            let path_lbl = tr_pick(lang, "Path", "Đường dẫn");
            lines.push(Line::from(format!("{path_lbl}: {}", path.display())));
        }
    }
    if let Some(diff) = &state.machine_bundle_diff {
        let unchanged_lbl = tr_pick(lang, "unchanged", "không đổi");
        lines.push(Line::from(Span::styled(
            format!(
                "{}: +{} -{} ~{} (={} {unchanged_lbl})",
                tr(lang, "upgrade.bundle_diff"),
                diff.added.len(),
                diff.removed.len(),
                diff.changed.len(),
                diff.unchanged_count
            ),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        for a in diff.added.iter().take(4) {
            lines.push(Line::from(Span::styled(
                format!("  + {}:{} ({})", a.manager, a.name, a.version),
                Style::default().fg(palette.success),
            )));
        }
        for r in diff.removed.iter().take(4) {
            lines.push(Line::from(Span::styled(
                format!("  - {}:{} ({})", r.manager, r.name, r.version),
                Style::default().fg(palette.danger),
            )));
        }
        for c in diff.changed.iter().take(4) {
            lines.push(Line::from(Span::styled(
                format!(
                    "  ~ {}:{} ({} -> {})",
                    c.manager, c.name, c.before_version, c.after_version
                ),
                Style::default().fg(palette.warning),
            )));
        }
    }
    if let Some((_, vdiff)) = &state.last_bundle_verify {
        let verdict =
            if vdiff.added.is_empty() && vdiff.removed.is_empty() && vdiff.changed.is_empty() {
                Style::default().fg(palette.success)
            } else {
                Style::default().fg(palette.warning)
            };
        lines.push(Line::from(Span::styled(
            format!(
                "Verify: {}",
                tr_fmt(
                    lang,
                    "upgrade.bundle_diff_summary",
                    &[
                        ("added", &vdiff.added.len().to_string()),
                        ("removed", &vdiff.removed.len().to_string()),
                        ("changed", &vdiff.changed.len().to_string()),
                        ("unchanged", &vdiff.unchanged_count.to_string()),
                    ],
                )
            ),
            verdict,
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn format_upgrade_filter_label(filter: &UpgradeManagerFilter, lang: Language) -> String {
    match filter {
        UpgradeManagerFilter::All => tr_pick(lang, "All", "Tất cả").to_string(),
        UpgradeManagerFilter::Os => "OS".to_string(),
        UpgradeManagerFilter::Dev => "Dev".to_string(),
        UpgradeManagerFilter::Named(name) => name.clone(),
    }
}

pub(super) fn render_orphans(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_orphans_inspector(frame, area, state, true);
        } else {
            render_orphans_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_orphans_master(frame, cols[0], state);
    render_orphans_inspector(frame, cols[1], state, false);
}

pub(super) fn render_orphans_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.orphaned_app_data.len();
    let filtered = state.filtered_orphaned_app_data();
    let row_count = filtered.len();
    let selected_count = state.selected_orphan_ids.len();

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
        .title(Line::from(vec![
            Span::styled(
                format!(" {} ({row_count}) ", tr(lang, "tools.orphaned_title")),
                palette.title_style(),
            ),
            Span::styled(
                format!("[f] {} ", state.orphan_confidence_filter.label(lang)),
                palette.pill_secondary_style(),
            ),
            Span::styled(
                tr_pick(
                    lang,
                    &format!("· {selected_count} sel · [a] High · [c] Clean "),
                    &format!("· {selected_count} chọn · [a] Cao · [c] Dọn "),
                )
                .to_string(),
                palette.muted_style(),
            ),
        ]));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let mut content_area = if inner.height >= 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(inner);
        let filter_specs: Vec<FilterPillSpec> = [
            OrphanConfidenceFilter::All,
            OrphanConfidenceFilter::Definite,
            OrphanConfidenceFilter::High,
            OrphanConfidenceFilter::Medium,
            OrphanConfidenceFilter::Low,
        ]
        .into_iter()
        .map(|conf| FilterPillSpec {
            label: conf.label(lang).to_string(),
            active: conf == state.orphan_confidence_filter,
            action: Action::SetOrphanConfidenceFilter(conf),
        })
        .collect();
        let sort_spec = SortBarSpec {
            cycle_key: "o",
            sort_label: state.orphan_sort_by.label(lang).to_string(),
            desc: state.orphan_sort_desc,
            cycle_action: Action::CycleOrphanSort,
            toggle_dir_action: Action::ToggleOrphanSortDir,
        };
        drop(filtered);
        let mut action_areas = std::mem::take(&mut state.view_action_areas);
        render_filter_and_sort_strip(
            frame,
            chunks[0],
            &filter_specs,
            sort_spec,
            lang,
            &palette,
            &mut action_areas,
        );
        state.view_action_areas = action_areas;
        chunks[1]
    } else {
        drop(filtered);
        inner
    };

    if searching && content_area.height >= 2 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(content_area);
        render_inline_search_bar(
            frame,
            chunks[0],
            state.search_input.value(),
            state.search_active,
            row_count,
            total_count,
            state.icon_set,
            lang,
            &palette,
        );
        content_area = chunks[1];
    }

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_orphans_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr_pick(
                lang,
                "No orphaned app data found. Press [r] to re-scan.",
                "Không thấy dữ liệu ứng dụng mồ côi. Nhấn [r] để quét lại.",
            ))
            .style(palette.muted_style())
            .wrap(Wrap { trim: false }),
            content_area,
        );
        return;
    }

    state.list_body_area = Rect::new(
        content_area.x,
        content_area.y.saturating_add(1),
        content_area.width,
        content_area.height.saturating_sub(1),
    );
    let selected_idx = clamp_index(state.orphan_selected, row_count);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_orphans_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let filtered = state.filtered_orphaned_app_data();
    let windowed_rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| filtered.get(i))
        .map(|entry| {
            let checked = if state.selected_orphan_ids.contains(&entry.id) {
                g.checked
            } else {
                g.unchecked
            };
            let (conf_lbl, conf_style) = match entry.confidence {
                RemnantConfidence::Definite => (
                    tr(lang, "uninstaller.bcu_definite"),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                ),
                RemnantConfidence::High => (
                    tr(lang, "tools.confidence_high"),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                ),
                RemnantConfidence::Medium => (
                    tr(lang, "tools.confidence_med"),
                    Style::default().fg(palette.warning),
                ),
                RemnantConfidence::Low => (tr(lang, "tools.confidence_low"), palette.muted_style()),
            };
            let kind_lbl = format_remnant_kind_label(entry.kind, lang);
            Row::new(vec![
                Cell::from(checked),
                Cell::from(Span::styled(conf_lbl, conf_style)),
                Cell::from(entry.app_guess.clone()),
                Cell::from(kind_lbl),
                Cell::from(format_bytes(entry.size_bytes)),
            ])
        })
        .collect();
    drop(filtered);
    let materialized_count = windowed_rows.len();
    let (hdr_conf, hdr_kind, hdr_size) = (
        tr_pick(lang, "Conf", "Độ tin cậy"),
        tr_pick(lang, "Kind", "Loại"),
        tr_pick(lang, "Size", "Dung lượng"),
    );
    let table = Table::new(
        windowed_rows,
        [
            Constraint::Length(3),
            Constraint::Length(8),
            Constraint::Min(14),
            Constraint::Length(14),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new(vec![
            "",
            hdr_conf,
            tr(lang, "tools.col_app"),
            hdr_kind,
            hdr_size,
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        content_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.tools_orphans_table_state,
    );
}

pub(super) fn render_orphans_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "tools.orphaned_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    let filtered = state.filtered_orphaned_app_data();
    if let Some(entry) = filtered
        .get(clamp_index(state.orphan_selected, filtered.len()))
        .copied()
    {
        lines.push(Line::from(Span::styled(
            entry.app_guess.clone(),
            palette.title_style(),
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr_pick(lang, "Path", "Đường dẫn"),
            entry.path.display()
        )));
        lines.push(Line::from(format!(
            "{}: {} · {}: {}",
            tr_pick(lang, "Kind", "Loại"),
            format_remnant_kind_label(entry.kind, lang),
            tr_pick(lang, "Size", "Dung lượng"),
            format_bytes(entry.size_bytes)
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr_pick(lang, "Reason", "Lý do"),
            entry.reason
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "[Space] Toggle · [a] Select High · [Enter]/[c] Clean Selected",
                "[Space] Chọn · [a] Chọn độ tin cậy cao · [Enter]/[c] Dọn",
            ),
            Style::default().fg(palette.info),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "Select an orphaned folder or preference file to inspect.",
                "Chọn thư mục hoặc tệp mồ côi để xem chi tiết.",
            ),
            palette.muted_style(),
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_extensions(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_extensions_inspector(frame, area, state, true);
        } else {
            render_extensions_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);
    render_extensions_master(frame, cols[0], state);
    render_extensions_inspector(frame, cols[1], state, false);
}

pub(super) fn render_extensions_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let searching = state.search_active || !state.search_input.value().is_empty();
    let total_count = state.browser_extensions.len();
    let row_count = state.filtered_browser_extensions().len();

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
        .title(Line::from(vec![
            Span::styled(
                format!(" {} ({row_count}) ", tr(lang, "privacy.extensions")),
                palette.title_style(),
            ),
            Span::styled(
                format!(" [f] {} ", state.extension_filter.label(lang)),
                palette.pill_secondary_style(),
            ),
            Span::raw(" "),
        ]));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let content_area = if searching && inner.height >= 2 {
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
            lang,
            &palette,
        );
        chunks[1]
    } else {
        inner
    };

    if row_count == 0 {
        state.list_body_area = Rect::default();
        state.tools_extensions_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr_pick(
                lang,
                "No browser extensions found. Press [r] to scan browsers.",
                "Không tìm thấy tiện ích trình duyệt. Nhấn [r] để quét lại.",
            ))
            .style(palette.muted_style())
            .wrap(Wrap { trim: false }),
            content_area,
        );
        return;
    }

    state.list_body_area = Rect::new(
        content_area.x,
        content_area.y.saturating_add(1),
        content_area.width,
        content_area.height.saturating_sub(1),
    );
    let selected_idx = clamp_index(state.extension_selected, row_count);
    let (start, end) = compute_viewport_window(
        Some(selected_idx),
        state.tools_extensions_table_state.offset(),
        state.list_body_area.height as usize,
        row_count,
    );
    let filtered = state.filtered_browser_extensions();
    let windowed_rows: Vec<Row<'_>> = (start..end)
        .filter_map(|i| filtered.get(i))
        .map(|ext| {
            let state_lbl = match ext.enabled {
                Some(true) => tr(lang, "tools.on"),
                Some(false) => tr(lang, "tools.off"),
                None => "—",
            };
            let risk_cell = if ext.risk_flags.is_empty() {
                Span::styled("OK", Style::default().fg(palette.success))
            } else {
                Span::styled(
                    format!("{}!", ext.risk_flags.len()),
                    Style::default()
                        .fg(palette.danger)
                        .add_modifier(Modifier::BOLD),
                )
            };
            Row::new(vec![
                Cell::from(ext.browser.clone()),
                Cell::from(ext.name.clone()),
                Cell::from(ext.version.clone()),
                Cell::from(format_bytes(ext.size_bytes)),
                Cell::from(state_lbl),
                Cell::from(risk_cell),
            ])
        })
        .collect();
    drop(filtered);
    let materialized_count = windowed_rows.len();
    let (hdr_browser, hdr_name, hdr_size, hdr_risk) = (
        tr_pick(lang, "Browser", "Trình duyệt"),
        tr_pick(lang, "Extension", "Tiện ích"),
        tr_pick(lang, "Size", "Dung lượng"),
        tr_pick(lang, "Risk", "Rủi ro"),
    );
    let table = Table::new(
        windowed_rows,
        [
            Constraint::Length(10),
            Constraint::Min(14),
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(5),
            Constraint::Length(5),
        ],
    )
    .header(
        Row::new(vec![
            hdr_browser,
            hdr_name,
            tr(lang, "tools.col_version"),
            hdr_size,
            tr(lang, "tools.col_state"),
            hdr_risk,
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        content_area,
        table,
        materialized_count,
        start,
        Some(selected_idx),
        &mut state.tools_extensions_table_state,
    );
}

pub(super) fn render_extensions_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(lang, "privacy.extensions")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    let filtered = state.filtered_browser_extensions();
    if let Some(ext) = filtered
        .get(clamp_index(state.extension_selected, filtered.len()))
        .copied()
    {
        lines.push(Line::from(Span::styled(
            format!("[{}] {} v{}", ext.browser, ext.name, ext.version),
            palette.title_style(),
        )));
        lines.push(Line::from(format!(
            "ID: {} · Profile: {}",
            ext.id, ext.profile
        )));
        lines.push(Line::from(format!("Path: {}", ext.path.display())));
        if let Some(desc) = &ext.description {
            lines.push(Line::from(desc.clone()));
        }
        lines.push(Line::from(""));
        if !ext.risk_flags.is_empty() {
            lines.push(Line::from(Span::styled(
                tr(lang, "privacy.extension_high_risk"),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )));
            for flag in &ext.risk_flags {
                lines.push(Line::from(Span::styled(
                    format!("  • {flag}"),
                    Style::default().fg(palette.danger),
                )));
            }
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                &format!("Permissions ({}):", ext.permissions.len()),
                &format!("Quyền API ({}):", ext.permissions.len()),
            )
            .to_string(),
            palette.title_style(),
        )));
        for perm in ext.permissions.iter().take(12) {
            lines.push(Line::from(format!("  • {perm}")));
        }
        if !ext.host_permissions.is_empty() {
            lines.push(Line::from(Span::styled(
                tr_pick(
                    lang,
                    &format!("Host Origins ({}):", ext.host_permissions.len()),
                    &format!("Tên miền truy cập ({}):", ext.host_permissions.len()),
                )
                .to_string(),
                palette.title_style(),
            )));
            for host in ext.host_permissions.iter().take(10) {
                lines.push(Line::from(format!("  • {host}")));
            }
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "Select an extension to inspect its permissions and host origins.",
                "Chọn tiện ích để kiểm tra quyền và tên miền truy cập.",
            ),
            palette.muted_style(),
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_permissions(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let show_split = state.last_layout_tier.shows_inspector();
    if !show_split {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_permissions_inspector(frame, area, state, true);
        } else {
            render_permissions_master(frame, area, state);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
        .split(area);
    render_permissions_master(frame, cols[0], state);
    render_permissions_inspector(frame, cols[1], state, false);
}

pub(super) fn render_permissions_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let entries = &state.system_permissions.entries;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            tr_pick(
                lang,
                &format!(
                    " System Permissions ({}) · [r] Probe · [g] Grant ",
                    entries.len()
                ),
                &format!(
                    " Quyền hệ thống ({}) · [r] Kiểm tra · [g] Cấp quyền ",
                    entries.len()
                ),
            )
            .to_string(),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }
    if entries.is_empty() {
        state.list_body_area = Rect::default();
        state.tools_permissions_list_state.select(None);
        return;
    }

    state.list_body_area = inner;
    let total_entries = entries.len();
    let sel = clamp_index(state.permissions_selected, total_entries);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.tools_permissions_list_state.offset(),
        inner.height as usize,
        total_entries,
    );
    let items: Vec<ListItem<'_>> = (start..end)
        .filter_map(|i| entries.get(i))
        .map(|entry| {
            let status_style = match entry.status {
                PermissionStatus::Granted => Style::default()
                    .fg(palette.success)
                    .add_modifier(Modifier::BOLD),
                PermissionStatus::ActionRequired => Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
                PermissionStatus::PromptOnRequest => Style::default().fg(palette.warning),
                PermissionStatus::NotRequired => palette.muted_style(),
            };
            let req_style = match entry.requirement {
                PermissionRequirement::Required => Style::default().fg(palette.accent),
                PermissionRequirement::Recommended => Style::default().fg(palette.info),
                PermissionRequirement::Optional => palette.muted_style(),
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!("[{}] ", entry.status.label(lang)), status_style),
                Span::styled(format!("[{}] ", entry.requirement.label(lang)), req_style),
                Span::styled(entry.id.title(lang), Style::default().fg(palette.fg)),
            ]))
        })
        .collect();
    render_windowed_list(
        frame,
        inner,
        items,
        start,
        Some(sel),
        &mut state.tools_permissions_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

pub(super) fn render_permissions_inspector(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    compact_back_hint: bool,
) {
    let palette = state.palette();
    let lang = state.language;
    let border_style = if state.focus_pane == FocusPane::Inspector {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            tr_pick(lang, " Permission Inspector ", " Chi tiết quyền "),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    if compact_back_hint {
        lines.push(Line::from(Span::styled(
            tr(lang, "cleaner.back_list_hint"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    let entries = &state.system_permissions.entries;
    if let Some(entry) = entries.get(clamp_index(state.permissions_selected, entries.len())) {
        lines.push(Line::from(Span::styled(
            entry.id.title(lang),
            palette.title_style(),
        )));
        lines.push(Line::from(format!(
            "{} · {}",
            entry.status.label(lang),
            entry.requirement.label(lang)
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(entry.id.description(lang)));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            entry.detail.clone(),
            Style::default().fg(palette.info),
        )));
        if let Some(url) = &entry.settings_url {
            lines.push(Line::from(Span::styled(
                format!("URL: {url}"),
                palette.muted_style(),
            )));
        }
        if entry.id == crate::app::permissions::PermissionId::AdminElevation {
            lines.push(Line::from(""));
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(lang, "elevation.pref.label")),
                    palette.title_style(),
                ),
                Span::styled(
                    state.elevation_preference_label(state.config.elevation_preference),
                    Style::default().fg(palette.accent),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                state.elevation_platform_hint(),
                palette.muted_style(),
            )));
            if state.has_cached_session_elevation_password() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    format!("✓ {}", tr(lang, "elevation.badge.session_cached")),
                    Style::default()
                        .fg(palette.success)
                        .add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(Span::styled(
                    format!("[x / K] {}", tr(lang, "elevation.session.lock_btn")),
                    Style::default().fg(palette.warning),
                )));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_pick(
                lang,
                "[g] Grant / Open Settings · [r] Re-probe Status",
                "[g] Cấp quyền / Mở Cài đặt · [r] Kiểm tra lại",
            ),
            Style::default().fg(palette.success),
        )));
    }
    if let Some(note) = &state.system_permissions.last_action_note {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            note.clone(),
            Style::default().fg(palette.warning),
        )));
    }
    if matches!(state.profile.os, OsKind::MacOs { .. }) {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr(lang, "permissions.signing_title"),
            palette.title_style(),
        )));
        if let Some(sig) = &state.system_permissions.macos_signature {
            match &sig.kind {
                MacosSigningKindSummary::AppleDeveloperId { .. } => {
                    lines.push(Line::from(Span::styled(
                        tr(lang, "permissions.signing_stable_dev_id"),
                        Style::default().fg(palette.success),
                    )));
                }
                MacosSigningKindSummary::LocalCertificate { authority, .. } => {
                    lines.push(Line::from(Span::styled(
                        tr_fmt(
                            lang,
                            "permissions.signing_stable_local",
                            &[("authority", authority)],
                        ),
                        Style::default().fg(palette.success),
                    )));
                }
                MacosSigningKindSummary::AdHoc { .. } | MacosSigningKindSummary::Unsigned => {
                    lines.push(Line::from(Span::styled(
                        tr(lang, "permissions.signing_adhoc_warn"),
                        Style::default().fg(palette.warning),
                    )));
                    lines.push(Line::from(Span::styled(
                        format!("[b] {}", tr(lang, "permissions.signing_stabilize_btn")),
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD),
                    )));
                    lines.push(Line::from(Span::styled(
                        tr(lang, "permissions.stale_tcc_hint"),
                        palette.muted_style(),
                    )));
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                format!("[b] {}", tr(lang, "permissions.signing_stabilize_btn")),
                Style::default().fg(palette.accent),
            )));
        }
        if state.signing_stabilizing {
            lines.push(Line::from(Span::styled(
                tr(lang, "permissions.signing_stabilizing"),
                Style::default().fg(palette.info),
            )));
        } else if state.last_signing_report.is_some() {
            lines.push(Line::from(Span::styled(
                tr(lang, "permissions.signing_stabilized_ok"),
                Style::default().fg(palette.success),
            )));
        }
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn semver_diff_badge(
    current: &str,
    latest: &str,
    palette: &crate::theme::ThemePalette,
) -> Option<(&'static str, Color)> {
    let (c_maj, c_min, c_pat) = parse_semver_triple(current)?;
    let (l_maj, l_min, l_pat) = parse_semver_triple(latest)?;
    if l_maj > c_maj {
        Some(("Major", palette.warning))
    } else if l_maj == c_maj && l_min > c_min {
        Some(("Minor", palette.info))
    } else if l_maj == c_maj && l_min == c_min && l_pat > c_pat {
        Some(("Patch", palette.success))
    } else {
        None
    }
}
