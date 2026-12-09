use broomie_core::platform::OsKind;
use broomie_core::recovery::{
    DestinationCheck, DrivePermissionNotice, ScanMode, SnapshotProvider,
    supported_carving_format_count,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, ListItem, Paragraph, Wrap};

use crate::app::{AppState, FocusPane, RecoverySubView};
use crate::components::widgets::{
    checkbox_span_with, compute_viewport_window, format_bytes_for, glyphs,
    render_inline_search_bar, render_subview_strip, render_windowed_list, truncate_display,
};
use crate::i18n::{format_datetime_secs, tr, tr_fmt, tr_plural_args};
use crate::theme::ThemePalette;

/// Renders `[R] Recovery`: 4 sub-views (`Trash & Undo`, `Snapshots`, `Deep Scan`, `Sessions & Imaging`).
mod deep_scan;
mod vault_forensics;

pub use deep_scan::recoverability_badge;
use deep_scan::{render_deep_scan, render_sessions_imaging};
use vault_forensics::{
    append_snapper_lines, render_lost_partitions, render_quarantine, render_vault,
};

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

    let part_lbl = if area.width >= 130 {
        tr(state.language, "recovery.partitions.title")
    } else {
        tr(state.language, "tui.recovery.partitions")
    };
    let vault_lbl = if area.width >= 140 {
        tr(state.language, "vault.title")
    } else {
        tr(state.language, "tui.recovery.vault")
    };
    let (trash_lbl, snap_lbl, deep_lbl, img_lbl) = if area.width < 110 {
        (
            tr(state.language, "key.trash"),
            tr(state.language, "tui_m.rec_sub_snapshots"),
            tr(state.language, "tui.recovery.deep_scan"),
            tr(state.language, "tui.recovery.imaging"),
        )
    } else {
        (
            tr(state.language, "recovery.tab.trash_undo"),
            tr(state.language, "recovery.tab.snapshots"),
            tr(state.language, "recovery.tab.deep_scan"),
            tr(state.language, "recovery.tab.imaging"),
        )
    };
    let quarantine_lbl = tr(state.language, "quarantine.tab_label");
    let visible = RecoverySubView::visible_list(state.ui_mode());
    let sub_labels: Vec<&str> = visible
        .iter()
        .map(|s| match s {
            RecoverySubView::TrashUndo => trash_lbl,
            RecoverySubView::Snapshots => snap_lbl,
            RecoverySubView::DeepScan => deep_lbl,
            RecoverySubView::SessionsImaging => img_lbl,
            RecoverySubView::Partitions => part_lbl,
            RecoverySubView::Vault => vault_lbl,
            RecoverySubView::Quarantine => quarantine_lbl,
        })
        .collect();
    let active_idx = visible
        .iter()
        .position(|&s| s == state.recovery_subview)
        .unwrap_or(0);

    let right_badge = match state.recovery_subview {
        RecoverySubView::TrashUndo => {
            let total_items = state.recovery_trash_items.len();
            let total_bytes: u64 = state
                .recovery_trash_items
                .iter()
                .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
            let empty_lbl = tr(state.language, "cleaner.trash_pending_empty_cta");
            let sel_count = state.recovery_selected_trash_ids.len();
            let sel_prefix = if sel_count > 0 {
                tr_fmt(
                    state.language,
                    "tui_m.rec_sel_prefix",
                    &[("count", &sel_count.to_string())],
                )
            } else {
                String::new()
            };
            if state.backend_read_only {
                let ro_lbl = tr(state.language, "gui.sidebar.daemon_readonly");
                Some(Span::styled(
                    format!(
                        " {sel_prefix}{total_items} · {} · [E] {empty_lbl} ({ro_lbl}) ",
                        format_bytes_for(state.language, total_bytes)
                    ),
                    palette.pill_secondary_style(),
                ))
            } else if total_items == 0 && state.recovery_trash_permission_notices.is_empty() {
                Some(Span::styled(
                    format!(
                        " [E] {empty_lbl} (0 · {}) ",
                        format_bytes_for(state.language, 0)
                    ),
                    palette.pill_secondary_style(),
                ))
            } else {
                Some(Span::styled(
                    format!(
                        " {sel_prefix}{total_items} · {} · [E] {empty_lbl} ",
                        format_bytes_for(state.language, total_bytes)
                    ),
                    palette.pill_danger_style(),
                ))
            }
        }
        RecoverySubView::DeepScan => {
            let mode_lbl = match state.recovery_scan_mode {
                ScanMode::UnusedOnly => tr(state.language, "recovery.scan.mode_unused"),
                ScanMode::FullRaw => tr(state.language, "recovery.scan.mode_full"),
            };
            let fmt_count = supported_carving_format_count();
            let view_badge = tr(
                state.language,
                if state.recovery_view_tree_mode {
                    "tui.recovery.virtual_tree_badge"
                } else {
                    "tui.recovery.flat_list_badge"
                },
            );
            let dry_tag = if state.recovery_dry_run {
                " │ [N] DRY-RUN"
            } else {
                ""
            };
            Some(Span::styled(
                format!(
                    " {fmt_count} {} · {view_badge} · [m] {mode_lbl} · [f] {}{dry_tag} ",
                    tr(state.language, "recovery.carver.formats_badge"),
                    state.recovery_recoverability_filter.label(state.language),
                ),
                if state.recovery_dry_run {
                    palette.pill_warning_style()
                } else {
                    palette.pill_accent_style()
                },
            ))
        }
        RecoverySubView::Vault => {
            let cow_count = state
                .vault_entries
                .iter()
                .filter(|e| e.used_cow_clone)
                .count();
            Some(Span::styled(
                format!(
                    " {} ({} {}) · [p] Protect · [o] Dest ",
                    state.vault_entries.len(),
                    cow_count,
                    tr(state.language, "vault.cow_badge")
                ),
                palette.pill_success_style(),
            ))
        }
        RecoverySubView::Quarantine => Some(Span::styled(
            format!(
                " {} · {} ",
                state.quarantine_entries.len(),
                tr(state.language, "quarantine.aead_badge")
            ),
            palette.pill_warning_style(),
        )),
        _ => None,
    };

    let mut subview_areas = std::mem::take(&mut state.subview_bar_areas);
    let (ladder_area, power_hint_area, body_area) = if rows[1].height >= 5 {
        if !state.is_power_mode() && rows[1].height >= 8 {
            let split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(1),
                    Constraint::Length(1),
                    Constraint::Min(3),
                ])
                .split(rows[1]);
            (Some(split[0]), Some(split[1]), split[2])
        } else {
            let split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Min(3)])
                .split(rows[1]);
            (Some(split[0]), None, split[1])
        }
    } else {
        (None, None, rows[1])
    };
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

    if let Some(ladder_rect) = ladder_area {
        render_safety_ladder_strip(frame, ladder_rect, state, &palette);
    }
    if let Some(hint_rect) = power_hint_area {
        let hint_text = truncate_display(
            tr(state.language, "tui.recovery.unlock_power_hint"),
            hint_rect.width as usize,
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(hint_text, palette.muted_style())))
                .style(palette.surface_style()),
            hint_rect,
        );
    }

    match state.recovery_subview {
        RecoverySubView::TrashUndo => render_trash_undo(frame, body_area, state),
        RecoverySubView::Snapshots => render_snapshots(frame, body_area, state),
        RecoverySubView::DeepScan => render_deep_scan(frame, body_area, state),
        RecoverySubView::SessionsImaging => render_sessions_imaging(frame, body_area, state),
        RecoverySubView::Partitions => render_lost_partitions(frame, body_area, state),
        RecoverySubView::Vault => render_vault(frame, body_area, state),
        RecoverySubView::Quarantine => render_quarantine(frame, body_area, state),
    }
}

pub(super) fn render_safety_ladder_strip(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    palette: &ThemePalette,
) {
    if area.width < 12 || area.height == 0 {
        return;
    }
    let active_tier = match state.recovery_subview {
        RecoverySubView::TrashUndo => 0usize,
        RecoverySubView::Vault | RecoverySubView::Quarantine => 1usize,
        RecoverySubView::Snapshots => 2usize,
        RecoverySubView::DeepScan
        | RecoverySubView::SessionsImaging
        | RecoverySubView::Partitions => 3usize,
    };
    let narrow = area.width < 76;
    let prefix = if narrow {
        tr(state.language, "tui.recovery.ladder")
    } else {
        tr(state.language, "tui.recovery.safety")
    };
    let tiers: [&str; 4] = if narrow {
        [
            tr(state.language, "tui.recovery.1_trash"),
            tr(state.language, "tui.recovery.2_vault"),
            tr(state.language, "tui.recovery.3_snap"),
            tr(state.language, "tui.recovery.4_scan"),
        ]
    } else {
        [
            tr(state.language, "tui_m.rec_ladder_1_trash"),
            tr(state.language, "tui_m.rec_ladder_2_vault"),
            tr(state.language, "tui.recovery.3_snapshots"),
            tr(state.language, "tui.recovery.4_deep_scan"),
        ]
    };
    let mut spans = vec![Span::styled(prefix, palette.muted_style())];
    for (idx, lbl) in tiers.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(" -> ", palette.subtle_border_style()));
        }
        let style = if idx == active_tier {
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD)
        } else if idx < active_tier {
            Style::default().fg(palette.success)
        } else {
            palette.muted_style()
        };
        spans.push(Span::styled(*lbl, style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

pub(super) fn active_drive_permission_notice(state: &AppState) -> Option<&DrivePermissionNotice> {
    let insp = state.recovery_inspection.as_ref()?;
    let notice = insp.permission_notice.as_ref()?;
    if let Some(drv) = state.recovery_drives.get(
        state
            .recovery_drive_selected
            .min(state.recovery_drives.len().saturating_sub(1)),
    ) && insp.drive.device_path != drv.device_path
        && notice.path != drv.device_path
    {
        return None;
    }
    Some(notice)
}

pub(super) fn append_drive_permission_notice_lines(
    lines: &mut Vec<Line<'static>>,
    notice: &DrivePermissionNotice,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    let is_macos = matches!(state.profile.os, OsKind::MacOs { .. });
    let title = tr(lang, "tui.recovery.raw_drive_permission_required");
    let detail = if is_macos {
        tr(lang, "recovery.drive.permission_macos_detail")
    } else {
        tr(lang, "recovery.drive.permission_generic_detail")
    };
    lines.push(Line::from(vec![
        Span::styled(format!(" {title} "), palette.pill_warning_style()),
        Span::raw(" "),
        Span::styled(
            notice.path.display().to_string(),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    lines.push(Line::from(Span::styled(
        detail.to_string(),
        Style::default().fg(palette.warning),
    )));
    if !notice.hint.trim().is_empty() && is_macos {
        lines.push(Line::from(Span::styled(
            notice.hint.clone(),
            palette.muted_style(),
        )));
    }
    if let Some(reason) = &notice.access_denied_reason {
        lines.push(Line::from(Span::styled(
            format!(
                "{}: {reason}",
                tr(lang, "recovery.drive.permission_reason_prefix")
            ),
            palette.muted_style(),
        )));
    }
    lines.push(Line::from(""));
}

pub(super) fn append_safe_dest_guard_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    match &state.recovery_dest_check {
        Some((_, dst, DestinationCheck::SameDrive { reason })) => {
            lines.push(Line::from(Span::styled(
                format!(
                    "{}: {} ({reason})",
                    tr(state.language, "recovery.warn.same_drive_blocked"),
                    dst.display()
                ),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        Some((_, dst, DestinationCheck::Separate)) => {
            let safe_lbl = tr(state.language, "tui.recovery.safe_destination_guard");
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{safe_lbl}: "),
                    Style::default().fg(palette.success),
                ),
                Span::styled(dst.display().to_string(), palette.muted_style()),
            ]));
        }
        Some((_, dst, DestinationCheck::Unknown { reason })) => {
            let warn_lbl = tr(state.language, "tui.recovery.destination_check_unverified");
            lines.push(Line::from(Span::styled(
                format!("{warn_lbl}: {} ({reason})", dst.display()),
                Style::default().fg(palette.warning),
            )));
        }
        None => {}
    }
}

pub(super) fn split_master_detail(area: Rect, state: &AppState) -> (bool, bool) {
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

pub(super) fn render_trash_undo(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = split_master_detail(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_trash_inspector(frame, area, state);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_trash_master(frame, cols[0], state);
        render_trash_inspector(frame, cols[1], state);
    } else {
        render_trash_master(frame, area, state);
    }
}

pub(super) fn render_trash_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let searching = state.search_active || !state.search_input.value().is_empty();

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
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "recovery.trash.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let undo_h: u16 = if inner.height >= 10 { 4 } else { 2 };
    let search_h: u16 = u16::from(searching && inner.height >= undo_h + 3);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(undo_h),
            Constraint::Length(search_h),
            Constraint::Min(1),
        ])
        .split(inner);

    // Top section: 1-Click Undo clean sessions & Empty Trash control
    let total_trash_items = state.recovery_trash_items.len();
    let total_trash_bytes: u64 = state
        .recovery_trash_items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let can_empty_trash = !state.backend_read_only
        && (!state.recovery_trash_items.is_empty()
            || !state.recovery_trash_permission_notices.is_empty()
            || !state.recovery_trash_scanned);
    let empty_pill = if state.backend_read_only {
        format!(
            "[E] {} ({})",
            tr(state.language, "cleaner.trash_pending_empty_cta"),
            tr(state.language, "gui.sidebar.daemon_readonly"),
        )
    } else if total_trash_items > 0 {
        format!(
            "[E] {} ({total_trash_items} · {})",
            tr(state.language, "cleaner.trash_pending_empty_cta"),
            format_bytes_for(state.language, total_trash_bytes)
        )
    } else {
        tr_fmt(
            state.language,
            "tui_m.rec_empty_trash_btn_empty",
            &[(
                "empty",
                tr(state.language, "cleaner.trash_pending_empty_cta"),
            )],
        )
    };
    let empty_pill_style = if can_empty_trash && total_trash_items > 0 {
        palette.pill_danger_style()
    } else {
        palette.pill_secondary_style()
    };

    let mut undo_lines = Vec::new();
    undo_lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", tr(state.language, "recovery.undo.sessions_title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("[u] {}", tr(state.language, "recovery.undo.one_click")),
            palette.pill_accent_style(),
        ),
        Span::raw(" "),
        Span::styled(empty_pill, empty_pill_style),
    ]));
    if state.recovery_undo_sessions.is_empty() {
        undo_lines.push(Line::from(Span::styled(
            tr(state.language, "recovery.undo.empty"),
            palette.muted_style(),
        )));
    } else {
        for sess in state.recovery_undo_sessions.iter().take(2) {
            undo_lines.push(Line::from(vec![
                Span::styled(format!("{} ", g.arrow), Style::default().fg(palette.accent)),
                Span::raw(format!(
                    "{} · {} ({})",
                    sess.session_id,
                    tr_plural_args(
                        state.language,
                        "tui_p.count_items",
                        sess.matched_items.len(),
                        &[]
                    ),
                    format_bytes_for(state.language, sess.total_bytes)
                )),
            ]));
        }
    }
    frame.render_widget(
        Paragraph::new(undo_lines).wrap(Wrap { trim: false }),
        chunks[0],
    );

    if search_h > 0 {
        let matched = state.filtered_recovery_trash_items().len();
        render_inline_search_bar(
            frame,
            chunks[1],
            state.search_input.value(),
            state.search_active,
            matched,
            state.recovery_trash_items.len(),
            state.icon_set,
            state.language,
            &palette,
        );
    }

    let trash_items = state.filtered_recovery_trash_items();
    if trash_items.is_empty() {
        state.list_body_area = Rect::default();
        state.recovery_list_state.select(None);
        let empty_msg = if let Some(notice) = state.recovery_trash_permission_notices.first() {
            format!("{}: {}", notice.path.display(), notice.hint)
        } else {
            tr(state.language, "recovery.trash.empty").to_string()
        };
        let empty_style = if state.recovery_trash_permission_notices.is_empty() {
            palette.muted_style()
        } else {
            Style::default().fg(palette.warning)
        };
        frame.render_widget(
            Paragraph::new(empty_msg)
                .style(empty_style)
                .wrap(Wrap { trim: false }),
            chunks[2],
        );
        return;
    }

    let len = trash_items.len();
    let selected = state.recovery_trash_selected.min(len.saturating_sub(1));
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.recovery_list_state.offset(),
        chunks[2].height as usize,
        len,
    );
    let items: Vec<ListItem<'_>> = trash_items[start..end]
        .iter()
        .map(|item| {
            let checked = state.recovery_selected_trash_ids.contains(&item.id);
            let orig = item
                .original_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string());
            let line = Line::from(vec![
                checkbox_span_with(checked, false, state.icon_set, &palette),
                Span::raw(" "),
                Span::styled(
                    item.name.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw("  "),
                Span::styled(
                    format_bytes_for(state.language, item.size_bytes),
                    Style::default().fg(palette.info),
                ),
                Span::raw("  "),
                Span::styled(orig, palette.muted_style()),
            ]);
            ListItem::new(line)
        })
        .collect();
    drop(trash_items);
    state.recovery_trash_selected = selected;
    state.list_body_area = chunks[2];
    render_windowed_list(
        frame,
        chunks[2],
        items,
        start,
        Some(selected),
        &mut state.recovery_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

pub(super) fn render_trash_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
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
            format!(" {} ", tr(state.language, "recovery.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    let filtered = state.filtered_recovery_trash_items();
    if let Some(item) = filtered.get(
        state
            .recovery_trash_selected
            .min(filtered.len().saturating_sub(1)),
    ) {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "recovery.trash.col.name")),
                palette.muted_style(),
            ),
            Span::styled(
                item.name.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "recovery.trash.col.size")),
                palette.muted_style(),
            ),
            Span::raw(format_bytes_for(state.language, item.size_bytes)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "{}: ",
                    tr(state.language, "recovery.trash.col.original_path")
                ),
                palette.muted_style(),
            ),
            Span::raw(
                item.original_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "—".to_string()),
            ),
        ]));
        let trash_lbl = tr(state.language, "tui.recovery.trash");
        lines.push(Line::from(vec![
            Span::styled(trash_lbl, palette.muted_style()),
            Span::raw(item.trash_path.display().to_string()),
        ]));
        if let Some(dt) = item.deleted_at {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{}: ", tr(state.language, "recovery.trash.col.deleted_at")),
                    palette.muted_style(),
                ),
                Span::raw(format_datetime_secs(state.language, dt)),
            ]));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "recovery.trash.empty"),
            palette.muted_style(),
        )));
    }

    if let Some(empty_res) = &state.recovery_last_empty_trash {
        lines.push(Line::from(""));
        let hdr = tr(state.language, "tui.recovery.last_empty_trash");
        lines.push(Line::from(Span::styled(
            tr_fmt(
                state.language,
                "tui.recovery.empty_trash_summary",
                &[
                    ("hdr", hdr),
                    ("removed", &empty_res.items_removed.to_string()),
                    (
                        "freed",
                        &format_bytes_for(state.language, empty_res.bytes_freed),
                    ),
                    ("failed", &empty_res.failed_count.to_string()),
                ],
            ),
            Style::default().fg(if empty_res.failed_count > 0 {
                palette.warning
            } else {
                palette.success
            }),
        )));
    }

    if let Some(summary) = &state.recovery_last_export {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_fmt(
                state.language,
                "tui.recovery.last_export_result",
                &[
                    ("ok", &summary.succeeded.to_string()),
                    ("skipped", &summary.skipped.to_string()),
                    ("failed", &summary.failed.to_string()),
                    (
                        "bytes",
                        &format_bytes_for(state.language, summary.bytes_written),
                    ),
                ],
            ),
            Style::default().fg(palette.success),
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_snapshots(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = split_master_detail(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_snapshot_inspector(frame, area, state);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_snapshot_master(frame, cols[0], state);
        render_snapshot_inspector(frame, cols[1], state);
    } else {
        render_snapshot_master(frame, area, state);
    }
}

pub(super) fn format_snapshot_provider(provider: SnapshotProvider) -> &'static str {
    match provider {
        SnapshotProvider::Snapper => "Snapper",
        SnapshotProvider::Timeshift => "Timeshift",
        SnapshotProvider::Zfs => "ZFS",
        SnapshotProvider::ApfsTimeMachine => "APFS Time Machine",
        SnapshotProvider::WindowsVss => "Windows VSS",
    }
}

pub(super) fn render_snapshot_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let border_style = if state.focus_pane == FocusPane::Master {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };

    let title = if let Some(snap_id) = &state.recovery_snapshot_browsing {
        let rel = if state.recovery_snapshot_rel_path.as_os_str().is_empty() {
            "/".to_string()
        } else {
            state.recovery_snapshot_rel_path.display().to_string()
        };
        format!(
            " {} — {snap_id}:{rel} ",
            tr(state.language, "recovery.snapshots.title")
        )
    } else {
        format!(" {} ", tr(state.language, "recovery.snapshots.title"))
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

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    let backup_hint = state.backup_health.as_ref().map_or_else(
        || format!(" · [F] {}", tr(state.language, "tui_m.backup.readiness")),
        |b| {
            let sc = tr_fmt(
                state.language,
                "tui_m.backup.score",
                &[("score", &b.readiness_score.to_string())],
            );
            let warn_tag = if b.pre_clean_warning.is_some() {
                format!(" · {}", tr(state.language, "tui_m.backup.warn_prefix"))
            } else {
                String::new()
            };
            format!(" · {sc}{warn_tag}")
        },
    );
    let chain_tag = match &state.audit_chain_verification {
        Some(rep) if rep.valid => tr_fmt(
            state.language,
            "tui_m.audit.chain_valid",
            &[("count", &rep.verified_entries.to_string())],
        ),
        Some(rep) => tr_fmt(
            state.language,
            "tui_m.audit.chain_broken",
            &[(
                "id",
                &rep.first_broken_id
                    .map_or_else(|| "?".to_string(), |v| v.to_string()),
            )],
        ),
        None => tr(state.language, "tui_m.audit.verify_chain").to_string(),
    };
    let pm_lbl = match state.config.pre_mutation_policy.mode {
        broomie_core::PreMutationMode::SmartDefault => tr(state.language, "tui_m.pm.mode_smart"),
        broomie_core::PreMutationMode::ForceSnapshot => tr(state.language, "tui_m.pm.mode_force"),
        broomie_core::PreMutationMode::NoSnapshot => tr(state.language, "tui_m.pm.mode_none"),
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(
                "{} · [V] {chain_tag} · [E] {} · [g] {pm_lbl}{backup_hint}",
                tr(state.language, "recovery.snapshots.read_only_note"),
                tr(state.language, "tui_m.pm.rollback_btn"),
            ),
            Style::default().fg(palette.info),
        ))),
        chunks[0],
    );

    if state.recovery_snapshot_browsing.is_some() {
        let has_parent = !state.recovery_snapshot_rel_path.as_os_str().is_empty();
        let parent_offset = usize::from(has_parent);
        let total_len = state.recovery_snapshot_entries.len() + parent_offset;
        if total_len == 0 {
            state.list_body_area = Rect::default();
            state.recovery_list_state.select(None);
            frame.render_widget(
                Paragraph::new(tr(state.language, "recovery.snapshots.empty"))
                    .style(palette.muted_style()),
                chunks[1],
            );
            return;
        }
        let selected = state
            .recovery_snapshot_entry_selected
            .min(total_len.saturating_sub(1));
        state.recovery_snapshot_entry_selected = selected;
        let (start, end) = compute_viewport_window(
            Some(selected),
            state.recovery_list_state.offset(),
            chunks[1].height as usize,
            total_len,
        );
        let mut items: Vec<ListItem<'_>> = Vec::with_capacity(end.saturating_sub(start));
        if has_parent && start == 0 && end > 0 {
            items.push(ListItem::new(Line::from(vec![
                Span::raw("    "),
                Span::styled(
                    format!("{} ..", g.folder),
                    Style::default().fg(palette.accent),
                ),
            ])));
        }
        let entry_start = start.saturating_sub(parent_offset);
        let entry_end = end.saturating_sub(parent_offset);
        for entry in &state.recovery_snapshot_entries[entry_start..entry_end] {
            let checked = state
                .recovery_selected_snapshot_paths
                .contains(&entry.rel_path);
            let icon = if entry.is_dir { g.folder } else { g.file };
            let size_txt = if entry.is_dir {
                "DIR".to_string()
            } else {
                format_bytes_for(state.language, entry.size_bytes)
            };
            items.push(ListItem::new(Line::from(vec![
                checkbox_span_with(checked, false, state.icon_set, &palette),
                Span::raw(" "),
                Span::styled(
                    format!("{icon} {}", entry.name),
                    if entry.is_dir {
                        Style::default()
                            .fg(palette.accent)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    },
                ),
                Span::raw("  "),
                Span::styled(size_txt, palette.muted_style()),
            ])));
        }
        state.list_body_area = chunks[1];
        render_windowed_list(
            frame,
            chunks[1],
            items,
            start,
            Some(selected),
            &mut state.recovery_list_state,
            palette.highlight_style(),
            "▶ ",
        );
        return;
    }

    if state.recovery_snapshots.is_empty() {
        state.list_body_area = Rect::default();
        state.recovery_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "recovery.snapshots.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            chunks[1],
        );
        return;
    }

    let snap_len = state.recovery_snapshots.len();
    let selected = state
        .recovery_snapshot_selected
        .min(snap_len.saturating_sub(1));
    state.recovery_snapshot_selected = selected;
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.recovery_list_state.offset(),
        chunks[1].height as usize,
        snap_len,
    );
    let items: Vec<ListItem<'_>> = state.recovery_snapshots[start..end]
        .iter()
        .map(|snap| {
            let provider = format_snapshot_provider(snap.provider);
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("[{provider}] "),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!("{} ({})", snap.name, snap.volume)),
            ]))
        })
        .collect();
    state.list_body_area = chunks[1];
    render_windowed_list(
        frame,
        chunks[1],
        items,
        start,
        Some(selected),
        &mut state.recovery_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

pub(super) fn render_snapshot_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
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
            format!(" {} ", tr(state.language, "recovery.snapshots.browse")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let (lbl_restore_dest, lbl_provider, lbl_root, lbl_note) = (
        tr(state.language, "tui.recovery.restore_dest"),
        tr(state.language, "tui.recovery.provider"),
        tr(state.language, "tui.recovery.root"),
        tr(state.language, "tui.recovery.note"),
    );
    let mut lines = vec![Line::from(vec![
        Span::styled(lbl_restore_dest, palette.muted_style()),
        Span::raw(state.recovery_restore_dest.display().to_string()),
    ])];

    if let Some(snap) = state.recovery_snapshots.get(
        state
            .recovery_snapshot_selected
            .min(state.recovery_snapshots.len().saturating_sub(1)),
    ) {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("ID: ", palette.muted_style()),
            Span::raw(snap.id.clone()),
        ]));
        lines.push(Line::from(vec![
            Span::styled(lbl_provider, palette.muted_style()),
            Span::raw(format_snapshot_provider(snap.provider)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(lbl_root, palette.muted_style()),
            Span::raw(snap.root_path.display().to_string()),
        ]));
        if let Some(desc) = &snap.description {
            lines.push(Line::from(vec![
                Span::styled(lbl_note, palette.muted_style()),
                Span::raw(desc.clone()),
            ]));
        }
    }

    if state.is_power_mode() {
        append_snapper_lines(&mut lines, state, &palette);
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}
