use broomie_core::Language;
use broomie_core::platform::OsKind;
use broomie_core::recovery::{
    ConflictPolicy, DdrescuePhase, DestinationCheck, DrivePermissionNotice, EncryptedContainerKind,
    EncryptionStatus, HeatmapBin, LostPartitionStatus, MdatStrategy, MediaCategory,
    PartitionConfidence, PartitionDiscoverySource, PartitionScheme, PreviewKind, Recoverability,
    ScanCategories, ScanMode, SnapshotProvider, ValidationLevel, supported_carving_format_count,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, ListItem, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane, RecoverySubView};
use crate::components::widgets::{
    LayoutTier, checkbox_span_with, compute_viewport_window, format_bytes, glyphs,
    render_inline_search_bar, render_scrollable_paragraph, render_subview_strip,
    render_windowed_list, render_windowed_table, truncate_display, wrapped_line_count,
};
use crate::i18n::{tr, tr_fmt, tr_pick};
use crate::theme::ThemePalette;

/// Renders `[R] Recovery`: 4 sub-views (`Trash & Undo`, `Snapshots`, `Deep Scan`, `Sessions & Imaging`).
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
        tr_pick(state.language, "Partitions", "Phân vùng")
    };
    let vault_lbl = if area.width >= 140 {
        tr(state.language, "vault.title")
    } else {
        tr_pick(state.language, "Vault", "Kho CoW")
    };
    let (trash_lbl, snap_lbl, deep_lbl, img_lbl) = if area.width < 110 {
        (
            tr_pick(state.language, "Trash", "Thùng rác"),
            tr_pick(state.language, "Snapshots", "Bản chụp"),
            tr_pick(state.language, "Deep Scan", "Quét sâu"),
            tr_pick(state.language, "Imaging", "Ảnh đĩa"),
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
            let empty_lbl = tr_pick(state.language, "Empty Trash", "Dọn Thùng rác");
            let sel_count = state.recovery_selected_trash_ids.len();
            let sel_prefix = if sel_count > 0 {
                format!("{sel_count} sel · ")
            } else {
                String::new()
            };
            if state.backend_read_only {
                let ro_lbl = tr_pick(state.language, "Read-Only", "Chỉ đọc");
                Some(Span::styled(
                    format!(
                        " {sel_prefix}{total_items} · {} · [E] {empty_lbl} ({ro_lbl}) ",
                        format_bytes(total_bytes)
                    ),
                    palette.pill_secondary_style(),
                ))
            } else if total_items == 0 && state.recovery_trash_permission_notices.is_empty() {
                Some(Span::styled(
                    format!(" [E] {empty_lbl} (0 · 0 B) "),
                    palette.pill_secondary_style(),
                ))
            } else {
                Some(Span::styled(
                    format!(
                        " {sel_prefix}{total_items} · {} · [E] {empty_lbl} ",
                        format_bytes(total_bytes)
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

fn render_safety_ladder_strip(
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
        tr_pick(state.language, "Ladder: ", "Bậc: ")
    } else {
        tr_pick(state.language, " Safety: ", " An toàn: ")
    };
    let tiers: [&str; 4] = if narrow {
        [
            tr_pick(state.language, "1 Trash", "1 Rác"),
            tr_pick(state.language, "2 Vault", "2 Kho"),
            tr_pick(state.language, "3 Snap", "3 Ảnh"),
            tr_pick(state.language, "4 Scan", "4 Quét"),
        ]
    } else {
        [
            tr_pick(state.language, "1 Trash", "1 Thùng rác"),
            tr_pick(state.language, "2 Vault", "2 Kho bảo vệ"),
            tr_pick(state.language, "3 Snapshots", "3 Ảnh chụp"),
            tr_pick(state.language, "4 Deep Scan", "4 Quét sâu"),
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

fn active_drive_permission_notice(state: &AppState) -> Option<&DrivePermissionNotice> {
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

fn append_drive_permission_notice_lines(
    lines: &mut Vec<Line<'static>>,
    notice: &DrivePermissionNotice,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    let is_macos = matches!(state.profile.os, OsKind::MacOs { .. });
    let title = tr_pick(
        lang,
        "Raw Drive Permission Required",
        "Cần quyền truy cập ổ đĩa thô",
    );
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

fn append_safe_dest_guard_lines(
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
            let safe_lbl = tr_pick(
                state.language,
                "Safe Destination Guard ✓",
                "Đích an toàn (khác ổ nguồn) ✓",
            );
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{safe_lbl}: "),
                    Style::default().fg(palette.success),
                ),
                Span::styled(dst.display().to_string(), palette.muted_style()),
            ]));
        }
        Some((_, dst, DestinationCheck::Unknown { reason })) => {
            let warn_lbl = tr_pick(
                state.language,
                "Destination check unverified",
                "Chưa xác minh ổ đích",
            );
            lines.push(Line::from(Span::styled(
                format!("{warn_lbl}: {} ({reason})", dst.display()),
                Style::default().fg(palette.warning),
            )));
        }
        None => {}
    }
}

fn split_master_detail(area: Rect, state: &AppState) -> (bool, bool) {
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

fn render_trash_undo(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

fn render_trash_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
        tr_pick(
            state.language,
            "[E] Empty Trash (Read-Only)",
            "[E] Dọn Thùng rác (Chỉ đọc)",
        )
        .to_string()
    } else if total_trash_items > 0 {
        format!(
            "[E] {} ({total_trash_items} · {})",
            tr_pick(state.language, "Empty Trash", "Dọn Thùng rác"),
            format_bytes(total_trash_bytes)
        )
    } else {
        tr_pick(
            state.language,
            "[E] Empty Trash (Empty)",
            "[E] Dọn Thùng rác (Trống)",
        )
        .to_string()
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
                    "{} · {} item(s) ({})",
                    sess.session_id,
                    sess.matched_items.len(),
                    format_bytes(sess.total_bytes)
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
                    format_bytes(item.size_bytes),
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

fn render_trash_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
            Span::raw(format_bytes(item.size_bytes)),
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
        let trash_lbl = tr_pick(state.language, "Trash: ", "Thùng rác: ");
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
                Span::raw(dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()),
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
        let hdr = tr_pick(
            state.language,
            "Last Empty Trash",
            "Lần dọn Thùng rác gần nhất",
        );
        lines.push(Line::from(Span::styled(
            tr_fmt(
                state.language,
                "tui.recovery.empty_trash_summary",
                &[
                    ("hdr", hdr),
                    ("removed", &empty_res.items_removed.to_string()),
                    ("freed", &format_bytes(empty_res.bytes_freed)),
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
                    ("bytes", &format_bytes(summary.bytes_written)),
                ],
            ),
            Style::default().fg(palette.success),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}

fn render_snapshots(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

fn format_snapshot_provider(provider: SnapshotProvider) -> &'static str {
    match provider {
        SnapshotProvider::Snapper => "Snapper",
        SnapshotProvider::Timeshift => "Timeshift",
        SnapshotProvider::Zfs => "ZFS",
        SnapshotProvider::ApfsTimeMachine => "APFS Time Machine",
        SnapshotProvider::WindowsVss => "Windows VSS",
    }
}

fn render_snapshot_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(state.language, "recovery.snapshots.read_only_note"),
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
                format_bytes(entry.size_bytes)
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

fn render_snapshot_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
        tr_pick(state.language, "Restore Dest: ", "Đích khôi phục: "),
        tr_pick(state.language, "Provider: ", "Nhà cung cấp: "),
        tr_pick(state.language, "Root: ", "Thư mục gốc: "),
        tr_pick(state.language, "Note: ", "Ghi chú: "),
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

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}

fn render_deep_scan(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = split_master_detail(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_deep_scan_inspector(frame, area, state);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
            .split(area);
        render_deep_scan_master(frame, cols[0], state);
        render_deep_scan_inspector(frame, cols[1], state);
    } else {
        render_deep_scan_master(frame, area, state);
    }
}

fn format_encryption_label(status: EncryptionStatus, lang: broomie_core::Language) -> &'static str {
    match status {
        EncryptionStatus::Unencrypted => tr_pick(lang, "Unencrypted", "Không mã hóa"),
        EncryptionStatus::Luks { .. } => tr_pick(lang, "LUKS Locked", "LUKS đang khóa"),
        EncryptionStatus::BitLocker => tr_pick(lang, "BitLocker Locked", "BitLocker đang khóa"),
        EncryptionStatus::FileVault => tr_pick(lang, "FileVault Locked", "FileVault đang khóa"),
        EncryptionStatus::DmCrypt => tr_pick(lang, "Unlocked dm-crypt", "dm-crypt đã mở khóa"),
        EncryptionStatus::Unknown => tr_pick(lang, "Unknown", "Không rõ"),
    }
}

fn format_scheme_label(scheme: PartitionScheme, lang: broomie_core::Language) -> &'static str {
    match scheme {
        PartitionScheme::Gpt => "GPT",
        PartitionScheme::Mbr => "MBR",
        PartitionScheme::Superfloppy => tr_pick(lang, "Raw Volume", "Ổ đĩa thô"),
        PartitionScheme::Unknown => tr_pick(lang, "Unknown", "Không rõ"),
    }
}

/// Returns a clean label and badge color for [`Recoverability`].
pub fn recoverability_badge(
    rec: Recoverability,
    lang: Language,
    palette: &ThemePalette,
) -> (String, Color) {
    match rec {
        Recoverability::High => (tr(lang, "recovery.score.high").to_string(), palette.success),
        Recoverability::Partial { intact_pct } => (
            format!("{} ({intact_pct}%)", tr(lang, "recovery.score.partial")),
            palette.warning,
        ),
        Recoverability::Overwritten => (
            tr(lang, "recovery.score.overwritten").to_string(),
            palette.danger,
        ),
        Recoverability::TrimSuspected => (
            tr(lang, "recovery.score.trim_suspected").to_string(),
            palette.accent_secondary,
        ),
        Recoverability::Unverified => (
            tr(lang, "recovery.score.unverified").to_string(),
            palette.fg_muted,
        ),
    }
}

fn render_deep_scan_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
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
            format!(" {} ", tr(state.language, "recovery.tab.deep_scan")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let drives_h: u16 = if inner.height >= 12 { 5 } else { 2 };
    let search_h: u16 = u16::from(searching && inner.height >= drives_h + 3);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(drives_h),
            Constraint::Length(search_h),
            Constraint::Min(1),
        ])
        .split(inner);

    // Source / Drive list with SSD TRIM / Locked Encryption / System Volume warnings
    let mut drive_lines = Vec::new();
    let cat_lbl = if state.recovery_categories == ScanCategories::all() {
        tr_pick(state.language, "All Types", "Mọi loại")
    } else if state.recovery_categories.contains(MediaCategory::Image) {
        "Images"
    } else if state.recovery_categories.contains(MediaCategory::Video) {
        "Videos"
    } else if state.recovery_categories.contains(MediaCategory::Audio) {
        "Audio"
    } else if state.recovery_categories.contains(MediaCategory::Document) {
        "Docs"
    } else {
        "Archives"
    };
    let policy_lbl = match state.recovery_conflict_policy {
        ConflictPolicy::Rename => tr_pick(state.language, "Rename", "Đổi tên"),
        ConflictPolicy::Skip => tr_pick(state.language, "Skip", "Bỏ qua"),
    };
    let mut header_spans = vec![
        Span::styled(
            format!("{}: ", tr(state.language, "recovery.scan.source_label")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("[s] {}", tr(state.language, "recovery.scan.start")),
            palette.pill_accent_style(),
        ),
        Span::raw(" "),
        Span::styled(
            format!(
                " {} {} · {} · [g] {cat_lbl} · [C] {policy_lbl} · [o] Src ",
                supported_carving_format_count(),
                tr(state.language, "recovery.carver.formats_badge"),
                tr(
                    state.language,
                    if state.recovery_view_tree_mode {
                        "tui.recovery.virtual_tree_badge"
                    } else {
                        "tui.recovery.flat_list_badge"
                    }
                ),
            ),
            palette.pill_secondary_style(),
        ),
    ];
    if let Some(src) = &state.recovery_scan_source_path {
        header_spans.push(Span::raw(" "));
        header_spans.push(Span::styled(
            format!("({})", src.display()),
            palette.muted_style(),
        ));
    }
    if state.recovery_allow_failing_drive {
        header_spans.push(Span::raw(" "));
        header_spans.push(Span::styled(
            format!(" [F] {} ", tr(state.language, "smart.failing")),
            palette.pill_danger_style(),
        ));
    }
    drive_lines.push(Line::from(header_spans));
    let header_rows = wrapped_line_count(&drive_lines, chunks[0].width).max(1);
    let visible_drive_rows = (chunks[0].height as usize)
        .saturating_sub(header_rows)
        .clamp(1, 4);
    if state.recovery_drives.is_empty() {
        drive_lines.push(Line::from(Span::styled("—", palette.muted_style())));
    } else {
        let selected_drv = state
            .recovery_drive_selected
            .min(state.recovery_drives.len().saturating_sub(1));
        let (drv_start, drv_end) = compute_viewport_window(
            Some(selected_drv),
            0,
            visible_drive_rows,
            state.recovery_drives.len(),
        );
        for (rel, drv) in state.recovery_drives[drv_start..drv_end].iter().enumerate() {
            let idx = drv_start + rel;
            let active = idx == selected_drv;
            let mut warn_tags = Vec::new();
            if drv.is_ssd == Some(true) {
                warn_tags.push("[SSD TRIM]");
            }
            if matches!(
                drv.encryption,
                EncryptionStatus::Luks { .. }
                    | EncryptionStatus::BitLocker
                    | EncryptionStatus::FileVault
            ) {
                warn_tags.push("[LOCKED]");
            }
            if drv.is_system_volume {
                warn_tags.push("[SYSTEM]");
            }
            let prefix = if active { "▶ " } else { "  " };
            let tag_str = warn_tags.join(" ");
            drive_lines.push(Line::from(vec![
                Span::styled(
                    format!("{prefix}{} ({})", drv.name, format_bytes(drv.total_bytes)),
                    if active {
                        palette.highlight_style()
                    } else {
                        Style::default()
                    },
                ),
                Span::raw(" "),
                Span::styled(tag_str, Style::default().fg(palette.warning)),
            ]));
        }
    }
    frame.render_widget(
        Paragraph::new(drive_lines).wrap(Wrap { trim: false }),
        chunks[0],
    );

    if search_h > 0 {
        let matched = state.filtered_recovery_candidates().len();
        render_inline_search_bar(
            frame,
            chunks[1],
            state.search_input.value(),
            state.search_active,
            matched,
            state.recovery_candidates.len(),
            state.icon_set,
            state.language,
            &palette,
        );
    }

    if state.recovery_view_tree_mode && !state.recovery_virtual_tree.is_empty() {
        let tree_rows = state.recovery_virtual_tree_rows();
        if !tree_rows.is_empty() {
            let total_rows = tree_rows.len();
            let selected = state
                .recovery_candidate_selected
                .min(total_rows.saturating_sub(1));
            let body_area = Rect::new(
                chunks[2].x,
                chunks[2].y.saturating_add(1),
                chunks[2].width,
                chunks[2].height.saturating_sub(1),
            );
            let (start, end) = compute_viewport_window(
                Some(selected),
                state.recovery_table_state.offset(),
                body_area.height as usize,
                total_rows,
            );
            let rows: Vec<Row<'_>> = tree_rows[start..end]
                .iter()
                .map(|r| {
                    let indent = "  ".repeat(r.depth);
                    let marker = if let Some(cid) = r.candidate_id {
                        if state.recovery_selected_candidate_ids.contains(&cid) {
                            "[x]"
                        } else {
                            "[ ]"
                        }
                    } else if r.is_dir {
                        if r.expanded { "▾" } else { "▸" }
                    } else {
                        " "
                    };
                    let icon = if r.is_dir { "📁 " } else { "└─ " };
                    let count_or_type = if r.is_dir {
                        format!("{} files", r.child_count)
                    } else {
                        "File".to_string()
                    };
                    Row::new(vec![
                        Cell::from(marker.to_string()),
                        Cell::from(format!("{indent}{icon}{}", r.name)),
                        Cell::from(count_or_type),
                        Cell::from(format_bytes(r.size_bytes)),
                        Cell::from(r.virtual_path.clone()),
                    ])
                })
                .collect();
            let materialized_count = rows.len();
            state.recovery_candidate_selected = selected;
            state.list_body_area = body_area;
            let header = Row::new(vec![
                "",
                tr(state.language, "disk.col_entry"),
                tr(state.language, "cleaner.category"),
                tr(state.language, "radar.col_size"),
                tr(state.language, "cleaner.path"),
            ])
            .style(
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            );
            let table = Table::new(
                rows,
                [
                    Constraint::Length(4),
                    Constraint::Min(18),
                    Constraint::Length(12),
                    Constraint::Length(10),
                    Constraint::Min(12),
                ],
            )
            .header(header)
            .row_highlight_style(palette.highlight_style());
            render_windowed_table(
                frame,
                chunks[2],
                table,
                materialized_count,
                start,
                Some(selected),
                &mut state.recovery_table_state,
            );
            return;
        }
    }

    let filtered = state.filtered_recovery_candidates();
    if filtered.is_empty() {
        state.list_body_area = Rect::default();
        state.recovery_table_state.select(None);
        let msg = if let Some((blocked_src, blocked_reason)) = &state.recovery_blocked_drive_reason
        {
            format!(
                "{}\n{}: {}\n\n[i] {}  |  [F] {}",
                tr(state.language, "smart.gate_blocked"),
                blocked_src.display(),
                blocked_reason,
                tr(state.language, "smart.image_first_cta"),
                tr(state.language, "smart.override_failing"),
            )
        } else if let Some(notice) = active_drive_permission_notice(state) {
            let is_macos = matches!(state.profile.os, OsKind::MacOs { .. });
            let detail = if is_macos {
                tr(state.language, "recovery.drive.permission_macos_detail")
            } else {
                tr(state.language, "recovery.drive.permission_generic_detail")
            };
            format!("{}\n{detail}", notice.path.display())
        } else if let Some(prog) = &state.recovery_scan_progress {
            format!(
                "{} — {} ({} / {})",
                tr(state.language, "recovery.status.scanning"),
                prog.phase,
                format_bytes(prog.bytes_scanned),
                format_bytes(prog.total_bytes)
            )
        } else if let Some((_, dst, DestinationCheck::SameDrive { reason })) =
            &state.recovery_dest_check
        {
            format!(
                "{}: {} ({reason})\n\n{}",
                tr(state.language, "recovery.warn.same_drive_blocked"),
                dst.display(),
                tr(state.language, "recovery.scan.empty")
            )
        } else {
            tr(state.language, "recovery.scan.empty").to_string()
        };
        frame.render_widget(
            Paragraph::new(msg)
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            chunks[2],
        );
        return;
    }

    let total_rows = filtered.len();
    let selected = state
        .recovery_candidate_selected
        .min(total_rows.saturating_sub(1));
    let body_area = Rect::new(
        chunks[2].x,
        chunks[2].y.saturating_add(1),
        chunks[2].width,
        chunks[2].height.saturating_sub(1),
    );
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.recovery_table_state.offset(),
        body_area.height as usize,
        total_rows,
    );

    let rows: Vec<Row<'_>> = filtered[start..end]
        .iter()
        .map(|cand| {
            let checked = state.recovery_selected_candidate_ids.contains(&cand.id);
            let check_str = if checked { "[x]" } else { "[ ]" };
            let display_name = cand
                .original_name
                .as_deref()
                .or(cand.virtual_path.as_deref())
                .unwrap_or(&cand.kind);
            let (badge_txt, badge_color) =
                recoverability_badge(cand.recoverability, state.language, &palette);
            Row::new(vec![
                Cell::from(check_str),
                Cell::from(display_name.to_string()),
                Cell::from(cand.kind.clone()),
                Cell::from(format_bytes(cand.size_bytes)),
                Cell::from(Span::styled(
                    badge_txt,
                    Style::default()
                        .fg(badge_color)
                        .add_modifier(Modifier::BOLD),
                )),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(filtered);
    state.recovery_candidate_selected = selected;
    state.list_body_area = body_area;

    let (col_name, col_type, col_size, col_score) = (
        tr_pick(state.language, "Name", "Tên"),
        tr_pick(state.language, "Type", "Loại"),
        tr_pick(state.language, "Size", "Kích thước"),
        tr_pick(state.language, "Score", "Độ tin cậy"),
    );
    let header = Row::new(vec!["", col_name, col_type, col_size, col_score]).style(
        Style::default()
            .fg(palette.accent)
            .add_modifier(Modifier::BOLD),
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Min(14),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Length(16),
        ],
    )
    .header(header)
    .row_highlight_style(palette.highlight_style());
    render_windowed_table(
        frame,
        chunks[2],
        table,
        materialized_count,
        start,
        Some(selected),
        &mut state.recovery_table_state,
    );
}

fn render_deep_scan_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
            format!(" {} ", tr(state.language, "recovery.scan.preview_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    // Drive safety warnings
    if let Some(drv) = state.recovery_drives.get(
        state
            .recovery_drive_selected
            .min(state.recovery_drives.len().saturating_sub(1)),
    ) {
        if drv.is_ssd == Some(true) {
            lines.push(Line::from(Span::styled(
                tr(state.language, "recovery.warn.ssd_trim"),
                Style::default().fg(palette.warning),
            )));
        }
        if matches!(
            drv.encryption,
            EncryptionStatus::Luks { .. }
                | EncryptionStatus::BitLocker
                | EncryptionStatus::FileVault
        ) {
            lines.push(Line::from(Span::styled(
                tr(state.language, "recovery.warn.encrypted_locked"),
                Style::default().fg(palette.danger),
            )));
        }
        if drv.is_system_volume {
            lines.push(Line::from(Span::styled(
                tr(state.language, "recovery.warn.system_volume"),
                Style::default().fg(palette.warning),
            )));
        }
    }

    if let Some((blocked_src, blocked_reason)) = &state.recovery_blocked_drive_reason {
        lines.push(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "smart.failing")),
            palette.pill_danger_style(),
        )));
        lines.push(Line::from(Span::styled(
            tr(state.language, "smart.gate_blocked"),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            format!("{}: {blocked_reason}", blocked_src.display()),
            palette.muted_style(),
        )));
        lines.push(Line::from(Span::styled(
            format!("[i] {}", tr(state.language, "smart.image_first_cta")),
            Style::default().fg(palette.success),
        )));
        lines.push(Line::from(Span::styled(
            format!("[F] {}", tr(state.language, "smart.override_failing")),
            Style::default().fg(palette.warning),
        )));
        lines.push(Line::from(""));
    }

    if let Some(notice) = active_drive_permission_notice(state) {
        append_drive_permission_notice_lines(&mut lines, notice, state, &palette);
    }

    append_safe_dest_guard_lines(&mut lines, state, &palette);

    let (lbl_cand, lbl_rec, lbl_dest, lbl_unsupp) = (
        tr_pick(state.language, "Candidate #", "Ứng viên #"),
        tr_pick(state.language, "Recoverability: ", "Khả năng phục hồi: "),
        tr_pick(state.language, "Export Dest: ", "Đích xuất tệp: "),
        tr_pick(state.language, "Unsupported", "Không hỗ trợ"),
    );

    if let Some(cand) = state.selected_deep_scan_candidate() {
        let (badge_txt, badge_color) =
            recoverability_badge(cand.recoverability, state.language, &palette);
        lines.push(Line::from(vec![
            Span::styled(lbl_cand, palette.muted_style()),
            Span::raw(format!(
                "{} · {} ({})",
                cand.id,
                cand.kind,
                format_bytes(cand.size_bytes)
            )),
        ]));
        lines.push(Line::from(vec![
            Span::styled(lbl_rec, palette.muted_style()),
            Span::styled(badge_txt, Style::default().fg(badge_color)),
        ]));
        if cand.validation == ValidationLevel::Unverified {
            lines.push(Line::from(Span::styled(
                tr(state.language, "recovery.warn.unverified_file"),
                Style::default().fg(palette.warning),
            )));
        }
        lines.push(Line::from(vec![
            Span::styled(lbl_dest, palette.muted_style()),
            Span::raw(state.recovery_export_dest.display().to_string()),
        ]));
        if let Some(preview) = &state.recovery_preview
            && preview.candidate_id == cand.id
        {
            lines.push(Line::from(""));
            match preview.kind {
                PreviewKind::ImageThumbnailPng => {
                    lines.push(Line::from(Span::styled(
                        format!(
                            "{}: {}x{} ({} {})",
                            tr_pick(state.language, "PNG Thumbnail", "Ảnh thu nhỏ PNG"),
                            preview.width.unwrap_or(0),
                            preview.height.unwrap_or(0),
                            preview.data.len(),
                            tr_pick(state.language, "bytes", "byte"),
                        ),
                        Style::default().fg(palette.info),
                    )));
                }
                PreviewKind::TextSnippet | PreviewKind::HexDump => {
                    let kind_lbl = match preview.kind {
                        PreviewKind::HexDump => {
                            tr_pick(state.language, "Hex Preview:", "Xem trước Hex:")
                        }
                        _ => tr_pick(state.language, "Text Preview:", "Xem trước văn bản:"),
                    };
                    lines.push(Line::from(Span::styled(
                        kind_lbl,
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    )));
                    if let Some(text) = &preview.text {
                        for line in text.lines().take(24) {
                            lines.push(Line::from(line.to_string()));
                        }
                    }
                }
                PreviewKind::Unsupported => {
                    lines.push(Line::from(Span::styled(
                        preview
                            .note
                            .clone()
                            .unwrap_or_else(|| lbl_unsupp.to_string()),
                        palette.muted_style(),
                    )));
                }
            }
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(state.language, "recovery.scan.no_preview"),
            palette.muted_style(),
        )));
    }

    append_mp4_repair_lines(&mut lines, state, &palette);
    append_stage_abc_forensics_lines(&mut lines, state, &palette);

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}

fn render_sessions_imaging(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = split_master_detail(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_imaging_inspector(frame, area, state);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);
        render_sessions_master(frame, cols[0], state);
        render_imaging_inspector(frame, cols[1], state);
    } else {
        render_sessions_master(frame, area, state);
    }
}

fn render_sessions_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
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
            format!(" {} ", tr(state.language, "recovery.sessions.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    if state.recovery_sessions.is_empty() {
        state.list_body_area = Rect::default();
        state.recovery_list_state.select(None);
        let mut msg_lines = Vec::new();
        if let Some(notice) = active_drive_permission_notice(state) {
            append_drive_permission_notice_lines(&mut msg_lines, notice, state, &palette);
        }
        msg_lines.push(Line::from(Span::styled(
            tr(state.language, "recovery.sessions.empty"),
            palette.muted_style(),
        )));
        msg_lines.push(Line::from(""));
        append_ddrescue_lines(&mut msg_lines, state, &palette, inner.width as usize);
        frame.render_widget(Paragraph::new(msg_lines).wrap(Wrap { trim: false }), inner);
        return;
    }

    let items_unit = tr_pick(state.language, "items", "mục");
    let sess_len = state.recovery_sessions.len();
    let selected = state
        .recovery_session_selected
        .min(sess_len.saturating_sub(1));
    state.recovery_session_selected = selected;
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.recovery_list_state.offset(),
        inner.height as usize,
        sess_len,
    );
    let items: Vec<ListItem<'_>> = state.recovery_sessions[start..end]
        .iter()
        .map(|s| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("[{}] ", s.status),
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "{} · {} ({} {items_unit})",
                    s.id, s.source_path, s.candidate_count
                )),
            ]))
        })
        .collect();
    state.list_body_area = inner;
    render_windowed_list(
        frame,
        inner,
        items,
        start,
        Some(selected),
        &mut state.recovery_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_imaging_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
            format!(" {} ", tr(state.language, "recovery.imaging.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    if let Some(notice) = active_drive_permission_notice(state) {
        append_drive_permission_notice_lines(&mut lines, notice, state, &palette);
    }
    append_safe_dest_guard_lines(&mut lines, state, &palette);
    if let Some(prog) = &state.recovery_image_progress {
        lines.push(Line::from(Span::styled(
            tr(state.language, "recovery.status.imaging"),
            Style::default().fg(palette.info),
        )));
        lines.push(Line::from(format!(
            "{}: {} / {} ({}: {})",
            tr_pick(state.language, "Progress", "Tiến độ"),
            format_bytes(prog.bytes_done),
            format_bytes(prog.total_bytes),
            tr_pick(state.language, "unreadable", "không đọc được"),
            format_bytes(prog.bytes_unreadable)
        )));
    } else if let Some(summary) = &state.recovery_image_summary {
        let (lbl_img, lbl_written) = (
            tr_pick(state.language, "Image", "Ảnh đĩa"),
            tr_pick(state.language, "Written", "Đã ghi"),
        );
        lines.push(Line::from(format!(
            "{lbl_img}: {} -> {}",
            summary.source_path.display(),
            summary.image_path.display()
        )));
        lines.push(Line::from(format!(
            "{lbl_written}: {} · {}: {}",
            format_bytes(summary.bytes_written),
            tr(state.language, "recovery.imaging.bad_sectors"),
            summary.bad_ranges.len()
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!(
                "[i] {}  ·  [D] {}",
                tr(state.language, "recovery.imaging.create"),
                tr(state.language, "recovery.ddrescue.title")
            ),
            palette.muted_style(),
        )));
    }

    lines.push(Line::from(""));
    append_ddrescue_lines(&mut lines, state, &palette, inner.width as usize);

    if let Some(insp) = &state.recovery_inspection {
        lines.push(Line::from(""));
        let (lbl_enc, lbl_layout) = (
            tr_pick(state.language, "Encryption", "Mã hóa"),
            tr_pick(state.language, "Layout", "Cấu trúc"),
        );
        lines.push(Line::from(format!(
            "{lbl_enc}: {} · {lbl_layout}: {}",
            format_encryption_label(insp.drive.encryption, state.language),
            format_scheme_label(insp.drive.scheme, state.language)
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(state.language, "recovery.imaging.partitions"),
            insp.partitions.len()
        )));
        if let Some((path, offset, bytes)) = &state.recovery_source_hex {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "{} — {} @ 0x{offset:08x} ([<]/[>] 512B · [H] Seek)",
                    tr(state.language, "recovery.imaging.hex_viewer"),
                    path.display(),
                ),
                Style::default()
                    .fg(palette.accent_secondary)
                    .add_modifier(Modifier::BOLD),
            )));
            for (row_idx, chunk) in bytes.chunks(16).take(12).enumerate() {
                let row_addr = offset + (row_idx as u64) * 16;
                let hex_part: String = chunk
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let ascii_part: String = chunk
                    .iter()
                    .map(|&b| {
                        if b.is_ascii_graphic() || b == b' ' {
                            b as char
                        } else {
                            '.'
                        }
                    })
                    .collect();
                lines.push(Line::from(format!(
                    "{row_addr:08x}: {hex_part:<47} |{ascii_part}|"
                )));
            }
        } else if let Some(hex) = &insp.header_hex {
            lines.push(Line::from(Span::styled(
                format!(
                    "{} ([<]/[>] Sector · [H] Seek)",
                    tr(state.language, "recovery.imaging.hex_viewer")
                ),
                Style::default().fg(palette.accent_secondary),
            )));
            for line in hex.lines().take(6) {
                lines.push(Line::from(line.to_string()));
            }
        }
    } else if let Some((path, offset, bytes)) = &state.recovery_source_hex {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "{} — {} @ 0x{offset:08x} ([<]/[>] 512B · [H] Seek)",
                tr(state.language, "recovery.imaging.hex_viewer"),
                path.display(),
            ),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        )));
        for (row_idx, chunk) in bytes.chunks(16).take(12).enumerate() {
            let row_addr = offset + (row_idx as u64) * 16;
            let hex_part: String = chunk
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii_part: String = chunk
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            lines.push(Line::from(format!(
                "{row_addr:08x}: {hex_part:<47} |{ascii_part}|"
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            "[<]/[>] / [H] Hex Inspector",
            palette.muted_style(),
        )));
    }

    append_mp4_repair_lines(&mut lines, state, &palette);
    append_acr_stitch_lines(&mut lines, state, &palette);

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}

fn ddrescue_phase_strip(
    active: Option<DdrescuePhase>,
    completed: &[DdrescuePhase],
    lang: Language,
    palette: &ThemePalette,
) -> Line<'static> {
    let phases = [
        (
            DdrescuePhase::Copy,
            tr(lang, "recovery.ddrescue.phase_copy"),
        ),
        (
            DdrescuePhase::Trim,
            tr(lang, "recovery.ddrescue.phase_trim"),
        ),
        (
            DdrescuePhase::Scrape,
            tr(lang, "recovery.ddrescue.phase_scrape"),
        ),
        (
            DdrescuePhase::Retry,
            tr(lang, "recovery.ddrescue.phase_retry"),
        ),
    ];
    let mut spans = Vec::new();
    for (idx, (phase, label)) in phases.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(" -> ", palette.subtle_border_style()));
        }
        let is_active = active == Some(*phase);
        let is_done = completed.contains(phase) || active == Some(DdrescuePhase::Finished);
        let style = if is_active {
            palette.pill_accent_style()
        } else if is_done {
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD)
        } else {
            palette.muted_style()
        };
        spans.push(Span::styled((*label).to_string(), style));
    }
    Line::from(spans)
}

fn heatmap_bin_char_and_color(bin: &HeatmapBin, palette: &ThemePalette) -> (char, Color) {
    if bin.bad_bytes > 0 {
        ('-', palette.danger)
    } else if bin.non_scraped_bytes > 0 {
        ('/', palette.info)
    } else if bin.non_trimmed_bytes > 0 {
        ('*', palette.warning)
    } else if bin.untried_bytes > 0 {
        ('?', palette.fg_muted)
    } else {
        ('+', palette.success)
    }
}

fn render_heatmap_spans(
    bins: &[HeatmapBin],
    max_width: usize,
    palette: &ThemePalette,
) -> Vec<Span<'static>> {
    if bins.is_empty() {
        return Vec::new();
    }
    let min_width = bins.len().min(8);
    let target = max_width.clamp(min_width, bins.len());
    let chunk = bins.len().div_ceil(target).max(1);
    let mut spans = Vec::with_capacity(target + 2);
    spans.push(Span::styled("[", palette.subtle_border_style()));
    for group in bins.chunks(chunk) {
        let mut agg = HeatmapBin {
            index: 0,
            start_offset: 0,
            length: 0,
            good_bytes: 0,
            bad_bytes: 0,
            non_trimmed_bytes: 0,
            non_scraped_bytes: 0,
            untried_bytes: 0,
        };
        for b in group {
            agg.good_bytes = agg.good_bytes.saturating_add(b.good_bytes);
            agg.bad_bytes = agg.bad_bytes.saturating_add(b.bad_bytes);
            agg.non_trimmed_bytes = agg.non_trimmed_bytes.saturating_add(b.non_trimmed_bytes);
            agg.non_scraped_bytes = agg.non_scraped_bytes.saturating_add(b.non_scraped_bytes);
            agg.untried_bytes = agg.untried_bytes.saturating_add(b.untried_bytes);
        }
        let (ch, color) = heatmap_bin_char_and_color(&agg, palette);
        spans.push(Span::styled(ch.to_string(), Style::default().fg(color)));
    }
    spans.push(Span::styled("]", palette.subtle_border_style()));
    spans
}

fn append_ddrescue_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
    avail_width: usize,
) {
    let lang = state.language;
    lines.push(Line::from(Span::styled(
        tr(lang, "recovery.ddrescue.title"),
        palette.title_style(),
    )));
    let thermal_cfg = state
        .config
        .ddrescue_thermal_pause_celsius
        .map(|c| format!("{c}°C"))
        .unwrap_or_else(|| "Off".to_string());
    lines.push(Line::from(Span::styled(
        format!(
            "{}: {thermal_cfg} · AllocOnly: {} · Fill: `{}`",
            tr(lang, "ddrescue.thermal_pause_label"),
            if state.ddrescue_allocated_only {
                "ON"
            } else {
                "OFF"
            },
            state.ddrescue_fill_marker,
        ),
        palette.muted_style(),
    )));
    if let Some(prog) = &state.ddrescue_progress {
        if prog.thermal_paused {
            let temp = prog
                .temperature_c
                .map(|t| t.to_string())
                .unwrap_or_else(|| "—".to_string());
            lines.push(Line::from(Span::styled(
                tr_fmt(lang, "ddrescue.thermal_paused_banner", &[("temp", &temp)]),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )));
        } else if let Some(temp) = prog.temperature_c {
            lines.push(Line::from(Span::styled(
                format!("{}: {temp}°C", tr(lang, "ddrescue.thermal_pause_label")),
                palette.muted_style(),
            )));
        }
        lines.push(ddrescue_phase_strip(Some(prog.phase), &[], lang, palette));
        lines.push(Line::from(format!(
            "+Rescued: {} / {}  ·  -Bad: {}  ·  *Trim: {}  ·  /Scrape: {}  ·  ?Untried: {}",
            format_bytes(prog.bytes_rescued),
            format_bytes(prog.total_bytes),
            format_bytes(prog.bytes_bad),
            format_bytes(prog.bytes_non_trimmed),
            format_bytes(prog.bytes_non_scraped),
            format_bytes(prog.bytes_non_tried),
        )));
    } else if let Some(summary) = &state.ddrescue_summary {
        let active = summary.completed.then_some(DdrescuePhase::Finished);
        lines.push(ddrescue_phase_strip(
            active,
            &summary.phases_completed,
            lang,
            palette,
        ));
        lines.push(Line::from(format!(
            "+Rescued: {} / {}  ·  -Bad: {}  ·  Retries: {}",
            format_bytes(summary.bytes_rescued),
            format_bytes(summary.total_bytes),
            format_bytes(summary.bytes_bad),
            summary.retries_performed
        )));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "recovery.ddrescue.mapfile")),
                palette.muted_style(),
            ),
            Span::raw(summary.mapfile_path.display().to_string()),
        ]));
        lines.push(Line::from(Span::styled(
            tr(lang, "recovery.ddrescue.heatmap"),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        )));
        let bar_w = avail_width.saturating_sub(4).max(12);
        lines.push(Line::from(render_heatmap_spans(
            &summary.heatmap.bins,
            bar_w,
            palette,
        )));
        lines.push(Line::from(vec![
            Span::styled("+ good ", Style::default().fg(palette.success)),
            Span::styled("- bad ", Style::default().fg(palette.danger)),
            Span::styled("* trim ", Style::default().fg(palette.warning)),
            Span::styled("/ scrape ", Style::default().fg(palette.info)),
            Span::styled("? untried", palette.muted_style()),
        ]));
    } else {
        lines.push(ddrescue_phase_strip(None, &[], lang, palette));
        lines.push(Line::from(Span::styled(
            format!(
                "[D] {} · [K] Retries: {} · [O] Mapfile",
                tr(lang, "recovery.ddrescue.title"),
                state.ddrescue_max_retries
            ),
            palette.muted_style(),
        )));
    }
    let dom_badge = if state.ddrescue_use_domain_map {
        "ON"
    } else {
        "OFF"
    };
    lines.push(Line::from(vec![
        Span::styled(
            format!(
                "[U] {} [{dom_badge}]",
                tr(lang, "ddrescue.domain_map_toggle")
            ),
            Style::default().fg(palette.info),
        ),
        Span::raw(" · "),
        Span::styled(
            format!("[X] {}", tr(lang, "ddrescue.fill_mode_btn")),
            Style::default().fg(palette.accent_secondary),
        ),
    ]));
    if let Some((path, range_count, domain_bytes, total_bytes)) = &state.ddrescue_domain_map_summary
    {
        lines.push(Line::from(Span::styled(
            format!(
                "  {}: {} ({range_count} ranges · {} / {})",
                tr(lang, "ddrescue.domain_map_path"),
                path.display(),
                format_bytes(*domain_bytes),
                format_bytes(*total_bytes),
            ),
            palette.muted_style(),
        )));
    }
    if let Some(fill) = &state.ddrescue_last_fill_report {
        lines.push(Line::from(Span::styled(
            format!(
                "  {}",
                tr_fmt(
                    lang,
                    "ddrescue.fill_mode_done",
                    &[("sectors", &fill.bad_ranges_filled.to_string())],
                )
            ),
            Style::default().fg(palette.success),
        )));
    }
}

fn render_lost_partitions(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = split_master_detail(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_partitions_inspector(frame, area, state);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(area);
        render_partitions_master(frame, cols[0], state);
        render_partitions_inspector(frame, cols[1], state);
    } else {
        render_partitions_master(frame, area, state);
    }
}

fn format_partition_source(
    src: PartitionDiscoverySource,
    lang: broomie_core::Language,
) -> &'static str {
    match src {
        PartitionDiscoverySource::PrimaryGpt => tr_pick(lang, "Primary GPT", "GPT chính"),
        PartitionDiscoverySource::BackupGpt => "Backup GPT",
        PartitionDiscoverySource::Mbr => "MBR",
        PartitionDiscoverySource::FilesystemSignatureScan => {
            tr_pick(lang, "FS Signature", "Chữ ký FS")
        }
    }
}

fn format_partition_confidence(
    conf: PartitionConfidence,
    lang: broomie_core::Language,
) -> &'static str {
    match conf {
        PartitionConfidence::High => tr_pick(lang, "High", "Cao"),
        PartitionConfidence::Medium => tr_pick(lang, "Med", "TB"),
        PartitionConfidence::Low => tr_pick(lang, "Low", "Thấp"),
    }
}

fn render_partitions_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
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
            format!(" {} ", tr(lang, "recovery.partitions.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let banner_h: u16 = if inner.height >= 8 { 2 } else { 1 };
    let search_h: u16 = u16::from(searching && inner.height >= banner_h + 3);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(banner_h),
            Constraint::Length(search_h),
            Constraint::Min(1),
        ])
        .split(inner);

    let mut hdr_lines = vec![Line::from(vec![Span::styled(
        format!(" {} ", tr(lang, "recovery.partitions.read_only_guard")),
        palette.pill_success_style(),
    )])];
    if banner_h >= 2 {
        hdr_lines.push(Line::from(vec![
            Span::styled(
                format!("[P] {} ", tr(lang, "recovery.partitions.search")),
                palette.pill_accent_style(),
            ),
            Span::raw(" "),
            Span::styled(
                format!("[Enter/v] {}", tr(lang, "recovery.partitions.virtual_scan")),
                Style::default().fg(palette.info),
            ),
        ]));
    }
    frame.render_widget(Paragraph::new(hdr_lines), chunks[0]);

    let total_count = state
        .lost_partitions
        .as_ref()
        .map_or(0, |r| r.partitions.len());
    let filtered = state.filtered_lost_partitions();
    if search_h > 0 {
        render_inline_search_bar(
            frame,
            chunks[1],
            state.search_input.value(),
            state.search_active,
            filtered.len(),
            total_count,
            state.icon_set,
            lang,
            &palette,
        );
    }

    if filtered.is_empty() {
        state.list_body_area = Rect::default();
        state.recovery_partitions_table_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "recovery.partitions.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            chunks[2],
        );
        return;
    }

    let row_len = filtered.len();
    let selected = state.lost_partition_selected.min(row_len.saturating_sub(1));
    let body_area = Rect::new(
        chunks[2].x,
        chunks[2].y.saturating_add(1),
        chunks[2].width,
        chunks[2].height.saturating_sub(1),
    );
    let (start, end) = compute_viewport_window(
        Some(selected),
        state.recovery_partitions_table_state.offset(),
        body_area.height as usize,
        row_len,
    );

    let rows: Vec<Row<'_>> = filtered[start..end]
        .iter()
        .map(|part| {
            let (status_lbl, status_color) = match part.status {
                LostPartitionStatus::Existing => (
                    tr(lang, "recovery.partitions.status_existing"),
                    palette.success,
                ),
                LostPartitionStatus::DeletedOrLost => (
                    tr(lang, "recovery.partitions.status_deleted"),
                    palette.warning,
                ),
                LostPartitionStatus::BackupTableRecovered => (
                    tr(lang, "recovery.partitions.status_backup_gpt"),
                    palette.info,
                ),
            };
            Row::new(vec![
                Cell::from(format!("#{}", part.index)),
                Cell::from(format!("0x{:X}", part.start_offset)),
                Cell::from(format_bytes(part.size_bytes)),
                Cell::from(part.filesystem.clone()),
                Cell::from(part.label.clone().unwrap_or_else(|| "—".to_string())),
                Cell::from(Span::styled(
                    status_lbl,
                    Style::default()
                        .fg(status_color)
                        .add_modifier(Modifier::BOLD),
                )),
                Cell::from(format_partition_confidence(part.confidence, lang)),
            ])
        })
        .collect();
    let materialized_count = rows.len();
    drop(filtered);
    state.lost_partition_selected = selected;
    state.list_body_area = body_area;

    let (col_off, col_sz, col_lbl, col_status, col_conf) = (
        tr_pick(lang, "Offset", "Vị trí"),
        tr_pick(lang, "Size", "Cỡ"),
        tr_pick(lang, "Label", "Nhãn"),
        tr_pick(lang, "Status", "Trạng thái"),
        tr_pick(lang, "Conf", "Tin cậy"),
    );
    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(10),
            Constraint::Length(15),
            Constraint::Length(7),
        ],
    )
    .header(
        Row::new(vec![
            "#", col_off, col_sz, "FS", col_lbl, col_status, col_conf,
        ])
        .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    render_windowed_table(
        frame,
        chunks[2],
        table,
        materialized_count,
        start,
        Some(selected),
        &mut state.recovery_partitions_table_state,
    );
}

fn render_partitions_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
            format!(" {} ", tr(lang, "recovery.partitions.title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = vec![
        Line::from(Span::styled(
            tr(lang, "recovery.partitions.read_only_guard"),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];
    if let Some(report) = &state.lost_partitions {
        let (
            lbl_src,
            lbl_scheme,
            lbl_valid,
            lbl_invalid,
            lbl_sector,
            lbl_part,
            lbl_off,
            lbl_disc,
            lbl_label,
        ) = (
            tr_pick(lang, "Source", "Nguồn"),
            tr_pick(lang, "Scheme", "Cấu trúc"),
            tr_pick(lang, "Valid", "Hợp lệ"),
            tr_pick(lang, "None/Invalid", "Không có/Lỗi"),
            "Sector",
            tr_pick(lang, "Partition", "Phân vùng"),
            tr_pick(lang, "Offset", "Vị trí"),
            tr_pick(lang, "Discovery", "Phát hiện"),
            tr_pick(lang, "Label", "Nhãn"),
        );
        lines.push(Line::from(format!(
            "{lbl_src}: {} ({})",
            report.source_path.display(),
            format_bytes(report.total_bytes)
        )));
        lines.push(Line::from(format!(
            "{lbl_scheme}: {} · Backup GPT: {} · {lbl_sector}: {}B",
            format_scheme_label(report.primary_scheme, lang),
            if report.backup_gpt_valid {
                lbl_valid
            } else {
                lbl_invalid
            },
            report.sector_size
        )));
        lines.push(Line::from(""));

        let filtered = state.filtered_lost_partitions();
        if let Some(part) = filtered
            .get(
                state
                    .lost_partition_selected
                    .min(filtered.len().saturating_sub(1)),
            )
            .copied()
        {
            lines.push(Line::from(Span::styled(
                format!(
                    "{lbl_part} #{} — {} ({})",
                    part.index,
                    part.filesystem,
                    format_bytes(part.size_bytes)
                ),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "{lbl_off}: {} (0x{:X}) · {lbl_disc}: {}",
                part.start_offset,
                part.start_offset,
                format_partition_source(part.scheme_source, lang)
            )));
            if let Some(lbl) = &part.label {
                lines.push(Line::from(format!("{lbl_label}: {lbl}")));
            }
            for note in &part.notes {
                lines.push(Line::from(Span::styled(
                    format!("  • {note}"),
                    palette.muted_style(),
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("[Enter/v] {}", tr(lang, "recovery.partitions.virtual_scan")),
                Style::default().fg(palette.info),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "recovery.partitions.empty"),
            palette.muted_style(),
        )));
    }

    append_virtual_raid_lines(&mut lines, state, &palette);
    append_encrypted_unlock_lines(&mut lines, state, &palette);

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}

fn append_mp4_repair_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    let strategy_lbl = match state.mp4_mdat_strategy {
        MdatStrategy::StrictSequential => tr(lang, "untrunc.strategy_strict"),
        MdatStrategy::InterleavedAvScan => tr(lang, "untrunc.strategy_interleaved"),
        MdatStrategy::MdatHeaderlessRecovery => tr(lang, "untrunc.strategy_headerless"),
    };
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", tr(lang, "recovery.mp4_repair.title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                "[M] {} · [\\] {} · [W] {}: {strategy_lbl} · [N] {}",
                tr(lang, "recovery.mp4_repair.run"),
                tr(lang, "untrunc.repair_btn"),
                tr(lang, "untrunc.strategy_label"),
                if state.mp4_repair_dry_run {
                    "DRY-RUN"
                } else {
                    "LIVE"
                }
            ),
            Style::default().fg(palette.info),
        ),
    ]));
    if let Some(rep) = &state.last_mp4_repair {
        lines.push(Line::from(format!(
            "  {}: {}",
            tr(lang, "recovery.mp4_repair.broken"),
            rep.broken_path.display()
        )));
        lines.push(Line::from(format!(
            "  {}: {}",
            tr(lang, "recovery.mp4_repair.reference"),
            rep.reference_path.display()
        )));
        let streams = tr_fmt(
            lang,
            "untrunc.streams_summary",
            &[
                ("video", &rep.reconstructed_video_samples.to_string()),
                ("audio", &rep.reconstructed_audio_samples.to_string()),
            ],
        );
        let drift = tr_fmt(
            lang,
            "untrunc.drift_compensated",
            &[("ms", &rep.drift_compensated_ms.to_string())],
        );
        lines.push(Line::from(Span::styled(
            format!(
                "  -> {} ({} tracks, {}v/{}a, {:.1}s, {}, {streams}, {drift})",
                rep.output_path.display(),
                rep.reference_tracks,
                rep.reconstructed_video_samples,
                rep.reconstructed_audio_samples,
                rep.estimated_duration_secs,
                format_bytes(rep.bytes_written)
            ),
            Style::default().fg(palette.success),
        )));
        for note in &rep.notes {
            lines.push(Line::from(Span::styled(
                format!("  • {note}"),
                palette.muted_style(),
            )));
        }
    }
}

fn append_snapper_lines(lines: &mut Vec<Line<'static>>, state: &AppState, palette: &ThemePalette) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "{} [n: {} / X: {}]",
            tr(lang, "snapper.title"),
            tr(lang, "snapper.diff_btn"),
            tr(lang, "snapper.rollback_btn")
        ),
        palette.title_style(),
    )));
    lines.push(Line::from(format!(
        "  {}: {} · {}: {} · {}: {}",
        tr(lang, "snapper.config_label"),
        state.snapper_config_name,
        tr(lang, "snapper.pre_id_label"),
        state.snapper_pre_id,
        tr(lang, "snapper.post_id_label"),
        state.snapper_post_id
    )));
    if let Some(diff) = &state.snapper_diff {
        lines.push(Line::from(format!(
            "  {} · {} · {}",
            tr_fmt(
                lang,
                "snapper.created",
                &[("count", &diff.created_count.to_string())]
            ),
            tr_fmt(
                lang,
                "snapper.deleted",
                &[("count", &diff.deleted_count.to_string())]
            ),
            tr_fmt(
                lang,
                "snapper.modified",
                &[("count", &diff.modified_count.to_string())]
            ),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "snapper.empty")),
            palette.muted_style(),
        )));
    }
    if let Some(res) = &state.snapper_rollback_result {
        let msg = if res.dry_run {
            tr_fmt(
                lang,
                "snapper.dry_run_preview",
                &[("cmd", &res.command_preview)],
            )
        } else {
            res.detail.clone()
        };
        lines.push(Line::from(Span::styled(
            format!("  {msg}"),
            Style::default().fg(palette.info),
        )));
    }
}

fn append_encrypted_unlock_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", tr(lang, "unlock.title")),
            palette.title_style(),
        ),
        Span::styled(
            format!(" {} ", tr(lang, "unlock.in_ram_badge")),
            palette.pill_secondary_style(),
        ),
    ]));
    lines.push(Line::from(Span::styled(
        format!(
            "  [z] {} · [Z] {} ({})",
            tr(lang, "unlock.unlock_btn"),
            tr(lang, "unlock.close_btn"),
            tr(lang, "unlock.zero_disk_note")
        ),
        palette.muted_style(),
    )));
    if let (Some(session_id), Some(info)) = (
        &state.unlocked_volume_session_id,
        &state.unlocked_volume_info,
    ) {
        let kind_lbl = match info.container_kind {
            EncryptedContainerKind::Luks2 => tr(lang, "unlock.luks2"),
            EncryptedContainerKind::BitLocker => tr(lang, "unlock.bitlocker"),
            EncryptedContainerKind::FileVault => tr(lang, "unlock.filevault"),
        };
        lines.push(Line::from(Span::styled(
            format!(
                "  {} ({} / {}-bit)",
                tr_fmt(
                    lang,
                    "unlock.unlocked_status",
                    &[("kind", kind_lbl), ("id", session_id)],
                ),
                info.cipher,
                info.key_bits
            ),
            Style::default().fg(palette.success),
        )));
    }
}

fn append_acr_stitch_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "{} [A: {}]",
            tr(lang, "acr.title"),
            tr(lang, "acr.stitch_btn")
        ),
        palette.title_style(),
    )));
    if let Some(rep) = &state.acr_stitch_report {
        lines.push(Line::from(Span::styled(
            format!(
                "  {}",
                tr_fmt(
                    lang,
                    "acr.gops_stitched",
                    &[
                        ("gops", &rep.gop_clusters_linked.to_string()),
                        ("streams", &rep.output_files.len().to_string()),
                    ],
                )
            ),
            Style::default().fg(palette.success),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "acr.empty")),
            palette.muted_style(),
        )));
    }
}

fn append_virtual_raid_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "{} [V: {}]",
            tr(lang, "raid.title"),
            tr(lang, "raid.scan_btn")
        ),
        palette.title_style(),
    )));
    if let Some(sid) = &state.virtual_raid_session_id {
        lines.push(Line::from(Span::styled(
            format!("  Session: {sid}"),
            Style::default().fg(palette.info),
        )));
    }
    if let Some(insp) = &state.virtual_raid_inspection {
        lines.push(Line::from(format!(
            "  {}: {:?} · {}: {}/{} ({})",
            tr(lang, "raid.level"),
            insp.level,
            tr(lang, "raid.members"),
            insp.present_members,
            insp.total_members,
            format_bytes(insp.logical_size_bytes),
        )));
        if insp.degraded {
            lines.push(Line::from(Span::styled(
                format!(
                    "  {}",
                    tr_fmt(
                        lang,
                        "raid.degraded_badge",
                        &[("missing", &insp.missing_member_slots.len().to_string())],
                    )
                ),
                Style::default().fg(palette.warning),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "raid.empty")),
            palette.muted_style(),
        )));
    }
}

fn append_stage_abc_forensics_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
    let lang = state.language;
    if !state.ddrescue_bad_sector_impact.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("[X] {}", tr(lang, "ddrescue.corruption_impact_btn")),
            palette.title_style(),
        )));
        for entry in state.ddrescue_bad_sector_impact.iter().take(4) {
            lines.push(Line::from(format!(
                "  {} — {}",
                entry.label,
                tr_fmt(
                    lang,
                    "ddrescue.corruption_pct",
                    &[
                        ("pct", &format!("{:.1}", entry.corrupted_percent)),
                        ("bytes", &format_bytes(entry.corrupted_bytes)),
                    ],
                )
            )));
        }
    }
    append_encrypted_unlock_lines(lines, state, palette);

    if let Some((dev, _prev, new_grade, _reasons)) = state.smart_transition_alerts.last() {
        let grade_lbl = match new_grade {
            broomie_core::monitor::SmartHealthGrade::Healthy => tr(lang, "smart.healthy"),
            broomie_core::monitor::SmartHealthGrade::Warning => tr(lang, "smart.warning"),
            broomie_core::monitor::SmartHealthGrade::Failing => tr(lang, "smart.failing"),
            broomie_core::monitor::SmartHealthGrade::Unknown => tr(lang, "monitor.smart_unknown"),
        };
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_fmt(
                lang,
                "evac.alert_banner",
                &[("device", dev), ("grade", grade_lbl)],
            ),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "{} [J: {} / Y: {}]",
            tr(lang, "evac.wizard_title"),
            tr(lang, "evac.scan_btn"),
            tr(lang, "evac.run_btn")
        ),
        palette.title_style(),
    )));
    if let Some(plan) = &state.evacuation_plan {
        lines.push(Line::from(format!(
            "  {} -> {} ({}, {} items)",
            plan.device_id,
            plan.dest_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string()),
            format_bytes(plan.total_bytes),
            plan.items.len()
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "evac.empty")),
            palette.muted_style(),
        )));
    }
    if let Some(summary) = &state.evacuation_summary {
        let dest_s = summary.dest_dir.display().to_string();
        let bytes_s = format_bytes(summary.bytes_copied);
        lines.push(Line::from(Span::styled(
            format!(
                "  {}",
                tr_fmt(
                    lang,
                    "evac.done",
                    &[
                        ("count", &summary.files_copied.to_string()),
                        ("bytes", &bytes_s),
                        ("dest", &dest_s),
                    ],
                )
            ),
            Style::default().fg(palette.success),
        )));
    }

    lines.push(Line::from(""));
    let nsrl_state = if state.nsrl_skip_known_good {
        "ON"
    } else {
        "OFF"
    };
    let nsrl_skipped = state
        .nsrl_filter_report
        .as_ref()
        .map(|r| {
            format!(
                " ({})",
                tr_fmt(
                    lang,
                    "nsrl.skipped_count",
                    &[("count", &r.skipped_known_good.to_string())],
                )
            )
        })
        .unwrap_or_default();
    lines.push(Line::from(format!(
        "[b] {}: {nsrl_state}{nsrl_skipped} · [n] {} ({})",
        tr(lang, "nsrl.skip_toggle"),
        tr(lang, "carver_rules.reload_btn"),
        tr_fmt(
            lang,
            "carver_rules.custom_rule_count",
            &[("count", &state.external_carving_rules_count.to_string())],
        )
    )));

    lines.push(Line::from(Span::styled(
        format!("[B] {}", tr(lang, "forensics.macb_title")),
        palette.title_style(),
    )));
    if let Some((macb, _csv)) = &state.macb_timeline {
        lines.push(Line::from(format!(
            "  {}",
            tr_fmt(
                lang,
                "forensics.macb_cluster",
                &[("count", &macb.total_events.to_string())],
            )
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "forensics.macb_empty")),
            palette.muted_style(),
        )));
    }

    lines.push(Line::from(Span::styled(
        format!("[Q] {}", tr(lang, "forensics.keyword_title")),
        palette.title_style(),
    )));
    if let Some(kw) = &state.keyword_search_report {
        lines.push(Line::from(format!(
            "  {}",
            tr_fmt(
                lang,
                "forensics.keyword_hits",
                &[
                    ("count", &kw.hits.len().to_string()),
                    ("bytes", &format_bytes(kw.bytes_searched)),
                ],
            )
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "forensics.keyword_empty")),
            palette.muted_style(),
        )));
    }
}

fn render_vault(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let (split_inspector, compact_inspector) = split_master_detail(area, state);
    if compact_inspector {
        state.list_body_area = Rect::default();
        render_vault_inspector(frame, area, state, true);
        return;
    }
    if split_inspector {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
            .split(area);
        render_vault_master(frame, cols[0], state);
        render_vault_inspector(frame, cols[1], state, false);
    } else {
        render_vault_master(frame, area, state);
    }
}

fn render_vault_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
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
            format!(
                " {} ({}) ",
                tr(lang, "vault.title"),
                state.vault_entries.len()
            ),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        state.list_body_area = Rect::default();
        return;
    }

    let hdr_h: u16 = if inner.height >= 8 { 2 } else { 1 };
    let search_h: u16 = u16::from(searching && inner.height >= hdr_h + 3);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(hdr_h),
            Constraint::Length(search_h),
            Constraint::Min(1),
        ])
        .split(inner);

    let hdr_lines = vec![
        Line::from(Span::styled(
            tr(lang, "vault.subtitle"),
            palette.muted_style(),
        )),
        Line::from(Span::styled(
            format!(
                "[Enter/c] {} · [x] {} · [p] {} · [o] {}",
                tr(lang, "vault.restore"),
                tr(lang, "vault.prune_expired"),
                tr(lang, "vault.protect_file"),
                tr_pick(lang, "Dest", "Đích khôi phục"),
            ),
            Style::default().fg(palette.info),
        )),
    ];
    frame.render_widget(
        Paragraph::new(hdr_lines).wrap(Wrap { trim: false }),
        chunks[0],
    );

    if search_h > 0 {
        let matched = state.filtered_vault_entries().len();
        render_inline_search_bar(
            frame,
            chunks[1],
            state.search_input.value(),
            state.search_active,
            matched,
            state.vault_entries.len(),
            state.icon_set,
            lang,
            &palette,
        );
    }

    let filtered = state.filtered_vault_entries();
    if filtered.is_empty() {
        state.list_body_area = Rect::default();
        state.recovery_vault_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "vault.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            chunks[2],
        );
        return;
    }

    let sel = state.vault_selected.min(filtered.len().saturating_sub(1));
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.recovery_vault_list_state.offset(),
        chunks[2].height as usize,
        filtered.len(),
    );
    let items: Vec<ListItem<'_>> = filtered[start..end]
        .iter()
        .map(|entry| {
            let (badge_lbl, badge_style) = if entry.used_cow_clone {
                (tr(lang, "vault.cow_badge"), palette.pill_success_style())
            } else {
                (tr(lang, "vault.copy_badge"), palette.pill_secondary_style())
            };
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {badge_lbl} "), badge_style),
                Span::raw(" "),
                Span::styled(
                    format!("{} ", entry.original_path),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "({} · exp {})",
                        format_bytes(entry.size_bytes),
                        entry.expires_at.format("%Y-%m-%d")
                    ),
                    palette.muted_style(),
                ),
            ]))
        })
        .collect();
    drop(filtered);

    state.vault_selected = sel;
    state.list_body_area = chunks[2];
    render_windowed_list(
        frame,
        chunks[2],
        items,
        start,
        Some(sel),
        &mut state.recovery_vault_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_vault_inspector(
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
            format!(" {} ", tr(lang, "vault.title")),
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

    let filtered = state.filtered_vault_entries();
    if let Some(entry) = filtered
        .get(state.vault_selected.min(filtered.len().saturating_sub(1)))
        .copied()
    {
        let (badge_lbl, badge_style) = if entry.used_cow_clone {
            (tr(lang, "vault.cow_badge"), palette.pill_success_style())
        } else {
            (tr(lang, "vault.copy_badge"), palette.pill_secondary_style())
        };
        lines.push(Line::from(vec![
            Span::styled(format!(" {badge_lbl} "), badge_style),
            Span::raw(" "),
            Span::styled(entry.id.clone(), palette.title_style()),
        ]));
        let (lbl_orig, lbl_vault, lbl_root, lbl_sz, lbl_created, lbl_exp) = (
            tr_pick(lang, "Original", "Đường dẫn gốc"),
            tr_pick(lang, "Vault", "Kho bảo vệ"),
            tr_pick(lang, "Watched Root", "Thư mục theo dõi"),
            tr_pick(lang, "Size", "Kích thước"),
            tr_pick(lang, "Created", "Ngày tạo"),
            tr_pick(lang, "Expires", "Hết hạn"),
        );
        lines.push(Line::from(format!("{lbl_orig}: {}", entry.original_path)));
        lines.push(Line::from(format!("{lbl_vault}: {}", entry.vault_path)));
        lines.push(Line::from(format!("{lbl_root}: {}", entry.watched_root)));
        lines.push(Line::from(format!(
            "{lbl_sz}: {}",
            format_bytes(entry.size_bytes)
        )));
        lines.push(Line::from(format!(
            "BLAKE3: {}",
            entry.blake3_hex.chars().take(16).collect::<String>()
        )));
        lines.push(Line::from(format!(
            "{lbl_created}: {}  ·  {lbl_exp}: {}",
            entry.created_at.format("%Y-%m-%d %H:%M"),
            entry.expires_at.format("%Y-%m-%d %H:%M")
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "[Enter/c] {} · [x] {} · [p] {} · [o] {} ({})",
                tr(lang, "vault.restore"),
                tr(lang, "vault.prune_expired"),
                tr_pick(lang, "Protect", "Bảo vệ"),
                tr_pick(lang, "Dest", "Đích"),
                state.recovery_restore_dest.display()
            ),
            Style::default().fg(palette.info),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "vault.empty"),
            palette.muted_style(),
        )));
    }

    if let Some(protect) = &state.last_vault_protect {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "{}: {} -> {}",
                tr(lang, "vault.protect_file"),
                protect.entry.original_path.display(),
                protect.entry.vault_path.display()
            ),
            Style::default().fg(palette.success),
        )));
    }

    if let Some(restore) = &state.last_vault_restore {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "{}: {} -> {} ({})",
                tr(lang, "vault.restore"),
                restore.entry_id,
                restore.destination.display(),
                format_bytes(restore.bytes_written)
            ),
            Style::default().fg(palette.success),
        )));
    }
    if let Some(prune) = &state.last_vault_prune {
        let removed_lbl = tr_pick(lang, "removed", "đã xóa");
        lines.push(Line::from(Span::styled(
            format!(
                "{}: {} {removed_lbl} ({})",
                tr(lang, "vault.prune_expired"),
                prune.removed_count,
                format_bytes(prune.freed_bytes)
            ),
            Style::default().fg(palette.info),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}

fn render_quarantine(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if state.last_layout_tier == LayoutTier::Compact {
        if state.focus_pane == FocusPane::Inspector {
            state.list_body_area = Rect::default();
            render_quarantine_inspector(frame, area, state, true);
        } else {
            render_quarantine_master(frame, area, state);
        }
    } else {
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);
        render_quarantine_master(frame, chunks[0], state);
        render_quarantine_inspector(frame, chunks[1], state, false);
    }
}

fn render_quarantine_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let searching = state.search_active || !state.search_input.value().is_empty();
    let focused = state.focus_pane == FocusPane::Master;
    let border_style = if focused {
        palette.focused_border_style()
    } else {
        palette.border_style()
    };
    let title = format!(
        " {} ({}) ",
        tr(lang, "quarantine.title"),
        state.quarantine_entries.len()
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

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(if searching { 1 } else { 0 }),
            Constraint::Min(1),
        ])
        .split(inner);

    let summary_lines = vec![
        Line::from(vec![
            Span::styled(
                format!(" {} ", tr(lang, "quarantine.aead_badge")),
                palette.pill_accent_style(),
            ),
            Span::raw(" "),
            Span::styled(
                format!(" {} ", tr(lang, "quarantine.blake3_verified")),
                palette.pill_success_style(),
            ),
        ]),
        Line::from(Span::styled(
            tr(lang, "quarantine.subtitle"),
            palette.muted_style(),
        )),
    ];
    frame.render_widget(Paragraph::new(summary_lines), chunks[0]);

    let total_count = state.quarantine_entries.len();
    let filtered = state.filtered_quarantine_entries();
    let len = filtered.len();
    if searching {
        render_inline_search_bar(
            frame,
            chunks[1],
            state.search_input.value(),
            state.search_active,
            len,
            total_count,
            state.icon_set,
            lang,
            &palette,
        );
    }

    if len == 0 {
        state.list_body_area = Rect::default();
        state.recovery_quarantine_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(lang, "quarantine.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            chunks[2],
        );
        return;
    }

    let sel = state.quarantine_selected.min(len - 1);
    let (start, end) = compute_viewport_window(
        Some(sel),
        state.recovery_quarantine_list_state.offset(),
        chunks[2].height as usize,
        len,
    );
    let max_w = chunks[2].width.saturating_sub(2) as usize;
    let items: Vec<ListItem<'_>> = filtered[start..end]
        .iter()
        .map(|entry| {
            let status_key = match entry.status.as_str() {
                "restored" => "quarantine.status_restored",
                "purged" => "quarantine.status_purged",
                _ => "quarantine.status_quarantined",
            };
            let status_lbl = tr(lang, status_key);
            let status_style = match entry.status.as_str() {
                "restored" => palette.pill_success_style(),
                "purged" => palette.pill_danger_style(),
                _ => palette.pill_warning_style(),
            };
            let label = truncate_display(
                &format!(
                    " {} · {} · {} ",
                    entry.original_path,
                    format_bytes(entry.size_bytes),
                    entry.severity,
                ),
                max_w.saturating_sub(status_lbl.len() + 3),
            );
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {status_lbl} "), status_style),
                Span::raw(label),
            ]))
        })
        .collect();
    drop(filtered);
    state.quarantine_selected = sel;
    state.list_body_area = chunks[2];
    render_windowed_list(
        frame,
        chunks[2],
        items,
        start,
        Some(sel),
        &mut state.recovery_quarantine_list_state,
        palette.highlight_style(),
        "▶ ",
    );
}

fn render_quarantine_inspector(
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
            format!(" {} ", tr(lang, "quarantine.title")),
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

    let filtered = state.filtered_quarantine_entries();
    if let Some(entry) = filtered
        .get(
            state
                .quarantine_selected
                .min(filtered.len().saturating_sub(1)),
        )
        .copied()
    {
        let status_key = match entry.status.as_str() {
            "restored" => "quarantine.status_restored",
            "purged" => "quarantine.status_purged",
            _ => "quarantine.status_quarantined",
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!(" {} ", tr(lang, status_key)),
                palette.pill_warning_style(),
            ),
            Span::raw(" "),
            Span::styled(entry.id.clone(), palette.title_style()),
        ]));
        lines.push(Line::from(format!("Path: {}", entry.original_path)));
        lines.push(Line::from(format!("Blob: {}", entry.quarantine_path)));
        lines.push(Line::from(format!(
            "Size: {} · Rule: {} ({})",
            format_bytes(entry.size_bytes),
            entry.rule_id,
            entry.severity
        )));
        lines.push(Line::from(format!("Reason: {}", entry.reason)));
        lines.push(Line::from(format!(
            "{} · BLAKE3: {}",
            entry.cipher_suite,
            entry.blake3_hex.chars().take(16).collect::<String>()
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "[Enter/c] {}  ·  [x] {}  ·  [p] {}",
                tr(lang, "quarantine.restore_btn"),
                tr(lang, "quarantine.purge_btn"),
                tr(lang, "quarantine.quarantine_btn"),
            ),
            Style::default().fg(palette.accent),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "quarantine.empty"),
            palette.muted_style(),
        )));
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}
