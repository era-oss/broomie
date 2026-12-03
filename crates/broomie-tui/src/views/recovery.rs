use broomie_core::Language;
use broomie_core::recovery::{
    DestinationCheck, EncryptionStatus, PartitionScheme, PreviewKind, Recoverability, ScanMode,
    SnapshotProvider, ValidationLevel,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, List, ListItem, Paragraph, Row, Table, Wrap,
};

use crate::app::{AppState, FocusPane, RecoverySubView};
use crate::components::widgets::{
    checkbox_span_with, format_bytes, glyphs, render_inline_search_bar,
    render_scrollable_paragraph, render_subview_strip,
};
use crate::i18n::tr;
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

    let sub_labels = [
        tr(state.language, "recovery.tab.trash_undo"),
        tr(state.language, "recovery.tab.snapshots"),
        tr(state.language, "recovery.tab.deep_scan"),
        tr(state.language, "recovery.tab.imaging"),
    ];
    let active_idx = match state.recovery_subview {
        RecoverySubView::TrashUndo => 0,
        RecoverySubView::Snapshots => 1,
        RecoverySubView::DeepScan => 2,
        RecoverySubView::SessionsImaging => 3,
    };

    let right_badge = match state.recovery_subview {
        RecoverySubView::TrashUndo => {
            let count = state.recovery_selected_trash_ids.len();
            if count > 0 {
                Some(Span::styled(
                    format!(" {count} sel "),
                    palette.pill_accent_style(),
                ))
            } else {
                None
            }
        }
        RecoverySubView::DeepScan => {
            let mode_lbl = match state.recovery_scan_mode {
                ScanMode::UnusedOnly => tr(state.language, "recovery.scan.mode_unused"),
                ScanMode::FullRaw => tr(state.language, "recovery.scan.mode_full"),
            };
            Some(Span::styled(
                format!(" [m] {mode_lbl} "),
                palette.pill_accent_style(),
            ))
        }
        _ => None,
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

    match state.recovery_subview {
        RecoverySubView::TrashUndo => render_trash_undo(frame, rows[1], state),
        RecoverySubView::Snapshots => render_snapshots(frame, rows[1], state),
        RecoverySubView::DeepScan => render_deep_scan(frame, rows[1], state),
        RecoverySubView::SessionsImaging => render_sessions_imaging(frame, rows[1], state),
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

    // Top section: 1-Click Undo clean sessions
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

    let items: Vec<ListItem<'_>> = state
        .filtered_recovery_trash_items()
        .into_iter()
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

    if items.is_empty() {
        state.list_body_area = Rect::default();
        state.recovery_list_state.select(None);
        frame.render_widget(
            Paragraph::new(tr(state.language, "recovery.trash.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            chunks[2],
        );
        return;
    }

    let len = items.len();
    let selected = state.recovery_trash_selected.min(len.saturating_sub(1));
    state.recovery_trash_selected = selected;
    state.recovery_list_state.select(Some(selected));
    state.list_body_area = chunks[2];
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, chunks[2], &mut state.recovery_list_state);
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
        lines.push(Line::from(vec![
            Span::styled("Trash: ", palette.muted_style()),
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

    if let Some(summary) = &state.recovery_last_export {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Last result: {} ok / {} skipped / {} failed ({})",
                summary.succeeded,
                summary.skipped,
                summary.failed,
                format_bytes(summary.bytes_written)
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
        let mut items: Vec<ListItem<'_>> = Vec::new();
        if has_parent {
            items.push(ListItem::new(Line::from(vec![
                Span::raw("    "),
                Span::styled(
                    format!("{} ..", g.folder),
                    Style::default().fg(palette.accent),
                ),
            ])));
        }
        for entry in &state.recovery_snapshot_entries {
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
        if items.is_empty() {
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
            .min(items.len().saturating_sub(1));
        state.recovery_snapshot_entry_selected = selected;
        state.recovery_list_state.select(Some(selected));
        state.list_body_area = chunks[1];
        let list = List::new(items)
            .highlight_style(palette.highlight_style())
            .highlight_symbol("▶ ");
        frame.render_stateful_widget(list, chunks[1], &mut state.recovery_list_state);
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

    let items: Vec<ListItem<'_>> = state
        .recovery_snapshots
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
    let selected = state
        .recovery_snapshot_selected
        .min(items.len().saturating_sub(1));
    state.recovery_snapshot_selected = selected;
    state.recovery_list_state.select(Some(selected));
    state.list_body_area = chunks[1];
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, chunks[1], &mut state.recovery_list_state);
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

    let mut lines = vec![Line::from(vec![
        Span::styled("Restore Dest: ", palette.muted_style()),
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
            Span::styled("Provider: ", palette.muted_style()),
            Span::raw(format_snapshot_provider(snap.provider)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Root: ", palette.muted_style()),
            Span::raw(snap.root_path.display().to_string()),
        ]));
        if let Some(desc) = &snap.description {
            lines.push(Line::from(vec![
                Span::styled("Note: ", palette.muted_style()),
                Span::raw(desc.clone()),
            ]));
        }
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

fn format_encryption_label(status: EncryptionStatus) -> &'static str {
    match status {
        EncryptionStatus::Unencrypted => "Unencrypted",
        EncryptionStatus::Luks { .. } => "LUKS Locked",
        EncryptionStatus::BitLocker => "BitLocker Locked",
        EncryptionStatus::FileVault => "FileVault Locked",
        EncryptionStatus::DmCrypt => "Unlocked dm-crypt",
        EncryptionStatus::Unknown => "Unknown",
    }
}

fn format_scheme_label(scheme: PartitionScheme) -> &'static str {
    match scheme {
        PartitionScheme::Gpt => "GPT",
        PartitionScheme::Mbr => "MBR",
        PartitionScheme::Superfloppy => "Raw Volume",
        PartitionScheme::Unknown => "Unknown",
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
            Color::Magenta,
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
    ];
    if state.recovery_allow_failing_drive {
        header_spans.push(Span::raw(" "));
        header_spans.push(Span::styled(
            format!(" [F] {} ", tr(state.language, "smart.failing")),
            palette.pill_danger_style(),
        ));
    }
    drive_lines.push(Line::from(header_spans));
    if state.recovery_drives.is_empty() {
        drive_lines.push(Line::from(Span::styled("—", palette.muted_style())));
    } else {
        for (idx, drv) in state.recovery_drives.iter().enumerate().take(4) {
            let active = idx == state.recovery_drive_selected;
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
        } else if let Some(prog) = &state.recovery_scan_progress {
            format!(
                "{} — {} ({} / {})",
                tr(state.language, "recovery.status.scanning"),
                prog.phase,
                format_bytes(prog.bytes_scanned),
                format_bytes(prog.total_bytes)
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

    let rows: Vec<Row<'_>> = filtered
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

    let selected = state
        .recovery_candidate_selected
        .min(rows.len().saturating_sub(1));
    state.recovery_candidate_selected = selected;
    state.recovery_table_state.select(Some(selected));
    state.list_body_area = chunks[2];

    let header = Row::new(vec!["", "Name", "Type", "Size", "Score"]).style(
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
    frame.render_stateful_widget(table, chunks[2], &mut state.recovery_table_state);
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

    if let Some((_, _, DestinationCheck::SameDrive { reason })) = &state.recovery_dest_check {
        lines.push(Line::from(Span::styled(
            format!(
                "{} ({reason})",
                tr(state.language, "recovery.warn.same_drive_blocked")
            ),
            Style::default().fg(palette.danger),
        )));
    }

    let filtered = state.filtered_recovery_candidates();
    if let Some(cand) = filtered.get(
        state
            .recovery_candidate_selected
            .min(filtered.len().saturating_sub(1)),
    ) {
        let (badge_txt, badge_color) =
            recoverability_badge(cand.recoverability, state.language, &palette);
        lines.push(Line::from(vec![
            Span::styled("Candidate #", palette.muted_style()),
            Span::raw(format!(
                "{} · {} ({})",
                cand.id,
                cand.kind,
                format_bytes(cand.size_bytes)
            )),
        ]));
        lines.push(Line::from(vec![
            Span::styled("Recoverability: ", palette.muted_style()),
            Span::styled(badge_txt, Style::default().fg(badge_color)),
        ]));
        if cand.validation == ValidationLevel::Unverified {
            lines.push(Line::from(Span::styled(
                tr(state.language, "recovery.warn.unverified_file"),
                Style::default().fg(palette.warning),
            )));
        }
        lines.push(Line::from(vec![
            Span::styled("Export Dest: ", palette.muted_style()),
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
                            "PNG Thumbnail: {}x{} ({} bytes)",
                            preview.width.unwrap_or(0),
                            preview.height.unwrap_or(0),
                            preview.data.len()
                        ),
                        Style::default().fg(palette.info),
                    )));
                }
                PreviewKind::TextSnippet | PreviewKind::HexDump => {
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
                            .unwrap_or_else(|| "Unsupported".to_string()),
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
        frame.render_widget(
            Paragraph::new(tr(state.language, "recovery.sessions.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            inner,
        );
        return;
    }

    let items: Vec<ListItem<'_>> = state
        .recovery_sessions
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
                    "{} · {} ({} items)",
                    s.id, s.source_path, s.candidate_count
                )),
            ]))
        })
        .collect();
    let selected = state
        .recovery_session_selected
        .min(items.len().saturating_sub(1));
    state.recovery_session_selected = selected;
    state.recovery_list_state.select(Some(selected));
    state.list_body_area = inner;
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, inner, &mut state.recovery_list_state);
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
    if let Some(prog) = &state.recovery_image_progress {
        lines.push(Line::from(Span::styled(
            tr(state.language, "recovery.status.imaging"),
            Style::default().fg(palette.info),
        )));
        lines.push(Line::from(format!(
            "Progress: {} / {} (unreadable: {})",
            format_bytes(prog.bytes_done),
            format_bytes(prog.total_bytes),
            format_bytes(prog.bytes_unreadable)
        )));
    } else if let Some(summary) = &state.recovery_image_summary {
        lines.push(Line::from(format!(
            "Image: {} -> {}",
            summary.source_path.display(),
            summary.image_path.display()
        )));
        lines.push(Line::from(format!(
            "Written: {} · {}: {}",
            format_bytes(summary.bytes_written),
            tr(state.language, "recovery.imaging.bad_sectors"),
            summary.bad_ranges.len()
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("[i] {}", tr(state.language, "recovery.imaging.create")),
            palette.muted_style(),
        )));
    }

    if let Some(insp) = &state.recovery_inspection {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "Encryption: {} · Layout: {}",
            format_encryption_label(insp.drive.encryption),
            format_scheme_label(insp.drive.scheme)
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            tr(state.language, "recovery.imaging.partitions"),
            insp.partitions.len()
        )));
        if let Some(hex) = &insp.header_hex {
            lines.push(Line::from(Span::styled(
                tr(state.language, "recovery.imaging.hex_viewer"),
                Style::default().fg(palette.accent_secondary),
            )));
            for line in hex.lines().take(6) {
                lines.push(Line::from(line.to_string()));
            }
        }
    }

    let max_scroll =
        render_scrollable_paragraph(frame, inner, lines, &mut state.inspector_scroll, None);
    if focused {
        state.inspector_max_scroll = Some(max_scroll);
    }
}
