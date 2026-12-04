use broomie_core::Language;
use broomie_core::recovery::{
    DdrescuePhase, DestinationCheck, EncryptionStatus, HeatmapBin, LostPartitionStatus,
    PartitionConfidence, PartitionDiscoverySource, PartitionScheme, PreviewKind, Recoverability,
    ScanMode, SnapshotProvider, ValidationLevel, supported_carving_format_count,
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

    let part_lbl = if area.width >= 130 {
        tr(state.language, "recovery.partitions.title")
    } else {
        match state.language {
            Language::En => "Partitions",
            Language::Vi => "Phân vùng",
        }
    };
    let vault_lbl = if area.width >= 140 {
        tr(state.language, "vault.title")
    } else {
        match state.language {
            Language::En => "Vault",
            Language::Vi => "Kho CoW",
        }
    };
    let (trash_lbl, snap_lbl, deep_lbl, img_lbl) = if area.width < 110 {
        match state.language {
            Language::En => ("Trash", "Snapshots", "Deep Scan", "Imaging"),
            Language::Vi => ("Thùng rác", "Bản chụp", "Quét sâu", "Ảnh đĩa"),
        }
    } else {
        (
            tr(state.language, "recovery.tab.trash_undo"),
            tr(state.language, "recovery.tab.snapshots"),
            tr(state.language, "recovery.tab.deep_scan"),
            tr(state.language, "recovery.tab.imaging"),
        )
    };
    let sub_labels = [trash_lbl, snap_lbl, deep_lbl, img_lbl, part_lbl, vault_lbl];
    let active_idx = match state.recovery_subview {
        RecoverySubView::TrashUndo => 0,
        RecoverySubView::Snapshots => 1,
        RecoverySubView::DeepScan => 2,
        RecoverySubView::SessionsImaging => 3,
        RecoverySubView::Partitions => 4,
        RecoverySubView::Vault => 5,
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
            let fmt_count = supported_carving_format_count();
            Some(Span::styled(
                format!(
                    " {fmt_count} {} · [m] {mode_lbl} ",
                    tr(state.language, "recovery.carver.formats_badge")
                ),
                palette.pill_accent_style(),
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
                    " {} ({} {}) ",
                    state.vault_entries.len(),
                    cow_count,
                    tr(state.language, "vault.cow_badge")
                ),
                palette.pill_success_style(),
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
        RecoverySubView::Partitions => render_lost_partitions(frame, rows[1], state),
        RecoverySubView::Vault => render_vault(frame, rows[1], state),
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
        Span::raw(" "),
        Span::styled(
            format!(
                " {} {} ",
                supported_carving_format_count(),
                tr(state.language, "recovery.carver.formats_badge")
            ),
            palette.pill_secondary_style(),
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

    append_mp4_repair_lines(&mut lines, state, &palette);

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
        let mut msg_lines = vec![Line::from(Span::styled(
            tr(state.language, "recovery.sessions.empty"),
            palette.muted_style(),
        ))];
        msg_lines.push(Line::from(""));
        append_ddrescue_lines(&mut msg_lines, state, &palette, inner.width as usize);
        frame.render_widget(Paragraph::new(msg_lines).wrap(Wrap { trim: false }), inner);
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

    append_mp4_repair_lines(&mut lines, state, &palette);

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
        ('-', Color::Red)
    } else if bin.non_scraped_bytes > 0 {
        ('/', Color::Cyan)
    } else if bin.non_trimmed_bytes > 0 {
        ('*', Color::Yellow)
    } else if bin.untried_bytes > 0 {
        ('?', palette.fg_muted)
    } else {
        ('+', Color::Green)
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
    if let Some(prog) = &state.ddrescue_progress {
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
            Span::styled("+ good ", Style::default().fg(Color::Green)),
            Span::styled("- bad ", Style::default().fg(Color::Red)),
            Span::styled("* trim ", Style::default().fg(Color::Yellow)),
            Span::styled("/ scrape ", Style::default().fg(Color::Cyan)),
            Span::styled("? untried", palette.muted_style()),
        ]));
    } else {
        lines.push(ddrescue_phase_strip(None, &[], lang, palette));
        lines.push(Line::from(Span::styled(
            format!("[D] {}", tr(lang, "recovery.ddrescue.title")),
            palette.muted_style(),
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

fn format_partition_source(src: PartitionDiscoverySource) -> &'static str {
    match src {
        PartitionDiscoverySource::PrimaryGpt => "Primary GPT",
        PartitionDiscoverySource::BackupGpt => "Backup GPT",
        PartitionDiscoverySource::Mbr => "MBR",
        PartitionDiscoverySource::FilesystemSignatureScan => "FS Signature",
    }
}

fn format_partition_confidence(conf: PartitionConfidence) -> &'static str {
    match conf {
        PartitionConfidence::High => "High",
        PartitionConfidence::Medium => "Med",
        PartitionConfidence::Low => "Low",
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

    let rows: Vec<Row<'_>> = filtered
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
                Cell::from(format_partition_confidence(part.confidence)),
            ])
        })
        .collect();
    let row_len = rows.len();
    drop(filtered);

    let selected = state.lost_partition_selected.min(row_len.saturating_sub(1));
    state.lost_partition_selected = selected;
    state.recovery_partitions_table_state.select(Some(selected));
    state.list_body_area = Rect::new(
        chunks[2].x,
        chunks[2].y.saturating_add(1),
        chunks[2].width,
        chunks[2].height.saturating_sub(1),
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
            Constraint::Length(6),
        ],
    )
    .header(
        Row::new(vec!["#", "Offset", "Size", "FS", "Label", "Status", "Conf"])
            .style(palette.title_style()),
    )
    .row_highlight_style(palette.highlight_style())
    .highlight_symbol("▶ ");
    frame.render_stateful_widget(table, chunks[2], &mut state.recovery_partitions_table_state);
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
        lines.push(Line::from(format!(
            "Source: {} ({})",
            report.source_path.display(),
            format_bytes(report.total_bytes)
        )));
        lines.push(Line::from(format!(
            "Scheme: {} · Backup GPT: {} · Sector: {}B",
            format_scheme_label(report.primary_scheme),
            if report.backup_gpt_valid {
                "Valid"
            } else {
                "None/Invalid"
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
                    "Partition #{} — {} ({})",
                    part.index,
                    part.filesystem,
                    format_bytes(part.size_bytes)
                ),
                palette.title_style(),
            )));
            lines.push(Line::from(format!(
                "Offset: {} (0x{:X}) · Discovery: {}",
                part.start_offset,
                part.start_offset,
                format_partition_source(part.scheme_source)
            )));
            if let Some(lbl) = &part.label {
                lines.push(Line::from(format!("Label: {lbl}")));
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
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            format!("{} ", tr(lang, "recovery.mp4_repair.title")),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("[M] {}", tr(lang, "recovery.mp4_repair.run")),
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
        lines.push(Line::from(Span::styled(
            format!(
                "  -> {} ({} tracks, {}v/{}a, {:.1}s, {})",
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
                "[Enter/c] {}  ·  [x] {}  ·  {}",
                tr(lang, "vault.restore"),
                tr(lang, "vault.prune_expired"),
                tr(lang, "vault.protect_file"),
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

    let items: Vec<ListItem<'_>> = filtered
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

    let sel = state.vault_selected.min(items.len().saturating_sub(1));
    state.vault_selected = sel;
    state.recovery_vault_list_state.select(Some(sel));
    state.list_body_area = chunks[2];
    let list = List::new(items)
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, chunks[2], &mut state.recovery_vault_list_state);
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
        lines.push(Line::from(format!("Original: {}", entry.original_path)));
        lines.push(Line::from(format!("Vault: {}", entry.vault_path)));
        lines.push(Line::from(format!("Watched Root: {}", entry.watched_root)));
        lines.push(Line::from(format!(
            "Size: {}",
            format_bytes(entry.size_bytes)
        )));
        lines.push(Line::from(format!(
            "BLAKE3: {}",
            entry.blake3_hex.chars().take(16).collect::<String>()
        )));
        lines.push(Line::from(format!(
            "Created: {}  ·  Expires: {}",
            entry.created_at.format("%Y-%m-%d %H:%M"),
            entry.expires_at.format("%Y-%m-%d %H:%M")
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "[Enter/c] {}  ·  [x] {}",
                tr(lang, "vault.restore"),
                tr(lang, "vault.prune_expired")
            ),
            Style::default().fg(palette.info),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr(lang, "vault.empty"),
            palette.muted_style(),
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
        lines.push(Line::from(Span::styled(
            format!(
                "{}: {} removed ({})",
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
