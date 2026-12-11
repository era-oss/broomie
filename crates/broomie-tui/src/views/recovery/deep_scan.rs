use broomie_core::Language;
use broomie_core::platform::OsKind;
use broomie_core::recovery::{
    ConflictPolicy, DdrescuePhase, DestinationCheck, EncryptionStatus, HeatmapBin, MediaCategory,
    PartitionScheme, PreviewKind, Recoverability, ScanCategories, ValidationLevel,
    supported_carving_format_count,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, ListItem, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane};
use crate::components::widgets::{
    compute_viewport_window, format_bytes_for, render_inline_search_bar, render_windowed_list,
    render_windowed_table, wrapped_line_count,
};
use crate::i18n::{format_number, tr, tr_fmt, tr_plural_args, tr_plural_fmt};
use crate::theme::ThemePalette;

use super::vault_forensics::{
    append_acr_stitch_lines, append_mp4_repair_lines, append_stage_abc_forensics_lines,
};
/// Renders `[R] Recovery`: 4 sub-views (`Trash & Undo`, `Snapshots`, `Deep Scan`, `Sessions & Imaging`).
use super::{
    active_drive_permission_notice, append_drive_permission_notice_lines,
    append_safe_dest_guard_lines, split_master_detail,
};

pub(super) fn render_deep_scan(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn format_encryption_label(
    status: EncryptionStatus,
    lang: broomie_core::Language,
) -> &'static str {
    match status {
        EncryptionStatus::Unencrypted => tr(lang, "gui.state.unencrypted"),
        EncryptionStatus::Luks { .. } => tr(lang, "tui.recovery.luks_locked"),
        EncryptionStatus::BitLocker => tr(lang, "tui.recovery.bitlocker_locked"),
        EncryptionStatus::FileVault => tr(lang, "tui.recovery.filevault_locked"),
        EncryptionStatus::DmCrypt => tr(lang, "tui.recovery.unlocked_dm_crypt"),
        EncryptionStatus::Unknown => tr(lang, "monitor.smart_unknown"),
    }
}

pub(super) fn format_scheme_label(
    scheme: PartitionScheme,
    lang: broomie_core::Language,
) -> &'static str {
    match scheme {
        PartitionScheme::Gpt => "GPT",
        PartitionScheme::Mbr => "MBR",
        PartitionScheme::Superfloppy => tr(lang, "tui.recovery.raw_volume"),
        PartitionScheme::Unknown => tr(lang, "monitor.smart_unknown"),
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

pub(super) fn render_deep_scan_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
        tr(state.language, "tui.recovery.all_types")
    } else if state.recovery_categories.contains(MediaCategory::Image) {
        tr(state.language, "recovery.media_cat.image")
    } else if state.recovery_categories.contains(MediaCategory::Video) {
        tr(state.language, "gui.disk.cat_videos")
    } else if state.recovery_categories.contains(MediaCategory::Audio) {
        tr(state.language, "recovery.media_cat.audio")
    } else if state.recovery_categories.contains(MediaCategory::Document) {
        tr(state.language, "gui.disk.docs")
    } else {
        tr(state.language, "gui.disk.cat_archives")
    };
    let policy_lbl = match state.recovery_conflict_policy {
        ConflictPolicy::Rename => tr(state.language, "tui.recovery.rename"),
        ConflictPolicy::Skip => tr(state.language, "tui.recovery.skip"),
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
                    format!(
                        "{prefix}{} ({})",
                        drv.name,
                        format_bytes_for(state.language, drv.total_bytes)
                    ),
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
                        tr_plural_args(state.language, "tui_p.count_files", r.child_count, &[])
                    } else {
                        tr(state.language, "disk.kind_file").to_string()
                    };
                    Row::new(vec![
                        Cell::from(marker.to_string()),
                        Cell::from(format!("{indent}{icon}{}", r.name)),
                        Cell::from(count_or_type),
                        Cell::from(format_bytes_for(state.language, r.size_bytes)),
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
                format_bytes_for(state.language, prog.bytes_scanned),
                format_bytes_for(state.language, prog.total_bytes)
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
                Cell::from(format_bytes_for(state.language, cand.size_bytes)),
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
        tr(state.language, "privacy_domains.sort_name"),
        tr(state.language, "gui.disk.type"),
        tr(state.language, "cleaner.size"),
        tr(state.language, "tui.recovery.score"),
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

pub(super) fn render_deep_scan_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
        tr(state.language, "tui.recovery.candidate"),
        tr(state.language, "tui.recovery.recoverability"),
        tr(state.language, "tui.recovery.export_dest"),
        tr(state.language, "tui.recovery.unsupported"),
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
                format_bytes_for(state.language, cand.size_bytes)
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
                        tr_fmt(
                            state.language,
                            "tui.recovery.png_thumbnail_x_bytes",
                            &[
                                ("0", &preview.width.unwrap_or(0).to_string()),
                                ("1", &preview.height.unwrap_or(0).to_string()),
                                ("2", &format_number(state.language, preview.data.len())),
                            ],
                        ),
                        Style::default().fg(palette.info),
                    )));
                }
                PreviewKind::TextSnippet | PreviewKind::HexDump => {
                    let kind_lbl = match preview.kind {
                        PreviewKind::HexDump => tr(state.language, "tui.recovery.hex_preview"),
                        _ => tr(state.language, "tui.recovery.text_preview"),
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

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_sessions_imaging(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_sessions_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
                    "{} · {} ({})",
                    s.id,
                    s.source_path,
                    tr_plural_args(
                        state.language,
                        "tui_p.count_items",
                        usize::try_from(s.candidate_count).unwrap_or(usize::MAX),
                        &[],
                    )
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

pub(super) fn render_imaging_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
        lines.push(Line::from(tr_fmt(
            state.language,
            "tui.recovery.progress_unreadable",
            &[
                ("0", &format_bytes_for(state.language, prog.bytes_done)),
                ("1", &format_bytes_for(state.language, prog.total_bytes)),
                (
                    "2",
                    &format_bytes_for(state.language, prog.bytes_unreadable),
                ),
            ],
        )));
    } else if let Some(summary) = &state.recovery_image_summary {
        let (lbl_img, lbl_written) = (
            tr(state.language, "tui.recovery.image"),
            tr(state.language, "radar.col_written"),
        );
        lines.push(Line::from(format!(
            "{lbl_img}: {} -> {}",
            summary.source_path.display(),
            summary.image_path.display()
        )));
        lines.push(Line::from(format!(
            "{lbl_written}: {} · {}: {}",
            format_bytes_for(state.language, summary.bytes_written),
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
            tr(state.language, "tui.recovery.encryption"),
            tr(state.language, "tui.recovery.layout"),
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

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn ddrescue_phase_strip(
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

pub(super) fn heatmap_bin_char_and_color(
    bin: &HeatmapBin,
    palette: &ThemePalette,
) -> (char, Color) {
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

pub(super) fn render_heatmap_spans(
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

pub(super) fn append_ddrescue_lines(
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
        .unwrap_or_else(|| tr(lang, "tools.off").to_string());
    let alloc_lbl = if state.ddrescue_allocated_only {
        tr(lang, "tui.agents.on")
    } else {
        tr(lang, "tui.agents.off")
    };
    lines.push(Line::from(Span::styled(
        tr_fmt(
            lang,
            "tui_m.rec_ddrescue_alloc_fill",
            &[
                ("lbl", tr(lang, "ddrescue.thermal_pause_label")),
                ("thermal", &thermal_cfg),
                ("alloc", alloc_lbl),
                ("fill", &state.ddrescue_fill_marker),
            ],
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
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.rec_ddrescue_stats",
            &[
                ("rescued", &format_bytes_for(lang, prog.bytes_rescued)),
                ("total", &format_bytes_for(lang, prog.total_bytes)),
                ("bad", &format_bytes_for(lang, prog.bytes_bad)),
                ("trim", &format_bytes_for(lang, prog.bytes_non_trimmed)),
                ("scrape", &format_bytes_for(lang, prog.bytes_non_scraped)),
                ("untried", &format_bytes_for(lang, prog.bytes_non_tried)),
            ],
        )));
    } else if let Some(summary) = &state.ddrescue_summary {
        let active = summary.completed.then_some(DdrescuePhase::Finished);
        lines.push(ddrescue_phase_strip(
            active,
            &summary.phases_completed,
            lang,
            palette,
        ));
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.rec_ddrescue_done_stats",
            &[
                ("rescued", &format_bytes_for(lang, summary.bytes_rescued)),
                ("total", &format_bytes_for(lang, summary.total_bytes)),
                ("bad", &format_bytes_for(lang, summary.bytes_bad)),
                ("retries", &summary.retries_performed.to_string()),
            ],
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
            Span::styled(
                tr(lang, "tui_m.rec_ddrescue_legend_good"),
                Style::default().fg(palette.success),
            ),
            Span::styled(
                tr(lang, "tui_m.rec_ddrescue_legend_bad"),
                Style::default().fg(palette.danger),
            ),
            Span::styled(
                tr(lang, "tui_m.rec_ddrescue_legend_trim"),
                Style::default().fg(palette.warning),
            ),
            Span::styled(
                tr(lang, "tui_m.rec_ddrescue_legend_scrape"),
                Style::default().fg(palette.info),
            ),
            Span::styled(
                tr(lang, "tui_m.rec_ddrescue_legend_untried"),
                palette.muted_style(),
            ),
        ]));
    } else {
        lines.push(ddrescue_phase_strip(None, &[], lang, palette));
        lines.push(Line::from(Span::styled(
            tr_fmt(
                lang,
                "tui_m.rec_ddrescue_idle_hint",
                &[
                    ("title", tr(lang, "recovery.ddrescue.title")),
                    ("retries", &state.ddrescue_max_retries.to_string()),
                ],
            ),
            palette.muted_style(),
        )));
    }
    let dom_badge = if state.ddrescue_use_domain_map {
        tr(lang, "tui.agents.on")
    } else {
        tr(lang, "tui.agents.off")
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
            tr_fmt(
                lang,
                "tui_m.rec_ddrescue_domain_summary",
                &[
                    ("lbl", tr(lang, "ddrescue.domain_map_path")),
                    ("path", &path.display().to_string()),
                    (
                        "ranges",
                        &tr_plural_args(lang, "tui_p.count_ranges", *range_count, &[]),
                    ),
                    ("dom", &format_bytes_for(lang, *domain_bytes)),
                    ("total", &format_bytes_for(lang, *total_bytes)),
                ],
            ),
            palette.muted_style(),
        )));
    }
    if let Some(fill) = &state.ddrescue_last_fill_report {
        lines.push(Line::from(Span::styled(
            format!(
                "  {}",
                tr_plural_fmt(
                    lang,
                    "tui_p.ddrescue_fill_mode_done",
                    fill.bad_ranges_filled,
                    &[("sectors", &fill.bad_ranges_filled.to_string())],
                )
            ),
            Style::default().fg(palette.success),
        )));
    }
}
