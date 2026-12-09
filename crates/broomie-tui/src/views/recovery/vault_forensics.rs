use broomie_core::recovery::{
    EncryptedContainerKind, LostPartitionStatus, MdatStrategy, PartitionConfidence,
    PartitionDiscoverySource, VirtualRaidLevel,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Cell, ListItem, Paragraph, Row, Table, Wrap};

use crate::app::{AppState, FocusPane};
use crate::components::widgets::{
    LayoutTier, compute_viewport_window, format_bytes_for, render_inline_search_bar,
    render_windowed_list, render_windowed_table, truncate_display,
};
use crate::i18n::{format_date, format_datetime, tr, tr_fmt, tr_plural_args, tr_plural_fmt};
use crate::theme::ThemePalette;

/// Renders `[R] Recovery`: 4 sub-views (`Trash & Undo`, `Snapshots`, `Deep Scan`, `Sessions & Imaging`).
use super::deep_scan::format_scheme_label;
use super::split_master_detail;

pub(super) fn render_lost_partitions(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn format_partition_source(
    src: PartitionDiscoverySource,
    lang: broomie_core::Language,
) -> &'static str {
    match src {
        PartitionDiscoverySource::PrimaryGpt => tr(lang, "gui.rec_img.primary_gpt"),
        PartitionDiscoverySource::BackupGpt => "Backup GPT",
        PartitionDiscoverySource::Mbr => "MBR",
        PartitionDiscoverySource::FilesystemSignatureScan => tr(lang, "tui.recovery.fs_signature"),
    }
}

pub(super) fn format_partition_confidence(
    conf: PartitionConfidence,
    lang: broomie_core::Language,
) -> &'static str {
    match conf {
        PartitionConfidence::High => tr(lang, "uninstaller.bcu_high"),
        PartitionConfidence::Medium => tr(lang, "tui_m.rec_conf_med"),
        PartitionConfidence::Low => tr(lang, "uninstaller.bcu_low"),
    }
}

fn format_virtual_raid_level(level: VirtualRaidLevel) -> &'static str {
    match level {
        VirtualRaidLevel::Raid0 => "RAID 0",
        VirtualRaidLevel::Raid1 => "RAID 1",
        VirtualRaidLevel::Raid5 => "RAID 5",
        VirtualRaidLevel::Raid6 => "RAID 6",
        VirtualRaidLevel::Raid10 => "RAID 10",
    }
}

pub(super) fn render_partitions_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
                Cell::from(format_bytes_for(lang, part.size_bytes)),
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
        tr(lang, "tui.recovery.offset"),
        tr(lang, "tui_m.rec_col_size_short"),
        tr(lang, "tui.recovery.label"),
        tr(lang, "gui.sort.status"),
        tr(lang, "tui.recovery.conf"),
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

pub(super) fn render_partitions_inspector(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
            tr(lang, "gui.filter.source"),
            tr(lang, "tui.recovery.scheme"),
            tr(lang, "tui.recovery.valid"),
            tr(lang, "tui.recovery.none_invalid"),
            tr(lang, "tui.recovery.sector"),
            tr(lang, "tui.recovery.partition"),
            tr(lang, "tui.recovery.offset"),
            tr(lang, "tui.recovery.discovery"),
            tr(lang, "tui.recovery.label"),
        );
        lines.push(Line::from(format!(
            "{lbl_src}: {} ({})",
            report.source_path.display(),
            format_bytes_for(lang, report.total_bytes)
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
                    format_bytes_for(lang, part.size_bytes)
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

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn append_mp4_repair_lines(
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
            tr_fmt(
                lang,
                "tui_m.rec_mp4_repaired_row",
                &[
                    ("out", &rep.output_path.display().to_string()),
                    ("tracks", &rep.reference_tracks.to_string()),
                    ("v", &rep.reconstructed_video_samples.to_string()),
                    ("a", &rep.reconstructed_audio_samples.to_string()),
                    ("secs", &format!("{:.1}", rep.estimated_duration_secs)),
                    ("bytes", &format_bytes_for(lang, rep.bytes_written)),
                    ("streams", &streams),
                    ("drift", &drift),
                ],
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

pub(super) fn append_snapper_lines(
    lines: &mut Vec<Line<'static>>,
    state: &AppState,
    palette: &ThemePalette,
) {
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

pub(super) fn append_encrypted_unlock_lines(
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

pub(super) fn append_acr_stitch_lines(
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
                    "tui_m.acr_gops_stitched_join",
                    &[
                        (
                            "gops",
                            &tr_plural_args(
                                lang,
                                "tui_p.acr_gop_clusters",
                                rep.gop_clusters_linked,
                                &[],
                            ),
                        ),
                        (
                            "streams",
                            &tr_plural_args(
                                lang,
                                "tui_p.acr_output_files",
                                rep.output_files.len(),
                                &[],
                            ),
                        ),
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

pub(super) fn append_virtual_raid_lines(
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
            tr_fmt(
                lang,
                "tui_m.rec_raid_session",
                &[("lbl", tr(lang, "radar.field_session")), ("sid", sid)],
            ),
            Style::default().fg(palette.info),
        )));
    }
    if let Some(insp) = &state.virtual_raid_inspection {
        lines.push(Line::from(format!(
            "  {}: {} · {}: {}/{} ({})",
            tr(lang, "raid.level"),
            format_virtual_raid_level(insp.level),
            tr(lang, "raid.members"),
            insp.present_members,
            insp.total_members,
            format_bytes_for(lang, insp.logical_size_bytes),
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

pub(super) fn append_stage_abc_forensics_lines(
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
                        ("bytes", &format_bytes_for(lang, entry.corrupted_bytes)),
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
            "  {} -> {} ({}, {})",
            plan.device_id,
            plan.dest_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string()),
            format_bytes_for(lang, plan.total_bytes),
            tr_plural_args(lang, "tui_p.count_items", plan.items.len(), &[]),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            format!("  {}", tr(lang, "evac.empty")),
            palette.muted_style(),
        )));
    }
    if let Some(summary) = &state.evacuation_summary {
        let dest_s = summary.dest_dir.display().to_string();
        let bytes_s = format_bytes_for(lang, summary.bytes_copied);
        lines.push(Line::from(Span::styled(
            format!(
                "  {}",
                tr_plural_fmt(
                    lang,
                    "tui_p.evac_done",
                    summary.files_copied,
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
        tr(lang, "tui.agents.on")
    } else {
        tr(lang, "tui.agents.off")
    };
    let nsrl_skipped = state
        .nsrl_filter_report
        .as_ref()
        .map(|r| {
            format!(
                " ({})",
                tr_plural_fmt(
                    lang,
                    "tui_p.nsrl_skipped_count",
                    r.skipped_known_good,
                    &[("count", &r.skipped_known_good.to_string())],
                )
            )
        })
        .unwrap_or_default();
    lines.push(Line::from(format!(
        "[b] {}: {nsrl_state}{nsrl_skipped} · [n] {} ({})",
        tr(lang, "nsrl.skip_toggle"),
        tr(lang, "carver_rules.reload_btn"),
        tr_plural_fmt(
            lang,
            "tui_p.carver_rules_custom_count",
            state.external_carving_rules_count,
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
            tr_plural_fmt(
                lang,
                "tui_p.forensics_keyword_hits",
                kw.hits.len(),
                &[
                    ("count", &kw.hits.len().to_string()),
                    ("bytes", &format_bytes_for(lang, kw.bytes_searched)),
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

pub(super) fn render_vault(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_vault_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
            tr_fmt(
                lang,
                "tui.recovery.enter_c_x_p_o",
                &[
                    ("0", tr(lang, "vault.restore")),
                    ("1", tr(lang, "vault.prune_expired")),
                    ("2", tr(lang, "vault.protect_file")),
                ],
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
                        "({} · {} {})",
                        format_bytes_for(lang, entry.size_bytes),
                        tr(lang, "tui_m.rec_exp_short"),
                        format_date(lang, entry.expires_at),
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

pub(super) fn render_vault_inspector(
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
            tr(lang, "tui.recovery.original"),
            tr(lang, "tui_m.rec_tier_vault"),
            tr(lang, "tui.recovery.watched_root"),
            tr(lang, "cleaner.size"),
            tr(lang, "gui.detail.created"),
            tr(lang, "tui.recovery.expires"),
        );
        lines.push(Line::from(format!("{lbl_orig}: {}", entry.original_path)));
        lines.push(Line::from(format!("{lbl_vault}: {}", entry.vault_path)));
        lines.push(Line::from(format!("{lbl_root}: {}", entry.watched_root)));
        lines.push(Line::from(format!(
            "{lbl_sz}: {}",
            format_bytes_for(lang, entry.size_bytes)
        )));
        lines.push(Line::from(format!(
            "BLAKE3: {}",
            entry.blake3_hex.chars().take(16).collect::<String>()
        )));
        lines.push(Line::from(format!(
            "{lbl_created}: {}  ·  {lbl_exp}: {}",
            format_datetime(lang, entry.created_at),
            format_datetime(lang, entry.expires_at),
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            tr_fmt(
                lang,
                "tui.recovery.enter_c_x_p_protect",
                &[
                    ("0", tr(lang, "vault.restore")),
                    ("1", tr(lang, "vault.prune_expired")),
                    ("2", &state.recovery_restore_dest.display().to_string()),
                ],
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
                format_bytes_for(lang, restore.bytes_written)
            ),
            Style::default().fg(palette.success),
        )));
    }
    if let Some(prune) = &state.last_vault_prune {
        let removed_lbl = tr(lang, "tui.recovery.removed");
        lines.push(Line::from(Span::styled(
            format!(
                "{}: {} {removed_lbl} ({})",
                tr(lang, "vault.prune_expired"),
                prune.removed_count,
                format_bytes_for(lang, prune.freed_bytes)
            ),
            Style::default().fg(palette.info),
        )));
    }

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}

pub(super) fn render_quarantine(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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

pub(super) fn render_quarantine_master(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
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
                    format_bytes_for(lang, entry.size_bytes),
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

pub(super) fn render_quarantine_inspector(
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
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.rec_quarantine_field_line",
            &[
                ("lbl", tr(lang, "cleaner.path")),
                ("val", &entry.original_path),
            ],
        )));
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.rec_quarantine_blob_line",
            &[("path", &entry.quarantine_path)],
        )));
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.rec_quarantine_size_rule",
            &[
                ("size_lbl", tr(lang, "cleaner.size")),
                ("bytes", &format_bytes_for(lang, entry.size_bytes)),
                ("rule_lbl", tr(lang, "quarantine.rule_label")),
                ("rule", &entry.rule_id),
                ("sev", &entry.severity),
            ],
        )));
        lines.push(Line::from(tr_fmt(
            lang,
            "tui_m.rec_quarantine_field_line",
            &[
                ("lbl", tr(lang, "modal.elevate_reason")),
                ("val", &entry.reason),
            ],
        )));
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

    crate::views::render_inspector_paragraph(frame, inner, lines, state, None);
}
