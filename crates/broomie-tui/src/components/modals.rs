use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, Wrap,
};

use crate::action::Action;
use crate::app::{
    AppState, ConfirmAction, LogsJobsOverlayTab, StatusLevel, TabId, ToolsSubView, clamp_index,
    format_elapsed_compact,
};
use crate::components::widgets::{
    compute_viewport_window, display_width, format_bytes_for, format_elevation_tool_label, glyphs,
    render_windowed_table, truncate_display, wrapped_line_count,
};
use crate::i18n::{format_datetime_secs, format_number, tr, tr_fmt, tr_plural, tr_plural_fmt};
use crate::theme::ThemePalette;

/// Renders whichever modal or overlay is currently open on top of a dimmed backdrop scrim.
pub fn render_active_overlays(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if state.show_logs_jobs_overlay {
        render_logs_jobs_overlay(frame, area, state);
    }
    if state.show_llm_overlay {
        crate::views::tools::llm_overlay::render_llm_profiles_overlay(frame, area, state);
    }
    if state.show_policy_envelope_overlay {
        crate::views::tools::policy_envelope_overlay::render_policy_envelopes_overlay(
            frame, area, state,
        );
    }
    if state.show_help {
        render_help_overlay(frame, area, state);
        return;
    }
    if state.command_palette.is_some() {
        render_command_palette(frame, area, state);
        return;
    }
    if state.prompt_modal.is_some() {
        render_prompt_modal(frame, area, state);
        return;
    }
    if state.running_apps_modal.is_some() {
        render_running_apps_blocker_modal(frame, area, state);
        return;
    }
    if state.elevation_modal.is_some() {
        render_elevation_modal(frame, area, state);
        return;
    }
    if state.confirm_modal.is_some() {
        render_confirm_modal(frame, area, state);
    }
}

fn apply_backdrop_scrim(frame: &mut Frame<'_>, area: Rect, palette: &ThemePalette) {
    let buf = frame.buffer_mut();
    for y in area.y..area.bottom() {
        for x in area.x..area.right() {
            let cell = &mut buf[(x, y)];
            cell.set_fg(palette.fg_muted);
            cell.set_bg(palette.scrim);
            cell.modifier.insert(Modifier::DIM);
        }
    }
}

fn adaptive_modal_rect(area: Rect, percent_x: u16, percent_y: u16, min_w: u16, min_h: u16) -> Rect {
    if area.width == 0 || area.height == 0 {
        return Rect::default();
    }
    let max_w = if area.width > 4 {
        area.width.saturating_sub(2)
    } else {
        area.width
    };
    let max_h = if area.height > 4 {
        area.height.saturating_sub(2)
    } else {
        area.height
    };
    let w = ((area.width as u32 * percent_x as u32) / 100) as u16;
    let h = ((area.height as u32 * percent_y as u32) / 100) as u16;
    let width = w.max(min_w).min(max_w).max(1);
    let height = h.max(min_h).min(max_h).max(1);
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect::new(x, y, width, height)
}

fn render_modal_button_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    buttons: Vec<(Span<'static>, Option<Action>)>,
    bg_style: Style,
    out_areas: &mut Vec<(Action, Rect)>,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let mut cur_x = area.x;
    let mut cur_y = area.y;
    let mut spans = Vec::with_capacity(buttons.len());
    for (span, opt_action) in buttons {
        let w = (display_width(&span.content) as u16).max(1);
        if cur_x > area.x && cur_x.saturating_add(w) > area.right() {
            cur_y = cur_y.saturating_add(1);
            cur_x = area.x;
        }
        if cur_y < area.bottom() {
            let hit_w = w.min(area.right().saturating_sub(cur_x));
            if let Some(action) = opt_action
                && hit_w > 0
            {
                out_areas.push((action, Rect::new(cur_x, cur_y, hit_w, 1)));
            }
            cur_x = cur_x.saturating_add(w);
        }
        spans.push(span);
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans))
            .wrap(Wrap { trim: false })
            .style(bg_style),
        area,
    );
}

fn render_running_apps_blocker_modal(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let Some(modal) = &state.running_apps_modal else {
        return;
    };
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 76, 62, 56, 12);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(palette.warning))
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "tui.blocker.modal_title")),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        state.modal_popup_area = popup;
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(2)])
        .split(inner);

    let has_groups = !modal.report.groups.is_empty();
    let selected = clamp_index(modal.selected_group, modal.report.groups.len());
    let items: Vec<ListItem<'_>> = modal
        .report
        .groups
        .iter()
        .enumerate()
        .map(|(i, group)| {
            let pid_count = group.processes.len();
            let bytes = format_bytes_for(state.language, group.total_affected_bytes);
            let status_note = group
                .non_terminable_reason
                .as_deref()
                .map(|r| format!(" [{r}]"))
                .unwrap_or_default();
            let line = tr_plural_fmt(
                state.language,
                "tui_p.running_app_pids",
                pid_count,
                &[
                    ("name", &group.display_name),
                    ("bytes", &bytes),
                    ("note", &status_note),
                ],
            );
            let style = if i == selected {
                palette.highlight_style()
            } else if !group.terminable {
                Style::default().fg(palette.warning)
            } else {
                palette.elevated_surface_style()
            };
            ListItem::new(truncate_display(
                &line,
                chunks[0].width.saturating_sub(2) as usize,
            ))
            .style(style)
        })
        .collect();
    frame.render_widget(
        List::new(items).style(palette.elevated_surface_style()),
        chunks[0],
    );

    let hint_bar = tr(state.language, "tui.blocker.hint_bar");
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            truncate_display(hint_bar, chunks[1].width as usize),
            palette.pill_secondary_style(),
        )))
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style()),
        chunks[1],
    );
    state.modal_popup_area = popup;
    if has_groups {
        state.modal_list_area = chunks[0];
    }
}

fn render_prompt_modal(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let Some(prompt) = &state.prompt_modal else {
        return;
    };
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 70, 34, 52, 9);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", prompt.title),
            palette.title_style(),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        state.modal_popup_area = popup;
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(2),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new(prompt.hint.clone())
            .wrap(Wrap { trim: false })
            .style(palette.muted_style()),
        chunks[0],
    );

    let raw = prompt.value();
    let display = if prompt.masked {
        "•".repeat(raw.chars().count())
    } else {
        raw.to_string()
    };
    let cursor = prompt.visual_cursor();
    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_style(palette.focused_border_style())
        .style(palette.elevated_surface_style());
    frame.render_widget(
        Paragraph::new(display)
            .block(input_block)
            .style(Style::default().fg(palette.fg)),
        chunks[1],
    );
    if chunks[1].width > 2 && chunks[1].height >= 3 {
        let max_cx = chunks[1].width.saturating_sub(3) as usize;
        let cx = chunks[1].x + 1 + (cursor.min(max_cx)) as u16;
        let cy = chunks[1].y + 1;
        frame.set_cursor_position((cx, cy));
    }

    let (ok_lbl, cancel_lbl) = (
        tr(state.language, "tui.modal.enter_submit"),
        tr(state.language, "tui.modal.esc_cancel"),
    );
    let mut modal_actions = Vec::new();
    render_modal_button_bar(
        frame,
        chunks[2],
        vec![
            (
                Span::styled(format!(" {ok_lbl} "), palette.pill_success_style()),
                Some(Action::Confirm),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(format!(" {cancel_lbl} "), palette.pill_secondary_style()),
                Some(Action::Cancel),
            ),
        ],
        palette.elevated_surface_style(),
        &mut modal_actions,
    );
    state.modal_popup_area = popup;
    state.modal_action_areas = modal_actions;
}

fn render_confirm_modal(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let Some(modal) = &state.confirm_modal else {
        return;
    };
    let palette = state.palette();
    let language = state.language;
    let uninstall_remnants_only = state.uninstall_remnants_only;
    let uninstall_keep_data = state.uninstall_keep_data;
    apply_backdrop_scrim(frame, area, &palette);

    let has_uninstall_review = state.uninstall_review.is_some();
    let is_update_modal = matches!(
        modal.action,
        ConfirmAction::ApplyUpdate
            | ConfirmAction::ForceApplyUpdate
            | ConfirmAction::UpdateAvailablePrompt
    );
    let is_empty_trash_modal = matches!(modal.action, ConfirmAction::RecoveryEmptyTrash);
    let has_bg_warning = matches!(modal.action, ConfirmAction::ApplyUpdate)
        && state.has_active_background_for_update();
    let is_basket_modal = matches!(
        modal.action,
        ConfirmAction::CleanCollectorBasket { .. } | ConfirmAction::CleanLargeFiles { .. }
    );
    let basket_has_danger = is_basket_modal
        && state
            .basket_risk_review
            .as_ref()
            .is_some_and(|r| r.any_hard_blocked() || r.has_nested_project_markers_or_truncated());
    let has_docker_volume_confirm = state.docker_volume_confirm.is_some();
    let popup = if has_uninstall_review {
        adaptive_modal_rect(area, 78, 72, 60, 16)
    } else if has_docker_volume_confirm {
        adaptive_modal_rect(area, 92, 92, 74, 21)
    } else if matches!(modal.action, ConfirmAction::ApplyOptimization(_))
        || is_update_modal
        || is_basket_modal
        || is_empty_trash_modal
    {
        adaptive_modal_rect(area, 76, 62, 58, 13)
    } else {
        adaptive_modal_rect(area, 64, 42, 54, 10)
    };
    frame.render_widget(Clear, popup);

    let is_danger_modal = matches!(
        modal.action,
        ConfirmAction::ForceApplyUpdate
            | ConfirmAction::PurgeQuarantinedFile { .. }
            | ConfirmAction::WipeFreeSpace { .. }
    ) || (matches!(modal.action, ConfirmAction::RecoveryEmptyTrash)
        && !state.empty_trash_confirm.dry_run)
        || matches!(
            &modal.action,
            ConfirmAction::RunHygieneProfile {
                profile_name,
                dry_run: false,
            } if profile_name == broomie_core::DEV_CACHE_SWEEP_PROFILE_NAME
        )
        || has_bg_warning
        || basket_has_danger
        || has_docker_volume_confirm;
    let border_color = if is_danger_modal {
        palette.danger
    } else if matches!(modal.action, ConfirmAction::UpdateAvailablePrompt) {
        palette.info
    } else {
        palette.warning
    };
    let title_color = if is_danger_modal {
        palette.danger
    } else if matches!(modal.action, ConfirmAction::UpdateAvailablePrompt) {
        palette.info
    } else {
        palette.warning
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", modal.title),
            Style::default()
                .fg(title_color)
                .add_modifier(Modifier::BOLD),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if let Some(review) = &mut state.uninstall_review {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(4),
                Constraint::Min(4),
                Constraint::Length(2),
            ])
            .split(inner);

        let mut header_lines = vec![Line::from(Span::styled(
            modal.message.clone(),
            Style::default().add_modifier(Modifier::BOLD),
        ))];
        if review.is_system_app {
            let warn_lbl = tr(language, "tui.modal.system_app_protected_guard");
            let reason = review.system_app_reason.as_deref().unwrap_or("");
            header_lines.push(Line::from(Span::styled(
                format!("! {warn_lbl}: {reason}"),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        if let Some(off) = &review.official_warning {
            header_lines.push(Line::from(Span::styled(
                format!("! {off}"),
                Style::default().fg(palette.warning),
            )));
        }
        let (sel_cnt, sel_bytes) = review.selected_leftover_totals();
        let rem_mode = if review.is_system_app {
            tr(language, "tui.modal.remnants_only_locked_system_app")
        } else if uninstall_remnants_only {
            tr(language, "tui.modal.remnants_only_keep_binary")
        } else {
            tr(language, "tui.modal.full_uninstall_leftovers")
        };
        let keep_mode = if uninstall_keep_data {
            tr(language, "tui.modal.keep_personal_data_on")
        } else {
            tr(language, "tui.modal.keep_personal_data_off")
        };
        let rem_pill = if review.is_system_app {
            rem_mode.to_string()
        } else {
            format!("[r] {rem_mode}")
        };
        header_lines.push(Line::from(vec![
            Span::styled(rem_pill, palette.pill_secondary_style()),
            Span::raw(" "),
            Span::styled(format!("[d] {keep_mode}"), palette.pill_secondary_style()),
            Span::raw(" "),
            Span::styled(
                format!(
                    "{sel_cnt}/{} ({})",
                    review.leftovers.len(),
                    format_bytes_for(language, sel_bytes)
                ),
                Style::default().fg(palette.accent),
            ),
        ]));
        frame.render_widget(
            Paragraph::new(header_lines)
                .wrap(Wrap { trim: false })
                .style(palette.elevated_surface_style()),
            chunks[0],
        );

        if review.scanning && review.leftovers.is_empty() {
            frame.render_widget(
                Paragraph::new(tr(language, "status.scanning")).style(palette.muted_style()),
                chunks[1],
            );
        } else if review.leftovers.is_empty() {
            frame.render_widget(
                Paragraph::new(tr(language, "tools.no_matching_remnants"))
                    .style(palette.muted_style()),
                chunks[1],
            );
        } else {
            let focused = clamp_index(review.selected_idx, review.leftovers.len());
            let vp_h = chunks[1].height.max(1) as usize;
            let (start, end) = compute_viewport_window(
                Some(focused),
                review.scroll_offset,
                vp_h,
                review.leftovers.len(),
            );
            review.scroll_offset = start;
            let items: Vec<ListItem<'_>> = review.leftovers[start..end]
                .iter()
                .enumerate()
                .map(|(rel, c)| {
                    let i = start + rel;
                    let mark = if c.selected { "[x]" } else { "[ ]" };
                    let tag = if c.is_personal_data {
                        tr(language, "tui.modal.data")
                    } else {
                        ""
                    };
                    let row_style = if i == focused {
                        palette.highlight_style()
                    } else {
                        palette.elevated_surface_style()
                    };
                    ListItem::new(format!(
                        "{mark} {}{} — {} ({})",
                        c.remnant.app_name,
                        tag,
                        c.remnant.path.display(),
                        format_bytes_for(language, c.remnant.size_bytes)
                    ))
                    .style(row_style)
                })
                .collect();
            frame.render_widget(
                List::new(items).style(palette.elevated_surface_style()),
                chunks[1],
            );
        }

        let toggle_hint = tr(language, "tui.modal.space_toggle_a_all");
        let has_leftover_list = !review.scanning && !review.leftovers.is_empty();
        let mut modal_actions = Vec::new();
        render_modal_button_bar(
            frame,
            chunks[2],
            vec![
                (
                    Span::styled(
                        format!(" {} ", tr(language, "modal.btn_confirm")),
                        palette.pill_success_style(),
                    ),
                    Some(Action::Confirm),
                ),
                (Span::raw(" "), None),
                (
                    Span::styled(toggle_hint, palette.pill_secondary_style()),
                    Some(Action::ToggleSelect),
                ),
                (Span::raw(" "), None),
                (
                    Span::styled(
                        format!(" {} ", tr(language, "modal.btn_cancel")),
                        palette.pill_secondary_style(),
                    ),
                    Some(Action::Cancel),
                ),
            ],
            palette.elevated_surface_style(),
            &mut modal_actions,
        );
        state.modal_popup_area = popup;
        if has_leftover_list {
            state.modal_list_area = chunks[1];
        }
        state.modal_action_areas = modal_actions;
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(2), Constraint::Length(2)])
        .split(inner);

    let mut body_text = ratatui::text::Text::from(modal.message.clone());
    if let (
        ConfirmAction::CleanCollectorBasket { .. } | ConfirmAction::CleanLargeFiles { .. },
        Some(review),
    ) = (&modal.action, &state.basket_risk_review)
    {
        body_text.lines.push(Line::from(""));
        if review.scanning {
            body_text.lines.push(Line::from(Span::styled(
                tr(state.language, "space_lens.basket_risk_scanning"),
                Style::default().fg(palette.info),
            )));
        }
        if review.any_hard_blocked() {
            body_text.lines.push(Line::from(Span::styled(
                format!(
                    "! {}",
                    tr(state.language, "space_lens.basket_risk_blocked_title")
                ),
                Style::default()
                    .fg(palette.danger)
                    .add_modifier(Modifier::BOLD),
            )));
            for rep in review
                .reports
                .iter()
                .filter(|r| r.hard_blocked_reason.is_some())
                .take(4)
            {
                if let Some(reason) = &rep.hard_blocked_reason {
                    body_text.lines.push(Line::from(Span::styled(
                        format!("  • {} ({reason})", rep.path.display()),
                        Style::default().fg(palette.danger),
                    )));
                }
            }
        }
        if review.has_nested_project_markers_or_truncated() {
            body_text.lines.push(Line::from(Span::styled(
                format!(
                    "⚠ {}",
                    tr(state.language, "space_lens.basket_risk_markers_title")
                ),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )));
            for sample in review
                .reports
                .iter()
                .flat_map(|r| {
                    r.nested_git_samples
                        .iter()
                        .chain(r.nested_env_samples.iter())
                })
                .take(5)
            {
                body_text.lines.push(Line::from(Span::styled(
                    format!("  • {}", sample.display()),
                    Style::default().fg(palette.warning),
                )));
            }
            if review.reports.iter().any(|r| r.scan_truncated) {
                body_text.lines.push(Line::from(Span::styled(
                    tr(state.language, "space_lens.basket_risk_truncated"),
                    Style::default().fg(palette.warning),
                )));
            }
            let box_mark = if review.acknowledged { "[x]" } else { "[ ]" };
            body_text.lines.push(Line::from(Span::styled(
                format!(
                    "{box_mark} [Space] {}",
                    tr(state.language, "space_lens.basket_risk_checkbox")
                ),
                Style::default()
                    .fg(if review.acknowledged {
                        palette.success
                    } else {
                        palette.warning
                    })
                    .add_modifier(Modifier::BOLD),
            )));
        }
        if review.any_cloud_placeholder() {
            let cloud_count = review
                .reports
                .iter()
                .filter(|r| r.is_cloud_placeholder)
                .count()
                .max(1);
            body_text.lines.push(Line::from(Span::styled(
                format!(
                    "ℹ {}",
                    tr_plural(state.language, "tui_p.cloud_placeholder_title", cloud_count)
                ),
                Style::default()
                    .fg(palette.info)
                    .add_modifier(Modifier::BOLD),
            )));
            body_text.lines.push(Line::from(Span::styled(
                format!(
                    "  {}",
                    tr_plural(state.language, "tui_p.cloud_placeholder_note", cloud_count)
                ),
                Style::default().fg(palette.info),
            )));
        }
        if let Some(err) = &review.error {
            body_text.lines.push(Line::from(Span::styled(
                err.clone(),
                Style::default().fg(palette.warning),
            )));
        }
    }
    if matches!(modal.action, ConfirmAction::RecoveryEmptyTrash) {
        body_text.lines.push(Line::from(""));
        if state.empty_trash_confirm.scanning {
            body_text.lines.push(Line::from(Span::styled(
                tr(state.language, "status.scanning"),
                Style::default().fg(palette.info),
            )));
        } else if !state.empty_trash_confirm.dry_run {
            let box_mark = if state.empty_trash_confirm.acknowledged {
                "[x]"
            } else {
                "[ ]"
            };
            body_text.lines.push(Line::from(Span::styled(
                format!(
                    "{box_mark} [Space] {}",
                    tr(state.language, "recovery.trash.empty_confirm_checkbox")
                ),
                Style::default()
                    .fg(if state.empty_trash_confirm.acknowledged {
                        palette.success
                    } else {
                        palette.warning
                    })
                    .add_modifier(Modifier::BOLD),
            )));
        }
    }
    if let Some(confirm) = &state.docker_volume_confirm {
        if area.height > 26 {
            body_text.lines.push(Line::from(""));
        }
        body_text.lines.push(Line::from(Span::styled(
            format!(
                "! {}",
                tr(state.language, "docker.modal_volume_danger_banner")
            ),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )));
        if confirm.unused_volumes.is_empty() {
            body_text.lines.push(Line::from(Span::styled(
                format!(
                    "! {}",
                    tr(state.language, "docker.modal_volume_unverified_warn")
                ),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            )));
        } else {
            body_text.lines.push(Line::from(Span::styled(
                tr(state.language, "docker.modal_volume_list_hdr"),
                palette.muted_style(),
            )));
            let max_vols = if area.height <= 26 { 2 } else { 4 };
            for vol in confirm.unused_volumes.iter().take(max_vols) {
                let name_lc = vol.name.to_ascii_lowercase();
                let is_agent_sandbox = name_lc.contains("agent")
                    || name_lc.contains("sandbox")
                    || name_lc.contains("kiri")
                    || name_lc.contains("claude");
                let sandbox = if is_agent_sandbox {
                    format!(" [{}]", tr(state.language, "docker.badge_agent_sandbox"))
                } else {
                    String::new()
                };
                let rt = vol.runtime_label.as_deref().unwrap_or("Docker");
                body_text.lines.push(Line::from(vec![
                    Span::raw("  • "),
                    Span::styled(
                        format!("[{rt}]"),
                        Style::default()
                            .fg(palette.info)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(
                        " {} ({}){sandbox}",
                        vol.name,
                        format_bytes_for(state.language, vol.size_bytes)
                    )),
                ]));
            }
            if confirm.unused_volumes.len() > max_vols {
                body_text.lines.push(Line::from(Span::styled(
                    format!(
                        "  {}",
                        tr_fmt(
                            state.language,
                            "docker.unused_volumes_more",
                            &[(
                                "count",
                                &(confirm.unused_volumes.len() - max_vols).to_string()
                            )],
                        )
                    ),
                    palette.muted_style(),
                )));
            }
        }
        let box_mark = if confirm.acknowledged { "[x]" } else { "[ ]" };
        body_text.lines.push(Line::from(Span::styled(
            format!(
                "{box_mark} [Space] {}",
                tr(state.language, "docker.tui_volume_ack_checkbox")
            ),
            Style::default()
                .fg(if confirm.acknowledged {
                    palette.success
                } else {
                    palette.danger
                })
                .add_modifier(Modifier::BOLD),
        )));
    }
    if state.pending_confirm_elevated_permanent {
        body_text.lines.push(Line::from(""));
        body_text.lines.push(Line::from(Span::styled(
            format!(
                "! {}",
                tr(state.language, "clean.confirm.elevated_permanent_title")
            ),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )));
    }
    if let Some((level, badge)) = state.confirm_modal_elevation_badge() {
        let badge_style = match level {
            StatusLevel::Success => palette.pill_success_style(),
            StatusLevel::Info => palette.pill_accent_style(),
            _ => palette.pill_warning_style(),
        };
        let prefix = if level == StatusLevel::Success {
            "✓ "
        } else {
            "• "
        };
        body_text.lines.push(Line::from(""));
        body_text.lines.push(Line::from(Span::styled(
            format!(" {prefix}{badge} "),
            badge_style,
        )));
    }
    let body = Paragraph::new(body_text)
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style());
    frame.render_widget(body, chunks[0]);

    let footer_buttons: Vec<(Span<'static>, Option<Action>)> = match modal.action {
        ConfirmAction::UpdateAvailablePrompt => {
            let key = if state.update_install_target.supports_in_app_update() {
                "update.tui_popup_actions"
            } else {
                "update.tui_external_popup_actions"
            };
            vec![(
                Span::styled(
                    format!(" {} ", tr(state.language, key)),
                    palette.pill_accent_style(),
                ),
                Some(Action::Confirm),
            )]
        }
        ConfirmAction::ForceApplyUpdate => vec![
            (
                Span::styled(
                    format!(" [Enter/y] {} ", tr(state.language, "update.force_btn")),
                    palette.pill_danger_style(),
                ),
                Some(Action::Confirm),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.btn_cancel")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::Cancel),
            ),
        ],
        ConfirmAction::ApplyUpdate => vec![
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.btn_confirm")),
                    if has_bg_warning {
                        palette.muted_style()
                    } else {
                        palette.pill_success_style()
                    },
                ),
                Some(Action::Confirm),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(
                    format!(" [f] {} ", tr(state.language, "update.force_btn")),
                    if has_bg_warning {
                        palette.pill_danger_style()
                    } else {
                        palette.pill_warning_style()
                    },
                ),
                Some(Action::ConfirmForceUpdate),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.btn_cancel")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::Cancel),
            ),
        ],
        ConfirmAction::RecoveryEmptyTrash => {
            if state.empty_trash_confirm.dry_run {
                let dry_btn = tr(state.language, "tui.modal.empty_trash_dry_run_confirm");
                let ready = !state.empty_trash_confirm.scanning;
                vec![
                    (
                        Span::styled(
                            format!(" {dry_btn} "),
                            if ready {
                                palette.pill_accent_style()
                            } else {
                                palette.muted_style()
                            },
                        ),
                        ready.then_some(Action::Confirm),
                    ),
                    (Span::raw("  "), None),
                    (
                        Span::styled(
                            format!(" {} ", tr(state.language, "modal.btn_cancel")),
                            palette.pill_secondary_style(),
                        ),
                        Some(Action::Cancel),
                    ),
                ]
            } else {
                let danger_btn = tr(state.language, "tui.modal.enter_y_empty_trash_permanently");
                let ready =
                    !state.empty_trash_confirm.scanning && state.empty_trash_confirm.acknowledged;
                vec![
                    (
                        Span::styled(
                            format!(" {danger_btn} "),
                            if ready {
                                palette.pill_danger_style()
                            } else {
                                palette.muted_style()
                            },
                        ),
                        ready.then_some(Action::Confirm),
                    ),
                    (Span::raw("  "), None),
                    (
                        Span::styled(
                            format!(" {} ", tr(state.language, "modal.btn_cancel")),
                            palette.pill_secondary_style(),
                        ),
                        Some(Action::Cancel),
                    ),
                ]
            }
        }
        ConfirmAction::CleanCollectorBasket { ref items }
        | ConfirmAction::CleanLargeFiles { ref items } => {
            let blocked_or_pending = state.basket_risk_review.as_ref().is_some_and(|r| {
                r.scanning
                    || !r.is_ready_for(items)
                    || r.all_hard_blocked(items)
                    || (r.requires_acknowledgment() && !r.acknowledged)
            });
            vec![
                (
                    Span::styled(
                        format!(" {} ", tr(state.language, "modal.btn_confirm")),
                        if blocked_or_pending {
                            palette.muted_style()
                        } else if basket_has_danger {
                            palette.pill_danger_style()
                        } else {
                            palette.pill_success_style()
                        },
                    ),
                    (!blocked_or_pending).then_some(Action::Confirm),
                ),
                (Span::raw("  "), None),
                (
                    Span::styled(
                        format!(" {} ", tr(state.language, "modal.btn_cancel")),
                        palette.pill_secondary_style(),
                    ),
                    Some(Action::Cancel),
                ),
            ]
        }
        ConfirmAction::QuitBlockingAndRetry { .. } => vec![
            (
                Span::styled(
                    format!(
                        " [Enter/y] {} ",
                        tr(state.language, "locks.modal_confirm_btn")
                    ),
                    palette.pill_warning_style(),
                ),
                Some(Action::Confirm),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(
                    format!(" [Esc/n] {} ", tr(state.language, "locks.modal_skip_btn")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::Cancel),
            ),
        ],
        ConfirmAction::PurgeQuarantinedFile { .. } => vec![
            (
                Span::styled(
                    format!(" [Enter/y] {} ", tr(state.language, "quarantine.purge_btn")),
                    palette.pill_danger_style(),
                ),
                Some(Action::Confirm),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.btn_cancel")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::Cancel),
            ),
        ],
        ConfirmAction::RestoreQuarantinedFile { .. } => vec![
            (
                Span::styled(
                    format!(
                        " [Enter/y] {} ",
                        tr(state.language, "quarantine.restore_btn")
                    ),
                    palette.pill_warning_style(),
                ),
                Some(Action::Confirm),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.btn_cancel")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::Cancel),
            ),
        ],
        ConfirmAction::QuarantineFile { .. } => vec![
            (
                Span::styled(
                    format!(
                        " [Enter/y] {} ",
                        tr(state.language, "quarantine.quarantine_btn")
                    ),
                    palette.pill_warning_style(),
                ),
                Some(Action::Confirm),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.btn_cancel")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::Cancel),
            ),
        ],
        ConfirmAction::CleanSelected | ConfirmAction::CleanExplicitItems { .. }
            if state.docker_volume_confirm.is_some() =>
        {
            let (rem, ready) = state
                .docker_volume_confirm
                .as_ref()
                .map_or((0, false), |c| (c.remaining_secs(), c.is_ready()));
            let confirm_label = if rem > 0 {
                format!(
                    " {} ",
                    tr_fmt(
                        state.language,
                        "docker.tui_countdown_wait",
                        &[("secs", &rem.to_string())],
                    )
                )
            } else {
                format!(
                    " [Enter/y] {} ",
                    tr(state.language, "docker.tui_countdown_ready")
                )
            };
            vec![
                (
                    Span::styled(
                        confirm_label,
                        if ready {
                            palette.pill_danger_style()
                        } else {
                            palette.muted_style()
                        },
                    ),
                    ready.then_some(Action::Confirm),
                ),
                (Span::raw("  "), None),
                (
                    Span::styled(
                        format!(" {} ", tr(state.language, "modal.btn_cancel")),
                        palette.pill_secondary_style(),
                    ),
                    Some(Action::Cancel),
                ),
            ]
        }
        _ => vec![
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.btn_confirm")),
                    palette.pill_success_style(),
                ),
                Some(Action::Confirm),
            ),
            (Span::raw("  "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.btn_cancel")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::Cancel),
            ),
        ],
    };
    let mut modal_actions = Vec::new();
    render_modal_button_bar(
        frame,
        chunks[1],
        footer_buttons,
        palette.elevated_surface_style(),
        &mut modal_actions,
    );
    state.modal_popup_area = popup;
    state.modal_action_areas = modal_actions;
}

fn render_elevation_modal(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let Some(modal) = &state.elevation_modal else {
        return;
    };
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 76, 64, 72, 18);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(palette.warning))
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "modal.elevate_title")),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let warn_line = if modal.mode == broomie_core::DeletionMode::Trash
        && modal.allow_permanent_for_elevated
        && !modal.elevated_items.is_empty()
    {
        let trash_count = modal
            .items
            .iter()
            .filter(|i| {
                i.requires_elevation.is_none()
                    && !matches!(
                        i.method,
                        broomie_core::cleaners::CleanMethod::CloudDehydrate
                    )
            })
            .count();
        let msg = if trash_count > 0 {
            let elev_clause = tr_plural_fmt(
                state.language,
                "tui_p.elev_trash_mixed_elev_clause",
                modal.elevated_items.len(),
                &[],
            );
            let user_clause = tr_plural_fmt(
                state.language,
                "tui_p.elev_trash_mixed_user_clause",
                trash_count,
                &[],
            );
            tr_fmt(
                state.language,
                "tui_m.elev_trash_mixed_warning_join",
                &[("elev_clause", &elev_clause), ("user_clause", &user_clause)],
            )
        } else {
            tr_plural_fmt(
                state.language,
                "tui_p.elev_trash_only_warning",
                modal.elevated_items.len(),
                &[],
            )
        };
        Some(Line::from(Span::styled(
            format!("! {msg}"),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        )))
    } else {
        None
    };

    let warn_h: u16 = if let Some(ref line) = warn_line {
        let needed = wrapped_line_count(std::slice::from_ref(line), inner.width) as u16;
        let max_warn = inner.height.saturating_sub(4).max(1);
        needed.max(1).min(max_warn)
    } else {
        0
    };

    let remaining_h = inner.height.saturating_sub(warn_h);
    let pwd_h: u16 = if modal.password_supported {
        if remaining_h >= 9 { 3 } else { 1 }
    } else {
        0
    };
    let err_h: u16 = if modal.error_message.is_some() {
        if remaining_h >= 11 { 2 } else { 1 }
    } else {
        0
    };
    let footer_h: u16 = if remaining_h >= 10 { 2 } else { 1 };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(2),
            Constraint::Length(warn_h),
            Constraint::Length(pwd_h),
            Constraint::Length(err_h),
            Constraint::Length(footer_h),
        ])
        .split(inner);

    let cmd = if modal.elevated_items.len() > 1 {
        modal
            .elevated_items
            .iter()
            .map(|(_, p)| {
                if modal.entering_password {
                    p.display_target_command()
                } else {
                    p.display_command()
                }
            })
            .collect::<Vec<_>>()
            .join(" && ")
    } else if modal.entering_password {
        modal.plan.display_target_command()
    } else {
        modal.plan.display_command()
    };

    let compact_summary = chunks[0].height <= 6;
    let mut lines = Vec::new();
    if modal.items.len() > 1 {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_batch")),
                palette.muted_style(),
            ),
            Span::styled(
                format!(
                    "{} {} ({} {})",
                    modal.items.len(),
                    tr(state.language, "modal.elevate_items_label"),
                    modal.elevated_items.len(),
                    tr(state.language, "modal.elevate_require_admin"),
                ),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]));
        let g = glyphs(state.icon_set);
        let max_items = if compact_summary { 1 } else { 3 };
        for item in modal.items.iter().take(max_items) {
            let lock_prefix = if item.requires_elevation.is_some() {
                format!("{} ", g.lock)
            } else {
                String::new()
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  • {lock_prefix}"),
                    Style::default().fg(palette.warning),
                ),
                Span::raw(format!(
                    "{} ({})",
                    item.label,
                    format_bytes_for(state.language, item.size_bytes)
                )),
            ]));
        }
        if modal.items.len() > max_items {
            lines.push(Line::from(Span::styled(
                format!(
                    "  ... +{} {}",
                    modal.items.len() - max_items,
                    tr(state.language, "modal.elevate_more")
                ),
                palette.muted_style(),
            )));
        }
    } else {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_target")),
                palette.muted_style(),
            ),
            Span::styled(
                modal.item.label.clone(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]));
    }

    let tool_label = format_elevation_tool_label(modal.plan.tool);
    if compact_summary {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_tool")),
                palette.muted_style(),
            ),
            Span::styled(tool_label, Style::default().fg(palette.info)),
            Span::styled(" · ", palette.muted_style()),
            Span::raw(modal.plan.description.clone()),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_command")),
                palette.muted_style(),
            ),
            Span::styled(
                cmd,
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    } else {
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_tool")),
                palette.muted_style(),
            ),
            Span::styled(tool_label, Style::default().fg(palette.info)),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_reason")),
                palette.muted_style(),
            ),
            Span::raw(modal.plan.description.clone()),
        ]));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{}: ", tr(state.language, "modal.elevate_command")),
                palette.muted_style(),
            ),
            Span::styled(
                cmd,
                Style::default()
                    .fg(palette.accent)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    }
    if !modal.password_supported {
        lines.push(Line::from(Span::styled(
            tr(state.language, "modal.elevate_no_pwd_note"),
            palette.muted_style(),
        )));
    }

    let body = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style());
    frame.render_widget(body, chunks[0]);

    if let Some(line) = warn_line
        && chunks[1].height > 0
    {
        frame.render_widget(
            Paragraph::new(line)
                .wrap(Wrap { trim: false })
                .style(palette.elevated_surface_style()),
            chunks[1],
        );
    }

    if modal.password_supported && chunks[2].height > 0 {
        let pwd_line = if modal.submitting {
            Line::from(Span::styled(
                tr(state.language, "modal.elevate_authenticating"),
                Style::default()
                    .fg(palette.warning)
                    .add_modifier(Modifier::BOLD),
            ))
        } else if modal.entering_password {
            // Never render plaintext password: only display bullet masks for char count.
            let masked = "•".repeat(modal.password.chars().count());
            Line::from(vec![
                Span::styled(
                    masked,
                    Style::default()
                        .fg(palette.surface_fg())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "_",
                    Style::default()
                        .fg(palette.accent)
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        } else {
            Line::from(Span::styled(
                tr(state.language, "modal.elevate_options_mode_box"),
                palette.muted_style(),
            ))
        };

        if chunks[2].height >= 3 {
            let pwd_border = if modal.entering_password && !modal.submitting {
                palette.focused_border_style()
            } else {
                palette.border_style()
            };
            let pwd_block = Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(pwd_border)
                .style(palette.elevated_surface_style())
                .title(Line::from(Span::styled(
                    format!(" {} ", tr(state.language, "modal.elevate_password_label")),
                    if modal.entering_password {
                        palette.title_style()
                    } else {
                        palette.muted_style()
                    },
                )));
            let pwd_widget = Paragraph::new(pwd_line)
                .block(pwd_block)
                .style(palette.elevated_surface_style());
            frame.render_widget(pwd_widget, chunks[2]);
        } else {
            let inline_pwd = Line::from(
                [
                    vec![Span::styled(
                        format!("{}: ", tr(state.language, "modal.elevate_password_label")),
                        palette.title_style(),
                    )],
                    pwd_line.spans,
                ]
                .concat(),
            );
            frame.render_widget(
                Paragraph::new(inline_pwd).style(palette.elevated_surface_style()),
                chunks[2],
            );
        }
    }

    if let Some(err) = &modal.error_message
        && chunks[3].height > 0
    {
        let attempt_num = modal.attempts.max(1);
        let err_text = format!(
            "! {} ({} #{}): {err}",
            tr(state.language, "modal.elevate_auth_failed"),
            tr(state.language, "modal.elevate_attempt"),
            attempt_num,
        );
        let err_para = Paragraph::new(Line::from(Span::styled(
            err_text,
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        )))
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style());
        frame.render_widget(err_para, chunks[3]);
    }

    let footer_buttons: Vec<(Span<'static>, Option<Action>)> = if modal.submitting {
        vec![(
            Span::styled(
                format!(" {} ", tr(state.language, "modal.elevate_submitting_hint")),
                palette.pill_warning_style(),
            ),
            None,
        )]
    } else if modal.entering_password {
        vec![
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_unlock")),
                    palette.pill_success_style(),
                ),
                Some(Action::SubmitElevationPassword),
            ),
            (Span::raw(" "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_options")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::ToggleElevationMode),
            ),
            (Span::raw(" "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_close")),
                    palette.muted_style(),
                ),
                Some(Action::Cancel),
            ),
            (Span::raw(" "), None),
            (
                Span::styled(
                    tr(state.language, "modal.elevate_password_hint"),
                    palette.muted_style(),
                ),
                None,
            ),
        ]
    } else if modal.password_supported {
        vec![
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_elevate_run")),
                    palette.pill_accent_style(),
                ),
                Some(Action::ExecuteElevation),
            ),
            (Span::raw(" "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_copy_cmd")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::CopyElevationCmd),
            ),
            (Span::raw(" "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_password")),
                    palette.pill_success_style(),
                ),
                Some(Action::ToggleElevationMode),
            ),
            (Span::raw(" "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_close")),
                    palette.muted_style(),
                ),
                Some(Action::Cancel),
            ),
        ]
    } else {
        vec![
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_elevate_run")),
                    palette.pill_accent_style(),
                ),
                Some(Action::ExecuteElevation),
            ),
            (Span::raw(" "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_copy_cmd")),
                    palette.pill_secondary_style(),
                ),
                Some(Action::CopyElevationCmd),
            ),
            (Span::raw(" "), None),
            (
                Span::styled(
                    format!(" {} ", tr(state.language, "modal.pill_close")),
                    palette.muted_style(),
                ),
                Some(Action::Cancel),
            ),
        ]
    };
    let mut modal_actions = Vec::new();
    render_modal_button_bar(
        frame,
        chunks[4],
        footer_buttons,
        palette.elevated_surface_style(),
        &mut modal_actions,
    );
    state.modal_popup_area = popup;
    state.modal_action_areas = modal_actions;
}

fn render_command_palette(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let Some(palette_state) = &state.command_palette else {
        return;
    };
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 66, 56, 56, 12);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "modal.palette_title")),
            palette.title_style(),
        )));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(2),
            Constraint::Length(1),
        ])
        .split(inner);

    let input_line = Paragraph::new(Line::from(vec![
        Span::styled("> ", Style::default().fg(palette.accent)),
        Span::styled(
            palette_state.input.value().to_string(),
            Style::default().fg(palette.surface_fg()),
        ),
        Span::styled("_", Style::default().fg(palette.accent)),
    ]))
    .style(palette.elevated_surface_style());
    frame.render_widget(input_line, chunks[0]);

    let selected_idx = palette_state.selected;
    let filtered = state.filtered_palette_commands();
    let label_w = inner.width.saturating_sub(12).clamp(16, 36) as usize;
    let items: Vec<ListItem<'_>> = filtered
        .iter()
        .map(|cmd| {
            let mut spans = vec![Span::styled(
                format!("{:<w$}", cmd.label, w = label_w),
                Style::default().fg(palette.surface_fg()),
            )];
            if !cmd.hint.is_empty() {
                spans.push(Span::styled(
                    format!(" [{}] ", cmd.hint),
                    palette.pill_secondary_style(),
                ));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let has_items = !items.is_empty();
    if !has_items {
        state.palette_list_state.select(None);
    } else {
        state
            .palette_list_state
            .select(Some(selected_idx.min(items.len() - 1)));
    }
    let list = List::new(items)
        .style(palette.elevated_surface_style())
        .highlight_style(palette.highlight_style())
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, chunks[1], &mut state.palette_list_state);

    let footer = Paragraph::new(Line::from(Span::styled(
        tr(state.language, "modal.palette_hint"),
        palette.muted_style(),
    )))
    .style(palette.elevated_surface_style());
    frame.render_widget(footer, chunks[2]);
    state.modal_popup_area = popup;
    if has_items {
        state.modal_list_area = chunks[1];
    }
}

fn render_help_overlay(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 78, 76, 68, 16);
    frame.render_widget(Clear, popup);

    let (active_tab_name, active_tab_line) = if state.show_logs_jobs_overlay {
        let name = tr(state.language, "overlay.logs_jobs.title");
        let line = match state.logs_jobs_tab {
            crate::app::LogsJobsOverlayTab::Logs => tr(state.language, "tui_m.help_logs_overlay"),
            crate::app::LogsJobsOverlayTab::Jobs => tr(state.language, "tui_m.help_jobs_overlay"),
        };
        (name, line)
    } else {
        let name = tr(state.language, state.active_tab.i18n_key());
        let line = match state.active_tab {
            TabId::Dashboard => tr(state.language, "help.tab_dashboard"),
            TabId::Cleaner => tr(state.language, "tui.modal.o_o_sort_dir_v"),
            TabId::DevCaches => tr(state.language, "tui.modal.o_o_sort_dir_size"),
            TabId::Disk => {
                if state.disk_subview == crate::app::DiskSubView::Duplicates {
                    tr(state.language, "tui_m.help_tab_dupes")
                } else {
                    tr(state.language, "tui_m.help_tab_disk")
                }
            }
            TabId::Recovery => tr(state.language, "tui_m.help_tab_recovery"),
            TabId::Monitor => tr(state.language, "help.tab_monitor"),
            TabId::Agents => tr(state.language, "help.tab_agents"),
            TabId::JunkRadar => tr(state.language, "help.tab_radar"),
            TabId::Apps | TabId::Optimize => match state.tools_subview {
                ToolsSubView::Orphans => tr(state.language, "tui.modal.o_o_sort_dir_size_2"),
                ToolsSubView::Apps => tr(state.language, "tui.modal.o_o_sort_dir_name"),
                _ if state.active_tab == TabId::Apps => tr(state.language, "help.tab_apps"),
                _ => tr(state.language, "help.tab_optimize"),
            },
            TabId::Schedules => tr(
                state.language,
                "tui.tools.auto_hygiene_profiles_scheduled_time",
            ),
            TabId::Settings => tr(state.language, "help.tab_settings"),
            TabId::Update => tr(state.language, "help.tab_update"),
            TabId::About => tr(state.language, "help.tab_about"),
        };
        (name, line)
    };

    let help_lines = vec![
        Line::from(Span::styled(
            format!(
                "{}: {active_tab_name}",
                tr(state.language, "help.sec_active_tab")
            ),
            Style::default()
                .fg(palette.accent_secondary)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(active_tab_line),
        Line::from(""),
        Line::from(Span::styled(
            tr(state.language, "help.sec_global"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(tr(state.language, "tui_m.help_nav_tabs")),
        Line::from(tr(state.language, "help.nav_cycle")),
        Line::from(tr(state.language, "help.nav_move")),
        Line::from(tr(state.language, "help.nav_subview")),
        Line::from(tr(state.language, "help.nav_focus")),
        Line::from(tr(state.language, "help.nav_palette")),
        Line::from(tr(state.language, "help.nav_search")),
        Line::from(tr(state.language, "help.nav_prefs")),
        Line::from(tr(state.language, "help.nav_help")),
        Line::from(tr(state.language, "help.nav_quit")),
        Line::from(""),
        Line::from(Span::styled(
            tr(state.language, "help.sec_ops"),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(tr(state.language, "help.ops_scan")),
        Line::from(tr(state.language, "help.ops_select")),
        Line::from(tr(state.language, "help.ops_safe")),
        Line::from(tr(state.language, "help.ops_clean")),
        Line::from(tr(state.language, "tui.modal.cleanup_sort_o_cycle_size")),
        Line::from(tr(state.language, "help.ops_elevate")),
        Line::from(tr(state.language, "help.ops_elev_modal")),
        Line::from(tr(state.language, "help.ops_monitor")),
        Line::from(format!("  {}", tr(state.language, "monitor.preset_hint"))),
        Line::from(format!(
            "  {}",
            tr(state.language, "monitor.port_filter_hint")
        )),
        Line::from(tr(state.language, "help.ops_radar")),
        Line::from(tr(state.language, "help.ops_agents")),
        Line::from(tr(state.language, "help.ops_disk")),
        Line::from(tr(state.language, "tui_m.help_ops_logs_jobs")),
        Line::from(tr(state.language, "help.ops_mouse")),
    ];

    let inner_w = popup.width.saturating_sub(2);
    let inner_h = popup.height.saturating_sub(2);
    let body_h = inner_h.saturating_sub(1) as usize;
    let total_lines = wrapped_line_count(&help_lines, inner_w);
    let max_scroll = total_lines
        .saturating_sub(body_h.max(1))
        .min(u16::MAX as usize) as u16;
    state.help_max_scroll = Some(max_scroll);
    state.help_scroll = state.help_scroll.min(max_scroll);
    let scroll = state.help_scroll as usize;
    let start_line = scroll.saturating_add(1).min(total_lines.max(1));
    let end_line = scroll.saturating_add(body_h.max(1)).min(total_lines);

    let title = format!(
        " {} ({} {start_line}–{end_line} / {total_lines}) ",
        tr(state.language, "modal.help_title"),
        tr(state.language, "help.lines_label"),
    );

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(2), Constraint::Length(1)])
        .split(inner);

    let body = Paragraph::new(help_lines)
        .scroll((state.help_scroll, 0))
        .wrap(Wrap { trim: false })
        .style(palette.elevated_surface_style());
    frame.render_widget(body, chunks[0]);

    let mut modal_actions = Vec::new();
    render_modal_button_bar(
        frame,
        chunks[1],
        vec![(
            Span::styled(
                format!(" {} ", tr(state.language, "modal.help_close")),
                palette.pill_success_style(),
            ),
            Some(Action::ToggleHelp),
        )],
        palette.elevated_surface_style(),
        &mut modal_actions,
    );
    state.modal_popup_area = popup;
    state.modal_action_areas = modal_actions;
}

fn render_logs_jobs_overlay(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    apply_backdrop_scrim(frame, area, &palette);

    let popup = adaptive_modal_rect(area, 98, 96, 78, 22);
    frame.render_widget(Clear, popup);

    let title = format!(" {} ", tr(state.language, "overlay.logs_jobs.title"));
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.elevated_surface_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if inner.width < 10 || inner.height < 6 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(inner);

    state.logs_jobs_tab_areas.clear();
    let logs_lbl = if state.unread_error_count > 0 {
        format!(
            " {} (!{}) ",
            tr(state.language, "tab.logs"),
            state.unread_error_count
        )
    } else {
        format!(
            " {} ({}) ",
            tr(state.language, "tab.logs"),
            state.filtered_diagnostic_logs().len()
        )
    };
    let jobs_lbl = format!(
        " {} ({}) ",
        tr(state.language, "hud.jobs"),
        state.overlay_jobs_count()
    );
    let logs_w = Span::raw(logs_lbl.as_str()).width() as u16;
    let jobs_w = Span::raw(jobs_lbl.as_str()).width() as u16;
    let logs_rect = Rect::new(chunks[0].x, chunks[0].y, logs_w.min(chunks[0].width), 1);
    let jobs_x = logs_rect.right().saturating_add(1);
    let jobs_rect = Rect::new(
        jobs_x,
        chunks[0].y,
        jobs_w.min(chunks[0].right().saturating_sub(jobs_x)),
        1,
    );
    state
        .logs_jobs_tab_areas
        .push((LogsJobsOverlayTab::Logs, logs_rect));
    state
        .logs_jobs_tab_areas
        .push((LogsJobsOverlayTab::Jobs, jobs_rect));

    let bar_line = Line::from(vec![
        Span::styled(
            logs_lbl,
            if state.logs_jobs_tab == LogsJobsOverlayTab::Logs {
                palette.pill_accent_style()
            } else {
                palette.pill_secondary_style()
            },
        ),
        Span::raw(" "),
        Span::styled(
            jobs_lbl,
            if state.logs_jobs_tab == LogsJobsOverlayTab::Jobs {
                palette.pill_accent_style()
            } else {
                palette.pill_secondary_style()
            },
        ),
        Span::raw("  "),
        Span::styled(
            truncate_display(
                tr(state.language, "overlay.logs_jobs.hint"),
                chunks[0].width.saturating_sub(logs_w + jobs_w + 3) as usize,
            ),
            palette.muted_style(),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(bar_line).style(palette.elevated_surface_style()),
        chunks[0],
    );

    match state.logs_jobs_tab {
        LogsJobsOverlayTab::Logs => {
            crate::views::logs::render(frame, chunks[1], state);
        }
        LogsJobsOverlayTab::Jobs => {
            render_overlay_jobs_tab(frame, chunks[1], state);
        }
    }

    let footer_hint = if state.logs_jobs_tab == LogsJobsOverlayTab::Logs {
        tr(state.language, "tui_m.overlay_footer_logs")
    } else {
        tr(state.language, "tui_m.overlay_footer_jobs")
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            truncate_display(footer_hint, chunks[2].width as usize),
            palette.muted_style(),
        )))
        .style(palette.elevated_surface_style()),
        chunks[2],
    );
}

fn render_overlay_jobs_tab(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(area);

    let local_len = state.active_tasks.len();
    let total = state.overlay_jobs_count();
    let selected = if total == 0 {
        None
    } else {
        Some(clamp_index(state.daemon_job_selected, total))
    };

    let master_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ({total}) ", tr(state.language, "hud.jobs")),
            palette.title_style(),
        )));
    let master_inner = master_block.inner(cols[0]);
    frame.render_widget(master_block, cols[0]);

    if master_inner.height > 1 && master_inner.width > 4 {
        let header_area = Rect::new(master_inner.x, master_inner.y, master_inner.width, 1);
        let body_area = Rect::new(
            master_inner.x,
            master_inner.y.saturating_add(1),
            master_inner.width,
            master_inner.height.saturating_sub(1),
        );
        state.list_body_area = body_area;

        let hdr = Row::new(vec![
            Cell::from("ID"),
            Cell::from(tr(state.language, "tui_m.col_kind")),
            Cell::from(tr(state.language, "tui_m.col_state")),
            Cell::from(tr(state.language, "tui_m.col_started")),
        ])
        .style(palette.muted_style().add_modifier(Modifier::BOLD));
        frame.render_widget(
            Table::new(
                vec![hdr],
                [
                    Constraint::Length(12),
                    Constraint::Min(14),
                    Constraint::Length(14),
                    Constraint::Length(10),
                ],
            )
            .style(palette.surface_style()),
            header_area,
        );

        let (start, end) = compute_viewport_window(
            selected,
            state.overlay_jobs_table_state.offset(),
            body_area.height as usize,
            total,
        );
        let rows: Vec<Row<'_>> = (start..end)
            .filter_map(|i| {
                if i < local_len {
                    let task = &state.active_tasks[i];
                    let kind_lbl = if let Some(frac) = task.progress_fraction {
                        format!("{} ({:.0}%)", task.label, frac.clamp(0.0, 1.0) * 100.0)
                    } else {
                        task.label.clone()
                    };
                    let state_str = if task.cancellable {
                        format!("{} [x]", tr(state.language, "jobs.status_running"))
                    } else {
                        tr(state.language, "jobs.status_running").to_string()
                    };
                    let style = if Some(i) == selected {
                        palette.highlight_style()
                    } else {
                        Style::default().fg(palette.info)
                    };
                    let local_badge = if task.started_order > 0 {
                        format!(
                            "{} #{}",
                            tr(state.language, "running_apps.badge_gui_app"),
                            task.started_order
                        )
                    } else {
                        tr(state.language, "running_apps.badge_gui_app").to_string()
                    };
                    Some(
                        Row::new(vec![
                            Cell::from(truncate_display(&local_badge, 12)),
                            Cell::from(truncate_display(&kind_lbl, 28)),
                            Cell::from(truncate_display(&state_str, 14)),
                            Cell::from(format_elapsed_compact(task.started_at.elapsed().as_secs())),
                        ])
                        .style(style),
                    )
                } else {
                    let job = state.daemon_background_jobs.get(i - local_len)?;
                    let state_key = daemon_job_state_key(job.state);
                    let state_str = if job.state == broomie_core::BackgroundJobState::Running {
                        format!("{} [x]", tr(state.language, state_key))
                    } else {
                        tr(state.language, state_key).to_string()
                    };
                    let style = if Some(i) == selected {
                        palette.highlight_style()
                    } else {
                        match job.state {
                            broomie_core::BackgroundJobState::Running => {
                                Style::default().fg(palette.info)
                            }
                            broomie_core::BackgroundJobState::Failed => {
                                Style::default().fg(palette.danger)
                            }
                            broomie_core::BackgroundJobState::Completed => {
                                Style::default().fg(palette.success)
                            }
                            broomie_core::BackgroundJobState::Cancelled => palette.surface_style(),
                        }
                    };
                    Some(
                        Row::new(vec![
                            Cell::from(truncate_display(&job.job_id, 12)),
                            Cell::from(truncate_display(&job.label, 28)),
                            Cell::from(truncate_display(&state_str, 14)),
                            Cell::from(job.started_at.format("%H:%M:%S").to_string()),
                        ])
                        .style(style),
                    )
                }
            })
            .collect();
        let row_count = rows.len();
        let table = Table::new(
            rows,
            [
                Constraint::Length(12),
                Constraint::Min(14),
                Constraint::Length(14),
                Constraint::Length(10),
            ],
        )
        .row_highlight_style(palette.highlight_style())
        .style(palette.surface_style());
        render_windowed_table(
            frame,
            body_area,
            table,
            row_count,
            start,
            selected,
            &mut state.overlay_jobs_table_state,
        );
    } else {
        state.list_body_area = Rect::default();
    }

    let detail_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.subtle_border_style())
        .style(palette.surface_style())
        .title(Line::from(Span::styled(
            format!(" {} ", tr(state.language, "tui_m.job_inspector_title")),
            palette.title_style(),
        )));
    let detail_inner = detail_block.inner(cols[1]);
    frame.render_widget(detail_block, cols[1]);

    let detail_lines = if let Some(idx) = selected {
        if idx < local_len {
            let task = &state.active_tasks[idx];
            let progress_str = task
                .progress_fraction
                .map(|f| format!("{:.0}%", f.clamp(0.0, 1.0) * 100.0))
                .unwrap_or_else(|| tr(state.language, "status.scanning").to_string());
            let mut lines = vec![
                Line::from(Span::styled(
                    format!(
                        "{}: {}",
                        tr(state.language, "jobs.active_tasks_title"),
                        task.op.display_title(state.language)
                    ),
                    Style::default().add_modifier(Modifier::BOLD),
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.field_label"),
                    task.label
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.col_state"),
                    tr(state.language, "jobs.status_running")
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.field_progress"),
                    progress_str
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.field_elapsed"),
                    format_elapsed_compact(task.started_at.elapsed().as_secs())
                )),
            ];
            if !task.detail.is_empty() {
                lines.push(Line::from(format!(
                    "{}: {}",
                    tr(state.language, "key.inspector"),
                    task.detail
                )));
            }
            if task.cancellable {
                lines.push(Line::from(Span::styled(
                    format!("[x] {}", tr(state.language, "jobs.cancel_task")),
                    Style::default().fg(palette.warning),
                )));
            }
            lines
        } else if let Some(job) = state.daemon_background_jobs.get(idx - local_len) {
            vec![
                Line::from(Span::styled(
                    format!("ID: {}", job.job_id),
                    Style::default().add_modifier(Modifier::BOLD),
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.field_label"),
                    job.label
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.col_state"),
                    tr(state.language, daemon_job_state_key(job.state))
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.field_events"),
                    format_number(state.language, job.event_count)
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.field_error"),
                    job.error.as_deref().unwrap_or("-")
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.col_started"),
                    format_datetime_secs(state.language, job.started_at)
                )),
                Line::from(format!(
                    "{}: {}",
                    tr(state.language, "tui_m.field_finished"),
                    job.finished_at
                        .map(|t| format_datetime_secs(state.language, t))
                        .unwrap_or_else(|| "-".to_string())
                )),
            ]
        } else {
            vec![Line::from(Span::styled(
                tr(state.language, "jobs.empty"),
                palette.muted_style(),
            ))]
        }
    } else {
        vec![Line::from(Span::styled(
            tr(state.language, "jobs.empty"),
            palette.muted_style(),
        ))]
    };
    frame.render_widget(
        Paragraph::new(detail_lines)
            .wrap(Wrap { trim: true })
            .style(palette.surface_style()),
        detail_inner,
    );
}

fn daemon_job_state_key(state: broomie_core::BackgroundJobState) -> &'static str {
    match state {
        broomie_core::BackgroundJobState::Running => "jobs.status_running",
        broomie_core::BackgroundJobState::Completed => "jobs.status_completed",
        broomie_core::BackgroundJobState::Failed => "jobs.status_failed",
        broomie_core::BackgroundJobState::Cancelled => "jobs.status_cancelled",
    }
}
