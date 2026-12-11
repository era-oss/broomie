//! Compact TUI overlay for local Ed25519 Policy Envelopes (Decision #9).

use broomie_core::PolicyEnvelopeStatus;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, ListItem, Paragraph, Wrap};

use crate::app::{AppState, clamp_index};
use crate::components::widgets::{centered_rect, format_bytes_for, render_windowed_list};
use crate::i18n::{tr, tr_fmt};

/// Renders the Policy Envelopes overlay when `state.show_policy_envelope_overlay` is true.
pub fn render_policy_envelopes_overlay(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let modal_area = centered_rect(82, 72, area);
    frame.render_widget(Clear, modal_area);

    let autonomous = state
        .policy_envelopes
        .as_ref()
        .is_some_and(|r| r.active_autonomous_enabled);
    let mode_lbl = tr(
        lang,
        if autonomous {
            "tui_m.envelope.mode_autonomous"
        } else {
            "tui_m.envelope.mode_propose_only"
        },
    );
    let title = format!(
        " {} [{mode_lbl}] ",
        tr(lang, "tui_m.envelope.overlay_title")
    );
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.surface_style())
        .title(Line::from(Span::styled(title, palette.title_style())));
    let inner = block.inner(modal_area);
    frame.render_widget(block, modal_area);

    if inner.width < 16 || inner.height < 6 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(3),
        ])
        .split(inner);

    let header_line = if let Some(rep) = &state.policy_envelopes {
        let reclaimed = format_bytes_for(lang, rep.reclaimed_today_bytes);
        Line::from(vec![
            Span::styled(
                format!(
                    "{}: {}  │  ",
                    tr(lang, "tui_m.envelope.setting_label"),
                    rep.envelopes.len()
                ),
                Style::default().fg(palette.info),
            ),
            Span::styled(
                tr_fmt(
                    lang,
                    "tui_m.envelope.reclaimed_today",
                    &[("bytes", &reclaimed)],
                ),
                palette.muted_style(),
            ),
        ])
    } else {
        Line::from(Span::styled(
            tr(lang, "tui_m.envelope.empty"),
            palette.muted_style(),
        ))
    };
    frame.render_widget(
        Paragraph::new(header_line).wrap(Wrap { trim: false }),
        chunks[0],
    );

    let envelopes = state
        .policy_envelopes
        .as_ref()
        .map(|r| r.envelopes.as_slice())
        .unwrap_or(&[]);
    if envelopes.is_empty() {
        frame.render_widget(
            Paragraph::new(tr(lang, "tui_m.envelope.empty"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            chunks[1],
        );
    } else {
        let sel = clamp_index(state.policy_envelope_selected, envelopes.len());
        let mut ls = ratatui::widgets::ListState::default();
        let items: Vec<ListItem<'_>> = envelopes
            .iter()
            .map(|env| {
                let status_txt = match env.status {
                    PolicyEnvelopeStatus::Active => "Active",
                    PolicyEnvelopeStatus::Disabled => "Disabled",
                    PolicyEnvelopeStatus::Expired => "Expired",
                    PolicyEnvelopeStatus::Revoked => "Revoked",
                    PolicyEnvelopeStatus::SignatureInvalid => "SigInvalid",
                    PolicyEnvelopeStatus::PolicyViolation => "PolicyViolation",
                };
                let sig_txt = tr(
                    lang,
                    if env.signature_valid {
                        "tui_m.envelope.sig_valid"
                    } else {
                        "tui_m.envelope.sig_invalid"
                    },
                );
                let cats = if env.allowed_categories.is_empty() {
                    "—".to_string()
                } else {
                    env.allowed_categories.join(",")
                };
                let cap = format_bytes_for(lang, env.max_bytes_per_day);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{:<20} ", env.envelope_id),
                        Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("[{status_txt} · {sig_txt}] "),
                        if env.status == PolicyEnvelopeStatus::Active {
                            Style::default().fg(palette.success)
                        } else {
                            Style::default().fg(palette.warning)
                        },
                    ),
                    Span::styled(format!("{cap}/d · {cats}"), palette.muted_style()),
                ]))
            })
            .collect();
        render_windowed_list(
            frame,
            chunks[1],
            items,
            0,
            Some(sel),
            &mut ls,
            palette.highlight_style(),
            "▶ ",
        );
    }

    let mut footer_lines = Vec::new();
    if let Some(eval) = &state.last_policy_envelope_eval {
        let rem = format_bytes_for(lang, eval.remaining_budget_bytes);
        footer_lines.push(Line::from(Span::styled(
            tr_fmt(
                lang,
                "tui_m.envelope.dry_run_status",
                &[
                    ("id", &eval.envelope_id),
                    ("eligible", &eval.eligible_count.to_string()),
                    ("candidates", &eval.candidate_count.to_string()),
                    ("remaining", &rem),
                ],
            ),
            Style::default().fg(palette.info),
        )));
    }
    footer_lines.push(Line::from(Span::styled(
        tr(lang, "tui_m.envelope.footer_hint"),
        palette.muted_style(),
    )));
    frame.render_widget(
        Paragraph::new(footer_lines).wrap(Wrap { trim: false }),
        chunks[2],
    );
}
