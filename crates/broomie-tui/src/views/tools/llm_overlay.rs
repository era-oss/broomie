//! Interactive TUI overlay for External AI / LLM Profiles (BYOK + OS Keychain).

use broomie_core::{LLM_PRESETS, LlmNetworkPolicy};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, ListItem, Paragraph, Wrap};

use crate::app::{AppState, clamp_index};
use crate::components::widgets::{centered_rect, render_windowed_list};
use crate::i18n::{tr, tr_fmt};

fn ssrf_short_label(policy: LlmNetworkPolicy) -> &'static str {
    match policy {
        LlmNetworkPolicy::LocalOnly => "LocalOnly",
        LlmNetworkPolicy::TrustedCloudHttps => "TrustedHTTPS",
        LlmNetworkPolicy::PrivateNetworkHttps => "PrivateHTTPS",
        LlmNetworkPolicy::CustomCidrs => "CustomCIDR",
    }
}

/// Renders the BYOK External AI / LLM Profiles overlay when `state.show_llm_overlay` is true.
pub fn render_llm_profiles_overlay(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let lang = state.language;
    let modal_area = centered_rect(82, 74, area);
    frame.render_widget(Clear, modal_area);

    let ai_on = state.config.llm.enabled || state.config.explainer_ai_opt_in;
    let title = format!(
        " {} [{}] ",
        tr(lang, "tui_m.llm.overlay_title"),
        if ai_on {
            tr(lang, "tui.agents.on")
        } else {
            tr(lang, "tui.agents.off")
        }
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
            Constraint::Length(2),
        ])
        .split(inner);

    let probe_text = if let Some((pid, probe)) = &state.llm_last_probe {
        tr_fmt(
            lang,
            "tui_m.llm.probe_result",
            &[
                ("id", pid),
                ("ok", if probe.ok { "true" } else { "false" }),
                ("ms", &probe.latency_ms.to_string()),
                ("detail", &probe.detail),
            ],
        )
    } else {
        tr(lang, "explainer.ai_opt_in_notice").to_string()
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            probe_text,
            Style::default().fg(palette.info),
        )))
        .wrap(Wrap { trim: false }),
        chunks[0],
    );

    if state.llm_overlay_preset_picker {
        let picker_block = Block::default()
            .borders(Borders::ALL)
            .border_style(palette.border_style())
            .title(Line::from(Span::styled(
                format!(" {} ", tr(lang, "tui_m.llm.preset_picker_title")),
                palette.title_style(),
            )));
        let list_inner = picker_block.inner(chunks[1]);
        frame.render_widget(picker_block, chunks[1]);
        let sel = clamp_index(state.llm_overlay_preset_selected, LLM_PRESETS.len());
        let mut ls = ratatui::widgets::ListState::default();
        let items: Vec<ListItem<'_>> = LLM_PRESETS
            .iter()
            .map(|p| {
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{:<26} ", p.display_name),
                        Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{} · {}", p.protocol.as_str(), p.default_model),
                        palette.muted_style(),
                    ),
                ]))
            })
            .collect();
        render_windowed_list(
            frame,
            list_inner,
            items,
            0,
            Some(sel),
            &mut ls,
            palette.highlight_style(),
            "▶ ",
        );
    } else if state.llm_overlay_models_picker {
        let picker_block = Block::default()
            .borders(Borders::ALL)
            .border_style(palette.border_style())
            .title(Line::from(Span::styled(
                format!(" {} ", tr(lang, "tui_m.llm.models_picker_title")),
                palette.title_style(),
            )));
        let list_inner = picker_block.inner(chunks[1]);
        frame.render_widget(picker_block, chunks[1]);
        let sel = clamp_index(
            state.llm_overlay_model_selected,
            state.llm_fetched_models.len(),
        );
        let mut ls = ratatui::widgets::ListState::default();
        let items: Vec<ListItem<'_>> = state
            .llm_fetched_models
            .iter()
            .map(|m| {
                let lbl = m.display_name.as_deref().unwrap_or(&m.id);
                ListItem::new(Line::from(vec![
                    Span::styled(lbl.to_string(), Style::default().fg(palette.fg)),
                    Span::styled(format!("  ({})", m.id), palette.muted_style()),
                ]))
            })
            .collect();
        render_windowed_list(
            frame,
            list_inner,
            items,
            0,
            (!state.llm_fetched_models.is_empty()).then_some(sel),
            &mut ls,
            palette.highlight_style(),
            "▶ ",
        );
    } else if state.config.llm.profiles.is_empty() {
        frame.render_widget(
            Paragraph::new(tr(lang, "tui_m.llm.no_profiles"))
                .style(palette.muted_style())
                .wrap(Wrap { trim: false }),
            chunks[1],
        );
    } else {
        let len = state.config.llm.profiles.len();
        let sel = clamp_index(state.llm_overlay_selected, len);
        let active_id = state.config.llm.active_profile_id.as_deref();
        let mut ls = ratatui::widgets::ListState::default();
        let items: Vec<ListItem<'_>> = state
            .config
            .llm
            .profiles
            .iter()
            .map(|prof| {
                let is_default = active_id.is_some_and(|a| a.eq_ignore_ascii_case(&prof.id));
                let has_key = state
                    .llm_keychain_presence
                    .get(&prof.id)
                    .copied()
                    .unwrap_or(false);
                let mut spans = Vec::new();
                if is_default {
                    spans.push(Span::styled(
                        format!("[{}] ", tr(lang, "tui_m.llm.default_badge")),
                        palette.pill_success_style(),
                    ));
                }
                spans.push(Span::styled(
                    format!("{} ({}) ", prof.display_name, prof.id),
                    Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
                ));
                spans.push(Span::styled(
                    format!(
                        "· {} · {} · {} · Keychain:{}",
                        prof.protocol.as_str(),
                        prof.model,
                        ssrf_short_label(prof.network_policy),
                        if has_key { "YES" } else { "NO" },
                    ),
                    palette.muted_style(),
                ));
                ListItem::new(Line::from(spans))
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

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            tr(lang, "tui_m.llm.overlay_footer"),
            Style::default().fg(palette.accent),
        )))
        .wrap(Wrap { trim: false }),
        chunks[2],
    );
}
