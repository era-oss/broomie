pub mod about;
pub mod agents;
pub mod cleaner;
pub mod dashboard;
pub mod dev_caches;
pub mod disk;
pub mod junk_radar;
pub mod logs;
pub mod monitor;
pub mod recovery;
pub mod schedules;
pub mod tools;
pub mod update;

pub(super) fn render_inspector_paragraph(
    frame: &mut ratatui::Frame<'_>,
    area: ratatui::layout::Rect,
    lines: Vec<ratatui::text::Line<'static>>,
    state: &mut crate::app::AppState,
    style: Option<ratatui::style::Style>,
) -> u16 {
    state.inspector_area = area;
    let max_scroll = crate::components::widgets::render_scrollable_paragraph(
        frame,
        area,
        lines,
        &mut state.inspector_scroll,
        style,
    );
    state.inspector_max_scroll = Some(max_scroll);
    max_scroll
}

/// Appends the active Plain-English Explainer section (or shortcut hint) to a TUI inspector pane,
/// including offline/AI badge, optional AI note, and `[Alt+N] Ask AI` action hint.
pub(crate) fn append_explainer_section(
    lines: &mut Vec<ratatui::text::Line<'static>>,
    state: &crate::app::AppState,
    palette: &crate::theme::ThemePalette,
) {
    use ratatui::text::{Line, Span};
    let lang = state.language;
    let ai_enabled = state.config.explainer_ai_opt_in || state.config.llm.enabled;
    if !lines.is_empty() {
        lines.push(Line::from(""));
    }
    if let Some(exp) = &state.last_explanation {
        let badge = if exp.used_network {
            crate::i18n::tr(lang, "explainer.ai_opt_in_badge")
        } else {
            crate::i18n::tr(lang, "explainer.offline_badge")
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "{} — {} ",
                    crate::i18n::tr(lang, "explainer.title"),
                    exp.title
                ),
                palette.title_style(),
            ),
            Span::styled(format!(" {badge} "), palette.pill_accent_style()),
        ]));
        lines.push(Line::from(format!(
            "{}: {}",
            crate::i18n::tr(lang, "explainer.purpose_label"),
            exp.summary
        )));
        lines.push(Line::from(format!(
            "{}: {}",
            crate::i18n::tr(lang, "explainer.safety_tip_label"),
            exp.safety_notes
        )));
        if let Some(ai_note) = &exp.ai_note {
            lines.push(Line::from(Span::styled(
                ai_note.clone(),
                palette.muted_style(),
            )));
        }
        if !exp.used_network {
            let ask_hint = if ai_enabled {
                format!(
                    "[Alt+N] {} ({})",
                    crate::i18n::tr(lang, "explainer.ask_ai_btn"),
                    crate::i18n::tr(lang, "explainer.ai_opt_in_badge")
                )
            } else {
                format!(
                    "[Alt+N] {} · {}",
                    crate::i18n::tr(lang, "explainer.ask_ai_btn"),
                    crate::i18n::tr(lang, "explainer.ai_not_configured_hint")
                )
            };
            lines.push(Line::from(Span::styled(ask_hint, palette.muted_style())));
        }
    } else {
        lines.push(Line::from(Span::styled(
            format!(
                "[N] {}  ·  {}  ·  [Alt+N] {}",
                crate::i18n::tr(lang, "explainer.explain_btn"),
                crate::i18n::tr(lang, "explainer.offline_badge"),
                crate::i18n::tr(lang, "explainer.ask_ai_btn"),
            ),
            palette.muted_style(),
        )));
    }
}
