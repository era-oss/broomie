use std::path::PathBuf;
use std::sync::OnceLock;

use broomie_core::{DEFAULT_UPDATE_REPO, detect_install_packaging};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};

use crate::action::Action;
use crate::app::{AppState, TabId};
use crate::components::widgets::{
    format_install_packaging_label, format_os_label, format_privilege_label, glyphs,
    render_scrollable_paragraph, wrapped_line_count,
};
use crate::i18n::{language_name, tr};

fn cached_about_exe() -> &'static PathBuf {
    static CURRENT_EXE: OnceLock<PathBuf> = OnceLock::new();
    CURRENT_EXE.get_or_init(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie")))
}

/// Formats the plain-text system diagnostics summary copied by `[y/c]` in `TabId::About`.
pub fn format_system_info_clipboard(state: &AppState) -> String {
    let lang = state.language;
    let ver = env!("CARGO_PKG_VERSION");
    let os_lbl = format_os_label(&state.profile.os);
    let priv_lbl = format_privilege_label(state.profile.privilege, lang);
    let pkg_lbl = format_install_packaging_label(
        detect_install_packaging(cached_about_exe(), &state.profile),
        lang,
    );
    let mode_lbl = if state.is_power_mode() {
        tr(lang, "ui_mode.power")
    } else {
        tr(lang, "ui_mode.standard")
    };
    let runtime_mode = match &state.runtime_info.mode {
        broomie_core::BackendMode::Daemon { .. } => "daemon",
        broomie_core::BackendMode::Standalone => "in-process",
    };
    format!(
        "broomie v{ver} (build {})\nRuntime: {runtime_mode}\nOS: {os_lbl} ({})\nPrivilege: {priv_lbl}\n{}: {pkg_lbl}\n{}: {mode_lbl}\n{}: {}\nConfig: {}\n{}: https://github.com/{DEFAULT_UPDATE_REPO}",
        state.runtime_info.build_id,
        state.profile.arch,
        tr(lang, "tui.update.packaging_label"),
        tr(lang, "ui_mode.label"),
        tr(lang, "key.lang"),
        language_name(lang),
        state.paths.config_dir.display(),
        tr(lang, "about.source_repo"),
    )
}

/// Renders `[About]`: version/build identity, quick action buttons, safety guarantees, and repo link.
pub fn render(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    if area.width < 4 || area.height < 4 {
        state.list_body_area = Rect::default();
        state.inspector_area = Rect::default();
        return;
    }
    state.list_body_area = Rect::default();

    let identity_lines = build_identity_lines(state);
    let inner_w = area.width.saturating_sub(2);
    let wrapped_h = wrapped_line_count(&identity_lines, inner_w).min(u16::MAX as usize) as u16;
    let min_top_h = if area.height >= 20 { 8 } else { 6 };
    let max_top_h = area.height.saturating_sub(6).max(area.height / 2);
    let top_h = wrapped_h
        .saturating_add(2)
        .max(min_top_h)
        .min(max_top_h.max(min_top_h.min(area.height)))
        .min(area.height);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(top_h), Constraint::Min(4)])
        .split(area);

    render_identity_card(frame, rows[0], state, identity_lines);
    render_safety_guarantees_card(frame, rows[1], state);
}

fn build_identity_lines(state: &AppState) -> Vec<Line<'static>> {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let lang = state.language;

    let ver = env!("CARGO_PKG_VERSION");
    let os_lbl = format_os_label(&state.profile.os);
    let priv_lbl = format_privilege_label(state.profile.privilege, lang);
    let pkg_lbl = format_install_packaging_label(
        detect_install_packaging(cached_about_exe(), &state.profile),
        lang,
    );
    let mode_lbl = if state.is_power_mode() {
        tr(lang, "ui_mode.power")
    } else {
        tr(lang, "ui_mode.standard")
    };

    let upd_status = match &state.update_check {
        Some(c) if c.update_available => {
            let lat = c.latest_version.trim_start_matches(['v', 'V']);
            format!("{} v{lat}", tr(lang, "update.available"))
        }
        Some(_) => tr(lang, "update.up_to_date").to_string(),
        None => tr(lang, "status.ready").to_string(),
    };

    vec![
        Line::from(vec![
            Span::styled(" broomie ", palette.pill_accent_style()),
            Span::raw(" "),
            Span::styled(
                format!("v{ver}"),
                Style::default().fg(palette.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled("  ·  ", palette.muted_style()),
            Span::styled(
                format!("{os_lbl} ({})", state.profile.arch),
                Style::default().fg(palette.info),
            ),
            Span::styled("  ·  ", palette.muted_style()),
            Span::styled(priv_lbl, Style::default().fg(palette.accent_secondary)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "tui.update.packaging_label")),
                palette.muted_style(),
            ),
            Span::styled(pkg_lbl, Style::default().fg(palette.fg)),
            Span::styled("  ·  ", palette.muted_style()),
            Span::styled(
                format!("{}: ", tr(lang, "ui_mode.label")),
                palette.muted_style(),
            ),
            Span::styled(mode_lbl, Style::default().fg(palette.warning)),
            Span::styled("  ·  ", palette.muted_style()),
            Span::styled(upd_status, Style::default().fg(palette.info)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("{}: ", tr(lang, "about.source_repo")),
                palette.muted_style(),
            ),
            Span::styled(
                format!("https://github.com/{DEFAULT_UPDATE_REPO}"),
                Style::default().fg(palette.accent_secondary),
            ),
            Span::styled("  ·  ", palette.muted_style()),
            Span::styled(format!("{} Config: ", g.folder), palette.muted_style()),
            Span::styled(
                state.paths.config_dir.display().to_string(),
                palette.muted_style(),
            ),
        ]),
    ]
}

fn render_identity_card(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &mut AppState,
    lines: Vec<Line<'static>>,
) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let lang = state.language;

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.focused_border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} {} ", g.about, tr(lang, "nav.section.about")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let action_y = inner.bottom().saturating_sub(1);
    let has_action_row = inner.height >= 2;
    let info_area = if has_action_row {
        Rect::new(inner.x, inner.y, inner.width, inner.height - 1)
    } else {
        inner
    };
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), info_area);

    if has_action_row {
        let pills = [
            (
                format!(" [y/c] {} ", tr(lang, "about.copy_sysinfo_btn")),
                palette.pill_accent_style(),
                Action::CopySystemInfo,
            ),
            (
                format!(" [u] {} ", tr(lang, "about.check_updates_btn")),
                palette.pill_secondary_style(),
                Action::SelectTab(TabId::Update),
            ),
            (
                format!(" [?] {} ", tr(lang, "about.shortcuts_btn")),
                palette.elevated_surface_style(),
                Action::ToggleHelp,
            ),
        ];

        let mut spans = Vec::new();
        let mut cursor_x = inner.x;
        let max_x = inner.right();
        for (idx, (label, style, action)) in pills.into_iter().enumerate() {
            if cursor_x >= max_x {
                break;
            }
            if idx > 0 {
                if cursor_x + 2 >= max_x {
                    break;
                }
                spans.push(Span::raw("  "));
                cursor_x += 2;
            }
            let w = Span::raw(label.as_str()).width() as u16;
            let visible_w = w.min(max_x.saturating_sub(cursor_x));
            if visible_w == 0 {
                break;
            }
            state
                .view_action_areas
                .push((action, Rect::new(cursor_x, action_y, visible_w, 1)));
            cursor_x = cursor_x.saturating_add(visible_w);
            spans.push(Span::styled(label, style));
        }
        frame.render_widget(
            Paragraph::new(Line::from(spans)),
            Rect::new(inner.x, action_y, inner.width, 1),
        );
    }
}

fn render_safety_guarantees_card(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let lang = state.language;

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {} {} ", g.lock, tr(lang, "about.safety_title")),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        state.inspector_max_scroll = Some(0);
        return;
    }

    let lines = vec![
        Line::from(Span::styled(
            format!("{} {}", g.trash, tr(lang, "about.pillar_trash")),
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!("  {}", tr(lang, "about.pillar_trash_desc")),
            Style::default().fg(palette.fg),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("{} {}", g.lock, tr(lang, "about.pillar_readonly")),
            Style::default()
                .fg(palette.info)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!("  {}", tr(lang, "about.pillar_readonly_desc")),
            Style::default().fg(palette.fg),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("{} {}", g.ok, tr(lang, "about.pillar_offline")),
            Style::default()
                .fg(palette.accent)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            format!("  {}", tr(lang, "about.pillar_offline_desc")),
            Style::default().fg(palette.fg),
        )),
    ];

    state.inspector_area = inner;
    let max_scroll = render_scrollable_paragraph(
        frame,
        inner,
        lines,
        &mut state.inspector_scroll,
        Some(palette.base_style()),
    );
    state.inspector_max_scroll = Some(max_scroll);
}

#[cfg(test)]
mod tests {
    use broomie_core::platform::{PlatformProfile, StandardPaths};
    use broomie_core::{BackendMode, BroomieConfig};

    use super::format_system_info_clipboard;
    use crate::app::AppState;

    #[test]
    fn format_system_info_includes_build_id_and_runtime_mode() {
        let mut state = AppState::new(
            PlatformProfile::detect(),
            BroomieConfig::default(),
            StandardPaths::resolve().expect("paths"),
            None,
        );
        state.runtime_info.build_id = "abc1234-test".to_string();
        state.runtime_info.mode = BackendMode::Standalone;
        let standalone_txt = format_system_info_clipboard(&state);
        assert!(standalone_txt.contains("abc1234-test"));
        assert!(standalone_txt.contains("Runtime: in-process"));

        state.runtime_info.mode = BackendMode::Daemon {
            pid: 4242,
            uptime_secs: 60,
            active_jobs: 0,
            persistent: false,
            socket_path: "/tmp/broomie.sock".to_string(),
        };
        let daemon_txt = format_system_info_clipboard(&state);
        assert!(daemon_txt.contains("abc1234-test"));
        assert!(daemon_txt.contains("Runtime: daemon"));
    }
}
