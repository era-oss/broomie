use broomie_core::Language;
use broomie_core::cleaners::{ProjectActivityStatus, RiskLevel};
use broomie_core::monitor::AgentState;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Sparkline};

use crate::i18n::tr;
use crate::theme::ThemePalette;

/// Formats a byte count into human-readable SI/IEC units.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a signed byte delta with `+` / `-` sign.
pub fn format_signed_bytes(delta: i64) -> String {
    if delta < 0 {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    } else {
        format!("+{}", format_bytes(delta.unsigned_abs()))
    }
}

/// Formats a byte-per-second throughput rate.
pub fn format_rate(bytes_per_sec: f64) -> String {
    let clamped = if bytes_per_sec.is_finite() && bytes_per_sec > 0.0 {
        bytes_per_sec
    } else {
        0.0
    };
    format!("{}/s", format_bytes(clamped as u64))
}

/// Returns a styled [`Span`] badge for a [`RiskLevel`].
pub fn risk_badge(risk: RiskLevel, palette: &ThemePalette) -> Span<'static> {
    match risk {
        RiskLevel::Safe => Span::styled(
            "[Safe]",
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ),
        RiskLevel::Moderate => Span::styled(
            "[Moderate]",
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        RiskLevel::Caution => Span::styled(
            "[Caution]",
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
    }
}

/// Returns a styled [`Span`] badge for an [`AgentState`].
pub fn agent_state_badge(state: AgentState, palette: &ThemePalette) -> Span<'static> {
    match state {
        AgentState::Active => Span::styled(
            "[Active]",
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ),
        AgentState::TrueZombie => Span::styled(
            "[TrueZombie]",
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
        AgentState::OrphanedHelper => Span::styled(
            "[Orphan]",
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        AgentState::Runaway => Span::styled(
            "[Runaway]",
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
    }
}

/// Returns a styled [`Span`] badge for a [`ProjectActivityStatus`].
pub fn activity_badge(
    activity: Option<&ProjectActivityStatus>,
    lang: Language,
    palette: &ThemePalette,
) -> Span<'static> {
    match activity {
        Some(ProjectActivityStatus::Stale { idle_days }) => Span::styled(
            format!("[{} {idle_days}d]", tr(lang, "dev.stale")),
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        Some(ProjectActivityStatus::Recent { idle_days }) => Span::styled(
            format!("[{} {idle_days}d]", tr(lang, "dev.recent")),
            Style::default().fg(palette.info),
        ),
        Some(ProjectActivityStatus::Active { pids }) => Span::styled(
            format!("[{} PIDs:{}]", tr(lang, "dev.active"), pids.len()),
            Style::default()
                .fg(palette.danger)
                .add_modifier(Modifier::BOLD),
        ),
        None => Span::styled("[Global]", Style::default().fg(palette.fg_muted)),
    }
}

/// Renders a reusable sparkline card with title and summary value.
pub fn render_sparkline_card(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &str,
    summary_text: &str,
    data: &[u64],
    accent: ratatui::style::Color,
    palette: &ThemePalette,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(palette.border_style())
        .style(palette.base_style())
        .title(Line::from(Span::styled(
            format!(" {title} "),
            palette.title_style(),
        )));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    let header = Paragraph::new(Line::from(Span::styled(
        summary_text.to_string(),
        Style::default().fg(accent).add_modifier(Modifier::BOLD),
    )));
    frame.render_widget(header, chunks[0]);

    let spark_data: Vec<u64> = if data.is_empty() {
        vec![0]
    } else {
        data.to_vec()
    };
    let sparkline = Sparkline::default()
        .data(&spark_data)
        .style(Style::default().fg(accent));
    frame.render_widget(sparkline, chunks[1]);
}

/// Renders a stylized checkbox prefix for selectable tree/list rows.
pub fn checkbox_span(selected: bool, locked: bool, palette: &ThemePalette) -> Span<'static> {
    match (selected, locked) {
        (true, true) => Span::styled(
            "[✓]🔒",
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        (false, true) => Span::styled(
            "[🔒] ",
            Style::default()
                .fg(palette.warning)
                .add_modifier(Modifier::BOLD),
        ),
        (true, false) => Span::styled(
            "[✓] ",
            Style::default()
                .fg(palette.success)
                .add_modifier(Modifier::BOLD),
        ),
        (false, false) => Span::styled("[ ] ", Style::default().fg(palette.fg_muted)),
    }
}

/// Returns a centered [`Rect`] sized by percentages of `area`.
pub fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
