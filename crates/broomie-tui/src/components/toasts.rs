use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap};

use crate::app::{AppState, StatusLevel};
use crate::components::widgets::glyphs;
use crate::i18n::tr;

/// Maximum number of floating toast cards rendered simultaneously.
pub const MAX_VISIBLE_TOASTS: usize = 3;

/// Maximum number of active toasts retained in the queue.
pub const MAX_QUEUED_TOASTS: usize = 5;

/// Floating toast notification rendered in the bottom-right corner above the 2-row footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastNotification {
    pub id: u64,
    pub level: StatusLevel,
    pub source: String,
    pub message: String,
    pub repeat_count: u32,
    pub expires_at: Instant,
}

/// Returns the default time-to-live for a toast of the given [`StatusLevel`].
pub fn toast_ttl(level: StatusLevel) -> Duration {
    match level {
        StatusLevel::Info | StatusLevel::Success => Duration::from_secs(4),
        StatusLevel::Warning => Duration::from_secs(6),
        StatusLevel::Error => Duration::from_secs(8),
    }
}

/// Renders up to [`MAX_VISIBLE_TOASTS`] rounded-border floating toast cards anchored at the
/// bottom-right immediately above the 2-row footer.
///
/// Clears [`AppState::toast_areas`] and records the clickable rectangle of each rendered card.
/// Callers must skip invoking this when a modal overlay is active.
pub fn render_toasts(frame: &mut Frame<'_>, area: Rect, state: &mut AppState) {
    state.toast_areas.clear();

    if state.toasts.is_empty() || area.width < 20 || area.height < 8 {
        return;
    }

    let palette = state.palette();
    let g = glyphs(state.icon_set);
    let toast_w = if area.width < 100 {
        36u16.min(area.width.saturating_sub(2))
    } else {
        52u16.min(area.width.saturating_sub(4))
    };
    if toast_w < 16 {
        return;
    }

    let max_stack_h = area.height.saturating_sub(4);
    if max_stack_h < 4 {
        return;
    }

    let mut visible: Vec<(&ToastNotification, u16)> = Vec::new();
    let mut stack_height: u16 = 0;
    for toast in state.toasts.iter().take(MAX_VISIBLE_TOASTS) {
        let card_h: u16 = if toast.level == StatusLevel::Error {
            5
        } else {
            4
        };
        if stack_height.saturating_add(card_h) > max_stack_h {
            break;
        }
        stack_height = stack_height.saturating_add(card_h);
        visible.push((toast, card_h));
    }

    if visible.is_empty() {
        return;
    }

    let x = area.right().saturating_sub(toast_w).saturating_sub(1);
    let mut y = area.bottom().saturating_sub(2).saturating_sub(stack_height);

    for (toast, card_h) in visible {
        let (color, icon_label) = match toast.level {
            StatusLevel::Error => (palette.danger, format!("{} ERROR", g.error)),
            StatusLevel::Warning => (palette.warning, format!("{} WARN", g.warn)),
            StatusLevel::Success => (palette.success, format!("{} OK", g.ok)),
            StatusLevel::Info => (palette.info, format!("{} INFO", g.info)),
        };

        let repeat_badge = if toast.repeat_count > 1 {
            format!(" (x{})", toast.repeat_count)
        } else {
            String::new()
        };

        let max_title_chars = toast_w.saturating_sub(4) as usize;
        let raw_title = format!("{icon_label} · {}{repeat_badge}", toast.source);
        let title_text = truncate_chars(&raw_title, max_title_chars);

        let rect = Rect::new(x, y, toast_w, card_h);
        frame.render_widget(Clear, rect);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(color))
            .style(palette.elevated_surface_style())
            .title(Line::from(Span::styled(
                format!(" {title_text} "),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )));

        let inner = block.inner(rect);
        frame.render_widget(block, rect);

        let mut body_lines = vec![Line::from(Span::styled(
            toast.message.clone(),
            Style::default().fg(palette.surface_fg()),
        ))];
        if toast.level == StatusLevel::Error {
            body_lines.push(Line::from(Span::styled(
                tr(state.language, "toast.press_9_logs"),
                palette.muted_style(),
            )));
        }

        frame.render_widget(
            Paragraph::new(body_lines)
                .wrap(Wrap { trim: true })
                .style(palette.elevated_surface_style()),
            inner,
        );

        state.toast_areas.push((toast.id, rect));
        y = y.saturating_add(card_h);
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let cut = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(cut).collect();
    out.push('…');
    out
}
