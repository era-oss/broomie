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
