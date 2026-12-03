//! Error Logs view: severity filters, search status, scrollable entries, SplitPane detail
//! inspector, Markdown Bug Report preview + Copy, Reload, and Clear.

use broomie_core::format_bug_report;
use broomie_i18n::tr;
use rune::{Cx, El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, SplitPane, glyphs};

use crate::components::inspector::{
    copyable_command_box, empty_state, kv_row, neutral_badge, section_card, status_pill,
};
use crate::state::{GuiAction, GuiListKind, GuiLogFilter, GuiState};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let counts = state.diagnostic_counts();
    let entries = state.filtered_diagnostics();

    let mut toolbar = row()
        .key("logs-summary")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            text(format!(
                "{} {} • {} {} • {} {} ({} {})",
                counts.errors,
                tr(lang, "gui.logs.summary_errors"),
                counts.warnings,
                tr(lang, "gui.logs.summary_warnings"),
                counts.infos,
                tr(lang, "gui.logs.summary_info"),
                entries.len(),
                tr(lang, "gui.logs.summary_shown"),
            ))
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        )
        .child(
            Button::new(format!(
                "{} ({})",
                tr(lang, "logs.filter_all"),
                counts.errors + counts.warnings + counts.infos
            ))
            .variant(if state.log_filter == GuiLogFilter::All {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetLogFilter(GuiLogFilter::All));
            })
            .build(k)
            .key("log-filter-all"),
        )
        .child(
            Button::new(format!(
                "{} ({})",
                tr(lang, "logs.filter_errors"),
                counts.errors
            ))
            .variant(if state.log_filter == GuiLogFilter::Errors {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetLogFilter(GuiLogFilter::Errors));
            })
            .build(k)
            .key("log-filter-errors"),
        )
        .child(
            Button::new(format!(
                "{} ({})",
                tr(lang, "logs.filter_warnings"),
                counts.warnings
            ))
            .variant(if state.log_filter == GuiLogFilter::Warnings {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetLogFilter(GuiLogFilter::Warnings));
            })
            .build(k)
            .key("log-filter-warnings"),
        )
        .child(
            Button::new(tr(lang, "gui.logs.reload"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ReloadFileLogs);
                })
                .build(k)
                .key("log-reload-btn"),
        )
        .child(
            Button::new(tr(lang, "gui.logs.clear"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearLogs);
                })
                .build(k)
                .key("log-clear-btn"),
        );

    if !state.search_query.trim().is_empty() {
        toolbar = toolbar.child(neutral_badge(
            theme,
            format!(
                "{}: \"{}\"",
                tr(lang, "gui.logs.filter_label"),
                state.search_query.trim()
            ),
        ));
    }

    let selected_entry = state
        .selected_log_id
        .and_then(|id| entries.iter().copied().find(|e| e.id == id))
        .or_else(|| entries.first().copied());

    let (start, end, page_bar) = pagination_bar(
        theme,
        "logs",
        GuiListKind::Logs,
        entries.len(),
        state,
        dispatch,
    );
    let mut list_inner = col().w_full().gap(6.0);
    if entries.is_empty() {
        list_inner = list_inner.child(empty_state(
            theme,
            "logs-empty",
            tr(lang, "nav.section.logs"),
            tr(lang, "gui.logs.empty"),
        ));
    } else {
        for (offset, entry) in entries[start..end].iter().enumerate() {
            let i = start + offset;
            let id = entry.id;
            let selected = selected_entry.is_some_and(|sel| sel.id == id);
            let lvl_color = theme.diagnostic_color(entry.level);
            list_inner = list_inner.child(
                row()
                    .key(format!("log-entry-{i}"))
                    .role("button")
                    .label(format!(
                        "[{}] {}: {}",
                        entry.level, entry.source, entry.message
                    ))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(if selected { k.c.layer_02 } else { k.c.layer_01 })
                    .border(
                        1.0,
                        if selected {
                            k.c.border_focus
                        } else {
                            k.c.border_muted
                        },
                    )
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectLog(id));
                    })
                    .child(status_pill(
                        theme,
                        entry.level.as_str(),
                        lvl_color,
                        k.c.layer_02,
                        lvl_color.alpha(0.4),
                    ))
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(&entry.message)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(format!(
                                    "{} • {}",
                                    entry.source,
                                    entry.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate(),
                            ),
                    ),
            );
        }
    }

    let list_col = col()
        .w_full()
        .min_h(0.0)
        .max_h(560.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list_inner);

    let mut list_pane = col().w_full().min_h(0.0).gap(6.0);
    if let Some(bar) = page_bar {
        list_pane = list_pane.child(bar);
    }
    list_pane = list_pane.child(list_col);

    let detail_inner = if let Some(entry) = selected_entry {
        let report_md = format_bug_report(entry, &state.profile);
        let lvl_color = theme.diagnostic_color(entry.level);
        section_card(
            theme,
            "log-detail-panel",
            &entry.source,
            Some(entry.timestamp.to_rfc3339()),
            Some(lvl_color),
            None,
            vec![
                status_pill(
                    theme,
                    entry.level.as_str(),
                    lvl_color,
                    k.c.layer_02,
                    lvl_color.alpha(0.4),
                ),
                Button::new(tr(lang, "gui.logs.copy_bug_report"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .icon(&glyphs::COPY)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyBugReport);
                    })
                    .build(k)
                    .key("log-copy-bug-report-btn"),
            ],
            col()
                .gap(8.0)
                .child(kv_row(
                    theme,
                    tr(lang, "logs.col_level"),
                    entry.level.as_str(),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "radar.field_timestamp"),
                    entry.timestamp.to_rfc3339(),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "logs.col_source"),
                    &entry.source,
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "logs.col_message"),
                    &entry.message,
                    false,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "logs.field_detail"),
                    entry.detail.as_deref().unwrap_or("—"),
                    true,
                ))
                .child(
                    col()
                        .key("log-bug-report-preview")
                        .gap(4.0)
                        .child(
                            text(tr(lang, "gui.logs.copy_bug_report"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(copyable_command_box(
                            theme,
                            "log-bug-report-box",
                            &report_md,
                            tr(lang, "gui.logs.copied_toast"),
                            dispatch,
                        )),
                ),
        )
    } else {
        empty_state(
            theme,
            "log-detail-panel",
            tr(lang, "logs.detail_title"),
            tr(lang, "gui.logs.inspector_empty"),
        )
    };

    let detail_panel = col()
        .w_full()
        .min_h(0.0)
        .max_h(560.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(detail_inner);

    let split = SplitPane::horizontal(state.widgets.split_logs_ratio, list_pane, detail_panel)
        .key("logs-split")
        .min_sizes(320.0, 280.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_logs_ratio = r;
        })
        .build(k);

    col()
        .key("view-logs")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar)
        .child(split)
}
