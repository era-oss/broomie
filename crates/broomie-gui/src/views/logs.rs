//! Error Logs view: severity filters, search status, full-width scrollable entries, and a
//! spacious Diagnostic Detail modal with full message, structured details, and Markdown Bug Report.

use broomie_core::{DiagnosticEntry, Language, format_bug_report};
use broomie_i18n::tr;
use rune::{Cx, El, ScrollSpec, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, ScrollBar, glyphs};

use crate::components::inspector::{
    copyable_command_box, empty_state, h_divider, kv_row, neutral_badge, status_pill,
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
    layer: &mut Vec<El>,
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

    let selected_entry = state.selected_diagnostic();

    let (start, end, page_bar) = pagination_bar(
        theme,
        "logs",
        GuiListKind::Logs,
        entries.len(),
        state,
        dispatch,
    );
    let mut list_inner = col().w_full().min_w(0.0).gap(6.0);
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
            let selected = selected_entry.is_some_and(|sel| std::ptr::eq(sel, *entry));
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
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(10.0)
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
                            .min_w(0.0)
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
                    )
                    .child(
                        el().shrink()
                            .child(icon(&glyphs::EYE, 14.0).color(if selected {
                                k.c.border_focus
                            } else {
                                k.c.text_faint
                            }))
                            .a11y_hidden(),
                    ),
            );
        }
    }

    let list_col = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .max_h(560.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(list_inner)
        .scroll_bar(k);

    let mut list_pane = col().w_full().min_w(0.0).min_h(0.0).gap(6.0);
    if let Some(bar) = page_bar {
        list_pane = list_pane.child(bar);
    }
    list_pane = list_pane.child(list_col);

    if state.log_detail_modal_open
        && let Some(entry) = selected_entry
    {
        mount_log_detail_modal(state, theme, lang, entry, layer, dispatch);
    }

    col()
        .key("view-logs")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar)
        .child(list_pane)
}

fn mount_log_detail_modal<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    entry: &DiagnosticEntry,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) {
    let k = &theme.kit;
    let lvl_color = theme.diagnostic_color(entry.level);
    let report_md = format_bug_report(entry, &state.profile);
    let ts_utc = entry.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let subtitle = format!("{} • {ts_utc}", entry.source);

    let summary_strip = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(status_pill(
            theme,
            entry.level.as_str(),
            lvl_color,
            k.c.layer_02,
            lvl_color.alpha(0.45),
        ))
        .child(neutral_badge(theme, &entry.source))
        .child(
            text(entry.timestamp.to_rfc3339())
                .font(k.ty.mono)
                .color(k.c.text_muted),
        );

    let message_card = col()
        .w_full()
        .min_w(0.0)
        .padding(12.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(
            text(tr(lang, "logs.col_message"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            text(&entry.message)
                .font(k.ty.body)
                .color(k.c.text_base)
                .wrap()
                .w_full(),
        );

    let meta_card = col()
        .w_full()
        .min_w(0.0)
        .padding(12.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(kv_row(
            theme,
            tr(lang, "logs.col_level"),
            entry.level.as_str(),
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "logs.col_source"),
            &entry.source,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "radar.field_timestamp"),
            ts_utc,
            true,
        ));

    let mut scroll_inner = col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(message_card)
        .child(meta_card);

    if let Some(detail) = &entry.detail
        && !detail.trim().is_empty()
    {
        let detail_copy = detail.clone();
        let detail_toast = match lang {
            Language::En => "Copied raw diagnostic detail to clipboard.",
            Language::Vi => "Đã chép chi tiết nhật ký vào clipboard.",
        };
        scroll_inner = scroll_inner.child(
            col()
                .w_full()
                .min_w(0.0)
                .padding(12.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(tr(lang, "logs.field_detail"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(spacer())
                        .child(
                            Button::new("Copy")
                                .variant(ButtonVariant::Ghost)
                                .control_size(ControlSize::Mini)
                                .icon(&glyphs::COPY)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::CopyText {
                                            text: detail_copy.clone(),
                                            toast_message: detail_toast.to_string(),
                                        },
                                    );
                                })
                                .build(k)
                                .key("log-detail-copy-raw-btn"),
                        ),
                )
                .child(
                    text(detail)
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    scroll_inner = scroll_inner.child(
        col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(
                text(tr(lang, "gui.logs.copy_bug_report"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(copyable_command_box(
                theme,
                "log-bug-report-preview",
                &report_md,
                tr(lang, "gui.logs.copied_toast"),
                dispatch,
            )),
    );

    let scroll_body = col()
        .key("log-detail-scroll")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .max_h(480.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(scroll_inner)
        .scroll_bar(k);

    let footer = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .justify_end()
        .child(
            Button::new(tr(lang, "gui.logs.copy_bug_report"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .icon(&glyphs::COPY)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyBugReport);
                })
                .build(k)
                .key("log-copy-bug-report-btn"),
        )
        .child(
            Button::new(tr(lang, "gui.modal.btn_close"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseLogDetailModal);
                })
                .build(k)
                .key("log-detail-close-btn"),
        );

    let body = col()
        .key("log-detail-panel")
        .w_full()
        .min_w(0.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .pb(16.0)
        .gap(12.0)
        .child(summary_strip)
        .child(h_divider(theme))
        .child(scroll_body)
        .child(h_divider(theme))
        .child(footer);

    Dialog::new("log-detail", tr(lang, "logs.detail_title"))
        .open(true)
        .description(subtitle)
        .width(760.0)
        .fit()
        .close_label(tr(lang, "gui.modal.btn_close"))
        .on_close(|s: &mut S| {
            s.gui_mut().close_log_detail_modal();
        })
        .child(body)
        .build(k, layer);
}
