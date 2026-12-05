//! Error Logs view: severity filters, search status, full-width scrollable entries, and a
//! spacious Diagnostic Detail modal with full message, structured details, and Markdown Bug Report.

use broomie_core::{DiagnosticEntry, Language, format_bug_report};
use broomie_i18n::tr;
use rune::{Color, Cx, El, ScrollSpec, Tx, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Collapsible, ControlSize, Dialog, ScrollBar, glyphs};

use crate::components::inspector::{
    copyable_command_box_localized, empty_state, h_divider, kv_row, neutral_badge, status_pill,
};
use crate::state::{GuiAction, GuiListKind, GuiLogFilter, GuiLogSessionFilter, GuiState};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

const GITHUB_NEW_ISSUE_BASE: &str = "https://github.com/era-oss/broomie/issues/new";

fn semantic_pill_button<S: GuiHost>(
    theme: &BroomieTheme,
    key: &str,
    label: String,
    active: bool,
    dot_color: Option<Color>,
    role_colors: Option<rune_kit::StateColors>,
    action: GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let (fill, border, text_color) = if active {
        if let Some(rc) = role_colors {
            (rc.bg, rc.border, rc.fg)
        } else {
            (k.c.layer_03, k.c.border_focus, k.c.text_base)
        }
    } else {
        (Color::TRANSPARENT, Color::TRANSPARENT, k.c.text_muted)
    };
    let mut inner = row()
        .key(key.to_string())
        .role("button")
        .label(label.clone())
        .focusable(true)
        .focus_selected(active)
        .h(26.0)
        .px(9.0)
        .gap(5.0)
        .center_y()
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(fill)
        .border(1.0, border)
        .hover_fill(k.c.layer_02)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, action.clone());
        });
    if let Some(dot) = dot_color {
        inner = inner.child(el().size(6.0, 6.0).radius(3.0).fill(dot).a11y_hidden());
    }
    inner.child(
        text(label)
            .font(if active {
                k.ty.small_medium
            } else {
                k.ty.small
            })
            .color(text_color)
            .a11y_hidden(),
    )
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let counts = state.diagnostic_counts();
    let (live_count, history_count) = state.diagnostic_session_counts();
    let entries = state.filtered_diagnostics();
    let total_count = counts.errors + counts.warnings + counts.infos;

    let severity_pills = row()
        .key("logs-severity-segmented")
        .min_w(0.0)
        .padding(3.0)
        .gap(3.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(semantic_pill_button(
            theme,
            "log-filter-all",
            format!("{} {total_count}", tr(lang, "logs.filter_all")),
            state.log_filter == GuiLogFilter::All,
            None,
            None,
            GuiAction::SetLogFilter(GuiLogFilter::All),
            dispatch,
        ))
        .child(semantic_pill_button(
            theme,
            "log-filter-errors",
            format!("{} {}", tr(lang, "logs.filter_errors"), counts.errors),
            state.log_filter == GuiLogFilter::Errors,
            Some(k.c.danger.fg),
            Some(k.c.danger),
            GuiAction::SetLogFilter(GuiLogFilter::Errors),
            dispatch,
        ))
        .child(semantic_pill_button(
            theme,
            "log-filter-warnings",
            format!("{} {}", tr(lang, "logs.filter_warnings"), counts.warnings),
            state.log_filter == GuiLogFilter::Warnings,
            Some(k.c.warning.fg),
            Some(k.c.warning),
            GuiAction::SetLogFilter(GuiLogFilter::Warnings),
            dispatch,
        ))
        .child(
            row()
                .h(24.0)
                .px(7.0)
                .gap(5.0)
                .center_y()
                .a11y_hidden()
                .child(el().size(6.0, 6.0).radius(3.0).fill(k.c.info.fg))
                .child(
                    text(format!(
                        "{} {}",
                        match lang {
                            Language::En => "Info",
                            Language::Vi => "Thông tin",
                        },
                        counts.infos
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                ),
        );

    let session_pills = row()
        .key("logs-session-segmented")
        .min_w(0.0)
        .padding(3.0)
        .gap(3.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(
            text(match lang {
                Language::En => "Session:",
                Language::Vi => "Phiên:",
            })
            .font(k.ty.small_medium)
            .color(k.c.text_muted)
            .px(6.0),
        )
        .child(semantic_pill_button(
            theme,
            "log-session-all",
            tr(lang, "gui.logs.session_all").to_string(),
            state.log_session_filter == GuiLogSessionFilter::All,
            None,
            None,
            GuiAction::SetLogSessionFilter(GuiLogSessionFilter::All),
            dispatch,
        ))
        .child(semantic_pill_button(
            theme,
            "log-session-live",
            format!("{} ({live_count})", tr(lang, "gui.logs.session_live")),
            state.log_session_filter == GuiLogSessionFilter::CurrentSession,
            Some(k.c.info.fg),
            Some(k.c.info),
            GuiAction::SetLogSessionFilter(GuiLogSessionFilter::CurrentSession),
            dispatch,
        ))
        .child(semantic_pill_button(
            theme,
            "log-session-history",
            format!("{} ({history_count})", tr(lang, "gui.logs.session_history")),
            state.log_session_filter == GuiLogSessionFilter::History,
            None,
            None,
            GuiAction::SetLogSessionFilter(GuiLogSessionFilter::History),
            dispatch,
        ));

    let mut toolbar = row()
        .key("logs-summary")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(severity_pills)
        .child(session_pills)
        .child(neutral_badge(
            theme,
            format!("{} {}", entries.len(), tr(lang, "gui.logs.summary_shown")),
        ))
        .child(spacer())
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
            let origin_label = origin_badge_text(lang, entry);
            let has_detail = entry.detail.as_ref().is_some_and(|d| !d.trim().is_empty());
            let mut row_el = row()
                .key(format!("log-entry-{i}"))
                .role("button")
                .label(format!(
                    "[{} | {}] {}: {}",
                    entry.level, origin_label, entry.source, entry.message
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
                .child(origin_badge(theme, lang, entry))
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
                );
            if has_detail {
                row_el = row_el.child(neutral_badge(
                    theme,
                    match lang {
                        Language::En => "Detail",
                        Language::Vi => "Chi tiết",
                    },
                ));
            }
            list_inner = list_inner.child(
                row_el.child(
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
        .child(origin_badge(theme, lang, entry))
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
            tr(lang, "gui.logs.origin_label"),
            origin_detail_text(lang, entry),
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
        let entry_id = entry.id;
        let detail_open = state.log_raw_detail_expanded.contains(&entry_id);
        let copy_raw_btn = Button::new(match lang {
            Language::En => "Copy",
            Language::Vi => "Chép",
        })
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
        .key("log-detail-copy-raw-btn");

        scroll_inner = scroll_inner.child(
            col()
                .key("log-detail-collapsible-wrap")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    Collapsible::new(tr(lang, "logs.field_detail"), detail_open)
                        .arrow_always()
                        .arrow_end()
                        .trailing(copy_raw_btn)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleLogRawDetail(entry_id));
                        })
                        .child(
                            el().w_full().min_w(0.0).pt(6.0).child(
                                text(detail)
                                    .font(theme.ty_mono_path)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .w_full(),
                            ),
                        )
                        .build(k)
                        .key("log-detail-raw-collapsible"),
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
            .child(copyable_command_box_localized(
                theme,
                lang,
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

    let issue_url = build_prefilled_github_issue_url(entry, &report_md);
    let issue_toast = match lang {
        Language::En => "Opening prefilled GitHub issue in browser...",
        Language::Vi => "Đang mở trang tạo GitHub Issue điền sẵn...",
    };

    let footer = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .justify_end()
        .child(
            Button::new(match lang {
                Language::En => "Open GitHub Issue (Prefilled)",
                Language::Vi => "Mở GitHub Issue (Điền sẵn)",
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                open_github_issue_url(&issue_url);
                s.gui_mut().status_message = issue_toast.to_string();
                let _ = tx;
            })
            .build(k)
            .key("log-open-github-issue-btn"),
        )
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

fn origin_badge_text(lang: Language, entry: &DiagnosticEntry) -> &'static str {
    if entry.is_persisted_history() {
        tr(lang, "gui.logs.badge_history")
    } else {
        tr(lang, "gui.logs.badge_live")
    }
}

fn origin_detail_text(lang: Language, entry: &DiagnosticEntry) -> &'static str {
    if entry.is_persisted_history() {
        tr(lang, "gui.logs.origin_history_detail")
    } else {
        tr(lang, "gui.logs.origin_live_detail")
    }
}

fn origin_badge(theme: &BroomieTheme, lang: Language, entry: &DiagnosticEntry) -> El {
    let k = &theme.kit;
    let label = origin_badge_text(lang, entry);
    if entry.is_persisted_history() {
        status_pill(theme, label, k.c.text_muted, k.c.layer_02, k.c.border_muted)
    } else {
        status_pill(theme, label, k.c.info.fg, k.c.info.bg, k.c.info.border)
    }
}

const GITHUB_ISSUE_URL_BUDGET: usize = if cfg!(target_os = "windows") {
    1950
} else {
    7500
};

fn contains_token_prefix(line: &str, prefix: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = line[start..].find(prefix) {
        let idx = start + rel;
        let boundary_ok = idx == 0
            || !matches!(bytes[idx - 1], b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'-');
        let after = &line[idx + prefix.len()..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            .count();
        if boundary_ok && token_len >= 6 {
            return true;
        }
        start = idx + prefix.len();
    }
    false
}

fn line_has_sensitive_secret(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    const LOWER_MARKERS: [&str; 17] = [
        "virustotal_api_key",
        "authorization: bearer",
        "authorization:",
        "bearer ",
        "x-apikey:",
        "x-api-key:",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "pwd=",
        "access_token",
        "refresh_token",
        "auth_token",
        "client_secret",
        "private_key",
        "token=",
    ];
    if LOWER_MARKERS.iter().any(|m| lower.contains(m))
        || lower.contains("token:")
        || lower.contains("secret:")
        || lower.contains("secret=")
    {
        return true;
    }
    const TOKEN_PREFIXES: [&str; 8] = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "xoxb-",
    ];
    TOKEN_PREFIXES
        .iter()
        .any(|p| contains_token_prefix(line, p))
}

fn redact_diagnostic_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let redacted_line = redact_home_segments(line);
        if line_has_sensitive_secret(&redacted_line) {
            out.push_str("[REDACTED SECRET LINE]");
        } else {
            out.push_str(&redacted_line);
        }
        out.push('\n');
    }
    out
}

fn redact_home_segments(line: &str) -> String {
    let mut s = line.to_string();
    let prefixes: [(&str, bool); 4] = [
        ("/Users/", false),
        ("/home/", false),
        ("c:\\users\\", true),
        ("c:/users/", true),
    ];
    for (prefix, case_insensitive) in prefixes {
        let mut search_from = 0;
        while search_from < s.len() {
            let hay = if case_insensitive {
                s[search_from..].to_ascii_lowercase()
            } else {
                s[search_from..].to_string()
            };
            let Some(rel) = hay.find(prefix) else {
                break;
            };
            let start = search_from + rel + prefix.len();
            if s[start..].starts_with("<user>") {
                search_from = start + "<user>".len();
                continue;
            }
            let end_rel = s[start..]
                .char_indices()
                .find(|&(_, ch)| {
                    ch.is_whitespace()
                        || matches!(
                            ch,
                            '/' | '\\' | ':' | ';' | ',' | '"' | '\'' | ')' | ']' | '>'
                        )
                })
                .map(|(idx, _)| idx)
                .unwrap_or(s.len() - start);
            let end = start + end_rel;
            if end > start {
                s.replace_range(start..end, "<user>");
                search_from = start + "<user>".len();
            } else {
                search_from = start;
            }
        }
    }
    s
}

fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 32);
    for b in raw.as_bytes() {
        let is_unreserved =
            matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(*b as char);
        } else if *b == b' ' {
            out.push_str("%20");
        } else {
            out.push('%');
            let hi = char::from_digit(u32::from(b >> 4), 16).unwrap_or('0');
            let lo = char::from_digit(u32::from(b & 0x0F), 16).unwrap_or('0');
            out.push(hi.to_ascii_uppercase());
            out.push(lo.to_ascii_uppercase());
        }
    }
    out
}

fn fit_encoded_chars(raw: &str, max_chars: usize, max_encoded_bytes: usize) -> String {
    let chars: Vec<char> = raw.chars().take(max_chars).collect();
    let has_more = raw.chars().nth(max_chars).is_some();
    let initial = if has_more {
        let prefix: String = chars.iter().collect();
        format!("{prefix}...")
    } else {
        chars.iter().collect()
    };
    if url_encode_component(&initial).len() <= max_encoded_bytes {
        return url_encode_component(&initial);
    }
    let all_chars: Vec<char> = raw.chars().collect();
    let cap = all_chars.len().min(max_chars);
    let mut lo = 0usize;
    let mut hi = cap;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let sliced: String = all_chars[..mid].iter().collect();
        let cand = if mid < all_chars.len() {
            format!("{sliced}...")
        } else {
            sliced
        };
        if url_encode_component(&cand).len() <= max_encoded_bytes {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let sliced: String = all_chars[..lo].iter().collect();
    if lo < all_chars.len() {
        let with_ellipsis = format!("{sliced}...");
        if url_encode_component(&with_ellipsis).len() <= max_encoded_bytes {
            return url_encode_component(&with_ellipsis);
        }
    }
    let enc = url_encode_component(&sliced);
    if enc.len() <= max_encoded_bytes {
        enc
    } else {
        String::new()
    }
}

fn build_prefilled_github_issue_url_with_budget(
    entry: &DiagnosticEntry,
    report_md: &str,
    max_url_len: usize,
) -> String {
    let clean_msg = redact_diagnostic_text(&entry.message);
    let title = format!("[{}]: {}", entry.source, clean_msg.trim());
    let base_overhead = format!("{GITHUB_NEW_ISSUE_BASE}?title=&body=").len();
    let title_budget = max_url_len.saturating_sub(base_overhead);
    let title_enc = fit_encoded_chars(&title, 72, title_budget);
    let prefix = format!("{GITHUB_NEW_ISSUE_BASE}?title={title_enc}&body=");
    let body_budget = max_url_len.saturating_sub(prefix.len());
    let clean_body = redact_diagnostic_text(report_md);
    let body_enc = fit_encoded_chars(&clean_body, 2800, body_budget);
    format!("{prefix}{body_enc}")
}

fn build_prefilled_github_issue_url(entry: &DiagnosticEntry, report_md: &str) -> String {
    build_prefilled_github_issue_url_with_budget(entry, report_md, GITHUB_ISSUE_URL_BUDGET)
}

fn open_github_issue_url(url: &str) {
    if !url.starts_with(GITHUB_NEW_ISSUE_BASE) {
        return;
    }
    let url_owned = url.to_string();
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-open-issue".to_string())
        .spawn(move || {
            #[cfg(target_os = "macos")]
            {
                if let Err(err) = std::process::Command::new("open").arg(&url_owned).status() {
                    tracing::debug!(%err, "failed to open browser on macOS");
                }
            }
            #[cfg(target_os = "linux")]
            {
                if let Err(err) = std::process::Command::new("xdg-open")
                    .arg(&url_owned)
                    .status()
                {
                    tracing::debug!(%err, "failed to launch xdg-open");
                }
            }
            #[cfg(target_os = "windows")]
            {
                if let Err(err) = std::process::Command::new("explorer")
                    .arg(&url_owned)
                    .status()
                {
                    tracing::debug!(%err, "failed to launch explorer");
                }
            }
        })
    {
        tracing::debug!(%err, "failed to spawn browser for prefilled GitHub issue");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use broomie_core::platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel};
    use broomie_core::{
        CoreBackend, DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin, Language, MockCoreBackend,
        ThemeKind, format_bug_report,
    };
    use chrono::Utc;
    use rune::{Env, Runtime};

    use super::{
        build_prefilled_github_issue_url, build_prefilled_github_issue_url_with_budget,
        redact_diagnostic_text, url_encode_component,
    };
    use crate::app::view_gui;
    use crate::preview::audit_runtime_layout;
    use crate::state::{GuiLogFilter, GuiLogSessionFilter, GuiSection};
    use crate::{GuiAction, GuiAdapter, GuiHost};

    #[test]
    fn github_issue_url_redacts_paths_and_percent_encodes_safely() {
        let entry = DiagnosticEntry {
            id: 42,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_gui::test".to_string(),
            message: "Failed reading /Users/alice/Secret/file.txt".to_string(),
            detail: Some(
                "path=/home/bob/.config/secret\nAuthorization: Bearer topsecret".to_string(),
            ),
            origin: DiagnosticOrigin::Live,
        };
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "testhost".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let report = format_bug_report(&entry, &profile);
        let redacted = redact_diagnostic_text(&report);
        assert!(!redacted.contains("alice"));
        assert!(!redacted.contains("bob"));
        assert!(!redacted.contains("topsecret"));
        assert!(redacted.contains("<user>"));

        let url = build_prefilled_github_issue_url(&entry, &report);
        assert!(url.starts_with("https://github.com/era-oss/broomie/issues/new?title="));
        assert!(url.contains("&body="));
        assert!(!url.contains(' '));
        assert_eq!(url_encode_component("a b&c=1"), "a%20b%26c%3D1");
    }

    #[test]
    fn logs_redaction_and_encoded_url_budget_cover_windows_and_secrets() {
        let mut entry = DiagnosticEntry {
            id: 43,
            timestamp: Utc::now(),
            level: DiagnosticLevel::Error,
            source: "broomie_gui::test".to_string(),
            message: "Read C:\\Users\\Alice and c:/users/Bob_01".to_string(),
            detail: Some(
                concat!(
                    "password=hunter2\n",
                    "token=tok_secret\n",
                    "api_key=vt123\n",
                    "ghp_1234567890abcdef\n",
                    "sk-proj12345678\n",
                    "Bearer abcdef\n",
                    "Authorization: Basic xyz\n",
                    "disk-0 status ok"
                )
                .to_string(),
            ),
            origin: DiagnosticOrigin::Live,
        };
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "testhost".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let report = format_bug_report(&entry, &profile);
        let redacted = redact_diagnostic_text(&report);
        assert!(!redacted.contains("Alice"));
        assert!(!redacted.contains("Bob_01"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("tok_secret"));
        assert!(!redacted.contains("vt123"));
        assert!(!redacted.contains("ghp_1234567890abcdef"));
        assert!(!redacted.contains("sk-proj12345678"));
        assert!(!redacted.contains("abcdef"));
        assert!(!redacted.contains("Basic xyz"));
        assert!(redacted.contains("C:\\Users\\<user>"));
        assert!(redacted.contains("c:/users/<user>"));
        assert!(redacted.contains("disk-0 status ok"));

        // Long Unicode/punctuation report gets percent-encoded cleanly within both budgets.
        entry.message = "Lỗi đệ quy nặng với rất nhiều ký tự đặc biệt".repeat(4);
        let huge_report = "Đường dẫn & giá trị=lỗi tiếng Việt rất dài\n".repeat(300);
        let win_url = build_prefilled_github_issue_url_with_budget(&entry, &huge_report, 1950);
        assert!(
            win_url.len() <= 1950,
            "expected encoded URL <= 1950 bytes, got {}",
            win_url.len()
        );
        let unix_url = build_prefilled_github_issue_url_with_budget(&entry, &huge_report, 7500);
        assert!(
            unix_url.len() <= 7500,
            "expected encoded URL <= 7500 bytes, got {}",
            unix_url.len()
        );
    }

    #[tokio::test]
    async fn logs_segmented_filters_collapsible_detail_and_github_issue_audit_cleanly() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        state.section = GuiSection::Logs;
        state.push_diagnostic(
            DiagnosticEntry {
                id: 9901,
                timestamp: Utc::now(),
                level: DiagnosticLevel::Error,
                source: "broomie_gui::logs_test".to_string(),
                message: "Live test error payload".to_string(),
                detail: Some("RAW_PAYLOAD_LINE_9901\n/Users/alice/private".to_string()),
                origin: DiagnosticOrigin::Live,
            },
            false,
        );
        state.push_diagnostic(
            DiagnosticEntry {
                id: 9902,
                timestamp: Utc::now() - chrono::Duration::seconds(60),
                level: DiagnosticLevel::Warn,
                source: "broomie_gui::logs_test".to_string(),
                message: "Historical warning payload".to_string(),
                detail: None,
                origin: DiagnosticOrigin::PersistedFile,
            },
            false,
        );

        let mut rt = Runtime::new(
            state.clone(),
            view_gui,
            (1280.0, 820.0),
            Env::new(true, 1.0),
        );
        rt.frame(0.0);

        assert!(rt.find("logs-severity-segmented").is_some());
        assert!(rt.find("logs-session-segmented").is_some());
        assert!(rt.find("log-entry-0").is_some());

        // Severity filter pill switches filter & hides non-matching items
        let (wx, wy) = rt.find("log-filter-warnings").expect("log-filter-warnings");
        rt.pointer_down(wx, wy);
        rt.pointer_up(wx, wy);
        rt.frame(0.0);
        assert_eq!(rt.state.log_filter, GuiLogFilter::Warnings);

        let (ax, ay) = rt.find("log-filter-all").expect("log-filter-all");
        rt.pointer_down(ax, ay);
        rt.pointer_up(ax, ay);
        rt.frame(0.0);
        assert_eq!(rt.state.log_filter, GuiLogFilter::All);

        // Session filter pill toggles Current/History cleanly
        let (hx, hy) = rt.find("log-session-history").expect("log-session-history");
        rt.pointer_down(hx, hy);
        rt.pointer_up(hx, hy);
        rt.frame(0.0);
        assert_eq!(rt.state.log_session_filter, GuiLogSessionFilter::History);

        let (sx, sy) = rt.find("log-session-all").expect("log-session-all");
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(0.0);
        assert_eq!(rt.state.log_session_filter, GuiLogSessionFilter::All);

        // Open the entry that carries raw diagnostic detail and verify Collapsible + Open GitHub Issue button
        let (target_idx, entry_id) = rt
            .state
            .filtered_diagnostics()
            .iter()
            .enumerate()
            .find(|(_, d)| d.detail.is_some())
            .map(|(i, d)| (i, d.id))
            .expect("entry with raw diagnostic detail");
        let (ex, ey) = rt
            .find(&format!("log-entry-{target_idx}"))
            .expect("log entry with detail");
        rt.pointer_down(ex, ey);
        rt.pointer_up(ex, ey);
        rt.frame(0.0);
        rt.frame(0.05);

        assert!(rt.find("log-detail-panel").is_some());
        assert!(rt.find("log-detail-raw-collapsible").is_some());
        assert!(rt.find("log-open-github-issue-btn").is_some());
        assert!(rt.find("log-copy-bug-report-btn").is_some());

        // Collapsible defaults closed and expands cleanly via GuiAction::ToggleLogRawDetail
        assert!(!rt.state.log_raw_detail_expanded.contains(&entry_id));
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleLogRawDetail(entry_id));
        });
        rt.frame(0.0);
        assert!(rt.state.log_raw_detail_expanded.contains(&entry_id));
        assert!(
            rt.elements().iter().any(|e| e
                .text
                .as_deref()
                .is_some_and(|t| t.contains("RAW_PAYLOAD_LINE_9901"))),
            "expected expanded raw detail text inside modal"
        );
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleLogRawDetail(entry_id));
        });
        rt.frame(0.0);
        assert!(!rt.state.log_raw_detail_expanded.contains(&entry_id));

        for (label, theme_kind, lang, vp, env, rm) in [
            (
                "logs-960-dark",
                ThemeKind::Adaptive,
                Language::En,
                (960.0, 620.0),
                Env::new(true, 1.0),
                false,
            ),
            (
                "logs-1280-studiolight-vi",
                ThemeKind::StudioLight,
                Language::Vi,
                (1280.0, 820.0),
                Env::new(false, 1.0),
                true,
            ),
            (
                "logs-1728-hc-2x",
                ThemeKind::HighContrast,
                Language::En,
                (1728.0, 1117.0),
                Env::new(true, 2.0),
                false,
            ),
        ] {
            let mut st = state.clone();
            st.config.theme = theme_kind;
            st.settings_draft.theme = theme_kind;
            st.config.lang = lang;
            st.settings_draft.lang = lang;
            let mut audit_rt = Runtime::new(st, view_gui, vp, env);
            audit_rt.set_system_reduced_motion(rm);
            audit_rt.frame(0.0);
            audit_rt.frame(0.05);
            let report = audit_runtime_layout(&audit_rt, vp);
            assert_eq!(report.toolbar_count, 1, "[{label}] toolbar_count");
            assert_eq!(report.empty_toolbars, 0, "[{label}] empty_toolbars");
            assert!(
                report.overflow_elements.is_empty(),
                "[{label}] overflows: {:#?}",
                report.overflow_elements
            );
            assert!(
                report.debug_leak_texts.is_empty(),
                "[{label}] debug leaks: {:#?}",
                report.debug_leak_texts
            );
        }
    }
}
