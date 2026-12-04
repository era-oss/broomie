//! Cleaner view: category pills, risk filters, deletion mode bar, External Volume,
//! category-grouped proportional size bars, sibling Elevate action, and SplitPane Inspector.

use std::borrow::Cow;

use broomie_core::analyzer::{SecretFindingKind, SecretSeverity};
use broomie_core::cleaners::CleanMethod;
use broomie_core::platform::CloudProvider;
use broomie_core::{CleanItemOutcome, DeletionMode, Language, verify_cleanup_plan};
use broomie_i18n::tr;
use rune::{Align, Cx, El, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Cell, Checkbox, ControlSize, Table, TableColumn, TableStyle, glyphs,
};

use crate::components::inspector::{
    copyable_command_box, deletion_mode_bar, empty_state, hub_tabs_bar, kv_row, neutral_badge,
    risk_badge, section_card, status_pill,
};
use crate::state::cleaner::format_selection_summary;
use crate::state::{
    CleanerCategoryFilter, FilePickTarget, FolderPickTarget, GuiAction, GuiState, RiskFilter,
    format_bytes, format_cleaner_category, format_deletion_mode, format_scan_profile,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let (_win_w, win_h) = cx.window_size();

    let cat_tabs: Vec<(&str, bool, GuiAction)> = CleanerCategoryFilter::ALL
        .iter()
        .map(|&c| {
            (
                tr(lang, c.i18n_key()),
                state.cleaner_category_filter == c,
                GuiAction::SetCleanerCategoryFilter(c),
            )
        })
        .collect();

    let risk_tabs: Vec<(&str, bool, GuiAction)> = RiskFilter::ALL
        .iter()
        .map(|&r| {
            (
                tr(lang, r.i18n_key()),
                state.cleaner_risk_filter == r,
                GuiAction::SetCleanerRiskFilter(r),
            )
        })
        .collect();

    let secondary_tools = row()
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            Checkbox::new(state.cleaner_admin_only)
                .label(tr(lang, "gui.cleaner.admin_only"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleCleanerAdminOnly);
                })
                .build(k),
        )
        .child(
            Button::new(tr(lang, "gui.cleaner.cat_privacy"))
                .variant(if state.privacy_hygiene_drawer_open {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::TogglePrivacyHygieneDrawer);
                })
                .build(k)
                .key("cleaner-privacy-drawer-btn"),
        )
        .child(
            Button::new(tr(lang, "plan.title"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::GenerateCleanupPlan);
                })
                .build(k)
                .key("cleaner-generate-plan-btn"),
        )
        .child(
            Button::new(tr(lang, "report.export"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(state.clean_summary.is_none())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::PickExportReportPath);
                })
                .build(k)
                .key("cleaner-export-report-btn"),
        );

    let toolbar = col()
        .key("cleaner-summary")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(hub_tabs_bar(
            theme,
            "cleaner-cat-tabs",
            &cat_tabs,
            None,
            dispatch,
        ))
        .child(hub_tabs_bar(
            theme,
            "cleaner-risk-tabs",
            &risk_tabs,
            Some(secondary_tools),
            dispatch,
        ));

    if state.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume {
        return render_external_volume(state, theme, toolbar, dispatch);
    }

    let items = state.filtered_cleaner_items();
    let all_cleaned_empty = state.clean_banner_visible
        && state.cleaner_items().is_empty()
        && state.clean_summary.as_ref().is_some_and(|s| {
            s.mode != DeletionMode::DryRun
                && s.succeeded_count > 0
                && s.failed_count == 0
                && s.skipped_count == 0
        });
    let table_section = if items.is_empty() {
        if all_cleaned_empty && let Some(summary) = &state.clean_summary {
            let (title, body) = match lang {
                Language::En => (
                    "All cleaned!",
                    format!(
                        "Cleaned {} item(s) ({} freed). Run Refresh to scan again.",
                        summary.succeeded_count,
                        format_bytes(summary.freed_bytes),
                    ),
                ),
                Language::Vi => (
                    "Đã dọn sạch!",
                    format!(
                        "Đã dọn {} mục (giải phóng {}). Nhấn Làm mới để quét lại.",
                        summary.succeeded_count,
                        format_bytes(summary.freed_bytes),
                    ),
                ),
            };
            empty_state(theme, "cleaner-all-cleaned", title, &body)
        } else {
            empty_state(
                theme,
                "cleaner-empty",
                tr(lang, "nav.section.cleaner"),
                match lang {
                    Language::En => "Run Refresh to scan system, browser, and application caches.",
                    Language::Vi => {
                        "Nhấn Làm mới để quét bộ nhớ đệm hệ thống, trình duyệt và ứng dụng."
                    }
                },
            )
        }
    } else {
        let theme_cell = theme.clone();
        let accent = k.c.text_accent;
        let table = Table::new(
            |s: &S| &s.gui().widgets.cleaner_table,
            |s: &mut S| &mut s.gui_mut().widgets.cleaner_table,
            |s: &S| s.gui().filtered_cleaner_items().len(),
            |s: &S, i| {
                s.gui()
                    .filtered_cleaner_items()
                    .get(i)
                    .map(|it| Cow::Owned(it.id.clone()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("sel", "")
                .label("Select")
                .width(36.0)
                .min(36.0)
                .max(36.0)
                .resizable(false),
        )
        .column(TableColumn::new("item", "Item & Path").flex(2.3).min(190.0))
        .column(
            TableColumn::new("category", "Category")
                .width(114.0)
                .min(90.0),
        )
        .column(TableColumn::new("risk", "Risk").width(146.0).min(104.0))
        .column(
            TableColumn::new("size", "Size")
                .width(102.0)
                .min(80.0)
                .align(Align::End),
        )
        .style(TableStyle {
            row_height: 46.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let list = s.gui().filtered_cleaner_items();
            let Some(item) = list.get(i) else {
                return Cell::text("");
            };
            let kc = &theme_cell.kit;
            match col_id {
                "sel" => {
                    let checked = s.gui().is_item_selected(&item.id);
                    let id_toggle = item.id.clone();
                    Cell::el(
                        Checkbox::new(checked)
                            .label(&item.label)
                            .hide_label()
                            .on_toggle_tx(move |st: &mut S, tx: &mut Tx| {
                                dispatch(st, tx, GuiAction::ToggleCleanItem(id_toggle.clone()));
                            })
                            .build(kc),
                    )
                }
                "item" => {
                    let item_outcome = s.gui().cleaner_item_outcome(&item.id);
                    let mut title_row = row().w_full().min_w(0.0).gap(6.0).center_y().child(
                        text(&item.label)
                            .font(kc.ty.ui_medium)
                            .color(kc.c.text_base)
                            .truncate(),
                    );
                    if matches!(item.method, CleanMethod::CloudDehydrate) {
                        title_row = title_row.child(
                            status_pill(
                                &theme_cell,
                                tr(lang, "cloud.dehydrate"),
                                kc.c.info.fg,
                                kc.c.info.bg,
                                kc.c.info.border,
                            )
                            .key(format!("cleaner-dehydrate-badge-{i}")),
                        );
                    }
                    if let Some(outcome) = item_outcome
                        && let Some(badge) = render_clean_outcome_badge(
                            &theme_cell,
                            lang,
                            outcome,
                            format!("cleaner-item-outcome-{i}"),
                        )
                    {
                        title_row = title_row.child(badge);
                    }
                    let (subtitle, subtitle_color) = if let Some(outcome) = item_outcome
                        && let Some(reason) = outcome.error.as_deref()
                    {
                        (
                            format!("{reason} · {}", item.path.display()),
                            outcome_subtitle_color(&theme_cell, outcome),
                        )
                    } else {
                        (
                            format!("{} file(s) · {}", item.file_count, item.path.display()),
                            kc.c.text_faint,
                        )
                    };
                    Cell::el(
                        col()
                            .key(format!("cleaner-item-{i}"))
                            .w_full()
                            .min_w(0.0)
                            .gap(1.0)
                            .child(title_row)
                            .child(
                                text(subtitle)
                                    .font(kc.ty.small)
                                    .color(subtitle_color)
                                    .truncate(),
                            ),
                    )
                }
                "category" => Cell::el(neutral_badge(
                    &theme_cell,
                    format_cleaner_category(item.category),
                )),
                "risk" => {
                    let mut r = row()
                        .gap(6.0)
                        .center_y()
                        .child(risk_badge(&theme_cell, item.risk));
                    if item.requires_elevation.is_some() {
                        let id_elev = item.id.clone();
                        r = r.child(
                            Button::new(tr(lang, "gui.cleaner.elevate_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .icon(&glyphs::LOCK)
                                .on_press_tx(move |st: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        st,
                                        tx,
                                        GuiAction::RequestElevateItem(id_elev.clone()),
                                    );
                                })
                                .build(kc)
                                .key(format!("elevate-item-{i}")),
                        );
                    }
                    Cell::el(r)
                }
                _ => Cell::text(format_bytes(item.size_bytes))
                    .mono()
                    .color(accent),
            }
        })
        .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleCleanItem(row_id.to_string()));
        })
        .build(host, k);

        let max_h = (win_h - 360.0).clamp(220.0, 480.0);
        let table_h = (items.len() as f32 * 46.0 + 38.0).clamp(180.0, max_h);
        el().w_full()
            .h(table_h)
            .min_h(0.0)
            .radius(k.radius.md)
            .border(1.0, k.c.border_weak)
            .child(table.h_full())
    };

    let all_visible_selected = state.are_all_filtered_cleaner_items_selected();
    let stats = state.cleaner_selection_stats();
    let summary_text = format_selection_summary(lang, state.scan_summary.is_some(), stats);

    let selection_bar = row()
        .key("cleaner-selection-bar")
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(8.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(
            Button::new(tr(
                lang,
                if all_visible_selected {
                    "gui.cleaner.deselect_all"
                } else {
                    "gui.cleaner.select_all"
                },
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(items.is_empty())
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSelectAllCleanerItems);
            })
            .build(k)
            .key("cleaner-select-all-btn"),
        )
        .child(
            Button::new(tr(lang, "gui.cleaner.select_safe"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(items.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectSafeCleanerItems);
                })
                .build(k)
                .key("cleaner-select-safe-btn"),
        )
        .child(
            Button::new(tr(lang, "gui.cleaner.clear_sel"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .disabled(stats.section_selected_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearCleanerSelection);
                })
                .build(k)
                .key("cleaner-clear-sel-btn"),
        )
        .child(spacer())
        .child(
            text(summary_text.clone())
                .key("cleaner-selection-summary")
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        );

    let action_bar = col()
        .key("cleaner-action-bar")
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(10.0)
        .gap(8.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
            dispatch,
        ))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(summary_text)
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(spacer())
                .child(
                    Button::new(tr(lang, "gui.cleaner.run_clean"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Regular)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanCleaner);
                        })
                        .build(k)
                        .key("cleaner-clean-btn"),
                ),
        );

    let mut root_col = col()
        .key("view-cleaner")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar);

    if state.deletion_mode == DeletionMode::Shred {
        root_col = root_col.child(render_nist_guidance_banner(state, theme, dispatch));
    }

    if let Some(banner) = render_post_clean_banner(state, theme, dispatch) {
        root_col = root_col.child(banner);
    }

    root_col = root_col
        .child(selection_bar)
        .child(table_section)
        .child(action_bar)
        .child(render_cloud_storage_card(state, theme, dispatch))
        .child(render_browser_domains_card(state, theme, dispatch));

    if state.last_cleanup_plan.is_some() || state.privacy_hygiene_drawer_open {
        root_col = root_col.child(render_cleanup_plan_card(state, theme, dispatch));
    }

    if state.privacy_hygiene_drawer_open {
        root_col = root_col.child(render_privacy_hygiene_section(state, theme, dispatch));
    }

    root_col
}

fn is_failed_outcome(outcome: &CleanItemOutcome) -> bool {
    let is_skipped = outcome.outcome.eq_ignore_ascii_case("skipped")
        || outcome.outcome.eq_ignore_ascii_case("alreadydataless")
        || outcome.outcome.eq_ignore_ascii_case("dryrun");
    outcome.outcome.eq_ignore_ascii_case("failed") || (outcome.error.is_some() && !is_skipped)
}

pub(crate) fn outcome_subtitle_color(
    theme: &BroomieTheme,
    outcome: &CleanItemOutcome,
) -> rune::Color {
    if is_failed_outcome(outcome) {
        theme.kit.c.danger.fg
    } else if outcome.outcome.eq_ignore_ascii_case("dryrun") {
        theme.kit.c.info.fg
    } else {
        theme.kit.c.warning.fg
    }
}

pub(crate) fn render_clean_outcome_badge(
    theme: &BroomieTheme,
    lang: Language,
    outcome: &CleanItemOutcome,
    key: String,
) -> Option<El> {
    let k = &theme.kit;
    if is_failed_outcome(outcome) {
        let label = match lang {
            Language::En => "Failed",
            Language::Vi => "Thất bại",
        };
        Some(
            status_pill(
                theme,
                label,
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
            )
            .key(key),
        )
    } else if outcome.outcome.eq_ignore_ascii_case("skipped")
        || outcome.outcome.eq_ignore_ascii_case("alreadydataless")
    {
        let label = match lang {
            Language::En => "Skipped",
            Language::Vi => "Đã bỏ qua",
        };
        Some(
            status_pill(
                theme,
                label,
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key(key),
        )
    } else if outcome.outcome.eq_ignore_ascii_case("dryrun") {
        let label = match lang {
            Language::En => "Dry-Run",
            Language::Vi => "Chạy thử",
        };
        Some(status_pill(theme, label, k.c.info.fg, k.c.info.bg, k.c.info.border).key(key))
    } else {
        None
    }
}

pub(crate) fn render_post_clean_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if !state.clean_banner_visible {
        return None;
    }
    let summary = state.clean_summary.as_ref()?;
    let k = &theme.kit;
    let lang = state.active_lang();
    let freed = format_bytes(summary.freed_bytes);

    let (role, msg) = if summary.mode == DeletionMode::DryRun {
        let text_msg = match lang {
            Language::En => format!(
                "Dry-run preview: {} item(s) ({freed} would be freed), {} skipped, {} failed — no files were deleted.",
                summary.succeeded_count, summary.skipped_count, summary.failed_count
            ),
            Language::Vi => format!(
                "Xem trước chạy thử (Dry-run): {} mục (sẽ giải phóng {freed}), {} đã bỏ qua, {} thất bại — chưa có tệp nào bị xóa.",
                summary.succeeded_count, summary.skipped_count, summary.failed_count
            ),
        };
        (k.c.info, text_msg)
    } else if summary.failed_count > 0 {
        let text_msg = match lang {
            Language::En => format!(
                "Cleaned {} item(s) ({freed} freed), {} skipped, {} failed. Remaining flagged items below were NOT deleted.",
                summary.succeeded_count, summary.skipped_count, summary.failed_count
            ),
            Language::Vi => format!(
                "Đã dọn {} mục (giải phóng {freed}), {} đã bỏ qua, {} thất bại. Các mục còn lại có nhãn bên dưới CHƯA được xóa.",
                summary.succeeded_count, summary.skipped_count, summary.failed_count
            ),
        };
        (k.c.danger, text_msg)
    } else if summary.skipped_count > 0 {
        let text_msg = match lang {
            Language::En => format!(
                "Cleaned {} item(s) ({freed} freed), {} skipped. Remaining items marked Skipped were NOT deleted.",
                summary.succeeded_count, summary.skipped_count
            ),
            Language::Vi => format!(
                "Đã dọn {} mục (giải phóng {freed}), {} đã bỏ qua. Các mục gắn nhãn Đã bỏ qua CHƯA được xóa.",
                summary.succeeded_count, summary.skipped_count
            ),
        };
        (k.c.warning, text_msg)
    } else {
        let text_msg = match lang {
            Language::En => format!(
                "Cleaned {} item(s) ({freed} freed). Deleted items were removed from the list.",
                summary.succeeded_count
            ),
            Language::Vi => format!(
                "Đã dọn {} mục (giải phóng {freed}). Các mục đã xóa đã được gỡ khỏi danh sách.",
                summary.succeeded_count
            ),
        };
        (k.c.success, text_msg)
    };

    let dismiss_label = match lang {
        Language::En => "Dismiss",
        Language::Vi => "Ẩn",
    };

    Some(
        row()
            .key("cleaner-post-clean-banner")
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.sm)
            .fill(role.bg)
            .border(1.0, role.border)
            .child(
                text(msg)
                    .font(k.ty.small_medium)
                    .color(role.fg)
                    .wrap()
                    .grow(1.0),
            )
            .child(
                Button::new(dismiss_label)
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissCleanBanner);
                    })
                    .build(k)
                    .key("cleaner-dismiss-clean-banner-btn"),
            ),
    )
}

fn render_nist_guidance_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let mut c = col()
        .key("cleaner-nist-guidance")
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(k.c.warning.bg)
        .border(1.0, k.c.warning.border)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "privacy.nist_ssd_note"))
                        .font(k.ty.small_medium)
                        .color(k.c.warning.fg)
                        .wrap()
                        .grow(1.0),
                )
                .child(
                    Button::new(tr(lang, "jobs.refresh"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ProbeVolumeSanitization);
                        })
                        .build(k)
                        .key("nist-probe-btn"),
                ),
        );

    if let Some(prof) = &state.volume_sanitization {
        c = c.child(
            text(format!(
                "Volume: {} • SSD: {} • CoW: {} — {}",
                prof.filesystem.as_deref().unwrap_or("unknown"),
                prof.is_ssd
                    .map(|b| if b { "yes" } else { "no" })
                    .unwrap_or("unknown"),
                if prof.is_cow_fs { "yes" } else { "no" },
                prof.nist_guidance
            ))
            .font(k.ty.mono)
            .color(k.c.text_base)
            .wrap(),
        );
    }
    c
}

fn render_cleanup_plan_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let gen_btn = Button::new(tr(lang, "plan.title"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::GenerateCleanupPlan);
        })
        .build(k)
        .key("plan-generate-btn");

    let mut actions = vec![gen_btn];
    if state.last_cleanup_plan.is_some() {
        actions.push(
            Button::new(tr(lang, "plan.apply_dry_run"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::DryRunCleanupPlan);
                })
                .build(k)
                .key("plan-dry-run-btn"),
        );
    }

    let body = if let Some(plan) = &state.last_cleanup_plan {
        let verified = verify_cleanup_plan(plan, None).is_ok();
        col()
            .w_full()
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(if verified {
                        status_pill(
                            theme,
                            tr(lang, "plan.verify_sha256"),
                            k.c.success.fg,
                            k.c.success.bg,
                            k.c.success.border,
                        )
                    } else {
                        status_pill(
                            theme,
                            "Integrity Mismatch",
                            k.c.danger.fg,
                            k.c.danger.bg,
                            k.c.danger.border,
                        )
                    })
                    .child(neutral_badge(
                        theme,
                        format!(
                            "{} • {} • {} items • {} ({} selected)",
                            format_scan_profile(plan.profile),
                            format_deletion_mode(plan.deletion_mode),
                            plan.items.len(),
                            format_bytes(plan.total_bytes),
                            format_bytes(plan.selected_bytes),
                        ),
                    )),
            )
            .child(copyable_command_box(
                theme,
                "plan-sha256-copy",
                &plan.plan_sha256,
                "Cleanup plan SHA-256 copied",
                dispatch,
            ))
    } else {
        empty_state(
            theme,
            "plan-empty",
            tr(lang, "plan.title"),
            "Generate a deterministic, SHA-256-verified cleanup plan before applying maintenance.",
        )
    };

    section_card(
        theme,
        "cleaner-cleanup-plan-card",
        tr(lang, "plan.title"),
        Some(tr(lang, "plan.verify_sha256").to_string()),
        Some(k.c.info.fg),
        None,
        actions,
        body,
    )
}

/// Shared v0.4.0 Privacy & Hygiene section surfaced in both Cleaner and Optimize views.
pub(crate) fn render_privacy_hygiene_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    // 1. OS Activity Traces
    let traces_body = if state.os_traces.is_empty() {
        empty_state(
            theme,
            "privacy-os-traces-empty",
            tr(lang, "privacy.os_traces"),
            "Scan OS activity traces (XBEL recent files, macOS SharedFileList, Windows Jump Lists).",
        )
    } else {
        let mut tcol = col().w_full().gap(6.0);
        for (idx, trace) in state.os_traces.iter().enumerate() {
            tcol = tcol.child(
                row()
                    .key(format!("os-trace-row-{idx}"))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(text(&trace.name).font(k.ty.ui_medium).color(k.c.text_base))
                    .child(if trace.safe_to_clean {
                        status_pill(
                            theme,
                            "Safe",
                            k.c.success.fg,
                            k.c.success.bg,
                            k.c.success.border,
                        )
                    } else {
                        status_pill(
                            theme,
                            "Audit Only",
                            k.c.info.fg,
                            k.c.info.bg,
                            k.c.info.border,
                        )
                    })
                    .child(spacer())
                    .child(
                        text(format_bytes(trace.size_bytes))
                            .font(k.ty.mono)
                            .color(k.c.text_accent),
                    )
                    .child(
                        text(format!("{} — {}", trace.path.display(), trace.note))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate(),
                    ),
            );
        }
        tcol
    };
    let os_traces_card = section_card(
        theme,
        "privacy-os-traces-card",
        tr(lang, "privacy.os_traces"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanOsTraces);
                })
                .build(k)
                .key("privacy-os-traces-scan-btn"),
            Button::new(tr(lang, "gui.cleaner.run_clean"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.os_trace_clean_items().is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanOsTraces);
                })
                .build(k)
                .key("privacy-os-traces-clean-btn"),
        ],
        traces_body,
    );

    // 2. Plaintext Secret Hygiene Audit (strictly redacted)
    let mut secret_col = col().w_full().gap(6.0).child(
        row()
            .w_full()
            .padding(8.0)
            .radius(k.radius.sm)
            .fill(k.c.info.bg)
            .border(1.0, k.c.info.border)
            .child(
                text(tr(lang, "privacy.secret_redacted_note"))
                    .font(k.ty.small_medium)
                    .color(k.c.info.fg)
                    .wrap(),
            ),
    );
    if let Some(report) = &state.secret_hygiene {
        if report.findings.is_empty() {
            secret_col = secret_col.child(
                text(format!(
                    "No plaintext secret findings ({} file(s) scanned).",
                    report.scanned_files
                ))
                .font(k.ty.small)
                .color(k.c.success.fg),
            );
        } else {
            for (idx, finding) in report.findings.iter().enumerate() {
                let sev_role = match finding.severity {
                    SecretSeverity::High => k.c.danger,
                    SecretSeverity::Medium => k.c.warning,
                    SecretSeverity::Low => k.c.info,
                };
                let loc = match finding.line_number {
                    Some(line) => format!("{}:{}", finding.path.display(), line),
                    None => finding.path.display().to_string(),
                };
                let kind_badge = match finding.kind {
                    SecretFindingKind::AgentMcpPlaintextSecret => status_pill(
                        theme,
                        tr(lang, "security.agent_mcp_secret"),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ),
                    SecretFindingKind::AgentDangerousAutoApprove => status_pill(
                        theme,
                        tr(lang, "security.agent_yolo_flag"),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ),
                    SecretFindingKind::UntrustedAgentMcpOrHook => status_pill(
                        theme,
                        tr(lang, "security.agent_untrusted_hook"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ),
                    SecretFindingKind::WeakAgentAuthPermissions => status_pill(
                        theme,
                        tr(lang, "security.agent_auth_perms"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ),
                    SecretFindingKind::ShellHistoryToken => {
                        neutral_badge(theme, "Shell History Token")
                    }
                    SecretFindingKind::WeakSshKeyPermissions => {
                        neutral_badge(theme, "Weak SSH Key Perms")
                    }
                    SecretFindingKind::StaleEnvBackup => neutral_badge(theme, "Stale .env Backup"),
                    SecretFindingKind::PlaintextCloudCredentialCache => {
                        neutral_badge(theme, "Cloud Credential Cache")
                    }
                }
                .key(format!("secret-finding-kind-{idx}"));

                let mut frow = row()
                    .key(format!("secret-finding-row-{idx}"))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(status_pill(
                        theme,
                        format!("{:?}", finding.severity),
                        sev_role.fg,
                        sev_role.bg,
                        sev_role.border,
                    ))
                    .child(kind_badge)
                    .child(neutral_badge(theme, &finding.rule_id))
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(format!("{loc} • {}", finding.redacted_preview))
                                    .font(k.ty.mono)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(&finding.remediation)
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .wrap(),
                            ),
                    );
                if finding.can_fix_permissions {
                    let fix_path = finding.path.clone();
                    frow = frow.child(
                        Button::new(tr(lang, "privacy.fix_ssh_perms"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestFixSshKeyPermissions {
                                        path: fix_path.clone(),
                                        dry_run: false,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("privacy-fix-ssh-perms-btn-{idx}")),
                    );
                }
                secret_col = secret_col.child(frow);
            }
        }
    }
    let secret_card = section_card(
        theme,
        "privacy-secret-hygiene-card",
        tr(lang, "privacy.secret_audit"),
        None,
        Some(k.c.warning.fg),
        None,
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AuditSecretHygiene);
                })
                .build(k)
                .key("privacy-secret-audit-btn"),
        ],
        secret_col,
    );

    // 3. Privacy Permissions Audit
    let perms_body = if let Some(report) = &state.privacy_permissions {
        let mut pcol = col().w_full().gap(6.0);
        for note in &report.source_notes {
            pcol = pcol.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
        if report.entries.is_empty() {
            pcol = pcol.child(
                text("No application privacy permissions recorded.")
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            for (idx, entry) in report.entries.iter().take(40).enumerate() {
                pcol = pcol.child(
                    row()
                        .key(format!("privacy-perm-row-{idx}"))
                        .w_full()
                        .padding(8.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .radius(k.radius.sm)
                        .fill(k.c.layer_02)
                        .child(
                            text(&entry.app_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base),
                        )
                        .child(neutral_badge(theme, format!("{:?}", entry.category)))
                        .child(if entry.granted {
                            status_pill(
                                theme,
                                "Granted",
                                k.c.warning.fg,
                                k.c.warning.bg,
                                k.c.warning.border,
                            )
                        } else {
                            status_pill(
                                theme,
                                "Denied",
                                k.c.success.fg,
                                k.c.success.bg,
                                k.c.success.border,
                            )
                        })
                        .child(neutral_badge(theme, &entry.source))
                        .child(spacer())
                        .child(
                            text(&entry.detail)
                                .font(k.ty.mono)
                                .color(k.c.text_muted)
                                .truncate(),
                        ),
                );
            }
        }
        pcol
    } else {
        empty_state(
            theme,
            "privacy-perms-empty",
            tr(lang, "privacy.permissions_audit"),
            "Inspect TCC, Flatpak overrides, and Windows ConsentStore permissions.",
        )
    };
    let perms_card = section_card(
        theme,
        "privacy-permissions-card",
        tr(lang, "privacy.permissions_audit"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AuditPrivacyPermissions);
                })
                .build(k)
                .key("privacy-permissions-audit-btn"),
        ],
        perms_body,
    );

    // 4. EXIF / Document Metadata Scrubber
    let mut scrub_actions = vec![
        Button::new(tr(lang, "picker.choose_file"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::PickFile(FilePickTarget::MetadataInspect));
            })
            .build(k)
            .key("privacy-metadata-pick-btn"),
    ];
    if let Some(rep) = &state.metadata_report
        && rep.supported_for_scrub
    {
        let p_dry = rep.path.clone();
        let p_scrub = rep.path.clone();
        scrub_actions.push(
            Button::new(tr(lang, "delete_mode.dry_run"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestScrubFileMetadata {
                            paths: vec![p_dry.clone()],
                            dry_run: true,
                        },
                    );
                })
                .build(k)
                .key("privacy-metadata-dry-run-btn"),
        );
        scrub_actions.push(
            Button::new(tr(lang, "privacy.scrub_metadata"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestScrubFileMetadata {
                            paths: vec![p_scrub.clone()],
                            dry_run: false,
                        },
                    );
                })
                .build(k)
                .key("privacy-metadata-scrub-btn"),
        );
    }

    let mut meta_col = col().w_full().gap(6.0);
    if let Some(rep) = &state.metadata_report {
        let mut head_row = row()
            .w_full()
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(rep.path.display().to_string())
                    .font(k.ty.mono)
                    .color(k.c.text_base),
            )
            .child(neutral_badge(theme, format!("{:?}", rep.format)))
            .child(neutral_badge(
                theme,
                format!("{} removable", format_bytes(rep.removable_bytes)),
            ));
        if rep.has_gps {
            head_row = head_row.child(status_pill(
                theme,
                tr(lang, "privacy.scrub_gps_found"),
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
            ));
        }
        meta_col = meta_col.child(head_row);
        for (idx, f) in rep.findings.iter().enumerate() {
            meta_col = meta_col.child(
                row()
                    .key(format!("metadata-finding-{idx}"))
                    .w_full()
                    .padding(6.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(neutral_badge(theme, &f.key))
                    .child(
                        text(&f.summary)
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap(),
                    ),
            );
        }
    } else {
        meta_col = meta_col.child(
            text("Choose a JPEG, PNG, WebP, or PDF file to inspect and losslessly scrub EXIF/XMP/author metadata.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }
    for (idx, res) in state.last_scrub_results.iter().enumerate() {
        meta_col = meta_col.child(kv_row(
            theme,
            &format!("Scrub Result #{}", idx + 1),
            format!(
                "{} ({:?}): {} -> {} ({} chunks) — {}",
                res.path.display(),
                res.format,
                format_bytes(res.bytes_before),
                format_bytes(res.bytes_after),
                res.chunks_removed,
                res.note
            ),
            true,
        ));
    }

    let scrub_card = section_card(
        theme,
        "privacy-metadata-scrub-card",
        tr(lang, "privacy.scrub_metadata"),
        None,
        None,
        None,
        scrub_actions,
        meta_col,
    );

    col()
        .key("privacy-hygiene-section")
        .w_full()
        .gap(12.0)
        .child(os_traces_card)
        .child(secret_card)
        .child(perms_card)
        .child(scrub_card)
}

fn format_cloud_provider(provider: CloudProvider) -> &'static str {
    match provider {
        CloudProvider::ICloud => "iCloud Drive",
        CloudProvider::OneDrive => "OneDrive",
        CloudProvider::Dropbox => "Dropbox",
        CloudProvider::GoogleDrive => "Google Drive",
        CloudProvider::Other => "Cloud Storage",
    }
}

/// Renders the Cloud Storage & Local Cache summary card (`F02`) shared by Cleaner and Disk views.
pub(crate) fn render_cloud_storage_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let scan_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanCloudStorage);
        })
        .build(k)
        .key("cloud-storage-refresh-btn");

    let body = if let Some(summary) = &state.cloud_storage {
        if summary.providers.is_empty()
            && summary.total_hydrated_bytes == 0
            && summary.total_dataless_placeholders == 0
            && summary.total_cache_bytes == 0
        {
            empty_state(
                theme,
                "cloud-storage-empty",
                tr(lang, "cloud.title"),
                tr(lang, "cloud.empty"),
            )
        } else {
            let mut ccol = col().w_full().gap(6.0).child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(neutral_badge(
                        theme,
                        format!(
                            "{}: {} ({} files)",
                            tr(lang, "cloud.reclaim_local"),
                            format_bytes(summary.total_hydrated_bytes),
                            summary.total_hydrated_files
                        ),
                    ))
                    .child(neutral_badge(
                        theme,
                        format!("{} dataless", summary.total_dataless_placeholders),
                    ))
                    .child(neutral_badge(
                        theme,
                        format!("Cache: {}", format_bytes(summary.total_cache_bytes)),
                    )),
            );

            for (idx, prov) in summary.providers.iter().enumerate() {
                let name = format_cloud_provider(prov.provider);
                ccol = ccol.child(
                    row()
                        .key(format!("cloud-provider-row-{idx}"))
                        .role("group")
                        .label(format!(
                            "{name}: {} hydrated ({} files), {} dataless placeholders, {} cache",
                            format_bytes(prov.hydrated_bytes),
                            prov.hydrated_files,
                            prov.dataless_placeholders,
                            format_bytes(prov.cache_bytes)
                        ))
                        .w_full()
                        .padding(8.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .radius(k.radius.sm)
                        .fill(k.c.layer_02)
                        .child(text(name).font(k.ty.ui_medium).color(k.c.text_base))
                        .child(status_pill(
                            theme,
                            tr(lang, "cloud.dehydrate"),
                            k.c.info.fg,
                            k.c.info.bg,
                            k.c.info.border,
                        ))
                        .child(spacer())
                        .child(
                            text(format!(
                                "{} ({} files) • {} dataless • {} cache",
                                format_bytes(prov.hydrated_bytes),
                                prov.hydrated_files,
                                prov.dataless_placeholders,
                                format_bytes(prov.cache_bytes)
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_muted),
                        ),
                );
            }
            ccol
        }
    } else {
        empty_state(
            theme,
            "cloud-storage-empty",
            tr(lang, "cloud.title"),
            tr(lang, "cloud.empty"),
        )
    };

    section_card(
        theme,
        "cloud-storage-card",
        tr(lang, "cloud.title"),
        Some(tr(lang, "cloud.reclaim_local").to_string()),
        Some(k.c.info.fg),
        None,
        vec![scan_btn],
        body,
    )
}

fn render_browser_domains_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let domains = state.filtered_browser_domains();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectBrowserDomainStorage);
        })
        .build(k)
        .key("privacy-domains-refresh-btn");

    let body = if domains.is_empty() {
        empty_state(
            theme,
            "privacy-domains-empty",
            tr(lang, "privacy.domains"),
            tr(lang, "privacy.allowlist"),
        )
    } else {
        let mut dcol = col().w_full().gap(6.0);
        for (idx, entry) in domains.iter().take(30).enumerate() {
            let dom = entry.domain.clone();
            let allowlisted = entry.is_allowlisted || state.is_domain_allowlisted(&entry.domain);
            let mut r = row()
                .key(format!("browser-domain-row-{idx}"))
                .role("group")
                .label(format!(
                    "{} ({}) — {} cookies, {}",
                    entry.domain,
                    entry.browsers.join(", "),
                    entry.cookie_count,
                    format_bytes(entry.total_bytes)
                ))
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(2.0)
                        .child(
                            row()
                                .gap(6.0)
                                .center_y()
                                .flex_wrap()
                                .child(
                                    text(&entry.domain)
                                        .font(k.ty.ui_medium)
                                        .color(k.c.text_base),
                                )
                                .child(neutral_badge(theme, entry.browsers.join(", ")))
                                .child(if allowlisted {
                                    status_pill(
                                        theme,
                                        tr(lang, "privacy.allowlist"),
                                        k.c.success.fg,
                                        k.c.success.bg,
                                        k.c.success.border,
                                    )
                                } else {
                                    el().w(0.0).h(0.0).a11y_hidden()
                                })
                                .child(if entry.is_suggested_login {
                                    status_pill(
                                        theme,
                                        tr(lang, "privacy.suggest_logins"),
                                        k.c.info.fg,
                                        k.c.info.bg,
                                        k.c.info.border,
                                    )
                                } else {
                                    el().w(0.0).h(0.0).a11y_hidden()
                                }),
                        )
                        .child(
                            text(format!(
                                "{} cookies • {} history • LS {} • IDB {} • SW {} • Total {}",
                                entry.cookie_count,
                                entry.history_count,
                                format_bytes(entry.local_storage_bytes),
                                format_bytes(entry.indexed_db_bytes),
                                format_bytes(entry.service_worker_bytes),
                                format_bytes(entry.total_bytes),
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .truncate(),
                        ),
                )
                .child(
                    Button::new(tr(lang, "privacy.allowlist"))
                        .variant(if allowlisted {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleDomainAllowlist(dom.clone()));
                        })
                        .build(k)
                        .key(format!("browser-domain-allowlist-btn-{idx}")),
                );
            r = r.border(
                1.0,
                if allowlisted {
                    k.c.success.border
                } else {
                    k.c.border_muted
                },
            );
            dcol = dcol.child(r);
        }
        dcol
    };

    section_card(
        theme,
        "cleaner-browser-domains-card",
        tr(lang, "privacy.domains"),
        Some(tr(lang, "privacy.allowlist").to_string()),
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_external_volume<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    toolbar: El,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let (ext_sel_count, ext_total_count, ext_sel_bytes, ext_total_bytes) =
        state.external_selection_stats();
    let all_ext_selected = state.are_all_external_items_selected();

    let pick_btn = Button::new(tr(lang, "external.pick_volume"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::PickFolder(FolderPickTarget::ExternalVolume),
            );
        })
        .build(k);
    let scan_btn = Button::new(tr(lang, "external.scan"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.external_volume_root.is_none())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanExternalVolume);
        })
        .build(k);
    let select_all_ext_btn = Button::new(tr(
        lang,
        if all_ext_selected {
            "gui.cleaner.deselect_all"
        } else {
            "gui.cleaner.select_all"
        },
    ))
    .variant(ButtonVariant::Outline)
    .control_size(ControlSize::Small)
    .disabled(state.external_items.is_empty())
    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
        dispatch(s, tx, GuiAction::ToggleSelectAllExternalItems);
    })
    .build(k)
    .key("external-select-all-btn");
    let clean_ext_btn = Button::new(tr(lang, "gui.cleaner.run_clean"))
        .variant(ButtonVariant::Danger)
        .control_size(ControlSize::Small)
        .disabled(state.selected_external_ids.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanExternalVolume);
        })
        .build(k)
        .key("external-clean-btn");

    let mut ext_list = col().w_full().min_h(0.0).gap(8.0);
    if let Some(banner) = render_post_clean_banner(state, theme, dispatch) {
        ext_list = ext_list.child(banner);
    }
    ext_list = ext_list.child(
        row()
            .key("external-selection-bar")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(8.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.md)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(select_all_ext_btn)
            .child(spacer())
            .child(
                text(format!(
                    "{ext_sel_count} / {ext_total_count} selected · {} / {} reclaimable",
                    format_bytes(ext_sel_bytes),
                    format_bytes(ext_total_bytes)
                ))
                .key("external-selection-summary")
                .font(k.ty.small_medium)
                .color(k.c.text_base),
            ),
    );
    if state.external_items.is_empty() {
        ext_list = ext_list.child(empty_state(
            theme,
            "external-empty",
            tr(lang, "external.title"),
            tr(lang, "external.empty"),
        ));
    } else {
        for (idx, item) in state.external_items.iter().enumerate() {
            let id = item.id.clone();
            let selected = state.selected_external_ids.contains(&id);
            let mut r = row()
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .child(
                    Checkbox::new(selected)
                        .label(format!(
                            "{} ({}) — {}",
                            item.label,
                            format_bytes(item.size_bytes),
                            item.path.display()
                        ))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleExternalItem(id.clone()));
                        })
                        .build(k),
                );
            if let Some(outcome) = state.cleaner_item_outcome(&item.id) {
                if let Some(badge) = render_clean_outcome_badge(
                    theme,
                    lang,
                    outcome,
                    format!("external-item-outcome-{idx}"),
                ) {
                    r = r.child(badge);
                }
                if let Some(reason) = outcome.error.as_deref() {
                    r = r.child(
                        text(reason)
                            .font(k.ty.small)
                            .color(outcome_subtitle_color(theme, outcome))
                            .wrap(),
                    );
                }
            }
            ext_list = ext_list.child(r);
        }
    }

    col()
        .key("view-cleaner")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar)
        .child(section_card(
            theme,
            "external-volume-card",
            tr(lang, "external.title"),
            Some(
                state
                    .external_volume_root
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| tr(lang, "external.desc").to_string()),
            ),
            None,
            None,
            vec![pick_btn, scan_btn, clean_ext_btn],
            ext_list,
        ))
}
