//! Dev Caches view: split into Global Toolchains & AI Caches vs `$HOME` Project Artifacts
//! (Stale/Recent/Active + idle days), `idle_days` presets, `Include Recent` switch, Rust `cargo sweep`,
//! Docker/Podman mutual-exclusion guard, Deletion Mode, Export Report, and SplitPane Inspector.

use broomie_core::cleaners::CleanItem;
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, Progress, SegmentedControl, SplitPane, Switch, glyphs,
};

use crate::components::inspector::{
    copyable_command_box, deletion_mode_bar, empty_state, kv_row, risk_badge, section_card,
    status_pill,
};
use crate::state::{
    CargoSweepOption, GuiAction, GuiListKind, GuiState, format_activity, format_bytes,
    format_cleaner_category,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

const IDLE_DAY_PRESETS: [u64; 5] = [7, 14, 30, 60, 90];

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
    let items = state.filtered_dev_cache_items();

    let sweep_labels: Vec<&str> = CargoSweepOption::ALL
        .iter()
        .map(|o| tr(lang, o.i18n_key()))
        .collect();
    let sweep_idx = CargoSweepOption::ALL
        .iter()
        .position(|&o| o == state.dev_sweep_days);

    let idle_labels: Vec<String> = IDLE_DAY_PRESETS.iter().map(|d| format!("{d}d")).collect();
    let idle_label_refs: Vec<&str> = idle_labels.iter().map(String::as_str).collect();
    let idle_idx = IDLE_DAY_PRESETS
        .iter()
        .position(|&d| d == state.dev_idle_days);

    let toolbar = col()
        .key("dev-caches-summary")
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(tr(lang, "dev.idle_days"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    SegmentedControl::new(&idle_label_refs, idle_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&days) = IDLE_DAY_PRESETS.get(idx) {
                                dispatch(s, tx, GuiAction::SetDevIdleDays(days));
                            }
                        })
                        .build(k)
                        .key("dev-idle-days-control"),
                )
                .child(
                    Switch::new(state.dev_include_recent)
                        .label(tr(lang, "dev.include_recent"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleDevIncludeRecent);
                        })
                        .build(k)
                        .key("dev-include-recent-switch"),
                )
                .child(
                    text(tr(lang, "dev.cargo_sweep"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    SegmentedControl::new(&sweep_labels, sweep_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&opt) = CargoSweepOption::ALL.get(idx) {
                                dispatch(s, tx, GuiAction::SetDevSweepOption(opt));
                            }
                        })
                        .build(k),
                )
                .child(status_pill(
                    theme,
                    tr(lang, "dev.container_mutex_note"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                )),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(deletion_mode_bar(
                    theme,
                    lang,
                    state.deletion_mode,
                    dispatch,
                ))
                .child(
                    Button::new(tr(lang, "dev.select_safe_stale"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectSafeStaleDevItems);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "dev.scan"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanDevCaches);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "report.export"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(state.clean_summary.is_none())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickExportReportPath);
                        })
                        .build(k)
                        .key("dev-export-report-btn"),
                )
                .child(
                    Button::new(tr(lang, "dev.clean_selected"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanDevCaches);
                        })
                        .build(k)
                        .key("dev-clean-btn"),
                ),
        );

    let mut list_col = col().w_full().min_h(0.0).gap(10.0);
    if items.is_empty() {
        list_col = list_col.child(empty_state(
            theme,
            "dev-empty",
            tr(lang, "nav.section.dev_caches"),
            "Run Scan Dev Caches to discover global toolchains, AI caches, and stale project artifacts.",
        ));
    } else {
        let max_bytes = items.iter().map(|i| i.size_bytes).max().unwrap_or(1).max(1);
        let (start, end, page_bar) = pagination_bar(
            theme,
            "dev",
            GuiListKind::DevCaches,
            items.len(),
            state,
            dispatch,
        );
        if let Some(bar) = page_bar {
            list_col = list_col.child(bar);
        }
        let global_items: Vec<(usize, &CleanItem)> = items[start..end]
            .iter()
            .enumerate()
            .filter(|(_, i)| i.activity.is_none())
            .map(|(offset, i)| (start + offset, *i))
            .collect();
        let project_items: Vec<(usize, &CleanItem)> = items[start..end]
            .iter()
            .enumerate()
            .filter(|(_, i)| i.activity.is_some())
            .map(|(offset, i)| (start + offset, *i))
            .collect();

        if !global_items.is_empty() {
            list_col = list_col.child(render_dev_group(
                state,
                theme,
                tr(lang, "dev.global"),
                &global_items,
                max_bytes,
                dispatch,
            ));
        }
        if !project_items.is_empty() {
            list_col = list_col.child(render_dev_group(
                state,
                theme,
                tr(lang, "dev.projects"),
                &project_items,
                max_bytes,
                dispatch,
            ));
        }
    }

    let inspected = items
        .iter()
        .copied()
        .find(|i| state.is_item_selected(&i.id))
        .or_else(|| items.first().copied());

    let inspector = if let Some(item) = inspected {
        let mut dcol = col()
            .gap(8.0)
            .child(kv_row(theme, "Path", item.path.display().to_string(), true))
            .child(kv_row(theme, "Size", format_bytes(item.size_bytes), true))
            .child(kv_row(theme, "Files", item.file_count.to_string(), true))
            .child(kv_row(theme, "Cleaner ID", &item.cleaner_id, true))
            .child(kv_row(
                theme,
                "Category",
                format_cleaner_category(item.category),
                false,
            ))
            .child(kv_row(
                theme,
                "Activity",
                format_activity(item.activity.as_ref()),
                false,
            ));

        if !item.active_pids.is_empty() {
            let pids = item
                .active_pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            dcol = dcol.child(status_pill(
                theme,
                format!("Locked by active PID(s): {pids}"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        }

        if let Some(plan) = &item.requires_elevation {
            dcol = dcol
                .child(kv_row(theme, "Elevation Reason", &plan.description, false))
                .child(copyable_command_box(
                    theme,
                    "dev-inspector-elevate-cmd",
                    &plan.command,
                    "Elevated command copied",
                    dispatch,
                ));
        }

        if let Some(notes) = &item.notes {
            dcol = dcol.child(kv_row(theme, "Notes", notes, false));
        }

        section_card(
            theme,
            "dev-inspector",
            &item.label,
            Some(item.cleaner_id.clone()),
            Some(theme.risk_color(item.risk)),
            None,
            vec![risk_badge(theme, item.risk)],
            dcol,
        )
    } else {
        empty_state(
            theme,
            "dev-inspector-empty",
            tr(lang, "dev.inspector_title"),
            "Select or scan dev caches to inspect artifact details.",
        )
    };

    let split = SplitPane::horizontal(state.widgets.split_dev_ratio, list_col, inspector)
        .key("dev-split")
        .min_sizes(320.0, 260.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_dev_ratio = r;
        })
        .build(k);

    col()
        .key("view-dev-caches")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar)
        .child(split)
}

fn render_dev_group<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    title: &str,
    group_items: &[(usize, &CleanItem)],
    max_bytes: u64,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let total_bytes: u64 = group_items
        .iter()
        .fold(0u64, |acc, (_, i)| acc.saturating_add(i.size_bytes));
    let mut rows_col = col().w_full().gap(6.0);

    for &(idx, item) in group_items {
        let id = item.id.clone();
        let id_elev = item.id.clone();
        let checked = state.is_item_selected(&id);
        let ratio = (item.size_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
        let activity_str = format_activity(item.activity.as_ref());

        let clickable_body = row()
            .key(format!("dev-item-{idx}"))
            .role("checkbox")
            .label(format!(
                "{} ({}) [{activity_str}]",
                item.label,
                format_bytes(item.size_bytes),
            ))
            .grow(1.0)
            .gap(8.0)
            .center_y()
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleCleanItem(id.clone()));
            })
            .child(
                col()
                    .grow(1.0)
                    .gap(3.0)
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                text(&item.label)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(format_bytes(item.size_bytes))
                                    .font(k.ty.mono)
                                    .color(k.c.text_accent),
                            ),
                    )
                    .child(
                        text(format!(
                            "{} • {}",
                            format_cleaner_category(item.category),
                            item.path.display()
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .truncate(),
                    )
                    .child(Progress::new(Some(ratio)).build(k)),
            )
            .child(status_pill(
                theme,
                activity_str,
                k.c.text_muted,
                k.c.layer_02,
                k.c.border_base,
            ))
            .child(risk_badge(theme, item.risk));

        let mut outer = row()
            .w_full()
            .padding(10.0)
            .gap(8.0)
            .center_y()
            .radius(k.radius.sm)
            .fill(if checked { k.c.layer_02 } else { k.c.layer_01 })
            .border(
                1.0,
                if checked {
                    k.c.border_focus
                } else {
                    k.c.border_muted
                },
            )
            .child(clickable_body);

        if item.requires_elevation.is_some() {
            outer = outer.child(
                Button::new(tr(state.config.lang, "gui.cleaner.elevate_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::LOCK)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestElevateItem(id_elev.clone()));
                    })
                    .build(k),
            );
        }

        rows_col = rows_col.child(outer);
    }

    section_card(
        theme,
        &format!("dev-group-{}", title.to_ascii_lowercase().replace(' ', "-")),
        title,
        Some(format!(
            "{} item(s) • {}",
            group_items.len(),
            format_bytes(total_bytes)
        )),
        None,
        None,
        vec![],
        rows_col,
    )
}
