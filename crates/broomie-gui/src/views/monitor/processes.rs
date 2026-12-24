use std::borrow::Cow;
use std::sync::Arc;

use broomie_core::monitor::{ProcessTreeRow, TopProcessEntry};
use rune_kit::{Checkbox, TableRowNesting};

use super::*;
use crate::components::filter_bar::{
    ActiveFilterChip, FilterSegmentOption, FilterToolbar, SortMenuOption, active_filter_chips_bar,
    filter_popover_chip_grid, filter_popover_footer, filter_popover_section,
    filter_popover_trigger, filter_segment_track, is_filter_menu_open, sort_menu_control,
};
use crate::components::inspector::InteractiveRow;

fn process_table_columns(lang: Language) -> Vec<TableColumn> {
    vec![
        TableColumn::new("name", tr(lang, "monitor.col_process"))
            .flex(2.2)
            .min(135.0)
            .sortable(),
        TableColumn::new("pid", tr(lang, "gui.monitor.col_pid"))
            .width(60.0)
            .min(54.0)
            .align(Align::End)
            .sortable(),
        TableColumn::new("cpu", tr(lang, "gui.monitor.col_cpu"))
            .width(68.0)
            .min(60.0)
            .align(Align::End)
            .sortable(),
        TableColumn::new("ram", tr(lang, "gui.monitor.col_ram"))
            .width(76.0)
            .min(66.0)
            .align(Align::End)
            .sortable(),
        TableColumn::new("disk", tr(lang, "monitor.col_disk_write"))
            .width(78.0)
            .min(68.0)
            .align(Align::End)
            .sortable(),
        TableColumn::new("net", tr(lang, "monitor.col_network"))
            .width(72.0)
            .min(62.0)
            .align(Align::End)
            .sortable(),
        TableColumn::new("energy", tr(lang, "monitor.col_energy"))
            .width(66.0)
            .min(58.0)
            .align(Align::End)
            .sortable(),
    ]
}

fn render_process_cell(
    gui: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    p: &TopProcessEntry,
    col_id: &str,
    row_key: Option<String>,
    child_count: usize,
) -> Cell {
    let selected = gui.selected_process_pid == Some(p.pid);
    match col_id {
        "pid" => Cell::text(p.pid.to_string()).muted().mono(),
        "name" => {
            let pinned = gui.is_process_pinned(p.pid, &p.name);
            let mut label_row = row().w_full().min_w(0.0).gap(4.0).center_y();
            if pinned {
                label_row = label_row.child(
                    text("★")
                        .font(theme.kit.ty.small_medium)
                        .color(theme.kit.c.warning.fg),
                );
            }
            let mut title = text(&p.name)
                .font(if selected {
                    theme.kit.ty.small_medium
                } else {
                    theme.kit.ty.small
                })
                .color(if selected {
                    theme.kit.c.text_accent
                } else {
                    theme.kit.c.text_base
                })
                .truncate()
                .shrink()
                .min_w(0.0);
            if let Some(k) = row_key {
                title = title.key(k);
            }
            label_row = label_row.child(title);
            if child_count > 0 {
                label_row = label_row.child(
                    text(format!("({child_count})"))
                        .font(theme.ty_mono_num)
                        .color(theme.kit.c.text_faint),
                );
            }
            Cell::el(label_row)
        }
        "cpu" => {
            Cell::text(format!("{:.1}%", p.cpu_percent))
                .mono()
                .color(if p.cpu_percent >= 50.0 {
                    theme.kit.c.warning.fg
                } else {
                    theme.kit.c.text_base
                })
        }
        "ram" => Cell::text(format_bytes_localized(lang, p.mem_bytes)).mono(),
        "net" => match p.network_bytes_per_sec {
            Some(bps) if bps > 0.0 => Cell::text(format_rate_localized(lang, bps)).mono(),
            _ => Cell::text("—").muted().mono(),
        },
        "energy" => {
            let entry = gui
                .resources
                .as_ref()
                .and_then(|r| r.process_energy.iter().find(|e| e.pid == p.pid));
            let score_opt = p
                .energy_impact_score
                .or_else(|| entry.map(|e| e.power_score));
            match (score_opt, entry.map(|e| e.impact_tier)) {
                (Some(score), tier) => {
                    let fg = match tier {
                        Some(EnergyImpactTier::High | EnergyImpactTier::VeryHigh) => {
                            theme.kit.c.danger.fg
                        }
                        Some(EnergyImpactTier::Moderate) => theme.kit.c.warning.fg,
                        _ if score >= 25.0 => theme.kit.c.danger.fg,
                        _ if score >= 8.0 => theme.kit.c.warning.fg,
                        _ => theme.kit.c.text_muted,
                    };
                    Cell::text(format!("{score:.1}")).mono().color(fg)
                }
                _ => Cell::text("—").muted().mono(),
            }
        }
        _ => Cell::text(format_rate_localized(lang, p.disk_write_bytes_per_sec))
            .muted()
            .mono(),
    }
}

fn map_col_to_sort(col_id: &str) -> ProcessSort {
    match col_id {
        "pid" => ProcessSort::Pid,
        "name" => ProcessSort::Name,
        "ram" => ProcessSort::Ram,
        "disk" => ProcessSort::DiskWrite,
        "energy" => ProcessSort::EnergyImpact,
        "net" => ProcessSort::Network,
        _ => ProcessSort::Cpu,
    }
}

fn short_sort_label(lang: Language, sort: ProcessSort) -> &'static str {
    let full = tr(lang, sort.i18n_key());
    full.split_once(": ")
        .or_else(|| full.split_once('：'))
        .map(|(_, short)| short.trim())
        .unwrap_or(full)
}

fn process_filter_note(state: &GuiState, lang: Language, count: usize) -> String {
    let raw_query = if !state.monitor_port_filter.trim().is_empty() {
        state.monitor_port_filter.trim()
    } else {
        state.search_query.trim()
    };
    if raw_query.is_empty() {
        format!("{} {count}", tr(lang, "gui.monitor.showing_procs"))
    } else {
        format!(
            "{} \"{}\" ({count} {})",
            tr(lang, "gui.monitor.filtered_procs"),
            raw_query,
            tr(lang, "gui.monitor.matches_suffix")
        )
    }
}

pub(super) fn render_processes_section<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let procs_len = state.sorted_processes_len();

    let body = if procs_len == 0 {
        empty_state(
            theme,
            "monitor-procs-empty",
            tr(lang, "monitor.processes"),
            tr(lang, "monitor.no_matches"),
        )
    } else {
        let theme_cell = crate::app::clone_theme_arc(theme);
        let mut table = Table::new(
            |s: &S| &s.gui().widgets.processes_table,
            |s: &mut S| &mut s.gui_mut().widgets.processes_table,
            |s: &S| s.gui().sorted_processes_len(),
            |s: &S, i| {
                s.gui()
                    .sorted_process_at(i)
                    .map(|p| Cow::Owned(p.pid.to_string()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        );
        for col_def in process_table_columns(lang) {
            table = table.column(col_def);
        }
        let table = table
            .style(TableStyle {
                row_height: 36.0,
                ..TableStyle::from_kit(k)
            })
            .scroll_wide(true)
            .scroll_bar(true)
            .cell(move |s: &S, i, col_id| {
                let gui = s.gui();
                let lang = gui.active_lang();
                let Some(p) = gui.sorted_process_at(i) else {
                    return Cell::text("");
                };
                render_process_cell(
                    gui,
                    &theme_cell,
                    lang,
                    p,
                    col_id,
                    Some(format!("proc-{i}")),
                    0,
                )
            })
            .on_sort(move |s: &mut S, col_id: &str, dir: SortDir, tx: &mut Tx| {
                let sort_dir = match dir {
                    SortDir::Ascending => SortDirection::Asc,
                    SortDir::Descending => SortDirection::Desc,
                };
                dispatch(s, tx, GuiAction::SetProcessSort(map_col_to_sort(col_id)));
                dispatch(s, tx, GuiAction::SetProcessSortDirection(sort_dir));
            })
            .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
                if let Ok(pid) = row_id.parse::<u32>() {
                    dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                }
            })
            .build(host, k);

        let table_h = (procs_len as f32 * 36.0 + 38.0).clamp(180.0, 460.0);
        el().w_full()
            .min_w(0.0)
            .h(table_h)
            .min_h(0.0)
            .radius(k.radius.sm)
            .border(1.0, k.c.border_weak)
            .child(table.h_full())
    };

    section_card(
        theme,
        "monitor-procs-card",
        tr(lang, "monitor.processes"),
        Some(process_filter_note(state, lang, procs_len)),
        None,
        None,
        vec![],
        body,
    )
}

pub(super) fn render_process_tree_section<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rows: Arc<[ProcessTreeRow]> = state.process_tree_rows_cached();
    let total = rows.len();

    let body = if total == 0 {
        empty_state(
            theme,
            "monitor-proc-tree-empty",
            tr(lang, "monitor.view_tree"),
            tr(lang, "monitor.no_matches"),
        )
    } else {
        let len_rows = Arc::clone(&rows);
        let id_rows = Arc::clone(&rows);
        let nest_rows = Arc::clone(&rows);
        let cell_rows = Arc::clone(&rows);
        let theme_cell = crate::app::clone_theme_arc(theme);

        let mut table = Table::new(
            |s: &S| &s.gui().widgets.process_tree_table,
            |s: &mut S| &mut s.gui_mut().widgets.process_tree_table,
            move |_s: &S| len_rows.len(),
            move |_s: &S, i| {
                id_rows
                    .get(i)
                    .map(|r| Cow::Owned(r.pid.to_string()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .tree_column("name")
        .tree_indent(14.0)
        .row_nesting(move |_s: &S, i| match nest_rows.get(i) {
            Some(r) if r.has_children => {
                TableRowNesting::branch(r.depth.min(8) as u32, !r.is_collapsed)
            }
            Some(r) => TableRowNesting::leaf(r.depth.min(8) as u32),
            None => TableRowNesting::leaf(0),
        });
        for col_def in process_table_columns(lang) {
            table = table.column(col_def);
        }
        let table = table
            .style(TableStyle {
                row_height: 36.0,
                ..TableStyle::from_kit(k)
            })
            .scroll_wide(true)
            .scroll_bar(true)
            .cell(move |s: &S, i, col_id| {
                let gui = s.gui();
                let lang = gui.active_lang();
                let Some(tree_row) = cell_rows.get(i) else {
                    return Cell::text("");
                };
                render_process_cell(
                    gui,
                    &theme_cell,
                    lang,
                    &tree_row.entry,
                    col_id,
                    Some(format!("proc-tree-{}", tree_row.pid)),
                    if tree_row.has_children {
                        tree_row.child_count
                    } else {
                        0
                    },
                )
            })
            .on_toggle(move |s: &mut S, row_id: &str, _open: bool, tx: &mut Tx| {
                if let Ok(pid) = row_id.parse::<u32>() {
                    dispatch(s, tx, GuiAction::ToggleProcessTreeBranch(pid));
                }
            })
            .on_sort(move |s: &mut S, col_id: &str, dir: SortDir, tx: &mut Tx| {
                let sort_dir = match dir {
                    SortDir::Ascending => SortDirection::Asc,
                    SortDir::Descending => SortDirection::Desc,
                };
                dispatch(s, tx, GuiAction::SetProcessSort(map_col_to_sort(col_id)));
                dispatch(s, tx, GuiAction::SetProcessSortDirection(sort_dir));
            })
            .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
                if let Ok(pid) = row_id.parse::<u32>() {
                    dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                }
            })
            .build(host, k);

        let table_h = (total as f32 * 36.0 + 38.0).clamp(180.0, 460.0);
        el().w_full()
            .min_w(0.0)
            .h(table_h)
            .min_h(0.0)
            .radius(k.radius.sm)
            .border(1.0, k.c.border_weak)
            .child(table.h_full())
    };

    section_card(
        theme,
        "monitor-procs-card",
        tr(lang, "monitor.view_tree"),
        Some(process_filter_note(state, lang, total)),
        None,
        None,
        vec![],
        body,
    )
}

pub(super) fn render_processes_mode_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let effective_mode = if state.monitor_apps_view {
        ProcessViewMode::GroupedApps
    } else {
        state.process_view_mode
    };

    let mode_opts: Vec<FilterSegmentOption> = ProcessViewMode::ALL
        .iter()
        .map(|&mode| {
            let (slug, label_key) = match mode {
                ProcessViewMode::Flat => ("flat", "monitor.view_flat"),
                ProcessViewMode::Tree => ("tree", "monitor.view_tree"),
                ProcessViewMode::GroupedApps => ("apps", "app_group.view_apps"),
            };
            FilterSegmentOption {
                key: format!("monitor-proc-mode-{slug}"),
                label: tr(lang, label_key).to_string(),
                count: None,
                dot_color: None,
                active: effective_mode == mode,
                action: GuiAction::SetProcessViewMode(mode),
            }
        })
        .collect();
    let mode_track = filter_segment_track(
        theme,
        "monitor-apps-view-toggle",
        tr(lang, "monitor.processes"),
        mode_opts,
        dispatch,
    );

    let search_input = el().w(196.0).shrink().min_w(132.0).child(
        TextInput::new(&state.v13_edits.monitor_port_filter)
            .placeholder(tr(lang, "monitor.port_filter_hint"))
            .label(tr(lang, "monitor.port_filter_hint"))
            .leading_icon(&glyphs::SEARCH)
            .clear_button()
            .width(None)
            .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.monitor_port_filter)
            .on_change(move |s: &mut S, tx: &mut Tx| {
                let q = s.gui().v13_edits.monitor_port_filter.text.clone();
                dispatch(s, tx, GuiAction::SetMonitorPortFilter(q));
            })
            .build(k)
            .key("monitor-port-filter-input"),
    );

    let quick_opts: Vec<FilterSegmentOption> = ProcessQuickFilter::ALL
        .iter()
        .enumerate()
        .map(|(idx, &qf)| {
            let label_key = match qf {
                ProcessQuickFilter::All => "monitor.filter.all",
                ProcessQuickFilter::HighCpu => "monitor.filter.high_cpu",
                ProcessQuickFilter::HighRam => "monitor.filter.high_ram",
                ProcessQuickFilter::HighEnergy => "monitor.filter.high_energy",
                ProcessQuickFilter::Networked => "monitor.filter.networked",
            };
            FilterSegmentOption {
                key: format!("monitor-qf-{idx}"),
                label: tr(lang, label_key).to_string(),
                count: None,
                dot_color: None,
                active: state.process_quick_filter == qf,
                action: GuiAction::SetProcessQuickFilter(qf),
            }
        })
        .collect();

    let active_filter_count = usize::from(state.process_quick_filter != ProcessQuickFilter::All)
        + usize::from(state.process_pinned_only)
        + usize::from(
            effective_mode == ProcessViewMode::GroupedApps && state.monitor_show_bg_services,
        );

    let pop_body = col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(filter_popover_section(
            theme,
            tr(lang, "gui.filter.title"),
            filter_popover_chip_grid(theme, "monitor-quick-filter-control", quick_opts, dispatch),
        ))
        .child(
            Checkbox::new(state.process_pinned_only)
                .label(tr(lang, "monitor.filter.pinned"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleProcessPinnedOnly);
                })
                .build(k)
                .key("monitor-filter-pinned-checkbox"),
        )
        .child(
            Checkbox::new(state.monitor_show_bg_services)
                .label(tr(lang, "app_group.toggle_bg_services"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMonitorShowBgServices);
                })
                .build(k)
                .key("monitor-show-bg-services"),
        )
        .child(filter_popover_footer(
            theme,
            lang,
            state.process_quick_filter != ProcessQuickFilter::All || state.process_pinned_only,
            GuiAction::SetProcessQuickFilter(ProcessQuickFilter::All),
            dispatch,
        ));

    let quick_filter_trigger = filter_popover_trigger(
        theme,
        "monitor-quick-filter-popover",
        "monitor-quick-filter-trigger",
        tr(lang, "gui.filter.button"),
        tr(lang, "gui.filter.title"),
        active_filter_count,
        is_filter_menu_open(state, "monitor-quick-filter-popover"),
        pop_body,
        layer,
        dispatch,
    );

    let sort_opts: Vec<SortMenuOption> = ProcessSort::ALL
        .iter()
        .enumerate()
        .map(|(idx, &ps)| SortMenuOption {
            key: format!("monitor-sort-opt-{idx}"),
            label: short_sort_label(lang, ps).to_string(),
            active: state.process_sort == ps,
            action: GuiAction::SetProcessSort(ps),
        })
        .collect();
    let dir_a11y = tr(
        lang,
        if matches!(state.process_sort_dir, SortDirection::Desc) {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let sort_ctrl = sort_menu_control(
        theme,
        "monitor-sort-menu",
        "monitor-sort-control",
        "monitor-sort-dir-btn",
        short_sort_label(lang, state.process_sort),
        matches!(state.process_sort_dir, SortDirection::Desc),
        dir_a11y,
        sort_opts,
        is_filter_menu_open(state, "monitor-sort-menu"),
        GuiAction::ToggleProcessSortDirection,
        layer,
        dispatch,
    );

    let mut chips = Vec::new();
    if state.process_quick_filter != ProcessQuickFilter::All {
        let val_key = match state.process_quick_filter {
            ProcessQuickFilter::All => "monitor.filter.all",
            ProcessQuickFilter::HighCpu => "monitor.filter.high_cpu",
            ProcessQuickFilter::HighRam => "monitor.filter.high_ram",
            ProcessQuickFilter::HighEnergy => "monitor.filter.high_energy",
            ProcessQuickFilter::Networked => "monitor.filter.networked",
        };
        chips.push(ActiveFilterChip {
            key: "monitor-chip-quick-filter".to_string(),
            facet: tr(lang, "gui.filter.button").to_string(),
            value: tr(lang, val_key).to_string(),
            dot_color: None,
            remove_action: GuiAction::SetProcessQuickFilter(ProcessQuickFilter::All),
        });
    }
    if !state.monitor_port_filter.trim().is_empty() {
        chips.push(ActiveFilterChip {
            key: "monitor-chip-port-query".to_string(),
            facet: tr(lang, "gui.filter.title").to_string(),
            value: state.monitor_port_filter.trim().to_string(),
            dot_color: None,
            remove_action: GuiAction::SetMonitorPortFilter(String::new()),
        });
    }
    if effective_mode == ProcessViewMode::GroupedApps && state.monitor_show_bg_services {
        chips.push(ActiveFilterChip {
            key: "monitor-chip-bg-services".to_string(),
            facet: tr(lang, "app_group.view_apps").to_string(),
            value: tr(lang, "app_group.toggle_bg_services").to_string(),
            dot_color: None,
            remove_action: GuiAction::ToggleMonitorShowBgServices,
        });
    }
    if state.process_pinned_only {
        chips.push(ActiveFilterChip {
            key: "monitor-chip-pinned".to_string(),
            facet: tr(lang, "gui.filter.button").to_string(),
            value: tr(lang, "monitor.filter.pinned").to_string(),
            dot_color: Some(k.c.warning.fg),
            remove_action: GuiAction::ToggleProcessPinnedOnly,
        });
    }
    let chips_bar = active_filter_chips_bar(
        theme,
        "monitor-processes-active-chips",
        chips,
        tr(lang, "gui.filter.reset_all"),
        None,
        dispatch,
    );

    FilterToolbar::new(
        "monitor-processes-filter-toolbar",
        tr(lang, "monitor.processes"),
    )
    .leading(mode_track)
    .leading(search_input)
    .trailing(quick_filter_trigger)
    .trailing(sort_ctrl)
    .active_chips(chips_bar)
    .build(theme)
}

pub(super) fn render_aggregated_apps_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let q = state.monitor_port_filter.trim().to_ascii_lowercase();
    let filtered: Vec<&broomie_core::monitor::AggregatedAppGroup> = state
        .aggregated_apps
        .iter()
        .filter(|g| state.monitor_show_bg_services || !g.is_background_service)
        .filter(|g| {
            q.is_empty()
                || g.display_name.to_ascii_lowercase().contains(&q)
                || g.group_id.to_ascii_lowercase().contains(&q)
        })
        .collect();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshAggregatedApps);
        })
        .build(k)
        .key("monitor-app-groups-refresh");

    let mut body = col().w_full().min_w(0.0).gap(6.0);
    if filtered.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-app-groups-empty",
            tr(lang, "app_group.view_apps"),
            tr(lang, "app_group.empty"),
        ));
    } else {
        let (start, end, pager) = pagination_bar_with_page_size(
            theme,
            "monitor-app-groups",
            GuiListKind::MonitorAppGroups,
            filtered.len(),
            25,
            state,
            dispatch,
        );
        for (idx, grp) in filtered[start..end].iter().enumerate() {
            let primary_pid = grp.pids.first().copied();
            let app_id = grp.group_id.clone();
            let display = grp.display_name.clone();
            let pids = grp.pids.clone();
            let is_sleeping = state
                .app_sleep_states
                .iter()
                .any(|st| st.app_id == grp.group_id && st.state == "sleeping");
            let selected = primary_pid.is_some_and(|p| state.selected_process_pid == Some(p));
            let kind_badge = tr(
                lang,
                if grp.is_background_service {
                    "app_group.badge_bg_service"
                } else {
                    "app_group.badge_app"
                },
            );

            let procs_label =
                tr_plural_fmt(lang, "gui_p.monitor.procs_count", grp.process_count, &[]);
            let cpu_badge = tr_fmt(
                lang,
                "app_group.badge_cpu",
                &[("pct", &format!("{:.1}", grp.total_cpu_percent))],
            );
            let ram_badge = tr_fmt(
                lang,
                "app_group.badge_ram",
                &[(
                    "bytes",
                    &format_bytes_localized(lang, grp.total_memory_bytes),
                )],
            );
            let net_total = grp.total_net_rx_bytes_per_sec + grp.total_net_tx_bytes_per_sec;
            let mut stats_line = format!("{procs_label} · {cpu_badge} · {ram_badge}");
            if net_total > 0 {
                stats_line.push_str(&format!(
                    " · {}",
                    format_rate_localized(lang, net_total as f64)
                ));
            }
            if grp.total_vram_bytes > 0 {
                stats_line.push_str(&format!(
                    " · VRAM {}",
                    format_bytes_localized(lang, grp.total_vram_bytes)
                ));
            }

            let mut title_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(&grp.display_name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(neutral_badge(theme, kind_badge));
            if is_sleeping {
                title_row = title_row.child(status_pill(
                    theme,
                    tr(lang, "sleep.status_sleeping"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                ));
            }

            let row_body = col().w_full().min_w(0.0).gap(2.0).child(title_row).child(
                text(stats_line)
                    .font(theme.ty_mono_num)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
            );

            let mut row_item = InteractiveRow::new(
                format!("app-group-row-{idx}"),
                grp.display_name.clone(),
                row_body,
            )
            .selected(selected)
            .padding(10.0, 8.0);

            if let Some(pid) = primary_pid {
                row_item = row_item.hover_action(
                    Button::new(tr(lang, "monitor.inspect_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                        })
                        .build(k)
                        .key(format!("app-group-inspect-{idx}")),
                );
            }
            if is_sleeping {
                let wake_id = app_id.clone();
                row_item = row_item.hover_action(
                    Button::new(tr(lang, "sleep.wake_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Mini)
                        .disabled(state.backend_read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::WakeApp(wake_id.clone()));
                        })
                        .build(k)
                        .key(format!("app-group-wake-{idx}")),
                );
            } else if !pids.is_empty() {
                let slp_id = app_id.clone();
                let slp_name = display.clone();
                let slp_pids = pids.clone();
                row_item = row_item.hover_action(
                    Button::new(tr(lang, "sleep.sleep_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(state.backend_read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestSleepApp {
                                    app_id: slp_id.clone(),
                                    display_name: slp_name.clone(),
                                    pids: slp_pids.clone(),
                                    unit_names: Vec::new(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("app-group-sleep-{idx}")),
                );
            }

            let built = if let Some(pid) = primary_pid {
                row_item.build_clickable(
                    theme,
                    GuiAction::SelectMonitorProcess(Some(pid)),
                    dispatch,
                )
            } else {
                row_item.build(theme)
            };
            body = body.child(built);
        }
        if let Some(pager_el) = pager {
            body = body.child(pager_el);
        }
    }

    section_card(
        theme,
        "monitor-app-groups-card",
        tr(lang, "app_group.view_apps"),
        Some(tr_plural_fmt(lang, "gui_p.monitor.procs_count", filtered.len(), &[]).to_string()),
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}
