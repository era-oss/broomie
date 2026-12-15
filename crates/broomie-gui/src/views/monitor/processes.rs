use super::*;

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
        text(tr(lang, "monitor.no_telemetry"))
            .font(k.ty.body)
            .color(k.c.text_muted)
    } else {
        let theme_cell = theme.clone();
        let table = Table::new(
            |s: &S| &s.gui().widgets.processes_table,
            |s: &mut S| &mut s.gui_mut().widgets.processes_table,
            |s: &S| s.gui().sorted_processes_len(),
            |s: &S, i| {
                s.gui()
                    .sorted_process_at(i)
                    .map(|p| Cow::Owned(p.pid.to_string()))
                    .unwrap_or(Cow::Borrowed(""))
            },
        )
        .column(
            TableColumn::new("pid", tr(lang, "gui.monitor.col_pid"))
                .width(74.0)
                .min(58.0)
                .sortable(),
        )
        .column(
            TableColumn::new("name", tr(lang, "monitor.col_process"))
                .flex(2.2)
                .min(150.0)
                .sortable(),
        )
        .column(
            TableColumn::new("cpu", tr(lang, "gui.monitor.col_cpu"))
                .width(96.0)
                .min(76.0)
                .align(Align::End)
                .sortable(),
        )
        .column(
            TableColumn::new("ram", tr(lang, "gui.monitor.col_ram"))
                .width(96.0)
                .min(76.0)
                .align(Align::End)
                .sortable(),
        )
        .column(
            TableColumn::new("disk", tr(lang, "monitor.col_disk_write"))
                .width(108.0)
                .min(84.0)
                .align(Align::End)
                .sortable(),
        )
        .column(
            TableColumn::new("net", tr(lang, "monitor.col_network"))
                .width(102.0)
                .min(80.0)
                .align(Align::End)
                .sortable(),
        )
        .column(
            TableColumn::new("energy", tr(lang, "energy.title"))
                .width(88.0)
                .min(72.0)
                .align(Align::End)
                .sortable(),
        )
        .style(TableStyle {
            row_height: 36.0,
            ..TableStyle::from_kit(k)
        })
        .scroll_bar(true)
        .cell(move |s: &S, i, col_id| {
            let gui = s.gui();
            let lang = gui.active_lang();
            let Some(p) = gui.sorted_process_at(i) else {
                return Cell::text("");
            };
            let selected = gui.selected_process_pid == Some(p.pid);
            match col_id {
                "pid" => Cell::text(p.pid.to_string()).muted().mono(),
                "name" => Cell::el(
                    text(&p.name)
                        .key(format!("proc-{i}"))
                        .font(if selected {
                            theme_cell.kit.ty.small_medium
                        } else {
                            theme_cell.kit.ty.small
                        })
                        .color(if selected {
                            theme_cell.kit.c.text_accent
                        } else {
                            theme_cell.kit.c.text_base
                        })
                        .truncate(),
                ),
                "cpu" => Cell::text(format!("{:.1}%", p.cpu_percent)).mono().color(
                    if p.cpu_percent >= 50.0 {
                        theme_cell.kit.c.warning.fg
                    } else {
                        theme_cell.kit.c.text_base
                    },
                ),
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
                                    theme_cell.kit.c.danger.fg
                                }
                                Some(EnergyImpactTier::Moderate) => theme_cell.kit.c.warning.fg,
                                _ if score >= 25.0 => theme_cell.kit.c.danger.fg,
                                _ if score >= 8.0 => theme_cell.kit.c.warning.fg,
                                _ => theme_cell.kit.c.text_muted,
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
        })
        .on_sort(move |s: &mut S, col_id: &str, dir: SortDir, tx: &mut Tx| {
            let sort = match col_id {
                "pid" => ProcessSort::Pid,
                "name" => ProcessSort::Name,
                "ram" => ProcessSort::Ram,
                "disk" => ProcessSort::DiskWrite,
                "energy" => ProcessSort::EnergyImpact,
                "net" => ProcessSort::Network,
                _ => ProcessSort::Cpu,
            };
            let sort_dir = match dir {
                SortDir::Ascending => SortDirection::Asc,
                SortDir::Descending => SortDirection::Desc,
            };
            dispatch(s, tx, GuiAction::SetProcessSort(sort));
            dispatch(s, tx, GuiAction::SetProcessSortDirection(sort_dir));
        })
        .on_select(move |s: &mut S, row_id: &str, tx: &mut Tx| {
            if let Ok(pid) = row_id.parse::<u32>() {
                dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
            }
        })
        .build(host, k);

        let table_h = (procs_len as f32 * 36.0 + 38.0).clamp(180.0, 440.0);
        el().w_full()
            .h(table_h)
            .min_h(0.0)
            .radius(k.radius.sm)
            .border(1.0, k.c.border_weak)
            .child(table.h_full())
    };

    let filter_note = if state.search_query.trim().is_empty() {
        format!("{} {}", tr(lang, "gui.monitor.showing_procs"), procs_len)
    } else {
        format!(
            "{} \"{}\" ({} {})",
            tr(lang, "gui.monitor.filtered_procs"),
            state.search_query.trim(),
            procs_len,
            tr(lang, "gui.monitor.matches_suffix")
        )
    };

    section_card(
        theme,
        "monitor-procs-card",
        tr(lang, "monitor.processes"),
        Some(filter_note),
        None,
        None,
        vec![],
        body,
    )
}

pub(super) fn render_process_tree_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rows = state.process_tree_rows();

    let mut body = col().w_full().gap(4.0);
    if rows.is_empty() {
        body = body.child(empty_state(
            theme,
            "monitor-proc-tree-empty",
            tr(lang, "monitor.view_tree"),
            tr(lang, "monitor.no_telemetry"),
        ));
    } else {
        let (start, end, pager) = pagination_bar_with_page_size(
            theme,
            "monitor-proc-tree",
            GuiListKind::MonitorAppGroups,
            rows.len(),
            35,
            state,
            dispatch,
        );
        for tree_row in &rows[start..end] {
            let pid = tree_row.pid;
            let p = &tree_row.entry;
            let selected = state.selected_process_pid == Some(pid);
            let indent_px = (tree_row.depth.min(8) as f32) * 16.0;

            let mut item_row = row()
                .key(format!("proc-tree-row-{pid}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(if selected { k.c.layer_03 } else { k.c.layer_02 })
                .border(
                    1.0,
                    if selected {
                        k.c.info.border
                    } else {
                        k.c.border_weak
                    },
                );

            if indent_px > 0.0 {
                item_row = item_row.child(spacer().w(indent_px));
            }
            if tree_row.has_children {
                let chevron = if tree_row.is_collapsed { "▶" } else { "▼" };
                item_row = item_row.child(
                    Button::new(chevron)
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleProcessTreeBranch(pid));
                        })
                        .build(k)
                        .key(format!("proc-tree-toggle-{pid}")),
                );
            } else {
                item_row = item_row.child(text("·").font(k.ty.mono).color(k.c.text_faint).w(18.0));
            }

            item_row = item_row
                .child(
                    text(format!("PID {pid}"))
                        .font(k.ty.mono)
                        .color(k.c.text_muted),
                )
                .child(
                    text(&p.name)
                        .font(k.ty.ui_medium)
                        .color(if selected {
                            k.c.text_accent
                        } else {
                            k.c.text_base
                        })
                        .grow(1.0)
                        .truncate(),
                );

            if tree_row.has_children {
                item_row = item_row.child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "monitor.tree_children_subtree",
                        &[
                            ("count", &tree_row.child_count.to_string()),
                            ("cpu", &format!("{:.1}", tree_row.subtree_cpu_percent)),
                            (
                                "ram",
                                &format_bytes_localized(lang, tree_row.subtree_mem_bytes),
                            ),
                        ],
                    ),
                ));
            }

            item_row = item_row
                .child(
                    text(format!("{:.1}%", p.cpu_percent))
                        .font(theme.ty_mono_num)
                        .color(if p.cpu_percent >= 50.0 {
                            k.c.warning.fg
                        } else {
                            k.c.text_base
                        }),
                )
                .child(
                    text(format_bytes_localized(lang, p.mem_bytes))
                        .font(k.ty.mono)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new(tr(lang, "monitor.inspect_btn"))
                        .variant(if selected {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                        })
                        .build(k)
                        .key(format!("proc-tree-inspect-{pid}")),
                );

            body = body.child(item_row);
        }
        if let Some(pager_el) = pager {
            body = body.child(pager_el);
        }
    }

    section_card(
        theme,
        "monitor-proc-tree-card",
        tr(lang, "monitor.view_tree"),
        Some(format!(
            "{} {}",
            tr(lang, "gui.monitor.showing_procs"),
            rows.len()
        )),
        Some(theme.chart_palette[0]),
        None,
        vec![],
        body,
    )
}

pub(super) fn render_processes_mode_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let effective_mode = if state.monitor_apps_view {
        ProcessViewMode::GroupedApps
    } else {
        state.process_view_mode
    };
    let mode_labels = [
        tr(lang, "monitor.view_flat"),
        tr(lang, "monitor.view_tree"),
        tr(lang, "app_group.view_apps"),
    ];
    let mode_idx = ProcessViewMode::ALL
        .iter()
        .position(|&m| m == effective_mode);

    let filter_labels = [
        tr(lang, "monitor.filter.all"),
        tr(lang, "monitor.filter.high_cpu"),
        tr(lang, "monitor.filter.high_ram"),
        tr(lang, "monitor.filter.high_energy"),
        tr(lang, "monitor.filter.networked"),
    ];
    let filter_idx = ProcessQuickFilter::ALL
        .iter()
        .position(|&f| f == state.process_quick_filter);

    let top_row = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(
            SegmentedControl::new(&mode_labels, mode_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&mode) = ProcessViewMode::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetProcessViewMode(mode));
                    }
                })
                .build(k)
                .key("monitor-apps-view-toggle"),
        )
        .child(
            Switch::new(state.monitor_show_bg_services)
                .label(tr(lang, "app_group.toggle_bg_services"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleMonitorShowBgServices);
                })
                .build(k)
                .key("monitor-show-bg-services"),
        )
        .child(
            el().w(240.0).shrink().min_w(140.0).child(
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
            ),
        );

    let filter_row = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            SegmentedControl::new(&filter_labels, filter_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&f) = ProcessQuickFilter::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetProcessQuickFilter(f));
                    }
                })
                .build(k)
                .key("monitor-quick-filter-control"),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "monitor.inspect_selected_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.sorted_processes_len() == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let fallback_pid = s
                        .gui()
                        .selected_process_pid
                        .or_else(|| s.gui().sorted_process_at(0).map(|p| p.pid));
                    dispatch(s, tx, GuiAction::SelectMonitorProcess(fallback_pid));
                })
                .build(k)
                .key("monitor-inspect-selected-btn"),
        );

    let bar = col()
        .key("monitor-processes-mode-bar")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .child(top_row)
        .child(filter_row);
    apply_card_surface(bar, theme, k.radius.md)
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

    let mut body = col().w_full().gap(8.0);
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
            let kind_badge = tr(
                lang,
                if grp.is_background_service {
                    "app_group.badge_bg_service"
                } else {
                    "app_group.badge_app"
                },
            );
            let mut actions_row = row().gap(6.0).flex_wrap().center_y();
            let exp_name = display.clone();
            actions_row = actions_row.child(
                Button::new(tr(lang, "app_group.action_explain"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::ExplainEntity {
                                kind: ExplainerKind::Process,
                                identifier: exp_name.clone(),
                                detail: None,
                                use_ai_fallback: false,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("app-group-explain-{idx}")),
            );
            if let Some(pid) = primary_pid {
                let lock_name = display.clone();
                let protected_or_ro = state.backend_read_only
                    || state
                        .monitor_process_protected_reason(pid, &display)
                        .is_some();
                actions_row = actions_row
                    .child(
                        Button::new(tr(lang, "monitor.inspect_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SelectMonitorProcess(Some(pid)));
                            })
                            .build(k)
                            .key(format!("app-group-inspect-{idx}")),
                    )
                    .child(
                        Button::new(tr(lang, "app_group.action_locks"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::JumpToFileLocksmithWithProcess {
                                        pid,
                                        name: lock_name.clone(),
                                        path: None,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("app-group-locks-{idx}")),
                    )
                    .child(
                        Button::new(tr(lang, "app_group.action_renice"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .disabled(protected_or_ro)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SafeRenicePid { pid, nice: 10 });
                            })
                            .build(k)
                            .key(format!("app-group-renice-{idx}")),
                    );
            }
            if is_sleeping {
                let wake_id = app_id.clone();
                actions_row = actions_row.child(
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
                actions_row = actions_row.child(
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
            if let Some(pid) = primary_pid {
                let quit_name = display.clone();
                let protected_or_ro = state.backend_read_only
                    || state
                        .monitor_process_protected_reason(pid, &display)
                        .is_some();
                actions_row = actions_row.child(
                    Button::new(tr(lang, "tray.popover.kill_btn"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .disabled(protected_or_ro)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestQuitMonitorProcess {
                                    pid,
                                    name: quit_name.clone(),
                                    force: false,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("app-group-kill-{idx}")),
                );
            }

            let card = col()
                .key(format!("app-group-row-{idx}"))
                .w_full()
                .padding(8.0)
                .gap(6.0)
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text(&grp.display_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .grow(1.0),
                        )
                        .child(neutral_badge(theme, kind_badge))
                        .child(neutral_badge(
                            theme,
                            tr_plural_fmt(
                                lang,
                                "gui_p.monitor.procs_count",
                                grp.process_count,
                                &[],
                            ),
                        ))
                        .child(neutral_badge(
                            theme,
                            tr_fmt(
                                lang,
                                "app_group.badge_cpu",
                                &[("pct", &format!("{:.1}", grp.total_cpu_percent))],
                            ),
                        ))
                        .child(neutral_badge(
                            theme,
                            tr_fmt(
                                lang,
                                "app_group.badge_ram",
                                &[(
                                    "bytes",
                                    &format_bytes_localized(lang, grp.total_memory_bytes),
                                )],
                            ),
                        )),
                )
                .child(actions_row);
            body = body.child(card);
        }
        if let Some(pager_el) = pager {
            body = body.child(pager_el);
        }
    }

    section_card(
        theme,
        "monitor-app-groups-card",
        tr(lang, "app_group.view_apps"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}
