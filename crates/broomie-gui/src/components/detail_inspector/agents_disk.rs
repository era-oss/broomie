use broomie_core::Language;
use broomie_core::monitor::{AgentRole, AgentState, ReapAction};
use broomie_i18n::{tr, tr_args, tr_fmt, tr_plural, tr_plural_fmt};
use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::{
    callout_banner, deletion_mode_bar_for_mode, empty_state, h_divider, kv_row, neutral_badge,
    status_pill,
};
use crate::state::{
    GuiAction, GuiState, LargeFileCategory, format_agent_role_localized,
    format_agent_state_localized, format_bytes_localized, format_deletion_mode_localized,
    is_likely_protected_large_path,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) fn render_agent_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(node) = state.selected_agent_node() else {
        return empty_state(
            theme,
            "inspector-agent-empty",
            tr(lang, "gui.detail.no_agent_selected"),
            tr(lang, "gui.detail.select_a_coding_agent_process"),
        );
    };

    let pid = node.pid;
    let role_str = format_agent_role_localized(lang, node.role);

    let state_fg = theme.agent_state_color(node.state);
    let (state_bg, state_border) = match node.state {
        AgentState::Active => (k.c.success.bg, k.c.success.border),
        AgentState::TrueZombie | AgentState::OrphanedHelper => (k.c.warning.bg, k.c.warning.border),
        AgentState::Runaway => (k.c.danger.bg, k.c.danger.border),
    };

    let mut header_row = row()
        .w_full()
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(format!("{} ({})", node.name, node.pid))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0),
        )
        .child(status_pill(
            theme,
            format_agent_state_localized(lang, node.state),
            state_fg,
            state_bg,
            state_border,
        ));
    if matches!(
        node.role,
        AgentRole::AcpAdapter | AgentRole::SandboxRuntime | AgentRole::AgentDaemon
    ) {
        header_row = header_row.child(
            status_pill(theme, role_str, k.c.info.fg, k.c.info.bg, k.c.info.border)
                .key("agent-inspector-role-badge"),
        );
    }

    col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(header_row)
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.harness"),
            &node.harness_id,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.role"),
            role_str,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.pid_ppid"),
            format!(
                "{} / {}",
                node.pid,
                node.ppid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "—".to_string())
            ),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.cpu_ram"),
            format!(
                "{:.1}% · {}",
                node.cpu_percent,
                format_bytes_localized(lang, node.memory_bytes)
            ),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.cwd"),
            node.cwd
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.git"),
            node.git_branch.as_deref().unwrap_or("—"),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.ports"),
            if node.listening_ports.is_empty() {
                "—".to_string()
            } else {
                node.listening_ports
                    .iter()
                    .map(|p| format!(":{p}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agents.inspector.reason"),
            &node.reason,
            false,
        ))
        .child(h_divider(theme))
        .child({
            let mut btns = col()
                .w_full()
                .gap(6.0)
                .child(
                    Button::new(tr(lang, "gui.agents.graceful_kill"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::GracefulKill { pid },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-graceful-kill-btn"),
                )
                .child(
                    Button::new(tr(lang, "gui.agents.force_tree_kill"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::ForceTreeKill { pid },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-force-kill-btn"),
                );
            if let Some(parent_pid) = node.ppid {
                btns = btns.child(
                    Button::new(tr(lang, "gui.agents.reap_zombie_parent"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(node.state != AgentState::TrueZombie)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::ReapZombieParent {
                                        zombie_pid: pid,
                                        parent_pid,
                                        force_parent_kill: false,
                                    },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-reap-zombie-parent-btn"),
                );
            }
            btns.child(
                Button::new(tr(lang, "gui.agents.dry_run_signal"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestReapAgents {
                                action: ReapAction::GracefulKill { pid },
                                dry_run: true,
                            },
                        );
                    })
                    .build(k)
                    .w_full()
                    .key("agent-dry-run-btn"),
            )
        })
        .key("agent-inspector")
}

pub(super) fn render_large_file_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let filtered_len = state.filtered_large_files_with_bucket_len();
    let entry = state
        .large_inspect_path
        .as_ref()
        .and_then(|p| state.large_files.iter().find(|e| &e.path == p))
        .or_else(|| {
            state.widgets.large_files_table.cursor().and_then(|cur| {
                (0..filtered_len)
                    .filter_map(|i| state.filtered_large_file_with_bucket_at(i))
                    .find(|f| f.path.to_string_lossy() == cur)
            })
        })
        .or_else(|| state.filtered_large_file_with_bucket_at(0));

    let Some(entry) = entry else {
        return empty_state(
            theme,
            "inspector-large-empty",
            tr(lang, "gui.detail.select_an_item"),
            tr(lang, "gui.detail.click_any_row_to_inspect"),
        );
    };

    let path = entry.path.clone();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_else(|| tr(lang, "gui.disk.large_file"))
        .to_string();
    let cat = LargeFileCategory::from_entry(entry);
    let protected = is_likely_protected_large_path(&path);
    let is_cloud = entry.is_cloud_placeholder;
    let selected = state.is_large_file_selected(&path);

    let mut badges = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .flex_wrap()
        .child(neutral_badge(theme, tr(lang, cat.i18n_key())));
    if protected {
        badges = badges.child(status_pill(
            theme,
            tr(lang, "gui.disk.protected_badge"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }
    if is_cloud {
        let label = format!(
            "{} · {}",
            entry.cloud_provider.as_deref().unwrap_or("Cloud"),
            tr(lang, "gui.disk.cloud_only_local_zero")
        );
        badges = badges.child(status_pill(
            theme,
            label,
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    let size_value = if is_cloud {
        tr(lang, "gui.disk.cloud_only_local_zero").to_string()
    } else {
        format_bytes_localized(lang, entry.local_bytes())
    };
    let modified_str = broomie_i18n::format_datetime(lang, entry.modified_at);

    let mut content = col()
        .key("inspector-large-file-details")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            text(file_name)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap(),
        )
        .child(badges)
        .child(h_divider(theme))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.path"),
            path.display().to_string(),
            true,
        ))
        .child(kv_row(theme, tr(lang, "gui.sort.size"), size_value, true));

    if is_cloud {
        content = content.child(kv_row(
            theme,
            tr(lang, "space_lens.basis_apparent"),
            tr_fmt(
                lang,
                "gui.disk.cloud_size_suffix",
                &[("size", &format_bytes_localized(lang, entry.size_bytes))],
            ),
            true,
        ));
    }

    content = content
        .child(kv_row(
            theme,
            tr(lang, "gui.disk.age_field"),
            tr_plural_fmt(lang, "gui_p.day_age", entry.age_days as usize, &[]),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.disk.col_modified"),
            modified_str,
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "delete_mode.label"),
            format_deletion_mode_localized(lang, state.deletion_mode),
            false,
        ));

    if is_cloud {
        content = content.child(callout_banner(
            theme,
            "inspector-large-cloud-note",
            tr_plural(lang, "gui_p.disk.cloud_placeholder_title", 1),
            tr(lang, "gui.disk.quick_look_cloud_disabled"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
            Vec::new(),
        ));
    }

    let p_reveal = path.clone();
    let p_preview = path.clone();
    let p_toggle = path.clone();
    let p_clean = path;

    content
        .child(h_divider(theme))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .child(
                    Button::new(tr(lang, "gui.charts.reveal_in_file_manager"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&glyphs::FOLDER)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RevealPath(p_reveal.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "gui.disk.quick_look"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(is_cloud)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PreviewLargeFile(p_preview.clone()));
                        })
                        .build(k)
                        .key("inspector-large-preview-btn"),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    Button::new(tr(lang, "gui.disk.select"))
                        .variant(if selected {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .disabled(protected)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleLargeFile(p_toggle.clone()));
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "gui.disk.clean_single_file"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(protected)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestCleanSingleLargeFile(p_clean.clone()),
                            );
                        })
                        .build(k)
                        .grow(1.0)
                        .key("inspector-large-clean-btn"),
                ),
        )
}

pub(super) fn render_disk_basket_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let basket = &state.collector_basket;
    let items = basket.items();
    if items.is_empty() {
        return col()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .child(empty_state(
                theme,
                "inspector-basket-empty",
                tr(lang, "gui.detail.collector_basket_empty"),
                tr(lang, "space_lens.basket_empty_hint"),
            ))
            .child(
                Button::new(tr(lang, "space_lens.basket_browse_lens"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetDiskSubView(crate::state::DiskSubView::SpaceLens),
                        );
                    })
                    .build(k)
                    .key("inspector-basket-goto-lens-btn"),
            );
    }

    let mut list = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .center_y()
            .justify_between()
            .child(neutral_badge(
                theme,
                tr_plural_fmt(lang, "gui_p.items", items.len(), &[]),
            ))
            .child(
                text(format_bytes_localized(lang, basket.total_bytes()))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
            ),
    );

    for item in items.iter().take(12) {
        let rm_path = item.path.clone();
        let err_note = state
            .basket_item_outcomes
            .get(&item.path)
            .and_then(|o| o.error.as_deref());
        let mut item_col = col().w_full().min_w(0.0).gap(2.0).child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(item.path.display().to_string())
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    text(format_bytes_localized(lang, item.size_bytes))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveFromCollectorBasket(rm_path.clone()));
                        })
                        .build(k),
                ),
        );
        if let Some(err) = err_note {
            item_col = item_col.child(
                text(err)
                    .font(k.ty.small)
                    .color(k.c.danger.fg)
                    .wrap()
                    .w_full(),
            );
        }
        list = list.child(item_col);
    }
    if items.len() > 12 {
        list = list.child(
            text(tr_args(
                lang,
                "gui.detail.more_in_collector_basket",
                &[&(items.len() - 12).to_string()],
            ))
            .font(k.ty.small)
            .color(k.c.text_muted),
        );
    }

    list.child(h_divider(theme))
        .child(deletion_mode_bar_for_mode(
            theme,
            lang,
            state.deletion_mode,
            state.ui_mode.is_power(),
            dispatch,
        ))
        .child(
            row()
                .w_full()
                .gap(6.0)
                .child(
                    Button::new(tr(lang, "space_lens.basket_clear"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ClearCollectorBasket);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "space_lens.basket_review_clean"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanCollectorBasket);
                        })
                        .build(k)
                        .grow(1.0),
                ),
        )
}
