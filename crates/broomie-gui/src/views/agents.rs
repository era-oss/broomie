//! Coding Agents view: summary badges, Anomalies Only toggle, Reap All Orphans (with Dry-Run),
//! hierarchical harness/helper tree, full Agent Inspector, and `last_reap` outcome card.

use broomie_core::Language;
use broomie_core::monitor::{AgentNode, AgentRole, AgentState, ReapAction, ReapReport};
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, SplitPane, glyphs};

use crate::components::inspector::{empty_state, kv_row, neutral_badge, section_card, status_pill};
use crate::state::{
    FlatAgentRow, GuiAction, GuiListKind, GuiState, format_agent_role, format_agent_state,
    format_bytes,
};

fn localized_agent_role(lang: Language, role: AgentRole) -> &'static str {
    match role {
        AgentRole::AcpAdapter => tr(lang, "agents.role_acp"),
        AgentRole::SandboxRuntime => tr(lang, "agents.role_sandbox"),
        AgentRole::AgentDaemon => tr(lang, "agents.role_daemon"),
        other => format_agent_role(other),
    }
}

fn role_badge_el(theme: &BroomieTheme, lang: Language, role: AgentRole) -> Option<El> {
    let k = &theme.kit;
    match role {
        AgentRole::AcpAdapter => Some(status_pill(
            theme,
            tr(lang, "agents.role_acp"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        )),
        AgentRole::SandboxRuntime => Some(status_pill(
            theme,
            tr(lang, "agents.role_sandbox"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        )),
        AgentRole::AgentDaemon => Some(status_pill(
            theme,
            tr(lang, "agents.role_daemon"),
            k.c.text_accent,
            k.c.layer_02,
            k.c.border_focus,
        )),
        _ => None,
    }
}
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

/// Renders the Coding Agents view.
pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let lang = state.config.lang;
    let toolbar = render_summary_toolbar(state, theme, lang, dispatch);
    let left_tree = render_agent_tree_list(state, theme, lang, dispatch);
    let right_pane = render_inspector_column(state, theme, lang, dispatch);

    let split = SplitPane::horizontal(
        state.widgets.split_agents_ratio,
        col().w_full().min_h(0.0).child(left_tree),
        col().w_full().min_h(0.0).gap(12.0).child(right_pane),
    )
    .key("agents-split")
    .min_sizes(320.0, 280.0)
    .on_change(|s: &mut S, r: f32| {
        s.gui_mut().widgets.split_agents_ratio = r;
    })
    .build(&theme.kit);

    let mut out = col()
        .key("view-agents")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar);

    if let Some(snapshot) = &state.agents
        && !snapshot.duplicate_mcp_alerts.is_empty()
    {
        let mut storm_box = col()
            .key("agents-duplicate-mcp-storm-banner")
            .role("alert")
            .label(tr(lang, "agents.duplicate_mcp_storm"))
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(theme.kit.radius.md)
            .fill(theme.kit.c.danger.bg)
            .border(1.0, theme.kit.c.danger.border)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(tr(lang, "agents.duplicate_mcp_storm"))
                            .font(theme.kit.ty.ui_medium)
                            .color(theme.kit.c.danger.fg),
                    )
                    .child(neutral_badge(
                        theme,
                        format!("{} storm(s)", snapshot.duplicate_mcp_alerts.len()),
                    )),
            );
        for (idx, alert) in snapshot.duplicate_mcp_alerts.iter().enumerate() {
            let pid_list = alert
                .pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let harness_list = if alert.harnesses.is_empty() {
                "—".to_string()
            } else {
                alert.harnesses.join(", ")
            };
            storm_box = storm_box.child(
                text(format!(
                    "{} • {} instances • {} RSS • harnesses: [{harness_list}] • PIDs: [{pid_list}]",
                    alert.server_signature,
                    alert.pids.len(),
                    format_bytes(alert.total_rss_bytes),
                ))
                .key(format!("agents-mcp-storm-row-{idx}"))
                .font(theme.kit.ty.small)
                .color(theme.kit.c.text_base)
                .wrap(),
            );
        }
        out = out.child(storm_box);
    }

    out.child(split)
}

fn render_summary_toolbar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let (total, active, zombies, orphans, runaway) = state
        .agents
        .as_ref()
        .map(|a| {
            (
                a.total_agents,
                a.active_count,
                a.zombie_count,
                a.orphan_count,
                a.runaway_count,
            )
        })
        .unwrap_or((0, 0, 0, 0, 0));

    let badges = row()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(status_pill(
            theme,
            format!("{}: {total}", tr(lang, "gui.agents.total")),
            k.c.text_base,
            k.c.layer_02,
            k.c.border_muted,
        ))
        .child(status_pill(
            theme,
            format!("{}: {active}", tr(lang, "gui.agents.active")),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ))
        .child(anomaly_pill(
            theme,
            format!("{}: {zombies}", tr(lang, "gui.agents.zombies")),
            zombies > 0,
            (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
        ))
        .child(anomaly_pill(
            theme,
            format!("{}: {orphans}", tr(lang, "gui.agents.orphans")),
            orphans > 0,
            (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
        ))
        .child(anomaly_pill(
            theme,
            format!("{}: {runaway}", tr(lang, "gui.agents.runaway")),
            runaway > 0,
            (k.c.danger.fg, k.c.danger.bg, k.c.danger.border),
        ));

    row()
        .key("agents-summary")
        .w_full()
        .padding(10.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(badges)
        .child(spacer())
        .child(
            Checkbox::new(state.agents_anomalies_only)
                .label(tr(lang, "gui.agents.anomalies_only"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleAgentsAnomaliesOnly);
                })
                .build(k)
                .key("agents-anomalies-checkbox"),
        )
        .child(
            Button::new(tr(lang, "gui.agents.dry_run_orphans"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(orphans == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestReapAgents {
                            action: ReapAction::ReapAllOrphans { force: false },
                            dry_run: true,
                        },
                    );
                })
                .build(k)
                .key("agents-reap-orphans-dry-btn"),
        )
        .child(
            Button::new(tr(lang, "gui.agents.reap_all_orphans"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestReapAgents {
                            action: ReapAction::ReapAllOrphans { force: false },
                            dry_run: false,
                        },
                    );
                })
                .build(k)
                .key("agents-reap-orphans-btn"),
        )
}

fn anomaly_pill(
    theme: &BroomieTheme,
    label: String,
    highlighted: bool,
    role: (rune::Color, rune::Color, rune::Color),
) -> El {
    let k = &theme.kit;
    if highlighted {
        status_pill(theme, label, role.0, role.1, role.2)
    } else {
        status_pill(theme, label, k.c.text_muted, k.c.layer_02, k.c.border_muted)
    }
}

fn render_agent_tree_list<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let rows = state.filtered_agent_rows();
    let mut table_col = col().key("agents-table").w_full().min_h(0.0).gap(6.0);
    if rows.is_empty() {
        table_col = table_col.child(empty_state(
            theme,
            "agents-empty",
            tr(lang, "agents.title"),
            tr(lang, "gui.agents.empty"),
        ));
        return table_col;
    }

    let (start, end, page_bar) = pagination_bar(
        theme,
        "agents",
        GuiListKind::Agents,
        rows.len(),
        state,
        dispatch,
    );
    if let Some(bar) = page_bar {
        table_col = table_col.child(bar);
    }
    let selected_fallback_pid = if state.selected_agent_pid.is_none() {
        state.selected_agent_node().map(|n| n.pid)
    } else {
        None
    };

    for r in &rows[start..end] {
        let selected =
            state.selected_agent_pid == Some(r.pid) || selected_fallback_pid == Some(r.pid);
        table_col = table_col.child(render_agent_row(theme, lang, r, selected, dispatch));
    }
    table_col
}

fn render_agent_row<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    r: &FlatAgentRow,
    selected: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let pid = r.pid;
    let st_color = theme.agent_state_color(r.state);
    let indent = (r.depth as f32) * 18.0;
    let branch_suffix = r
        .git_branch
        .as_deref()
        .map(|b| format!(" • git:{b}"))
        .unwrap_or_default();

    let mut row_el = row()
        .key(format!("agent-row-{pid}"))
        .role("button")
        .label(format!(
            "{} (PID {pid}) — {}",
            r.name,
            format_agent_state(r.state)
        ))
        .w_full()
        .padding(8.0)
        .pl(10.0 + indent)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(if selected { k.c.layer_02 } else { k.c.layer_01 })
        .border(
            1.0,
            if selected {
                k.c.border_focus
            } else if r.state != AgentState::Active {
                st_color.alpha(0.45)
            } else {
                k.c.border_muted
            },
        )
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SelectAgentPid(Some(pid)));
        });

    if r.depth > 0 {
        row_el = row_el.child(text("└─").font(k.ty.mono).color(k.c.text_faint));
    }

    let mut title_row = row()
        .gap(6.0)
        .center_y()
        .child(text(&r.name).font(k.ty.ui_medium).color(k.c.text_base))
        .child(
            text(format!("[{}]", r.harness_id))
                .font(k.ty.mono)
                .color(k.c.text_accent),
        );
    if let Some(rb) = role_badge_el(theme, lang, r.role) {
        title_row = title_row.child(rb.key(format!("agent-role-badge-{pid}")));
    }

    row_el
        .child(
            col().grow(1.0).shrink().gap(2.0).child(title_row).child(
                text(format!(
                    "PID {pid} • {} • {:.1}% CPU • {}{branch_suffix}",
                    localized_agent_role(lang, r.role),
                    r.cpu_percent,
                    format_bytes(r.memory_bytes)
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate(),
            ),
        )
        .child(status_pill(
            theme,
            format_agent_state(r.state),
            st_color,
            k.c.layer_02,
            st_color.alpha(0.45),
        ))
}

fn render_inspector_column<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let mut col_out = col().w_full().min_h(0.0).gap(12.0);
    if let Some(node) = state.selected_agent_node() {
        col_out = col_out.child(render_selected_inspector(theme, lang, node, dispatch));
    } else {
        col_out = col_out.child(empty_state(
            theme,
            "agent-inspector-empty",
            tr(lang, "agents.detail"),
            tr(lang, "gui.agents.empty"),
        ));
    }
    if let Some(report) = &state.last_reap {
        col_out = col_out.child(render_last_reap_card(theme, lang, report));
    }
    col_out
}

fn render_selected_inspector<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    node: &AgentNode,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let pid = node.pid;
    let ppid_str = node
        .ppid
        .map(|p| p.to_string())
        .unwrap_or_else(|| "—".to_string());
    let cwd_str = node
        .cwd
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "—".to_string());
    let git_str = match &node.git_branch {
        Some(branch) if node.is_git_worktree => {
            format!("{branch} ({})", tr(lang, "gui.agents.linked_worktree"))
        }
        Some(branch) => branch.clone(),
        None => "—".to_string(),
    };
    let ports_str = if node.listening_ports.is_empty() {
        "—".to_string()
    } else {
        node.listening_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut actions = row()
        .w_full()
        .gap(6.0)
        .flex_wrap()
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
                .key("agent-force-kill-btn"),
        );

    if let Some(parent_pid) = node.ppid {
        actions = actions.child(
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
                .key("agent-reap-zombie-parent-btn"),
        );
    }

    actions = actions.child(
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
            .key("agent-dry-run-btn"),
    );

    let state_color = theme.agent_state_color(node.state);
    let mut header_pills = vec![status_pill(
        theme,
        format_agent_state(node.state),
        state_color,
        k.c.layer_02,
        state_color.alpha(0.45),
    )];
    if let Some(rb) = role_badge_el(theme, lang, node.role) {
        header_pills.push(rb.key("agent-inspector-role-badge"));
    }
    section_card(
        theme,
        "agent-inspector",
        format!("{} (PID {pid})", node.name),
        Some(format!(
            "{}: {}",
            tr(lang, "gui.agents.field_harness"),
            node.harness_id
        )),
        Some(state_color),
        Some(&glyphs::FILE_CODE),
        header_pills,
        col()
            .w_full()
            .gap(8.0)
            .child(kv_row(
                theme,
                tr(lang, "gui.agents.field_pid_ppid"),
                format!("{pid} / {ppid_str}"),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.agents.field_role"),
                localized_agent_role(lang, node.role),
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.agents.field_state"),
                format_agent_state(node.state),
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.agents.field_reason"),
                &node.reason,
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.agents.field_cwd"),
                cwd_str,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.agents.field_git"),
                git_str,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.agents.field_ports"),
                ports_str,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui.agents.field_resources"),
                format!(
                    "{:.1}% CPU  •  {}  •  {}s",
                    node.cpu_percent,
                    format_bytes(node.memory_bytes),
                    node.age_secs
                ),
                true,
            ))
            .child(actions),
    )
}

fn render_last_reap_card(theme: &BroomieTheme, lang: Language, report: &ReapReport) -> El {
    let k = &theme.kit;
    let mode_tag = if report.dry_run {
        tr(lang, "gui.opt.dry_run")
    } else {
        tr(lang, "gui.agents.executed")
    };
    let mut body = col()
        .w_full()
        .gap(6.0)
        .child(kv_row(
            theme,
            tr(lang, "gui.modal.confirm_mode"),
            mode_tag,
            false,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.agents.attempted_pids"),
            format_pid_list(&report.attempted_pids),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.agents.reaped_pids"),
            format_pid_list(&report.reaped_pids),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "gui.agents.protected_skipped"),
            format_pid_list(&report.skipped_protected_pids),
            true,
        ));

    if !report.failed.is_empty() {
        for (pid, err) in &report.failed {
            body = body.child(
                text(format!("PID {pid}: {err}"))
                    .font(k.ty.small)
                    .color(k.c.danger.fg)
                    .wrap(),
            );
        }
    }

    section_card(
        theme,
        "agent-last-reap",
        tr(lang, "gui.agents.last_reap"),
        None,
        Some(if report.failed.is_empty() {
            k.c.success.fg
        } else {
            k.c.warning.fg
        }),
        None,
        vec![],
        body,
    )
}

fn format_pid_list(pids: &[u32]) -> String {
    if pids.is_empty() {
        "—".to_string()
    } else {
        pids.iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}
