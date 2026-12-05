//! Coding Agents 2.0 view: structured Agent Session Cards (`InteractiveRow`) with Git branch pills,
//! role/state badges, RAM thermal bars, crisp vector tree connectors & hover quick-reap actions,
//! Actionable Duplicate MCP Storm Card, `last_reap` outcome card, and `Collapsible` 41-Agent
//! Supported Catalog with live status/query filtering.

use broomie_core::Language;
use broomie_core::monitor::{AgentRole, AgentState, DuplicateMcpAlert, ReapAction, ReapReport};
use broomie_core::{
    ResolvedSupportedAgent, SupportedAgentCapability, SupportedAgentLiveStatus,
    resolve_supported_coding_agents,
};
use broomie_i18n::tr;
use rune::{Color, Cx, El, LineCap, LoopSpec, Shape, Tx, canvas_with, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, Collapsible, ControlSize, glyphs};

use crate::components::charts::thermal_load_color;
use crate::components::inspector::{
    InteractiveRow, apply_card_surface, bento_card, kv_row, neutral_badge, section_card,
    status_pill, unified_empty_state,
};
use crate::components::skeleton::skeleton_table_rows;
use crate::state::{
    FlatAgentRow, GuiAction, GuiListKind, GuiState, format_agent_role, format_agent_state,
    format_bytes,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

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
        AgentRole::McpServer => Some(status_pill(
            theme,
            "MCP",
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        )),
        _ => None,
    }
}

/// Renders the Coding Agents 2.0 view.
pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();
    let toolbar = render_summary_toolbar(state, theme, lang, dispatch);
    let tree_list = render_agent_tree_list(state, theme, lang, reduced_motion, dispatch);

    let mut out = col()
        .key("view-agents")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar);

    if let Some(snapshot) = &state.agents
        && !snapshot.duplicate_mcp_alerts.is_empty()
    {
        out = out.child(render_duplicate_mcp_storm_card(
            theme,
            lang,
            &snapshot.duplicate_mcp_alerts,
            snapshot.orphan_count,
            dispatch,
        ));
    }

    out = out.child(bento_card(
        theme,
        "agents-tree-card",
        tr(lang, "agents.title"),
        Some(match lang {
            Language::En => "Select any coding agent session to inspect PID, Git branch, ports, and safe reap controls in the Inspector.".to_string(),
            Language::Vi => "Chọn một phiên coding agent để xem PID, nhánh Git, cổng và thao tác dọn an toàn trong bảng Chi tiết bên phải.".to_string(),
        }),
        None,
        None,
        vec![],
        tree_list,
    ));

    if let Some(report) = &state.last_reap {
        out = out.child(render_last_reap_card(theme, lang, report));
    }

    out = out.child(render_supported_agents_section(
        state, theme, lang, dispatch,
    ));

    out
}

fn render_duplicate_mcp_storm_card<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    alerts: &[DuplicateMcpAlert],
    orphan_count: usize,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let total_rss: u64 = alerts
        .iter()
        .fold(0u64, |acc, a| acc.saturating_add(a.total_rss_bytes));
    let total_instances: usize = alerts.iter().map(|a| a.pids.len()).sum();

    let mut header_actions = vec![
        status_pill(
            theme,
            match lang {
                Language::En => format!("{} storm(s) · {total_instances} proc", alerts.len()),
                Language::Vi => {
                    format!("{} cụm trùng · {total_instances} tiến trình", alerts.len())
                }
            },
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ),
        status_pill(
            theme,
            format!("{} RSS", format_bytes(total_rss)),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ),
    ];

    if orphan_count > 0 {
        header_actions.push(
            Button::new(match lang {
                Language::En => "Reap Orphans",
                Language::Vi => "Dọn mồ côi",
            })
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
            .key("agents-mcp-storm-reap-orphans-btn"),
        );
    }

    let guidance = match lang {
        Language::En => {
            "Multiple duplicate MCP server processes are running concurrently and consuming memory. Inspect or gracefully stop redundant instances while keeping your active session intact."
        }
        Language::Vi => {
            "Nhiều tiến trình MCP server trùng lặp đang chạy song song và chiếm bộ nhớ. Hãy kiểm tra hoặc dừng mềm các bản dư thừa mà vẫn giữ phiên làm việc hiện tại."
        }
    };

    let mut rows_col = col().w_full().min_w(0.0).gap(8.0).child(
        text(guidance)
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    );

    for (idx, alert) in alerts.iter().enumerate() {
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

        let mut action_btns = row().gap(6.0).center_y().flex_wrap();
        if let Some(&first_pid) = alert.pids.first() {
            action_btns = action_btns.child(
                Button::new(match lang {
                    Language::En => "Inspect",
                    Language::Vi => "Xem",
                })
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectAgentPid(Some(first_pid)));
                })
                .build(k)
                .key(format!("agents-mcp-storm-inspect-{idx}")),
            );
            if alert.pids.len() > 1 {
                action_btns = action_btns.child(
                    Button::new(match lang {
                        Language::En => format!("Stop PID {first_pid}"),
                        Language::Vi => format!("Dừng PID {first_pid}"),
                    })
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestReapAgents {
                                action: ReapAction::GracefulKill { pid: first_pid },
                                dry_run: false,
                            },
                        );
                    })
                    .build(k)
                    .key(format!("agents-mcp-storm-stop-{idx}")),
                );
            }
        }

        let row_body = col()
            .w_full()
            .min_w(0.0)
            .gap(4.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(&alert.server_signature)
                            .font(theme.ty_mono_num)
                            .color(k.c.text_base)
                            .truncate(),
                    )
                    .child(status_pill(
                        theme,
                        match lang {
                            Language::En => format!("{} instances", alert.pids.len()),
                            Language::Vi => format!("{} phiên bản", alert.pids.len()),
                        },
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ))
                    .child(neutral_badge(theme, format_bytes(alert.total_rss_bytes))),
            )
            .child(
                text(match lang {
                    Language::En => format!("Harnesses: [{harness_list}] · PIDs: [{pid_list}]"),
                    Language::Vi => format!("Nền tảng: [{harness_list}] · PID: [{pid_list}]"),
                })
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            );

        rows_col = rows_col.child(
            row()
                .key(format!("agents-mcp-storm-row-{idx}"))
                .role("group")
                .label(format!(
                    "{} · {} instances · {} RSS",
                    alert.server_signature,
                    alert.pids.len(),
                    format_bytes(alert.total_rss_bytes)
                ))
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .continuous_corners()
                .fill(k.c.layer_02)
                .border(1.0, k.c.danger.border)
                .child(el().grow(1.0).shrink().min_w(160.0).child(row_body))
                .child(action_btns),
        );
    }

    bento_card(
        theme,
        "agents-duplicate-mcp-storm-banner",
        tr(lang, "agents.duplicate_mcp_storm"),
        None,
        Some(k.c.danger.fg),
        None,
        header_actions,
        rows_col,
    )
    .role("alert")
    .border(1.0, k.c.danger.border)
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

    let bar = row()
        .key("agents-summary")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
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
                .disabled(orphans == 0)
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
        );
    apply_card_surface(bar, theme, k.radius.md)
}

fn anomaly_pill(
    theme: &BroomieTheme,
    label: String,
    highlighted: bool,
    role: (Color, Color, Color),
) -> El {
    let k = &theme.kit;
    if highlighted {
        status_pill(theme, label, role.0, role.1, role.2)
    } else {
        status_pill(theme, label, k.c.text_muted, k.c.layer_02, k.c.border_muted)
    }
}

fn render_tree_connector(theme: &BroomieTheme, depth: usize) -> El {
    let stroke = theme.kit.c.border_base;
    let accent_dot = theme.kit.c.text_faint;
    let indent_w = ((depth.saturating_sub(1) as f32) * 14.0).min(56.0);
    let total_w = indent_w + 18.0;

    canvas_with(move |size: [f32; 2], _scale: f32| {
        let h = size[1].max(24.0);
        let mid_y = h * 0.5;
        let x_stem = indent_w + 5.0;
        let x_end = indent_w + 15.0;
        Shape::new()
            .line([x_stem, 2.0], [x_stem, mid_y], 1.25, LineCap::Round, stroke)
            .line(
                [x_stem, mid_y],
                [x_end, mid_y],
                1.25,
                LineCap::Round,
                stroke,
            )
            .line(
                [x_end, mid_y],
                [x_end + 0.01, mid_y],
                3.0,
                LineCap::Round,
                accent_dot,
            )
    })
    .w(total_w)
    .h(28.0)
    .a11y_hidden()
}

fn render_agent_tree_list<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rows = state.filtered_agent_rows();
    let mut table_col = col()
        .key("agents-table")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(6.0);

    if state.agents.is_none() && (state.busy || state.active_slot_count > 0) {
        return table_col.child(skeleton_table_rows(
            theme,
            "agents-loading-skeleton",
            4,
            reduced_motion,
        ));
    }

    if rows.is_empty() {
        let cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveSection);
            })
            .build(k);
        table_col = table_col.child(unified_empty_state(
            theme,
            "agents-empty",
            &glyphs::SPARKLE,
            Some(k.c.info.fg),
            tr(lang, "agents.title"),
            tr(lang, "gui.agents.empty"),
            Some(cta),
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
    let max_ram = rows
        .iter()
        .map(|r| r.memory_bytes)
        .max()
        .unwrap_or(1)
        .max(256 * 1024 * 1024);

    for r in &rows[start..end] {
        let selected =
            state.selected_agent_pid == Some(r.pid) || selected_fallback_pid == Some(r.pid);
        table_col = table_col.child(render_agent_row(
            theme,
            lang,
            r,
            selected,
            max_ram,
            reduced_motion,
            dispatch,
        ));
    }
    table_col
}

#[allow(clippy::too_many_arguments)]
fn render_agent_row<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    r: &FlatAgentRow,
    selected: bool,
    max_ram: u64,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let pid = r.pid;
    let st_color = theme.agent_state_color(r.state);
    let eco_color = theme.ecosystem_color_by_key(&r.harness_id);

    // Leading: crisp SVG tree connector for children + status dot (pulsing when Active).
    let mut dot = el().size(8.0, 8.0).radius(4.0).fill(st_color).a11y_hidden();
    if r.state == AgentState::Active && !reduced_motion && !theme.is_high_contrast() {
        dot = dot.looping(LoopSpec::opacity(2.0, 0.0, 0.45, 1.0));
    }

    let mut leading = row().gap(6.0).center_y().a11y_hidden();
    if r.depth > 0 {
        leading = leading.child(render_tree_connector(theme, r.depth));
    }
    leading = leading.child(dot);

    // Title row: name + harness badge + Git branch pill + role badge
    let mut title_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(&r.name)
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .truncate(),
        )
        .child(status_pill(
            theme,
            &r.harness_id,
            eco_color,
            if theme.is_high_contrast() {
                k.c.bg_deep
            } else {
                eco_color.alpha(if theme.dark { 0.16 } else { 0.12 })
            },
            if theme.is_high_contrast() {
                eco_color
            } else {
                eco_color.alpha(0.36)
            },
        ));

    if let Some(branch) = &r.git_branch
        && !branch.is_empty()
    {
        title_row = title_row.child(
            status_pill(
                theme,
                format!("⎇ {branch}"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            )
            .key(format!("agent-branch-pill-{pid}")),
        );
    }

    if let Some(rb) = role_badge_el(theme, lang, r.role) {
        title_row = title_row.child(rb.key(format!("agent-role-badge-{pid}")));
    }

    // Subtitle metadata: PID, localized role, ports, and anomaly reason
    let ports_suffix = if r.listening_ports.is_empty() {
        String::new()
    } else {
        let joined = r
            .listening_ports
            .iter()
            .take(3)
            .map(|p| format!(":{p}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(" • {joined}")
    };
    let reason_suffix = if r.state != AgentState::Active && !r.reason.is_empty() {
        format!(" • {}", r.reason)
    } else {
        String::new()
    };

    let body = col().w_full().min_w(0.0).gap(3.0).child(title_row).child(
        text(format!(
            "PID {pid} • {}{ports_suffix}{reason_suffix}",
            localized_agent_role(lang, r.role)
        ))
        .font(k.ty.small)
        .color(k.c.text_muted)
        .truncate(),
    );

    // RAM heat bar (proportional to highest agent RAM / 1 GiB thermal scale)
    let ram_frac = (r.memory_bytes as f32 / max_ram as f32).clamp(0.06, 1.0);
    let ram_heat_pct =
        ((r.memory_bytes as f64 / (1024.0 * 1024.0 * 1024.0)) * 65.0).clamp(10.0, 100.0) as f32;
    let ram_color = thermal_load_color(theme, ram_heat_pct);

    let ram_bar = row()
        .w(52.0)
        .h(5.0)
        .radius(2.5)
        .continuous_corners()
        .fill(k.c.layer_03)
        .a11y_hidden()
        .child(
            el().grow(ram_frac)
                .min_w(0.0)
                .h_full()
                .radius(2.5)
                .fill(ram_color),
        )
        .child(el().grow((1.0 - ram_frac).max(0.0)).min_w(0.0).h_full());

    let metrics_col = col()
        .gap(3.0)
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(
                    text(format!("{:.1}% CPU", r.cpu_percent))
                        .font(theme.ty_mono_num)
                        .color(if r.cpu_percent >= 50.0 {
                            k.c.warning.fg
                        } else {
                            k.c.text_muted
                        }),
                )
                .child(
                    text(format_bytes(r.memory_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_base),
                ),
        )
        .child(ram_bar);

    let trailing = row()
        .gap(10.0)
        .center_y()
        .child(metrics_col)
        .child(status_pill(
            theme,
            format_agent_state(r.state),
            st_color,
            k.c.layer_02,
            st_color.alpha(0.45),
        ));

    // Hover quick-reap action
    let quick_reap_label = if r.state != AgentState::Active {
        match lang {
            Language::En => "Reap",
            Language::Vi => "Dọn",
        }
    } else {
        match lang {
            Language::En => "Stop",
            Language::Vi => "Dừng",
        }
    };
    let quick_reap_btn = Button::new(quick_reap_label)
        .variant(if r.state != AgentState::Active {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Mini)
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
        .key(format!("agent-quick-reap-{pid}"));

    let mut card = InteractiveRow::new(
        format!("agent-row-{pid}"),
        format!("{} (PID {pid}) — {}", r.name, format_agent_state(r.state)),
        body,
    )
    .selected(selected)
    .accent(st_color)
    .leading(leading)
    .hover_action(quick_reap_btn)
    .trailing(trailing)
    .build_clickable(theme, GuiAction::SelectAgentPid(Some(pid)), dispatch);

    if !selected && r.state != AgentState::Active {
        card = card.border(1.0, st_color.alpha(0.42));
    }
    card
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

fn render_supported_agents_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let clean_items = state
        .scan_summary
        .as_ref()
        .map(|s| s.items.as_slice())
        .unwrap_or(&[]);
    let dir = resolve_supported_coding_agents(
        state.agents.as_ref(),
        state.agent_storage.as_ref(),
        clean_items,
        state.secret_hygiene.as_ref(),
    );

    let mut header_actions = vec![
        status_pill(
            theme,
            format!(
                "{} {} · {} {}",
                dir.total_supported,
                tr(lang, "agents.supported.summary_supported"),
                dir.active_count,
                tr(lang, "agents.supported.summary_active"),
            ),
            k.c.text_base,
            k.c.layer_02,
            k.c.border_muted,
        )
        .key("agents-supported-summary-pill"),
    ];

    if dir.running_count > 0 {
        header_actions.push(
            status_pill(
                theme,
                format!(
                    "{} {}",
                    dir.running_count,
                    tr(lang, "agents.supported.summary_running")
                ),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("agents-supported-running-pill"),
        );
    }

    if dir.detected_count > 0 {
        header_actions.push(
            status_pill(
                theme,
                format!(
                    "{} {}",
                    dir.detected_count,
                    tr(lang, "agents.supported.summary_detected")
                ),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            )
            .key("agents-supported-detected-pill"),
        );
    }

    let global_query = state.search_query.trim().to_ascii_lowercase();
    let cat_filter = state.agents_catalog_filter.trim().to_ascii_lowercase();
    let status_filter = match cat_filter.as_str() {
        "status:running" => Some(SupportedAgentLiveStatus::Running),
        "status:detected" => Some(SupportedAgentLiveStatus::Detected),
        "status:supported" => Some(SupportedAgentLiveStatus::Supported),
        _ => None,
    };
    let catalog_text_query = if status_filter.is_some() {
        ""
    } else {
        cat_filter.as_str()
    };

    let visible_agents: Vec<&ResolvedSupportedAgent> = dir
        .agents
        .iter()
        .filter(|entry| {
            if let Some(sf) = status_filter
                && entry.status != sf
            {
                return false;
            }
            if !catalog_text_query.is_empty()
                && !matches_supported_agent_query(entry, lang, catalog_text_query)
            {
                return false;
            }
            matches_supported_agent_query(entry, lang, &global_query)
        })
        .collect();

    let supported_only_count = dir
        .total_supported
        .saturating_sub(dir.running_count + dir.detected_count);

    let filter_chips = [
        (
            "",
            match lang {
                Language::En => format!("All ({})", dir.total_supported),
                Language::Vi => format!("Tất cả ({})", dir.total_supported),
            },
            "agents-catalog-filter-all",
        ),
        (
            "status:running",
            format!(
                "{} ({})",
                tr(lang, "agents.supported.summary_running"),
                dir.running_count
            ),
            "agents-catalog-filter-running",
        ),
        (
            "status:detected",
            format!(
                "{} ({})",
                tr(lang, "agents.supported.summary_detected"),
                dir.detected_count
            ),
            "agents-catalog-filter-detected",
        ),
        (
            "status:supported",
            format!(
                "{} ({})",
                tr(lang, "agents.supported.summary_supported"),
                supported_only_count
            ),
            "agents-catalog-filter-supported",
        ),
    ];

    let mut filter_bar = row()
        .key("agents-catalog-filter-bar")
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap();
    for (token, label, key) in filter_chips {
        let active = cat_filter == token;
        let token_owned = token.to_string();
        filter_bar = filter_bar.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetAgentsCatalogFilter(token_owned.clone()),
                    );
                })
                .build(k)
                .key(key),
        );
    }

    if !cat_filter.is_empty() || !global_query.is_empty() {
        filter_bar = filter_bar.child(
            text(match lang {
                Language::En => {
                    format!("Showing {} / {}", visible_agents.len(), dir.total_supported)
                }
                Language::Vi => format!(
                    "Hiển thị {} / {}",
                    visible_agents.len(),
                    dir.total_supported
                ),
            })
            .font(theme.ty_mono_num)
            .color(k.c.text_muted),
        );
    }

    let grid_body = if visible_agents.is_empty() {
        unified_empty_state(
            theme,
            "agents-supported-empty",
            &glyphs::SEARCH,
            Some(k.c.text_muted),
            tr(lang, "agents.supported.title"),
            tr(lang, "agents.supported.no_match"),
            if !cat_filter.is_empty() {
                Some(
                    Button::new(match lang {
                        Language::En => "Reset Filter",
                        Language::Vi => "Xóa bộ lọc",
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetAgentsCatalogFilter(String::new()));
                    })
                    .build(k),
                )
            } else {
                None
            },
        )
    } else {
        let mut grid = row()
            .key("agents-supported-grid")
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .flex_wrap();
        for entry in visible_agents {
            grid = grid.child(render_supported_agent_card(theme, lang, entry));
        }
        grid
    };

    let catalog_open = !state.agents_catalog_user_collapsed
        && (state.agents_catalog_expanded || !cat_filter.is_empty() || !global_query.is_empty());

    let toggle_title = if catalog_open {
        match lang {
            Language::En => format!("Hide catalog ({} agents)", dir.total_supported),
            Language::Vi => format!("Thu gọn danh mục ({} agent)", dir.total_supported),
        }
    } else {
        match lang {
            Language::En => format!("Browse all {} supported coding agents", dir.total_supported),
            Language::Vi => format!(
                "Xem tất cả {} coding agent được hỗ trợ",
                dir.total_supported
            ),
        }
    };

    let collapsible = Collapsible::new(toggle_title, catalog_open)
        .arrow_always()
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleAgentsCatalogExpanded);
        })
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .pt(8.0)
                .gap(10.0)
                .child(filter_bar)
                .child(grid_body),
        )
        .build(k)
        .key("agents-supported-collapsible");

    bento_card(
        theme,
        "agents-supported-catalog-card",
        tr(lang, "agents.supported.title"),
        Some(tr(lang, "agents.supported.subtitle").to_string()),
        None,
        None,
        header_actions,
        collapsible,
    )
}

fn matches_supported_agent_query(
    entry: &ResolvedSupportedAgent,
    lang: Language,
    query: &str,
) -> bool {
    if query.is_empty() {
        return true;
    }
    let hint = match lang {
        Language::En => entry.agent.hint_en.as_str(),
        Language::Vi => entry.agent.hint_vi.as_str(),
    };
    let category = tr(lang, entry.agent.category.i18n_key());
    let status = tr(lang, entry.status.i18n_key());
    let caps: String = entry
        .agent
        .capabilities
        .iter()
        .map(|c| tr(lang, c.i18n_key()))
        .collect::<Vec<_>>()
        .join(" ");
    let haystack = format!(
        "{} {} {} {} {} {}",
        entry.agent.display_name, entry.agent.id, category, status, caps, hint
    )
    .to_ascii_lowercase();
    haystack.contains(query)
}

fn render_supported_agent_card(
    theme: &BroomieTheme,
    lang: Language,
    entry: &ResolvedSupportedAgent,
) -> El {
    let k = &theme.kit;
    let agent = &entry.agent;
    let (status_label, status_fg, status_bg, status_border, card_border) = match entry.status {
        SupportedAgentLiveStatus::Running => {
            let lbl = if entry.running_process_count > 1 {
                format!(
                    "{} ({})",
                    tr(lang, entry.status.i18n_key()),
                    entry.running_process_count
                )
            } else {
                tr(lang, entry.status.i18n_key()).to_string()
            };
            (
                lbl,
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
                k.c.success.border,
            )
        }
        SupportedAgentLiveStatus::Detected => {
            let lbl = if entry.detected_storage_bytes > 0 {
                format!(
                    "{} · {}",
                    tr(lang, entry.status.i18n_key()),
                    format_bytes(entry.detected_storage_bytes)
                )
            } else {
                tr(lang, entry.status.i18n_key()).to_string()
            };
            (
                lbl,
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
                k.c.info.border,
            )
        }
        SupportedAgentLiveStatus::Supported => (
            tr(lang, entry.status.i18n_key()).to_string(),
            k.c.text_muted,
            k.c.layer_01,
            k.c.border_muted,
            k.c.border_weak,
        ),
    };

    let hint = match lang {
        Language::En => agent.hint_en.as_str(),
        Language::Vi => agent.hint_vi.as_str(),
    };

    let header = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(&agent.display_name)
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .wrap()
                .shrink(),
        )
        .child(spacer())
        .child(
            status_pill(
                theme,
                status_label.clone(),
                status_fg,
                status_bg,
                status_border,
            )
            .key(format!("supported-agent-status-{}", agent.id)),
        );

    let mut chips = row()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .center_y()
        .flex_wrap()
        .child(neutral_badge(theme, tr(lang, agent.category.i18n_key())));

    for cap in &agent.capabilities {
        let (cap_fg, cap_bg, cap_border) = match cap {
            SupportedAgentCapability::ProcessMonitor => {
                (k.c.text_accent, k.c.layer_01, k.c.border_muted)
            }
            SupportedAgentCapability::StorageCleanup => {
                (k.c.text_base, k.c.layer_01, k.c.border_muted)
            }
            SupportedAgentCapability::ConfigMcpInspection => {
                (k.c.warning.fg, k.c.layer_01, k.c.border_muted)
            }
        };
        chips = chips.child(status_pill(
            theme,
            tr(lang, cap.i18n_key()),
            cap_fg,
            cap_bg,
            cap_border,
        ));
    }

    col()
        .key(format!("supported-agent-card-{}", agent.id))
        .role("group")
        .label(format!("{} — {}", agent.display_name, status_label))
        .grow(1.0)
        .shrink()
        .min_w(220.0)
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .continuous_corners()
        .fill(k.c.layer_02)
        .border(1.0, card_border)
        .child(header)
        .child(chips)
        .child(
            text(hint)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
}
