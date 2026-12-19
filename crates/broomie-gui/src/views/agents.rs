//! Coding Agents 2.0 view: structured Agent Session Cards (`InteractiveRow`) with Git branch pills,
//! role/state badges, RAM thermal bars, crisp vector tree connectors & hover quick-reap actions,
//! Actionable Duplicate MCP Storm Card, `last_reap` outcome card, and `Collapsible` 41-Agent
//! Supported Catalog with live status/query filtering.

use broomie_core::analyzer::{McpBaselineStatus, McpFindingCategory, McpSecuritySeverity};
use broomie_core::monitor::{
    AgentRole, AgentState, DuplicateMcpAlert, McpAlertSeverity, McpViolationKind, ReapAction,
    ReapReport,
};
use broomie_core::{
    Language, McpClientKind, McpClientSelection, ProposalVerifyStatus, ResolvedSupportedAgent,
    ScanProfile, SupportedAgentCapability, SupportedAgentLiveStatus,
    resolve_supported_coding_agents,
};
use broomie_i18n::{format_datetime, format_time, tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{Color, Cx, El, LineCap, Shape, Tx, canvas_with, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, TextInput, glyphs};

use crate::components::charts::thermal_load_color;
use crate::components::filter_bar::{
    FilterSegmentOption, FilterToolbar, filter_count_label, filter_segment_track,
};
use crate::components::inspector::{
    HubTabItem, InteractiveRow, bento_card, hub_tabs_bar_with_badges, kv_row, neutral_badge,
    section_card, status_pill, unified_empty_state,
};
use crate::components::mcp_context_tax::{McpContextTaxCardProps, render_mcp_context_tax_card};
use crate::components::mcp_setup_card::{
    McpSetupCardCallbacks, McpSetupCardProps, McpSetupProfileChoice, render_mcp_setup_card,
};
use crate::components::skeleton::skeleton_table_rows;
use crate::state::{
    AgentsSubView, FlatAgentRow, GuiAction, GuiListKind, GuiState, format_agent_role_localized,
    format_agent_state_localized, format_bytes_localized,
};
use crate::theme::BroomieTheme;
use crate::views::{pagination_bar, pagination_bar_with_page_size};
use crate::widgets::GuiHost;

fn localized_agent_role(lang: Language, role: AgentRole) -> &'static str {
    format_agent_role_localized(lang, role)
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

/// Renders the Coding Agents 2.0 view (AI Command Center 2.0).
pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();

    let sec_findings = state
        .mcp_security
        .as_ref()
        .map(|r| r.findings.len() + r.toxic_flows.len())
        .unwrap_or(0);
    let fw_alerts = state
        .mcp_firewall
        .as_ref()
        .map(|r| r.alerts.len())
        .unwrap_or(0);
    let ingest_loop_alerts = state
        .agent_ingest
        .as_ref()
        .map(|r| r.stuck_loop_alerts.len())
        .unwrap_or(0);

    let tab_items: Vec<HubTabItem<'_>> = AgentsSubView::ALL
        .iter()
        .copied()
        .filter(|sv| sv.visible_in(state.ui_mode))
        .map(|sv| {
            let mut item = HubTabItem::new(
                tr(lang, sv.i18n_key()),
                state.agents_subview == sv,
                GuiAction::SetAgentsSubView(sv),
            );
            match sv {
                AgentsSubView::UsageCost if ingest_loop_alerts > 0 => {
                    item = item
                        .badge(ingest_loop_alerts.to_string())
                        .badge_color(k.c.danger.fg);
                }
                AgentsSubView::McpSecurity if sec_findings > 0 => {
                    item = item
                        .badge(sec_findings.to_string())
                        .badge_color(k.c.danger.fg);
                }
                AgentsSubView::FlightRecorder if fw_alerts > 0 => {
                    item = item
                        .badge(fw_alerts.to_string())
                        .badge_color(k.c.warning.fg);
                }
                _ => {}
            }
            item
        })
        .collect();

    let catalog_btn = Button::new(tr(lang, "agents.supported_catalog_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::OpenSupportedAgentsCatalog);
        })
        .build(k)
        .key("agents-supported-catalog-btn");

    let hidden_power = AgentsSubView::ALL
        .iter()
        .filter(|sv| !sv.visible_in(state.ui_mode))
        .count();
    let mut trailing_row = row().gap(6.0).center_y().flex_wrap().shrink().min_w(0.0);
    if let Some(power_chip) = crate::components::inspector::show_power_tools_chip(
        theme,
        lang,
        "agents-show-power-chip",
        hidden_power,
        state.ui_mode.is_power(),
        dispatch,
    ) {
        trailing_row = trailing_row.child(power_chip);
    }
    trailing_row = trailing_row.child(catalog_btn);

    let top_bar = hub_tabs_bar_with_badges(
        theme,
        "agents-tabs",
        &tab_items,
        Some(trailing_row),
        reduced_motion,
        dispatch,
    );

    let body = match state.agents_subview {
        AgentsSubView::LiveTree => {
            render_live_tree_subview(state, theme, lang, reduced_motion, dispatch)
        }
        AgentsSubView::UsageCost => render_usage_cost_subview(state, theme, lang, dispatch),
        AgentsSubView::McpSecurity => render_mcp_security_subview(state, theme, lang, dispatch),
        AgentsSubView::FlightRecorder => {
            render_flight_recorder_subview(state, theme, lang, dispatch)
        }
        AgentsSubView::Proposals => render_proposals_subview(state, theme, lang, dispatch),
    };

    col()
        .key("view-agents")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(top_bar)
        .child(body)
}

fn render_live_tree_subview<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let toolbar = render_summary_toolbar(state, theme, lang, dispatch);
    let tree_list = render_agent_tree_list(state, theme, lang, reduced_motion, dispatch);

    let mut out = col()
        .key("agents-subview-live-tree")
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

    out = out.child(crate::views::agents_quota::render_agent_quota_guard_card(
        state, theme, dispatch,
    ));

    out = out.child(bento_card(
        theme,
        "agents-tree-card",
        tr(lang, "agents.title"),
        Some(tr(lang, "gui.agents.select_any_coding_agent_session").to_string()),
        None,
        None,
        vec![],
        tree_list,
    ));

    if let Some(report) = &state.last_reap {
        out = out.child(render_last_reap_card(theme, lang, report));
    }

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
            tr_fmt(
                lang,
                "gui_m.agents.storm_summary_pill",
                &[
                    (
                        "storms",
                        &tr_plural_fmt(lang, "gui_p.agents.storms", alerts.len(), &[]),
                    ),
                    (
                        "procs",
                        &tr_plural_fmt(lang, "gui_p.agents.procs_short", total_instances, &[]),
                    ),
                ],
            ),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ),
        status_pill(
            theme,
            tr_fmt(
                lang,
                "gui_m.agents.rss_pill",
                &[("bytes", &format_bytes_localized(lang, total_rss))],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ),
    ];

    if orphan_count > 0 {
        header_actions.push(
            Button::new(tr(lang, "gui.agents.reap_orphans"))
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

    let guidance = tr(lang, "gui.agents.multiple_duplicate_mcp_server_process");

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
                Button::new(tr(lang, "gui.agents.inspect"))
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
                    Button::new(tr_fmt(
                        lang,
                        "gui.agents.stop_pid",
                        &[("first_pid", &first_pid.to_string())],
                    ))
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
                        tr_plural_fmt(lang, "gui_p.agents.instances", alert.pids.len(), &[]),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ))
                    .child(neutral_badge(
                        theme,
                        format_bytes_localized(lang, alert.total_rss_bytes),
                    )),
            )
            .child(
                text(tr_fmt(
                    lang,
                    "gui.agents.harnesses_pids",
                    &[("harness_list", &harness_list), ("pid_list", &pid_list)],
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            );

        rows_col = rows_col.child(
            row()
                .key(format!("agents-mcp-storm-row-{idx}"))
                .role("group")
                .label(tr_fmt(
                    lang,
                    "gui_m.agents.mcp_storm_a11y",
                    &[
                        ("sig", &alert.server_signature),
                        (
                            "instances",
                            &tr_plural_fmt(lang, "gui_p.agents.instances", alert.pids.len(), &[]),
                        ),
                        (
                            "bytes",
                            &format_bytes_localized(lang, alert.total_rss_bytes),
                        ),
                    ],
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

    FilterToolbar::new("agents-summary", tr(lang, "gui.filter.title"))
        .leading(badges)
        .leading(
            Checkbox::new(state.agents_anomalies_only)
                .label(tr(lang, "gui.agents.anomalies_only"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleAgentsAnomaliesOnly);
                })
                .build(k)
                .key("agents-anomalies-checkbox"),
        )
        .trailing(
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
        .trailing(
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
        )
        .build(theme)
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
            lang,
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
            theme, lang, r, selected, max_ram, dispatch,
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
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let pid = r.pid;
    let st_color = theme.agent_state_color(r.state);
    let eco_color = theme.ecosystem_color_by_key(&r.harness_id);

    // Leading: crisp SVG tree connector for children + static status dot (0 Hz idle).
    let dot = el().size(8.0, 8.0).radius(4.0).fill(st_color).a11y_hidden();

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
                    text(format_bytes_localized(lang, r.memory_bytes))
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
            format_agent_state_localized(lang, r.state),
            st_color,
            k.c.layer_02,
            st_color.alpha(0.45),
        ));

    // Hover quick-reap action
    let quick_reap_label = if r.state != AgentState::Active {
        tr(lang, "gui.agents.reap")
    } else {
        tr(lang, "gui.agents.stop")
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
        format!(
            "{} (PID {pid}) — {}",
            r.name,
            format_agent_state_localized(lang, r.state)
        ),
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

pub(crate) fn render_supported_agents_catalog_card<S: GuiHost>(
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
            tr_args(lang, "gui.agents.all", &[&dir.total_supported.to_string()]),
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

    let cat_opts: Vec<FilterSegmentOption> = filter_chips
        .into_iter()
        .map(|(token, label, key)| FilterSegmentOption {
            key: key.to_string(),
            label,
            count: None,
            dot_color: None,
            active: cat_filter == token,
            action: GuiAction::SetAgentsCatalogFilter(token.to_string()),
        })
        .collect();
    let cat_track = filter_segment_track(
        theme,
        "agents-catalog-filter-track",
        tr(lang, "gui.filter.title"),
        cat_opts,
        dispatch,
    );
    let mut filter_bar_ft =
        FilterToolbar::new("agents-catalog-filter-bar", tr(lang, "gui.filter.title"))
            .leading(cat_track);
    if !cat_filter.is_empty() || !global_query.is_empty() {
        filter_bar_ft = filter_bar_ft.trailing(filter_count_label(
            theme,
            lang,
            visible_agents.len(),
            dir.total_supported,
        ));
    }
    let filter_bar = filter_bar_ft.build(theme);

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
                    Button::new(tr(lang, "gui.agents.reset_filter"))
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

    let catalog_content = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(filter_bar)
        .child(grid_body);

    bento_card(
        theme,
        "agents-supported-catalog-card",
        tr(lang, "agents.supported.title"),
        Some(tr(lang, "agents.supported.subtitle").to_string()),
        None,
        None,
        header_actions,
        catalog_content,
    )
}

fn render_usage_cost_subview<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let scan_btn = Button::new(tr(lang, "agent_usage.scan_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ScanAgentUsage {
                    persist_offsets: true,
                },
            );
        })
        .build(k)
        .key("agents-usage-scan-btn");

    let mut out = col()
        .key("agents-subview-usage-cost")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(
            crate::components::agent_ingest_panel::render_agent_ingest_panel(
                state, theme, dispatch,
            ),
        );

    let Some(rep) = &state.agent_usage else {
        return out.child(bento_card(
            theme,
            "agents-usage-cost-card",
            tr(lang, "agent_usage.title"),
            None,
            Some(theme.chart_palette[0]),
            None,
            vec![scan_btn],
            unified_empty_state(
                theme,
                "agents-usage-empty",
                &glyphs::FILE_CODE,
                Some(k.c.text_muted),
                tr(lang, "agent_usage.title"),
                tr(lang, "agent_usage.empty"),
                None,
            ),
        ));
    };

    let summary_body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .child(neutral_badge(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "agent_usage.total_tokens"),
                        rep.totals.total_tokens
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "agent_usage.input_tokens"),
                        rep.totals.input_tokens
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "agent_usage.output_tokens"),
                        rep.totals.output_tokens
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "agent_usage.cache_create_tokens"),
                        rep.totals.cache_create_tokens
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    format!(
                        "{}: {}",
                        tr(lang, "agent_usage.cache_read_tokens"),
                        rep.totals.cache_read_tokens
                    ),
                )),
        )
        .child(kv_row(
            theme,
            tr(lang, "agent_usage.estimated_usd"),
            format!("${:.4}", rep.totals.estimated_usd),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agent_usage.cache_hit_pct"),
            format!("{:.1}%", rep.totals.prompt_cache_hit_ratio_pct),
            true,
        ));

    out = out.child(bento_card(
        theme,
        "agents-usage-cost-card",
        tr(lang, "agent_usage.title"),
        None,
        Some(theme.chart_palette[0]),
        None,
        vec![scan_btn],
        summary_body,
    ));

    let rolling_body = col()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(kv_row(
            theme,
            tr(lang, "agent_usage.widget_rolling_5h"),
            format!(
                "${:.2} ({})",
                rep.rolling_window.window_usd,
                tr_fmt(
                    lang,
                    "gui_m.agents.tok_unit",
                    &[("tok", &rep.rolling_window.window_tokens.to_string())],
                )
            ),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agent_usage.burn_rate_usd_hr"),
            format!("${:.2}/hr", rep.rolling_window.burn_rate_usd_per_hour),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agent_usage.burn_rate_tok_min"),
            tr_fmt(
                lang,
                "gui_m.agents.tok_min",
                &[(
                    "rate",
                    &format!("{:.0}", rep.rolling_window.burn_rate_tokens_per_min),
                )],
            ),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agent_usage.eta_limit"),
            rep.rolling_window
                .estimated_minutes_to_limit
                .map(|m| tr_fmt(lang, "gui_m.agents.eta_min", &[("m", &m.to_string())]))
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "agent_usage.window_reset"),
            rep.rolling_window
                .window_reset_at
                .map(format_time)
                .unwrap_or_else(|| "—".to_string()),
            true,
        ));

    out = out.child(bento_card(
        theme,
        "agents-usage-rolling-5h-card",
        tr(lang, "agent_usage.rolling_window_title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![],
        rolling_body,
    ));

    if !rep.mcp_bloat_alerts.is_empty() {
        let mut bloat_col = col().w_full().min_w(0.0).gap(6.0);
        for (idx, alert) in rep.mcp_bloat_alerts.iter().take(12).enumerate() {
            bloat_col = bloat_col.child(
                row()
                    .key(format!("agents-usage-bloat-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(8.0)
                    .radius(k.radius.sm)
                    .fill(k.c.warning.bg)
                    .border(1.0, k.c.warning.border)
                    .child(status_pill(
                        theme,
                        &alert.harness_id,
                        k.c.warning.fg,
                        k.c.layer_01,
                        k.c.warning.border,
                    ))
                    .child(
                        text(&alert.reason)
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        text(tr_fmt(
                            lang,
                            "gui_m.agents.tok_unit",
                            &[("tok", &alert.context_tokens.to_string())],
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.warning.fg),
                    ),
            );
        }
        out = out.child(bento_card(
            theme,
            "agents-usage-mcp-bloat-card",
            tr(lang, "agent_usage.mcp_bloat_title"),
            Some(tr(lang, "agent_usage.mcp_bloat_desc").to_string()),
            Some(k.c.warning.fg),
            None,
            vec![],
            bloat_col,
        ));
    }

    out = out.child(render_mcp_context_tax_card(
        McpContextTaxCardProps::new(&rep.mcp_context_tax),
        theme,
        lang,
    ));

    let mut harness_col = col().w_full().min_w(0.0).gap(4.0);
    for h in rep.by_harness.iter().take(12) {
        let tok_label = tr_fmt(
            lang,
            "gui_m.agents.tok_unit",
            &[("tok", &h.totals.total_tokens.to_string())],
        );
        let files_label = tr_plural_fmt(lang, "gui_p.files_count", h.file_count, &[]);
        harness_col = harness_col.child(kv_row(
            theme,
            &h.harness_id,
            tr_fmt(
                lang,
                "gui_m.agents.harness_usage",
                &[
                    ("usd", &format!("{:.2}", h.totals.estimated_usd)),
                    ("tokens", &tok_label),
                    ("files", &files_label),
                ],
            ),
            true,
        ));
    }
    if rep.by_harness.is_empty() {
        harness_col = harness_col.child(text("—").font(k.ty.small).color(k.c.text_muted));
    }

    let mut project_col = col().w_full().min_w(0.0).gap(4.0);
    for p in rep.by_project.iter().take(10) {
        project_col = project_col.child(kv_row(
            theme,
            &p.project_path,
            format!("${:.2} ({})", p.totals.estimated_usd, p.harness_id),
            true,
        ));
    }
    if rep.by_project.is_empty() {
        project_col = project_col.child(text("—").font(k.ty.small).color(k.c.text_muted));
    }

    let mut day_col = col().w_full().min_w(0.0).gap(4.0);
    for d in rep.by_day.iter().take(14) {
        day_col = day_col.child(kv_row(
            theme,
            &d.day,
            format!(
                "${:.2} · {} tok",
                d.totals.estimated_usd, d.totals.total_tokens
            ),
            true,
        ));
    }
    if rep.by_day.is_empty() {
        day_col = day_col.child(text("—").font(k.ty.small).color(k.c.text_muted));
    }

    out = out
        .child(bento_card(
            theme,
            "agents-usage-by-harness-card",
            tr(lang, "agent_usage.by_harness"),
            None,
            None,
            None,
            vec![],
            harness_col,
        ))
        .child(bento_card(
            theme,
            "agents-usage-by-project-card",
            tr(lang, "agent_usage.by_project"),
            None,
            None,
            None,
            vec![],
            project_col,
        ))
        .child(bento_card(
            theme,
            "agents-usage-by-day-card",
            tr(lang, "agent_usage.by_day"),
            None,
            None,
            None,
            vec![],
            day_col,
        ));

    if rep.unpriced_model_count > 0 {
        out = out.child(neutral_badge(
            theme,
            tr_plural_fmt(
                lang,
                "gui_p.agents.unpriced_models",
                usize::try_from(rep.unpriced_model_count).unwrap_or(usize::MAX),
                &[],
            ),
        ));
    }

    out
}

fn mcp_setup_select_profile<S: GuiHost>(s: &mut S, tx: &mut Tx, choice: McpSetupProfileChoice) {
    S::dispatch_action(s, tx, GuiAction::SetMcpSetupProfile(choice));
}

fn mcp_setup_install_client<S: GuiHost>(
    s: &mut S,
    tx: &mut Tx,
    client: McpClientKind,
    profile: McpSetupProfileChoice,
) {
    S::dispatch_action(
        s,
        tx,
        GuiAction::InstallMcpClientConfigs {
            selection: McpClientSelection::Client(client),
            profile,
            dry_run: false,
            uninstall: false,
        },
    );
}

fn mcp_setup_uninstall_client<S: GuiHost>(s: &mut S, tx: &mut Tx, client: McpClientKind) {
    S::dispatch_action(
        s,
        tx,
        GuiAction::InstallMcpClientConfigs {
            selection: McpClientSelection::Client(client),
            profile: McpSetupProfileChoice::Full,
            dry_run: false,
            uninstall: true,
        },
    );
}

fn mcp_setup_preview_all<S: GuiHost>(s: &mut S, tx: &mut Tx, profile: McpSetupProfileChoice) {
    S::dispatch_action(
        s,
        tx,
        GuiAction::InstallMcpClientConfigs {
            selection: McpClientSelection::All,
            profile,
            dry_run: true,
            uninstall: false,
        },
    );
}

fn mcp_setup_install_all<S: GuiHost>(s: &mut S, tx: &mut Tx, profile: McpSetupProfileChoice) {
    S::dispatch_action(
        s,
        tx,
        GuiAction::InstallMcpClientConfigs {
            selection: McpClientSelection::All,
            profile,
            dry_run: false,
            uninstall: false,
        },
    );
}

fn render_mcp_setup_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
) -> El {
    render_mcp_setup_card(
        McpSetupCardProps {
            targets: &state.mcp_client_targets,
            selected_profile: state.mcp_setup_profile,
            busy: state.mcp_setup_busy,
            last_report: state.last_mcp_install_report.as_deref(),
        },
        McpSetupCardCallbacks::<S> {
            on_select_profile: mcp_setup_select_profile::<S>,
            on_install_client: mcp_setup_install_client::<S>,
            on_uninstall_client: mcp_setup_uninstall_client::<S>,
            on_preview_all: mcp_setup_preview_all::<S>,
            on_install_all: mcp_setup_install_all::<S>,
        },
        theme,
        lang,
    )
}

fn render_mcp_security_subview<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let probe_live = state.mcp_probe_live;
    let audit_btn = Button::new(tr(lang, "mcp_sec.audit_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::AuditMcpSecurity {
                    probe_live_schemas: s.gui().mcp_probe_live,
                },
            );
        })
        .build(k)
        .key("agents-mcp-audit-btn");

    let probe_toggle = Checkbox::new(probe_live)
        .label(tr(lang, "mcp_sec.probe_live_toggle"))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleMcpProbeLive);
        })
        .build(k)
        .key("agents-mcp-probe-live-toggle");

    let mut out = col()
        .key("agents-subview-mcp-security")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(render_mcp_setup_section::<S>(state, theme, lang));

    let Some(rep) = &state.mcp_security else {
        return out.child(bento_card(
            theme,
            "agents-mcp-security-card",
            tr(lang, "mcp_sec.title"),
            None,
            Some(k.c.warning.fg),
            None,
            vec![probe_toggle, audit_btn],
            unified_empty_state(
                theme,
                "agents-mcp-empty",
                &glyphs::LOCK,
                Some(k.c.text_muted),
                tr(lang, "mcp_sec.title"),
                tr(lang, "mcp_sec.empty"),
                None,
            ),
        ));
    };

    let (srv_start, srv_end, srv_pager) = pagination_bar_with_page_size(
        theme,
        "agents-mcp-servers",
        GuiListKind::AgentsMcpServers,
        rep.servers.len(),
        20,
        state,
        dispatch,
    );
    let mut servers_col = col().w_full().min_w(0.0).gap(8.0);
    for (local_idx, srv) in rep.servers[srv_start..srv_end].iter().enumerate() {
        let idx = srv_start + local_idx;
        let (status_lbl, status_role) = match srv.baseline_status {
            McpBaselineStatus::PinnedMatch => (tr(lang, "mcp_sec.baseline_pinned"), k.c.success),
            McpBaselineStatus::Drifted => (tr(lang, "mcp_sec.rug_pull_badge"), k.c.danger),
            McpBaselineStatus::Unpinned => (tr(lang, "mcp_sec.baseline_unpinned"), k.c.warning),
        };
        let srv_id = srv.server_id.clone();
        let mut srv_actions = row().gap(6.0).center_y().flex_wrap().child(
            Button::new(tr(lang, "mcp_sec.pin_approve_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::PinMcpBaseline {
                            server_id: srv_id.clone(),
                            approve: true,
                        },
                    );
                })
                .build(k)
                .key(format!("agents-mcp-pin-{idx}")),
        );

        for (kidx, env_var) in srv.plaintext_secret_keys.iter().enumerate() {
            let cfg_p = srv.config_path.clone();
            let s_name = srv.server_name.clone();
            let e_var = env_var.clone();
            srv_actions = srv_actions.child(
                Button::new(format!(
                    "{} ({env_var})",
                    tr(lang, "mcp_sec.keychain_migrate_btn")
                ))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::MigrateMcpSecret {
                            config_path: cfg_p.clone(),
                            server_name: s_name.clone(),
                            env_var: e_var.clone(),
                            dry_run: false,
                        },
                    );
                })
                .build(k)
                .key(format!("agents-mcp-migrate-{idx}-{kidx}")),
            );
        }

        servers_col = servers_col.child(
            col()
                .key(format!("agents-mcp-server-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, status_role.border)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text(format!("{} ({})", srv.server_name, srv.harness_source))
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(status_pill(
                            theme,
                            status_lbl,
                            status_role.fg,
                            status_role.bg,
                            status_role.border,
                        ))
                        .child(spacer())
                        .child(srv_actions),
                )
                .child(kv_row(
                    theme,
                    tr(lang, "mcp_sec.entrypoint_blake3"),
                    &srv.entrypoint_blake3,
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "mcp_sec.schema_blake3"),
                    srv.schema_blake3.as_deref().unwrap_or("—"),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "mcp_sec.lockfile_blake3"),
                    srv.lockfile_blake3.as_deref().unwrap_or("—"),
                    true,
                )),
        );
    }
    if let Some(pager_el) = srv_pager {
        servers_col = servers_col.child(pager_el);
    }
    if rep.servers.is_empty() {
        servers_col = servers_col.child(
            text(tr(lang, "mcp_sec.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    servers_col = servers_col.child(
        text(tr(lang, "mcp_sec.secret_run_note"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    );

    out = out.child(bento_card(
        theme,
        "agents-mcp-security-card",
        tr(lang, "mcp_sec.title"),
        Some(tr(lang, "mcp_sec.rug_pull_title").to_string()),
        Some(k.c.warning.fg),
        None,
        vec![probe_toggle, audit_btn],
        servers_col,
    ));

    if !rep.findings.is_empty() {
        let (f_start, f_end, f_pager) = pagination_bar_with_page_size(
            theme,
            "agents-mcp-findings",
            GuiListKind::AgentsMcpFindings,
            rep.findings.len(),
            20,
            state,
            dispatch,
        );
        let mut f_col = col().w_full().min_w(0.0).gap(6.0);
        for (idx, f) in rep.findings[f_start..f_end].iter().enumerate() {
            let sev_role = match f.severity {
                McpSecuritySeverity::Critical | McpSecuritySeverity::High => k.c.danger,
                McpSecuritySeverity::Medium => k.c.warning,
                McpSecuritySeverity::Low => k.c.info,
            };
            let cat_lbl = match f.category {
                McpFindingCategory::UnicodeSteganography => tr(lang, "mcp_sec.unicode_bidi_badge"),
                McpFindingCategory::SkillPoisoning | McpFindingCategory::ToolPoisoning => {
                    tr(lang, "mcp_sec.prompt_injection_badge")
                }
                McpFindingCategory::RugPullDrift => tr(lang, "mcp_sec.rug_pull_badge"),
                McpFindingCategory::UnpinnedDynamicLauncher => {
                    tr(lang, "mcp_sec.unpinned_launcher_badge")
                }
                _ => tr(lang, "mcp_sec.poisoning_title"),
            };
            f_col = f_col.child(
                col()
                    .key(format!("agents-mcp-finding-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(4.0)
                    .radius(k.radius.sm)
                    .fill(sev_role.bg)
                    .border(1.0, sev_role.border)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .flex_wrap()
                            .child(status_pill(
                                theme,
                                cat_lbl,
                                sev_role.fg,
                                k.c.layer_01,
                                sev_role.border,
                            ))
                            .child(neutral_badge(theme, &f.rule_id))
                            .child(
                                text(f.path.display().to_string())
                                    .font(theme.ty_mono_path)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .grow(1.0)
                                    .min_w(0.0),
                            ),
                    )
                    .child(
                        text(&f.detail)
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
        if let Some(pager_el) = f_pager {
            f_col = f_col.child(pager_el);
        }
        out = out.child(bento_card(
            theme,
            "agents-mcp-poisoning-card",
            tr(lang, "mcp_sec.poisoning_title"),
            Some(tr(lang, "mcp_sec.skill_scanner_title").to_string()),
            Some(k.c.danger.fg),
            None,
            vec![],
            f_col,
        ));
    }

    if !rep.toxic_flows.is_empty() {
        let (t_start, t_end, t_pager) = pagination_bar_with_page_size(
            theme,
            "agents-mcp-toxic",
            GuiListKind::AgentsMcpToxicFlows,
            rep.toxic_flows.len(),
            20,
            state,
            dispatch,
        );
        let mut t_col = col().w_full().min_w(0.0).gap(6.0);
        for (local_idx, tf) in rep.toxic_flows[t_start..t_end].iter().enumerate() {
            let idx = t_start + local_idx;
            t_col = t_col.child(
                col()
                    .key(format!("agents-mcp-toxic-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.danger.bg)
                    .border(1.0, k.c.danger.border)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .child(status_pill(
                                theme,
                                tr(lang, "mcp_sec.toxic_alert_badge"),
                                k.c.danger.fg,
                                k.c.layer_01,
                                k.c.danger.border,
                            ))
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: {}",
                                    tr(lang, "mcp_sec.toxic_untrusted_input"),
                                    tf.untrusted_servers.join(", ")
                                ),
                            ))
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: {}",
                                    tr(lang, "mcp_sec.toxic_sensitive_read"),
                                    tf.sensitive_read_servers.join(", ")
                                ),
                            ))
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: {}",
                                    tr(lang, "mcp_sec.toxic_dangerous_sink"),
                                    tf.dangerous_sink_servers.join(", ")
                                ),
                            )),
                    )
                    .child(
                        text(&tf.attack_chain_summary)
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
        if let Some(pager_el) = t_pager {
            t_col = t_col.child(pager_el);
        }
        out = out.child(bento_card(
            theme,
            "agents-mcp-toxic-matrix-card",
            tr(lang, "mcp_sec.toxic_matrix_title"),
            None,
            Some(k.c.danger.fg),
            None,
            vec![],
            t_col,
        ));
    }

    // Secret hygiene CEL & verify_live controls
    let verify_live_cb = Checkbox::new(state.secret_verify_live)
        .label(tr(lang, "mcp_sec.verify_live_opt_in"))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleSecretVerifyLive);
        })
        .build(k)
        .key("agents-secret-verify-live-toggle");

    let run_cel_btn = Button::new(tr(lang, "mcp_sec.audit_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::AuditSecretHygieneAdvanced);
        })
        .build(k)
        .key("agents-secret-cel-run-btn");

    out.child(bento_card(
        theme,
        "agents-secret-cel-card",
        tr(lang, "mcp_sec.cel_filter_placeholder"),
        None,
        None,
        None,
        vec![verify_live_cb, run_cel_btn],
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .child(
                Button::new(tr(lang, "upgrade.filter_all"))
                    .variant(if state.secret_cel_filter.is_none() {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetSecretCelFilter(None));
                    })
                    .build(k),
            )
            .child(
                Button::new("severity == 'high'")
                    .variant(
                        if state.secret_cel_filter.as_deref() == Some("severity == 'high'") {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        },
                    )
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::SetSecretCelFilter(Some("severity == 'high'".to_string())),
                        );
                    })
                    .build(k),
            ),
    ))
}

fn render_flight_recorder_subview<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec_toggle = Checkbox::new(state.config.agent_flight_recorder_enabled)
        .label(tr(lang, "flight.recorder_enabled"))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleAgentFlightRecorderEnabled);
        })
        .build(k)
        .key("agents-flight-recorder-toggle");

    let fw_toggle = Checkbox::new(state.config.mcp_firewall_enabled)
        .label(tr(lang, "firewall.title"))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleMcpFirewallEnabled);
        })
        .build(k)
        .key("agents-firewall-toggle");

    let term_toggle = Checkbox::new(state.flight_terminate_on_rewind)
        .label(tr(lang, "flight.terminate_on_rewind"))
        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleTerminateOnFlightRewind);
        })
        .build(k)
        .key("agents-flight-terminate-toggle");

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshAgentFlightSessions);
        })
        .build(k)
        .key("agents-flight-refresh-btn");

    let mut sessions_col = col().w_full().min_w(0.0).gap(8.0);
    if state.flight_sessions.is_empty() {
        sessions_col = sessions_col.child(unified_empty_state(
            theme,
            "agents-flight-empty",
            &glyphs::CLOCK,
            Some(k.c.text_muted),
            tr(lang, "flight.title"),
            tr(lang, "flight.empty"),
            None,
        ));
    } else {
        for (idx, sess) in state.flight_sessions.iter().enumerate() {
            let sid = sess.session_id.clone();
            let sid_dry = sess.session_id.clone();
            let hid = sess.harness_id.clone();
            let fcount = sess.checkpoint_file_count;

            let status_lbl = match sess.status.as_str() {
                "rewound" => tr(lang, "flight.status_rewound"),
                "closed" => tr(lang, "flight.status_closed"),
                _ => tr(lang, "flight.status_recording"),
            };

            sessions_col = sessions_col.child(
                col()
                    .key(format!("agents-flight-session-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .flex_wrap()
                            .child(
                                text(format!("{} (PID {})", sess.harness_id, sess.pid))
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                            )
                            .child(status_pill(
                                theme,
                                status_lbl,
                                k.c.info.fg,
                                k.c.info.bg,
                                k.c.info.border,
                            ))
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: {} ({})",
                                    tr(lang, "flight.cow_checkpoint_badge"),
                                    sess.checkpoint_file_count,
                                    format_bytes_localized(lang, sess.checkpoint_total_bytes)
                                ),
                            ))
                            .child(spacer())
                            .child(
                                Button::new(tr(lang, "delete_mode.dry_run"))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::DryRunRewindAgentFlightSession {
                                                session_id: sid_dry.clone(),
                                            },
                                        );
                                    })
                                    .build(k)
                                    .key(format!("agents-flight-dryrun-{idx}")),
                            )
                            .child(
                                Button::new(tr(lang, "flight.rewind_btn"))
                                    .variant(ButtonVariant::Danger)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::RequestRewindAgentFlightSession {
                                                session_id: sid.clone(),
                                                harness_id: hid.clone(),
                                                checkpoint_file_count: fcount,
                                            },
                                        );
                                    })
                                    .build(k)
                                    .key(format!("agents-flight-rewind-{idx}")),
                            ),
                    )
                    .child(kv_row(
                        theme,
                        tr(lang, "flight.autonomy_flags_label"),
                        if sess.autonomy_flags.is_empty() {
                            "—".to_string()
                        } else {
                            sess.autonomy_flags.join(" ")
                        },
                        true,
                    ))
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .flex_wrap()
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: {}",
                                    tr(lang, "flight.blast_tokens"),
                                    sess.total_tokens
                                ),
                            ))
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: ${:.2}",
                                    tr(lang, "flight.blast_usd"),
                                    sess.estimated_usd
                                ),
                            ))
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: {}",
                                    tr(lang, "flight.blast_disk"),
                                    format_bytes_localized(lang, sess.disk_written_bytes)
                                ),
                            ))
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: {}",
                                    tr(lang, "flight.blast_sockets"),
                                    sess.outbound_sockets
                                ),
                            ))
                            .child(neutral_badge(
                                theme,
                                format!(
                                    "{}: {}",
                                    tr(lang, "flight.blast_files"),
                                    sess.files_mutated
                                ),
                            )),
                    ),
            );
        }
    }

    let sample_fw_btn = Button::new(tr(lang, "firewall.sample_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SampleMcpFirewall);
        })
        .build(k)
        .key("agents-firewall-sample-btn");

    let mut fw_col = col().w_full().min_w(0.0).gap(8.0);
    if let Some(fw) = &state.mcp_firewall
        && !fw.alerts.is_empty()
    {
        for (idx, alert) in fw.alerts.iter().enumerate() {
            let sev_role = match alert.severity {
                McpAlertSeverity::Critical | McpAlertSeverity::High => k.c.danger,
                McpAlertSeverity::Medium => k.c.warning,
            };
            let v_lbl = match alert.violation_kind {
                McpViolationKind::SensitiveCredentialRead => tr(lang, "firewall.cred_read_alert"),
                McpViolationKind::UnexpectedPublicOutboundSocket => {
                    tr(lang, "firewall.outbound_socket_alert")
                }
                McpViolationKind::UnexpectedShellSpawn => tr(lang, "firewall.shell_spawn_alert"),
            };
            let mcp_pid = alert.mcp_pid;
            fw_col = fw_col.child(
                row()
                    .key(format!("agents-firewall-alert-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .fill(sev_role.bg)
                    .border(1.0, sev_role.border)
                    .child(status_pill(
                        theme,
                        v_lbl,
                        sev_role.fg,
                        k.c.layer_01,
                        sev_role.border,
                    ))
                    .child(
                        text(format!(
                            "{} (PID {mcp_pid}): {}",
                            alert.server_name, alert.target
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                    )
                    .child(
                        Button::new(tr(lang, "firewall.isolate_reap_btn"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestReapAgents {
                                        action: ReapAction::ForceTreeKill { pid: mcp_pid },
                                        dry_run: false,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("agents-firewall-reap-{idx}")),
                    ),
            );
        }
    } else {
        fw_col = fw_col.child(
            text(tr(lang, "firewall.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    col()
        .key("agents-subview-flight-recorder")
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(bento_card(
            theme,
            "agents-flight-sessions-card",
            tr(lang, "flight.title"),
            Some(tr(lang, "flight.recorder_desc").to_string()),
            Some(k.c.info.fg),
            None,
            vec![rec_toggle, term_toggle, refresh_btn],
            sessions_col,
        ))
        .child(bento_card(
            theme,
            "agents-mcp-firewall-card",
            tr(lang, "firewall.title"),
            None,
            Some(k.c.danger.fg),
            None,
            vec![fw_toggle, sample_fw_btn],
            fw_col,
        ))
}

fn render_proposals_subview<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let create_btn = Button::new(tr(lang, "proposal.create_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ProposeSignedCleanupPlan {
                    profile: ScanProfile::Quick,
                    summary: "GUI signed cleanup proposal".to_string(),
                },
            );
        })
        .build(k)
        .key("agents-proposal-create-btn");

    let verify_btn = Button::new(tr(lang, "proposal.verify_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.proposal_uri_draft.trim().is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            let draft = s.gui().proposal_uri_draft.clone();
            dispatch(
                s,
                tx,
                GuiAction::VerifySignedCleanupProposal { uri_or_hash: draft },
            );
        })
        .build(k)
        .key("agents-proposal-verify-btn");

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(tr(lang, "proposal.readonly_mcp_hint"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row().w_full().min_w(0.0).gap(8.0).center_y().child(
                el().grow(1.0).min_w(220.0).child(
                    TextInput::new(&state.v14_edits.proposal_uri)
                        .placeholder("broomie://proposal/<hash>")
                        .label("Proposal URI")
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.proposal_uri)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let v = s.gui().v14_edits.proposal_uri.text.clone();
                            dispatch(s, tx, GuiAction::SetProposalUriDraft(v));
                        })
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            let v = s.gui().v14_edits.proposal_uri.text.trim().to_string();
                            dispatch(s, tx, GuiAction::SetProposalUriDraft(v.clone()));
                            if !v.is_empty() {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::VerifySignedCleanupProposal { uri_or_hash: v },
                                );
                            }
                        })
                        .build(k)
                        .key("agents-proposal-uri-input"),
                ),
            ),
        )
        .child(kv_row(
            theme,
            tr(lang, "proposal.uri_label"),
            if state.proposal_uri_draft.is_empty() {
                "—".to_string()
            } else {
                state.proposal_uri_draft.clone()
            },
            true,
        ));

    if !state.signed_proposals.is_empty() {
        let mut chips = row().w_full().min_w(0.0).gap(6.0).flex_wrap();
        for (idx, p) in state.signed_proposals.iter().take(6).enumerate() {
            let uri = p.uri.clone();
            chips = chips.child(
                Button::new(&p.uri)
                    .variant(if state.proposal_uri_draft == p.uri {
                        ButtonVariant::Submit
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetProposalUriDraft(uri.clone()));
                        dispatch(
                            s,
                            tx,
                            GuiAction::VerifySignedCleanupProposal {
                                uri_or_hash: uri.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key(format!("agents-proposal-select-{idx}")),
            );
        }
        body = body.child(chips);
    }

    if let Some(insp) = &state.verified_proposal {
        let (mac_lbl, mac_role) = match insp.status {
            ProposalVerifyStatus::Verified => (tr(lang, "proposal.mac_verified"), k.c.success),
            ProposalVerifyStatus::UnsignedNoDeviceKey => {
                (tr(lang, "proposal.mac_unverified_readonly"), k.c.warning)
            }
            ProposalVerifyStatus::Expired => (tr(lang, "proposal.expired_warning"), k.c.danger),
            ProposalVerifyStatus::SignatureMismatch | ProposalVerifyStatus::HashMismatch => {
                (tr(lang, "proposal.tampered_warning"), k.c.danger)
            }
        };
        let phash = insp.proposal.proposal_hash.clone();
        let can_apply = insp.can_apply
            && insp.status == ProposalVerifyStatus::Verified
            && !insp.expired
            && insp.hard_blocked_count == 0;

        body = body.child(
            col()
                .key("agents-proposal-verified-detail")
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, mac_role.border)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(status_pill(
                            theme,
                            mac_lbl,
                            mac_role.fg,
                            mac_role.bg,
                            mac_role.border,
                        ))
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "proposal.dry_run_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::DryRunSignedProposal {
                                            proposal_hash: phash.clone(),
                                        },
                                    );
                                })
                                .build(k)
                                .key("agents-proposal-dryrun-btn"),
                        )
                        .child(
                            Button::new(tr(lang, "proposal.approve_apply_btn"))
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Mini)
                                .disabled(!can_apply)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::RequestApplySignedProposal);
                                })
                                .build(k)
                                .key("agents-proposal-apply-btn"),
                        ),
                )
                .child(kv_row(
                    theme,
                    tr(lang, "proposal.signature_kind"),
                    &insp.proposal.signature_kind,
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "proposal.source_tool"),
                    &insp.proposal.source_tool,
                    false,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "proposal.expires_at"),
                    format_datetime(lang, insp.proposal.expires_at),
                    true,
                )),
        );
    } else if state.signed_proposals.is_empty() {
        body = body.child(
            text(tr(lang, "proposal.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    }

    bento_card(
        theme,
        "agents-proposals-card",
        tr(lang, "proposal.title"),
        None,
        Some(k.c.text_accent),
        None,
        vec![create_btn, verify_btn],
        body,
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
    let hint = tr(lang, &entry.agent.hint_key);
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
                    format_bytes_localized(lang, entry.detected_storage_bytes)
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

    let hint = tr(lang, &agent.hint_key);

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
