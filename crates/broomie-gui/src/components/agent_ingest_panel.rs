//! Localhost Agent Telemetry Ingest & Stuck-Agent Loop Guard card (`agent_ingest_panel`).
//!
//! Displays:
//! - Opt-in `127.0.0.1:43180` OTLP/hook ingest status & refresh action
//! - Active Stuck-Agent Loop alerts with 1-click Pause (App Sleep) & Rewind to Flight Recorder
//! - Per-Repo / Branch USD & token attribution
//! - Ingested sessions with context-window saturation & compaction badges

use broomie_core::{
    AgentIngestReport, ContextSaturationLevel, DEFAULT_AGENT_INGEST_HOST,
    DEFAULT_AGENT_INGEST_PORT, StuckLoopAlert,
};
use broomie_i18n::{tr, tr_fmt};
use rune::{El, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::{neutral_badge, section_card, status_pill};
use crate::state::{AgentsSubView, GuiAction, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn render_loop_alert_card<S: GuiHost>(
    theme: &BroomieTheme,
    lang: broomie_core::Language,
    idx: usize,
    alert: &StuckLoopAlert,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut actions = row().gap(6.0).flex_wrap().shrink().min_w(0.0).center_y();

    if let Some(pid) = alert.pid {
        let harness = alert.harness_id.clone();
        actions = actions.child(
            Button::new(tr(lang, "agent_ingest.pause_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestSleepApp {
                            app_id: format!("agent.{harness}.{pid}"),
                            display_name: format!("{harness} (PID {pid})"),
                            pids: vec![pid],
                            unit_names: Vec::new(),
                        },
                    );
                })
                .build(k)
                .key(format!("agent-ingest-pause-{idx}")),
        );
    }

    if let Some(ref fsid) = alert.flight_session_id {
        let sid = fsid.clone();
        let harness = alert.harness_id.clone();
        actions = actions.child(
            Button::new(tr(lang, "agent_ingest.rewind_btn"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestRewindAgentFlightSession {
                            session_id: sid.clone(),
                            harness_id: harness.clone(),
                            checkpoint_file_count: 0,
                        },
                    );
                })
                .build(k)
                .key(format!("agent-ingest-rewind-{idx}")),
        );
    } else {
        actions = actions.child(
            Button::new(tr(lang, "agent_ingest.inspect_flight_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetAgentsSubView(AgentsSubView::FlightRecorder),
                    );
                })
                .build(k)
                .key(format!("agent-ingest-flight-{idx}")),
        );
    }

    let repo_label = match (&alert.repo, &alert.branch) {
        (Some(r), Some(b)) => format!("{r}@{b}"),
        (Some(r), None) => r.clone(),
        _ => String::new(),
    };

    let mut header_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(status_pill(
            theme,
            format!("{} · {}", alert.harness_id, alert.tool_name),
            k.c.danger.fg,
            k.c.layer_01,
            k.c.danger.border,
        ))
        .child(neutral_badge(
            theme,
            format!("{}x · ${:.4}", alert.repeated_failures, alert.usd_burned),
        ));
    if !repo_label.is_empty() {
        header_row = header_row.child(neutral_badge(theme, repo_label));
    }
    header_row = header_row.child(spacer()).child(actions);

    col()
        .key(format!("agent-ingest-loop-alert-{idx}"))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .radius(k.radius.xs)
        .fill(k.c.danger.bg)
        .border(1.0, k.c.danger.border)
        .child(header_row)
        .child(
            text(&alert.detail)
                .font(k.ty.small)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
}

fn render_report_body<S: GuiHost>(
    theme: &BroomieTheme,
    lang: broomie_core::Language,
    report: &AgentIngestReport,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let endpoint = format!("{DEFAULT_AGENT_INGEST_HOST}:{DEFAULT_AGENT_INGEST_PORT}");
    let mut body = col().w_full().min_w(0.0).gap(10.0);

    body = body.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(neutral_badge(
                theme,
                tr_fmt(lang, "agent_ingest.endpoint_badge", &[("addr", &endpoint)]),
            ))
            .child(neutral_badge(
                theme,
                format!(
                    "${:.4} · {} tok",
                    report.total_estimated_usd, report.total_tokens
                ),
            )),
    );

    // 1. Stuck-Agent Loop Alerts
    let mut loops_col = col().w_full().min_w(0.0).gap(6.0).child(
        text(tr(lang, "agent_ingest.loops_title"))
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .wrap()
            .w_full()
            .min_w(0.0),
    );
    if report.stuck_loop_alerts.is_empty() {
        loops_col = loops_col.child(
            text(tr(lang, "agent_ingest.loops_none"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, alert) in report.stuck_loop_alerts.iter().take(6).enumerate() {
            loops_col = loops_col.child(render_loop_alert_card(theme, lang, idx, alert, dispatch));
        }
    }
    body = body.child(loops_col);

    // 2. Per-Repo / Branch USD Attribution
    if !report.repo_attribution.is_empty() {
        let mut repo_col = col().w_full().min_w(0.0).gap(6.0).child(
            text(tr(lang, "agent_ingest.repo_usd_title"))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
        for (idx, attr) in report.repo_attribution.iter().take(8).enumerate() {
            repo_col = repo_col.child(
                row()
                    .key(format!("agent-ingest-repo-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        text(format!("{} / {}", attr.repo, attr.branch))
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .truncate()
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(neutral_badge(theme, attr.harnesses.join(", ")))
                    .child(spacer())
                    .child(
                        text(format!(
                            "${:.4} · {} tok",
                            attr.estimated_usd, attr.total_tokens
                        ))
                        .font(k.ty.mono)
                        .color(k.c.text_muted),
                    ),
            );
        }
        body = body.child(repo_col);
    }

    // 3. Ingested Sessions & Context Saturation
    let mut sess_col = col().w_full().min_w(0.0).gap(6.0).child(
        text(tr(lang, "agent_ingest.sessions_title"))
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .wrap()
            .w_full()
            .min_w(0.0),
    );
    if report.sessions.is_empty() {
        sess_col = sess_col.child(
            text(tr(lang, "agent_ingest.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for (idx, sess) in report.sessions.iter().take(10).enumerate() {
            let pct_str = format!("{:.0}", sess.context_saturation_pct);
            let (ctx_label, ctx_role) = match sess.context_saturation_level {
                ContextSaturationLevel::Critical => (
                    tr_fmt(lang, "agent_ingest.ctx_critical", &[("pct", &pct_str)]),
                    k.c.danger,
                ),
                ContextSaturationLevel::Warning => (
                    tr_fmt(lang, "agent_ingest.ctx_warning", &[("pct", &pct_str)]),
                    k.c.warning,
                ),
                ContextSaturationLevel::Normal => (
                    tr_fmt(lang, "agent_ingest.ctx_normal", &[("pct", &pct_str)]),
                    k.c.success,
                ),
            };
            let repo_tag = match (&sess.repo, &sess.branch) {
                (Some(r), Some(b)) => format!("{r}@{b}"),
                (Some(r), None) => r.clone(),
                _ => sess.source.clone(),
            };
            let mut pills = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(format!("{} · {}", sess.harness_id, sess.session_id))
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(neutral_badge(theme, repo_tag))
                .child(status_pill(
                    theme,
                    ctx_label,
                    ctx_role.fg,
                    ctx_role.bg,
                    ctx_role.border,
                ));
            if sess.compaction_count > 0 {
                pills = pills.child(status_pill(
                    theme,
                    tr_fmt(
                        lang,
                        "agent_ingest.compacted_badge",
                        &[("count", &sess.compaction_count.to_string())],
                    ),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ));
            }
            pills = pills.child(spacer()).child(
                text(format!(
                    "${:.4} · {} tok",
                    sess.estimated_usd, sess.total_tokens
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted),
            );
            sess_col = sess_col.child(
                col()
                    .key(format!("agent-ingest-session-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(pills),
            );
        }
    }
    body.child(sess_col)
}

/// Renders the **Localhost Agent Telemetry & Loop Guard** card.
pub(crate) fn render_agent_ingest_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let (accent, body) = if let Some(report) = &state.agent_ingest {
        let acc = if !report.stuck_loop_alerts.is_empty() {
            Some(k.c.danger.fg)
        } else if report.compacted_sessions > 0 {
            Some(k.c.warning.fg)
        } else {
            Some(k.c.info.fg)
        };
        (acc, render_report_body(theme, lang, report, dispatch))
    } else {
        let endpoint = format!("{DEFAULT_AGENT_INGEST_HOST}:{DEFAULT_AGENT_INGEST_PORT}");
        let empty_body = col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(neutral_badge(
                theme,
                tr_fmt(lang, "agent_ingest.endpoint_badge", &[("addr", &endpoint)]),
            ))
            .child(
                text(tr(lang, "agent_ingest.empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        (Some(k.c.info.fg), empty_body)
    };

    section_card(
        theme,
        "agent-ingest-panel-card",
        tr(lang, "agent_ingest.title"),
        Some(tr(lang, "agent_ingest.subtitle").to_string()),
        accent,
        Some(&glyphs::EYE),
        vec![
            Button::new(tr(lang, "agent_ingest.refresh_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshAgentIngestSessions);
                })
                .build(k)
                .key("agent-ingest-refresh-btn"),
        ],
        body,
    )
}
