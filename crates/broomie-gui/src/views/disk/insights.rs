use broomie_core::analyzer::{FleetTransportMode, VolumeSpaceBreakdown};
use broomie_core::storage::DiskSnapshotSummary;
use broomie_core::{HiddenSpaceInsightGuidance, Language, classify_hidden_space_insight};
use broomie_i18n::{format_decimal, tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{El, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, TextInput, glyphs};

use crate::components::inspector::{
    InteractiveRow, MetricTile, MetricTileSize, bento_card, copyable_command_box_localized,
    empty_state, kv_row, neutral_badge, status_pill, unified_empty_state,
};
use crate::state::{
    FilePickTarget, GuiAction, GuiListKind, GuiState, RmaExportFormat, format_bytes_localized,
    format_signed_i128_bytes_localized,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar_with_page_size;
use crate::widgets::GuiHost;

use super::{SNAPSHOT_LABEL_PRESETS, sync_disk_local, update_disk_local};

pub(super) fn render_insights_and_snapshots<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mut out = col()
        .key("disk-insights-view")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0);

    if !state.hidden_space_insights.is_empty() || state.last_hidden_insight_result.is_some() {
        out = out.child(render_hidden_space_insights_card(state, theme, dispatch));
    } else {
        let scan_btn = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshActiveSection);
            })
            .build(k);
        out = out.child(unified_empty_state(
            theme,
            "disk-insights-empty",
            &glyphs::SPARKLE,
            Some(k.c.info.fg),
            tr(lang, "disk.hidden_insights_title"),
            tr(lang, "gui.disk.no_hidden_space_insights_detected"),
            Some(scan_btn),
        ));
    }

    let mut out = out
        .child(render_volume_breakdown_card(state, theme, dispatch))
        .child(crate::views::monitor::render_disk_forecast_section(
            state, theme, lang, dispatch,
        ))
        .child(crate::views::monitor::render_storage_pools_section(
            state, theme, lang, dispatch,
        ))
        .child(render_disk_snapshots_panel(state, theme, dispatch));
    if state.ui_mode == crate::state::GuiUiMode::Power {
        out = out
            .child(render_package_lens_card(state, theme, dispatch))
            .child(render_smart_story_benchmark_rma_card(
                state, theme, dispatch,
            ))
            .child(render_remote_ssh_card(state, theme, dispatch))
            .child(render_remote_upgrade_card(state, theme, dispatch))
            .child(render_fleet_overview_card(state, theme, dispatch));
    }

    out
}

fn render_smart_story_benchmark_rma_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let probe_btn = Button::new(tr(lang, "smart_story.title"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ProbeSmartStoryAndBenchmark {
                    run_benchmark: false,
                    benchmark_dir: None,
                },
            );
        })
        .build(k)
        .key("disk-smart-story-probe-btn");

    let bench_btn = Button::new(tr(lang, "smart_story.trim_check_btn"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ProbeSmartStoryAndBenchmark {
                    run_benchmark: true,
                    benchmark_dir: None,
                },
            );
        })
        .build(k)
        .key("disk-ssd-benchmark-btn");

    let rma_btn = Button::new(tr(lang, "rma.export_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::PickFile(FilePickTarget::RmaBundleSaveFile),
            );
        })
        .build(k)
        .key("disk-rma-export-btn");

    let mut fmt_row = row()
        .key("disk-rma-format-row")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y();
    for fmt_opt in RmaExportFormat::ALL {
        let active = state.rma_export_format == fmt_opt;
        fmt_row = fmt_row.child(
            Button::new(fmt_opt.label())
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRmaExportFormat(fmt_opt));
                })
                .build(k)
                .key(format!("disk-rma-fmt-{}", fmt_opt.extension())),
        );
    }

    let mut body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(tr(lang, "smart_story.bench_blocked_failing"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(fmt_row);

    for (idx, story) in state.smart_stories.iter().enumerate() {
        let lifetime_badge = story
            .estimated_lifetime_left_days
            .map(|days| {
                tr_plural_fmt(
                    lang,
                    "gui_p.disk.lifetime_days",
                    usize::try_from(days).unwrap_or(usize::MAX),
                    &[],
                )
            })
            .unwrap_or_else(|| story.estimated_lifetime_label.clone());
        let mut story_col = col()
            .key(format!("disk-smart-story-{idx}"))
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(
                        text(format!("{} ({})", story.model, story.device_id))
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base),
                    )
                    .child(spacer())
                    .child(status_pill(
                        theme,
                        lifetime_badge,
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    )),
            )
            .child(
                text(&story.summary_story)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        for (aidx, attr) in story.attributes.iter().take(6).enumerate() {
            story_col = story_col.child(
                kv_row(theme, &attr.name, &attr.plain_english_meaning, false)
                    .key(format!("disk-smart-story-attr-{idx}-{aidx}")),
            );
        }
        body = body.child(story_col);
    }

    if let Some(bench) = &state.ssd_benchmark_report {
        let trim_s = match bench.trim_supported {
            Some(true) => "TRIM Enabled",
            Some(false) => "TRIM Disabled",
            None => "TRIM Unknown",
        };
        let mut bench_col = col()
            .key("disk-ssd-benchmark-report")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.info.border)
            .child(kv_row(
                theme,
                tr(lang, "smart_story.trim_supported"),
                format!("{trim_s} — {}", bench.trim_detail),
                false,
            ));
        if let Some(read_mb) = bench.sequential_read_mb_per_sec {
            let write_str = bench
                .sequential_write_mb_per_sec
                .map(|w| {
                    tr_fmt(
                        lang,
                        "gui_m.disk.bench_write",
                        &[("rate", &format_decimal(lang, w, 1))],
                    )
                })
                .unwrap_or_default();
            bench_col = bench_col.child(kv_row(
                theme,
                tr(lang, "smart_story.trim_check_btn"),
                tr_fmt(
                    lang,
                    "gui_m.disk.bench_read",
                    &[
                        ("rate", &format_decimal(lang, read_mb, 1)),
                        ("write", &write_str),
                    ],
                ),
                true,
            ));
        }
        if let Some(reason) = &bench.benchmark_skipped_reason {
            bench_col = bench_col.child(text(reason).font(k.ty.small).color(k.c.warning.fg).wrap());
        }
        body = body.child(bench_col);
    }

    if let Some((out_path, dev_cnt)) = state.last_rma_bundle.as_deref() {
        let rma = tr_fmt(
            lang,
            "rma.export_done",
            &[("path", &out_path.display().to_string())],
        );
        body = body.child(
            status_pill(
                theme,
                tr_plural_fmt(lang, "gui_p.disk.drives_parens", *dev_cnt, &[("rma", &rma)]),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("disk-rma-exported-pill"),
        );
    }

    bento_card(
        theme,
        "disk-smart-story-card",
        tr(lang, "smart_story.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![probe_btn, bench_btn, rma_btn],
        body,
    )
}

fn render_remote_ssh_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                el().w(260.0).child(
                    TextInput::new(&state.v14_edits.remote_ssh_uri)
                        .placeholder(tr(lang, "homelab.ssh_uri_placeholder"))
                        .label(tr(lang, "homelab.ssh_uri_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.remote_ssh_uri)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.remote_ssh_uri.text.clone();
                            dispatch(s, tx, GuiAction::SetRemoteSshUri(val));
                        })
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanRemoteDiskSsh);
                        })
                        .build(k)
                        .key("disk-remote-ssh-uri-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "homelab.ssh_scan_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(state.remote_ssh_uri.trim().is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanRemoteDiskSsh);
                    })
                    .build(k)
                    .key("disk-remote-ssh-scan-btn"),
            ),
    );

    if let Some(rep) = &state.remote_ssh_report {
        body = body.child(
            row()
                .key("disk-remote-ssh-result")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(status_pill(
                    theme,
                    format!(
                        "{}:{} ({})",
                        rep.target.host,
                        rep.target.remote_path,
                        format_bytes_localized(lang, rep.tree.size_bytes)
                    ),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ))
                .child(neutral_badge(
                    theme,
                    tr_plural_fmt(
                        lang,
                        "gui_p.core.entries_count",
                        usize::try_from(rep.entry_count).unwrap_or(usize::MAX),
                        &[],
                    ),
                )),
        );
    }

    bento_card(
        theme,
        "disk-remote-ssh-card",
        tr(lang, "homelab.ssh_analyze_title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn render_remote_upgrade_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let has_hosts = !state.remote_upgrade_hosts.trim().is_empty();

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                el().w(260.0).child(
                    TextInput::new(&state.v14_edits.remote_upgrade_hosts)
                        .placeholder(tr(lang, "homelab.remote_hosts_placeholder"))
                        .label(tr(lang, "homelab.remote_hosts_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.remote_upgrade_hosts)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.remote_upgrade_hosts.text.clone();
                            dispatch(s, tx, GuiAction::SetRemoteUpgradeHostsDraft(val));
                        })
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PlanRemoteUpgrade);
                        })
                        .build(k)
                        .key("disk-remote-upgrade-hosts-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "homelab.remote_upgrade_title"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(!has_hosts)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PlanRemoteUpgrade);
                    })
                    .build(k)
                    .key("disk-remote-upgrade-plan-btn"),
            )
            .child(
                Button::new(tr(lang, "homelab.remote_upgrade_dry"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(!has_hosts)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyRemoteUpgrade { dry_run: true });
                    })
                    .build(k)
                    .key("disk-remote-upgrade-dry-btn"),
            )
            .child(
                Button::new(tr(lang, "homelab.remote_upgrade_apply"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(!has_hosts || state.backend_read_only)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyRemoteUpgrade { dry_run: false });
                    })
                    .build(k)
                    .key("disk-remote-upgrade-apply-btn"),
            ),
    );

    if let Some(plan) = &state.remote_upgrade_plan {
        let mut plan_col = col()
            .key("disk-remote-upgrade-plan")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.info.border);
        for (idx, host) in plan.hosts.iter().enumerate() {
            plan_col = plan_col.child(
                kv_row(
                    theme,
                    &host.host_spec,
                    format!(
                        "{} • {} updates • {}",
                        host.package_manager, host.pending_updates, host.preview_command
                    ),
                    true,
                )
                .key(format!("disk-remote-upgrade-host-{idx}")),
            );
        }
        for warn in &plan.warnings {
            plan_col = plan_col.child(text(warn).font(k.ty.small).color(k.c.warning.fg).wrap());
        }
        body = body.child(plan_col);
    } else if state.remote_upgrade_report.is_none() {
        body = body.child(
            text(tr(lang, "homelab.remote_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }

    if let Some(rep) = &state.remote_upgrade_report {
        body = body.child(
            status_pill(
                theme,
                format!(
                    "{}/{} OK ({} failed, {} skipped){}",
                    rep.succeeded_hosts,
                    rep.total_hosts,
                    rep.failed_hosts,
                    rep.skipped_hosts,
                    if rep.dry_run { " [Dry-Run]" } else { "" }
                ),
                if rep.failed_hosts > 0 {
                    k.c.warning.fg
                } else {
                    k.c.success.fg
                },
                if rep.failed_hosts > 0 {
                    k.c.warning.bg
                } else {
                    k.c.success.bg
                },
                if rep.failed_hosts > 0 {
                    k.c.warning.border
                } else {
                    k.c.success.border
                },
            )
            .key("disk-remote-upgrade-report"),
        );
    }

    bento_card(
        theme,
        "disk-remote-upgrade-card",
        tr(lang, "homelab.remote_upgrade_title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

pub(crate) fn render_fleet_overview_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let status_btn = Button::new(tr(lang, "gui_m.fleet.status_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RunFleetStatus);
        })
        .build(k)
        .key("fleet-status-btn");

    let proposals_btn = Button::new(tr(lang, "gui_m.fleet.proposals_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RunFleetProposals);
        })
        .build(k)
        .key("fleet-proposals-btn");

    let tag_input = TextInput::new(&state.v14_edits.fleet_tag)
        .placeholder(tr(lang, "gui_m.fleet.tag_placeholder"))
        .label(tr(lang, "gui_m.fleet.tag_label"))
        .width(Some(140.0))
        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.fleet_tag)
        .on_change(move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().v14_edits.fleet_tag.text.clone();
            dispatch(s, tx, GuiAction::SetFleetTagFilter(val));
        })
        .build(k)
        .key("fleet-tag-input");

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(tag_input)
            .child(status_btn)
            .child(proposals_btn),
    );

    if let Some(report) = &state.fleet_status {
        body = body.child(kv_row(
            theme,
            tr(lang, "gui_m.fleet.title"),
            tr_fmt(
                lang,
                "gui_m.fleet.summary",
                &[
                    ("reachable", &report.reachable_hosts.to_string()),
                    ("total", &report.total_hosts.to_string()),
                    ("json", &report.structured_json_hosts.to_string()),
                    ("agentless", &report.agentless_fallback_hosts.to_string()),
                ],
            ),
            true,
        ));
        for (idx, node) in report.nodes.iter().enumerate() {
            let mode_lbl = match node.transport_mode {
                FleetTransportMode::StructuredJson => tr(lang, "gui_m.fleet.mode_json"),
                FleetTransportMode::AgentlessFallback => tr(lang, "gui_m.fleet.mode_agentless"),
            };
            let mode_color = match node.transport_mode {
                FleetTransportMode::StructuredJson => k.c.success,
                FleetTransportMode::AgentlessFallback => k.c.info,
            };
            let mut node_col = col()
                .key(format!("fleet-node-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.xs)
                .fill(k.c.layer_02);

            let mut header_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(&node.host_id)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(status_pill(
                    theme,
                    mode_lbl,
                    mode_color.fg,
                    mode_color.bg,
                    mode_color.border,
                ));
            if let Some(score) = node.health_score {
                header_row = header_row.child(neutral_badge(theme, format!("{score}/100")));
            }
            if !node.reachable {
                header_row = header_row.child(status_pill(
                    theme,
                    tr(lang, "gui_m.fleet.unreachable"),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                ));
            }
            node_col = node_col.child(header_row);

            if let Some(eta) = node
                .disk_etas
                .iter()
                .filter_map(|e| e.days_remaining.map(|d| (e.mount_point.as_str(), d)))
                .min_by(|a, b| a.1.total_cmp(&b.1))
            {
                node_col = node_col.child(kv_row(
                    theme,
                    tr(lang, "gui_m.fleet.disk_eta"),
                    format!("{} · ~{:.1}d", eta.0, eta.1),
                    true,
                ));
            }
            if let Some(sz) = &node.smart_zfs {
                node_col = node_col.child(kv_row(
                    theme,
                    tr(lang, "gui_m.fleet.smart_zfs"),
                    format!(
                        "SMART {}/{} · ZFS {}/{}",
                        sz.smart_healthy_disks,
                        sz.smart_healthy_disks + sz.smart_failing_disks,
                        sz.zfs_pools_online,
                        sz.zfs_pools_online + sz.zfs_pools_degraded,
                    ),
                    true,
                ));
            }
            if let Some(bk) = &node.backup_freshness {
                let age = bk
                    .last_backup_age_hours
                    .map(|h| format!(" ({h:.0}h)"))
                    .unwrap_or_default();
                let state_lbl = if bk.is_stale {
                    tr(lang, "gui_m.fleet.backup_stale")
                } else {
                    tr(lang, "gui_m.fleet.backup_fresh")
                };
                node_col = node_col.child(kv_row(
                    theme,
                    tr(lang, "gui_m.fleet.backup"),
                    format!("{state_lbl}{age}"),
                    true,
                ));
            }
            if !node.proposals.is_empty() {
                node_col = node_col.child(kv_row(
                    theme,
                    tr(lang, "gui_m.fleet.pending_proposals"),
                    node.proposals.len().to_string(),
                    true,
                ));
            }
            if let Some(err) = &node.error {
                node_col = node_col.child(text(err).font(k.ty.small).color(k.c.warning.fg).wrap());
            }
            body = body.child(node_col);
        }
    } else if state.fleet_proposals.is_none() {
        body = body.child(
            text(tr(lang, "gui_m.fleet.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }

    if let Some(props) = &state.fleet_proposals
        && !props.proposals.is_empty()
    {
        body = body.child(
            text(tr_plural_fmt(
                lang,
                "gui_p.fleet.proposals_count",
                props.proposals.len(),
                &[],
            ))
            .font(k.ty.small_medium)
            .color(k.c.info.fg),
        );
        for (pidx, p) in props.proposals.iter().take(6).enumerate() {
            body = body.child(
                kv_row(
                    theme,
                    &p.host_id,
                    format!(
                        "{} ({}) · {}",
                        p.proposal.summary,
                        format_bytes_localized(lang, p.proposal.total_reclaim_bytes),
                        p.proposal.uri,
                    ),
                    true,
                )
                .key(format!("fleet-proposal-{pidx}")),
            );
        }
    }

    bento_card(
        theme,
        "disk-fleet-overview-card",
        tr(lang, "gui_m.fleet.title"),
        Some(tr(lang, "gui_m.fleet.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn truncate_insight_output(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let prefix: String = trimmed.chars().take(max_chars).collect();
    format!("{prefix}...")
}

fn render_hidden_space_insights_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let any_running = state.hidden_insight_running.is_some();

    let mut header_actions = Vec::new();
    if any_running {
        header_actions.push(
            status_pill(
                theme,
                tr(lang, "disk.hidden_insight_running_pill"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            )
            .key("disk-hidden-insight-running-pill"),
        );
    }

    let mut insights_col = col()
        .key("disk-hidden-insights")
        .w_full()
        .min_w(0.0)
        .gap(8.0);

    if let Some(res) = &state.last_hidden_insight_result {
        let role = if res.succeeded {
            k.c.success
        } else {
            k.c.danger
        };
        let status_label = if res.succeeded {
            tr(lang, "disk.hidden_insight_result_ok")
        } else {
            tr(lang, "disk.hidden_insight_result_fail")
        };
        let mut status_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(status_pill(
                theme,
                status_label,
                role.fg,
                role.bg,
                role.border,
            ));
        if let Some(code) = res.exit_code {
            status_row = status_row.child(neutral_badge(
                theme,
                tr_fmt(lang, "gui.disk.exit", &[("code", &code.to_string())]),
            ));
        }
        if res.reclaimed_bytes > 0 {
            status_row = status_row.child(neutral_badge(
                theme,
                tr_args(
                    lang,
                    "gui.disk.freed",
                    &[&format_bytes_localized(lang, res.reclaimed_bytes)],
                ),
            ));
        }
        status_row = status_row.child(spacer()).child(
            Button::new(tr(lang, "gui.modal.btn_close"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::DismissHiddenSpaceInsightResult);
                })
                .build(k)
                .key("disk-hidden-insight-result-dismiss"),
        );

        let mut res_box = col()
            .key("disk-hidden-insight-result")
            .role("status")
            .label(format!(
                "{status_label}: {}",
                res.error.as_deref().unwrap_or(&res.command_display)
            ))
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(role.bg)
            .border(1.0, role.border)
            .child(status_row)
            .child(
                text(&res.command_display)
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            );
        if let Some(err) = &res.error
            && !err.is_empty()
        {
            res_box = res_box.child(
                text(truncate_insight_output(err, 450))
                    .font(k.ty.small_medium)
                    .color(role.fg)
                    .wrap()
                    .w_full(),
            );
        }
        if !res.stdout.is_empty() {
            res_box = res_box.child(
                text(format!(
                    "stdout: {}",
                    truncate_insight_output(&res.stdout, 450)
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            );
        }
        if !res.stderr.is_empty() && res.error.as_deref() != Some(res.stderr.as_str()) {
            res_box = res_box.child(
                text(format!(
                    "stderr: {}",
                    truncate_insight_output(&res.stderr, 450)
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            );
        }
        insights_col = insights_col.child(res_box);
    }

    for (idx, ins) in state.hidden_space_insights.iter().enumerate() {
        let p_str = ins.path.display().to_string();
        let guidance = classify_hidden_space_insight(ins);
        let is_this_running = state.hidden_insight_running.as_deref() == Some(ins.id.as_str());

        let action_el = match &guidance {
            HiddenSpaceInsightGuidance::Actionable(plan) => {
                let btn_label = if is_this_running {
                    tr(lang, "disk.hidden_insight_running_btn")
                } else if plan.uses_trash {
                    tr(lang, "disk.hidden_insight_trash_btn")
                } else {
                    tr(lang, "disk.hidden_insight_run_btn")
                };
                Button::new(btn_label)
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(any_running)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestCleanHiddenSpaceInsight(idx));
                    })
                    .build(k)
                    .key(format!("disk-hidden-insight-run-{idx}"))
            }
            HiddenSpaceInsightGuidance::ReviewInLargeOld { .. } => {
                Button::new(tr(lang, "disk.hidden_insight_review_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ReviewHiddenSpaceInsight(idx));
                    })
                    .build(k)
                    .key(format!("disk-hidden-insight-review-{idx}"))
            }
            HiddenSpaceInsightGuidance::ManualOnly { .. } => {
                neutral_badge(theme, tr(lang, "disk.hidden_insight_manual_badge"))
                    .key(format!("disk-hidden-insight-manual-{idx}"))
            }
        };

        let top_row = row()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .center_y()
            .flex_wrap()
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(&ins.label)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base)
                            .wrap(),
                    )
                    .child(
                        text(format!("{p_str} • {}", ins.hint))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    ),
            )
            .child(
                row()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(format_bytes_localized(lang, ins.size_bytes))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent),
                    )
                    .child(action_el),
            );

        let mut item_col = col()
            .key(format!("disk-hidden-insight-{idx}"))
            .role("group")
            .label(format!(
                "{} — {} — {} — {}",
                ins.label,
                format_bytes_localized(lang, ins.size_bytes),
                p_str,
                ins.hint
            ))
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(8.0)
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(top_row);

        match &guidance {
            HiddenSpaceInsightGuidance::Actionable(plan) => {
                item_col = item_col.child(copyable_command_box_localized(
                    theme,
                    lang,
                    &format!("disk-hidden-insight-cmd-{idx}"),
                    &plan.command_display,
                    tr(lang, "disk.hidden_insight_cmd_copied"),
                    dispatch,
                ));
            }
            HiddenSpaceInsightGuidance::ManualOnly { note_en, note_vi } => {
                let note = lang.pick(note_en, note_vi);
                item_col = item_col.child(
                    text(note)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            }
            HiddenSpaceInsightGuidance::ReviewInLargeOld { .. } => {}
        }

        insights_col = insights_col.child(item_col);
    }

    bento_card(
        theme,
        "disk-insights-card",
        tr(lang, "disk.hidden_insights_title"),
        None,
        Some(k.c.info.fg),
        None,
        header_actions,
        insights_col,
    )
}

fn render_package_lens_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectPackageDiskOwnership);
        })
        .build(k)
        .key("disk-pkg-lens-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    if let Some(rep) = &state.package_ownership {
        let mut header_badges = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "gui.disk.manager"),
                    rep.package_manager
                        .as_deref()
                        .unwrap_or_else(|| tr(lang, "gui.disk.none"))
                ),
            ))
            .child(status_pill(
                theme,
                format!(
                    "{}: {} ({})",
                    tr(lang, "pkg_lens.packaged"),
                    rep.pkg_owned_files,
                    format_bytes_localized(lang, rep.pkg_owned_bytes)
                ),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ))
            .child(status_pill(
                theme,
                format!(
                    "{}: {} ({})",
                    tr(lang, "pkg_lens.unpackaged"),
                    rep.unpackaged_files,
                    format_bytes_localized(lang, rep.unpackaged_bytes)
                ),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        if rep.total_files == 0 && rep.notes.is_empty() {
            header_badges = header_badges.child(neutral_badge(theme, tr(lang, "gui.disk.0_files")));
        }
        body = body.child(header_badges);

        if !rep.top_packages.is_empty() {
            let mut pkg_col = col().w_full().min_w(0.0).gap(4.0).child(
                text(tr(lang, "pkg_lens.packaged"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (idx, pkg) in rep.top_packages.iter().take(12).enumerate() {
                pkg_col = pkg_col.child(
                    row()
                        .key(format!("disk-pkg-lens-pkg-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(neutral_badge(theme, &pkg.manager))
                        .child(
                            text(&pkg.package_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate(),
                        )
                        .child(spacer())
                        .child(
                            text(tr_args(
                                lang,
                                "gui.disk.files",
                                &[
                                    &pkg.file_count.to_string(),
                                    &format_bytes_localized(lang, pkg.total_bytes),
                                ],
                            ))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent),
                        ),
                );
            }
            body = body.child(pkg_col);
        }

        if !rep.top_unpackaged.is_empty() {
            let mut unpkg_col = col().w_full().min_w(0.0).gap(4.0).child(
                text(tr(lang, "pkg_lens.unpackaged"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            );
            for (idx, entry) in rep.top_unpackaged.iter().take(12).enumerate() {
                unpkg_col = unpkg_col.child(
                    row()
                        .key(format!("disk-pkg-lens-unpackaged-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(
                            text(entry.path.display().to_string())
                                .font(theme.ty_mono_path)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_bytes_localized(lang, entry.size_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.warning.fg),
                        ),
                );
            }
            body = body.child(unpkg_col);
        }

        for note in &rep.notes {
            body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
    } else {
        body = body.child(empty_state(
            theme,
            "disk-pkg-lens-empty",
            tr(lang, "pkg_lens.title"),
            tr(lang, "pkg_lens.empty"),
        ));
    }

    bento_card(
        theme,
        "disk-pkg-lens-card",
        tr(lang, "pkg_lens.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_volume_breakdown_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectVolumeSpaceBreakdown);
        })
        .build(k)
        .key("disk-breakdown-refresh-btn");

    let compsize_btn = Button::new(tr(lang, "btrfs.inspect_compsize"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectBtrfsCompsize(None));
        })
        .build(k)
        .key("disk-btrfs-compsize-btn");

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    if let Some(bd) = &state.volume_space_breakdown {
        body = body
            .child(kv_row(
                theme,
                tr(lang, "gui.disk.mount_filesystem"),
                format!(
                    "{} ({}) • {} {} / {} ({} {})",
                    bd.mount_point.display(),
                    bd.filesystem,
                    tr(lang, "gui.disk.used"),
                    format_bytes_localized(lang, bd.used_bytes),
                    format_bytes_localized(lang, bd.total_bytes),
                    format_bytes_localized(lang, bd.available_bytes),
                    tr(lang, "gui.disk.avail"),
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.scanned"),
                format_bytes_localized(lang, bd.scanned_bytes),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.purgeable"),
                format_bytes_localized(lang, bd.purgeable_bytes),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.apfs_snapshots"),
                tr_plural_fmt(
                    lang,
                    "gui_p.disk.snapshots_paren",
                    bd.apfs_snapshots.len(),
                    &[(
                        "bytes",
                        &format_bytes_localized(lang, bd.apfs_local_snapshots_bytes),
                    )],
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.other_volumes"),
                format_bytes_localized(lang, bd.container_other_volumes_bytes),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "space_lens.unreadable_hidden"),
                format_bytes_localized(lang, bd.unreadable_or_hidden_bytes),
                true,
            ));
        for snap in &bd.apfs_snapshots {
            let est = snap
                .estimated_bytes
                .map(|b| format_bytes_localized(lang, b))
                .unwrap_or_else(|| "—".to_string());
            body = body.child(
                text(tr_fmt(
                    lang,
                    "gui_m.disk.apfs_snap_row",
                    &[("name", &snap.name), ("est", &est)],
                ))
                .font(k.ty.mono)
                .color(k.c.text_muted),
            );
        }
        if let Some(ref btrfs) = bd.btrfs_audit {
            body = body.child(
                text(tr(lang, "btrfs.audit_title"))
                    .font(k.ty.small)
                    .color(k.c.info.fg),
            );
            if let Some(ref meta) = btrfs.metadata {
                body = body.child(kv_row(
                    theme,
                    tr(lang, "btrfs.metadata_alloc"),
                    format!(
                        "{} / {} ({:.1}%, {} {} — {})",
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.bytes_used),
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.total_bytes),
                        meta.usage_percent(),
                        broomie_core::analyzer::format_btrfs_binary_bytes(meta.sparse_bytes),
                        tr(lang, "btrfs.sparse"),
                        meta.profile_label,
                    ),
                    meta.is_bloated(),
                ));
                if meta.is_dup {
                    body = body.child(kv_row(
                        theme,
                        tr(lang, "btrfs.metadata_dup_impact"),
                        format!(
                            "{} / {} ({}x, {} {})",
                            broomie_core::analyzer::format_btrfs_binary_bytes(meta.disk_used),
                            broomie_core::analyzer::format_btrfs_binary_bytes(meta.disk_total),
                            meta.dup_multiplier,
                            broomie_core::analyzer::format_btrfs_binary_bytes(
                                meta.physical_sparse_bytes,
                            ),
                            tr(lang, "btrfs.sparse_physical"),
                        ),
                        meta.is_bloated(),
                    ));
                }
                if let Some(ref ex) = meta.exclusive_operation {
                    body = body.child(kv_row(
                        theme,
                        tr(lang, "btrfs.balance_status"),
                        ex.clone(),
                        meta.has_active_exclusive_operation(),
                    ));
                }
            }
            if !btrfs.snapper_configs.is_empty() {
                let cfgs: Vec<String> = btrfs
                    .snapper_configs
                    .iter()
                    .map(|c| format!("{} ({})", c.name, c.subvolume.display()))
                    .collect();
                body = body.child(kv_row(
                    theme,
                    tr(lang, "btrfs.snapper_configs"),
                    cfgs.join(", "),
                    false,
                ));
            }
            if let Some(cnt) = btrfs.accessible_snapshot_count {
                body = body.child(kv_row(
                    theme,
                    tr(lang, "btrfs.snapper_snapshots"),
                    format!(
                        "{cnt} ({}: {})",
                        tr(lang, "btrfs.subvolumes"),
                        btrfs.btrfs_subvolumes.len()
                    ),
                    false,
                ));
            } else if btrfs.root_required_for_snapshots {
                body = body.child(kv_row(
                    theme,
                    tr(lang, "btrfs.snapper_snapshots"),
                    tr(lang, "btrfs.root_required"),
                    true,
                ));
            }
            for hint in &btrfs.cli_hints {
                body = body.child(
                    text(format!("{}: {hint}", tr(lang, "btrfs.root_hint")))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                );
            }
            if !btrfs.qgroups.is_empty() {
                body = body.child(
                    text(tr(lang, "btrfs.qgroups_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg),
                );
                for (qidx, qg) in btrfs.qgroups.iter().take(12).enumerate() {
                    body = body.child(
                        kv_row(
                            theme,
                            &qg.qgroupid,
                            format!(
                                "rfer {} • excl {} ({})",
                                format_bytes_localized(lang, qg.rfer_bytes),
                                format_bytes_localized(lang, qg.excl_bytes),
                                qg.subvolume_path.as_deref().unwrap_or("—")
                            ),
                            true,
                        )
                        .key(format!("btrfs-qgroup-{qidx}")),
                    );
                }
            }
        }
        body = append_three_os_reconciler_breakdown(theme, lang, bd, body);
        if let Some(ref rec) = bd.reconciliation {
            body = body
                .child(
                    text(tr(lang, "space_lens.reconciler_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg),
                )
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.reconciled_pct"),
                    format!("{:.1}%", rec.reconciled_percent),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.cloud_apparent"),
                    format_bytes_localized(lang, rec.cloud_placeholder_apparent_bytes),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.unreadable_est"),
                    tr_plural_fmt(
                        lang,
                        "gui_p.disk.dirs_paren",
                        usize::try_from(rec.permission_denied_count).unwrap_or(usize::MAX),
                        &[(
                            "bytes",
                            &format_bytes_localized(lang, rec.permission_denied_estimated_bytes),
                        )],
                    ),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.sparse_clone_delta"),
                    format_signed_i128_bytes_localized(lang, rec.sparse_clone_hardlink_delta_bytes),
                    true,
                ))
                .child(kv_row(
                    theme,
                    tr(lang, "space_lens.unexplained_residual"),
                    format_bytes_localized(lang, rec.unexplained_residual_bytes),
                    true,
                ));
        }
        if let Some(ref comp) = state.disk_btrfs_compsize {
            body = body
                .child(
                    text(tr(lang, "btrfs.compsize_title"))
                        .font(k.ty.small_medium)
                        .color(k.c.info.fg),
                )
                .child(kv_row(
                    theme,
                    tr(lang, "btrfs.compsize_ratio"),
                    tr_fmt(
                        lang,
                        "gui_m.disk.btrfs_comp_summary",
                        &[
                            (
                                "pct",
                                &format_decimal(lang, comp.compression_ratio * 100.0, 1),
                            ),
                            (
                                "disk",
                                &format_bytes_localized(lang, comp.disk_compressed_bytes),
                            ),
                            (
                                "uncomp",
                                &format_bytes_localized(lang, comp.uncompressed_bytes),
                            ),
                            ("src", &comp.source),
                        ],
                    ),
                    true,
                ));
        }
        for note in &bd.notes {
            body = body.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
    } else {
        body = body.child(empty_state(
            theme,
            "disk-breakdown-empty",
            tr(lang, "space_lens.breakdown_title"),
            tr(lang, "gui.disk.inspect_volume_space_breakdown_to"),
        ));
    }

    let mut actions = vec![refresh_btn];
    if state.ui_mode.is_power() {
        actions.push(compsize_btn);
    }

    bento_card(
        theme,
        "disk-volume-breakdown-card",
        tr(lang, "space_lens.breakdown_title"),
        None,
        Some(k.c.info.fg),
        None,
        actions,
        body,
    )
}

fn append_three_os_reconciler_breakdown(
    theme: &BroomieTheme,
    lang: Language,
    bd: &VolumeSpaceBreakdown,
    mut body: El,
) -> El {
    let k = &theme.kit;
    if let Some(ref zfs) = bd.zfs_audit {
        body = body
            .child(
                text(tr(lang, "gui_m.space_lens.zfs_title"))
                    .font(k.ty.small_medium)
                    .color(k.c.info.fg),
            )
            .child(kv_row(
                theme,
                &zfs.dataset.name,
                format!(
                    "{} (data {} • snap {} • child {})",
                    format_bytes_localized(lang, zfs.dataset.used_bytes),
                    format_bytes_localized(lang, zfs.dataset.used_by_dataset_bytes),
                    format_bytes_localized(lang, zfs.dataset.used_by_snapshots_bytes),
                    format_bytes_localized(lang, zfs.dataset.used_by_children_bytes),
                ),
                true,
            ));
        if zfs.dataset.is_clone || zfs.clone_shared_bytes > 0 {
            body = body.child(kv_row(
                theme,
                tr(lang, "gui_m.space_lens.zfs_clone"),
                format!(
                    "{} ({})",
                    zfs.dataset.origin.as_deref().unwrap_or("—"),
                    format_bytes_localized(lang, zfs.clone_shared_bytes),
                ),
                true,
            ));
        }
        if let Some(ref pool) = zfs.pool {
            let frag = pool
                .fragmentation_percent
                .map(|f| format!(" • frag {f}%"))
                .unwrap_or_default();
            body = body.child(kv_row(
                theme,
                &pool.name,
                format!(
                    "{} • {} / {} ({} free){frag}",
                    pool.health,
                    format_bytes_localized(lang, pool.alloc_bytes),
                    format_bytes_localized(lang, pool.size_bytes),
                    format_bytes_localized(lang, pool.free_bytes),
                ),
                true,
            ));
        }
        if let Some(ref arc) = zfs.arc {
            body = body.child(kv_row(
                theme,
                tr(lang, "gui_m.pools.arc_label"),
                tr_fmt(
                    lang,
                    "gui_m.pools.arc_stats",
                    &[
                        ("hit", &format_decimal(lang, arc.hit_ratio_percent, 1)),
                        ("size", &format_bytes_localized(lang, arc.size_bytes)),
                    ],
                ),
                true,
            ));
        }
    }
    if let Some(ref lvm) = bd.lvm_thin_audit {
        let pool_pct = lvm
            .pool_data_percent
            .map(|p| format!("{:.1}%", p))
            .unwrap_or_else(|| "—".to_string());
        let meta_pct = lvm
            .pool_metadata_percent
            .map(|p| format!("{:.1}%", p))
            .unwrap_or_else(|| "—".to_string());
        body = body
            .child(
                text(tr(lang, "gui_m.space_lens.lvm_title"))
                    .font(k.ty.small_medium)
                    .color(if lvm.is_overcommitted {
                        k.c.warning.fg
                    } else {
                        k.c.info.fg
                    }),
            )
            .child(kv_row(
                theme,
                &format!("{}/{}", lvm.vg_name, lvm.lv_name),
                format!(
                    "pool {} • phys {} / virt {}",
                    lvm.pool_name,
                    format_bytes_localized(lang, lvm.lv_physical_allocated_bytes),
                    format_bytes_localized(lang, lvm.lv_virtual_bytes),
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui_m.space_lens.lvm_pool_usage"),
                format!(
                    "data {pool_pct} ({} / {}) • meta {meta_pct} • {:.2}x",
                    format_bytes_localized(lang, lvm.pool_data_allocated_bytes),
                    format_bytes_localized(lang, lvm.pool_physical_bytes),
                    lvm.overcommit_ratio,
                ),
                true,
            ));
        if lvm.unmapped_or_snapshot_delta_bytes > 0 {
            body = body.child(kv_row(
                theme,
                tr(lang, "gui_m.space_lens.lvm_delta"),
                format_bytes_localized(lang, lvm.unmapped_or_snapshot_delta_bytes),
                true,
            ));
        }
    }
    if let Some(ref win) = bd.windows_accounting {
        let vss_max = win
            .vss_max_bytes
            .map(|b| format_bytes_localized(lang, b))
            .unwrap_or_else(|| "—".to_string());
        body = body
            .child(
                text(tr(lang, "gui_m.space_lens.win_title"))
                    .font(k.ty.small_medium)
                    .color(k.c.info.fg),
            )
            .child(kv_row(
                theme,
                &win.filesystem,
                format!(
                    "VSS {} / {} (max {vss_max})",
                    format_bytes_localized(lang, win.vss_used_bytes),
                    format_bytes_localized(lang, win.vss_allocated_bytes),
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "gui_m.space_lens.win_paging"),
                format!(
                    "pagefile {} • hiberfil {} • swapfile {}",
                    format_bytes_localized(lang, win.pagefile_bytes),
                    format_bytes_localized(lang, win.hiberfil_bytes),
                    format_bytes_localized(lang, win.swapfile_bytes),
                ),
                true,
            ));
    }
    body
}

fn render_disk_snapshots_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let selected_id = state.selected_disk_snapshot().map(|s| s.id.clone());

    let local = sync_disk_local(state);
    let preset_idx = local.snapshot_label_preset;
    let pair_before_opt = local.pair_before_id;
    let pair_after_opt = local.pair_after_id;
    let chosen_label: Option<String> = SNAPSHOT_LABEL_PRESETS
        .get(preset_idx)
        .and_then(|(val, _)| val.map(str::to_string));

    let save_label = chosen_label.clone();
    let save_btn = Button::new(tr(lang, "snapshot.save"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::SaveDiskSnapshot {
                    label: save_label.clone(),
                },
            );
        })
        .build(k)
        .key("disk-snapshot-save-btn");

    let diff_selected_btn = {
        let bid = selected_id.clone();
        Button::new(tr(lang, "snapshot.diff"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(bid.is_none())
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                if let Some(before_id) = bid.clone() {
                    dispatch(s, tx, GuiAction::DiffDiskSnapshotVsLive { before_id });
                }
            })
            .build(k)
            .key("disk-snapshot-diff-live-btn")
    };

    let export_btn = {
        let sid = selected_id.clone();
        Button::new(tr(lang, "snapshot.export_ncdu"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::ExportDiskSnapshotNcdu {
                        snapshot_id: sid.clone(),
                        out_path: None,
                    },
                );
            })
            .build(k)
            .key("disk-snapshot-export-btn")
    };

    let export_ncdu2_btn = Button::new(tr(lang, "snapshot.export_ncdu2"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ExportDiskSnapshotNcdu2 {
                    root: None,
                    out_path: None,
                },
            );
        })
        .build(k)
        .key("disk-snapshot-export-ncdu2-btn");

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RefreshDiskSnapshots);
        })
        .build(k)
        .key("disk-snapshot-refresh-btn");

    let mut body = col().w_full().min_w(0.0).gap(10.0);

    // Optional Custom Snapshot Label selector bar (parity #319 A4)
    let mut label_bar = row()
        .key("disk-snapshot-label-bar")
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            text(tr(lang, "gui.disk.snapshot_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for (idx, (_, lbl_key)) in SNAPSHOT_LABEL_PRESETS.iter().enumerate() {
        let active = preset_idx == idx;
        let lbl = tr(lang, lbl_key);
        label_bar = label_bar.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    update_disk_local(s.gui(), |entry| {
                        entry.snapshot_label_preset = idx;
                    });
                    // Trigger clean re-render with existing selected snapshot
                    let cur = s.gui().selected_disk_snapshot_id.clone();
                    dispatch(s, tx, GuiAction::SelectDiskSnapshot(cur));
                })
                .build(k)
                .key(format!("disk-snapshot-label-preset-{idx}")),
        );
    }
    body = body.child(label_bar);

    if state.disk_snapshots.is_empty() {
        body = body.child(empty_state(
            theme,
            "disk-snapshots-empty",
            tr(lang, "snapshot.list"),
            tr(lang, "snapshot.empty"),
        ));
    } else {
        // Arbitrary 2-Snapshot Pair Diff selector when >= 2 snapshots exist
        if state.disk_snapshots.len() >= 2 {
            body = body.child(render_snapshot_pair_diff_selector(
                state,
                theme,
                lang,
                &state.disk_snapshots,
                pair_before_opt.as_deref(),
                pair_after_opt.as_deref(),
                dispatch,
            ));
        }

        let (snap_start, snap_end, snap_pager) = pagination_bar_with_page_size(
            theme,
            "disk-snapshots",
            GuiListKind::DiskSnapshots,
            state.disk_snapshots.len(),
            15,
            state,
            dispatch,
        );
        for (idx, snap) in state.disk_snapshots[snap_start..snap_end]
            .iter()
            .enumerate()
        {
            let sid_sel = snap.id.clone();
            let sid_diff = snap.id.clone();
            let sid_exp = snap.id.clone();
            let sid_del = snap.id.clone();
            let active = selected_id.as_deref() == Some(snap.id.as_str());
            let title = snap.label.as_deref().unwrap_or(snap.id.as_str());

            let row_body = col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .gap(6.0)
                        .center_y()
                        .flex_wrap()
                        .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
                        .child(neutral_badge(
                            theme,
                            format_bytes_localized(lang, snap.total_bytes),
                        )),
                )
                .child(
                    text(tr_args(
                        lang,
                        "gui.disk.files_dirs",
                        &[
                            &snap.root_path,
                            &snap.file_count.to_string(),
                            &snap.dir_count.to_string(),
                        ],
                    ))
                    .font(theme.ty_mono_path)
                    .color(k.c.text_muted)
                    .truncate(),
                );

            let trailing_btns = row()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    Button::new(tr(lang, "snapshot.diff"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::DiffDiskSnapshotVsLive {
                                    before_id: sid_diff.clone(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("disk-snapshot-diff-btn-{idx}")),
                )
                .child(
                    Button::new(tr(lang, "snapshot.export_ncdu"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ExportDiskSnapshotNcdu {
                                    snapshot_id: Some(sid_exp.clone()),
                                    out_path: None,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("disk-snapshot-export-btn-{idx}")),
                )
                .child(
                    Button::new(tr(lang, "settings.remove_item"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestDeleteDiskSnapshot(sid_del.clone()));
                        })
                        .build(k)
                        .key(format!("disk-snapshot-delete-btn-{idx}")),
                );

            body = body.child(
                InteractiveRow::new(
                    format!("disk-snapshot-row-{idx}"),
                    format!(
                        "{title} ({}) • {}",
                        snap.root_path,
                        format_bytes_localized(lang, snap.total_bytes)
                    ),
                    row_body,
                )
                .selected(active)
                .accent(k.c.info.fg)
                .trailing(trailing_btns)
                .build_clickable(
                    theme,
                    GuiAction::SelectDiskSnapshot(Some(sid_sel)),
                    dispatch,
                ),
            );
        }
        if let Some(pager_el) = snap_pager {
            body = body.child(pager_el);
        }
    }

    if let Some(diff) = &state.disk_snapshot_diff {
        let mut diff_col = col()
            .key("disk-snapshot-diff-panel")
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(kv_row(
                theme,
                tr(lang, "snapshot.diff"),
                format!(
                    "{} → {} ({})",
                    format_bytes_localized(lang, diff.before_total_bytes),
                    format_bytes_localized(lang, diff.after_total_bytes),
                    format_signed_i128_bytes_localized(lang, diff.net_delta_bytes)
                ),
                true,
            ));

        if !diff.top_grew.is_empty() {
            diff_col = diff_col.child(
                text(tr(lang, "snapshot.grew"))
                    .font(k.ty.small_medium)
                    .color(k.c.warning.fg),
            );
            for g in diff.top_grew.iter().take(5) {
                diff_col = diff_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .child(
                            text(&g.relative_path)
                                .font(theme.ty_mono_path)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_signed_i128_bytes_localized(lang, g.delta_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.warning.fg),
                        ),
                );
            }
        }

        if !diff.top_shrunk.is_empty() {
            diff_col = diff_col.child(
                text(tr(lang, "snapshot.shrunk"))
                    .font(k.ty.small_medium)
                    .color(k.c.success.fg),
            );
            for sh in diff.top_shrunk.iter().take(5) {
                diff_col = diff_col.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .child(
                            text(&sh.relative_path)
                                .font(theme.ty_mono_path)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            text(format_signed_i128_bytes_localized(lang, sh.delta_bytes))
                                .font(theme.ty_mono_num)
                                .color(k.c.success.fg),
                        ),
                );
            }
        }
        body = body.child(diff_col);
    }

    if let Some((out_path, bytes)) = &state.last_disk_snapshot_export {
        body = body.child(kv_row(
            theme,
            tr(lang, "snapshot.export_ncdu"),
            format!(
                "{} ({})",
                out_path.display(),
                format_bytes_localized(lang, *bytes)
            ),
            true,
        ));
    }

    bento_card(
        theme,
        "disk-snapshots-card",
        tr(lang, "snapshot.list"),
        None,
        Some(k.c.info.fg),
        None,
        vec![
            save_btn,
            diff_selected_btn,
            export_btn,
            export_ncdu2_btn,
            refresh_btn,
        ],
        body,
    )
}

fn render_snapshot_pair_diff_selector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    snapshots: &[DiskSnapshotSummary],
    pair_before: Option<&str>,
    pair_after: Option<&str>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let default_before = snapshots
        .get(1)
        .or_else(|| snapshots.first())
        .map(|s| s.id.as_str())
        .unwrap_or("");
    let effective_before = pair_before
        .filter(|id| snapshots.iter().any(|s| s.id == *id))
        .unwrap_or(default_before);
    let effective_after =
        pair_after.filter(|id| *id != effective_before && snapshots.iter().any(|s| s.id == *id));

    let mut before_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "gui.disk.compare_before"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    let (pair_start, pair_end, pair_pager) = pagination_bar_with_page_size(
        theme,
        "disk-snap-pair",
        GuiListKind::DiskSnapshots,
        snapshots.len(),
        15,
        state,
        dispatch,
    );
    for (idx, snap) in snapshots[pair_start..pair_end].iter().enumerate() {
        let active = snap.id == effective_before;
        let sid = snap.id.clone();
        let lbl = snap.label.as_deref().unwrap_or(snap.id.as_str());
        before_row = before_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let mut next_after: Option<String> = None;
                    let valid_ids: Vec<String> = s
                        .gui()
                        .disk_snapshots
                        .iter()
                        .map(|sn| sn.id.clone())
                        .collect();
                    update_disk_local(s.gui(), |entry| {
                        entry.pair_before_id = Some(sid.clone());
                        if entry.pair_after_id.as_deref() == Some(sid.as_str())
                            || entry
                                .pair_after_id
                                .as_ref()
                                .is_some_and(|aid| !valid_ids.contains(aid))
                        {
                            entry.pair_after_id = None;
                        }
                        next_after = entry.pair_after_id.clone();
                    });
                    dispatch(s, tx, GuiAction::SelectDiskSnapshot(Some(sid.clone())));
                    dispatch(
                        s,
                        tx,
                        GuiAction::DiffDiskSnapshots {
                            before_id: sid.clone(),
                            after_id: next_after,
                        },
                    );
                })
                .build(k)
                .key(format!("disk-snap-pair-before-{idx}")),
        );
    }
    if let Some(pager_el) = pair_pager {
        before_row = before_row.child(pager_el);
    }

    let mut after_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "gui.disk.after"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    let live_active = effective_after.is_none();
    let live_before_id = effective_before.to_string();
    after_row = after_row.child(
        Button::new(tr(lang, "gui.disk.live_disk"))
            .variant(if live_active {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                update_disk_local(s.gui(), |entry| {
                    entry.pair_after_id = None;
                });
                dispatch(
                    s,
                    tx,
                    GuiAction::DiffDiskSnapshots {
                        before_id: live_before_id.clone(),
                        after_id: None,
                    },
                );
            })
            .build(k)
            .key("disk-snap-pair-after-live"),
    );

    for (idx, snap) in snapshots[pair_start..pair_end].iter().enumerate() {
        let active = effective_after == Some(snap.id.as_str());
        let same_as_before = snap.id == effective_before;
        let sid = snap.id.clone();
        let before_for_pair = effective_before.to_string();
        let lbl = snap.label.as_deref().unwrap_or(snap.id.as_str());
        after_row = after_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .disabled(same_as_before)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    if sid == before_for_pair {
                        return;
                    }
                    update_disk_local(s.gui(), |entry| {
                        entry.pair_after_id = Some(sid.clone());
                    });
                    dispatch(
                        s,
                        tx,
                        GuiAction::DiffDiskSnapshots {
                            before_id: before_for_pair.clone(),
                            after_id: Some(sid.clone()),
                        },
                    );
                })
                .build(k)
                .key(format!("disk-snap-pair-after-{idx}")),
        );
    }

    let diff_pair_before = effective_before.to_string();
    let diff_pair_after = effective_after.map(str::to_string);
    let diff_pair_disabled = diff_pair_before.is_empty()
        || diff_pair_after.as_deref() == Some(diff_pair_before.as_str());
    after_row = after_row.child(
        Button::new(tr(lang, "gui.disk.compare_pair"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Mini)
            .disabled(diff_pair_disabled)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::DiffDiskSnapshots {
                        before_id: diff_pair_before.clone(),
                        after_id: diff_pair_after.clone(),
                    },
                );
            })
            .build(k)
            .key("disk-snapshot-pair-diff-btn"),
    );

    let mut box_col = col()
        .key("disk-snapshot-pair-selector")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(before_row)
        .child(after_row);

    if let (Some(before_snap), Some(after_id)) = (
        snapshots.iter().find(|s| s.id == effective_before),
        effective_after,
    ) && let Some(after_snap) = snapshots.iter().find(|s| s.id == after_id)
    {
        let byte_delta = after_snap.total_bytes as i128 - before_snap.total_bytes as i128;
        let file_delta = after_snap.file_count as i64 - before_snap.file_count as i64;
        let dir_delta = after_snap.dir_count as i64 - before_snap.dir_count as i64;
        let delta_color = if byte_delta > 0 {
            k.c.warning.fg
        } else if byte_delta < 0 {
            k.c.success.fg
        } else {
            k.c.text_muted
        };
        let b_lbl = before_snap
            .label
            .as_deref()
            .unwrap_or(before_snap.id.as_str());
        let a_lbl = after_snap
            .label
            .as_deref()
            .unwrap_or(after_snap.id.as_str());

        box_col = box_col.child(
            row()
                .key("disk-snapshot-pair-diff")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .child(
                    MetricTile::new(
                        "disk-pair-delta-bytes",
                        format!("{b_lbl} → {a_lbl}"),
                        format_signed_i128_bytes_localized(lang, byte_delta),
                    )
                    .size(MetricTileSize::Compact)
                    .accent(delta_color)
                    .detail(format!(
                        "{} → {}",
                        format_bytes_localized(lang, before_snap.total_bytes),
                        format_bytes_localized(lang, after_snap.total_bytes)
                    ))
                    .build(theme),
                )
                .child(
                    MetricTile::new(
                        "disk-pair-delta-files",
                        tr(lang, "gui.disk.files_delta"),
                        format!("{file_delta:+}"),
                    )
                    .size(MetricTileSize::Compact)
                    .detail(format!(
                        "{} → {}",
                        before_snap.file_count, after_snap.file_count
                    ))
                    .build(theme),
                )
                .child(
                    MetricTile::new(
                        "disk-pair-delta-dirs",
                        tr(lang, "gui.disk.dirs_delta"),
                        format!("{dir_delta:+}"),
                    )
                    .size(MetricTileSize::Compact)
                    .detail(format!(
                        "{} → {}",
                        before_snap.dir_count, after_snap.dir_count
                    ))
                    .build(theme),
                ),
        );
    }

    box_col
}
