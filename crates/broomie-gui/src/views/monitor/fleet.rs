//! Homelab Fleet Overview, Fleet Inventory Import (`ImportFleetTargets`), Remote SSH Disk
//! Analyzer, and Cascading Remote SSH Upgrades — relocated out of `Disk -> Insights` into
//! `Monitor -> Automation -> Homelab & Fleet`.

use broomie_core::analyzer::FleetTransportMode;
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::{El, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, TextInput};

use crate::components::inspector::{bento_card, kv_row, neutral_badge, status_pill};
use crate::state::{GuiAction, GuiState, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) fn render_remote_ssh_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mut body = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                el().w(240.0).shrink().min_w(0.0).child(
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
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .shrink()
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

pub(super) fn render_remote_upgrade_card<S: GuiHost>(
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
            .min_w(0.0)
            .gap(8.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                el().w(240.0).shrink().min_w(0.0).child(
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
            .min_w(0.0)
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
            plan_col = plan_col.child(
                text(warn)
                    .font(k.ty.small)
                    .color(k.c.warning.fg)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        body = body.child(plan_col);
    } else if state.remote_upgrade_report.is_none() {
        body = body.child(
            text(tr(lang, "homelab.remote_empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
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

pub(super) fn render_fleet_overview_card<S: GuiHost>(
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

    let import_ssh_btn = Button::new(tr(lang, "gui_m.fleet.import_ssh_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ImportFleetTargetsSsh);
        })
        .build(k)
        .key("fleet-import-ssh-btn");

    let import_ts_btn = Button::new(tr(lang, "gui_m.fleet.import_tailscale_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.backend_read_only)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ImportFleetTargetsTailscale);
        })
        .build(k)
        .key("fleet-import-tailscale-btn");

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
            .shrink()
            .center_y()
            .child(tag_input)
            .child(status_btn)
            .child(proposals_btn)
            .child(import_ssh_btn)
            .child(import_ts_btn),
    );

    if let Some(imp) = &state.last_fleet_import {
        body = body.child(
            status_pill(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.fleet.import_done",
                    &[
                        ("imported", &imp.imported_count.to_string()),
                        ("total", &imp.total_hosts.to_string()),
                    ],
                ),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("fleet-import-result-pill"),
        );
    }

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
                .shrink()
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
                let eta_tone = if eta.1 <= 7.0 {
                    k.c.danger
                } else if eta.1 <= 30.0 {
                    k.c.warning
                } else {
                    k.c.info
                };
                node_col = node_col.child(
                    row()
                        .key(format!("fleet-node-disk-eta-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .flex_wrap()
                        .shrink()
                        .center_y()
                        .child(
                            text(tr(lang, "gui_m.fleet.disk_eta"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(status_pill(
                            theme,
                            format!("{} · ~{:.1}d", eta.0, eta.1),
                            eta_tone.fg,
                            eta_tone.bg,
                            eta_tone.border,
                        )),
                );
            }
            if !node.top_containers.is_empty() {
                let summary = node
                    .top_containers
                    .iter()
                    .take(3)
                    .map(|c| {
                        format!(
                            "{} ({:.1}% · {})",
                            c.name,
                            c.cpu_percent,
                            format_bytes_localized(lang, c.mem_bytes)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" · ");
                node_col = node_col.child(
                    kv_row(theme, tr(lang, "gui_m.fleet.containers"), summary, true)
                        .key(format!("fleet-node-containers-{idx}")),
                );
            }
            if !node.gpus.is_empty() {
                let gpu_summary = node
                    .gpus
                    .iter()
                    .take(2)
                    .map(|g| {
                        let mut parts = vec![g.name.clone()];
                        if let Some(u) = g.utilization_percent {
                            parts.push(format!("{u:.0}%"));
                        }
                        if let (Some(used), Some(total)) = (g.vram_used_bytes, g.vram_total_bytes) {
                            parts.push(format!(
                                "{}/{}",
                                format_bytes_localized(lang, used),
                                format_bytes_localized(lang, total)
                            ));
                        }
                        if let Some(t) = g.temp_celsius {
                            parts.push(format!("{t:.0}°C"));
                        }
                        parts.join(" ")
                    })
                    .collect::<Vec<_>>()
                    .join(" · ");
                node_col = node_col.child(
                    kv_row(theme, tr(lang, "gui_m.fleet.gpus"), gpu_summary, true)
                        .key(format!("fleet-node-gpus-{idx}")),
                );
            }
            if let Some(sz) = &node.smart_zfs {
                node_col = node_col.child(kv_row(
                    theme,
                    tr(lang, "gui_m.fleet.smart_zfs"),
                    format!(
                        "SMART {}/{} · ZFS {}/{} · Btrfs {}/{}",
                        sz.smart_healthy_disks,
                        sz.smart_healthy_disks + sz.smart_failing_disks,
                        sz.zfs_pools_online,
                        sz.zfs_pools_online + sz.zfs_pools_degraded,
                        sz.btrfs_pools_online,
                        sz.btrfs_pools_online + sz.btrfs_pools_degraded,
                    ),
                    true,
                ));
                if !sz.disks.is_empty() || !sz.pools.is_empty() {
                    let mut matrix = col()
                        .key(format!("fleet-storage-matrix-{idx}"))
                        .w_full()
                        .min_w(0.0)
                        .gap(4.0)
                        .child(
                            text(tr(lang, "gui_m.fleet.storage_matrix"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full()
                                .min_w(0.0),
                        );
                    for (didx, disk) in sz.disks.iter().enumerate() {
                        let key = format!("{}::{}", node.host_id, disk.device_id);
                        let is_muted = state.fleet_muted_disks.contains(&key);
                        let is_archived = state.fleet_archived_disks.contains(&key);
                        let host_m = node.host_id.clone();
                        let dev_m = disk.device_id.clone();
                        let host_a = node.host_id.clone();
                        let dev_a = disk.device_id.clone();
                        let temp_s = disk
                            .temp_c
                            .map(|t| format!("{t}°C"))
                            .unwrap_or_else(|| "—".to_string());
                        let wear_s = disk
                            .wear_pct
                            .map(|w| format!("{w}%"))
                            .unwrap_or_else(|| "—".to_string());
                        matrix = matrix.child(
                            row()
                                .key(format!("fleet-disk-{idx}-{didx}"))
                                .w_full()
                                .min_w(0.0)
                                .gap(6.0)
                                .flex_wrap()
                                .shrink()
                                .center_y()
                                .child(
                                    text(format!(
                                        "{} ({}) · {} · {temp_s} · wear {wear_s}",
                                        disk.device_id, disk.model, disk.grade
                                    ))
                                    .font(k.ty.small)
                                    .color(if is_muted || is_archived {
                                        k.c.text_muted
                                    } else {
                                        k.c.text_base
                                    })
                                    .truncate()
                                    .shrink()
                                    .min_w(0.0),
                                )
                                .child(
                                    Button::new(tr(
                                        lang,
                                        if is_muted {
                                            "gui_m.fleet.disk_unmute"
                                        } else {
                                            "gui_m.fleet.disk_mute"
                                        },
                                    ))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ToggleFleetDiskMute {
                                                host_id: host_m.clone(),
                                                device_id: dev_m.clone(),
                                            },
                                        );
                                    })
                                    .build(k)
                                    .key(format!("fleet-disk-mute-{idx}-{didx}")),
                                )
                                .child(
                                    Button::new(tr(
                                        lang,
                                        if is_archived {
                                            "gui_m.fleet.disk_unarchive"
                                        } else {
                                            "gui_m.fleet.disk_archive"
                                        },
                                    ))
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ToggleFleetDiskArchive {
                                                host_id: host_a.clone(),
                                                device_id: dev_a.clone(),
                                            },
                                        );
                                    })
                                    .build(k)
                                    .key(format!("fleet-disk-archive-{idx}-{didx}")),
                                ),
                        );
                    }
                    for pool in &sz.pools {
                        let cap = pool
                            .capacity_pct
                            .map(|c| format!("{c}%"))
                            .unwrap_or_else(|| "—".to_string());
                        let scrub = pool
                            .scrub_age_days
                            .map(|d| format!("scrub {d}d"))
                            .unwrap_or_else(|| "—".to_string());
                        matrix = matrix.child(
                            text(format!(
                                "[{}] {} · {} · {cap} · {scrub}",
                                pool.kind, pool.name, pool.state
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .min_w(0.0),
                        );
                    }
                    node_col = node_col.child(matrix);
                }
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
                if let Some(ref drill) = bk.last_drill {
                    node_col = node_col.child(
                        text(tr_fmt(
                            lang,
                            "gui_m.fleet.drill_ready",
                            &[
                                ("status", &drill.last_status),
                                (
                                    "rto",
                                    &drill
                                        .rto_ms
                                        .map(|m| m.to_string())
                                        .unwrap_or_else(|| "-".to_string()),
                                ),
                                ("blake3", &drill.blake3_matched.to_string()),
                            ],
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    );
                }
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
                node_col = node_col.child(
                    text(err)
                        .font(k.ty.small)
                        .color(k.c.warning.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
            body = body.child(node_col);
        }
    } else if state.fleet_proposals.is_none() {
        body = body.child(
            text(tr(lang, "gui_m.fleet.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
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
            .color(k.c.info.fg)
            .wrap()
            .w_full()
            .min_w(0.0),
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
        "monitor-fleet-overview-card",
        tr(lang, "gui_m.fleet.title"),
        Some(tr(lang, "gui_m.fleet.subtitle").to_string()),
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}
