//! Dedicated `Docker & Containers` sub-tab inside Developer Cleanup (`DevCachesSubView::Docker`).
//! Separates container runtime prunes cleanly into 3 risk tiers (`Safe`, `Moderate`, and red
//! `DANGER` Volumes), surfaces runtime filter pills across Docker Desktop / OrbStack / Kiri /
//! Colima / Rancher Desktop / Podman, lists inline unused volumes (`links == 0`), links VM disk
//! compaction to `DevInfra`, and enforces `Dry-Run | Execute CLI Prune` mode selection.

use broomie_core::DeletionMode;
use broomie_core::cleaners::dev::docker::{
    classify_agent_sandbox_tag, clean_item_is_volume_prune, extract_docker_runtime_label,
    extract_unused_volumes_from_clean_items, is_docker_system_prune_item,
};
use broomie_core::cleaners::{CleanItem, CleanMethod};
use broomie_i18n::{tr, tr_args, tr_fmt};
use rune::{El, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant, RollingText,
    glyphs,
};

use super::dev_caches::{render_dev_clean_report_card, render_dev_post_clean_impact};
use crate::components::inspector::{
    InteractiveRow, StickyActionDock, apply_card_surface, docker_deletion_mode_pills_compact_keyed,
    neutral_badge, section_card, status_pill,
};
use crate::components::skeleton::skeleton_table_rows;
use crate::state::cleaner::format_selection_summary;
use crate::state::{GuiAction, GuiState, TaskSlot, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::views::cleaner::{empty_state_card, outcome_subtitle_color, render_clean_outcome_badge};
use crate::widgets::GuiHost;

pub(super) fn render_dev_docker_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let all_docker = state.docker_clean_items();
    let (tier1, tier2, tier3) = state.docker_items_by_tier();
    let runtimes = state.docker_runtime_labels();
    let stats = state.docker_selection_stats();
    let summary_text = format_selection_summary(lang, state.scan_summary.is_some(), stats);
    let all_safe_mod_selected = state.are_all_safe_mod_docker_items_selected();
    let has_safe_items = !tier1.is_empty();
    let has_any_tier1_or_2 = !tier1.is_empty() || !tier2.is_empty();

    let is_scanning = state
        .visible_running_tasks()
        .iter()
        .any(|t| matches!(t.slot, TaskSlot::DevScan));

    let mut top_toolbar = col().key("docker-toolbar-col").w_full().min_w(0.0).gap(8.0);

    // Runtime filter pills strip (rendered whenever >= 1 runtime is detected; multi-runtime filter).
    if !runtimes.is_empty() {
        let total_dedup_bytes = state
            .docker_clean_items()
            .iter()
            .fold(0u64, |acc, item| acc.max(item.size_bytes));
        let _ = total_dedup_bytes;
        let mut pills_row = row()
            .key("docker-runtime-pills")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                text(format!("{}:", tr(lang, "docker.runtime_filter")))
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            )
            .child(
                Button::new(format!(
                    "{} ({})",
                    tr(lang, "docker.runtime_all"),
                    all_docker.len()
                ))
                .variant(if state.docker_runtime_filter.is_none() {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDockerRuntimeFilter(None));
                })
                .build(k)
                .key("docker-runtime-pill-all"),
            );
        for (idx, (rt_name, rt_count, rt_bytes)) in runtimes.iter().enumerate() {
            let active = state
                .docker_runtime_filter
                .as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(rt_name));
            let rt_clone = rt_name.clone();
            pills_row = pills_row.child(
                Button::new(format!(
                    "{rt_name} ({rt_count} · {})",
                    format_bytes_localized(lang, *rt_bytes)
                ))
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
                        GuiAction::SetDockerRuntimeFilter(Some(rt_clone.clone())),
                    );
                })
                .build(k)
                .key(format!("docker-runtime-pill-{idx}")),
            );
        }
        top_toolbar = top_toolbar.child(apply_card_surface(
            pills_row.padding(8.0),
            theme,
            k.radius.md,
        ));
    }

    // Selection & quick actions bar (`Select Safe`, `Select All (Tier 1–2)`, `Clear`, `Scan Containers`)
    let sel_bar = apply_card_surface(
        row()
            .key("docker-selection-bar")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                Button::new(tr(lang, "docker.select_safe"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(!has_safe_items)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SelectSafeDockerItems);
                    })
                    .build(k)
                    .key("docker-select-safe-btn"),
            )
            .child(
                Button::new(tr(
                    lang,
                    if all_safe_mod_selected {
                        "gui.cleaner.deselect_all"
                    } else {
                        "docker.select_all_safe_mod"
                    },
                ))
                .variant(if all_safe_mod_selected {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .disabled(!has_any_tier1_or_2)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleSelectAllDockerItems);
                })
                .build(k)
                .key("docker-select-all-btn"),
            )
            .child(
                Button::new(tr(lang, "gui.cleaner.deselect_all"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .disabled(stats.section_selected_count == 0)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ClearDockerSelection);
                    })
                    .build(k)
                    .key("docker-clear-selection-btn"),
            )
            .child(
                Button::new(tr(lang, "docker.scan_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanDevCaches);
                    })
                    .build(k)
                    .key("docker-rescan-btn"),
            )
            .child(spacer())
            .child(
                text(summary_text)
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted),
            ),
        theme,
        k.radius.md,
    );
    top_toolbar = top_toolbar.child(sel_bar);

    let mut body = col()
        .key("view-dev-docker")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0);
    if let Some(impact) = render_dev_post_clean_impact(state, theme, lang, reduced_motion, dispatch)
    {
        body = body.child(impact);
    }
    if let Some(report_card) = render_dev_clean_report_card(state, theme, dispatch) {
        body = body.child(report_card);
    }

    if is_scanning && all_docker.is_empty() {
        body = body.child(skeleton_table_rows(
            theme,
            lang,
            "docker-scan-skeleton",
            5,
            reduced_motion,
        ));
    } else if tier1.is_empty() && tier2.is_empty() && tier3.is_empty() {
        let scan_cta = Button::new(tr(lang, "docker.scan_btn"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .icon(&glyphs::SPARKLE)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanDevCaches);
            })
            .build(k)
            .key("docker-empty-scan-cta");
        body = body.child(empty_state_card(
            theme,
            "docker-empty-state",
            &glyphs::FILE_CODE,
            Some(theme.ecosystem_color_by_key("docker")),
            tr(lang, "docker.empty_title"),
            tr(lang, "docker.empty_desc"),
            Some(scan_cta),
        ));
    } else {
        let mut flat_idx = 0usize;

        if !tier1.is_empty() {
            let mut rows_col = col().w_full().min_w(0.0).gap(6.0);
            for item in &tier1 {
                rows_col = rows_col.child(render_docker_item_row(
                    state, theme, item, flat_idx, false, dispatch,
                ));
                flat_idx += 1;
            }
            let tier1_card = section_card(
                theme,
                "docker-tier1-card",
                tr(lang, "docker.tier1_title"),
                Some(tr(lang, "docker.tier1_desc").to_string()),
                Some(k.c.success.fg),
                None,
                vec![status_pill(
                    theme,
                    tr(lang, "docker.badge_safe"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                )],
                rows_col,
            );
            body = body.child(tier1_card);
        }

        if !tier2.is_empty() {
            let mut rows_col = col().w_full().min_w(0.0).gap(6.0);
            for item in &tier2 {
                rows_col = rows_col.child(render_docker_item_row(
                    state, theme, item, flat_idx, false, dispatch,
                ));
                flat_idx += 1;
            }
            let tier2_card = section_card(
                theme,
                "docker-tier2-card",
                tr(lang, "docker.tier2_title"),
                Some(tr(lang, "docker.tier2_desc").to_string()),
                Some(k.c.warning.fg),
                None,
                vec![status_pill(
                    theme,
                    tr(lang, "docker.badge_moderate"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                )],
                rows_col,
            );
            body = body.child(tier2_card);
        }

        if !tier3.is_empty() {
            let mut tier3_inner = col().w_full().min_w(0.0).gap(8.0);
            for item in &tier3 {
                tier3_inner = tier3_inner.child(render_docker_item_row(
                    state, theme, item, flat_idx, true, dispatch,
                ));
                flat_idx += 1;
            }

            // Inline unused-volume breakdown (`links == 0`) with runtime badge + `[Agent Sandbox]`
            let owned_t3: Vec<CleanItem> = tier3.iter().map(|i| (*i).clone()).collect();
            let (unused_vols, _known) = extract_unused_volumes_from_clean_items(
                &owned_t3,
                state.dev_infra.as_ref().map(|d| &d.containers),
            );
            if !unused_vols.is_empty() {
                let mut vol_list = col()
                    .key("docker-inline-unused-volumes")
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(5.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.danger.border)
                    .child(
                        text(tr(lang, "docker.unused_volumes_hdr"))
                            .font(k.ty.small_medium)
                            .color(k.c.danger.fg),
                    );
                for (v_idx, vol) in unused_vols.iter().take(12).enumerate() {
                    let rt_badge = vol
                        .runtime_label
                        .clone()
                        .unwrap_or_else(|| "Docker".to_string());
                    let is_sandbox = classify_agent_sandbox_tag(&vol.name).is_some();
                    let mut vol_row = row()
                        .key(format!("docker-inline-vol-{v_idx}"))
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .child(neutral_badge(theme, rt_badge))
                        .child(
                            text(format!("{} ({})", vol.name, vol.driver))
                                .font(k.ty.mono)
                                .color(k.c.text_base)
                                .wrap()
                                .grow(1.0),
                        );
                    if is_sandbox {
                        vol_row = vol_row.child(status_pill(
                            theme,
                            tr(lang, "docker.badge_agent_sandbox"),
                            k.c.warning.fg,
                            k.c.warning.bg,
                            k.c.warning.border,
                        ));
                    }
                    vol_row = vol_row.child(
                        text(format_bytes_localized(lang, vol.size_bytes))
                            .font(theme.ty_mono_num)
                            .color(k.c.danger.fg),
                    );
                    vol_list = vol_list.child(vol_row);
                }
                if unused_vols.len() > 12 {
                    vol_list = vol_list.child(
                        text(tr_fmt(
                            lang,
                            "docker.unused_volumes_more",
                            &[("count", &(unused_vols.len() - 12).to_string())],
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                    );
                }
                tier3_inner = tier3_inner.child(vol_list);
            }

            let tier3_card = col()
                .key("docker-tier3-danger-card")
                .w_full()
                .min_w(0.0)
                .padding(12.0)
                .gap(8.0)
                .radius(k.radius.md)
                .fill(k.c.danger.bg)
                .border(1.5, k.c.danger.border)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(tr(lang, "docker.tier3_title"))
                                .font(theme.ty_section)
                                .color(k.c.danger.fg)
                                .grow(1.0),
                        )
                        .child(status_pill(
                            theme,
                            tr(lang, "docker.badge_danger"),
                            k.c.danger.fg,
                            k.c.danger.bg,
                            k.c.danger.border,
                        )),
                )
                .child(
                    text(tr(lang, "docker.tier3_desc"))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full(),
                )
                .child(tier3_inner);
            body = body.child(tier3_card);
        }
    }

    // Compact VM Disk summary card pointing to DevInfra
    body = body.child(render_docker_vm_summary_card(state, theme, dispatch));

    // Sticky action dock with strictly `Dry-Run | Execute CLI Prune` mode selector
    let volume_selected = state
        .docker_clean_items()
        .into_iter()
        .any(|i| state.is_item_selected(&i.id) && clean_item_is_volume_prune(i));
    let selected_count_label = tr_args(
        lang,
        "gui.cleaner.selected",
        &[&stats.section_selected_count.to_string()],
    );
    let sticky_dock = StickyActionDock::new("docker-action-dock")
        .danger(volume_selected)
        .leading(neutral_badge(theme, selected_count_label))
        .leading(
            RollingText::new(
                "docker-dock-bytes-rolling",
                format_bytes_localized(lang, stats.section_selected_bytes),
            )
            .font(theme.ty_kpi)
            .color(if volume_selected {
                k.c.danger.fg
            } else {
                k.c.text_accent
            })
            .duration(0.38)
            .reduced_motion(reduced_motion)
            .build(k),
        )
        .center(docker_deletion_mode_pills_compact_keyed(
            theme,
            lang,
            "docker-deletion-mode-bar",
            state.effective_docker_deletion_mode(),
            dispatch,
        ))
        .trailing(
            Button::new(tr(lang, "dev.dry_run"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .disabled(stats.section_selected_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestDryRunDevCaches);
                })
                .build(k)
                .key("docker-dry-run-btn"),
        )
        .trailing(
            Button::new(tr(lang, "dev.clean_selected"))
                .variant(if volume_selected {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Submit
                })
                .control_size(ControlSize::Regular)
                .disabled(stats.section_selected_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanDevCaches);
                })
                .build(k)
                .key("docker-clean-btn"),
        )
        .build(theme)
        .role("region");

    col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(top_toolbar)
        .child(body)
        .child(el().w_full().h(76.0).a11y_hidden())
        .child(sticky_dock)
}

fn render_docker_item_row<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    item: &CleanItem,
    idx: usize,
    is_tier3_danger: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let checked = state.is_item_selected(&item.id);
    let inspected = state.selected_dev_item_id.as_deref() == Some(item.id.as_str());
    let runtime = extract_docker_runtime_label(item);
    let cli_preview = match &item.method {
        CleanMethod::CliCommand { program, args } => {
            if args.is_empty() {
                format!("$ {program}")
            } else {
                format!("$ {program} {}", args.join(" "))
            }
        }
        _ => item.path.display().to_string(),
    };
    let accent = if is_tier3_danger {
        k.c.danger.fg
    } else {
        theme.ecosystem_color_by_key("docker")
    };

    let mut meta_row = row()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(neutral_badge(theme, runtime));
    if is_docker_system_prune_item(&item.id) {
        meta_row = meta_row.child(status_pill(
            theme,
            tr(lang, "docker.badge_preserves_volumes"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ));
    }
    if item.file_count > 1 && item.size_bytes == 0 {
        meta_row = meta_row.child(neutral_badge(theme, format!("{} items", item.file_count)));
    }
    if let Some(outcome) = state.dev_item_outcomes.get(&item.id)
        && let Some(badge) =
            render_clean_outcome_badge(theme, lang, outcome, format!("docker-outcome-{idx}"))
    {
        meta_row = meta_row.child(badge);
    }

    let sub_color = state
        .dev_item_outcomes
        .get(&item.id)
        .map(|o| outcome_subtitle_color(theme, o))
        .unwrap_or(k.c.text_muted);

    let inspect_id = item.id.clone();
    let check_id = item.id.clone();
    let cmd_copy = cli_preview.clone();
    let copy_lbl = tr(lang, "dev.inspector.copy_path").to_string();

    let mut content = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(3.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(&item.label)
                        .font(k.ty.ui_medium)
                        .color(if is_tier3_danger {
                            k.c.danger.fg
                        } else {
                            k.c.text_base
                        })
                        .wrap()
                        .grow(1.0),
                )
                .child(
                    text(format_bytes_localized(lang, item.size_bytes))
                        .font(theme.ty_mono_num)
                        .color(if is_tier3_danger {
                            k.c.danger.fg
                        } else {
                            k.c.text_accent
                        }),
                ),
        )
        .child(
            text(&cli_preview)
                .font(k.ty.mono)
                .color(sub_color)
                .wrap()
                .w_full(),
        )
        .child(meta_row);

    if let Some(outcome) = state.dev_item_outcomes.get(&item.id)
        && let Some(err) = &outcome.error
    {
        content = content.child(
            text(err)
                .font(k.ty.small)
                .color(k.c.danger.fg)
                .wrap()
                .w_full(),
        );
    }

    let inspect_body = el()
        .grow(1.0)
        .min_w(0.0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectDevItem(inspect_id.clone()));
        })
        .child(content);

    let mode_ok = state.effective_docker_deletion_mode() != DeletionMode::DryRun;
    let _ = mode_ok;

    InteractiveRow::new(
        format!("docker-row-{idx}"),
        format!(
            "{} ({})",
            item.label,
            format_bytes_localized(lang, item.size_bytes)
        ),
        inspect_body,
    )
    .selected(inspected || checked)
    .accent(accent)
    .padding(10.0, 9.0)
    .leading(
        Checkbox::new(checked)
            .label(&item.label)
            .hide_label()
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleCleanItem(check_id.clone()));
            })
            .build(k)
            .key(format!("docker-item-check-{idx}")),
    )
    .hover_action(
        IconButton::new(&glyphs::COPY)
            .variant(IconButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .label(copy_lbl)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::CopyPathToClipboard(std::path::PathBuf::from(cmd_copy.clone())),
                );
            })
            .build(k),
    )
    .build(theme)
    .border(
        1.0,
        if inspected {
            k.c.border_focus
        } else if is_tier3_danger && checked {
            k.c.danger.fg
        } else if checked {
            accent.alpha(0.6)
        } else {
            k.c.border_muted
        },
    )
}

fn render_docker_vm_summary_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let summary_body = if let Some(infra) = &state.dev_infra
        && !infra.vm_disks.disks.is_empty()
    {
        let vm = &infra.vm_disks;
        let summary_line = tr_fmt(
            lang,
            "docker.vm_card_summary",
            &[
                ("count", &vm.disks.len().to_string()),
                (
                    "physical",
                    &format_bytes_localized(lang, vm.total_physical_bytes),
                ),
                (
                    "apparent",
                    &format_bytes_localized(lang, vm.total_apparent_bytes),
                ),
            ],
        );
        let mut disk_labels = row().w_full().min_w(0.0).gap(6.0).flex_wrap();
        for disk in vm.disks.iter().take(6) {
            disk_labels = disk_labels.child(neutral_badge(theme, disk.label.clone()));
        }
        col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(
                text(summary_line)
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            )
            .child(disk_labels)
    } else {
        text(tr(lang, "docker.vm_card_empty"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
    };

    section_card(
        theme,
        "docker-vm-summary-card",
        tr(lang, "docker.vm_card_title"),
        None,
        Some(theme.ecosystem_color_by_key("docker")),
        None,
        vec![
            Button::new(tr(lang, "docker.vm_card_link"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenDevInfraFromDocker);
                })
                .build(k)
                .key("docker-open-dev-infra-btn"),
        ],
        summary_body,
    )
}
