//! Dev Caches view: split into Global Toolchains & AI Caches vs `$HOME` Project Artifacts
//! (Stale/Recent/Active + idle days), `idle_days` presets, `Include Recent` switch, Rust `cargo sweep`,
//! Docker/Podman mutual-exclusion guard, Deletion Mode, Export Report, and SplitPane Inspector.

use broomie_core::cleaners::{AgentStorageKind, CleanItem};
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Progress, SegmentedControl, SplitPane, Switch,
    glyphs,
};

use crate::components::inspector::{
    copyable_command_box, deletion_mode_bar, empty_state, hub_tabs_bar, kv_row, neutral_badge,
    risk_badge, section_card, status_pill,
};
use crate::state::cleaner::format_selection_summary;
use crate::state::{
    CargoSweepOption, DevCachesSubView, GuiAction, GuiListKind, GuiState, format_activity,
    format_bytes, format_cleaner_category,
};
use crate::theme::BroomieTheme;
use crate::views::cleaner::{
    outcome_subtitle_color, render_clean_outcome_badge, render_post_clean_banner,
};
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

const IDLE_DAY_PRESETS: [u64; 5] = [7, 14, 30, 60, 90];

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let lang = state.active_lang();

    let tab_specs: Vec<(&str, bool, GuiAction)> = DevCachesSubView::ALL
        .iter()
        .map(|&sv| {
            (
                tr(lang, sv.i18n_key()),
                state.dev_caches_subview == sv,
                GuiAction::SetDevCachesSubView(sv),
            )
        })
        .collect();

    let subview_bar = rune::el()
        .key("dev-caches-subview-bar")
        .w_full()
        .min_w(0.0)
        .child(hub_tabs_bar(
            theme,
            "dev-caches-subview-tabs",
            &tab_specs,
            None,
            dispatch,
        ));

    let body = match state.dev_caches_subview {
        DevCachesSubView::DevCaches => render_dev_caches_tab(state, theme, dispatch),
        DevCachesSubView::AiModels => render_ai_models_tab(state, theme, dispatch),
        DevCachesSubView::AgentStorage => render_agent_storage_tab(state, theme, dispatch),
        DevCachesSubView::GitHygiene => render_git_hygiene_tab(state, theme, dispatch),
        DevCachesSubView::DevInfra => render_dev_infra_tab(state, theme, dispatch),
    };

    col()
        .key("view-dev-caches")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(subview_bar)
        .child(body)
}

fn render_dev_caches_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let items = state.filtered_dev_cache_items();

    let sweep_labels: Vec<&str> = CargoSweepOption::ALL
        .iter()
        .map(|o| tr(lang, o.i18n_key()))
        .collect();
    let sweep_idx = CargoSweepOption::ALL
        .iter()
        .position(|&o| o == state.dev_sweep_days);

    let idle_labels: Vec<String> = IDLE_DAY_PRESETS.iter().map(|d| format!("{d}d")).collect();
    let idle_label_refs: Vec<&str> = idle_labels.iter().map(String::as_str).collect();
    let idle_idx = IDLE_DAY_PRESETS
        .iter()
        .position(|&d| d == state.dev_idle_days);
    let all_dev_selected = state.are_all_filtered_dev_cache_items_selected();
    let dev_stats = state.dev_cache_selection_stats();
    let dev_summary_text = format_selection_summary(lang, state.scan_summary.is_some(), dev_stats);

    let toolbar = col()
        .key("dev-caches-summary")
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(tr(lang, "dev.idle_days"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    SegmentedControl::new(&idle_label_refs, idle_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&days) = IDLE_DAY_PRESETS.get(idx) {
                                dispatch(s, tx, GuiAction::SetDevIdleDays(days));
                            }
                        })
                        .build(k)
                        .key("dev-idle-days-control"),
                )
                .child(
                    Switch::new(state.dev_include_recent)
                        .label(tr(lang, "dev.include_recent"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleDevIncludeRecent);
                        })
                        .build(k)
                        .key("dev-include-recent-switch"),
                )
                .child(
                    text(tr(lang, "dev.cargo_sweep"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    SegmentedControl::new(&sweep_labels, sweep_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&opt) = CargoSweepOption::ALL.get(idx) {
                                dispatch(s, tx, GuiAction::SetDevSweepOption(opt));
                            }
                        })
                        .build(k),
                )
                .child(status_pill(
                    theme,
                    tr(lang, "dev.container_mutex_note"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                )),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(deletion_mode_bar(
                    theme,
                    lang,
                    state.deletion_mode,
                    dispatch,
                ))
                .child(
                    Button::new(tr(
                        lang,
                        if all_dev_selected {
                            "gui.cleaner.deselect_all"
                        } else {
                            "gui.cleaner.select_all"
                        },
                    ))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(items.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleSelectAllDevCacheItems);
                    })
                    .build(k)
                    .key("dev-select-all-btn"),
                )
                .child(
                    Button::new(tr(lang, "dev.select_safe_stale"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectSafeStaleDevItems);
                        })
                        .build(k)
                        .key("dev-select-safe-btn"),
                )
                .child(
                    Button::new(tr(lang, "gui.cleaner.clear_sel"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .disabled(dev_stats.section_selected_count == 0)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ClearDevCacheSelection);
                        })
                        .build(k)
                        .key("dev-clear-sel-btn"),
                )
                .child(neutral_badge(theme, dev_summary_text).key("dev-selection-summary"))
                .child(
                    Button::new(tr(lang, "dev.scan"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanDevCaches);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "report.export"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(state.clean_summary.is_none())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickExportReportPath);
                        })
                        .build(k)
                        .key("dev-export-report-btn"),
                )
                .child(
                    Button::new(tr(lang, "dev.clean_selected"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanDevCaches);
                        })
                        .build(k)
                        .key("dev-clean-btn"),
                ),
        );

    let mut list_col = col().w_full().min_h(0.0).gap(10.0);
    if let Some(banner) = render_post_clean_banner(state, theme, dispatch) {
        list_col = list_col.child(banner);
    }
    if items.is_empty() {
        list_col = list_col.child(empty_state(
            theme,
            "dev-empty",
            tr(lang, "nav.section.dev_caches"),
            "Run Scan Dev Caches to discover global toolchains, AI caches, and stale project artifacts.",
        ));
    } else {
        let max_bytes = items.iter().map(|i| i.size_bytes).max().unwrap_or(1).max(1);
        let (start, end, page_bar) = pagination_bar(
            theme,
            "dev",
            GuiListKind::DevCaches,
            items.len(),
            state,
            dispatch,
        );
        if let Some(bar) = page_bar {
            list_col = list_col.child(bar);
        }
        let global_items: Vec<(usize, &CleanItem)> = items[start..end]
            .iter()
            .enumerate()
            .filter(|(_, i)| i.activity.is_none())
            .map(|(offset, i)| (start + offset, *i))
            .collect();
        let project_items: Vec<(usize, &CleanItem)> = items[start..end]
            .iter()
            .enumerate()
            .filter(|(_, i)| i.activity.is_some())
            .map(|(offset, i)| (start + offset, *i))
            .collect();

        if !global_items.is_empty() {
            list_col = list_col.child(render_dev_group(
                state,
                theme,
                tr(lang, "dev.global"),
                &global_items,
                max_bytes,
                dispatch,
            ));
        }
        if !project_items.is_empty() {
            list_col = list_col.child(render_dev_group(
                state,
                theme,
                tr(lang, "dev.projects"),
                &project_items,
                max_bytes,
                dispatch,
            ));
        }
    }

    let inspected = items
        .iter()
        .copied()
        .find(|i| state.is_item_selected(&i.id))
        .or_else(|| items.first().copied());

    let inspector = if let Some(item) = inspected {
        let mut dcol = col()
            .gap(8.0)
            .child(kv_row(theme, "Path", item.path.display().to_string(), true))
            .child(kv_row(theme, "Size", format_bytes(item.size_bytes), true))
            .child(kv_row(theme, "Files", item.file_count.to_string(), true))
            .child(kv_row(theme, "Cleaner ID", &item.cleaner_id, true))
            .child(kv_row(
                theme,
                "Category",
                format_cleaner_category(item.category),
                false,
            ))
            .child(kv_row(
                theme,
                "Activity",
                format_activity(item.activity.as_ref()),
                false,
            ));

        if !item.active_pids.is_empty() {
            let pids = item
                .active_pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            dcol = dcol.child(status_pill(
                theme,
                format!("Locked by active PID(s): {pids}"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        }

        if let Some(plan) = &item.requires_elevation {
            dcol = dcol
                .child(kv_row(theme, "Elevation Reason", &plan.description, false))
                .child(copyable_command_box(
                    theme,
                    "dev-inspector-elevate-cmd",
                    &plan.command,
                    "Elevated command copied",
                    dispatch,
                ));
        }

        if let Some(notes) = &item.notes {
            dcol = dcol.child(kv_row(theme, "Notes", notes, false));
        }

        section_card(
            theme,
            "dev-inspector",
            &item.label,
            Some(item.cleaner_id.clone()),
            Some(theme.risk_color(item.risk)),
            None,
            vec![risk_badge(theme, item.risk)],
            dcol,
        )
    } else {
        empty_state(
            theme,
            "dev-inspector-empty",
            tr(lang, "dev.inspector_title"),
            "Select or scan dev caches to inspect artifact details.",
        )
    };

    let split = SplitPane::horizontal(state.widgets.split_dev_ratio, list_col, inspector)
        .key("dev-split")
        .min_sizes(320.0, 260.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_dev_ratio = r;
        })
        .build(k);

    col()
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar)
        .child(split)
}

fn render_ai_models_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let orphan_items = state.ai_model_orphan_clean_items();

    let mut toolbar = row()
        .key("ai-models-toolbar")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
            dispatch,
        ))
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanAiModels);
                })
                .build(k)
                .key("ai-models-scan-btn"),
        )
        .child(
            Button::new(tr(lang, "ai_models.orphans"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(orphan_items.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanAiOrphans);
                })
                .build(k)
                .key("ai-models-clean-orphans-btn"),
        );

    if let Some(inv) = &state.ai_models {
        toolbar = toolbar
            .child(neutral_badge(
                theme,
                format!(
                    "{} models • {}",
                    inv.models.len(),
                    format_bytes(inv.total_bytes)
                ),
            ))
            .child(neutral_badge(
                theme,
                format!(
                    "{} orphans ({})",
                    inv.orphan_blobs.len(),
                    format_bytes(inv.orphan_bytes)
                ),
            ))
            .child(neutral_badge(
                theme,
                format!(
                    "{} dup clusters ({})",
                    inv.duplicate_clusters.len(),
                    format_bytes(inv.duplicate_reclaimable_bytes)
                ),
            ));
    }

    let mut out = col()
        .key("view-ai-models")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar);

    let Some(inv) = &state.ai_models else {
        return out.child(empty_state(
            theme,
            "ai-models-empty",
            tr(lang, "ai_models.title"),
            tr(lang, "ai_models.empty"),
        ));
    };

    if inv.models.is_empty() && inv.orphan_blobs.is_empty() && inv.duplicate_clusters.is_empty() {
        return out.child(empty_state(
            theme,
            "ai-models-empty",
            tr(lang, "ai_models.title"),
            tr(lang, "ai_models.empty"),
        ));
    }

    let mut models_col = col().w_full().gap(6.0);
    for (idx, m) in inv.models.iter().enumerate() {
        let mut r = row()
            .key(format!("ai-model-row-{idx}"))
            .w_full()
            .padding(8.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(neutral_badge(theme, m.runtime.display_name()))
            .child(
                text(&m.model_name)
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base),
            );
        if let Some(quant) = &m.quant {
            r = r.child(status_pill(
                theme,
                quant,
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }
        r = r
            .child(spacer())
            .child(
                text(m.path.display().to_string())
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate(),
            )
            .child(
                text(format_bytes(m.size_bytes))
                    .font(k.ty.mono)
                    .color(k.c.text_accent),
            );
        models_col = models_col.child(r);
    }
    out = out.child(section_card(
        theme,
        "ai-models-card",
        tr(lang, "ai_models.title"),
        Some(format!("{} model(s)", inv.models.len())),
        None,
        None,
        vec![],
        models_col,
    ));

    if !inv.orphan_blobs.is_empty() {
        let mut orphan_col = col().w_full().gap(6.0);
        for (idx, o) in inv.orphan_blobs.iter().enumerate() {
            orphan_col = orphan_col.child(
                row()
                    .key(format!("ai-orphan-row-{idx}"))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(neutral_badge(theme, o.runtime.display_name()))
                    .child(
                        text(&o.model_name)
                            .font(k.ty.ui_medium)
                            .color(k.c.text_base),
                    )
                    .child(spacer())
                    .child(
                        text(o.path.display().to_string())
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .truncate(),
                    )
                    .child(
                        text(format_bytes(o.size_bytes))
                            .font(k.ty.mono)
                            .color(k.c.warning.fg),
                    ),
            );
        }
        out = out.child(section_card(
            theme,
            "ai-orphans-card",
            tr(lang, "ai_models.orphans"),
            Some(format!(
                "{} • {}",
                inv.orphan_blobs.len(),
                format_bytes(inv.orphan_bytes)
            )),
            Some(k.c.warning.fg),
            None,
            vec![],
            orphan_col,
        ));
    }

    if !inv.duplicate_clusters.is_empty() {
        let mut dup_col = col().w_full().gap(8.0);
        for (idx, cluster) in inv.duplicate_clusters.iter().enumerate() {
            let keep = cluster
                .entries
                .first()
                .map(|e| e.path.clone())
                .unwrap_or_default();
            let targets: Vec<_> = cluster
                .entries
                .iter()
                .skip(1)
                .map(|e| e.path.clone())
                .collect();
            let sha_prefix: String = cluster.sha256_or_key.chars().take(12).collect();
            let runtimes: String = cluster
                .entries
                .iter()
                .map(|e| e.runtime.display_name())
                .collect::<Vec<_>>()
                .join(" ↔ ");

            let mut cluster_box = col()
                .key(format!("ai-dup-cluster-{idx}"))
                .w_full()
                .padding(8.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.info.border)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(neutral_badge(theme, runtimes))
                        .child(
                            text(format!(
                                "sha256:{sha_prefix}... • {} reclaimable",
                                format_bytes(cluster.reclaimable_bytes)
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_base),
                        )
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "ai_models.dedupe_reflink"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .disabled(targets.is_empty())
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::DedupeAiClusterReflink {
                                            keep: keep.clone(),
                                            targets: targets.clone(),
                                        },
                                    );
                                })
                                .build(k)
                                .key(format!("ai-dup-reflink-btn-{idx}")),
                        ),
                );
            for member in &cluster.entries {
                cluster_box = cluster_box.child(
                    text(format!(
                        "[{}] {}",
                        member.runtime.display_name(),
                        member.path.display()
                    ))
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate(),
                );
            }
            dup_col = dup_col.child(cluster_box);
        }
        out = out.child(section_card(
            theme,
            "ai-duplicates-card",
            tr(lang, "ai_models.duplicates"),
            Some(format!(
                "{} cluster(s) • {} reclaimable",
                inv.duplicate_clusters.len(),
                format_bytes(inv.duplicate_reclaimable_bytes)
            )),
            Some(k.c.info.fg),
            None,
            vec![],
            dup_col,
        ));
    }

    out
}

fn format_agent_storage_kind(kind: AgentStorageKind) -> &'static str {
    match kind {
        AgentStorageKind::CursorStateDb => "state.vscdb",
        AgentStorageKind::ClaudeTranscripts => "Claude Transcripts",
        AgentStorageKind::ClaudeFileHistory => "Claude File History",
        AgentStorageKind::ClineCheckpoints => "Cline Checkpoints",
        AgentStorageKind::RooCheckpoints => "Roo Checkpoints",
        AgentStorageKind::CodexLogs => "Codex Logs",
        AgentStorageKind::AiderCache => "Aider Cache",
        AgentStorageKind::Other => "Other",
    }
}

fn render_agent_storage_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let clean_items = state.selected_agent_storage_clean_items();
    let (ag_sel_count, ag_total_count, ag_sel_bytes, ag_total_bytes) =
        state.agent_storage_selection_stats();
    let all_agent_selected = state.are_all_agent_storage_selected();

    let mut toolbar = row()
        .key("agent-storage-toolbar")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
            dispatch,
        ))
        .child(
            Button::new(tr(
                lang,
                if all_agent_selected {
                    "gui.cleaner.deselect_all"
                } else {
                    "gui.cleaner.select_all"
                },
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(ag_total_count == 0)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSelectAllAgentStorage);
            })
            .build(k)
            .key("agent-storage-select-all-btn"),
        )
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanAgentStorage);
                })
                .build(k)
                .key("agent-storage-scan-btn"),
        )
        .child(
            Button::new(tr(lang, "agent_storage.clean_stale"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(clean_items.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanAgentStorage);
                })
                .build(k)
                .key("agent-storage-clean-btn"),
        );

    if state.agent_storage.is_some() {
        toolbar = toolbar.child(
            neutral_badge(
                theme,
                format!(
                    "{ag_sel_count} / {ag_total_count} selected • {} / {}",
                    format_bytes(ag_sel_bytes),
                    format_bytes(ag_total_bytes)
                ),
            )
            .key("agent-storage-selection-summary"),
        );
    }

    let mut out = col()
        .key("view-agent-storage")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar);

    let Some(report) = &state.agent_storage else {
        return out.child(empty_state(
            theme,
            "agent-storage-empty",
            tr(lang, "agent_storage.title"),
            tr(lang, "agent_storage.empty"),
        ));
    };

    if report.entries.is_empty() {
        return out.child(empty_state(
            theme,
            "agent-storage-empty",
            tr(lang, "agent_storage.title"),
            tr(lang, "agent_storage.empty"),
        ));
    }

    for (idx, adv) in report.advisories.iter().enumerate() {
        out = out.child(
            row()
                .key(format!("agent-storage-advisory-{idx}"))
                .w_full()
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(text(adv).font(k.ty.small_medium).color(k.c.info.fg).wrap()),
        );
    }

    let mut entries_col = col().w_full().gap(6.0);
    for (idx, entry) in report.entries.iter().enumerate() {
        let id = entry.id.clone();
        let selected = state.selected_agent_storage_ids.contains(&id);
        let mut r = row()
            .key(format!("agent-storage-row-{idx}"))
            .w_full()
            .padding(8.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(
                Checkbox::new(selected)
                    .label(format!(
                        "{} ({})",
                        entry.agent_name,
                        format_agent_storage_kind(entry.kind)
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleAgentStorageEntry(id.clone()));
                    })
                    .build(k),
            );
        if entry.can_vacuum {
            r = r.child(status_pill(
                theme,
                tr(lang, "agent_storage.vacuum_db"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }
        r = r
            .child(neutral_badge(
                theme,
                format!("{} items • {}d", entry.item_count, entry.age_days),
            ))
            .child(
                text(&entry.safe_action_hint)
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            )
            .child(spacer())
            .child(
                text(entry.path.display().to_string())
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate(),
            )
            .child(
                text(format_bytes(entry.size_bytes))
                    .font(k.ty.mono)
                    .color(k.c.text_accent),
            );
        entries_col = entries_col.child(r);
    }

    out.child(section_card(
        theme,
        "agent-storage-card",
        tr(lang, "agent_storage.title"),
        Some(format!(
            "{} store(s) • {}",
            report.entries.len(),
            format_bytes(report.total_bytes)
        )),
        None,
        None,
        vec![],
        entries_col,
    ))
}

fn render_git_hygiene_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let orphan_items = state.orphaned_worktree_clean_items();

    let mut toolbar = row()
        .key("git-hygiene-toolbar")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
            dispatch,
        ))
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanGitHygiene);
                })
                .build(k)
                .key("git-hygiene-scan-btn"),
        )
        .child(
            Button::new(tr(lang, "git_hygiene.orphaned_worktrees"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(orphan_items.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanOrphanedWorktrees);
                })
                .build(k)
                .key("git-hygiene-clean-wt-btn"),
        );

    if let Some(report) = &state.git_hygiene {
        toolbar = toolbar
            .child(neutral_badge(
                theme,
                format!(
                    "{} repos ({})",
                    report.repos.len(),
                    format_bytes(report.total_bloated_git_bytes)
                ),
            ))
            .child(neutral_badge(
                theme,
                format!(
                    "{} worktrees ({})",
                    report.worktrees.len(),
                    format_bytes(report.total_orphaned_worktree_bytes)
                ),
            ));
    }

    let mut out = col()
        .key("view-git-hygiene")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar);

    let Some(report) = &state.git_hygiene else {
        return out.child(empty_state(
            theme,
            "git-hygiene-empty",
            tr(lang, "git_hygiene.title"),
            tr(lang, "git_hygiene.empty"),
        ));
    };

    if report.repos.is_empty() && report.worktrees.is_empty() {
        return out.child(empty_state(
            theme,
            "git-hygiene-empty",
            tr(lang, "git_hygiene.title"),
            tr(lang, "git_hygiene.empty"),
        ));
    }

    if !report.worktrees.is_empty() {
        let mut wt_col = col().w_full().gap(6.0);
        for (idx, wt) in report.worktrees.iter().enumerate() {
            let mut r = row()
                .key(format!("git-worktree-row-{idx}"))
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    text(&wt.worktree_name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                );
            if let Some(branch) = &wt.branch {
                r = r.child(neutral_badge(theme, branch));
            }
            if wt.is_orphaned {
                r = r.child(status_pill(
                    theme,
                    "Orphaned",
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ));
            }
            if wt.is_stale_agent_worktree {
                r = r.child(
                    status_pill(
                        theme,
                        "Stale Agent Worktree",
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    )
                    .key(format!("git-worktree-stale-agent-{idx}")),
                );
            }
            r = r
                .child(spacer())
                .child(
                    text(wt.worktree_path.display().to_string())
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    text(format_bytes(wt.size_bytes))
                        .font(k.ty.mono)
                        .color(k.c.text_accent),
                );
            wt_col = wt_col.child(r);
        }
        out = out.child(section_card(
            theme,
            "git-worktrees-card",
            tr(lang, "git_hygiene.orphaned_worktrees"),
            Some(format!(
                "{} worktree(s) • {}",
                report.worktrees.len(),
                format_bytes(report.total_orphaned_worktree_bytes)
            )),
            Some(k.c.warning.fg),
            None,
            vec![],
            wt_col,
        ));
    }

    if !report.repos.is_empty() {
        let mut repo_col = col().w_full().gap(6.0);
        for (idx, repo) in report.repos.iter().enumerate() {
            let mut top = row().w_full().gap(6.0).center_y().flex_wrap().child(
                text(repo.repo_root.display().to_string())
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base),
            );
            if let Some(branch) = &repo.branch {
                top = top.child(neutral_badge(theme, branch));
            }
            if repo.is_dirty {
                top = top.child(status_pill(
                    theme,
                    tr(lang, "git_hygiene.dirty_guard"),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                ));
            }
            top = top.child(spacer()).child(
                text(format!(
                    ".git {} • objects {} • loose {}",
                    format_bytes(repo.git_dir_bytes),
                    format_bytes(repo.objects_bytes),
                    repo.loose_objects_estimate
                ))
                .font(k.ty.mono)
                .color(k.c.text_accent),
            );

            let mut card = col()
                .key(format!("git-repo-row-{idx}"))
                .w_full()
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(top);
            for rec in &repo.recommendations {
                card = card.child(text(rec).font(k.ty.small).color(k.c.text_muted).wrap());
            }
            repo_col = repo_col.child(card);
        }
        out = out.child(section_card(
            theme,
            "git-repos-card",
            tr(lang, "git_hygiene.repo_bloat"),
            Some(format!(
                "{} repo(s) • {}",
                report.repos.len(),
                format_bytes(report.total_bloated_git_bytes)
            )),
            None,
            None,
            vec![],
            repo_col,
        ));
    }

    out
}

fn render_dev_infra_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let toolbar = row()
        .key("dev-infra-toolbar")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanDevInfra);
                })
                .build(k)
                .key("dev-infra-scan-btn"),
        );

    let mut out = col()
        .key("view-dev-infra")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar);

    let Some(infra) = &state.dev_infra else {
        return out.child(empty_state(
            theme,
            "dev-infra-empty",
            tr(lang, "dev_infra.mobile_sdk"),
            "Run Refresh to inspect Mobile SDKs, toolchains, containers, and VM virtual disks.",
        ));
    };

    // 1. Mobile SDKs & Simulators (Xcode / Android)
    let mut mobile_col = col()
        .w_full()
        .gap(6.0)
        .child(kv_row(
            theme,
            "Xcode Total",
            format!(
                "{} ({} unavailable sims, {} runtime DMGs)",
                format_bytes(infra.xcode.total_bytes),
                infra.xcode.unavailable_simulator_count,
                infra.xcode.runtime_dmg_count
            ),
            true,
        ))
        .child(kv_row(
            theme,
            "Android / Gradle",
            format!(
                "{} (Android NDK: {}, AVD: {}, Gradle dists: {})",
                format_bytes(infra.android_gradle.total_bytes),
                infra.android_gradle.ndk_versions.len(),
                infra.android_gradle.avd_names.len(),
                infra.android_gradle.gradle_dist_count
            ),
            true,
        ));
    for (idx, entry) in infra.xcode.entries.iter().enumerate() {
        mobile_col = mobile_col.child(
            row()
                .key(format!("dev-infra-xcode-{idx}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(neutral_badge(theme, "Xcode"))
                .child(text(&entry.name).font(k.ty.ui_medium).color(k.c.text_base))
                .child(spacer())
                .child(
                    text(format_bytes(entry.size_bytes))
                        .font(k.ty.mono)
                        .color(k.c.text_accent),
                ),
        );
    }
    for (idx, entry) in infra.android_gradle.entries.iter().enumerate() {
        mobile_col = mobile_col.child(
            row()
                .key(format!("dev-infra-android-{idx}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(neutral_badge(theme, "Android/Gradle"))
                .child(text(&entry.name).font(k.ty.ui_medium).color(k.c.text_base))
                .child(spacer())
                .child(
                    text(format_bytes(entry.size_bytes))
                        .font(k.ty.mono)
                        .color(k.c.text_accent),
                ),
        );
    }
    out = out.child(section_card(
        theme,
        "dev-infra-mobile-card",
        tr(lang, "dev_infra.mobile_sdk"),
        None,
        None,
        None,
        vec![],
        mobile_col,
    ));

    // 2. Hardlink-Aware Toolchains
    let mut tc_col = col().w_full().gap(6.0).child(kv_row(
        theme,
        "Toolchains CAS",
        format!(
            "Dedup {} / Apparent {} (Saved {})",
            format_bytes(infra.toolchains.total_dedup_bytes),
            format_bytes(infra.toolchains.total_apparent_bytes),
            format_bytes(infra.toolchains.total_hardlink_saved_bytes)
        ),
        true,
    ));
    for (idx, tc) in infra.toolchains.entries.iter().enumerate() {
        tc_col = tc_col.child(
            row()
                .key(format!("dev-infra-toolchain-{idx}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(text(&tc.name).font(k.ty.ui_medium).color(k.c.text_base))
                .child(spacer())
                .child(
                    text(format!(
                        "{} dedup ({} saved)",
                        format_bytes(tc.dedup_bytes),
                        format_bytes(tc.hardlink_saved_bytes)
                    ))
                    .font(k.ty.mono)
                    .color(k.c.text_accent),
                ),
        );
    }
    out = out.child(section_card(
        theme,
        "dev-infra-toolchains-card",
        "Toolchains & Hardlink CAS",
        None,
        None,
        None,
        vec![],
        tc_col,
    ));

    // 3. Containers
    let mut c_col = col().w_full().gap(6.0).child(kv_row(
        theme,
        "Reclaimable",
        format!(
            "{} (Images {}, Containers {}, Volumes {}, BuildKit {})",
            format_bytes(infra.containers.total_reclaimable_bytes),
            format_bytes(infra.containers.images_reclaimable_bytes),
            format_bytes(infra.containers.containers_reclaimable_bytes),
            format_bytes(infra.containers.volumes_reclaimable_bytes),
            format_bytes(infra.containers.buildx_reclaimable_bytes),
        ),
        true,
    ));
    if !infra.containers.inactive_buildx_builders.is_empty() {
        c_col = c_col.child(kv_row(
            theme,
            "Inactive Buildx",
            infra.containers.inactive_buildx_builders.join(", "),
            true,
        ));
    }
    for (idx, note) in infra.containers.notes.iter().enumerate() {
        c_col = c_col.child(
            text(note)
                .key(format!("dev-infra-container-note-{idx}"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }
    out = out.child(section_card(
        theme,
        "dev-infra-containers-card",
        tr(lang, "dev_infra.containers"),
        None,
        None,
        None,
        vec![],
        c_col,
    ));

    // 4. VM Disk Images & Guided Compaction
    let mut vm_col = col().w_full().gap(8.0).child(kv_row(
        theme,
        "VM Disks Total",
        format!(
            "Physical {} / Apparent {}",
            format_bytes(infra.vm_disks.total_physical_bytes),
            format_bytes(infra.vm_disks.total_apparent_bytes)
        ),
        true,
    ));
    for (idx, disk) in infra.vm_disks.disks.iter().enumerate() {
        let mut dbox = col()
            .key(format!("dev-infra-vm-{idx}"))
            .w_full()
            .padding(8.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(text(&disk.label).font(k.ty.ui_medium).color(k.c.text_base))
                    .child(neutral_badge(theme, &disk.compaction_plan.tool))
                    .child(spacer())
                    .child(
                        text(format!(
                            "Phys {} / App {} (~{} reclaimable)",
                            format_bytes(disk.physical_bytes),
                            format_bytes(disk.apparent_bytes),
                            format_bytes(disk.reclaimable_estimate_bytes)
                        ))
                        .font(k.ty.mono)
                        .color(k.c.text_accent),
                    ),
            )
            .child(
                text(format!(
                    "{}: {}",
                    tr(lang, "dev_infra.compact_guide"),
                    disk.compaction_plan.note
                ))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
            );
        for (c_idx, cmd) in disk.compaction_plan.commands.iter().enumerate() {
            dbox = dbox.child(copyable_command_box(
                theme,
                &format!("vm-compact-cmd-{idx}-{c_idx}"),
                cmd,
                "Compaction command copied",
                dispatch,
            ));
        }
        vm_col = vm_col.child(dbox);
    }

    out.child(section_card(
        theme,
        "dev-infra-vm-card",
        tr(lang, "dev_infra.vm_disks"),
        Some(tr(lang, "dev_infra.compact_guide").to_string()),
        None,
        None,
        vec![],
        vm_col,
    ))
}

fn render_dev_group<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    title: &str,
    group_items: &[(usize, &CleanItem)],
    max_bytes: u64,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let total_bytes: u64 = group_items
        .iter()
        .fold(0u64, |acc, (_, i)| acc.saturating_add(i.size_bytes));
    let mut rows_col = col().w_full().gap(6.0);

    for &(idx, item) in group_items {
        let id = item.id.clone();
        let id_elev = item.id.clone();
        let checked = state.is_item_selected(&id);
        let ratio = (item.size_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
        let activity_str = format_activity(item.activity.as_ref());

        let item_outcome = state.cleaner_item_outcome(&item.id);
        let mut title_row = row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                text(&item.label)
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .truncate(),
            )
            .child(
                text(format_bytes(item.size_bytes))
                    .font(k.ty.mono)
                    .color(k.c.text_accent),
            );
        if let Some(outcome) = item_outcome
            && let Some(badge) = render_clean_outcome_badge(
                theme,
                state.active_lang(),
                outcome,
                format!("dev-item-outcome-{idx}"),
            )
        {
            title_row = title_row.child(badge);
        }
        let (subtitle, subtitle_color) = if let Some(outcome) = item_outcome
            && let Some(reason) = outcome.error.as_deref()
        {
            (
                format!("{reason} • {}", item.path.display()),
                outcome_subtitle_color(theme, outcome),
            )
        } else {
            (
                format!(
                    "{} • {}",
                    format_cleaner_category(item.category),
                    item.path.display()
                ),
                k.c.text_muted,
            )
        };

        let clickable_body = row()
            .key(format!("dev-item-{idx}"))
            .role("checkbox")
            .label(format!(
                "{} ({}) [{activity_str}]",
                item.label,
                format_bytes(item.size_bytes),
            ))
            .grow(1.0)
            .gap(8.0)
            .center_y()
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleCleanItem(id.clone()));
            })
            .child(
                col()
                    .grow(1.0)
                    .gap(3.0)
                    .child(title_row)
                    .child(
                        text(subtitle)
                            .font(k.ty.small)
                            .color(subtitle_color)
                            .truncate(),
                    )
                    .child(Progress::new(Some(ratio)).build(k)),
            )
            .child(status_pill(
                theme,
                activity_str,
                k.c.text_muted,
                k.c.layer_02,
                k.c.border_base,
            ))
            .child(risk_badge(theme, item.risk));

        let mut outer = row()
            .w_full()
            .padding(10.0)
            .gap(8.0)
            .center_y()
            .radius(k.radius.sm)
            .fill(if checked { k.c.layer_02 } else { k.c.layer_01 })
            .border(
                1.0,
                if checked {
                    k.c.border_focus
                } else {
                    k.c.border_muted
                },
            )
            .child(clickable_body);

        if item.requires_elevation.is_some() {
            outer = outer.child(
                Button::new(tr(state.config.lang, "gui.cleaner.elevate_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::LOCK)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestElevateItem(id_elev.clone()));
                    })
                    .build(k),
            );
        }

        rows_col = rows_col.child(outer);
    }

    section_card(
        theme,
        &format!("dev-group-{}", title.to_ascii_lowercase().replace(' ', "-")),
        title,
        Some(format!(
            "{} item(s) • {}",
            group_items.len(),
            format_bytes(total_bytes)
        )),
        None,
        None,
        vec![],
        rows_col,
    )
}
