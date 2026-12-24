//! Developer Cleanup 2.0 view:
//! - Unified Global Right Inspector via `GuiAction::InspectDevItem(id)` (no internal `SplitPane`)
//! - Strict separation between checkbox Select (`GuiAction::ToggleCleanItem`) vs row click Inspect
//! - Compact Hero Bento Banner (`bento_card_hero`) with clickable Ecosystem Stacked Proportion Bar
//!   colored via `theme.ecosystem_color_by_key` + `Popover` Sweep Settings (`Idle Days`,
//!   `Include Recent Projects`, `Cargo Sweep`) wired to `state.dev_settings_popover_open`
//! - Dev project rows with Staleness Temperature Pills (`Active` / `Warm` / `Stale` / `Dormant`)
//! - AI Models duplicate reflink savings spotlight, Git Worktrees primary/dirty guards, and
//!   VM Disk Physical vs Apparent dual comparison bars
//! - Floating frosted-glass `StickyActionDock`, `skeleton_table_rows` while scanning, and
//!   `render_post_clean_impact_card` after live cleans.

use broomie_core::cleaners::{
    AgentStorageKind, CleanItem, CleanMethod, GitRepoOptimizePreset, NixGcRootPinKind,
    ProjectActivityStatus,
};
use broomie_core::{DeletionMode, Language};
use broomie_i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{Color, Cx, El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant, MenuEntry,
    MenuItem, Placement, Popover, RollingText, ScrollBar, SegmentedControl, Switch, glyphs,
};

use crate::components::celebration::{
    PostCleanImpact, render_post_clean_impact_card, should_show_post_clean_impact,
};
use crate::components::filter_bar::{
    ActiveFilterChip, FilterMenuOption, FilterSegmentOption, FilterToolbar, SortMenuOption,
    active_filter_chips_bar, filter_count_label, filter_dropdown_menu, filter_segment_track,
    is_filter_menu_open, list_selection_header, sort_menu_control, tools_overflow_menu,
};
use crate::components::inspector::{
    HubTabItem, InteractiveRow, MetricTileSize, StickyActionDock, active_pids_badge,
    apply_card_surface, bento_card_hero, callout_banner, copyable_command_box_localized,
    dev_deletion_mode_pills_compact_keyed, empty_trash_header_pill, hub_tabs_bar_with_badges,
    kv_row, metric_tile_v2, neutral_badge, render_trash_pending_callout, risk_badge, section_card,
    status_pill,
};
use crate::components::skeleton::skeleton_table_rows;
use crate::state::cleaner::format_selection_summary;
use crate::state::{
    AgentStorageAgeFilter, AgentStorageSortBy, AiModelSortBy, CargoSweepOption, DevCacheGroup,
    DevCachesSubView, DevEcosystem, DevEcosystemStat, DevGroupBy, DevSortBy, GitHygieneSortBy,
    GuiAction, GuiListKind, GuiState, TaskSlot, classify_dev_ecosystem, dev_ecosystem_i18n_key,
    dev_ecosystem_slug, format_activity_localized, format_bytes_localized,
    format_deletion_mode_localized,
};
use crate::theme::BroomieTheme;
use crate::views::cleaner::{
    empty_state_card, localized_cleaner_category, outcome_subtitle_color,
    render_clean_outcome_badge,
};
use crate::views::{pagination_bar, pagination_bar_with_page_size};
use crate::widgets::GuiHost;

const IDLE_DAY_PRESETS: [u64; 5] = [7, 14, 30, 60, 90];

fn localized_deletion_mode(lang: Language, mode: DeletionMode) -> &'static str {
    format_deletion_mode_localized(lang, mode)
}

fn localized_activity(lang: Language, activity: Option<&ProjectActivityStatus>) -> &'static str {
    format_activity_localized(lang, activity)
}

fn ecosystem_palette_key(eco: DevEcosystem) -> &'static str {
    match eco {
        DevEcosystem::Rust => "rust",
        DevEcosystem::Go => "go",
        DevEcosystem::NodeJs => "nodejs",
        DevEcosystem::Python => "python",
        DevEcosystem::Ruby => "ruby",
        DevEcosystem::SwiftXcode => "xcode",
        DevEcosystem::JavaJvm => "java",
        DevEcosystem::BrewToolchains => "brew",
        DevEcosystem::DockerVm => "docker",
        DevEcosystem::AiAgents => "ai",
        DevEcosystem::CppZig => "cpp",
        DevEcosystem::All | DevEcosystem::OtherLangs | DevEcosystem::Other => "other",
    }
}

fn ecosystem_accent_color(theme: &BroomieTheme, eco: DevEcosystem) -> Color {
    match eco {
        DevEcosystem::All => theme.kit.c.bg_accent,
        _ => theme.ecosystem_color_by_key(ecosystem_palette_key(eco)),
    }
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();

    let dev_count = state.dev_cache_items().len();
    let docker_count = state.docker_clean_items().len();
    let ai_count = state
        .ai_models
        .as_ref()
        .map_or(0, |inv| inv.models.len() + inv.orphan_blobs.len());
    let agent_storage_count = state
        .agent_storage
        .as_ref()
        .map_or(0, |rep| rep.entries.len());
    let git_count = state
        .git_hygiene
        .as_ref()
        .map_or(0, |rep| rep.worktrees.len() + rep.repos.len());
    let infra_count = state.dev_infra.as_ref().map_or(0, |inf| {
        inf.xcode.entries.len()
            + inf.android_gradle.entries.len()
            + inf.toolchains.entries.len()
            + inf.vm_disks.disks.len()
    });

    let tab_specs: Vec<HubTabItem<'_>> = DevCachesSubView::ALL
        .iter()
        .copied()
        .filter(|sv| sv.visible_in(state.ui_mode))
        .map(|sv| {
            let count = match sv {
                DevCachesSubView::DevCaches => dev_count,
                DevCachesSubView::Docker => docker_count,
                DevCachesSubView::AiModels => ai_count,
                DevCachesSubView::AgentStorage => agent_storage_count,
                DevCachesSubView::GitHygiene => git_count,
                DevCachesSubView::DevInfra => infra_count,
            };
            let mut item = HubTabItem::new(
                tr(lang, sv.i18n_key()),
                state.dev_caches_subview == sv,
                GuiAction::SetDevCachesSubView(sv),
            );
            if count > 0 {
                item = item.badge(count.to_string());
            }
            item
        })
        .collect();

    let hidden_power = DevCachesSubView::ALL
        .iter()
        .filter(|sv| !sv.visible_in(state.ui_mode))
        .count();
    let trailing_trash = (state.dev_caches_subview == DevCachesSubView::GitHygiene)
        .then(|| empty_trash_header_pill(state, theme, dispatch));
    let power_chip = crate::components::inspector::show_power_tools_chip(
        theme,
        lang,
        "dev-caches-show-power-chip",
        hidden_power,
        state.ui_mode.is_power(),
        dispatch,
    );
    let trailing = match (power_chip, trailing_trash) {
        (Some(p), Some(t)) => Some(
            row()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .min_w(0.0)
                .child(p)
                .child(t),
        ),
        (Some(p), None) => Some(p),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    };

    let subview_bar = el()
        .key("dev-caches-subview-bar")
        .w_full()
        .min_w(0.0)
        .child(hub_tabs_bar_with_badges(
            theme,
            "dev-caches-subview-tabs",
            &tab_specs,
            trailing,
            reduced_motion,
            dispatch,
        ));

    let body = match state.dev_caches_subview {
        DevCachesSubView::DevCaches => {
            render_dev_caches_tab(state, theme, reduced_motion, layer, dispatch)
        }
        DevCachesSubView::Docker => {
            super::dev_caches_docker::render_dev_docker_tab(state, theme, reduced_motion, dispatch)
        }
        DevCachesSubView::AiModels => {
            render_ai_models_tab(state, theme, reduced_motion, layer, dispatch)
        }
        DevCachesSubView::AgentStorage => {
            render_agent_storage_tab(state, theme, reduced_motion, layer, dispatch)
        }
        DevCachesSubView::GitHygiene => {
            render_git_hygiene_tab(state, theme, reduced_motion, layer, dispatch)
        }
        DevCachesSubView::DevInfra => render_dev_infra_tab(state, theme, reduced_motion, dispatch),
    };

    col()
        .key("view-dev-caches")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(subview_bar)
        .child(body)
}

fn ecosystem_badge(theme: &BroomieTheme, lang: Language, eco: DevEcosystem, key: String) -> El {
    let k = &theme.kit;
    let accent = ecosystem_accent_color(theme, eco);
    let label = tr(lang, eco.i18n_key());
    let bg = if theme.is_high_contrast() {
        k.c.bg_deep
    } else {
        k.c.layer_01.mix(accent, 0.14)
    };
    let border = if theme.is_high_contrast() {
        accent
    } else {
        k.c.border_weak.mix(accent, 0.45)
    };
    row()
        .key(key)
        .role("status")
        .label(label.to_string())
        .h(20.0)
        .px(8.0)
        .gap(5.0)
        .center_y()
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(bg)
        .border(1.0, border)
        .child(el().size(6.0, 6.0).radius(3.0).fill(accent).a11y_hidden())
        .child(
            text(label)
                .font(k.ty.small_medium)
                .color(accent)
                .a11y_hidden(),
        )
}

fn staleness_temperature_pill(
    theme: &BroomieTheme,
    lang: Language,
    activity: &ProjectActivityStatus,
    key: String,
) -> El {
    let k = &theme.kit;
    let (label, role) = match activity {
        ProjectActivityStatus::Active { pids } => {
            let txt = if pids.is_empty() {
                tr(lang, "gui.dev.active_short").to_string()
            } else {
                tr_args(lang, "gui.dev.active_pid", &[&pids.len().to_string()])
            };
            (txt, k.c.success)
        }
        ProjectActivityStatus::Recent { idle_days } => {
            let txt = tr_fmt(
                lang,
                "gui.dev.warm_d",
                &[("idle_days", &idle_days.to_string())],
            );
            (txt, k.c.info)
        }
        ProjectActivityStatus::Stale { idle_days } if *idle_days >= 90 => {
            let txt = tr_fmt(
                lang,
                "gui.dev.dormant_d",
                &[("idle_days", &idle_days.to_string())],
            );
            (txt, k.c.danger)
        }
        ProjectActivityStatus::Stale { idle_days } => {
            let txt = tr_fmt(
                lang,
                "gui.dev.stale_d",
                &[("idle_days", &idle_days.to_string())],
            );
            (txt, k.c.warning)
        }
    };
    status_pill(theme, label, role.fg, role.bg, role.border).key(key)
}

fn dev_kpi_tile(
    theme: &BroomieTheme,
    key: &str,
    title: &str,
    value: impl Into<String>,
    detail: impl Into<String>,
    accent: Option<Color>,
    rolling: bool,
    reduced_motion: bool,
) -> El {
    let mut tile = metric_tile_v2(key, title, value)
        .size(MetricTileSize::Compact)
        .detail(detail)
        .rolling(rolling)
        .reduced_motion(reduced_motion);
    if let Some(c) = accent {
        tile = tile.accent(c);
    }
    tile.build(theme).shrink()
}

fn render_clickable_ecosystem_breakdown_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    stats: &[DevEcosystemStat],
    total_bytes: u64,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let track = el()
        .key("dev-eco-stacked-bar")
        .w_full()
        .min_w(0.0)
        .h(10.0)
        .radius(5.0)
        .continuous_corners()
        .fill(if theme.is_high_contrast() {
            k.c.bg_deep
        } else {
            k.c.layer_03
        });

    if stats.is_empty() || total_bytes == 0 {
        return track;
    }

    let mut seg_row = row().w_full().min_w(0.0).h(10.0).gap(2.0);
    let shown = stats.len().min(8);
    for (idx, stat) in stats.iter().take(shown).enumerate() {
        let eco = stat.ecosystem;
        let color = ecosystem_accent_color(theme, eco);
        let active = state.dev_ecosystem_filter == eco;
        let dimmed = state.dev_ecosystem_filter != DevEcosystem::All && !active;
        let weight = (stat.total_bytes.max(1) as f32).max(0.01);
        let radius = if idx == 0 || idx + 1 == shown {
            4.0
        } else {
            2.0
        };
        let seg_fill = if dimmed && !theme.is_high_contrast() {
            color.alpha(0.32)
        } else {
            color
        };
        let label = format!(
            "{}: {} ({})",
            tr(lang, dev_ecosystem_i18n_key(eco)),
            format_bytes_localized(lang, stat.total_bytes),
            stat.count
        );
        seg_row = seg_row.child(
            el().key(format!("dev-eco-bar-seg-{}", dev_ecosystem_slug(eco)))
                .role("button")
                .label(label)
                .grow(weight)
                .min_w(6.0)
                .h(10.0)
                .radius(radius)
                .fill(seg_fill)
                .hover_border(k.c.text_base)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let next = if s.gui().dev_ecosystem_filter == eco {
                        DevEcosystem::All
                    } else {
                        eco
                    };
                    dispatch(s, tx, GuiAction::SetDevEcosystemFilter(next));
                }),
        );
    }
    track.child(seg_row)
}

fn render_single_progress_bar(theme: &BroomieTheme, ratio: f32, color: Color) -> El {
    let k = &theme.kit;
    let track = el()
        .w_full()
        .min_w(0.0)
        .h(5.0)
        .radius(2.5)
        .continuous_corners()
        .fill(if theme.is_high_contrast() {
            k.c.bg_deep
        } else {
            k.c.layer_03
        });
    if !ratio.is_finite() || ratio <= 0.0 {
        return track;
    }
    let clamped = ratio.clamp(0.03, 1.0);
    track.child(
        row().w_frac(clamped).h(5.0).child(
            el().w_full()
                .h(5.0)
                .radius(2.5)
                .continuous_corners()
                .fill(color),
        ),
    )
}

fn format_clean_method_preview(item: &CleanItem) -> Option<String> {
    match &item.method {
        CleanMethod::CliCommand { program, args } => {
            if args.is_empty() {
                Some(format!("$ {program}"))
            } else {
                Some(format!("$ {program} {}", args.join(" ")))
            }
        }
        CleanMethod::SqliteVacuum => Some("SQLite VACUUM".to_string()),
        CleanMethod::SqliteDomainPrune { .. } => Some("SQLite Prune".to_string()),
        CleanMethod::CloudDehydrate => Some("Cloud Dehydrate".to_string()),
        CleanMethod::NativeRecycleBin => Some("Native Recycle Bin".to_string()),
        CleanMethod::FileDelete => None,
    }
}

pub(super) fn render_dev_post_clean_impact<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if state.post_clean_impact_dismissed {
        return None;
    }
    let summary = state
        .dev_clean_report
        .as_ref()
        .filter(|s| should_show_post_clean_impact(s))
        .or_else(|| {
            state
                .clean_summary
                .as_ref()
                .filter(|s| should_show_post_clean_impact(s))
        })?;
    let health_delta = state
        .last_health_score_before_clean
        .zip(state.health_score().map(|h| h.score));
    let can_undo_trash = summary.mode == DeletionMode::Trash
        && !summary.session_id.is_empty()
        && summary.trashed_totals().0 > 0;

    render_post_clean_impact_card(
        theme,
        lang,
        "dev-post-clean-impact",
        &PostCleanImpact {
            summary,
            health_delta,
            can_undo_trash,
            reduced_motion,
        },
        GuiAction::DismissPostCleanImpact,
        dispatch,
    )
}

fn render_dev_settings_popover<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let sweep_labels: Vec<&str> = CargoSweepOption::ALL
        .iter()
        .map(|o| tr(lang, o.i18n_key()))
        .collect();
    let sweep_idx = CargoSweepOption::ALL
        .iter()
        .position(|&o| o == state.dev_sweep_days);

    let idle_labels: Vec<String> = IDLE_DAY_PRESETS
        .iter()
        .map(|d| tr_fmt(lang, "gui.dev.d", &[("d", &d.to_string())]))
        .collect();
    let idle_label_refs: Vec<&str> = idle_labels.iter().map(String::as_str).collect();
    let idle_idx = IDLE_DAY_PRESETS
        .iter()
        .position(|&d| d == state.dev_idle_days);

    let sweep_short = tr(lang, state.dev_sweep_days.i18n_key());
    let trigger_label = tr_fmt(
        lang,
        "gui.dev.stale_d_sweep",
        &[
            ("0", &state.dev_idle_days.to_string()),
            ("sweep_short", sweep_short),
        ],
    );

    let trigger_btn = Button::new(trigger_label)
        .variant(if state.dev_settings_popover_open {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleDevSettingsPopover);
        })
        .build(k)
        .key("dev-settings-popover-btn");

    let settings_body = col()
        .key("dev-settings-popover-body")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            col()
                .w_full()
                .gap(5.0)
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
                ),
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
            col()
                .w_full()
                .gap(5.0)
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
                        .build(k)
                        .key("dev-cargo-sweep-control"),
                ),
        );

    let popover_title = tr(lang, "gui.dev.sweep_staleness_settings");

    let mut popover = Popover::new("dev-settings-popover")
        .trigger(trigger_btn)
        .title(popover_title)
        .open(state.dev_settings_popover_open)
        .on_close_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::CloseDevSettingsPopover);
        })
        .child(settings_body);

    if theme.allows_glass() {
        popover = popover
            .backdrop_blur(18.0)
            .surface_fill(theme.surface_glass);
    }

    popover.build(k, layer)
}

fn render_dev_hero_strip<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    eco_stats: &[DevEcosystemStat],
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let stats = state.dev_cache_selection_stats();
    let total_all_bytes = eco_stats
        .iter()
        .fold(0u64, |acc, st| acc.saturating_add(st.total_bytes))
        .max(stats.section_total_bytes);

    let reclaim_detail = tr_plural_fmt(lang, "gui_p.dev.items_scanned", stats.section_count, &[]);
    let top_eco_detail = eco_stats
        .first()
        .map(|top| {
            format!(
                "{} • {}",
                tr(lang, top.ecosystem.i18n_key()),
                format_bytes_localized(lang, top.total_bytes)
            )
        })
        .unwrap_or_else(|| tr(lang, "dev.empty_hint").to_string());
    let selected_detail = tr_args(
        lang,
        "gui.apps.selected",
        &[
            &stats.section_selected_count.to_string(),
            &stats.section_count.to_string(),
        ],
    );

    let kpis = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .child(dev_kpi_tile(
            theme,
            "dev-hero-kpi-reclaimable",
            tr(lang, "dev.hero.reclaimable"),
            format_bytes_localized(lang, total_all_bytes),
            reclaim_detail,
            Some(k.c.info.fg),
            true,
            reduced_motion,
        ))
        .child(dev_kpi_tile(
            theme,
            "dev-hero-kpi-ecosystems",
            tr(lang, "dev.hero.ecosystems"),
            eco_stats.len().to_string(),
            top_eco_detail,
            Some(theme.ecosystem_color_by_key("ai")),
            false,
            reduced_motion,
        ))
        .child(dev_kpi_tile(
            theme,
            "dev-hero-kpi-selected",
            tr(lang, "dev.hero.selected"),
            format_bytes_localized(lang, stats.section_selected_bytes),
            selected_detail,
            Some(k.c.text_accent),
            true,
            reduced_motion,
        ));

    let settings_popover = render_dev_settings_popover(state, theme, lang, layer, dispatch);
    let actions = vec![
        settings_popover,
        Button::new(tr(lang, "dev.rescan"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanDevCaches);
            })
            .build(k)
            .key("dev-rescan-btn"),
    ];

    let mut body = col().w_full().min_w(0.0).gap(10.0).child(kpis);
    if !eco_stats.is_empty() && total_all_bytes > 0 {
        body = body.child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(tr(lang, "dev.hero.top_breakdown"))
                                .font(k.ty.small_medium)
                                .color(k.c.text_muted),
                        )
                        .child(spacer())
                        .child(
                            text(tr(lang, "gui.dev.click_a_segment_to_filter"))
                                .font(k.ty.small)
                                .color(k.c.text_faint),
                        ),
                )
                .child(render_clickable_ecosystem_breakdown_bar(
                    state,
                    theme,
                    lang,
                    eco_stats,
                    total_all_bytes,
                    dispatch,
                )),
        );
    }

    bento_card_hero(
        theme,
        "dev-hero-bento",
        tr(lang, "dev.title"),
        Some(tr(lang, "dev.container_mutex_note").to_string()),
        Some(k.c.info.fg),
        Some(&glyphs::SPARKLE),
        actions,
        body,
    )
}

fn render_dev_schedule_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    let k = &theme.kit;
    let lang = state.active_lang();
    let prof = state
        .ensured_draft_hygiene_profiles()
        .into_iter()
        .find(|p| p.is_dev_cache_sweep())
        .unwrap_or_else(broomie_core::config::default_dev_cache_sweep_profile);
    let timer = state.hygiene_timers.get(&prof.name);
    let installed = timer.is_some_and(|t| t.installed);
    let active = installed || prof.enabled;
    if !active {
        return None;
    }
    let cadence = match prof.interval_hours {
        24 => tr(lang, "hygiene.cadence_daily").to_string(),
        72 => tr(lang, "hygiene.cadence_every_3d").to_string(),
        168 => tr(lang, "hygiene.cadence_weekly").to_string(),
        other => format!("{other}h"),
    };
    let status_role = k.c.success;
    let status_text = format!("{cadence} • {}", tr(lang, "hygiene.schedule_active"));

    Some(apply_card_surface(
        row()
            .key("dev-cache-schedule-banner")
            .w_full()
            .min_w(0.0)
            .px(12.0)
            .py(8.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(tr(lang, "hygiene.dev_banner_title"))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            )
            .child(
                status_pill(
                    theme,
                    status_text,
                    status_role.fg,
                    status_role.bg,
                    status_role.border,
                )
                .key("dev-schedule-status-pill"),
            )
            .child(status_pill(
                theme,
                tr(lang, "hygiene.permanent_delete_badge"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ))
            .child(spacer())
            .child(
                Button::new(tr(lang, "hygiene.dev_banner_manage"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenDevCacheSweepSchedule);
                    })
                    .build(k)
                    .key("dev-manage-schedule-btn"),
            ),
        theme,
        k.radius.md,
    ))
}

fn render_dev_caches_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let all_filtered_items = state.filtered_dev_cache_items();
    let groups = state.grouped_dev_cache_items_from(&all_filtered_items);
    let items = state.visual_dev_cache_items_from(&groups);
    let eco_stats = state.dev_ecosystem_counts();

    let all_dev_selected = state.are_all_dev_cache_items_selected(&all_filtered_items);
    let dev_stats = state.dev_cache_selection_stats_from(&all_filtered_items);
    let dev_summary_text = format_selection_summary(lang, state.scan_summary.is_some(), dev_stats);

    let total_eco_count: usize = eco_stats.iter().map(|s| s.count).sum();
    let total_eco_bytes: u64 = eco_stats
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.total_bytes));
    let mut eco_menu_opts = vec![FilterMenuOption {
        key: "dev-eco-chip-all".to_string(),
        label: tr(lang, "dev.filter.all").to_string(),
        badge: (total_eco_count > 0).then(|| format_bytes_localized(lang, total_eco_bytes)),
        active: state.dev_ecosystem_filter == DevEcosystem::All,
        action: GuiAction::SetDevEcosystemFilter(DevEcosystem::All),
    }];
    for stat in &eco_stats {
        let eco = stat.ecosystem;
        eco_menu_opts.push(FilterMenuOption {
            key: format!("dev-eco-chip-{}", dev_ecosystem_slug(eco)),
            label: tr(lang, dev_ecosystem_i18n_key(eco)).to_string(),
            badge: Some(format!(
                "{} · {}",
                stat.count,
                format_bytes_localized(lang, stat.total_bytes)
            )),
            active: state.dev_ecosystem_filter == eco,
            action: GuiAction::SetDevEcosystemFilter(eco),
        });
    }
    let eco_trigger_lbl = if state.dev_ecosystem_filter == DevEcosystem::All {
        format!(
            "{}: {}",
            tr(lang, "gui.filter.ecosystem"),
            tr(lang, "dev.filter.all")
        )
    } else {
        format!(
            "{}: {}",
            tr(lang, "gui.filter.ecosystem"),
            tr(lang, dev_ecosystem_i18n_key(state.dev_ecosystem_filter))
        )
    };
    let eco_dropdown = filter_dropdown_menu(
        theme,
        "dev-ecosystem-menu",
        "dev-ecosystem-trigger",
        &eco_trigger_lbl,
        tr(lang, "gui.filter.ecosystem"),
        None,
        usize::from(state.dev_ecosystem_filter != DevEcosystem::All),
        eco_menu_opts,
        is_filter_menu_open(state, "dev-ecosystem-menu"),
        Placement::BottomStart,
        layer,
        dispatch,
    );

    let group_opts: Vec<FilterMenuOption> = DevGroupBy::ALL
        .iter()
        .map(|&group_by| FilterMenuOption {
            key: format!("dev-group-by-{}", group_by.key_slug()),
            label: tr(lang, group_by.i18n_key()).to_string(),
            badge: None,
            active: state.dev_group_by == group_by,
            action: GuiAction::SetDevGroupBy(group_by),
        })
        .collect();
    let group_trigger_lbl = format!(
        "{}: {}",
        tr(lang, "gui.filter.group_by"),
        tr(lang, state.dev_group_by.i18n_key())
    );
    let dev_group_menu =
        el().key("dev-group-by-bar")
            .shrink()
            .min_w(0.0)
            .child(filter_dropdown_menu(
                theme,
                "dev-group-by-menu",
                "dev-group-by-bar-trigger",
                &group_trigger_lbl,
                tr(lang, "dev.group_by.label"),
                None,
                usize::from(state.dev_group_by != DevGroupBy::default()),
                group_opts,
                is_filter_menu_open(state, "dev-group-by-menu"),
                Placement::BottomStart,
                layer,
                dispatch,
            ));

    let dev_sort_opts: Vec<SortMenuOption> = DevSortBy::ALL
        .iter()
        .map(|&sort_by| SortMenuOption {
            key: format!("dev-sort-{}", sort_by.key_slug()),
            label: tr(lang, sort_by.i18n_key()).to_string(),
            active: state.dev_sort_by == sort_by,
            action: GuiAction::SetDevSortBy(sort_by),
        })
        .collect();
    let dev_dir_a11y = tr(
        lang,
        if state.dev_sort_desc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let dev_sort_ctrl = sort_menu_control(
        theme,
        "dev-sort-menu",
        "dev-sort-bar",
        "dev-sort-dir-btn",
        tr(lang, state.dev_sort_by.i18n_key()),
        state.dev_sort_desc,
        dev_dir_a11y,
        dev_sort_opts,
        is_filter_menu_open(state, "dev-sort-menu"),
        GuiAction::ToggleDevSortDir,
        layer,
        dispatch,
    );

    let dev_tools_entries = vec![
        MenuEntry::item(
            MenuItem::new(tr(lang, "gui.dev.sweep_staleness_settings"))
                .key("dev-menu-settings-btn")
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    dispatch(s, tx, GuiAction::ToggleDevSettingsPopover);
                }),
        ),
        MenuEntry::item(
            MenuItem::new(tr(lang, "hygiene.dev_banner_manage"))
                .key("dev-menu-schedule-btn")
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    dispatch(s, tx, GuiAction::OpenDevCacheSweepSchedule);
                }),
        ),
        MenuEntry::item(
            MenuItem::new(tr(lang, "report.export"))
                .key("dev-export-report-btn")
                .disabled(state.clean_summary.is_none())
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    dispatch(s, tx, GuiAction::PickExportReportPath);
                }),
        ),
    ];
    let dev_tools_menu = tools_overflow_menu(
        theme,
        "dev-tools-menu",
        "dev-tools-trigger",
        tr(lang, "gui.filter.more_tools"),
        dev_tools_entries,
        is_filter_menu_open(state, "dev-tools-menu"),
        layer,
        dispatch,
    );

    let mut active_chips = Vec::new();
    if state.dev_ecosystem_filter != DevEcosystem::All {
        active_chips.push(ActiveFilterChip {
            key: "dev-chip-ecosystem".to_string(),
            facet: tr(lang, "gui.filter.ecosystem").to_string(),
            value: tr(lang, dev_ecosystem_i18n_key(state.dev_ecosystem_filter)).to_string(),
            dot_color: Some(ecosystem_accent_color(theme, state.dev_ecosystem_filter)),
            remove_action: GuiAction::SetDevEcosystemFilter(DevEcosystem::All),
        });
    }
    if state.dev_group_by != DevGroupBy::default() {
        active_chips.push(ActiveFilterChip {
            key: "dev-chip-group".to_string(),
            facet: tr(lang, "gui.filter.group_by").to_string(),
            value: tr(lang, state.dev_group_by.i18n_key()).to_string(),
            dot_color: None,
            remove_action: GuiAction::SetDevGroupBy(DevGroupBy::default()),
        });
    }
    let active_chips_el = active_filter_chips_bar(
        theme,
        "dev-active-chips",
        active_chips,
        tr(lang, "gui.filter.reset_all"),
        Some(GuiAction::ResetDevCacheFilters),
        dispatch,
    );

    let filter_toolbar = FilterToolbar::new("dev-filter-toolbar", tr(lang, "gui.filter.title"))
        .leading(eco_dropdown)
        .leading(dev_group_menu)
        .trailing(dev_sort_ctrl)
        .trailing(dev_tools_menu)
        .trailing(filter_count_label(
            theme,
            lang,
            all_filtered_items.len(),
            dev_stats.section_count.max(all_filtered_items.len()),
        ))
        .active_chips(active_chips_el)
        .build(theme);

    let any_collapsed = groups
        .iter()
        .any(|g| state.collapsed_dev_groups.contains(&g.group_key));
    let all_collapsed = !groups.is_empty()
        && groups
            .iter()
            .all(|g| state.collapsed_dev_groups.contains(&g.group_key));
    let mut quick_helpers = vec![(
        "dev-select-safe-btn".to_string(),
        tr(lang, "gui.filter.select_safe_stale_short").to_string(),
        GuiAction::SelectSafeStaleDevItems,
    )];
    if dev_stats.section_selected_count > 0 {
        quick_helpers.push((
            "dev-clear-sel-btn".to_string(),
            tr(lang, "gui.filter.clear_short").to_string(),
            GuiAction::ClearDevCacheSelection,
        ));
    }
    if state.dev_group_by != DevGroupBy::Flat && !groups.is_empty() {
        if any_collapsed {
            quick_helpers.push((
                "dev-groups-expand-all-btn".to_string(),
                tr(lang, "dev.group.expand_all").to_string(),
                GuiAction::SetAllDevGroupsExpanded(true),
            ));
        }
        if !all_collapsed {
            quick_helpers.push((
                "dev-groups-collapse-all-btn".to_string(),
                tr(lang, "dev.group.collapse_all").to_string(),
                GuiAction::SetAllDevGroupsExpanded(false),
            ));
        }
    }
    let selection_strip = apply_card_surface(
        el().w_full()
            .min_w(0.0)
            .clip_rounded(k.radius.md)
            .child(list_selection_header(
                theme,
                "dev-selection-bar",
                all_dev_selected,
                tr(
                    lang,
                    if all_dev_selected {
                        "gui.cleaner.deselect_all"
                    } else {
                        "gui.cleaner.select_all"
                    },
                ),
                "dev-select-all-btn",
                GuiAction::ToggleSelectAllDevCacheItems,
                quick_helpers,
                dev_summary_text,
                dispatch,
            )),
        theme,
        k.radius.md,
    );

    let mut toolbar = col()
        .key("dev-caches-summary")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(render_dev_hero_strip(
            state,
            theme,
            &eco_stats,
            reduced_motion,
            layer,
            dispatch,
        ));
    if let Some(schedule_banner) = render_dev_schedule_banner(state, theme, dispatch) {
        toolbar = toolbar.child(schedule_banner);
    }
    toolbar = toolbar.child(filter_toolbar).child(selection_strip);

    let is_scanning = state
        .visible_running_tasks()
        .iter()
        .any(|t| matches!(t.slot, TaskSlot::DevScan));

    let mut list_col = col().w_full().min_w(0.0).min_h(0.0).gap(10.0);
    if let Some(impact) = render_dev_post_clean_impact(state, theme, lang, reduced_motion, dispatch)
    {
        list_col = list_col.child(impact);
    }
    if let Some(report_card) = render_dev_clean_report_card(state, theme, dispatch) {
        list_col = list_col.child(report_card);
    }

    if is_scanning && groups.is_empty() {
        list_col = list_col.child(skeleton_table_rows(
            theme,
            lang,
            "dev-scan-skeleton",
            6,
            reduced_motion,
        ));
    } else if groups.is_empty() {
        let scan_cta = Button::new(tr(lang, "dev.rescan"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .icon(&glyphs::SPARKLE)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanDevCaches);
            })
            .build(k)
            .key("dev-empty-scan-cta");
        list_col = list_col.child(empty_state_card(
            theme,
            "dev-empty",
            &glyphs::FILE_CODE,
            Some(k.c.info.fg),
            tr(lang, "nav.section.dev_caches"),
            tr(lang, "dev.empty_hint"),
            Some(scan_cta),
        ));
    } else {
        let max_bytes = all_filtered_items
            .iter()
            .map(|i| i.size_bytes)
            .max()
            .unwrap_or(1)
            .max(1);
        let max_group_bytes = groups
            .iter()
            .map(|g| g.total_bytes)
            .max()
            .unwrap_or(1)
            .max(1);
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

        if state.dev_group_by == DevGroupBy::Flat {
            let page_items: Vec<(usize, &CleanItem)> = items[start..end]
                .iter()
                .enumerate()
                .map(|(offset, i)| (start + offset, *i))
                .collect();
            if !page_items.is_empty() {
                list_col = list_col.child(render_dev_group(
                    state,
                    theme,
                    tr(lang, "dev.group_by.flat"),
                    &page_items,
                    max_bytes,
                    dispatch,
                ));
            }
        } else {
            let mut row_cursor = 0usize;
            let paginated = start > 0 || end < items.len();
            for group in &groups {
                let is_collapsed = state.collapsed_dev_groups.contains(&group.group_key);
                let page_items: Vec<(usize, &CleanItem)> = if is_collapsed {
                    Vec::new()
                } else {
                    let g_start = row_cursor;
                    row_cursor += group.items.len();
                    group
                        .items
                        .iter()
                        .enumerate()
                        .filter_map(|(offset, item)| {
                            let idx = g_start + offset;
                            (idx >= start && idx < end).then_some((idx, *item))
                        })
                        .collect()
                };
                if !is_collapsed && paginated && page_items.is_empty() {
                    continue;
                }
                list_col = list_col.child(render_dev_collapsible_group(
                    state,
                    theme,
                    group,
                    is_collapsed,
                    &page_items,
                    max_bytes,
                    max_group_bytes,
                    dispatch,
                ));
            }
        }
    }

    let is_danger_mode = state.dev_deletion_mode == DeletionMode::Shred;
    let selected_count_label = tr_args(
        lang,
        "gui.cleaner.selected",
        &[&dev_stats.section_selected_count.to_string()],
    );

    let sticky_dock = StickyActionDock::new("dev-action-dock")
        .danger(is_danger_mode)
        .leading(neutral_badge(theme, selected_count_label))
        .leading(
            RollingText::new(
                "dev-dock-bytes-rolling",
                format_bytes_localized(lang, dev_stats.section_selected_bytes),
            )
            .font(theme.ty_kpi)
            .color(if is_danger_mode {
                k.c.danger.fg
            } else {
                k.c.text_accent
            })
            .duration(0.38)
            .reduced_motion(reduced_motion)
            .build(k),
        )
        .center(dev_deletion_mode_pills_compact_keyed(
            theme,
            lang,
            "dev-deletion-mode-bar",
            state.effective_dev_cache_deletion_mode(),
            state.ui_mode.is_power(),
            dispatch,
        ))
        .trailing(
            Button::new(tr(lang, "dev.dry_run"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .disabled(dev_stats.section_selected_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestDryRunDevCaches);
                })
                .build(k)
                .key("dev-dry-run-btn"),
        )
        .trailing(
            Button::new(tr(lang, "dev.clean_selected"))
                .variant(if is_danger_mode {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Submit
                })
                .control_size(ControlSize::Regular)
                .disabled(dev_stats.section_selected_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanDevCaches);
                })
                .build(k)
                .key("dev-clean-btn"),
        )
        .build(theme)
        .role("region");

    col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar)
        .child(list_col)
        .child(el().w_full().h(76.0).a11y_hidden())
        .child(sticky_dock)
}

fn render_live_local_llm_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let header_actions = vec![
        Button::new(tr(lang, "gui_m.ai.live_llm_probe_btn"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectLiveLocalLlms);
            })
            .build(k)
            .key("dev-ai-live-llm-probe-btn"),
    ];

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    if let Some(snap) = &state.live_local_llms {
        body = body.child(
            neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.ai.live_llm_summary",
                    &[
                        ("count", &snap.models.len().to_string()),
                        ("idle", &snap.idle_models_count.to_string()),
                        (
                            "vram",
                            &format_bytes_localized(lang, snap.total_resident_vram_bytes),
                        ),
                        (
                            "ram",
                            &format_bytes_localized(lang, snap.total_resident_ram_bytes),
                        ),
                    ],
                ),
            )
            .key("dev-ai-live-llm-summary-pill"),
        );

        if snap.models.is_empty() {
            body = body.child(
                text(tr(lang, "gui_m.ai.live_llm_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        } else {
            for (idx, model) in snap.models.iter().take(8).enumerate() {
                let vram_str = model
                    .resident_vram_bytes
                    .map(|b| format_bytes_localized(lang, b))
                    .unwrap_or_else(|| "-".to_string());
                let split_str = model.layer_split_label.as_deref().unwrap_or("-");
                let ttl_str = model.keep_alive_ttl.as_deref().unwrap_or("-");
                let idle_str = model
                    .idle_duration_secs
                    .map(|s| format!("{s}s"))
                    .unwrap_or_else(|| "-".to_string());
                let meta_line = format!(
                    "{} · {split_str} · VRAM {vram_str} · TTL {ttl_str} · idle {idle_str}",
                    model.runtime.display_name(),
                );

                let mut row_el = row()
                    .key(format!("dev-ai-live-llm-row-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(6.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(status_pill(
                        theme,
                        model.runtime.display_name(),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    ))
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(model.model_name.as_str())
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .truncate()
                                    .w_full()
                                    .min_w(0.0),
                            )
                            .child(
                                text(meta_line)
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted)
                                    .wrap()
                                    .w_full()
                                    .min_w(0.0),
                            ),
                    );

                if model.unload_supported {
                    let rt = model.runtime;
                    let name = model.model_name.clone();
                    row_el = row_el.child(
                        Button::new(tr(lang, "gui_m.ai.live_llm_unload_btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::UnloadLocalLlmModel {
                                        runtime: rt,
                                        model_name: name.clone(),
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("dev-ai-live-llm-unload-{idx}")),
                    );
                }

                body = body.child(row_el);
            }
        }
    } else {
        body = body.child(
            text(tr(lang, "gui_m.ai.live_llm_opt_in_hint"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    if let Some(outcome) = &state.last_llm_unload {
        body = body.child(kv_row(
            theme,
            tr(lang, "gui_m.ai.live_llm_unload_btn"),
            tr_fmt(
                lang,
                "gui_m.ai.live_llm_unloaded",
                &[
                    ("model", &outcome.model_name),
                    ("runtime", outcome.runtime.display_name()),
                ],
            ),
            true,
        ));
    }

    section_card(
        theme,
        "dev-ai-live-llm-hub",
        tr(lang, "gui_m.ai.live_llm_title"),
        None,
        Some(k.c.bg_accent),
        Some(&glyphs::SPARKLE),
        header_actions,
        body,
    )
}

fn render_ai_models_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let orphan_items = state.ai_model_orphan_clean_items();
    let orphan_bytes: u64 = orphan_items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));

    let ai_sort_opts: Vec<SortMenuOption> = AiModelSortBy::ALL
        .iter()
        .map(|&sort_by| SortMenuOption {
            key: format!("ai-models-sort-{}", sort_by.key_slug()),
            label: tr(lang, sort_by.i18n_key()).to_string(),
            active: state.ai_model_sort_by == sort_by,
            action: GuiAction::SetAiModelSortBy(sort_by),
        })
        .collect();
    let ai_dir_a11y = tr(
        lang,
        if state.ai_model_sort_desc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let ai_sort_ctrl = sort_menu_control(
        theme,
        "ai-models-sort-menu",
        "ai-models-sort-bar",
        "ai-models-sort-dir-btn",
        tr(lang, state.ai_model_sort_by.i18n_key()),
        state.ai_model_sort_desc,
        ai_dir_a11y,
        ai_sort_opts,
        is_filter_menu_open(state, "ai-models-sort-menu"),
        GuiAction::ToggleAiModelSortDir,
        layer,
        dispatch,
    );

    let mut ft = FilterToolbar::new("ai-models-toolbar", tr(lang, "gui.filter.title")).leading(
        Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanAiModels);
            })
            .build(k)
            .key("ai-models-scan-btn"),
    );

    if let Some(inv) = &state.ai_models {
        ft = ft
            .leading(neutral_badge(
                theme,
                tr_args(
                    lang,
                    "gui.dev.models",
                    &[
                        &inv.models.len().to_string(),
                        &format_bytes_localized(lang, inv.total_bytes),
                    ],
                ),
            ))
            .leading(neutral_badge(
                theme,
                tr_args(
                    lang,
                    "gui.dev.orphans",
                    &[
                        &inv.orphan_blobs.len().to_string(),
                        &format_bytes_localized(lang, inv.orphan_bytes),
                    ],
                ),
            ))
            .leading(neutral_badge(
                theme,
                tr_args(
                    lang,
                    "gui.dev.dup_clusters",
                    &[
                        &inv.duplicate_clusters.len().to_string(),
                        &format_bytes_localized(lang, inv.duplicate_reclaimable_bytes),
                    ],
                ),
            ))
            .trailing(ai_sort_ctrl)
            .trailing(filter_count_label(
                theme,
                lang,
                inv.models.len(),
                inv.models.len(),
            ));
    } else {
        ft = ft.trailing(ai_sort_ctrl);
    }

    let is_danger_mode = state.dev_deletion_mode == DeletionMode::Shred;
    let ai_dock = StickyActionDock::new("ai-models-action-dock")
        .danger(is_danger_mode)
        .leading(neutral_badge(
            theme,
            tr_args(
                lang,
                "gui.dev.orphans",
                &[
                    &orphan_items.len().to_string(),
                    &format_bytes_localized(lang, orphan_bytes),
                ],
            ),
        ))
        .center(dev_deletion_mode_pills_compact_keyed(
            theme,
            lang,
            "dev-deletion-mode-bar",
            state.effective_dev_cache_deletion_mode(),
            state.ui_mode.is_power(),
            dispatch,
        ))
        .trailing(
            Button::new(tr(lang, "ai_models.orphans"))
                .variant(if is_danger_mode {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Submit
                })
                .control_size(ControlSize::Regular)
                .disabled(orphan_items.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanAiOrphans);
                })
                .build(k)
                .key("ai-models-clean-orphans-btn"),
        )
        .build(theme)
        .role("region");

    let mut out = col()
        .key("view-ai-models")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(ft.build(theme));

    if let Some(report_card) = render_dev_clean_report_card(state, theme, dispatch) {
        out = out.child(report_card);
    }
    out = out.child(render_live_local_llm_panel(state, theme, dispatch));
    if state.ai_models_vram.is_some()
        || state
            .ai_models
            .as_ref()
            .is_some_and(|i| !i.duplicate_clusters.is_empty())
        || state.last_ai_dedupe_report.is_some()
    {
        out = out.child(
            crate::views::dev_caches_vram::render_ai_models_vram_section(state, theme, dispatch),
        );
    }

    let Some(inv) = &state.ai_models else {
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .icon(&glyphs::SPARKLE)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanAiModels);
            })
            .build(k);
        return out
            .child(empty_state_card(
                theme,
                "ai-models-empty",
                &glyphs::SPARKLE,
                Some(theme.ecosystem_color_by_key("ai")),
                tr(lang, "ai_models.title"),
                tr(lang, "ai_models.empty"),
                Some(scan_cta),
            ))
            .child(el().w_full().h(76.0).a11y_hidden())
            .child(ai_dock);
    };

    if inv.models.is_empty() && inv.orphan_blobs.is_empty() && inv.duplicate_clusters.is_empty() {
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanAiModels);
            })
            .build(k);
        return out.child(empty_state_card(
            theme,
            "ai-models-empty",
            &glyphs::SPARKLE,
            Some(theme.ecosystem_color_by_key("ai")),
            tr(lang, "ai_models.title"),
            tr(lang, "ai_models.empty"),
            Some(scan_cta),
        ));
    }

    // Highlight AI Models duplicate reflink reclaimable savings prominently!
    if inv.duplicate_reclaimable_bytes > 0 && !inv.duplicate_clusters.is_empty() {
        let savings_str = format_bytes_localized(lang, inv.duplicate_reclaimable_bytes);
        let title = tr_fmt(
            lang,
            "gui_m.dev.reflink_savings_title",
            &[("bytes", &savings_str)],
        );
        let detail = tr_plural_fmt(
            lang,
            "gui_p.dev.reflink_savings_detail",
            inv.duplicate_clusters.len(),
            &[],
        );
        out = out.child(callout_banner(
            theme,
            "ai-models-reflink-savings-banner",
            title,
            detail,
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
            vec![
                RollingText::new("ai-reflink-savings-rolling", savings_str)
                    .font(theme.ty_kpi)
                    .color(k.c.success.fg)
                    .duration(0.42)
                    .reduced_motion(reduced_motion)
                    .build(k),
            ],
        ));
    }

    if !inv.duplicate_clusters.is_empty() {
        let (d_start, d_end, d_pager) = pagination_bar_with_page_size(
            theme,
            "ai-dup-clusters",
            GuiListKind::DevAiDuplicates,
            inv.duplicate_clusters.len(),
            25,
            state,
            dispatch,
        );
        let mut dup_col = col().w_full().min_w(0.0).gap(8.0);
        for (local_idx, cluster) in inv.duplicate_clusters[d_start..d_end].iter().enumerate() {
            let idx = d_start + local_idx;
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
                .min_w(0.0)
                .padding(10.0)
                .gap(6.0)
                .radius(k.radius.md)
                .continuous_corners()
                .fill(k.c.layer_02)
                .border(1.0, k.c.success.border)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(status_pill(
                            theme,
                            runtimes,
                            theme.ecosystem_color_by_key("ai"),
                            k.c.layer_01,
                            theme.ecosystem_color_by_key("ai").alpha(0.5),
                        ))
                        .child(status_pill(
                            theme,
                            tr_args(
                                lang,
                                "gui.dev.reclaimable_0_data_loss",
                                &[&format_bytes_localized(lang, cluster.reclaimable_bytes)],
                            ),
                            k.c.success.fg,
                            k.c.success.bg,
                            k.c.success.border,
                        ))
                        .child(
                            text(format!("sha256:{sha_prefix}…"))
                                .font(theme.ty_mono_path)
                                .color(k.c.text_muted),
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
                    .font(theme.ty_mono_path)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
                );
            }
            dup_col = dup_col.child(cluster_box);
        }
        if let Some(pager_el) = d_pager {
            dup_col = dup_col.child(pager_el);
        }
        out = out.child(section_card(
            theme,
            "ai-duplicates-card",
            tr(lang, "ai_models.duplicates"),
            Some(tr_plural_fmt(
                lang,
                "gui_p.dev.clusters_reflink",
                inv.duplicate_clusters.len(),
                &[(
                    "bytes",
                    &format_bytes_localized(lang, inv.duplicate_reclaimable_bytes),
                )],
            )),
            Some(k.c.success.fg),
            Some(&glyphs::SPARKLE),
            vec![],
            dup_col,
        ));
    }

    let sorted_models = state.sorted_ai_models();
    let (m_start, m_end, m_pager) = pagination_bar(
        theme,
        "ai-models",
        GuiListKind::DevAiModels,
        sorted_models.len(),
        state,
        dispatch,
    );
    let mut models_col = col().w_full().min_w(0.0).gap(6.0);
    for (local_idx, m) in sorted_models[m_start..m_end].iter().enumerate() {
        let idx = m_start + local_idx;
        let rt_name = m.runtime.display_name();
        let rt_color = theme.ecosystem_color_by_key(rt_name);
        let id_inspect = m.id.clone();
        let inspected = state.selected_dev_item_id.as_deref() == Some(m.id.as_str());
        let mut title_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(status_pill(
                theme,
                rt_name,
                rt_color,
                k.c.layer_01,
                rt_color.alpha(0.45),
            ))
            .child(
                text(&m.model_name)
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base),
            );
        if let Some(quant) = &m.quant {
            title_row = title_row.child(status_pill(
                theme,
                quant,
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }
        let body = col()
            .key(format!("ai-model-item-{idx}"))
            .role("button")
            .label(format!(
                "{} [{rt_name}] ({}) — {}",
                m.model_name,
                format_bytes_localized(lang, m.size_bytes),
                m.path.display()
            ))
            .w_full()
            .min_w(0.0)
            .gap(2.0)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectDevItem(id_inspect.clone()));
            })
            .child(title_row)
            .child(
                text(m.path.display().to_string())
                    .font(theme.ty_mono_path)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
            );
        let path_copy = m.path.clone();
        models_col = models_col.child(
            InteractiveRow::new(format!("ai-model-row-{idx}"), &m.model_name, body)
                .selected(inspected)
                .accent(rt_color)
                .padding(10.0, 8.0)
                .hover_action(
                    IconButton::new(&glyphs::COPY)
                        .variant(IconButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .label(tr(lang, "gui.dev.copy_model_path"))
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CopyPathToClipboard(path_copy.clone()));
                        })
                        .build(k),
                )
                .trailing(
                    text(format_bytes_localized(lang, m.size_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent),
                )
                .build(theme)
                .border(
                    1.0,
                    if inspected {
                        k.c.border_focus
                    } else {
                        k.c.border_muted
                    },
                ),
        );
    }
    if let Some(pager_el) = m_pager {
        models_col = models_col.child(pager_el);
    }
    out = out.child(section_card(
        theme,
        "ai-models-card",
        tr(lang, "ai_models.title"),
        Some(tr_plural_fmt(
            lang,
            "gui_p.dev.models_count",
            inv.models.len(),
            &[],
        )),
        Some(theme.ecosystem_color_by_key("ai")),
        Some(&glyphs::SPARKLE),
        vec![],
        models_col,
    ));

    let sorted_orphans = state.sorted_ai_orphan_blobs();
    if !sorted_orphans.is_empty() {
        let (o_start, o_end, o_pager) = pagination_bar(
            theme,
            "ai-orphans",
            GuiListKind::DevAiOrphans,
            sorted_orphans.len(),
            state,
            dispatch,
        );
        let mut orphan_col = col().w_full().min_w(0.0).gap(4.0);
        for (local_idx, o) in sorted_orphans[o_start..o_end].iter().enumerate() {
            let idx = o_start + local_idx;
            let id_inspect = o.id.clone();
            let inspected = state.selected_dev_item_id.as_deref() == Some(o.id.as_str());
            let body = col()
                .key(format!("ai-orphan-item-{idx}"))
                .role("button")
                .label(format!(
                    "{} [{}] ({}) — {}",
                    o.model_name,
                    o.runtime.display_name(),
                    format_bytes_localized(lang, o.size_bytes),
                    o.path.display()
                ))
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectDevItem(id_inspect.clone()));
                })
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .flex_wrap()
                        .child(neutral_badge(theme, o.runtime.display_name()))
                        .child(
                            text(&o.model_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base),
                        ),
                )
                .child(
                    text(o.path.display().to_string())
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                );
            orphan_col = orphan_col.child(
                InteractiveRow::new(format!("ai-orphan-row-{idx}"), &o.model_name, body)
                    .selected(inspected)
                    .accent(k.c.warning.fg)
                    .padding(10.0, 8.0)
                    .trailing(
                        text(format_bytes_localized(lang, o.size_bytes))
                            .font(theme.ty_mono_num)
                            .color(k.c.warning.fg),
                    )
                    .build(theme)
                    .border(
                        1.0,
                        if inspected {
                            k.c.border_focus
                        } else {
                            k.c.border_muted
                        },
                    ),
            );
        }
        if let Some(pager_el) = o_pager {
            orphan_col = orphan_col.child(pager_el);
        }
        out = out.child(section_card(
            theme,
            "ai-orphans-card",
            tr(lang, "ai_models.orphans"),
            Some(format!(
                "{} • {}",
                inv.orphan_blobs.len(),
                format_bytes_localized(lang, inv.orphan_bytes)
            )),
            Some(k.c.warning.fg),
            None,
            vec![],
            orphan_col,
        ));
    }

    out.child(el().w_full().h(76.0).a11y_hidden())
        .child(ai_dock)
}

fn format_agent_storage_kind(lang: Language, kind: AgentStorageKind) -> &'static str {
    match kind {
        AgentStorageKind::CursorStateDb => "state.vscdb",
        AgentStorageKind::ClaudeTranscripts => tr(lang, "gui.dev.claude_transcripts"),
        AgentStorageKind::ClaudeFileHistory => tr(lang, "gui.dev.claude_file_history"),
        AgentStorageKind::ClineCheckpoints => tr(lang, "gui.state.cline_checkpoints"),
        AgentStorageKind::RooCheckpoints => tr(lang, "gui.dev.roo_checkpoints"),
        AgentStorageKind::CodexLogs => tr(lang, "gui.dev.codex_logs"),
        AgentStorageKind::AiderCache => tr(lang, "gui.dev.aider_cache"),
        AgentStorageKind::Other => tr(lang, "gui.dev.other"),
    }
}

fn agent_storage_kind_badge_label(lang: Language, kind: AgentStorageKind) -> &'static str {
    match kind {
        AgentStorageKind::CursorStateDb => tr(lang, "gui.dev.sqlite_db"),
        AgentStorageKind::ClaudeTranscripts => tr(lang, "gui.dev.session_transcripts"),
        AgentStorageKind::ClaudeFileHistory => tr(lang, "gui.dev.file_history"),
        AgentStorageKind::ClineCheckpoints | AgentStorageKind::RooCheckpoints => {
            tr(lang, "gui.dev.checkpoints")
        }
        AgentStorageKind::CodexLogs => tr(lang, "gui.dev.logs"),
        AgentStorageKind::AiderCache => tr(lang, "gui.dev.cache"),
        AgentStorageKind::Other => tr(lang, "gui.dev.agent_data"),
    }
}

fn render_agent_storage_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let clean_items = state.selected_agent_storage_clean_items();
    let (ag_sel_count, ag_total_count, ag_sel_bytes, ag_total_bytes) =
        state.agent_storage_selection_stats();
    let sorted_entries = state.sorted_agent_storage_entries();
    let all_agent_selected = state.are_all_agent_storage_selected();

    let age_opts: Vec<FilterSegmentOption> = AgentStorageAgeFilter::PRESETS
        .iter()
        .enumerate()
        .map(|(idx, &af)| FilterSegmentOption {
            key: format!("agent-storage-age-{idx}"),
            label: af.label(lang),
            count: None,
            dot_color: None,
            active: state.agent_storage_age_filter == af,
            action: GuiAction::SetAgentStorageAgeFilter(af),
        })
        .collect();
    let age_track = filter_segment_track(
        theme,
        "agent-storage-age-track",
        tr(lang, "gui.disk.age_threshold"),
        age_opts,
        dispatch,
    );

    let custom_days_val = match state.agent_storage_age_filter {
        AgentStorageAgeFilter::Custom(d) => d,
        _ => 15,
    };
    let custom_active = matches!(
        state.agent_storage_age_filter,
        AgentStorageAgeFilter::Custom(_)
    );
    let step_down_filter = AgentStorageAgeFilter::from_days(
        state
            .agent_storage_age_filter
            .min_days()
            .unwrap_or(15)
            .saturating_sub(1),
    );
    let step_up_filter = AgentStorageAgeFilter::from_days(
        state
            .agent_storage_age_filter
            .min_days()
            .map_or(15, |d| d.saturating_add(1)),
    );
    let custom_toggle_filter = if custom_active {
        AgentStorageAgeFilter::All
    } else {
        AgentStorageAgeFilter::Custom(15)
    };
    let custom_age_stepper = row()
        .key("agent-storage-custom-age-stepper")
        .shrink()
        .min_w(0.0)
        .gap(2.0)
        .center_y()
        .flex_wrap()
        .child(
            Button::new("-")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.agent_storage_age_filter == AgentStorageAgeFilter::All)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAgentStorageAgeFilter(step_down_filter));
                })
                .build(k)
                .key("agent-storage-age-dec-btn"),
        )
        .child(
            Button::new(format!(">{custom_days_val}d"))
                .variant(if custom_active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::SetAgentStorageAgeFilter(custom_toggle_filter),
                    );
                })
                .build(k)
                .key("agent-storage-age-custom-btn"),
        )
        .child(
            Button::new("+")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetAgentStorageAgeFilter(step_up_filter));
                })
                .build(k)
                .key("agent-storage-age-inc-btn"),
        );

    let mut active_chips = Vec::new();
    if state.agent_storage_age_filter != AgentStorageAgeFilter::All {
        active_chips.push(ActiveFilterChip {
            key: "agent-storage-chip-age".to_string(),
            facet: tr(lang, "gui.disk.age_threshold").to_string(),
            value: state.agent_storage_age_filter.label(lang),
            dot_color: None,
            remove_action: GuiAction::SetAgentStorageAgeFilter(AgentStorageAgeFilter::All),
        });
    }
    let active_chips_el = active_filter_chips_bar(
        theme,
        "agent-storage-active-chips",
        active_chips,
        tr(lang, "gui.filter.reset_all"),
        Some(GuiAction::SetAgentStorageAgeFilter(
            AgentStorageAgeFilter::All,
        )),
        dispatch,
    );

    let agent_sort_opts: Vec<SortMenuOption> = AgentStorageSortBy::ALL
        .iter()
        .map(|&sort_by| SortMenuOption {
            key: format!("agent-storage-sort-{}", sort_by.key_slug()),
            label: tr(lang, sort_by.i18n_key()).to_string(),
            active: state.agent_storage_sort_by == sort_by,
            action: GuiAction::SetAgentStorageSortBy(sort_by),
        })
        .collect();
    let agent_dir_a11y = tr(
        lang,
        if state.agent_storage_sort_desc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let agent_sort_ctrl = sort_menu_control(
        theme,
        "agent-storage-sort-menu",
        "agent-storage-sort-bar",
        "agent-storage-sort-dir-btn",
        tr(lang, state.agent_storage_sort_by.i18n_key()),
        state.agent_storage_sort_desc,
        agent_dir_a11y,
        agent_sort_opts,
        is_filter_menu_open(state, "agent-storage-sort-menu"),
        GuiAction::ToggleAgentStorageSortDir,
        layer,
        dispatch,
    );

    let mut ft = FilterToolbar::new("agent-storage-toolbar", tr(lang, "gui.filter.title"))
        .leading(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanAgentStorage);
                })
                .build(k)
                .key("agent-storage-scan-btn"),
        )
        .leading(age_track)
        .leading(custom_age_stepper)
        .active_chips(active_chips_el);
    ft = ft.trailing(agent_sort_ctrl);
    if state.agent_storage.is_some() {
        ft = ft.trailing(filter_count_label(
            theme,
            lang,
            sorted_entries.len(),
            ag_total_count,
        ));
    }

    let is_danger_mode = state.dev_deletion_mode == DeletionMode::Shred;
    let agent_dock = StickyActionDock::new("agent-storage-action-dock")
        .danger(is_danger_mode)
        .leading(neutral_badge(
            theme,
            tr_args(lang, "gui.cleaner.selected", &[&ag_sel_count.to_string()]),
        ))
        .leading(
            RollingText::new(
                "agent-storage-dock-bytes",
                format_bytes_localized(lang, ag_sel_bytes),
            )
            .font(theme.ty_kpi)
            .color(if is_danger_mode {
                k.c.danger.fg
            } else {
                k.c.text_accent
            })
            .duration(0.38)
            .reduced_motion(reduced_motion)
            .build(k),
        )
        .center(dev_deletion_mode_pills_compact_keyed(
            theme,
            lang,
            "dev-deletion-mode-bar",
            state.effective_dev_cache_deletion_mode(),
            state.ui_mode.is_power(),
            dispatch,
        ))
        .trailing(
            Button::new(tr(lang, "agent_storage.clean_stale"))
                .variant(if is_danger_mode {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Submit
                })
                .control_size(ControlSize::Regular)
                .disabled(clean_items.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanAgentStorage);
                })
                .build(k)
                .key("agent-storage-clean-btn"),
        )
        .build(theme)
        .role("region");

    let mut out = col()
        .key("view-agent-storage")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(ft.build(theme));

    if let Some(impact) = render_dev_post_clean_impact(state, theme, lang, reduced_motion, dispatch)
    {
        out = out.child(impact);
    }
    if let Some(report_card) = render_dev_clean_report_card(state, theme, dispatch) {
        out = out.child(report_card);
    }

    let Some(report) = &state.agent_storage else {
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanAgentStorage);
            })
            .build(k);
        return out
            .child(empty_state_card(
                theme,
                "agent-storage-empty",
                &glyphs::SPARKLE,
                Some(theme.ecosystem_color_by_key("ai")),
                tr(lang, "agent_storage.title"),
                tr(lang, "agent_storage.empty"),
                Some(scan_cta),
            ))
            .child(el().w_full().h(76.0).a11y_hidden())
            .child(agent_dock);
    };

    if report.entries.is_empty() {
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanAgentStorage);
            })
            .build(k);
        return out
            .child(empty_state_card(
                theme,
                "agent-storage-empty",
                &glyphs::SPARKLE,
                Some(theme.ecosystem_color_by_key("ai")),
                tr(lang, "agent_storage.title"),
                tr(lang, "agent_storage.empty"),
                Some(scan_cta),
            ))
            .child(el().w_full().h(76.0).a11y_hidden())
            .child(agent_dock);
    }

    for (idx, adv) in report.advisories.iter().enumerate() {
        out = out.child(
            row()
                .key(format!("agent-storage-advisory-{idx}"))
                .w_full()
                .padding(8.0)
                .radius(k.radius.sm)
                .continuous_corners()
                .fill(k.c.info.bg)
                .border(1.0, k.c.info.border)
                .child(text(adv).font(k.ty.small_medium).color(k.c.info.fg).wrap()),
        );
    }

    let ag_sel_summary = tr_fmt(
        lang,
        "gui.dev.selected",
        &[
            ("ag_sel_count", &ag_sel_count.to_string()),
            ("ag_total_count", &ag_total_count.to_string()),
            ("0", &format_bytes_localized(lang, ag_sel_bytes)),
            ("1", &format_bytes_localized(lang, ag_total_bytes)),
        ],
    );
    let ag_selection_header = list_selection_header(
        theme,
        "agent-storage-selection-bar",
        all_agent_selected,
        tr(
            lang,
            if all_agent_selected {
                "gui.cleaner.deselect_all"
            } else {
                "gui.cleaner.select_all"
            },
        ),
        "agent-storage-select-all-btn",
        GuiAction::ToggleSelectAllAgentStorage,
        Vec::new(),
        ag_sel_summary,
        dispatch,
    );

    if sorted_entries.is_empty() {
        let reset_cta = Button::new(tr(lang, "gui.filter.reset_all"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                s.gui_mut().widgets.search_edit.clear();
                dispatch(
                    s,
                    tx,
                    GuiAction::SetAgentStorageAgeFilter(AgentStorageAgeFilter::All),
                );
                dispatch(s, tx, GuiAction::SetSearchQuery(String::new()));
            })
            .build(k)
            .key("agent-storage-filter-reset-btn");
        return out
            .child(empty_state_card(
                theme,
                "agent-storage-filter-empty",
                &glyphs::SPARKLE,
                Some(theme.ecosystem_color_by_key("ai")),
                tr(lang, "agent_storage.title"),
                tr(lang, "agent_storage.filter_empty"),
                Some(reset_cta),
            ))
            .child(el().w_full().h(76.0).a11y_hidden())
            .child(agent_dock);
    }

    let (ag_start, ag_end, ag_pager) = pagination_bar(
        theme,
        "agent-storage",
        GuiListKind::DevAgentStorage,
        sorted_entries.len(),
        state,
        dispatch,
    );
    let mut entries_col = col()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(ag_selection_header);
    for (local_idx, entry) in sorted_entries[ag_start..ag_end].iter().enumerate() {
        let idx = ag_start + local_idx;
        let id = entry.id.clone();
        let id_inspect = entry.id.clone();
        let selected = state.selected_agent_storage_ids.contains(&id);
        let inspected = state.selected_dev_item_id.as_deref() == Some(entry.id.as_str());
        let item_outcome = state.dev_item_outcome(&id);
        let kind_label = format_agent_storage_kind(lang, entry.kind);

        let mut top = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                text(format!("{} ({kind_label})", entry.agent_name))
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );
        match entry.cleanup_mode() {
            broomie_core::cleaners::AgentCleanupMode::NativeCli { .. } => {
                top = top.child(
                    status_pill(
                        theme,
                        entry.cleanup_mode().badge_label(),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    )
                    .key(format!("agent-storage-kind-badge-{idx}")),
                );
            }
            broomie_core::cleaners::AgentCleanupMode::SqliteVacuum => {
                top = top.child(
                    status_pill(
                        theme,
                        tr(lang, "agent_storage.vacuum_db"),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    )
                    .key(format!("agent-storage-kind-badge-{idx}")),
                );
            }
            broomie_core::cleaners::AgentCleanupMode::TrashFiles => {
                let role = if matches!(entry.kind, AgentStorageKind::CursorStateDb) {
                    k.c.info
                } else {
                    k.c.warning
                };
                top = top.child(
                    status_pill(
                        theme,
                        agent_storage_kind_badge_label(lang, entry.kind),
                        role.fg,
                        role.bg,
                        role.border,
                    )
                    .key(format!("agent-storage-kind-badge-{idx}")),
                );
            }
        }
        top = top
            .child(neutral_badge(
                theme,
                tr_args(
                    lang,
                    "gui.dev.items_d",
                    &[&entry.item_count.to_string(), &entry.age_days.to_string()],
                ),
            ))
            .child(
                text(&entry.safe_action_hint)
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        if !entry.active_pids.is_empty() {
            top = top.child(active_pids_badge(
                theme,
                lang,
                entry.active_pids.len(),
                format!("agent-storage-active-pids-{idx}"),
            ));
        }
        if let Some(outcome) = item_outcome
            && let Some(badge) = render_clean_outcome_badge(
                theme,
                lang,
                outcome,
                format!("agent-storage-outcome-{idx}"),
            )
        {
            top = top.child(badge);
        }

        let mut body = col()
            .key(format!("agent-storage-item-{idx}"))
            .role("button")
            .label(format!(
                "{} ({kind_label}) — {}",
                entry.agent_name,
                format_bytes_localized(lang, entry.size_bytes)
            ))
            .w_full()
            .min_w(0.0)
            .gap(3.0)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectDevItem(id_inspect.clone()));
            })
            .child(top)
            .child(
                text(entry.path.display().to_string())
                    .font(theme.ty_mono_path)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        if let Some(outcome) = item_outcome
            && let Some(reason) = outcome.error.as_deref()
        {
            body = body.child(
                text(reason)
                    .font(k.ty.small)
                    .color(outcome_subtitle_color(theme, outcome))
                    .wrap()
                    .w_full(),
            );
        }

        let card = InteractiveRow::new(
            format!("agent-storage-row-{idx}"),
            format!(
                "{} ({kind_label}) — {}",
                entry.agent_name,
                format_bytes_localized(lang, entry.size_bytes)
            ),
            body,
        )
        .selected(inspected || selected)
        .accent(theme.ecosystem_color_by_key("ai"))
        .padding(10.0, 8.0)
        .leading(
            Checkbox::new(selected)
                .label(format!("{} ({kind_label})", entry.agent_name))
                .hide_label()
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleAgentStorageEntry(id.clone()));
                })
                .build(k)
                .key(format!("agent-storage-check-{idx}")),
        )
        .trailing(
            text(format_bytes_localized(lang, entry.size_bytes))
                .font(theme.ty_mono_num)
                .color(k.c.text_accent),
        )
        .build(theme)
        .border(
            1.0,
            if inspected {
                k.c.border_focus
            } else if selected {
                k.c.info.border
            } else {
                k.c.border_muted
            },
        );
        entries_col = entries_col.child(card);
    }
    if let Some(pager_el) = ag_pager {
        entries_col = entries_col.child(pager_el);
    }

    out.child(section_card(
        theme,
        "agent-storage-card",
        tr(lang, "agent_storage.title"),
        Some(tr_plural_fmt(
            lang,
            "gui_p.dev.stores_bytes",
            report.entries.len(),
            &[("bytes", &format_bytes_localized(lang, report.total_bytes))],
        )),
        Some(theme.ecosystem_color_by_key("ai")),
        Some(&glyphs::SPARKLE),
        vec![],
        entries_col,
    ))
    .child(el().w_full().h(76.0).a11y_hidden())
    .child(agent_dock)
}

fn render_git_hygiene_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let (wt_sel_count, wt_rem_count, wt_safe_count, wt_sel_bytes, wt_total_bytes) =
        state.worktree_selection_stats();
    let (repo_sel_count, _repo_opt_count, bloated_count, repo_sel_bytes, _repo_total_bytes) =
        state.git_repo_selection_stats();
    let all_safe_wt = state.are_all_safe_worktrees_selected();
    let all_bloated_repos = state.are_all_bloated_git_repos_selected();
    let is_dry_run = state.git_worktree_deletion_mode == DeletionMode::DryRun;

    let clean_wt_label = if wt_sel_count > 0 {
        format!(
            "{} ({wt_sel_count})",
            tr(lang, "git_hygiene.remove_selected")
        )
    } else {
        tr(lang, "git_hygiene.remove_selected").to_string()
    };

    let git_sort_opts: Vec<SortMenuOption> = GitHygieneSortBy::ALL
        .iter()
        .map(|&sort_by| SortMenuOption {
            key: format!("git-hygiene-sort-{}", sort_by.key_slug()),
            label: tr(lang, sort_by.i18n_key()).to_string(),
            active: state.git_hygiene_sort_by == sort_by,
            action: GuiAction::SetGitHygieneSortBy(sort_by),
        })
        .collect();
    let git_dir_a11y = tr(
        lang,
        if state.git_hygiene_sort_desc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let git_sort_ctrl = sort_menu_control(
        theme,
        "git-hygiene-sort-menu",
        "git-hygiene-sort-bar",
        "git-hygiene-sort-dir-btn",
        tr(lang, state.git_hygiene_sort_by.i18n_key()),
        state.git_hygiene_sort_desc,
        git_dir_a11y,
        git_sort_opts,
        is_filter_menu_open(state, "git-hygiene-sort-menu"),
        GuiAction::ToggleGitHygieneSortDir,
        layer,
        dispatch,
    );

    let mut ft = FilterToolbar::new("git-hygiene-toolbar", tr(lang, "gui.filter.title"))
        .leading(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanGitHygiene);
                })
                .build(k)
                .key("git-hygiene-scan-btn"),
        )
        .leading(
            Button::new(tr(
                lang,
                if all_safe_wt {
                    "git_hygiene.deselect_all"
                } else {
                    "git_hygiene.select_all_safe"
                },
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(wt_safe_count == 0)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSelectAllWorktrees);
            })
            .build(k)
            .key("git-hygiene-select-all-btn"),
        );

    if let Some(report) = &state.git_hygiene {
        ft = ft
            .leading(neutral_badge(
                theme,
                tr_args(
                    lang,
                    "gui.dev.repos",
                    &[
                        &report.repos.len().to_string(),
                        &format_bytes_localized(lang, report.total_bloated_git_bytes),
                    ],
                ),
            ))
            .leading(
                neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "gui.dev.sel_total",
                        &[
                            ("wt_sel_count", &wt_sel_count.to_string()),
                            ("wt_rem_count", &wt_rem_count.to_string()),
                            ("0", &format_bytes_localized(lang, wt_sel_bytes)),
                            ("1", &report.worktrees.len().to_string()),
                            ("2", &format_bytes_localized(lang, wt_total_bytes)),
                        ],
                    ),
                )
                .key("git-hygiene-selection-summary"),
            )
            .trailing(git_sort_ctrl)
            .trailing(filter_count_label(
                theme,
                lang,
                report.worktrees.len() + report.repos.len(),
                report.worktrees.len() + report.repos.len(),
            ));
    } else {
        ft = ft.trailing(git_sort_ctrl);
    }

    let mut out = col()
        .key("view-git-hygiene")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(ft.build(theme));

    if let Some(trash_banner) = render_trash_pending_callout(state, theme, dispatch) {
        out = out.child(trash_banner);
    }
    if let Some(impact) = render_dev_post_clean_impact(state, theme, lang, reduced_motion, dispatch)
    {
        out = out.child(impact);
    }
    if let Some(report_card) = render_dev_clean_report_card(state, theme, dispatch) {
        out = out.child(report_card);
    }

    if let Some(opt_summary) = &state.last_git_optimize_summary {
        let accent = if opt_summary.failed > 0 {
            k.c.danger
        } else if opt_summary.skipped > 0 {
            k.c.warning
        } else {
            k.c.success
        };
        let mut sum_col = col().w_full().min_w(0.0).gap(6.0);
        for (idx, item) in opt_summary.outcomes.iter().take(10).enumerate() {
            let line = if let Some(reason) = &item.skipped_reason {
                format!("{} — skipped: {reason}", item.repo_root.display())
            } else if let Some(err) = &item.error {
                format!("{} — error: {err}", item.repo_root.display())
            } else if opt_summary.dry_run {
                format!(
                    "{} — dry-run ({})",
                    item.repo_root.display(),
                    item.commands_run.join("; ")
                )
            } else {
                format!(
                    "{} — {} -> {} (reclaimed {}, loose {} -> {})",
                    item.repo_root.display(),
                    format_bytes_localized(lang, item.before_git_bytes),
                    format_bytes_localized(lang, item.after_git_bytes),
                    format_bytes_localized(lang, item.reclaimed_bytes),
                    item.loose_before,
                    item.loose_after,
                )
            };
            sum_col = sum_col.child(
                text(line)
                    .key(format!("git-optimize-outcome-{idx}"))
                    .font(theme.ty_mono_path)
                    .color(k.c.text_base)
                    .wrap(),
            );
        }
        let dismiss_btn = Button::new(tr(lang, "modal.btn_close"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::DismissGitOptimizeSummary);
            })
            .build(k)
            .key("git-optimize-summary-dismiss-btn");
        out = out.child(section_card(
            theme,
            "git-optimize-summary-card",
            tr(lang, "git_hygiene.repo.summary_title"),
            Some(tr_fmt(
                lang,
                "gui_m.dev.git_opt_summary",
                &[
                    (
                        "before",
                        &format_bytes_localized(lang, opt_summary.total_before_bytes),
                    ),
                    (
                        "after",
                        &format_bytes_localized(lang, opt_summary.total_after_bytes),
                    ),
                    (
                        "reclaimed",
                        &format_bytes_localized(lang, opt_summary.total_reclaimed_bytes),
                    ),
                    ("ok", &opt_summary.succeeded.to_string()),
                    ("skipped", &opt_summary.skipped.to_string()),
                    ("failed", &opt_summary.failed.to_string()),
                ],
            )),
            Some(accent.fg),
            Some(&glyphs::SPARKLE),
            vec![dismiss_btn],
            sum_col,
        ));
    }

    let is_scanning = state
        .visible_running_tasks()
        .iter()
        .any(|t| matches!(t.slot, TaskSlot::DevGitHygiene | TaskSlot::DevScan));

    let Some(report) = &state.git_hygiene else {
        if is_scanning {
            return out
                .child(
                    text(tr(lang, "git_hygiene.scanning_hint"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(skeleton_table_rows(
                    theme,
                    lang,
                    "git-hygiene-skeleton",
                    5,
                    reduced_motion,
                ));
        }
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanGitHygiene);
            })
            .build(k);
        return out.child(empty_state_card(
            theme,
            "git-hygiene-empty",
            &glyphs::FILE_CODE,
            Some(k.c.warning.fg),
            tr(lang, "git_hygiene.title"),
            tr(lang, "git_hygiene.empty"),
            Some(scan_cta),
        ));
    };

    if report.repos.is_empty() && report.worktrees.is_empty() {
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanGitHygiene);
            })
            .build(k);
        return out.child(empty_state_card(
            theme,
            "git-hygiene-empty",
            &glyphs::FILE_CODE,
            Some(k.c.warning.fg),
            tr(lang, "git_hygiene.title"),
            tr(lang, "git_hygiene.empty"),
            Some(scan_cta),
        ));
    }

    let reveal_lbl = tr(lang, "gui.charts.reveal_in_file_manager");
    let copy_lbl = tr(lang, "gui.cleaner.copy_path");
    let sorted_worktrees = state.sorted_git_worktrees();
    let wt_card_body = if sorted_worktrees.is_empty() {
        let refresh_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanGitHygiene);
            })
            .build(k);
        row()
            .key("git-worktrees-empty")
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .center_y()
            .child(
                text(tr(lang, "git_hygiene.worktrees_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .grow(1.0),
            )
            .child(refresh_cta)
    } else {
        let (wt_start, wt_end, wt_pager) = pagination_bar(
            theme,
            "git-worktrees",
            GuiListKind::DevGitWorktrees,
            sorted_worktrees.len(),
            state,
            dispatch,
        );
        let mut wt_col = col().w_full().min_w(0.0).gap(5.0);
        for (local_idx, wt) in sorted_worktrees[wt_start..wt_end].iter().enumerate() {
            let idx = wt_start + local_idx;
            let wt_id = wt.clean_item_id();
            let wt_id_inspect = wt_id.clone();
            let wt_id_remove = wt_id.clone();
            let path_reveal = wt.worktree_path.clone();
            let path_copy = wt.worktree_path.clone();
            let is_primary = wt.is_primary_worktree();
            let is_removable = wt.is_removable();
            let selected = is_removable && state.selected_worktree_ids.contains(&wt_id);
            let inspected = state.selected_git_repo_inspect.is_none()
                && state.selected_dev_item_id.as_deref() == Some(wt_id.as_str());
            let item_outcome = state.dev_item_outcome(&wt_id);

            let mut top = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(&wt.worktree_name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                );
            if let Some(branch) = &wt.branch {
                top = top.child(neutral_badge(theme, branch));
            }
            if is_primary {
                top = top.child(
                    status_pill(
                        theme,
                        tr(lang, "git_hygiene.badge_primary"),
                        k.c.info.fg,
                        k.c.info.bg,
                        k.c.info.border,
                    )
                    .key(format!("git-worktree-primary-{idx}")),
                );
            }
            if wt.is_locked {
                top = top.child(status_pill(
                    theme,
                    tr(lang, "git_hygiene.badge_locked"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ));
            }
            if wt.has_active_lock {
                top = top.child(
                    status_pill(
                        theme,
                        tr(lang, "git_hygiene.badge_active_lock"),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    )
                    .key(format!("git-worktree-lock-{idx}")),
                );
            }
            if !wt.active_git_pids.is_empty() {
                top = top.child(active_pids_badge(
                    theme,
                    lang,
                    wt.active_git_pids.len(),
                    format!("git-worktree-pids-{idx}"),
                ));
            }
            if wt.is_orphaned {
                top = top.child(status_pill(
                    theme,
                    tr(lang, "git_hygiene.badge_orphaned"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ));
            }
            if wt.is_stale_agent_worktree {
                top = top.child(
                    status_pill(
                        theme,
                        tr(lang, "git_hygiene.badge_stale_agent"),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    )
                    .key(format!("git-worktree-stale-agent-{idx}")),
                );
            }
            if wt.ahead_count > 0 {
                top = top.child(
                    status_pill(
                        theme,
                        format!(
                            "{} ({})",
                            tr(lang, "git_hygiene.badge_ahead"),
                            wt.ahead_count
                        ),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    )
                    .key(format!("git-worktree-ahead-{idx}")),
                );
            }
            if wt.is_dirty {
                let dirty_label = if wt.dirty_count > 0 {
                    format!(
                        "{} ({})",
                        tr(lang, "git_hygiene.badge_dirty"),
                        wt.dirty_count
                    )
                } else {
                    tr(lang, "git_hygiene.badge_dirty").to_string()
                };
                top = top.child(
                    status_pill(
                        theme,
                        dirty_label,
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    )
                    .key(format!("git-worktree-dirty-{idx}")),
                );
            } else if wt.is_unmerged && !wt.is_orphaned {
                top = top.child(
                    status_pill(
                        theme,
                        tr(lang, "git_hygiene.badge_unmerged"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    )
                    .key(format!("git-worktree-unmerged-{idx}")),
                );
            } else if !wt.is_orphaned && !is_primary {
                top = top.child(status_pill(
                    theme,
                    tr(lang, "git_hygiene.badge_clean"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ));
            }
            if let Some(outcome) = item_outcome
                && let Some(badge) = render_clean_outcome_badge(
                    theme,
                    lang,
                    outcome,
                    format!("git-worktree-outcome-{idx}"),
                )
            {
                top = top.child(badge);
            }

            let mut body = col()
                .key(format!("git-worktree-item-{idx}"))
                .role("button")
                .label(format!(
                    "{} ({})",
                    wt.worktree_name,
                    format_bytes_localized(lang, wt.size_bytes)
                ))
                .w_full()
                .min_w(0.0)
                .gap(3.0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectDevItem(wt_id_inspect.clone()));
                })
                .child(top)
                .child(
                    text(wt.worktree_path.display().to_string())
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            if let Some(outcome) = item_outcome
                && let Some(reason) = outcome.error.as_deref()
            {
                body = body.child(
                    text(reason)
                        .font(k.ty.small)
                        .color(outcome_subtitle_color(theme, outcome))
                        .wrap()
                        .w_full(),
                );
            }

            let wt_trailing = row()
                .shrink()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(format_bytes_localized(lang, wt.size_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent),
                )
                .child(
                    Button::new(tr(lang, "git_hygiene.remove_btn"))
                        .variant(if wt.is_dirty {
                            ButtonVariant::Danger
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .disabled(!is_removable)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestCleanSingleWorktree(wt_id_remove.clone()),
                            );
                        })
                        .build(k)
                        .key(format!("git-worktree-remove-{idx}")),
                );

            let card = InteractiveRow::new(
                format!("git-worktree-row-{idx}"),
                format!(
                    "{} ({})",
                    wt.worktree_name,
                    format_bytes_localized(lang, wt.size_bytes)
                ),
                body,
            )
            .selected(inspected || selected)
            .accent(if wt.is_dirty {
                k.c.danger.fg
            } else if is_primary {
                k.c.info.fg
            } else {
                k.c.success.fg
            })
            .padding(10.0, 8.0)
            .leading(
                Checkbox::new(selected)
                    .label(&wt.worktree_name)
                    .hide_label()
                    .disabled(!is_removable)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleWorktreeSelection(wt_id.clone()));
                    })
                    .build(k)
                    .key(format!("git-worktree-check-{idx}")),
            )
            .hover_action(
                IconButton::new(&glyphs::FOLDER)
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .label(reveal_lbl)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RevealPath(path_reveal.clone()));
                    })
                    .build(k),
            )
            .hover_action(
                IconButton::new(&glyphs::COPY)
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .label(copy_lbl)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyPathToClipboard(path_copy.clone()));
                    })
                    .build(k),
            )
            .trailing(wt_trailing)
            .build(theme)
            .border(
                1.0,
                if inspected || selected {
                    k.c.border_focus
                } else {
                    k.c.border_muted
                },
            );
            wt_col = wt_col.child(card);
        }
        if let Some(pager_el) = wt_pager {
            wt_col = wt_col.child(pager_el);
        }
        wt_col
    };

    out = out.child(section_card(
        theme,
        "git-worktrees-card",
        tr(lang, "git_hygiene.worktrees_card"),
        Some(tr_fmt(
            lang,
            "gui_m.dev.worktree_stats",
            &[
                (
                    "wts",
                    &tr_plural_fmt(
                        lang,
                        "gui_p.dev.worktrees_count",
                        report.worktrees.len(),
                        &[],
                    ),
                ),
                ("total", &format_bytes_localized(lang, wt_total_bytes)),
                (
                    "orphaned",
                    &format_bytes_localized(lang, report.total_orphaned_worktree_bytes),
                ),
            ],
        )),
        Some(k.c.warning.fg),
        Some(&glyphs::FILE_CODE),
        vec![],
        wt_card_body,
    ));

    let sorted_repos = state.sorted_git_repos();
    if !sorted_repos.is_empty() {
        let (repo_start, repo_end, repo_pager) = pagination_bar(
            theme,
            "git-repos",
            GuiListKind::DevGitRepos,
            sorted_repos.len(),
            state,
            dispatch,
        );
        let mut repo_col = col().w_full().min_w(0.0).gap(6.0);
        for (local_idx, repo) in sorted_repos[repo_start..repo_end].iter().enumerate() {
            let idx = repo_start + local_idx;
            let repo_path_check = repo.repo_root.clone();
            let repo_path_insp = repo.repo_root.clone();
            let repo_path_opt = repo.repo_root.clone();
            let repo_path_preset = repo.repo_root.clone();
            let path_reveal = repo.repo_root.clone();
            let path_copy = repo.repo_root.clone();
            let safe_opt = repo.is_safe_to_optimize();
            let selected = safe_opt && state.selected_git_repo_paths.contains(&repo.repo_root);
            let inspected = state.selected_git_repo_inspect.as_ref() == Some(&repo.repo_root);
            let bloated = repo.is_bloated();
            let current_preset = state.git_repo_preset(&repo.repo_root);
            let next_preset = match current_preset {
                GitRepoOptimizePreset::StandardSafe => GitRepoOptimizePreset::DeepRepack,
                GitRepoOptimizePreset::DeepRepack => GitRepoOptimizePreset::LfsPrune,
                GitRepoOptimizePreset::LfsPrune => GitRepoOptimizePreset::StandardSafe,
            };
            let preset_key = match current_preset {
                GitRepoOptimizePreset::StandardSafe => "git_hygiene.repo.preset.standard",
                GitRepoOptimizePreset::DeepRepack => "git_hygiene.repo.preset.deep",
                GitRepoOptimizePreset::LfsPrune => "git_hygiene.repo.preset.lfs",
            };

            let mut top = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    text(repo.repo_root.display().to_string())
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .shrink()
                        .min_w(0.0),
                )
                .child(status_pill(
                    theme,
                    tr(lang, "git_hygiene.badge_primary"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                ));
            if let Some(branch) = &repo.branch {
                top = top.child(neutral_badge(theme, branch));
            }
            if bloated {
                top = top.child(
                    status_pill(
                        theme,
                        tr(lang, "git_hygiene.badge_bloated"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    )
                    .key(format!("git-repo-bloated-{idx}")),
                );
            }
            if repo.has_commit_graph {
                top = top.child(neutral_badge(
                    theme,
                    tr(lang, "git_hygiene.badge_commit_graph"),
                ));
            }
            if repo.has_active_lock {
                top = top.child(status_pill(
                    theme,
                    tr(lang, "git_hygiene.badge_active_lock"),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                ));
            }
            if !repo.active_git_pids.is_empty() {
                top = top.child(active_pids_badge(
                    theme,
                    lang,
                    repo.active_git_pids.len(),
                    format!("git-repo-pids-{idx}"),
                ));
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

            let lfs_suffix = if repo.lfs_bytes > 0 {
                format!(" • lfs {}", format_bytes_localized(lang, repo.lfs_bytes))
            } else {
                String::new()
            };
            let metrics_line = tr_args(
                lang,
                "gui.dev.git_pack_packs_loose_garbage",
                &[
                    &format_bytes_localized(lang, repo.git_dir_bytes),
                    &format_bytes_localized(lang, repo.pack_bytes),
                    &repo.pack_count.to_string(),
                    &repo.loose_objects_estimate.to_string(),
                    &format_bytes_localized(lang, repo.garbage_bytes),
                    &lfs_suffix,
                ],
            );

            let mut body = col()
                .key(format!("git-repo-item-{idx}"))
                .role("button")
                .label(format!(
                    "{} ({})",
                    repo.repo_root.display(),
                    format_bytes_localized(lang, repo.git_dir_bytes)
                ))
                .w_full()
                .min_w(0.0)
                .gap(4.0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectGitRepo(repo_path_insp.clone()));
                })
                .child(top)
                .child(
                    text(metrics_line)
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .wrap(),
                );
            for rec in &repo.recommendations {
                body = body.child(text(rec).font(k.ty.small).color(k.c.text_muted).wrap());
            }

            let repo_trailing = row()
                .shrink()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .child(
                    text(format_bytes_localized(lang, repo.git_dir_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent),
                )
                .child(
                    Button::new(tr(lang, preset_key))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::SetGitRepoOptimizePreset {
                                    repo_root: repo_path_preset.clone(),
                                    preset: next_preset,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("git-repo-preset-{idx}")),
                )
                .child(
                    Button::new(tr(lang, "git_hygiene.repo.optimize_btn"))
                        .variant(if bloated {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .disabled(!safe_opt)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestOptimizeGitRepos {
                                    repo_roots: Some(vec![repo_path_opt.clone()]),
                                    dry_run: is_dry_run,
                                },
                            );
                        })
                        .build(k)
                        .key(format!("git-repo-optimize-{idx}")),
                );

            let card = InteractiveRow::new(
                format!("git-repo-row-{idx}"),
                format!(
                    "{} ({})",
                    repo.repo_root.display(),
                    format_bytes_localized(lang, repo.git_dir_bytes)
                ),
                body,
            )
            .selected(inspected || selected)
            .accent(if bloated { k.c.warning.fg } else { k.c.info.fg })
            .padding(10.0, 8.0)
            .leading(
                Checkbox::new(selected)
                    .label(repo.repo_root.display().to_string())
                    .hide_label()
                    .disabled(!safe_opt)
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::ToggleGitRepoSelection(repo_path_check.clone()),
                        );
                    })
                    .build(k)
                    .key(format!("git-repo-check-{idx}")),
            )
            .hover_action(
                IconButton::new(&glyphs::FOLDER)
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .label(reveal_lbl)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RevealPath(path_reveal.clone()));
                    })
                    .build(k),
            )
            .hover_action(
                IconButton::new(&glyphs::COPY)
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .label(copy_lbl)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyPathToClipboard(path_copy.clone()));
                    })
                    .build(k),
            )
            .trailing(repo_trailing)
            .build(theme)
            .border(
                1.0,
                if inspected || selected {
                    k.c.border_focus
                } else {
                    k.c.border_muted
                },
            );
            repo_col = repo_col.child(card);
        }
        if let Some(pager_el) = repo_pager {
            repo_col = repo_col.child(pager_el);
        }

        let select_bloated_btn = Button::new(if all_bloated_repos {
            tr(lang, "git_hygiene.deselect_all").to_string()
        } else {
            format!(
                "{} ({bloated_count})",
                tr(lang, "git_hygiene.repo.select_bloated")
            )
        })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .disabled(bloated_count == 0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleSelectBloatedGitRepos);
        })
        .build(k)
        .key("git-repos-select-bloated-btn");

        let optimize_selected_btn = Button::new(if repo_sel_count > 0 {
            format!(
                "{} ({repo_sel_count})",
                tr(lang, "git_hygiene.repo.optimize_selected_btn")
            )
        } else {
            tr(lang, "git_hygiene.repo.optimize_selected_btn").to_string()
        })
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Mini)
        .disabled(repo_sel_count == 0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::RequestOptimizeGitRepos {
                    repo_roots: None,
                    dry_run: is_dry_run,
                },
            );
        })
        .build(k)
        .key("git-repos-optimize-selected-btn");

        out = out.child(section_card(
            theme,
            "git-repos-card",
            tr(lang, "git_hygiene.repo_bloat"),
            Some(tr_fmt(
                lang,
                "gui_m.dev.repo_stats",
                &[
                    (
                        "repos",
                        &tr_plural_fmt(lang, "gui_p.dev.repos_count", report.repos.len(), &[]),
                    ),
                    (
                        "bytes",
                        &format_bytes_localized(lang, report.total_bloated_git_bytes),
                    ),
                    ("bloated", &bloated_count.to_string()),
                ],
            )),
            None,
            None,
            vec![select_bloated_btn, optimize_selected_btn],
            repo_col,
        ));
    }

    let total_dock_bytes = wt_sel_bytes.saturating_add(repo_sel_bytes);
    let dock_summary = if wt_sel_count == 0 && repo_sel_count == 0 {
        tr(lang, "git_hygiene.dock_summary_idle").to_string()
    } else {
        tr_fmt(
            lang,
            "gui_m.dev.worktree_repo_sel",
            &[
                (
                    "wt",
                    &tr_plural_fmt(lang, "gui_p.dev.worktrees_count", wt_sel_count, &[]),
                ),
                (
                    "repos",
                    &tr_plural_fmt(lang, "gui_p.dev.repos_count", repo_sel_count, &[]),
                ),
            ],
        )
    };
    let mode_track = filter_segment_track(
        theme,
        "git-hygiene-mode-bar",
        tr(lang, "delete_mode.label"),
        vec![
            FilterSegmentOption {
                key: "git-hygiene-mode-dry-run".to_string(),
                label: tr(lang, "git_hygiene.dry_run_mode").to_string(),
                count: None,
                dot_color: Some(k.c.info.fg),
                active: is_dry_run,
                action: GuiAction::SetGitHygieneDryRun(true),
            },
            FilterSegmentOption {
                key: "git-hygiene-mode-live".to_string(),
                label: tr(lang, "git_hygiene.live_mode").to_string(),
                count: None,
                dot_color: Some(k.c.success.fg),
                active: !is_dry_run,
                action: GuiAction::SetGitHygieneDryRun(false),
            },
        ],
        dispatch,
    );
    let dock = StickyActionDock::new("git-hygiene-action-dock")
        .leading(neutral_badge(theme, dock_summary))
        .leading(
            RollingText::new(
                "git-hygiene-dock-bytes-rolling",
                format_bytes_localized(lang, total_dock_bytes),
            )
            .font(theme.ty_kpi)
            .color(k.c.text_accent)
            .duration(0.38)
            .reduced_motion(reduced_motion)
            .build(k),
        )
        .center(mode_track)
        .trailing(
            Button::new(clean_wt_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .disabled(wt_sel_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanSelectedWorktrees);
                })
                .build(k)
                .key("git-hygiene-clean-wt-btn"),
        )
        .trailing(
            Button::new(tr(lang, "git_hygiene.repo.optimize_selected_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Regular)
                .disabled(repo_sel_count == 0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestOptimizeGitRepos {
                            repo_roots: None,
                            dry_run: is_dry_run,
                        },
                    );
                })
                .build(k)
                .key("git-hygiene-dock-optimize-btn"),
        )
        .build(theme)
        .role("region");

    out.child(el().w_full().h(76.0).a11y_hidden()).child(dock)
}

fn render_vm_dual_comparison_bar(
    theme: &BroomieTheme,
    lang: Language,
    idx: usize,
    physical_bytes: u64,
    apparent_bytes: u64,
    reclaimable_bytes: u64,
) -> El {
    let k = &theme.kit;
    let max_cap = physical_bytes.max(apparent_bytes).max(1);
    let apparent_frac = (apparent_bytes as f32 / max_cap as f32).clamp(0.04, 1.0);
    let phys_frac = (physical_bytes as f32 / max_cap as f32).clamp(0.0, 1.0);
    let reclaim_clamped = reclaimable_bytes.min(physical_bytes);
    let retained_bytes = physical_bytes.saturating_sub(reclaim_clamped);
    let retained_weight = (retained_bytes as f32).max(0.0);
    let reclaim_weight = (reclaim_clamped as f32).max(0.0);

    let (phys_lbl, app_lbl, reclaim_lbl) = (
        tr(lang, "gui.dev.physical_on_ssd"),
        tr(lang, "gui.dev.apparent_virtual"),
        tr(lang, "gui.dev.est_reclaimable"),
    );

    let track_bg = if theme.is_high_contrast() {
        k.c.bg_deep
    } else {
        k.c.layer_03
    };

    let mut phys_fill = row().w_frac(phys_frac.clamp(0.03, 1.0)).h(7.0).gap(1.0);
    if retained_weight > 0.0 {
        phys_fill = phys_fill.child(
            el().grow(retained_weight)
                .min_w(2.0)
                .h(7.0)
                .radius(3.0)
                .fill(k.c.info.fg),
        );
    }
    if reclaim_weight > 0.0 {
        phys_fill = phys_fill.child(
            el().grow(reclaim_weight)
                .min_w(3.0)
                .h(7.0)
                .radius(3.0)
                .fill(k.c.warning.fg),
        );
    }

    col()
        .key(format!("dev-infra-vm-dualbar-{idx}"))
        .w_full()
        .min_w(0.0)
        .gap(5.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(phys_lbl)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .w(108.0),
                )
                .child(
                    el().grow(1.0)
                        .shrink()
                        .min_w(40.0)
                        .h(7.0)
                        .radius(3.5)
                        .continuous_corners()
                        .fill(track_bg)
                        .child(phys_fill),
                )
                .child(
                    text(format_bytes_localized(lang, physical_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.info.fg),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(app_lbl)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .w(108.0),
                )
                .child(
                    el().grow(1.0)
                        .shrink()
                        .min_w(40.0)
                        .h(7.0)
                        .radius(3.5)
                        .continuous_corners()
                        .fill(track_bg)
                        .child(
                            el().w_frac(apparent_frac)
                                .h(7.0)
                                .radius(3.5)
                                .continuous_corners()
                                .fill(k.c.text_faint),
                        ),
                )
                .child(
                    text(format_bytes_localized(lang, apparent_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_muted),
                ),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(status_pill(
                    theme,
                    format!(
                        "{reclaim_lbl}: ~{}",
                        format_bytes_localized(lang, reclaimable_bytes)
                    ),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                )),
        )
}

fn render_dev_infra_tab<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    _reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let toolbar = row()
        .key("dev-infra-toolbar")
        .w_full()
        .min_w(0.0)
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
        )
        .child(
            Button::new(tr(lang, "gui_m.nix.inspect_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectNixGcRoots);
                })
                .build(k)
                .key("dev-infra-nix-btn"),
        );

    let mut out = col()
        .key("view-dev-infra")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar);

    let Some(infra) = &state.dev_infra else {
        if state.nix_gc_roots.is_some() {
            return out.child(render_nix_gcroots_card(state, theme, lang));
        }
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanDevInfra);
            })
            .build(k);
        return out.child(empty_state_card(
            theme,
            "dev-infra-empty",
            &glyphs::FILE_CODE,
            Some(theme.ecosystem_color_by_key("docker")),
            tr(lang, "dev_infra.mobile_sdk"),
            tr(lang, "dev.infra_empty_hint"),
            Some(scan_cta),
        ));
    };

    // 1. Mobile SDKs & Simulators (Xcode / Android)
    let mut mobile_col = col()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(kv_row(
            theme,
            tr(lang, "gui.dev.xcode_total"),
            tr_args(
                lang,
                "gui.dev.unavailable_sims_runtime_dmgs",
                &[
                    &format_bytes_localized(lang, infra.xcode.total_bytes),
                    &infra.xcode.unavailable_simulator_count.to_string(),
                    &infra.xcode.runtime_dmg_count.to_string(),
                ],
            ),
            true,
        ))
        .child(kv_row(
            theme,
            "Android / Gradle",
            tr_args(
                lang,
                "gui.dev.android_ndk_avd_gradle_dists",
                &[
                    &format_bytes_localized(lang, infra.android_gradle.total_bytes),
                    &infra.android_gradle.ndk_versions.len().to_string(),
                    &infra.android_gradle.avd_names.len().to_string(),
                    &infra.android_gradle.gradle_dist_count.to_string(),
                ],
            ),
            true,
        ));
    let (xcode_start, xcode_end, xcode_pager) = pagination_bar_with_page_size(
        theme,
        "dev-infra-xcode",
        GuiListKind::DevInfraXcode,
        infra.xcode.entries.len(),
        25,
        state,
        dispatch,
    );
    for (local_idx, entry) in infra.xcode.entries[xcode_start..xcode_end]
        .iter()
        .enumerate()
    {
        let idx = xcode_start + local_idx;
        mobile_col = mobile_col.child(
            row()
                .key(format!("dev-infra-xcode-{idx}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(status_pill(
                    theme,
                    "Xcode",
                    theme.ecosystem_color_by_key("xcode"),
                    k.c.layer_01,
                    theme.ecosystem_color_by_key("xcode").alpha(0.45),
                ))
                .child(text(&entry.name).font(k.ty.ui_medium).color(k.c.text_base))
                .child(spacer())
                .child(
                    text(format_bytes_localized(lang, entry.size_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent),
                ),
        );
    }
    if let Some(pager_el) = xcode_pager {
        mobile_col = mobile_col.child(pager_el);
    }
    let (ag_start, ag_end, ag_pager) = pagination_bar_with_page_size(
        theme,
        "dev-infra-android",
        GuiListKind::DevInfraAndroidGradle,
        infra.android_gradle.entries.len(),
        25,
        state,
        dispatch,
    );
    for (local_idx, entry) in infra.android_gradle.entries[ag_start..ag_end]
        .iter()
        .enumerate()
    {
        let idx = ag_start + local_idx;
        mobile_col = mobile_col.child(
            row()
                .key(format!("dev-infra-android-{idx}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(status_pill(
                    theme,
                    "Android/Gradle",
                    theme.ecosystem_color_by_key("android"),
                    k.c.layer_01,
                    theme.ecosystem_color_by_key("android").alpha(0.45),
                ))
                .child(text(&entry.name).font(k.ty.ui_medium).color(k.c.text_base))
                .child(spacer())
                .child(
                    text(format_bytes_localized(lang, entry.size_bytes))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent),
                ),
        );
    }
    if let Some(pager_el) = ag_pager {
        mobile_col = mobile_col.child(pager_el);
    }
    out = out.child(section_card(
        theme,
        "dev-infra-mobile-card",
        tr(lang, "dev_infra.mobile_sdk"),
        None,
        Some(theme.ecosystem_color_by_key("xcode")),
        None,
        vec![],
        mobile_col,
    ));

    // 2. Hardlink-Aware Toolchains
    let mut tc_col = col().w_full().min_w(0.0).gap(6.0).child(kv_row(
        theme,
        tr(lang, "gui.dev.toolchains_cas"),
        tr_args(
            lang,
            "gui.dev.dedup_apparent_saved",
            &[
                &format_bytes_localized(lang, infra.toolchains.total_dedup_bytes),
                &format_bytes_localized(lang, infra.toolchains.total_apparent_bytes),
                &format_bytes_localized(lang, infra.toolchains.total_hardlink_saved_bytes),
            ],
        ),
        true,
    ));
    let (tc_start, tc_end, tc_pager) = pagination_bar_with_page_size(
        theme,
        "dev-infra-toolchains",
        GuiListKind::DevInfraToolchains,
        infra.toolchains.entries.len(),
        25,
        state,
        dispatch,
    );
    for (local_idx, tc) in infra.toolchains.entries[tc_start..tc_end]
        .iter()
        .enumerate()
    {
        let idx = tc_start + local_idx;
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
                    text(tr_args(
                        lang,
                        "gui.dev.dedup_saved",
                        &[
                            &format_bytes_localized(lang, tc.dedup_bytes),
                            &format_bytes_localized(lang, tc.hardlink_saved_bytes),
                        ],
                    ))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
                ),
        );
    }
    if let Some(pager_el) = tc_pager {
        tc_col = tc_col.child(pager_el);
    }
    out = out.child(section_card(
        theme,
        "dev-infra-toolchains-card",
        tr(lang, "gui.dev.toolchains_hardlink_cas"),
        None,
        Some(theme.ecosystem_color_by_key("brew")),
        None,
        vec![],
        tc_col,
    ));

    // 3. Containers
    let mut c_col = col().w_full().min_w(0.0).gap(6.0).child(kv_row(
        theme,
        tr(lang, "gui.dev.reclaimable"),
        tr_args(
            lang,
            "gui.dev.images_containers_volumes_buildkit",
            &[
                &format_bytes_localized(lang, infra.containers.total_reclaimable_bytes),
                &format_bytes_localized(lang, infra.containers.images_reclaimable_bytes),
                &format_bytes_localized(lang, infra.containers.containers_reclaimable_bytes),
                &format_bytes_localized(lang, infra.containers.volumes_reclaimable_bytes),
                &format_bytes_localized(lang, infra.containers.buildx_reclaimable_bytes),
            ],
        ),
        true,
    ));
    if !infra.containers.inactive_buildx_builders.is_empty() {
        c_col = c_col.child(kv_row(
            theme,
            tr(lang, "gui.dev.inactive_buildx"),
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
        Some(theme.ecosystem_color_by_key("docker")),
        None,
        vec![],
        c_col,
    ));

    // 4. VM Disk Images & Guided Compaction (Physical vs Apparent Dual Comparison Bar)
    let mut vm_col = col().w_full().min_w(0.0).gap(8.0).child(kv_row(
        theme,
        tr(lang, "gui.dev.vm_disks_total"),
        tr_args(
            lang,
            "gui.dev.physical_apparent",
            &[
                &format_bytes_localized(lang, infra.vm_disks.total_physical_bytes),
                &format_bytes_localized(lang, infra.vm_disks.total_apparent_bytes),
            ],
        ),
        true,
    ));
    let (vm_start, vm_end, vm_pager) = pagination_bar_with_page_size(
        theme,
        "dev-infra-vms",
        GuiListKind::DevInfraVmDisks,
        infra.vm_disks.disks.len(),
        25,
        state,
        dispatch,
    );
    for (local_idx, disk) in infra.vm_disks.disks[vm_start..vm_end].iter().enumerate() {
        let idx = vm_start + local_idx;
        let mut dbox = col()
            .key(format!("dev-infra-vm-{idx}"))
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(8.0)
            .radius(k.radius.md)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(text(&disk.label).font(k.ty.ui_medium).color(k.c.text_base))
                    .child(status_pill(
                        theme,
                        &disk.compaction_plan.tool,
                        theme.ecosystem_color_by_key("docker"),
                        k.c.layer_01,
                        theme.ecosystem_color_by_key("docker").alpha(0.45),
                    ))
                    .child(spacer())
                    .child(
                        text(tr_args(
                            lang,
                            "gui.dev.phys_app",
                            &[
                                &format_bytes_localized(lang, disk.physical_bytes),
                                &format_bytes_localized(lang, disk.apparent_bytes),
                            ],
                        ))
                        .font(theme.ty_mono_num)
                        .color(k.c.text_accent),
                    ),
            )
            .child(render_vm_dual_comparison_bar(
                theme,
                lang,
                idx,
                disk.physical_bytes,
                disk.apparent_bytes,
                disk.reclaimable_estimate_bytes,
            ))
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
            dbox = dbox.child(copyable_command_box_localized(
                theme,
                lang,
                &format!("vm-compact-cmd-{idx}-{c_idx}"),
                cmd,
                tr(lang, "gui.dev.compaction_command_copied"),
                dispatch,
            ));
        }
        vm_col = vm_col.child(dbox);
    }
    if let Some(pager_el) = vm_pager {
        vm_col = vm_col.child(pager_el);
    }

    out = out.child(section_card(
        theme,
        "dev-infra-vm-card",
        tr(lang, "dev_infra.vm_disks"),
        Some(tr(lang, "dev_infra.compact_guide").to_string()),
        Some(theme.ecosystem_color_by_key("vm")),
        None,
        vec![],
        vm_col,
    ));

    out.child(render_nix_gcroots_card(state, theme, lang))
}

fn format_nix_pin_kind_label(kind: NixGcRootPinKind) -> &'static str {
    match kind {
        NixGcRootPinKind::Direnv => ".direnv",
        NixGcRootPinKind::Devenv => ".devenv",
        NixGcRootPinKind::Devbox => ".devbox",
        NixGcRootPinKind::Lorri => "lorri",
        NixGcRootPinKind::ResultSymlink => "result",
        NixGcRootPinKind::Other => "other",
    }
}

fn render_nix_gcroots_card(state: &GuiState, theme: &BroomieTheme, lang: Language) -> El {
    let k = &theme.kit;
    let mut body = col().w_full().min_w(0.0).gap(6.0);
    let Some(nix) = &state.nix_gc_roots else {
        body = body.child(
            text(tr(lang, "gui_m.nix.empty"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
        return section_card(
            theme,
            "dev-infra-nix-gcroots-card",
            tr(lang, "gui_m.nix.title"),
            None,
            Some(theme.ecosystem_color_by_key("nix")),
            None,
            vec![],
            body,
        );
    };

    body = body.child(kv_row(
        theme,
        tr(lang, "gui_m.nix.title"),
        tr_fmt(
            lang,
            "gui_m.nix.summary",
            &[
                ("count", &nix.pins.len().to_string()),
                (
                    "bytes",
                    &format_bytes_localized(lang, nix.total_pinned_store_bytes),
                ),
                ("dangling", &nix.dangling_pins.to_string()),
            ],
        ),
        true,
    ));

    if nix.pins.is_empty() {
        body = body.child(
            text(tr(lang, "gui_m.nix.none_found"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    } else {
        for (idx, pin) in nix.pins.iter().take(25).enumerate() {
            let kind_lbl = format_nix_pin_kind_label(pin.pin_kind);
            let proj_lbl = pin
                .project_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| pin.target_path.display().to_string());
            let mut pin_row = row()
                .key(format!("dev-infra-nix-pin-{idx}"))
                .w_full()
                .min_w(0.0)
                .padding(6.0)
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(status_pill(
                    theme,
                    kind_lbl,
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                ))
                .child(
                    text(proj_lbl)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap(),
                );
            if !pin.target_exists {
                pin_row = pin_row.child(status_pill(
                    theme,
                    tr(lang, "gui_m.nix.dangling"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                ));
            }
            pin_row = pin_row.child(spacer()).child(
                text(format_bytes_localized(lang, pin.store_bytes))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
            );
            body = body.child(pin_row);
            body = body.child(
                text(&pin.explanation)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        }
    }

    section_card(
        theme,
        "dev-infra-nix-gcroots-card",
        tr(lang, "gui_m.nix.title"),
        None,
        Some(theme.ecosystem_color_by_key("nix")),
        None,
        vec![],
        body,
    )
}

fn render_dev_group<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    title: &str,
    group_items: &[(usize, &CleanItem)],
    max_bytes: u64,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let lang = state.active_lang();
    let total_bytes: u64 = group_items
        .iter()
        .fold(0u64, |acc, (_, i)| acc.saturating_add(i.size_bytes));
    let rows_col = render_dev_item_rows(state, theme, group_items, max_bytes, dispatch);

    section_card(
        theme,
        &format!("dev-group-{}", title.to_ascii_lowercase().replace(' ', "-")),
        title,
        Some(tr_plural_fmt(
            lang,
            "gui_p.dev.items_bytes_parens",
            group_items.len(),
            &[("bytes", &format_bytes_localized(lang, total_bytes))],
        )),
        None,
        None,
        vec![],
        rows_col,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_dev_collapsible_group<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    group: &DevCacheGroup<'_>,
    is_collapsed: bool,
    visible_items: &[(usize, &CleanItem)],
    max_item_bytes: u64,
    max_group_bytes: u64,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let slug = group.group_key.clone();
    let accent_color = group
        .accent_ecosystem
        .map(|eco| ecosystem_accent_color(theme, eco))
        .unwrap_or(k.c.info.fg);
    let group_ratio = (group.total_bytes as f32 / max_group_bytes.max(1) as f32).clamp(0.0, 1.0);
    let all_in_group_selected = state.are_all_dev_group_items_selected(group);

    let count_text = tr_plural_fmt(lang, "gui_p.items", group.items.len(), &[]);

    let key_toggle = group.group_key.clone();
    let mut toggle_header = row()
        .key(format!("dev-group-toggle-{slug}"))
        .role("button")
        .label(tr_fmt(
            lang,
            "gui_m.dev.group_count_bytes",
            &[
                ("label", &group.label),
                ("count", &count_text),
                ("bytes", &format_bytes_localized(lang, group.total_bytes)),
            ],
        ))
        .grow(1.0)
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .py(2.0)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::ToggleDevGroupCollapsed(key_toggle.clone()),
            );
        })
        .child(
            text(if is_collapsed { "▸" } else { "▾" })
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );

    if group.accent_ecosystem.is_some() {
        toggle_header = toggle_header.child(el().w(8.0).h(8.0).radius(4.0).fill(accent_color));
    }

    toggle_header = toggle_header
        .child(
            text(&group.label)
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .wrap()
                .shrink(),
        )
        .child(neutral_badge(theme, count_text).key(format!("dev-group-count-{slug}")));

    if group.selected_count > 0 {
        let sel_label = tr_args(
            lang,
            "gui.dev.selected_2",
            &[
                &group.selected_count.to_string(),
                &format_bytes_localized(lang, group.selected_bytes),
            ],
        );
        toggle_header = toggle_header.child(status_pill(
            theme,
            sel_label,
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    toggle_header = toggle_header
        .child(spacer())
        .child(el().w(96.0).min_w(60.0).child(render_single_progress_bar(
            theme,
            group_ratio,
            accent_color,
        )))
        .child(
            text(format_bytes_localized(lang, group.total_bytes))
                .font(theme.ty_mono_num)
                .color(k.c.text_accent),
        );

    let key_select = group.group_key.clone();
    let header_bar = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .child(toggle_header)
        .child(
            Button::new(tr(
                lang,
                if all_in_group_selected {
                    "dev.group.deselect"
                } else {
                    "dev.group.select"
                },
            ))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleSelectDevGroup(key_select.clone()));
            })
            .build(k)
            .key(format!("dev-group-select-{slug}")),
        );

    let mut card_body = col()
        .key(format!("dev-group-{slug}"))
        .w_full()
        .min_w(0.0)
        .padding(12.0)
        .gap(10.0)
        .child(header_bar);

    if !is_collapsed && !visible_items.is_empty() {
        let rows_inner =
            render_dev_item_rows(state, theme, visible_items, max_item_bytes, dispatch);
        card_body = card_body.child(rows_inner);
    }

    apply_card_surface(card_body, theme, k.radius.md)
}

fn render_dev_item_rows<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    group_items: &[(usize, &CleanItem)],
    max_bytes: u64,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let mut rows_col = col().w_full().min_w(0.0).gap(5.0);

    let reveal_lbl = tr(lang, "gui.charts.reveal_in_file_manager");
    let copy_lbl = tr(lang, "gui.cleaner.copy_path");

    for &(idx, item) in group_items {
        let id_inspect = item.id.clone();
        let id_check = item.id.clone();
        let id_elev = item.id.clone();
        let path_reveal = item.path.clone();
        let path_copy = item.path.clone();
        let checked = state.is_item_selected(&item.id);
        let inspected = state.selected_dev_item_id.as_deref() == Some(item.id.as_str());
        let ratio = (item.size_bytes as f32 / max_bytes.max(1) as f32).clamp(0.0, 1.0);
        let activity_str = localized_activity(lang, item.activity.as_ref());
        let eco = classify_dev_ecosystem(item);
        let eco_color = ecosystem_accent_color(theme, eco);
        let cli_preview = format_clean_method_preview(item);

        let item_outcome = state.dev_item_outcome(&item.id);
        let mut title_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                text(&item.label)
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .shrink(),
            )
            .child(ecosystem_badge(
                theme,
                lang,
                eco,
                format!("dev-item-eco-{idx}"),
            ))
            .child(if cli_preview.is_some() {
                status_pill(
                    theme,
                    tr(lang, "dev.method.cli"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                )
            } else {
                let method_key = match state.dev_deletion_mode {
                    DeletionMode::Permanent => "delete_mode.permanent",
                    DeletionMode::Shred => "delete_mode.shred",
                    DeletionMode::DryRun => "delete_mode.dry_run",
                    DeletionMode::Trash => "dev.method.trash",
                };
                status_pill(
                    theme,
                    tr(lang, method_key),
                    k.c.text_muted,
                    k.c.layer_01,
                    k.c.border_weak,
                )
            })
            .child(risk_badge(theme, lang, item.risk));
        if let Some(act) = &item.activity {
            title_row = title_row.child(staleness_temperature_pill(
                theme,
                lang,
                act,
                format!("dev-item-staleness-{idx}"),
            ));
        }
        if !item.active_pids.is_empty()
            && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
        {
            title_row = title_row.child(active_pids_badge(
                theme,
                lang,
                item.active_pids.len(),
                format!("dev-active-pids-{idx}"),
            ));
        }
        if let Some(outcome) = item_outcome
            && let Some(badge) =
                render_clean_outcome_badge(theme, lang, outcome, format!("dev-item-outcome-{idx}"))
        {
            title_row = title_row.child(badge);
        }

        let base_detail = if let Some(cmd) = &cli_preview {
            format!("{cmd} • {}", item.path.display())
        } else {
            format!(
                "{} • {}",
                localized_cleaner_category(lang, item.category),
                item.path.display()
            )
        };
        let (subtitle, subtitle_color) = if let Some(outcome) = item_outcome
            && let Some(reason) = outcome.error.as_deref()
        {
            (
                format!("{reason} • {base_detail}"),
                outcome_subtitle_color(theme, outcome),
            )
        } else {
            (base_detail, k.c.text_muted)
        };

        let inspect_body = col()
            .key(format!("dev-item-{idx}"))
            .role("button")
            .label(format!(
                "{} [{}] ({}) [{activity_str}]",
                item.label,
                tr(lang, eco.i18n_key()),
                format_bytes_localized(lang, item.size_bytes),
            ))
            .w_full()
            .min_w(0.0)
            .gap(5.0)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectDevItem(id_inspect.clone()));
            })
            .child(title_row)
            .child(render_single_progress_bar(theme, ratio, eco_color))
            .child(
                text(subtitle)
                    .font(theme.ty_mono_path)
                    .color(subtitle_color)
                    .wrap()
                    .w_full(),
            );

        let mut trailing = row().shrink().min_w(0.0).gap(8.0).center_y().child(
            text(format_bytes_localized(lang, item.size_bytes))
                .font(theme.ty_mono_num)
                .color(k.c.text_accent),
        );
        if item.requires_elevation.is_some() {
            trailing = trailing.child(
                Button::new(tr(lang, "gui.cleaner.elevate_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::LOCK)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestElevateItem(id_elev.clone()));
                    })
                    .build(k),
            );
        }

        let outer = InteractiveRow::new(
            format!("dev-row-{idx}"),
            format!(
                "{} ({})",
                item.label,
                format_bytes_localized(lang, item.size_bytes)
            ),
            inspect_body,
        )
        .selected(inspected || checked)
        .accent(eco_color)
        .padding(10.0, 9.0)
        .leading(
            Checkbox::new(checked)
                .label(&item.label)
                .hide_label()
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleCleanItem(id_check.clone()));
                })
                .build(k)
                .key(format!("dev-item-check-{idx}")),
        )
        .hover_action(
            IconButton::new(&glyphs::FOLDER)
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .label(reveal_lbl)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RevealPath(path_reveal.clone()));
                })
                .build(k),
        )
        .hover_action(
            IconButton::new(&glyphs::COPY)
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .label(copy_lbl)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyPathToClipboard(path_copy.clone()));
                })
                .build(k),
        )
        .trailing(trailing)
        .build(theme)
        .border(
            1.0,
            if inspected {
                k.c.border_focus
            } else if checked {
                eco_color.alpha(0.55)
            } else {
                k.c.border_muted
            },
        );

        rows_col = rows_col.child(outer);
    }

    rows_col
}

pub(super) fn render_dev_clean_report_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if !state.dev_clean_report_visible {
        return None;
    }
    let summary = state.dev_clean_report.as_ref()?;
    let k = &theme.kit;
    let lang = state.active_lang();
    let freed_str = format_bytes_localized(lang, summary.freed_bytes);

    let role = if summary.mode == DeletionMode::DryRun {
        k.c.info
    } else if summary.failed_count > 0 {
        k.c.danger
    } else if summary.skipped_count > 0 {
        k.c.warning
    } else {
        k.c.success
    };

    let mode_label = localized_deletion_mode(lang, summary.mode);
    let toggle_label = if state.dev_clean_report_expanded {
        tr(lang, "dev.clean_report.hide_details").to_string()
    } else {
        format!(
            "{} ({})",
            tr(lang, "dev.clean_report.show_details"),
            summary.outcomes.len()
        )
    };

    let header = row()
        .key("dev-clean-report-header")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "dev.clean_report.title"))
                .font(k.ty.ui_medium)
                .color(role.fg),
        )
        .child(status_pill(
            theme,
            mode_label,
            role.fg,
            role.bg,
            role.border,
        ))
        .child(
            status_pill(
                theme,
                format!("{freed_str} {}", tr(lang, "dev.clean_report.freed")),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("dev-clean-report-freed"),
        )
        .child(
            neutral_badge(
                theme,
                format!(
                    "{}: {} • {}: {} • {}: {}",
                    tr(lang, "dev.clean_report.cleaned"),
                    summary.succeeded_count,
                    tr(lang, "dev.clean_report.skipped"),
                    summary.skipped_count,
                    tr(lang, "dev.clean_report.failed"),
                    summary.failed_count
                ),
            )
            .key("dev-clean-report-counts"),
        )
        .child(spacer())
        .child(
            Button::new(toggle_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleDevCleanReportDetails);
                })
                .build(k)
                .key("dev-clean-report-toggle-btn"),
        )
        .child(
            Button::new(tr(lang, "dev.clean_report.dismiss"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::DismissDevCleanReport);
                })
                .build(k)
                .key("dev-clean-report-dismiss-btn"),
        );

    let mut card = col()
        .key("dev-clean-report-card")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(role.bg)
        .border(1.0, role.border)
        .child(header);

    if state.dev_clean_report_expanded && !summary.outcomes.is_empty() {
        let mut list = col().w_full().min_w(0.0).gap(6.0);
        for (idx, outcome) in summary.outcomes.iter().enumerate() {
            let meta = state.dev_clean_report_meta.get(&outcome.item_id);
            let label = meta
                .map(|m| m.label.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    outcome
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| outcome.path.display().to_string())
                });
            let cmd_display = meta.and_then(|m| m.command_display.as_deref());
            let is_vacuum = meta.is_some_and(|m| m.is_sqlite_vacuum);
            let pre_bytes = meta.map_or(outcome.size_bytes, |m| m.pre_clean_bytes);

            let is_skipped = outcome.outcome.eq_ignore_ascii_case("skipped")
                || outcome.outcome.eq_ignore_ascii_case("alreadydataless");
            let is_dry = outcome.outcome.eq_ignore_ascii_case("dryrun");
            let is_failed = outcome.outcome.eq_ignore_ascii_case("failed")
                || (outcome.error.is_some() && !is_skipped && !is_dry);

            let (badge_label, badge_fg, badge_bg, badge_border) = if is_dry {
                (
                    tr(lang, "dev.clean_report.badge_dry_run"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                )
            } else if is_failed {
                (
                    tr(lang, "dev.clean_report.failed"),
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                )
            } else if is_skipped {
                (
                    tr(lang, "dev.clean_report.skipped"),
                    k.c.warning.fg,
                    k.c.warning.bg,
                    k.c.warning.border,
                )
            } else if cmd_display.is_some() {
                (
                    tr(lang, "dev.clean_report.badge_cmd"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                )
            } else if is_vacuum {
                (
                    tr(lang, "dev.clean_report.badge_vacuumed"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                )
            } else if outcome.outcome.eq_ignore_ascii_case("trashed") {
                (
                    tr(lang, "dev.clean_report.badge_trashed"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                )
            } else {
                (
                    tr(lang, "dev.clean_report.badge_deleted"),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                )
            };

            let size_summary = if is_failed || is_skipped {
                format!(
                    "{} ({})",
                    format_bytes_localized(lang, outcome.size_bytes),
                    tr(lang, "dev.clean_report.unchanged")
                )
            } else if is_dry {
                format_bytes_localized(lang, outcome.size_bytes)
            } else if pre_bytes > 0 && outcome.size_bytes != pre_bytes {
                format!(
                    "{} {} / {}",
                    format_bytes_localized(lang, outcome.size_bytes),
                    tr(lang, "dev.clean_report.freed"),
                    format_bytes_localized(lang, pre_bytes)
                )
            } else {
                format!(
                    "{} {}",
                    format_bytes_localized(lang, outcome.size_bytes),
                    tr(lang, "dev.clean_report.freed")
                )
            };

            let target_line = match cmd_display {
                Some(cmd) if !outcome.path.as_os_str().is_empty() => {
                    format!("$ {cmd}  •  {}", outcome.path.display())
                }
                Some(cmd) => format!("$ {cmd}"),
                None => outcome.path.display().to_string(),
            };

            let mut item_card =
                col()
                    .key(format!("dev-clean-report-row-{idx}"))
                    .w_full()
                    .min_w(0.0)
                    .padding(8.0)
                    .gap(4.0)
                    .radius(k.radius.xs)
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.border_muted)
                    .child(
                        row()
                            .w_full()
                            .min_w(0.0)
                            .gap(6.0)
                            .center_y()
                            .flex_wrap()
                            .child(
                                status_pill(theme, badge_label, badge_fg, badge_bg, badge_border)
                                    .key(format!("dev-clean-report-badge-{idx}")),
                            )
                            .child(
                                text(label)
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_base)
                                    .wrap()
                                    .grow(1.0),
                            )
                            .child(text(size_summary).font(theme.ty_mono_num).color(
                                if is_failed {
                                    k.c.danger.fg
                                } else if is_skipped {
                                    k.c.warning.fg
                                } else {
                                    k.c.text_accent
                                },
                            )),
                    )
                    .child(
                        text(target_line)
                            .font(theme.ty_mono_path)
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full(),
                    );

            if let Some(err) = outcome.error.as_deref() {
                item_card = item_card.child(
                    text(err)
                        .font(k.ty.small)
                        .color(outcome_subtitle_color(theme, outcome))
                        .wrap()
                        .w_full(),
                );
            }

            list = list.child(item_card);
        }

        card = card.child(
            col()
                .key("dev-clean-report-list")
                .w_full()
                .min_w(0.0)
                .max_h(260.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .scroll_bar(k)
                .child(list),
        );
    }

    Some(card)
}
