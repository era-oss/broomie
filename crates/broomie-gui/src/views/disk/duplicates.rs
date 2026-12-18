use broomie_core::DeletionMode;
use broomie_core::analyzer::{
    DedupeAction, MediaDiffBadge, MediaKind, SmartSelectStrategy,
    compute_group_media_diff_badges_with_quality,
};
use broomie_i18n::{tr, tr_args, tr_fmt};
use rune::{El, SurfaceFit, Tx, col, el, row, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant, MenuEntry,
    MenuItem, glyphs,
};

use crate::components::celebration::render_section_post_clean_impact;
use crate::components::filter_bar::{
    FilterSegmentOption, FilterToolbar, filter_popover_chip_grid, filter_popover_footer,
    filter_popover_section, filter_popover_trigger, filter_segment_track, is_filter_menu_open,
    tools_overflow_menu,
};
use crate::components::inspector::{
    StickyActionDock, deletion_mode_pills_compact_keyed, empty_state, kv_row, neutral_badge,
    render_trash_pending_callout, risk_badge, section_card, status_pill,
};
use crate::state::disk::media_smart_strategy_i18n_key;
use crate::state::{DupesMode, GuiAction, GuiListKind, GuiState, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::views::{pagination_bar, pagination_bar_with_page_size};
use crate::widgets::GuiHost;

use super::HAMMING_PRESETS;

pub(super) fn render_dupes_hygiene<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    _reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mode_opts: Vec<FilterSegmentOption> = DupesMode::ALL
        .iter()
        .enumerate()
        .map(|(idx, &m)| FilterSegmentOption {
            key: format!("disk-dupes-mode-{idx}"),
            label: tr(lang, m.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active: state.dupes_mode == m,
            action: GuiAction::SetDupesMode(m),
        })
        .collect();
    let mode_track = filter_segment_track(
        theme,
        "disk-dupes-mode-track",
        tr(lang, "gui.filter.title"),
        mode_opts,
        dispatch,
    );

    let mut dupes_ft =
        FilterToolbar::new("disk-dupes-filter-toolbar", tr(lang, "gui.filter.title"))
            .leading(mode_track);

    if state.dupes_mode == DupesMode::Exact {
        dupes_ft = dupes_ft
            .trailing(
                Button::new(tr(lang, "gui.disk.scan_exact_blake3"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanExactDuplicates);
                    })
                    .build(k),
            )
            .trailing(tools_overflow_menu(
                theme,
                "disk-dupes-tools-menu",
                "disk-dupes-tools-trigger",
                tr(lang, "gui.filter.more_tools"),
                vec![
                    MenuEntry::item(
                        MenuItem::new(tr(lang, "dedupe.action_reflink"))
                            .key("disk-dupes-menu-reflink")
                            .disabled(state.selected_dupe_paths.is_empty())
                            .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CloseFilterMenu);
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestDedupeZeroLoss {
                                        action: DedupeAction::Reflink,
                                    },
                                );
                            }),
                    ),
                    MenuEntry::item(
                        MenuItem::new(tr(lang, "dedupe.action_extent"))
                            .key("disk-dupes-menu-extent")
                            .disabled(state.selected_dupe_paths.is_empty())
                            .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::CloseFilterMenu);
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestDedupeZeroLoss {
                                        action: DedupeAction::ExtentDedupe,
                                    },
                                );
                            }),
                    ),
                ],
                is_filter_menu_open(state, "disk-dupes-tools-menu"),
                layer,
                dispatch,
            ));
    } else if state.dupes_mode == DupesMode::Media {
        let dist_opts: Vec<FilterSegmentOption> = HAMMING_PRESETS
            .iter()
            .map(|&dist| FilterSegmentOption {
                key: format!("disk-media-hamming-{dist}"),
                label: dist.to_string(),
                count: None,
                dot_color: None,
                active: state.media_max_distance == dist,
                action: GuiAction::SetMediaMaxDistance(dist),
            })
            .collect();
        let media_filter_active_count = state.media_filter_active_count();
        let media_pop_body = col()
            .w_full()
            .min_w(0.0)
            .gap(12.0)
            .child(filter_popover_section(
                theme,
                tr(lang, "gui.disk.max_hamming"),
                filter_popover_chip_grid(theme, "disk-media-hamming-grid", dist_opts, dispatch),
            ))
            .child(
                Checkbox::new(state.media_include_video)
                    .label(tr(lang, "gui.disk.include_video"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleMediaIncludeVideo);
                    })
                    .build(k),
            )
            .child(filter_popover_footer(
                theme,
                lang,
                media_filter_active_count > 0,
                GuiAction::ResetMediaDuplicateFilters,
                dispatch,
            ));
        dupes_ft = dupes_ft
            .leading(filter_popover_trigger(
                theme,
                "disk-media-filter-popover",
                "disk-media-filter-trigger",
                tr(lang, "gui.filter.button"),
                tr(lang, "gui.filter.title"),
                media_filter_active_count,
                is_filter_menu_open(state, "disk-media-filter-popover"),
                media_pop_body,
                layer,
                dispatch,
            ))
            .trailing(
                Button::new(tr(lang, "gui.disk.scan_media_duplicates"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ScanMediaDuplicates);
                    })
                    .build(k)
                    .key("disk-media-scan-btn"),
            );
    }

    let mode_bar = dupes_ft.build(theme);

    let dupes_card = match state.dupes_mode {
        DupesMode::Exact => {
            let reflink_btn = Button::new(tr(lang, "dedupe.action_reflink"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.selected_dupe_paths.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestDedupeZeroLoss {
                            action: DedupeAction::Reflink,
                        },
                    );
                })
                .build(k)
                .key("disk-dupes-reflink-btn");
            let extent_btn = Button::new(tr(lang, "dedupe.action_extent"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(state.selected_dupe_paths.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestDedupeZeroLoss {
                            action: DedupeAction::ExtentDedupe,
                        },
                    );
                })
                .build(k)
                .key("disk-dupes-extent-btn");
            let hardlink_btn = Button::new(tr(lang, "dedupe.action_hardlink"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(state.selected_dupe_paths.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestDedupeZeroLoss {
                            action: DedupeAction::Hardlink,
                        },
                    );
                })
                .build(k)
                .key("disk-dupes-hardlink-btn");
            let mut body = if let Some(rep) = &state.duplicates {
                let mut gcol = col().w_full().gap(6.0).child(
                    text(tr(lang, "dedupe.reflink_desc"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                );
                let (d_start, d_end, d_pager) = pagination_bar(
                    theme,
                    "disk-exact-dupes",
                    GuiListKind::DiskExactDupes,
                    rep.groups.len(),
                    state,
                    dispatch,
                );
                for (gi, grp) in rep.groups[d_start..d_end].iter().enumerate() {
                    let mut paths_col = col().w_full().gap(4.0);
                    let keep_prefix = format!("{} ", tr(lang, "disk.dupe_keep_tag"));
                    for (pi, p) in grp.paths.iter().enumerate() {
                        let p_clone = p.clone();
                        let checked = state.selected_dupe_paths.contains(p);
                        paths_col = paths_col.child(
                            Checkbox::new(checked)
                                .label(format!(
                                    "{}{}",
                                    if pi == 0 { keep_prefix.as_str() } else { "" },
                                    p.display()
                                ))
                                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::ToggleExactDuplicate(p_clone.clone()),
                                    );
                                })
                                .build(k),
                        );
                    }
                    gcol = gcol.child(section_card(
                        theme,
                        &format!("exact-dupe-grp-{}", d_start + gi),
                        tr_args(
                            lang,
                            "gui.disk.group_wasted",
                            &[&format_bytes_localized(lang, grp.wasted_bytes)],
                        ),
                        None,
                        None,
                        None,
                        vec![],
                        paths_col,
                    ));
                }
                if let Some(pager) = d_pager {
                    gcol = gcol.child(pager);
                }
                gcol
            } else {
                empty_state(
                    theme,
                    "exact-dupes-empty",
                    tr(lang, "gui.disk.dupes_exact"),
                    tr(lang, "gui.disk.scan_for_byte_identical_blake3"),
                )
            };
            if let Some(dedupe) = &state.last_zero_loss_dedupe {
                body = col()
                    .w_full()
                    .gap(6.0)
                    .child(status_pill(
                        theme,
                        tr_args(
                            lang,
                            "gui.disk.ok_skipped_failed",
                            &[
                                tr(lang, "dedupe.reclaimed_zero_loss"),
                                &format_bytes_localized(lang, dedupe.total_reclaimed_bytes),
                                &dedupe.succeeded_count.to_string(),
                                &dedupe.skipped_unsupported_count.to_string(),
                                &dedupe.failed_count.to_string(),
                            ],
                        ),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    ))
                    .child(body);
            }
            section_card(
                theme,
                "disk-exact-dupes",
                tr(lang, "gui.disk.dupes_exact"),
                None,
                None,
                None,
                vec![reflink_btn, extent_btn, hardlink_btn],
                body,
            )
        }
        DupesMode::Media => {
            let mut mcol = col().w_full().gap(8.0);
            if let Some(rep) = &state.media_duplicates {
                mcol = mcol.child(
                    row().w_full().gap(8.0).flex_wrap().center_y().child(
                        text(tr_args(
                            lang,
                            "gui.disk.groups_reclaimable_images_audio_vide",
                            &[
                                &rep.groups.len().to_string(),
                                &format_bytes_localized(lang, rep.total_wasted_bytes),
                                &rep.scanned_images.to_string(),
                                &rep.scanned_audio.to_string(),
                                &rep.scanned_video.to_string(),
                                &rep.cache_hits.to_string(),
                            ],
                        ))
                        .key("disk-media-summary")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                    ),
                );
                if rep.video_skipped_no_ffmpeg {
                    mcol = mcol.child(status_pill(
                        theme,
                        tr(lang, "gui.disk.video_similarity_skipped_ffmpeg_not"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ));
                }

                // Media Dupes 2.0: Explicit "Select Similars" rules + "Select all non-keep" + Thumbnail loader
                let strategies = [
                    (
                        SmartSelectStrategy::LowestResolution,
                        "media_dupes.rule_lowest_res",
                    ),
                    (
                        SmartSelectStrategy::SmallestSize,
                        "media_dupes.rule_smallest",
                    ),
                    (
                        SmartSelectStrategy::OldestModified,
                        "media_dupes.rule_oldest",
                    ),
                    (
                        SmartSelectStrategy::NewestModified,
                        "media_dupes.rule_newest",
                    ),
                    (
                        SmartSelectStrategy::PathPriority,
                        "media_dupes.rule_path_prio",
                    ),
                ];
                let mut select_bar = row()
                    .key("disk-media-select-similars-bar")
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        text(tr(lang, "media_dupes.select_similars_label"))
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    );
                for (sidx, (strategy, key_str)) in strategies.into_iter().enumerate() {
                    let active = state.media_smart_strategy == strategy;
                    select_bar = select_bar.child(
                        Button::new(tr(lang, key_str))
                            .variant(if active {
                                ButtonVariant::Submit
                            } else {
                                ButtonVariant::Outline
                            })
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SelectMediaSimilars(strategy));
                            })
                            .build(k)
                            .key(format!("disk-media-rule-{sidx}")),
                    );
                }
                select_bar = select_bar
                    .child(
                        Button::new(tr(lang, "media_dupes.select_all_non_keep"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SelectAllMediaNonKeep);
                            })
                            .build(k)
                            .key("disk-media-select-non-keep-btn"),
                    )
                    .child(
                        Button::new(tr(lang, "media_dupes.load_thumbnails"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RetryVisibleMediaThumbnails);
                            })
                            .build(k)
                            .key("disk-media-load-thumbs-btn"),
                    );
                mcol = mcol.child(select_bar);

                if let Some(learned) = state.media_learning_prompt_strategy {
                    mcol = mcol.child(
                        row()
                            .key("disk-media-adaptive-learning-banner")
                            .role("status")
                            .w_full()
                            .min_w(0.0)
                            .padding(8.0)
                            .gap(8.0)
                            .center_y()
                            .flex_wrap()
                            .radius(k.radius.sm)
                            .fill(k.c.info.bg)
                            .border(1.0, k.c.info.border)
                            .child(
                                text(tr_fmt(
                                    lang,
                                    "media_dupes.adaptive_learning_prompt",
                                    &[(
                                        "strategy",
                                        tr(lang, media_smart_strategy_i18n_key(learned)),
                                    )],
                                ))
                                .font(k.ty.small_medium)
                                .color(k.c.info.fg)
                                .grow(1.0)
                                .min_w(0.0)
                                .wrap(),
                            )
                            .child(
                                Button::new(tr(lang, "media_dupes.save_rule_btn"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ApplyMediaLearningPreference(true),
                                        );
                                    })
                                    .build(k)
                                    .key("disk-media-learning-accept-btn"),
                            )
                            .child(
                                Button::new(tr(lang, "gui.modal.btn_close"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(
                                            s,
                                            tx,
                                            GuiAction::ApplyMediaLearningPreference(false),
                                        );
                                    })
                                    .build(k)
                                    .key("disk-media-learning-dismiss-btn"),
                            ),
                    );
                }

                let (m_start, m_end, m_pager) = pagination_bar(
                    theme,
                    "disk-media-dupes",
                    GuiListKind::DiskMediaDupes,
                    rep.groups.len(),
                    state,
                    dispatch,
                );

                for (gi, grp) in rep.groups[m_start..m_end].iter().enumerate() {
                    let abs_gi = m_start + gi;
                    let group_badges = compute_group_media_diff_badges_with_quality(
                        grp,
                        &state.media_quality_by_path,
                    );
                    let mut items_row = row()
                        .key(format!("disk-media-group-{abs_gi}"))
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap();
                    let media_keep_prefix = format!("{} ", tr(lang, "disk.dupe_keep_tag"));
                    for (ii, item) in grp.items.iter().enumerate() {
                        let p = item.path.clone();
                        let p_ql = item.path.clone();
                        let sel = state.is_media_duplicate_selected(&p);
                        let keep_tag = if item.is_recommended_keep {
                            media_keep_prefix.as_str()
                        } else {
                            ""
                        };
                        let dims = match (item.width, item.height) {
                            (Some(w), Some(h)) => format!(" • {w}x{h}"),
                            _ => String::new(),
                        };
                        let badges = group_badges.get(ii).cloned().unwrap_or_default();
                        let quality = state.media_quality_by_path.get(&item.path);

                        let thumb_box = if let Some(px) =
                            state.widgets.media_thumbnail_pixels.get(&item.path)
                        {
                            el().key(format!("disk-media-thumb-{abs_gi}-{ii}"))
                                .w(160.0)
                                .h(160.0)
                                .radius(k.radius.xs)
                                .pixels_fit(px, SurfaceFit::Fit)
                        } else {
                            el().key(format!("disk-media-thumb-{abs_gi}-{ii}"))
                                .w(160.0)
                                .h(160.0)
                                .radius(k.radius.xs)
                                .fill(k.c.layer_03)
                                .border(1.0, k.c.border_muted)
                                .center()
                                .child(
                                    text(match item.kind {
                                        MediaKind::Image => tr(lang, "gui_m.disk.media_image"),
                                        MediaKind::Audio => tr(lang, "gui_m.disk.media_audio"),
                                        MediaKind::Video => tr(lang, "gui_m.disk.media_video"),
                                    })
                                    .font(k.ty.small_medium)
                                    .color(k.c.text_muted),
                                )
                        };

                        let mut badge_row = row().gap(4.0).flex_wrap().shrink().min_w(0.0);
                        for badge in badges {
                            let (badge_txt, fg, bg, border) = match badge {
                                MediaDiffBadge::EarlierExif { .. } => (
                                    tr(lang, "media_dupes.badge_earlier_exif").to_string(),
                                    k.c.info.fg,
                                    k.c.info.bg,
                                    k.c.info.border,
                                ),
                                MediaDiffBadge::SharpestFrame { .. } => (
                                    tr(lang, "media_dupes.badge_sharpest").to_string(),
                                    k.c.success.fg,
                                    k.c.success.bg,
                                    k.c.success.border,
                                ),
                                other => (
                                    other.label().to_string(),
                                    k.c.info.fg,
                                    k.c.info.bg,
                                    k.c.info.border,
                                ),
                            };
                            badge_row =
                                badge_row.child(status_pill(theme, badge_txt, fg, bg, border));
                        }
                        if let Some(q) = quality {
                            if q.is_blurry {
                                badge_row = badge_row.child(status_pill(
                                    theme,
                                    tr(lang, "media_dupes.badge_blurry"),
                                    k.c.warning.fg,
                                    k.c.warning.bg,
                                    k.c.warning.border,
                                ));
                            }
                            if q.is_overexposed {
                                badge_row = badge_row.child(status_pill(
                                    theme,
                                    tr(lang, "media_dupes.badge_overexposed"),
                                    k.c.warning.fg,
                                    k.c.warning.bg,
                                    k.c.warning.border,
                                ));
                            } else if q.is_underexposed {
                                badge_row = badge_row.child(status_pill(
                                    theme,
                                    tr(lang, "media_dupes.badge_underexposed"),
                                    k.c.warning.fg,
                                    k.c.warning.bg,
                                    k.c.warning.border,
                                ));
                            }
                        }

                        let ql_btn = IconButton::new(&glyphs::EYE)
                            .variant(IconButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .label(tr(lang, "gui.disk.quick_look"))
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::OpenQuickLook(p_ql.clone()));
                            })
                            .build(k)
                            .key(format!("disk-media-quick-look-{abs_gi}-{ii}"));

                        items_row = items_row.child(
                            col()
                                .key(format!("disk-media-item-{abs_gi}-{ii}"))
                                .role("checkbox")
                                .label(format!(
                                    "{keep_tag}{} ({}{dims})",
                                    item.path.display(),
                                    format_bytes_localized(lang, item.size_bytes),
                                ))
                                .w(184.0)
                                .min_w(168.0)
                                .padding(8.0)
                                .gap(6.0)
                                .radius(k.radius.xs)
                                .fill(if sel { k.c.layer_03 } else { k.c.layer_02 })
                                .border(1.0, if sel { k.c.bg_accent } else { k.c.border_muted })
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleMediaDuplicate(p.clone()));
                                })
                                .child(thumb_box)
                                .child(badge_row)
                                .child(
                                    text(format!("{keep_tag}{}", item.path.display()))
                                        .font(k.ty.mono)
                                        .color(k.c.text_base)
                                        .truncate(),
                                )
                                .child(
                                    row()
                                        .w_full()
                                        .min_w(0.0)
                                        .gap(4.0)
                                        .center_y()
                                        .child(
                                            text(format!(
                                                "{}{dims}",
                                                format_bytes_localized(lang, item.size_bytes)
                                            ))
                                            .font(theme.ty_mono_num)
                                            .color(k.c.text_muted)
                                            .grow(1.0)
                                            .shrink()
                                            .min_w(0.0)
                                            .truncate(),
                                        )
                                        .child(ql_btn),
                                ),
                        );
                    }
                    mcol = mcol.child(items_row);
                }
                if let Some(pager) = m_pager {
                    mcol = mcol.child(pager);
                }
            } else {
                mcol = mcol.child(empty_state(
                    theme,
                    "media-dupes-empty",
                    tr(lang, "gui.disk.dupes_media"),
                    tr(lang, "gui.disk.scan_perceptual_image_audio_video"),
                ));
            }
            section_card(
                theme,
                "disk-media-dupes",
                tr(lang, "gui.disk.dupes_media"),
                None,
                None,
                None,
                vec![],
                mcol,
            )
        }
    };

    // Hygiene (Empty Dirs & Broken Symlinks) + Broken Files & Bad Extensions card
    let hygiene_scan_btn = Button::new(tr(lang, "gui.disk.scan_hygiene"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanHygiene);
        })
        .build(k)
        .key("disk-hygiene-scan-btn");
    let hygiene_clean_btn = Button::new(tr(lang, "gui.disk.delete_hygiene"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.selected_hygiene_paths.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanHygiene);
        })
        .build(k)
        .key("disk-hygiene-clean-btn");

    let broken_scan_btn = Button::new(tr(lang, "gui.disk.scan_broken_files"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanBrokenFiles);
        })
        .build(k)
        .key("disk-broken-scan-btn");
    let broken_clean_btn = Button::new(tr(lang, "gui.disk.delete_corrupt"))
        .variant(ButtonVariant::Danger)
        .control_size(ControlSize::Small)
        .disabled(state.selected_broken_paths.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanBrokenFiles);
        })
        .build(k)
        .key("disk-broken-clean-btn");

    let mut broken_body = col().w_full().gap(8.0);
    if let Some(hyg) = &state.hygiene {
        broken_body = broken_body.child(status_pill(
            theme,
            tr_args(
                lang,
                "gui.disk.empty_dirs_broken_symlinks",
                &[
                    &hyg.empty_dirs.len().to_string(),
                    &hyg.broken_symlinks.len().to_string(),
                ],
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
        let (hyg_dir_start, hyg_dir_end, hyg_dir_pager) = pagination_bar_with_page_size(
            theme,
            "disk-hygiene-dirs",
            GuiListKind::DiskHygieneEmptyDirs,
            hyg.empty_dirs.len(),
            25,
            state,
            dispatch,
        );
        for dir in &hyg.empty_dirs[hyg_dir_start..hyg_dir_end] {
            let p = dir.clone();
            let sel = state.selected_hygiene_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(tr_args(
                        lang,
                        "gui.disk.empty_dir",
                        &[&dir.display().to_string()],
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleHygienePath(p.clone()));
                    })
                    .build(k),
            );
        }
        if let Some(pager_el) = hyg_dir_pager {
            broken_body = broken_body.child(pager_el);
        }
        let (hyg_sym_start, hyg_sym_end, hyg_sym_pager) = pagination_bar_with_page_size(
            theme,
            "disk-hygiene-syms",
            GuiListKind::DiskHygieneBrokenSymlinks,
            hyg.broken_symlinks.len(),
            25,
            state,
            dispatch,
        );
        for sym in &hyg.broken_symlinks[hyg_sym_start..hyg_sym_end] {
            let p = sym.clone();
            let sel = state.selected_hygiene_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(tr_args(
                        lang,
                        "gui.disk.broken_symlink",
                        &[&sym.display().to_string()],
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleHygienePath(p.clone()));
                    })
                    .build(k),
            );
        }
        if let Some(pager_el) = hyg_sym_pager {
            broken_body = broken_body.child(pager_el);
        }
    }

    if let Some(rep) = &state.broken_files {
        broken_body = broken_body.child(
            text(tr_args(
                lang,
                "gui.disk.broken_mismatched_scanned",
                &[
                    &rep.broken_files.len().to_string(),
                    &rep.bad_extensions.len().to_string(),
                    &rep.scanned_files.to_string(),
                ],
            ))
            .key("disk-broken-summary")
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        );
        let (bf_start, bf_end, bf_pager) = pagination_bar_with_page_size(
            theme,
            "disk-broken-files",
            GuiListKind::DiskHygieneBrokenFiles,
            rep.broken_files.len(),
            25,
            state,
            dispatch,
        );
        for (i, bf) in rep.broken_files[bf_start..bf_end].iter().enumerate() {
            let p = bf.path.clone();
            let sel = state.selected_broken_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(format!(
                        "{} — {} ({})",
                        bf.format,
                        bf.reason,
                        bf.path.display()
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleBrokenFile(p.clone()));
                    })
                    .build(k)
                    .key(format!("disk-broken-file-{i}")),
            );
        }
        if let Some(pager_el) = bf_pager {
            broken_body = broken_body.child(pager_el);
        }
        let (be_start, be_end, be_pager) = pagination_bar_with_page_size(
            theme,
            "disk-bad-exts",
            GuiListKind::DiskHygieneBadExtensions,
            rep.bad_extensions.len(),
            25,
            state,
            dispatch,
        );
        for (i, be) in rep.bad_extensions[be_start..be_end].iter().enumerate() {
            let p = be.path.clone();
            let sel = state.selected_broken_paths.contains(&p);
            broken_body = broken_body.child(
                Checkbox::new(sel)
                    .label(format!(
                        "{} -> {} ({})",
                        be.current_extension,
                        be.detected_extension,
                        be.path.display()
                    ))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleBrokenFile(p.clone()));
                    })
                    .build(k)
                    .key(format!("disk-bad-ext-{i}")),
            );
        }
        if let Some(pager_el) = be_pager {
            broken_body = broken_body.child(pager_el);
        }

        let selected_bf = rep
            .broken_files
            .iter()
            .find(|bf| state.selected_broken_paths.contains(&bf.path))
            .or_else(|| rep.broken_files.first());
        let selected_be = rep
            .bad_extensions
            .iter()
            .find(|be| state.selected_broken_paths.contains(&be.path))
            .or_else(|| rep.bad_extensions.first());

        let (lbl_path, lbl_format, lbl_reason, lbl_size, lbl_declared_ext, lbl_detected_ext) = (
            tr(lang, "cleaner.path"),
            tr(lang, "gui.disk.format"),
            tr(lang, "gui.disk.structural_reason"),
            tr(lang, "gui.sort.size"),
            tr(lang, "gui.disk.declared_extension"),
            tr(lang, "gui.disk.detected_magic_type"),
        );

        if let Some(bf) = selected_bf {
            broken_body = broken_body.child(section_card(
                theme,
                "disk-broken-inspector",
                tr_args(lang, "gui.disk.broken_file_inspector", &[&bf.format]),
                None,
                Some(k.c.danger.fg),
                None,
                vec![risk_badge(
                    theme,
                    lang,
                    broomie_core::cleaners::RiskLevel::Caution,
                )],
                col()
                    .gap(6.0)
                    .child(kv_row(theme, lbl_path, bf.path.display().to_string(), true))
                    .child(kv_row(theme, lbl_format, &bf.format, true))
                    .child(kv_row(theme, lbl_reason, &bf.reason, false))
                    .child(kv_row(
                        theme,
                        lbl_size,
                        format_bytes_localized(lang, bf.size_bytes),
                        true,
                    )),
            ));
        } else if let Some(be) = selected_be {
            broken_body = broken_body.child(section_card(
                theme,
                "disk-broken-inspector",
                tr(lang, "gui.disk.extension_mismatch_inspector"),
                None,
                Some(k.c.warning.fg),
                None,
                vec![risk_badge(
                    theme,
                    lang,
                    broomie_core::cleaners::RiskLevel::Caution,
                )],
                col()
                    .gap(6.0)
                    .child(kv_row(theme, lbl_path, be.path.display().to_string(), true))
                    .child(kv_row(theme, lbl_declared_ext, &be.current_extension, true))
                    .child(kv_row(
                        theme,
                        lbl_detected_ext,
                        &be.detected_extension,
                        true,
                    ))
                    .child(kv_row(
                        theme,
                        lbl_size,
                        format_bytes_localized(lang, be.size_bytes),
                        true,
                    )),
            ));
        }
    }

    let broken_card = section_card(
        theme,
        "disk-broken-files",
        tr(lang, "gui.disk.hygiene_section"),
        None,
        None,
        None,
        vec![
            hygiene_scan_btn,
            hygiene_clean_btn,
            broken_scan_btn,
            broken_clean_btn,
        ],
        broken_body,
    );

    let dupes_dock = {
        let is_danger = matches!(
            state.deletion_mode,
            DeletionMode::Permanent | DeletionMode::Shred
        );
        let (sel_count, cta_btn) = match state.dupes_mode {
            DupesMode::Exact => (
                state.selected_dupe_paths.len(),
                Button::new(tr(lang, "gui.cleaner.run_clean"))
                    .variant(if is_danger {
                        ButtonVariant::Danger
                    } else {
                        ButtonVariant::Submit
                    })
                    .control_size(ControlSize::Regular)
                    .disabled(state.selected_dupe_paths.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestCleanExactDuplicates);
                    })
                    .build(k)
                    .key("disk-exact-clean-btn"),
            ),
            DupesMode::Media => {
                let (media_clean_label, media_clean_variant) = match state.deletion_mode {
                    DeletionMode::DryRun => (
                        tr(lang, "gui.disk.media_clean_dry_run_btn"),
                        ButtonVariant::Outline,
                    ),
                    DeletionMode::Trash => (
                        tr(lang, "gui.disk.move_selected_to_trash"),
                        ButtonVariant::Submit,
                    ),
                    DeletionMode::Permanent => (
                        tr(lang, "gui.disk.media_clean_perm_btn"),
                        ButtonVariant::Danger,
                    ),
                    DeletionMode::Shred => (
                        tr(lang, "gui.disk.media_clean_shred_btn"),
                        ButtonVariant::Danger,
                    ),
                };
                (
                    state.selected_media_paths.len(),
                    Button::new(media_clean_label)
                        .variant(media_clean_variant)
                        .control_size(ControlSize::Regular)
                        .disabled(state.backend_read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanMediaDuplicates);
                        })
                        .build(k)
                        .key("disk-media-trash-btn"),
                )
            }
        };
        StickyActionDock::new("disk-dupes-action-dock")
            .danger(is_danger)
            .leading(neutral_badge(
                theme,
                tr_args(lang, "gui.cleaner.selected", &[&sel_count.to_string()]),
            ))
            .center(deletion_mode_pills_compact_keyed(
                theme,
                lang,
                "deletion-mode-bar",
                state.deletion_mode,
                true,
                state.ui_mode.is_power(),
                dispatch,
            ))
            .trailing(cta_btn)
            .build(theme)
            .role("region")
    };

    let mut out = col()
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(mode_bar);
    if let Some(trash_banner) = render_trash_pending_callout(state, theme, dispatch) {
        out = out.child(trash_banner);
    }
    if state.post_clean_trash_pending_bytes > 0
        && let Some(impact) = render_section_post_clean_impact(
            state,
            theme,
            "disk-post-clean-impact",
            state.clean_summary.as_ref(),
            _reduced_motion,
            dispatch,
        )
    {
        out = out.child(impact);
    }
    out.child(dupes_card)
        .child(broken_card)
        .child(el().w_full().h(76.0).a11y_hidden())
        .child(dupes_dock)
}
