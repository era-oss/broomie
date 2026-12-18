use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{
    DestinationCheck, MdatStrategy, ScanMode, VirtualRaidLayout, VirtualRaidLevel,
};
use broomie_i18n::{format_decimal, tr, tr_args, tr_fmt, tr_plural_fmt};
use rune::{El, ScrollSpec, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Progress, SegmentedControl, TextInput, Tree,
    TreeItem,
};

use super::{
    drive_permission_banner, recoverability_badge, safe_destination_flow_strip, safety_banner,
};
use crate::components::filter_bar::{
    ActiveFilterChip, FilterSegmentOption, FilterToolbar, active_filter_chips_bar,
    filter_count_label, filter_popover_chip_grid, filter_popover_footer, filter_popover_section,
    filter_popover_trigger, filter_search_input, filter_segment_track, is_filter_menu_open,
    list_selection_header,
};
use crate::components::inspector::{empty_state, kv_row, neutral_badge, section_card, status_pill};
use crate::state::{
    ALL_MEDIA_CATEGORIES, FilePickTarget, FolderPickTarget, GuiAction, GuiListKind, GuiState,
    RecoveryInspectorTarget, RecoverySubTab, RecoveryViewMode, format_bytes_localized,
    format_encrypted_container_kind, format_encryption_status, format_virtual_raid_level,
    media_category_label_localized,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar_with_page_size;
use crate::widgets::GuiHost;

pub(super) fn render_deep_scan<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let locked_encrypted = rec.blocks_deep_scan_until_unlocked();

    // Drive selector row + Choose Disk Image
    let mut drive_row = row()
        .key("recovery-drives-list")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y();
    for (idx, d) in rec.drives.iter().enumerate() {
        let p = d.device_path.clone();
        let active = rec.selected_source_path.as_ref() == Some(&d.device_path);
        let label = format!(
            "{} ({}) • {}",
            d.name,
            d.filesystem.as_deref().unwrap_or("raw"),
            format_bytes_localized(lang, d.total_bytes)
        );
        drive_row = drive_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectRecoverySource(p.clone()));
                })
                .build(k)
                .key(format!("recovery-drive-btn-{idx}")),
        );
    }
    drive_row = drive_row
        .child(
            Button::new(tr(lang, "recovery.scan.choose_image"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::PickFile(FilePickTarget::RecoveryDiskImageSource),
                    );
                })
                .build(k)
                .key("recovery-choose-image-btn"),
        )
        .child(
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshRecoveryDrives);
                })
                .build(k),
        );

    let mut source_col = col().w_full().gap(8.0).child(drive_row);
    let smart_match = rec.matching_smart_report(
        &state.predictive_smart_reports,
        &state.predictive_smart_trends,
    );
    let is_smart_failing = smart_match
        .is_some_and(|(r, _)| r.grade == SmartHealthGrade::Failing || r.recommend_image_first);
    let smart_blocked = is_smart_failing && !rec.allow_failing_drive;

    if let Some(src) = &rec.selected_source_path {
        source_col = source_col.child(kv_row(
            theme,
            tr(lang, "recovery.scan.source_label"),
            src.display().to_string(),
            true,
        ));
    }

    if let Some((rep, trend_opt)) = smart_match {
        let (grade_lbl, role) = match rep.grade {
            SmartHealthGrade::Healthy => (tr(lang, "smart.healthy"), k.c.success),
            SmartHealthGrade::Warning => (tr(lang, "smart.warning"), k.c.warning),
            SmartHealthGrade::Failing => (tr(lang, "smart.failing"), k.c.danger),
            SmartHealthGrade::Unknown => (tr(lang, "monitor.smart_unknown"), k.c.info),
        };
        let mut smart_row = row()
            .key("recovery-smart-status-row")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                status_pill(
                    theme,
                    format!("{}: {grade_lbl}", tr(lang, "smart.title")),
                    role.fg,
                    role.bg,
                    role.border,
                )
                .key("recovery-smart-badge"),
            );
        if let Some(temp) = rep.temperature_c {
            smart_row = smart_row.child(neutral_badge(theme, format!("{temp}°C")));
        }
        if let Some(trend) = trend_opt
            && trend.worsening
        {
            smart_row = smart_row.child(
                status_pill(
                    theme,
                    &trend.summary,
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                )
                .key("recovery-smart-worsening-badge"),
            );
        }
        source_col = source_col.child(smart_row);

        if is_smart_failing {
            let reason_suffix = if rep.reasons.is_empty() {
                String::new()
            } else {
                format!(" ({})", rep.reasons.join("; "))
            };
            source_col = source_col.child(safety_banner(
                theme,
                "recovery-warn-smart-failing",
                format!("{}{reason_suffix}", tr(lang, "smart.gate_blocked")),
                true,
            ));
            let mut cta_row = row()
                .key("recovery-smart-failing-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    Button::new(tr(lang, "smart.image_first_cta"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetRecoverySubTab(RecoverySubTab::Imaging));
                        })
                        .build(k)
                        .key("recovery-image-first-btn"),
                );
            if rec.allow_failing_drive {
                cta_row = cta_row
                    .child(status_pill(
                        theme,
                        tr(lang, "smart.override_failing"),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ))
                    .child(
                        Button::new(tr(lang, "modal.btn_cancel"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::SetRecoveryAllowFailingDrive(false));
                            })
                            .build(k)
                            .key("recovery-override-failing-btn"),
                    );
            } else {
                cta_row = cta_row.child(
                    Button::new(tr(lang, "smart.override_failing"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestOverrideFailingDrive);
                        })
                        .build(k)
                        .key("recovery-override-failing-btn"),
                );
            }
            source_col = source_col.child(cta_row);
        } else if rep.grade == SmartHealthGrade::Warning && !rep.reasons.is_empty() {
            source_col = source_col.child(safety_banner(
                theme,
                "recovery-warn-smart-warning",
                format!("{}: {}", tr(lang, "smart.warning"), rep.reasons.join("; ")),
                false,
            ));
        }
    }

    // Automatic Safety Banners driven from active_drive() / inspection
    if let Some(drive) = rec.active_drive() {
        if locked_encrypted {
            source_col = source_col.child(safety_banner(
                theme,
                "recovery-warn-encrypted",
                format!(
                    "{} ({})",
                    tr(lang, "recovery.warn.encrypted_locked"),
                    format_encryption_status(drive.encryption, lang)
                ),
                true,
            ));
            let inline_secret_ph = tr(lang, "unlock.passphrase_label");
            let mut drawer = col()
                .key("recovery-inline-unlock-drawer")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.info.border)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            text(tr(lang, "recovery.unlock.inline_drawer_title"))
                                .font(k.ty.small_medium)
                                .color(k.c.info.fg)
                                .wrap()
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            Button::new(tr(lang, "recovery.unlock.inline_drawer_btn"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleRecoveryInlineUnlockDrawer);
                                })
                                .build(k)
                                .key("recovery-inline-unlock-toggle-btn"),
                        ),
                );
            if rec.inline_unlock_drawer_open {
                drawer = drawer.child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(8.0)
                        .flex_wrap()
                        .center_y()
                        .child(
                            el().w(220.0).min_w(0.0).child(
                                TextInput::new(&state.v14_edits.unlock_passphrase)
                                    .placeholder(inline_secret_ph)
                                    .label(inline_secret_ph)
                                    .secure()
                                    .width(None)
                                    .on_edit(|s: &mut S| {
                                        &mut s.gui_mut().v14_edits.unlock_passphrase
                                    })
                                    .on_change(move |s: &mut S, tx: &mut Tx| {
                                        let v = s.gui().v14_edits.unlock_passphrase.text.clone();
                                        dispatch(s, tx, GuiAction::SetUnlockPassphraseDraft(v));
                                    })
                                    .on_submit(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::UnlockEncryptedVolume);
                                    })
                                    .build(k)
                                    .key("recovery-inline-unlock-input"),
                            ),
                        )
                        .child(
                            Checkbox::new(rec.unlock_use_recovery_key)
                                .label(tr(lang, "unlock.use_recovery_key_checkbox"))
                                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::ToggleUnlockUseRecoveryKey);
                                })
                                .build(k)
                                .key("recovery-inline-unlock-rec-key-toggle"),
                        )
                        .child(
                            Button::new(tr(lang, "unlock.unlock_btn"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .disabled(
                                    rec.selected_source_path.is_none()
                                        || rec.unlock_passphrase_draft.is_empty(),
                                )
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::UnlockEncryptedVolume);
                                })
                                .build(k)
                                .key("recovery-inline-unlock-submit-btn"),
                        ),
                );
            }
            source_col = source_col.child(drawer);
        }
        if drive.is_ssd == Some(true) {
            source_col = source_col.child(safety_banner(
                theme,
                "recovery-warn-trim",
                tr(lang, "recovery.warn.ssd_trim"),
                false,
            ));
        }
        if drive.is_system_volume {
            source_col = source_col.child(safety_banner(
                theme,
                "recovery-warn-system",
                tr(lang, "recovery.warn.system_volume"),
                false,
            ));
        }
    }
    if let Some(insp) = &rec.inspection {
        if let Some(notice) = &insp.permission_notice {
            source_col = source_col.child(drive_permission_banner(
                state,
                theme,
                lang,
                "recovery-drive-permission-banner",
                notice,
                dispatch,
            ));
        }
        for (idx, warn) in insp.warnings.iter().enumerate() {
            source_col = source_col.child(safety_banner(
                theme,
                format!("recovery-insp-warn-{idx}"),
                warn,
                false,
            ));
        }
    }

    // Scan Mode + Category filter chips + Action buttons
    let mode_labels = [
        tr(lang, "recovery.scan.mode_unused"),
        tr(lang, "recovery.scan.mode_full"),
    ];
    let mode_idx = match rec.scan_mode {
        ScanMode::UnusedOnly => Some(0),
        ScanMode::FullRaw => Some(1),
    };

    let mut cat_row = row().w_full().gap(6.0).flex_wrap().center_y().child(
        Button::new(tr(lang, "recovery.scan.all_types"))
            .variant(if rec.selected_categories.is_empty() {
                ButtonVariant::Submit
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ClearRecoveryCategories);
            })
            .build(k),
    );
    for cat in ALL_MEDIA_CATEGORIES {
        let active = rec.selected_categories.contains(&cat);
        cat_row = cat_row.child(
            Button::new(media_category_label_localized(lang, cat))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleRecoveryCategory(cat));
                })
                .build(k),
        );
    }

    let scan_actions = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            SegmentedControl::new(&mode_labels, mode_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    let mode = if idx == 1 {
                        ScanMode::FullRaw
                    } else {
                        ScanMode::UnusedOnly
                    };
                    dispatch(s, tx, GuiAction::SetRecoveryScanMode(mode));
                })
                .build(k)
                .key("recovery-scan-mode"),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "recovery.scan.start"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(
                    rec.selected_source_path.is_none()
                        || rec.scanning
                        || locked_encrypted
                        || smart_blocked,
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StartRecoveryScan);
                })
                .build(k)
                .key("recovery-start-scan-btn"),
        )
        .child(
            Button::new(tr(lang, "recovery.scan.run_background"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(
                    rec.selected_source_path.is_none()
                        || locked_encrypted
                        || smart_blocked
                        || !matches!(
                            state.runtime_info.mode,
                            broomie_core::BackendMode::Daemon { .. }
                        ),
                )
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SubmitRecoveryScanBackgroundJob);
                })
                .build(k)
                .key("recovery-bg-scan-btn"),
        )
        .child(
            Button::new(tr(lang, "recovery.scan.cancel"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(!rec.scanning)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CancelRecoveryScan);
                })
                .build(k)
                .key("recovery-cancel-scan-btn"),
        );

    source_col = source_col
        .child(cat_row)
        .child(
            row()
                .key("recovery-nsrl-carver-bar")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    Checkbox::new(rec.nsrl_skip_known_good)
                        .label(tr(lang, "nsrl.skip_toggle"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleNsrlSkipKnownGood);
                        })
                        .build(k)
                        .key("recovery-nsrl-skip-toggle"),
                )
                .child(neutral_badge(
                    theme,
                    tr_plural_fmt(
                        lang,
                        "gui_p.rec.nsrl_skipped",
                        rec.nsrl_filter_report
                            .as_ref()
                            .map_or(0, |r| r.skipped_known_good),
                        &[],
                    ),
                ))
                .child(neutral_badge(
                    theme,
                    tr_plural_fmt(
                        lang,
                        "gui_p.rec.custom_rules",
                        rec.external_carving_rule_count,
                        &[],
                    ),
                ))
                .child(
                    Button::new(tr(lang, "carver_rules.reload_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ReloadExternalCarvingRules);
                        })
                        .build(k)
                        .key("recovery-carver-rules-reload-btn"),
                ),
        )
        .child(scan_actions);

    if let Some(prog) = &rec.scan_progress {
        let pct = if prog.total_bytes > 0 {
            Some((prog.bytes_scanned as f32 / prog.total_bytes as f32).clamp(0.0, 1.0))
        } else {
            None
        };
        source_col = source_col.child(
            col()
                .key("recovery-scan-progress")
                .w_full()
                .gap(4.0)
                .child(
                    text(tr_plural_fmt(
                        lang,
                        "gui_p.rec.scan_progress",
                        prog.candidates_found,
                        &[
                            ("phase", &prog.phase.to_string()),
                            ("done", &format_bytes_localized(lang, prog.bytes_scanned)),
                            ("total", &format_bytes_localized(lang, prog.total_bytes)),
                            ("bad", &prog.bad_sector_ranges.to_string()),
                        ],
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                )
                .child(Progress::new(pct).build(k)),
        );
    }

    let source_card = section_card(
        theme,
        "recovery-source-card",
        tr(lang, "recovery.scan.source_label"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        source_col,
    );

    // Results split pane: Tree <-> Type List on left, Preview + Export Gate on right
    let filtered = rec.filtered_candidates(&state.search_query);
    let all_cands_selected = !filtered.is_empty()
        && filtered
            .iter()
            .all(|c| rec.selected_candidate_ids.contains(&c.id));

    let view_opts: Vec<FilterSegmentOption> = RecoveryViewMode::ALL
        .iter()
        .enumerate()
        .map(|(idx, &m)| FilterSegmentOption {
            key: format!("recovery-view-mode-{idx}"),
            label: tr(lang, m.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active: rec.view_mode == m,
            action: GuiAction::SetRecoveryViewMode(m),
        })
        .collect();
    let view_track = filter_segment_track(
        theme,
        "recovery-view-mode",
        tr(lang, "gui.filter.title"),
        view_opts,
        dispatch,
    );

    let search_input = filter_search_input(
        theme,
        "recovery-cand-search",
        tr(lang, "recovery.scan.filter_candidates"),
        &state.widgets.recovery_cand_search_edit,
        |s: &mut S| &mut s.gui_mut().widgets.recovery_cand_search_edit,
        move |s: &mut S, tx: &mut Tx| {
            let val = s.gui().widgets.recovery_cand_search_edit.text.clone();
            dispatch(s, tx, GuiAction::SetRecoveryCandidateSearch(val));
        },
    );

    let rec_filters: [(&str, Option<&str>); 6] = [
        (tr(lang, "upgrade.filter_all"), None),
        (tr(lang, "recovery.score.high"), Some("high")),
        (tr(lang, "recovery.score.partial"), Some("partial")),
        (tr(lang, "recovery.score.overwritten"), Some("overwritten")),
        (tr(lang, "recovery.score.trim_suspected"), Some("trim")),
        (tr(lang, "recovery.score.unverified"), Some("unverified")),
    ];
    let rec_filter_opts: Vec<FilterSegmentOption> = rec_filters
        .iter()
        .enumerate()
        .map(|(idx, &(lbl, key_opt))| FilterSegmentOption {
            key: format!("recovery-cand-rec-{idx}"),
            label: lbl.to_string(),
            count: None,
            dot_color: None,
            active: rec.recoverability_filter.as_deref() == key_opt,
            action: GuiAction::SetRecoveryRecoverabilityFilter(key_opt.map(str::to_string)),
        })
        .collect();
    let rec_pop_body = col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(filter_popover_section(
            theme,
            tr(lang, "gui.filter.title"),
            filter_popover_chip_grid(theme, "recovery-cand-rec-grid", rec_filter_opts, dispatch),
        ))
        .child(filter_popover_footer(
            theme,
            lang,
            rec.recoverability_filter.is_some(),
            GuiAction::SetRecoveryRecoverabilityFilter(None),
            dispatch,
        ));
    let rec_filter_btn = filter_popover_trigger(
        theme,
        "recovery-cand-filter-popover",
        "recovery-cand-filter-trigger",
        tr(lang, "gui.filter.button"),
        tr(lang, "gui.filter.title"),
        usize::from(rec.recoverability_filter.is_some()),
        is_filter_menu_open(state, "recovery-cand-filter-popover"),
        rec_pop_body,
        layer,
        dispatch,
    );

    let mut cand_chips = Vec::new();
    if let Some(ref rf) = rec.recoverability_filter {
        let lbl = rec_filters
            .iter()
            .find(|(_, opt)| *opt == Some(rf.as_str()))
            .map(|(l, _)| *l)
            .unwrap_or(rf.as_str());
        cand_chips.push(ActiveFilterChip {
            key: "recovery-cand-chip-rec".to_string(),
            facet: tr(lang, "gui.filter.title").to_string(),
            value: lbl.to_string(),
            dot_color: None,
            remove_action: GuiAction::SetRecoveryRecoverabilityFilter(None),
        });
    }
    let active_chips_el = active_filter_chips_bar(
        theme,
        "recovery-cand-active-chips",
        cand_chips,
        tr(lang, "gui.filter.reset_all"),
        Some(GuiAction::SetRecoveryRecoverabilityFilter(None)),
        dispatch,
    );

    let noise_filter_btn = Button::new(tr(lang, "recovery.filter.hide_noise_corrupt"))
        .variant(if rec.hide_noise_and_corrupt {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Outline
        })
        .control_size(ControlSize::Mini)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ToggleRecoveryHideNoiseAndCorrupt);
        })
        .build(k)
        .key("recovery-filter-hide-noise-corrupt");

    let left_header = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            FilterToolbar::new("recovery-cand-filter-toolbar", tr(lang, "gui.filter.title"))
                .leading(search_input)
                .leading(rec_filter_btn)
                .leading(noise_filter_btn)
                .trailing(view_track)
                .trailing(filter_count_label(
                    theme,
                    lang,
                    filtered.len(),
                    rec.candidates.len().max(filtered.len()),
                ))
                .active_chips(active_chips_el)
                .build(theme),
        )
        .child(list_selection_header(
            theme,
            "recovery-cand-selection-bar",
            all_cands_selected,
            tr(lang, "gui.cleaner.select_all"),
            "recovery-cand-select-all-btn",
            GuiAction::SelectAllRecoveryCandidates,
            vec![(
                "recovery-cand-clear-sel-btn".to_string(),
                tr(lang, "gui.filter.clear_short").to_string(),
                GuiAction::ClearRecoveryCandidates,
            )],
            tr_args(
                lang,
                "gui.cleaner.selected",
                &[&rec.selected_candidate_ids.len().to_string()],
            ),
            dispatch,
        ));

    let left_body = match rec.view_mode {
        RecoveryViewMode::VirtualTree => {
            if !state.widgets.recovery_tree_model.is_empty() {
                let tree_el = Tree::new(
                    |s: &S| &s.gui().widgets.recovery_tree_model,
                    |s: &mut S| &mut s.gui_mut().widgets.recovery_tree_model,
                    |node| &node.label,
                )
                .row(|node, _row| TreeItem::new(&node.label).badge(&node.size_label))
                .on_select(move |s: &mut S, id: &str, tx: &mut Tx| {
                    if let Some(cid) = s
                        .gui()
                        .widgets
                        .recovery_tree_model
                        .get(id)
                        .and_then(|n| n.candidate_id)
                    {
                        dispatch(
                            s,
                            tx,
                            GuiAction::InspectRecoveryItem(
                                RecoveryInspectorTarget::DeepScanCandidate(cid),
                            ),
                        );
                    }
                })
                .scroll_bar(true)
                .build(host, k);
                let mut tree_col = col()
                    .key("recovery-virtual-tree")
                    .w_full()
                    .h(380.0)
                    .min_h(0.0)
                    .gap(4.0)
                    .padding(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02);
                if state.widgets.recovery_tree_truncated {
                    let shown = state.widgets.recovery_tree_shown_candidates;
                    let start_str = if shown == 0 { "0" } else { "1" };
                    let shown_str = shown.to_string();
                    let total_str = rec.candidates.len().max(shown).to_string();
                    let hint = format!(
                        "{}: {} ({})",
                        tr(lang, "recovery.scan.view_tree"),
                        tr_fmt(
                            lang,
                            "gui_m.views.showing_of",
                            &[
                                ("start", start_str),
                                ("end", &shown_str),
                                ("total", &total_str)
                            ],
                        ),
                        tr(lang, "recovery.scan.view_list"),
                    );
                    tree_col = tree_col.child(
                        row()
                            .key("recovery-virtual-tree-truncated-hint")
                            .w_full()
                            .min_w(0.0)
                            .padding(6.0)
                            .radius(k.radius.xs)
                            .fill(k.c.warning.bg)
                            .border(1.0, k.c.warning.border)
                            .child(text(hint).font(k.ty.small).color(k.c.warning.fg).wrap()),
                    );
                }
                tree_col.child(tree_el)
            } else {
                empty_state(
                    theme,
                    "recovery-virtual-tree-empty",
                    tr(lang, "recovery.scan.view_tree"),
                    tr(lang, "recovery.scan.empty"),
                )
            }
        }
        RecoveryViewMode::TypeList => {
            if filtered.is_empty() {
                empty_state(
                    theme,
                    "recovery-candidate-list-empty",
                    tr(lang, "recovery.scan.view_list"),
                    tr(lang, "recovery.scan.empty"),
                )
            } else {
                let (start, end, pager) = pagination_bar_with_page_size(
                    theme,
                    "recovery-deep-scan",
                    GuiListKind::RecoveryDeepScan,
                    filtered.len(),
                    50,
                    state,
                    dispatch,
                );
                let mut rows = col().key("recovery-candidate-list").w_full().gap(6.0);
                for c in &filtered[start..end] {
                    let cid = c.id;
                    let selected = rec.selected_candidate_ids.contains(&cid);
                    let focused = rec.focused_candidate_id == Some(cid);
                    let display_name = c
                        .original_name
                        .clone()
                        .unwrap_or_else(|| format!("carved_{}.{}", c.id, c.extension));
                    rows = rows.child(
                        row()
                            .key(format!("recovery-cand-row-{cid}"))
                            .role("button")
                            .label(format!(
                                "{display_name} ({})",
                                format_bytes_localized(lang, c.size_bytes)
                            ))
                            .w_full()
                            .padding(8.0)
                            .gap(8.0)
                            .center_y()
                            .radius(k.radius.sm)
                            .fill(if focused || selected {
                                k.c.info.bg
                            } else {
                                k.c.layer_02
                            })
                            .border(
                                1.0,
                                if focused {
                                    k.c.info.fg
                                } else {
                                    k.c.border_muted
                                },
                            )
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::InspectRecoveryItem(
                                        RecoveryInspectorTarget::DeepScanCandidate(cid),
                                    ),
                                );
                            })
                            .child(
                                Checkbox::new(selected)
                                    .label(&display_name)
                                    .hide_label()
                                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::ToggleRecoveryCandidate(cid));
                                    })
                                    .build(k),
                            )
                            .child(
                                col()
                                    .grow(1.0)
                                    .shrink()
                                    .gap(2.0)
                                    .child(
                                        text(&display_name)
                                            .font(k.ty.ui_medium)
                                            .color(k.c.text_base)
                                            .truncate(),
                                    )
                                    .child(
                                        text(format!(
                                            "{} • {} • offset 0x{:x}",
                                            c.kind,
                                            c.virtual_path.as_deref().unwrap_or("—"),
                                            c.offset
                                        ))
                                        .font(k.ty.small)
                                        .color(k.c.text_muted)
                                        .truncate(),
                                    ),
                            )
                            .child(recoverability_badge(theme, lang, c.recoverability))
                            .child(
                                text(format_bytes_localized(lang, c.size_bytes))
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted),
                            ),
                    );
                }
                if let Some(pager_el) = pager {
                    rows = rows.child(pager_el);
                }
                col()
                    .w_full()
                    .max_h(380.0)
                    .scroll(ScrollSpec {
                        stick_bottom: false,
                    })
                    .child(rows)
            }
        }
    };

    let left_pane = col().w_full().gap(8.0).child(left_header).child(left_body);
    let export_and_repair = render_export_and_repair(state, theme, lang, dispatch);
    let unlock_card = render_encrypted_unlock_card(state, theme, lang, dispatch);
    let raid_card = render_virtual_raid_builder_card(state, theme, lang, dispatch);
    let acr_card = render_acr_video_stitch_card(state, theme, lang, dispatch);
    let forensics_cards = render_forensics_tools_row(state, theme, lang, dispatch);

    col()
        .key("recovery-tab-deep-scan")
        .w_full()
        .gap(12.0)
        .child(source_card)
        .child(unlock_card)
        .child(left_pane)
        .child(export_and_repair)
        .child(acr_card)
        .child(forensics_cards)
        .child(raid_card)
}

fn render_export_and_repair<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let insp_col = col().w_full().gap(10.0);

    // Export destination & Different-Volume Destination Guard
    let mut gate_col = col().key("recovery-export-gate").w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                TextInput::new(&state.widgets.recovery_export_dest_edit)
                    .placeholder(tr(lang, "recovery.dest.placeholder"))
                    .label(tr(lang, "recovery.dest.placeholder"))
                    .width(Some(240.0))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_export_dest_edit)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let raw = s
                            .gui()
                            .widgets
                            .recovery_export_dest_edit
                            .text
                            .trim()
                            .to_string();
                        if raw.is_empty() {
                            s.gui_mut().recovery.export_dest_dir = None;
                            s.gui_mut().recovery.dest_check = None;
                        } else {
                            dispatch(s, tx, GuiAction::SetRecoveryExportDest(PathBuf::from(raw)));
                        }
                    })
                    .on_submit(move |s: &mut S, tx: &mut Tx| {
                        let raw = s
                            .gui()
                            .widgets
                            .recovery_export_dest_edit
                            .text
                            .trim()
                            .to_string();
                        if !raw.is_empty() {
                            dispatch(s, tx, GuiAction::SetRecoveryExportDest(PathBuf::from(raw)));
                        }
                    })
                    .build(k)
                    .key("recovery-export-dest-input"),
            )
            .child(
                Button::new(tr(lang, "picker.choose_folder"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::PickFolder(FolderPickTarget::RecoveryExportDest),
                        );
                    })
                    .build(k)
                    .key("recovery-export-dest-btn"),
            ),
    );

    let source_flow_label = rec
        .selected_source_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "gui.rec_deep.source_drive").to_string());
    let dest_flow_label = rec
        .export_dest_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "gui.rec_deep.choose_separate_safe_destination").to_string());
    gate_col = gate_col.child(safe_destination_flow_strip(
        theme,
        lang,
        "recovery-dest-flow-strip",
        &source_flow_label,
        &dest_flow_label,
        rec.current_export_dest_check(),
    ));

    if let Some(chk) = rec.current_export_dest_check() {
        match chk {
            DestinationCheck::Separate => {
                gate_col = gate_col.child(
                    status_pill(
                        theme,
                        tr(lang, "recovery.dest.separate_verified"),
                        k.c.success.fg,
                        k.c.success.bg,
                        k.c.success.border,
                    )
                    .key("recovery-dest-separate-badge"),
                );
            }
            DestinationCheck::SameDrive { reason } => {
                gate_col = gate_col.child(safety_banner(
                    theme,
                    "recovery-dest-same-drive-banner",
                    format!(
                        "{} ({reason})",
                        tr(lang, "recovery.warn.same_drive_blocked")
                    ),
                    true,
                ));
            }
            DestinationCheck::Unknown { reason } => {
                gate_col = gate_col
                    .child(safety_banner(
                        theme,
                        "recovery-dest-unknown-banner",
                        format!(
                            "{} ({reason})",
                            tr(lang, "recovery.warn.unknown_drive_confirm")
                        ),
                        false,
                    ))
                    .child(
                        Checkbox::new(rec.allow_unknown_destination)
                            .label(tr(lang, "recovery.dest.confirm_unknown"))
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleRecoveryAllowUnknownDest);
                            })
                            .build(k)
                            .key("recovery-dest-allow-unknown-checkbox"),
                    );
            }
        }
    }

    gate_col = gate_col
        .child(
            Checkbox::new(rec.write_custody_manifest)
                .label(tr(lang, "recovery.export.custody_manifest"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleRecoveryWriteCustodyManifest);
                })
                .build(k)
                .key("recovery-export-manifest-checkbox"),
        )
        .child(
            Button::new(tr(lang, "recovery.scan.recover_selected"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(!rec.can_export_candidates())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestExportRecoveryCandidates);
                })
                .build(k)
                .key("recovery-export-btn"),
        );

    if let Some(ref mpath) = rec.last_custody_manifest_path {
        gate_col = gate_col.child(
            text(tr_fmt(
                lang,
                "recovery.export.manifest_written",
                &[("path", &mpath.display().to_string())],
            ))
            .font(k.ty.small)
            .color(k.c.success.fg)
            .wrap()
            .w_full()
            .min_w(0.0)
            .key("recovery-export-manifest-badge"),
        );
    }

    let export_card = section_card(
        theme,
        "recovery-export-card",
        tr(lang, "recovery.confirm.export_title"),
        None,
        None,
        None,
        Vec::new(),
        gate_col,
    );

    insp_col
        .child(export_card)
        .child(render_mp4_repair_card(state, theme, lang, dispatch))
}

fn render_mp4_repair_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let can_repair = rec.mp4_broken_path.is_some() && rec.mp4_reference_path.is_some();

    let strategy_defs = [
        (
            MdatStrategy::StrictSequential,
            tr(lang, "recovery.mp4_repair.strategy_strict"),
        ),
        (
            MdatStrategy::InterleavedAvScan,
            tr(lang, "recovery.mp4_repair.strategy_interleaved"),
        ),
        (
            MdatStrategy::MdatHeaderlessRecovery,
            tr(lang, "recovery.mp4_repair.strategy_headerless"),
        ),
    ];
    let strategy_labels: Vec<&str> = strategy_defs.iter().map(|(_, lbl)| *lbl).collect();
    let strategy_idx = strategy_defs
        .iter()
        .position(|(st, _)| *st == rec.mp4_mdat_strategy);

    let mut body = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .key("recovery-mp4-strategy-row")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(tr(lang, "untrunc.strategy_label"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    SegmentedControl::new(&strategy_labels, strategy_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&(st, _)) = strategy_defs.get(idx) {
                                dispatch(s, tx, GuiAction::SetMp4MdatStrategy(st));
                            }
                        })
                        .build(k)
                        .key("recovery-mp4-strategy-select"),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    TextInput::new(&state.widgets.mp4_broken_path_edit)
                        .placeholder(tr(lang, "recovery.mp4_repair.broken"))
                        .label(tr(lang, "recovery.mp4_repair.broken"))
                        .width(Some(240.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.mp4_broken_path_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let raw = s.gui().widgets.mp4_broken_path_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetMp4BrokenPath(PathBuf::from(raw)));
                        })
                        .build(k)
                        .key("recovery-mp4-broken-input"),
                )
                .child(
                    Button::new(tr(lang, "recovery.mp4_repair.broken"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickFile(FilePickTarget::Mp4BrokenFile));
                        })
                        .build(k)
                        .key("recovery-mp4-broken-pick-btn"),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    TextInput::new(&state.widgets.mp4_reference_path_edit)
                        .placeholder(tr(lang, "recovery.mp4_repair.reference"))
                        .label(tr(lang, "recovery.mp4_repair.reference"))
                        .width(Some(240.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.mp4_reference_path_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let raw = s.gui().widgets.mp4_reference_path_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetMp4ReferencePath(PathBuf::from(raw)));
                        })
                        .build(k)
                        .key("recovery-mp4-ref-input"),
                )
                .child(
                    Button::new(tr(lang, "recovery.mp4_repair.reference"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickFile(FilePickTarget::Mp4ReferenceFile));
                        })
                        .build(k)
                        .key("recovery-mp4-ref-pick-btn"),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    TextInput::new(&state.widgets.mp4_output_path_edit)
                        .placeholder(tr(lang, "recovery.mp4_repair.output_placeholder"))
                        .label(tr(lang, "recovery.mp4_repair.output_placeholder"))
                        .width(Some(240.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.mp4_output_path_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let raw = s.gui().widgets.mp4_output_path_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetMp4OutputPath(PathBuf::from(raw)));
                        })
                        .build(k)
                        .key("recovery-mp4-output-input"),
                )
                .child(
                    Button::new(tr(lang, "recovery.confirm.dry_run"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(!can_repair)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunMp4RepairStreaming { dry_run: true });
                        })
                        .build(k)
                        .key("recovery-mp4-dry-run-btn"),
                )
                .child(
                    Button::new(tr(lang, "recovery.mp4_repair.run"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(!can_repair || state.backend_read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunMp4RepairStreaming { dry_run: false });
                        })
                        .build(k)
                        .key("recovery-mp4-run-btn"),
                ),
        );

    if let Some(report) = &rec.last_mp4_repair {
        let mut rep_box = col()
            .key("recovery-mp4-repair-report")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.success.border)
            .child(kv_row(
                theme,
                tr(lang, "recovery.mp4_repair.output_label"),
                format!(
                    "{}{}",
                    report.output_path.display(),
                    if report.dry_run {
                        tr(lang, "recovery.tag_dry_run")
                    } else {
                        ""
                    }
                ),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "recovery.mp4_repair.reconstructed_label"),
                {
                    let streams = tr_fmt(
                        lang,
                        "untrunc.streams_summary",
                        &[
                            ("video", &report.reconstructed_video_samples.to_string()),
                            ("audio", &report.reconstructed_audio_samples.to_string()),
                        ],
                    );
                    let strategy = match report.strategy_used {
                        MdatStrategy::StrictSequential => {
                            tr(lang, "recovery.mp4_repair.strategy_strict")
                        }
                        MdatStrategy::InterleavedAvScan => {
                            tr(lang, "recovery.mp4_repair.strategy_interleaved")
                        }
                        MdatStrategy::MdatHeaderlessRecovery => {
                            tr(lang, "recovery.mp4_repair.strategy_headerless")
                        }
                    };
                    tr_plural_fmt(
                        lang,
                        "gui_p.rec.mp4_reconstructed",
                        report.reference_tracks,
                        &[
                            ("streams", &streams),
                            (
                                "dur",
                                &format_decimal(lang, report.estimated_duration_secs, 1),
                            ),
                            ("bytes", &format_bytes_localized(lang, report.bytes_written)),
                            ("strategy", strategy),
                        ],
                    )
                },
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "untrunc.strategy_label"),
                tr_fmt(
                    lang,
                    "untrunc.drift_compensated",
                    &[("ms", &report.drift_compensated_ms.to_string())],
                ),
                false,
            ));
        for note in &report.notes {
            rep_box = rep_box.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
        body = body.child(rep_box);
    }

    section_card(
        theme,
        "recovery-mp4-repair-card",
        tr(lang, "recovery.mp4_repair.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn render_encrypted_unlock_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let secret_placeholder = tr(lang, "unlock.passphrase_label");

    let header_actions = vec![
        status_pill(
            theme,
            tr(lang, "unlock.in_ram_badge"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
        .key("recovery-unlock-zero-disk-badge"),
    ];

    let mut body = col().w_full().gap(8.0);
    if let (Some(sess_id), Some(info)) =
        (&rec.active_unlocked_session_id, &rec.unlocked_volume_info)
    {
        let kind_s = format_encrypted_container_kind(lang, info.container_kind);
        body = body.child(
            row()
                .key("recovery-unlock-active-row")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(status_pill(
                    theme,
                    tr_fmt(
                        lang,
                        "unlock.unlocked_status",
                        &[("kind", kind_s), ("id", sess_id)],
                    ),
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ))
                .child(neutral_badge(
                    theme,
                    format!(
                        "{} • {}-bit • {}",
                        info.cipher,
                        info.key_bits,
                        format_bytes_localized(lang, info.volume_size_bytes)
                    ),
                ))
                .child(spacer())
                .child(
                    Button::new(tr(lang, "unlock.close_btn"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CloseUnlockedVolume);
                        })
                        .build(k)
                        .key("recovery-unlock-close-btn"),
                ),
        );
    } else {
        body = body.child(
            row()
                .key("recovery-unlock-form-row")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    el().w(240.0).child(
                        TextInput::new(&state.v14_edits.unlock_passphrase)
                            .placeholder(secret_placeholder)
                            .label(secret_placeholder)
                            .secure()
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.unlock_passphrase)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let v = s.gui().v14_edits.unlock_passphrase.text.clone();
                                dispatch(s, tx, GuiAction::SetUnlockPassphraseDraft(v));
                            })
                            .on_submit(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::UnlockEncryptedVolume);
                            })
                            .build(k)
                            .key("recovery-unlock-passphrase-input"),
                    ),
                )
                .child(
                    Checkbox::new(rec.unlock_use_recovery_key)
                        .label(tr(lang, "unlock.use_recovery_key_checkbox"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleUnlockUseRecoveryKey);
                        })
                        .build(k)
                        .key("recovery-unlock-recovery-key-toggle"),
                )
                .child(
                    Button::new(tr(lang, "unlock.unlock_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(
                            rec.selected_source_path.is_none()
                                || rec.unlock_passphrase_draft.is_empty(),
                        )
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::UnlockEncryptedVolume);
                        })
                        .build(k)
                        .key("recovery-unlock-submit-btn"),
                ),
        );
    }

    section_card(
        theme,
        "recovery-unlock-card",
        tr(lang, "unlock.title"),
        None,
        Some(k.c.info.fg),
        None,
        header_actions,
        body,
    )
}

fn render_acr_video_stitch_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let out_disp = rec
        .acr_output_dir
        .as_ref()
        .or(rec.export_dest_dir.as_ref())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "picker.choose_folder").to_string());

    let mut body = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                Button::new(tr(lang, "picker.choose_folder"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::PickFolder(FolderPickTarget::RecoveryAcrOutputDir),
                        );
                    })
                    .build(k)
                    .key("recovery-acr-dir-btn"),
            )
            .child(neutral_badge(theme, out_disp))
            .child(
                Checkbox::new(rec.acr_include_lrv_proxy)
                    .label(tr(lang, "acr.include_lrv"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleAcrIncludeLrvProxy);
                    })
                    .build(k)
                    .key("recovery-acr-lrv-toggle"),
            )
            .child(
                Button::new(tr(lang, "recovery.confirm.dry_run"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(rec.selected_source_path.is_none())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StitchCameraVideoAcr { dry_run: true });
                    })
                    .build(k)
                    .key("recovery-acr-dry-run-btn"),
            )
            .child(
                Button::new(tr(lang, "acr.stitch_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(rec.selected_source_path.is_none() || state.backend_read_only)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StitchCameraVideoAcr { dry_run: false });
                    })
                    .build(k)
                    .key("recovery-acr-stitch-btn"),
            ),
    );

    if let Some(rep) = &rec.acr_stitch_report {
        body = body.child(
            status_pill(
                theme,
                tr_plural_fmt(
                    lang,
                    "gui_p.rec.acr_gops_stitched",
                    rep.gop_clusters_linked,
                    &[(
                        "streams",
                        &tr_plural_fmt(
                            lang,
                            "gui_p.rec.acr_output_files",
                            rep.output_files.len(),
                            &[],
                        ),
                    )],
                ),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("recovery-acr-report-pill"),
        );
    }

    section_card(
        theme,
        "recovery-acr-card",
        tr(lang, "acr.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}

fn render_forensics_tools_row<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;

    // 1. MACB Forensic Timeline
    let mut macb_win_row = row()
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            Button::new(tr(lang, "forensics.macb_title"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(rec.active_session_id.is_none())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::BuildRecoveryMacbTimeline);
                })
                .build(k)
                .key("recovery-macb-build-btn"),
        )
        .child(
            Button::new(tr(lang, "forensics.macb_export_csv"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(rec.macb_csv.is_none())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::PickFile(FilePickTarget::MacbCsvSaveFile));
                })
                .build(k)
                .key("recovery-macb-export-csv-btn"),
        );
    for (lbl, secs) in [("10s", 10i64), ("60s", 60i64), ("300s", 300i64)] {
        let active = rec.macb_cluster_window_secs == secs;
        macb_win_row = macb_win_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetMacbClusterWindowSecs(secs));
                })
                .build(k),
        );
    }

    let mut macb_body = col().w_full().gap(6.0).child(macb_win_row);
    if let Some(rep) = &rec.macb_timeline {
        macb_body = macb_body.child(neutral_badge(
            theme,
            tr_fmt(
                lang,
                "forensics.macb_cluster",
                &[("count", &rep.clusters.len().to_string())],
            ),
        ));
        for (idx, cl) in rep.clusters.iter().take(6).enumerate() {
            macb_body = macb_body.child(
                text(tr_plural_fmt(
                    lang,
                    "gui_p.rec.macb_events",
                    cl.event_count,
                    &[
                        ("start", &cl.window_start.to_string()),
                        ("summary", &cl.summary),
                    ],
                ))
                .key(format!("recovery-macb-cluster-{idx}"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate(),
            );
        }
    }

    let macb_card = section_card(
        theme,
        "recovery-macb-card",
        tr(lang, "forensics.macb_title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        macb_body,
    );

    // 2. Unallocated Keyword & Regex Search
    let mut kw_body = col().w_full().gap(6.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                el().w(220.0).child(
                    TextInput::new(&state.v14_edits.keyword_query)
                        .placeholder(tr(lang, "forensics.keyword_placeholder"))
                        .label(tr(lang, "forensics.keyword_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.keyword_query)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().v14_edits.keyword_query.text.clone();
                            dispatch(s, tx, GuiAction::SetKeywordSearchQuery(val));
                        })
                        .build(k)
                        .key("recovery-keyword-input"),
                ),
            )
            .child(
                Checkbox::new(rec.keyword_use_regex)
                    .label(tr(lang, "forensics.keyword_regex"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleKeywordSearchRegex);
                    })
                    .build(k)
                    .key("recovery-keyword-regex-toggle"),
            )
            .child(
                Checkbox::new(rec.keyword_use_free_map)
                    .label(tr(lang, "ddrescue.allocated_only"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleKeywordSearchFreeMap);
                    })
                    .build(k)
                    .key("recovery-keyword-freemap-toggle"),
            )
            .child(
                Button::new(tr(lang, "forensics.keyword_search_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(
                        rec.selected_source_path.is_none() || rec.keyword_query.trim().is_empty(),
                    )
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SearchUnallocatedKeywords);
                    })
                    .build(k)
                    .key("recovery-keyword-search-btn"),
            ),
    );

    if let Some(kw) = &rec.keyword_search_report {
        kw_body = kw_body.child(neutral_badge(
            theme,
            tr_plural_fmt(
                lang,
                "gui_p.rec.keyword_hits",
                kw.hits.len(),
                &[("bytes", &format_bytes_localized(lang, kw.bytes_searched))],
            ),
        ));
        for (idx, hit) in kw.hits.iter().take(8).enumerate() {
            kw_body = kw_body.child(
                text(format!(
                    "0x{:x} [{}] {}",
                    hit.offset, hit.pattern, hit.matched_text
                ))
                .key(format!("recovery-keyword-hit-{idx}"))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .truncate(),
            );
        }
    }

    let kw_card = section_card(
        theme,
        "recovery-keyword-card",
        tr(lang, "forensics.keyword_title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        kw_body,
    );

    col().w_full().gap(12.0).child(macb_card).child(kw_card)
}

fn render_virtual_raid_builder_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;

    let levels = [
        (VirtualRaidLevel::Raid0, "RAID 0"),
        (VirtualRaidLevel::Raid1, "RAID 1"),
        (VirtualRaidLevel::Raid5, "RAID 5"),
        (VirtualRaidLevel::Raid6, "RAID 6"),
        (VirtualRaidLevel::Raid10, "RAID 10"),
    ];
    let level_labels: Vec<&str> = levels.iter().map(|(_, lbl)| *lbl).collect();
    let level_idx = levels.iter().position(|(lv, _)| *lv == rec.raid_level);

    let mut controls = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            text(tr(lang, "raid.level"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            SegmentedControl::new(&level_labels, level_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&(lv, _)) = levels.get(idx) {
                        dispatch(s, tx, GuiAction::SetRaidLevel(lv));
                    }
                })
                .build(k)
                .key("recovery-raid-level-select"),
        )
        .child(
            text(tr(lang, "raid.chunk_size_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for (lbl, bytes) in [("64 KiB", 64u64 * 1024), ("512 KiB", 512u64 * 1024)] {
        let active = rec.raid_chunk_size_bytes == bytes;
        controls = controls.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRaidChunkSizeBytes(bytes));
                })
                .build(k),
        );
    }

    let layouts: Vec<(VirtualRaidLayout, &str)> = if rec.raid_level == VirtualRaidLevel::Raid10 {
        vec![
            (
                VirtualRaidLayout::Raid10Near,
                tr(lang, "raid.layout_r10_near"),
            ),
            (
                VirtualRaidLayout::Raid10Far,
                tr(lang, "raid.layout_r10_far"),
            ),
        ]
    } else {
        vec![
            (
                VirtualRaidLayout::LeftSymmetric,
                tr(lang, "raid.layout_left_sym"),
            ),
            (
                VirtualRaidLayout::RightSymmetric,
                tr(lang, "raid.layout_right_sym"),
            ),
            (
                VirtualRaidLayout::LeftAsymmetric,
                tr(lang, "raid.layout_left_asym"),
            ),
            (
                VirtualRaidLayout::RightAsymmetric,
                tr(lang, "raid.layout_right_asym"),
            ),
        ]
    };
    let layout_labels: Vec<&str> = layouts.iter().map(|(_, lbl)| *lbl).collect();
    let layout_idx = layouts.iter().position(|(ly, _)| *ly == rec.raid_layout);
    let layout_row = row()
        .key("recovery-raid-layout-row")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            text(tr(lang, "raid.layout_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            SegmentedControl::new(&layout_labels, layout_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&(ly, _)) = layouts.get(idx) {
                        dispatch(s, tx, GuiAction::SetRaidLayout(ly));
                    }
                })
                .build(k)
                .key("recovery-raid-layout-select"),
        );

    let add_row = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            el().w(220.0).child(
                TextInput::new(&state.v14_edits.raid_new_member)
                    .placeholder("/path/to/member.img")
                    .label(tr(lang, "raid.members"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.raid_new_member)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().v14_edits.raid_new_member.text.clone();
                        dispatch(s, tx, GuiAction::SetRaidMemberNewDraft(val));
                    })
                    .build(k)
                    .key("recovery-raid-member-input"),
            ),
        )
        .child(
            Button::new(tr(lang, "raid.members"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AddRaidMemberPath(None));
                })
                .build(k)
                .key("recovery-raid-add-member-btn"),
        )
        .child(
            Button::new(tr(lang, "picker.choose_file"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::PickFile(FilePickTarget::VirtualRaidMemberFile),
                    );
                })
                .build(k)
                .key("recovery-raid-pick-member-btn"),
        )
        .child(
            Button::new(tr(lang, "raid.assemble_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(rec.raid_member_paths.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanVirtualRaid { run_scan: true });
                })
                .build(k)
                .key("recovery-raid-assemble-btn"),
        );

    let mut body = col()
        .w_full()
        .gap(8.0)
        .child(controls)
        .child(layout_row)
        .child(add_row);

    for (idx, slot) in rec.raid_member_paths.iter().enumerate() {
        let label = slot
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| tr(lang, "raid.missing_slot").to_string());
        body = body.child(
            row()
                .key(format!("recovery-raid-member-{idx}"))
                .w_full()
                .padding(6.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.xs)
                .fill(k.c.layer_02)
                .child(neutral_badge(theme, format!("Disk #{idx}")))
                .child(
                    text(label)
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0),
                )
                .child(
                    Button::new(
                        if slot.is_none()
                            && rec
                                .raid_member_stashed_paths
                                .get(idx)
                                .is_some_and(Option::is_some)
                        {
                            tr(lang, "raid.restore_slot")
                        } else {
                            tr(lang, "raid.missing_slot")
                        },
                    )
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleRaidMemberMissingSlot(idx));
                    })
                    .build(k),
                )
                .child(
                    Button::new("x")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveRaidMemberSlot(idx));
                        })
                        .build(k),
                ),
        );
    }

    if let Some(insp) = &rec.raid_inspection {
        let mut insp_row = row()
            .key("recovery-raid-inspection")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(neutral_badge(
                theme,
                tr_plural_fmt(
                    lang,
                    "gui_p.rec.raid_inspection",
                    insp.total_members,
                    &[
                        ("level", format_virtual_raid_level(insp.level)),
                        ("present", &insp.present_members.to_string()),
                        (
                            "bytes",
                            &format_bytes_localized(lang, insp.logical_size_bytes),
                        ),
                    ],
                ),
            ));
        if insp.degraded {
            insp_row = insp_row.child(status_pill(
                theme,
                tr_fmt(
                    lang,
                    "raid.degraded_badge",
                    &[("missing", &insp.missing_member_slots.len().to_string())],
                ),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        }
        body = body.child(insp_row);
    }

    section_card(
        theme,
        "recovery-raid-card",
        tr(lang, "raid.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        body,
    )
}
