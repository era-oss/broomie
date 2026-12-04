use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{
    DestinationCheck, PreviewKind, Recoverability, ScanMode, ValidationLevel,
};
use broomie_i18n::tr;
use rune::{El, ScrollSpec, SurfaceFit, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Progress, SegmentedControl, SplitPane, TextInput,
    Tree, TreeItem,
};

use super::{drive_permission_banner, recoverability_badge, safety_banner};
use crate::components::inspector::{empty_state, kv_row, neutral_badge, section_card, status_pill};
use crate::state::{
    ALL_MEDIA_CATEGORIES, FilePickTarget, FolderPickTarget, GuiAction, GuiState, RecoverySubTab,
    RecoveryViewMode, format_bytes, media_category_label,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) fn render_deep_scan<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let locked_encrypted = rec.is_source_locked_encrypted();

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
            format_bytes(d.total_bytes)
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
                    "{} ({:?})",
                    tr(lang, "recovery.warn.encrypted_locked"),
                    drive.encryption
                ),
                true,
            ));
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
        Button::new("All Types")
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
            Button::new(media_category_label(cat))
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

    source_col = source_col.child(cat_row).child(scan_actions);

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
                    text(format!(
                        "{}: {} / {} • {} candidate(s) • {} bad ranges",
                        prog.phase,
                        format_bytes(prog.bytes_scanned),
                        format_bytes(prog.total_bytes),
                        prog.candidates_found,
                        prog.bad_sector_ranges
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
    let view_labels = [
        tr(lang, RecoveryViewMode::VirtualTree.i18n_key()),
        tr(lang, RecoveryViewMode::TypeList.i18n_key()),
    ];
    let view_idx = RecoveryViewMode::ALL
        .iter()
        .position(|&m| m == rec.view_mode);

    let filtered = rec.filtered_candidates(&state.search_query);

    let mut left_header = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            SegmentedControl::new(&view_labels, view_idx)
                .fit()
                .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                    if let Some(&m) = RecoveryViewMode::ALL.get(idx) {
                        dispatch(s, tx, GuiAction::SetRecoveryViewMode(m));
                    }
                })
                .build(k)
                .key("recovery-view-mode"),
        )
        .child(
            TextInput::new(&state.widgets.recovery_cand_search_edit)
                .placeholder("Filter candidates...")
                .width(Some(180.0))
                .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_cand_search_edit)
                .on_change(move |s: &mut S, tx: &mut Tx| {
                    let val = s.gui().widgets.recovery_cand_search_edit.text.clone();
                    dispatch(s, tx, GuiAction::SetRecoveryCandidateSearch(val));
                })
                .build(k)
                .key("recovery-cand-search"),
        )
        .child(
            Button::new("Select All")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectAllRecoveryCandidates);
                })
                .build(k),
        )
        .child(
            Button::new("Clear")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ClearRecoveryCandidates);
                })
                .build(k),
        );

    let rec_filters: [(&str, Option<&str>); 6] = [
        ("All", None),
        (tr(lang, "recovery.score.high"), Some("high")),
        (tr(lang, "recovery.score.partial"), Some("partial")),
        (tr(lang, "recovery.score.overwritten"), Some("overwritten")),
        (tr(lang, "recovery.score.trim_suspected"), Some("trim")),
        (tr(lang, "recovery.score.unverified"), Some("unverified")),
    ];
    for (lbl, key_opt) in rec_filters {
        let active = rec.recoverability_filter.as_deref() == key_opt;
        let next_filter = key_opt.map(str::to_string);
        left_header = left_header.child(
            Button::new(lbl)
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
                        GuiAction::SetRecoveryRecoverabilityFilter(next_filter.clone()),
                    );
                })
                .build(k),
        );
    }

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
                        dispatch(s, tx, GuiAction::FocusRecoveryCandidate(cid));
                    }
                })
                .scroll_bar(true)
                .build(host, k);
                col()
                    .key("recovery-virtual-tree")
                    .w_full()
                    .h(380.0)
                    .min_h(0.0)
                    .padding(6.0)
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .child(tree_el)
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
                let mut rows = col().key("recovery-candidate-list").w_full().gap(6.0);
                for c in filtered.iter().take(200) {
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
                            .label(format!("{display_name} ({})", format_bytes(c.size_bytes)))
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
                                dispatch(s, tx, GuiAction::FocusRecoveryCandidate(cid));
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
                                text(format_bytes(c.size_bytes))
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted),
                            ),
                    );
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

    let right_pane = render_candidate_inspector(state, theme, lang, dispatch);

    let split = SplitPane::horizontal(state.widgets.split_recovery_ratio, left_pane, right_pane)
        .key("recovery-results-split")
        .min_sizes(300.0, 280.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_recovery_ratio = r;
        })
        .build(k);

    col()
        .key("recovery-tab-deep-scan")
        .w_full()
        .gap(12.0)
        .child(source_card)
        .child(split)
}

fn render_candidate_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;
    let mut insp_col = col().key("recovery-inspector-pane").w_full().gap(10.0);

    if let Some(cand) = rec.focused_candidate() {
        let cid = cand.id;
        let selected = rec.selected_candidate_ids.contains(&cid);
        let title = cand
            .original_name
            .clone()
            .unwrap_or_else(|| format!("carved_{}.{}", cand.id, cand.extension));
        let mut meta = col()
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(recoverability_badge(theme, lang, cand.recoverability))
                    .child(neutral_badge(theme, format!("{:?}", cand.validation)))
                    .child(spacer())
                    .child(
                        Button::new(if selected { "Deselect" } else { "Select" })
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleRecoveryCandidate(cid));
                            })
                            .build(k),
                    ),
            )
            .child(kv_row(theme, "Kind", &cand.kind, false))
            .child(kv_row(theme, "Size", format_bytes(cand.size_bytes), true))
            .child(kv_row(
                theme,
                "Offset / Extents",
                format!("0x{:x} ({} extent(s))", cand.offset, cand.extents.len()),
                true,
            ))
            .child(kv_row(
                theme,
                "Virtual Path",
                cand.virtual_path.as_deref().unwrap_or("—"),
                true,
            ));

        if cand.validation == ValidationLevel::Unverified
            || cand.recoverability == Recoverability::Unverified
        {
            meta = meta.child(safety_banner(
                theme,
                "recovery-warn-unverified",
                tr(lang, "recovery.warn.unverified_file"),
                false,
            ));
        }

        // Preview rendering
        if let Some(prev) = &rec.preview
            && prev.candidate_id == cid
        {
            let mut prev_box = col()
                .key("recovery-preview-box")
                .w_full()
                .padding(8.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted);
            match prev.kind {
                PreviewKind::ImageThumbnailPng => {
                    if let Some((px_id, px)) = &state.widgets.recovery_preview_pixels
                        && *px_id == cid
                    {
                        prev_box = prev_box.child(
                            el().key("recovery-preview-image")
                                .w(240.0)
                                .h(180.0)
                                .radius(k.radius.xs)
                                .pixels_fit(px, SurfaceFit::Fit),
                        );
                    }
                    prev_box = prev_box.child(
                        text(format!(
                            "PNG Thumbnail {}×{} ({} bytes)",
                            prev.width.unwrap_or(0),
                            prev.height.unwrap_or(0),
                            prev.data.len()
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                    );
                }
                PreviewKind::TextSnippet | PreviewKind::HexDump => {
                    let body_txt = prev.text.as_deref().unwrap_or("");
                    prev_box = prev_box.child(
                        text(body_txt)
                            .key("recovery-preview-text")
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .wrap(),
                    );
                }
                PreviewKind::Unsupported => {
                    prev_box = prev_box.child(
                        text(prev.note.as_deref().unwrap_or("Preview unavailable."))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    );
                }
            }
            meta = meta.child(prev_box);
        }

        insp_col = insp_col.child(section_card(
            theme,
            "recovery-candidate-detail-card",
            title,
            Some(tr(lang, "recovery.scan.preview_title").to_string()),
            None,
            None,
            Vec::new(),
            meta,
        ));
    } else {
        insp_col = insp_col.child(empty_state(
            theme,
            "recovery-no-preview",
            tr(lang, "recovery.scan.preview_title"),
            tr(lang, "recovery.scan.no_preview"),
        ));
    }

    // Export destination & Different-Volume Destination Guard
    let mut gate_col = col().key("recovery-export-gate").w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                TextInput::new(&state.widgets.recovery_export_dest_edit)
                    .placeholder("Separate destination folder...")
                    .width(Some(240.0))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_export_dest_edit)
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

    if let Some(chk) = rec.current_export_dest_check() {
        match chk {
            DestinationCheck::Separate => {
                gate_col = gate_col.child(
                    status_pill(
                        theme,
                        "Safe separate destination verified",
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
                            .label("I confirm destination is on a separate volume")
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleRecoveryAllowUnknownDest);
                            })
                            .build(k)
                            .key("recovery-dest-allow-unknown-checkbox"),
                    );
            }
        }
    }

    gate_col = gate_col.child(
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

    let mut body = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    TextInput::new(&state.widgets.mp4_broken_path_edit)
                        .placeholder(tr(lang, "recovery.mp4_repair.broken"))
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
                        .placeholder("Output .mp4 path (optional, defaults beside broken file)...")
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
                            dispatch(s, tx, GuiAction::RunMp4Repair { dry_run: true });
                        })
                        .build(k)
                        .key("recovery-mp4-dry-run-btn"),
                )
                .child(
                    Button::new(tr(lang, "recovery.mp4_repair.run"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(!can_repair)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunMp4Repair { dry_run: false });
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
                "Output",
                format!(
                    "{}{}",
                    report.output_path.display(),
                    if report.dry_run { " [Dry-Run]" } else { "" }
                ),
                true,
            ))
            .child(kv_row(
                theme,
                "Reconstructed",
                format!(
                    "{} track(s) • {} video / {} audio samples • {:.1}s • {}",
                    report.reference_tracks,
                    report.reconstructed_video_samples,
                    report.reconstructed_audio_samples,
                    report.estimated_duration_secs,
                    format_bytes(report.bytes_written),
                ),
                true,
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
