use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{DestinationCheck, PartitionEntry};
use broomie_i18n::tr;
use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Progress, TextInput};

use super::safety_banner;
use crate::components::inspector::{empty_state, kv_row, neutral_badge, section_card, status_pill};
use crate::state::{FilePickTarget, GuiAction, GuiState, format_bytes, format_sector_hex_dump};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) fn render_imaging<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;

    let smart_match = rec.matching_smart_report(
        &state.predictive_smart_reports,
        &state.predictive_smart_trends,
    );

    // 1. Partition Table & Drive Health
    let part_body = if let Some(insp) = &rec.inspection {
        let mut badges = row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .child(neutral_badge(theme, format!("{:?}", insp.drive.scheme)))
            .child(neutral_badge(theme, format!("{:?}", insp.drive.encryption)))
            .child(neutral_badge(
                theme,
                if insp.drive.is_ssd == Some(true) {
                    "SSD"
                } else {
                    "HDD/Image"
                },
            ))
            .child(neutral_badge(
                theme,
                format!("{} sector", insp.drive.sector_size),
            ));
        if let Some((rep, trend_opt)) = smart_match {
            let (grade_lbl, role) = match rep.grade {
                SmartHealthGrade::Healthy => (tr(lang, "smart.healthy"), k.c.success),
                SmartHealthGrade::Warning => (tr(lang, "smart.warning"), k.c.warning),
                SmartHealthGrade::Failing => (tr(lang, "smart.failing"), k.c.danger),
                SmartHealthGrade::Unknown => (tr(lang, "monitor.smart_unknown"), k.c.info),
            };
            badges = badges.child(
                status_pill(
                    theme,
                    format!("{}: {grade_lbl}", tr(lang, "smart.title")),
                    role.fg,
                    role.bg,
                    role.border,
                )
                .key("imaging-smart-badge"),
            );
            if let Some(trend) = trend_opt
                && trend.worsening
            {
                badges = badges.child(status_pill(
                    theme,
                    &trend.summary,
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                ));
            }
        }
        let mut pcol = col().w_full().gap(6.0).child(badges);
        if let Some((rep, _)) = smart_match
            && (rep.grade == SmartHealthGrade::Failing || rep.recommend_image_first)
        {
            let reasons = if rep.reasons.is_empty() {
                String::new()
            } else {
                format!(" ({})", rep.reasons.join("; "))
            };
            pcol = pcol.child(safety_banner(
                theme,
                "imaging-smart-failing-banner",
                format!("{}{reasons}", tr(lang, "smart.image_first_cta")),
                true,
            ));
        }
        if let Some(free) = insp.free_bytes_estimate {
            pcol = pcol.child(kv_row(theme, "Est. Free", format_bytes(free), true));
        }
        for p in &insp.partitions {
            pcol = pcol.child(render_partition_row(theme, p));
        }
        pcol
    } else {
        let mut fallback = col().w_full().gap(8.0);
        if let Some((rep, trend_opt)) = smart_match {
            let (grade_lbl, role) = match rep.grade {
                SmartHealthGrade::Healthy => (tr(lang, "smart.healthy"), k.c.success),
                SmartHealthGrade::Warning => (tr(lang, "smart.warning"), k.c.warning),
                SmartHealthGrade::Failing => (tr(lang, "smart.failing"), k.c.danger),
                SmartHealthGrade::Unknown => (tr(lang, "monitor.smart_unknown"), k.c.info),
            };
            let mut srow = row().w_full().gap(8.0).flex_wrap().child(
                status_pill(
                    theme,
                    format!("{}: {grade_lbl}", tr(lang, "smart.title")),
                    role.fg,
                    role.bg,
                    role.border,
                )
                .key("imaging-smart-badge"),
            );
            if let Some(trend) = trend_opt
                && trend.worsening
            {
                srow = srow.child(status_pill(
                    theme,
                    &trend.summary,
                    k.c.danger.fg,
                    k.c.danger.bg,
                    k.c.danger.border,
                ));
            }
            fallback = fallback.child(srow);
            if rep.grade == SmartHealthGrade::Failing || rep.recommend_image_first {
                let reasons = if rep.reasons.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", rep.reasons.join("; "))
                };
                fallback = fallback.child(safety_banner(
                    theme,
                    "imaging-smart-failing-banner",
                    format!("{}{reasons}", tr(lang, "smart.image_first_cta")),
                    true,
                ));
            }
        }
        fallback.child(empty_state(
            theme,
            "recovery-partitions-empty",
            tr(lang, "recovery.imaging.partitions"),
            "Select a drive or disk image in Deep Scan to inspect its partition table.",
        ))
    };

    let part_card = section_card(
        theme,
        "recovery-partitions-card",
        tr(lang, "recovery.imaging.partitions"),
        None,
        None,
        None,
        Vec::new(),
        part_body,
    );

    // 2. Byte-for-Byte Disk Imaging
    let mut img_col = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                TextInput::new(&state.widgets.recovery_image_dest_edit)
                    .placeholder(tr(lang, "recovery.imaging.dest_placeholder"))
                    .width(Some(300.0))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_image_dest_edit)
                    .on_submit(move |s: &mut S, tx: &mut Tx| {
                        let raw = s
                            .gui()
                            .widgets
                            .recovery_image_dest_edit
                            .text
                            .trim()
                            .to_string();
                        if !raw.is_empty() {
                            dispatch(s, tx, GuiAction::SetRecoveryImageDest(PathBuf::from(raw)));
                        }
                    })
                    .build(k)
                    .key("recovery-image-dest-input"),
            )
            .child(
                Button::new("Save .img...")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PickSaveDiskImage);
                    })
                    .build(k)
                    .key("recovery-image-save-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.imaging.resume_map"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::PickFile(FilePickTarget::RecoveryDiskImageResumeMap),
                        );
                    })
                    .build(k)
                    .key("recovery-image-resume-map-btn"),
            ),
    );

    if let Some(map_path) = &rec.image_resume_map_path {
        img_col = img_col.child(
            row()
                .key("recovery-image-resume-map-row")
                .w_full()
                .gap(8.0)
                .center_y()
                .child(neutral_badge(
                    theme,
                    format!("Resume map: {}", map_path.display()),
                ))
                .child(
                    Button::new("Clear Map")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetRecoveryImageMapPath(None));
                        })
                        .build(k)
                        .key("recovery-image-resume-map-clear-btn"),
                ),
        );
    }

    if let Some(chk) = rec.current_image_dest_check() {
        match chk {
            DestinationCheck::Separate => {
                img_col = img_col.child(status_pill(
                    theme,
                    "Safe separate image destination verified",
                    k.c.success.fg,
                    k.c.success.bg,
                    k.c.success.border,
                ));
            }
            DestinationCheck::SameDrive { reason } => {
                img_col = img_col.child(safety_banner(
                    theme,
                    "recovery-image-same-drive-banner",
                    format!(
                        "{} ({reason})",
                        tr(lang, "recovery.warn.same_drive_blocked")
                    ),
                    true,
                ));
            }
            DestinationCheck::Unknown { reason } => {
                img_col = img_col
                    .child(safety_banner(
                        theme,
                        "recovery-image-unknown-banner",
                        format!(
                            "{} ({reason})",
                            tr(lang, "recovery.warn.unknown_drive_confirm")
                        ),
                        false,
                    ))
                    .child(
                        Checkbox::new(rec.image_allow_unknown_dest)
                            .label("I confirm disk image path is on a separate volume")
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleRecoveryImageAllowUnknownDest);
                            })
                            .build(k),
                    );
            }
        }
    }

    img_col = img_col.child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .child(
                Button::new(tr(lang, "recovery.imaging.create"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(!rec.can_start_imaging())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::StartRecoveryDiskImage);
                    })
                    .build(k)
                    .key("recovery-create-image-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.scan.run_background"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(
                        !rec.can_start_imaging()
                            || !matches!(
                                state.runtime_info.mode,
                                broomie_core::BackendMode::Daemon { .. }
                            ),
                    )
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SubmitRecoveryImageBackgroundJob);
                    })
                    .build(k)
                    .key("recovery-bg-image-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.scan.cancel"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(!rec.imaging)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CancelRecoveryDiskImage);
                    })
                    .build(k)
                    .key("recovery-cancel-image-btn"),
            ),
    );

    if let Some(prog) = &rec.image_progress {
        let pct = if prog.total_bytes > 0 {
            Some((prog.bytes_done as f32 / prog.total_bytes as f32).clamp(0.0, 1.0))
        } else {
            None
        };
        img_col = img_col.child(
            col()
                .key("recovery-image-progress")
                .w_full()
                .gap(4.0)
                .child(
                    text(format!(
                        "{} / {} • {}: {}",
                        format_bytes(prog.bytes_done),
                        format_bytes(prog.total_bytes),
                        tr(lang, "recovery.imaging.bad_sectors"),
                        format_bytes(prog.bytes_unreadable)
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                )
                .child(Progress::new(pct).build(k)),
        );
    }
    if let Some(sum) = &rec.image_summary {
        img_col = img_col.child(kv_row(
            theme,
            "Last Disk Image",
            format!(
                "{} ({} written, {} bad ranges)",
                sum.image_path.display(),
                format_bytes(sum.bytes_written),
                sum.bad_ranges.len()
            ),
            true,
        ));
    }

    let imaging_card = section_card(
        theme,
        "recovery-imaging-card",
        tr(lang, "recovery.imaging.title"),
        None,
        Some(k.c.info.fg),
        None,
        Vec::new(),
        img_col,
    );

    // 3. Saved Sessions
    let sess_body = if rec.sessions.is_empty() {
        empty_state(
            theme,
            "recovery-sessions-empty",
            tr(lang, "recovery.sessions.title"),
            tr(lang, "recovery.sessions.empty"),
        )
    } else {
        let mut scol = col().w_full().gap(6.0);
        for sess in &rec.sessions {
            let sid_load = sess.id.clone();
            let sid_resume = sess.id.clone();
            let sid_del = sess.id.clone();
            scol = scol.child(
                row()
                    .key(format!("recovery-session-row-{}", sess.id))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text(format!(
                                    "{} ({}) • {}",
                                    sess.source_path, sess.filesystem, sess.scan_mode
                                ))
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate(),
                            )
                            .child(
                                text(format!(
                                    "Status: {} • {} candidate(s) • {} bad ranges",
                                    sess.status,
                                    sess.candidate_count,
                                    sess.bad_ranges.len()
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.sessions.load"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::LoadRecoverySession(sid_load.clone()));
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.sessions.resume"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ResumeRecoverySession(sid_resume.clone()),
                                );
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.sessions.delete"))
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestDeleteRecoverySession(sid_del.clone()),
                                );
                            })
                            .build(k),
                    ),
            );
        }
        scol
    };

    let sessions_card = section_card(
        theme,
        "recovery-sessions-card",
        tr(lang, "recovery.sessions.title"),
        None,
        None,
        None,
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshRecoverySessions);
                })
                .build(k),
        ],
        sess_body,
    );

    // 4. Sector Hex Viewer
    let hex_dump = format_sector_hex_dump(rec.sector_hex_offset, &rec.sector_hex_bytes);
    let hex_body = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&state.widgets.recovery_hex_offset_edit)
                        .placeholder("Offset bytes (e.g. 0, 512)...")
                        .width(Some(180.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_hex_offset_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            if let Ok(off) = s
                                .gui()
                                .widgets
                                .recovery_hex_offset_edit
                                .text
                                .trim()
                                .parse::<u64>()
                            {
                                dispatch(s, tx, GuiAction::SetRecoveryHexOffset(off));
                            }
                        })
                        .build(k)
                        .key("recovery-hex-offset-input"),
                )
                .child(
                    Button::new("Prev 512B")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(rec.selected_source_path.is_none() || rec.sector_hex_offset == 0)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StepRecoveryHexSector(-1));
                        })
                        .build(k)
                        .key("recovery-hex-prev-btn"),
                )
                .child(
                    Button::new("Next 512B")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(rec.selected_source_path.is_none())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StepRecoveryHexSector(1));
                        })
                        .build(k)
                        .key("recovery-hex-next-btn"),
                )
                .child(neutral_badge(
                    theme,
                    format!(
                        "Offset 0x{:x} ({})",
                        rec.sector_hex_offset, rec.sector_hex_offset
                    ),
                )),
        )
        .child(
            col()
                .key("recovery-hex-dump")
                .w_full()
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(if hex_dump.is_empty() {
                        "No sector bytes loaded. Select a drive or disk image to inspect sector 0."
                    } else {
                        &hex_dump
                    })
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .wrap(),
                ),
        );

    let hex_card = section_card(
        theme,
        "recovery-hex-card",
        tr(lang, "recovery.imaging.hex_viewer"),
        None,
        None,
        None,
        Vec::new(),
        hex_body,
    );

    col()
        .key("recovery-tab-imaging")
        .w_full()
        .gap(12.0)
        .child(part_card)
        .child(imaging_card)
        .child(sessions_card)
        .child(hex_card)
}

fn render_partition_row(theme: &BroomieTheme, p: &PartitionEntry) -> El {
    let k = &theme.kit;
    row()
        .key(format!("recovery-part-row-{}", p.index))
        .w_full()
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.xs)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(neutral_badge(theme, format!("#{}", p.index)))
        .child(
            col()
                .grow(1.0)
                .shrink()
                .gap(2.0)
                .child(
                    text(format!(
                        "{} — {}",
                        p.name.as_deref().unwrap_or("Partition"),
                        p.type_name
                    ))
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .truncate(),
                )
                .child(
                    text(format!(
                        "offset 0x{:x} • fs: {}",
                        p.start_offset,
                        p.filesystem_hint.as_deref().unwrap_or("unknown")
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                ),
        )
        .child(
            text(format_bytes(p.size_bytes))
                .font(k.ty.mono)
                .color(k.c.text_muted),
        )
}
