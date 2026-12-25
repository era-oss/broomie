use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{
    DdrescuePhase, DestinationCheck, EmergencyEvacuationPriority, LostPartitionStatus,
    PartitionConfidence, PartitionDiscoverySource, PartitionEntry,
};
use broomie_i18n::{format_number, tr, tr_fmt, tr_plural_fmt};
use rune::{El, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Progress, Switch, TextInput};

use super::{drive_permission_banner, safe_destination_flow_strip, safety_banner};
use crate::components::inspector::{
    callout_banner, empty_state, kv_row, neutral_badge, section_card, status_pill,
};
use crate::state::{
    DDRESCUE_SIZE_PRESETS, FilePickTarget, FolderPickTarget, GuiAction, GuiState,
    format_bytes_localized, format_ddrescue_phase_localized, format_ddrescue_size_label,
    format_encryption_status, format_partition_scheme_localized, format_sector_hex_dump,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn format_partition_discovery_source(
    src: PartitionDiscoverySource,
    lang: Language,
) -> &'static str {
    match src {
        PartitionDiscoverySource::PrimaryGpt => tr(lang, "gui.rec_img.primary_gpt"),
        PartitionDiscoverySource::BackupGpt => tr(lang, "recovery.partitions.status_backup_gpt"),
        PartitionDiscoverySource::Mbr => tr(lang, "gui.rec_img.mbr_table"),
        PartitionDiscoverySource::FilesystemSignatureScan => tr(lang, "gui.rec_img.signature_scan"),
    }
}

fn parse_hex_or_dec_offset(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let clean: String = hex.chars().filter(|c| *c != '_').collect();
        if clean.is_empty() {
            return None;
        }
        u64::from_str_radix(&clean, 16).ok()
    } else {
        let clean: String = trimmed.chars().filter(|c| *c != '_').collect();
        clean.parse::<u64>().ok()
    }
}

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
            .child(neutral_badge(
                theme,
                format_partition_scheme_localized(lang, insp.drive.scheme),
            ))
            .child(neutral_badge(
                theme,
                format_encryption_status(insp.drive.encryption, lang),
            ))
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
                tr_fmt(
                    lang,
                    "gui_m.rec.sector_size",
                    &[("bytes", &format_number(lang, insp.drive.sector_size))],
                ),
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
        if let Some(notice) = &insp.permission_notice {
            pcol = pcol.child(drive_permission_banner(
                state,
                theme,
                lang,
                "imaging-drive-permission-banner",
                notice,
                dispatch,
            ));
        }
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
            pcol = pcol.child(kv_row(
                theme,
                tr(lang, "recovery.imaging.est_free"),
                format_bytes_localized(lang, free),
                true,
            ));
        }
        for p in &insp.partitions {
            pcol = pcol.child(render_partition_row(theme, lang, p));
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
            tr(lang, "recovery.imaging.partitions_empty"),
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
                    .label(tr(lang, "recovery.imaging.dest_placeholder"))
                    .width(Some(300.0))
                    .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_image_dest_edit)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let raw = s
                            .gui()
                            .widgets
                            .recovery_image_dest_edit
                            .text
                            .trim()
                            .to_string();
                        if raw.is_empty() {
                            s.gui_mut().recovery.image_dest_path = None;
                            s.gui_mut().recovery.image_dest_check = None;
                        } else {
                            dispatch(s, tx, GuiAction::SetRecoveryImageDest(PathBuf::from(raw)));
                        }
                    })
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
                Button::new(tr(lang, "recovery.imaging.save_img_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PickSaveDiskImage);
                    })
                    .build(k)
                    .key("recovery-image-save-btn"),
            )
            .child(
                Button::new(tr(lang, "recovery.imaging.resume_map"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    tr_fmt(
                        lang,
                        "recovery.imaging.resume_map_badge",
                        &[("path", &map_path.display().to_string())],
                    ),
                ))
                .child(
                    Button::new(tr(lang, "recovery.imaging.clear_map_btn"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetRecoveryImageMapPath(None));
                        })
                        .build(k)
                        .key("recovery-image-resume-map-clear-btn"),
                ),
        );
    }

    let src_flow = rec
        .selected_source_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "gui.rec_deep.source_drive").to_string());
    let img_flow = rec
        .image_dest_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "gui.rec_img.separate_image_output_img").to_string());
    img_col = img_col.child(safe_destination_flow_strip(
        theme,
        lang,
        "recovery-image-dest-flow-strip",
        &src_flow,
        &img_flow,
        rec.current_image_dest_check(),
    ));

    if let Some(chk) = rec.current_image_dest_check() {
        match chk {
            DestinationCheck::Separate => {
                img_col = img_col.child(status_pill(
                    theme,
                    tr(lang, "recovery.imaging.separate_verified"),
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
                            .label(tr(lang, "recovery.imaging.confirm_unknown"))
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                    .on_press(move |s: &mut S, tx: &mut Tx| {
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
                        format_bytes_localized(lang, prog.bytes_done),
                        format_bytes_localized(lang, prog.total_bytes),
                        tr(lang, "recovery.imaging.bad_sectors"),
                        format_bytes_localized(lang, prog.bytes_unreadable)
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
            tr(lang, "recovery.imaging.last_disk_image"),
            tr_fmt(
                lang,
                "recovery.imaging.last_summary",
                &[
                    ("path", &sum.image_path.display().to_string()),
                    ("written", &format_bytes_localized(lang, sum.bytes_written)),
                    ("bad", &sum.bad_ranges.len().to_string()),
                ],
            ),
            true,
        ));
    }

    // 4-Phase ddrescue Disk Imager controls, phase pills, and Bad-Sector Heatmap
    let mut retries_row = row()
        .key("recovery-ddrescue-controls")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            Switch::new(rec.ddrescue_mode)
                .label(tr(lang, "recovery.ddrescue.title"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleDdrescueMode);
                })
                .build(k)
                .key("recovery-ddrescue-toggle"),
        )
        .child(
            text(tr(lang, "recovery.ddrescue.retries_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for &retries in &[0u32, 2, 5] {
        retries_row = retries_row.child(
            Button::new(format!("{retries}x"))
                .variant(if rec.ddrescue_retries == retries {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDdrescueRetries(retries));
                })
                .build(k)
                .key(format!("recovery-ddrescue-retries-{retries}")),
        );
    }
    let blk_lbl = format_ddrescue_size_label(rec.ddrescue_block_size.as_deref());
    let skip_lbl = format_ddrescue_size_label(rec.ddrescue_skip_size.as_deref());
    let force_suffix = if rec.ddrescue_force {
        tr(lang, "gui.rec_img.force")
    } else {
        ""
    };
    retries_row = retries_row
        .child(neutral_badge(
            theme,
            tr_fmt(
                lang,
                "gui.rec_img.block_skip_x_retries",
                &[
                    ("blk_lbl", &blk_lbl),
                    ("skip_lbl", &skip_lbl),
                    ("0", &rec.ddrescue_retries.to_string()),
                    ("force_suffix", force_suffix),
                ],
            ),
        ))
        .child(
            Button::new(tr(lang, "recovery.ddrescue.title"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!rec.can_start_ddrescue())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StartDdrescueImage);
                })
                .build(k)
                .key("recovery-start-ddrescue-btn"),
        );
    if state.ui_mode == crate::state::GuiUiMode::Power {
        img_col = img_col
            .child(retries_row)
            .child(ddrescue_size_preset_row(
                theme,
                "recovery-ddrescue-block-presets",
                "recovery-ddrescue-block",
                tr(lang, "gui.rec_img.block_size"),
                lang,
                rec.ddrescue_block_size.as_deref(),
                GuiAction::SetDdrescueBlockSize,
                dispatch,
            ))
            .child(ddrescue_size_preset_row(
                theme,
                "recovery-ddrescue-skip-presets",
                "recovery-ddrescue-skip",
                tr(lang, "gui.rec_img.skip_size"),
                lang,
                rec.ddrescue_skip_size.as_deref(),
                GuiAction::SetDdrescueSkipSize,
                dispatch,
            ))
            .child(
                Checkbox::new(rec.ddrescue_force)
                    .label(tr(lang, "gui.rec_img.force_ddrescue_on_unverified_destina"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleDdrescueForce);
                    })
                    .build(k)
                    .key("recovery-ddrescue-force-toggle"),
            );
    } else {
        img_col = img_col.child(retries_row);
    }

    // v0.14.0 Stage A: ddrescue -m domain mapfile, --fill-mode, thermal pause & bad-sector impact
    let mut thermal_row = row()
        .key("recovery-ddrescue-thermal-row")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(tr(lang, "ddrescue.thermal_pause_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for (lbl, val) in [
        ("Off", None),
        ("50°C", Some(50i32)),
        ("55°C", Some(55i32)),
        ("60°C", Some(60i32)),
        ("65°C", Some(65i32)),
    ] {
        let active = rec.ddrescue_thermal_pause_celsius == val;
        thermal_row = thermal_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDdrescueThermalPauseCelsius(val));
                })
                .build(k)
                .key(format!("recovery-ddrescue-thermal-{lbl}")),
        );
    }

    let domain_row = row()
        .key("recovery-ddrescue-domain-row")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            Checkbox::new(rec.ddrescue_domain_mapfile_enabled)
                .label(tr(lang, "ddrescue.domain_map_toggle"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleDdrescueDomainMapfile);
                })
                .build(k)
                .key("recovery-ddrescue-domain-toggle"),
        )
        .child(
            Checkbox::new(rec.ddrescue_use_allocated_domain_from_fs)
                .label(tr(lang, "ddrescue.allocated_only"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleDdrescueAllocatedDomainFromFs);
                })
                .build(k)
                .key("recovery-ddrescue-allocated-domain-toggle"),
        )
        .child(
            el().w(200.0).child(
                TextInput::new(&state.v14_edits.ddrescue_domain_map_path)
                    .placeholder(tr(lang, "ddrescue.domain_map_path"))
                    .label(tr(lang, "ddrescue.domain_map_path"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.ddrescue_domain_map_path)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let raw = s
                            .gui()
                            .v14_edits
                            .ddrescue_domain_map_path
                            .text
                            .trim()
                            .to_string();
                        let val = (!raw.is_empty()).then(|| PathBuf::from(raw));
                        dispatch(s, tx, GuiAction::SetDdrescueDomainMapfilePath(val));
                    })
                    .build(k)
                    .key("recovery-ddrescue-domain-input"),
            ),
        )
        .child(
            Button::new(tr(lang, "picker.choose_file"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::PickFile(FilePickTarget::RecoveryDomainMapfile),
                    );
                })
                .build(k)
                .key("recovery-ddrescue-domain-pick-btn"),
        )
        .child(
            Button::new(tr(lang, "ddrescue.domain_map_path"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(rec.selected_source_path.is_none())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::GenerateDdrescueDomainMapfile);
                })
                .build(k)
                .key("recovery-ddrescue-domain-gen-btn"),
        );

    let fill_dry_run = rec.dry_run;
    let fill_row = row()
        .key("recovery-ddrescue-fill-row")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            el().w(160.0).child(
                TextInput::new(&state.v14_edits.ddrescue_fill_marker)
                    .placeholder(tr(lang, "ddrescue.fill_mode_label"))
                    .label(tr(lang, "ddrescue.fill_mode_label"))
                    .width(None)
                    .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.ddrescue_fill_marker)
                    .on_change(move |s: &mut S, tx: &mut Tx| {
                        let val = s.gui().v14_edits.ddrescue_fill_marker.text.clone();
                        dispatch(s, tx, GuiAction::SetDdrescueFillModeMarker(val));
                    })
                    .build(k)
                    .key("recovery-ddrescue-fill-marker-input"),
            ),
        )
        .child(
            Button::new(tr(lang, "ddrescue.fill_mode_btn"))
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .disabled(rec.image_dest_path.is_none())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestApplyDdrescueFillMode {
                            dry_run: fill_dry_run,
                        },
                    );
                })
                .build(k)
                .key("recovery-ddrescue-fill-apply-btn"),
        )
        .child(
            Button::new(tr(lang, "ddrescue.corruption_impact_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(rec.active_session_id.is_none())
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AnalyzeDdrescueBadSectorImpact);
                })
                .build(k)
                .key("recovery-ddrescue-impact-btn"),
        );

    img_col = img_col.child(thermal_row).child(domain_row).child(fill_row);

    if let Some((path, range_count, domain_bytes, total_bytes)) =
        rec.last_domain_mapfile_report.as_deref()
    {
        img_col = img_col.child(kv_row(
            theme,
            tr(lang, "ddrescue.domain_map_path"),
            tr_plural_fmt(
                lang,
                "gui_p.rec.domain_map_ranges",
                *range_count,
                &[
                    ("path", &path.display().to_string()),
                    ("domain", &format_bytes_localized(lang, *domain_bytes)),
                    ("total", &format_bytes_localized(lang, *total_bytes)),
                ],
            ),
            true,
        ));
    }

    if let Some(fill_rep) = &rec.last_fill_mode_report {
        img_col = img_col.child(
            status_pill(
                theme,
                tr_plural_fmt(
                    lang,
                    "gui_p.rec.ddrescue_fill_done",
                    fill_rep.bad_ranges_filled,
                    &[],
                ),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("recovery-ddrescue-fill-done-badge"),
        );
    }

    if !rec.bad_sector_impact_reports.is_empty() {
        let mut impact_col = col()
            .key("recovery-ddrescue-impact-list")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.warning.border)
            .child(
                text(tr(lang, "ddrescue.corruption_impact_btn"))
                    .font(k.ty.small_medium)
                    .color(k.c.warning.fg),
            );
        for (idx, item) in rec.bad_sector_impact_reports.iter().take(10).enumerate() {
            let pct_s = format!("{:.1}", item.corrupted_percent);
            let bytes_s = format_bytes_localized(lang, item.corrupted_bytes);
            impact_col = impact_col.child(
                kv_row(
                    theme,
                    &item.label,
                    tr_fmt(
                        lang,
                        "ddrescue.corruption_pct",
                        &[("pct", &pct_s), ("bytes", &bytes_s)],
                    ),
                    item.corrupted_bytes > 0,
                )
                .key(format!("recovery-bad-impact-row-{idx}")),
            );
        }
        img_col = img_col.child(impact_col);
    }

    if let Some(dp) = &rec.ddrescue_progress
        && dp.thermal_paused
    {
        let temp_s = dp
            .temperature_c
            .map(|t| format!("{t:.0}"))
            .unwrap_or_else(|| "55+".to_string());
        img_col = img_col.child(callout_banner(
            theme,
            "recovery-ddrescue-thermal-paused-banner",
            tr(lang, "ddrescue.thermal_pause_label"),
            tr_fmt(lang, "ddrescue.thermal_paused_banner", &[("temp", &temp_s)]),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    let active_phase = rec.ddrescue_progress.as_ref().map(|p| p.phase);
    let completed_phases: &[DdrescuePhase] = rec
        .ddrescue_summary
        .as_ref()
        .map(|s| s.phases_completed.as_slice())
        .unwrap_or(&[]);
    let phase_defs = [
        (
            DdrescuePhase::Copy,
            tr(lang, "recovery.ddrescue.phase_copy"),
        ),
        (
            DdrescuePhase::Trim,
            tr(lang, "recovery.ddrescue.phase_trim"),
        ),
        (
            DdrescuePhase::Scrape,
            tr(lang, "recovery.ddrescue.phase_scrape"),
        ),
        (
            DdrescuePhase::Retry,
            tr(lang, "recovery.ddrescue.phase_retry"),
        ),
    ];
    let mut phases_row = row()
        .key("recovery-ddrescue-phases")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y();
    for (phase, lbl) in phase_defs {
        let is_active = active_phase == Some(phase);
        let is_done = completed_phases.contains(&phase);
        let role = if is_active {
            k.c.info
        } else if is_done {
            k.c.success
        } else {
            k.c.info
        };
        phases_row = phases_row.child(if is_active || is_done {
            status_pill(theme, lbl, role.fg, role.bg, role.border)
        } else {
            neutral_badge(theme, lbl)
        });
    }
    img_col = img_col.child(phases_row);

    if let Some(dp) = &rec.ddrescue_progress {
        let pct = if dp.total_bytes > 0 {
            Some((dp.bytes_rescued as f32 / dp.total_bytes as f32).clamp(0.0, 1.0))
        } else {
            None
        };
        img_col = img_col.child(
            col()
                .key("recovery-ddrescue-progress")
                .w_full()
                .gap(4.0)
                .child(
                    text(tr_fmt(
                        lang,
                        "recovery.ddrescue.progress_detail",
                        &[
                            ("phase", format_ddrescue_phase_localized(lang, dp.phase)),
                            ("pass", &dp.pass.to_string()),
                            ("rescued", &format_bytes_localized(lang, dp.bytes_rescued)),
                            ("untried", &format_bytes_localized(lang, dp.bytes_non_tried)),
                            (
                                "non_trimmed",
                                &format_bytes_localized(lang, dp.bytes_non_trimmed),
                            ),
                            (
                                "non_scraped",
                                &format_bytes_localized(lang, dp.bytes_non_scraped),
                            ),
                            ("bad", &format_bytes_localized(lang, dp.bytes_bad)),
                        ],
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
                )
                .child(Progress::new(pct).build(k)),
        );
    }

    if let Some(sum) = &rec.ddrescue_summary {
        let mut heatmap_bar = row()
            .key("recovery-ddrescue-heatmap-bar")
            .w_full()
            .h(18.0)
            .gap(1.0)
            .padding(2.0)
            .radius(k.radius.xs)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted);
        for bin in &sum.heatmap.bins {
            let color = if bin.bad_bytes > 0 {
                k.c.danger.fg
            } else if bin.non_trimmed_bytes > 0 || bin.non_scraped_bytes > 0 {
                k.c.warning.fg
            } else if bin.good_bytes > 0 {
                k.c.success.fg
            } else {
                k.c.layer_03
            };
            let bin_idx = bin.index;
            let selected = rec.selected_heatmap_bin == Some(bin_idx);
            let mut bin_el = el()
                .key(format!("ddrescue-heatmap-bin-{bin_idx}"))
                .role("button")
                .label(format!(
                    "Bin #{bin_idx} (0x{:x}, {} bad bytes)",
                    bin.start_offset, bin.bad_bytes
                ))
                .grow(1.0)
                .h(14.0)
                .radius(2.0)
                .fill(color)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectBadSectorHeatmapBin(bin_idx));
                });
            if selected {
                bin_el = bin_el.border(1.5, k.c.text_base);
            }
            heatmap_bar = heatmap_bar.child(bin_el);
        }
        let mut heatmap_col = col()
            .key("recovery-ddrescue-heatmap")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(kv_row(
                theme,
                tr(lang, "recovery.ddrescue.mapfile"),
                sum.mapfile_path.display().to_string(),
                true,
            ))
            .child(
                text(tr_fmt(
                    lang,
                    "recovery.ddrescue.heatmap_summary",
                    &[
                        ("title", tr(lang, "recovery.ddrescue.heatmap")),
                        ("rescued", &format_bytes_localized(lang, sum.bytes_rescued)),
                        ("bad", &format_bytes_localized(lang, sum.bytes_bad)),
                        ("retries", &sum.retries_performed.to_string()),
                    ],
                ))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
            )
            .child(heatmap_bar)
            .child(
                text(tr(lang, "recovery.heatmap.click_hint"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );

        if let Some(sel_idx) = rec.selected_heatmap_bin
            && let Some(bin) = sum.heatmap.bins.get(sel_idx)
        {
            let bin_start = bin.start_offset;
            let bin_end = bin.start_offset.saturating_add(bin.length);
            let affected: Vec<&broomie_core::recovery::FileCorruptionReport> = rec
                .bad_sector_impact_reports
                .iter()
                .filter(|r| {
                    r.affected_ranges.iter().any(|ext| {
                        let e_end = ext.offset.saturating_add(ext.length);
                        ext.offset < bin_end && e_end > bin_start
                    })
                })
                .collect();
            let mut impact_box = col()
                .key("recovery-heatmap-impact-panel")
                .w_full()
                .min_w(0.0)
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .child(
                    text(tr_fmt(
                        lang,
                        "recovery.heatmap.bin_selected",
                        &[
                            ("bin", &sel_idx.to_string()),
                            ("start", &format!("{bin_start:x}")),
                            ("end", &format!("{bin_end:x}")),
                            ("bad", &format_bytes_localized(lang, bin.bad_bytes)),
                            ("count", &affected.len().to_string()),
                        ],
                    ))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
                );
            if affected.is_empty() {
                impact_box = impact_box.child(
                    text(tr(lang, "recovery.heatmap.no_affected"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            } else {
                for rep in affected.iter().take(12) {
                    impact_box = impact_box.child(
                        text(format!(
                            "• {} — {:.1}% ({} / {})",
                            rep.label,
                            rep.corrupted_percent,
                            format_bytes_localized(lang, rep.corrupted_bytes),
                            format_bytes_localized(lang, rep.total_bytes),
                        ))
                        .font(k.ty.small)
                        .color(k.c.danger.fg)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                    );
                }
            }
            heatmap_col = heatmap_col.child(impact_box);
        }

        img_col = img_col.child(heatmap_col);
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
                                text(tr_plural_fmt(
                                    lang,
                                    "gui_p.rec.session_row_status",
                                    usize::try_from(sess.candidate_count).unwrap_or(usize::MAX),
                                    &[
                                        ("status", &sess.status.to_string()),
                                        ("bad", &sess.bad_ranges.len().to_string()),
                                    ],
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                            ),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.sessions.load"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::LoadRecoverySession(sid_load.clone()));
                            })
                            .build(k),
                    )
                    .child(
                        Button::new(tr(lang, "recovery.sessions.resume"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                            .on_press(move |s: &mut S, tx: &mut Tx| {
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
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshRecoverySessions);
                })
                .build(k),
        ],
        sess_body,
    );

    // 4. Interactive Read-Only Hex & Structure Inspector
    let hex_dump = format_sector_hex_dump(rec.sector_hex_offset, &rec.sector_hex_bytes);
    let mut hex_body = col()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    TextInput::new(&state.widgets.recovery_hex_offset_edit)
                        .placeholder(tr(lang, "recovery.hex.placeholder"))
                        .label(tr(lang, "recovery.hex.placeholder"))
                        .width(Some(190.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_hex_offset_edit)
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            let raw = &s.gui().widgets.recovery_hex_offset_edit.text;
                            if let Some(off) = parse_hex_or_dec_offset(raw) {
                                dispatch(s, tx, GuiAction::SetRecoveryHexOffset(off));
                            }
                        })
                        .build(k)
                        .key("recovery-hex-offset-input"),
                )
                .child(
                    Button::new(tr(lang, "recovery.hex.prev_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(rec.selected_source_path.is_none() || rec.sector_hex_offset == 0)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StepRecoveryHexSector(-1));
                        })
                        .build(k)
                        .key("recovery-hex-prev-btn"),
                )
                .child(
                    Button::new(tr(lang, "recovery.hex.next_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(rec.selected_source_path.is_none())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::StepRecoveryHexSector(1));
                        })
                        .build(k)
                        .key("recovery-hex-next-btn"),
                )
                .child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "recovery.hex.offset_badge",
                        &[
                            ("hex", &format!("{:x}", rec.sector_hex_offset)),
                            ("dec", &rec.sector_hex_offset.to_string()),
                        ],
                    ),
                )),
        )
        .child(
            row()
                .key("recovery-hex-search-row")
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .center_y()
                .child(
                    TextInput::new(&state.widgets.recovery_hex_search_edit)
                        .placeholder(tr(lang, "recovery.hex.search_placeholder"))
                        .label(tr(lang, "recovery.hex.search_placeholder"))
                        .width(Some(210.0))
                        .on_edit(|s: &mut S| &mut s.gui_mut().widgets.recovery_hex_search_edit)
                        .on_change(move |s: &mut S, tx: &mut Tx| {
                            let val = s.gui().widgets.recovery_hex_search_edit.text.clone();
                            dispatch(s, tx, GuiAction::SetRecoveryHexSearchQuery(val));
                        })
                        .on_submit(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunRecoveryHexSearch);
                        })
                        .build(k)
                        .key("recovery-hex-search-input"),
                )
                .child(
                    Button::new(tr(lang, "recovery.hex.mode_hex"))
                        .variant(if rec.hex_search_is_hex {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetRecoveryHexSearchMode(true));
                        })
                        .build(k)
                        .key("recovery-hex-mode-hex-btn"),
                )
                .child(
                    Button::new(tr(lang, "recovery.hex.mode_ascii"))
                        .variant(if !rec.hex_search_is_hex {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SetRecoveryHexSearchMode(false));
                        })
                        .build(k)
                        .key("recovery-hex-mode-ascii-btn"),
                )
                .child(
                    Button::new(tr(lang, "recovery.hex.search_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(rec.hex_search_query.trim().is_empty())
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RunRecoveryHexSearch);
                        })
                        .build(k)
                        .key("recovery-hex-search-btn"),
                ),
        );

    if !rec.hex_search_hits.is_empty() {
        let mut hits_row = row()
            .key("recovery-hex-hits-row")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(
                text(tr_fmt(
                    lang,
                    "recovery.hex.hits_label",
                    &[("count", &rec.hex_search_hits.len().to_string())],
                ))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
            );
        for (i, hit) in rec.hex_search_hits.iter().take(8).enumerate() {
            let target_off = hit.offset;
            hits_row = hits_row.child(
                Button::new(format!("0x{target_off:x}"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::SetRecoveryHexOffset(target_off));
                    })
                    .build(k)
                    .key(format!("recovery-hex-hit-{i}")),
            );
        }
        hex_body = hex_body.child(hits_row);
    }

    if !rec.hex_entropy_sparkline.is_empty() {
        let (min_ent, max_ent, avg_ent) = if rec.hex_entropy_bins.is_empty() {
            (0.0_f32, 0.0_f32, 0.0_f32)
        } else {
            let mut min_v = f32::INFINITY;
            let mut max_v = f32::NEG_INFINITY;
            let mut sum_v = 0.0_f64;
            for b in &rec.hex_entropy_bins {
                let e = b.shannon_entropy;
                min_v = min_v.min(e);
                max_v = max_v.max(e);
                sum_v += f64::from(e);
            }
            (
                min_v,
                max_v,
                (sum_v / rec.hex_entropy_bins.len() as f64) as f32,
            )
        };
        let avg_class = broomie_core::recovery::classify_entropy(avg_ent).label();
        hex_body = hex_body.child(
            row()
                .key("recovery-hex-entropy-row")
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(tr(lang, "recovery.hex.entropy_label"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text(&rec.hex_entropy_sparkline)
                        .font(k.ty.mono)
                        .color(k.c.info.fg),
                )
                .child(neutral_badge(
                    theme,
                    format!(
                        "avg {avg_ent:.2} · min {min_ent:.2} / max {max_ent:.2} b/B · {avg_class}"
                    ),
                )),
        );
    }

    hex_body = hex_body.child(
        col()
            .key("recovery-hex-dump")
            .w_full()
            .min_w(0.0)
            .padding(8.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(
                text(if hex_dump.is_empty() {
                    tr(lang, "gui_m.rec.hex_empty")
                } else {
                    &hex_dump
                })
                .font(k.ty.mono)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
            ),
    );

    let mut overlay_col = col()
        .key("recovery-hex-overlays")
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(4.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            text(tr(lang, "recovery.hex.overlays_title"))
                .font(k.ty.small_medium)
                .color(k.c.text_base)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    if rec.hex_overlays.is_empty() {
        overlay_col = overlay_col.child(
            text(tr(lang, "recovery.hex.no_overlays"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    } else {
        for ov in &rec.hex_overlays {
            overlay_col = overlay_col.child(
                text(format!(
                    "[0x{:x}] {} — {}",
                    ov.offset, ov.format, ov.summary
                ))
                .font(k.ty.small_medium)
                .color(k.c.info.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
            for f in &ov.fields {
                overlay_col = overlay_col.child(
                    text(format!("  • {}: {}", f.name, f.value))
                        .font(k.ty.mono)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                );
            }
        }
    }
    hex_body = hex_body.child(overlay_col);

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

    let lost_partitions_card = render_lost_partitions_card(state, theme, lang, dispatch);

    let mut out = col().key("recovery-tab-imaging").w_full().gap(12.0);
    if rec.evacuation_wizard_open || rec.smart_transition_alert.is_some() {
        out = out.child(render_emergency_evacuation_wizard_card(
            state, theme, lang, dispatch,
        ));
    }
    out = out
        .child(part_card)
        .child(lost_partitions_card)
        .child(imaging_card)
        .child(sessions_card);
    if state.ui_mode == crate::state::GuiUiMode::Power {
        out = out.child(hex_card);
    }
    out
}

fn render_emergency_evacuation_wizard_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;

    let mut body = col().w_full().gap(8.0);
    if let Some((dev, _prev, new_grade, reasons)) = rec.smart_transition_alert.as_deref() {
        let grade_s = match new_grade {
            SmartHealthGrade::Healthy => tr(lang, "smart.healthy"),
            SmartHealthGrade::Warning => tr(lang, "smart.warning"),
            SmartHealthGrade::Failing => tr(lang, "smart.failing"),
            SmartHealthGrade::Unknown => tr(lang, "monitor.smart_unknown"),
        };
        let mut alert_msg = tr_fmt(
            lang,
            "evac.alert_banner",
            &[("device", dev), ("grade", grade_s)],
        );
        if !reasons.is_empty() {
            alert_msg.push_str(&format!(" ({})", reasons.join("; ")));
        }
        body = body.child(callout_banner(
            theme,
            "recovery-evac-smart-alert-banner",
            tr(lang, "evac.wizard_title"),
            alert_msg,
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
            Vec::new(),
        ));
    }

    let dest_label = rec
        .evacuation_dest_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "evac.dest_label").to_string());

    let can_execute = rec.evacuation_plan.is_some()
        && (rec.evacuation_dest_dir.is_some()
            || rec
                .evacuation_plan
                .as_ref()
                .is_some_and(|p| p.dest_dir.is_some()));

    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .center_y()
            .child(
                Button::new(tr(lang, "evac.scan_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::PlanEmergencyEvacuation);
                    })
                    .build(k)
                    .key("recovery-evac-plan-btn"),
            )
            .child(
                Button::new(tr(lang, "picker.choose_folder"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::PickFolder(FolderPickTarget::EmergencyEvacuationDest),
                        );
                    })
                    .build(k)
                    .key("recovery-evac-dest-pick-btn"),
            )
            .child(neutral_badge(theme, dest_label))
            .child(
                Checkbox::new(rec.evacuation_include_disk_image_fallback)
                    .label(tr(lang, "evac.tier_img"))
                    .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleEvacuationDiskImageFallback);
                    })
                    .build(k)
                    .key("recovery-evac-fallback-toggle"),
            )
            .child(
                Button::new(tr(lang, "evac.run_btn"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(!can_execute)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestExecuteEmergencyEvacuation { dry_run: false },
                        );
                    })
                    .build(k)
                    .key("recovery-evac-execute-btn"),
            )
            .child(
                Button::new(tr(lang, "gui.modal.btn_close"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleEvacuationWizard(false));
                    })
                    .build(k)
                    .key("recovery-evac-close-btn"),
            ),
    );

    if let Some(plan) = &rec.evacuation_plan {
        let mut plan_col = col()
            .key("recovery-evac-plan-items")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_muted)
            .child(kv_row(
                theme,
                tr(lang, "evac.wizard_title"),
                tr_plural_fmt(
                    lang,
                    "gui_p.rec.evac_items",
                    plan.items.len(),
                    &[("bytes", &format_bytes_localized(lang, plan.total_bytes))],
                ),
                true,
            ));
        for (idx, item) in plan.items.iter().take(12).enumerate() {
            let pri_key = match item.priority {
                EmergencyEvacuationPriority::CriticalKeysAndDirtyGit => "evac.tier_keys",
                EmergencyEvacuationPriority::PersonalDocumentsAndPhotos => "evac.tier_docs",
                EmergencyEvacuationPriority::DiskImageFallback => "evac.tier_img",
            };
            plan_col = plan_col.child(
                row()
                    .key(format!("recovery-evac-item-{idx}"))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        Checkbox::new(item.selected)
                            .label(item.source_path.display().to_string())
                            .hide_label()
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleEvacuationItem(idx));
                            })
                            .build(k),
                    )
                    .child(neutral_badge(theme, tr(lang, pri_key)))
                    .child(
                        text(format!(
                            "{} ({})",
                            item.source_path.display(),
                            format_bytes_localized(lang, item.size_bytes)
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0),
                    ),
            );
        }
        body = body.child(plan_col);
    }

    if let Some(sum) = &rec.evacuation_summary {
        body = body.child(
            status_pill(
                theme,
                tr_plural_fmt(
                    lang,
                    "gui_p.rec.evac_done",
                    sum.files_copied,
                    &[
                        ("bytes", &format_bytes_localized(lang, sum.bytes_copied)),
                        ("dest", &sum.dest_dir.display().to_string()),
                    ],
                ),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("recovery-evac-summary-pill"),
        );
    }

    section_card(
        theme,
        "recovery-evac-wizard-card",
        tr(lang, "evac.wizard_title"),
        None,
        Some(k.c.danger.fg),
        None,
        Vec::new(),
        body,
    )
}

fn render_lost_partitions_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let rec = &state.recovery;

    let search_btn = Button::new(tr(lang, "recovery.partitions.search"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(rec.selected_source_path.is_none())
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SearchLostPartitions);
        })
        .build(k)
        .key("recovery-search-lost-partitions-btn");

    let mut body = col().w_full().gap(8.0).child(safety_banner(
        theme,
        "recovery-partitions-readonly-banner",
        tr(lang, "recovery.partitions.read_only_guard"),
        false,
    ));

    if let Some(rep) = &rec.lost_partitions {
        body = body.child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(neutral_badge(
                    theme,
                    format_partition_scheme_localized(lang, rep.primary_scheme),
                ))
                .child(neutral_badge(
                    theme,
                    tr_fmt(
                        lang,
                        "gui_m.rec.sector_bytes",
                        &[("bytes", &format_number(lang, rep.sector_size))],
                    ),
                ))
                .child(status_pill(
                    theme,
                    if rep.backup_gpt_valid {
                        tr(lang, "gui_m.rec.backup_gpt_valid")
                    } else {
                        tr(lang, "gui_m.rec.backup_gpt_none")
                    },
                    if rep.backup_gpt_valid {
                        k.c.success.fg
                    } else {
                        k.c.text_muted
                    },
                    if rep.backup_gpt_valid {
                        k.c.success.bg
                    } else {
                        k.c.layer_02
                    },
                    if rep.backup_gpt_valid {
                        k.c.success.border
                    } else {
                        k.c.border_muted
                    },
                )),
        );
        if rep.partitions.is_empty() {
            body = body.child(empty_state(
                theme,
                "recovery-lost-partitions-empty",
                tr(lang, "recovery.partitions.title"),
                tr(lang, "recovery.partitions.empty"),
            ));
        } else {
            for part in &rep.partitions {
                let (status_lbl, status_role) = match part.status {
                    LostPartitionStatus::Existing => {
                        (tr(lang, "recovery.partitions.status_existing"), k.c.success)
                    }
                    LostPartitionStatus::DeletedOrLost => {
                        (tr(lang, "recovery.partitions.status_deleted"), k.c.danger)
                    }
                    LostPartitionStatus::BackupTableRecovered => (
                        tr(lang, "recovery.partitions.status_backup_gpt"),
                        k.c.warning,
                    ),
                };
                let conf_lbl = match part.confidence {
                    PartitionConfidence::High => tr(lang, "gui_m.rec.conf_high"),
                    PartitionConfidence::Medium => tr(lang, "gui_m.rec.conf_med"),
                    PartitionConfidence::Low => tr(lang, "gui_m.rec.conf_low"),
                };
                let start_offset = part.start_offset;
                let size_bytes = part.size_bytes;
                body = body.child(
                    row()
                        .key(format!("recovery-lost-part-row-{}", part.index))
                        .role("group")
                        .label(format!(
                            "#{} {} ({}) — {status_lbl} • {conf_lbl}",
                            part.index,
                            part.filesystem,
                            format_bytes_localized(lang, part.size_bytes)
                        ))
                        .w_full()
                        .padding(8.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .radius(k.radius.sm)
                        .fill(k.c.layer_02)
                        .border(1.0, k.c.border_muted)
                        .child(neutral_badge(theme, format!("#{}", part.index)))
                        .child(
                            col()
                                .grow(1.0)
                                .shrink()
                                .gap(2.0)
                                .child(
                                    row()
                                        .gap(6.0)
                                        .center_y()
                                        .child(
                                            text(format!(
                                                "{} ({})",
                                                part.label.as_deref().unwrap_or(&part.filesystem),
                                                part.filesystem
                                            ))
                                            .font(k.ty.ui_medium)
                                            .color(k.c.text_base),
                                        )
                                        .child(status_pill(
                                            theme,
                                            status_lbl,
                                            status_role.fg,
                                            status_role.bg,
                                            status_role.border,
                                        ))
                                        .child(neutral_badge(theme, conf_lbl)),
                                )
                                .child(
                                    text(format!(
                                        "offset 0x{:x} • {} • {}",
                                        part.start_offset,
                                        format_bytes_localized(lang, part.size_bytes),
                                        format_partition_discovery_source(part.scheme_source, lang)
                                    ))
                                    .font(k.ty.mono)
                                    .color(k.c.text_muted),
                                ),
                        )
                        .child(spacer())
                        .child(
                            Button::new(tr(lang, "recovery.partitions.virtual_scan"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::ScanLostPartition {
                                            start_offset,
                                            size_bytes,
                                        },
                                    );
                                })
                                .build(k)
                                .key(format!("recovery-scan-lost-part-{}", part.index)),
                        ),
                );
            }
        }
    } else {
        body = body.child(empty_state(
            theme,
            "recovery-lost-partitions-empty",
            tr(lang, "recovery.partitions.title"),
            tr(lang, "recovery.partitions.empty"),
        ));
    }

    section_card(
        theme,
        "recovery-lost-partitions-card",
        tr(lang, "recovery.partitions.title"),
        None,
        Some(k.c.info.fg),
        None,
        vec![search_btn],
        body,
    )
}

fn render_partition_row(theme: &BroomieTheme, lang: Language, p: &PartitionEntry) -> El {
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
                        p.filesystem_hint
                            .as_deref()
                            .unwrap_or(tr(lang, "gui_m.rec.fs_unknown"))
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                ),
        )
        .child(
            text(format_bytes_localized(lang, p.size_bytes))
                .font(k.ty.mono)
                .color(k.c.text_muted),
        )
}

#[allow(clippy::too_many_arguments)]
fn ddrescue_size_preset_row<S: GuiHost>(
    theme: &BroomieTheme,
    row_key: &str,
    btn_prefix: &str,
    title: &str,
    lang: Language,
    current: Option<&str>,
    make_action: fn(Option<String>) -> GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut r = row()
        .key(row_key.to_string())
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(text(title).font(k.ty.small_medium).color(k.c.text_muted));
    for preset in DDRESCUE_SIZE_PRESETS {
        let active = match (current, preset) {
            (None, None) => true,
            (Some(c), Some(p)) => c.eq_ignore_ascii_case(p),
            _ => false,
        };
        let label = preset.unwrap_or_else(|| tr(lang, "gui.rec_img.default"));
        let slug = preset.unwrap_or("default");
        let val = preset.map(str::to_string);
        r = r.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, make_action(val.clone()));
                })
                .build(k)
                .key(format!("{btn_prefix}-{slug}")),
        );
    }
    r
}

#[cfg(test)]
mod tests {
    use super::parse_hex_or_dec_offset;

    #[test]
    fn hex_offset_parser_accepts_hex_and_decimal() {
        assert_eq!(parse_hex_or_dec_offset("0"), Some(0));
        assert_eq!(parse_hex_or_dec_offset("512"), Some(512));
        assert_eq!(parse_hex_or_dec_offset("0x200"), Some(512));
        assert_eq!(parse_hex_or_dec_offset("0X10_00"), Some(0x1000));
        assert_eq!(parse_hex_or_dec_offset("0x"), None);
        assert_eq!(parse_hex_or_dec_offset("abc"), None);
    }
}
