use std::path::PathBuf;

use broomie_core::Language;
use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{
    DdrescuePhase, DestinationCheck, LostPartitionStatus, PartitionConfidence,
    PartitionDiscoverySource, PartitionEntry,
};
use broomie_i18n::tr;
use rune::{El, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Progress, Switch, TextInput};

use super::{drive_permission_banner, safe_destination_flow_strip, safety_banner};
use crate::components::inspector::{empty_state, kv_row, neutral_badge, section_card, status_pill};
use crate::state::{
    DDRESCUE_SIZE_PRESETS, FilePickTarget, GuiAction, GuiState, format_bytes,
    format_ddrescue_size_label, format_encryption_status, format_partition_scheme,
    format_sector_hex_dump,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn format_partition_discovery_source(
    src: PartitionDiscoverySource,
    lang: Language,
) -> &'static str {
    match (src, lang) {
        (PartitionDiscoverySource::PrimaryGpt, Language::En) => "Primary GPT",
        (PartitionDiscoverySource::PrimaryGpt, Language::Vi) => "GPT chính",
        (PartitionDiscoverySource::BackupGpt, Language::En) => "Backup GPT",
        (PartitionDiscoverySource::BackupGpt, Language::Vi) => "GPT dự phòng",
        (PartitionDiscoverySource::Mbr, Language::En) => "MBR Table",
        (PartitionDiscoverySource::Mbr, Language::Vi) => "Bảng MBR",
        (PartitionDiscoverySource::FilesystemSignatureScan, Language::En) => "Signature Scan",
        (PartitionDiscoverySource::FilesystemSignatureScan, Language::Vi) => "Quét chữ ký FS",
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
                format_partition_scheme(insp.drive.scheme),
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

    let src_flow = rec
        .selected_source_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| match lang {
            Language::En => "Source Drive".to_string(),
            Language::Vi => "Ổ nguồn".to_string(),
        });
    let img_flow = rec
        .image_dest_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| match lang {
            Language::En => "Separate Image Output (.img)".to_string(),
            Language::Vi => "Ảnh đĩa đích riêng (.img)".to_string(),
        });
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
            text("Retries:")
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDdrescueRetries(retries));
                })
                .build(k)
                .key(format!("recovery-ddrescue-retries-{retries}")),
        );
    }
    let blk_lbl = format_ddrescue_size_label(rec.ddrescue_block_size.as_deref());
    let skip_lbl = format_ddrescue_size_label(rec.ddrescue_skip_size.as_deref());
    let force_suffix = if rec.ddrescue_force {
        match lang {
            Language::En => " · Force",
            Language::Vi => " · Ép ghi",
        }
    } else {
        ""
    };
    retries_row = retries_row
        .child(neutral_badge(
            theme,
            match lang {
                Language::En => format!(
                    "{blk_lbl} block · {skip_lbl} skip · {}x retries{force_suffix}",
                    rec.ddrescue_retries
                ),
                Language::Vi => format!(
                    "Khối {blk_lbl} · Nhảy {skip_lbl} · Thử lại {}x{force_suffix}",
                    rec.ddrescue_retries
                ),
            },
        ))
        .child(
            Button::new(tr(lang, "recovery.ddrescue.title"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!rec.can_start_ddrescue())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::StartDdrescueImage);
                })
                .build(k)
                .key("recovery-start-ddrescue-btn"),
        );
    img_col = img_col
        .child(retries_row)
        .child(ddrescue_size_preset_row(
            theme,
            "recovery-ddrescue-block-presets",
            "recovery-ddrescue-block",
            match lang {
                Language::En => "Block size:",
                Language::Vi => "Kích thước khối:",
            },
            lang,
            rec.ddrescue_block_size.as_deref(),
            GuiAction::SetDdrescueBlockSize,
            dispatch,
        ))
        .child(ddrescue_size_preset_row(
            theme,
            "recovery-ddrescue-skip-presets",
            "recovery-ddrescue-skip",
            match lang {
                Language::En => "Skip size:",
                Language::Vi => "Bước nhảy:",
            },
            lang,
            rec.ddrescue_skip_size.as_deref(),
            GuiAction::SetDdrescueSkipSize,
            dispatch,
        ))
        .child(
            Checkbox::new(rec.ddrescue_force)
                .label(match lang {
                    Language::En => "Force ddrescue on unverified destination (`--force`)",
                    Language::Vi => "Ép chạy ddrescue với đích chưa xác minh (`--force`)",
                })
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleDdrescueForce);
                })
                .build(k)
                .key("recovery-ddrescue-force-toggle"),
        );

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
                    text(format!(
                        "{} (pass {}): {} rescued • {} untried • {} non-trimmed • {} non-scraped • {} bad",
                        dp.phase,
                        dp.pass,
                        format_bytes(dp.bytes_rescued),
                        format_bytes(dp.bytes_non_tried),
                        format_bytes(dp.bytes_non_trimmed),
                        format_bytes(dp.bytes_non_scraped),
                        format_bytes(dp.bytes_bad),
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
            heatmap_bar = heatmap_bar.child(
                el().key(format!("ddrescue-heatmap-bin-{}", bin.index))
                    .grow(1.0)
                    .h(14.0)
                    .radius(2.0)
                    .fill(color),
            );
        }
        img_col = img_col.child(
            col()
                .key("recovery-ddrescue-heatmap")
                .w_full()
                .gap(6.0)
                .child(kv_row(
                    theme,
                    tr(lang, "recovery.ddrescue.mapfile"),
                    sum.mapfile_path.display().to_string(),
                    true,
                ))
                .child(
                    text(format!(
                        "{}: {} rescued • {} bad • {} retries",
                        tr(lang, "recovery.ddrescue.heatmap"),
                        format_bytes(sum.bytes_rescued),
                        format_bytes(sum.bytes_bad),
                        sum.retries_performed,
                    ))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
                )
                .child(heatmap_bar),
        );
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
                        .placeholder("Offset bytes (e.g. 0, 512, 0x200)...")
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

    let lost_partitions_card = render_lost_partitions_card(state, theme, lang, dispatch);

    col()
        .key("recovery-tab-imaging")
        .w_full()
        .gap(12.0)
        .child(part_card)
        .child(lost_partitions_card)
        .child(imaging_card)
        .child(sessions_card)
        .child(hex_card)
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
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
                    format_partition_scheme(rep.primary_scheme),
                ))
                .child(neutral_badge(theme, format!("{}B sector", rep.sector_size)))
                .child(status_pill(
                    theme,
                    if rep.backup_gpt_valid {
                        "Backup GPT: Valid"
                    } else {
                        "Backup GPT: None"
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
                    PartitionConfidence::High => "High",
                    PartitionConfidence::Medium => "Medium",
                    PartitionConfidence::Low => "Low",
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
                            format_bytes(part.size_bytes)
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
                                        format_bytes(part.size_bytes),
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
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
        let label = match (preset, lang) {
            (None, Language::En) => "Default",
            (None, Language::Vi) => "Mặc định",
            (Some(p), _) => p,
        };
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
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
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
