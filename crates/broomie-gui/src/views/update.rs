//! Update view: one-click self-update (Check & Update -> confirm -> download with live
//! progress -> SHA-256 verify -> atomic install -> Restart Now), 12-hour cached GitHub
//! Releases check, install-method detection, and release notes.

use broomie_core::{
    Language, UpdateChannel, UpdateCheckResult, UpdateMethod, UpdateSigningOutcome, UpdateStage,
};
use broomie_i18n::tr;
use chrono::Utc;
use rune::{Cx, El, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, SegmentedControl, Switch, glyphs};

use crate::components::inspector::{
    callout_banner, copyable_command_box_localized, empty_state, grouped_section, h_divider,
    kv_row, metric_tile, neutral_badge, section_card, setting_row, status_pill,
};
use crate::components::markdown::render_markdown;
use crate::state::{GuiAction, GuiState, TaskSlot, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn format_remaining_cooldown(lang: Language, upd: &UpdateCheckResult) -> String {
    let Some(next_at) = upd.next_check_at else {
        return "—".to_string();
    };
    let delta = next_at.signed_duration_since(Utc::now());
    let secs = delta.num_seconds();
    if secs <= 0 {
        return broomie_i18n::tr(lang, "gui_m.update.cooldown_zero").to_string();
    }
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    broomie_i18n::tr_fmt(
        lang,
        "gui_m.update.cooldown_fmt",
        &[("h", &hours.to_string()), ("m", &format!("{mins:02}"))],
    )
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let update_known = state
        .update_check
        .as_ref()
        .is_some_and(|u| u.update_available);
    let busy = state.update_checking || state.update_applying;

    let mut hero_actions = vec![
        Button::new(if state.update_checking {
            tr(lang, "update.checking")
        } else {
            tr(lang, "update.check_btn")
        })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(busy)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::CheckForUpdates);
        })
        .build(k)
        .key("update-check-btn"),
    ];

    let bg_work = state.active_background_work_for_update();
    let has_bg = !bg_work.is_empty();
    let external_info = state.external_update_manager_details();
    let is_external = external_info.is_some();

    if update_known {
        if is_external {
            hero_actions.push(
                Button::new(tr(lang, "update.open_release_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenUpdateReleaseUrl);
                    })
                    .build(k)
                    .key("update-open-release-btn"),
            );
        } else {
            hero_actions.push(
                Button::new(tr(lang, "gui_m.update.download_and_restart_btn"))
                    .variant(if has_bg {
                        ButtonVariant::Outline
                    } else {
                        ButtonVariant::Submit
                    })
                    .control_size(ControlSize::Small)
                    .disabled(busy)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DownloadAndRestartUpdate);
                    })
                    .build(k)
                    .key("update-download-restart-btn"),
            );
            hero_actions.push(
                Button::new(tr(lang, "update.apply_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(busy)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ApplyVerifiedUpdate);
                    })
                    .build(k)
                    .key("update-apply-btn"),
            );
            hero_actions.push(
                Button::new(tr(lang, "update.force_btn"))
                    .variant(if has_bg {
                        ButtonVariant::Danger
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .disabled(state.update_applying)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ForceApplyUpdate);
                    })
                    .build(k)
                    .key("update-force-btn"),
            );
        }
    } else if !is_external {
        hero_actions.push(
            Button::new(tr(lang, "update.check_and_update_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(busy)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CheckAndUpdate);
                })
                .build(k)
                .key("update-check-and-update-btn"),
        );
    } else {
        hero_actions.push(
            Button::new(tr(lang, "update.open_release_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenUpdateReleaseUrl);
                })
                .build(k)
                .key("update-open-release-btn"),
        );
    }

    let status_pill_el = if state.update_checking {
        status_pill(
            theme,
            tr(lang, "update.checking"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        )
    } else if let Some(upd) = &state.update_check {
        if upd.update_available {
            status_pill(
                theme,
                format!("{}: v{}", tr(lang, "update.available"), upd.latest_version),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
        } else {
            status_pill(
                theme,
                tr(lang, "update.up_to_date"),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
        }
    } else {
        neutral_badge(theme, tr(lang, "update.not_checked"))
    };

    let (latest_val, latest_detail, latest_accent) = if let Some(upd) = &state.update_check {
        let acc = if upd.update_available {
            Some(k.c.warning.fg)
        } else {
            Some(k.c.success.fg)
        };
        let (planned_asset, _, planned_size) = state.planned_update_asset_display(upd);
        let detail = match (planned_asset, planned_size) {
            (Some(name), Some(sz)) if sz > 0 => {
                format!("{name} ({})", format_bytes_localized(lang, sz))
            }
            (Some(name), _) => name,
            _ => tr(
                lang,
                if upd.update_available {
                    "update.available"
                } else {
                    "update.up_to_date"
                },
            )
            .to_string(),
        };
        (format!("v{}", upd.latest_version), detail, acc)
    } else {
        (
            "—".to_string(),
            tr(lang, "update.rate_limit_note").to_string(),
            None,
        )
    };

    let current_ver = state
        .update_check
        .as_ref()
        .map(|u| u.current_version.as_str())
        .unwrap_or(env!("CARGO_PKG_VERSION"));

    let channel_labels = [
        tr(lang, "gui_m.update.channel_stable"),
        tr(lang, "gui_m.update.channel_beta"),
    ];
    let channel_idx = Some(match state.config.update_channel {
        UpdateChannel::Stable => 0,
        UpdateChannel::Beta => 1,
    });
    let hero_body = col()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(status_pill_el.key("update-status-badge"))
                .child(
                    SegmentedControl::new(&channel_labels, channel_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            let next = if idx == 1 {
                                UpdateChannel::Beta
                            } else {
                                UpdateChannel::Stable
                            };
                            dispatch(s, tx, GuiAction::SetUpdateChannel(next));
                        })
                        .build(k)
                        .key("update-channel-seg"),
                )
                .child(
                    text(tr(lang, "update.rate_limit_note"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        )
        .child(
            row()
                .key("update-version-comparison")
                .w_full()
                .min_w(0.0)
                .gap(12.0)
                .flex_wrap()
                .child(metric_tile(
                    theme,
                    "update-current-tile",
                    tr(lang, "update.current_version"),
                    format!("v{current_ver}"),
                    format!(
                        "{}: {}",
                        tr(lang, "update.build_fingerprint"),
                        state.runtime_info.build_id
                    ),
                    None,
                ))
                .child(metric_tile(
                    theme,
                    "update-latest-tile",
                    tr(lang, "update.available"),
                    latest_val,
                    latest_detail,
                    latest_accent,
                )),
        );

    let hero_subtitle = if is_external {
        tr(lang, "update.external_pkg_hint").to_string()
    } else {
        tr(lang, "update.sha256_verified_note").to_string()
    };

    let hero_card = section_card(
        theme,
        "update-hero-card",
        tr(lang, "update.tab_title"),
        Some(hero_subtitle),
        Some(k.c.info.fg),
        Some(&glyphs::SPARKLE),
        hero_actions,
        hero_body,
    );

    let mut content = col()
        .key("update-view")
        .w_full()
        .min_w(0.0)
        .gap(14.0)
        .child(hero_card);

    if let Some((mgr, pkg, cmd)) = &external_info {
        content = content.child(callout_banner(
            theme,
            "update-external-pkg-banner",
            format!("{}: {mgr} ({pkg})", tr(lang, "update.method_label")),
            format!("{}\n{cmd}", tr(lang, "update.external_pkg_hint")),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
            vec![
                Button::new(tr(lang, "update.external_pkg_cmd_label"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CopyExternalUpgradeCommand);
                    })
                    .build(k)
                    .key("update-external-copy-cmd-btn"),
                Button::new(tr(lang, "update.open_release_btn"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::OpenUpdateReleaseUrl);
                    })
                    .build(k)
                    .key("update-external-open-release-btn"),
            ],
        ));
    }

    if has_bg && !is_external {
        let mut banner_actions = Vec::new();
        if update_known && !state.update_applying {
            banner_actions.push(
                Button::new(tr(lang, "update.force_btn"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ForceApplyUpdate);
                    })
                    .build(k)
                    .key("update-bg-force-btn"),
            );
        }
        content = content.child(callout_banner(
            theme,
            "update-bg-running-banner",
            tr(lang, "update.bg_running_title"),
            format!(
                "{}\n• {}",
                tr(lang, "update.bg_running_desc"),
                bg_work.join("\n• ")
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            banner_actions,
        ));
    }

    if let Some(progress) = &state.update_progress
        && (state.update_applying || progress.stage != UpdateStage::Completed)
    {
        let frac = progress.overall_fraction().clamp(0.0, 1.0);
        let bytes_line = match progress.total_bytes {
            Some(total) if progress.stage == UpdateStage::Downloading => format!(
                "{} / {}",
                format_bytes_localized(lang, progress.downloaded_bytes),
                format_bytes_localized(lang, total)
            ),
            _ if progress.downloaded_bytes > 0 => {
                format_bytes_localized(lang, progress.downloaded_bytes)
            }
            _ => String::new(),
        };
        let mut prog_col = col()
            .key("update-progress-body")
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        status_pill(
                            theme,
                            tr(lang, progress.stage.i18n_key()),
                            k.c.info.fg,
                            k.c.info.bg,
                            k.c.info.border,
                        )
                        .key("update-progress-stage"),
                    )
                    .child(
                        text(format!("{:.0}%", frac * 100.0))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    ),
            )
            .child(
                Progress::new(Some(frac))
                    .build(k)
                    .key("update-progress-bar"),
            );
        if !bytes_line.is_empty() {
            prog_col = prog_col.child(
                text(bytes_line)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .key("update-progress-bytes"),
            );
        }
        if !progress.detail.is_empty() {
            prog_col = prog_col.child(
                text(progress.detail.clone())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        }
        let cancel_allowed = matches!(
            progress.stage,
            UpdateStage::Checking | UpdateStage::Downloading
        );
        let actions = vec![
            Button::new(tr(lang, "update.cancel_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!cancel_allowed)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CancelRunningTask(TaskSlot::Update));
                })
                .build(k)
                .key("update-cancel-btn"),
        ];
        content = content.child(section_card(
            theme,
            "update-progress-card",
            tr(lang, "update.progress_title"),
            Some(tr(lang, "update.sha256_verified_note").to_string()),
            Some(k.c.info.fg),
            Some(&glyphs::SPARKLE),
            actions,
            prog_col,
        ));
    }

    if let Some(applied) = &state.last_update_apply {
        let restart_label = if applied.pending_installer.is_some() {
            tr(lang, "update.install_restart_btn")
        } else {
            tr(lang, "update.restart_now_btn")
        };
        let restart_actions = vec![
            Button::new(restart_label)
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(applied.relaunch_path.is_none() && applied.pending_installer.is_none())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RestartAfterUpdate);
                })
                .build(k)
                .key("update-restart-btn"),
        ];
        let mut applied_col = col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(kv_row(
                theme,
                tr(lang, "update.applied_title"),
                format!("v{} -> v{}", applied.previous_version, applied.new_version),
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "update.method_label"),
                tr(lang, applied.method.i18n_key()),
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "update.binary_label"),
                applied.binary_path.display().to_string(),
                true,
            ));
        if !applied.sha256_verified.is_empty() {
            applied_col =
                applied_col.child(kv_row(theme, "SHA-256", &applied.sha256_verified, true));
        }
        applied_col = applied_col.child(
            text(tr(lang, "update.restart_hint"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
        if let Some(outcome) = applied.macos_signing_outcome {
            let (body_text, role) = match outcome {
                UpdateSigningOutcome::PreservedDeveloperId
                | UpdateSigningOutcome::PreservedUpstreamCertificate
                | UpdateSigningOutcome::PreservedLocalCertificate => (
                    tr(lang, "update.tcc_preserved_note").to_string(),
                    k.c.success,
                ),
                UpdateSigningOutcome::StabilizedFromAdHoc
                | UpdateSigningOutcome::UpgradedToDeveloperId => (
                    tr(lang, "update.tcc_regrant_once_note").to_string(),
                    k.c.info,
                ),
                UpdateSigningOutcome::RemainedAdHoc => (
                    applied
                        .tcc_regrant_hint
                        .as_deref()
                        .unwrap_or_else(|| tr(lang, "permissions.signing_adhoc_warn"))
                        .to_string(),
                    k.c.warning,
                ),
            };
            applied_col = applied_col.child(callout_banner(
                theme,
                "update-tcc-signing-callout",
                tr(lang, "permissions.signing_title"),
                body_text,
                role.fg,
                role.bg,
                role.border,
                Vec::new(),
            ));
        } else if let Some(hint) = applied
            .tcc_regrant_hint
            .as_deref()
            .filter(|h| !h.trim().is_empty())
        {
            applied_col = applied_col.child(callout_banner(
                theme,
                "update-tcc-signing-callout",
                tr(lang, "permissions.signing_title"),
                hint.to_string(),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
                Vec::new(),
            ));
        }
        content = content.child(section_card(
            theme,
            "update-applied-card",
            tr(lang, "update.applied_restart"),
            None,
            Some(k.c.success.fg),
            Some(&glyphs::CHECK),
            restart_actions,
            applied_col,
        ));
    }

    if let Some(upd) = &state.update_check {
        let notes_body = if let Some(notes) = &upd.notes_excerpt
            && !notes.trim().is_empty()
        {
            render_markdown(theme, "update-notes-md", notes)
        } else {
            text(tr(lang, "update.no_release_notes"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
        };

        content = content.child(section_card(
            theme,
            "update-notes-card",
            tr(lang, "update.release_notes"),
            None,
            None,
            None,
            Vec::new(),
            notes_body,
        ));
    } else {
        content = content.child(empty_state(
            theme,
            "update-empty-state",
            tr(lang, "update.checking"),
            tr(lang, "update.rate_limit_note"),
        ));
    }

    let mut update_pref_rows = vec![setting_row(
        theme,
        "settings-row-auto-check-updates",
        tr(lang, "settings.auto_check_updates"),
        Some(tr(lang, "settings.auto_check_updates_desc").to_string()),
        Switch::new(state.config.auto_check_updates)
            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleAutoCheckUpdates);
            })
            .build(k)
            .label(tr(lang, "settings.auto_check_updates"))
            .key("settings-auto-check-updates-switch"),
    )];
    if let Some(skipped) = &state.config.skipped_update_version {
        update_pref_rows.push(setting_row(
            theme,
            "settings-row-skipped-update-version",
            tr(lang, "settings.skipped_update_version"),
            Some(format!("v{skipped}")),
            Button::new(tr(lang, "settings.clear_skipped_version_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ResetSkippedUpdateVersion);
                })
                .build(k)
                .key("settings-clear-skipped-version-btn"),
        ));
    }
    let prefs_card = grouped_section(
        theme,
        "update-prefs-card",
        tr(lang, "update.tab_title"),
        update_pref_rows,
    );

    let mut bottom_section = col()
        .key("update-prefs-verify-section")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            text(tr(lang, "update.prefs_and_verify"))
                .font(theme.ty_overline)
                .color(k.c.text_faint),
        );

    if let Some(upd) = &state.update_check {
        let cache_badge = if upd.from_cache {
            status_pill(
                theme,
                tr(lang, "update.cached_badge"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            )
            .key("update-cache-badge")
        } else {
            status_pill(
                theme,
                tr(lang, "update.fresh_badge"),
                k.c.success.fg,
                k.c.success.bg,
                k.c.success.border,
            )
            .key("update-cache-badge")
        };

        let last_checked_str = upd
            .checked_at
            .map(|dt| broomie_i18n::format_datetime(lang, dt))
            .unwrap_or_else(|| "—".to_string());
        let cooldown_str = format_remaining_cooldown(lang, upd);

        let packaging_label = tr(lang, state.update_method.i18n_key());
        let (planned_asset_name, planned_sha_url, planned_asset_size) =
            state.planned_update_asset_display(upd);
        let asset_display = match (planned_asset_name.as_deref(), planned_asset_size) {
            (Some(name), Some(sz)) if sz > 0 => {
                format!("{name} ({})", format_bytes_localized(lang, sz))
            }
            (Some(name), _) => name.to_string(),
            _ => "—".to_string(),
        };

        let mut rate_col = col()
            .key("update-rate-limit-card")
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(cache_badge)
                    .child(
                        el().grow(1.0).shrink().min_w(160.0).child(
                            text(tr(lang, "update.rate_limit_note"))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        ),
                    ),
            )
            .child(kv_row(
                theme,
                tr(lang, "update.last_checked"),
                last_checked_str,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "update.next_check_in"),
                &cooldown_str,
                true,
            ));

        if upd.from_cache {
            rate_col = rate_col.child(
                row()
                    .key("update-cooldown-notice")
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_muted)
                    .child(
                        el().grow(1.0).shrink().min_w(0.0).child(
                            text(format!(
                                "{} ({}: {})",
                                tr(lang, "update.cooldown_notice"),
                                tr(lang, "update.next_check_in"),
                                cooldown_str
                            ))
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full(),
                        ),
                    ),
            );
        }

        let mut pkg_col = col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(kv_row(
                theme,
                tr(lang, "update.method_label"),
                packaging_label,
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "update.verification_label"),
                if is_external {
                    tr(lang, UpdateMethod::ExternalPackageManager.i18n_key())
                } else {
                    tr(lang, "update.sha256_verified_note")
                },
                false,
            ))
            .child(kv_row(
                theme,
                tr(lang, "update.asset_label"),
                asset_display,
                true,
            ))
            .child(kv_row(
                theme,
                tr(lang, "update.sha256_manifest_label"),
                planned_sha_url
                    .as_deref()
                    .unwrap_or(tr(lang, "update.not_published")),
                true,
            ));

        if !upd.release_url.is_empty() {
            pkg_col = pkg_col.child(copyable_command_box_localized(
                theme,
                lang,
                "update-release-url",
                &upd.release_url,
                tr(lang, "gui.update.release_url_copied"),
                dispatch,
            ));
        }

        pkg_col = pkg_col.child(h_divider(theme)).child(rate_col);

        let verify_card = section_card(
            theme,
            "update-packaging-card",
            tr(lang, "update.verification_packaging_title"),
            None,
            None,
            None,
            Vec::new(),
            pkg_col,
        );

        bottom_section = bottom_section.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(14.0)
                .flex_wrap()
                .child(el().grow(1.0).shrink().min_w(300.0).child(prefs_card))
                .child(el().grow(1.0).shrink().min_w(300.0).child(verify_card)),
        );
    } else {
        bottom_section = bottom_section.child(prefs_card);
    }

    content.child(bottom_section)
}
