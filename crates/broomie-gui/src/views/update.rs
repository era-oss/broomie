//! Update view: 12-hour cached GitHub Releases check, SHA-256 verification status,
//! packaging detection (Standalone Binary vs Packaged Bundle), and release notes.

use broomie_core::{InstallPackaging, UpdateCheckResult};
use broomie_i18n::tr;
use chrono::Utc;
use rune::{Cx, El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::{
    copyable_command_box, empty_state, kv_row, metric_tile, neutral_badge, section_card,
    status_pill,
};
use crate::state::{GuiAction, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

fn format_remaining_cooldown(upd: &UpdateCheckResult) -> String {
    let Some(next_at) = upd.next_check_at else {
        return "—".to_string();
    };
    let delta = next_at.signed_duration_since(Utc::now());
    let secs = delta.num_seconds();
    if secs <= 0 {
        return "0h 00m".to_string();
    }
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    format!("{hours}h {mins:02}m")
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
    let lang = state.config.lang;

    let mut hero_actions = vec![
        Button::new(if state.update_checking {
            tr(lang, "update.checking")
        } else {
            tr(lang, "update.check_btn")
        })
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(state.update_checking)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::CheckForUpdates);
        })
        .build(k)
        .key("update-check-btn"),
    ];

    if let Some(upd) = &state.update_check
        && upd.update_available
    {
        let label = match state.update_packaging {
            InstallPackaging::StandaloneBinary => tr(lang, "update.apply_btn"),
            InstallPackaging::PackagedBundle => tr(lang, "update.download_btn"),
        };
        hero_actions.push(
            Button::new(label)
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.update_applying)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ApplyVerifiedUpdate);
                })
                .build(k)
                .key("update-apply-btn"),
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
        neutral_badge(theme, tr(lang, "update.checking"))
    };

    let (latest_val, latest_detail, latest_accent) = if let Some(upd) = &state.update_check {
        let acc = if upd.update_available {
            Some(k.c.warning.fg)
        } else {
            Some(k.c.success.fg)
        };
        (
            format!("v{}", upd.latest_version),
            upd.asset_name
                .as_deref()
                .unwrap_or(if upd.update_available {
                    tr(lang, "update.available")
                } else {
                    tr(lang, "update.up_to_date")
                })
                .to_string(),
            acc,
        )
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

    let hero_card = section_card(
        theme,
        "update-hero-card",
        tr(lang, "update.tab_title"),
        Some(tr(lang, "update.sha256_verified_note").to_string()),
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

    if let Some(applied) = &state.last_update_apply {
        let applied_col = col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(kv_row(
                theme,
                tr(lang, "update.applied_restart"),
                format!("v{} -> v{}", applied.previous_version, applied.new_version),
                true,
            ))
            .child(kv_row(
                theme,
                "Binary",
                applied.binary_path.display().to_string(),
                true,
            ))
            .child(kv_row(theme, "SHA-256", &applied.sha256_verified, true));
        content = content.child(section_card(
            theme,
            "update-applied-card",
            tr(lang, "update.applied_restart"),
            None,
            Some(k.c.success.fg),
            Some(&glyphs::CHECK),
            Vec::new(),
            applied_col,
        ));
    }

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
            .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_else(|| "—".to_string());
        let cooldown_str = format_remaining_cooldown(upd);

        let mut rate_col = col()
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
                    .child(cache_badge)
                    .child(
                        text(tr(lang, "update.rate_limit_note"))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .wrap(),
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
                        text(format!(
                            "{} ({}: {})",
                            tr(lang, "update.cooldown_notice"),
                            tr(lang, "update.next_check_in"),
                            cooldown_str
                        ))
                        .font(k.ty.small)
                        .color(k.c.text_base)
                        .wrap(),
                    ),
            );
        }

        content = content.child(section_card(
            theme,
            "update-rate-limit-card",
            tr(lang, "update.rate_limit_note"),
            None,
            None,
            None,
            Vec::new(),
            rate_col,
        ));

        let packaging_label = match state.update_packaging {
            InstallPackaging::StandaloneBinary => {
                "Standalone Binary (in-place verified update supported)"
            }
            InstallPackaging::PackagedBundle => {
                "Packaged Bundle (.app / .AppImage / .msi — download installer from GitHub Releases)"
            }
        };

        let mut pkg_col = col()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .child(kv_row(theme, "Packaging", packaging_label, false))
            .child(kv_row(
                theme,
                "Verification",
                tr(lang, "update.sha256_verified_note"),
                false,
            ))
            .child(kv_row(
                theme,
                "Release Asset",
                upd.asset_name.as_deref().unwrap_or("—"),
                true,
            ))
            .child(kv_row(
                theme,
                "SHA-256 Manifest",
                upd.sha256_url.as_deref().unwrap_or("Not published"),
                true,
            ));

        if !upd.release_url.is_empty() {
            pkg_col = pkg_col.child(copyable_command_box(
                theme,
                "update-release-url",
                &upd.release_url,
                "Release URL copied",
                dispatch,
            ));
        }

        content = content.child(section_card(
            theme,
            "update-packaging-card",
            "Verification & Packaging",
            None,
            None,
            None,
            Vec::new(),
            pkg_col,
        ));

        let notes_body = if let Some(notes) = &upd.notes_excerpt
            && !notes.trim().is_empty()
        {
            text(notes)
                .font(k.ty.body)
                .color(k.c.text_base)
                .wrap()
                .w_full()
        } else {
            text("No release notes excerpt attached for this release.")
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

    content
}
