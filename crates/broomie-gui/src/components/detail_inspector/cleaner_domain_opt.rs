use broomie_core::cleaners::CleanMethod;
use broomie_core::{Language, OptimizationAction};
use broomie_i18n::{tr, tr_plural_fmt};
use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::components::inspector::{
    copyable_command_box_localized, empty_state, h_divider, kv_row, neutral_badge, risk_badge,
    status_pill,
};
use crate::state::{
    CleanerSubView, GuiAction, GuiState, GuiToastLevel, format_bytes_localized,
    format_cleaner_category_localized, format_deletion_mode_localized,
    format_elevation_plan_command, format_optimization_category_localized,
    format_optimization_risk_localized,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub(super) fn render_cleaner_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    if let Some(entry) = state.selected_browser_domain_entry() {
        return render_domain_inspector(state, theme, lang, entry, dispatch);
    }

    let items = match state.cleaner_subview {
        CleanerSubView::CloudStorage => state.filtered_cloud_clean_items(),
        CleanerSubView::ExternalVolume => state.sorted_external_items(),
        _ => state.filtered_cleaner_items(),
    };
    let focused = state
        .selected_cleaner_item_id
        .as_deref()
        .and_then(|sel| {
            state
                .scan_summary
                .as_ref()
                .and_then(|s| s.items.iter().find(|i| i.id == sel))
                .or_else(|| state.external_items.iter().find(|i| i.id == sel))
        })
        .or_else(|| {
            items.iter().copied().find(|i| {
                state.selected_clean_ids.contains(&i.id)
                    || state.selected_external_ids.contains(&i.id)
            })
        })
        .or_else(|| items.first().copied());

    let Some(item) = focused else {
        return empty_state(
            theme,
            "inspector-cleaner-empty",
            tr(lang, "gui.detail.no_item_selected"),
            tr(lang, "gui.detail.select_any_scan_item_or"),
        );
    };

    let method_label = match &item.method {
        CleanMethod::FileDelete => "File / Directory Delete",
        CleanMethod::NativeRecycleBin => "Native OS Recycle Bin",
        CleanMethod::CliCommand { .. } => "Managed Cleaner Command",
        CleanMethod::SqliteVacuum => "SQLite VACUUM",
        CleanMethod::SqliteDomainPrune { .. } => "Domain-Allowlisted SQLite Prune",
        CleanMethod::CloudDehydrate => "Cloud Dehydrate (Evict Local SSD Blocks)",
    };

    let mut content = col().w_full().min_w(0.0).gap(10.0).child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(&item.label)
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .wrap()
                    .grow(1.0),
            )
            .child(risk_badge(theme, lang, item.risk)),
    );
    if state.ui_mode.is_power() {
        content = content.child(kv_row(
            theme,
            tr(lang, "gui.detail.cleaner"),
            &item.cleaner_id,
            true,
        ));
    }
    content = content
        .child(kv_row(
            theme,
            tr(lang, "dev.inspector.path"),
            item.path.display().to_string(),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.size"),
            format_bytes_localized(lang, item.size_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.files"),
            broomie_i18n::format_number(lang, item.file_count),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "cleaner.category"),
            format_cleaner_category_localized(lang, item.category),
            false,
        ));
    if state.ui_mode.is_power() {
        content = content.child(kv_row(
            theme,
            tr(lang, "dev.inspector.method"),
            method_label,
            false,
        ));
    }
    content = content.child(kv_row(
        theme,
        tr(lang, "gui.modal.confirm_mode"),
        format_deletion_mode_localized(lang, state.deletion_mode),
        false,
    ));

    if !item.active_pids.is_empty() {
        let pids = item
            .active_pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        content = content.child(status_pill(
            theme,
            tr_plural_fmt(
                lang,
                "gui_p.locked_active_pids",
                item.active_pids.len(),
                &[("pids", &pids)],
            ),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }

    if let Some(plan) = &item.requires_elevation {
        content = content.child(kv_row(
            theme,
            tr(lang, "gui.detail.elevation_reason"),
            &plan.description,
            false,
        ));
        if state.ui_mode.is_power() {
            content = content.child(copyable_command_box_localized(
                theme,
                lang,
                "cleaner-inspector-elevate-cmd",
                &format_elevation_plan_command(plan),
                tr(lang, "gui.detail.elevated_command_copied"),
                dispatch,
            ));
        }
    }

    if matches!(item.method, CleanMethod::CloudDehydrate) {
        content = content
            .child(status_pill(
                theme,
                tr(lang, "cloud.status_dehydrate_safe"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ))
            .child(
                text(tr(lang, "cloud.safety_note"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
    }

    if let Some(notes) = &item.notes {
        content = content.child(kv_row(theme, tr(lang, "inspector.notes"), notes, false));
    }
    content.key("cleaner-inspector")
}

fn render_domain_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    entry: &broomie_core::cleaners::DomainStorageEntry,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let allowlisted = entry.is_allowlisted || state.is_domain_allowlisted(&entry.domain);
    let dom = entry.domain.clone();

    let mut badges = row().w_full().min_w(0.0).gap(6.0).flex_wrap().center_y();
    for browser in &entry.browsers {
        badges = badges.child(neutral_badge(theme, browser));
    }
    if allowlisted {
        badges = badges.child(status_pill(
            theme,
            tr(lang, "privacy_domains.protected"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ));
    } else if entry.is_suggested_login {
        badges = badges.child(status_pill(
            theme,
            tr(lang, "privacy_domains.suggested"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    } else {
        badges = badges.child(neutral_badge(
            theme,
            tr(lang, "privacy_domains.unprotected"),
        ));
    }

    col()
        .key("domain-storage-inspector")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .center_y()
                .child(
                    text(&entry.domain)
                        .font(theme.ty_page_title)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectBrowserDomain(None));
                        })
                        .build(k)
                        .label(tr(lang, "inspector.clear_domain"))
                        .key("domain-inspector-clear-btn"),
                ),
        )
        .child(badges)
        .child(h_divider(theme))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.total_footprint"),
            format_bytes_localized(lang, entry.total_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.cookies"),
            broomie_i18n::format_number(lang, entry.cookie_count),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.history"),
            broomie_i18n::format_number(lang, entry.history_count),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.local_storage"),
            format_bytes_localized(lang, entry.local_storage_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.indexed_db"),
            format_bytes_localized(lang, entry.indexed_db_bytes),
            true,
        ))
        .child(kv_row(
            theme,
            tr(lang, "privacy_domains.service_worker"),
            format_bytes_localized(lang, entry.service_worker_bytes),
            true,
        ))
        .child(h_divider(theme))
        .child(
            Button::new(if allowlisted {
                tr(lang, "privacy_domains.unprotect_btn")
            } else {
                tr(lang, "privacy_domains.protect_btn")
            })
            .variant(if allowlisted {
                ButtonVariant::Outline
            } else {
                ButtonVariant::Submit
            })
            .control_size(ControlSize::Regular)
            .icon(if allowlisted {
                &glyphs::CLOSE
            } else {
                &glyphs::LOCK
            })
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ToggleDomainAllowlist(dom.clone()));
            })
            .build(k)
            .w_full()
            .key("domain-inspector-allowlist-btn"),
        )
}

pub(super) fn render_optimize_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(opt) = state.selected_optimization() else {
        return empty_state(
            theme,
            "inspector-opt-empty",
            tr(lang, "gui.detail.no_rule_selected"),
            tr(lang, "gui.detail.select_an_optimization_rule_to"),
        );
    };

    let mut content = col()
        .key("opt-detail")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            text(&opt.title)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .child(neutral_badge(
                    theme,
                    format_optimization_category_localized(lang, opt.category),
                ))
                .child(neutral_badge(
                    theme,
                    format_optimization_risk_localized(lang, opt.risk),
                ))
                .child(neutral_badge(
                    theme,
                    if opt.reversible {
                        tr(lang, "gui_m.fmt.reversible")
                    } else {
                        tr(lang, "gui.detail.not_automatic")
                    },
                )),
        )
        .child(col().key("opt-detail-root-cause").child(kv_row(
            theme,
            tr(lang, "gui.detail.root_cause"),
            &opt.summary.root_cause,
            false,
        )))
        .child(col().key("opt-detail-evidence").child(kv_row(
            theme,
            tr(lang, "opt.evidence"),
            opt.summary.evidence.join("\n"),
            true,
        )))
        .child(col().key("opt-detail-why").child(kv_row(
            theme,
            tr(lang, "gui.detail.why"),
            &opt.summary.why_it_matters,
            false,
        )))
        .child(col().key("opt-detail-outcome").child(kv_row(
            theme,
            tr(lang, "radar.col_outcome"),
            &opt.summary.expected_outcome,
            false,
        )))
        .child(col().key("opt-detail-rollback").child(kv_row(
            theme,
            tr(lang, "gui.detail.rollback"),
            opt.summary.rollback_note.as_deref().unwrap_or("—"),
            false,
        )))
        .child(h_divider(theme));

    match &opt.action {
        OptimizationAction::Advisory {
            manual_steps,
            docs_hint,
        } => {
            let mut adv_col = col()
                .key("opt-detail-advisory")
                .w_full()
                .min_w(0.0)
                .gap(6.0);
            if let Some(hint) = docs_hint {
                adv_col =
                    adv_col.child(kv_row(theme, tr(lang, "gui.detail.docs_hint"), hint, false));
            }
            let steps = manual_steps.join("\n");
            adv_col = adv_col.child(copyable_command_box_localized(
                theme,
                lang,
                "opt-advisory-steps",
                &steps,
                tr(lang, "gui.detail.advisory_steps_copied"),
                dispatch,
            ));
            content = content.child(adv_col);
        }
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            let cmd_str = if let Some(plan) = requires_elevation {
                format_elevation_plan_command(plan)
            } else {
                format!("{program} {}", args.join(" "))
            };
            let id_dry = opt.id.clone();
            let id_apply = opt.id.clone();
            content = content.child(copyable_command_box_localized(
                theme,
                lang,
                "opt-command-box",
                &cmd_str,
                tr(lang, "gui.detail.optimization_command_copied"),
                dispatch,
            ));
            let is_btrfs_meta = opt.id == "opt.storage.btrfs_metadata_balance"
                || opt.id.starts_with("opt.storage.btrfs_metadata_balance:");
            let is_btrfs_health = opt.id == "opt.storage.btrfs_health"
                || opt.id.starts_with("opt.storage.btrfs_health:");
            let is_btrfs_resize = opt.id == "opt.storage.btrfs_resize_max"
                || opt.id.starts_with("opt.storage.btrfs_resize_max:");
            let extra_callout = if is_btrfs_meta {
                Some((
                    "opt-btrfs-balance-explain",
                    "gui.detail.safe_light_btrfs_metadata_balance",
                    "opt.btrfs_metadata_balance.explain",
                    (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
                ))
            } else if is_btrfs_health {
                Some((
                    "opt-btrfs-health-explain",
                    "gui.detail.heavy_i_o_filtered_btrfs",
                    "opt.btrfs_health.explain",
                    (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
                ))
            } else if is_btrfs_resize {
                Some((
                    "opt-btrfs-resize-explain",
                    "gui.detail.online_btrfs_resize_max_optional",
                    "opt.btrfs_resize_max.explain",
                    (k.c.info.fg, k.c.info.bg, k.c.info.border),
                ))
            } else {
                match opt.id.as_str() {
                    "opt.system.paccache_keep1" | "opt.system.paccache_uninstalled" => Some((
                        "opt-paccache-explain",
                        "gui.detail.safe_pacman_cache_pruning",
                        "opt.paccache.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    "opt.system.apt_cache_clean"
                    | "opt.system.dnf_cache_clean"
                    | "opt.system.flatpak_unused_cleanup" => Some((
                        "opt-linux-pkg-cache-explain",
                        "opt.linux_pkg_cache.title",
                        "opt.linux_pkg_cache.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    "win.delivery_optimization_cache" => Some((
                        "opt-win-delivery-opt-explain",
                        "opt.win_delivery_optimization.title",
                        "opt.win_delivery_optimization.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    "win.crash_dumps_prune" => Some((
                        "opt-win-crash-dumps-explain",
                        "opt.win_crash_dumps.title",
                        "opt.win_crash_dumps.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    "win.wer_queue_cleanup" => Some((
                        "opt-win-wer-queue-explain",
                        "opt.win_wer_queue.title",
                        "opt.win_wer_queue.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    "win.shader_cache_reset" => Some((
                        "opt-win-shader-cache-explain",
                        "opt.win_shader_cache.title",
                        "opt.win_shader_cache.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    "win.update_download_cache" => Some((
                        "opt-win-update-download-explain",
                        "opt.win_update_download.title",
                        "opt.win_update_download.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    "win.storage_sense_advisory" => Some((
                        "opt-win-storage-sense-explain",
                        "opt.win_storage_sense.title",
                        "opt.win_storage_sense.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    "win.defender_scan_cache" => Some((
                        "opt-win-defender-cache-explain",
                        "opt.win_defender_cache.title",
                        "opt.win_defender_cache.explain",
                        (k.c.info.fg, k.c.info.bg, k.c.info.border),
                    )),
                    _ => None,
                }
            };
            if let Some((callout_id, title_key, explain_key, (fg, bg, border))) = extra_callout {
                content = content.child(crate::components::inspector::callout_banner(
                    theme,
                    callout_id,
                    tr(lang, title_key),
                    tr(lang, explain_key),
                    fg,
                    bg,
                    border,
                    Vec::new(),
                ));
            }

            if state
                .pending_opt_confirm
                .as_ref()
                .is_some_and(|p| p.id == opt.id)
            {
                let mut confirm_box = col()
                    .key("opt-confirm-box")
                    .w_full()
                    .min_w(0.0)
                    .padding(10.0)
                    .gap(8.0)
                    .radius(k.radius.sm)
                    .fill(k.c.warning.bg)
                    .border(1.0, k.c.warning.border)
                    .child(
                        text(tr(lang, "gui.opt.confirm_command_hint"))
                            .font(k.ty.small_medium)
                            .color(k.c.warning.fg)
                            .wrap(),
                    );
                if let Some((badge_level, badge_text)) =
                    state.optimization_confirm_elevation_badge(opt)
                {
                    let (fg, bg, border) = match badge_level {
                        GuiToastLevel::Success => {
                            (k.c.success.fg, k.c.success.bg, k.c.success.border)
                        }
                        GuiToastLevel::Info => (k.c.info.fg, k.c.info.bg, k.c.info.border),
                        _ => (k.c.warning.fg, k.c.warning.bg, k.c.warning.border),
                    };
                    let label = if badge_level == GuiToastLevel::Success {
                        format!("✓ {badge_text}")
                    } else {
                        badge_text.to_string()
                    };
                    confirm_box = confirm_box.child(
                        row()
                            .key("opt-confirm-elevation-badge")
                            .w_full()
                            .min_w(0.0)
                            .padding(6.0)
                            .radius(k.radius.xs)
                            .fill(bg)
                            .border(1.0, border)
                            .child(text(label).font(k.ty.small).color(fg).wrap().w_full()),
                    );
                }
                content = content.child(
                    confirm_box.child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .flex_wrap()
                            .child(
                                Button::new(tr(lang, "gui.opt.confirm_apply"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::ConfirmPendingOptimization);
                                    })
                                    .build(k)
                                    .key("opt-confirm-apply"),
                            )
                            .child(
                                Button::new(tr(lang, "modal.btn_cancel"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                        dispatch(s, tx, GuiAction::CancelPendingOptimization);
                                    })
                                    .build(k)
                                    .key("opt-confirm-cancel"),
                            ),
                    ),
                );
            } else {
                content = content.child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .child(
                            Button::new(tr(lang, "gui.opt.dry_run"))
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DryRunOptimization(id_dry.clone()));
                                })
                                .build(k)
                                .key("opt-dry-run-btn"),
                        )
                        .child(
                            Button::new(tr(lang, "gui.opt.apply_short"))
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RequestApplyOptimization(id_apply.clone()),
                                    );
                                })
                                .build(k)
                                .key("opt-apply-btn"),
                        ),
                );
            }
        }
    }

    content
}
