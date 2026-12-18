//! Shared Track A/B GUI cards: post-update rollback banner, Backup Readiness card,
//! BLAKE3 Audit Chain verification bar, and Pre-Mutation Snapshot 1-Click Rollback controls.

use broomie_core::{BackupDrillToolKind, Language, SnapshotRef};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::{El, Tx, col, el, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, TextInput, glyphs};

use crate::components::inspector::{
    callout_banner, kv_row, neutral_badge, section_card, status_pill,
};
use crate::state::{GuiAction, GuiState};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the post-update rollback alert banner when `post_update_rollback_banner` is present.
pub(crate) fn render_rollback_alert_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    let (_, target_ver, reason) = state.post_update_rollback_banner.as_ref()?;
    let k = &theme.kit;
    let lang = state.active_lang();
    Some(callout_banner(
        theme,
        "post-update-rollback-banner",
        tr(lang, "gui_m.update.rollback_alert_title"),
        tr_fmt(
            lang,
            "gui_m.update.rollback_alert_body",
            &[("ver", target_ver), ("reason", reason)],
        ),
        k.c.warning.fg,
        k.c.warning.bg,
        k.c.warning.border,
        vec![
            Button::new(tr(lang, "impact.btn_dismiss"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::DismissPostUpdateRollbackBanner);
                })
                .build(k)
                .key("post-update-rollback-dismiss-btn"),
        ],
    ))
}

/// Renders the Backup Readiness card (mounted on Dashboard and Recovery), surfacing
/// `BackupHealthReport` readiness score, freshest backup age, stale locks/caches,
/// and any active `pre_clean_warning`.
pub(crate) fn render_backup_readiness_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let mut body = col().w_full().min_w(0.0).gap(8.0);
    let accent = if let Some(rep) = &state.backup_health {
        let score_role = if rep.readiness_score >= 70 {
            k.c.success
        } else if rep.readiness_score >= 40 {
            k.c.warning
        } else {
            k.c.danger
        };
        let mut metrics = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .center_y()
            .child(
                status_pill(
                    theme,
                    tr_fmt(
                        lang,
                        "gui_m.backup.score_fmt",
                        &[("score", &rep.readiness_score.to_string())],
                    ),
                    score_role.fg,
                    score_role.bg,
                    score_role.border,
                )
                .key("backup-readiness-score-pill"),
            );
        if let Some(hours) = rep.freshest_backup_age_hours {
            metrics = metrics.child(neutral_badge(
                theme,
                tr_fmt(
                    lang,
                    "gui_m.backup.freshest_fmt",
                    &[("hours", &format!("{hours:.1}"))],
                ),
            ));
        }
        if !rep.stale_locks.is_empty() {
            metrics = metrics.child(status_pill(
                theme,
                tr_plural_fmt(lang, "gui_p.backup.stale_locks", rep.stale_locks.len(), &[]),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        }
        if !rep.oversized_caches.is_empty() {
            metrics = metrics.child(neutral_badge(
                theme,
                tr_plural_fmt(
                    lang,
                    "gui_p.backup.oversized_caches",
                    rep.oversized_caches.len(),
                    &[],
                ),
            ));
        }
        body = body.child(metrics);

        if rep.providers.is_empty() {
            body = body.child(
                text(tr(lang, "gui_m.backup.none_detected"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            );
        } else {
            for prov in rep.providers.iter().take(4) {
                let age = prov
                    .latest_backup_age_hours
                    .map_or_else(|| "—".to_string(), |h| format!("{h:.1}h"));
                let prov_name = format!("{:?}", prov.provider);
                let note = prov.notes.first().map(String::as_str).unwrap_or("OK");
                body = body.child(kv_row(theme, &prov_name, format!("{note} ({age})"), false));
            }
        }

        if let Some(warn) = rep.pre_clean_warning.as_deref() {
            body = body.child(callout_banner(
                theme,
                "backup-pre-clean-warning",
                tr(lang, "gui_m.backup.pre_clean_warn_title"),
                warn.to_string(),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
                Vec::new(),
            ));
        }
        Some(score_role.fg)
    } else {
        body = body.child(
            text(tr(lang, "gui_m.backup.none_detected"))
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
        None
    };

    if let Some(cov) = state.backup_coverage_audit.as_deref().or_else(|| {
        state
            .backup_health
            .as_deref()
            .and_then(|h| h.coverage_audit.as_ref())
    }) {
        let cov_role = if cov.three_two_one.compliant {
            k.c.success
        } else {
            k.c.warning
        };
        let cov_key = if cov.three_two_one.compliant {
            "gui_m.backup.compliant"
        } else {
            "gui_m.backup.non_compliant"
        };
        body = body.child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .flex_wrap()
                .shrink()
                .child(status_pill(
                    theme,
                    tr_fmt(
                        lang,
                        cov_key,
                        &[
                            ("copies", &cov.three_two_one.total_copies.to_string()),
                            ("media", &cov.three_two_one.distinct_media_types.to_string()),
                            ("offsite", &cov.three_two_one.offsite_copies.to_string()),
                        ],
                    ),
                    cov_role.fg,
                    cov_role.bg,
                    cov_role.border,
                )),
        );
        for gap in cov.gaps.iter().take(4) {
            body = body.child(
                text(format!(
                    "• [{:?}] {}: {}",
                    gap.severity,
                    gap.asset_path.display(),
                    gap.reason
                ))
                .font(k.ty.small)
                .color(k.c.warning.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
            );
        }
    }

    if let Some(drill) = state.last_backup_drill.as_deref() {
        body = body.child(
            text(tr_fmt(
                lang,
                "gui_m.backup.drill_summary",
                &[
                    ("tool", drill.tool.display_name()),
                    ("status", &drill.status),
                    ("rto", &drill.rto_ms.to_string()),
                    ("blake3", &drill.blake3_matched.to_string()),
                    ("verified", &drill.files_verified.to_string()),
                ],
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    } else if let Some(run) = state.backup_drill_runs.first() {
        body = body.child(
            text(tr_fmt(
                lang,
                "gui_m.backup.drill_summary",
                &[
                    ("tool", &run.tool_kind),
                    ("status", &run.status),
                    ("rto", &run.rto_ms.to_string()),
                    ("blake3", &run.blake3_matched.to_string()),
                    ("verified", &run.files_verified.to_string()),
                ],
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        );
    }

    body = body.child(
        row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .flex_wrap()
            .shrink()
            .center_y()
            .child(
                el().w(200.0).shrink().min_w(0.0).child(
                    TextInput::new(&state.v14_edits.backup_drill_repo)
                        .placeholder(tr(lang, "gui_m.backup.drill_repo_placeholder"))
                        .label(tr(lang, "gui_m.backup.drill_repo_placeholder"))
                        .width(None)
                        .on_edit(|s: &mut S| &mut s.gui_mut().v14_edits.backup_drill_repo)
                        .build(k)
                        .key("backup-drill-repo-input"),
                ),
            )
            .child(
                Button::new(tr(lang, "gui_m.backup.coverage_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RefreshBackupCoverageAndDrills);
                    })
                    .build(k)
                    .key("backup-coverage-audit-btn"),
            )
            .child(
                Button::new(tr(lang, "gui_m.backup.drill_dry_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        let repo = s.gui().v14_edits.backup_drill_repo.text.clone();
                        dispatch(
                            s,
                            tx,
                            GuiAction::RunBackupDrillDryRun {
                                tool: BackupDrillToolKind::Restic,
                                repo,
                            },
                        );
                    })
                    .build(k)
                    .key("backup-drill-dry-btn"),
            ),
    );

    section_card(
        theme,
        "backup-readiness-card",
        tr(lang, "gui_m.backup.title"),
        None,
        accent,
        Some(&glyphs::LOCK),
        vec![
            Button::new(tr(lang, "gui_m.backup.refresh_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshBackupAudit);
                })
                .build(k)
                .key("backup-readiness-refresh-btn"),
        ],
        body,
    )
}

/// Renders the BLAKE3 Audit Chain verification bar + button (`audit-chain-status-bar`).
pub(crate) fn render_audit_chain_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let (pill_text, role) = if let Some(rep) = &state.audit_chain_verification {
        if rep.valid {
            (
                tr_fmt(
                    lang,
                    "gui_m.audit.chain_valid",
                    &[("count", &rep.verified_entries.to_string())],
                ),
                k.c.success,
            )
        } else {
            let id = rep
                .first_broken_id
                .map_or_else(|| "?".to_string(), |v| v.to_string());
            let reason = rep.reason.as_deref().unwrap_or("mismatch");
            (
                tr_fmt(
                    lang,
                    "gui_m.audit.chain_broken",
                    &[("id", &id), ("reason", reason)],
                ),
                k.c.danger,
            )
        }
    } else {
        (
            tr(lang, "gui_m.audit.chain_unverified").to_string(),
            k.c.info,
        )
    };

    row()
        .key("audit-chain-status-bar")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.sm)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(
            status_pill(theme, pill_text, role.fg, role.bg, role.border)
                .key("audit-chain-status-pill"),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "gui_m.audit.verify_chain_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::VerifyAuditChain);
                })
                .build(k)
                .key("audit-verify-chain-btn"),
        )
}

/// Renders a Pre-Mutation Snapshot badge + 1-Click Rollback action row for an audit ledger `SnapshotRef`.
pub(crate) fn render_snapshot_ref_rollback_row<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    snap: &SnapshotRef,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let sid = snap.id.clone();
    row()
        .key(format!("pre-mutation-rollback-row-{}", snap.id))
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_muted)
        .child(status_pill(
            theme,
            format!(
                "{}: {:?}",
                tr(lang, "gui_m.pm.snapshot_badge"),
                snap.provider
            ),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ))
        .child(
            text(format!("{} · {}", snap.label, snap.id))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .truncate(),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "gui_m.pm.rollback_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(!snap.rollback_supported)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RollbackPreMutationSnapshot {
                            snapshot_id: sid.clone(),
                        },
                    );
                })
                .build(k)
                .key(format!("pre-mutation-rollback-btn-{}", snap.id)),
        )
}
