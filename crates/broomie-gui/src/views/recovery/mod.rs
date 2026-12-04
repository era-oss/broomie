//! 4-Tier Data Recovery & Disk Imaging view:
//! 1. Trash & Undo (Broomie 1-Click Undo clean sessions + system Trash browser & restore)
//! 2. Snapshots (read-only APFS/Btrfs/ZFS/VSS snapshot browser & copy-out restore)
//! 3. Deep Scan & Carving (Safety banners, Unused/Full scan, Virtual Tree <-> Type List, Preview, Destination Guard)
//! 4. Drive Check & Imaging (MBR/GPT partition table, `.img`+`.map` imaging, Saved Sessions, Sector Hex Viewer)

mod deep_scan;
mod drive_imaging;
mod snapshots;
mod trash_undo;

use broomie_core::Language;
use broomie_core::platform::OsKind;
use broomie_core::recovery::{
    ConflictPolicy, DrivePermissionNotice, Recoverability, supported_carving_format_count,
};
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize};

use crate::components::inspector::{callout_banner, hub_tabs_bar, neutral_badge, status_pill};
use crate::state::{FilePickTarget, GuiAction, GuiState, RecoverySubTab};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the 4-tier Data Recovery & Disk Imaging view.
pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let rec = &state.recovery;

    let tab_specs: Vec<(&str, bool, GuiAction)> = RecoverySubTab::ALL
        .iter()
        .map(|&tab| {
            (
                tr(lang, tab.i18n_key()),
                rec.sub_tab == tab,
                GuiAction::SetRecoverySubTab(tab),
            )
        })
        .collect();

    let policy_label = match rec.conflict_policy {
        ConflictPolicy::Rename => "Conflict: Rename",
        ConflictPolicy::Skip => "Conflict: Skip",
    };
    let next_policy = match rec.conflict_policy {
        ConflictPolicy::Rename => ConflictPolicy::Skip,
        ConflictPolicy::Skip => ConflictPolicy::Rename,
    };

    let mut trailing = row()
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "recovery.carver.formats_badge"),
                    supported_carving_format_count()
                ),
            )
            .key("recovery-carver-formats-badge"),
        )
        .child(
            Checkbox::new(rec.dry_run)
                .label(tr(lang, "recovery.confirm.dry_run"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleRecoveryDryRun);
                })
                .build(k)
                .key("recovery-dry-run-toggle"),
        )
        .child(
            Button::new(policy_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetRecoveryConflictPolicy(next_policy));
                })
                .build(k)
                .key("recovery-conflict-toggle"),
        );

    if let Some(exp) = &rec.last_export_summary {
        let role = if exp.failed > 0 {
            k.c.warning
        } else {
            k.c.success
        };
        let tag = if exp.dry_run { " [Dry-Run]" } else { "" };
        trailing = trailing.child(
            status_pill(
                theme,
                format!(
                    "Last Export{tag}: {} ok / {} skip / {} err",
                    exp.succeeded, exp.skipped, exp.failed
                ),
                role.fg,
                role.bg,
                role.border,
            )
            .key("recovery-last-export-pill"),
        );
    }

    let top_bar = rune::el()
        .key("recovery-top-bar")
        .w_full()
        .min_w(0.0)
        .child(hub_tabs_bar(
            theme,
            "recovery-subtab-tabs",
            &tab_specs,
            Some(trailing),
            dispatch,
        ));

    let body = match rec.sub_tab {
        RecoverySubTab::TrashUndo => {
            trash_undo::render_trash_undo(host, state, theme, lang, dispatch)
        }
        RecoverySubTab::Vault => trash_undo::render_cow_vault(state, theme, lang, dispatch),
        RecoverySubTab::Snapshots => snapshots::render_snapshots(state, theme, lang, dispatch),
        RecoverySubTab::DeepScan => deep_scan::render_deep_scan(host, state, theme, lang, dispatch),
        RecoverySubTab::Imaging => drive_imaging::render_imaging(state, theme, lang, dispatch),
    };

    col()
        .key("view-recovery")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(
            col()
                .gap(2.0)
                .child(
                    text(tr(lang, "recovery.title"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text(tr(lang, "recovery.subtitle"))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                ),
        )
        .child(top_bar)
        .child(body)
}

pub(super) fn drive_permission_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    notice: &DrivePermissionNotice,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let guidance = if matches!(state.profile.os, OsKind::MacOs { .. }) {
        tr(lang, "recovery.drive.permission_macos_detail")
    } else {
        tr(lang, "recovery.drive.permission_generic_detail")
    };
    let detail = format!(
        "{} ({}): {}",
        tr(lang, "recovery.drive.permission_reason_prefix"),
        notice.path.display(),
        guidance
    );
    let actions = vec![
        Button::new(tr(lang, "recovery.scan.choose_image"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::PickFile(FilePickTarget::RecoveryDiskImageSource),
                );
            })
            .build(k)
            .key(format!("{key}-choose-image-btn")),
        Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RefreshRecoveryDrives);
            })
            .build(k)
            .key(format!("{key}-refresh-btn")),
    ];
    callout_banner(
        theme,
        key,
        tr(lang, "recovery.drive.permission_title"),
        detail,
        k.c.warning.fg,
        k.c.warning.bg,
        k.c.warning.border,
        actions,
    )
}

pub(super) fn safety_banner(
    theme: &BroomieTheme,
    key: impl Into<String>,
    msg: impl Into<String>,
    danger: bool,
) -> El {
    let k = &theme.kit;
    let role = if danger { k.c.danger } else { k.c.warning };
    let text_msg = msg.into();
    row()
        .key(key.into())
        .role("status")
        .label(text_msg.clone())
        .w_full()
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(role.bg)
        .border(1.0, role.border)
        .child(text(text_msg).font(k.ty.small_medium).color(role.fg).wrap())
}

pub(super) fn recoverability_badge(
    theme: &BroomieTheme,
    lang: Language,
    rec: Recoverability,
) -> El {
    let k = &theme.kit;
    let (label, fg, bg, border) = match rec {
        Recoverability::High => (
            tr(lang, "recovery.score.high").to_string(),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        ),
        Recoverability::Partial { intact_pct } => (
            format!("{} ({intact_pct}%)", tr(lang, "recovery.score.partial")),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ),
        Recoverability::Overwritten => (
            tr(lang, "recovery.score.overwritten").to_string(),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ),
        Recoverability::TrimSuspected => (
            tr(lang, "recovery.score.trim_suspected").to_string(),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ),
        Recoverability::Unverified => (
            tr(lang, "recovery.score.unverified").to_string(),
            k.c.text_muted,
            k.c.layer_02,
            k.c.border_base,
        ),
    };
    status_pill(theme, label, fg, bg, border)
}
