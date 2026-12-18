//! 4-Tier Data Recovery & Disk Imaging view:
//! 1. Trash & Undo (Broomie 1-Click Undo clean sessions + system Trash browser & restore)
//! 2. Snapshots (read-only APFS/Btrfs/ZFS/VSS snapshot browser & copy-out restore)
//! 3. Deep Scan & Carving (Safety banners, Unused/Full scan, Virtual Tree <-> Type List, Preview, Destination Guard)
//! 4. Drive Check & Imaging (MBR/GPT partition table, `.img`+`.map` imaging, Saved Sessions, Sector Hex Viewer)

pub(crate) mod backup_audit;
mod deep_scan;
mod drive_imaging;
mod quarantine;
mod snapshots;
mod trash_undo;

use broomie_core::Language;
use broomie_core::platform::OsKind;
use broomie_core::recovery::{
    ConflictPolicy, DestinationCheck, DrivePermissionNotice, Recoverability,
    supported_carving_format_count,
};
use broomie_i18n::{tr, tr_fmt};
use rune::{Cx, El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize};

use crate::components::inspector::{
    HubTabItem, callout_banner, hub_tabs_bar_with_badges, neutral_badge, status_pill,
};
use crate::state::{FilePickTarget, GuiAction, GuiState, RecoverySubTab};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the 4-tier Data Recovery & Disk Imaging view.
pub fn render<S: GuiHost>(
    host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let rec = &state.recovery;
    let reduced_motion = cx.is_reduced_motion();

    let visible_tabs: Vec<RecoverySubTab> = RecoverySubTab::ALL
        .iter()
        .copied()
        .filter(|tab| tab.visible_in(state.ui_mode))
        .collect();
    let tab_labels: Vec<String> = visible_tabs
        .iter()
        .map(|&tab| {
            let base = tr(lang, tab.i18n_key());
            match tab {
                RecoverySubTab::TrashUndo => format!("1. {base}"),
                RecoverySubTab::Vault => format!("2. {base}"),
                RecoverySubTab::Snapshots => format!("3. {base}"),
                RecoverySubTab::DeepScan => format!("4. {base}"),
                RecoverySubTab::QuarantineVault | RecoverySubTab::Imaging => base.to_string(),
            }
        })
        .collect();
    let tab_items: Vec<HubTabItem<'_>> = visible_tabs
        .iter()
        .zip(tab_labels.iter())
        .map(|(&tab, label)| {
            let count = match tab {
                RecoverySubTab::TrashUndo => rec.trash_items.len(),
                RecoverySubTab::Vault => rec.vault_entries.len(),
                RecoverySubTab::Snapshots => rec.snapshots.len(),
                RecoverySubTab::DeepScan => rec.candidates.len(),
                RecoverySubTab::Imaging => rec.sessions.len(),
                RecoverySubTab::QuarantineVault => state.quarantine_entries.len(),
            };
            let mut item = HubTabItem::new(
                label.as_str(),
                rec.sub_tab == tab,
                GuiAction::SetRecoverySubTab(tab),
            );
            if count > 0 {
                item = item.badge(count.to_string());
            }
            item
        })
        .collect();

    let policy_label = match rec.conflict_policy {
        ConflictPolicy::Rename => tr(lang, "recovery.conflict_rename"),
        ConflictPolicy::Skip => tr(lang, "recovery.conflict_skip"),
    };
    let next_policy = match rec.conflict_policy {
        ConflictPolicy::Rename => ConflictPolicy::Skip,
        ConflictPolicy::Skip => ConflictPolicy::Rename,
    };

    let mut trailing = row().min_w(0.0).shrink().gap(8.0).center_y().flex_wrap();
    if rec.sub_tab == RecoverySubTab::DeepScan {
        trailing = trailing.child(
            neutral_badge(
                theme,
                format!(
                    "{}: {}",
                    tr(lang, "recovery.carver.formats_badge"),
                    supported_carving_format_count()
                ),
            )
            .key("recovery-carver-formats-badge"),
        );
    }
    trailing = trailing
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
        let tag = if exp.dry_run {
            tr(lang, "recovery.tag_dry_run")
        } else {
            ""
        };
        trailing = trailing.child(
            status_pill(
                theme,
                tr_fmt(
                    lang,
                    "recovery.last_export_summary",
                    &[
                        ("tag", tag),
                        ("ok", &exp.succeeded.to_string()),
                        ("skip", &exp.skipped.to_string()),
                        ("err", &exp.failed.to_string()),
                    ],
                ),
                role.fg,
                role.bg,
                role.border,
            )
            .key("recovery-last-export-pill"),
        );
    }

    let hidden_power = RecoverySubTab::ALL
        .iter()
        .filter(|tab| !tab.visible_in(state.ui_mode))
        .count();
    if let Some(power_chip) = crate::components::inspector::show_power_tools_chip(
        theme,
        lang,
        "recovery-unlock-power-btn",
        hidden_power,
        state.ui_mode.is_power(),
        dispatch,
    ) {
        trailing = trailing.child(power_chip);
    }

    let top_bar = rune::el()
        .key("recovery-top-bar")
        .w_full()
        .min_w(0.0)
        .child(hub_tabs_bar_with_badges(
            theme,
            "recovery-subtab-tabs",
            &tab_items,
            Some(trailing),
            reduced_motion,
            dispatch,
        ));

    let body = match rec.sub_tab {
        RecoverySubTab::TrashUndo => {
            trash_undo::render_trash_undo(host, state, theme, lang, reduced_motion, dispatch)
        }
        RecoverySubTab::Vault => trash_undo::render_cow_vault(state, theme, lang, dispatch),
        RecoverySubTab::Snapshots => snapshots::render_snapshots(state, theme, lang, dispatch),
        RecoverySubTab::DeepScan => {
            deep_scan::render_deep_scan(host, state, theme, lang, layer, dispatch)
        }
        RecoverySubTab::Imaging => drive_imaging::render_imaging(state, theme, lang, dispatch),
        RecoverySubTab::QuarantineVault => {
            quarantine::render_quarantine_vault(state, theme, lang, dispatch)
        }
    };

    let triage_toggle_label = if rec.triage_guide_open {
        tr(lang, "recovery.triage.toggle_hide")
    } else {
        tr(lang, "recovery.triage.toggle_show")
    };
    let header = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap()
        .center_y()
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(tr(lang, "recovery.title"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr(lang, "recovery.subtitle"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
        .child(
            Button::new(triage_toggle_label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleRecoveryTriageGuide);
                })
                .build(k)
                .key("recovery-triage-toggle-btn"),
        );

    let mut root = col()
        .key("view-recovery")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(header);

    if rec.triage_guide_open {
        root = root.child(render_triage_entry_strip(theme, lang, dispatch));
    }

    root.child(top_bar).child(body)
}

fn render_triage_entry_strip<S: GuiHost>(
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let scenarios: [(u8, &str, &str, rune::Color); 4] = [
        (
            0,
            tr(lang, "recovery.triage.deleted_title"),
            tr(lang, "recovery.triage.deleted_desc"),
            k.c.success.fg,
        ),
        (
            1,
            tr(lang, "recovery.triage.formatted_title"),
            tr(lang, "recovery.triage.formatted_desc"),
            k.c.info.fg,
        ),
        (
            2,
            tr(lang, "recovery.triage.failing_title"),
            tr(lang, "recovery.triage.failing_desc"),
            k.c.danger.fg,
        ),
        (
            3,
            tr(lang, "recovery.triage.corrupted_title"),
            tr(lang, "recovery.triage.corrupted_desc"),
            k.c.warning.fg,
        ),
    ];

    let mut cards = row()
        .key("recovery-triage-cards")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .flex_wrap();
    for (idx, title, desc, accent) in scenarios {
        cards = cards.child(
            col()
                .key(format!("recovery-triage-card-{idx}"))
                .role("button")
                .label(title)
                .grow(1.0)
                .shrink()
                .min_w(190.0)
                .padding(10.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_muted)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SelectRecoveryTriageScenario(idx));
                })
                .child(
                    text(title)
                        .font(k.ty.small_medium)
                        .color(accent)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(desc)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        );
    }

    col()
        .key("recovery-triage-strip")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(
            col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(tr(lang, "recovery.triage.title"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(tr(lang, "recovery.triage.subtitle"))
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
        .child(cards)
}

pub(super) fn safe_destination_flow_strip(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    source_label: &str,
    dest_label: &str,
    check: Option<&DestinationCheck>,
) -> El {
    let k = &theme.kit;
    let (badge_label, role, arrow_sym) = match check {
        Some(DestinationCheck::Separate) => (
            tr(lang, "gui.recovery.separate_safe_volume"),
            k.c.success,
            "──✓──▶",
        ),
        Some(DestinationCheck::SameDrive { .. }) => (
            tr(lang, "gui.recovery.same_drive_blocked"),
            k.c.danger,
            "──✕──▶",
        ),
        Some(DestinationCheck::Unknown { .. }) => (
            tr(lang, "gui.recovery.unknown_volume_confirm"),
            k.c.warning,
            "──?──▶",
        ),
        None => (
            tr(lang, "gui.recovery.safe_destination_guard"),
            k.c.info,
            "─────▶",
        ),
    };

    row()
        .key(key.to_string())
        .role("status")
        .label(format!("{source_label} -> {dest_label} ({badge_label})"))
        .w_full()
        .min_w(0.0)
        .px(10.0)
        .py(8.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.sm)
        .fill(
            if matches!(check, Some(DestinationCheck::SameDrive { .. })) {
                k.c.danger.bg
            } else {
                k.c.layer_02
            },
        )
        .border(
            1.0,
            if matches!(check, Some(DestinationCheck::SameDrive { .. })) {
                k.c.danger.border
            } else {
                k.c.border_weak
            },
        )
        .child(neutral_badge(theme, source_label))
        .child(text(arrow_sym).font(theme.ty_mono_num).color(role.fg))
        .child(
            text(dest_label)
                .font(theme.ty_mono_path)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        )
        .child(status_pill(
            theme,
            badge_label,
            role.fg,
            role.bg,
            role.border,
        ))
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
        .min_w(0.0)
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(role.bg)
        .border(1.0, role.border)
        .child(
            text(text_msg)
                .font(k.ty.small_medium)
                .color(role.fg)
                .wrap()
                .w_full()
                .min_w(0.0)
                .grow(1.0)
                .shrink(),
        )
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use broomie_core::recovery::{
        DestinationCheck, Extent, MediaCategory, Recoverability, RecoveryCandidate, RecoveryTier,
        RecoveryTimestamps, ValidationLevel,
    };
    use broomie_core::{CoreBackend, Language, MockCoreBackend, ThemeKind};
    use rune::{Env, Runtime};

    use crate::GuiAdapter;
    use crate::app::view_gui;
    use crate::preview::audit_runtime_layout;
    use crate::state::{GuiSection, RecoveryInspectorTarget, RecoverySubTab, RecoveryViewMode};

    async fn build_recovery_mock_state() -> crate::GuiState {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        adapter
            .refresh_section(&mut state, GuiSection::Recovery)
            .await
            .expect("refresh recovery");
        state.section = GuiSection::Recovery;
        state
    }

    fn assert_clean_recovery_audit(
        label: &str,
        state: crate::GuiState,
        viewport: (f32, f32),
        env: Env,
        reduced_motion: bool,
    ) {
        let mut rt = Runtime::new(state, view_gui, viewport, env);
        rt.set_system_reduced_motion(reduced_motion);
        rt.frame(0.0);
        rt.frame(0.05);
        let report = audit_runtime_layout(&rt, viewport);
        assert_eq!(report.toolbar_count, 1, "[{label}] toolbar_count");
        assert_eq!(report.empty_toolbars, 0, "[{label}] empty_toolbars");
        assert!(
            report.overflow_elements.is_empty(),
            "[{label}] overflows: {:#?}",
            report.overflow_elements
        );
        assert!(
            report.debug_leak_texts.is_empty(),
            "[{label}] debug leaks: {:#?}",
            report.debug_leak_texts
        );
    }

    #[tokio::test]
    async fn recovery_safety_ladder_inspector_and_destination_guard_work_across_viewports() {
        let base = Box::pin(build_recovery_mock_state()).await;
        verify_recovery_safety_ladder_views(base);
    }

    fn verify_recovery_safety_ladder_views(base: crate::GuiState) {
        // 1. Standard mode shows only the 3 safe recovery sub-tabs with tier prefixes + Unlock button,
        //    and hides the Carver Formats badge outside Deep Scan.
        let mut rt = Runtime::new(base.clone(), view_gui, (1280.0, 820.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("recovery-safety-ladder").is_none());
        assert!(rt.find("recovery-carver-formats-badge").is_none());
        assert!(rt.find("recovery-subtab-tabs-tab-0").is_some());
        assert!(rt.find("recovery-subtab-tabs-tab-1").is_some());
        assert!(rt.find("recovery-subtab-tabs-tab-2").is_some());
        assert!(rt.find("recovery-subtab-tabs-tab-3").is_none());
        assert!(rt.find("recovery-unlock-power-btn").is_some());
        assert!(rt.find("recovery-trash-dest-flow").is_some());

        // Clicking Tier 2 switches to Vault subtab with restore destination bar & inspector wiring
        let (t2x, t2y) = rt
            .find("recovery-subtab-tabs-tab-1")
            .expect("recovery-subtab-tabs-tab-1");
        rt.pointer_down(t2x, t2y);
        rt.pointer_up(t2x, t2y);
        rt.frame(0.0);
        assert_eq!(rt.state.recovery.sub_tab, RecoverySubTab::Vault);
        assert!(rt.find("recovery-carver-formats-badge").is_none());
        assert!(rt.find("recovery-vault-dest-bar").is_some());
        assert!(rt.find("recovery-vault-dest-flow").is_some());
        assert!(rt.find("recovery-vault-dest-pick-btn").is_some());
        if !rt.state.recovery.vault_entries.is_empty() {
            let expected_id = rt.state.recovery.vault_entries[0].id.clone();
            let (vx, vy) = rt
                .find("recovery-vault-row-0")
                .expect("recovery-vault-row-0");
            rt.pointer_down(vx, vy);
            rt.pointer_up(vx, vy);
            rt.frame(0.0);
            assert_eq!(
                rt.state.selected_recovery_inspector_target,
                Some(RecoveryInspectorTarget::VaultEntry(expected_id))
            );
            assert!(rt.state.widgets.inspector_pane.is_open());
        }

        // Clicking Tier 3 switches to Snapshots and opens Right Inspector on item click
        let (t3x, t3y) = rt
            .find("recovery-subtab-tabs-tab-2")
            .expect("recovery-subtab-tabs-tab-2");
        rt.pointer_down(t3x, t3y);
        rt.pointer_up(t3x, t3y);
        rt.frame(0.0);
        assert_eq!(rt.state.recovery.sub_tab, RecoverySubTab::Snapshots);
        assert!(rt.find("recovery-carver-formats-badge").is_none());
        if !rt.state.recovery.snapshots.is_empty() {
            let snap_id = rt.state.recovery.snapshots[0].id.clone();
            let (sx, sy) = rt
                .find("recovery-snapshot-item-0")
                .expect("recovery-snapshot-item-0");
            rt.pointer_down(sx, sy);
            rt.pointer_up(sx, sy);
            rt.frame(0.0);
            assert_eq!(
                rt.state.selected_recovery_inspector_target,
                Some(RecoveryInspectorTarget::Snapshot(snap_id))
            );
        }

        // Clicking Unlock Power Recovery switches to Power mode and reveals Power recovery sub-tabs
        let (ux, uy) = rt
            .find("recovery-unlock-power-btn")
            .expect("recovery-unlock-power-btn");
        rt.pointer_down(ux, uy);
        rt.pointer_up(ux, uy);
        rt.frame(0.0);
        assert!(rt.state.ui_mode.is_power());
        assert!(rt.find("recovery-unlock-power-btn").is_none());
        assert!(rt.find("recovery-subtab-tabs-tab-5").is_some());

        // 4. Deep Scan row click -> Right Inspector + Carver Formats badge + Safe Destination Guard SameDrive warning
        let mut ds_state = base.clone();
        ds_state.ui_mode = crate::state::GuiUiMode::Power;
        ds_state.recovery.sub_tab = RecoverySubTab::DeepScan;
        ds_state.recovery.view_mode = RecoveryViewMode::TypeList;
        ds_state.recovery.export_dest_dir = Some(PathBuf::from("/same-drive-restore"));
        ds_state.recovery.dest_check = Some((
            PathBuf::from("/dev/nvme0n1p2"),
            PathBuf::from("/same-drive-restore"),
            DestinationCheck::SameDrive {
                reason: "Same physical volume as source".to_string(),
            },
        ));
        ds_state.recovery.candidates.push(RecoveryCandidate {
            id: 9001,
            tier: RecoveryTier::RawCarving,
            kind: "PNG".to_string(),
            category: MediaCategory::Image,
            extension: "png".to_string(),
            original_name: Some("recover_me.png".to_string()),
            virtual_path: Some("<Carved>/recover_me.png".to_string()),
            offset: 4096,
            extents: vec![Extent {
                offset: 4096,
                length: 2048,
            }],
            size_bytes: 2048,
            validation: ValidationLevel::Validated,
            recoverability: Recoverability::High,
            timestamps: RecoveryTimestamps {
                modified: None,
                created: None,
                accessed: None,
                mft_changed: None,
            },
            resident_data: None,
        });
        let cand_idx = ds_state.recovery.candidates.len() - 1;
        ds_state.recovery.candidate_index.insert(9001, cand_idx);
        ds_state.recovery.selected_candidate_ids.insert(9001);
        let mut ds_rt = Runtime::new(
            ds_state.clone(),
            view_gui,
            (1280.0, 820.0),
            Env::new(true, 1.0),
        );
        ds_rt.frame(0.0);
        assert!(ds_rt.find("recovery-carver-formats-badge").is_some());
        assert!(ds_rt.find("recovery-dest-flow-strip").is_some());
        assert!(
            ds_rt
                .elements()
                .iter()
                .any(|e| e.text.as_deref().is_some_and(|t| t.contains("Same Drive"))),
            "expected SameDrive red warning copy inside flow strip"
        );
        let (cx, cy) = ds_rt
            .find("recovery-cand-row-9001")
            .expect("recovery-cand-row-9001");
        ds_rt.pointer_down(cx, cy);
        ds_rt.pointer_up(cx, cy);
        ds_rt.frame(0.0);
        assert_eq!(
            ds_rt.state.selected_recovery_inspector_target,
            Some(RecoveryInspectorTarget::DeepScanCandidate(9001))
        );
        assert!(ds_rt.state.widgets.inspector_pane.is_open());

        // 5. Imaging tab surfaces Safe Destination flow + ddrescue options preset in Power mode
        let mut img_state = base.clone();
        img_state.ui_mode = crate::state::GuiUiMode::Power;
        img_state.recovery.sub_tab = RecoverySubTab::Imaging;
        img_state.recovery.selected_source_path = Some(PathBuf::from("/dev/sdb"));
        img_state.recovery.image_dest_path = Some(PathBuf::from("/tmp/disk.img"));
        let mut img_rt = Runtime::new(
            img_state.clone(),
            view_gui,
            (1280.0, 820.0),
            Env::new(true, 1.0),
        );
        img_rt.frame(0.0);
        assert!(img_rt.find("recovery-image-dest-flow-strip").is_some());
        assert!(img_rt.find("recovery-ddrescue-controls").is_some());
        assert!(
            img_rt.elements().iter().any(|e| {
                e.text
                    .as_deref()
                    .is_some_and(|t| t.contains("64 KiB block"))
            }),
            "expected ddrescue 64 KiB block/skip preset badge"
        );

        // Zero overflows across 960x620, 1280x820, 1728x1117@2x + Dark/StudioLight/HighContrast + VI + reduced_motion
        for (label, theme_kind, lang, vp, env, rm) in [
            (
                "rec-960-dark",
                ThemeKind::Adaptive,
                Language::En,
                (960.0, 620.0),
                Env::new(true, 1.0),
                false,
            ),
            (
                "rec-1280-studiolight-vi",
                ThemeKind::StudioLight,
                Language::Vi,
                (1280.0, 820.0),
                Env::new(false, 1.0),
                true,
            ),
            (
                "rec-1728-hc-2x",
                ThemeKind::HighContrast,
                Language::En,
                (1728.0, 1117.0),
                Env::new(true, 2.0),
                false,
            ),
        ] {
            for (sub_name, mut st) in [
                ("trash", base.clone()),
                ("deepscan", ds_state.clone()),
                ("imaging", img_state.clone()),
            ] {
                st.config.theme = theme_kind;
                st.settings_draft.theme = theme_kind;
                st.config.lang = lang;
                st.settings_draft.lang = lang;
                assert_clean_recovery_audit(&format!("{label}-{sub_name}"), st, vp, env, rm);
            }
        }
    }
}
