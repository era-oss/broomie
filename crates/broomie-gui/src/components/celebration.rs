//! Developer-focused celebratory Post-Clean Impact Card rendered after successful live cleanups.
//!
//! Displays `RollingText` GB freed (`ty_display`), cleaned/skipped/failed counts, optional Health
//! Score delta (`74 -> 93 (+19)`), 1-click Undo (Trash) when reversible, Export Markdown Report,
//! and Dismiss — keeping a clean, precision developer aesthetic with zero casual photo/video
//! analogies.

use broomie_core::{CleanSummary, DeletionMode, Language};
use broomie_i18n::tr;
use rune::{El, Icon, TextStyle, Tx, col, el, icon, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, RollingText, glyphs,
};

use crate::components::inspector::{apply_card_surface, status_pill};
use crate::state::{GuiAction, GuiState, format_deletion_mode_localized};
use crate::theme::BroomieTheme;

static ICON_CHECK_BADGE: Icon = Icon {
    name: "broomie-impact-check",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6.25" stroke="currentColor" stroke-width="1.3" fill="none"/><path d="M5.2 8.2L7.2 10.2L11 6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

static ICON_UNDO: Icon = Icon {
    name: "broomie-impact-undo",
    view: 16.0,
    body: r#"<path d="M3.5 6.5H10A3.5 3.5 0 1 1 10 13.5H6" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" fill="none"/><path d="M6 4L3.5 6.5L6 9" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Input view-model for [`render_post_clean_impact_card`].
#[derive(Clone, Debug)]
pub struct PostCleanImpact<'a> {
    pub summary: &'a CleanSummary,
    /// Optional `(before, after)` system health score pair (e.g. `Some((74, 93))`).
    pub health_delta: Option<(u8, u8)>,
    /// Whether the cleanup session can be restored from OS Trash via 1-click Undo.
    pub can_undo_trash: bool,
    /// Disables rolling digit animation when system Reduce Motion is active.
    pub reduced_motion: bool,
}

/// Returns `true` when `summary` represents a real (non-dry-run) cleanup that freed space.
pub fn should_show_post_clean_impact(summary: &CleanSummary) -> bool {
    summary.mode != DeletionMode::DryRun && summary.freed_bytes > 0 && summary.succeeded_count > 0
}

fn format_health_delta(lang: Language, before: u8, after: u8) -> String {
    let diff = i16::from(after) - i16::from(before);
    let sign = if diff > 0 {
        format!("+{diff}")
    } else {
        format!("{diff}")
    };
    format!(
        "{}: {before} -> {after} ({sign})",
        tr(lang, "impact.health_score")
    )
}

fn mode_label(lang: Language, mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => tr(lang, "delete_mode.dry_run"),
        DeletionMode::Trash => tr(lang, "delete_mode.trash"),
        DeletionMode::Permanent => tr(lang, "delete_mode.permanent"),
        DeletionMode::Shred => tr(lang, "delete_mode.shred"),
    }
}

/// Renders the developer-focused Post-Clean Impact Card, or `None` when `impact.summary` is a
/// dry-run or freed `0` bytes.
pub fn render_post_clean_impact_card<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    impact: &PostCleanImpact<'_>,
    on_dismiss: GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    let summary = impact.summary;
    if !should_show_post_clean_impact(summary) {
        return None;
    }

    let k = &theme.kit;
    let success = k.c.success;
    let freed_str = crate::state::format_bytes_localized(lang, summary.freed_bytes);
    let show_undo = impact.can_undo_trash
        && summary.mode == DeletionMode::Trash
        && !summary.session_id.is_empty()
        && summary.trashed_totals().0 > 0;

    let badge_bg = if theme.is_high_contrast() {
        k.c.bg_deep
    } else {
        success.fg.alpha(if theme.dark { 0.16 } else { 0.12 })
    };
    let badge_border = if theme.is_high_contrast() {
        success.fg
    } else {
        success.fg.alpha(0.36)
    };
    let icon_badge = el()
        .size(34.0, 34.0)
        .center()
        .radius(10.0)
        .continuous_corners()
        .fill(badge_bg)
        .border(1.0, badge_border)
        .a11y_hidden()
        .child(icon(&ICON_CHECK_BADGE, 18.0).color(success.fg));

    let mode_role = match summary.mode {
        DeletionMode::Permanent | DeletionMode::Shred => k.c.warning,
        _ => k.c.info,
    };

    let dismiss_top_action = on_dismiss.clone();
    let header_row = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(icon_badge)
        .child(
            row()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .grow(1.0)
                .min_w(0.0)
                .child(
                    text(tr(lang, "impact.title"))
                        .font(theme.ty_section)
                        .color(k.c.text_base),
                )
                .child(status_pill(
                    theme,
                    mode_label(lang, summary.mode),
                    mode_role.fg,
                    mode_role.bg,
                    mode_role.border,
                )),
        )
        .child(
            IconButton::new(k.glyph.close)
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .label(tr(lang, "impact.btn_dismiss"))
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, dismiss_top_action.clone());
                })
                .build(k)
                .key(format!("{key}-dismiss")),
        );

    let rolling_freed = RollingText::new(format!("{key}-freed-rolling"), freed_str.clone())
        .font(theme.ty_display)
        .color(success.fg)
        .duration(0.48)
        .reduced_motion(impact.reduced_motion)
        .build(k);

    let mut hero_row = row()
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .center_y()
        .flex_wrap()
        .child(
            row().gap(8.0).center_y().child(rolling_freed).child(
                text(tr(lang, "impact.freed_suffix"))
                    .font(theme.ty_page_title)
                    .color(k.c.text_muted),
            ),
        );

    if let Some((before, after)) = impact.health_delta {
        let delta_role = if after >= before {
            k.c.success
        } else {
            k.c.warning
        };
        let delta_text = format_health_delta(lang, before, after);
        hero_row = hero_row.child(
            row()
                .key(format!("{key}-health-delta"))
                .role("status")
                .label(delta_text.clone())
                .h(24.0)
                .px(10.0)
                .center()
                .radius(k.radius.sm)
                .continuous_corners()
                .fill(delta_role.bg)
                .border(1.0, delta_role.border)
                .child(
                    text(delta_text)
                        .font(theme.ty_mono_num)
                        .color(delta_role.fg)
                        .a11y_hidden(),
                ),
        );
    }

    let stat_chip = |chip_key: String, label: &str, count: usize, value_color: rune::Color| -> El {
        let count_font = TextStyle {
            features: "'tnum' 1",
            ..theme.ty_mono_num
        };
        row()
            .key(chip_key)
            .px(10.0)
            .py(5.0)
            .gap(6.0)
            .center_y()
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .child(text(label).font(k.ty.small).color(k.c.text_muted))
            .child(text(format!("{count}")).font(count_font).color(value_color))
    };

    let mut telemetry_row = row()
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(stat_chip(
            format!("{key}-stat-cleaned"),
            tr(lang, "impact.cleaned"),
            summary.succeeded_count,
            success.fg,
        ))
        .child(stat_chip(
            format!("{key}-stat-skipped"),
            tr(lang, "impact.skipped"),
            summary.skipped_count,
            if summary.skipped_count > 0 {
                k.c.warning.fg
            } else {
                k.c.text_muted
            },
        ))
        .child(stat_chip(
            format!("{key}-stat-failed"),
            tr(lang, "impact.failed"),
            summary.failed_count,
            if summary.failed_count > 0 {
                k.c.danger.fg
            } else {
                k.c.text_muted
            },
        ));

    if !summary.session_id.is_empty() {
        let short_id: String = summary.session_id.chars().take(8).collect();
        telemetry_row = telemetry_row.child(
            row()
                .key(format!("{key}-session-id"))
                .px(8.0)
                .py(5.0)
                .gap(5.0)
                .center_y()
                .radius(k.radius.sm)
                .continuous_corners()
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_weak)
                .child(
                    text(format!("{}: {short_id}", tr(lang, "impact.session")))
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted),
                ),
        );
    }

    let mut actions_row = row().w_full().min_w(0.0).gap(8.0).center_y().flex_wrap();

    if show_undo {
        let session_id = summary.session_id.clone();
        actions_row = actions_row.child(
            Button::new(tr(lang, "impact.btn_undo_trash"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .icon(&ICON_UNDO)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestUndoAuditSession(session_id.clone()),
                    );
                })
                .build(k)
                .key(format!("{key}-undo-btn")),
        );
    }

    if summary.mode == DeletionMode::Trash
        && summary.freed_bytes > 0
        && (summary.outcomes.is_empty() || summary.trashed_totals().0 > 0)
    {
        actions_row = actions_row.child(
            Button::new(tr(lang, "recovery.trash.empty_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestEmptyTrash);
                })
                .build(k)
                .key(format!("{key}-empty-trash-btn")),
        );
    }

    actions_row = actions_row
        .child(
            Button::new(tr(lang, "impact.btn_export_markdown"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&glyphs::FILE_TEXT)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::PickExportReportPath);
                })
                .build(k)
                .key(format!("{key}-export-btn")),
        )
        .child(spacer())
        .child(
            Button::new(tr(lang, "impact.btn_dismiss"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, on_dismiss.clone());
                })
                .build(k)
                .key(format!("{key}-dismiss-btn")),
        );

    let card_label = format!(
        "{}: {} {} ({} {}, {})",
        tr(lang, "impact.title"),
        freed_str,
        tr(lang, "impact.freed_suffix"),
        summary.succeeded_count,
        tr(lang, "impact.cleaned"),
        format_deletion_mode_localized(lang, summary.mode)
    );

    let card = col()
        .key(key.to_string())
        .role("region")
        .label(card_label)
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(header_row)
        .child(hero_row)
        .child(telemetry_row)
        .child(actions_row);

    let mut styled = apply_card_surface(card, theme, k.radius.lg);
    if theme.is_high_contrast() {
        styled = styled.border(1.5, success.fg);
    } else {
        let glow = success.fg.alpha(if theme.dark { 0.13 } else { 0.08 });
        styled = styled
            .border_gradient(1.0, success.border, theme.border_rim_bottom)
            .radial_gradient([0.08, 0.12], 320.0, [(0.0, glow), (1.0, glow.alpha(0.0))]);
    }
    Some(styled)
}

/// Shared post-clean celebration card builder across `Cleaner`, `Disk`, `AppsStartup`, and
/// `DevCaches` sections, preserving dismissal state and health delta.
pub fn render_section_post_clean_impact<S: 'static>(
    state: &GuiState,
    theme: &BroomieTheme,
    key: &str,
    summary: Option<&CleanSummary>,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if state.post_clean_impact_dismissed {
        return None;
    }
    let summary = summary.filter(|s| should_show_post_clean_impact(s))?;
    let lang = state.active_lang();
    let health_delta = state
        .last_health_score_before_clean
        .zip(state.health_score().map(|h| h.score));
    let can_undo_trash = summary.mode == DeletionMode::Trash
        && !summary.session_id.is_empty()
        && summary.trashed_totals().0 > 0;

    render_post_clean_impact_card(
        theme,
        lang,
        key,
        &PostCleanImpact {
            summary,
            health_delta,
            can_undo_trash,
            reduced_motion,
        },
        GuiAction::DismissPostCleanImpact,
        dispatch,
    )
}

#[cfg(test)]
mod tests {
    use broomie_core::{CleanSummary, DeletionMode, Language, ThemeKind};
    use rune::{Cx, El, Env, Runtime, col};

    use super::{PostCleanImpact, render_post_clean_impact_card, should_show_post_clean_impact};
    use crate::state::GuiAction;
    use crate::theme::BroomieTheme;

    fn sample_summary(mode: DeletionMode, freed_bytes: u64) -> CleanSummary {
        CleanSummary {
            session_id: "sess-a1b2c3d4-9999".to_string(),
            mode,
            freed_bytes,
            succeeded_count: 14,
            failed_count: 1,
            skipped_count: 2,
            outcomes: Vec::new(),
        }
    }

    #[test]
    fn hides_for_dry_run_or_zero_freed_bytes() {
        let theme = BroomieTheme::resolve(ThemeKind::Adaptive, true);
        let dry = sample_summary(DeletionMode::DryRun, 1024 * 1024 * 512);
        assert!(!should_show_post_clean_impact(&dry));
        assert!(
            render_post_clean_impact_card::<Vec<GuiAction>>(
                &theme,
                Language::En,
                "impact",
                &PostCleanImpact {
                    summary: &dry,
                    health_delta: Some((74, 93)),
                    can_undo_trash: true,
                    reduced_motion: false,
                },
                GuiAction::DismissUpdateBanner,
                |s, _, act| s.push(act),
            )
            .is_none()
        );

        let zero = sample_summary(DeletionMode::Trash, 0);
        assert!(!should_show_post_clean_impact(&zero));
    }

    #[test]
    fn renders_developer_metrics_health_delta_undo_export_and_no_casual_analogies() {
        struct Harness {
            theme: BroomieTheme,
            lang: Language,
            summary: CleanSummary,
            health_delta: Option<(u8, u8)>,
            can_undo_trash: bool,
            dispatched: Vec<GuiAction>,
        }

        fn view(state: &Harness, _: &mut Cx<Harness>) -> El {
            let impact = PostCleanImpact {
                summary: &state.summary,
                health_delta: state.health_delta,
                can_undo_trash: state.can_undo_trash,
                reduced_motion: true,
            };
            let card = render_post_clean_impact_card(
                &state.theme,
                state.lang,
                "clean-impact",
                &impact,
                GuiAction::DismissUpdateBanner,
                |s: &mut Harness, _, act| s.dispatched.push(act),
            );
            col().w_full().padding(16.0).children(card)
        }

        for (lang, kind, dark) in [
            (Language::En, ThemeKind::Adaptive, true),
            (Language::Vi, ThemeKind::StudioLight, false),
            (Language::En, ThemeKind::HighContrast, true),
        ] {
            let harness = Harness {
                theme: BroomieTheme::resolve(kind, dark),
                lang,
                summary: sample_summary(DeletionMode::Trash, 3 * 1024 * 1024 * 1024),
                health_delta: Some((74, 93)),
                can_undo_trash: true,
                dispatched: Vec::new(),
            };
            let mut rt = Runtime::new(harness, view, (920.0, 320.0), Env::new(dark, 1.0));
            rt.frame(0.0);

            assert!(rt.find("clean-impact").is_some());
            assert!(rt.find("clean-impact-health-delta").is_some());
            assert!(rt.find("clean-impact-undo-btn").is_some());
            assert!(rt.find("clean-impact-export-btn").is_some());
            assert!(rt.find("clean-impact-dismiss-btn").is_some());

            // Collect all rendered text / labels and ensure zero casual photo/video analogies.
            let texts: Vec<String> = rt
                .elements()
                .into_iter()
                .flat_map(|el| [el.text, el.label])
                .flatten()
                .collect();
            let joined = texts.join(" | ");
            assert!(
                joined.contains("74 -> 93 (+19)"),
                "missing health delta: {joined}"
            );
            for forbidden in ["RAW", "4K", "photo", "video", "ảnh"] {
                assert!(
                    !joined.contains(forbidden),
                    "developer impact card must not contain casual analogy '{forbidden}': {joined}"
                );
            }

            // Clicking Undo Trash dispatches RequestUndoAuditSession with exact session_id.
            let (ux, uy) = rt.find("clean-impact-undo-btn").expect("undo btn");
            rt.pointer_down(ux, uy);
            rt.pointer_up(ux, uy);
            rt.frame(0.0);
            assert!(matches!(
                rt.state.dispatched.last(),
                Some(GuiAction::RequestUndoAuditSession(id)) if id == "sess-a1b2c3d4-9999"
            ));

            // Clicking Export Markdown dispatches PickExportReportPath.
            let (ex, ey) = rt.find("clean-impact-export-btn").expect("export btn");
            rt.pointer_down(ex, ey);
            rt.pointer_up(ex, ey);
            rt.frame(0.0);
            assert!(matches!(
                rt.state.dispatched.last(),
                Some(GuiAction::PickExportReportPath)
            ));
        }

        // Permanent deletion mode must NOT expose Undo (Trash) button.
        let perm_harness = Harness {
            theme: BroomieTheme::resolve(ThemeKind::Adaptive, true),
            lang: Language::En,
            summary: sample_summary(DeletionMode::Permanent, 1024 * 1024 * 1024),
            health_delta: None,
            can_undo_trash: true,
            dispatched: Vec::new(),
        };
        let mut rt = Runtime::new(perm_harness, view, (920.0, 320.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("clean-impact").is_some());
        assert!(rt.find("clean-impact-undo-btn").is_none());
        assert!(rt.find("clean-impact-health-delta").is_none());
        assert!(rt.find("clean-impact-export-btn").is_some());
    }

    #[test]
    fn hides_undo_for_elevated_only_trash_and_shows_for_mixed_trash() {
        use std::path::PathBuf;

        use broomie_core::CleanItemOutcome;

        struct Harness {
            theme: BroomieTheme,
            summary: CleanSummary,
        }

        fn view(state: &Harness, _: &mut Cx<Harness>) -> El {
            let impact = PostCleanImpact {
                summary: &state.summary,
                health_delta: None,
                can_undo_trash: state.summary.mode == DeletionMode::Trash
                    && !state.summary.session_id.is_empty()
                    && state.summary.trashed_totals().0 > 0,
                reduced_motion: true,
            };
            let card = render_post_clean_impact_card::<Harness>(
                &state.theme,
                Language::En,
                "clean-impact",
                &impact,
                GuiAction::DismissUpdateBanner,
                |_, _, _| {},
            );
            col().w_full().padding(16.0).children(card)
        }

        let elevated_only = CleanSummary {
            session_id: "sess-elev-only".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 64 * 1024 * 1024,
            succeeded_count: 1,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![CleanItemOutcome {
                item_id: "system.linux:coredump".to_string(),
                path: PathBuf::from("/var/lib/systemd/coredump"),
                size_bytes: 64 * 1024 * 1024,
                outcome: "Deleted".to_string(),
                error: None,
            }],
        };
        assert_eq!(elevated_only.trashed_totals(), (0, 0));

        let mut rt_elev = Runtime::new(
            Harness {
                theme: BroomieTheme::resolve(ThemeKind::Adaptive, true),
                summary: elevated_only,
            },
            view,
            (920.0, 320.0),
            Env::new(true, 1.0),
        );
        rt_elev.frame(0.0);
        assert!(rt_elev.find("clean-impact").is_some());
        assert!(
            rt_elev.find("clean-impact-undo-btn").is_none(),
            "elevated-only Trash batch must hide Undo (Trash) button"
        );

        let mixed = CleanSummary {
            session_id: "sess-mixed".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 64 * 1024 * 1024 + 4096,
            succeeded_count: 2,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "system.common:thumbnails".to_string(),
                    path: PathBuf::from("/tmp/thumbs"),
                    size_bytes: 4096,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "system.linux:coredump".to_string(),
                    path: PathBuf::from("/var/lib/systemd/coredump"),
                    size_bytes: 64 * 1024 * 1024,
                    outcome: "Deleted".to_string(),
                    error: None,
                },
            ],
        };
        assert_eq!(mixed.trashed_totals(), (1, 4096));

        let mut rt_mixed = Runtime::new(
            Harness {
                theme: BroomieTheme::resolve(ThemeKind::Adaptive, true),
                summary: mixed,
            },
            view,
            (920.0, 320.0),
            Env::new(true, 1.0),
        );
        rt_mixed.frame(0.0);
        assert!(rt_mixed.find("clean-impact").is_some());
        assert!(
            rt_mixed.find("clean-impact-undo-btn").is_some(),
            "mixed Trash batch with user trashed items must show Undo (Trash) button"
        );
    }
}
