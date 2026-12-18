//! Reusable 1-Click MCP Client Setup Card (`crates/broomie-gui`).
//!
//! Designed for mounting in the Agents hub (`views/agents/*`) or Onboarding without coupling
//! to view-specific state. Strictly follows Broomie Design System 2.0 layout invariants:
//! - `.role("region")` (never `"toolbar"`).
//! - Narrow-pane (`960×620`) and `1.15×` font-scale safe wrapping and truncation.
//! - Zero hardcoded user-facing strings (7-language `broomie-i18n` keys).

use broomie_core::{
    Language, McpClientKind, McpClientTargetStatus, McpInstallOutcome, McpInstallReport,
};
use broomie_i18n::{tr, tr_fmt};
use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize};

use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

pub use crate::state::McpSetupProfileChoice;

/// Read-only view props for [`render_mcp_setup_card`].
#[derive(Debug, Clone)]
pub struct McpSetupCardProps<'a> {
    pub targets: &'a [McpClientTargetStatus],
    pub selected_profile: McpSetupProfileChoice,
    pub busy: bool,
    pub last_report: Option<&'a McpInstallReport>,
}

/// Host dispatch callbacks wired by the mounting view (`Agents` or `Onboarding`).
pub struct McpSetupCardCallbacks<S: GuiHost> {
    pub on_select_profile: fn(&mut S, &mut Tx, McpSetupProfileChoice),
    pub on_install_client: fn(&mut S, &mut Tx, McpClientKind, McpSetupProfileChoice),
    pub on_uninstall_client: fn(&mut S, &mut Tx, McpClientKind),
    pub on_preview_all: fn(&mut S, &mut Tx, McpSetupProfileChoice),
    pub on_install_all: fn(&mut S, &mut Tx, McpSetupProfileChoice),
}

fn status_badge(target: &McpClientTargetStatus, theme: &BroomieTheme, lang: Language) -> El {
    let k = &theme.kit;
    let (label, fg, bg, border) = if target.broomie_configured {
        (
            tr(lang, "mcp_setup.status_configured"),
            k.c.success.fg,
            k.c.success.bg,
            k.c.success.border,
        )
    } else if target.client_detected {
        (
            tr(lang, "mcp_setup.status_detected"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        )
    } else {
        (
            tr(lang, "mcp_setup.status_not_detected"),
            k.c.text_muted,
            k.c.layer_02,
            k.c.border_weak,
        )
    };

    row()
        .key(format!("mcp-setup-status-{}", target.target_id))
        .shrink_by(0.0)
        .px(7.0)
        .py(2.0)
        .radius(999.0)
        .fill(bg)
        .border(1.0, border)
        .child(text(label).font(k.ty.small_medium).color(fg))
}

fn outcome_text(outcome: McpInstallOutcome, lang: Language) -> &'static str {
    match outcome {
        McpInstallOutcome::WouldInstall => tr(lang, "mcp_setup.cli_outcome_would_install"),
        McpInstallOutcome::Installed => tr(lang, "mcp_setup.cli_outcome_installed"),
        McpInstallOutcome::Updated => tr(lang, "mcp_setup.cli_outcome_updated"),
        McpInstallOutcome::AlreadyUpToDate => tr(lang, "mcp_setup.cli_outcome_up_to_date"),
        McpInstallOutcome::WouldUninstall => tr(lang, "mcp_setup.cli_outcome_would_uninstall"),
        McpInstallOutcome::Uninstalled => tr(lang, "mcp_setup.cli_outcome_uninstalled"),
        McpInstallOutcome::NotConfigured => tr(lang, "mcp_setup.cli_outcome_not_configured"),
        McpInstallOutcome::SkippedNotDetected => tr(lang, "mcp_setup.cli_outcome_skipped"),
    }
}

/// Renders the self-contained 1-Click MCP Client Setup Card.
pub fn render_mcp_setup_card<S: GuiHost>(
    props: McpSetupCardProps<'_>,
    callbacks: McpSetupCardCallbacks<S>,
    theme: &BroomieTheme,
    lang: Language,
) -> El {
    let k = &theme.kit;
    let title = tr(lang, "mcp_setup.title");
    let subtitle = tr(lang, "mcp_setup.subtitle");

    let mut profile_pills = row()
        .key("mcp-setup-profile-pills")
        .role("group")
        .label(tr(lang, "mcp_setup.profile_label"))
        .w_full()
        .flex_wrap()
        .gap(6.0)
        .shrink()
        .min_w(0.0);

    for choice in McpSetupProfileChoice::ALL {
        let active = props.selected_profile == choice;
        let on_select = callbacks.on_select_profile;
        profile_pills = profile_pills.child(
            Button::new(choice.label(lang))
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .disabled(props.busy)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    on_select(s, tx, choice);
                })
                .build(k)
                .key(format!("mcp-setup-profile-{}", choice.as_str())),
        );
    }

    let mut rows_col = col().key("mcp-setup-targets").w_full().gap(6.0).min_w(0.0);

    for target in props.targets {
        let client_kind = target.client;
        let target_id = target.target_id.clone();
        let selected_profile = props.selected_profile;
        let on_install = callbacks.on_install_client;
        let on_uninstall = callbacks.on_uninstall_client;

        let mut meta_badges = row()
            .flex_wrap()
            .gap(6.0)
            .center_y()
            .shrink()
            .min_w(0.0)
            .child(
                text(target.display_name.clone())
                    .font(k.ty.body_medium)
                    .color(k.c.text_base)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            )
            .child(status_badge(target, theme, lang));

        if let Some(prof) = &target.configured_profile {
            let badge_txt = tr_fmt(lang, "mcp_setup.active_profile_badge", &[("profile", prof)]);
            meta_badges = meta_badges.child(
                row()
                    .key(format!("mcp-setup-prof-badge-{target_id}"))
                    .shrink_by(0.0)
                    .px(6.0)
                    .py(2.0)
                    .radius(999.0)
                    .fill(k.c.layer_02)
                    .border(1.0, k.c.border_weak)
                    .child(text(badge_txt).font(k.ty.small).color(k.c.text_muted)),
            );
        }

        let info_col = col()
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .gap(2.0)
            .child(meta_badges)
            .child(
                text(target.config_path.display().to_string())
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0),
            );

        let install_label = if target.broomie_configured {
            tr(lang, "mcp_setup.update_btn")
        } else {
            tr(lang, "mcp_setup.install_btn")
        };

        let mut actions = row()
            .flex_wrap()
            .gap(6.0)
            .center_y()
            .shrink()
            .min_w(0.0)
            .child(
                Button::new(install_label)
                    .variant(if target.broomie_configured {
                        ButtonVariant::Outline
                    } else {
                        ButtonVariant::Submit
                    })
                    .control_size(ControlSize::Mini)
                    .disabled(props.busy)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        on_install(s, tx, client_kind, selected_profile);
                    })
                    .build(k)
                    .key(format!("mcp-setup-install-{target_id}")),
            );

        if target.broomie_configured {
            actions = actions.child(
                Button::new(tr(lang, "mcp_setup.uninstall_btn"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .disabled(props.busy)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        on_uninstall(s, tx, client_kind);
                    })
                    .build(k)
                    .key(format!("mcp-setup-uninstall-{target_id}")),
            );
        }

        let item_row = row()
            .key(format!("mcp-setup-row-{target_id}"))
            .w_full()
            .flex_wrap()
            .justify_between()
            .center_y()
            .gap(10.0)
            .px(10.0)
            .py(8.0)
            .radius(8.0)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .min_w(0.0)
            .child(info_col)
            .child(actions);

        rows_col = rows_col.child(item_row);
    }

    let profile_for_preview = props.selected_profile;
    let profile_for_install = props.selected_profile;
    let on_preview = callbacks.on_preview_all;
    let on_install_all = callbacks.on_install_all;

    let footer_actions = row()
        .key("mcp-setup-footer-actions")
        .w_full()
        .flex_wrap()
        .justify_between()
        .center_y()
        .gap(8.0)
        .min_w(0.0)
        .child(
            text(tr(lang, "mcp_setup.cow_backup_note"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        )
        .child(
            row()
                .flex_wrap()
                .gap(6.0)
                .shrink()
                .min_w(0.0)
                .child(
                    Button::new(tr(lang, "mcp_setup.dry_run_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(props.busy)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            on_preview(s, tx, profile_for_preview);
                        })
                        .build(k)
                        .key("mcp-setup-preview-all"),
                )
                .child(
                    Button::new(tr(lang, "mcp_setup.install_all_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(props.busy)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            on_install_all(s, tx, profile_for_install);
                        })
                        .build(k)
                        .key("mcp-setup-install-all"),
                ),
        );

    let mut card = col()
        .key("mcp-setup-card")
        .role("region")
        .label(title)
        .w_full()
        .px(14.0)
        .py(14.0)
        .gap(10.0)
        .radius(10.0)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .min_w(0.0)
        .child(
            col()
                .w_full()
                .gap(3.0)
                .min_w(0.0)
                .child(
                    text(title)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(subtitle)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
        .child(
            col()
                .w_full()
                .gap(4.0)
                .min_w(0.0)
                .child(
                    text(tr(lang, "mcp_setup.profile_label"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(profile_pills),
        )
        .child(rows_col)
        .child(footer_actions);

    if let Some(report) = props.last_report {
        let mut summary_col = col()
            .key("mcp-setup-last-report")
            .w_full()
            .px(8.0)
            .py(8.0)
            .gap(4.0)
            .radius(6.0)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_weak)
            .min_w(0.0);
        for t in &report.targets {
            let line = tr_fmt(
                lang,
                "mcp_setup.cli_target_line",
                &[
                    ("outcome", outcome_text(t.outcome, lang)),
                    ("client", &t.display_name),
                    ("path", &t.config_path.display().to_string()),
                ],
            );
            summary_col = summary_col.child(
                text(line)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
        card = card.child(summary_col);
    }

    card
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use broomie_core::{
        McpClientKind, McpConfigFormat, McpInstallAction, McpInstallTargetReport, ThemeKind,
    };
    use rune::{Cx, Env, Runtime};

    use super::*;

    struct CardTestState {
        gui: crate::GuiState,
        targets: Vec<McpClientTargetStatus>,
        report: McpInstallReport,
        lang: Language,
    }

    impl GuiHost for CardTestState {
        fn gui(&self) -> &crate::GuiState {
            &self.gui
        }

        fn gui_mut(&mut self) -> &mut crate::GuiState {
            &mut self.gui
        }

        fn dispatch_action(&mut self, _tx: &mut Tx, _action: crate::GuiAction) {}
    }

    fn noop_profile(_: &mut CardTestState, _: &mut Tx, _: McpSetupProfileChoice) {}
    fn noop_install(_: &mut CardTestState, _: &mut Tx, _: McpClientKind, _: McpSetupProfileChoice) {
    }
    fn noop_uninstall(_: &mut CardTestState, _: &mut Tx, _: McpClientKind) {}
    fn noop_all(_: &mut CardTestState, _: &mut Tx, _: McpSetupProfileChoice) {}

    fn view_card(s: &CardTestState, _cx: &mut Cx<CardTestState>) -> El {
        let theme = BroomieTheme::resolve_with_font_scale(ThemeKind::Adaptive, true, 1.15);
        col()
            .w_full()
            .px(16.0)
            .py(16.0)
            .child(render_mcp_setup_card(
                McpSetupCardProps {
                    targets: &s.targets,
                    selected_profile: McpSetupProfileChoice::Dev,
                    busy: false,
                    last_report: Some(&s.report),
                },
                McpSetupCardCallbacks {
                    on_select_profile: noop_profile,
                    on_install_client: noop_install,
                    on_uninstall_client: noop_uninstall,
                    on_preview_all: noop_all,
                    on_install_all: noop_all,
                },
                &theme,
                s.lang,
            ))
    }

    fn sample_targets() -> Vec<McpClientTargetStatus> {
        vec![
            McpClientTargetStatus {
                client: McpClientKind::Claude,
                target_id: "claude-code".to_string(),
                display_name: "Claude Code".to_string(),
                config_path: PathBuf::from("/Users/developer/.claude.json"),
                format: McpConfigFormat::Json,
                client_detected: true,
                config_exists: true,
                broomie_configured: true,
                configured_profile: Some("dev".to_string()),
            },
            McpClientTargetStatus {
                client: McpClientKind::Cursor,
                target_id: "cursor".to_string(),
                display_name: "Cursor".to_string(),
                config_path: PathBuf::from("/Users/developer/.cursor/mcp.json"),
                format: McpConfigFormat::Json,
                client_detected: true,
                config_exists: true,
                broomie_configured: false,
                configured_profile: None,
            },
            McpClientTargetStatus {
                client: McpClientKind::Codex,
                target_id: "codex".to_string(),
                display_name: "OpenAI Codex".to_string(),
                config_path: PathBuf::from("/Users/developer/.codex/config.toml"),
                format: McpConfigFormat::Toml,
                client_detected: false,
                config_exists: false,
                broomie_configured: false,
                configured_profile: None,
            },
        ]
    }

    #[test]
    fn mcp_setup_card_renders_cleanly_at_narrow_width_and_scaled_fonts_across_languages() {
        let backend = broomie_core::MockCoreBackend::new();
        let targets = sample_targets();
        let report = McpInstallReport {
            dry_run: true,
            uninstall: false,
            profile: "dev".to_string(),
            command: "broomie".to_string(),
            args: vec!["mcp".into(), "--profile".into(), "dev".into()],
            backup_dir: PathBuf::from("/Users/developer/.local/share/broomie/backups/mcp"),
            targets: vec![McpInstallTargetReport {
                client: McpClientKind::Cursor,
                target_id: "cursor".to_string(),
                display_name: "Cursor".to_string(),
                config_path: PathBuf::from("/Users/developer/.cursor/mcp.json"),
                action: McpInstallAction::Install,
                outcome: McpInstallOutcome::WouldInstall,
                profile: "dev".to_string(),
                backup_path: None,
                used_cow_backup: false,
                preview_snippet: None,
            }],
        };

        for lang in [
            Language::En,
            Language::Vi,
            Language::Ja,
            Language::ZhCn,
            Language::De,
            Language::Fr,
            Language::Es,
        ] {
            let state = CardTestState {
                gui: crate::GuiState::from_backend(&backend),
                targets: targets.clone(),
                report: report.clone(),
                lang,
            };
            let mut rt = Runtime::new(state, view_card, (960.0, 620.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            let card_el = rt.find("mcp-setup-card").expect("mcp-setup-card present");
            assert!(card_el.0 <= 960.0, "card overflowed 960px in {lang:?}");
            for el in rt.elements() {
                assert!(
                    el.rect[2] <= 961.0,
                    "element {:?} overflowed narrow 960px container in {lang:?}: {:?}",
                    el.key,
                    el.rect
                );
            }
        }
    }
}
