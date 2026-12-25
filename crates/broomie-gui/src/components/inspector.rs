//! Reusable Broomie Design System 2.0 surfaces (`bento_card`, `bento_card_hero`,
//! `grouped_section`, `setting_row`, `callout_banner`, `hub_tabs_bar`, `hub_tabs_bar_with_badges`,
//! `MetricTile` / `metric_tile_v2`, `InteractiveRow`, `StickyActionDock`, `unified_empty_state`),
//! badges, wrap-safe key-value rows, and Deletion Mode selector bar.

use broomie_core::cleaners::RiskLevel;
use broomie_core::{DeletionMode, Language, PlainEnglishExplanation};
use broomie_i18n::{tr, tr_fmt};
use rune::{
    Anim, Color, El, Icon, Shadow, Spring, TextStyle, Tx, col, el, icon, row, spacer, text,
};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonMetrics, ButtonSkin, ButtonVariant, ControlSize, Divider,
    RollingText, State, glyphs,
};

use crate::state::{
    GuiAction, GuiState, SettingsTab, TaskSlot, format_bytes_localized, format_risk_level_localized,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Applies Broomie Design System 2.0 card elevation styling to `base`:
/// - Continuous Apple-style squircle corners (`El::continuous_corners`)
/// - Elevated `layer_01` surface fill
/// - Dark Mode: top-lit specular `border_gradient` (`border_rim_top` -> `border_rim_bottom`) +
///   subtle elevation shadows
/// - Light Mode: crisp `border_weak` hairline + soft 2-layer `card_shadow`
/// - HighContrast: opaque flat solid `border_base` with zero shadows or gradients (WCAG AAA)
pub fn apply_card_surface(base: El, theme: &BroomieTheme, radius: f32) -> El {
    let k = &theme.kit;
    let mut card = base.radius(radius).continuous_corners().fill(k.c.layer_01);
    if theme.is_high_contrast() {
        return card.border(1.0, k.c.border_base);
    }
    if theme.dark {
        card = card.border_gradient(1.0, theme.border_rim_top, theme.border_rim_bottom);
    } else {
        card = card.border(1.0, k.c.border_weak);
    }
    for shadow in &theme.card_shadow {
        card = card.box_shadow(*shadow);
    }
    card
}

/// Renders a Precision Developer Craft Bento card surface (`layer_01`, continuous corners,
/// top-rim `border_gradient` in Dark Mode, soft 2-layer `box_shadow` in Light Mode, WCAG AAA flat
/// border in HighContrast, generous padding, crisp title/subtitle header with optional icon and
/// trailing actions).
#[allow(clippy::too_many_arguments)]
pub fn bento_card(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    subtitle: Option<String>,
    accent: Option<Color>,
    title_icon: Option<&'static Icon>,
    actions: Vec<El>,
    body: El,
) -> El {
    let k = &theme.kit;
    let title = title.into();
    let icon_color = accent.unwrap_or(k.c.text_muted);

    let mut title_row = row().gap(8.0).center_y().shrink().min_w(0.0);
    if let Some(ic) = title_icon {
        title_row = title_row.child(
            el().size(18.0, 18.0)
                .center()
                .child(icon(ic, 14.0).color(icon_color))
                .a11y_hidden(),
        );
    }
    title_row = title_row.child(
        text(title.clone())
            .font(theme.ty_section)
            .color(k.c.text_base)
            .truncate(),
    );

    let mut header_left = col()
        .gap(2.0)
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .child(title_row);
    if let Some(desc) = subtitle {
        header_left = header_left.child(
            text(desc)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    let mut header = row()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .items_start()
        .flex_wrap()
        .child(header_left);

    if !actions.is_empty() {
        header = header.child(
            row()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .min_w(0.0)
                .children(actions),
        );
    }

    let card = col()
        .key(key.to_string())
        .role("group")
        .label(title)
        .w_full()
        .min_w(0.0)
        .padding(16.0)
        .gap(12.0)
        .child(header)
        .child(el().w_full().min_w(0.0).child(body));
    apply_card_surface(card, theme, k.radius.lg)
}

/// Renders a hero [`bento_card`] enhanced with a subtle top-left `radial_gradient` ambient glow
/// tinted by `accent` (or `theme.accent_glow`). Automatically disables the gradient on
/// [`broomie_core::ThemeKind::HighContrast`] to preserve WCAG AAA legibility.
#[allow(clippy::too_many_arguments)]
pub fn bento_card_hero(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    subtitle: Option<String>,
    accent: Option<Color>,
    title_icon: Option<&'static Icon>,
    actions: Vec<El>,
    body: El,
) -> El {
    let card = bento_card(
        theme, key, title, subtitle, accent, title_icon, actions, body,
    );
    if !theme.allows_glass() {
        return card;
    }
    let glow = accent
        .map(|c| c.alpha(if theme.dark { 0.12 } else { 0.07 }))
        .unwrap_or(theme.accent_glow);
    card.radial_gradient([0.08, 0.08], 280.0, [(0.0, glow), (1.0, glow.alpha(0.0))])
}

/// Backward-compatible alias delegating all legacy `section_card(...)` call sites to our clean
/// [`bento_card`] surface.
#[allow(clippy::too_many_arguments)]
pub fn section_card(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    subtitle: Option<String>,
    accent: Option<Color>,
    title_icon: Option<&'static Icon>,
    actions: Vec<El>,
    body: El,
) -> El {
    bento_card(
        theme, key, title, subtitle, accent, title_icon, actions, body,
    )
}

/// Apple System Settings-style grouped section: muted section heading *above* a clean continuous-
/// corner surface containing rows separated by crisp 1px hairline dividers.
pub fn grouped_section(
    theme: &BroomieTheme,
    key: &str,
    heading: impl Into<String>,
    rows: Vec<El>,
) -> El {
    let k = &theme.kit;
    let heading = heading.into();
    let mut group_box = apply_card_surface(col().w_full().min_w(0.0), theme, k.radius.lg);

    let total = rows.len();
    for (idx, item) in rows.into_iter().enumerate() {
        group_box = group_box.child(item);
        if idx + 1 < total {
            group_box = group_box.child(el().w_full().px(16.0).child(h_divider(theme)));
        }
    }

    col()
        .key(key.to_string())
        .role("group")
        .label(heading.clone())
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(
            text(heading)
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .px(4.0),
        )
        .child(group_box)
}

/// Single clean horizontal setting row inside a [`grouped_section`].
pub fn setting_row(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    description: Option<String>,
    control: El,
) -> El {
    let k = &theme.kit;
    let title = title.into();
    let mut left = col().gap(2.0).grow(1.0).shrink().min_w(0.0).child(
        text(title.clone())
            .font(k.ty.ui_medium)
            .color(k.c.text_base)
            .wrap(),
    );
    if let Some(desc) = description {
        left = left.child(
            text(desc)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    row()
        .key(key.to_string())
        .w_full()
        .min_w(0.0)
        .px(16.0)
        .py(12.0)
        .gap(12.0)
        .center_y()
        .flex_wrap()
        .child(left)
        .child(el().shrink().min_w(0.0).child(control))
}

/// Semantic callout banner reserved strictly for real alerts (Low Disk, Smart Care Deferred,
/// Duplicate MCP Storm, Irreversible Deletion Mode, Update Available).
#[allow(clippy::too_many_arguments)]
pub fn callout_banner(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    fg: Color,
    bg: Color,
    border: Color,
    actions: Vec<El>,
) -> El {
    let k = &theme.kit;
    let title = title.into();
    let detail = detail.into();
    let mut inner = row()
        .key(key.to_string())
        .role("status")
        .label(format!("{title}: {detail}"))
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(10.0)
        .gap(12.0)
        .center_y()
        .radius(k.radius.md)
        .fill(bg)
        .border(1.0, border)
        .child(el().w(3.0).h(28.0).radius(2.0).fill(fg).a11y_hidden())
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(2.0)
                .child(text(title).font(k.ty.ui_medium).color(fg).wrap())
                .child(text(detail).font(k.ty.small).color(k.c.text_base).wrap()),
        );
    if !actions.is_empty() {
        inner = inner.child(
            row()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .shrink()
                .min_w(0.0)
                .children(actions),
        );
    }
    inner
}

/// Renders a wrap-safe Plain-English Explainer banner/card with offline/AI source badge,
/// explicit "Ask AI" fallback button, and a helpful configuration hint when BYOK/Ollama is off.
#[allow(clippy::too_many_arguments)]
pub fn explainer_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    exp: &PlainEnglishExplanation,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let ai_enabled = state.config.explainer_ai_opt_in || state.config.llm.enabled;
    let source_badge = if exp.used_network {
        tr(lang, "explainer.ai_opt_in_badge")
    } else {
        tr(lang, "explainer.offline_badge")
    };

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .gap(6.0)
        .child(
            text(format!("{} — {}", tr(lang, "explainer.title"), exp.title))
                .font(k.ty.ui_medium)
                .color(k.c.info.fg)
                .wrap()
                .w_full()
                .min_w(0.0),
        )
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(neutral_badge(theme, &exp.category))
                .child(neutral_badge(theme, source_badge)),
        )
        .child(crate::components::explainer_badge::explainer_trust_badges(
            theme, lang, key, exp,
        ))
        .child(
            text(format!(
                "{}: {}",
                tr(lang, "explainer.purpose_label"),
                exp.summary
            ))
            .font(k.ty.small)
            .color(k.c.text_base)
            .wrap()
            .w_full()
            .min_w(0.0),
        )
        .child(
            text(format!(
                "{}: {}",
                tr(lang, "explainer.safety_tip_label"),
                exp.safety_notes
            ))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap()
            .w_full()
            .min_w(0.0),
        );

    if let Some(ai) = &exp.ai_note {
        content = content.child(
            text(ai)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
                .min_w(0.0),
        );
    }

    if !exp.used_network {
        let mut btn_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                Button::new(tr(lang, "explainer.ask_ai_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::AskAiForLastExplanation);
                    })
                    .build(k)
                    .key(format!("{key}-ask-ai-btn")),
            );
        if !ai_enabled {
            btn_row = btn_row.child(
                Button::new(tr(lang, "explainer.configure_ai_btn"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::OpenSettingsTab(SettingsTab::DaemonStartup),
                        );
                    })
                    .build(k)
                    .key(format!("{key}-configure-ai-btn")),
            );
        }
        content = content.child(btn_row);
        if !ai_enabled {
            content = content.child(
                text(tr(lang, "explainer.ai_not_configured_hint"))
                    .font(k.ty.small)
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full()
                    .min_w(0.0),
            );
        }
    }

    col()
        .key(key.to_string())
        .role("status")
        .label(format!("{}: {}", exp.title, exp.summary))
        .w_full()
        .min_w(0.0)
        .px(14.0)
        .py(10.0)
        .radius(k.radius.md)
        .fill(k.c.info.bg)
        .border(1.0, k.c.info.border)
        .child(content)
}

fn contrast_ratio(a: Color, b: Color) -> f32 {
    let (la, lb) = (a.luminance(), b.luminance());
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

fn best_contrast_ink(bg: Color, preferred: Color, fallback: Color) -> Color {
    if contrast_ratio(bg, preferred) >= contrast_ratio(bg, fallback) {
        preferred
    } else {
        fallback
    }
}

/// Tab entry for [`hub_tabs_bar_with_badges`], supporting optional numeric count badges.
#[derive(Clone, Debug)]
pub struct HubTabItem<'a> {
    pub label: &'a str,
    pub active: bool,
    pub action: GuiAction,
    pub badge: Option<String>,
    pub badge_color: Option<Color>,
}

impl<'a> HubTabItem<'a> {
    pub fn new(label: &'a str, active: bool, action: GuiAction) -> Self {
        Self {
            label,
            active,
            action,
            badge: None,
            badge_color: None,
        }
    }

    pub fn badge(mut self, badge: impl Into<String>) -> Self {
        self.badge = Some(badge.into());
        self
    }

    pub fn badge_color(mut self, color: Color) -> Self {
        self.badge_color = Some(color);
        self
    }
}

/// Renders a sleek, wrap-safe hub navigation tab strip at the top of multi-domain workspaces.
/// Uses compact continuous-corner pill tabs inside a recessed bar so tabs NEVER clip past narrow
/// viewports, with high-contrast accent fill, spring-sliding `.matched("{key}-indicator")` active
/// pill (`Spring::new(0.24, 0.0)`, honoring reduced motion), indicator dot, optional count badge,
/// and bold ink on the active tab.
pub fn hub_tabs_bar_with_badges<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    tabs: &[HubTabItem<'_>],
    trailing: Option<El>,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let m = k
        .metrics
        .button
        .unwrap_or_else(|| ButtonMetrics::kit(k))
        .small;
    let strip_fill = if theme.dark {
        k.c.layer_01
    } else {
        k.c.layer_02
    };
    let mut tab_strip = row()
        .key(format!("{key}-strip"))
        .role("tablist")
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .padding(3.0)
        .radius(k.radius.md)
        .continuous_corners()
        .fill(strip_fill)
        .border(1.0, k.c.border_weak)
        .flex_wrap();

    let active_fill = if theme.dark {
        k.c.bg_base.mix(k.c.bg_accent, 0.17)
    } else {
        k.c.layer_01.mix(k.c.bg_accent, 0.15)
    };
    let active_ring =
        k.c.layer_01
            .mix(k.c.bg_accent, if theme.dark { 0.80 } else { 0.74 });
    let active_ink = best_contrast_ink(active_fill, k.c.text_base, k.c.text_inverse);
    let active_font = TextStyle {
        weight: 600.0,
        ..k.ty.small_medium
    };
    let badge_font = TextStyle {
        size: 10.5,
        weight: 600.0,
        line_height: 14.0,
        features: "'tnum' 1",
        ..k.ty.small_medium
    };

    for (idx, tab) in tabs.iter().enumerate() {
        let act = tab.action.clone();
        let active = tab.active;
        let skin = if active {
            ButtonSkin {
                fill: active_fill,
                sheen: None,
                shadows: Vec::new(),
                ring: Some((1.0, active_ring)),
                hover: k.on(k.c.hover, active_fill),
                pressed: k.on(k.c.pressed, active_fill),
                ink: active_ink,
                icon: k.c.bg_accent,
                icon_hover: None,
                icon_pressed: None,
                disabled_opacity: 0.5,
            }
        } else {
            let mut ghost = ButtonSkin::for_variant(k, ButtonVariant::Ghost);
            ghost.fill = active_fill.alpha(0.0);
            ButtonSkin {
                ink: k.c.text_muted,
                icon: k.c.icon_muted,
                ..ghost
            }
        };

        let mut tab_el = row()
            .key(format!("{key}-tab-{idx}"))
            .role("tab")
            .label(tab.label)
            .checked(active)
            .focus_selected(active)
            .h(m.height)
            .px(m.padding_x)
            .gap(6.0)
            .center()
            .radius(m.radius)
            .continuous_corners();
        tab_el = skin.paint(k, tab_el, State::Rest, true);

        if active {
            // Spring-sliding matched active indicator (disabled cleanly under reduced motion).
            let mut indicator = el()
                .key(format!("{key}-indicator"))
                .absolute(0.0, 0.0)
                .w_full()
                .h_full()
                .radius(m.radius)
                .continuous_corners()
                .fill(
                    k.c.bg_accent
                        .alpha(if theme.is_high_contrast() { 0.0 } else { 0.06 }),
                )
                .border(1.0, active_ring)
                .a11y_hidden();
            if !reduced_motion {
                indicator = indicator
                    .matched(format!("{key}-indicator"))
                    .matched_in_place()
                    .matched_motion(Anim::from(Spring::new(0.24, 0.0)));
            }
            tab_el = tab_el.child(indicator).child(
                el().key(format!("{key}-tab-{idx}-dot"))
                    .size(5.0, 5.0)
                    .radius(2.5)
                    .fill(k.c.bg_accent)
                    .a11y_hidden(),
            );
        }

        tab_el = tab_el.child(
            text(tab.label)
                .key(format!("{key}-tab-{idx}-label"))
                .font(if active { active_font } else { k.ty.small })
                .color(skin.ink)
                .a11y_hidden(),
        );

        if let Some(badge_text) = &tab.badge {
            let badge_fg = tab.badge_color.unwrap_or(if active {
                k.c.bg_accent
            } else {
                k.c.text_muted
            });
            let badge_bg = if theme.is_high_contrast() {
                k.c.bg_deep
            } else {
                badge_fg.alpha(if theme.dark { 0.16 } else { 0.12 })
            };
            let badge_border = if theme.is_high_contrast() {
                badge_fg
            } else {
                badge_fg.alpha(0.32)
            };
            tab_el = tab_el.child(
                row()
                    .key(format!("{key}-tab-{idx}-badge"))
                    .h(16.0)
                    .px(5.0)
                    .center()
                    .radius(k.radius.sm)
                    .continuous_corners()
                    .fill(badge_bg)
                    .border(1.0, badge_border)
                    .a11y_hidden()
                    .child(text(badge_text.clone()).font(badge_font).color(badge_fg)),
            );
        }

        tab_el = tab_el.on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, act.clone());
        });
        tab_strip = tab_strip.child(tab_el);
    }

    let mut bar = row()
        .key(key.to_string())
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .child(tab_strip);

    if let Some(right) = trailing {
        bar = bar.child(spacer()).child(right);
    }
    bar
}

/// Renders a sleek, wrap-safe hub navigation tab strip (backward-compatible wrapper around
/// [`hub_tabs_bar_with_badges`]).
pub fn hub_tabs_bar<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    tabs: &[(&str, bool, GuiAction)],
    trailing: Option<El>,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let items: Vec<HubTabItem<'_>> = tabs
        .iter()
        .map(|(label, active, action)| HubTabItem::new(label, *active, action.clone()))
        .collect();
    hub_tabs_bar_with_badges(theme, key, &items, trailing, reduced_motion, dispatch)
}

/// Renders an inline wrap-safe `"Show Power tools (+N)"` toggle chip on views that have
/// Power-only sub-tabs hidden in Standard mode. Returns `None` when already in Power mode
/// or when `hidden_count == 0`.
pub fn show_power_tools_chip<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    hidden_count: usize,
    is_power: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if is_power || hidden_count == 0 {
        return None;
    }
    let k = &theme.kit;
    let label = tr_fmt(
        lang,
        "ui_mode.show_power_tools_chip",
        &[("count", &hidden_count.to_string())],
    );
    Some(
        Button::new(label)
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::SetUiMode(crate::state::GuiUiMode::Power));
            })
            .build(k)
            .key(key.to_string()),
    )
}

/// Renders a compact, wrap-safe contextual jump strip that links from a secondary view directly
/// to a capability's single canonical home without duplicating the full panel mount.
pub fn canonical_jump_chip_bar<S: 'static>(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    hint: impl Into<String>,
    cta_label: impl Into<String>,
    cta_key: &str,
    action: GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let title_str = title.into();
    let hint_str = hint.into();
    let cta_str = cta_label.into();
    row()
        .key(key.to_string())
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(8.0)
        .gap(10.0)
        .center_y()
        .flex_wrap()
        .radius(k.radius.md)
        .continuous_corners()
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(160.0)
                .gap(2.0)
                .child(
                    text(title_str)
                        .font(k.ty.small_medium)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                )
                .child(
                    text(hint_str)
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                        .min_w(0.0),
                ),
        )
        .child(
            Button::new(cta_str)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, action.clone());
                })
                .build(k)
                .key(cta_key.to_string()),
        )
}

/// Renders a compact secondary `Outline` pill showing known OS Trash size and opening the
/// Empty Trash confirmation dialog on Trash-capable clean views.
pub fn empty_trash_header_pill<S: 'static>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let (trash_count, trash_bytes) = state.os_trash_totals();
    let pending_bytes = state.post_clean_trash_pending_bytes;
    let display_bytes = if trash_count > 0 {
        trash_bytes
    } else {
        pending_bytes
    };
    let scanning = state.recovery_trash_scanning && !state.recovery.loaded_once;
    let emptying = state
        .running_tasks
        .iter()
        .any(|t| t.slot == TaskSlot::RecoveryEmptyTrash);
    let known_empty = state.recovery.loaded_once
        && !state.recovery_trash_reload_needed
        && trash_count == 0
        && pending_bytes == 0
        && state.recovery.trash_permission_notices.is_empty();
    let label = if scanning {
        tr(lang, "recovery.trash.empty_pill_scanning").to_string()
    } else {
        tr_fmt(
            lang,
            "recovery.trash.empty_pill_size",
            &[("size", &format_bytes_localized(lang, display_bytes))],
        )
    };
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .disabled(state.backend_read_only || emptying || (!scanning && known_empty))
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestEmptyTrash);
        })
        .build(k)
        .key("empty-trash-quick-pill")
}

/// Renders the shared post-clean "Moved to OS Trash -> [Empty Trash]" callout banner when
/// `state.post_clean_trash_pending_bytes > 0`.
pub fn render_trash_pending_callout<S: 'static>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if state.post_clean_trash_pending_bytes == 0 {
        return None;
    }
    let k = &theme.kit;
    let lang = state.active_lang();
    let pending_msg = tr_fmt(
        lang,
        "cleaner.trash_pending_notice",
        &[(
            "size",
            &format_bytes_localized(lang, state.post_clean_trash_pending_bytes),
        )],
    );
    let empty_cta = Button::new(tr(lang, "cleaner.trash_pending_empty_cta"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Mini)
        .disabled(state.backend_read_only)
        .on_press(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestEmptyTrash);
        })
        .build(k)
        .key("cleaner-trash-pending-empty-btn");
    Some(callout_banner(
        theme,
        "cleaner-trash-pending-banner",
        tr(lang, "delete_mode.trash"),
        pending_msg,
        k.c.warning.fg,
        k.c.warning.bg,
        k.c.warning.border,
        vec![empty_cta],
    ))
}

/// Visual size preset for unified [`MetricTile`] KPI cards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MetricTileSize {
    /// Standard Dashboard / summary KPI tile (`20px` tabular numerals, `14px` padding).
    #[default]
    Regular,
    /// Compact sub-card KPI tile (`16px` tabular numerals, `10px` padding).
    Compact,
}

/// Unified Design System 2.0 KPI tile builder replacing fragmented `metric_tile`,
/// `compact_kpi_tile`, and `dev_kpi_tile` helpers across views.
#[derive(Clone, Debug)]
pub struct MetricTile {
    key: String,
    title: String,
    value: String,
    detail: Option<String>,
    accent: Option<Color>,
    size: MetricTileSize,
    rolling: bool,
    reduced_motion: bool,
    delta: Option<(String, Color)>,
    progress: Option<(f32, Color)>,
    icon: Option<&'static Icon>,
}

impl MetricTile {
    pub fn new(key: impl Into<String>, title: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            title: title.into(),
            value: value.into(),
            detail: None,
            accent: None,
            size: MetricTileSize::Regular,
            rolling: false,
            reduced_motion: false,
            delta: None,
            progress: None,
            icon: None,
        }
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn accent(mut self, color: Color) -> Self {
        self.accent = Some(color);
        self
    }

    pub fn size(mut self, size: MetricTileSize) -> Self {
        self.size = size;
        self
    }

    pub fn rolling(mut self, enabled: bool) -> Self {
        self.rolling = enabled;
        self
    }

    pub fn reduced_motion(mut self, reduced: bool) -> Self {
        self.reduced_motion = reduced;
        self
    }

    /// Adds a semantic delta badge pill (e.g. `"+1.2 GB"`, `"-14%"`).
    pub fn delta(mut self, label: impl Into<String>, color: Color) -> Self {
        self.delta = Some((label.into(), color));
        self
    }

    /// Adds a sleek 4px continuous-corner mini progress bar along the tile's footer.
    pub fn progress(mut self, fraction: f32, color: Color) -> Self {
        let clamped = if fraction.is_finite() {
            fraction.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.progress = Some((clamped, color));
        self
    }

    pub fn icon(mut self, glyph: &'static Icon) -> Self {
        self.icon = Some(glyph);
        self
    }

    fn build_inner(self, theme: &BroomieTheme, clickable: bool) -> (El, Color) {
        let k = &theme.kit;
        let accent_color = self.accent.unwrap_or(k.c.text_base);
        let (pad, gap, min_w, value_font) = match self.size {
            MetricTileSize::Regular => (14.0, 6.0, 165.0, theme.ty_kpi),
            MetricTileSize::Compact => (
                10.0,
                4.0,
                128.0,
                TextStyle {
                    size: 16.0,
                    weight: 600.0,
                    line_height: 20.0,
                    tracking: -0.2,
                    features: "'tnum' 1",
                    ..theme.ty_kpi
                },
            ),
        };

        let a11y_label = match &self.detail {
            Some(d) if !d.is_empty() => format!("{}: {} ({d})", self.title, self.value),
            _ => format!("{}: {}", self.title, self.value),
        };

        let mut header_row = row().w_full().min_w(0.0).gap(6.0).center_y();
        if let Some(ic) = self.icon {
            header_row = header_row.child(
                icon(ic, 13.0)
                    .color(self.accent.unwrap_or(k.c.text_muted))
                    .a11y_hidden(),
            );
        }
        header_row = header_row.child(
            text(self.title.clone())
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .truncate()
                .grow(1.0),
        );
        if clickable {
            header_row = header_row.child(
                icon(&glyphs::ARROW_RIGHT, 12.0)
                    .color(k.c.text_faint)
                    .a11y_hidden(),
            );
        }

        let value_el = if self.rolling {
            RollingText::new(format!("{}-rolling", self.key), self.value.clone())
                .font(value_font)
                .color(accent_color)
                .duration(0.42)
                .reduced_motion(self.reduced_motion)
                .build(k)
        } else {
            let v = self.value.clone();
            text(v.clone())
                .font(value_font)
                .color(accent_color)
                .truncate()
                .shrink()
                .min_w(0.0)
                .help_when_truncated(v)
        };

        let mut value_row = row()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .center_y()
            .child(value_el);

        if let Some((delta_label, delta_color)) = self.delta {
            let delta_bg = if theme.is_high_contrast() {
                k.c.bg_deep
            } else {
                delta_color.alpha(if theme.dark { 0.16 } else { 0.12 })
            };
            let delta_border = if theme.is_high_contrast() {
                delta_color
            } else {
                delta_color.alpha(0.36)
            };
            let delta_font = TextStyle {
                size: 10.5,
                weight: 600.0,
                line_height: 14.0,
                features: "'tnum' 1",
                ..k.ty.small_medium
            };
            value_row = value_row.child(
                row()
                    .key(format!("{}-delta", self.key))
                    .h(18.0)
                    .px(6.0)
                    .center()
                    .radius(k.radius.sm)
                    .continuous_corners()
                    .fill(delta_bg)
                    .border(1.0, delta_border)
                    .child(text(delta_label).font(delta_font).color(delta_color)),
            );
        }

        let mut tile = col()
            .key(self.key.clone())
            .role(if clickable { "button" } else { "group" })
            .label(a11y_label)
            .grow(1.0)
            .min_w(min_w)
            .padding(pad)
            .gap(gap)
            .child(header_row)
            .child(value_row);

        if let Some(detail) = self.detail
            && !detail.is_empty()
        {
            tile = tile.child(text(detail).font(k.ty.small).color(k.c.text_faint).wrap());
        }

        if let Some((frac, bar_color)) = self.progress {
            let clamped = frac.clamp(0.0, 1.0);
            let track_fill = if theme.is_high_contrast() {
                k.c.bg_deep
            } else {
                k.c.layer_03
            };
            let mut bar = row()
                .key(format!("{}-progress", self.key))
                .w_full()
                .min_w(0.0)
                .h(4.0)
                .radius(2.0)
                .continuous_corners()
                .fill(track_fill)
                .a11y_hidden();
            if theme.is_high_contrast() {
                bar = bar.border(1.0, k.c.border_weak);
            }
            if clamped > 0.001 {
                bar = bar.child(
                    el().grow(clamped)
                        .min_w(0.0)
                        .h_full()
                        .radius(2.0)
                        .continuous_corners()
                        .fill(bar_color),
                );
            }
            if clamped < 0.999 {
                bar = bar.child(el().grow(1.0 - clamped).min_w(0.0).h_full());
            }
            tile = tile.child(bar);
        }

        let hover_accent = self.accent.unwrap_or(k.c.bg_accent);
        let styled = apply_card_surface(tile, theme, k.radius.lg);
        (styled, hover_accent)
    }

    /// Builds a static (non-interactive) KPI tile.
    pub fn build(self, theme: &BroomieTheme) -> El {
        let (tile, _) = self.build_inner(theme, false);
        tile
    }

    /// Builds a clickable navigation KPI tile with `.hover_border(...)`, tactile
    /// `.press_scale(0.985)` (disabled under reduced motion), and `GuiAction` dispatch.
    pub fn build_clickable<S: 'static>(
        self,
        theme: &BroomieTheme,
        action: GuiAction,
        dispatch: fn(&mut S, &mut Tx, GuiAction),
    ) -> El {
        let reduced = self.reduced_motion;
        let (mut tile, hover_accent) = self.build_inner(theme, true);
        tile = tile
            .focusable(true)
            .hover_border(if theme.is_high_contrast() {
                theme.kit.c.border_strong
            } else {
                hover_accent.alpha(0.55)
            })
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, action.clone());
            });
        if !reduced {
            tile = tile.press_scale(0.985);
        }
        tile
    }
}

/// Convenience constructor for the unified [`MetricTile`] builder.
pub fn metric_tile_v2(
    key: impl Into<String>,
    title: impl Into<String>,
    value: impl Into<String>,
) -> MetricTile {
    MetricTile::new(key, title, value)
}

/// Renders a refined KPI metric tile with clear typographic hierarchy (backward-compatible helper
/// delegating to [`MetricTile`]).
pub fn metric_tile(
    theme: &BroomieTheme,
    key: &str,
    title: &str,
    value: impl Into<String>,
    detail: impl Into<String>,
    accent: Option<Color>,
) -> El {
    let mut tile = MetricTile::new(key, title, value).detail(detail);
    if let Some(c) = accent {
        tile = tile.accent(c);
    }
    tile.build(theme)
}

/// Standardized interactive list row supporting `.hover_group()`, `.hover_fill`, left `2.5px`
/// accent selection indicator bar, and `.group_opacity(0.0, 1.0)` hover-revealed action slot.
pub struct InteractiveRow {
    key: String,
    label: String,
    selected: bool,
    accent: Option<Color>,
    px: f32,
    py: f32,
    radius: Option<f32>,
    leading: Option<El>,
    body: El,
    trailing: Option<El>,
    hover_actions: Vec<El>,
}

impl InteractiveRow {
    pub fn new(key: impl Into<String>, label: impl Into<String>, body: El) -> Self {
        Self {
            key: key.into(),
            label: label.into(),
            selected: false,
            accent: None,
            px: 10.0,
            py: 8.0,
            radius: None,
            leading: None,
            body,
            trailing: None,
            hover_actions: Vec::new(),
        }
    }

    pub fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    pub fn accent(mut self, color: Color) -> Self {
        self.accent = Some(color);
        self
    }

    pub fn padding(mut self, px: f32, py: f32) -> Self {
        self.px = px;
        self.py = py;
        self
    }

    pub fn radius(mut self, radius: f32) -> Self {
        self.radius = Some(radius);
        self
    }

    pub fn leading(mut self, leading: El) -> Self {
        self.leading = Some(leading);
        self
    }

    pub fn trailing(mut self, trailing: El) -> Self {
        self.trailing = Some(trailing);
        self
    }

    pub fn hover_action(mut self, action: El) -> Self {
        self.hover_actions.push(action);
        self
    }

    pub fn hover_actions(mut self, actions: Vec<El>) -> Self {
        self.hover_actions.extend(actions);
        self
    }

    fn build_core(self, theme: &BroomieTheme, clickable: bool) -> El {
        let k = &theme.kit;
        let radius = self.radius.unwrap_or(k.radius.md);
        let accent = self.accent.unwrap_or(k.c.bg_accent);
        let base_fill = if self.selected {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        };

        let mut outer = row()
            .key(self.key.clone())
            .role(if clickable { "button" } else { "listitem" })
            .label(self.label)
            .focus_selected(self.selected)
            .w_full()
            .min_w(0.0)
            .px(self.px)
            .py(self.py)
            .gap(10.0)
            .center_y()
            .radius(radius)
            .continuous_corners()
            .fill(base_fill)
            .hover_fill(k.c.layer_02)
            .hover_group();

        if self.selected {
            if theme.is_high_contrast() {
                outer = outer.border(1.0, accent);
            }
            outer = outer.child(
                el().key(format!("{}-accent-bar", self.key))
                    .w(2.5)
                    .h(20.0)
                    .radius(1.5)
                    .fill(accent)
                    .a11y_hidden(),
            );
        }

        if let Some(lead) = self.leading {
            outer = outer.child(lead);
        }

        outer = outer.child(el().grow(1.0).shrink().min_w(0.0).child(self.body));

        if !self.hover_actions.is_empty() {
            outer = outer.child(
                row()
                    .key(format!("{}-hover-actions", self.key))
                    .gap(4.0)
                    .center_y()
                    .group_opacity(0.0, 1.0)
                    .children(self.hover_actions),
            );
        }

        if let Some(trail) = self.trailing {
            outer = outer.child(trail);
        }

        outer
    }

    pub fn build(self, theme: &BroomieTheme) -> El {
        self.build_core(theme, false)
    }

    pub fn build_clickable<S: 'static>(
        self,
        theme: &BroomieTheme,
        action: GuiAction,
        dispatch: fn(&mut S, &mut Tx, GuiAction),
    ) -> El {
        self.build_core(theme, true)
            .focusable(true)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, action.clone());
            })
    }
}

/// Floating glass sticky action bar pinned to the bottom of a scrolling workspace
/// (`El::sticky_bottom(12.0)`, GPU `backdrop_blur(18.0)`, `surface_glass`, top-rim
/// `border_gradient`, and `stuck_shadow`). Supports a high-visibility `danger` accent mode for
/// irreversible deletion modes (`Permanent` / `Shred`), and automatically falls back to an opaque
/// WCAG AAA bar on [`broomie_core::ThemeKind::HighContrast`].
pub struct StickyActionDock {
    key: String,
    danger: bool,
    inset_bottom: f32,
    leading: Vec<El>,
    center: Vec<El>,
    trailing: Vec<El>,
}

impl StickyActionDock {
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            danger: false,
            inset_bottom: 12.0,
            leading: Vec::new(),
            center: Vec::new(),
            trailing: Vec::new(),
        }
    }

    /// Enables irreversible-action danger border/surface emphasis (e.g. `Permanent` / `Shred`).
    pub fn danger(mut self, danger: bool) -> Self {
        self.danger = danger;
        self
    }

    /// Sets the bottom sticky viewport inset in points (default `12.0`).
    pub fn inset_bottom(mut self, inset: f32) -> Self {
        self.inset_bottom = inset.max(0.0);
        self
    }

    pub fn leading(mut self, item: El) -> Self {
        self.leading.push(item);
        self
    }

    pub fn leading_items(mut self, items: Vec<El>) -> Self {
        self.leading.extend(items);
        self
    }

    pub fn center(mut self, item: El) -> Self {
        self.center.push(item);
        self
    }

    pub fn center_items(mut self, items: Vec<El>) -> Self {
        self.center.extend(items);
        self
    }

    pub fn trailing(mut self, item: El) -> Self {
        self.trailing.push(item);
        self
    }

    pub fn trailing_items(mut self, items: Vec<El>) -> Self {
        self.trailing.extend(items);
        self
    }

    pub fn build(self, theme: &BroomieTheme) -> El {
        let k = &theme.kit;
        let mut dock = row()
            .key(self.key)
            .role("region")
            .w_full()
            .min_w(0.0)
            .px(14.0)
            .py(10.0)
            .gap(10.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.lg)
            .continuous_corners()
            .sticky_bottom(self.inset_bottom);

        if theme.is_high_contrast() {
            let fill = if self.danger {
                k.c.danger.bg
            } else {
                k.c.layer_01
            };
            let border = if self.danger {
                k.c.danger.fg
            } else {
                k.c.border_strong
            };
            dock = dock.fill(fill).border(1.5, border);
        } else {
            let fill = if self.danger {
                k.c.layer_01.mix(k.c.danger.bg, 0.28).alpha(0.97)
            } else {
                k.c.layer_01.alpha(0.97)
            };
            let (rim_top, rim_bottom) = if self.danger {
                (k.c.danger.border, k.c.danger.border.alpha(0.65))
            } else {
                (
                    if theme.dark {
                        theme.border_rim_top
                    } else {
                        k.c.border_base
                    },
                    theme.border_rim_bottom,
                )
            };
            let lift_shadow = Shadow {
                x: 0.0,
                y: -4.0,
                blur: 18.0,
                spread: 0.0,
                color: Color::BLACK.alpha(if theme.dark { 0.34 } else { 0.10 }),
                inset: false,
            };
            let contact_shadow = Shadow {
                x: 0.0,
                y: 2.0,
                blur: 8.0,
                spread: 0.0,
                color: Color::BLACK.alpha(if theme.dark { 0.28 } else { 0.08 }),
                inset: false,
            };
            dock = dock
                .backdrop_blur(18.0)
                .fill(fill)
                .border_gradient(1.0, rim_top, rim_bottom)
                .stuck_shadow(lift_shadow)
                .stuck_shadow(contact_shadow);
        }

        if !self.leading.is_empty() {
            dock = dock.child(
                row()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .shrink()
                    .min_w(0.0)
                    .children(self.leading),
            );
        }
        if !self.center.is_empty() {
            dock = dock.child(
                row()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .shrink()
                    .min_w(0.0)
                    .children(self.center),
            );
        }
        if !self.trailing.is_empty() {
            dock = dock.child(spacer()).child(
                row()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .shrink()
                    .min_w(0.0)
                    .children(self.trailing),
            );
        }

        dock
    }
}

/// Renders a colored status badge pill.
pub fn status_pill(
    theme: &BroomieTheme,
    label: impl Into<String>,
    fg: Color,
    bg: Color,
    border: Color,
) -> El {
    let k = &theme.kit;
    let label = label.into();
    row()
        .role("status")
        .label(label.clone())
        .h(20.0)
        .px(8.0)
        .shrink()
        .min_w(0.0)
        .center()
        .radius(k.radius.sm)
        .fill(bg)
        .border(1.0, border)
        .child(
            text(label)
                .font(k.ty.small_medium)
                .color(fg)
                .truncate()
                .min_w(0.0)
                .a11y_hidden(),
        )
}

/// Renders a localized risk level pill (`Safe` / `Moderate` / `Caution`).
pub fn risk_badge(theme: &BroomieTheme, lang: Language, risk: RiskLevel) -> El {
    let k = &theme.kit;
    let role = match risk {
        RiskLevel::Safe => k.c.success,
        RiskLevel::Moderate => k.c.warning,
        RiskLevel::Caution => k.c.danger,
    };
    status_pill(
        theme,
        format_risk_level_localized(lang, risk),
        role.fg,
        role.bg,
        role.border,
    )
}

/// Renders an active-process count warning pill (`Active (N PID)` / `Đang chạy (N PID)`).
pub fn active_pids_badge(theme: &BroomieTheme, lang: Language, count: usize, key: String) -> El {
    let k = &theme.kit;
    let count_str = count.to_string();
    let base = tr(lang, "cleaner.badge.active_pids");
    let label = broomie_i18n::tr_fmt(
        lang,
        "gui.inspector.pid",
        &[("0", base), ("count", &count_str)],
    );
    status_pill(
        theme,
        label,
        k.c.warning.fg,
        k.c.warning.bg,
        k.c.warning.border,
    )
    .key(key)
}

/// Renders a standard `rune_kit::Badge`.
pub fn neutral_badge(theme: &BroomieTheme, label: impl Into<String>) -> El {
    Badge::new(label)
        .variant(BadgeVariant::Neutral)
        .standard()
        .build(&theme.kit)
}

/// Renders a wrap-safe key-value detail row inside cards and inspector panes.
pub fn kv_row(theme: &BroomieTheme, label: &str, value: impl Into<String>, mono: bool) -> El {
    let k = &theme.kit;
    let val = value.into();
    let font = if mono { k.ty.mono } else { k.ty.body };
    let value_text = if mono {
        text(val.clone())
            .font(font)
            .color(k.c.text_base)
            .wrap_anywhere()
            .w_full()
    } else {
        text(val.clone())
            .font(font)
            .color(k.c.text_base)
            .wrap()
            .w_full()
    };
    row()
        .role("group")
        .label(format!("{label}: {val}"))
        .w_full()
        .min_w(0.0)
        .gap(12.0)
        .items_start()
        .child(
            el().w(118.0).shrink().min_w(0.0).child(
                text(label)
                    .font(k.ty.small_medium)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full()
                    .help_when_truncated(label.to_string()),
            ),
        )
        .child(el().grow(1.0).shrink().min_w(0.0).child(value_text))
}

/// Renders a stacked key-value detail pair for narrow inspector panes (`<= 340px`).
pub fn kv_stacked(theme: &BroomieTheme, label: &str, value: impl Into<String>, mono: bool) -> El {
    let k = &theme.kit;
    let val = value.into();
    let font = if mono { k.ty.mono } else { k.ty.body };
    let value_text = if mono {
        text(val.clone())
            .font(font)
            .color(k.c.text_base)
            .wrap_anywhere()
            .w_full()
    } else {
        text(val.clone())
            .font(font)
            .color(k.c.text_base)
            .wrap()
            .w_full()
    };
    col()
        .role("group")
        .label(format!("{label}: {val}"))
        .w_full()
        .min_w(0.0)
        .gap(2.0)
        .child(
            text(label)
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .truncate()
                .w_full()
                .help_when_truncated(label.to_string()),
        )
        .child(value_text)
}

/// Renders a non-overlapping labeled progress bar: single-line truncated title on the left and
/// tabular-mono readout on the right above a bare `rune_kit::Progress` bar.
pub fn labeled_progress_bar(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    right_readout: impl Into<String>,
    frac: Option<f32>,
    fill_color: Option<Color>,
) -> El {
    labeled_progress_bar_styled(
        theme,
        key,
        title,
        right_readout,
        frac,
        fill_color,
        None,
        None,
        6.0,
    )
}

/// Styled variant of [`labeled_progress_bar`] allowing explicit track colors and bar height while
/// assigning `key` directly to the inner `"progressbar"` element.
#[allow(clippy::too_many_arguments)]
pub fn labeled_progress_bar_styled(
    theme: &BroomieTheme,
    key: &str,
    title: impl Into<String>,
    right_readout: impl Into<String>,
    frac: Option<f32>,
    fill_color: Option<Color>,
    track_color: Option<Color>,
    track_border: Option<Color>,
    height: f32,
) -> El {
    let k = &theme.kit;
    let title_str = title.into();
    let readout_str = right_readout.into();
    let clamped = frac.map(|v| {
        if v.is_finite() {
            v.clamp(0.0, 1.0)
        } else {
            0.0
        }
    });

    let mut bar_kit = k.clone();
    if let Some(fill) = fill_color {
        bar_kit.c.border_active = fill;
    }
    if let Some(track) = track_color {
        bar_kit.c.surface_base = track;
    }
    if let Some(border) = track_border {
        bar_kit.c.border_weak = border;
    }
    bar_kit.metrics.progress = Some(rune_kit::ProgressMetrics {
        height,
        border_width: 1.0,
        track_radius: 999.0,
        fill_radius: 999.0,
    });

    let mut header = row().w_full().min_w(0.0).gap(8.0).center_y().child(
        text(title_str.clone())
            .font(k.ty.small_medium)
            .color(k.c.text_base)
            .truncate()
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .help_when_truncated(title_str),
    );
    if !readout_str.is_empty() {
        header = header.child(
            text(readout_str)
                .font(theme.ty_mono_num)
                .color(k.c.text_muted),
        );
    }

    col()
        .key(format!("{key}-container"))
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .child(header)
        .child(
            rune_kit::Progress::new(clamped)
                .build(&bar_kit)
                .key(key.to_string()),
        )
}

/// Renders a copyable command snippet box with a localized Copy button label.
pub fn copyable_command_box_localized<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    command: &str,
    toast_msg: &str,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let cmd_owned = command.to_string();
    let toast_owned = toast_msg.to_string();
    let copy_label = tr(lang, "key.copy");
    row()
        .key(key.to_string())
        .w_full()
        .min_w(0.0)
        .padding(8.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.sm)
        .fill(k.c.layer_02)
        .border(1.0, k.c.border_weak)
        .child(
            el().grow(1.0).shrink().min_w(0.0).child(
                text(command)
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .wrap_anywhere()
                    .w_full(),
            ),
        )
        .child(
            Button::new(copy_label)
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .icon(&glyphs::COPY)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::CopyText {
                            text: cmd_owned.clone(),
                            toast_message: toast_owned.clone(),
                        },
                    );
                })
                .build(k),
        )
}

/// Renders a calm empty-state placeholder panel.
pub fn empty_state(theme: &BroomieTheme, key: &str, title: &str, hint: &str) -> El {
    let k = &theme.kit;
    let panel = col()
        .key(key.to_string())
        .w_full()
        .min_w(0.0)
        .padding(24.0)
        .gap(6.0)
        .center()
        .child(text(title).font(k.ty.ui_medium).color(k.c.text_base))
        .child(text(hint).font(k.ty.small).color(k.c.text_muted).wrap());
    apply_card_surface(panel, theme, k.radius.lg)
}

/// Renders a unified Design System 2.0 empty state with a `44x44` continuous-corner tinted icon
/// badge, clear heading, 1–2 line hint, and optional primary CTA button.
#[allow(clippy::too_many_arguments)]
pub fn unified_empty_state(
    theme: &BroomieTheme,
    key: &str,
    icon_glyph: &'static Icon,
    accent: Option<Color>,
    title: impl Into<String>,
    description: impl Into<String>,
    cta: Option<El>,
) -> El {
    let k = &theme.kit;
    let title = title.into();
    let description = description.into();
    let tint = accent.unwrap_or(k.c.bg_accent);

    let icon_bg = if theme.is_high_contrast() {
        k.c.bg_deep
    } else {
        tint.alpha(if theme.dark { 0.14 } else { 0.10 })
    };
    let icon_border = if theme.is_high_contrast() {
        tint
    } else {
        tint.alpha(0.30)
    };
    let mut icon_badge = el()
        .key(format!("{key}-icon"))
        .size(44.0, 44.0)
        .center()
        .radius(12.0)
        .continuous_corners()
        .fill(icon_bg)
        .border(1.0, icon_border)
        .a11y_hidden()
        .child(icon(icon_glyph, 20.0).color(tint));
    if theme.allows_glass() {
        icon_badge = icon_badge.radial_gradient(
            [0.5, 0.35],
            28.0,
            [(0.0, tint.alpha(0.18)), (1.0, tint.alpha(0.0))],
        );
    }

    let mut panel = col()
        .key(key.to_string())
        .role("status")
        .label(format!("{title}: {description}"))
        .w_full()
        .min_w(0.0)
        .padding(28.0)
        .gap(10.0)
        .center()
        .child(icon_badge)
        .child(
            el().w_full().max_w(440.0).min_w(0.0).center().child(
                text(title)
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            ),
        )
        .child(
            el().w_full().max_w(440.0).min_w(0.0).child(
                text(description)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            ),
        );

    if let Some(cta_el) = cta {
        panel = panel.child(el().pt(4.0).child(cta_el));
    }
    apply_card_surface(panel, theme, k.radius.lg)
}

/// Renders the shared Deletion Mode selector bar (`Dry-Run`, `Trash`, `Permanent`, plus `Shred`
/// when `show_shred` is enabled) for general cleanup tabs.
pub fn deletion_mode_bar_for_mode<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    current: DeletionMode,
    show_shred: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    render_deletion_mode_bar(theme, lang, current, true, true, show_shred, dispatch)
}

/// Renders the shared 4-way Deletion Mode selector bar (`Dry-Run`, `Trash`, `Permanent`, `Shred`)
/// for general cleanup tabs, highlighting destructive modes and showing the safety auto-reset note.
pub fn deletion_mode_bar<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    current: DeletionMode,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    render_deletion_mode_bar(theme, lang, current, true, true, true, dispatch)
}

/// Renders the Developer Cleanup Deletion Mode selector bar with optional `Shred` disclosure.
pub fn dev_deletion_mode_bar_for_mode<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    current: DeletionMode,
    show_shred: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    render_deletion_mode_bar(theme, lang, current, false, false, show_shred, dispatch)
}

/// Renders the Developer Cleanup Deletion Mode selector bar where `Permanent` is the calm
/// non-resetting default for regenerable dev caches (`Shred` remains danger-highlighted).
pub fn dev_deletion_mode_bar<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    current: DeletionMode,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    render_deletion_mode_bar(theme, lang, current, false, false, true, dispatch)
}

/// Compact shrink-wrapped deletion-mode pill strip suitable for embedding inside [`StickyActionDock`].
pub fn deletion_mode_pills_compact<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    current: DeletionMode,
    show_shred: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    deletion_mode_pills_compact_keyed(
        theme,
        lang,
        "deletion-mode-bar",
        current,
        true,
        show_shred,
        dispatch,
    )
}

/// Compact shrink-wrapped deletion-mode pill strip suitable for embedding inside [`StickyActionDock`],
/// with an explicit element key and configurable `auto_reset_to_trash` styling for `Permanent`.
pub fn deletion_mode_pills_compact_keyed<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    current: DeletionMode,
    auto_reset_to_trash: bool,
    show_shred: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    deletion_mode_pills_compact_inner(
        theme,
        lang,
        key,
        current,
        auto_reset_to_trash,
        true,
        show_shred,
        dispatch,
    )
}

/// Compact deletion-mode pill strip for regenerable developer/AI caches (`Dry-Run | Permanent`,
/// plus Power `Shred`), omitting `Trash`.
pub fn dev_deletion_mode_pills_compact_keyed<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    current: DeletionMode,
    show_shred: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    deletion_mode_pills_compact_inner(
        theme, lang, key, current, false, false, show_shred, dispatch,
    )
}

/// Compact mode selector for Docker & Containers (`Dry-Run | Execute CLI Prune`), strictly hiding
/// `Trash` and `Shred` because daemon prunes bypass OS Trash.
pub fn docker_deletion_mode_pills_compact_keyed<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    current: DeletionMode,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let effective = if current == DeletionMode::DryRun {
        DeletionMode::DryRun
    } else {
        DeletionMode::Permanent
    };
    let modes = [
        (
            DeletionMode::DryRun,
            tr(lang, "delete_mode.dry_run"),
            "docker-mode-dry-run",
        ),
        (
            DeletionMode::Permanent,
            tr(lang, "docker.mode_cli_prune"),
            "docker-mode-cli-prune",
        ),
    ];

    let mut pills = row()
        .key(key.to_string())
        .shrink()
        .min_w(0.0)
        .gap(3.0)
        .padding(2.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .flex_wrap();

    for (mode, label, pill_key) in modes {
        let active = mode == effective;
        let variant = if active {
            ButtonVariant::Submit
        } else {
            ButtonVariant::Ghost
        };
        pills = pills.child(
            Button::new(label)
                .variant(variant)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDeletionMode(mode));
                })
                .build(k)
                .key(pill_key),
        );
    }
    pills
}

#[allow(clippy::too_many_arguments)]
fn deletion_mode_pills_compact_inner<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    key: &str,
    current: DeletionMode,
    auto_reset_to_trash: bool,
    allow_trash: bool,
    show_shred: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let effective_current = if !allow_trash && current == DeletionMode::Trash {
        DeletionMode::Permanent
    } else {
        current
    };
    let mut modes = Vec::with_capacity(4);
    modes.push((DeletionMode::DryRun, tr(lang, "delete_mode.dry_run")));
    if allow_trash {
        modes.push((DeletionMode::Trash, tr(lang, "delete_mode.trash")));
    }
    modes.push((DeletionMode::Permanent, tr(lang, "delete_mode.permanent")));
    if show_shred {
        modes.push((DeletionMode::Shred, tr(lang, "delete_mode.shred")));
    }

    let mut pills = row()
        .key(key.to_string())
        .shrink()
        .min_w(0.0)
        .gap(3.0)
        .padding(2.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .flex_wrap();

    for (mode, label) in modes {
        let active = mode == effective_current;
        let variant = if active {
            if mode == DeletionMode::Shred
                || (auto_reset_to_trash && mode == DeletionMode::Permanent)
            {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Submit
            }
        } else {
            ButtonVariant::Ghost
        };
        pills = pills.child(
            Button::new(label)
                .variant(variant)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDeletionMode(mode));
                })
                .build(k),
        );
    }
    pills
}

fn render_deletion_mode_bar<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    current: DeletionMode,
    auto_reset_to_trash: bool,
    allow_trash: bool,
    show_shred: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let effective_current = if !allow_trash && current == DeletionMode::Trash {
        DeletionMode::Permanent
    } else {
        current
    };
    let mut modes = Vec::with_capacity(4);
    modes.push((DeletionMode::DryRun, tr(lang, "delete_mode.dry_run")));
    if allow_trash {
        modes.push((DeletionMode::Trash, tr(lang, "delete_mode.trash")));
    }
    modes.push((DeletionMode::Permanent, tr(lang, "delete_mode.permanent")));
    if show_shred {
        modes.push((DeletionMode::Shred, tr(lang, "delete_mode.shred")));
    }

    let mut pills = row()
        .shrink()
        .min_w(0.0)
        .gap(4.0)
        .padding(3.0)
        .radius(k.radius.md)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .flex_wrap();

    for (mode, label) in modes {
        let active = mode == effective_current;
        let variant = if active {
            if mode == DeletionMode::Shred
                || (auto_reset_to_trash && mode == DeletionMode::Permanent)
            {
                ButtonVariant::Danger
            } else {
                ButtonVariant::Submit
            }
        } else {
            ButtonVariant::Ghost
        };
        pills = pills.child(
            Button::new(label)
                .variant(variant)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetDeletionMode(mode));
                })
                .build(k),
        );
    }

    let mut wrap = row()
        .key("deletion-mode-bar")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "delete_mode.label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(pills);

    if auto_reset_to_trash && matches!(current, DeletionMode::Permanent | DeletionMode::Shred) {
        wrap = wrap.child(status_pill(
            theme,
            tr(lang, "delete_mode.auto_reset_note"),
            k.c.danger.fg,
            k.c.danger.bg,
            k.c.danger.border,
        ));
    }
    wrap
}

/// Descriptor for a single criterion pill inside [`sort_controls_bar`].
pub struct SortPillItem<'a> {
    pub label: &'a str,
    pub key: String,
    pub active: bool,
    pub action: GuiAction,
}

/// Renders a compact, wrap-safe UI 2.0 Sort pill group (`Sort: [Opt1] ... [↓ Desc | ↑ Asc]`)
/// matching the Orphaned App Data / Installed Apps pattern across all Cleanup views.
#[allow(clippy::too_many_arguments)]
pub fn sort_controls_bar<S: 'static>(
    theme: &BroomieTheme,
    lang: Language,
    bar_key: impl Into<String>,
    items: &[SortPillItem<'_>],
    desc: bool,
    dir_btn_key: impl Into<String>,
    toggle_dir_action: GuiAction,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut bar = row()
        .key(bar_key.into())
        .shrink()
        .min_w(0.0)
        .gap(5.0)
        .center_y()
        .flex_wrap()
        .child(
            text(format!("{}:", tr(lang, "key.sort")))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );

    for item in items {
        let action = item.action.clone();
        bar = bar.child(
            Button::new(item.label)
                .variant(if item.active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, action.clone());
                })
                .build(k)
                .key(item.key.clone()),
        );
    }

    let dir_label = if desc {
        tr(lang, "gui.sort.dir_desc")
    } else {
        tr(lang, "gui.sort.dir_asc")
    };
    bar.child(
        Button::new(dir_label)
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, toggle_dir_action.clone());
            })
            .build(k)
            .key(dir_btn_key.into()),
    )
}

/// Renders a horizontal divider using the kit's tokens.
pub fn h_divider(theme: &BroomieTheme) -> El {
    Divider::horizontal().build(&theme.kit)
}

#[cfg(test)]
mod tests {
    use broomie_core::ThemeKind;
    use rune::{Env, Runtime};

    use super::{contrast_ratio, hub_tabs_bar};
    use crate::app::view_gui;
    use crate::preview::build_standalone_preview_state;
    use crate::state::{
        AppsSubView, CleanerCategoryFilter, DevCachesSubView, DiskSubView, GuiAction, GuiSection,
        MonitorSubView, OptimizeSubView, RadarSubView, RecoverySubTab, RiskFilter, SettingsTab,
    };
    use crate::theme::BroomieTheme;

    fn find_element<'a>(els: &'a [rune::ElementInfo], key: &str) -> &'a rune::ElementInfo {
        let Some(found) = els
            .iter()
            .find(|el| !el.exiting && el.key.as_deref() == Some(key))
        else {
            panic!("expected rendered element with key '{key}'");
        };
        found
    }

    fn assert_tab_bar_highlight(
        els: &[rune::ElementInfo],
        bar_key: &str,
        tab_count: usize,
        expected_active_idx: usize,
        theme: &BroomieTheme,
    ) {
        let strip = find_element(els, &format!("{bar_key}-strip"));
        let active_key = format!("{bar_key}-tab-{expected_active_idx}");
        let active = find_element(els, &active_key);
        let active_label = find_element(els, &format!("{active_key}-label"));
        let active_dot = find_element(els, &format!("{active_key}-dot"));

        assert_eq!(active.role, "tab");
        assert!(
            active.fill.a >= 0.99,
            "[{bar_key}] active tab should have opaque highlight fill, got {:?}",
            active.fill
        );
        assert_ne!(
            active.fill, strip.fill,
            "[{bar_key}] active tab fill must differ from strip background ({:?})",
            strip.fill
        );
        assert_eq!(
            active_dot.fill, theme.kit.c.bg_accent,
            "[{bar_key}] active indicator dot should use theme accent color"
        );

        let Some(active_ink) = active_label.text_color else {
            panic!("[{bar_key}] active tab label missing text_color");
        };
        let active_contrast = contrast_ratio(active.fill, active_ink);
        assert!(
            active_contrast >= 4.5,
            "[{bar_key}] active tab text contrast must be >= 4.5:1, got {active_contrast:.2}"
        );
        let Some(ref active_style) = active_label.text_style else {
            panic!("[{bar_key}] active tab label missing text_style");
        };
        assert!(
            active_style.weight >= 550.0,
            "[{bar_key}] active tab label should be semibold, got {}",
            active_style.weight
        );

        for idx in 0..tab_count {
            if idx == expected_active_idx {
                continue;
            }
            let inact_key = format!("{bar_key}-tab-{idx}");
            let inactive = find_element(els, &inact_key);
            let inact_label = find_element(els, &format!("{inact_key}-label"));
            assert_eq!(inactive.role, "tab");
            assert_ne!(
                inactive.fill, active.fill,
                "[{bar_key}] inactive tab {idx} fill must differ from active tab fill"
            );
            assert!(
                els.iter()
                    .all(|el| el.exiting || el.key.as_deref() != Some(&format!("{inact_key}-dot"))),
                "[{bar_key}] inactive tab {idx} must not render active dot"
            );
            assert!(
                inactive.fill.a <= 0.001,
                "[{bar_key}] inactive tab {idx} should keep transparent resting fill, got {:?}",
                inactive.fill
            );
            assert_eq!(
                inact_label.text_color,
                Some(theme.kit.c.text_muted),
                "[{bar_key}] inactive tab {idx} should use muted text ink"
            );
        }
    }

    fn assert_segment_track_highlight(
        els: &[rune::ElementInfo],
        track_key: &str,
        item_count: usize,
        expected_active_idx: usize,
        theme: &BroomieTheme,
    ) {
        let track = find_element(els, track_key);
        let active_key = format!("{track_key}-tab-{expected_active_idx}");
        let active = find_element(els, &active_key);
        let active_label = find_element(els, &format!("{active_key}-label"));

        assert_eq!(active.role, "radio");
        assert!(
            active.fill.a >= 0.99,
            "[{track_key}] active segment should have opaque highlight fill, got {:?}",
            active.fill
        );
        assert_ne!(
            active.fill, track.fill,
            "[{track_key}] active segment fill must differ from track background ({:?})",
            track.fill
        );
        let Some(active_ink) = active_label.text_color else {
            panic!("[{track_key}] active segment label missing text_color");
        };
        let active_contrast = contrast_ratio(active.fill, active_ink);
        assert!(
            active_contrast >= 4.5,
            "[{track_key}] active segment text contrast must be >= 4.5:1, got {active_contrast:.2}"
        );

        for idx in 0..item_count {
            if idx == expected_active_idx {
                continue;
            }
            let inact_key = format!("{track_key}-tab-{idx}");
            let inactive = find_element(els, &inact_key);
            let inact_label = find_element(els, &format!("{inact_key}-label"));
            assert_eq!(inactive.role, "radio");
            assert_ne!(
                inactive.fill, active.fill,
                "[{track_key}] inactive segment {idx} fill must differ from active fill"
            );
            assert!(
                inactive.fill.a <= 0.001,
                "[{track_key}] inactive segment {idx} should keep transparent resting fill, got {:?}",
                inactive.fill
            );
            assert_eq!(
                inact_label.text_color,
                Some(theme.kit.c.text_muted),
                "[{track_key}] inactive segment {idx} should use muted text ink"
            );
        }
    }

    fn assert_popover_chip_grid_highlight(
        els: &[rune::ElementInfo],
        grid_key: &str,
        item_count: usize,
        expected_active_idx: usize,
        theme: &BroomieTheme,
    ) {
        let active_key = format!("{grid_key}-tab-{expected_active_idx}");
        let active = find_element(els, &active_key);
        let active_label = find_element(els, &format!("{active_key}-label"));

        assert_eq!(active.role, "radio");
        assert!(
            active.fill.a >= 0.15,
            "[{grid_key}] active chip should have visible highlight fill, got {:?}",
            active.fill
        );
        let Some(ref active_style) = active_label.text_style else {
            panic!("[{grid_key}] active chip label missing text_style");
        };
        assert!(
            active_style.weight >= 500.0,
            "[{grid_key}] active chip label should be medium/semibold, got {}",
            active_style.weight
        );

        for idx in 0..item_count {
            if idx == expected_active_idx {
                continue;
            }
            let inact_key = format!("{grid_key}-tab-{idx}");
            let inactive = find_element(els, &inact_key);
            let inact_label = find_element(els, &format!("{inact_key}-label"));
            assert_eq!(inactive.role, "radio");
            assert_ne!(
                inactive.fill, active.fill,
                "[{grid_key}] inactive chip {idx} fill must differ from active fill"
            );
            assert_eq!(
                inact_label.text_color,
                Some(theme.kit.c.text_muted),
                "[{grid_key}] inactive chip {idx} should use muted text ink"
            );
        }
    }

    fn click_key<S: 'static>(rt: &mut Runtime<S>, key: &str) {
        let Some((x, y)) = rt.find(key) else {
            panic!("expected clickable element with key '{key}'");
        };
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        rt.pointer_move(0.0, 0.0);
        rt.settle_all();
        rt.frame(0.0);
    }

    #[test]
    fn hub_tabs_bar_highlights_active_tab_across_all_themes() {
        let themes = [
            (ThemeKind::Adaptive, false),
            (ThemeKind::StudioLight, false),
            (ThemeKind::StudioLight, true),
            (ThemeKind::Adaptive, true),
            (ThemeKind::Catppuccin, true),
            (ThemeKind::TokyoNight, true),
            (ThemeKind::Gruvbox, true),
            (ThemeKind::Dracula, true),
            (ThemeKind::Nord, true),
            (ThemeKind::HighContrast, true),
        ];

        for (kind, system_dark) in themes {
            let theme = BroomieTheme::resolve(kind, system_dark);
            assert_ne!(
                theme.kit.c.bg_button_neutral, theme.kit.c.layer_01,
                "{kind:?} (dark={system_dark}) neutral button fill must not equal layer_01"
            );

            fn render_theme_tab_bar(
                state: &(usize, BroomieTheme),
                _: &mut rune::Cx<(usize, BroomieTheme)>,
            ) -> rune::El {
                let (active_idx, theme_render) = state;
                let tabs = [
                    (
                        "First",
                        *active_idx == 0,
                        GuiAction::Navigate(GuiSection::Dashboard),
                    ),
                    (
                        "Second",
                        *active_idx == 1,
                        GuiAction::Navigate(GuiSection::Cleaner),
                    ),
                    (
                        "Third",
                        *active_idx == 2,
                        GuiAction::Navigate(GuiSection::Settings),
                    ),
                ];
                hub_tabs_bar(
                    theme_render,
                    "test-tabs",
                    &tabs,
                    None,
                    false,
                    |s: &mut (usize, BroomieTheme), _tx, act| {
                        if let GuiAction::Navigate(sec) = act {
                            s.0 = match sec {
                                GuiSection::Dashboard => 0,
                                GuiSection::Cleaner => 1,
                                _ => 2,
                            };
                        }
                    },
                )
            }

            let mut rt = Runtime::new(
                (1usize, theme.clone()),
                render_theme_tab_bar,
                (640.0, 120.0),
                Env::new(system_dark, 1.0),
            );
            rt.frame(0.0);
            rt.frame(0.05);

            assert_tab_bar_highlight(&rt.elements(), "test-tabs", 3, 1, &theme);

            click_key(&mut rt, "test-tabs-tab-2");
            assert_eq!(rt.state.0, 2);
            assert_tab_bar_highlight(&rt.elements(), "test-tabs", 3, 2, &theme);

            // Hovering an inactive tab must not mask the active tab highlight.
            if let Some((hx, hy)) = rt.find("test-tabs-tab-0") {
                rt.pointer_move(hx, hy);
                rt.settle_all();
                rt.frame(0.0);
                let els = rt.elements();
                let hovered_inactive = find_element(&els, "test-tabs-tab-0");
                let active = find_element(&els, "test-tabs-tab-2");
                assert_ne!(
                    hovered_inactive.fill, active.fill,
                    "{kind:?} hovered inactive tab must stay distinct from active tab"
                );
                assert!(
                    els.iter()
                        .any(|el| !el.exiting && el.key.as_deref() == Some("test-tabs-tab-2-dot")),
                    "{kind:?} active dot must remain on active tab while another tab is hovered"
                );
            }
        }
    }

    #[test]
    fn clicking_tabs_updates_active_highlight_across_sections() {
        // 1. Settings tabs in both Dark and Light modes
        for system_dark in [true, false] {
            let mut state = build_standalone_preview_state("settings");
            state.ui_mode = crate::state::GuiUiMode::Power;
            let theme = BroomieTheme::resolve(state.config.theme, system_dark);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(system_dark, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert_tab_bar_highlight(
                &rt.elements(),
                "settings-tabs",
                SettingsTab::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "settings-tabs-tab-1");
            assert_eq!(rt.state.settings_tab, SettingsTab::CleaningVault);
            assert_tab_bar_highlight(
                &rt.elements(),
                "settings-tabs",
                SettingsTab::ALL.len(),
                1,
                &theme,
            );
            click_key(&mut rt, "settings-tabs-tab-3");
            assert_eq!(rt.state.settings_tab, SettingsTab::DaemonStartup);
            assert_tab_bar_highlight(
                &rt.elements(),
                "settings-tabs",
                SettingsTab::ALL.len(),
                3,
                &theme,
            );
        }

        // 2. Cleaner + Dev Caches via sidebar navigation (no hub-section-tabs)
        {
            let mut state = build_standalone_preview_state("cleaner");
            state.ui_mode = crate::state::GuiUiMode::Power;
            let theme = BroomieTheme::resolve(state.config.theme, true);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert!(rt.find("hub-section-tabs").is_none());
            assert_segment_track_highlight(&rt.elements(), "cleaner-cat-tabs", 5, 0, &theme);

            click_key(&mut rt, "cleaner-cat-tabs-tab-2");
            assert_eq!(
                rt.state.cleaner_category_filter,
                CleanerCategoryFilter::ALL[2]
            );
            assert_segment_track_highlight(&rt.elements(), "cleaner-cat-tabs", 5, 2, &theme);

            // Risk chips live inside the Filter popover; open it, assert active highlight, and click Risk[1]
            click_key(&mut rt, "cleaner-filter-trigger");
            assert_popover_chip_grid_highlight(
                &rt.elements(),
                "cleaner-risk-tabs",
                RiskFilter::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "cleaner-risk-tabs-tab-1");
            assert_eq!(rt.state.cleaner_risk_filter, RiskFilter::ALL[1]);
            assert_popover_chip_grid_highlight(
                &rt.elements(),
                "cleaner-risk-tabs",
                RiskFilter::ALL.len(),
                1,
                &theme,
            );
            click_key(&mut rt, "cleaner-filter-trigger");

            click_key(&mut rt, "nav-dev-caches");
            assert_eq!(rt.state.section, GuiSection::DevCaches);
            assert!(rt.find("hub-section-tabs").is_none());
            assert_tab_bar_highlight(
                &rt.elements(),
                "dev-caches-subview-tabs",
                DevCachesSubView::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "dev-caches-subview-tabs-tab-1");
            assert_eq!(rt.state.dev_caches_subview, DevCachesSubView::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "dev-caches-subview-tabs",
                DevCachesSubView::ALL.len(),
                1,
                &theme,
            );
        }

        // 3. Monitor & Junk Radar subviews via sidebar navigation
        {
            let mut state = build_standalone_preview_state("monitor");
            state.ui_mode = crate::state::GuiUiMode::Power;
            let theme = BroomieTheme::resolve(state.config.theme, true);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert!(rt.find("hub-section-tabs").is_none());
            assert_tab_bar_highlight(
                &rt.elements(),
                "monitor-subview-tabs",
                MonitorSubView::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "monitor-subview-tabs-tab-2");
            assert_eq!(rt.state.monitor_subview, MonitorSubView::ALL[2]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "monitor-subview-tabs",
                MonitorSubView::ALL.len(),
                2,
                &theme,
            );

            click_key(&mut rt, "nav-junk-radar");
            assert_eq!(rt.state.section, GuiSection::JunkRadar);
            assert!(rt.find("hub-section-tabs").is_none());
            click_key(&mut rt, "radar-subview-tabs-tab-1");
            assert_eq!(rt.state.radar_subview, RadarSubView::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "radar-subview-tabs",
                RadarSubView::ALL.len(),
                1,
                &theme,
            );
        }

        // 4. Apps & Uninstaller and Optimize via sidebar navigation (no hub-section-tabs)
        {
            let mut state = build_standalone_preview_state("apps");
            state.ui_mode = crate::state::GuiUiMode::Power;
            let theme = BroomieTheme::resolve(state.config.theme, true);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert!(rt.find("hub-section-tabs").is_none());
            assert_tab_bar_highlight(
                &rt.elements(),
                "apps-subview-tabs",
                AppsSubView::ALL.len(),
                0,
                &theme,
            );
            click_key(&mut rt, "apps-subview-tabs-tab-3");
            assert_eq!(rt.state.apps_subview, AppsSubView::ALL[3]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "apps-subview-tabs",
                AppsSubView::ALL.len(),
                3,
                &theme,
            );

            click_key(&mut rt, "nav-optimize");
            assert_eq!(rt.state.section, GuiSection::Optimize);
            assert!(rt.find("hub-section-tabs").is_none());
            click_key(&mut rt, "opt-subview-tabs-tab-1");
            assert_eq!(rt.state.optimize_subview, OptimizeSubView::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "opt-subview-tabs",
                OptimizeSubView::ALL.len(),
                1,
                &theme,
            );
        }

        // 5. Separate Storage & Recovery sidebar hubs (no redundant hub-section-tabs)
        {
            let mut state = build_standalone_preview_state("disk");
            state.ui_mode = crate::state::GuiUiMode::Power;
            let theme = BroomieTheme::resolve(state.config.theme, true);
            let mut rt = Runtime::new(state, view_gui, (1280.0, 820.0), Env::new(true, 1.0));
            rt.frame(0.0);
            rt.frame(0.05);

            assert!(rt.find("hub-section-tabs").is_none());
            click_key(&mut rt, "disk-subview-tabs-tab-1");
            assert_eq!(rt.state.disk_subview, DiskSubView::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "disk-subview-tabs",
                DiskSubView::ALL.len(),
                1,
                &theme,
            );

            click_key(&mut rt, "nav-recovery");
            assert_eq!(rt.state.section, GuiSection::Recovery);
            assert!(rt.find("hub-section-tabs").is_none());
            click_key(&mut rt, "recovery-subtab-tabs-tab-1");
            assert_eq!(rt.state.recovery.sub_tab, RecoverySubTab::ALL[1]);
            assert_tab_bar_highlight(
                &rt.elements(),
                "recovery-subtab-tabs",
                RecoverySubTab::ALL.len(),
                1,
                &theme,
            );
        }
    }

    #[test]
    fn ds2_inspector_primitives_render_and_dispatch_across_themes() {
        use super::{
            HubTabItem, InteractiveRow, MetricTileSize, StickyActionDock, bento_card_hero,
            hub_tabs_bar_with_badges, metric_tile_v2, unified_empty_state,
        };
        use rune::{Cx, El, col, row, text};
        use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

        struct Harness {
            theme: BroomieTheme,
            reduced_motion: bool,
            dispatched: Vec<GuiAction>,
        }

        fn render_primitives(s: &Harness, _: &mut Cx<Harness>) -> El {
            let k = &s.theme.kit;
            let tabs = [
                HubTabItem::new(
                    "Outdated",
                    true,
                    GuiAction::Navigate(GuiSection::AppsStartup),
                )
                .badge("12"),
                HubTabItem::new("Orphans", false, GuiAction::Navigate(GuiSection::Cleaner))
                    .badge("4")
                    .badge_color(k.c.warning.fg),
            ];
            let hero = bento_card_hero(
                &s.theme,
                "hero-card",
                "System Health",
                Some("Ambient hero glow".to_string()),
                Some(k.c.success.fg),
                Some(&glyphs::SPARKLE),
                vec![],
                row()
                    .w_full()
                    .gap(10.0)
                    .child(
                        metric_tile_v2("kpi-reclaim", "Reclaimable", "14.8 GB")
                            .detail("42 safe items")
                            .accent(k.c.success.fg)
                            .rolling(true)
                            .reduced_motion(s.reduced_motion)
                            .delta("+1.2 GB", k.c.success.fg)
                            .progress(0.68, k.c.success.fg)
                            .icon(&glyphs::SPARKLE)
                            .build_clickable(
                                &s.theme,
                                GuiAction::Navigate(GuiSection::Cleaner),
                                |h: &mut Harness, _, act| h.dispatched.push(act),
                            ),
                    )
                    .child(
                        metric_tile_v2("kpi-compact", "Active Agents", "3")
                            .size(MetricTileSize::Compact)
                            .detail("0 anomalies")
                            .build(&s.theme),
                    ),
            );
            let row_item = InteractiveRow::new(
                "row-item-0",
                "target/ — 14.2 GB",
                text("target/").font(k.ty.ui_medium).color(k.c.text_base),
            )
            .selected(true)
            .hover_action(
                Button::new("Copy")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .build(k)
                    .key("row-item-0-copy"),
            )
            .build_clickable(
                &s.theme,
                GuiAction::Navigate(GuiSection::DevCaches),
                |h: &mut Harness, _, act| h.dispatched.push(act),
            );
            let empty = unified_empty_state(
                &s.theme,
                "ds2-empty",
                &glyphs::SEARCH,
                Some(k.c.info.fg),
                "Nothing scanned yet",
                "Run a quick scan to inspect reclaimable caches.",
                Some(
                    Button::new("Scan Now")
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(|h: &mut Harness, _: &mut rune::Tx| {
                            h.dispatched.push(GuiAction::SmartCareScan);
                        })
                        .build(k)
                        .key("ds2-empty-cta"),
                ),
            );
            let dock = StickyActionDock::new("ds2-dock")
                .danger(true)
                .leading(
                    text("14 items · 3.84 GB")
                        .font(s.theme.ty_mono_num)
                        .color(k.c.text_base),
                )
                .trailing(
                    Button::new("Clean")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .build(k)
                        .key("ds2-dock-clean"),
                )
                .build(&s.theme);

            col()
                .w_full()
                .gap(12.0)
                .padding(16.0)
                .child(hub_tabs_bar_with_badges(
                    &s.theme,
                    "badge-tabs",
                    &tabs,
                    None,
                    s.reduced_motion,
                    |h: &mut Harness, _, act| h.dispatched.push(act),
                ))
                .child(hero)
                .child(row_item)
                .child(empty)
                .child(dock)
        }

        for (kind, dark, rm) in [
            (ThemeKind::Adaptive, true, false),
            (ThemeKind::StudioLight, false, false),
            (ThemeKind::HighContrast, true, true),
        ] {
            let mut rt = Runtime::new(
                Harness {
                    theme: BroomieTheme::resolve(kind, dark),
                    reduced_motion: rm,
                    dispatched: Vec::new(),
                },
                render_primitives,
                (1080.0, 920.0),
                Env::new(dark, 1.0),
            );
            rt.set_system_reduced_motion(rm);
            rt.frame(0.0);
            rt.frame(0.016);

            assert!(rt.find("badge-tabs-indicator").is_some());
            assert!(rt.find("badge-tabs-tab-0-badge").is_some());
            assert!(rt.find("badge-tabs-tab-1-badge").is_some());
            assert!(rt.find("hero-card").is_some());
            assert!(rt.find("kpi-reclaim").is_some());
            assert!(rt.find("kpi-reclaim-delta").is_some());
            assert!(rt.find("kpi-reclaim-progress").is_some());
            assert!(rt.find("kpi-compact").is_some());
            assert!(rt.find("row-item-0-accent-bar").is_some());
            assert!(rt.find("row-item-0-hover-actions").is_some());
            assert!(rt.find("ds2-empty-icon").is_some());
            assert!(rt.find("ds2-dock").is_some());

            // Clickable MetricTile dispatches Navigate(Cleaner)
            click_key(&mut rt, "kpi-reclaim");
            assert!(matches!(
                rt.state.dispatched.last(),
                Some(GuiAction::Navigate(GuiSection::Cleaner))
            ));
            // Empty-state CTA dispatches SmartCareScan
            click_key(&mut rt, "ds2-empty-cta");
            assert!(matches!(
                rt.state.dispatched.last(),
                Some(GuiAction::SmartCareScan)
            ));
        }
    }
}
