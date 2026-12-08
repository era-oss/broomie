//! Sonner-style collapsible floating toast stack built on [`rune_kit::ToastStack`] and rendered
//! inside `rune_kit::root` overlays.
//!
//! Features:
//! - Up to [`rune_kit::toast_stack::VISIBLE`] (3) stacked toasts; collapsed cards peek behind the
//!   front toast (`PEEK = 12pt`, `SHRINK = 5%`), and hovering expands every card to its full height
//!   (`GAP = 12pt` apart) while pausing auto-dismiss timers.
//! - Four semantic status icons ([`ICON_CHECK_CIRCLE`], [`ICON_INFO_CIRCLE`],
//!   [`ICON_ALERT_TRIANGLE`], [`ICON_OCTAGON_X`]).
//! - `Open Logs` action shown **only** on `Warn` and `Error` toasts.
//! - 1-click `Undo` action shown on reversible live Trash clean `Success` toasts.
//! - Glassmorphic backdrop blur on standard themes, opaque WCAG AAA surfaces on `HighContrast`,
//!   and instant transitions when Reduce Motion is enabled.

use broomie_core::Language;
use broomie_i18n::tr;
use rune::{Anim, Curve, Easing, Edge, El, Icon, Transition, Tx, col, el, icon, row, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, IconButton, IconButtonVariant, ToastEvent, ToastStack,
    ToastStackState, toast_stack,
};

use crate::state::{GuiAction, GuiState, GuiToast, GuiToastLevel};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

const TOAST_WIDTH: f32 = 344.0;

/// Semantic `Success` glyph (`CheckCircle`).
pub static ICON_CHECK_CIRCLE: Icon = Icon {
    name: "broomie-toast-check-circle",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6.25" stroke="currentColor" stroke-width="1.35" fill="none"/><path d="M5.2 8.2L7.1 10.1L10.9 6.1" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Semantic `Info` glyph (`InfoCircle`).
pub static ICON_INFO_CIRCLE: Icon = Icon {
    name: "broomie-toast-info-circle",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="6.25" stroke="currentColor" stroke-width="1.35" fill="none"/><path d="M8 7.2V11.2" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/><circle cx="8" cy="4.9" r="0.85" fill="currentColor"/>"#,
};

/// Semantic `Warn` glyph (`AlertTriangle`).
pub static ICON_ALERT_TRIANGLE: Icon = Icon {
    name: "broomie-toast-alert-triangle",
    view: 16.0,
    body: r#"<path d="M8 2.2L14.2 13.2H1.8L8 2.2Z" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round" fill="none"/><path d="M8 6.2V9.6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/><circle cx="8" cy="11.5" r="0.8" fill="currentColor"/>"#,
};

/// Semantic `Error` glyph (`OctagonX`).
pub static ICON_OCTAGON_X: Icon = Icon {
    name: "broomie-toast-octagon-x",
    view: 16.0,
    body: r#"<polygon points="5.3,1.8 10.7,1.8 14.2,5.3 14.2,10.7 10.7,14.2 5.3,14.2 1.8,10.7 1.8,5.3" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round" fill="none"/><path d="M5.8 5.8L10.2 10.2M10.2 5.8L5.8 10.2" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>"#,
};

/// Returns the semantic 16px SVG [`Icon`] for `level`.
pub fn toast_level_icon(level: GuiToastLevel) -> &'static Icon {
    match level {
        GuiToastLevel::Success => &ICON_CHECK_CIRCLE,
        GuiToastLevel::Info => &ICON_INFO_CIRCLE,
        GuiToastLevel::Warn => &ICON_ALERT_TRIANGLE,
        GuiToastLevel::Error => &ICON_OCTAGON_X,
    }
}

fn toast_has_action_row(toast: &GuiToast) -> bool {
    matches!(toast.level, GuiToastLevel::Warn | GuiToastLevel::Error)
        || (toast.level == GuiToastLevel::Success && toast.undo_session_id.is_some())
}

fn estimate_toast_height(toast: &GuiToast) -> f32 {
    let title_chars = toast.source.len() + toast.message.len() + 4;
    let title_lines = (title_chars as f32 / 34.0).ceil().clamp(1.0, 4.0);
    let mut h = 24.0 + title_lines * 19.0;
    if let Some(detail) = &toast.detail {
        let detail_lines = (detail.len() as f32 / 40.0).ceil().clamp(1.0, 4.0);
        h += 4.0 + detail_lines * 16.0;
    }
    if toast_has_action_row(toast) {
        h += 30.0;
    }
    h.max(58.0)
}

/// Ensures `ToastStack<u64>` matches `state.toasts` even if tests mutated `state.toasts` directly.
fn resolved_toast_stack(state: &GuiState) -> ToastStack<u64> {
    let existing = &state.widgets.toast_stack;
    let in_sync = existing.entries().len() == state.toasts.len()
        && existing
            .entries()
            .iter()
            .zip(state.toasts.iter())
            .all(|(entry, toast)| entry.options == toast.id);
    if in_sync {
        return existing.clone();
    }

    let mut rebuilt: ToastStack<u64> = ToastStack::default();
    let mut now = 0.0_f64;
    for toast in &state.toasts {
        let key = format!("{:?}:{}:{}", toast.level, toast.id, toast.message);
        let _ = rebuilt.step(ToastEvent::Shown {
            key,
            options: toast.id,
            secs: Some(toast.ttl_ms as f64 / 1_000.0),
            now,
        });
        now += 0.001;
    }
    match existing.stack() {
        ToastStackState::Expanded => {
            let _ = rebuilt.step(ToastEvent::PointerOver { now });
        }
        ToastStackState::Held { left } => {
            let _ = rebuilt.step(ToastEvent::Pressed { now });
            if left {
                let _ = rebuilt.step(ToastEvent::PointerLeft { now });
            }
        }
        ToastStackState::Collapsed => {}
    }
    rebuilt
}

/// Renders active floating toasts using a Sonner-style [`rune_kit::ToastStack`] layout, or `None`
/// when empty.
pub fn render_toast_stack<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if state.toasts.is_empty() {
        return None;
    }

    let k = &theme.kit;
    let stack = resolved_toast_stack(state);
    let height_for_entry = |entry_id: u64| -> f32 {
        let Some(entry) = stack.entries().iter().find(|e| e.id == entry_id) else {
            return 64.0;
        };
        let toast_id = entry.options;
        if let Some(&measured) = state.widgets.toast_heights.get(&toast_id)
            && measured.is_finite()
            && measured >= 44.0
        {
            return measured;
        }
        state
            .toasts
            .iter()
            .find(|t| t.id == toast_id)
            .map(estimate_toast_height)
            .unwrap_or(64.0)
    };

    let mut placed = Vec::new();
    let mut stack_height: f32 = 0.0;
    for entry in stack.entries() {
        let Some(placement) = stack.place(entry.id, height_for_entry) else {
            continue;
        };
        if !placement.visible {
            continue;
        }
        let Some(toast) = state.toasts.iter().find(|t| t.id == entry.options) else {
            continue;
        };
        stack_height = stack_height.max(placement.lift + placement.height);
        placed.push((toast, placement));
    }

    if placed.is_empty() {
        return None;
    }

    let move_anim: Anim = if reduced_motion {
        Anim::INSTANT
    } else {
        Curve::tween(toast_stack::MOVE_SECS, Easing::EASE_OUT).into()
    };
    let fade_anim: Anim = if reduced_motion {
        Anim::INSTANT
    } else {
        Curve::tween(toast_stack::CONTENT_FADE_SECS, Easing::EASE_OUT).into()
    };

    let bottom_inset = if state.has_visible_bottom_progress() {
        64.0
    } else {
        32.0
    };
    let mut stack_container = el()
        .key("toast-stack")
        .role("region")
        .label(tr(lang, "toast.notifications_label"))
        .w(TOAST_WIDTH)
        .h(stack_height.ceil())
        .pin(None, None, Some(24.0), Some(bottom_inset))
        .on_hover_change(move |s: &mut S, inside: bool, tx: &mut Tx| {
            let act = if inside {
                GuiAction::ToastStackPointerOver
            } else {
                GuiAction::ToastStackPointerLeft
            };
            dispatch(s, tx, act);
        });

    for (toast, placement) in placed {
        let id = toast.id;
        let title = if toast.repeat_count > 1 {
            format!(
                "[{}] {} (x{})",
                toast.source, toast.message, toast.repeat_count
            )
        } else {
            format!("[{}] {}", toast.source, toast.message)
        };
        let accent = match toast.level {
            GuiToastLevel::Info => k.c.info.fg,
            GuiToastLevel::Success => k.c.success.fg,
            GuiToastLevel::Warn => k.c.warning.fg,
            GuiToastLevel::Error => k.c.danger.fg,
        };
        let glyph = toast_level_icon(toast.level);

        let mut content = col().grow(1.0).shrink().min_w(0.0).gap(3.0).child(
            text(title.clone())
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .wrap(),
        );
        if let Some(detail) = &toast.detail {
            content = content.child(text(detail).font(k.ty.small).color(k.c.text_muted).wrap());
        }

        let top_row = row()
            .w_full()
            .min_w(0.0)
            .gap(10.0)
            .items_start()
            .child(
                el().key(format!("toast-icon-{id}"))
                    .size(20.0, 20.0)
                    .center()
                    .radius(6.0)
                    .continuous_corners()
                    .fill(if theme.is_high_contrast() {
                        k.c.bg_deep
                    } else {
                        accent.alpha(if theme.dark { 0.16 } else { 0.12 })
                    })
                    .child(icon(glyph, 14.0).color(accent))
                    .a11y_hidden(),
            )
            .child(content)
            .child(
                IconButton::new(k.glyph.close)
                    .variant(IconButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .label(tr(lang, "gui.modal.btn_close"))
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissToast(id));
                    })
                    .build(k)
                    .key(format!("toast-dismiss-{id}")),
            );

        let mut body = col()
            .w_full()
            .min_w(0.0)
            .gap(8.0)
            .opacity(if placement.content { 1.0 } else { 0.0 })
            .opacity_motion(fade_anim)
            .child(top_row);

        let show_open_logs = matches!(toast.level, GuiToastLevel::Warn | GuiToastLevel::Error);
        let undo_session = if toast.level == GuiToastLevel::Success {
            toast.undo_session_id.clone()
        } else {
            None
        };

        if show_open_logs || undo_session.is_some() {
            let mut action_row = row().w_full().min_w(0.0).pl(30.0).gap(8.0).center_y();
            if show_open_logs {
                action_row = action_row.child(
                    Button::new(tr(lang, "nav.section.logs"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::OpenLogsFromToast(id));
                        })
                        .build(k)
                        .key(format!("toast-open-logs-{id}")),
                );
            }
            if let Some(session_id) = undo_session {
                action_row = action_row.child(
                    Button::new(tr(lang, "toast.btn_undo"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::ToastStackUndo {
                                    toast_id: id,
                                    session_id: session_id.clone(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("toast-undo-{id}")),
                );
            }
            body = body.child(action_row);
        }

        let top_y = (stack_height - placement.height - placement.lift).max(0.0);
        let mut card = col()
            .key(format!("toast-{id}"))
            .role("status")
            .label(title)
            .absolute(0.0, top_y)
            .w(TOAST_WIDTH)
            .min_h(placement.height)
            .padding(12.0)
            .radius(k.radius.lg)
            .continuous_corners()
            .scale(placement.scale)
            .origin(0.5, 0.0)
            .scale_motion(move_anim)
            .frame_motion(move_anim)
            .on_layout(move |s: &mut S, rect: [f32; 4]| {
                if rect[3].is_finite() && rect[3] >= 44.0 {
                    let prev = s
                        .gui()
                        .widgets
                        .toast_heights
                        .get(&id)
                        .copied()
                        .unwrap_or(0.0);
                    if (prev - rect[3]).abs() > 1.0 {
                        s.gui_mut().widgets.toast_heights.insert(id, rect[3]);
                    }
                }
            })
            .child(body);

        if theme.is_high_contrast() {
            card = card.fill(k.c.layer_01).border(1.5, accent);
        } else {
            let rim_top = accent.alpha(if theme.dark { 0.55 } else { 0.45 });
            let rim_bot = theme.border_rim_bottom;
            card = card
                .backdrop_blur(18.0)
                .fill(theme.surface_glass)
                .border_gradient(1.0, rim_top, rim_bot);
            card = k.elevate(card, &k.elevation.floating);
        }

        if !reduced_motion {
            card = card
                .transition(Transition::move_edge(Edge::Bottom).combined(Transition::opacity()));
        }

        stack_container = stack_container.child(card);
    }

    Some(stack_container)
}

/// Backward-compatible entry point delegating to [`render_toast_stack`].
pub fn render_toast_region<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    render_toast_stack(state, theme, lang, false, dispatch)
}

#[cfg(test)]
mod tests {
    use broomie_core::platform::PlatformProfile;
    use broomie_core::{BroomieConfig, ThemeKind};
    use rune::{Env, Runtime};

    use super::{
        ICON_ALERT_TRIANGLE, ICON_CHECK_CIRCLE, ICON_INFO_CIRCLE, ICON_OCTAGON_X, toast_level_icon,
    };
    use crate::app::view_gui;
    use crate::state::{GuiSection, GuiState, GuiToastLevel, now_epoch_ms};

    fn test_state(theme: ThemeKind) -> GuiState {
        let cfg = BroomieConfig {
            theme,
            ..BroomieConfig::default()
        };
        GuiState::new(PlatformProfile::detect(), cfg)
    }

    #[test]
    fn semantic_toast_icons_are_unique_per_level() {
        let icons = [
            toast_level_icon(GuiToastLevel::Success),
            toast_level_icon(GuiToastLevel::Info),
            toast_level_icon(GuiToastLevel::Warn),
            toast_level_icon(GuiToastLevel::Error),
        ];
        assert_eq!(icons[0].name, ICON_CHECK_CIRCLE.name);
        assert_eq!(icons[1].name, ICON_INFO_CIRCLE.name);
        assert_eq!(icons[2].name, ICON_ALERT_TRIANGLE.name);
        assert_eq!(icons[3].name, ICON_OCTAGON_X.name);
        let names: std::collections::HashSet<&str> = icons.iter().map(|i| i.name).collect();
        assert_eq!(names.len(), 4);
    }

    #[test]
    fn open_logs_only_on_warn_and_error_and_undo_on_live_trash_success() {
        // 1. Info toast: NO Open Logs, NO Undo.
        let mut info_state = test_state(ThemeKind::Adaptive);
        info_state.push_toast(GuiToastLevel::Info, "Clipboard", "Copied command", None);
        let info_id = info_state.toasts[0].id;
        let mut rt = Runtime::new(info_state, view_gui, (1080.0, 720.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("toast-stack").is_some());
        assert!(rt.find(&format!("toast-dismiss-{info_id}")).is_some());
        assert!(rt.find(&format!("toast-open-logs-{info_id}")).is_none());
        assert!(rt.find(&format!("toast-undo-{info_id}")).is_none());

        // 2. Success toast WITH undo_session_id: NO Open Logs, YES Undo!
        let mut success_state = test_state(ThemeKind::StudioLight);
        success_state.push_toast_with_undo(
            GuiToastLevel::Success,
            "Cleaner",
            "Cleaned 5 item(s) (1.2 GB freed)",
            None,
            Some("sess-undo-123".to_string()),
        );
        let succ_id = success_state.toasts[0].id;
        let mut rt = Runtime::new(
            success_state,
            view_gui,
            (1080.0, 720.0),
            Env::new(false, 1.0),
        );
        rt.frame(0.0);
        assert!(rt.find(&format!("toast-open-logs-{succ_id}")).is_none());
        let (ux, uy) = rt
            .find(&format!("toast-undo-{succ_id}"))
            .expect("undo button on live clean success toast");
        rt.pointer_down(ux, uy);
        rt.pointer_up(ux, uy);
        rt.frame(0.0);
        assert!(rt.state.toasts.is_empty());
        assert_eq!(rt.state.section, GuiSection::Recovery);

        // 3. Warn and Error toasts: YES Open Logs!
        for level in [GuiToastLevel::Warn, GuiToastLevel::Error] {
            let mut st = test_state(ThemeKind::HighContrast);
            st.push_toast(level, "Daemon", "Operation warning", None);
            let tid = st.toasts[0].id;
            let mut rt = Runtime::new(st, view_gui, (1080.0, 720.0), Env::new(true, 1.0));
            rt.frame(0.0);
            assert!(
                rt.find(&format!("toast-open-logs-{tid}")).is_some(),
                "{level:?} toast must expose Open Logs button"
            );
        }
    }

    #[test]
    fn sonner_stack_collapses_expands_on_hover_and_pauses_expiry() {
        let mut st = test_state(ThemeKind::Adaptive);
        st.push_toast(GuiToastLevel::Info, "One", "First toast", None);
        st.push_toast(GuiToastLevel::Warn, "Two", "Second toast", None);
        st.push_toast(GuiToastLevel::Error, "Three", "Third toast", None);

        assert!(!st.widgets.toast_stack.stack().expanded());
        assert_eq!(st.widgets.toast_stack.entries().len(), 3);

        // Collapsed placement: front toast is index 0 (scale 1.0, content true);
        // older toasts peek behind with reduced scale and hidden content.
        let (front_eid, mid_eid) = {
            let entries = st.widgets.toast_stack.entries();
            (entries[2].id, entries[1].id)
        };
        let front_place = st
            .widgets
            .toast_stack
            .place(front_eid, |_| 70.0)
            .expect("front placement");
        let mid_place = st
            .widgets
            .toast_stack
            .place(mid_eid, |_| 70.0)
            .expect("mid placement");
        assert_eq!(front_place.index, 0);
        assert!((front_place.scale - 1.0).abs() < 1e-4);
        assert!(front_place.content);
        assert_eq!(mid_place.index, 1);
        assert!(mid_place.scale < 1.0);
        assert!(!mid_place.content);

        // Hover expands stack and pauses auto-prune even far in the future.
        st.toast_stack_pointer_over();
        assert!(st.widgets.toast_stack.stack().expanded());
        let mid_expanded = st
            .widgets
            .toast_stack
            .place(mid_eid, |_| 70.0)
            .expect("expanded mid placement");
        assert!((mid_expanded.scale - 1.0).abs() < 1e-4);
        assert!(mid_expanded.content);
        assert!(!st.prune_expired_toasts(now_epoch_ms() + 60_000));
        assert_eq!(st.toasts.len(), 3);

        // Pointer leave collapses and resumes expiry.
        st.toast_stack_pointer_left();
        assert!(!st.widgets.toast_stack.stack().expanded());
        assert!(st.next_toast_expiry_ms(now_epoch_ms()).is_some());
    }
}
