//! Native GPU desktop application shell, multi-slot [`GuiTaskManager`], shared [`GuiAction`]
//! dispatcher, system tray integration, and headless test runtime.

mod dispatch;
mod menubar_font;
pub mod menubar_icon;
pub mod menubar_popover_tabs;
mod notifications;
mod tasks;
#[cfg(test)]
mod tests;
pub mod tray_overlay;
mod tray_poll;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use broomie_core::{CoreBackend, CoreCommand, ThemeKind, UpdateMethod, global_diagnostics};
use broomie_i18n::{format_number, tr, tr_fmt, tr_plural_fmt};
use rune::{
    App, AppSpec, CloseResponse, Cx, El, Env, FieldMenuRequest, PopupMenuRequest, Runtime,
    ScrollSpec, Spring, Titlebar, Tx, col, el, icon, row, text,
};
use rune_kit::shell::{PaneMotion, SidebarPeek, SidebarToggle, SplitView};
use rune_kit::{Button, ButtonVariant, ControlSize, Progress, ScrollBar, glyphs};

use crate::adapter::GuiAdapter;
use crate::components::detail_inspector::render_inspector;
use crate::components::header::build_toolbar;
use crate::components::modals::{OverlayMenuState, mount_global_overlays};
use crate::components::sidebar::render_sidebar;
use crate::components::toasts::render_toast_stack;
use crate::state::{DiskSubView, GuiAction, GuiSection, GuiState, format_bytes_localized};
use crate::theme::BroomieTheme;
use crate::views;
use crate::widgets::GuiHost;
pub(crate) use dispatch::dispatch_headless;
use dispatch::dispatch_live;
use tasks::build_dashboard_startup_hydration_commands;
pub use tasks::{GuiTaskManager, TaskSlot};
pub(crate) use tray_poll::schedule_toast_prune;
pub use tray_poll::{DATASET_PACK_EXTENSIONS, RuneAppState};
use tray_poll::{
    WAKE_COMPLETED_NOTICE, WAKE_JOBS_DRAWER, handle_global_key_capture, poll_app_state,
    should_hide_to_tray, sync_live_or_tray_wakes,
};

const EMBEDDED_APP_PNG: &[u8] = include_bytes!("../../../../assets/icons/broomie-256.png");

type ThemeCacheEntry = ((ThemeKind, bool, u16), Arc<BroomieTheme>);

pub(super) fn resolve_cached_theme(kind: ThemeKind, system_dark: bool) -> Arc<BroomieTheme> {
    resolve_cached_theme_scaled(kind, system_dark, crate::state::FONT_SCALE_DEFAULT)
}

pub(super) fn resolve_cached_theme_scaled(
    kind: ThemeKind,
    system_dark: bool,
    font_scale: f32,
) -> Arc<BroomieTheme> {
    let clamped = crate::state::clamp_font_scale(font_scale);
    let scale_key = (clamped * 100.0).round() as u16;
    thread_local! {
        static CACHE: std::cell::RefCell<Vec<ThemeCacheEntry>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some((_, theme)) = cache
            .iter()
            .find(|(key, _)| *key == (kind, system_dark, scale_key))
        {
            return Arc::clone(theme);
        }
        let theme = Arc::new(BroomieTheme::resolve_with_font_scale(
            kind,
            system_dark,
            clamped,
        ));
        if cache.len() >= 24 {
            cache.clear();
        }
        cache.push(((kind, system_dark, scale_key), Arc::clone(&theme)));
        theme
    })
}

thread_local! {
    static ACTIVE_RENDER_THEME: std::cell::RefCell<Option<Arc<BroomieTheme>>> =
        const { std::cell::RefCell::new(None) };
}

struct ActiveRenderThemeGuard;

impl Drop for ActiveRenderThemeGuard {
    fn drop(&mut self) {
        ACTIVE_RENDER_THEME.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

/// Returns an `Arc<BroomieTheme>` handle matching `theme` without deep-cloning
/// [`BroomieTheme`] / [`rune_kit::Kit`] during active shell renders.
pub(crate) fn clone_theme_arc(theme: &BroomieTheme) -> Arc<BroomieTheme> {
    ACTIVE_RENDER_THEME.with(|slot| {
        if let Some(active) = slot.borrow().as_ref()
            && std::ptr::eq(active.as_ref(), theme)
        {
            return Arc::clone(active);
        }
        Arc::new(theme.clone())
    })
}

fn render_shell<S: GuiHost>(
    host: &S,
    cx: &mut Cx<S>,
    popup_menu: Option<&PopupMenuRequest>,
    field_menu: Option<&FieldMenuRequest>,
    on_close_popup: fn(&mut S, Option<&str>, &mut Tx),
    on_close_field: fn(&mut S, Option<&str>, &mut Tx),
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let gui = host.gui();
    let reduced_motion = gui.effective_reduced_motion(cx.is_reduced_motion());
    if reduced_motion {
        cx.reduced_motion(true);
    }
    let active_theme_kind = if gui.settings_dirty {
        gui.settings_draft.theme
    } else {
        gui.config.theme
    };
    let active_lang = if gui.settings_dirty {
        gui.settings_draft.lang
    } else {
        gui.config.lang
    };
    let sys_dark = cx.system_dark();
    tray_poll::record_system_dark(sys_dark);
    let theme_arc = resolve_cached_theme_scaled(active_theme_kind, sys_dark, gui.ui_font_scale);
    ACTIVE_RENDER_THEME.with(|slot| {
        *slot.borrow_mut() = Some(Arc::clone(&theme_arc));
    });
    let _theme_guard = ActiveRenderThemeGuard;
    let theme = &*theme_arc;
    let k = &theme.kit;

    let mut layer = Vec::new();
    let sidebar_el = render_sidebar(gui, theme, active_lang, reduced_motion, dispatch);
    let toolbar = build_toolbar(gui, theme, active_lang, dispatch);
    let content_el = views::render_active_section(host, gui, theme, cx, &mut layer, dispatch);

    let mut main_pane = col()
        .key("main-pane")
        .w_full()
        .h_full()
        .min_h(0.0)
        .min_w(0.0)
        .fill(k.c.bg_base);

    if let Some(applied) = &gui.last_update_apply {
        let ready_text = tr_fmt(
            active_lang,
            "update.ready_banner",
            &[("version", &applied.new_version)],
        );
        let restart_label = if applied.pending_installer.is_some() {
            tr(active_lang, "update.install_restart_btn")
        } else {
            tr(active_lang, "update.restart_now_btn")
        };
        let ready_banner = row()
            .key("update-ready-banner")
            .role("status")
            .label(ready_text.clone())
            .w_full()
            .px(20.0)
            .py(8.0)
            .gap(10.0)
            .center_y()
            .fill(k.c.success.bg)
            .border(1.0, k.c.success.border)
            .child(
                text(ready_text)
                    .font(k.ty.small_medium)
                    .color(k.c.success.fg)
                    .truncate()
                    .grow(1.0)
                    .a11y_hidden(),
            )
            .child(
                Button::new(restart_label)
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .disabled(
                        applied.relaunch_path.is_none() && applied.pending_installer.is_none(),
                    )
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RestartAfterUpdate);
                    })
                    .build(k)
                    .key("update-ready-restart-btn"),
            );
        main_pane = main_pane.child(ready_banner);
    } else if let Some(upd) = &gui.update_check
        && upd.update_available
        && !gui.update_applying
        && !gui.update_banner_dismissed
        && gui.section != GuiSection::Update
    {
        let banner_text = format!(
            "{} — v{} ({} v{})",
            tr(active_lang, "update.banner_available"),
            upd.latest_version,
            tr(active_lang, "update.current_version"),
            upd.current_version
        );
        let banner_primary_btn = if gui.update_method == UpdateMethod::ExternalPackageManager {
            Button::new(tr(active_lang, "update.open_release_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::OpenUpdateReleaseUrl);
                })
                .build(k)
                .key("update-banner-open-release-btn")
        } else {
            Button::new(tr(active_lang, "update.apply_btn"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(gui.update_applying)
                .on_press(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ApplyVerifiedUpdate);
                })
                .build(k)
                .key("update-banner-update-btn")
        };
        let banner = row()
            .key("update-available-banner")
            .role("status")
            .label(banner_text.clone())
            .w_full()
            .px(20.0)
            .py(8.0)
            .gap(10.0)
            .center_y()
            .fill(k.c.info.bg)
            .border(1.0, k.c.info.border)
            .child(
                text(banner_text)
                    .font(k.ty.small_medium)
                    .color(k.c.info.fg)
                    .truncate()
                    .grow(1.0)
                    .a11y_hidden(),
            )
            .child(banner_primary_btn)
            .child(
                Button::new(tr(active_lang, "update.banner_action"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::Navigate(GuiSection::Update));
                    })
                    .build(k)
                    .key("update-banner-open-btn"),
            )
            .child(
                Button::new(tr(active_lang, "impact.btn_dismiss"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .icon(&glyphs::CLOSE)
                    .on_press(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissUpdateBanner);
                    })
                    .build(k)
                    .key("update-banner-dismiss-btn"),
            );
        main_pane = main_pane.child(banner);
    }

    let mut main_pane = main_pane.child(
        col()
            .key("main-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .min_w(0.0)
            .px(20.0)
            .pt(12.0)
            .pb(24.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content_el)
            .scroll_bar(k)
            .clip_fade(0.0, 6.0, 0.0, 12.0),
    );

    // 5-Second Safety Countdown Undo Bar (non-blocking, strictly for Permanent / Shred / EmptyTrash)
    if let Some(cd) = &gui.pending_irreversible_countdown {
        main_pane = main_pane.child(render_irreversible_countdown_bar(
            cd,
            theme,
            active_lang,
            dispatch,
        ));
    }

    // Pinned Sticky Docks outside main-scroll:
    // - Disk::SpaceLens -> Collector Basket dock (so "disk-collector-basket-card" never duplicates in Basket or LargeOld)
    // - Disk::LargeOld  -> Single-model Large & Old Files action dock
    if gui.section == GuiSection::Disk {
        match gui.disk_subview {
            DiskSubView::SpaceLens => {
                main_pane = main_pane.child(render_pinned_disk_dock(
                    gui,
                    theme,
                    reduced_motion,
                    dispatch,
                ));
            }
            DiskSubView::LargeOld => {
                main_pane = main_pane.child(el().w_full().min_w(0.0).px(20.0).pb(12.0).child(
                    views::disk::render_sticky_large_old_dock(gui, theme, reduced_motion, dispatch),
                ));
            }
            _ => {}
        }
    }

    if let Some(progress_bar) = crate::components::progress_bar::render_bottom_progress_bar(
        gui,
        theme,
        active_lang,
        reduced_motion,
        dispatch,
    ) {
        main_pane = main_pane.child(progress_bar);
    }

    let has_unread = gui.unread_error_count > 0
        || gui
            .background_jobs
            .iter()
            .any(|j| j.state == broomie_core::BackgroundJobState::Running);

    let mut split = SplitView::new(main_pane)
        .sidebar(
            &gui.widgets.sidebar_pane,
            |s: &mut S| &mut s.gui_mut().widgets.sidebar_pane,
            sidebar_el,
        )
        .toolbar(toolbar)
        .toolbar_in_panel()
        .frame_inset(8.0)
        .titlebar_inset(cx.titlebar_inset())
        .sidebar_toggle(
            SidebarToggle::new()
                .size(ControlSize::Large)
                .past_lights(14.0)
                .edge(14.0)
                .gap(6.0)
                .in_header()
                .unread(has_unread),
        )
        .pane_motion(PaneMotion::new().spring(Spring::new(0.28, 0.0)))
        .sidebar_peek(SidebarPeek::new())
        .reduced_motion(reduced_motion);

    if gui.section.supports_inspector() {
        let inspector_el = render_inspector(gui, theme, active_lang, dispatch);
        split = split.inspector(
            &gui.widgets.inspector_pane,
            |s: &mut S| &mut s.gui_mut().widgets.inspector_pane,
            inspector_el,
        );
    }

    let shell = split.build(k);

    mount_global_overlays(
        gui,
        theme,
        active_lang,
        reduced_motion,
        OverlayMenuState {
            popup_menu,
            field_menu,
            on_close_popup,
            on_close_field,
        },
        &mut layer,
        dispatch,
    );

    if gui.drag_drop_hover {
        let k = &theme.kit;
        let zone = col()
            .key("global-drop-overlay-card")
            .w_full()
            .max_w(460.0)
            .min_w(0.0)
            .px(32.0)
            .py(28.0)
            .gap(8.0)
            .center()
            .radius(k.radius.xl)
            .fill(if theme.allows_glass() {
                theme.surface_glass
            } else {
                k.c.layer_01
            })
            .border(2.0, k.c.bg_accent)
            .child(icon(&glyphs::FOLDER, 32.0).color(k.c.bg_accent))
            .child(
                text(tr(active_lang, "gui.drop.overlay_title"))
                    .font(theme.ty_section)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            )
            .child(
                text(tr(active_lang, "gui.drop.overlay_hint"))
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        let zone = if theme.allows_glass() {
            k.elevate(zone.backdrop_blur(16.0), &k.elevation.overlay)
        } else {
            zone
        };
        layer.push(
            el().key("global-drop-overlay")
                .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                .px(24.0)
                .fill(k.c.scrim)
                .center()
                .a11y_hidden()
                .child(zone),
        );
    }

    if let Some(toast_overlay) =
        render_toast_stack(gui, theme, active_lang, reduced_motion, dispatch)
    {
        layer.push(toast_overlay);
    }

    el().key("broomie-root")
        .w_full()
        .h_full()
        .on_drop_hover(move |s: &mut S, over: bool, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::SetDragDropHover(over));
        })
        .on_drop_files(
            move |s: &mut S, files: &[std::path::PathBuf], tx: &mut Tx| {
                dispatch(s, tx, GuiAction::DropFiles(files.to_vec()));
            },
        )
        .child(rune_kit::root(
            el().w_full().h_full().fill(k.c.bg_deep).child(shell),
            layer,
        ))
}

/// Pure Rune view function rendering [`GuiState`] directly (usable in headless [`Runtime`] tests).
pub fn view_gui(state: &GuiState, cx: &mut Cx<GuiState>) -> El {
    render_shell(
        state,
        cx,
        None,
        None,
        |_, _, _| {},
        |_, _, _| {},
        dispatch_headless,
    )
}

#[inline(never)]
fn render_irreversible_countdown_bar<S: GuiHost>(
    cd: &crate::state::PendingIrreversibleCountdown,
    theme: &BroomieTheme,
    active_lang: broomie_core::Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let secs_left = cd.remaining_ms.div_ceil(1000).max(1);
    let pct = 1.0 - (cd.remaining_ms as f32 / cd.duration_ms.max(1) as f32).clamp(0.0, 1.0);
    let msg = tr_plural_fmt(
        active_lang,
        "gui_p.countdown_banner",
        cd.item_count,
        &[
            ("label", &cd.label),
            (
                "bytes",
                &format_bytes_localized(active_lang, cd.total_bytes),
            ),
            ("secs", &format_number(active_lang, secs_left)),
        ],
    );
    col()
        .key("irreversible-countdown-bar")
        .role("status")
        .label(msg.clone())
        .w_full()
        .min_w(0.0)
        .px(20.0)
        .pb(8.0)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .padding(10.0)
                .gap(10.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.md)
                .fill(k.c.danger.bg)
                .border(1.5, k.c.danger.border)
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(4.0)
                        .child(
                            text(msg)
                                .font(k.ty.small_medium)
                                .color(k.c.danger.fg)
                                .wrap(),
                        )
                        .child(Progress::new(Some(pct)).build(k)),
                )
                .child(
                    Button::new(tr(active_lang, "countdown.undo_cancel"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::CancelIrreversibleCountdown);
                        })
                        .build(k)
                        .key("irreversible-countdown-cancel-btn"),
                )
                .child(
                    Button::new(tr(active_lang, "countdown.flush_now"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::FlushIrreversibleCountdownNow);
                        })
                        .build(k)
                        .key("irreversible-countdown-flush-btn"),
                ),
        )
}

#[inline(never)]
fn render_pinned_disk_dock<S: GuiHost>(
    gui: &GuiState,
    theme: &BroomieTheme,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    el().w_full().min_w(0.0).px(20.0).pb(12.0).child(
        views::disk::render_sticky_collector_basket_dock(gui, theme, reduced_motion, dispatch),
    )
}

/// Creates a headless [`rune::Runtime`] for testing [`GuiState`] rendering without a window server.
pub fn new_headless_runtime(state: GuiState, viewport: (f32, f32)) -> Runtime<GuiState> {
    Runtime::new(state, view_gui, viewport, Env::new(true, 1.0))
}

fn view_app_state(state: &RuneAppState, cx: &mut Cx<RuneAppState>) -> El {
    render_shell(
        state,
        cx,
        state.popup_menu.as_ref(),
        state.field_menu.as_ref(),
        |s: &mut RuneAppState, picked, tx| {
            s.popup_menu = None;
            tx.resolve_popup_menu(picked);
        },
        |s: &mut RuneAppState, picked, tx| {
            s.field_menu = None;
            tx.resolve_field_menu(picked);
        },
        dispatch_live,
    )
}

/// Launches the native GPU desktop UI wired to `backend` and a new multi-threaded Tokio runtime.
pub fn run_gui(backend: Arc<dyn CoreBackend>) -> ! {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("broomie-gui failed to initialize async runtime: {err}");
            std::process::exit(1);
        }
    };
    let handle = rt.handle().clone();
    let _rt = rt;
    run_gui_with_handle(backend, handle)
}

/// Launches `broomie-gui` in deterministic headless agent-preview mode (`--snap`, `--tree`,
/// `--scene`, `--html`, `--script`) without acquiring `single_instance` or spawning OS/daemon I/O.
pub fn run_gui_headless_preview() -> ! {
    let mut spec = AppSpec::new(
        "broomie",
        (1280.0, 820.0),
        || crate::preview::build_standalone_preview_state("dashboard-dark"),
        view_gui,
    );
    spec.min_size = Some((960.0, 620.0));
    spec.scenes = &[
        ("default", |s| {
            crate::preview::apply_scene_preset(s, "dashboard-dark")
        }),
        ("dashboard-dark", |s| {
            crate::preview::apply_scene_preset(s, "dashboard-dark")
        }),
        ("dashboard-light", |s| {
            crate::preview::apply_scene_preset(s, "dashboard-light")
        }),
        ("dashboard-vi", |s| {
            crate::preview::apply_scene_preset(s, "dashboard-vi")
        }),
        ("cleaner", |s| {
            crate::preview::apply_scene_preset(s, "cleaner")
        }),
        ("dev-caches", |s| {
            crate::preview::apply_scene_preset(s, "dev-caches")
        }),
        ("disk", |s| crate::preview::apply_scene_preset(s, "disk")),
        ("recovery", |s| {
            crate::preview::apply_scene_preset(s, "recovery")
        }),
        ("monitor", |s| {
            crate::preview::apply_scene_preset(s, "monitor")
        }),
        ("agents", |s| {
            crate::preview::apply_scene_preset(s, "agents")
        }),
        ("apps", |s| crate::preview::apply_scene_preset(s, "apps")),
        ("optimize", |s| {
            crate::preview::apply_scene_preset(s, "optimize")
        }),
        ("settings", |s| {
            crate::preview::apply_scene_preset(s, "settings")
        }),
        ("update", |s| {
            crate::preview::apply_scene_preset(s, "update")
        }),
        ("about", |s| crate::preview::apply_scene_preset(s, "about")),
        ("logs", |s| crate::preview::apply_scene_preset(s, "logs")),
        ("narrow-960", |s| {
            crate::preview::apply_scene_preset(s, "narrow-960")
        }),
    ];

    App::new(spec)
        .app_id("dev.broomie.app")
        .titlebar(Titlebar::new(38.0))
        .tab_visits_controls(true)
        .run();
    std::process::exit(0);
}

/// Returns `true` when the GUI onboarding wizard has not yet been completed or skipped.
///
/// Crucially, this does NOT skip onboarding simply because `config.toml` already exists on disk
/// (for instance when a user ran the CLI or TUI first): it checks `gui_onboarding_completed` (and
/// honors legacy `onboarding_completed` so pre-v1.7 GUI users are not re-prompted).
pub(crate) fn should_auto_open_onboarding(
    _config_exists_on_disk: bool,
    config: &broomie_core::BroomieConfig,
) -> bool {
    !config.gui_onboarding_completed && !config.onboarding_completed
}

/// Returns `true` when window close should hide to the system tray rather than quit.
/// Always returns `false` while `quitting_for_update` is set so self-update teardown exits cleanly.
pub(crate) fn should_intercept_close_for_tray(
    minimize_to_tray: bool,
    has_tray: bool,
    quitting_for_update: bool,
) -> bool {
    !quitting_for_update && should_hide_to_tray(minimize_to_tray, has_tray)
}

/// Inspects `update_handoff.json` on healthy GUI boot, transitions `AppliedUnverified -> Confirmed`
/// once via [`broomie_core::update_handoff::confirm_post_update_boot`], and surfaces either the
/// "Updated to vX.Y.Z — What's New" toast or a rollback alert banner on [`HandoffState::RolledBack`].
pub(crate) fn apply_post_update_boot_outcome(
    gui: &mut GuiState,
    paths: &broomie_core::platform::StandardPaths,
) {
    use broomie_core::update_handoff::{
        HandoffState, confirm_post_update_boot, handoff_manifest_path, read_handoff_manifest,
    };

    let manifest_path = handoff_manifest_path(&paths.state_dir);
    let Ok(Some(manifest)) = read_handoff_manifest(&manifest_path) else {
        return;
    };
    let lang = gui.active_lang();
    match manifest.state {
        HandoffState::AppliedUnverified => {
            if let Err(err) = confirm_post_update_boot(&paths.state_dir) {
                tracing::warn!(%err, "failed confirming post-update boot in handoff manifest");
                return;
            }
            let ver = manifest.target_version.clone();
            let title = tr_fmt(
                lang,
                "gui_m.update.updated_whats_new_toast",
                &[("ver", &ver)],
            );
            gui.status_message = title.clone();
            gui.push_toast(
                crate::state::GuiToastLevel::Success,
                tr(lang, "nav.section.update"),
                title,
                None,
            );
        }
        HandoffState::RolledBack => {
            let ack_path = paths.state_dir.join("update_rollback_ack.txt");
            let stamp = manifest.updated_at_ms.to_string();
            let already_acked = std::fs::read_to_string(&ack_path)
                .map(|raw| raw.trim() == stamp)
                .unwrap_or(false);
            if already_acked {
                return;
            }
            drop(std::fs::create_dir_all(&paths.state_dir));
            drop(std::fs::write(&ack_path, stamp));
            let reason = manifest
                .failure_reason
                .clone()
                .unwrap_or_else(|| "post-launch health check failed".to_string());
            let body = tr_fmt(
                lang,
                "gui_m.update.rollback_alert_body",
                &[("ver", &manifest.target_version), ("reason", &reason)],
            );
            gui.post_update_rollback_banner = Some((
                manifest.previous_version.clone(),
                manifest.target_version.clone(),
                reason,
            ));
            gui.status_message = body.clone();
            gui.push_toast(
                crate::state::GuiToastLevel::Warn,
                tr(lang, "gui_m.update.rollback_alert_title"),
                body,
                None,
            );
        }
        HandoffState::PendingSwap | HandoffState::Confirmed => {}
    }
}

/// Launches the native GPU desktop UI wired to `backend` and an existing Tokio [`tokio::runtime::Handle`].
pub fn run_gui_with_handle(backend: Arc<dyn CoreBackend>, rt_handle: tokio::runtime::Handle) -> ! {
    if let Err(err) = rune::set_app_icon(EMBEDDED_APP_PNG.to_vec()) {
        tracing::debug!(%err, "unable to set runtime app icon");
    }

    let adapter = GuiAdapter::new(Arc::clone(&backend));
    let mut initial_gui = adapter.initial_state();
    let config_exists = backend.paths().broomie_config_path().exists();
    if should_auto_open_onboarding(config_exists, &initial_gui.config) {
        initial_gui.onboarding_open = true;
        initial_gui.onboarding_step = 0;
    }
    let initial_theme = BroomieTheme::resolve(initial_gui.config.theme, true);
    let home_dir = backend.paths().home;
    let last_diag_id = Arc::new(AtomicU64::new(global_diagnostics().latest_id()));

    let mut spec = AppSpec::new(
        "broomie",
        (1240.0, 820.0),
        || unreachable!("overridden by App::init"),
        view_app_state,
    );
    spec.min_size = Some((960.0, 620.0));
    spec.poll = Some(poll_app_state);
    spec.scenes = &[
        ("default", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "dashboard-dark")
        }),
        ("dashboard-dark", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "dashboard-dark")
        }),
        ("dashboard-light", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "dashboard-light")
        }),
        ("dashboard-vi", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "dashboard-vi")
        }),
        ("cleaner", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "cleaner")
        }),
        ("dev-caches", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "dev-caches")
        }),
        ("disk", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "disk")
        }),
        ("recovery", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "recovery")
        }),
        ("monitor", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "monitor")
        }),
        ("agents", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "agents")
        }),
        ("apps", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "apps")
        }),
        ("optimize", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "optimize")
        }),
        ("settings", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "settings")
        }),
        ("logs", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "logs")
        }),
        ("narrow-960", |s| {
            crate::preview::apply_scene_preset(&mut s.gui, "narrow-960")
        }),
    ];

    let app = App::new(spec)
        .app_id("dev.broomie.app")
        .titlebar(Titlebar::new(38.0))
        .tab_visits_controls(true)
        .color_scheme(initial_theme.color_scheme())
        .ambient_fps(30.0)
        .unfocused_fps(10.0)
        .keep_running()
        .on_key_capture(handle_global_key_capture)
        .on_popup_menu(|s: &mut RuneAppState, req: PopupMenuRequest, _tx| {
            s.popup_menu = Some(req);
        })
        .on_field_menu(|s: &mut RuneAppState, req: FieldMenuRequest, _tx| {
            s.field_menu = Some(req);
        })
        .on_visibility(|s: &mut RuneAppState, visible: bool, tx: &mut Tx| {
            s.window_visible = visible;
            s.sync_tray_menu();
            if visible {
                if s.gui.section == GuiSection::Monitor
                    && s.gui
                        .resources
                        .as_ref()
                        .is_some_and(|r| r.top_processes.is_empty())
                {
                    let _ = s.tasks.try_spawn_commands(
                        TaskSlot::MonitorTick,
                        vec![CoreCommand::SampleResources],
                        tasks::SpawnPolicy::IgnoreIfRunning,
                        &[],
                    );
                    s.sync_task_state();
                }
                sync_live_or_tray_wakes(s, tx, Instant::now());
            } else {
                tx.cancel_wake(WAKE_JOBS_DRAWER);
                tx.cancel_wake(WAKE_COMPLETED_NOTICE);
                sync_live_or_tray_wakes(s, tx, Instant::now());
            }
        })
        .on_reopen(
            |s: &mut RuneAppState, has_visible_windows: bool, tx: &mut Tx| {
                s.restore_window_on_reopen(has_visible_windows, tx)
            },
        )
        .on_quit(|s: &mut RuneAppState, _tx: &mut Tx| {
            s.cleanup_for_quit();
        })
        .on_quit_cleanup(
            Duration::from_millis(800),
            |s: &mut RuneAppState, cleanup, _tx: &mut Tx| {
                if s.quitting_for_update {
                    broomie_core::flush_pending_staging_drains();
                    cleanup.finish();
                    return;
                }
                let Some(ctrl) = s.backend.daemon_control() else {
                    s.rt_handle.spawn(async move {
                        let _cleanup_guard = cleanup;
                        drop(
                            tokio::task::spawn_blocking(broomie_core::flush_pending_staging_drains)
                                .await,
                        );
                    });
                    return;
                };
                s.rt_handle.spawn(async move {
                    let _cleanup_guard = cleanup;
                    drop(
                        tokio::time::timeout(
                            Duration::from_millis(450),
                            tokio::task::spawn_blocking(broomie_core::flush_pending_staging_drains),
                        )
                        .await,
                    );
                    if tokio::time::timeout(
                        Duration::from_millis(750),
                        broomie_core::shutdown_gui_managed_daemon_on_quit(
                            ctrl,
                            Duration::from_millis(600),
                        ),
                    )
                    .await
                    .is_err()
                    {
                        tracing::debug!("ephemeral GUI daemon teardown timed out during quit");
                    }
                });
            },
        )
        .on_close_request(|s: &mut RuneAppState, tx: &mut Tx| {
            if !s.quitting_for_update && s.gui.active_minimize_to_tray() {
                s.ensure_tray();
                if should_intercept_close_for_tray(
                    s.gui.active_minimize_to_tray(),
                    s.tray.is_some(),
                    s.quitting_for_update,
                ) {
                    s.window_visible = false;
                    s.sync_tray_menu();
                    tx.cancel_wake(WAKE_JOBS_DRAWER);
                    tx.cancel_wake(WAKE_COMPLETED_NOTICE);
                    sync_live_or_tray_wakes(s, tx, Instant::now());
                    return CloseResponse::Close;
                }
                tracing::warn!(
                    "minimize_to_tray is enabled but system tray is unavailable; quitting normally"
                );
            }
            s.cleanup_for_quit();
            tx.quit();
            CloseResponse::Close
        });

    let handle = app.handle();
    let init_handle = handle.clone();
    let ready_handle = handle.clone();
    let init_backend = Arc::clone(&backend);
    let init_rt = rt_handle.clone();
    let init_home = home_dir.clone();
    let init_diag = Arc::clone(&last_diag_id);

    let app = app
        .init(move || RuneAppState {
            gui: initial_gui,
            backend: Arc::clone(&init_backend),
            rt_handle: init_rt.clone(),
            tasks: GuiTaskManager::new(
                init_rt,
                Arc::clone(&init_backend),
                init_handle.clone(),
                init_diag,
            ),
            home_dir: init_home,
            tray: None,
            tray_rx: None,
            last_tray_fingerprint: None,
            window_visible: true,
            popup_menu: None,
            field_menu: None,
            last_live_poll: Instant::now(),
            last_tray_poll: Instant::now(),
            last_auto_fetched_snapshot: None,
            last_auto_fetched_source: None,
            force_update_detaching_gen: None,
            force_update_prep_gen: 0,
            quitting_for_update: false,
            tray_overlays: tray_overlay::TrayOverlays::default(),
            app_handle: init_handle,
        })
        .on_ready(move |_| {
            let ready_handle = ready_handle.clone();
            ready_handle.update(|state, tx| {
                state.ensure_tray();
                state
                    .tray_overlays
                    .ensure_prewarmed(&state.app_handle, &state.gui);
                state.start_daemon_pubsub_subscription();
                sync_live_or_tray_wakes(state, tx, Instant::now());
                let boot_paths = state.backend.paths();
                apply_post_update_boot_outcome(&mut state.gui, &boot_paths);
                let (slot, cmds) = build_dashboard_startup_hydration_commands();
                let _ = state.try_spawn_scan(slot, cmds, false);
                state.maybe_spawn_automatic_update_check(Instant::now());
                let cleanup_paths = state.backend.paths();
                state.rt_handle.spawn_blocking(move || {
                    let exe = std::env::current_exe().ok();
                    let _ = broomie_core::cleanup_stale_update_artifacts(
                        &cleanup_paths,
                        exe.as_deref(),
                    );
                });
                state.sync_task_state();
                state.refresh_daemon_jobs_async();
                tx.instant();
            });
        });

    app.run();
    std::process::exit(0);
}

#[cfg(test)]
mod m3_tests {
    use super::*;
    use broomie_core::platform::StandardPaths;
    use broomie_core::update_handoff::{
        HandoffState, UpdateHandoffManifest, handoff_manifest_path, read_handoff_manifest,
    };
    use broomie_core::{MockCoreBackend, UpdateMethod};

    fn test_manifest(state: HandoffState, failure_reason: Option<&str>) -> UpdateHandoffManifest {
        UpdateHandoffManifest {
            schema_version: 1,
            state,
            created_at_ms: 1_700_000_000_000,
            updated_at_ms: 1_700_000_005_000,
            parent_pid: 42_000,
            previous_version: "1.1.0".to_string(),
            target_version: "1.2.0".to_string(),
            sha256_verified: "abc123".to_string(),
            method: UpdateMethod::BinarySwap,
            staged_binary: std::path::PathBuf::from("/tmp/staged"),
            target_binary: std::path::PathBuf::from("/tmp/target"),
            backup_binary: None,
            relaunch_target: None,
            relaunch_args: vec!["--post-update-handoff".to_string()],
            sibling_cli_staged: None,
            sibling_cli_target: None,
            sibling_cli_backup: None,
            pending_msi: None,
            helper_binary_staged: None,
            helper_binary_target: None,
            macos_app_bundle: None,
            macos_launchctl_label: None,
            already_swapped: true,
            failure_reason: failure_reason.map(str::to_string),
        }
    }

    #[test]
    fn close_request_bypasses_hide_to_tray_when_quitting_for_update() {
        assert!(should_intercept_close_for_tray(true, true, false));
        assert!(!should_intercept_close_for_tray(true, true, true));
        assert!(!should_intercept_close_for_tray(false, true, false));
    }

    #[test]
    fn post_update_boot_confirms_once_and_displays_whats_new_toast() {
        let Ok(tmp) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let mut paths = StandardPaths::for_home(tmp.path().to_path_buf());
        paths.state_dir = tmp.path().to_path_buf();
        let mpath = handoff_manifest_path(&paths.state_dir);
        let Ok(json) =
            serde_json::to_string_pretty(&test_manifest(HandoffState::AppliedUnverified, None))
        else {
            panic!("serialize");
        };
        assert!(std::fs::write(&mpath, json).is_ok());

        let backend = MockCoreBackend::new();
        let mut gui = GuiState::new(backend.profile(), backend.config());
        apply_post_update_boot_outcome(&mut gui, &paths);
        assert_eq!(gui.toasts.len(), 1);
        assert!(gui.toasts[0].message.contains("1.2.0"));
        assert!(gui.post_update_rollback_banner.is_none());

        let Ok(Some(after)) = read_handoff_manifest(&mpath) else {
            panic!("read manifest");
        };
        assert_eq!(after.state, HandoffState::Confirmed);

        // Second boot on Confirmed manifest must NOT emit duplicate toast.
        gui.toasts.clear();
        apply_post_update_boot_outcome(&mut gui, &paths);
        assert!(gui.toasts.is_empty());
    }

    #[test]
    fn post_update_boot_surfaces_rollback_banner_once_per_stamp() {
        let Ok(tmp) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let mut paths = StandardPaths::for_home(tmp.path().to_path_buf());
        paths.state_dir = tmp.path().to_path_buf();
        let mpath = handoff_manifest_path(&paths.state_dir);
        let Ok(json) = serde_json::to_string_pretty(&test_manifest(
            HandoffState::RolledBack,
            Some("watchdog exit code 1"),
        )) else {
            panic!("serialize");
        };
        assert!(std::fs::write(&mpath, json).is_ok());

        let backend = MockCoreBackend::new();
        let mut gui = GuiState::new(backend.profile(), backend.config());
        apply_post_update_boot_outcome(&mut gui, &paths);
        assert_eq!(
            gui.post_update_rollback_banner
                .as_ref()
                .map(|b| b.1.as_str()),
            Some("1.2.0")
        );
        assert_eq!(gui.toasts.len(), 1);

        // Subsequent boot with same rollback timestamp skips duplicate alert.
        let mut gui2 = GuiState::new(backend.profile(), backend.config());
        apply_post_update_boot_outcome(&mut gui2, &paths);
        assert!(gui2.post_update_rollback_banner.is_none());
        assert!(gui2.toasts.is_empty());
    }
}
