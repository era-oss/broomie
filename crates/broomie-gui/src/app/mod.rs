//! Native GPU desktop application shell, multi-slot [`GuiTaskManager`], shared [`GuiAction`]
//! dispatcher, system tray integration, and headless test runtime.

mod dispatch;
mod tasks;
#[cfg(test)]
mod tests;
mod tray_poll;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use broomie_core::{
    CoreBackend, CoreCommand, DEFAULT_UPDATE_REPO, ThemeKind, UpdatePackage, global_diagnostics,
};
use broomie_i18n::tr;
use rune::{
    App, AppSpec, CloseResponse, Cx, El, Env, FieldMenuRequest, PopupMenuRequest, Runtime,
    ScrollSpec, Titlebar, Tx, col, el, row, spacer, text,
};
use rune_kit::shell::SplitView;
use rune_kit::{Button, ButtonVariant, ControlSize, glyphs};

use crate::adapter::GuiAdapter;
use crate::components::header::render_header;
use crate::components::modals::{OverlayMenuState, mount_global_overlays};
use crate::components::sidebar::render_sidebar;
use crate::components::toasts::render_toast_region;
use crate::state::{GuiAction, GuiSection, GuiState};
use crate::theme::BroomieTheme;
use crate::views;
use crate::widgets::GuiHost;
pub(crate) use dispatch::dispatch_headless;
use dispatch::dispatch_live;
use tasks::build_section_commands;
pub use tasks::{GuiTaskManager, TaskSlot};
pub use tray_poll::RuneAppState;
use tray_poll::{
    LIVE_POLL_INTERVAL, TRAY_POLL_INTERVAL, handle_global_key_capture, poll_app_state,
    should_hide_to_tray,
};

const EMBEDDED_APP_PNG: &[u8] = include_bytes!("../../../../assets/icons/broomie-256.png");

type ThemeCacheEntry = ((ThemeKind, bool), Arc<BroomieTheme>);

fn resolve_cached_theme(kind: ThemeKind, system_dark: bool) -> Arc<BroomieTheme> {
    thread_local! {
        static CACHE: std::cell::RefCell<Vec<ThemeCacheEntry>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some((_, theme)) = cache.iter().find(|(key, _)| *key == (kind, system_dark)) {
            return Arc::clone(theme);
        }
        let theme = Arc::new(BroomieTheme::resolve(kind, system_dark));
        if cache.len() >= 16 {
            cache.clear();
        }
        cache.push(((kind, system_dark), Arc::clone(&theme)));
        theme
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
    let theme_arc = resolve_cached_theme(active_theme_kind, cx.system_dark());
    let theme = &*theme_arc;
    let k = &theme.kit;

    let mut layer = Vec::new();
    let sidebar_el = render_sidebar(gui, theme, active_lang, dispatch);
    let header_el = render_header(gui, theme, active_lang, cx, dispatch);
    let content_el = views::render_active_section(host, gui, theme, cx, &mut layer, dispatch);

    let mut main_pane = col()
        .key("main-pane")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(header_el);

    if let Some(upd) = &gui.update_check
        && upd.update_available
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
        let banner = row()
            .key("update-available-banner")
            .role("status")
            .label(banner_text.clone())
            .w_full()
            .px(16.0)
            .py(8.0)
            .gap(10.0)
            .center_y()
            .fill(k.c.info.bg)
            .border(1.0, k.c.info.border)
            .child(
                text(banner_text)
                    .font(k.ty.small_medium)
                    .color(k.c.info.fg)
                    .a11y_hidden(),
            )
            .child(spacer())
            .child(
                Button::new(tr(active_lang, "update.banner_action"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::Navigate(GuiSection::Update));
                    })
                    .build(k)
                    .key("update-banner-open-btn"),
            )
            .child(
                Button::new("Dismiss")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .icon(&glyphs::CLOSE)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissUpdateBanner);
                    })
                    .build(k)
                    .key("update-banner-dismiss-btn"),
            );
        main_pane = main_pane.child(banner);
    }

    let main_pane = main_pane.child(
        col()
            .key("main-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .padding(16.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(content_el),
    );

    let shell = SplitView::new(main_pane)
        .sidebar(
            &gui.widgets.sidebar_pane,
            |s: &mut S| &mut s.gui_mut().widgets.sidebar_pane,
            sidebar_el,
        )
        .titlebar_inset(cx.titlebar_inset())
        .flat_main(true)
        .reduced_motion(cx.is_reduced_motion())
        .build(k);

    mount_global_overlays(
        gui,
        theme,
        active_lang,
        OverlayMenuState {
            popup_menu,
            field_menu,
            on_close_popup,
            on_close_field,
        },
        &mut layer,
        dispatch,
    );

    if let Some(toast_overlay) = render_toast_region(gui, theme, active_lang, dispatch) {
        layer.push(toast_overlay);
    }

    rune_kit::root(el().w_full().h_full().fill(k.c.bg_base).child(shell), layer)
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

/// Launches the native GPU desktop UI wired to `backend` and an existing Tokio [`tokio::runtime::Handle`].
pub fn run_gui_with_handle(backend: Arc<dyn CoreBackend>, rt_handle: tokio::runtime::Handle) -> ! {
    if let Err(err) = rune::set_app_icon(EMBEDDED_APP_PNG.to_vec()) {
        tracing::debug!(%err, "unable to set runtime app icon");
    }

    let adapter = GuiAdapter::new(Arc::clone(&backend));
    let initial_gui = adapter.initial_state();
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

    let app = App::new(spec)
        .app_id("dev.broomie.app")
        .titlebar(Titlebar::new(38.0))
        .tab_visits_controls(true)
        .color_scheme(initial_theme.color_scheme())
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
                tx.wake_after(LIVE_POLL_INTERVAL);
            }
        })
        .on_close_request(|s: &mut RuneAppState, tx: &mut Tx| {
            if s.gui.active_minimize_to_tray() {
                s.ensure_tray();
                if should_hide_to_tray(s.gui.active_minimize_to_tray(), s.tray.is_some()) {
                    s.window_visible = false;
                    s.sync_tray_menu();
                    tx.wake_after(TRAY_POLL_INTERVAL);
                    return CloseResponse::Close;
                }
                tracing::warn!(
                    "minimize_to_tray is enabled but system tray is unavailable; quitting normally"
                );
            }
            s.tray = None;
            s.last_tray_fingerprint = None;
            tx.quit();
            CloseResponse::Close
        });

    let handle = app.handle();
    let init_handle = handle.clone();
    let init_backend = Arc::clone(&backend);
    let init_rt = rt_handle.clone();
    let init_home = home_dir.clone();
    let init_diag = Arc::clone(&last_diag_id);

    let app = app.init(move || {
        let mut state = RuneAppState {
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
            app_handle: init_handle,
        };
        state.ensure_tray();
        let (slot, cmds) =
            build_section_commands(&state.gui, &state.home_dir, GuiSection::Dashboard);
        state.gui.busy = true;
        state.spawn_commands(slot, cmds);
        state.spawn_command(
            TaskSlot::Update,
            CoreCommand::CheckUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Gui,
                force: false,
            },
        );
        state.gui.update_checking = true;
        state.gui.active_slot_count = state.tasks.active_count();
        state
    });

    app.run();
    std::process::exit(0);
}
