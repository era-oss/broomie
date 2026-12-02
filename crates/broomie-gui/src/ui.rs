use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use broomie_core::CoreBackend;
use broomie_core::monitor::AgentState;
use rune::tok::{self, Theme, radius, type_};
use rune::{
    App, AppSpec, Color, Current, Cx, El, Env, Runtime, ScrollSpec, col, row, spacer, text,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::adapter::GuiAdapter;
use crate::error::GuiError;
use crate::state::{
    GuiSection, GuiState, format_activity, format_agent_state, format_bytes, format_os,
    format_rate, format_signed_bytes,
};

struct RefreshRequest {
    gen_id: u64,
    section: GuiSection,
    cancel: CancellationToken,
}

struct RefreshCoordinator {
    tx: mpsc::UnboundedSender<RefreshRequest>,
    latest_gen: Arc<AtomicU64>,
    active_cancel: Mutex<Option<CancellationToken>>,
}

impl RefreshCoordinator {
    fn new(tx: mpsc::UnboundedSender<RefreshRequest>, latest_gen: Arc<AtomicU64>) -> Self {
        Self {
            tx,
            latest_gen,
            active_cancel: Mutex::new(None),
        }
    }

    fn enqueue(&self, section: GuiSection) -> Result<u64, String> {
        let gen_id = self.latest_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let cancel = CancellationToken::new();
        if let Ok(mut guard) = self.active_cancel.lock()
            && let Some(prev) = guard.replace(cancel.clone())
        {
            prev.cancel();
        }
        self.tx
            .send(RefreshRequest {
                gen_id,
                section,
                cancel,
            })
            .map_err(|_| "GUI background worker is unavailable".to_string())?;
        Ok(gen_id)
    }
}

struct RuneAppState {
    gui: GuiState,
    coordinator: Arc<RefreshCoordinator>,
}

/// Pure Rune view function rendering [`GuiState`] directly (usable in headless [`Runtime`] tests).
pub fn view_gui(state: &GuiState, _cx: &mut Cx<GuiState>) -> El {
    render_gui_root(
        state,
        |section, s: &mut GuiState| {
            s.section = section;
            s.status_message = format!("Viewing {}", section.label());
        },
        |s: &mut GuiState| {
            s.status_message = format!("Refreshed {}", s.section.label());
        },
    )
}

/// Creates a headless [`rune::Runtime`] for testing [`GuiState`] rendering without a window server.
pub fn new_headless_runtime(state: GuiState, viewport: (f32, f32)) -> Runtime<GuiState> {
    Runtime::new(state, view_gui, viewport, Env::new(true, 1.0))
}

/// Launches the native GPU desktop UI powered by `anomalyco/rune` and wired to `backend`.
pub fn run_gui(backend: Arc<dyn CoreBackend>) -> ! {
    let adapter = Arc::new(GuiAdapter::new(Arc::clone(&backend)));
    let initial_gui = adapter.initial_state();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<RefreshRequest>();
    let latest_gen = Arc::new(AtomicU64::new(0));
    let coordinator = Arc::new(RefreshCoordinator::new(cmd_tx, Arc::clone(&latest_gen)));

    let spec = AppSpec::new(
        "broomie",
        (1180.0, 760.0),
        || unreachable!("overridden by App::init"),
        view_app_state,
    );
    let app = App::new(spec);
    let handle = app.handle();
    let startup_coordinator = Arc::clone(&coordinator);
    let worker_initial = initial_gui.clone();
    let worker_latest_gen = Arc::clone(&latest_gen);
    let worker_handle = handle.clone();
    let spawn_err_handle = handle.clone();

    if let Err(err) = std::thread::Builder::new()
        .name("broomie-gui-core".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    tracing::error!(%err, "failed to create tokio runtime for broomie-gui");
                    let msg = format!("Error: failed to initialize async runtime: {err}");
                    worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                        app_state.gui.busy = false;
                        app_state.gui.status_message = msg;
                    });
                    return;
                }
            };
            rt.block_on(async move {
                let mut shadow_state = worker_initial;
                while let Some(mut req) = cmd_rx.recv().await {
                    while let Ok(newer) = cmd_rx.try_recv() {
                        req.cancel.cancel();
                        req = newer;
                    }
                    if req.gen_id != worker_latest_gen.load(Ordering::SeqCst)
                        || req.cancel.is_cancelled()
                    {
                        continue;
                    }

                    match adapter
                        .refresh_section_cancellable(
                            &mut shadow_state,
                            req.section,
                            req.cancel.clone(),
                        )
                        .await
                    {
                        Ok(()) => shadow_state.busy = false,
                        Err(GuiError::Cancelled) => continue,
                        Err(err) => {
                            shadow_state.busy = false;
                            shadow_state.status_message = format!("Error: {err}");
                        }
                    }

                    if req.gen_id != worker_latest_gen.load(Ordering::SeqCst)
                        || req.cancel.is_cancelled()
                    {
                        continue;
                    }

                    let snapshot = shadow_state.clone();
                    let update_latest_gen = Arc::clone(&worker_latest_gen);
                    let req_gen = req.gen_id;
                    worker_handle.update(move |app_state: &mut RuneAppState, _tx| {
                        let current_section = app_state.gui.section;
                        let is_latest = req_gen == update_latest_gen.load(Ordering::SeqCst);
                        let current_busy = app_state.gui.busy;
                        let current_status = app_state.gui.status_message.clone();
                        app_state.gui = snapshot;
                        app_state.gui.section = current_section;
                        if !is_latest {
                            app_state.gui.busy = current_busy;
                            app_state.gui.status_message = current_status;
                        }
                    });
                }
            });
        })
    {
        tracing::error!(%err, "failed to spawn broomie-gui worker thread");
        let msg = format!("Error: failed to start GUI worker thread: {err}");
        spawn_err_handle.update(move |app_state: &mut RuneAppState, _tx| {
            app_state.gui.busy = false;
            app_state.gui.status_message = msg;
        });
    }

    app.init(move || RuneAppState {
        gui: initial_gui,
        coordinator,
    })
    .on_ready(move |_| {
        if let Err(err) = startup_coordinator.enqueue(GuiSection::Dashboard) {
            tracing::debug!(%err, "failed to enqueue initial dashboard refresh");
        }
    })
    .run();

    std::process::exit(0);
}

fn view_app_state(state: &RuneAppState, _cx: &mut Cx<RuneAppState>) -> El {
    render_gui_root(
        &state.gui,
        |section, s: &mut RuneAppState| {
            s.gui.section = section;
            s.gui.busy = true;
            s.gui.status_message = format!("Loading {}...", section.label());
            if let Err(msg) = s.coordinator.enqueue(section) {
                tracing::debug!(%msg, "gui command worker channel closed");
                s.gui.busy = false;
                s.gui.status_message = format!("Error: {msg}");
            }
        },
        |s: &mut RuneAppState| {
            let section = s.gui.section;
            s.gui.busy = true;
            s.gui.status_message = format!("Refreshing {}...", section.label());
            if let Err(msg) = s.coordinator.enqueue(section) {
                tracing::debug!(%msg, "gui command worker channel closed");
                s.gui.busy = false;
                s.gui.status_message = format!("Error: {msg}");
            }
        },
    )
}

fn render_gui_root<S: 'static>(
    state: &GuiState,
    on_nav: fn(GuiSection, &mut S),
    on_refresh: fn(&mut S),
) -> El {
    let t = tok::theme(true);
    let accent = tok::accent(0, true);

    let sidebar = render_sidebar(state, t, accent, on_nav);
    let main_pane = render_main_pane(state, t, accent, on_refresh);

    row()
        .key("broomie-root")
        .w_full()
        .h_full()
        .fill(t.bg)
        .child(sidebar)
        .child(main_pane)
}

fn render_sidebar<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    on_nav: fn(GuiSection, &mut S),
) -> El {
    let brand = col()
        .key("sidebar-brand")
        .gap(4.0)
        .pb(12.0)
        .child(
            text("broomie")
                .key("brand-title")
                .font(type_::TITLE)
                .color(t.text),
        )
        .child(
            text(format!(
                "{} • {}",
                format_os(&state.profile.os),
                state.profile.arch
            ))
            .key("platform-badge")
            .font(type_::LABEL)
            .color(t.text_secondary)
            .wrap(),
        );

    let mut nav_list = col()
        .key("sidebar-nav")
        .role("navigation")
        .label("Sections")
        .gap(6.0);

    for section in GuiSection::ALL {
        let active = state.section == section;
        let mut btn = row()
            .key(section.nav_key())
            .role("tab")
            .label(section.label())
            .focusable(true)
            .w_full()
            .h(36.0)
            .px(12.0)
            .center_y()
            .radius(radius::SM)
            .fill(if active { accent.alpha(0.18) } else { t.card })
            .border(1.0, if active { accent } else { t.card_border })
            .hover_fill(t.hover)
            .on_press(move |s: &mut S| on_nav(section, s))
            .child(
                text(section.label())
                    .key(format!("{}-label", section.nav_key()))
                    .font(type_::LABEL)
                    .color(if active { t.text } else { t.text_secondary }),
            );
        if active {
            btn = btn.current(Current::Page);
        }
        nav_list = nav_list.child(btn);
    }

    let status_text = if state.busy {
        format!("Working: {}", state.status_message)
    } else {
        state.status_message.clone()
    };

    let status_box = col()
        .key("status-bar")
        .role("status")
        .label(status_text.clone())
        .w_full()
        .padding(10.0)
        .radius(radius::SM)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(status_text)
                .key("status-text")
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        );

    col()
        .key("sidebar")
        .w(230.0)
        .h_full()
        .padding(16.0)
        .gap(10.0)
        .fill(t.control_track)
        .child(brand)
        .child(nav_list)
        .child(spacer())
        .child(status_box)
}

fn render_main_pane<S: 'static>(
    state: &GuiState,
    t: Theme,
    accent: Color,
    on_refresh: fn(&mut S),
) -> El {
    let header = row()
        .key("section-header")
        .w_full()
        .justify_between()
        .center_y()
        .pb(8.0)
        .child(
            text(state.section.label())
                .key("section-title")
                .font(type_::TITLE)
                .color(t.text),
        )
        .child(
            row()
                .key("action-refresh")
                .role("button")
                .label("Refresh")
                .focusable(true)
                .h(32.0)
                .px(14.0)
                .center_y()
                .radius(radius::SM)
                .fill(accent.alpha(0.2))
                .border(1.0, accent)
                .hover_fill(accent.alpha(0.3))
                .on_press(move |s: &mut S| on_refresh(s))
                .child(
                    text("Refresh")
                        .key("action-refresh-label")
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );

    let body_content = match state.section {
        GuiSection::Dashboard => render_dashboard(state, t, accent),
        GuiSection::Cleaner => render_cleaner(state, t),
        GuiSection::DevCaches => render_dev_caches(state, t),
        GuiSection::Monitor => render_monitor(state, t),
        GuiSection::Agents => render_agents(state, t),
        GuiSection::JunkRadar => render_junk_radar(state, t),
    };

    let scroll_body = body_content
        .key("section-body")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default());

    col()
        .key("main-content")
        .grow(1.0)
        .h_full()
        .min_h(0.0)
        .padding(20.0)
        .gap(12.0)
        .child(header)
        .child(scroll_body)
}

fn metric_card(key: &str, title: &str, value: String, detail: String, t: Theme) -> El {
    let a11y_label = format!("{title}: {value} ({detail})");
    col()
        .key(key)
        .role("region")
        .label(a11y_label)
        .grow(1.0)
        .min_h(88.0)
        .padding(14.0)
        .gap(6.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(title)
                .key(format!("{key}-title"))
                .font(type_::SECTION)
                .color(t.text_secondary),
        )
        .child(
            text(value)
                .key(format!("{key}-value"))
                .font(type_::TITLE)
                .color(t.text),
        )
        .child(
            text(detail)
                .key(format!("{key}-detail"))
                .font(type_::LABEL)
                .color(t.text_secondary)
                .wrap(),
        )
}

fn render_dashboard(state: &GuiState, t: Theme, accent: Color) -> El {
    let (reclaim_val, reclaim_detail) = match &state.scan_summary {
        Some(scan) => (
            format_bytes(scan.total_bytes),
            format!(
                "{} items ({} selected)",
                scan.items.len(),
                format_bytes(scan.selected_bytes)
            ),
        ),
        None => (
            "Not scanned".to_string(),
            "Run Cleaner or Dev Caches scan".to_string(),
        ),
    };

    let (cpu_ram_val, cpu_ram_detail) = match &state.resources {
        Some(res) => (
            format!("CPU {:.1}%", res.cpu_total_percent),
            format!(
                "RAM {} / {}",
                format_bytes(res.mem_used_bytes),
                format_bytes(res.mem_total_bytes)
            ),
        ),
        None => (
            "No sample".to_string(),
            "Awaiting resource telemetry".to_string(),
        ),
    };

    let (agents_val, agents_detail) = match &state.agents {
        Some(ag) => {
            let anomalies = ag.zombie_count + ag.orphan_count + ag.runaway_count;
            (
                format!("{} agents", ag.total_agents),
                format!(
                    "{} active, {} zombies, {} orphans, {} runaway ({anomalies} anomalies)",
                    ag.active_count, ag.zombie_count, ag.orphan_count, ag.runaway_count
                ),
            )
        }
        None => (
            "Not scanned".to_string(),
            "Awaiting coding agent scan".to_string(),
        ),
    };

    let (junk_val, junk_detail) = match &state.junk_report {
        Some(report) => (
            format_signed_bytes(report.total_growth_bytes),
            format!(
                "{} top writers, {} tracked directories",
                report.top_writers.len(),
                report.dir_growth.len()
            ),
        ),
        None => (
            "No report".to_string(),
            "Open Junk Radar to analyze growth".to_string(),
        ),
    };

    let metrics_row_1 = row()
        .key("dashboard-metrics")
        .w_full()
        .gap(12.0)
        .child(metric_card(
            "metric-reclaimable",
            "Reclaimable Space",
            reclaim_val,
            reclaim_detail,
            t,
        ))
        .child(metric_card(
            "metric-cpu-ram",
            "System Load",
            cpu_ram_val,
            cpu_ram_detail,
            t,
        ));

    let metrics_row_2 = row()
        .key("dashboard-metrics-secondary")
        .w_full()
        .gap(12.0)
        .child(metric_card(
            "metric-agents",
            "Coding Agents",
            agents_val,
            agents_detail,
            t,
        ))
        .child(metric_card(
            "metric-junk-growth",
            "Junk Radar Growth",
            junk_val,
            junk_detail,
            t,
        ));

    let host_summary = format!(
        "Host: {} • OS: {} ({}) • Privilege: {:?} • Default Profile: {:?}",
        state.profile.hostname,
        format_os(&state.profile.os),
        state.profile.arch,
        state.profile.privilege,
        state.config.default_profile
    );

    let platform_card = col()
        .key("dashboard-platform")
        .role("region")
        .label(host_summary.clone())
        .w_full()
        .padding(14.0)
        .gap(6.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, accent.alpha(0.35))
        .child(
            text("Environment & Safety")
                .key("dashboard-platform-title")
                .font(type_::SECTION)
                .color(t.text),
        )
        .child(
            text(host_summary)
                .key("dashboard-platform-detail")
                .font(type_::BODY)
                .color(t.text_secondary)
                .wrap(),
        )
        .child(
            text(format!(
                "Stale threshold: {}d • Toolchains: {} • Package managers: {}",
                state.config.idle_days,
                state.profile.toolchains.len(),
                state.profile.package_managers.len()
            ))
            .key("dashboard-platform-toolchains")
            .font(type_::LABEL)
            .color(t.text_secondary)
            .wrap(),
        );

    col()
        .gap(12.0)
        .child(metrics_row_1)
        .child(metrics_row_2)
        .child(platform_card)
}

fn render_cleaner(state: &GuiState, t: Theme) -> El {
    let items = state.cleaner_items();
    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let selected_bytes: u64 = items
        .iter()
        .filter(|i| i.selected_by_default)
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));

    let summary_label = format!(
        "Cleaner items: {} • Total {} • Selected {}",
        items.len(),
        format_bytes(total_bytes),
        format_bytes(selected_bytes)
    );

    let mut container = col().gap(10.0).child(
        col()
            .key("cleaner-summary")
            .role("region")
            .label(summary_label.clone())
            .w_full()
            .padding(12.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text(summary_label)
                    .key("cleaner-summary-text")
                    .font(type_::BODY)
                    .color(t.text),
            ),
    );

    if let Some(clean) = &state.clean_summary {
        let clean_msg = format!(
            "Last Clean ({:?}): {} freed ({} ok, {} skipped, {} failed)",
            clean.mode,
            format_bytes(clean.freed_bytes),
            clean.succeeded_count,
            clean.skipped_count,
            clean.failed_count
        );
        container = container.child(
            col()
                .key("clean-result")
                .role("status")
                .label(clean_msg.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(clean_msg)
                        .key("clean-result-text")
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                ),
        );
    }

    if items.is_empty() {
        return container.child(
            text("No cleaner items scanned yet.")
                .key("cleaner-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    }

    for (idx, item) in items.iter().enumerate() {
        let elev = if item.requires_elevation.is_some() {
            " [Elevation]"
        } else {
            ""
        };
        let meta = format!(
            "{:?} • {:?} • {}{}",
            item.category,
            item.risk,
            format_bytes(item.size_bytes),
            elev
        );
        let row_label = format!("{} ({meta})", item.label);
        container = container.child(
            col()
                .key(format!("cleaner-item-{idx}"))
                .role("listitem")
                .label(row_label)
                .w_full()
                .padding(12.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .child(
                            text(item.label.clone())
                                .key(format!("cleaner-item-{idx}-label"))
                                .font(type_::BODY)
                                .color(t.text),
                        )
                        .child(
                            text(meta)
                                .key(format!("cleaner-item-{idx}-meta"))
                                .font(type_::LABEL)
                                .color(t.text_secondary),
                        ),
                )
                .child(
                    text(item.path.to_string_lossy().into_owned())
                        .key(format!("cleaner-item-{idx}-path"))
                        .font(type_::MONO_CAPTION)
                        .color(t.text_secondary)
                        .wrap(),
                ),
        );
    }

    container
}

fn render_dev_caches(state: &GuiState, t: Theme) -> El {
    let items = state.dev_cache_items();
    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let summary_label = format!(
        "Developer & AI Caches: {} items • {} total",
        items.len(),
        format_bytes(total_bytes)
    );

    let mut container = col().gap(10.0).child(
        col()
            .key("dev-caches-summary")
            .role("region")
            .label(summary_label.clone())
            .w_full()
            .padding(12.0)
            .radius(radius::MD)
            .fill(t.card)
            .border(1.0, t.card_border)
            .child(
                text(summary_label)
                    .key("dev-caches-summary-text")
                    .font(type_::BODY)
                    .color(t.text),
            ),
    );

    if items.is_empty() {
        return container.child(
            text("No developer cache items scanned yet.")
                .key("dev-caches-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    }

    for (idx, item) in items.iter().enumerate() {
        let activity_tag = format_activity(item.activity.as_ref());
        let meta = format!(
            "{:?} • [{}] • {}",
            item.category,
            activity_tag,
            format_bytes(item.size_bytes)
        );
        let row_label = format!("{} ({meta})", item.label);
        container = container.child(
            col()
                .key(format!("dev-item-{idx}"))
                .role("listitem")
                .label(row_label)
                .w_full()
                .padding(12.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .child(
                            text(item.label.clone())
                                .key(format!("dev-item-{idx}-label"))
                                .font(type_::BODY)
                                .color(t.text),
                        )
                        .child(
                            text(meta)
                                .key(format!("dev-item-{idx}-meta"))
                                .font(type_::LABEL)
                                .color(t.text_secondary),
                        ),
                )
                .child(
                    text(item.path.to_string_lossy().into_owned())
                        .key(format!("dev-item-{idx}-path"))
                        .font(type_::MONO_CAPTION)
                        .color(t.text_secondary)
                        .wrap(),
                ),
        );
    }

    container
}

fn render_monitor(state: &GuiState, t: Theme) -> El {
    let Some(res) = &state.resources else {
        return col().gap(10.0).child(
            text("No resource snapshot available yet.")
                .key("monitor-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    };

    let top_row = row()
        .key("monitor-metrics")
        .w_full()
        .gap(12.0)
        .child(metric_card(
            "monitor-cpu",
            "CPU Usage",
            format!("{:.1}%", res.cpu_total_percent),
            format!(
                "{} cores • Load {:.2}, {:.2}, {:.2}",
                res.cpu_per_core.len(),
                res.load_avg[0],
                res.load_avg[1],
                res.load_avg[2]
            ),
            t,
        ))
        .child(metric_card(
            "monitor-ram",
            "Memory & Swap",
            format!(
                "{} / {}",
                format_bytes(res.mem_used_bytes),
                format_bytes(res.mem_total_bytes)
            ),
            format!(
                "Available {} • Swap {} / {}",
                format_bytes(res.mem_available_bytes),
                format_bytes(res.swap_used_bytes),
                format_bytes(res.swap_total_bytes)
            ),
            t,
        ))
        .child(metric_card(
            "monitor-net",
            "Network I/O",
            format!("RX {}", format_rate(res.net_rx_bytes_per_sec)),
            format!(
                "TX {} • Total RX {} / TX {}",
                format_rate(res.net_tx_bytes_per_sec),
                format_bytes(res.net_total_rx_bytes),
                format_bytes(res.net_total_tx_bytes)
            ),
            t,
        ));

    let temp_summary = match (
        res.cpu_temp_celsius,
        res.gpu_temp_celsius,
        res.gpu_usage_percent,
    ) {
        (Some(cpu_t), Some(gpu_t), Some(gpu_u)) => {
            format!("CPU {cpu_t:.1}°C • GPU {gpu_t:.1}°C ({gpu_u:.0}% load)")
        }
        (Some(cpu_t), _, _) => format!("CPU {cpu_t:.1}°C"),
        (_, Some(gpu_t), _) => format!("GPU {gpu_t:.1}°C"),
        _ => "Hardware temperature sensors unavailable".to_string(),
    };

    let temps_card = col()
        .key("monitor-temps")
        .role("region")
        .label(temp_summary.clone())
        .w_full()
        .padding(12.0)
        .radius(radius::SM)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(temp_summary)
                .key("monitor-temps-text")
                .font(type_::LABEL)
                .color(t.text_secondary),
        );

    let mut disks_col = col().key("monitor-disks").w_full().gap(6.0).child(
        text("Disks")
            .key("monitor-disks-title")
            .font(type_::SECTION)
            .color(t.text),
    );
    for (idx, disk) in res.disks.iter().enumerate() {
        let info = format!(
            "{} ({}) — {} free / {} total (R {}, W {})",
            disk.mount_point.to_string_lossy(),
            disk.name,
            format_bytes(disk.available_bytes),
            format_bytes(disk.total_bytes),
            format_rate(disk.read_bytes_per_sec),
            format_rate(disk.write_bytes_per_sec)
        );
        disks_col = disks_col.child(
            col()
                .key(format!("disk-{idx}"))
                .role("listitem")
                .label(info.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(info)
                        .key(format!("disk-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );
    }

    let mut procs_col = col().key("monitor-processes").w_full().gap(6.0).child(
        text("Top Processes")
            .key("monitor-processes-title")
            .font(type_::SECTION)
            .color(t.text),
    );
    for (idx, proc_entry) in res.top_processes.iter().enumerate() {
        let line = format!(
            "PID {} • {} — CPU {:.1}% • RAM {} • Write {}",
            proc_entry.pid,
            proc_entry.name,
            proc_entry.cpu_percent,
            format_bytes(proc_entry.mem_bytes),
            format_rate(proc_entry.disk_write_bytes_per_sec)
        );
        procs_col = procs_col.child(
            col()
                .key(format!("proc-{idx}"))
                .role("listitem")
                .label(line.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(line)
                        .key(format!("proc-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );
    }

    col()
        .gap(12.0)
        .child(top_row)
        .child(temps_card)
        .child(disks_col)
        .child(procs_col)
}

fn render_agents(state: &GuiState, t: Theme) -> El {
    let Some(snapshot) = &state.agents else {
        return col().gap(10.0).child(
            text("No coding agent snapshot available yet.")
                .key("agents-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    };

    let summary_text = format!(
        "Total: {} • Active: {} • Zombies: {} • Orphans: {} • Runaway: {}",
        snapshot.total_agents,
        snapshot.active_count,
        snapshot.zombie_count,
        snapshot.orphan_count,
        snapshot.runaway_count
    );

    let summary = col()
        .key("agents-summary")
        .role("region")
        .label(summary_text.clone())
        .w_full()
        .padding(12.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(summary_text)
                .key("agents-counts")
                .font(type_::BODY)
                .color(t.text),
        );

    let mut table = col().key("agents-table").w_full().gap(6.0);
    for row_data in state.flattened_agents() {
        let indent = "  ".repeat(row_data.depth);
        let branch = row_data
            .git_branch
            .as_deref()
            .map(|b| format!(" • git:{b}"))
            .unwrap_or_default();
        let ports = if row_data.listening_ports.is_empty() {
            String::new()
        } else {
            let port_list: Vec<String> = row_data
                .listening_ports
                .iter()
                .map(ToString::to_string)
                .collect();
            format!(" • ports:[{}]", port_list.join(","))
        };
        let state_label = format_agent_state(row_data.state);
        let state_color = match row_data.state {
            AgentState::Active => t.text,
            AgentState::TrueZombie | AgentState::OrphanedHelper | AgentState::Runaway => {
                tok::accent(3, true)
            }
        };
        let title = format!(
            "{indent}{} (PID {}, {}, {})",
            row_data.name, row_data.pid, row_data.harness_id, row_data.role_label
        );
        let metrics = format!(
            "[{state_label}] CPU {:.1}% • RAM {}{branch}{ports} — {}",
            row_data.cpu_percent,
            format_bytes(row_data.memory_bytes),
            row_data.reason
        );
        let a11y = format!("{title} {metrics}");
        table = table.child(
            col()
                .key(format!("agent-row-{}", row_data.pid))
                .role("row")
                .label(a11y)
                .w_full()
                .padding(12.0)
                .gap(4.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(title)
                        .key(format!("agent-row-{}-title", row_data.pid))
                        .font(type_::BODY)
                        .color(state_color),
                )
                .child(
                    text(metrics)
                        .key(format!("agent-row-{}-metrics", row_data.pid))
                        .font(type_::LABEL)
                        .color(t.text_secondary)
                        .wrap(),
                ),
        );
    }

    col().gap(12.0).child(summary).child(table)
}

fn render_junk_radar(state: &GuiState, t: Theme) -> El {
    let Some(report) = &state.junk_report else {
        return col().gap(10.0).child(
            text("No Junk Radar report generated yet.")
                .key("junk-empty")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    };

    let summary_text = format!(
        "Net directory growth: {} • Top writers: {} • Tracked dirs: {}",
        format_signed_bytes(report.total_growth_bytes),
        report.top_writers.len(),
        report.dir_growth.len()
    );

    let summary = col()
        .key("junk-summary")
        .role("region")
        .label(summary_text.clone())
        .w_full()
        .padding(12.0)
        .radius(radius::MD)
        .fill(t.card)
        .border(1.0, t.card_border)
        .child(
            text(summary_text)
                .key("junk-summary-text")
                .font(type_::BODY)
                .color(t.text),
        );

    let mut writers_col = col().key("junk-writers").w_full().gap(6.0).child(
        text("Top Disk Writers")
            .key("junk-writers-title")
            .font(type_::SECTION)
            .color(t.text),
    );
    for (idx, writer) in report.top_writers.iter().enumerate() {
        let line = format!(
            "{} ({}) — {} written • peak {} ({} samples)",
            writer.process_name,
            writer.app_group,
            format_bytes(writer.total_written_bytes),
            format_rate(writer.peak_rate_bytes_per_sec),
            writer.sample_count
        );
        writers_col = writers_col.child(
            col()
                .key(format!("writer-{idx}"))
                .role("listitem")
                .label(line.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(line)
                        .key(format!("writer-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text),
                ),
        );
    }

    let mut dirs_col = col().key("junk-dirs").w_full().gap(6.0).child(
        text("Hot Directory Growth")
            .key("junk-dirs-title")
            .font(type_::SECTION)
            .color(t.text),
    );
    for (idx, dir) in report.dir_growth.iter().enumerate() {
        let line = format!(
            "[{}] {} — {} -> {} ({})",
            dir.category,
            dir.dir_path,
            format_bytes(dir.baseline_bytes),
            format_bytes(dir.current_bytes),
            format_signed_bytes(dir.delta_bytes)
        );
        dirs_col = dirs_col.child(
            col()
                .key(format!("growth-dir-{idx}"))
                .role("listitem")
                .label(line.clone())
                .w_full()
                .padding(10.0)
                .radius(radius::SM)
                .fill(t.card)
                .border(1.0, t.card_border)
                .child(
                    text(line)
                        .key(format!("growth-dir-{idx}-text"))
                        .font(type_::LABEL)
                        .color(t.text)
                        .wrap(),
                ),
        );
    }

    col()
        .gap(12.0)
        .child(summary)
        .child(writers_col)
        .child(dirs_col)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_coordinator_increments_generation_and_cancels_prior_request() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let latest_gen = Arc::new(AtomicU64::new(0));
        let coordinator = RefreshCoordinator::new(tx, Arc::clone(&latest_gen));

        let g1 = coordinator.enqueue(GuiSection::Dashboard).expect("gen 1");
        let g2 = coordinator.enqueue(GuiSection::Monitor).expect("gen 2");
        assert_eq!(g1, 1);
        assert_eq!(g2, 2);
        assert_eq!(latest_gen.load(Ordering::SeqCst), 2);

        let r1 = rx.try_recv().expect("req 1");
        let r2 = rx.try_recv().expect("req 2");
        assert_eq!(r1.gen_id, 1);
        assert_eq!(r1.section, GuiSection::Dashboard);
        assert!(r1.cancel.is_cancelled());
        assert_eq!(r2.gen_id, 2);
        assert_eq!(r2.section, GuiSection::Monitor);
        assert!(!r2.cancel.is_cancelled());
    }
}
