//! Collapsible Right-Hand `SplitView::inspector` contextual detail pane (`⌥⌘I` / `Ctrl+Alt+I`).
//!
//! Displays rich, wrap-safe details and direct actions for the currently selected item in
//! Apps Uninstaller, Cleaner, Coding Agents, Space Lens (Collector Basket), Optimize, and Logs.

use broomie_core::cleaners::CleanMethod;
use broomie_core::monitor::{AgentRole, AgentState, ReapAction};
use broomie_core::{Language, OptimizationAction, format_bug_report};
use broomie_i18n::tr;
use rune::{El, ScrollSpec, Tx, col, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, ScrollBar, Switch, glyphs};

use crate::components::inspector::{
    copyable_command_box, deletion_mode_bar, empty_state, h_divider, kv_row, neutral_badge,
    risk_badge, status_pill,
};
use crate::state::{
    GuiAction, GuiSection, GuiState, format_agent_role, format_agent_state, format_bytes,
    format_cleaner_category, format_deletion_mode, format_optimization_category,
    format_optimization_risk, format_remnant_kind,
};
use crate::theme::BroomieTheme;
use crate::widgets::GuiHost;

/// Renders the contextual right-hand inspector body for the active [`GuiSection`].
pub fn render_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;

    let (title, body) = match state.section {
        GuiSection::AppsStartup => (
            match lang {
                Language::En => "App Details",
                Language::Vi => "Chi tiết ứng dụng",
            },
            render_app_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Cleaner => (
            match lang {
                Language::En => "Item Details",
                Language::Vi => "Chi tiết mục dọn",
            },
            render_cleaner_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Agents => (
            match lang {
                Language::En => "Agent Process",
                Language::Vi => "Tiến trình Agent",
            },
            render_agent_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Disk => (
            match lang {
                Language::En => "Collector Basket",
                Language::Vi => "Giỏ dọn dẹp",
            },
            render_disk_basket_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Optimize => (
            match lang {
                Language::En => "Recommendation",
                Language::Vi => "Chi tiết tối ưu",
            },
            render_optimize_inspector(state, theme, lang, dispatch),
        ),
        GuiSection::Logs => (
            match lang {
                Language::En => "Diagnostic Detail",
                Language::Vi => "Chi tiết nhật ký",
            },
            render_log_inspector(state, theme, lang, dispatch),
        ),
        _ => (
            match lang {
                Language::En => "Inspector",
                Language::Vi => "Chi tiết",
            },
            empty_state(
                theme,
                "inspector-empty-generic",
                match lang {
                    Language::En => "Select an item",
                    Language::Vi => "Chọn một mục",
                },
                match lang {
                    Language::En => {
                        "Click any row to inspect metadata, size breakdown, and safe actions."
                    }
                    Language::Vi => {
                        "Bấm vào một dòng bất kỳ để xem thông tin chi tiết và thao tác an toàn."
                    }
                },
            ),
        ),
    };

    col()
        .key("right-inspector-pane")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_deep)
        .child(
            row()
                .w_full()
                .h(48.0)
                .px(16.0)
                .center_y()
                .child(text(title).font(theme.ty_section).color(k.c.text_base))
                .child(spacer())
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleInspector);
                        })
                        .build(k)
                        .label("Close inspector")
                        .key("inspector-close-btn"),
                ),
        )
        .child(h_divider(theme))
        .child(
            col()
                .key("inspector-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .padding(14.0)
                .gap(12.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(body)
                .scroll_bar(k)
                .clip_fade(0.0, 6.0, 0.0, 12.0),
        )
}

fn render_app_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(app) = state.selected_installed_app() else {
        return empty_state(
            theme,
            "inspector-app-empty",
            match lang {
                Language::En => "No App Selected",
                Language::Vi => "Chưa chọn ứng dụng",
            },
            match lang {
                Language::En => {
                    "Pick an installed application to view its footprint, remnants, and uninstall options."
                }
                Language::Vi => {
                    "Chọn một ứng dụng để xem dung lượng, tàn dư và tùy chọn gỡ cài đặt."
                }
            },
        );
    };

    let remnants = state.remnants_for_app(app);
    let app_size = app.estimated_size_bytes.unwrap_or(0);
    let remnants_size: u64 = remnants
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
    let total_footprint = app_size.saturating_add(remnants_size);
    let installed_str = app
        .installed_at
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "—".to_string());

    let is_system_app = app.is_system_app();
    let system_reason = app.system_app_reason();

    let mut title_col = col()
        .gap(4.0)
        .child(
            text(&app.name)
                .font(theme.ty_page_title)
                .color(k.c.text_base)
                .wrap(),
        )
        .child(
            text(&app.identifier)
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .wrap(),
        );
    if is_system_app {
        title_col = title_col.child(
            status_pill(
                theme,
                tr(lang, "gui.apps.system_app_badge"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key("inspector-app-system-badge"),
        );
    }

    let mut content = col().w_full().min_w(0.0).gap(10.0).child(title_col);

    if is_system_app {
        let detail = match system_reason {
            Some(reason) => format!(
                "'{}' {} ({reason})",
                app.name,
                tr(lang, "gui.apps.system_app_warning_body")
            ),
            None => format!(
                "'{}' {}",
                app.name,
                tr(lang, "gui.apps.system_app_warning_body")
            ),
        };
        content = content.child(crate::components::inspector::callout_banner(
            theme,
            "inspector-app-system-warning",
            tr(lang, "gui.apps.system_app_warning_title"),
            detail,
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ));
    }

    content = content
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    col()
                        .grow(1.0)
                        .padding(10.0)
                        .gap(2.0)
                        .radius(k.radius.md)
                        .fill(k.c.layer_01)
                        .border(1.0, k.c.border_weak)
                        .child(text("App").font(k.ty.small).color(k.c.text_muted))
                        .child(
                            text(format_bytes(app_size))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_accent),
                        ),
                )
                .child(
                    col()
                        .grow(1.0)
                        .padding(10.0)
                        .gap(2.0)
                        .radius(k.radius.md)
                        .fill(k.c.layer_01)
                        .border(1.0, k.c.border_weak)
                        .child(text("Total").font(k.ty.small).color(k.c.text_muted))
                        .child(
                            text(format_bytes(total_footprint))
                                .font(theme.ty_mono_num)
                                .color(k.c.text_base),
                        ),
                ),
        )
        .child(h_divider(theme))
        .child(kv_row(theme, "Source", format!("{:?}", app.source), false))
        .child(kv_row(
            theme,
            "Version",
            app.version.as_deref().unwrap_or("—"),
            true,
        ))
        .child(kv_row(theme, "Installed", installed_str, true))
        .child(kv_row(
            theme,
            "Remnants",
            format!(
                "{} item(s) · {}",
                remnants.len(),
                format_bytes(remnants_size)
            ),
            true,
        ))
        .child(kv_row(
            theme,
            "Path",
            app.install_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(h_divider(theme))
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
            dispatch,
        ))
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    text(tr(lang, "gui.apps.keep_personal_data"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(
                    Switch::new(state.uninstall_keep_data)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleUninstallKeepData);
                        })
                        .build(k)
                        .label(tr(lang, "gui.apps.keep_personal_data"))
                        .key("apps-keep-personal-data"),
                ),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .justify_between()
                .child(
                    text(tr(lang, "gui.apps.remnants_only"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                )
                .child(
                    Switch::new(state.uninstall_remnants_only)
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleUninstallRemnantsOnly);
                        })
                        .build(k)
                        .label(tr(lang, "gui.apps.remnants_only"))
                        .key("apps-remnants-only"),
                ),
        )
        .child({
            let mut btns = col()
                .w_full()
                .gap(6.0)
                .child(
                    Button::new(if state.uninstall_remnants_only {
                        tr(lang, "gui.apps.remove_remnants")
                    } else {
                        tr(lang, "gui.apps.uninstall_app")
                    })
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Regular)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestUninstallApp);
                    })
                    .build(k)
                    .w_full()
                    .key("apps-uninstall-btn"),
                )
                .child(
                    Button::new(tr(lang, "apps.factory_reset"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanAppFactoryReset);
                        })
                        .build(k)
                        .w_full()
                        .key("apps-factory-reset-btn"),
                );
            if let Some(inst_path) = app.install_path.clone() {
                btns = btns.child(
                    Button::new(tr(lang, "apps.forced_uninstall"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ScanForcedUninstall(inst_path.clone()));
                        })
                        .build(k)
                        .w_full()
                        .key("apps-forced-uninstall-btn"),
                );
            }
            btns
        });

    if let Some((reset_app, reset_remnants)) = &state.factory_reset_preview
        && reset_app.identifier == app.identifier
    {
        let mut fcol = col().key("app-factory-reset-card").w_full().gap(6.0).child(
            text(format!(
                "{} ({} remnant(s))",
                tr(lang, "apps.factory_reset"),
                reset_remnants.len()
            ))
            .font(k.ty.small_medium)
            .color(k.c.warning.fg),
        );
        for (ri, rem) in reset_remnants.iter().take(6).enumerate() {
            fcol = fcol.child(
                row()
                    .key(format!("factory-reset-remnant-{ri}"))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(neutral_badge(theme, format_remnant_kind(rem.kind)))
                    .child(
                        text(rem.path.display().to_string())
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0),
                    ),
            );
        }
        fcol = fcol.child(
            Button::new(tr(lang, "apps.sentinel_clean_leftovers"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(reset_remnants.is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanFactoryResetRemnants);
                })
                .build(k)
                .w_full()
                .key("apps-factory-reset-clean-btn"),
        );
        content = content.child(h_divider(theme)).child(fcol);
    }

    if let Some((_target_path, forced_remnants)) = &state.forced_uninstall_preview {
        let mut fcol = col()
            .key("app-forced-uninstall-card")
            .w_full()
            .gap(6.0)
            .child(
                text(format!(
                    "{} ({} remnant(s))",
                    tr(lang, "apps.forced_uninstall"),
                    forced_remnants.len()
                ))
                .font(k.ty.small_medium)
                .color(k.c.danger.fg),
            )
            .child(
                Button::new(tr(lang, "apps.sentinel_clean_leftovers"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .disabled(forced_remnants.is_empty())
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::RequestCleanForcedUninstallRemnants);
                    })
                    .build(k)
                    .w_full()
                    .key("apps-forced-uninstall-clean-btn"),
            );
        for (ri, rem) in forced_remnants.iter().take(6).enumerate() {
            fcol = fcol.child(
                text(rem.path.display().to_string())
                    .key(format!("forced-uninstall-remnant-{ri}"))
                    .font(k.ty.mono)
                    .color(k.c.text_muted)
                    .truncate(),
            );
        }
        content = content.child(h_divider(theme)).child(fcol);
    }

    let mut rem_col = col().key("app-remnants-card").w_full().gap(4.0).child(
        text(format!("Correlated Remnants ({})", remnants.len()))
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
    );
    if remnants.is_empty() {
        rem_col = rem_col.child(
            text("No correlated leftover caches, config, or LaunchAgent remnants detected.")
                .font(k.ty.small)
                .color(k.c.text_faint)
                .wrap(),
        );
    } else {
        for (ri, rem) in remnants.iter().take(8).enumerate() {
            rem_col = rem_col.child(
                row()
                    .key(format!("app-remnant-{ri}"))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(rem.path.display().to_string())
                            .font(k.ty.mono)
                            .color(k.c.text_base)
                            .truncate()
                            .grow(1.0),
                    )
                    .child(
                        text(format_bytes(rem.size_bytes))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    ),
            );
        }
    }
    content = content.child(h_divider(theme)).child(rem_col);

    if let Some((ref_app, refs, warning)) = &state.last_uninstall_refs {
        let mut ref_col = col()
            .key("app-uninstall-refs-card")
            .w_full()
            .gap(6.0)
            .child(
                text(format!("Post-Uninstall References ({ref_app})"))
                    .font(k.ty.small_medium)
                    .color(k.c.warning.fg),
            );
        if let Some(warn_msg) = warning {
            ref_col = ref_col.child(
                row()
                    .key("app-official-uninstaller-warning")
                    .role("alert")
                    .label(warn_msg.clone())
                    .w_full()
                    .padding(8.0)
                    .radius(k.radius.sm)
                    .fill(k.c.warning.bg)
                    .border(1.0, k.c.warning.border)
                    .child(
                        text(warn_msg)
                            .font(k.ty.small)
                            .color(k.c.warning.fg)
                            .wrap()
                            .w_full(),
                    ),
            );
        }
        for (ci, cfg_ref) in refs.iter().take(6).enumerate() {
            ref_col = ref_col.child(
                text(format!(
                    "{}:{} ({})",
                    cfg_ref.file.display(),
                    cfg_ref.line,
                    cfg_ref.matched_token
                ))
                .key(format!("app-config-ref-{ci}"))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .truncate(),
            );
        }
        content = content.child(h_divider(theme)).child(ref_col);
    }

    content.key("app-inspector")
}

fn render_cleaner_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let items = state.filtered_cleaner_items();
    let focused = items
        .iter()
        .find(|i| state.selected_clean_ids.contains(&i.id))
        .or_else(|| items.first());

    let Some(item) = focused else {
        return empty_state(
            theme,
            "inspector-cleaner-empty",
            match lang {
                Language::En => "No Item Selected",
                Language::Vi => "Chưa chọn mục dọn",
            },
            match lang {
                Language::En => {
                    "Select any scan item to inspect its path, risk level, and clean method."
                }
                Language::Vi => {
                    "Chọn một mục quét để xem đường dẫn, mức rủi ro và phương thức dọn."
                }
            },
        );
    };

    let mut content = col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(&item.label)
                        .font(theme.ty_section)
                        .color(k.c.text_base)
                        .wrap()
                        .grow(1.0),
                )
                .child(risk_badge(theme, item.risk)),
        )
        .child(kv_row(theme, "Cleaner", &item.cleaner_id, true))
        .child(kv_row(theme, "Path", item.path.display().to_string(), true))
        .child(kv_row(theme, "Size", format_bytes(item.size_bytes), true))
        .child(kv_row(theme, "Files", item.file_count.to_string(), true))
        .child(kv_row(
            theme,
            "Category",
            format_cleaner_category(item.category),
            false,
        ))
        .child(kv_row(theme, "Method", format!("{:?}", item.method), false))
        .child(kv_row(
            theme,
            "Mode",
            format_deletion_mode(state.deletion_mode),
            false,
        ));

    if !item.active_pids.is_empty() {
        let pids = item
            .active_pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        content = content.child(status_pill(
            theme,
            format!("Locked by active PID(s): {pids}"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
        ));
    }

    if let Some(plan) = &item.requires_elevation {
        content = content
            .child(kv_row(theme, "Elevation Reason", &plan.description, false))
            .child(copyable_command_box(
                theme,
                "cleaner-inspector-elevate-cmd",
                &plan.command,
                "Elevated command copied",
                dispatch,
            ));
    }

    if matches!(item.method, CleanMethod::CloudDehydrate) {
        content = content.child(status_pill(
            theme,
            tr(lang, "cloud.dehydrate"),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
        ));
    }

    if let Some(notes) = &item.notes {
        content = content.child(kv_row(theme, "Notes", notes, false));
    }
    content.key("cleaner-inspector")
}

fn render_agent_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(node) = state.selected_agent_node() else {
        return empty_state(
            theme,
            "inspector-agent-empty",
            match lang {
                Language::En => "No Agent Selected",
                Language::Vi => "Chưa chọn Agent",
            },
            match lang {
                Language::En => {
                    "Select a coding agent process to inspect PID, Git worktree, ports, and safe reap actions."
                }
                Language::Vi => {
                    "Chọn một tiến trình coding agent để xem PID, nhánh Git, cổng và thao tác xử lý."
                }
            },
        );
    };

    let pid = node.pid;
    let role_str = match node.role {
        AgentRole::AcpAdapter => tr(lang, "agents.role_acp"),
        AgentRole::SandboxRuntime => tr(lang, "agents.role_sandbox"),
        AgentRole::AgentDaemon => tr(lang, "agents.role_daemon"),
        other => format_agent_role(other),
    };

    let state_fg = theme.agent_state_color(node.state);
    let (state_bg, state_border) = match node.state {
        AgentState::Active => (k.c.success.bg, k.c.success.border),
        AgentState::TrueZombie | AgentState::OrphanedHelper => (k.c.warning.bg, k.c.warning.border),
        AgentState::Runaway => (k.c.danger.bg, k.c.danger.border),
    };

    let mut header_row = row()
        .w_full()
        .gap(6.0)
        .center_y()
        .flex_wrap()
        .child(
            text(format!("{} ({})", node.name, node.pid))
                .font(theme.ty_section)
                .color(k.c.text_base)
                .truncate()
                .grow(1.0),
        )
        .child(status_pill(
            theme,
            format_agent_state(node.state),
            state_fg,
            state_bg,
            state_border,
        ));
    if matches!(
        node.role,
        AgentRole::AcpAdapter | AgentRole::SandboxRuntime | AgentRole::AgentDaemon
    ) {
        header_row = header_row.child(
            status_pill(theme, role_str, k.c.info.fg, k.c.info.bg, k.c.info.border)
                .key("agent-inspector-role-badge"),
        );
    }

    col()
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(header_row)
        .child(kv_row(theme, "Harness", &node.harness_id, false))
        .child(kv_row(theme, "Role", role_str, false))
        .child(kv_row(
            theme,
            "PID / PPID",
            format!(
                "{} / {}",
                node.pid,
                node.ppid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "—".to_string())
            ),
            true,
        ))
        .child(kv_row(
            theme,
            "CPU / RAM",
            format!(
                "{:.1}% · {}",
                node.cpu_percent,
                format_bytes(node.memory_bytes)
            ),
            true,
        ))
        .child(kv_row(
            theme,
            "CWD",
            node.cwd
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".to_string()),
            true,
        ))
        .child(kv_row(
            theme,
            "Git",
            node.git_branch.as_deref().unwrap_or("—"),
            true,
        ))
        .child(kv_row(
            theme,
            "Ports",
            if node.listening_ports.is_empty() {
                "—".to_string()
            } else {
                node.listening_ports
                    .iter()
                    .map(|p| format!(":{p}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            true,
        ))
        .child(kv_row(theme, "Reason", &node.reason, false))
        .child(h_divider(theme))
        .child({
            let mut btns = col()
                .w_full()
                .gap(6.0)
                .child(
                    Button::new(tr(lang, "gui.agents.graceful_kill"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::GracefulKill { pid },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-graceful-kill-btn"),
                )
                .child(
                    Button::new(tr(lang, "gui.agents.force_tree_kill"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::ForceTreeKill { pid },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-force-kill-btn"),
                );
            if let Some(parent_pid) = node.ppid {
                btns = btns.child(
                    Button::new(tr(lang, "gui.agents.reap_zombie_parent"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(node.state != AgentState::TrueZombie)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestReapAgents {
                                    action: ReapAction::ReapZombieParent {
                                        zombie_pid: pid,
                                        parent_pid,
                                        force_parent_kill: false,
                                    },
                                    dry_run: false,
                                },
                            );
                        })
                        .build(k)
                        .w_full()
                        .key("agent-reap-zombie-parent-btn"),
                );
            }
            btns.child(
                Button::new(tr(lang, "gui.agents.dry_run_signal"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::RequestReapAgents {
                                action: ReapAction::GracefulKill { pid },
                                dry_run: true,
                            },
                        );
                    })
                    .build(k)
                    .w_full()
                    .key("agent-dry-run-btn"),
            )
        })
        .key("agent-inspector")
}

fn render_disk_basket_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let basket = &state.collector_basket;
    let items = basket.items();
    if items.is_empty() {
        return empty_state(
            theme,
            "inspector-basket-empty",
            match lang {
                Language::En => "Collector Basket Empty",
                Language::Vi => "Giỏ dọn dẹp đang trống",
            },
            match lang {
                Language::En => {
                    "Stage heavy folders or files from Space Lens into this basket to clean them together safely."
                }
                Language::Vi => {
                    "Đưa thư mục hoặc tệp nặng từ Space Lens vào giỏ để dọn hàng loạt an toàn."
                }
            },
        );
    }

    let mut list = col().w_full().min_w(0.0).gap(8.0).child(
        row()
            .w_full()
            .center_y()
            .justify_between()
            .child(neutral_badge(theme, format!("{} item(s)", items.len())))
            .child(
                text(format_bytes(basket.total_bytes()))
                    .font(theme.ty_mono_num)
                    .color(k.c.text_accent),
            ),
    );

    for item in items.iter().take(12) {
        let rm_path = item.path.clone();
        list = list.child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .child(
                    text(item.path.display().to_string())
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0),
                )
                .child(
                    text(format_bytes(item.size_bytes))
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                )
                .child(
                    Button::new("")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&glyphs::CLOSE)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RemoveFromCollectorBasket(rm_path.clone()));
                        })
                        .build(k),
                ),
        );
    }

    list.child(h_divider(theme))
        .child(deletion_mode_bar(
            theme,
            lang,
            state.deletion_mode,
            dispatch,
        ))
        .child(
            row()
                .w_full()
                .gap(6.0)
                .child(
                    Button::new("Clear")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ClearCollectorBasket);
                        })
                        .build(k),
                )
                .child(
                    Button::new("Clean Basket")
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanCollectorBasket);
                        })
                        .build(k)
                        .grow(1.0),
                ),
        )
}

fn render_optimize_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(opt) = state.selected_optimization() else {
        return empty_state(
            theme,
            "inspector-opt-empty",
            match lang {
                Language::En => "No Rule Selected",
                Language::Vi => "Chưa chọn quy tắc",
            },
            match lang {
                Language::En => {
                    "Select an optimization rule to review evidence, expected outcome, and rollback instructions."
                }
                Language::Vi => {
                    "Chọn một đề xuất tối ưu để xem nguyên nhân, kết quả kỳ vọng và cách hoàn tác."
                }
            },
        );
    };

    let mut content = col()
        .key("opt-detail")
        .w_full()
        .min_w(0.0)
        .gap(10.0)
        .child(
            text(&opt.title)
                .font(theme.ty_section)
                .color(k.c.text_base)
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .child(neutral_badge(
                    theme,
                    format_optimization_category(opt.category),
                ))
                .child(neutral_badge(theme, format_optimization_risk(opt.risk)))
                .child(neutral_badge(
                    theme,
                    if opt.reversible {
                        "Reversible"
                    } else {
                        "Not automatic"
                    },
                )),
        )
        .child(col().key("opt-detail-root-cause").child(kv_row(
            theme,
            "Root Cause",
            &opt.summary.root_cause,
            false,
        )))
        .child(col().key("opt-detail-evidence").child(kv_row(
            theme,
            "Evidence",
            opt.summary.evidence.join("\n"),
            true,
        )))
        .child(col().key("opt-detail-why").child(kv_row(
            theme,
            "Why",
            &opt.summary.why_it_matters,
            false,
        )))
        .child(col().key("opt-detail-outcome").child(kv_row(
            theme,
            "Outcome",
            &opt.summary.expected_outcome,
            false,
        )))
        .child(col().key("opt-detail-rollback").child(kv_row(
            theme,
            "Rollback",
            opt.summary.rollback_note.as_deref().unwrap_or("—"),
            false,
        )))
        .child(h_divider(theme));

    match &opt.action {
        OptimizationAction::Advisory {
            manual_steps,
            docs_hint,
        } => {
            let mut adv_col = col()
                .key("opt-detail-advisory")
                .w_full()
                .min_w(0.0)
                .gap(6.0);
            if let Some(hint) = docs_hint {
                adv_col = adv_col.child(kv_row(theme, "Docs Hint", hint, false));
            }
            let steps = manual_steps.join("\n");
            adv_col = adv_col.child(copyable_command_box(
                theme,
                "opt-advisory-steps",
                &steps,
                "Advisory steps copied",
                dispatch,
            ));
            content = content.child(adv_col);
        }
        OptimizationAction::Command {
            program,
            args,
            requires_elevation,
        } => {
            let cmd_str = if let Some(plan) = requires_elevation {
                plan.command.clone()
            } else {
                format!("{program} {}", args.join(" "))
            };
            let id_dry = opt.id.clone();
            let id_apply = opt.id.clone();
            content = content.child(copyable_command_box(
                theme,
                "opt-command-box",
                &cmd_str,
                "Optimization command copied",
                dispatch,
            ));

            if state
                .pending_opt_confirm
                .as_ref()
                .is_some_and(|p| p.id == opt.id)
            {
                content = content.child(
                    col()
                        .key("opt-confirm-box")
                        .w_full()
                        .min_w(0.0)
                        .padding(10.0)
                        .gap(8.0)
                        .radius(k.radius.sm)
                        .fill(k.c.warning.bg)
                        .border(1.0, k.c.warning.border)
                        .child(
                            text("Review the command above, then confirm execution:")
                                .font(k.ty.small_medium)
                                .color(k.c.warning.fg)
                                .wrap(),
                        )
                        .child(
                            row()
                                .w_full()
                                .gap(6.0)
                                .flex_wrap()
                                .child(
                                    Button::new("Confirm & Apply")
                                        .variant(ButtonVariant::Submit)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(s, tx, GuiAction::ConfirmPendingOptimization);
                                        })
                                        .build(k)
                                        .key("opt-confirm-apply"),
                                )
                                .child(
                                    Button::new(tr(lang, "modal.btn_cancel"))
                                        .variant(ButtonVariant::Ghost)
                                        .control_size(ControlSize::Small)
                                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                            dispatch(s, tx, GuiAction::CancelPendingOptimization);
                                        })
                                        .build(k)
                                        .key("opt-confirm-cancel"),
                                ),
                        ),
                );
            } else {
                content = content.child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .flex_wrap()
                        .child(
                            Button::new("Dry-Run")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(s, tx, GuiAction::DryRunOptimization(id_dry.clone()));
                                })
                                .build(k)
                                .key("opt-dry-run-btn"),
                        )
                        .child(
                            Button::new("Apply")
                                .variant(ButtonVariant::Submit)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RequestApplyOptimization(id_apply.clone()),
                                    );
                                })
                                .build(k)
                                .key("opt-apply-btn"),
                        ),
                );
            }
        }
    }

    content
}

fn render_log_inspector<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let Some(entry) = state.selected_diagnostic() else {
        return empty_state(
            theme,
            "inspector-log-empty",
            match lang {
                Language::En => "No Log Selected",
                Language::Vi => "Chưa chọn dòng nhật ký",
            },
            match lang {
                Language::En => {
                    "Select a diagnostic event to inspect source module, timestamp, and copy a bug report."
                }
                Language::Vi => {
                    "Chọn một sự kiện nhật ký để xem module nguồn và sao chép báo cáo lỗi."
                }
            },
        );
    };

    let report_md = format_bug_report(entry, &state.profile);
    let mut content = col()
        .key("log-detail-panel")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(kv_row(theme, "Level", format!("{:?}", entry.level), false))
        .child(kv_row(theme, "Source", &entry.source, true))
        .child(kv_row(
            theme,
            "Timestamp",
            entry.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            true,
        ))
        .child(kv_row(theme, "Message", &entry.message, false));

    if let Some(detail) = &entry.detail {
        content = content.child(kv_row(theme, "Detail", detail, true));
    }

    content
        .child(h_divider(theme))
        .child(copyable_command_box(
            theme,
            "log-bug-report-preview",
            &report_md,
            tr(lang, "gui.logs.copied_toast"),
            dispatch,
        ))
        .child(
            Button::new(tr(lang, "gui.logs.copy_bug_report"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .icon(&glyphs::COPY)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CopyBugReport);
                })
                .build(k)
                .w_full()
                .key("log-copy-bug-report-btn"),
        )
}
