//! Cleaner view: category pills, risk filters, deletion mode bar, External Volume,
//! category-grouped proportional size bars, sibling Elevate action, and SplitPane Inspector.

use std::collections::BTreeMap;

use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory};
use broomie_core::platform::CloudProvider;
use broomie_i18n::tr;
use rune::{Cx, El, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, Progress, SegmentedControl, SplitPane, glyphs,
};

use crate::components::inspector::{
    copyable_command_box, deletion_mode_bar, empty_state, kv_row, neutral_badge, risk_badge,
    section_card, status_pill,
};
use crate::state::{
    CleanerCategoryFilter, FolderPickTarget, GuiAction, GuiListKind, GuiState, RiskFilter,
    format_bytes, format_cleaner_category, format_deletion_mode,
};
use crate::theme::BroomieTheme;
use crate::views::pagination_bar;
use crate::widgets::GuiHost;

fn category_order(cat: CleanerCategory) -> u8 {
    match cat {
        CleanerCategory::System => 0,
        CleanerCategory::Browser => 1,
        CleanerCategory::App => 2,
        CleanerCategory::Privacy => 3,
        CleanerCategory::Remnant => 4,
        CleanerCategory::DevGlobal => 5,
        CleanerCategory::DevProject => 6,
        CleanerCategory::AiAgent => 7,
        CleanerCategory::Duplicate => 8,
        CleanerCategory::Disk => 9,
    }
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    _cx: &mut Cx<S>,
    _layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;

    let cat_labels: Vec<&str> = CleanerCategoryFilter::ALL
        .iter()
        .map(|c| tr(lang, c.i18n_key()))
        .collect();
    let cat_idx = CleanerCategoryFilter::ALL
        .iter()
        .position(|&c| c == state.cleaner_category_filter);

    let risk_labels: Vec<&str> = RiskFilter::ALL
        .iter()
        .map(|r| tr(lang, r.i18n_key()))
        .collect();
    let risk_idx = RiskFilter::ALL
        .iter()
        .position(|&r| r == state.cleaner_risk_filter);

    let summary_text = state
        .scan_summary
        .as_ref()
        .map(|s| {
            format!(
                "{} item(s) • {} total • {} selected",
                state.cleaner_items().len(),
                format_bytes(s.total_bytes),
                format_bytes(s.selected_bytes)
            )
        })
        .unwrap_or_else(|| "Not scanned yet".to_string());

    let toolbar = col()
        .key("cleaner-summary")
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    SegmentedControl::new(&cat_labels, cat_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&cat) = CleanerCategoryFilter::ALL.get(idx) {
                                dispatch(s, tx, GuiAction::SetCleanerCategoryFilter(cat));
                            }
                        })
                        .build(k),
                )
                .child(
                    SegmentedControl::new(&risk_labels, risk_idx)
                        .fit()
                        .on_pick(move |s: &mut S, idx: usize, tx: &mut Tx| {
                            if let Some(&rf) = RiskFilter::ALL.get(idx) {
                                dispatch(s, tx, GuiAction::SetCleanerRiskFilter(rf));
                            }
                        })
                        .build(k),
                )
                .child(
                    Checkbox::new(state.cleaner_admin_only)
                        .label(tr(lang, "gui.cleaner.admin_only"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleCleanerAdminOnly);
                        })
                        .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    text(summary_text)
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(deletion_mode_bar(
                    theme,
                    lang,
                    state.deletion_mode,
                    dispatch,
                ))
                .child(
                    Button::new(tr(lang, "gui.cleaner.select_safe"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectSafeCleanerItems);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "gui.cleaner.select_all"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::SelectAllCleanerItems);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "gui.cleaner.clear_sel"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ClearCleanerSelection);
                        })
                        .build(k),
                )
                .child(
                    Button::new(tr(lang, "report.export"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(state.clean_summary.is_none())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickExportReportPath);
                        })
                        .build(k)
                        .key("cleaner-export-report-btn"),
                )
                .child(
                    Button::new(tr(lang, "gui.cleaner.run_clean"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestCleanCleaner);
                        })
                        .build(k)
                        .key("cleaner-clean-btn"),
                ),
        );

    if state.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume {
        return render_external_volume(state, theme, toolbar, dispatch);
    }

    let items = state.filtered_cleaner_items();
    let mut left_list = col().w_full().min_h(0.0).gap(8.0);
    if items.is_empty() {
        left_list = left_list.child(empty_state(
            theme,
            "cleaner-empty",
            tr(lang, "nav.section.cleaner"),
            "Run Refresh to scan system, browser, and application caches.",
        ));
    } else {
        let max_item_bytes = items.iter().map(|i| i.size_bytes).max().unwrap_or(1).max(1);
        let total_filtered_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes))
            .max(1);

        // Group visible page items cleanly by CleanerCategory while preserving global indexed test keys `cleaner-item-{idx}`
        let (start, end, page_bar) = pagination_bar(
            theme,
            "cleaner",
            GuiListKind::Cleaner,
            items.len(),
            state,
            dispatch,
        );
        if let Some(bar) = page_bar {
            left_list = left_list.child(bar);
        }
        type GroupedCleanItems<'a> = BTreeMap<u8, (CleanerCategory, Vec<(usize, &'a CleanItem)>)>;
        let mut grouped: GroupedCleanItems<'_> = BTreeMap::new();
        for (offset, item) in items[start..end].iter().enumerate() {
            let idx = start + offset;
            let entry = grouped
                .entry(category_order(item.category))
                .or_insert_with(|| (item.category, Vec::new()));
            entry.1.push((idx, *item));
        }

        for (_, (cat, cat_items)) in grouped {
            let cat_bytes: u64 = cat_items
                .iter()
                .fold(0u64, |acc, (_, i)| acc.saturating_add(i.size_bytes));
            let cat_share = (cat_bytes as f32 / total_filtered_bytes as f32).clamp(0.0, 1.0);

            let mut group_col = col().w_full().gap(6.0).child(
                row()
                    .w_full()
                    .px(4.0)
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!(
                            "{} ({} • {})",
                            format_cleaner_category(cat),
                            cat_items.len(),
                            format_bytes(cat_bytes)
                        ))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                    )
                    .child(
                        el().grow(1.0)
                            .child(Progress::new(Some(cat_share)).build(k)),
                    ),
            );

            for (idx, item) in cat_items {
                let id = item.id.clone();
                let id_elev = item.id.clone();
                let checked = state.is_item_selected(&item.id);
                let size_ratio = (item.size_bytes as f32 / max_item_bytes as f32).clamp(0.0, 1.0);

                let clickable_body = row()
                    .key(format!("cleaner-item-{idx}"))
                    .role("checkbox")
                    .label(format!(
                        "{} ({})",
                        item.label,
                        format_bytes(item.size_bytes)
                    ))
                    .grow(1.0)
                    .gap(8.0)
                    .center_y()
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::ToggleCleanItem(id.clone()));
                    })
                    .child(
                        col()
                            .grow(1.0)
                            .gap(3.0)
                            .child(
                                row()
                                    .w_full()
                                    .gap(8.0)
                                    .center_y()
                                    .child(
                                        text(&item.label)
                                            .font(k.ty.ui_medium)
                                            .color(k.c.text_base)
                                            .truncate(),
                                    )
                                    .child(
                                        text(format_bytes(item.size_bytes))
                                            .font(k.ty.mono)
                                            .color(k.c.text_accent),
                                    ),
                            )
                            .child(
                                text(format!(
                                    "{} • {} file(s) • {}",
                                    format_cleaner_category(item.category),
                                    item.file_count,
                                    item.path.display()
                                ))
                                .font(k.ty.small)
                                .color(k.c.text_muted)
                                .truncate(),
                            )
                            .child(Progress::new(Some(size_ratio)).build(k)),
                    )
                    .child(if matches!(item.method, CleanMethod::CloudDehydrate) {
                        status_pill(
                            theme,
                            tr(lang, "cloud.dehydrate"),
                            k.c.info.fg,
                            k.c.info.bg,
                            k.c.info.border,
                        )
                        .key(format!("cleaner-dehydrate-badge-{idx}"))
                    } else {
                        el().w(0.0).h(0.0).a11y_hidden()
                    })
                    .child(risk_badge(theme, item.risk));

                let mut outer_row = row()
                    .w_full()
                    .padding(10.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(if checked { k.c.layer_02 } else { k.c.layer_01 })
                    .border(
                        1.0,
                        if checked {
                            k.c.border_focus
                        } else {
                            k.c.border_muted
                        },
                    )
                    .child(clickable_body);

                // Sibling Elevate button (never nested inside row on_press)
                if item.requires_elevation.is_some() {
                    outer_row = outer_row.child(
                        Button::new(tr(lang, "gui.cleaner.elevate_btn"))
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .icon(&glyphs::LOCK)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::RequestElevateItem(id_elev.clone()));
                            })
                            .build(k)
                            .key(format!("elevate-item-{idx}")),
                    );
                }

                group_col = group_col.child(outer_row);
            }
            left_list = left_list.child(group_col);
        }
    }

    let inspected = items
        .iter()
        .copied()
        .find(|i| state.is_item_selected(&i.id))
        .or_else(|| items.first().copied());

    let inspector = if let Some(item) = inspected {
        let mut details = col()
            .gap(8.0)
            .child(kv_row(theme, "Path", item.path.display().to_string(), true))
            .child(kv_row(theme, "Size", format_bytes(item.size_bytes), true))
            .child(kv_row(theme, "Files", item.file_count.to_string(), true))
            .child(kv_row(theme, "Cleaner ID", &item.cleaner_id, true))
            .child(kv_row(
                theme,
                "Category",
                format_cleaner_category(item.category),
                false,
            ))
            .child(kv_row(theme, "Method", format!("{:?}", item.method), true))
            .child(kv_row(
                theme,
                "Deletion Mode",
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
            details = details.child(status_pill(
                theme,
                format!("Locked by active PID(s): {pids}"),
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            ));
        }

        if let Some(plan) = &item.requires_elevation {
            details = details
                .child(kv_row(theme, "Elevation Reason", &plan.description, false))
                .child(copyable_command_box(
                    theme,
                    "cleaner-inspector-elevate-cmd",
                    &plan.command,
                    "Elevated command copied",
                    dispatch,
                ));
        }

        if let Some(notes) = &item.notes {
            details = details.child(kv_row(theme, "Notes", notes, false));
        }

        if matches!(item.method, CleanMethod::CloudDehydrate) {
            details = details.child(status_pill(
                theme,
                tr(lang, "cloud.dehydrate"),
                k.c.info.fg,
                k.c.info.bg,
                k.c.info.border,
            ));
        }

        section_card(
            theme,
            "cleaner-inspector",
            &item.label,
            Some(item.cleaner_id.clone()),
            Some(theme.risk_color(item.risk)),
            None,
            vec![risk_badge(theme, item.risk)],
            details,
        )
    } else {
        empty_state(
            theme,
            "cleaner-inspector-empty",
            "Inspector",
            "Select a cleaner item to inspect path, size, active process locks, and elevation requirements.",
        )
    };

    let split = SplitPane::horizontal(state.widgets.split_cleaner_ratio, left_list, inspector)
        .key("cleaner-split")
        .min_sizes(320.0, 260.0)
        .on_change(|s: &mut S, r: f32| {
            s.gui_mut().widgets.split_cleaner_ratio = r;
        })
        .build(k);

    col()
        .key("view-cleaner")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar)
        .child(split)
        .child(render_cloud_storage_card(state, theme, dispatch))
        .child(render_browser_domains_card(state, theme, dispatch))
}

fn format_cloud_provider(provider: CloudProvider) -> &'static str {
    match provider {
        CloudProvider::ICloud => "iCloud Drive",
        CloudProvider::OneDrive => "OneDrive",
        CloudProvider::Dropbox => "Dropbox",
        CloudProvider::GoogleDrive => "Google Drive",
        CloudProvider::Other => "Cloud Storage",
    }
}

/// Renders the Cloud Storage & Local Cache summary card (`F02`) shared by Cleaner and Disk views.
pub(crate) fn render_cloud_storage_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let scan_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanCloudStorage);
        })
        .build(k)
        .key("cloud-storage-refresh-btn");

    let body = if let Some(summary) = &state.cloud_storage {
        if summary.providers.is_empty()
            && summary.total_hydrated_bytes == 0
            && summary.total_dataless_placeholders == 0
            && summary.total_cache_bytes == 0
        {
            empty_state(
                theme,
                "cloud-storage-empty",
                tr(lang, "cloud.title"),
                tr(lang, "cloud.empty"),
            )
        } else {
            let mut ccol = col().w_full().gap(6.0).child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .center_y()
                    .child(neutral_badge(
                        theme,
                        format!(
                            "{}: {} ({} files)",
                            tr(lang, "cloud.reclaim_local"),
                            format_bytes(summary.total_hydrated_bytes),
                            summary.total_hydrated_files
                        ),
                    ))
                    .child(neutral_badge(
                        theme,
                        format!("{} dataless", summary.total_dataless_placeholders),
                    ))
                    .child(neutral_badge(
                        theme,
                        format!("Cache: {}", format_bytes(summary.total_cache_bytes)),
                    )),
            );

            for (idx, prov) in summary.providers.iter().enumerate() {
                let name = format_cloud_provider(prov.provider);
                ccol = ccol.child(
                    row()
                        .key(format!("cloud-provider-row-{idx}"))
                        .role("group")
                        .label(format!(
                            "{name}: {} hydrated ({} files), {} dataless placeholders, {} cache",
                            format_bytes(prov.hydrated_bytes),
                            prov.hydrated_files,
                            prov.dataless_placeholders,
                            format_bytes(prov.cache_bytes)
                        ))
                        .w_full()
                        .padding(8.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .radius(k.radius.sm)
                        .fill(k.c.layer_02)
                        .child(text(name).font(k.ty.ui_medium).color(k.c.text_base))
                        .child(status_pill(
                            theme,
                            tr(lang, "cloud.dehydrate"),
                            k.c.info.fg,
                            k.c.info.bg,
                            k.c.info.border,
                        ))
                        .child(spacer())
                        .child(
                            text(format!(
                                "{} ({} files) • {} dataless • {} cache",
                                format_bytes(prov.hydrated_bytes),
                                prov.hydrated_files,
                                prov.dataless_placeholders,
                                format_bytes(prov.cache_bytes)
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_muted),
                        ),
                );
            }
            ccol
        }
    } else {
        empty_state(
            theme,
            "cloud-storage-empty",
            tr(lang, "cloud.title"),
            tr(lang, "cloud.empty"),
        )
    };

    section_card(
        theme,
        "cloud-storage-card",
        tr(lang, "cloud.title"),
        Some(tr(lang, "cloud.reclaim_local").to_string()),
        Some(k.c.info.fg),
        None,
        vec![scan_btn],
        body,
    )
}

fn render_browser_domains_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;
    let domains = state.filtered_browser_domains();

    let refresh_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::InspectBrowserDomainStorage);
        })
        .build(k)
        .key("privacy-domains-refresh-btn");

    let body = if domains.is_empty() {
        empty_state(
            theme,
            "privacy-domains-empty",
            tr(lang, "privacy.domains"),
            tr(lang, "privacy.allowlist"),
        )
    } else {
        let mut dcol = col().w_full().gap(6.0);
        for (idx, entry) in domains.iter().take(30).enumerate() {
            let dom = entry.domain.clone();
            let allowlisted = entry.is_allowlisted || state.is_domain_allowlisted(&entry.domain);
            let mut r = row()
                .key(format!("browser-domain-row-{idx}"))
                .role("group")
                .label(format!(
                    "{} ({}) — {} cookies, {}",
                    entry.domain,
                    entry.browsers.join(", "),
                    entry.cookie_count,
                    format_bytes(entry.total_bytes)
                ))
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(2.0)
                        .child(
                            row()
                                .gap(6.0)
                                .center_y()
                                .flex_wrap()
                                .child(
                                    text(&entry.domain)
                                        .font(k.ty.ui_medium)
                                        .color(k.c.text_base),
                                )
                                .child(neutral_badge(theme, entry.browsers.join(", ")))
                                .child(if allowlisted {
                                    status_pill(
                                        theme,
                                        tr(lang, "privacy.allowlist"),
                                        k.c.success.fg,
                                        k.c.success.bg,
                                        k.c.success.border,
                                    )
                                } else {
                                    el().w(0.0).h(0.0).a11y_hidden()
                                })
                                .child(if entry.is_suggested_login {
                                    status_pill(
                                        theme,
                                        tr(lang, "privacy.suggest_logins"),
                                        k.c.info.fg,
                                        k.c.info.bg,
                                        k.c.info.border,
                                    )
                                } else {
                                    el().w(0.0).h(0.0).a11y_hidden()
                                }),
                        )
                        .child(
                            text(format!(
                                "{} cookies • {} history • LS {} • IDB {} • SW {} • Total {}",
                                entry.cookie_count,
                                entry.history_count,
                                format_bytes(entry.local_storage_bytes),
                                format_bytes(entry.indexed_db_bytes),
                                format_bytes(entry.service_worker_bytes),
                                format_bytes(entry.total_bytes),
                            ))
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .truncate(),
                        ),
                )
                .child(
                    Button::new(tr(lang, "privacy.allowlist"))
                        .variant(if allowlisted {
                            ButtonVariant::Submit
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleDomainAllowlist(dom.clone()));
                        })
                        .build(k)
                        .key(format!("browser-domain-allowlist-btn-{idx}")),
                );
            r = r.border(
                1.0,
                if allowlisted {
                    k.c.success.border
                } else {
                    k.c.border_muted
                },
            );
            dcol = dcol.child(r);
        }
        dcol
    };

    section_card(
        theme,
        "cleaner-browser-domains-card",
        tr(lang, "privacy.domains"),
        Some(tr(lang, "privacy.allowlist").to_string()),
        Some(k.c.info.fg),
        None,
        vec![refresh_btn],
        body,
    )
}

fn render_external_volume<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    toolbar: El,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.config.lang;

    let pick_btn = Button::new(tr(lang, "external.pick_volume"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(
                s,
                tx,
                GuiAction::PickFolder(FolderPickTarget::ExternalVolume),
            );
        })
        .build(k);
    let scan_btn = Button::new(tr(lang, "external.scan"))
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Small)
        .disabled(state.external_volume_root.is_none())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanExternalVolume);
        })
        .build(k);
    let clean_ext_btn = Button::new(tr(lang, "gui.cleaner.run_clean"))
        .variant(ButtonVariant::Danger)
        .control_size(ControlSize::Small)
        .disabled(state.selected_external_ids.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanExternalVolume);
        })
        .build(k)
        .key("external-clean-btn");

    let mut ext_list = col().w_full().min_h(0.0).gap(6.0);
    if state.external_items.is_empty() {
        ext_list = ext_list.child(empty_state(
            theme,
            "external-empty",
            tr(lang, "external.title"),
            tr(lang, "external.empty"),
        ));
    } else {
        let total_ext: u64 = state
            .external_items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        ext_list = ext_list.child(kv_row(
            theme,
            "External Volume Total",
            format!(
                "{} item(s) • {}",
                state.external_items.len(),
                format_bytes(total_ext)
            ),
            true,
        ));
        for item in &state.external_items {
            let id = item.id.clone();
            let selected = state.selected_external_ids.contains(&id);
            ext_list = ext_list.child(
                row()
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(k.c.layer_01)
                    .border(1.0, k.c.border_muted)
                    .child(
                        Checkbox::new(selected)
                            .label(format!(
                                "{} ({}) — {}",
                                item.label,
                                format_bytes(item.size_bytes),
                                item.path.display()
                            ))
                            .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(s, tx, GuiAction::ToggleExternalItem(id.clone()));
                            })
                            .build(k),
                    ),
            );
        }
    }

    col()
        .key("view-cleaner")
        .w_full()
        .min_h(0.0)
        .gap(12.0)
        .child(toolbar)
        .child(section_card(
            theme,
            "external-volume-card",
            tr(lang, "external.title"),
            Some(
                state
                    .external_volume_root
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| tr(lang, "external.desc").to_string()),
            ),
            None,
            None,
            vec![pick_btn, scan_btn, clean_ext_btn],
            ext_list,
        ))
}
