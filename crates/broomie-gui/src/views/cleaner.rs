//! System & Junk 2.0 view:
//! - 6 peer `CleanerSubView` tabs (`Caches & Junk | User Cache | Domain Privacy | Cloud Storage |
//!   External Volume | Privacy Hygiene`) with spring `.matched()` indicator & count badges
//! - Compressed 2-tier header chrome (Tier 1: Sub-tabs + primary Scan; Tier 2: compact filter,
//!   risk, selection, deletion mode, and CleanupPlan bar)
//! - `InteractiveRow` cleaner rows with inline proportional size heat bars and strict separation
//!   between row click = Inspect (`GuiAction::InspectCleanerItem`) vs checkbox = Select
//!   (`GuiAction::ToggleCleanItem`)
//! - Floating frosted-glass `StickyActionDock` with `RollingText` bytes & danger state for
//!   `Permanent`/`Shred`, `skeleton_table_rows` shimmer while scanning, `render_post_clean_impact_card`
//!   after live cleans, and CleanupPlan JSON export + SHA-256 verification.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use broomie_core::analyzer::{PermissionCategory, SecretFindingKind, SecretSeverity};
use broomie_core::cleaners::privacy::MetadataFormat;
use broomie_core::cleaners::{CleanMethod, CleanerCategory};
use broomie_core::platform::StandardPaths;
use broomie_core::script_emit::ScriptFormat;
use broomie_core::{
    BroomieConfig, CleanItemOutcome, CleanupPlan, DeletionMode, ExplainerKind, Language,
    ScanProfile, explain_entity, verify_cleanup_plan,
};
use broomie_i18n::{tr, tr_args, tr_fmt, tr_pick};
use rune::{Color, Cx, El, Icon, Tx, col, el, row, spacer, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, ControlSize, IconButton, IconButtonVariant, MenuEntry,
    MenuItem, RollingText, Switch, TextInput, glyphs,
};

use crate::components::celebration::{
    PostCleanImpact, render_post_clean_impact_card, should_show_post_clean_impact,
};
use crate::components::filter_bar::{
    ActiveFilterChip, FilterSegmentOption, FilterToolbar, SortMenuOption, active_filter_chips_bar,
    filter_count_label, filter_popover_chip_grid, filter_popover_footer, filter_popover_section,
    filter_popover_trigger, filter_segment_track, is_filter_menu_open, list_selection_header,
    sort_menu_control, tools_overflow_menu,
};
use crate::components::inspector::{
    HubTabItem, InteractiveRow, StickyActionDock, active_pids_badge, apply_card_surface,
    callout_banner, copyable_command_box_localized, deletion_mode_pills_compact_keyed,
    hub_tabs_bar_with_badges, kv_row, neutral_badge, risk_badge, section_card, status_pill,
    unified_empty_state,
};
use crate::components::skeleton::skeleton_table_rows;
use crate::state::cleaner::format_selection_summary;
use crate::state::{
    CleanerCategoryFilter, CleanerSortBy, CleanerSubView, ExternalSortBy, FilePickTarget,
    FolderPickTarget, GuiAction, GuiListKind, GuiState, GuiToastLevel, RiskFilter, TaskSlot,
    format_bytes, format_cleaner_category, format_scan_profile, now_epoch_ms,
};
use crate::theme::BroomieTheme;
use crate::views::cleaner_storage::{
    render_browser_domains_card_with_motion, render_cloud_storage_card_with_motion,
};
use crate::views::pagination_bar_with_page_size;
use crate::widgets::GuiHost;

const CLEANER_PAGE_SIZE: usize = 25;

static CLEANER_EXPLAINER_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn cached_cleaner_summary(cleaner_id: &str, label: &str, config: &BroomieConfig) -> String {
    let cache = CLEANER_EXPLAINER_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(cleaner_id)
    {
        return hit.clone();
    }
    let paths = StandardPaths::resolve()
        .unwrap_or_else(|_| StandardPaths::for_home(std::path::PathBuf::from("/tmp")));
    let exp = explain_entity(
        ExplainerKind::Cleaner,
        cleaner_id,
        Some(label),
        false,
        config,
        &paths,
    );
    let summary = exp.summary;
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(cleaner_id.to_string(), summary.clone());
    }
    summary
}

/// Wrap-safe Design System 2.0 empty state delegating directly to [`unified_empty_state`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn empty_state_card(
    theme: &BroomieTheme,
    key: &str,
    icon_glyph: &'static Icon,
    accent: Option<Color>,
    title: impl Into<String>,
    description: impl Into<String>,
    cta: Option<El>,
) -> El {
    unified_empty_state(theme, key, icon_glyph, accent, title, description, cta)
}

fn localized_deletion_mode(lang: Language, mode: DeletionMode) -> &'static str {
    match mode {
        DeletionMode::DryRun => tr(lang, "delete_mode.dry_run"),
        DeletionMode::Trash => tr(lang, "delete_mode.trash"),
        DeletionMode::Permanent => tr(lang, "delete_mode.permanent"),
        DeletionMode::Shred => tr(lang, "delete_mode.shred"),
    }
}

fn size_heat_color(theme: &BroomieTheme, ratio: f32) -> Color {
    let k = &theme.kit;
    if ratio >= 0.70 {
        k.c.danger.fg
    } else if ratio >= 0.35 {
        k.c.warning.fg
    } else {
        k.c.text_accent
    }
}

fn render_size_heat_bar(theme: &BroomieTheme, ratio: f32) -> El {
    let k = &theme.kit;
    let clamped = if ratio.is_finite() {
        ratio.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let fill = size_heat_color(theme, clamped);
    let track = el()
        .w(80.0)
        .h(5.0)
        .radius(2.5)
        .continuous_corners()
        .fill(if theme.is_high_contrast() {
            k.c.bg_deep
        } else {
            k.c.layer_03
        })
        .a11y_hidden();
    if clamped <= 0.001 {
        return track;
    }
    let bar_frac = clamped.clamp(0.05, 1.0);
    track.child(
        row().w_frac(bar_frac).h(5.0).child(
            el().w_full()
                .h(5.0)
                .radius(2.5)
                .continuous_corners()
                .fill(fill),
        ),
    )
}

pub(crate) fn localized_cleaner_category(
    lang: Language,
    category: CleanerCategory,
) -> &'static str {
    let en = format_cleaner_category(category);
    let vi = match category {
        CleanerCategory::System => "Hệ thống",
        CleanerCategory::Browser => "Trình duyệt",
        CleanerCategory::App => "Ứng dụng",
        CleanerCategory::DevGlobal => "Công cụ Dev",
        CleanerCategory::DevProject => "Tệp dự án",
        CleanerCategory::Privacy => "Quyền riêng tư",
        CleanerCategory::AiAgent => "AI Agent",
        CleanerCategory::Remnant => "Tàn dư ứng dụng",
        CleanerCategory::Duplicate => "Trùng lặp",
        CleanerCategory::Disk => "Ổ đĩa",
    };
    tr_pick(lang, en, vi)
}

fn localized_scan_profile(lang: Language, profile: ScanProfile) -> &'static str {
    let en = format_scan_profile(profile);
    let vi = match profile {
        ScanProfile::Quick => "Nhanh",
        ScanProfile::Dev => "Developer",
        ScanProfile::Deep => "Sâu",
    };
    tr_pick(lang, en, vi)
}

fn localized_permission_category(lang: Language, category: PermissionCategory) -> &'static str {
    match category {
        PermissionCategory::FullDiskAccess => tr_pick(lang, "Full Disk Access", "Toàn quyền ổ đĩa"),
        PermissionCategory::Camera => tr_pick(lang, "Camera", "Máy ảnh"),
        PermissionCategory::Microphone => tr_pick(lang, "Microphone", "Micrô"),
        PermissionCategory::ScreenRecording => tr_pick(lang, "Screen Recording", "Ghi màn hình"),
        PermissionCategory::Accessibility => tr(lang, "gui.cleaner.accessibility"),
        PermissionCategory::Location => tr_pick(lang, "Location", "Vị trí"),
        PermissionCategory::FilesAndFolders => tr_pick(lang, "Files & Folders", "Tệp & Thư mục"),
        PermissionCategory::Network => tr(lang, "gui.cleaner.network"),
        PermissionCategory::Background => tr(lang, "gui.cleaner.background"),
    }
}

fn localized_metadata_format(lang: Language, fmt: MetadataFormat) -> &'static str {
    match fmt {
        MetadataFormat::Jpeg => "JPEG",
        MetadataFormat::Png => "PNG",
        MetadataFormat::WebP => "WebP",
        MetadataFormat::Pdf => "PDF",
        MetadataFormat::Unknown => tr_pick(lang, "Unknown", "Chưa rõ"),
    }
}

fn format_cleanup_plan_json(plan: &CleanupPlan) -> String {
    serde_json::to_string_pretty(plan)
        .unwrap_or_else(|err| serde_json::json!({ "error": err.to_string() }).to_string())
}

fn render_cleaner_impact_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    reduced_motion: bool,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if state.post_clean_impact_dismissed {
        return None;
    }
    let summary = state
        .clean_summary
        .as_ref()
        .filter(|s| should_show_post_clean_impact(s))?;
    let health_delta = state
        .last_health_score_before_clean
        .zip(state.health_score().map(|h| h.score));
    let can_undo_trash = summary.mode == DeletionMode::Trash
        && !summary.session_id.is_empty()
        && summary.trashed_totals().0 > 0;

    render_post_clean_impact_card(
        theme,
        lang,
        "cleaner-post-clean-impact",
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

fn primary_scan_action_for_subview(subview: CleanerSubView) -> GuiAction {
    match subview {
        CleanerSubView::CachesJunk | CleanerSubView::UserCache => GuiAction::RefreshActiveSection,
        CleanerSubView::DomainPrivacy => GuiAction::InspectBrowserDomainStorage,
        CleanerSubView::CloudStorage => GuiAction::ScanCloudStorage,
        CleanerSubView::ExternalVolume => GuiAction::ScanExternalVolume,
        CleanerSubView::PrivacyHygiene => GuiAction::ScanOsTraces,
    }
}

pub fn render<S: GuiHost>(
    _host: &S,
    state: &GuiState,
    theme: &BroomieTheme,
    cx: &mut Cx<S>,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let reduced_motion = cx.is_reduced_motion();

    // Effective subview honors legacy `CleanerCategoryFilter::ExternalVolume` transitions too.
    let effective_subview = if state.cleaner_subview == CleanerSubView::CachesJunk
        && state.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume
    {
        CleanerSubView::ExternalVolume
    } else {
        state.cleaner_subview
    };

    let caches_count = state.cleaner_items_len();
    let user_cache_count = state.cleaner_user_cache_count();
    let domain_count = state.browser_domains.len();
    let cloud_count = {
        let items_n = state.cloud_clean_items().len();
        if items_n > 0 {
            items_n
        } else {
            state
                .cloud_storage
                .as_ref()
                .map_or(0, |s| s.providers.len())
        }
    };
    let external_count = state.external_items.len();
    let privacy_count = state.os_traces.len()
        + state
            .secret_hygiene
            .as_ref()
            .map_or(0, |r| r.findings.len());

    let subview_tabs: Vec<HubTabItem<'_>> = CleanerSubView::ALL
        .iter()
        .map(|&sv| {
            let count = match sv {
                CleanerSubView::CachesJunk => caches_count,
                CleanerSubView::UserCache => user_cache_count,
                CleanerSubView::DomainPrivacy => domain_count,
                CleanerSubView::CloudStorage => cloud_count,
                CleanerSubView::ExternalVolume => external_count,
                CleanerSubView::PrivacyHygiene => privacy_count,
            };
            let mut tab = HubTabItem::new(
                sv.label(lang),
                effective_subview == sv,
                GuiAction::SetCleanerSubView(sv),
            );
            if count > 0 {
                tab = tab.badge(count.to_string());
            }
            tab
        })
        .collect();

    let scan_action = primary_scan_action_for_subview(effective_subview);
    let scan_disabled =
        effective_subview == CleanerSubView::ExternalVolume && state.external_volume_root.is_none();
    let primary_scan_btn = Button::new(tr(lang, "jobs.refresh"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .disabled(scan_disabled)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, scan_action.clone());
        })
        .build(k)
        .key("cleaner-primary-scan-btn");

    // Tier 1: Peer 6-tab subview strip + primary Scan/Refresh button
    let tier1_bar = hub_tabs_bar_with_badges(
        theme,
        "cleaner-subview-tabs",
        &subview_tabs,
        Some(primary_scan_btn),
        reduced_motion,
        dispatch,
    );

    match effective_subview {
        CleanerSubView::DomainPrivacy => {
            return col()
                .key("view-cleaner")
                .w_full()
                .min_w(0.0)
                .min_h(0.0)
                .gap(12.0)
                .child(
                    el().key("cleaner-summary")
                        .w_full()
                        .min_w(0.0)
                        .child(tier1_bar),
                )
                .child(render_browser_domains_card_with_motion(
                    state,
                    theme,
                    reduced_motion,
                    layer,
                    dispatch,
                ));
        }
        CleanerSubView::CloudStorage => {
            return col()
                .key("view-cleaner")
                .w_full()
                .min_w(0.0)
                .min_h(0.0)
                .gap(12.0)
                .child(
                    el().key("cleaner-summary")
                        .w_full()
                        .min_w(0.0)
                        .child(tier1_bar),
                )
                .child(render_cloud_storage_card_with_motion(
                    state,
                    theme,
                    reduced_motion,
                    layer,
                    dispatch,
                ));
        }
        CleanerSubView::ExternalVolume => {
            return render_external_volume(
                state,
                theme,
                tier1_bar,
                reduced_motion,
                layer,
                dispatch,
            );
        }
        CleanerSubView::PrivacyHygiene => {
            return col()
                .key("view-cleaner")
                .w_full()
                .min_w(0.0)
                .min_h(0.0)
                .gap(12.0)
                .child(
                    el().key("cleaner-summary")
                        .w_full()
                        .min_w(0.0)
                        .child(tier1_bar),
                )
                .child(render_privacy_hygiene_section(state, theme, dispatch));
        }
        CleanerSubView::CachesJunk | CleanerSubView::UserCache => {}
    }

    // Filtered & sorted items for Caches & Junk or User Cache
    let total_items = state.filtered_cleaner_items_len();
    let all_cleaner_count = if effective_subview == CleanerSubView::UserCache {
        user_cache_count
    } else {
        caches_count
    };

    let all_visible_selected = state.are_all_filtered_cleaner_items_selected();
    let stats = state.cleaner_selection_stats();
    let summary_text = format_selection_summary(lang, state.scan_summary.is_some(), stats);

    // Tier 1 primary scope segment: 5 primary scopes (All, System, UserCache, Browser, App)
    let primary_cat_opts: Vec<FilterSegmentOption> = CleanerCategoryFilter::ALL[..5]
        .iter()
        .enumerate()
        .map(|(idx, &c)| FilterSegmentOption {
            key: format!("cleaner-cat-tabs-tab-{idx}"),
            label: tr(lang, c.i18n_key()).to_string(),
            count: None,
            dot_color: None,
            active: state.cleaner_category_filter == c,
            action: GuiAction::SetCleanerCategoryFilter(c),
        })
        .collect();

    // Filter popover content: extra categories + Risk Level + Privileges (Admin Only in Power mode)
    let secondary_cat_opts: Vec<FilterSegmentOption> = CleanerCategoryFilter::ALL[5..]
        .iter()
        .enumerate()
        .map(|(offset, &c)| {
            let idx = 5 + offset;
            let next = if state.cleaner_category_filter == c {
                CleanerCategoryFilter::All
            } else {
                c
            };
            FilterSegmentOption {
                key: format!("cleaner-cat-popover-{idx}"),
                label: tr(lang, c.i18n_key()).to_string(),
                count: None,
                dot_color: None,
                active: state.cleaner_category_filter == c,
                action: GuiAction::SetCleanerCategoryFilter(next),
            }
        })
        .collect();

    let risk_opts: Vec<FilterSegmentOption> = RiskFilter::ALL
        .iter()
        .enumerate()
        .map(|(idx, &r)| {
            let dot_color = match r {
                RiskFilter::All => None,
                RiskFilter::Safe => Some(k.c.success.fg),
                RiskFilter::Moderate => Some(k.c.warning.fg),
                RiskFilter::Caution => Some(k.c.danger.fg),
            };
            FilterSegmentOption {
                key: format!("cleaner-risk-tabs-tab-{idx}"),
                label: tr(lang, r.i18n_key()).to_string(),
                count: None,
                dot_color,
                active: state.cleaner_risk_filter == r,
                action: GuiAction::SetCleanerRiskFilter(r),
            }
        })
        .collect();

    let secondary_cat_active = effective_subview == CleanerSubView::CachesJunk
        && CleanerCategoryFilter::ALL[5..].contains(&state.cleaner_category_filter);
    let risk_active = state.cleaner_risk_filter != RiskFilter::All;
    let admin_active = state.ui_mode.is_power() && state.cleaner_admin_only;
    let filter_active_count =
        usize::from(secondary_cat_active) + usize::from(risk_active) + usize::from(admin_active);

    let mut popover_body = col().w_full().min_w(0.0).gap(12.0);
    if effective_subview == CleanerSubView::CachesJunk {
        popover_body = popover_body.child(filter_popover_section(
            theme,
            tr(lang, "gui.cleaner.cat_all"),
            filter_popover_chip_grid(theme, "cleaner-cat-popover", secondary_cat_opts, dispatch),
        ));
    }
    popover_body = popover_body.child(filter_popover_section(
        theme,
        tr(lang, "gui.filter.risk_level"),
        filter_popover_chip_grid(theme, "cleaner-risk-tabs", risk_opts, dispatch),
    ));
    if state.ui_mode.is_power() {
        popover_body = popover_body.child(filter_popover_section(
            theme,
            tr(lang, "gui.filter.privileges"),
            Checkbox::new(state.cleaner_admin_only)
                .label(tr(lang, "gui.cleaner.admin_only"))
                .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ToggleCleanerAdminOnly);
                })
                .build(k)
                .key("cleaner-admin-only-chk"),
        ));
    }
    popover_body = popover_body.child(filter_popover_footer(
        theme,
        lang,
        filter_active_count > 0 || state.cleaner_category_filter != CleanerCategoryFilter::All,
        GuiAction::ResetCleanerFilters,
        dispatch,
    ));

    let filter_popover_btn = filter_popover_trigger(
        theme,
        "cleaner-filter-popover",
        "cleaner-filter-trigger",
        tr(lang, "gui.filter.button"),
        tr(lang, "gui.filter.title"),
        filter_active_count,
        is_filter_menu_open(state, "cleaner-filter-popover"),
        popover_body,
        layer,
        dispatch,
    );

    let sort_opts: Vec<SortMenuOption> = CleanerSortBy::ALL
        .iter()
        .map(|&sort_by| SortMenuOption {
            key: format!("cleaner-sort-{}", sort_by.key_slug()),
            label: tr(lang, sort_by.i18n_key()).to_string(),
            active: state.cleaner_sort_by == sort_by,
            action: GuiAction::SetCleanerSortBy(sort_by),
        })
        .collect();
    let dir_a11y = tr(
        lang,
        if state.cleaner_sort_desc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let cleaner_sort_ctrl = sort_menu_control(
        theme,
        "cleaner-sort-menu",
        "cleaner-sort-bar",
        "cleaner-sort-dir-btn",
        tr(lang, state.cleaner_sort_by.i18n_key()),
        state.cleaner_sort_desc,
        dir_a11y,
        sort_opts,
        is_filter_menu_open(state, "cleaner-sort-menu"),
        GuiAction::ToggleCleanerSortDir,
        layer,
        dispatch,
    );

    let mut tools_entries: Vec<MenuEntry> = Vec::new();
    if state.ui_mode.is_power() {
        tools_entries.push(MenuEntry::item(
            MenuItem::new(tr(lang, "plan.title"))
                .key("cleaner-generate-plan-btn")
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    dispatch(s, tx, GuiAction::GenerateCleanupPlan);
                }),
        ));
    }
    tools_entries.push(MenuEntry::item(
        MenuItem::new(tr(lang, "report.export"))
            .key("cleaner-export-report-btn")
            .disabled(state.clean_summary.is_none())
            .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseFilterMenu);
                dispatch(s, tx, GuiAction::PickExportReportPath);
            }),
    ));
    tools_entries.push(MenuEntry::item(
        MenuItem::new(tr(lang, "recovery.trash.empty_btn"))
            .key("cleaner-empty-trash-btn")
            .disabled(state.backend_read_only)
            .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::CloseFilterMenu);
                dispatch(s, tx, GuiAction::RequestEmptyTrash);
            }),
    ));
    if !state.recovery.audit_undo_sessions.is_empty() {
        tools_entries.push(MenuEntry::Separator);
        tools_entries.push(MenuEntry::Label(tr_fmt(
            lang,
            "gui.filter.undo_sessions",
            &[(
                "count",
                &state.recovery.audit_undo_sessions.len().to_string(),
            )],
        )));
        for (i, sess) in state
            .recovery
            .audit_undo_sessions
            .iter()
            .take(4)
            .enumerate()
        {
            let sid = sess.session_id.clone();
            let lbl = format!(
                "{} ({}, {})",
                sess.session_id,
                sess.matched_items.len(),
                format_bytes(sess.total_bytes),
            );
            tools_entries.push(MenuEntry::item(
                MenuItem::new(lbl)
                    .key(format!("cleaner-menu-undo-session-{i}"))
                    .disabled(state.backend_read_only)
                    .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::CloseFilterMenu);
                        dispatch(s, tx, GuiAction::RequestUndoAuditSession(sid.clone()));
                    }),
            ));
        }
    }
    if state.ui_mode.is_power() {
        tools_entries.push(MenuEntry::Separator);
        tools_entries.push(MenuEntry::Label(
            tr(lang, "gui.filter.power_tools").to_string(),
        ));
        tools_entries.push(MenuEntry::item(
            MenuItem::new(format!("{} (.sh)", tr(lang, "cleaner.emit_script_btn")))
                .key("cleaner-emit-sh-btn")
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    dispatch(
                        s,
                        tx,
                        GuiAction::EmitCleanAuditScript {
                            format: ScriptFormat::Sh,
                        },
                    );
                }),
        ));
        tools_entries.push(MenuEntry::item(
            MenuItem::new(format!("{} (.ps1)", tr(lang, "cleaner.emit_script_btn")))
                .key("cleaner-emit-ps1-btn")
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    dispatch(
                        s,
                        tx,
                        GuiAction::EmitCleanAuditScript {
                            format: ScriptFormat::Ps1,
                        },
                    );
                }),
        ));
        tools_entries.push(MenuEntry::item(
            MenuItem::new(tr(lang, "winapp2.import_btn"))
                .key("cleaner-winapp2-toggle-btn")
                .checked(state.winapp2_panel_open)
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    let next = !s.gui().winapp2_panel_open;
                    dispatch(s, tx, GuiAction::ToggleWinapp2Panel(next));
                }),
        ));
        tools_entries.push(MenuEntry::item(
            MenuItem::new(tr(lang, "cleaner.wipe_free_title"))
                .key("cleaner-wipe-free-preview-btn")
                .danger(true)
                .on_select_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::CloseFilterMenu);
                    dispatch(s, tx, GuiAction::RequestWipeFreeSpace { dry_run: true });
                }),
        ));
    }

    let tools_menu = tools_overflow_menu(
        theme,
        "cleaner-tools-menu",
        "cleaner-tools-trigger",
        tr(lang, "gui.filter.more_tools"),
        tools_entries,
        is_filter_menu_open(state, "cleaner-tools-menu"),
        layer,
        dispatch,
    );

    let mut active_chips_vec: Vec<ActiveFilterChip> = Vec::new();
    if secondary_cat_active {
        active_chips_vec.push(ActiveFilterChip {
            key: "cleaner-chip-category".to_string(),
            facet: tr(lang, "gui.cleaner.cat_all").to_string(),
            value: tr(lang, state.cleaner_category_filter.i18n_key()).to_string(),
            dot_color: None,
            remove_action: GuiAction::SetCleanerCategoryFilter(CleanerCategoryFilter::All),
        });
    }
    if risk_active {
        let dot = match state.cleaner_risk_filter {
            RiskFilter::All => None,
            RiskFilter::Safe => Some(k.c.success.fg),
            RiskFilter::Moderate => Some(k.c.warning.fg),
            RiskFilter::Caution => Some(k.c.danger.fg),
        };
        active_chips_vec.push(ActiveFilterChip {
            key: "cleaner-chip-risk".to_string(),
            facet: tr(lang, "gui.filter.risk_level").to_string(),
            value: tr(lang, state.cleaner_risk_filter.i18n_key()).to_string(),
            dot_color: dot,
            remove_action: GuiAction::SetCleanerRiskFilter(RiskFilter::All),
        });
    }
    if admin_active {
        active_chips_vec.push(ActiveFilterChip {
            key: "cleaner-chip-admin".to_string(),
            facet: tr(lang, "gui.filter.privileges").to_string(),
            value: tr(lang, "gui.cleaner.admin_only").to_string(),
            dot_color: None,
            remove_action: GuiAction::ToggleCleanerAdminOnly,
        });
    }

    let active_chips_el = active_filter_chips_bar(
        theme,
        "cleaner-active-chips",
        active_chips_vec,
        tr(lang, "gui.filter.reset_all"),
        Some(GuiAction::ResetCleanerFilters),
        dispatch,
    );

    let mut filter_toolbar =
        FilterToolbar::new("cleaner-filter-toolbar", tr(lang, "gui.filter.title"));
    if effective_subview == CleanerSubView::CachesJunk {
        filter_toolbar = filter_toolbar.leading(filter_segment_track(
            theme,
            "cleaner-cat-tabs",
            tr(lang, "gui.cleaner.cat_all"),
            primary_cat_opts,
            dispatch,
        ));
    }
    filter_toolbar = filter_toolbar
        .leading(filter_popover_btn)
        .trailing(cleaner_sort_ctrl)
        .trailing(tools_menu)
        .trailing(filter_count_label(
            theme,
            lang,
            total_items,
            all_cleaner_count.max(total_items),
        ))
        .active_chips(active_chips_el);

    let header_stack = col()
        .key("cleaner-summary")
        .w_full()
        .min_w(0.0)
        .gap(8.0)
        .child(tier1_bar)
        .child(filter_toolbar.build(theme));

    let is_scanning = state
        .visible_running_tasks()
        .iter()
        .any(|t| t.slot == TaskSlot::CleanerScan);

    let all_cleaned_empty = state.clean_banner_visible
        && state.cleaner_items_len() == 0
        && state.clean_summary.as_ref().is_some_and(|s| {
            s.mode != DeletionMode::DryRun
                && s.succeeded_count > 0
                && s.failed_count == 0
                && s.skipped_count == 0
        });

    let list_section = if is_scanning && total_items == 0 {
        skeleton_table_rows(theme, lang, "cleaner-scan-skeleton", 7, reduced_motion)
    } else if total_items == 0 {
        if all_cleaned_empty && let Some(summary) = &state.clean_summary {
            let title = tr_pick(lang, "All cleaned!", "Đã dọn sạch!");
            let body_en = format!(
                "Cleaned {} item(s) ({} freed). Run Refresh to scan again.",
                summary.succeeded_count,
                format_bytes(summary.freed_bytes),
            );
            let body_vi = format!(
                "Đã dọn {} mục (giải phóng {}). Nhấn Làm mới để quét lại.",
                summary.succeeded_count,
                format_bytes(summary.freed_bytes),
            );
            let body = tr_pick(lang, &body_en, &body_vi).to_string();
            let rescan_cta = Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveSection);
                })
                .build(k)
                .key("cleaner-empty-rescan-cta");
            empty_state_card(
                theme,
                "cleaner-all-cleaned",
                &glyphs::CHECK,
                Some(k.c.success.fg),
                title,
                body,
                Some(rescan_cta),
            )
        } else {
            let scan_cta = Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .icon(&glyphs::SPARKLE)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RefreshActiveSection);
                })
                .build(k)
                .key("cleaner-empty-scan-cta");
            empty_state_card(
                theme,
                "cleaner-empty",
                &glyphs::SPARKLE,
                Some(k.c.text_accent),
                effective_subview.label(lang),
                tr(lang, "gui.cleaner.run_refresh_to_scan_system"),
                Some(scan_cta),
            )
        }
    } else {
        render_cleaner_items_card(
            state,
            theme,
            lang,
            total_items,
            all_visible_selected,
            stats.section_selected_count > 0,
            summary_text,
            dispatch,
        )
    };

    let is_danger_mode = matches!(
        state.deletion_mode,
        DeletionMode::Permanent | DeletionMode::Shred
    );
    let selected_count_label = tr_args(
        lang,
        "gui.cleaner.selected",
        &[&stats.section_selected_count.to_string()],
    );

    // Floating frosted-glass StickyActionDock pinned at bottom (sole home of Deletion Mode,
    // preserving `toolbar_count == 1`).
    let sticky_dock = StickyActionDock::new("cleaner-action-bar")
        .danger(is_danger_mode)
        .leading(neutral_badge(theme, selected_count_label))
        .leading(
            RollingText::new(
                "cleaner-dock-bytes-rolling",
                format_bytes(stats.section_selected_bytes),
            )
            .font(theme.ty_kpi)
            .color(if is_danger_mode {
                k.c.danger.fg
            } else {
                k.c.text_accent
            })
            .duration(0.38)
            .reduced_motion(reduced_motion)
            .build(k),
        )
        .center(deletion_mode_pills_compact_keyed(
            theme,
            lang,
            "deletion-mode-bar",
            state.deletion_mode,
            true,
            state.ui_mode.is_power(),
            dispatch,
        ))
        .trailing(
            Button::new(tr(lang, "gui.cleaner.clean_safe"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanSafeItems);
                })
                .build(k)
                .key("cleaner-clean-safe-btn"),
        )
        .trailing(
            Button::new(tr(lang, "gui.cleaner.run_clean"))
                .variant(if is_danger_mode {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Submit
                })
                .control_size(ControlSize::Regular)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanCleaner);
                })
                .build(k)
                .key("cleaner-clean-btn"),
        )
        .build(theme)
        .role("region");

    let mut root_col = col()
        .key("view-cleaner")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(header_stack);

    if state.deletion_mode == DeletionMode::Shred && state.ui_mode == crate::state::GuiUiMode::Power
    {
        root_col = root_col.child(render_nist_guidance_banner(state, theme, dispatch));
    }

    if let Some(banner) = render_post_clean_banner(state, theme, dispatch) {
        root_col = root_col.child(banner);
    }

    if state.post_clean_trash_pending_bytes > 0 {
        let pending_msg = tr(lang, "cleaner.trash_pending_notice").replace(
            "{size}",
            &format_bytes(state.post_clean_trash_pending_bytes),
        );
        let empty_cta = Button::new(tr(lang, "cleaner.trash_pending_empty_cta"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Mini)
            .disabled(state.backend_read_only)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::RequestEmptyTrash);
            })
            .build(k)
            .key("cleaner-trash-pending-empty-btn");
        root_col = root_col.child(callout_banner(
            theme,
            "cleaner-trash-pending-banner",
            tr(lang, "delete_mode.trash"),
            pending_msg,
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            vec![empty_cta],
        ));
    }

    if let Some(impact) = render_cleaner_impact_card(state, theme, lang, reduced_motion, dispatch) {
        root_col = root_col.child(impact);
    }

    if let Some(undo_bar) = render_cleaner_undo_bar(state, theme, lang, dispatch) {
        root_col = root_col.child(undo_bar);
    }
    if state.ui_mode.is_power() {
        if let Some((_, _, script)) = state.emitted_script_preview.as_deref() {
            let preview: String = script.lines().take(8).collect::<Vec<_>>().join("\n");
            root_col = root_col.child(copyable_command_box_localized(
                theme,
                lang,
                "cleaner-emitted-script-preview",
                &preview,
                tr(lang, "key.copy"),
                dispatch,
            ));
        }
        if state.winapp2_panel_open {
            root_col = root_col.child(render_winapp2_import_panel(state, theme, lang, dispatch));
        }
    }
    if let Some(exp) = &state.last_explanation {
        root_col = root_col.child(callout_banner(
            theme,
            "cleaner-explainer-banner",
            format!("{} — {}", tr(lang, "explainer.title"), exp.title),
            format!("{} ({})", exp.summary, exp.safety_notes),
            k.c.info.fg,
            k.c.info.bg,
            k.c.info.border,
            Vec::new(),
        ));
    }

    root_col = root_col.child(list_section);

    if state.last_cleanup_plan.is_some() {
        root_col = root_col.child(render_cleanup_plan_card(state, theme, dispatch));
    }

    root_col
        .child(el().w_full().h(76.0).a11y_hidden())
        .child(sticky_dock)
}

#[allow(clippy::too_many_arguments)]
fn render_cleaner_items_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    total_items: usize,
    all_visible_selected: bool,
    has_selection: bool,
    summary_text: String,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut quick_helpers = vec![(
        "cleaner-select-safe-btn".to_string(),
        tr(lang, "gui.filter.select_safe_short").to_string(),
        GuiAction::SelectSafeCleanerItems,
    )];
    if has_selection {
        quick_helpers.push((
            "cleaner-clear-sel-btn".to_string(),
            tr(lang, "gui.filter.clear_short").to_string(),
            GuiAction::ClearCleanerSelection,
        ));
    }
    let selection_header = list_selection_header(
        theme,
        "cleaner-selection-bar",
        all_visible_selected,
        tr(
            lang,
            if all_visible_selected {
                "gui.cleaner.deselect_all"
            } else {
                "gui.cleaner.select_all"
            },
        ),
        "cleaner-select-all-btn",
        GuiAction::ToggleSelectAllCleanerItems,
        quick_helpers,
        summary_text,
        dispatch,
    );
    let max_bytes = (0..total_items)
        .filter_map(|i| state.filtered_cleaner_item_at(i).map(|it| it.size_bytes))
        .max()
        .unwrap_or(1)
        .max(1);
    let (start, end, pager) = pagination_bar_with_page_size(
        theme,
        "cleaner",
        GuiListKind::Cleaner,
        total_items,
        CLEANER_PAGE_SIZE,
        state,
        dispatch,
    );

    let (hdr_item, hdr_size) = (
        tr(lang, "gui.cleaner.item_path"),
        tr(lang, "gui.cleaner.size"),
    );
    let reveal_label = tr(lang, "gui.charts.reveal_in_file_manager");
    let copy_label = tr(lang, "gui.cleaner.copy_path");

    let col_header = row()
        .w_full()
        .min_w(0.0)
        .px(12.0)
        .py(6.0)
        .gap(10.0)
        .center_y()
        .child(
            text(hdr_item)
                .font(theme.ty_overline)
                .color(k.c.text_faint)
                .grow(1.0),
        )
        .child(text(hdr_size).font(theme.ty_overline).color(k.c.text_faint));

    let mut rows_col = col()
        .w_full()
        .min_w(0.0)
        .padding(6.0)
        .gap(3.0)
        .child(col_header);

    for idx in start..end {
        let Some(item) = state.filtered_cleaner_item_at(idx) else {
            continue;
        };
        let checked = state.is_item_selected(&item.id);
        let inspected = state.selected_cleaner_item_id.as_deref() == Some(item.id.as_str());
        let ratio = (item.size_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
        let item_outcome = state.cleaner_item_outcome(&item.id);

        let id_toggle = item.id.clone();
        let id_inspect = item.id.clone();
        let path_reveal = item.path.clone();
        let path_copy = item.path.clone();

        let mut title_row = row()
            .w_full()
            .min_w(0.0)
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                text(&item.label)
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .truncate(),
            )
            .child(neutral_badge(
                theme,
                localized_cleaner_category(lang, item.category),
            ))
            .child(risk_badge(theme, item.risk));

        if matches!(item.method, CleanMethod::CloudDehydrate) {
            title_row = title_row.child(
                status_pill(
                    theme,
                    tr(lang, "cloud.dehydrate"),
                    k.c.info.fg,
                    k.c.info.bg,
                    k.c.info.border,
                )
                .key(format!("cleaner-dehydrate-badge-{idx}")),
            );
        }
        if !item.active_pids.is_empty() {
            title_row = title_row.child(active_pids_badge(
                theme,
                lang,
                item.active_pids.len(),
                format!("cleaner-active-pids-{idx}"),
            ));
        }
        if let Some(outcome) = item_outcome
            && let Some(badge) = render_clean_outcome_badge(
                theme,
                lang,
                outcome,
                format!("cleaner-item-outcome-{idx}"),
            )
        {
            title_row = title_row.child(badge);
        }

        let (subtitle, subtitle_color) = if let Some(outcome) = item_outcome
            && let Some(reason) = outcome.error.as_deref()
        {
            (
                format!("{reason} · {}", item.path.display()),
                outcome_subtitle_color(theme, outcome),
            )
        } else {
            (
                tr_args(
                    lang,
                    "gui.cleaner.file_s",
                    &[
                        &item.file_count.to_string(),
                        &item.path.display().to_string(),
                    ],
                ),
                k.c.text_faint,
            )
        };

        let explainer_caption =
            cached_cleaner_summary(&item.cleaner_id, &item.label, &state.config);
        let item_cid = item.cleaner_id.clone();
        let item_lbl = item.label.clone();

        // Strictly separate row click = Inspect vs checkbox click = Select.
        let inspect_body = col()
            .key(format!("cleaner-item-{idx}"))
            .role("button")
            .label(format!(
                "{} ({}) — {}",
                item.label,
                format_bytes(item.size_bytes),
                item.path.display()
            ))
            .w_full()
            .min_w(0.0)
            .gap(2.0)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::InspectCleanerItem(id_inspect.clone()));
            })
            .child(title_row)
            .child(
                text(subtitle)
                    .font(theme.ty_mono_path)
                    .color(subtitle_color)
                    .truncate()
                    .w_full(),
            )
            .child(
                row()
                    .w_full()
                    .min_w(0.0)
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(explainer_caption)
                            .key(format!("cleaner-item-explainer-{idx}"))
                            .font(k.ty.small)
                            .color(k.c.text_muted)
                            .truncate()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                    )
                    .child(
                        Button::new(tr(lang, "explainer.explain_btn"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::ExplainEntity {
                                        kind: ExplainerKind::Cleaner,
                                        identifier: item_cid.clone(),
                                        detail: Some(item_lbl.clone()),
                                        use_ai_fallback: false,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("cleaner-explain-btn-{idx}")),
                    ),
            );

        let mut trailing_row = row().shrink().min_w(0.0).gap(8.0).center_y();
        if item.requires_elevation.is_some() {
            let id_elev = item.id.clone();
            trailing_row = trailing_row.child(
                Button::new(tr(lang, "gui.cleaner.elevate_btn"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .icon(&glyphs::LOCK)
                    .on_press_tx(move |st: &mut S, tx: &mut Tx| {
                        dispatch(st, tx, GuiAction::RequestElevateItem(id_elev.clone()));
                    })
                    .build(k)
                    .key(format!("elevate-item-{idx}")),
            );
        }
        trailing_row = trailing_row.child(
            col()
                .w(84.0)
                .items_end()
                .gap(3.0)
                .child(
                    text(format_bytes(item.size_bytes))
                        .font(theme.ty_mono_num)
                        .color(size_heat_color(theme, ratio)),
                )
                .child(render_size_heat_bar(theme, ratio)),
        );

        let row_el = InteractiveRow::new(
            format!("cleaner-row-{idx}"),
            format!("{} ({})", item.label, format_bytes(item.size_bytes)),
            inspect_body,
        )
        .selected(inspected)
        .accent(theme.risk_color(item.risk))
        .padding(10.0, 8.0)
        .leading(
            Checkbox::new(checked)
                .label(&item.label)
                .hide_label()
                .on_toggle_tx(move |st: &mut S, tx: &mut Tx| {
                    dispatch(st, tx, GuiAction::ToggleCleanItem(id_toggle.clone()));
                })
                .build(k)
                .key(format!("cleaner-item-check-{idx}")),
        )
        .hover_action(
            IconButton::new(&glyphs::FOLDER)
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .label(reveal_label)
                .on_press_tx(move |st: &mut S, tx: &mut Tx| {
                    dispatch(st, tx, GuiAction::RevealPath(path_reveal.clone()));
                })
                .build(k),
        )
        .hover_action(
            IconButton::new(&glyphs::COPY)
                .variant(IconButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .label(copy_label)
                .on_press_tx(move |st: &mut S, tx: &mut Tx| {
                    dispatch(st, tx, GuiAction::CopyPathToClipboard(path_copy.clone()));
                })
                .build(k),
        )
        .trailing(trailing_row)
        .build(theme);

        rows_col = rows_col.child(row_el);
    }

    let card_inner = col()
        .w_full()
        .min_w(0.0)
        .clip_rounded(k.radius.lg)
        .child(selection_header)
        .child(rows_col);
    let card = apply_card_surface(card_inner, theme, k.radius.lg);
    if let Some(p) = pager {
        col().w_full().min_w(0.0).gap(8.0).child(card).child(p)
    } else {
        card
    }
}

fn is_failed_outcome(outcome: &CleanItemOutcome) -> bool {
    let is_skipped = outcome.outcome.eq_ignore_ascii_case("skipped")
        || outcome.outcome.eq_ignore_ascii_case("alreadydataless")
        || outcome.outcome.eq_ignore_ascii_case("dryrun");
    outcome.outcome.eq_ignore_ascii_case("failed") || (outcome.error.is_some() && !is_skipped)
}

pub(crate) fn outcome_subtitle_color(
    theme: &BroomieTheme,
    outcome: &CleanItemOutcome,
) -> rune::Color {
    if is_failed_outcome(outcome) {
        theme.kit.c.danger.fg
    } else if outcome.outcome.eq_ignore_ascii_case("dryrun") {
        theme.kit.c.info.fg
    } else {
        theme.kit.c.warning.fg
    }
}

pub(crate) fn render_clean_outcome_badge(
    theme: &BroomieTheme,
    lang: Language,
    outcome: &CleanItemOutcome,
    key: String,
) -> Option<El> {
    let k = &theme.kit;
    if is_failed_outcome(outcome) {
        let label = tr(lang, "gui.disk.outcome.failed");
        Some(
            status_pill(
                theme,
                label,
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
            )
            .key(key),
        )
    } else if outcome.outcome.eq_ignore_ascii_case("skipped")
        || outcome.outcome.eq_ignore_ascii_case("alreadydataless")
    {
        let label = tr(lang, "gui.disk.outcome.skipped");
        Some(
            status_pill(
                theme,
                label,
                k.c.warning.fg,
                k.c.warning.bg,
                k.c.warning.border,
            )
            .key(key),
        )
    } else if outcome.outcome.eq_ignore_ascii_case("dryrun") {
        let label = tr(lang, "delete_mode.dry_run");
        Some(status_pill(theme, label, k.c.info.fg, k.c.info.bg, k.c.info.border).key(key))
    } else {
        None
    }
}

pub(crate) fn render_post_clean_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if !state.clean_banner_visible {
        return None;
    }
    let summary = state.clean_summary.as_ref()?;
    let k = &theme.kit;
    let lang = state.active_lang();
    let freed = format_bytes(summary.freed_bytes);

    let (role, msg) = if summary.mode == DeletionMode::DryRun {
        let text_msg = tr_fmt(
            lang,
            "gui.cleaner.dry_run_preview_item_s",
            &[
                ("0", &summary.succeeded_count.to_string()),
                ("freed", &freed),
                ("1", &summary.skipped_count.to_string()),
                ("2", &summary.failed_count.to_string()),
            ],
        );
        (k.c.info, text_msg)
    } else if summary.failed_count > 0 {
        let text_msg = tr_fmt(
            lang,
            "gui.cleaner.cleaned_item_s_freed_skipped",
            &[
                ("0", &summary.succeeded_count.to_string()),
                ("freed", &freed),
                ("1", &summary.skipped_count.to_string()),
                ("2", &summary.failed_count.to_string()),
            ],
        );
        (k.c.danger, text_msg)
    } else if summary.skipped_count > 0 {
        let text_msg = tr_fmt(
            lang,
            "gui.cleaner.cleaned_item_s_freed_skipped_2",
            &[
                ("0", &summary.succeeded_count.to_string()),
                ("freed", &freed),
                ("1", &summary.skipped_count.to_string()),
            ],
        );
        (k.c.warning, text_msg)
    } else {
        let text_msg = tr_fmt(
            lang,
            "gui.cleaner.cleaned_item_s_freed_deleted",
            &[
                ("0", &summary.succeeded_count.to_string()),
                ("freed", &freed),
            ],
        );
        (k.c.success, text_msg)
    };

    let dismiss_label = tr(lang, "impact.btn_dismiss");

    Some(
        row()
            .key("cleaner-post-clean-banner")
            .w_full()
            .min_w(0.0)
            .padding(10.0)
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(role.bg)
            .border(1.0, role.border)
            .child(
                text(msg)
                    .font(k.ty.small_medium)
                    .color(role.fg)
                    .wrap()
                    .grow(1.0),
            )
            .child(
                Button::new(dismiss_label)
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(s, tx, GuiAction::DismissCleanBanner);
                    })
                    .build(k)
                    .key("cleaner-dismiss-clean-banner-btn"),
            ),
    )
}

fn render_nist_guidance_banner<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let mut c = col()
        .key("cleaner-nist-guidance")
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .continuous_corners()
        .fill(k.c.warning.bg)
        .border(1.0, k.c.warning.border)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "privacy.nist_ssd_note"))
                        .font(k.ty.small_medium)
                        .color(k.c.warning.fg)
                        .wrap()
                        .grow(1.0),
                )
                .child(
                    Button::new(tr(lang, "jobs.refresh"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ProbeVolumeSanitization);
                        })
                        .build(k)
                        .key("nist-probe-btn"),
                ),
        );

    if let Some(prof) = &state.volume_sanitization {
        let (yes_lbl, no_lbl, unk_lbl) = (
            tr(lang, "gui.cleaner.yes"),
            tr(lang, "gui.cleaner.no"),
            tr(lang, "gui.cleaner.unknown"),
        );
        c = c.child(
            text(format!(
                "{}: {} • SSD: {} • CoW: {} — {}",
                tr_pick(lang, "Volume", "Ổ đĩa"),
                prof.filesystem.as_deref().unwrap_or(unk_lbl),
                prof.is_ssd
                    .map(|b| if b { yes_lbl } else { no_lbl })
                    .unwrap_or(unk_lbl),
                if prof.is_cow_fs { yes_lbl } else { no_lbl },
                prof.nist_guidance
            ))
            .font(theme.ty_mono_path)
            .color(k.c.text_base)
            .wrap(),
        );
    }
    c
}

fn render_cleanup_plan_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    let gen_btn = Button::new(tr(lang, "plan.title"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::GenerateCleanupPlan);
        })
        .build(k)
        .key("plan-generate-btn");

    let mut actions = vec![gen_btn];
    if let Some(plan) = &state.last_cleanup_plan {
        let verify_label = tr(lang, "gui.cleaner.verify_plan");
        let export_json_label = tr(lang, "gui.cleaner.export_plan_json");
        let plan_json = format_cleanup_plan_json(plan);
        let export_toast = tr(lang, "gui.cleaner.cleanupplan_json_copied_to_clipboard").to_string();
        actions.push(
            Button::new(verify_label)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&glyphs::CHECK)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    let cur_lang = s.gui().active_lang();
                    if let Some(p) = s.gui().last_cleanup_plan.clone() {
                        match verify_cleanup_plan(&p, Some(&p.plan_sha256)) {
                            Ok(()) => {
                                let short: String = p.plan_sha256.chars().take(12).collect();
                                let msg = tr_fmt(
                                    cur_lang,
                                    "gui.cleaner.cleanupplan_sha_256_verified_item",
                                    &[("short", &short), ("0", &p.items.len().to_string())],
                                );
                                s.gui_mut().status_message = msg.clone();
                                s.gui_mut().push_toast(
                                    GuiToastLevel::Success,
                                    tr(cur_lang, "plan.title"),
                                    msg,
                                    None,
                                );
                            }
                            Err(err) => {
                                let msg = tr_fmt(
                                    cur_lang,
                                    "gui.cleaner.cleanupplan_verification_failed",
                                    &[("err", &err.to_string())],
                                );
                                s.gui_mut().status_message = msg.clone();
                                s.gui_mut().push_toast(
                                    GuiToastLevel::Error,
                                    tr(cur_lang, "plan.title"),
                                    msg,
                                    None,
                                );
                            }
                        }
                        if let Some(ms) = s.gui().next_toast_expiry_ms(now_epoch_ms()) {
                            tx.wake_after(Duration::from_millis(ms));
                        }
                    }
                })
                .build(k)
                .key("plan-verify-btn"),
        );
        if state.ui_mode == crate::state::GuiUiMode::Power {
            actions.push(
                Button::new(export_json_label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&glyphs::COPY)
                    .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                        dispatch(
                            s,
                            tx,
                            GuiAction::CopyText {
                                text: plan_json.clone(),
                                toast_message: export_toast.clone(),
                            },
                        );
                    })
                    .build(k)
                    .key("plan-export-json-btn"),
            );
        }
        actions.push(
            Button::new(tr(lang, "plan.apply_dry_run"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::DryRunCleanupPlan);
                })
                .build(k)
                .key("plan-dry-run-btn"),
        );
    }

    let body = if let Some(plan) = &state.last_cleanup_plan {
        let verify_result = verify_cleanup_plan(plan, Some(&plan.plan_sha256));
        let cli_apply_cmd = format!(
            "broomie clean --apply-plan cleanup-plan.json --verify-sha256 {}",
            plan.plan_sha256
        );
        let mut plan_col = col()
            .w_full()
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .child(if verify_result.is_ok() {
                        status_pill(
                            theme,
                            tr(lang, "plan.verify_sha256"),
                            k.c.success.fg,
                            k.c.success.bg,
                            k.c.success.border,
                        )
                    } else {
                        status_pill(
                            theme,
                            tr(lang, "gui.cleaner.integrity_mismatch"),
                            k.c.danger.fg,
                            k.c.danger.bg,
                            k.c.danger.border,
                        )
                    })
                    .child(neutral_badge(
                        theme,
                        tr_args(
                            lang,
                            "gui.cleaner.v_items_selected",
                            &[
                                &plan.version.to_string(),
                                localized_scan_profile(lang, plan.profile),
                                localized_deletion_mode(lang, plan.deletion_mode),
                                &plan.items.len().to_string(),
                                &format_bytes(plan.total_bytes),
                                &format_bytes(plan.selected_bytes),
                            ],
                        ),
                    )),
            )
            .child(copyable_command_box_localized(
                theme,
                lang,
                "plan-sha256-copy",
                &plan.plan_sha256,
                tr(lang, "gui.cleaner.cleanup_plan_sha_256_copied"),
                dispatch,
            ))
            .child(copyable_command_box_localized(
                theme,
                lang,
                "plan-cli-apply-copy",
                &cli_apply_cmd,
                tr(lang, "gui.cleaner.cli_verification_command_copied"),
                dispatch,
            ));

        if let Err(err) = verify_result {
            plan_col = plan_col.child(
                text(err.to_string())
                    .font(k.ty.small)
                    .color(k.c.danger.fg)
                    .wrap()
                    .w_full(),
            );
        }
        plan_col
    } else {
        empty_state_card(
            theme,
            "plan-empty",
            &glyphs::FILE_TEXT,
            Some(k.c.info.fg),
            tr(lang, "plan.title"),
            tr(lang, "gui.cleaner.generate_a_deterministic_sha_256"),
            None,
        )
    };

    section_card(
        theme,
        "cleaner-cleanup-plan-card",
        tr(lang, "plan.title"),
        Some(tr(lang, "plan.verify_sha256").to_string()),
        Some(k.c.info.fg),
        Some(&glyphs::FILE_TEXT),
        actions,
        body,
    )
}

/// Shared v0.4.0 Privacy & Hygiene section surfaced in both Cleaner (`PrivacyHygiene` tab) and Optimize views.
pub(crate) fn render_privacy_hygiene_section<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();

    // 1. OS Activity Traces
    let traces_body = if state.os_traces.is_empty() {
        let scan_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::ScanOsTraces);
            })
            .build(k);
        empty_state_card(
            theme,
            "privacy-os-traces-empty",
            &glyphs::EYE,
            Some(k.c.info.fg),
            tr(lang, "privacy.os_traces"),
            tr(lang, "gui.cleaner.scan_os_activity_traces_xbel"),
            Some(scan_cta),
        )
    } else {
        let mut tcol = col().w_full().gap(5.0);
        for (idx, trace) in state.os_traces.iter().enumerate() {
            let safe_lbl = tr(lang, "gui.cleaner.risk_safe");
            let audit_lbl = tr(lang, "gui.cleaner.audit_only");
            let body = col()
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    row()
                        .w_full()
                        .min_w(0.0)
                        .gap(6.0)
                        .center_y()
                        .flex_wrap()
                        .child(text(&trace.name).font(k.ty.ui_medium).color(k.c.text_base))
                        .child(if trace.safe_to_clean {
                            status_pill(
                                theme,
                                safe_lbl,
                                k.c.success.fg,
                                k.c.success.bg,
                                k.c.success.border,
                            )
                        } else {
                            status_pill(theme, audit_lbl, k.c.info.fg, k.c.info.bg, k.c.info.border)
                        }),
                )
                .child(
                    text(format!("{} — {}", trace.path.display(), trace.note))
                        .font(theme.ty_mono_path)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                );
            tcol = tcol.child(
                InteractiveRow::new(format!("os-trace-row-{idx}"), &trace.name, body)
                    .padding(10.0, 8.0)
                    .trailing(
                        text(format_bytes(trace.size_bytes))
                            .font(theme.ty_mono_num)
                            .color(k.c.text_accent),
                    )
                    .build(theme),
            );
        }
        tcol
    };
    let os_traces_card = section_card(
        theme,
        "privacy-os-traces-card",
        tr(lang, "privacy.os_traces"),
        None,
        Some(k.c.info.fg),
        Some(&glyphs::EYE),
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::ScanOsTraces);
                })
                .build(k)
                .key("privacy-os-traces-scan-btn"),
            Button::new(tr(lang, "gui.cleaner.run_clean"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .disabled(state.os_trace_clean_items().is_empty())
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestCleanOsTraces);
                })
                .build(k)
                .key("privacy-os-traces-clean-btn"),
        ],
        traces_body,
    );

    // 2. Plaintext Secret Hygiene Audit (strictly redacted)
    let mut secret_col = col().w_full().gap(6.0).child(
        row()
            .w_full()
            .padding(8.0)
            .radius(k.radius.sm)
            .continuous_corners()
            .fill(k.c.info.bg)
            .border(1.0, k.c.info.border)
            .child(
                text(tr(lang, "privacy.secret_redacted_note"))
                    .font(k.ty.small_medium)
                    .color(k.c.info.fg)
                    .wrap(),
            ),
    );
    if let Some(report) = &state.secret_hygiene {
        if report.findings.is_empty() {
            secret_col = secret_col.child(
                text(tr_args(
                    lang,
                    "gui.cleaner.no_plaintext_secret_findings_file",
                    &[&report.scanned_files.to_string()],
                ))
                .font(k.ty.small)
                .color(k.c.success.fg),
            );
        } else {
            for (idx, finding) in report.findings.iter().enumerate() {
                let sev_role = match finding.severity {
                    SecretSeverity::High => k.c.danger,
                    SecretSeverity::Medium => k.c.warning,
                    SecretSeverity::Low => k.c.info,
                };
                let sev_label = match finding.severity {
                    SecretSeverity::High => tr(lang, "tools.confidence_high"),
                    SecretSeverity::Medium => tr(lang, "tools.confidence_medium"),
                    SecretSeverity::Low => tr(lang, "tools.confidence_low"),
                };
                let loc = match finding.line_number {
                    Some(line) => format!("{}:{}", finding.path.display(), line),
                    None => finding.path.display().to_string(),
                };
                let kind_badge = match finding.kind {
                    SecretFindingKind::AgentMcpPlaintextSecret => status_pill(
                        theme,
                        tr(lang, "security.agent_mcp_secret"),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ),
                    SecretFindingKind::AgentDangerousAutoApprove => status_pill(
                        theme,
                        tr(lang, "security.agent_yolo_flag"),
                        k.c.danger.fg,
                        k.c.danger.bg,
                        k.c.danger.border,
                    ),
                    SecretFindingKind::UntrustedAgentMcpOrHook => status_pill(
                        theme,
                        tr(lang, "security.agent_untrusted_hook"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ),
                    SecretFindingKind::WeakAgentAuthPermissions => status_pill(
                        theme,
                        tr(lang, "security.agent_auth_perms"),
                        k.c.warning.fg,
                        k.c.warning.bg,
                        k.c.warning.border,
                    ),
                    SecretFindingKind::ShellHistoryToken => {
                        neutral_badge(theme, tr(lang, "gui.cleaner.shell_history_token"))
                    }
                    SecretFindingKind::WeakSshKeyPermissions => {
                        neutral_badge(theme, tr(lang, "gui.cleaner.weak_ssh_key_perms"))
                    }
                    SecretFindingKind::StaleEnvBackup => {
                        neutral_badge(theme, tr(lang, "gui.cleaner.stale_env_backup"))
                    }
                    SecretFindingKind::PlaintextCloudCredentialCache => {
                        neutral_badge(theme, tr(lang, "gui.cleaner.cloud_credential_cache"))
                    }
                }
                .key(format!("secret-finding-kind-{idx}"));

                let mut frow = row()
                    .key(format!("secret-finding-row-{idx}"))
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .continuous_corners()
                    .fill(k.c.layer_02)
                    .child(status_pill(
                        theme,
                        sev_label,
                        sev_role.fg,
                        sev_role.bg,
                        sev_role.border,
                    ))
                    .child(kind_badge)
                    .child(neutral_badge(theme, &finding.rule_id))
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(format!("{loc} • {}", finding.redacted_preview))
                                    .font(theme.ty_mono_path)
                                    .color(k.c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(&finding.remediation)
                                    .font(k.ty.small)
                                    .color(k.c.text_muted)
                                    .wrap(),
                            ),
                    );
                if finding.can_fix_permissions {
                    let fix_path = finding.path.clone();
                    frow = frow.child(
                        Button::new(tr(lang, "privacy.fix_ssh_perms"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestFixSshKeyPermissions {
                                        path: fix_path.clone(),
                                        dry_run: false,
                                    },
                                );
                            })
                            .build(k)
                            .key(format!("privacy-fix-ssh-perms-btn-{idx}")),
                    );
                }
                secret_col = secret_col.child(frow);
            }
        }
    }
    let secret_card = section_card(
        theme,
        "privacy-secret-hygiene-card",
        tr(lang, "privacy.secret_audit"),
        None,
        Some(k.c.warning.fg),
        Some(&glyphs::LOCK),
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AuditSecretHygiene);
                })
                .build(k)
                .key("privacy-secret-audit-btn"),
        ],
        secret_col,
    );

    // 3. Privacy Permissions Audit
    let perms_body = if let Some(report) = &state.privacy_permissions {
        let mut pcol = col().w_full().gap(6.0);
        for note in &report.source_notes {
            pcol = pcol.child(text(note).font(k.ty.small).color(k.c.text_muted).wrap());
        }
        if report.entries.is_empty() {
            pcol = pcol.child(
                text(tr(lang, "gui.cleaner.no_application_privacy_permissions_r"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            let (granted_lbl, denied_lbl) = (
                tr(lang, "gui.modal.granted"),
                tr(lang, "gui.cleaner.denied"),
            );
            let (p_start, p_end, perms_pager) = pagination_bar_with_page_size(
                theme,
                "privacy-perms",
                GuiListKind::CleanerPrivacyPerms,
                report.entries.len(),
                25,
                state,
                dispatch,
            );
            for (idx, entry) in report.entries[p_start..p_end].iter().enumerate() {
                pcol = pcol.child(
                    row()
                        .key(format!("privacy-perm-row-{idx}"))
                        .w_full()
                        .padding(8.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .radius(k.radius.sm)
                        .continuous_corners()
                        .fill(k.c.layer_02)
                        .child(
                            text(&entry.app_name)
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base),
                        )
                        .child(neutral_badge(
                            theme,
                            localized_permission_category(lang, entry.category),
                        ))
                        .child(if entry.granted {
                            status_pill(
                                theme,
                                granted_lbl,
                                k.c.warning.fg,
                                k.c.warning.bg,
                                k.c.warning.border,
                            )
                        } else {
                            status_pill(
                                theme,
                                denied_lbl,
                                k.c.success.fg,
                                k.c.success.bg,
                                k.c.success.border,
                            )
                        })
                        .child(neutral_badge(theme, &entry.source))
                        .child(spacer())
                        .child(
                            text(&entry.detail)
                                .font(theme.ty_mono_path)
                                .color(k.c.text_muted)
                                .truncate(),
                        ),
                );
            }
            if let Some(pager_el) = perms_pager {
                pcol = pcol.child(pager_el);
            }
        }
        pcol
    } else {
        let audit_cta = Button::new(tr(lang, "jobs.refresh"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::AuditPrivacyPermissions);
            })
            .build(k);
        empty_state_card(
            theme,
            "privacy-perms-empty",
            &glyphs::LOCK,
            Some(k.c.info.fg),
            tr(lang, "privacy.permissions_audit"),
            tr(lang, "gui.cleaner.inspect_tcc_flatpak_overrides_and"),
            Some(audit_cta),
        )
    };
    let perms_card = section_card(
        theme,
        "privacy-permissions-card",
        tr(lang, "privacy.permissions_audit"),
        None,
        Some(k.c.info.fg),
        Some(&glyphs::LOCK),
        vec![
            Button::new(tr(lang, "jobs.refresh"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::AuditPrivacyPermissions);
                })
                .build(k)
                .key("privacy-permissions-audit-btn"),
        ],
        perms_body,
    );

    // 4. EXIF / Document Metadata Scrubber
    let mut scrub_actions = vec![
        Button::new(tr(lang, "picker.choose_file"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(s, tx, GuiAction::PickFile(FilePickTarget::MetadataInspect));
            })
            .build(k)
            .key("privacy-metadata-pick-btn"),
    ];
    if let Some(rep) = &state.metadata_report
        && rep.supported_for_scrub
    {
        let p_dry = rep.path.clone();
        let p_scrub = rep.path.clone();
        scrub_actions.push(
            Button::new(tr(lang, "delete_mode.dry_run"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestScrubFileMetadata {
                            paths: vec![p_dry.clone()],
                            dry_run: true,
                        },
                    );
                })
                .build(k)
                .key("privacy-metadata-dry-run-btn"),
        );
        scrub_actions.push(
            Button::new(tr(lang, "privacy.scrub_metadata"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(
                        s,
                        tx,
                        GuiAction::RequestScrubFileMetadata {
                            paths: vec![p_scrub.clone()],
                            dry_run: false,
                        },
                    );
                })
                .build(k)
                .key("privacy-metadata-scrub-btn"),
        );
    }

    let mut meta_col = col().w_full().gap(6.0);
    if let Some(rep) = &state.metadata_report {
        let mut head_row = row()
            .w_full()
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                text(rep.path.display().to_string())
                    .font(theme.ty_mono_path)
                    .color(k.c.text_base),
            )
            .child(neutral_badge(
                theme,
                localized_metadata_format(lang, rep.format),
            ))
            .child(neutral_badge(
                theme,
                tr_args(
                    lang,
                    "gui.cleaner.removable",
                    &[&format_bytes(rep.removable_bytes)],
                ),
            ));
        if rep.has_gps {
            head_row = head_row.child(status_pill(
                theme,
                tr(lang, "privacy.scrub_gps_found"),
                k.c.danger.fg,
                k.c.danger.bg,
                k.c.danger.border,
            ));
        }
        meta_col = meta_col.child(head_row);
        for (idx, f) in rep.findings.iter().enumerate() {
            meta_col = meta_col.child(
                row()
                    .key(format!("metadata-finding-{idx}"))
                    .w_full()
                    .padding(6.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.xs)
                    .fill(k.c.layer_02)
                    .child(neutral_badge(theme, &f.key))
                    .child(
                        text(&f.summary)
                            .font(k.ty.small)
                            .color(k.c.text_base)
                            .wrap(),
                    ),
            );
        }
    } else {
        meta_col = meta_col.child(
            text(tr(lang, "gui.cleaner.choose_a_jpeg_png_webp"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        );
    }
    for (idx, res) in state.last_scrub_results.iter().enumerate() {
        let label = tr_args(lang, "gui.cleaner.scrub_result", &[&(idx + 1).to_string()]);
        meta_col = meta_col.child(kv_row(
            theme,
            &label,
            tr_args(
                lang,
                "gui.cleaner.chunks",
                &[
                    &res.path.display().to_string(),
                    localized_metadata_format(lang, res.format),
                    &format_bytes(res.bytes_before),
                    &format_bytes(res.bytes_after),
                    &res.chunks_removed.to_string(),
                    &res.note,
                ],
            ),
            true,
        ));
    }

    let scrub_card = section_card(
        theme,
        "privacy-metadata-scrub-card",
        tr(lang, "privacy.scrub_metadata"),
        None,
        Some(k.c.text_accent),
        Some(&glyphs::FILE_TEXT),
        scrub_actions,
        meta_col,
    );

    let mut col_root = col()
        .key("privacy-hygiene-section")
        .w_full()
        .gap(12.0)
        .child(os_traces_card);
    if state.ui_mode.is_power() {
        col_root = col_root.child(secret_card);
    }
    col_root = col_root.child(perms_card);
    if state.ui_mode.is_power() {
        col_root = col_root.child(scrub_card);
    }
    col_root = col_root.child(render_pup_scanner_card(state, theme, lang, dispatch));
    if state.ui_mode.is_power() {
        col_root = col_root
            .child(render_deep_hygiene_tools_card(state, theme, lang, dispatch))
            .child(render_wipe_free_space_card(state, theme, lang, dispatch));
    }
    col_root
}

fn render_cleaner_undo_bar<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> Option<El> {
    if state.recovery.audit_undo_sessions.is_empty() {
        return None;
    }
    let k = &theme.kit;
    let mut row_bar = row()
        .key("cleaner-undo-bar")
        .w_full()
        .min_w(0.0)
        .padding(10.0)
        .gap(8.0)
        .center_y()
        .flex_wrap()
        .child(
            text(tr(lang, "cleaner.undo_bar_title"))
                .font(k.ty.small_medium)
                .color(k.c.text_base),
        );
    for (i, sess) in state
        .recovery
        .audit_undo_sessions
        .iter()
        .take(4)
        .enumerate()
    {
        let sid = sess.session_id.clone();
        let lbl = format!(
            "{} ({}, {})",
            sess.session_id,
            sess.matched_items.len(),
            format_bytes(sess.total_bytes),
        );
        row_bar = row_bar.child(neutral_badge(theme, lbl)).child(
            Button::new(tr(lang, "cleaner.undo_restore_btn"))
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .disabled(state.backend_read_only)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::RequestUndoAuditSession(sid.clone()));
                })
                .build(k)
                .key(format!("cleaner-undo-session-btn-{i}")),
        );
    }
    Some(apply_card_surface(row_bar, theme, k.radius.md))
}

fn render_winapp2_import_panel<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let mut body = col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    Button::new(tr(lang, "winapp2.import_btn"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickFile(FilePickTarget::Winapp2IniFile));
                        })
                        .build(k)
                        .key("winapp2-pick-file-btn"),
                )
                .child(
                    el().w(240.0).child(
                        TextInput::new(&state.v13_edits.winapp2_sha256)
                            .placeholder(tr(lang, "winapp2.sha256_label"))
                            .label(tr(lang, "winapp2.sha256_label"))
                            .width(None)
                            .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.winapp2_sha256)
                            .on_change(move |s: &mut S, tx: &mut Tx| {
                                let v = s.gui().v13_edits.winapp2_sha256.text.clone();
                                dispatch(s, tx, GuiAction::SetWinapp2Sha256Draft(v));
                            })
                            .build(k)
                            .key("winapp2-sha256-input"),
                    ),
                )
                .child(
                    Button::new(tr(lang, "delete_mode.dry_run"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(state.winapp2_ini_draft.trim().is_empty())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let ini = s.gui().winapp2_ini_draft.clone();
                            let sha = s.gui().winapp2_sha256_draft.trim().to_string();
                            dispatch(
                                s,
                                tx,
                                GuiAction::ImportWinapp2Ini {
                                    source_label: "winapp2.ini".to_string(),
                                    ini_content: ini,
                                    expected_sha256: (!sha.is_empty()).then_some(sha),
                                    dry_run: true,
                                },
                            );
                        })
                        .build(k)
                        .key("winapp2-dry-run-btn"),
                )
                .child(
                    Button::new(tr(lang, "winapp2.import_btn"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .disabled(state.winapp2_ini_draft.trim().is_empty())
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            let ini = s.gui().winapp2_ini_draft.clone();
                            let sha = s.gui().winapp2_sha256_draft.trim().to_string();
                            dispatch(
                                s,
                                tx,
                                GuiAction::RequestImportWinapp2Ini {
                                    source_label: "winapp2.ini".to_string(),
                                    ini_content: ini,
                                    expected_sha256: (!sha.is_empty()).then_some(sha),
                                },
                            );
                        })
                        .build(k)
                        .key("winapp2-apply-btn"),
                ),
        )
        .child(
            TextInput::new(&state.v13_edits.winapp2_ini)
                .placeholder("[App Name *]\nFileKey1=%LocalAppData%\\Temp|*.*")
                .label(tr(lang, "winapp2.title"))
                .width(None)
                .on_edit(|s: &mut S| &mut s.gui_mut().v13_edits.winapp2_ini)
                .on_change(move |s: &mut S, tx: &mut Tx| {
                    let v = s.gui().v13_edits.winapp2_ini.text.clone();
                    dispatch(s, tx, GuiAction::SetWinapp2IniDraft(v));
                })
                .build(k)
                .key("winapp2-ini-input"),
        );

    if let Some(rep) = &state.winapp2_import_report {
        body = body
            .child(
                text(tr_fmt(
                    lang,
                    "winapp2.preview_title",
                    &[("count", &rep.imported_rules.len().to_string())],
                ))
                .font(k.ty.small_medium)
                .color(k.c.success.fg),
            )
            .child(
                text(tr_fmt(
                    lang,
                    "winapp2.regkey_skipped_notice",
                    &[("count", &rep.skipped_regkeys_count.to_string())],
                ))
                .font(k.ty.small)
                .color(k.c.info.fg)
                .wrap(),
            )
            .child(
                text(tr_fmt(
                    lang,
                    "winapp2.linter_rejected_notice",
                    &[("count", &rep.rejected_entries.len().to_string())],
                ))
                .font(k.ty.small)
                .color(k.c.warning.fg)
                .wrap(),
            );
    }

    section_card(
        theme,
        "cleaner-winapp2-card",
        tr(lang, "winapp2.title"),
        None,
        Some(k.c.info.fg),
        Some(&glyphs::FILE_TEXT),
        vec![],
        body,
    )
}

fn render_pup_scanner_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let scan_btn = Button::new(tr(lang, "pup.scan_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanPupThreats);
        })
        .build(k)
        .key("cleaner-pup-scan-btn");

    let mut body = col().w_full().gap(6.0).child(
        text(tr(lang, "pup.ondemand_note"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap(),
    );

    if let Some(rep) = &state.pup_scan_report {
        body = body.child(
            text(tr_fmt(
                lang,
                "pup.results_summary",
                &[
                    ("count", &rep.findings.len().to_string()),
                    ("scanned", &rep.scanned_files.to_string()),
                ],
            ))
            .font(k.ty.small_medium)
            .color(k.c.text_base),
        );
        if rep.findings.is_empty() {
            body = body.child(
                text(tr(lang, "pup.empty"))
                    .font(k.ty.small)
                    .color(k.c.success.fg),
            );
        } else {
            let (pup_start, pup_end, pup_pager) = pagination_bar_with_page_size(
                theme,
                "cleaner-pup",
                GuiListKind::CleanerPupFindings,
                rep.findings.len(),
                25,
                state,
                dispatch,
            );
            for (i, f) in rep.findings[pup_start..pup_end].iter().enumerate() {
                let p = f.path.clone();
                let rsn = f.name.clone();
                let rid = f.rule_id.clone();
                let sev = format!("{:?}", f.severity).to_ascii_lowercase();
                body = body.child(
                    row()
                        .key(format!("pup-finding-{i}"))
                        .w_full()
                        .padding(6.0)
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .radius(k.radius.xs)
                        .fill(k.c.layer_02)
                        .child(neutral_badge(theme, &f.rule_id))
                        .child(neutral_badge(theme, format!("{:?}", f.severity)))
                        .child(
                            text(f.path.display().to_string())
                                .font(theme.ty_mono_path)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0),
                        )
                        .child(
                            Button::new(tr(lang, "pup.quarantine_btn"))
                                .variant(ButtonVariant::Danger)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                    dispatch(
                                        s,
                                        tx,
                                        GuiAction::RequestQuarantineFile {
                                            path: p.clone(),
                                            reason: rsn.clone(),
                                            rule_id: rid.clone(),
                                            severity: sev.clone(),
                                        },
                                    );
                                })
                                .build(k)
                                .key(format!("pup-quarantine-btn-{i}")),
                        ),
                );
            }
            if let Some(pg) = pup_pager {
                body = body.child(pg);
            }
        }
    }

    section_card(
        theme,
        "cleaner-pup-scanner-card",
        tr(lang, "pup.title"),
        None,
        Some(k.c.warning.fg),
        Some(&glyphs::LOCK),
        vec![scan_btn],
        body,
    )
}

fn render_deep_hygiene_tools_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let pick_root = Button::new(tr(lang, "picker.choose_folder"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::PickFolder(FolderPickTarget::HygieneRoot));
        })
        .build(k)
        .key("hygiene-pick-root-btn");

    let sanitize_btn = Button::new(tr(lang, "hygiene.sanitizer_preview_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanFilenameSanitize);
        })
        .build(k)
        .key("hygiene-sanitize-scan-btn");

    let video_btn = Button::new(tr(lang, "hygiene.video_scan_btn"))
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::ScanCorruptedVideosAndElf);
        })
        .build(k)
        .key("hygiene-video-elf-scan-btn");

    let mut body = col().w_full().gap(8.0).child(
        text(tr(lang, "hygiene.sanitizer_collision_note"))
            .font(k.ty.small)
            .color(k.c.text_muted)
            .wrap(),
    );

    if let Some(rep) = &state.filename_sanitize_report {
        if rep.candidates.is_empty() {
            body = body.child(
                text(tr(lang, "hygiene.sanitizer_empty"))
                    .font(k.ty.small)
                    .color(k.c.success.fg),
            );
        } else {
            body = body.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(neutral_badge(
                        theme,
                        tr_fmt(
                            lang,
                            "hygiene.sanitizer_candidates",
                            &[("count", &rep.candidates.len().to_string())],
                        ),
                    ))
                    .child(
                        Button::new(tr(lang, "hygiene.sanitizer_apply_btn"))
                            .variant(ButtonVariant::Submit)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                                dispatch(
                                    s,
                                    tx,
                                    GuiAction::RequestApplyFilenameSanitize { dry_run: false },
                                );
                            })
                            .build(k)
                            .key("hygiene-sanitize-apply-btn"),
                    ),
            );
        }
    }

    if let Some(me) = &state.media_elf_hygiene {
        if !me.videos.ffprobe_available {
            body = body.child(
                text(tr(lang, "hygiene.video_ffprobe_unavailable"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else if me.videos.corrupted_videos.is_empty() {
            body = body.child(
                text(tr(lang, "hygiene.video_empty"))
                    .font(k.ty.small)
                    .color(k.c.success.fg),
            );
        }
        if me.elf.non_stripped_binaries.is_empty() {
            body = body.child(
                text(tr(lang, "hygiene.elf_empty"))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
            );
        } else {
            body = body.child(
                text(tr_fmt(
                    lang,
                    "hygiene.elf_savings_fmt",
                    &[
                        ("count", &me.elf.non_stripped_binaries.len().to_string()),
                        ("bytes", &format_bytes(me.elf.total_strippable_bytes)),
                    ],
                ))
                .font(k.ty.small_medium)
                .color(k.c.warning.fg),
            );
        }
    }

    section_card(
        theme,
        "cleaner-hygiene-tools-card",
        tr(lang, "hygiene.sanitizer_title"),
        None,
        Some(k.c.info.fg),
        Some(&glyphs::SPARKLE),
        vec![pick_root, sanitize_btn, video_btn],
        body,
    )
}

fn render_wipe_free_space_card<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    lang: Language,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let effective_target = if state.wipe_free_target_dir.as_os_str().is_empty() {
        state.disk_root.clone()
    } else {
        state.wipe_free_target_dir.clone()
    };
    let mut cap_row = row()
        .key("wipe-free-max-mb-row")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .center_y()
        .child(
            text(tr(lang, "cleaner.wipe_free_max_mb_label"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );
    for (lbl, mb) in [
        ("64 MiB", 64u64),
        ("256 MiB", 256u64),
        ("1 GiB", 1024u64),
        ("4 GiB", 4096u64),
    ] {
        let active = state.wipe_free_max_mb == mb;
        cap_row = cap_row.child(
            Button::new(lbl)
                .variant(if active {
                    ButtonVariant::Submit
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Mini)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::SetWipeFreeMaxMb(mb));
                })
                .build(k)
                .key(format!("wipe-free-max-mb-{mb}")),
        );
    }

    let body = col()
        .w_full()
        .gap(8.0)
        .child(
            text(tr(lang, "cleaner.wipe_free_desc"))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(callout_banner(
            theme,
            "cleaner-wipe-free-ssd-callout",
            tr(lang, "cleaner.wipe_free_title"),
            tr(lang, "cleaner.wipe_free_ssd_warning"),
            k.c.warning.fg,
            k.c.warning.bg,
            k.c.warning.border,
            Vec::new(),
        ))
        .child(
            row()
                .key("wipe-free-target-dir")
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(tr(lang, "cleaner.wipe_free_target_label"))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    text(effective_target.display().to_string())
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0),
                ),
        )
        .child(cap_row)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .center_y()
                .child(
                    Button::new(tr(lang, "picker.choose_folder"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::PickFolder(FolderPickTarget::WipeFreeDir));
                        })
                        .build(k)
                        .key("wipe-free-pick-dir-btn"),
                )
                .child(
                    Switch::new(state.wipe_free_zero_fill)
                        .label(tr(lang, "cleaner.wipe_free_zero_fill"))
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleWipeFreeZeroFill);
                        })
                        .build(k)
                        .key("wipe-free-zero-switch"),
                )
                .child(
                    Button::new(tr(lang, "delete_mode.dry_run"))
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestWipeFreeSpace { dry_run: true });
                        })
                        .build(k)
                        .key("wipe-free-dry-run-btn"),
                )
                .child(
                    Button::new(tr(lang, "cleaner.wipe_free_title"))
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Small)
                        .disabled(state.backend_read_only)
                        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::RequestWipeFreeSpace { dry_run: false });
                        })
                        .build(k)
                        .key("wipe-free-run-btn"),
                ),
        );

    section_card(
        theme,
        "cleaner-wipe-free-card",
        tr(lang, "cleaner.wipe_free_title"),
        None,
        Some(k.c.danger.fg),
        Some(&glyphs::LOCK),
        vec![],
        body,
    )
}

#[allow(unused_imports)]
pub(crate) use super::cleaner_storage::{render_browser_domains_card, render_cloud_storage_card};

fn render_external_volume<S: GuiHost>(
    state: &GuiState,
    theme: &BroomieTheme,
    tier1_bar: El,
    reduced_motion: bool,
    layer: &mut Vec<El>,
    dispatch: fn(&mut S, &mut Tx, GuiAction),
) -> El {
    let k = &theme.kit;
    let lang = state.active_lang();
    let (ext_sel_count, ext_total_count, ext_sel_bytes, ext_total_bytes) =
        state.external_selection_stats();
    let all_ext_selected = state.are_all_external_items_selected();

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
        .control_size(ControlSize::Regular)
        .disabled(state.selected_external_ids.is_empty())
        .on_press_tx(move |s: &mut S, tx: &mut Tx| {
            dispatch(s, tx, GuiAction::RequestCleanExternalVolume);
        })
        .build(k)
        .key("external-clean-btn");

    let ext_sort_opts: Vec<SortMenuOption> = ExternalSortBy::ALL
        .iter()
        .map(|&sort_by| SortMenuOption {
            key: format!("external-sort-{}", sort_by.key_slug()),
            label: tr(lang, sort_by.i18n_key()).to_string(),
            active: state.external_sort_by == sort_by,
            action: GuiAction::SetExternalSortBy(sort_by),
        })
        .collect();
    let ext_dir_a11y = tr(
        lang,
        if state.external_sort_desc {
            "gui.filter.sort_direction_desc"
        } else {
            "gui.filter.sort_direction_asc"
        },
    );
    let ext_sort_ctrl = sort_menu_control(
        theme,
        "external-sort-menu",
        "external-sort-bar",
        "external-sort-dir-btn",
        tr(lang, state.external_sort_by.i18n_key()),
        state.external_sort_desc,
        ext_dir_a11y,
        ext_sort_opts,
        is_filter_menu_open(state, "external-sort-menu"),
        GuiAction::ToggleExternalSortDir,
        layer,
        dispatch,
    );

    let ext_filter_toolbar =
        FilterToolbar::new("external-filter-toolbar", tr(lang, "gui.filter.title"))
            .trailing(ext_sort_ctrl)
            .trailing(filter_count_label(
                theme,
                lang,
                ext_total_count,
                ext_total_count,
            ))
            .build(theme);

    let ext_sel_summary = tr_fmt(
        lang,
        "gui.cleaner.selected_reclaimable_2",
        &[
            ("ext_sel_count", &ext_sel_count.to_string()),
            ("ext_total_count", &ext_total_count.to_string()),
            ("0", &format_bytes(ext_sel_bytes)),
            ("1", &format_bytes(ext_total_bytes)),
        ],
    );
    let ext_selection_header = list_selection_header(
        theme,
        "external-selection-bar",
        all_ext_selected,
        tr(
            lang,
            if all_ext_selected {
                "gui.cleaner.deselect_all"
            } else {
                "gui.cleaner.select_all"
            },
        ),
        "external-select-all-btn",
        GuiAction::ToggleSelectAllExternalItems,
        Vec::new(),
        ext_sel_summary,
        dispatch,
    );

    let mut ext_list = col().w_full().min_h(0.0).gap(8.0);
    if let Some(banner) = render_post_clean_banner(state, theme, dispatch) {
        ext_list = ext_list.child(banner);
    }
    ext_list = ext_list.child(ext_filter_toolbar);
    let sorted_ext = state.sorted_external_items();
    if sorted_ext.is_empty() {
        let pick_cta = Button::new(tr(lang, "external.pick_volume"))
            .variant(ButtonVariant::Submit)
            .control_size(ControlSize::Small)
            .icon(&glyphs::FOLDER)
            .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                dispatch(
                    s,
                    tx,
                    GuiAction::PickFolder(FolderPickTarget::ExternalVolume),
                );
            })
            .build(k);
        ext_list = ext_list.child(empty_state_card(
            theme,
            "external-empty",
            &glyphs::FOLDER,
            Some(k.c.info.fg),
            tr(lang, "external.title"),
            tr(lang, "external.empty"),
            Some(pick_cta),
        ));
    } else {
        let mut ext_rows = col().w_full().min_w(0.0).padding(6.0).gap(3.0);
        let max_bytes = sorted_ext
            .iter()
            .map(|i| i.size_bytes)
            .max()
            .unwrap_or(1)
            .max(1);
        for (idx, item) in sorted_ext.iter().enumerate() {
            let id = item.id.clone();
            let id_inspect = item.id.clone();
            let selected = state.selected_external_ids.contains(&id);
            let inspected = state.selected_cleaner_item_id.as_deref() == Some(item.id.as_str());
            let ratio = (item.size_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
            let outcome = state.cleaner_item_outcome(&item.id);
            let mut title_row = row()
                .w_full()
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(text(&item.label).font(k.ty.ui_medium).color(k.c.text_base));
            if let Some(o) = outcome
                && let Some(badge) = render_clean_outcome_badge(
                    theme,
                    lang,
                    o,
                    format!("external-item-outcome-{idx}"),
                )
            {
                title_row = title_row.child(badge);
            }
            let (sub, sub_col) = if let Some(o) = outcome
                && let Some(reason) = o.error.as_deref()
            {
                (
                    format!("{reason} · {}", item.path.display()),
                    outcome_subtitle_color(theme, o),
                )
            } else {
                (
                    tr_args(
                        lang,
                        "gui.cleaner.file_s",
                        &[
                            &item.file_count.to_string(),
                            &item.path.display().to_string(),
                        ],
                    ),
                    k.c.text_muted,
                )
            };
            let body = col()
                .key(format!("external-item-{idx}"))
                .role("button")
                .label(format!(
                    "{} ({}) — {}",
                    item.label,
                    format_bytes(item.size_bytes),
                    item.path.display()
                ))
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .on_press_tx(move |s: &mut S, tx: &mut Tx| {
                    dispatch(s, tx, GuiAction::InspectCleanerItem(id_inspect.clone()));
                })
                .child(title_row)
                .child(
                    text(sub)
                        .font(theme.ty_mono_path)
                        .color(sub_col)
                        .truncate()
                        .w_full(),
                );
            let row_el = InteractiveRow::new(format!("external-item-row-{idx}"), &item.label, body)
                .selected(inspected || selected)
                .padding(10.0, 8.0)
                .leading(
                    Checkbox::new(selected)
                        .label(&item.label)
                        .hide_label()
                        .on_toggle_tx(move |s: &mut S, tx: &mut Tx| {
                            dispatch(s, tx, GuiAction::ToggleExternalItem(id.clone()));
                        })
                        .build(k)
                        .key(format!("external-item-check-{idx}")),
                )
                .trailing(
                    col()
                        .w(84.0)
                        .items_end()
                        .gap(3.0)
                        .child(
                            text(format_bytes(item.size_bytes))
                                .font(theme.ty_mono_num)
                                .color(size_heat_color(theme, ratio)),
                        )
                        .child(render_size_heat_bar(theme, ratio)),
                )
                .build(theme);
            ext_rows = ext_rows.child(row_el);
        }
        ext_list = ext_list.child(apply_card_surface(
            col()
                .w_full()
                .min_w(0.0)
                .clip_rounded(k.radius.lg)
                .child(ext_selection_header)
                .child(ext_rows),
            theme,
            k.radius.lg,
        ));
    }

    let ext_dock = StickyActionDock::new("external-action-dock")
        .danger(true)
        .leading(neutral_badge(
            theme,
            tr_fmt(
                lang,
                "gui.cleaner.selected_2",
                &[("ext_sel_count", &ext_sel_count.to_string())],
            ),
        ))
        .leading(
            RollingText::new("external-dock-bytes-rolling", format_bytes(ext_sel_bytes))
                .font(theme.ty_kpi)
                .color(k.c.danger.fg)
                .duration(0.38)
                .reduced_motion(reduced_motion)
                .build(k),
        )
        .trailing(clean_ext_btn)
        .build(theme)
        .role("region");

    col()
        .key("view-cleaner")
        .w_full()
        .min_w(0.0)
        .min_h(0.0)
        .gap(12.0)
        .child(
            el().key("cleaner-summary")
                .w_full()
                .min_w(0.0)
                .child(tier1_bar),
        )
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
            Some(k.c.info.fg),
            Some(&glyphs::FOLDER),
            vec![pick_btn, scan_btn],
            ext_list,
        ))
        .child(el().w_full().h(76.0).a11y_hidden())
        .child(ext_dock)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use broomie_core::cleaners::{
        CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel,
    };
    use broomie_core::{
        CleanupPlan, DeletionMode, Language, ScanProfile, build_cleanup_plan, verify_cleanup_plan,
    };

    use super::{
        format_cleanup_plan_json, localized_cleaner_category, localized_metadata_format,
        localized_permission_category,
    };
    use broomie_core::analyzer::PermissionCategory;
    use broomie_core::cleaners::privacy::MetadataFormat;
    use broomie_core::platform::{ElevationPlan, ElevationTool};

    #[test]
    fn export_cleanup_plan_json_round_trips_and_passes_sha256_verification() {
        let items = vec![
            CleanItem {
                id: "dev.rust:cargo_cache".to_string(),
                cleaner_id: "dev.rust".to_string(),
                label: "Cargo Registry Cache (Tiếng Việt)".to_string(),
                path: PathBuf::from("/tmp/broomie-test/.cargo/registry/cache"),
                allowed_root: Some(PathBuf::from("/tmp/broomie-test/.cargo")),
                size_bytes: 12_345_678,
                file_count: 42,
                category: CleanerCategory::DevProject,
                risk: RiskLevel::Moderate,
                method: CleanMethod::CliCommand {
                    program: "cargo".to_string(),
                    args: vec!["cache".to_string(), "-a".to_string()],
                },
                selected_by_default: true,
                requires_elevation: Some(ElevationPlan {
                    tool: ElevationTool::Pkexec,
                    command: "pkexec".to_string(),
                    args: vec!["rm".to_string(), "-rf".to_string()],
                    description: "Requires root for system cache".to_string(),
                    requires_tty: false,
                    target_program: "rm".to_string(),
                    target_args: vec!["-rf".to_string()],
                    supports_password_stdin: false,
                }),
                active_pids: vec![1234],
                activity: Some(ProjectActivityStatus::Stale { idle_days: 45 }),
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: Some("Safe to regenerate via cargo fetch".to_string()),
            },
            CleanItem {
                id: "system.cloud:icloud_file".to_string(),
                cleaner_id: "system.cloud".to_string(),
                label: "iCloud Archive".to_string(),
                path: PathBuf::from("/tmp/broomie-test/icloud/archive.dmg"),
                allowed_root: None,
                size_bytes: 500_000,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::CloudDehydrate,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            },
        ];

        let plan = build_cleanup_plan(ScanProfile::Dev, DeletionMode::DryRun, items)
            .expect("build cleanup plan");
        let json = format_cleanup_plan_json(&plan);

        // Must deserialize cleanly back into broomie_core::CleanupPlan (matching CLI --apply-plan)
        let parsed: CleanupPlan =
            serde_json::from_str(&json).expect("exported JSON must match CleanupPlan schema");
        assert_eq!(parsed.version, plan.version);
        assert_eq!(parsed.profile, ScanProfile::Dev);
        assert_eq!(parsed.deletion_mode, DeletionMode::DryRun);
        assert_eq!(parsed.plan_sha256, plan.plan_sha256);
        assert_eq!(parsed.items.len(), 2);
        assert_eq!(parsed.items[0].allowed_root, plan.items[0].allowed_root);
        assert_eq!(parsed.items[0].risk, RiskLevel::Moderate);
        assert_eq!(parsed.items[0].method, plan.items[0].method);
        assert_eq!(
            parsed.items[0].requires_elevation,
            plan.items[0].requires_elevation
        );
        assert_eq!(parsed.items[0].active_pids, vec![1234]);
        assert_eq!(parsed.items[0].activity, plan.items[0].activity);
        assert_eq!(parsed.items[0].notes, plan.items[0].notes);

        verify_cleanup_plan(&parsed, Some(&plan.plan_sha256))
            .expect("round-tripped CleanupPlan must pass verify_cleanup_plan");
    }

    #[test]
    fn permission_and_metadata_labels_are_human_readable_and_localized() {
        assert_eq!(
            localized_permission_category(Language::En, PermissionCategory::FullDiskAccess),
            "Full Disk Access"
        );
        assert_eq!(
            localized_permission_category(Language::Vi, PermissionCategory::FullDiskAccess),
            "Toàn quyền ổ đĩa"
        );
        assert_eq!(
            localized_metadata_format(Language::En, MetadataFormat::Jpeg),
            "JPEG"
        );
        assert_eq!(
            localized_metadata_format(Language::Vi, MetadataFormat::Unknown),
            "Chưa rõ"
        );
        assert_eq!(
            localized_cleaner_category(Language::Vi, CleanerCategory::DevProject),
            "Tệp dự án"
        );
    }
}
