#![cfg(feature = "rune-ui")]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::{OrphanedAppEntry, RemnantConfidence, RemnantKind};
use broomie_core::platform::{OsKind, PlatformProfile, PrivilegeLevel};
use broomie_core::{
    BroomieConfig, CoreBackend, DeletionMode, Language, MockCoreBackend, ThemeKind,
};
use broomie_gui::preview::{audit_runtime_layout, render_runtime_png_cpu};
use broomie_gui::state::{
    AppsSubView, GuiAction, GuiConfirmAction, OrphanSortBy, RemnantConfidenceFilter,
    RunningTaskInfo, TaskSlot, abbreviate_home_path, friendly_orphan_title,
    friendly_orphan_title_localized, orphan_location_root,
};
use broomie_gui::{GuiAdapter, GuiSection, GuiState, view_gui};
use rune::{Env, Runtime};

fn click_key(rt: &mut Runtime<GuiState>, key: &str) {
    let Some((x, y)) = rt.find(key) else {
        panic!("expected clickable element with key '{key}'");
    };
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
}

fn collect_texts(rt: &Runtime<GuiState>) -> Vec<String> {
    let mut out = Vec::new();
    for el in rt.elements() {
        if let Some(t) = &el.text {
            out.push(t.clone());
        }
        if let Some(l) = &el.label {
            out.push(l.clone());
        }
    }
    out
}

fn sample_macos_orphans() -> Vec<OrphanedAppEntry> {
    vec![
        OrphanedAppEntry {
            id: "orphan-adobe-cc-support".to_string(),
            app_guess: "com.adobe.CreativeCloud.DesktopHelper".to_string(),
            path: PathBuf::from(
                "/Users/dev/Library/Application Support/com.adobe.CreativeCloud.DesktopHelper/CacheStore/LegacySyncIndex",
            ),
            size_bytes: 1_845_493_760,
            kind: RemnantKind::Data,
            confidence: RemnantConfidence::High,
            reason: "Reverse-DNS bundle identifier with no matching installed app or sibling"
                .to_string(),
            selected_by_default: true,
        },
        OrphanedAppEntry {
            id: "orphan-docker-containers".to_string(),
            app_guess: "com.docker.docker".to_string(),
            path: PathBuf::from(
                "/Users/dev/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw.backup",
            ),
            size_bytes: 942_669_824,
            kind: RemnantKind::Data,
            confidence: RemnantConfidence::High,
            reason: "Uninstalled app data with no matching installed app or sibling and mtime > 30 days"
                .to_string(),
            selected_by_default: true,
        },
        OrphanedAppEntry {
            id: "orphan-figma-cache".to_string(),
            app_guess: "com.figma.Desktop".to_string(),
            path: PathBuf::from(
                "/Users/dev/Library/Caches/com.figma.Desktop/GPUCache/ShaderDiskCache",
            ),
            size_bytes: 318_767_104,
            kind: RemnantKind::Cache,
            confidence: RemnantConfidence::High,
            reason: "Reverse-DNS bundle identifier with no matching installed app or sibling"
                .to_string(),
            selected_by_default: true,
        },
        OrphanedAppEntry {
            id: "orphan-slack-prefs".to_string(),
            app_guess: "com.tinyspeck.slackmacgap".to_string(),
            path: PathBuf::from(
                "/Users/dev/Library/Preferences/com.tinyspeck.slackmacgap.helper.plist",
            ),
            size_bytes: 49_152,
            kind: RemnantKind::Config,
            confidence: RemnantConfidence::High,
            reason: "Reverse-DNS bundle identifier with no matching installed app or sibling"
                .to_string(),
            selected_by_default: true,
        },
        OrphanedAppEntry {
            id: "orphan-notion-logs".to_string(),
            app_guess: "Notion Calendar".to_string(),
            path: PathBuf::from(
                "/Users/dev/Library/Logs/Notion Calendar/main-renderer-crash-archive.log",
            ),
            size_bytes: 67_108_864,
            kind: RemnantKind::Log,
            confidence: RemnantConfidence::Medium,
            reason: "Standalone app-named entry with no matching installed app (modified within 30 days)"
                .to_string(),
            selected_by_default: false,
        },
        OrphanedAppEntry {
            id: "orphan-zoom-agent".to_string(),
            app_guess: "us.zoom.updater.logincheck".to_string(),
            path: PathBuf::from(
                "/Users/dev/Library/LaunchAgents/us.zoom.updater.logincheck.plist",
            ),
            size_bytes: 8_192,
            kind: RemnantKind::LaunchAgent,
            confidence: RemnantConfidence::Medium,
            reason: "Standalone app-named entry with no matching installed app (modified within 30 days)"
                .to_string(),
            selected_by_default: false,
        },
        OrphanedAppEntry {
            id: "orphan-google-umbrella".to_string(),
            app_guess: "Google".to_string(),
            path: PathBuf::from(
                "/Users/dev/Library/Application Support/Google/LegacySoftwareUpdate",
            ),
            size_bytes: 125_829_120,
            kind: RemnantKind::Data,
            confidence: RemnantConfidence::Low,
            reason: "Ambiguous, short, or vendor-like name; manual review recommended".to_string(),
            selected_by_default: false,
        },
    ]
}

fn build_orphan_state(theme: ThemeKind, lang: Language, inspector_open: bool) -> GuiState {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.4".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "macbook-pro".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let cfg = BroomieConfig {
        theme,
        lang,
        ..Default::default()
    };
    state.config = cfg.clone();
    state.settings_draft = cfg;
    state.section = GuiSection::AppsStartup;
    state.apps_subview = AppsSubView::Orphans;
    state.orphaned_app_data = sample_macos_orphans();
    state
        .selected_orphan_ids
        .insert("orphan-adobe-cc-support".to_string());
    state
        .selected_orphan_ids
        .insert("orphan-docker-containers".to_string());
    state
        .selected_orphan_ids
        .insert("orphan-figma-cache".to_string());
    state.selected_orphan_id = Some("orphan-adobe-cc-support".to_string());
    state.widgets.inspector_pane.set_open(inspector_open);
    state
}

#[test]
fn dump_orphans_snapshots_when_env_set() {
    let Ok(out_dir) = std::env::var("BROOMIE_ORPHANS_SNAP_DIR") else {
        return;
    };
    let out = PathBuf::from(out_dir);
    let prefix = std::env::var("BROOMIE_ORPHANS_SNAP_PREFIX").unwrap_or_else(|_| "snap".into());

    let cases = [
        ("dark", ThemeKind::Adaptive, true, Language::En, false),
        ("light", ThemeKind::StudioLight, false, Language::En, false),
        (
            "dark_inspector",
            ThemeKind::Adaptive,
            true,
            Language::En,
            true,
        ),
        (
            "light_inspector",
            ThemeKind::StudioLight,
            false,
            Language::En,
            true,
        ),
        (
            "vi_inspector",
            ThemeKind::Adaptive,
            true,
            Language::Vi,
            true,
        ),
    ];

    for (name, theme, dark, lang, inspector_open) in cases {
        let state = build_orphan_state(theme, lang, inspector_open);
        let mut rt = Runtime::new(
            state,
            view_gui,
            (1280.0, 820.0),
            Env {
                system_dark: dark,
                scale: 1.0,
            },
        );
        let path = out.join(format!("{prefix}_orphans_{name}.png"));
        let (w, h) = render_runtime_png_cpu(&mut rt, &path).expect("render png");
        let audit = audit_runtime_layout(&rt, (1280.0, 820.0));
        eprintln!(
            "[{prefix}_{name}] {w}x{h} els={} toolbars={} overflows={} leaks={}",
            audit.total_elements,
            audit.toolbar_count,
            audit.overflow_elements.len(),
            audit.debug_leak_texts.len()
        );
        if !audit.overflow_elements.is_empty() {
            eprintln!("  overflows: {:#?}", audit.overflow_elements);
        }
    }
}

#[test]
fn orphans_view_zero_overflows_across_viewports_themes_languages_and_inspector() {
    let viewports = [
        ("narrow", (960.0_f32, 620.0_f32), 1.0_f32),
        ("desktop", (1280.0, 820.0), 1.0),
        ("hidpi", (1728.0, 1117.0), 2.0),
    ];
    let themes = [
        ("dark", ThemeKind::Adaptive, true),
        ("light", ThemeKind::StudioLight, false),
        ("hc", ThemeKind::HighContrast, true),
    ];
    let langs = [Language::En, Language::Vi];

    for (vp_name, vp, scale) in viewports {
        for (theme_name, theme, dark) in themes {
            for lang in langs {
                for inspector_open in [false, true] {
                    let state = build_orphan_state(theme, lang, inspector_open);
                    let mut rt = Runtime::new(
                        state,
                        view_gui,
                        vp,
                        Env {
                            system_dark: dark,
                            scale,
                        },
                    );
                    rt.frame(0.0);
                    rt.settle_all();
                    rt.frame(0.0);

                    let tag = format!("{vp_name}-{theme_name}-{lang:?}-insp_{inspector_open}");
                    let report = audit_runtime_layout(&rt, vp);
                    assert_eq!(
                        report.toolbar_count, 1,
                        "[{tag}] expected 1 toolbar, got {}",
                        report.toolbar_count
                    );
                    assert_eq!(
                        report.empty_toolbars, 0,
                        "[{tag}] expected 0 empty toolbars, got {}",
                        report.empty_toolbars
                    );
                    assert!(
                        report.overflow_elements.is_empty(),
                        "[{tag}] horizontal overflow detected: {:#?}",
                        report.overflow_elements
                    );
                    assert!(
                        report.debug_leak_texts.is_empty(),
                        "[{tag}] debug leak detected: {:#?}",
                        report.debug_leak_texts
                    );

                    // Core UI 2.0 landmarks must always exist
                    assert!(
                        rt.find("orphans-banner").is_some(),
                        "[{tag}] missing banner"
                    );
                    assert!(
                        rt.find("orphans-kpi-strip").is_some(),
                        "[{tag}] missing KPI strip"
                    );
                    assert!(
                        rt.find("orphans-controls-card").is_some(),
                        "[{tag}] missing controls card"
                    );
                    assert!(
                        rt.find("orphan-row-0").is_some(),
                        "[{tag}] missing orphan-row-0"
                    );
                    assert!(
                        rt.find("orphans-sticky-dock").is_some(),
                        "[{tag}] missing sticky dock"
                    );
                    assert!(
                        rt.find("orphans-clean-btn").is_some(),
                        "[{tag}] missing clean CTA"
                    );

                    if inspector_open {
                        assert!(
                            rt.find("orphan-inspector").is_some(),
                            "[{tag}] missing orphan inspector when pane open"
                        );
                        assert!(
                            rt.find("orphan-inspector-full-path").is_some(),
                            "[{tag}] missing full path box in inspector"
                        );
                        assert!(
                            rt.find("orphan-inspector-trash-btn").is_some(),
                            "[{tag}] missing single-item trash button in inspector"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn orphans_checkbox_selection_and_row_inspection_are_strictly_separated() {
    let mut state = build_orphan_state(ThemeKind::Adaptive, Language::En, false);
    state.selected_orphan_ids.clear();
    state.selected_orphan_id = None;

    let mut rt = Runtime::new(
        state,
        view_gui,
        (1280.0, 820.0),
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // 1. Clicking checkbox on row 1 selects it without opening inspector or changing selected_orphan_id
    click_key(&mut rt, "orphan-item-check-1");
    assert!(
        rt.state
            .selected_orphan_ids
            .contains("orphan-docker-containers"),
        "expected row 1 checkbox to select orphan-docker-containers"
    );
    assert_eq!(rt.state.selected_orphan_id, None);
    assert!(!rt.state.widgets.inspector_pane.is_open());

    // 2. Clicking row body on row 2 opens inspector for orphan-figma-cache without selecting its checkbox
    click_key(&mut rt, "orphan-item-2");
    assert_eq!(
        rt.state.selected_orphan_id.as_deref(),
        Some("orphan-figma-cache")
    );
    assert!(rt.state.widgets.inspector_pane.is_open());
    assert!(
        !rt.state.selected_orphan_ids.contains("orphan-figma-cache"),
        "row inspect click must not toggle checkbox selection"
    );
    assert!(rt.find("orphan-inspector").is_some());

    // 3. Clicking Stage button in inspector toggles selection for inspected entry
    click_key(&mut rt, "orphan-inspector-toggle-btn");
    assert!(rt.state.selected_orphan_ids.contains("orphan-figma-cache"));

    // 4. Clicking Move to Trash in inspector strictly enforces DeletionMode::Trash
    rt.state.deletion_mode = DeletionMode::Shred;
    rt.frame(0.0);
    click_key(&mut rt, "orphan-inspector-trash-btn");
    let modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("single orphan trash confirm modal");
    assert_eq!(modal.mode, Some(DeletionMode::Trash));
    assert!(!modal.is_danger);
    assert!(matches!(
        modal.action,
        GuiConfirmAction::CleanOrphans {
            mode: DeletionMode::Trash,
            ref items,
        } if items.len() == 1 && items[0].id == "orphan:orphan-figma-cache"
    ));
}

#[test]
fn orphans_filters_sort_bulk_selection_and_empty_states_work() {
    let mut state = build_orphan_state(ThemeKind::Adaptive, Language::En, false);
    state.selected_orphan_ids.clear();

    // Confidence filter
    state.orphan_confidence_filter = Some(RemnantConfidenceFilter::Medium);
    assert_eq!(state.filtered_orphaned_app_data().len(), 2);

    // Kind filter combined with confidence
    state.orphan_kind_filter = Some(RemnantKind::LaunchAgent);
    let filtered = state.filtered_orphaned_app_data();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, "orphan-zoom-agent");

    // Reset filters
    state.reset_orphan_filters();
    assert_eq!(state.filtered_orphaned_app_data().len(), 7);

    // Local search matches path & bundle ID
    state.orphan_search_query = "Containers".to_string();
    let searched = state.filtered_orphaned_app_data();
    assert_eq!(searched.len(), 1);
    assert_eq!(searched[0].id, "orphan-docker-containers");
    state.reset_orphan_filters();

    // Invisible global search_query must NEVER filter or hide Orphaned App Data rows
    state.search_query = "nonexistent-global-query-from-cleaner".to_string();
    assert!(!state.has_active_orphan_filters());
    assert_eq!(
        state.filtered_orphaned_app_data().len(),
        7,
        "global search_query must not affect filtered_orphaned_app_data"
    );
    state.search_query.clear();

    // Local search matches friendly display title (e.g. "Figma Desktop" for com.figma.Desktop)
    state.orphan_search_query = "Figma Desktop".to_string();
    let title_hits = state.filtered_orphaned_app_data();
    assert_eq!(title_hits.len(), 1);
    assert_eq!(title_hits[0].id, "orphan-figma-cache");
    state.reset_orphan_filters();

    // Local search matches localized Vietnamese category (e.g. "Bộ nhớ đệm" / lowercase)
    state.config.lang = Language::Vi;
    state.orphan_search_query = "Bộ nhớ đệm".to_string();
    let vi_cat_hits = state.filtered_orphaned_app_data();
    assert_eq!(vi_cat_hits.len(), 1);
    assert_eq!(vi_cat_hits[0].id, "orphan-figma-cache");
    state.orphan_search_query = "bộ nhớ đệm".to_string();
    assert_eq!(state.filtered_orphaned_app_data().len(), 1);
    state.config.lang = Language::En;
    state.reset_orphan_filters();

    // Sort by Size ascending puts smallest entry first
    state.orphan_sort_by = OrphanSortBy::Size;
    state.orphan_sort_desc = false;
    let asc = state.filtered_orphaned_app_data();
    assert_eq!(asc[0].id, "orphan-zoom-agent");

    // Select High Confidence selects all 4 high entries
    state.select_high_confidence_orphans();
    assert_eq!(state.selected_orphan_ids.len(), 4);
    assert!(
        state
            .selected_orphan_ids
            .contains("orphan-adobe-cc-support")
    );
    assert!(!state.selected_orphan_ids.contains("orphan-google-umbrella"));

    // Toggle Select All Visible selects remaining 3, then toggles all 7 off
    state.toggle_select_all_visible_orphans();
    assert_eq!(state.selected_orphan_ids.len(), 7);
    state.toggle_select_all_visible_orphans();
    assert!(state.selected_orphan_ids.is_empty());

    // Empty filter state renders unified empty state with Reset Filters CTA
    state.orphan_search_query = "nonexistent-app-xyz".to_string();
    let mut rt_filter_empty = Runtime::new(
        state.clone(),
        view_gui,
        (1280.0, 820.0),
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt_filter_empty.frame(0.0);
    assert!(rt_filter_empty.find("orphans-empty").is_some());
    assert!(rt_filter_empty.find("orphans-empty-reset-btn").is_some());
    click_key(&mut rt_filter_empty, "orphans-empty-reset-btn");
    assert!(!rt_filter_empty.state.has_active_orphan_filters());
    assert!(rt_filter_empty.find("orphan-row-0").is_some());

    // Scanning skeleton state when empty & TaskSlot::Apps running
    let mut scan_state = build_orphan_state(ThemeKind::Adaptive, Language::En, false);
    scan_state.orphaned_app_data.clear();
    scan_state.running_tasks.push(RunningTaskInfo {
        slot: TaskSlot::Apps,
        label: "Scanning orphaned app data".to_string(),
        detail: String::new(),
        total_steps: 1,
        completed_steps: 0,
        started_at_ms: 0,
        progress_fraction: None,
    });
    let mut rt_scan = Runtime::new(
        scan_state,
        view_gui,
        (1280.0, 820.0),
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt_scan.frame(0.0);
    assert!(rt_scan.find("orphans-scanning-skeleton").is_some());
}

#[test]
fn orphans_vietnamese_localization_has_no_raw_english_badges() {
    let state = build_orphan_state(ThemeKind::Adaptive, Language::Vi, true);
    let mut rt = Runtime::new(
        state,
        view_gui,
        (1280.0, 820.0),
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    let texts = collect_texts(&rt);
    assert!(
        texts.iter().any(|t| t.contains("Chi tiết dữ liệu mồ côi")),
        "expected Vietnamese inspector header"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("Dữ liệu còn sót từ ứng dụng đã gỡ")),
        "expected Vietnamese explanation banner"
    );
    assert!(
        texts.iter().any(|t| t.contains("Chuyển vào Thùng rác")),
        "expected Vietnamese single-item trash CTA"
    );
    assert!(
        !texts.iter().any(|t| t == "No App Selected"),
        "inspector must not fall back to Uninstaller 'No App Selected' on Orphans tab"
    );
}

#[test]
fn orphan_display_helpers_format_paths_and_bundle_ids_cleanly() {
    assert_eq!(
        abbreviate_home_path(&PathBuf::from(
            "/Users/alice/Library/Application Support/OldApp"
        )),
        "~/Library/Application Support/OldApp"
    );
    assert_eq!(
        abbreviate_home_path(&PathBuf::from("/home/bob/.cache/legacy")),
        "~/.cache/legacy"
    );
    assert_eq!(
        orphan_location_root(&PathBuf::from(
            "/Users/alice/Library/Containers/com.docker.docker/Data"
        )),
        "~/Library/Containers"
    );
    assert_eq!(friendly_orphan_title("com.docker.docker"), "Docker");
    assert_eq!(friendly_orphan_title("com.figma.Desktop"), "Figma Desktop");
    assert_eq!(
        friendly_orphan_title("com.adobe.CreativeCloud.DesktopHelper"),
        "Adobe CreativeCloud DesktopHelper"
    );
    assert_eq!(friendly_orphan_title("Notion Calendar"), "Notion Calendar");
    assert_eq!(friendly_orphan_title("Google"), "Google");
    assert_eq!(
        friendly_orphan_title_localized(Language::En, ""),
        "Unknown App"
    );
    assert_eq!(
        friendly_orphan_title_localized(Language::Vi, ""),
        "Ứng dụng không rõ"
    );

    // Verify GuiAction wiring via dispatch_headless
    let mut state = build_orphan_state(ThemeKind::Adaptive, Language::En, false);
    state.selected_orphan_ids.clear();
    let mut rt = Runtime::new(
        state,
        view_gui,
        (1280.0, 820.0),
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.frame(0.0);
    click_key(&mut rt, "orphans-select-high-btn");
    assert_eq!(rt.state.selected_orphan_ids.len(), 4);
    click_key(&mut rt, "orphans-clear-sel-btn");
    assert!(rt.state.selected_orphan_ids.is_empty());
    let _ = GuiAction::SelectHighConfidenceOrphans;
}
