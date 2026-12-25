#![cfg(feature = "rune-ui")]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, CloudProviderSummary, CloudStorageSummary,
    DomainStorageEntry, RiskLevel,
};
use broomie_core::platform::CloudProvider;
use broomie_core::{CoreBackend, Language, MockCoreBackend, ScanProfile, ScanSummary, ThemeKind};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{
    CleanerCategoryFilter, CleanerSubView, DomainFilterMode, DomainSortBy, GuiAction,
    GuiConfirmAction,
};
use broomie_gui::{GuiAdapter, GuiHost, GuiSection, GuiState, new_headless_runtime, view_gui};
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

fn assert_clean_layout(
    label: &str,
    state: GuiState,
    viewport: (f32, f32),
    dark: bool,
    scale: f32,
) -> Runtime<GuiState> {
    let mut rt = Runtime::new(
        state,
        view_gui,
        viewport,
        Env {
            system_dark: dark,
            scale,
        },
    );
    rt.frame(0.0);
    rt.frame(0.05);

    let report = audit_runtime_layout(&rt, viewport);
    assert_eq!(
        report.toolbar_count, 1,
        "[{label}] expected 1 toolbar, got {}",
        report.toolbar_count
    );
    assert_eq!(
        report.empty_toolbars, 0,
        "[{label}] expected 0 empty toolbars, got {}",
        report.empty_toolbars
    );
    assert!(
        report.overflow_elements.is_empty(),
        "[{label}] horizontal overflow detected: {:#?}",
        report.overflow_elements
    );
    assert!(
        report.debug_leak_texts.is_empty(),
        "[{label}] debug text leak detected: {:#?}",
        report.debug_leak_texts
    );
    rt
}

fn sample_rich_domains() -> Vec<DomainStorageEntry> {
    let mut list = vec![
        DomainStorageEntry {
            domain: "very-long-subdomain-analytics-tracker.enterprise-cloud-metrics.example.co.uk"
                .to_string(),
            browsers: vec!["Chrome".to_string(), "Brave".to_string()],
            cookie_count: 62,
            history_count: 14,
            local_storage_bytes: 3 * 1024 * 1024,
            indexed_db_bytes: 14 * 1024 * 1024,
            service_worker_bytes: 6 * 1024 * 1024,
            total_bytes: 23 * 1024 * 1024,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "github.com".to_string(),
            browsers: vec![
                "Firefox".to_string(),
                "Chrome".to_string(),
                "Arc".to_string(),
            ],
            cookie_count: 24,
            history_count: 420,
            local_storage_bytes: 512 * 1024,
            indexed_db_bytes: 4 * 1024 * 1024,
            service_worker_bytes: 1024 * 1024,
            total_bytes: 5_632 * 1024,
            is_allowlisted: true,
            is_suggested_login: true,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "accounts.google.com".to_string(),
            browsers: vec!["Safari".to_string(), "Edge".to_string()],
            cookie_count: 110,
            history_count: 95,
            local_storage_bytes: 256 * 1024,
            indexed_db_bytes: 1024 * 1024,
            service_worker_bytes: 0,
            total_bytes: 1_280 * 1024,
            is_allowlisted: false,
            is_suggested_login: true,
            has_long_lived_auth_cookie: false,
        },
        DomainStorageEntry {
            domain: "zero-bytes-cookies.example.org".to_string(),
            browsers: vec!["Firefox".to_string()],
            cookie_count: 8,
            history_count: 3,
            local_storage_bytes: 0,
            indexed_db_bytes: 0,
            service_worker_bytes: 0,
            total_bytes: 0,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        },
    ];

    // Add enough extra domains to trigger pagination (> 20) cleanly.
    for i in 0..20 {
        list.push(DomainStorageEntry {
            domain: format!("cdn-shard-{i:02}.example.net"),
            browsers: vec!["Chrome".to_string()],
            cookie_count: (i + 1) as u64,
            history_count: (i * 2) as u64,
            local_storage_bytes: 64 * 1024,
            indexed_db_bytes: 128 * 1024,
            service_worker_bytes: 0,
            total_bytes: 192 * 1024,
            is_allowlisted: false,
            is_suggested_login: false,
            has_long_lived_auth_cookie: false,
        });
    }
    list
}

fn sample_cloud_summary() -> CloudStorageSummary {
    CloudStorageSummary {
        providers: vec![
            CloudProviderSummary {
                provider: CloudProvider::ICloud,
                hydrated_bytes: 2_400 * 1024 * 1024,
                hydrated_files: 148,
                dataless_placeholders: 820,
                cache_bytes: 0,
                roots: vec![PathBuf::from(
                    "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs",
                )],
            },
            CloudProviderSummary {
                provider: CloudProvider::OneDrive,
                hydrated_bytes: 980 * 1024 * 1024,
                hydrated_files: 64,
                dataless_placeholders: 310,
                cache_bytes: 48 * 1024 * 1024,
                roots: vec![PathBuf::from(
                    "/Users/alice/Library/CloudStorage/OneDrive-ContosoEnterprise",
                )],
            },
            CloudProviderSummary {
                provider: CloudProvider::Dropbox,
                hydrated_bytes: 640 * 1024 * 1024,
                hydrated_files: 42,
                dataless_placeholders: 0,
                cache_bytes: 185 * 1024 * 1024,
                roots: vec![PathBuf::from("/Users/alice/Dropbox")],
            },
            CloudProviderSummary {
                provider: CloudProvider::GoogleDrive,
                hydrated_bytes: 320 * 1024 * 1024,
                hydrated_files: 19,
                dataless_placeholders: 140,
                cache_bytes: 92 * 1024 * 1024,
                roots: vec![PathBuf::from(
                    "/Users/alice/Library/CloudStorage/GoogleDrive",
                )],
            },
        ],
        total_hydrated_bytes: 4_340 * 1024 * 1024,
        total_hydrated_files: 273,
        total_dataless_placeholders: 1_270,
        total_cache_bytes: 325 * 1024 * 1024,
    }
}

fn sample_scan_summary_with_cloud_and_privacy() -> ScanSummary {
    let items = vec![
        CleanItem {
            id: "system.cloud_dehydrate:icloud_iso".to_string(),
            cleaner_id: "system.cloud_dehydrate".to_string(),
            label: "iCloud Drive local copy: macos-installer-archive.dmg".to_string(),
            path: PathBuf::from(
                "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/Archives/macos-installer-archive.dmg",
            ),
            allowed_root: Some(PathBuf::from(
                "/Users/alice/Library/Mobile Documents/com~apple~CloudDocs",
            )),
            size_bytes: 1_200 * 1024 * 1024,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CloudDehydrate,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some("Evicts local SSD blocks while keeping iCloud copy intact".to_string()),
        },
        CleanItem {
            id: "system.cloud_dehydrate:dropbox_cache".to_string(),
            cleaner_id: "system.cloud_dehydrate".to_string(),
            label: "Dropbox internal sync cache".to_string(),
            path: PathBuf::from("/Users/alice/Dropbox/.dropbox.cache"),
            allowed_root: Some(PathBuf::from("/Users/alice/Dropbox")),
            size_bytes: 185 * 1024 * 1024,
            file_count: 340,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some("Internal Dropbox local cache only".to_string()),
        },
        CleanItem {
            id: "privacy.browser:firefox_cookies".to_string(),
            cleaner_id: "privacy.browser".to_string(),
            label: "Firefox Cookies & History".to_string(),
            path: PathBuf::from("/Users/alice/Library/Application Support/Firefox/cookies.sqlite"),
            allowed_root: Some(PathBuf::from(
                "/Users/alice/Library/Application Support/Firefox",
            )),
            size_bytes: 4 * 1024 * 1024,
            file_count: 1,
            category: CleanerCategory::Privacy,
            risk: RiskLevel::Caution,
            method: CleanMethod::SqliteDomainPrune {
                tables: vec!["moz_cookies".to_string()],
                whitelist_domains: vec!["github.com".to_string()],
            },
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: Some("Prunes non-allowlisted domain rows".to_string()),
        },
    ];
    ScanSummary {
        profile: ScanProfile::Quick,
        items,
        total_bytes: 1_389 * 1024 * 1024,
        selected_bytes: 0,
        duration_ms: 12,
    }
}

#[test]
fn empty_domain_and_cloud_cards_render_cleanly_across_themes_locales_and_viewports() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);

    let cases = [
        (
            "empty-narrow-dark-en",
            (960.0_f32, 620.0_f32),
            Language::En,
            ThemeKind::Adaptive,
            true,
            1.0_f32,
        ),
        (
            "empty-narrow-light-vi",
            (960.0, 620.0),
            Language::Vi,
            ThemeKind::Adaptive,
            false,
            1.0,
        ),
        (
            "empty-desktop-catppuccin-en",
            (1280.0, 820.0),
            Language::En,
            ThemeKind::Catppuccin,
            true,
            1.0,
        ),
        (
            "empty-retina-hc-vi",
            (1728.0, 1117.0),
            Language::Vi,
            ThemeKind::HighContrast,
            true,
            2.0,
        ),
    ];

    for (label, viewport, lang, theme_kind, dark, scale) in cases {
        let mut dom_state = adapter.initial_state();
        dom_state.section = GuiSection::Cleaner;
        dom_state.cleaner_subview = CleanerSubView::DomainPrivacy;
        dom_state.config.lang = lang;
        dom_state.config.theme = theme_kind;
        dom_state.browser_domains.clear();

        let dom_rt = assert_clean_layout(
            &format!("{label}-domains"),
            dom_state,
            viewport,
            dark,
            scale,
        );
        assert!(
            dom_rt.find("cleaner-subview-tabs").is_some(),
            "[{label}] missing CleanerSubView peer tab bar"
        );
        assert!(
            dom_rt.find("cleaner-browser-domains-card").is_some(),
            "[{label}] missing domain storage card"
        );
        assert!(
            dom_rt.find("privacy-domains-empty").is_some(),
            "[{label}] missing domain empty state"
        );

        let mut cloud_state = adapter.initial_state();
        cloud_state.section = GuiSection::Cleaner;
        cloud_state.cleaner_subview = CleanerSubView::CloudStorage;
        cloud_state.config.lang = lang;
        cloud_state.config.theme = theme_kind;
        cloud_state.cloud_storage = None;

        let cloud_rt = assert_clean_layout(
            &format!("{label}-cloud"),
            cloud_state,
            viewport,
            dark,
            scale,
        );
        assert!(
            cloud_rt.find("cloud-storage-card").is_some(),
            "[{label}] missing cloud storage card"
        );
        assert!(
            cloud_rt.find("cloud-storage-empty").is_some(),
            "[{label}] missing cloud empty state"
        );
    }
}

#[test]
fn populated_domain_and_cloud_cards_have_zero_overflows_across_viewports_themes_and_locales() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);

    let cases = [
        (
            "pop-narrow-dark-en",
            (960.0_f32, 620.0_f32),
            Language::En,
            ThemeKind::Adaptive,
            true,
            1.0_f32,
        ),
        (
            "pop-narrow-light-en",
            (960.0, 620.0),
            Language::En,
            ThemeKind::Adaptive,
            false,
            1.0,
        ),
        (
            "pop-narrow-dark-vi",
            (960.0, 620.0),
            Language::Vi,
            ThemeKind::TokyoNight,
            true,
            1.0,
        ),
        (
            "pop-desktop-light-vi",
            (1280.0, 820.0),
            Language::Vi,
            ThemeKind::Adaptive,
            false,
            1.0,
        ),
        (
            "pop-retina-dark-en",
            (1728.0, 1117.0),
            Language::En,
            ThemeKind::Adaptive,
            true,
            2.0,
        ),
        (
            "pop-retina-dark-vi",
            (1728.0, 1117.0),
            Language::Vi,
            ThemeKind::HighContrast,
            true,
            2.0,
        ),
    ];

    for (label, viewport, lang, theme_kind, dark, scale) in cases {
        let mut dom_state = adapter.initial_state();
        dom_state.section = GuiSection::Cleaner;
        dom_state.cleaner_subview = CleanerSubView::DomainPrivacy;
        dom_state.config.lang = lang;
        dom_state.config.theme = theme_kind;
        dom_state.config.whitelist_domains = vec!["github.com".to_string()];
        dom_state.browser_domains = sample_rich_domains();
        dom_state.cloud_storage = Some(sample_cloud_summary());
        dom_state.sync_scan_summary(sample_scan_summary_with_cloud_and_privacy());

        let dom_rt = assert_clean_layout(
            &format!("{label}-domains"),
            dom_state.clone(),
            viewport,
            dark,
            scale,
        );

        assert!(
            dom_rt.find("browser-domain-kpi-strip").is_some(),
            "[{label}]"
        );
        assert!(dom_rt.find("browser-domain-row-0").is_some(), "[{label}]");
        assert!(
            dom_rt.find("browser-domains-pagination").is_some(),
            "[{label}]"
        );

        let mut cloud_state = dom_state;
        cloud_state.cleaner_subview = CleanerSubView::CloudStorage;
        let cloud_rt = assert_clean_layout(
            &format!("{label}-cloud"),
            cloud_state,
            viewport,
            dark,
            scale,
        );
        assert!(
            cloud_rt.find("cloud-storage-kpi-strip").is_some(),
            "[{label}]"
        );
        assert!(cloud_rt.find("cloud-provider-row-0").is_some(), "[{label}]");
        assert!(cloud_rt.find("cloud-item-row-0").is_some(), "[{label}]");

        let dom_texts = collect_texts(&dom_rt);
        let cloud_texts = collect_texts(&cloud_rt);
        match lang {
            Language::En => {
                assert!(
                    dom_texts
                        .iter()
                        .any(|t| t.contains("Domain Storage Inspector"))
                );
                assert!(
                    cloud_texts
                        .iter()
                        .any(|t| t.contains("Cloud Storage & Local Cache"))
                );
                assert!(dom_texts.iter().any(|t| t.contains("LocalStorage")));
                assert!(dom_texts.iter().any(|t| t.contains("IndexedDB")));
            }
            Language::Vi => {
                assert!(
                    dom_texts
                        .iter()
                        .any(|t| t.contains("Kiểm tra lưu trữ theo tên miền"))
                );
                assert!(
                    cloud_texts
                        .iter()
                        .any(|t| t.contains("Lưu trữ đám mây & Bộ nhớ đệm cục bộ"))
                );
                assert!(dom_texts.iter().any(|t| t.contains("Đã bảo vệ")));
            }
            _ => unreachable!(),
        }
    }

    // Also verify switching peer CleanerSubView tabs directly via UI tab buttons
    let mut tab_state = adapter.initial_state();
    tab_state.section = GuiSection::Cleaner;
    tab_state.browser_domains = sample_rich_domains();
    tab_state.cloud_storage = Some(sample_cloud_summary());
    tab_state.sync_scan_summary(sample_scan_summary_with_cloud_and_privacy());
    let mut tab_rt = assert_clean_layout(
        "cleaner-subview-switch",
        tab_state,
        (1280.0, 820.0),
        true,
        1.0,
    );
    click_key(&mut tab_rt, "cleaner-subview-tabs-tab-2");
    assert_eq!(tab_rt.state.cleaner_subview, CleanerSubView::DomainPrivacy);
    assert!(tab_rt.find("cleaner-browser-domains-card").is_some());
    click_key(&mut tab_rt, "cleaner-subview-tabs-tab-3");
    assert_eq!(tab_rt.state.cleaner_subview, CleanerSubView::CloudStorage);
    assert!(tab_rt.find("cloud-storage-card").is_some());
    click_key(&mut tab_rt, "cleaner-subview-tabs-tab-5");
    assert_eq!(tab_rt.state.cleaner_subview, CleanerSubView::PrivacyHygiene);
    assert!(tab_rt.find("privacy-hygiene-section").is_some());
}

#[test]
fn domain_storage_inspector_filters_sort_selection_allowlist_and_inspector_work_end_to_end() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Cleaner;
    state.cleaner_subview = CleanerSubView::DomainPrivacy;
    state.config.whitelist_domains = vec!["github.com".to_string()];
    state.browser_domains = sample_rich_domains();
    state.cloud_storage = Some(sample_cloud_summary());
    state.sync_scan_summary(sample_scan_summary_with_cloud_and_privacy());

    let mut rt = new_headless_runtime(state, (1280.0, 2400.0));
    rt.frame(0.0);

    // 1. Default sort is SizeDesc (largest tracker domain first)
    assert_eq!(
        rt.state.filtered_browser_domains()[0].domain,
        "very-long-subdomain-analytics-tracker.enterprise-cloud-metrics.example.co.uk"
    );

    // 2. Toggle allowlist on row 0 directly via button
    click_key(&mut rt, "browser-domain-allowlist-btn-0");
    assert!(rt.state.is_domain_allowlisted(
        "very-long-subdomain-analytics-tracker.enterprise-cloud-metrics.example.co.uk"
    ));

    // 3. Filter pills: Protected -> Unprotected -> Suggested -> All
    click_key(&mut rt, "browser-domain-filter-protected");
    assert_eq!(rt.state.domain_filter_mode, DomainFilterMode::Protected);
    assert_eq!(rt.state.filtered_browser_domains().len(), 2);

    click_key(&mut rt, "browser-domain-filter-suggested");
    assert_eq!(
        rt.state.domain_filter_mode,
        DomainFilterMode::SuggestedLogins
    );
    assert!(
        rt.state
            .filtered_browser_domains()
            .iter()
            .all(|d| d.is_suggested_login)
    );

    click_key(&mut rt, "browser-domain-filter-all");
    assert_eq!(rt.state.domain_filter_mode, DomainFilterMode::All);

    // 4. Browser filter pill inside Filter popover (Firefox)
    click_key(&mut rt, "browser-domain-filter-trigger");
    click_key(&mut rt, "browser-domain-browser-firefox");
    let ff = rt.state.filtered_browser_domains();
    assert_eq!(ff.len(), 2);
    assert!(ff.iter().all(|d| d.browsers.iter().any(|b| b == "Firefox")));
    click_key(&mut rt, "browser-domain-browser-all");
    click_key(&mut rt, "browser-domain-filter-trigger");

    // 5. Sort by Cookies (Desc) -> accounts.google.com (110 cookies) is first
    click_key(&mut rt, "browser-domain-sort-pills-trigger");
    click_key(&mut rt, "browser-domain-sort-cookies");
    assert_eq!(rt.state.domain_sort_by, DomainSortBy::Cookies);
    assert!(rt.state.domain_sort_desc);
    assert_eq!(
        rt.state.filtered_browser_domains()[0].domain,
        "accounts.google.com"
    );

    // 6. Search filtering (local domain query + global query backward compatibility)
    rt.update(|s, tx| {
        s.dispatch_action(tx, GuiAction::SetDomainSearchQuery("google".to_string()));
    });
    rt.frame(0.0);
    assert_eq!(rt.state.filtered_browser_domains().len(), 1);
    assert_eq!(
        rt.state.filtered_browser_domains()[0].domain,
        "accounts.google.com"
    );
    rt.update(|s, tx| {
        s.dispatch_action(tx, GuiAction::SetDomainSearchQuery(String::new()));
    });
    rt.frame(0.0);

    // 7. Protect Suggested Logins button protects accounts.google.com
    click_key(&mut rt, "browser-domain-protect-suggested-btn");
    assert!(rt.state.is_domain_allowlisted("accounts.google.com"));

    // 8. Select All + batch unprotect / selection clear
    click_key(&mut rt, "browser-domain-select-all-btn");
    assert_eq!(rt.state.selected_browser_domains.len(), 24);
    rt.update(|s, tx| {
        s.dispatch_action(tx, GuiAction::ClearDomainSelection);
    });
    assert!(rt.state.selected_browser_domains.is_empty());

    // 9. Clicking SelectBrowserDomain opens Inspector with zero overflows
    rt.update(|s, tx| {
        s.dispatch_action(
            tx,
            GuiAction::SelectBrowserDomain(Some("github.com".to_string())),
        );
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.find("domain-storage-inspector").is_some());
    assert!(rt.find("domain-inspector-allowlist-btn").is_some());
    let insp_audit = audit_runtime_layout(&rt, (1280.0, 2400.0));
    assert!(
        insp_audit.overflow_elements.is_empty(),
        "inspector overflow: {:#?}",
        insp_audit.overflow_elements
    );

    // 10. Prune Unprotected opens confirm modal with updated whitelist_domains
    click_key(&mut rt, "browser-domain-clean-btn");
    let modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("confirm modal for browser privacy prune");
    match &modal.action {
        GuiConfirmAction::CleanItems { items, .. } => {
            assert_eq!(items.len(), 1);
            match &items[0].method {
                CleanMethod::SqliteDomainPrune {
                    whitelist_domains, ..
                } => {
                    assert!(
                        whitelist_domains
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case("accounts.google.com")),
                        "updated allowlist should be synced into prune item"
                    );
                }
                other => panic!("expected SqliteDomainPrune, got {other:?}"),
            }
        }
        other => panic!("expected CleanItems modal, got {other:?}"),
    }
}

#[test]
fn cloud_storage_filters_selection_inspector_and_clean_confirm_work_end_to_end() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Cleaner;
    state.cleaner_subview = CleanerSubView::CloudStorage;
    state.cloud_storage = Some(sample_cloud_summary());
    state.sync_scan_summary(sample_scan_summary_with_cloud_and_privacy());

    let mut rt = new_headless_runtime(state, (1280.0, 2400.0));
    rt.frame(0.0);

    // 1. Provider filter dropdown filters items to iCloud only
    click_key(&mut rt, "cloud-provider-trigger");
    click_key(&mut rt, "cloud-filter-icloud");
    assert_eq!(rt.state.cloud_provider_filter, Some(CloudProvider::ICloud));
    assert_eq!(rt.state.filtered_cloud_clean_items().len(), 1);

    // 2. Select All selects only the filtered iCloud item
    click_key(&mut rt, "cloud-select-all-btn");
    assert_eq!(rt.state.selected_cloud_clean_items().len(), 1);
    assert_eq!(
        rt.state.selected_cloud_clean_items()[0].id,
        "system.cloud_dehydrate:icloud_iso"
    );

    // 3. Clicking Clean Selected opens confirm modal with the selected cloud item
    click_key(&mut rt, "cloud-clean-btn");
    let modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("confirm modal for cloud clean");
    match &modal.action {
        GuiConfirmAction::CleanItems { items, .. } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].method, CleanMethod::CloudDehydrate);
        }
        other => panic!("expected CleanItems modal, got {other:?}"),
    }
    rt.update(|s, tx| {
        s.dispatch_action(tx, GuiAction::ConfirmModalCancel);
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // 4. Reset filter & inspect cloud item in right Inspector pane
    click_key(&mut rt, "cloud-provider-trigger");
    click_key(&mut rt, "cloud-filter-all");
    assert_eq!(rt.state.filtered_cloud_clean_items().len(), 2);

    rt.update(|s, tx| {
        s.dispatch_action(
            tx,
            GuiAction::SelectCleanerItem(Some("system.cloud_dehydrate:icloud_iso".to_string())),
        );
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.find("cleaner-inspector").is_some());
    let insp_audit = audit_runtime_layout(&rt, (1280.0, 2400.0));
    assert!(
        insp_audit.overflow_elements.is_empty(),
        "cloud inspector overflow: {:#?}",
        insp_audit.overflow_elements
    );
}

#[test]
fn cleaner_user_cache_tab_filters_user_caches_selects_all_and_wraps_cleanly() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);

    let items = vec![
        CleanItem {
            id: "system.macos:cache_com.example.App".to_string(),
            cleaner_id: "system.macos".to_string(),
            label: "macOS Cache: com.example.App".to_string(),
            path: PathBuf::from("/Users/alice/Library/Caches/com.example.App"),
            allowed_root: Some(PathBuf::from("/Users/alice/Library/Caches")),
            size_bytes: 200 * 1024 * 1024,
            file_count: 42,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        },
        CleanItem {
            id: "system.common:_Users_alice_.cache_acme-reader".to_string(),
            cleaner_id: "system.common".to_string(),
            label: "User Cache: acme-reader".to_string(),
            path: PathBuf::from("/Users/alice/.cache/acme-reader"),
            allowed_root: Some(PathBuf::from("/Users/alice/.cache")),
            size_bytes: 64 * 1024 * 1024,
            file_count: 15,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        },
        CleanItem {
            id: "system.common:thumbnails".to_string(),
            cleaner_id: "system.common".to_string(),
            label: "Thumbnail Cache".to_string(),
            path: PathBuf::from("/Users/alice/.cache/thumbnails"),
            allowed_root: Some(PathBuf::from("/Users/alice/.cache")),
            size_bytes: 32 * 1024 * 1024,
            file_count: 120,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        },
        CleanItem {
            id: "app.vscode:cached_data".to_string(),
            cleaner_id: "app.vscode".to_string(),
            label: "VS Code CachedData".to_string(),
            path: PathBuf::from("/Users/alice/Library/Application Support/Code/CachedData"),
            allowed_root: Some(PathBuf::from(
                "/Users/alice/Library/Application Support/Code",
            )),
            size_bytes: 110 * 1024 * 1024,
            file_count: 85,
            category: CleanerCategory::App,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        },
        CleanItem {
            id: "system.macos:log_DiagnosticReports".to_string(),
            cleaner_id: "system.macos".to_string(),
            label: "macOS DiagnosticReports".to_string(),
            path: PathBuf::from("/Users/alice/Library/Logs/DiagnosticReports"),
            allowed_root: Some(PathBuf::from("/Users/alice/Library/Logs")),
            size_bytes: 24 * 1024 * 1024,
            file_count: 12,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        },
    ];
    let summary = ScanSummary {
        profile: ScanProfile::Quick,
        items,
        total_bytes: 430 * 1024 * 1024,
        selected_bytes: 0,
        duration_ms: 5,
    };

    for (label, viewport, lang) in [
        ("user-cache-narrow-en", (960.0_f32, 620.0_f32), Language::En),
        ("user-cache-narrow-vi", (960.0, 620.0), Language::Vi),
        ("user-cache-desktop-en", (1280.0, 820.0), Language::En),
        ("user-cache-desktop-vi", (1280.0, 820.0), Language::Vi),
    ] {
        let mut state = adapter.initial_state();
        state.section = GuiSection::Cleaner;
        state.config.lang = lang;
        state.sync_scan_summary(summary.clone());

        let mut rt = assert_clean_layout(label, state, viewport, true, 1.0);

        // User Cache tab is index 2 in CleanerCategoryFilter::ALL
        assert_eq!(
            CleanerCategoryFilter::ALL[2],
            CleanerCategoryFilter::UserCache
        );
        click_key(&mut rt, "cleaner-cat-tabs-tab-2");
        assert_eq!(
            rt.state.cleaner_category_filter,
            CleanerCategoryFilter::UserCache
        );

        let visible_ids: Vec<&str> = rt
            .state
            .filtered_cleaner_items()
            .into_iter()
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(visible_ids.len(), 4);
        assert!(visible_ids.contains(&"system.macos:cache_com.example.App"));
        assert!(visible_ids.contains(&"system.common:_Users_alice_.cache_acme-reader"));
        assert!(visible_ids.contains(&"system.common:thumbnails"));
        assert!(visible_ids.contains(&"app.vscode:cached_data"));
        assert!(!visible_ids.contains(&"system.macos:log_DiagnosticReports"));

        // System tab excludes User Cache items (shows only DiagnosticReports)
        click_key(&mut rt, "cleaner-cat-tabs-tab-1");
        assert_eq!(
            rt.state.cleaner_category_filter,
            CleanerCategoryFilter::System
        );
        let sys_ids: Vec<&str> = rt
            .state
            .filtered_cleaner_items()
            .into_iter()
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(sys_ids, vec!["system.macos:log_DiagnosticReports"]);

        // Switch back to User Cache & verify Select All selects all 4 User Cache items
        click_key(&mut rt, "cleaner-cat-tabs-tab-2");
        click_key(&mut rt, "cleaner-select-all-btn");
        assert_eq!(rt.state.selected_clean_ids.len(), 4);
        assert!(
            !rt.state
                .is_item_selected("system.macos:log_DiagnosticReports")
        );

        let post_audit = audit_runtime_layout(&rt, viewport);
        assert!(
            post_audit.overflow_elements.is_empty(),
            "[{label}] post-click overflow: {:#?}",
            post_audit.overflow_elements
        );
    }
}

#[test]
fn cleaner_inspect_vs_select_sticky_dock_and_plan_verify_json() {
    use broomie_core::{DeletionMode, build_cleanup_plan};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Cleaner;
    state.cleaner_subview = CleanerSubView::CachesJunk;
    state.config.theme = ThemeKind::StudioLight;
    state.ui_mode = broomie_gui::GuiUiMode::Power;
    let scan = sample_scan_summary_with_cloud_and_privacy();
    state.last_cleanup_plan = Some(
        build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, scan.items.clone())
            .expect("build cleanup plan"),
    );
    state.sync_scan_summary(scan);

    let mut rt = assert_clean_layout(
        "cleaner-inspect-dock-studio-light",
        state,
        (1280.0, 900.0),
        false,
        1.0,
    );

    // Row click opens Right Inspector WITHOUT toggling checkbox selection.
    click_key(&mut rt, "cleaner-item-0");
    assert_eq!(
        rt.state.selected_cleaner_item_id.as_deref(),
        Some("system.cloud_dehydrate:icloud_iso")
    );
    assert!(
        !rt.state
            .is_item_selected("system.cloud_dehydrate:icloud_iso")
    );
    assert!(rt.find("cleaner-inspector").is_some());

    // Checkbox click selects item cleanly.
    click_key(&mut rt, "cleaner-item-check-0");
    assert!(
        rt.state
            .is_item_selected("system.cloud_dehydrate:icloud_iso")
    );

    // CleanupPlan Verify & Export JSON controls exist and verify cleanly.
    assert!(rt.find("plan-verify-btn").is_some());
    assert!(rt.find("plan-export-json-btn").is_some());
    click_key(&mut rt, "plan-verify-btn");
    assert!(
        rt.state.status_message.contains("SHA-256"),
        "expected SHA-256 verification status, got {}",
        rt.state.status_message
    );
    assert!(
        !rt.state.toasts.is_empty(),
        "expected Verify Plan toast to be queued"
    );
}

#[test]
fn pass1_disk_large_old_safety_bucket_coverage_snapshot_pair_and_live_lang_preview() {
    use broomie_core::analyzer::LargeFileEntry;
    use broomie_core::storage::DiskSnapshotSummary;
    use broomie_gui::state::DiskSubView;
    use chrono::Utc;
    use rune::{Key, KeyEvent, Mods};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::LargeOld;
    state.large_min_size_mb = 50;
    state.large_files = vec![
        LargeFileEntry {
            path: PathBuf::from("/tmp/broomie/archive-60m.tar.gz"),
            size_bytes: 60 * 1024 * 1024,
            allocated_bytes: 60 * 1024 * 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: 15,
            modified_at: Utc::now(),
        },
        LargeFileEntry {
            path: PathBuf::from("/tmp/broomie/video-400m.mp4"),
            size_bytes: 400 * 1024 * 1024,
            allocated_bytes: 400 * 1024 * 1024,
            is_cloud_placeholder: false,
            cloud_provider: None,
            age_days: 45,
            modified_at: Utc::now(),
        },
    ];

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // Bucket 0 (< 250 MB) includes the 60 MiB file so buckets sum to All (2).
    let texts = collect_texts(&rt);
    assert!(
        texts.iter().any(|t| t.contains("< 250 MB (1")),
        "expected 60 MiB file in < 250 MB bucket: {texts:?}"
    );
    assert!(
        texts.iter().any(|t| t == "All (2)"),
        "expected All (2) chip: {texts:?}"
    );

    // Clicking path cell and pressing ArrowDown MUST NOT silently mark files for deletion!
    click_key(&mut rt, "large-file-0");
    rt.key(KeyEvent {
        key: Key::Down,
        mods: Mods::default(),
    });
    rt.frame(0.0);
    assert!(
        rt.state.selected_large_paths.is_empty(),
        "ArrowDown / row focus must NEVER toggle deletion selection"
    );

    // Explicit checkbox click DOES toggle deletion selection cleanly.
    click_key(&mut rt, "large-file-check-0");
    assert_eq!(rt.state.selected_large_paths.len(), 1);

    // Live EN -> VI language preview updates Disk view immediately via state.active_lang().
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetLanguagePreview(Language::Vi));
    });
    rt.frame(0.0);
    let vi_texts = collect_texts(&rt);
    assert!(
        vi_texts.iter().any(|t| t == "Tất cả (2)"),
        "expected Disk Large & Old live VI preview label 'Tất cả (2)': {vi_texts:?}"
    );

    // Insights & Snapshots: 10 snapshots render all 10 pair selector chips (no 6-item cap),
    // and After chip matching effective Before is disabled to prevent self-diff.
    rt.update(|s, tx| {
        s.disk_snapshots = (0..10)
            .map(|i| DiskSnapshotSummary {
                id: format!("snap-{i}"),
                root_path: "/tmp".to_string(),
                label: Some(format!("Snap {i}")),
                captured_at_ms: 1000 + i as i64 * 100,
                total_bytes: 10_000 + i as u64 * 500,
                file_count: 10 + i as u64,
                dir_count: 2,
            })
            .collect();
        GuiHost::dispatch_action(s, tx, GuiAction::SetDiskSubView(DiskSubView::Insights));
    });
    rt.frame(0.0);
    rt.frame(0.05);

    assert!(rt.find("disk-snap-pair-before-9").is_some());
    assert!(rt.find("disk-snap-pair-after-9").is_some());

    // Default before is index 1 (snap-1), so disk-snap-pair-after-1 must be disabled.
    let after_1 = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("disk-snap-pair-after-1"))
        .expect("disk-snap-pair-after-1");
    assert!(
        !after_1.focusable,
        "After chip matching Before must be disabled to prevent self-diff"
    );
}

#[test]
fn pass1_dashboard_vi_localizes_health_factors_categories_and_env_badges() {
    use broomie_core::monitor::{DiskStats, ResourceSnapshot};
    use broomie_core::{AutoStartBackend, AutoStartMode, AutoStartStatus};
    use chrono::Utc;

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Dashboard;
    state.config.lang = Language::Vi;
    state.settings_draft.lang = Language::Vi;
    state.sync_scan_summary(sample_scan_summary_with_cloud_and_privacy());
    state.auto_start_status = Some(AutoStartStatus {
        enabled: true,
        mode: AutoStartMode::Gui,
        backend: AutoStartBackend::LinuxXdgAutostart,
        command: Some("broomie-gui".to_string()),
        location: "/tmp/broomie.desktop".to_string(),
        detail: String::new(),
    });
    state.resources = Some(ResourceSnapshot {
        captured_at: Utc::now(),
        cpu_total_percent: 23.5,
        cpu_per_core: vec![20.0, 27.0],
        load_avg: [1.12, 0.9, 0.8],
        mem_used_bytes: 8 * 1024 * 1024 * 1024,
        mem_available_bytes: 8 * 1024 * 1024 * 1024,
        mem_total_bytes: 16 * 1024 * 1024 * 1024,
        swap_used_bytes: 0,
        swap_total_bytes: 0,
        disks: vec![DiskStats {
            name: "/dev/nvme0n1p2".to_string(),
            mount_point: PathBuf::from("/"),
            available_bytes: 210 * 1024 * 1024 * 1024,
            total_bytes: 512 * 1024 * 1024 * 1024,
            read_bytes_per_sec: 0.0,
            write_bytes_per_sec: 0.0,
        }],
        net_rx_bytes_per_sec: 1024.0,
        net_tx_bytes_per_sec: 512.0,
        net_total_rx_bytes: 0,
        net_total_tx_bytes: 0,
        cpu_temp_celsius: Some(52.4),
        gpu_temp_celsius: None,
        gpu_usage_percent: None,
        top_processes: Vec::new(),
        process_energy: Vec::new(),
        memory_composition: None,
        cpu_core_clusters: Vec::new(),
        hardware_spec: None,
    });

    let rt = assert_clean_layout("dashboard-vi-localized", state, (1280.0, 900.0), true, 1.0);
    let texts = collect_texts(&rt);
    for forbidden in [
        "Memory & Swap",
        "Disk Space",
        "Thermals",
        "System Stability",
        "Desktop App",
        "Project Artifact",
        "Dev Toolchain",
    ] {
        assert!(
            !texts.iter().any(|t| t == forbidden),
            "found unlocalized EN leak '{forbidden}' in VI dashboard: {texts:?}"
        );
    }
    // Verify the dashboard's own env strip renders "Độc lập" (and does not leak "Standalone" inside dashboard content).
    let dash_rect = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("view-dashboard"))
        .expect("view-dashboard")
        .rect;
    for el in rt.elements() {
        let in_dashboard = el.rect[0] >= dash_rect[0] - 1.0
            && el.rect[1] >= dash_rect[1] - 1.0
            && el.rect[2] > 0.0;
        if in_dashboard {
            assert_ne!(
                el.text.as_deref(),
                Some("Standalone"),
                "found unlocalized 'Standalone' inside view-dashboard"
            );
        }
    }
    assert!(texts.iter().any(|t| t == "Bộ nhớ & Swap"));
    assert!(texts.iter().any(|t| t == "Dung lượng đĩa"));
    assert!(texts.iter().any(|t| t == "Nhiệt độ"));
    assert!(texts.iter().any(|t| t == "Độ ổn định hệ thống"));
    assert!(texts.iter().any(|t| t == "Độc lập"));
    assert!(texts.iter().any(|t| t.starts_with("Chế độ xóa:")));
    assert!(texts.iter().any(|t| t.starts_with("Hệ thống:")));
    assert!(texts.iter().any(|t| t.starts_with("Quyền riêng tư:")));
}
