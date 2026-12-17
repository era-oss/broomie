//! Milestone 2 PR 2.1 + 2.2 UX/IA integration, deep-link, guided recipes, onboarding persona,
//! Power toggle chip, GUI parity, 7-language i18n, and 1.15x narrow-pane visual layout tests.

#![cfg(feature = "rune-ui")]

use std::path::PathBuf;
use std::sync::Arc;

use broomie_core::analyzer::FleetStatusReport;
use broomie_core::events::{CommunityRulePackSyncReport, FleetImportReport};
use broomie_core::monitor::{
    AgentNode, AgentRole, AgentState, AgentTreeSnapshot, DirGrowthCulprit, DiskForecastReport,
    ForecastConfidence, JunkReport, SmartHealthGrade, SmartPredictiveReport, SmartProtocol,
    VolumeForecast,
};
use broomie_core::storage::DirGrowthRecord;
use broomie_core::{
    CoreBackend, CoreEvent, Language, MockCoreBackend, OnboardingPersona, PolicyDiffEntry,
    PolicyDiffReport, PolicyScope, PolicyValidationReport,
};
use broomie_gui::preview::audit_runtime_layout;
use broomie_gui::state::{
    AgentsSubView, AutomationSubTab, CleanerSubView, DiskSubView, GuiAction, GuiGuidedRecipe,
    GuiNavContext, GuiSection, GuiState, GuiSubViewTarget, GuiUiMode, HardwareSubTab,
    MonitorSubView, NetworkSubTab, OptimizeSubView, RadarSubView, RecoverySubTab, SettingsTab,
};
use broomie_gui::{GuiAdapter, GuiHost, view_gui};
use broomie_i18n::tr;
use rune::{Env, Runtime};

fn new_rt(state: GuiState, viewport: (f32, f32)) -> Runtime<GuiState> {
    Runtime::new(
        state,
        view_gui,
        viewport,
        Env {
            system_dark: true,
            scale: 1.0,
        },
    )
}

fn assert_115_narrow_clean(label: &str, mut state: GuiState, lang: Language) {
    let viewport = (960.0_f32, 620.0_f32);
    state.config.lang = lang;
    state.settings_draft.lang = lang;
    state.ui_font_scale = 1.15;
    state.widgets.inspector_pane.set_open(false);
    let mut rt = new_rt(state, viewport);
    rt.frame(0.0);
    rt.frame(0.05);
    rt.settle_all();
    rt.frame(0.0);

    let report = audit_runtime_layout(&rt, viewport);
    assert!(
        report.overflow_elements.is_empty(),
        "[{label}] 1.15x narrow horizontal overflow: {:#?}",
        report.overflow_elements
    );
    assert!(
        report.parent_box_clip_overflows.is_empty(),
        "[{label}] 1.15x narrow parent-box overflow: {:#?}",
        report.parent_box_clip_overflows
    );
    assert!(
        report.sibling_text_overlaps.is_empty(),
        "[{label}] 1.15x narrow sibling text overlap: {:#?}",
        report.sibling_text_overlaps
    );
    assert!(
        report.debug_leak_texts.is_empty(),
        "[{label}] debug leak: {:#?}",
        report.debug_leak_texts
    );
}

#[test]
fn guided_recipes_work_from_dashboard_and_palette_with_persona_order() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut st = adapter.initial_state();
    st.section = GuiSection::Dashboard;

    // Persona ordering puts AI Ops recipe first for AiOps and Fleet recipe first for Homelab.
    assert_eq!(
        GuiGuidedRecipe::ordered_for_persona(Some(OnboardingPersona::AiOps))[0],
        GuiGuidedRecipe::HardenCodingAgentsMcp
    );
    assert_eq!(
        GuiGuidedRecipe::ordered_for_persona(Some(OnboardingPersona::Homelab))[0],
        GuiGuidedRecipe::AuditHomelabFleet
    );

    let mut rt = new_rt(st, (1280.0, 1400.0));
    rt.frame(0.0);
    assert!(rt.find("dashboard-guided-recipes-card").is_some());
    for recipe in GuiGuidedRecipe::ALL {
        assert!(
            rt.find(&format!("dashboard-recipe-{}", recipe.slug()))
                .is_some(),
            "missing recipe tile for {:?}",
            recipe
        );
    }

    // Launch each recipe and verify destination state.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RunGuidedRecipe(GuiGuidedRecipe::HardenCodingAgentsMcp),
        );
    });
    assert_eq!(rt.state.section, GuiSection::Agents);
    assert_eq!(rt.state.agents_subview, AgentsSubView::McpSecurity);
    // Flagship McpSecurity stays in Standard mode without forced promotion!
    assert_eq!(rt.state.ui_mode, GuiUiMode::Standard);

    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RunGuidedRecipe(GuiGuidedRecipe::DiagnoseRapidDiskGrowth),
        );
    });
    assert_eq!(rt.state.section, GuiSection::JunkRadar);
    assert_eq!(rt.state.radar_subview, RadarSubView::WritersGrowth);

    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RunGuidedRecipe(GuiGuidedRecipe::PreFailureDriveEvacuation),
        );
    });
    assert_eq!(rt.state.section, GuiSection::Recovery);
    assert_eq!(rt.state.recovery.sub_tab, RecoverySubTab::Imaging);
    assert!(rt.state.recovery.evacuation_wizard_open);
    assert_eq!(rt.state.ui_mode, GuiUiMode::Power);

    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RunGuidedRecipe(GuiGuidedRecipe::AuditHomelabFleet),
        );
    });
    assert_eq!(rt.state.section, GuiSection::Monitor);
    assert_eq!(rt.state.monitor_subview, MonitorSubView::Automation);
    assert_eq!(rt.state.automation_subtab, AutomationSubTab::FleetRemote);
}

#[test]
fn contextual_cross_module_deep_links_route_path_pid_filter_and_evacuation() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut st = adapter.initial_state();

    // 1. Junk Radar / Disk Forecast culprit -> Space Lens rooted at culprit path.
    let culprit = PathBuf::from("/var/lib/docker/overlay2");
    let mut rt = new_rt(st.clone(), (1280.0, 960.0));
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::navigate_with_context(
                GuiSection::Disk,
                GuiNavContext::default().with_path(culprit.clone()),
            ),
        );
    });
    assert_eq!(rt.state.section, GuiSection::Disk);
    assert_eq!(rt.state.disk_subview, DiskSubView::SpaceLens);
    assert_eq!(rt.state.disk_root, culprit);
    assert!(rt.state.disk_rescan_needed);

    // 2. Culprit path -> pre-filtered DevCaches / Cleaner.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::navigate_with_context(
                GuiSection::DevCaches,
                GuiNavContext::default().with_path("/home/dev/.cargo/registry"),
            ),
        );
    });
    assert_eq!(rt.state.section, GuiSection::DevCaches);
    assert_eq!(rt.state.search_query, "registry");

    // 3. Monitor agent PID -> Agents live tree selecting PID + opening inspector.
    st.agents = Some(AgentTreeSnapshot {
        captured_at: chrono::Utc::now(),
        roots: vec![AgentNode {
            pid: 4242,
            ppid: Some(1),
            pgid: Some(4242),
            name: "claude".into(),
            harness_id: "claude-code".into(),
            role: AgentRole::Harness,
            state: AgentState::Active,
            cpu_percent: 12.0,
            memory_bytes: 512_000_000,
            cwd: Some(PathBuf::from("/work/repo")),
            git_branch: Some("main".into()),
            is_git_worktree: false,
            listening_ports: vec![],
            age_secs: 120,
            start_time_secs: 1_700_000_000,
            reason: "active".into(),
            children: vec![],
        }],
        total_agents: 1,
        active_count: 1,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: vec![],
    });
    st.rebuild_agent_cache();
    st.section = GuiSection::Monitor;
    st.selected_process_pid = Some(4242);
    st.widgets.inspector_pane.set_open(true);
    let mut rt_mon = new_rt(st, (1280.0, 960.0));
    rt_mon.frame(0.0);
    assert!(
        rt_mon.find("monitor-inspector-open-agent-btn").is_some(),
        "Monitor inspector must expose Open in Agents Tree button for coding agent PID"
    );
    rt_mon.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::navigate_with_context(
                GuiSection::Agents,
                GuiNavContext::default()
                    .with_pid(4242)
                    .with_subview(GuiSubViewTarget::Agents(AgentsSubView::LiveTree)),
            ),
        );
    });
    assert_eq!(rt_mon.state.section, GuiSection::Agents);
    assert_eq!(rt_mon.state.agents_subview, AgentsSubView::LiveTree);
    assert_eq!(rt_mon.state.selected_agent_pid, Some(4242));

    // 4. SMART warning -> Recovery Evacuation Wizard.
    rt_mon.update(|s, tx| {
        s.ui_mode = GuiUiMode::Standard;
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::navigate_with_context(
                GuiSection::Recovery,
                GuiNavContext::default()
                    .with_subview(GuiSubViewTarget::Recovery(RecoverySubTab::Imaging))
                    .with_evacuation(),
            ),
        );
    });
    assert_eq!(rt_mon.state.section, GuiSection::Recovery);
    assert_eq!(rt_mon.state.recovery.sub_tab, RecoverySubTab::Imaging);
    assert!(rt_mon.state.recovery.evacuation_wizard_open);
    assert_eq!(rt_mon.state.ui_mode, GuiUiMode::Power);
}

#[test]
fn show_power_tools_chips_appear_in_standard_mode_and_disappear_in_power_mode() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let base = adapter.initial_state();

    type PowerChipCase = (GuiSection, &'static str, fn(&mut GuiState));
    let cases: &[PowerChipCase] = &[
        (GuiSection::Agents, "agents-show-power-chip", |_| {}),
        (GuiSection::DevCaches, "dev-caches-show-power-chip", |_| {}),
        (GuiSection::AppsStartup, "apps-show-power-chip", |_| {}),
        (GuiSection::Disk, "disk-space-lens-show-power-chip", |s| {
            s.disk_subview = DiskSubView::SpaceLens;
        }),
        (GuiSection::Disk, "disk-insights-power-chip", |s| {
            s.disk_subview = DiskSubView::Insights;
        }),
        (GuiSection::Recovery, "recovery-unlock-power-btn", |_| {}),
        (GuiSection::Monitor, "monitor-show-power-chip", |_| {}),
        (GuiSection::Monitor, "monitor-net-show-power-chip", |s| {
            s.monitor_subview = MonitorSubView::Network;
        }),
        (GuiSection::JunkRadar, "radar-show-power-chip", |_| {}),
        (GuiSection::Settings, "settings-show-power-chip", |_| {}),
    ];

    for &(section, chip_key, setup) in cases {
        let mut st = base.clone();
        st.ui_mode = GuiUiMode::Standard;
        st.section = section;
        setup(&mut st);
        let mut rt = new_rt(st, (1280.0, 960.0));
        rt.frame(0.0);
        assert!(
            rt.find(chip_key).is_some(),
            "Standard mode on {section:?} must render `{chip_key}`"
        );
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::SetUiMode(GuiUiMode::Power));
        });
        rt.frame(0.0);
        assert!(
            rt.find(chip_key).is_none(),
            "Power mode on {section:?} must hide `{chip_key}`"
        );
    }
}

#[test]
fn onboarding_persona_presets_and_gui_onboarding_flag() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut st = adapter.initial_state();
    st.onboarding_open = true;
    st.onboarding_step = 0;

    let mut rt = new_rt(st, (1280.0, 900.0));
    rt.frame(0.0);
    for persona in OnboardingPersona::ALL {
        assert!(
            rt.find(&format!("onboarding-persona-{}", persona.slug()))
                .is_some(),
            "missing onboarding persona card for {:?}",
            persona
        );
    }

    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetOnboardingPersona(OnboardingPersona::Homelab),
        );
    });
    assert_eq!(
        rt.state.config.onboarding_persona,
        Some(OnboardingPersona::Homelab)
    );
    assert_eq!(rt.state.ui_mode, GuiUiMode::Power);

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::CompleteOnboarding);
    });
    assert!(!rt.state.onboarding_open);
    assert!(rt.state.config.gui_onboarding_completed);
    assert!(rt.state.config.onboarding_completed);
}

#[test]
fn narrow_115x_layout_clean_across_new_m2_ux_ia_surfaces_en_vi() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut base = adapter.initial_state();
    base.ui_mode = GuiUiMode::Power;
    base.apply_event(CoreEvent::PolicyCodeValidated(Box::new(
        PolicyValidationReport {
            valid: true,
            scope: PolicyScope::Repo,
            path: PathBuf::from(".broomie-policy.toml"),
            errors: vec![],
            warnings: vec![],
            effective: None,
        },
    )));
    base.apply_event(CoreEvent::PolicyCodeDiffed(Box::new(PolicyDiffReport {
        path: PathBuf::from(".broomie-policy.toml"),
        scope: PolicyScope::Repo,
        has_changes: true,
        changes: vec![PolicyDiffEntry {
            field: "idle_days".into(),
            current_value: "14".into(),
            proposed_value: "7".into(),
        }],
        validation: PolicyValidationReport {
            valid: true,
            scope: PolicyScope::Repo,
            path: PathBuf::from(".broomie-policy.toml"),
            errors: vec![],
            warnings: vec![],
            effective: None,
        },
    })));
    base.apply_event(CoreEvent::FleetTargetsImported(Box::new(
        FleetImportReport {
            inventory_path: PathBuf::from("/tmp/fleet.toml"),
            imported_count: 3,
            total_hosts: 5,
            hosts: vec![],
        },
    )));
    base.apply_event(CoreEvent::CommunityRulePackSynced(Box::new(
        CommunityRulePackSyncReport {
            manifest: broomie_core::cleaners::CommunityRulePackManifest {
                id: "community.dev".into(),
                name: "Dev Pack".into(),
                version: "1.2.0".into(),
                author: "community".into(),
                license: "GPL-3.0-only".into(),
                rules_count: 12,
                sha256: "abc".into(),
            },
            installed_path: Some(PathBuf::from("/tmp/dev.toml")),
            rules_installed: 12,
            warnings: vec![],
            dry_run: true,
        },
    )));
    base.disk_forecast = Some(Box::new(DiskForecastReport {
        generated_at: chrono::Utc::now(),
        volumes: vec![VolumeForecast {
            mount_point: "/".into(),
            total_bytes: 500_000_000_000,
            used_bytes: 400_000_000_000,
            free_bytes: 100_000_000_000,
            daily_growth_bytes: 5_000_000_000.0,
            theil_sen_daily_bytes: 5_000_000_000.0,
            ewma_daily_bytes: 5_000_000_000.0,
            days_remaining: Some(20.0),
            confidence: ForecastConfidence::High,
            sample_count: 10,
            span_days: 14.0,
            top_culprits: vec![DirGrowthCulprit {
                dir_path: "/var/lib/docker/overlay2".into(),
                category: "dev.docker".into(),
                current_bytes: 25_000_000_000,
                delta_bytes: 4_000_000_000,
                daily_growth_bytes: 2_000_000_000.0,
                share_of_growth_percent: Some(40.0),
            }],
            buy_days_reclaim_estimate: None,
        }],
        soonest_exhaustion_mount: Some("/".into()),
        min_days_remaining: Some(20.0),
    }));
    base.junk_report = Some(JunkReport {
        generated_at: chrono::Utc::now(),
        since: chrono::Utc::now() - chrono::Duration::hours(1),
        top_writers: vec![],
        dir_growth: vec![DirGrowthRecord {
            dir_path: "/home/dev/project/target".into(),
            category: "dev.rust".into(),
            baseline_bytes: 1_000_000_000,
            current_bytes: 4_500_000_000,
            delta_bytes: 3_500_000_000,
            baseline_at: chrono::Utc::now() - chrono::Duration::hours(1),
            current_at: chrono::Utc::now(),
        }],
        total_growth_bytes: 3_500_000_000,
    });
    base.fleet_status = Some(Box::new(FleetStatusReport {
        generated_at: chrono::Utc::now(),
        total_hosts: 1,
        reachable_hosts: 1,
        unreachable_hosts: 0,
        structured_json_hosts: 1,
        agentless_fallback_hosts: 0,
        nodes: vec![],
        proposals: vec![],
    }));
    base.predictive_smart_reports = vec![SmartPredictiveReport {
        device_id: "/dev/nvme0n1".into(),
        model: "NVMe Pro".into(),
        protocol: SmartProtocol::Nvme,
        grade: SmartHealthGrade::Warning,
        recommend_image_first: true,
        reasons: vec!["Media errors rising".into()],
        wear_percent: Some(82),
        data_units_written_tb: Some(120.0),
        reallocated_sectors: Some(2),
        reported_uncorrect: Some(0),
        command_timeouts: Some(0),
        pending_sectors: Some(1),
        uncorrectable_sectors: Some(0),
        nvme_critical_warning: Some(1),
        nvme_media_errors: Some(4),
        nvme_available_spare: Some(25),
        temperature_c: Some(54),
        power_on_hours: Some(12000),
    }];

    for lang in [Language::En, Language::Vi] {
        let mut dash = base.clone();
        dash.section = GuiSection::Dashboard;
        dash.ui_mode = GuiUiMode::Standard;
        assert_115_narrow_clean(&format!("m2-dashboard-recipes-{lang:?}"), dash, lang);

        let mut fleet = base.clone();
        fleet.section = GuiSection::Monitor;
        fleet.monitor_subview = MonitorSubView::Automation;
        fleet.automation_subtab = AutomationSubTab::FleetRemote;
        assert_115_narrow_clean(&format!("m2-monitor-fleet-{lang:?}"), fleet, lang);

        let mut smart = base.clone();
        smart.section = GuiSection::Monitor;
        smart.monitor_subview = MonitorSubView::Hardware;
        smart.hardware_subtab = HardwareSubTab::StorageSmart;
        assert_115_narrow_clean(&format!("m2-monitor-smart-{lang:?}"), smart, lang);

        let mut policy = base.clone();
        policy.section = GuiSection::Settings;
        policy.settings_tab = SettingsTab::SmartCareRules;
        assert_115_narrow_clean(&format!("m2-settings-policy-{lang:?}"), policy, lang);

        let mut opt_rules = base.clone();
        opt_rules.section = GuiSection::Optimize;
        opt_rules.optimize_subview = OptimizeSubView::Rules;
        assert_115_narrow_clean(&format!("m2-optimize-rules-{lang:?}"), opt_rules, lang);

        let mut opt_util = base.clone();
        opt_util.section = GuiSection::Optimize;
        opt_util.optimize_subview = OptimizeSubView::Utilities;
        assert_115_narrow_clean(&format!("m2-optimize-util-{lang:?}"), opt_util, lang);

        let mut onboard = base.clone();
        onboard.section = GuiSection::Dashboard;
        onboard.onboarding_open = true;
        onboard.onboarding_step = 0;
        assert_115_narrow_clean(&format!("m2-onboarding-persona-{lang:?}"), onboard, lang);

        let mut radar = base.clone();
        radar.section = GuiSection::JunkRadar;
        radar.radar_subview = RadarSubView::WritersGrowth;
        radar.ui_mode = GuiUiMode::Standard;
        assert_115_narrow_clean(&format!("m2-radar-deeplinks-{lang:?}"), radar, lang);

        let mut net_std = base.clone();
        net_std.section = GuiSection::Monitor;
        net_std.monitor_subview = MonitorSubView::Network;
        net_std.network_subtab = NetworkSubTab::LiveTrafficPorts;
        net_std.ui_mode = GuiUiMode::Standard;
        assert_115_narrow_clean(&format!("m2-monitor-net-std-{lang:?}"), net_std, lang);

        let mut cleaner_priv = base.clone();
        cleaner_priv.section = GuiSection::Cleaner;
        cleaner_priv.cleaner_subview = CleanerSubView::PrivacyHygiene;
        assert_115_narrow_clean(&format!("m2-cleaner-priv-{lang:?}"), cleaner_priv, lang);
    }
}

#[test]
fn m2_ux_ia_keys_resolve_cleanly_in_all_7_languages() {
    let keys = [
        "ui_mode.show_power_tools_chip",
        "monitor.auto_tab.fleet_remote",
        "gui.deeplink.open_space_lens",
        "gui.deeplink.filter_in_cleaner",
        "gui.deeplink.open_in_agents",
        "gui.jump.privacy_hint",
        "gui.jump.probalance_hint",
        "gui.jump.audit_chain_hint",
        "gui.jump.smart_hint",
        "gui.jump.fleet_hint",
        "gui.recipe.section_title",
        "gui.recipe.reclaim_dev_title",
        "gui.recipe.harden_mcp_title",
        "gui.recipe.diagnose_growth_title",
        "gui.recipe.evacuate_drive_title",
        "gui.recipe.audit_fleet_title",
        "gui.onboarding.persona_heading",
        "gui.onboarding.persona_dev_title",
        "gui.onboarding.persona_ai_title",
        "gui.onboarding.persona_homelab_title",
        "gui.onboarding.persona_full_title",
        "gui_m.fleet.import_ssh_btn",
        "gui_m.fleet.import_tailscale_btn",
        "gui_m.policy_code.title",
        "gui_m.envelope.sign_title",
        "gui_m.rules_pack.title",
    ];
    for lang in Language::ALL {
        for key in keys {
            let val = tr(lang, key);
            assert!(
                !val.trim().is_empty(),
                "empty translation for {key} in {lang:?}"
            );
            assert_ne!(val, key, "unregistered key {key} in {lang:?}");
        }
    }
}
