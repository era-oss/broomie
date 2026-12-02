use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use broomie_core::analyzer::{DiskTreeNode, DuplicateReport, HygieneScanReport};
use broomie_core::monitor::{ReapAction, TimerStatus};
use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    MockCoreBackend, ScanProfile,
};
use broomie_gui::{GuiAdapter, GuiError, GuiSection, GuiState};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn adapter_refreshes_all_gui_sections_with_mock_backend() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Dashboard)
        .await
        .expect("refresh dashboard");
    assert_eq!(state.section, GuiSection::Dashboard);
    assert!(!state.busy);
    assert!(state.scan_summary.is_some());
    assert!(state.resources.is_some());
    assert!(state.agents.is_some());

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");
    assert_eq!(state.section, GuiSection::Cleaner);
    assert!(!state.cleaner_items().is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::DevCaches)
        .await
        .expect("refresh dev caches");
    assert_eq!(state.section, GuiSection::DevCaches);
    assert!(!state.dev_cache_items().is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::Monitor)
        .await
        .expect("refresh monitor");
    assert_eq!(state.section, GuiSection::Monitor);
    let resources = state.resources.as_ref().expect("resources snapshot");
    assert!(resources.cpu_total_percent > 0.0);
    assert!(!resources.disks.is_empty());
    assert!(!resources.top_processes.is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::Agents)
        .await
        .expect("refresh agents");
    assert_eq!(state.section, GuiSection::Agents);
    let agents = state.agents.as_ref().expect("agents snapshot");
    assert_eq!(agents.total_agents, 4);
    assert_eq!(state.flattened_agents().len(), 4);

    adapter
        .refresh_section(&mut state, GuiSection::JunkRadar)
        .await
        .expect("refresh junk radar");
    assert_eq!(state.section, GuiSection::JunkRadar);
    let junk = state.junk_report.as_ref().expect("junk report");
    assert!(!junk.top_writers.is_empty());
    assert!(!junk.dir_growth.is_empty());
}

#[tokio::test]
async fn adapter_dispatches_explicit_core_commands() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .dispatch_command(&mut state, CoreCommand::DetectPlatform)
        .await
        .expect("detect platform");
    assert_eq!(state.profile.hostname, "broomie-mock");

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ScanCleaners {
                profile: ScanProfile::Deep,
                filter: None,
                idle_days_override: None,
                include_recent_projects: true,
            },
        )
        .await
        .expect("scan cleaners");
    let items = state
        .scan_summary
        .as_ref()
        .expect("scan summary")
        .items
        .clone();
    assert!(!items.is_empty());

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::CleanItems {
                items: items.into_iter().take(2).collect(),
                mode: DeletionMode::DryRun,
                allow_active: false,
            },
        )
        .await
        .expect("clean items dry run");
    let clean = state.clean_summary.as_ref().expect("clean summary");
    assert_eq!(clean.mode, DeletionMode::DryRun);

    adapter
        .dispatch_command(&mut state, CoreCommand::SampleResources)
        .await
        .expect("sample resources");
    assert!(state.resources.is_some());

    adapter
        .dispatch_command(&mut state, CoreCommand::ScanAgents)
        .await
        .expect("scan agents");
    assert!(state.agents.is_some());

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ReapAgents {
                action: ReapAction::ReapAllOrphans { force: false },
                dry_run: true,
            },
        )
        .await
        .expect("reap agents dry run");
    assert!(state.last_reap.as_ref().is_some_and(|r| r.dry_run));

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::GenerateJunkReport { since_hours: 24 },
        )
        .await
        .expect("generate junk report");
    assert!(state.junk_report.is_some());

    let updated_cfg = BroomieConfig {
        idle_days: 21,
        ..state.config.clone()
    };
    adapter
        .dispatch_command(&mut state, CoreCommand::SaveConfig(updated_cfg))
        .await
        .expect("save config");
    assert_eq!(state.config.idle_days, 21);

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let res = adapter
        .dispatch_command_cancellable(&mut state, CoreCommand::SampleResources, cancelled)
        .await;
    assert!(matches!(res, Err(GuiError::Cancelled)));
    assert!(!state.busy);

    let cancelled_section = CancellationToken::new();
    cancelled_section.cancel();
    let sec_res = adapter
        .refresh_section_cancellable(&mut state, GuiSection::Dashboard, cancelled_section)
        .await;
    assert!(matches!(sec_res, Err(GuiError::Cancelled)));
}

#[tokio::test]
async fn switching_between_cleaner_and_dev_caches_preserves_other_section_items() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");
    let cleaner_count = state.cleaner_items().len();
    assert!(cleaner_count > 0);

    adapter
        .refresh_section(&mut state, GuiSection::DevCaches)
        .await
        .expect("refresh dev caches");
    let dev_count = state.dev_cache_items().len();
    assert!(dev_count > 0);
    assert_eq!(
        state.cleaner_items().len(),
        cleaner_count,
        "DevCaches scan must not wipe Cleaner items"
    );

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner again");
    assert_eq!(
        state.dev_cache_items().len(),
        dev_count,
        "Cleaner scan must not wipe DevCaches items"
    );
}

struct FailingScanBackend {
    inner: MockCoreBackend,
}

impl CoreBackend for FailingScanBackend {
    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            if matches!(cmd, CoreCommand::ScanCleaners { .. }) {
                return Err(BroomieError::Other("synthetic scan failure".to_string()));
            }
            self.inner.execute(cmd, events, cancel).await
        })
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }
}

#[tokio::test]
async fn dashboard_refresh_runs_remaining_commands_even_if_scan_fails() {
    let backend: Arc<dyn CoreBackend> = Arc::new(FailingScanBackend {
        inner: MockCoreBackend::new(),
    });
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    let res = adapter
        .refresh_section(&mut state, GuiSection::Dashboard)
        .await;
    assert!(res.is_err());
    assert!(
        state.resources.is_some(),
        "SampleResources should still run on Dashboard when ScanCleaners fails"
    );
    assert!(
        state.agents.is_some(),
        "ScanAgents should still run on Dashboard when ScanCleaners fails"
    );
}

#[test]
fn state_apply_event_handles_auxiliary_events() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);

    state.apply_event(CoreEvent::ScanProgress {
        module_id: "dev.project".to_string(),
        scanned_files: 42,
        found_bytes: 2048,
    });
    assert!(state.status_message.contains("dev.project"));

    state.apply_event(CoreEvent::CleanProgress {
        completed: 1,
        total: 3,
        freed_bytes: 1024 * 1024,
    });
    assert!(state.status_message.contains("1/3"));

    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: PathBuf::from("/home/mock-user"),
        size_bytes: 4096,
        apparent_bytes: 4096,
        file_count: 10,
        dir_count: 2,
        is_dir: true,
        modified_at: None,
        children: Vec::new(),
    }));
    assert!(state.status_message.contains("home"));

    state.apply_event(CoreEvent::DuplicatesReady {
        duplicates: DuplicateReport::default(),
        hygiene: HygieneScanReport::default(),
    });
    assert!(state.status_message.contains("Duplicates"));

    state.apply_event(CoreEvent::RadarTimerUpdated(TimerStatus {
        installed: true,
        backend: "systemd-user".to_string(),
        unit_path: None,
        interval_minutes: Some(60),
        detail: "active".to_string(),
    }));
    assert!(state.status_message.contains("systemd-user"));

    state.apply_event(CoreEvent::Error("synthetic failure".to_string()));
    assert_eq!(state.status_message, "Error: synthetic failure");
    assert!(!state.busy);
}

#[cfg(feature = "rune-ui")]
mod rune_headless_tests {
    use super::*;
    use broomie_gui::new_headless_runtime;

    fn collect_a11y_labels(rt: &rune::Runtime<GuiState>) -> Vec<String> {
        let tree = rt.accessibility_tree();
        tree.nodes
            .iter()
            .filter_map(|(_, node)| node.label().map(str::to_owned))
            .collect()
    }

    async fn build_populated_state() -> Result<GuiState, GuiError> {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        adapter
            .dispatch_command(
                &mut state,
                CoreCommand::ScanCleaners {
                    profile: ScanProfile::Deep,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: true,
                },
            )
            .await?;
        adapter
            .dispatch_command(&mut state, CoreCommand::SampleResources)
            .await?;
        adapter
            .dispatch_command(&mut state, CoreCommand::ScanAgents)
            .await?;
        adapter
            .dispatch_command(
                &mut state,
                CoreCommand::GenerateJunkReport { since_hours: 24 },
            )
            .await?;
        Ok(state)
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_all_sections_and_metrics() {
        let state = build_populated_state()
            .await
            .expect("build populated state");
        let mut rt = new_headless_runtime(state, (1280.0, 800.0));
        rt.frame(0.0);

        // Verify sidebar navigation elements and dashboard metrics exist in layout tree.
        for section in GuiSection::ALL {
            assert!(
                rt.find(section.nav_key()).is_some(),
                "missing nav element {}",
                section.nav_key()
            );
        }
        assert!(rt.find("section-title").is_some());
        assert!(rt.find("action-refresh").is_some());
        assert!(rt.find("dashboard-metrics").is_some());
        assert!(rt.find("metric-reclaimable").is_some());
        assert!(rt.find("metric-cpu-ram").is_some());
        assert!(rt.find("metric-agents").is_some());
        assert!(rt.find("metric-junk-growth").is_some());

        let dashboard_labels = collect_a11y_labels(&rt);
        assert!(
            dashboard_labels.iter().any(|l| l.contains("CPU 23.5%")),
            "expected CPU metric in dashboard labels: {dashboard_labels:?}"
        );
        assert!(
            dashboard_labels.iter().any(|l| l.contains("4 agents")),
            "expected agent count in dashboard labels: {dashboard_labels:?}"
        );

        // Navigate through each section by clicking its Rune sidebar button.
        let (x, y) = rt.find(GuiSection::Cleaner.nav_key()).expect("nav-cleaner");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Cleaner);
        assert!(rt.find("cleaner-summary").is_some());
        assert!(rt.find("cleaner-item-0").is_some());
        let cleaner_labels = collect_a11y_labels(&rt);
        assert!(
            cleaner_labels.iter().any(|l| l.contains("Thumbnail Cache")),
            "expected Thumbnail Cache in cleaner labels"
        );

        let (x, y) = rt
            .find(GuiSection::DevCaches.nav_key())
            .expect("nav-dev-caches");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::DevCaches);
        assert!(rt.find("dev-caches-summary").is_some());
        assert!(rt.find("dev-item-0").is_some());
        let dev_labels = collect_a11y_labels(&rt);
        assert!(
            dev_labels
                .iter()
                .any(|l| l.contains("Cargo Registry Cache")),
            "expected Cargo Registry Cache in dev cache labels"
        );

        let (x, y) = rt.find(GuiSection::Monitor.nav_key()).expect("nav-monitor");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Monitor);
        assert!(rt.find("monitor-cpu").is_some());
        assert!(rt.find("monitor-ram").is_some());
        assert!(rt.find("disk-0").is_some());
        assert!(rt.find("proc-0").is_some());
        let monitor_labels = collect_a11y_labels(&rt);
        assert!(
            monitor_labels.iter().any(|l| l.contains("rust-analyzer")),
            "expected rust-analyzer in monitor labels"
        );

        let (x, y) = rt.find(GuiSection::Agents.nav_key()).expect("nav-agents");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Agents);
        assert!(rt.find("agents-summary").is_some());
        assert!(rt.find("agents-table").is_some());
        assert!(rt.find("agent-row-3110").is_some());
        assert!(rt.find("agent-row-5402").is_some());
        assert!(rt.find("agent-row-6011").is_some());
        let agent_labels = collect_a11y_labels(&rt);
        assert!(
            agent_labels.iter().any(|l| l.contains("OrphanedHelper")),
            "expected OrphanedHelper in agent labels"
        );
        assert!(
            agent_labels.iter().any(|l| l.contains("Runaway")),
            "expected Runaway in agent labels"
        );

        let (x, y) = rt
            .find(GuiSection::JunkRadar.nav_key())
            .expect("nav-junk-radar");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::JunkRadar);
        assert!(rt.find("junk-summary").is_some());
        assert!(rt.find("writer-0").is_some());
        assert!(rt.find("growth-dir-0").is_some());
        let junk_labels = collect_a11y_labels(&rt);
        assert!(
            junk_labels.iter().any(|l| l.contains("cargo")),
            "expected cargo writer in junk radar labels"
        );
    }
}
