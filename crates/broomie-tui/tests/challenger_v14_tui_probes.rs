#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{
    EmergencyEvacuationItem, EmergencyEvacuationPlan, EmergencyEvacuationPriority,
};
use broomie_core::{CoreBackend, CoreEvent, Language, MockCoreBackend};
use broomie_tui::{Action, AppState, ConfirmAction, MonitorSubView, TabId, render_app};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

#[test]
fn challenger_v14_tui_smart_transition_alert_and_confirm_gates() {
    let mock = MockCoreBackend::new();
    let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);

    state.apply_event(CoreEvent::SmartFailureTransitionAlert {
        device_id: "/dev/nvme1n1".to_string(),
        previous_grade: SmartHealthGrade::Healthy,
        new_grade: SmartHealthGrade::Failing,
        reasons: vec!["Media errors rising".to_string()],
    });
    assert_eq!(state.smart_transition_alerts.len(), 1);
    assert!(
        state
            .status_banner
            .as_ref()
            .is_some_and(|b| b.message.contains("/dev/nvme1n1"))
    );

    state.language = Language::En;
    state.apply_action(Action::SelectTab(TabId::Monitor));
    state.monitor_subview = MonitorSubView::Overview;
    let backend = TestBackend::new(140, 40);
    let mut term = Terminal::new(backend).expect("term");
    let frame = term.draw(|f| render_app(f, &mut state)).expect("draw");
    let mut txt = String::new();
    for y in 0..frame.buffer.area.height {
        for x in 0..frame.buffer.area.width {
            txt.push_str(frame.buffer[(x, y)].symbol());
        }
    }
    assert!(txt.contains("/dev/nvme1n1"));

    // ConfirmModal gating on Evacuation and SnapperRollback
    state.apply_event(CoreEvent::EmergencyEvacuationPlanReady(Box::new(
        EmergencyEvacuationPlan {
            device_id: "/dev/nvme1n1".to_string(),
            source_mount: PathBuf::from("/mnt/fail"),
            dest_dir: Some(PathBuf::from("/mnt/backup")),
            destination_check: None,
            items: vec![EmergencyEvacuationItem {
                priority: EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
                source_path: PathBuf::from("/mnt/fail/.ssh/id_ed25519"),
                rel_dest_path: PathBuf::from(".ssh/id_ed25519"),
                size_bytes: 512,
                reason: "SSH".to_string(),
                selected: true,
            }],
            total_bytes: 512,
            critical_count: 1,
            documents_count: 0,
            warnings: Vec::new(),
        },
    )));
    assert!(
        state
            .apply_action(Action::RecoveryExecuteEvacuation)
            .is_empty()
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ExecuteEmergencyEvacuation { .. })
    ));
    assert!(state.apply_action(Action::Cancel).is_empty());

    assert!(
        state
            .apply_action(Action::RecoveryRollbackSnapper)
            .is_empty()
    );
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::RollbackSnapperSnapshot { .. })
    ));
}
