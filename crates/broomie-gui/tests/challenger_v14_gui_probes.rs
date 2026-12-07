#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::{
    DestinationCheck, EmergencyEvacuationItem, EmergencyEvacuationPlan, EmergencyEvacuationPriority,
};
use broomie_core::{CoreBackend, CoreEvent, Language, MockCoreBackend};
use broomie_gui::GuiConfirmAction;
use broomie_gui::state::{
    GuiSection, GuiState, GuiToastLevel, RecoverySubTab, SettingsTab,
    build_ddrescue_fill_mode_confirm_modal, build_emergency_evacuation_confirm_modal,
    build_snapper_rollback_confirm_modal,
};

#[test]
fn challenger_v14_gui_section_tab_counts_confirm_modals_and_smart_alert_auto_surface() {
    assert_eq!(GuiSection::ALL.len(), 12);
    assert_eq!(RecoverySubTab::ALL.len(), 6);
    assert_eq!(SettingsTab::ALL.len(), 8);

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    // ConfirmModal gating on FillMode, Evacuation, and SnapperRollback
    let fill_modal = build_ddrescue_fill_mode_confirm_modal(
        Language::En,
        PathBuf::from("/tmp/out.img"),
        PathBuf::from("/tmp/out.mapfile"),
        "BAD!".to_string(),
        false,
    );
    assert!(fill_modal.is_danger);
    assert!(fill_modal.requires_checkbox);
    assert!(!fill_modal.danger_acknowledged);
    assert!(matches!(
        fill_modal.action,
        GuiConfirmAction::ApplyDdrescueFillMode { dry_run: false, .. }
    ));

    let plan = EmergencyEvacuationPlan {
        device_id: "/dev/nvme0n1".to_string(),
        source_mount: PathBuf::from("/mnt/fail"),
        dest_dir: Some(PathBuf::from("/mnt/backup")),
        destination_check: Some(DestinationCheck::Separate),
        items: vec![EmergencyEvacuationItem {
            priority: EmergencyEvacuationPriority::CriticalKeysAndDirtyGit,
            source_path: PathBuf::from("/mnt/fail/.ssh/id_ed25519"),
            rel_dest_path: PathBuf::from(".ssh/id_ed25519"),
            size_bytes: 512,
            reason: "SSH key".to_string(),
            selected: true,
        }],
        total_bytes: 512,
        critical_count: 1,
        documents_count: 0,
        warnings: Vec::new(),
    };
    let evac_modal = build_emergency_evacuation_confirm_modal(
        Language::En,
        plan,
        PathBuf::from("/mnt/backup"),
        false,
        false,
        false,
    );
    assert!(evac_modal.is_danger);
    assert!(evac_modal.requires_checkbox);
    assert!(matches!(
        evac_modal.action,
        GuiConfirmAction::ExecuteEmergencyEvacuation { dry_run: false, .. }
    ));

    let snapper_modal =
        build_snapper_rollback_confirm_modal(Language::En, "root".to_string(), 77, false);
    assert!(snapper_modal.is_danger);
    assert!(snapper_modal.requires_checkbox);
    assert!(matches!(
        snapper_modal.action,
        GuiConfirmAction::RollbackSnapperSnapshot {
            snapshot_id: 77,
            dry_run: false,
            ..
        }
    ));

    // SmartFailureTransitionAlert auto-surfaces evacuation wizard & error toast
    assert!(!state.recovery.evacuation_wizard_open);
    state.apply_event(CoreEvent::SmartFailureTransitionAlert {
        device_id: "/dev/sdb".to_string(),
        previous_grade: SmartHealthGrade::Healthy,
        new_grade: SmartHealthGrade::Failing,
        reasons: vec!["Uncorrectable sectors".to_string()],
    });
    assert!(state.recovery.evacuation_wizard_open);
    assert!(state.recovery.smart_transition_alert.is_some());
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Error && t.message.contains("/dev/sdb"))
    );
}
