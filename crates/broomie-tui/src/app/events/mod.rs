use broomie_core::{CoreEvent, DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin};
use chrono::Utc;

use crate::i18n::tr;

use crate::app::TaskKind;
use crate::app::state::{
    AppState, BusyOp, ConfirmAction, ConfirmModal, RecoverySubView, StatusLevel, TabId, clamp_index,
};

mod clean_disk;
mod m3;
mod monitor_agents_recovery;
mod system_tools;

pub(super) enum EventOutcome {
    Handled,
    HandledSkipUpdateFlush,
    Unhandled(Box<CoreEvent>),
}

impl AppState {
    /// Applies an asynchronous [`CoreEvent`] emitted by [`CoreBackend`].
    pub fn apply_event(&mut self, event: CoreEvent) {
        let event = match self.apply_clean_disk_event(event) {
            EventOutcome::Handled => {
                self.maybe_flush_pending_update_popup();
                return;
            }
            EventOutcome::HandledSkipUpdateFlush => return,
            EventOutcome::Unhandled(ev) => *ev,
        };
        let event = match self.apply_system_tools_event(event) {
            EventOutcome::Handled => {
                self.maybe_flush_pending_update_popup();
                return;
            }
            EventOutcome::HandledSkipUpdateFlush => return,
            EventOutcome::Unhandled(ev) => *ev,
        };
        let event = match self.apply_m3_event(event) {
            EventOutcome::Handled => {
                self.maybe_flush_pending_update_popup();
                return;
            }
            EventOutcome::HandledSkipUpdateFlush => return,
            EventOutcome::Unhandled(ev) => *ev,
        };
        self.apply_monitor_agents_recovery_event(event);
        self.maybe_flush_pending_update_popup();
    }

    pub(in crate::app) fn apply_system_permissions_snapshot(
        &mut self,
        snap: crate::app::permissions::SystemPermissionsSnapshot,
        notify_action_note: bool,
    ) {
        self.passwordless_elevation_active = snap.entries.iter().any(|e| {
            e.id == crate::app::permissions::PermissionId::AdminElevation
                && e.status == crate::app::permissions::PermissionStatus::Granted
        });
        if notify_action_note && let Some(note) = &snap.last_action_note {
            self.set_banner(StatusLevel::Info, note.clone());
        }
        self.system_permissions = snap;
        self.mark_dirty_and_clamp_selections();
    }

    pub(super) fn push_clean_outcome_diagnostic(
        &mut self,
        outcome: &broomie_core::CleanItemOutcome,
    ) {
        if outcome.outcome == "Skipped" {
            let reason = outcome.error.as_deref().unwrap_or("").trim();
            let is_benign = reason.contains("Cloud-only dataless placeholder skipped")
                || reason.contains("Target already removed");
            self.push_diagnostic(
                DiagnosticEntry {
                    id: 0,
                    timestamp: Utc::now(),
                    level: if is_benign {
                        DiagnosticLevel::Info
                    } else {
                        DiagnosticLevel::Warn
                    },
                    source: outcome.item_id.clone(),
                    message: if reason.is_empty() {
                        crate::i18n::tr(self.language, "tui_m.clean_skipped_item").to_string()
                    } else {
                        reason.to_string()
                    },
                    detail: Some(outcome.path.display().to_string()),
                    origin: DiagnosticOrigin::Live,
                    ..DiagnosticEntry::default()
                },
                false,
            );
        } else if outcome.outcome == "Failed" {
            let err_msg = outcome.error.clone().unwrap_or_else(|| {
                crate::i18n::tr(self.language, "tui_m.clean_failed_item").to_string()
            });
            let (category, error_code) = broomie_core::classify_clean_outcome_error(&err_msg);
            self.push_diagnostic(
                DiagnosticEntry {
                    id: 0,
                    timestamp: Utc::now(),
                    level: DiagnosticLevel::Error,
                    source: outcome.item_id.clone(),
                    message: err_msg,
                    detail: Some(outcome.path.display().to_string()),
                    origin: DiagnosticOrigin::Live,
                    category,
                    error_code: Some(error_code.to_string()),
                    ..DiagnosticEntry::default()
                },
                false,
            );
        }
    }

    pub(crate) fn clear_pending_flags_for_task(&mut self, kind: TaskKind) {
        match kind {
            TaskKind::CleanerScan => {
                self.pending_clean_safe_after_scan = false;
            }
            TaskKind::SmartCareScan => {
                self.pending_smart_care_after_scan = false;
            }
            TaskKind::Clean => {
                self.pending_large_files_clean = false;
                self.pending_basket_clean_refresh = false;
            }
            TaskKind::ImportWinapp2Ini => {
                self.pending_winapp2_import_path = None;
            }
            TaskKind::DiskTree => {
                self.disk_drill_scanning_path = None;
            }
            TaskKind::ToolsApps => {
                if let Some(review) = &mut self.uninstall_review {
                    review.scanning = false;
                }
            }
            TaskKind::SentinelStatus | TaskKind::SentinelService => {
                self.sentinel_toggle_pending = false;
            }
            TaskKind::AutoStartStatus | TaskKind::AutoStartSet => {
                self.auto_start_toggle_pending = false;
            }
            TaskKind::RecoveryDestCheck => {
                self.recovery_pending_export = false;
            }
            TaskKind::RecoveryScan | TaskKind::ScanLostPartition => {
                self.recovery_scan_progress = None;
            }
            TaskKind::RecoveryImage => {
                self.recovery_image_progress = None;
            }
            TaskKind::CreateDdrescueImage => {
                self.ddrescue_progress = None;
            }
            TaskKind::RecoveryTrash => {
                self.pending_quick_undo = false;
                self.pending_quick_undo_restore_ids = None;
            }
            TaskKind::VerifyMachineBundle => {
                self.pending_verify_bundle_path = None;
            }
            TaskKind::UpdateCheck => {
                self.update_force_after_check = false;
                self.update_silent_auto_check = false;
            }
            _ => {}
        }
    }

    pub(super) fn clear_unscoped_idle_pending_flags(&mut self) {
        self.clear_pending_passwordless_fallback();
        self.clear_pending_elevation_auth();
        self.pending_clean_safe_after_scan = false;
        self.pending_smart_care_after_scan = false;
        self.pending_large_files_clean = false;
        self.pending_basket_clean_refresh = false;
        self.pending_winapp2_import_path = None;
        self.disk_drill_scanning_path = None;
        if let Some(review) = &mut self.uninstall_review {
            review.scanning = false;
        }
        self.update_force_after_check = false;
        self.sentinel_toggle_pending = false;
        self.auto_start_toggle_pending = false;
        self.recovery_pending_export = false;
        self.pending_quick_undo = false;
        self.pending_quick_undo_restore_ids = None;
        self.pending_verify_bundle_path = None;
        self.recovery_scan_progress = None;
        self.recovery_image_progress = None;
    }

    pub(super) fn maybe_open_smart_failing_drive_gate(&mut self, msg: &str) {
        let is_smart_gate = (msg.contains("allow_failing_drive")
            || msg.contains("FailingDriveBlocked")
            || msg.contains("failing drive"))
            && (msg.contains("S.M.A.R.T.")
                || msg.contains("CreateDiskImage")
                || msg.contains("disk image"));
        if !is_smart_gate {
            return;
        }
        let source_path = self
            .recovery_scan_source_path
            .clone()
            .or_else(|| {
                self.recovery_drives
                    .get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    ))
                    .map(|d| d.device_path.clone())
            })
            .unwrap_or_default();
        self.recovery_blocked_drive_reason = Some((source_path.clone(), msg.to_string()));
        if self.active_tab == TabId::Recovery
            && self.recovery_subview == RecoverySubView::DeepScan
            && !self.recovery_allow_failing_drive
            && !source_path.as_os_str().is_empty()
        {
            self.confirm_modal = Some(ConfirmModal {
                title: tr(self.language, "smart.failing").to_string(),
                message: format!(
                    "{}\n\n{}\n\n{} / {}",
                    tr(self.language, "smart.gate_blocked"),
                    msg,
                    tr(self.language, "smart.image_first_cta"),
                    tr(self.language, "smart.override_failing"),
                ),
                action: ConfirmAction::RecoveryOverrideFailingDrive { source_path },
            });
        }
    }

    /// Applies `CoreEvent::Error` scoped to `(task_kind, finish_op)` when known so failing one
    /// background task never wipes concurrent busy tasks or unrelated pending flags.
    pub(crate) fn apply_scoped_core_error(
        &mut self,
        task_kind: Option<TaskKind>,
        finish_op: Option<BusyOp>,
        context_override: Option<(&'static str, &'static str, &str)>,
        msg: String,
    ) {
        let mut silent_update_err = false;
        if let Some(kind) = task_kind {
            if let Some(op) = finish_op {
                self.finish_busy_with_outcome(op, false, true);
            }
            silent_update_err = kind == TaskKind::UpdateCheck && self.update_silent_auto_check;
            self.clear_pending_flags_for_task(kind);
            if kind == TaskKind::InspectCollectorBasketRisks
                && let Some(review) = &mut self.basket_risk_review
            {
                review.scanning = false;
                review.error = Some(msg.clone());
            }
            if matches!(
                kind,
                TaskKind::Clean
                    | TaskKind::ApplyOptimization
                    | TaskKind::TouchIdSet
                    | TaskKind::UniversalAppsSlim
            ) {
                self.clear_pending_passwordless_fallback();
                self.clear_pending_elevation_auth();
                self.handle_elevation_submit_error(&msg);
            }
        } else {
            if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
                self.clear_busy();
                self.clear_unscoped_idle_pending_flags();
            } else if self.busy_ops.len() == 1
                && self.active_tasks.len() <= 1
                && let Some(&only_op) = self.busy_ops.iter().next()
            {
                self.finish_busy_with_outcome(only_op, false, true);
                self.clear_pending_flags_for_task(only_op.default_task_kind());
                if matches!(
                    only_op,
                    BusyOp::Clean
                        | BusyOp::ApplyOptimization
                        | BusyOp::TouchId
                        | BusyOp::UniversalApps
                ) {
                    self.clear_pending_passwordless_fallback();
                    self.clear_pending_elevation_auth();
                }
            }
            self.handle_elevation_submit_error(&msg);
        }

        if broomie_core::is_daemon_busy_error_message(&msg) {
            tracing::warn!(
                ?task_kind,
                ?finish_op,
                err = %msg,
                "daemon busy error received by TUI"
            );
            self.open_force_update_confirm_from_error(&msg);
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "update.daemon_busy_redirect"),
            );
            return;
        }
        if silent_update_err {
            tracing::debug!(%msg, "silent TUI startup update check failed");
            return;
        }
        self.maybe_open_smart_failing_drive_gate(&msg);
        if let Some((cmd_module, cmd_feature, kind_label)) = context_override {
            tracing::warn!(
                task_kind = ?task_kind,
                finish_op = ?finish_op,
                module = cmd_module,
                feature = cmd_feature,
                task = kind_label,
                err = %msg,
                "TUI core task reported error"
            );
            let prefix = format!("[{cmd_module} / {cmd_feature}]");
            let enriched_msg = if msg.starts_with(&prefix) {
                msg
            } else {
                format!("{prefix} {msg}")
            };
            self.record_structured_core_error(cmd_module, cmd_feature, kind_label, enriched_msg);
        } else {
            tracing::warn!(
                task_kind = ?task_kind,
                finish_op = ?finish_op,
                err = %msg,
                "TUI core error received"
            );
            self.record_core_error(msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use broomie_core::{
        CleanItemOutcome, CleanSummary, CoreBackend, CoreEvent, DeletionMode, DiagnosticLevel,
        MockCoreBackend,
    };

    use super::*;

    #[derive(Clone, Default)]
    struct WarnCaptureSubscriber {
        events: Arc<Mutex<Vec<(tracing::Level, String)>>>,
    }

    struct MsgVisitor(String);

    impl tracing::field::Visit for MsgVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!("{}={value:?} ", field.name()));
        }
    }

    impl tracing::Subscriber for WarnCaptureSubscriber {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            metadata.level() <= &tracing::Level::WARN
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = MsgVisitor(String::new());
            event.record(&mut visitor);
            self.events
                .lock()
                .expect("capture lock")
                .push((*event.metadata().level(), visitor.0));
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[test]
    fn clean_core_error_and_failed_clean_summary_emit_warn_logs_and_surface_ui() {
        let mock = MockCoreBackend::new();
        let mut state = AppState::new(mock.profile(), mock.config(), mock.paths(), None);
        let events = Arc::new(Mutex::new(Vec::new()));
        let subscriber = WarnCaptureSubscriber {
            events: Arc::clone(&events),
        };

        tracing::subscriber::with_default(subscriber, || {
            state.start_busy(BusyOp::Clean, Some("Cleaning".to_string()));
            state.apply_scoped_core_error(
                Some(TaskKind::Clean),
                Some(BusyOp::Clean),
                Some(("cleaner", "clean_items", "Clean")),
                "vault copy failed: disk full".to_string(),
            );

            state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
                session_id: "s-warn".to_string(),
                mode: DeletionMode::Trash,
                freed_bytes: 0,
                succeeded_count: 0,
                failed_count: 1,
                skipped_count: 0,
                outcomes: vec![CleanItemOutcome {
                    item_id: "dev.cargo".to_string(),
                    path: PathBuf::from("/tmp/target"),
                    size_bytes: 512,
                    outcome: "Failed".to_string(),
                    error: Some("permission denied".to_string()),
                }],
            }));
        });

        let captured = events.lock().expect("capture lock");
        assert_eq!(captured.len(), 2, "expected 2 warn events: {captured:?}");
        assert!(captured.iter().all(|(lvl, _)| *lvl == tracing::Level::WARN));
        assert!(captured[0].1.contains("vault copy failed: disk full"));
        assert!(captured[1].1.contains("permission denied"));

        assert!(!state.busy_ops.contains(&BusyOp::Clean));
        assert!(
            state
                .status_banner
                .as_ref()
                .is_some_and(|b| b.level == StatusLevel::Error)
        );
        assert!(
            state
                .diagnostic_logs
                .iter()
                .any(|d| d.level == DiagnosticLevel::Error
                    && d.message.contains("permission denied"))
        );
        assert!(
            state
                .diagnostic_logs
                .iter()
                .any(|d| d.level == DiagnosticLevel::Error
                    && d.message.contains("vault copy failed"))
        );
        assert!(!state.toasts.is_empty());
    }
}
