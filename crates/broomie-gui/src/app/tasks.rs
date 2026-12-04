use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use broomie_core::analyzer::LargeOldFilter;
use broomie_core::recovery::RecoveryCandidate;
use broomie_core::{
    BroomieError, CoreBackend, CoreCommand, CoreEvent, DEFAULT_UPDATE_REPO, DiagnosticEntry,
    ScanProfile, UpdatePackage, global_diagnostics,
};
use rune::{AppHandle, Tx};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::tray_poll::{RuneAppState, is_daemon_ipc_disconnect_error, schedule_toast_prune};
use crate::state::{GuiSection, GuiState, GuiToastLevel};

const PROGRESS_BATCH_INTERVAL: Duration = Duration::from_millis(60);

/// Independent concurrent execution slots managed by [`GuiTaskManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskSlot {
    DashboardInit,
    MonitorInit,
    MonitorTick,
    CleanerScan,
    DevScan,
    DevAiModels,
    DevAgentStorage,
    DevGitHygiene,
    DevInfra,
    DiskTree,
    LargeFiles,
    Dupes,
    MediaDupes,
    BrokenFiles,
    ExternalScan,
    RecoveryMeta,
    RecoveryScan,
    RecoveryImage,
    RecoveryPreview,
    RecoveryExport,
    Agents,
    Radar,
    Apps,
    Startup,
    Persistence,
    VirusTotal,
    Optimize,
    Hygiene,
    Privacy,
    Plan,
    Update,
    DaemonJobs,
    Mutation,
}

#[derive(Debug)]
pub(super) struct ActiveSlot {
    pub(super) gen_id: u64,
    pub(super) cancel: CancellationToken,
}

/// Multi-slot concurrent task coordinator replacing sequential worker queues and `shadow_state`.
///
/// Each [`TaskSlot`] maintains its own monotonic generation ID and [`CancellationToken`],
/// streaming [`CoreEvent`]s directly into live UI state via [`AppHandle::update`] with 60ms
/// batching for high-frequency progress updates.
pub struct GuiTaskManager {
    rt: tokio::runtime::Handle,
    pub(super) backend: Arc<dyn CoreBackend>,
    handle: AppHandle<RuneAppState>,
    pub(super) slots: HashMap<TaskSlot, ActiveSlot>,
    next_gen: u64,
    last_diag_id: Arc<AtomicU64>,
}

impl GuiTaskManager {
    pub(super) fn new(
        rt: tokio::runtime::Handle,
        backend: Arc<dyn CoreBackend>,
        handle: AppHandle<RuneAppState>,
        last_diag_id: Arc<AtomicU64>,
    ) -> Self {
        Self {
            rt,
            backend,
            handle,
            slots: HashMap::new(),
            next_gen: 1,
            last_diag_id,
        }
    }

    pub(super) fn active_count(&self) -> usize {
        self.slots.len()
    }

    pub(super) fn cancel_slot(&mut self, slot: TaskSlot) -> bool {
        if let Some(prev) = self.slots.remove(&slot) {
            prev.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub(super) fn cancel_all(&mut self) -> Vec<TaskSlot> {
        let mut cancelled = Vec::with_capacity(self.slots.len());
        for (slot, active) in self.slots.drain() {
            active.cancel.cancel();
            cancelled.push(slot);
        }
        cancelled
    }

    pub(super) fn spawn_command(&mut self, slot: TaskSlot, cmd: CoreCommand) {
        self.spawn_commands(slot, vec![cmd]);
    }

    pub(super) fn spawn_commands(&mut self, slot: TaskSlot, cmds: Vec<CoreCommand>) {
        self.cancel_slot(slot);
        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1);
        let cancel = CancellationToken::new();
        self.slots.insert(
            slot,
            ActiveSlot {
                gen_id,
                cancel: cancel.clone(),
            },
        );

        let backend = Arc::clone(&self.backend);
        let handle = self.handle.clone();
        let last_diag_id = Arc::clone(&self.last_diag_id);

        self.rt.spawn(async move {
            let mut failed_disconnect = false;
            for cmd in cmds {
                if cancel.is_cancelled() {
                    break;
                }
                let (cmd_module, cmd_feature) = cmd.feature_context();
                let (ev_tx, ev_rx) = mpsc::channel::<CoreEvent>(128);
                let backend_exec = Arc::clone(&backend);
                let cancel_exec = cancel.clone();
                let exec_fut = tokio::spawn(async move {
                    backend_exec.execute(cmd, ev_tx, cancel_exec).await
                });

                let handle_ref = handle.clone();
                drain_batched_events(ev_rx, move |prog, candidates, ev| {
                    let has_ev = ev.is_some();
                    handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                        if s.tasks.is_current(slot, gen_id) {
                            if let Some(p) = prog {
                                s.gui.apply_event(p);
                            }
                            if !candidates.is_empty() {
                                s.gui.apply_recovery_candidate_batch(candidates);
                            }
                            if let Some(ev) = ev {
                                s.gui.apply_event(reconcile_live_update_event(
                                    ev,
                                    env!("CARGO_PKG_VERSION"),
                                ));
                            }
                            if has_ev {
                                schedule_toast_prune(&s.gui, tx);
                            }
                        }
                    });
                })
                .await;

                match exec_fut.await {
                    Ok(Ok(())) => {}
                    Ok(Err(BroomieError::Cancelled)) => {
                        let handle_ref = handle.clone();
                        handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                            if s.tasks.is_same_or_unreplaced(slot, gen_id) {
                                on_slot_cancelled(&mut s.gui, slot);
                                schedule_toast_prune(&s.gui, tx);
                            }
                        });
                        break;
                    }
                    Ok(Err(BroomieError::ElevationAuthFailed(msg))) => {
                        let handle_ref = handle.clone();
                        handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                            if s.tasks.is_current(slot, gen_id) {
                                s.gui.apply_event(CoreEvent::ElevationAuthFailed(msg));
                                schedule_toast_prune(&s.gui, tx);
                            }
                        });
                        break;
                    }
                    Ok(Err(err)) => {
                        let is_disconnect =
                            backend.daemon_control().is_some() && is_daemon_ipc_disconnect_error(&err);
                        let msg = err.to_string();
                        if is_disconnect {
                            failed_disconnect = true;
                        }
                        let handle_ref = handle.clone();
                        handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                            if s.tasks.is_same_or_unreplaced(slot, gen_id) {
                                on_slot_cancelled(&mut s.gui, slot);
                            }
                            if is_disconnect {
                                s.fallback_to_standalone(
                                    Some(format!(
                                        "Disconnected from daemon ({msg}); switched to standalone mode."
                                    )),
                                    GuiToastLevel::Warn,
                                    tx,
                                );
                            } else if s.tasks.is_current(slot, gen_id) {
                                s.gui
                                    .record_command_error(cmd_module, cmd_feature, slot, msg);
                                schedule_toast_prune(&s.gui, tx);
                            }
                        });
                        break;
                    }
                    Err(join_err) => {
                        let msg = format!("Background task join error: {join_err}");
                        let handle_ref = handle.clone();
                        handle_ref.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                            if s.tasks.is_current(slot, gen_id) {
                                on_slot_cancelled(&mut s.gui, slot);
                                s.gui
                                    .record_command_error(cmd_module, cmd_feature, slot, msg);
                                schedule_toast_prune(&s.gui, tx);
                            }
                        });
                        break;
                    }
                }
            }

            let diags = drain_live_diagnostics(&last_diag_id);
            let was_cancelled = cancel.is_cancelled();
            handle.update(move |s: &mut RuneAppState, tx: &mut Tx| {
                s.tasks.finish_slot(slot, gen_id);
                s.gui.active_slot_count = s.tasks.active_count();
                s.gui.busy = s.gui.active_slot_count > 0;
                s.gui.runtime_info = s.tasks.backend.runtime_info();
                for entry in diags {
                    s.gui.push_diagnostic(entry, true);
                }
                if slot == TaskSlot::RecoveryMeta && !was_cancelled && !failed_disconnect {
                    s.maybe_auto_fetch_recovery_details();
                }
                s.sync_tray_menu();
                schedule_toast_prune(&s.gui, tx);
            });
        });
    }

    fn is_current(&self, slot: TaskSlot, gen_id: u64) -> bool {
        self.slots
            .get(&slot)
            .is_some_and(|active| active.gen_id == gen_id && !active.cancel.is_cancelled())
    }

    fn is_same_or_unreplaced(&self, slot: TaskSlot, gen_id: u64) -> bool {
        self.slots
            .get(&slot)
            .is_none_or(|active| active.gen_id == gen_id)
    }

    fn finish_slot(&mut self, slot: TaskSlot, gen_id: u64) {
        if self.slots.get(&slot).is_some_and(|a| a.gen_id == gen_id) {
            self.slots.remove(&slot);
        }
    }
}

pub(super) async fn drain_batched_events<F>(mut ev_rx: mpsc::Receiver<CoreEvent>, mut on_flush: F)
where
    F: FnMut(Option<CoreEvent>, Vec<(String, RecoveryCandidate)>, Option<CoreEvent>),
{
    let mut pending_progress: Option<CoreEvent> = None;
    let mut pending_candidates: Vec<(String, RecoveryCandidate)> = Vec::new();
    let mut flush_tick = tokio::time::interval(PROGRESS_BATCH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            maybe_ev = ev_rx.recv() => {
                match maybe_ev {
                    Some(
                        ev @ (CoreEvent::ScanProgress { .. }
                        | CoreEvent::CleanProgress { .. }
                        | CoreEvent::RecoveryScanProgress { .. }
                        | CoreEvent::DiskImageProgress(_)
                        | CoreEvent::DdrescueProgress(_)),
                    ) => {
                        pending_progress = Some(ev);
                    }
                    Some(CoreEvent::RecoveryCandidateFound {
                        session_id,
                        candidate,
                    }) => {
                        pending_candidates.push((session_id, *candidate));
                    }
                    Some(ev) => {
                        let prog = pending_progress.take();
                        let candidates = std::mem::take(&mut pending_candidates);
                        on_flush(prog, candidates, Some(ev));
                    }
                    None => {
                        if pending_progress.is_some() || !pending_candidates.is_empty() {
                            let prog = pending_progress.take();
                            let candidates = std::mem::take(&mut pending_candidates);
                            on_flush(prog, candidates, None);
                        }
                        break;
                    }
                }
            }
            _ = flush_tick.tick(), if pending_progress.is_some() || !pending_candidates.is_empty() => {
                let prog = pending_progress.take();
                let candidates = std::mem::take(&mut pending_candidates);
                on_flush(prog, candidates, None);
            }
        }
    }
}

/// Resets slot-owned busy flags in [`GuiState`] when a task slot is cancelled, replaced, or fails.
pub(crate) fn on_slot_cancelled(gui: &mut GuiState, slot: TaskSlot) {
    match slot {
        TaskSlot::Update => {
            gui.update_checking = false;
            gui.update_applying = false;
        }
        TaskSlot::RecoveryScan => {
            gui.recovery.scanning = false;
        }
        TaskSlot::RecoveryImage => {
            gui.recovery.imaging = false;
        }
        TaskSlot::RecoveryExport => {
            gui.recovery.exporting = false;
        }
        TaskSlot::Mutation => {
            if let Some(prompt) = &mut gui.elevation_prompt {
                prompt.submitting = false;
            }
        }
        _ => {}
    }
}

pub(super) fn drain_live_diagnostics(last_diag_id: &AtomicU64) -> Vec<DiagnosticEntry> {
    let since = last_diag_id.load(Ordering::Acquire);
    let entries = global_diagnostics().entries_since(since);
    if let Some(max_id) = entries.iter().map(|e| e.id).max() {
        last_diag_id.store(max_id, Ordering::Release);
    }
    entries
}

pub(super) fn build_section_commands(
    gui: &GuiState,
    home_dir: &Path,
    section: GuiSection,
) -> (TaskSlot, Vec<CoreCommand>) {
    match section {
        GuiSection::Dashboard => (
            TaskSlot::DashboardInit,
            vec![
                CoreCommand::DetectPlatform,
                CoreCommand::ScanCleaners {
                    profile: gui.config.default_profile,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: false,
                    sweep_days: None,
                },
                CoreCommand::SampleResources,
                CoreCommand::SampleHardwareHealth,
                CoreCommand::ScanAgents,
                CoreCommand::GetAutoStartStatus,
                CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                CoreCommand::EvaluateSmartCareContext {
                    policy_override: None,
                },
            ],
        ),
        GuiSection::Cleaner => (
            TaskSlot::CleanerScan,
            vec![
                CoreCommand::ScanCleaners {
                    profile: ScanProfile::Quick,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: false,
                    sweep_days: None,
                },
                CoreCommand::ScanCloudStorage,
                CoreCommand::InspectBrowserDomainStorage,
                CoreCommand::ScanOsTraces,
                CoreCommand::AuditSecretHygiene { max_files: 64 },
                CoreCommand::AuditPrivacyPermissions,
                CoreCommand::ProbeVolumeSanitization {
                    path: home_dir.to_path_buf(),
                },
            ],
        ),
        GuiSection::DevCaches => (
            TaskSlot::DevScan,
            vec![
                CoreCommand::ScanCleaners {
                    profile: ScanProfile::Dev,
                    filter: None,
                    idle_days_override: Some(gui.dev_idle_days),
                    include_recent_projects: gui.dev_include_recent,
                    sweep_days: gui.dev_sweep_days.days(),
                },
                CoreCommand::ScanAiModels,
                CoreCommand::ScanAgentStorage,
                CoreCommand::ScanGitHygiene { roots: Vec::new() },
                CoreCommand::ScanDevInfra,
            ],
        ),
        GuiSection::Disk => {
            let root = if gui.disk_root.as_os_str().is_empty() {
                home_dir.to_path_buf()
            } else {
                gui.disk_root.clone()
            };
            (
                TaskSlot::DiskTree,
                vec![
                    CoreCommand::ScanDisk {
                        root: root.clone(),
                        max_depth: Some(3),
                    },
                    CoreCommand::FindLargeOld {
                        root: root.clone(),
                        filter: LargeOldFilter {
                            min_size_bytes: gui.large_min_size_mb.saturating_mul(1024 * 1024),
                            min_age_days: gui.large_age_filter.min_age_days(),
                            top: 50,
                        },
                    },
                    CoreCommand::ListHiddenSpaceInsights,
                    CoreCommand::InspectVolumeSpaceBreakdown {
                        root: root.clone(),
                        scanned_bytes: 0,
                        cloud_apparent_bytes: 0,
                    },
                    CoreCommand::ScanCloudStorage,
                    CoreCommand::ListDiskSnapshots {
                        root: Some(root.clone()),
                        limit: 30,
                    },
                    CoreCommand::InspectPackageDiskOwnership {
                        root,
                        max_files: 5_000,
                    },
                ],
            )
        }
        GuiSection::Recovery => (
            TaskSlot::RecoveryMeta,
            vec![
                CoreCommand::ScanTrashAndAuditUndo,
                CoreCommand::ListSnapshots,
                CoreCommand::ListRecoveryDrives,
                CoreCommand::ListRecoverySessions { limit: 30 },
                CoreCommand::SamplePredictiveSmart,
                CoreCommand::ListVaultEntries { limit: 100 },
            ],
        ),
        GuiSection::Monitor => (
            TaskSlot::MonitorInit,
            vec![
                CoreCommand::SampleResources,
                CoreCommand::SampleHardwareHealth,
                CoreCommand::SamplePredictiveSmart,
                CoreCommand::SampleProcessNetwork { top: 10 },
                CoreCommand::SampleProcessBandwidth {
                    enable_packet_probe: None,
                },
                CoreCommand::SampleDeepSensors,
                CoreCommand::ProfileBootTime,
            ],
        ),
        GuiSection::Agents => (TaskSlot::Agents, vec![CoreCommand::ScanAgents]),
        GuiSection::JunkRadar => (
            TaskSlot::Radar,
            vec![
                CoreCommand::GenerateJunkReport {
                    since_hours: gui.radar_since_hours,
                },
                CoreCommand::RadarTimerStatus,
                CoreCommand::SentinelStatus,
                CoreCommand::ListSentinelEvents { limit: 50 },
                CoreCommand::ListAuditLogs { limit: 100 },
            ],
        ),
        GuiSection::AppsStartup => (
            TaskSlot::Apps,
            vec![
                CoreCommand::ListInstalledApps,
                CoreCommand::FindAppRemnants { app_filter: None },
                CoreCommand::ScanOrphanedAppData,
                CoreCommand::ScanOutdatedPackages,
                CoreCommand::PlanUniversalUpgrade {
                    policy_override: None,
                },
                CoreCommand::ListStartup,
                CoreCommand::ListBrowserExtensions,
                CoreCommand::AuditPersistence {
                    hide_verified_os: gui.persistence_hide_verified_os,
                },
                CoreCommand::ListInstallTraces { limit: 50 },
            ],
        ),
        GuiSection::Optimize => {
            let mut cmds = vec![
                CoreCommand::ScanOptimizations,
                CoreCommand::GetTouchIdStatus,
                CoreCommand::ScanOsTraces,
                CoreCommand::AuditSecretHygiene { max_files: 64 },
                CoreCommand::AuditPrivacyPermissions,
            ];
            for profile in &gui.config.hygiene_profiles {
                cmds.push(CoreCommand::HygieneTimerStatus {
                    profile_name: profile.name.clone(),
                });
            }
            (TaskSlot::Optimize, cmds)
        }
        GuiSection::Settings => (TaskSlot::Startup, vec![CoreCommand::GetAutoStartStatus]),
        GuiSection::Update => (
            TaskSlot::Update,
            vec![CoreCommand::CheckUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Gui,
                force: false,
                current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }],
        ),
        GuiSection::Logs => (
            TaskSlot::DaemonJobs,
            vec![CoreCommand::ListDiagnosticLogs { limit: 200 }],
        ),
    }
}

/// Reconciles live `UpdateCheckReady` events against this GUI binary's own version so a
/// version-skewed background `broomie-daemon` never masks available GUI updates.
pub(super) fn reconcile_live_update_event(ev: CoreEvent, local_version: &str) -> CoreEvent {
    match ev {
        CoreEvent::UpdateCheckReady(mut res) => {
            let local_norm = local_version.trim().trim_start_matches(['v', 'V']);
            let reported_norm = res.current_version.trim().trim_start_matches(['v', 'V']);
            if !local_norm.is_empty() && reported_norm != local_norm {
                res.current_version = local_norm.to_string();
                res.update_available =
                    broomie_core::is_newer_version(local_norm, &res.latest_version);
            }
            CoreEvent::UpdateCheckReady(res)
        }
        other => other,
    }
}
