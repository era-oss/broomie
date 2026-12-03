use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use broomie_monitor::{
    AgentReaper, AgentSignatures, AgentTreeSnapshot, ClassifierThresholds, JunkReport,
    OsTimerCommandRunner, ReapAction, ReapReport, ResourceMonitor, ResourceSnapshot,
    SentinelStatus, SystemHealthScore, TimerStatus, build_junk_report, capture_hot_dir_snapshots,
    compute_health_score_with_hardware, install_radar_timer, install_sentinel_service,
    radar_timer_status, sample_hardware_health, sample_process_network_connections,
    scan_agent_tree, sentinel_service_status, uninstall_radar_timer, uninstall_sentinel_service,
};
use broomie_storage::{AuditRecord, SentinelEventRecord, StorageDb};
use chrono::{Duration as ChronoDuration, Utc};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::diagnostics::{
    DiagnosticEntry, DiagnosticLevel, global_diagnostics, read_recent_log_file,
};
use crate::error::BroomieError;
use crate::events::CoreEvent;

use super::{MonitorReq, RealCoreBackend};

impl RealCoreBackend {
    fn reset_monitor_sender(&self) {
        if let Ok(mut guard) = self.monitor_tx.lock() {
            *guard = None;
        }
    }

    fn ensure_monitor_sender(&self) -> Result<std::sync::mpsc::Sender<MonitorReq>, BroomieError> {
        let mut guard = self
            .monitor_tx
            .lock()
            .map_err(|_| BroomieError::Other("monitor channel mutex poisoned".to_string()))?;
        if let Some(tx) = guard.as_ref() {
            return Ok(tx.clone());
        }

        // `ResourceMonitor` owns `sysinfo::Gpus` (which holds a `!Send` NVML handle on Linux),
        // so it lives exclusively on a dedicated worker thread.
        let (tx, rx) = std::sync::mpsc::channel::<MonitorReq>();
        std::thread::Builder::new()
            .name("broomie-resource-monitor".to_string())
            .spawn(move || {
                let mut monitor: Option<ResourceMonitor> = None;
                while let Ok(reply) = rx.recv() {
                    let res = match monitor.as_mut() {
                        Some(m) => Ok(m.sample()),
                        None => match ResourceMonitor::new() {
                            Ok(mut m) => {
                                let snap = m.sample();
                                monitor = Some(m);
                                Ok(snap)
                            }
                            Err(err) => Err(BroomieError::Monitor(err)),
                        },
                    };
                    if reply.send(res).is_err() {
                        tracing::debug!("resource monitor caller dropped before reply");
                    }
                }
            })?;
        *guard = Some(tx.clone());
        Ok(tx)
    }

    pub(crate) async fn sample_resources_snapshot(&self) -> Result<ResourceSnapshot, BroomieError> {
        let tx = self.ensure_monitor_sender()?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let reply_rx = match tx.send(reply_tx) {
            Ok(()) => reply_rx,
            Err(send_err) => {
                self.reset_monitor_sender();
                let fresh_tx = self.ensure_monitor_sender()?;
                let (retry_tx, retry_rx) = tokio::sync::oneshot::channel();
                drop(send_err);
                fresh_tx.send(retry_tx).map_err(|_| {
                    BroomieError::Other("resource monitor worker thread terminated".to_string())
                })?;
                retry_rx
            }
        };

        let snapshot = reply_rx.await.map_err(|_| {
            BroomieError::Other("resource monitor reply channel closed".to_string())
        })??;

        let tracker_arc = self.io_tracker.clone();
        let inspector = self.inspector.clone();
        let storage = self.storage.clone();
        if !self.read_only
            && let Some(db) = storage
            && let Err(err) = tokio::task::spawn_blocking(move || {
                if let Ok(procs) = inspector.list_processes_light()
                    && let Ok(mut tracker) = tracker_arc.lock()
                {
                    let samples = tracker.tick(&procs);
                    if !samples.is_empty()
                        && let Err(err) = db.record_process_write_samples(&samples)
                    {
                        tracing::debug!(%err, "failed to record process write samples");
                    }
                }
            })
            .await
        {
            tracing::debug!(%err, "io tracker task join error");
        }

        Ok(snapshot)
    }

    async fn count_agent_anomalies(&self) -> usize {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let inspector = self.inspector.clone();
        match tokio::task::spawn_blocking(move || -> Result<usize, BroomieError> {
            let sigs = AgentSignatures::load(&paths)?;
            let thresholds = ClassifierThresholds {
                runaway_cpu_percent: cfg.runaway_cpu_percent,
                runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                min_runaway_age_secs: 60,
            };
            let snap = scan_agent_tree(inspector.as_ref(), &sigs, &thresholds)?;
            Ok(snap.zombie_count + snap.orphan_count + snap.runaway_count)
        })
        .await
        {
            Ok(Ok(count)) => count,
            Ok(Err(err)) => {
                tracing::debug!(%err, "agent anomaly scan unavailable");
                0
            }
            Err(err) => {
                tracing::debug!(%err, "agent anomaly scan join error");
                0
            }
        }
    }

    pub(super) async fn sample_health_and_anomalies(&self) -> (Option<SystemHealthScore>, usize) {
        let (agent_anomalies, hw_res, snap_res) = tokio::join!(
            self.count_agent_anomalies(),
            tokio::task::spawn_blocking(sample_hardware_health),
            self.sample_resources_snapshot(),
        );
        let hw = hw_res.ok();
        let health = match snap_res {
            Ok(snap) => Some(compute_health_score_with_hardware(
                &snap,
                agent_anomalies,
                hw.as_ref(),
            )),
            Err(err) => {
                tracing::debug!(%err, "resource monitor unavailable while sampling health score");
                None
            }
        };
        (health, agent_anomalies)
    }

    pub(super) async fn cmd_sample_resources(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let snapshot = self.sample_resources_snapshot().await?;
        Self::emit(&events, CoreEvent::ResourceTick(Box::new(snapshot))).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_agents(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let inspector = self.inspector.clone();
        let snapshot =
            tokio::task::spawn_blocking(move || -> Result<AgentTreeSnapshot, BroomieError> {
                let sigs = AgentSignatures::load(&paths)?;
                let thresholds = ClassifierThresholds {
                    runaway_cpu_percent: cfg.runaway_cpu_percent,
                    runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                    min_runaway_age_secs: 60,
                };
                Ok(scan_agent_tree(inspector.as_ref(), &sigs, &thresholds)?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("scan agents join error: {e}")))??;
        Self::emit(&events, CoreEvent::AgentTick(snapshot)).await;
        Ok(())
    }

    pub(super) async fn cmd_reap_agents(
        &self,
        action: ReapAction,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only && !dry_run {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let inspector = self.inspector.clone();
        let signaler = self.signaler.clone();

        let report = tokio::task::spawn_blocking(move || -> Result<ReapReport, BroomieError> {
            let sigs = AgentSignatures::load(&paths)?;
            let thresholds = ClassifierThresholds {
                runaway_cpu_percent: cfg.runaway_cpu_percent,
                runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                min_runaway_age_secs: 60,
            };
            let snapshot = scan_agent_tree(inspector.as_ref(), &sigs, &thresholds)?;
            let reaper = AgentReaper::default();
            Ok(reaper.execute(
                &action,
                &snapshot,
                inspector.as_ref(),
                signaler.as_ref(),
                dry_run,
            )?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("reap task join error: {e}")))??;

        Self::emit(&events, CoreEvent::AgentsReaped(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_sample_hardware_health(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let snapshot = tokio::task::spawn_blocking(sample_hardware_health)
            .await
            .map_err(|e| BroomieError::Other(format!("sample hardware health join error: {e}")))?;
        Self::emit(&events, CoreEvent::HardwareHealthReady(snapshot)).await;
        Ok(())
    }

    pub(super) async fn cmd_sample_process_network(
        &self,
        top: usize,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let inspector = self.inspector.clone();
        let summaries = tokio::task::spawn_blocking(move || {
            sample_process_network_connections(inspector.as_ref(), top)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("sample process network join error: {e}")))?;
        Self::emit(&events, CoreEvent::ProcessNetworkReady(summaries)).await;
        Ok(())
    }

    pub(super) async fn cmd_list_sentinel_events(
        &self,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let sentinel_events = tokio::task::spawn_blocking(
            move || -> Result<Vec<SentinelEventRecord>, BroomieError> {
                let storage = if let Some(existing) = existing_storage {
                    Some(existing)
                } else {
                    StorageDb::open_read_only(&db_path)?.map(Arc::new)
                };
                if let Some(db) = storage {
                    Ok(db.list_sentinel_events(limit)?)
                } else {
                    Ok(Vec::new())
                }
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("sentinel events join error: {e}")))??;
        Self::emit(&events, CoreEvent::SentinelEventsReady(sentinel_events)).await;
        Ok(())
    }

    pub(super) async fn cmd_sentinel_status(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let status = tokio::task::spawn_blocking(move || sentinel_service_status(&paths))
            .await
            .map_err(|e| BroomieError::Other(format!("sentinel status join error: {e}")))?;
        Self::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_install_sentinel_service(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let paths = self.paths.clone();
        let status =
            tokio::task::spawn_blocking(move || -> Result<SentinelStatus, BroomieError> {
                let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie"));
                Ok(install_sentinel_service(
                    &paths,
                    &exe,
                    &OsTimerCommandRunner,
                )?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("install sentinel join error: {e}")))??;
        Self::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_uninstall_sentinel_service(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let paths = self.paths.clone();
        let status =
            tokio::task::spawn_blocking(move || -> Result<SentinelStatus, BroomieError> {
                Ok(uninstall_sentinel_service(&paths, &OsTimerCommandRunner)?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("uninstall sentinel join error: {e}")))??;
        Self::emit(&events, CoreEvent::SentinelStatusReady(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_acknowledge_sentinel_event(
        &self,
        id: i64,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let updated = tokio::task::spawn_blocking(move || -> Result<bool, BroomieError> {
            let db = if let Some(existing) = existing_storage {
                existing
            } else {
                Arc::new(StorageDb::open(&db_path)?)
            };
            Ok(db.acknowledge_sentinel_event(id)?)
        })
        .await
        .map_err(|e| {
            BroomieError::Other(format!("acknowledge sentinel event join error: {e}"))
        })??;
        if !updated {
            return Err(BroomieError::NotFound(format!("sentinel event {id}")));
        }
        Self::emit(&events, CoreEvent::SentinelEventAcknowledged { id }).await;
        Ok(())
    }

    pub(super) async fn cmd_take_junk_snapshot(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let paths = self.paths.clone();
        let profile = self.profile.clone();
        let storage = self.storage.clone();

        let count = tokio::task::spawn_blocking(move || -> Result<usize, BroomieError> {
            let snapshots = capture_hot_dir_snapshots(&paths, &profile);
            let count = snapshots.len();
            if let Some(db) = storage.as_deref() {
                let session_id = format!("radar-{}", Utc::now().timestamp_millis());
                db.record_dir_snapshots(&session_id, Utc::now(), &snapshots)?;
            }
            Ok(count)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("snapshot join error: {e}")))??;

        Self::emit(&events, CoreEvent::JunkSnapshotSaved { count }).await;
        Ok(())
    }

    pub(super) async fn cmd_generate_junk_report(
        &self,
        since_hours: i64,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let since = safe_since_timestamp(since_hours);
        let report = if let Some(db) = self.storage.clone() {
            tokio::task::spawn_blocking(move || -> Result<JunkReport, BroomieError> {
                Ok(build_junk_report(&db, since, 15)?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("junk report join error: {e}")))??
        } else {
            JunkReport {
                generated_at: Utc::now(),
                since,
                top_writers: Vec::new(),
                dir_growth: Vec::new(),
                total_growth_bytes: 0,
            }
        };
        Self::emit(&events, CoreEvent::JunkReportReady(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_radar_timer_status(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let status = tokio::task::spawn_blocking(move || radar_timer_status(&profile, &paths))
            .await
            .map_err(|e| BroomieError::Other(format!("radar timer status join error: {e}")))?;
        Self::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_install_radar_timer(
        &self,
        interval_minutes: u64,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let status = tokio::task::spawn_blocking(move || -> Result<TimerStatus, BroomieError> {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie"));
            Ok(install_radar_timer(
                interval_minutes,
                &profile,
                &paths,
                &exe,
                &OsTimerCommandRunner,
            )?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("install timer join error: {e}")))??;
        Self::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_uninstall_radar_timer(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let status = tokio::task::spawn_blocking(move || -> Result<TimerStatus, BroomieError> {
            Ok(uninstall_radar_timer(
                &profile,
                &paths,
                &OsTimerCommandRunner,
            )?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("uninstall timer join error: {e}")))??;
        Self::emit(&events, CoreEvent::RadarTimerUpdated(status)).await;
        Ok(())
    }

    pub(super) async fn cmd_list_audit_logs(
        &self,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let logs = if let Some(db) = self.storage.clone() {
            tokio::task::spawn_blocking(move || -> Result<Vec<AuditRecord>, BroomieError> {
                Ok(db.list_audit_logs(limit)?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("audit list join error: {e}")))??
        } else {
            Vec::new()
        };
        Self::emit(&events, CoreEvent::AuditLogsReady(logs)).await;
        Ok(())
    }

    pub(super) async fn cmd_list_diagnostic_logs(
        &self,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let effective_limit = limit.clamp(1, 500);
        let mut entries = global_diagnostics().snapshot();
        let log_path = self.paths.broomie_log_file();
        let persisted = tokio::task::spawn_blocking(move || {
            if !log_path.exists() {
                return Vec::new();
            }
            read_recent_log_file(&log_path, 500)
                .into_iter()
                .filter(|e| e.level >= DiagnosticLevel::Warn)
                .map(|mut e| {
                    e.id = 0;
                    e
                })
                .collect::<Vec<DiagnosticEntry>>()
        })
        .await
        .map_err(|e| BroomieError::Other(format!("diagnostic list join error: {e}")))?;

        let mut seen: HashSet<(DiagnosticLevel, String, String)> = entries
            .iter()
            .map(|e| (e.level, e.source.clone(), e.message.clone()))
            .collect();

        for entry in persisted {
            let key = (entry.level, entry.source.clone(), entry.message.clone());
            if seen.insert(key) {
                entries.push(entry);
            }
        }

        entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
        entries.truncate(effective_limit);

        Self::emit(&events, CoreEvent::DiagnosticLogsReady(entries)).await;
        Ok(())
    }
}

pub(super) fn safe_since_timestamp(since_hours: i64) -> chrono::DateTime<Utc> {
    let clamped = since_hours.clamp(1, 24 * 365 * 100);
    let delta =
        ChronoDuration::try_hours(clamped).unwrap_or_else(|| ChronoDuration::days(365 * 100));
    Utc::now() - delta
}
