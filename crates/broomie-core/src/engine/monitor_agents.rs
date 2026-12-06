use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use broomie_cleaners::CleanItem;
use broomie_monitor::{
    AgentReaper, AgentSignatures, AgentTreeSnapshot, BootProfileReport, ClassifierThresholds,
    DeepSensorsSnapshot, JunkReport, OsTimerCommandRunner, ProcessBandwidthSnapshot, ReapAction,
    ReapReport, ResourceMonitor, ResourceSnapshot, SentinelStatus, SmartHealthGrade,
    SmartPredictiveReport, SmartProtocol, SmartTrendDelta, SystemHealthScore, TimerStatus,
    apply_smart_trend_to_report, build_junk_report, capture_hot_dir_snapshots,
    compute_health_score_with_hardware, compute_smart_trend, install_radar_timer,
    install_sentinel_service, profile_boot_time, radar_timer_status, sample_deep_sensors,
    sample_hardware_health, sample_process_network_connections, sample_smart_predictive_reports,
    scan_agent_tree, sentinel_service_status, uninstall_radar_timer, uninstall_sentinel_service,
};
use broomie_storage::{AuditRecord, SentinelEventRecord, SmartSampleRecord, StorageDb};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::diagnostics::{
    DiagnosticEntry, DiagnosticLevel, clear_persisted_logs, global_diagnostics,
    load_logs_cleared_after, read_recent_log_file_after,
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
        let blocked = self.storage_newer_schema_blocked.clone();
        let sentinel_events = tokio::task::spawn_blocking(
            move || -> Result<Vec<SentinelEventRecord>, BroomieError> {
                let storage =
                    super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?;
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
        let blocked = self.storage_newer_schema_blocked.clone();
        let updated = tokio::task::spawn_blocking(move || -> Result<bool, BroomieError> {
            let storage = if let Some(existing) = existing_storage {
                Some(existing)
            } else {
                super::open_storage_rw_graceful(&db_path, Some(&blocked))?.map(Arc::new)
            };
            let Some(db) = storage else {
                return Ok(false);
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
        let live_entries = global_diagnostics().snapshot();
        let paths = self.paths.clone();
        let log_path = self.paths.broomie_log_file();
        let (live_filtered, persisted) = tokio::task::spawn_blocking(move || {
            let cleared_after = load_logs_cleared_after(&paths);
            let live_filtered: Vec<DiagnosticEntry> = live_entries
                .into_iter()
                .filter(|e| cleared_after.is_none_or(|cutoff| e.timestamp > cutoff))
                .collect();
            let file_entries = if !log_path.exists() {
                Vec::new()
            } else {
                read_recent_log_file_after(&log_path, 500, cleared_after)
                    .into_iter()
                    .filter(|e| e.level >= DiagnosticLevel::Warn)
                    .map(|mut e| {
                        e.id = 0;
                        e
                    })
                    .collect::<Vec<DiagnosticEntry>>()
            };
            (live_filtered, file_entries)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("diagnostic list join error: {e}")))?;

        let merged = merge_diagnostic_entries(live_filtered, persisted, effective_limit);

        Self::emit(&events, CoreEvent::DiagnosticLogsReady(merged)).await;
        Ok(())
    }

    pub(super) async fn cmd_clear_diagnostic_logs(
        &self,
        cleared_after: Option<DateTime<Utc>>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::Other("backend is read-only".to_string()));
        }
        let cutoff = cleared_after.unwrap_or_else(Utc::now);
        global_diagnostics().clear();
        let paths = self.paths.clone();
        tokio::task::spawn_blocking(move || clear_persisted_logs(&paths, cutoff))
            .await
            .map_err(|e| BroomieError::Other(format!("diagnostic clear join error: {e}")))??;
        Ok(())
    }

    pub(super) async fn cmd_build_sentinel_leftover_items(
        &self,
        event_id: i64,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let guard = self.guard.clone();
        let items = tokio::task::spawn_blocking(move || -> Result<Vec<CleanItem>, BroomieError> {
            let storage = super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?;
            let db = storage
                .ok_or_else(|| BroomieError::NotFound(format!("sentinel event {event_id}")))?;
            let event = db
                .list_sentinel_events(1_000)?
                .into_iter()
                .find(|ev| ev.id == Some(event_id))
                .ok_or_else(|| BroomieError::NotFound(format!("sentinel event {event_id}")))?;
            Ok(crate::sentinel::sentinel_record_to_clean_items(
                &event,
                Some(&guard),
            ))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("build sentinel leftovers join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::SentinelLeftoverItemsReady { event_id, items },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_sample_predictive_smart(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let read_only = self.read_only;

        let (reports, trends) = tokio::task::spawn_blocking(
            move || -> Result<(Vec<SmartPredictiveReport>, Vec<SmartTrendDelta>), BroomieError> {
                let raw_reports = sample_smart_predictive_reports();
                let storage = if let Some(existing) = existing_storage {
                    Some(existing)
                } else if read_only {
                    super::open_storage_ro_graceful(&db_path, Some(&blocked))?.map(Arc::new)
                } else {
                    None
                };
                evaluate_and_persist_smart_reports(raw_reports, storage.as_deref(), !read_only)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("sample predictive smart join error: {e}")))??;

        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::PredictiveSmartReady { reports, trends }).await;
        Ok(())
    }

    pub(super) async fn cmd_sample_process_bandwidth(
        &self,
        enable_packet_probe: Option<bool>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cfg = self.read_config();
        let packet_probe = enable_packet_probe.unwrap_or(cfg.enable_packet_bandwidth_probe);
        let sampler = self.bandwidth_sampler.clone();
        let inspector = self.inspector.clone();
        let snapshot = tokio::task::spawn_blocking(
            move || -> Result<ProcessBandwidthSnapshot, BroomieError> {
                let mut guard = sampler.lock().map_err(|_| {
                    BroomieError::Other("bandwidth sampler mutex poisoned".to_string())
                })?;
                Ok(guard.sample(inspector.as_ref(), packet_probe))
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("sample process bandwidth join error: {e}")))??;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::ProcessBandwidthReady(Box::new(snapshot)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_sample_deep_sensors(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let inspector = self.inspector.clone();
        let snapshot: DeepSensorsSnapshot =
            tokio::task::spawn_blocking(move || sample_deep_sensors(inspector.as_ref()))
                .await
                .map_err(|e| BroomieError::Other(format!("sample deep sensors join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::DeepSensorsReady(Box::new(snapshot))).await;
        Ok(())
    }

    pub(super) async fn cmd_profile_boot_time(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let report: BootProfileReport = tokio::task::spawn_blocking(profile_boot_time)
            .await
            .map_err(|e| BroomieError::Other(format!("profile boot time join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::BootProfileReady(Box::new(report))).await;
        Ok(())
    }
}

pub(crate) fn merge_diagnostic_entries(
    mut live: Vec<DiagnosticEntry>,
    persisted: Vec<DiagnosticEntry>,
    limit: usize,
) -> Vec<DiagnosticEntry> {
    let mut seen: HashSet<(DiagnosticLevel, String, String)> = live
        .iter()
        .map(|e| (e.level, e.source.clone(), e.message.clone()))
        .collect();

    let live_count = live.len();
    for entry in persisted {
        let is_live_prefix_dup = live[..live_count].iter().any(|mem| {
            mem.level == entry.level
                && mem.source == entry.source
                && (entry.timestamp - mem.timestamp).num_milliseconds().abs() <= 2_000
                && !mem.message.is_empty()
                && entry.message.starts_with(&mem.message)
        });
        let key = (entry.level, entry.source.clone(), entry.message.clone());
        if !is_live_prefix_dup && seen.insert(key) {
            live.push(entry);
        }
    }

    live.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    live.truncate(limit);
    live
}

pub(crate) fn evaluate_and_persist_smart_reports(
    mut reports: Vec<SmartPredictiveReport>,
    storage: Option<&StorageDb>,
    persist: bool,
) -> Result<(Vec<SmartPredictiveReport>, Vec<SmartTrendDelta>), BroomieError> {
    let previous_by_device: HashMap<String, SmartPredictiveReport> = if let Some(db) = storage {
        db.latest_smart_samples()?
            .into_iter()
            .map(|rec| (rec.device_id.clone(), smart_record_to_report(&rec)))
            .collect()
    } else {
        HashMap::new()
    };

    let mut trends = Vec::with_capacity(reports.len());
    for report in &mut reports {
        let trend = match previous_by_device.get(&report.device_id) {
            Some(prev) => {
                let delta = compute_smart_trend(prev, report);
                apply_smart_trend_to_report(report, &delta);
                delta
            }
            None => compute_smart_trend(report, report),
        };
        trends.push(trend);
    }

    if persist && let Some(db) = storage {
        let sampled_at_ms = Utc::now().timestamp_millis();
        for report in &reports {
            let rec = smart_report_to_record(report, sampled_at_ms);
            db.insert_smart_sample(&rec)?;
        }
    }

    Ok((reports, trends))
}

fn smart_protocol_str(proto: SmartProtocol) -> &'static str {
    match proto {
        SmartProtocol::Nvme => "nvme",
        SmartProtocol::Sata => "sata",
        SmartProtocol::Sas => "sas",
        SmartProtocol::Unknown => "unknown",
    }
}

fn smart_protocol_from_str(s: &str) -> SmartProtocol {
    match s.trim().to_ascii_lowercase().as_str() {
        "nvme" => SmartProtocol::Nvme,
        "sata" | "ata" => SmartProtocol::Sata,
        "sas" => SmartProtocol::Sas,
        _ => SmartProtocol::Unknown,
    }
}

fn smart_grade_str(grade: SmartHealthGrade) -> &'static str {
    match grade {
        SmartHealthGrade::Healthy => "healthy",
        SmartHealthGrade::Warning => "warning",
        SmartHealthGrade::Failing => "failing",
        SmartHealthGrade::Unknown => "unknown",
    }
}

fn smart_grade_from_str(s: &str) -> SmartHealthGrade {
    match s.trim().to_ascii_lowercase().as_str() {
        "healthy" => SmartHealthGrade::Healthy,
        "warning" => SmartHealthGrade::Warning,
        "failing" => SmartHealthGrade::Failing,
        _ => SmartHealthGrade::Unknown,
    }
}

fn smart_record_to_report(rec: &SmartSampleRecord) -> SmartPredictiveReport {
    let grade = smart_grade_from_str(&rec.grade);
    let reasons: Vec<String> = serde_json::from_str(&rec.reasons_json).unwrap_or_default();
    SmartPredictiveReport {
        device_id: rec.device_id.clone(),
        model: rec.model.clone(),
        protocol: smart_protocol_from_str(&rec.protocol),
        grade,
        temperature_c: rec.temperature_c,
        wear_percent: rec.wear_percent,
        reallocated_sectors: rec.reallocated_sectors,
        reported_uncorrect: rec.reported_uncorrect,
        command_timeouts: rec.command_timeouts,
        pending_sectors: rec.pending_sectors,
        uncorrectable_sectors: rec.uncorrectable_sectors,
        nvme_critical_warning: rec.nvme_critical_warning,
        nvme_available_spare: rec.nvme_available_spare,
        nvme_media_errors: rec.nvme_media_errors,
        reasons,
        recommend_image_first: grade == SmartHealthGrade::Failing,
    }
}

fn smart_report_to_record(report: &SmartPredictiveReport, sampled_at_ms: i64) -> SmartSampleRecord {
    SmartSampleRecord {
        id: None,
        device_id: report.device_id.clone(),
        model: report.model.clone(),
        protocol: smart_protocol_str(report.protocol).to_string(),
        sampled_at_ms,
        grade: smart_grade_str(report.grade).to_string(),
        temperature_c: report.temperature_c,
        wear_percent: report.wear_percent,
        reallocated_sectors: report.reallocated_sectors,
        pending_sectors: report.pending_sectors,
        uncorrectable_sectors: report.uncorrectable_sectors,
        command_timeouts: report.command_timeouts,
        reported_uncorrect: report.reported_uncorrect,
        nvme_critical_warning: report.nvme_critical_warning,
        nvme_available_spare: report.nvme_available_spare,
        nvme_media_errors: report.nvme_media_errors,
        reasons_json: serde_json::to_string(&report.reasons).unwrap_or_else(|_| "[]".to_string()),
    }
}

pub(super) fn safe_since_timestamp(since_hours: i64) -> chrono::DateTime<Utc> {
    let clamped = since_hours.clamp(1, 24 * 365 * 100);
    let delta =
        ChronoDuration::try_hours(clamped).unwrap_or_else(|| ChronoDuration::days(365 * 100));
    Utc::now() - delta
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_and_persist_smart_reports_tracks_trends_and_persists_v5_samples() {
        let db = StorageDb::open_in_memory().expect("in-memory db");

        let baseline = SmartPredictiveReport {
            device_id: "/dev/sda".to_string(),
            model: "Test HDD".to_string(),
            protocol: SmartProtocol::Sata,
            grade: SmartHealthGrade::Healthy,
            temperature_c: Some(36),
            wear_percent: None,
            reallocated_sectors: Some(0),
            reported_uncorrect: Some(0),
            command_timeouts: Some(0),
            pending_sectors: Some(0),
            uncorrectable_sectors: Some(0),
            nvme_critical_warning: None,
            nvme_available_spare: None,
            nvme_media_errors: None,
            reasons: Vec::new(),
            recommend_image_first: false,
        };

        // First sample persists baseline with stable trend
        let (rep1, tr1) = evaluate_and_persist_smart_reports(vec![baseline], Some(&db), true)
            .expect("first sample succeeds");
        assert_eq!(rep1[0].grade, SmartHealthGrade::Healthy);
        assert!(!tr1[0].worsening);
        assert_eq!(
            db.list_smart_samples("/dev/sda", 10).expect("list").len(),
            1
        );

        // Second sample with higher reallocated_sectors triggers worsening trend & Warning grade,
        // and read-only (`persist = false`) does NOT write a second row.
        let degraded = SmartPredictiveReport {
            device_id: "/dev/sda".to_string(),
            model: "Test HDD".to_string(),
            protocol: SmartProtocol::Sata,
            grade: SmartHealthGrade::Healthy,
            reallocated_sectors: Some(3),
            ..SmartPredictiveReport::default()
        };
        let (rep2, tr2) = evaluate_and_persist_smart_reports(vec![degraded], Some(&db), false)
            .expect("read-only trend eval succeeds");
        assert!(tr2[0].worsening);
        assert_eq!(tr2[0].reallocated_delta, 3);
        assert_eq!(rep2[0].grade, SmartHealthGrade::Warning);
        assert_eq!(
            db.list_smart_samples("/dev/sda", 10).expect("list").len(),
            1
        );

        // Persist = true writes the second row
        let degraded_rw = SmartPredictiveReport {
            device_id: "/dev/sda".to_string(),
            model: "Test HDD".to_string(),
            protocol: SmartProtocol::Sata,
            grade: SmartHealthGrade::Healthy,
            reallocated_sectors: Some(3),
            ..SmartPredictiveReport::default()
        };
        let (_, _) = evaluate_and_persist_smart_reports(vec![degraded_rw], Some(&db), true)
            .expect("rw persist succeeds");
        assert_eq!(
            db.list_smart_samples("/dev/sda", 10).expect("list").len(),
            2
        );
    }
}
