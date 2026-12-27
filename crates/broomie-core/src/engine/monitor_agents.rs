use std::collections::{HashMap, HashSet};
use std::sync::Arc;
#[cfg(feature = "mutating-engine")]
use std::time::Duration;

use broomie_analyzer::{
    McpCapabilityTag as AnalyzerMcpCapabilityTag, McpPinnedBaseline, McpSecurityAuditOptions,
    audit_mcp_security,
};
use broomie_cleaners::CleanItem;
#[cfg(feature = "mutating-engine")]
use broomie_helper::{EbpfEventFilter, EbpfEventKind, HelperClient};
#[cfg(feature = "mutating-engine")]
use broomie_monitor::McpTelemetryEventKind;
use broomie_monitor::{
    AgentReaper, AgentSignatures, AgentTreeSnapshot, BootProfileReport, BootServiceDelta,
    ClassifierThresholds, DeepSensorsSnapshot, EXPORT_TOP_PROCESS_LIMIT, EnrichedRemoteEndpoint,
    JunkReport, McpCapabilityTag as FirewallMcpCapabilityTag, McpDeclaredCapabilityProfile,
    McpRuntimeObservation, MmdbReader, MonitorExportFormat, MonitorSnapshotExport,
    OsTimerCommandRunner, ProcessBandwidthSnapshot, ProcessDetailSnapshot, ReapAction, ReapReport,
    ResourceMonitor, ResourceSnapshot, SentinelStatus, ServicePortCatalog, SleepBlockerEntry,
    SmartDegradationVelocity, SmartExtendedDiagnostics, SmartHealthGrade, SmartPredictiveReport,
    SmartProtocol, SmartTrendDelta, SocketInspectionSnapshot, SystemHealthScore, TimerStatus,
    TopProcessEntry, apply_smart_trend_to_report, audit_backups, build_causal_forensics_graph,
    build_junk_report, capture_hot_dir_snapshots, compute_boot_service_deltas,
    compute_health_score_with_backups, compute_health_score_with_smart_reports,
    compute_process_energy_score, compute_smart_degradation_velocity, compute_smart_trend,
    enrich_remote_endpoint, enrich_socket_remote_endpoints, format_boot_profile_csv,
    format_monitor_snapshot, inspect_process_detail, install_radar_timer, install_sentinel_service,
    parse_remote_endpoint_host_port, predictive_report_to_history_record,
    probe_smart_extended_diagnostics, profile_boot_time, radar_timer_status, sample_deep_sensors,
    sample_hardware_health, sample_mcp_firewall, sample_process_network_connections,
    sample_sleep_blockers, sample_smart_predictive_reports, sample_socket_inspection,
    scan_agent_tree, scan_agent_usage, sentinel_service_status, uninstall_radar_timer,
    uninstall_sentinel_service,
};
use broomie_recovery::{
    SourceFile, SurfaceScanOptions, SurfaceScanReport, profile_surface_read_latency,
};
use broomie_storage::{
    AuditRecord, SentinelEventRecord, SmartHistorySampleRecord, SmartSampleRecord, StorageDb,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::diagnostics::{
    DiagnosticEntry, DiagnosticLevel, clear_persisted_logs, global_diagnostics,
    load_logs_cleared_after, read_recent_log_file_after,
};
use crate::error::{BroomieError, SafetyError};
use crate::events::CoreEvent;
use crate::process_quit::{DEFAULT_QUIT_GRACE_TIMEOUT, quit_single_process};

use super::{MonitorReq, RealCoreBackend};

fn open_enrichment_context(
    cfg: &crate::config::BroomieConfig,
    paths: &broomie_platform::StandardPaths,
) -> (
    Option<&'static ServicePortCatalog>,
    Option<Arc<MmdbReader>>,
    Option<Arc<MmdbReader>>,
) {
    let (country_path, asn_path) = super::v13::resolve_mmdb_paths(cfg, paths);
    let catalog = super::v13::embedded_service_port_catalog();
    let country_db = country_path
        .as_deref()
        .and_then(super::v13::open_mmdb_cached);
    let asn_db = asn_path.as_deref().and_then(super::v13::open_mmdb_cached);
    (catalog, country_db, asn_db)
}

fn enrich_endpoint_strings(
    endpoints: &[String],
    catalog: Option<&ServicePortCatalog>,
    country_db: Option<&MmdbReader>,
    asn_db: Option<&MmdbReader>,
) -> Vec<EnrichedRemoteEndpoint> {
    endpoints
        .iter()
        .map(|ep| {
            let (host, port) = parse_remote_endpoint_host_port(ep);
            enrich_remote_endpoint(&host, port, "tcp", catalog, country_db, asn_db)
        })
        .collect()
}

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
        let io_tracker = Arc::clone(&self.io_tracker);
        let (tx, rx) = std::sync::mpsc::channel::<MonitorReq>();
        std::thread::Builder::new()
            .name("broomie-resource-monitor".to_string())
            .spawn(move || {
                let mut monitor: Option<ResourceMonitor> = None;
                while let Ok(req) = rx.recv() {
                    let sample_fn = |m: &mut ResourceMonitor| {
                        if req.lite {
                            (m.sample_lite(), Vec::new())
                        } else {
                            let snap = m.sample();
                            let samples = if req.collect_io
                                && let Ok(mut tracker) = io_tracker.lock()
                            {
                                m.feed_io_tracker(&mut tracker)
                            } else {
                                Vec::new()
                            };
                            (snap, samples)
                        }
                    };
                    let res = match monitor.as_mut() {
                        Some(m) => Ok(sample_fn(m)),
                        None => match ResourceMonitor::new() {
                            Ok(mut m) => {
                                let snap = sample_fn(&mut m);
                                monitor = Some(m);
                                Ok(snap)
                            }
                            Err(err) => Err(BroomieError::Monitor(err)),
                        },
                    };
                    if req.reply.send(res).is_err() {
                        tracing::debug!("resource monitor caller dropped before reply");
                    }
                }
            })?;
        *guard = Some(tx.clone());
        Ok(tx)
    }

    pub(crate) async fn sample_resources_snapshot(&self) -> Result<ResourceSnapshot, BroomieError> {
        self.sample_resources_snapshot_with_mode(false).await
    }

    pub(crate) async fn sample_resources_lite_snapshot(
        &self,
    ) -> Result<ResourceSnapshot, BroomieError> {
        self.sample_resources_snapshot_with_mode(true).await
    }

    async fn sample_resources_snapshot_with_mode(
        &self,
        lite: bool,
    ) -> Result<ResourceSnapshot, BroomieError> {
        let io_batcher = if !lite && !self.read_only {
            self.storage
                .as_ref()
                .and_then(|db| self.get_or_init_process_write_batcher(db))
        } else {
            None
        };
        let collect_io_direct = io_batcher.is_some() && !self.has_custom_inspector;

        let tx = self.ensure_monitor_sender()?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let req = MonitorReq {
            lite,
            collect_io: collect_io_direct,
            reply: reply_tx,
        };
        let reply_rx = match tx.send(req) {
            Ok(()) => reply_rx,
            Err(send_err) => {
                self.reset_monitor_sender();
                let fresh_tx = self.ensure_monitor_sender()?;
                let (retry_tx, retry_rx) = tokio::sync::oneshot::channel();
                let retry_req = MonitorReq {
                    lite,
                    collect_io: collect_io_direct,
                    reply: retry_tx,
                };
                drop(send_err);
                fresh_tx.send(retry_req).map_err(|_| {
                    BroomieError::Other("resource monitor worker thread terminated".to_string())
                })?;
                retry_rx
            }
        };

        let (snapshot, direct_io_samples) = reply_rx.await.map_err(|_| {
            BroomieError::Other("resource monitor reply channel closed".to_string())
        })??;

        if let Some(batcher) = io_batcher {
            if collect_io_direct {
                if !direct_io_samples.is_empty()
                    && let Err(err) = batcher.enqueue(&direct_io_samples)
                {
                    tracing::debug!(%err, "failed to enqueue process write samples");
                }
            } else {
                // Only fall back to `inspector.list_processes_light()` when a custom inspector
                // (e.g., `MockProcessBackend` / `SpyProcessBackend`) was injected.
                let tracker_arc = self.io_tracker.clone();
                let inspector = self.inspector.clone();
                if let Err(err) = tokio::task::spawn_blocking(move || {
                    if let Ok(procs) = inspector.list_processes_light()
                        && let Ok(mut tracker) = tracker_arc.lock()
                    {
                        let samples = tracker.tick(&procs);
                        if !samples.is_empty()
                            && let Err(err) = batcher.enqueue(&samples)
                        {
                            tracing::debug!(%err, "failed to enqueue process write samples");
                        }
                    }
                })
                .await
                {
                    tracing::debug!(%err, "io tracker task join error");
                }
            }
        }

        let uptime_secs = snapshot
            .hardware_spec
            .as_ref()
            .map(|spec| spec.uptime_secs)
            .filter(|&secs| secs > 0);
        self.record_network_usage_sample(
            snapshot.net_total_rx_bytes,
            snapshot.net_total_tx_bytes,
            uptime_secs,
        );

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
        let backup_paths = self.paths.clone();
        let (agent_anomalies, hw_res, backup_res, snap_res) = tokio::join!(
            self.count_agent_anomalies(),
            tokio::task::spawn_blocking(sample_hardware_health),
            tokio::task::spawn_blocking(move || audit_backups(&backup_paths)),
            self.sample_resources_snapshot(),
        );
        let hw = hw_res.ok();
        let backup = backup_res.ok();
        let health = match snap_res {
            Ok(snap) => Some(compute_health_score_with_backups(
                &snap,
                agent_anomalies,
                hw.as_ref(),
                &[],
                backup.as_ref(),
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

    pub(super) async fn cmd_sample_resources_lite(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let snapshot = self.sample_resources_lite_snapshot().await?;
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
        let samples: Vec<(String, SmartHealthGrade, Vec<String>)> = snapshot
            .smart_disks
            .iter()
            .map(|d| {
                let (grade, reasons) = super::v14::evaluate_disk_smart_grade(d);
                (d.device.clone(), grade, reasons)
            })
            .collect();
        let alerts = super::v14::collect_smart_grade_transitions(&self.last_smart_grades, &samples);
        self.dispatch_smart_transition_alerts(&alerts);
        for alert in alerts {
            Self::emit(&events, alert).await;
        }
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
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let summaries = tokio::task::spawn_blocking(move || {
            let mut summaries = sample_process_network_connections(inspector.as_ref(), top);
            let (catalog, country_db, asn_db) = open_enrichment_context(&cfg, &paths);
            for summary in &mut summaries {
                summary.enriched_remotes = enrich_socket_remote_endpoints(
                    summary,
                    catalog,
                    country_db.as_deref(),
                    asn_db.as_deref(),
                );
            }
            summaries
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
        let paths = self.paths.clone();
        let status =
            tokio::task::spawn_blocking(move || -> Result<SentinelStatus, BroomieError> {
                let exe = super::scan_clean::resolve_cli_exe_or_current();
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
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let report = tokio::task::spawn_blocking(move || -> Result<JunkReport, BroomieError> {
            let storage = super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?;
            if let Some(db) = storage {
                Ok(build_junk_report(&db, since, 15)?)
            } else {
                Ok(JunkReport {
                    generated_at: Utc::now(),
                    since,
                    top_writers: Vec::new(),
                    dir_growth: Vec::new(),
                    total_growth_bytes: 0,
                })
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("junk report join error: {e}")))??;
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
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let status = tokio::task::spawn_blocking(move || -> Result<TimerStatus, BroomieError> {
            let exe = super::scan_clean::resolve_cli_exe_or_current();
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
                .get_sentinel_event_by_id(event_id)?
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
        let samples: Vec<(String, SmartHealthGrade, Vec<String>)> = reports
            .iter()
            .map(|r| (r.device_id.clone(), r.grade, r.reasons.clone()))
            .collect();
        let alerts = super::v14::collect_smart_grade_transitions(&self.last_smart_grades, &samples);
        self.dispatch_smart_transition_alerts(&alerts);
        for alert in alerts {
            Self::emit(&events, alert).await;
        }
        Self::emit(&events, CoreEvent::PredictiveSmartReady { reports, trends }).await;
        Ok(())
    }

    pub(super) async fn cmd_query_smart_history(
        &self,
        device_id: Option<String>,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();

        type SmartHistoryQueryResult = (
            Vec<SmartHistorySampleRecord>,
            Vec<SmartDegradationVelocity>,
            Vec<SmartExtendedDiagnostics>,
        );
        let (samples, velocities, extended) = tokio::task::spawn_blocking(
            move || -> Result<SmartHistoryQueryResult, BroomieError> {
                let effective_limit = limit.clamp(1, 5_000);
                let mut samples = if let Some(db) =
                    super::open_storage_or_read_only(storage, &db_path, &blocked)?
                {
                    db.list_smart_history_samples(device_id.as_deref(), effective_limit)?
                } else {
                    Vec::new()
                };

                // Ensure extended diagnostics always reflect current read-only NVMe 2.0 / USB UASP state.
                let extended = probe_smart_extended_diagnostics(device_id.as_deref());

                // Group samples by device_id for degradation velocity computation.
                let mut by_device: std::collections::BTreeMap<
                    String,
                    Vec<SmartHistorySampleRecord>,
                > = std::collections::BTreeMap::new();
                for sample in &samples {
                    by_device
                        .entry(sample.device_id.clone())
                        .or_default()
                        .push(sample.clone());
                }
                let velocities: Vec<SmartDegradationVelocity> = by_device
                    .into_values()
                    .filter_map(|mut group| {
                        group.sort_by_key(|s| s.sampled_at_ms);
                        compute_smart_degradation_velocity(&group)
                    })
                    .collect();

                samples.sort_by_key(|a| std::cmp::Reverse(a.sampled_at_ms));
                Ok((samples, velocities, extended))
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("query smart history join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::SmartHistoryReady {
                samples,
                velocities,
                extended,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_run_smart_surface_scan(
        &self,
        source_path: std::path::PathBuf,
        mut options: SurfaceScanOptions,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if let Some(pause_c) = self.read_config().ddrescue_thermal_pause_celsius
            && (options.thermal_pause_c - broomie_recovery::DEFAULT_SURFACE_THERMAL_PAUSE_C).abs()
                < f32::EPSILON
        {
            options.thermal_pause_c = pause_c as f32;
            options.thermal_resume_c = (pause_c - 7).max(30) as f32;
        }
        let cancel_bg = cancel.clone();
        let report =
            tokio::task::spawn_blocking(move || -> Result<SurfaceScanReport, BroomieError> {
                let source = SourceFile::open(&source_path)?;
                let label = source_path.display().to_string();
                let mut last_temp_probe = std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(10))
                    .unwrap_or_else(std::time::Instant::now);
                let mut cached_temp: Option<f32> = None;
                let report =
                    profile_surface_read_latency(&source, &label, &options, &cancel_bg, || {
                        if last_temp_probe.elapsed() >= std::time::Duration::from_secs(5) {
                            last_temp_probe = std::time::Instant::now();
                            cached_temp = sample_smart_predictive_reports()
                                .into_iter()
                                .filter_map(|r| r.temperature_c.map(|t| t as f32))
                                .max_by(|a, b| a.total_cmp(b));
                        }
                        cached_temp
                    })?;
                Ok(report)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("surface scan join error: {e}")))??;

        Self::emit(&events, CoreEvent::SmartSurfaceScanReady(Box::new(report))).await;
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
        let state_dir = self.paths.state_dir.clone();
        let read_only = self.read_only;
        let last_boot_profile = Arc::clone(&self.last_boot_profile);
        let report: BootProfileReport = tokio::task::spawn_blocking(move || {
            let report = profile_boot_time();
            let mut history = load_boot_history(&state_dir);
            let deltas = history
                .last()
                .map(|prev| compute_boot_service_deltas(&report, prev))
                .unwrap_or_default();
            if let Ok(mut cached) = last_boot_profile.lock() {
                *cached = Some((report.clone(), deltas));
            }
            if !read_only {
                history.push(report.clone());
                if history.len() > MAX_BOOT_HISTORY_ENTRIES {
                    let excess = history.len() - MAX_BOOT_HISTORY_ENTRIES;
                    history.drain(0..excess);
                }
                if let Err(err) = save_boot_history_atomic(&state_dir, &history) {
                    tracing::debug!(%err, "failed persisting boot profile history");
                }
            }
            report
        })
        .await
        .map_err(|e| BroomieError::Other(format!("profile boot time join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::BootProfileReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_sample_boot_profile_deltas(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cached_deltas = self
            .last_boot_profile
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(_, d)| d.clone()));
        if let Some(deltas) = cached_deltas {
            Self::emit(&events, CoreEvent::BootProfileDeltasReady(deltas)).await;
            return Ok(());
        }
        let state_dir = self.paths.state_dir.clone();
        let deltas: Vec<BootServiceDelta> = tokio::task::spawn_blocking(move || {
            let history = load_boot_history(&state_dir);
            if history.len() >= 2 {
                let prev = &history[history.len() - 2];
                let curr = &history[history.len() - 1];
                compute_boot_service_deltas(curr, prev)
            } else {
                Vec::new()
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("boot profile deltas join error: {e}")))?;
        Self::emit(&events, CoreEvent::BootProfileDeltasReady(deltas)).await;
        Ok(())
    }

    pub(super) async fn cmd_export_boot_profile_csv(
        &self,
        path: std::path::PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot export boot profile CSV in read-only mode".to_string(),
            ));
        }
        let validated_path = self.guard.validate_recovery_target(&path)?;
        let guard = self.guard.clone();
        let state_dir = self.paths.state_dir.clone();
        let cached_opt = self
            .last_boot_profile
            .lock()
            .ok()
            .and_then(|guard_inner| guard_inner.clone());
        let (written_path, bytes_written) = tokio::task::spawn_blocking(
            move || -> Result<(std::path::PathBuf, u64), BroomieError> {
                let (report, deltas) = match cached_opt {
                    Some(pair) => pair,
                    None => {
                        let report = profile_boot_time();
                        let history = load_boot_history(&state_dir);
                        let deltas = history
                            .last()
                            .map(|prev| compute_boot_service_deltas(&report, prev))
                            .unwrap_or_default();
                        (report, deltas)
                    }
                };
                let csv = format_boot_profile_csv(&report, &deltas);
                write_validated_export_file(&guard, &validated_path, csv.as_bytes())
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("export boot profile csv join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::BootProfileCsvExported {
                path: written_path,
                bytes_written,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_sample_sleep_blockers(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let blockers: Vec<SleepBlockerEntry> = tokio::task::spawn_blocking(sample_sleep_blockers)
            .await
            .map_err(|e| BroomieError::Other(format!("sample sleep blockers join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::SleepBlockersReady(blockers)).await;
        Ok(())
    }

    pub(super) async fn cmd_sample_socket_inspection(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let inspector = self.inspector.clone();
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let snapshot: SocketInspectionSnapshot = tokio::task::spawn_blocking(move || {
            let (catalog, country_db, asn_db) = open_enrichment_context(&cfg, &paths);
            sample_socket_inspection(
                inspector.as_ref(),
                catalog,
                country_db.as_deref(),
                asn_db.as_deref(),
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("sample socket inspection join error: {e}")))?;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(
            &events,
            CoreEvent::SocketInspectionReady(Box::new(snapshot)),
        )
        .await;
        Ok(())
    }
}

const BOOT_HISTORY_FILENAME: &str = "boot_history.json";
const MAX_BOOT_HISTORY_ENTRIES: usize = 5;

fn load_boot_history(state_dir: &std::path::Path) -> Vec<BootProfileReport> {
    let path = state_dir.join(BOOT_HISTORY_FILENAME);
    let Ok(bytes) = std::fs::read(&path) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<BootProfileReport>>(&bytes).unwrap_or_default()
}

fn save_boot_history_atomic(
    state_dir: &std::path::Path,
    history: &[BootProfileReport],
) -> Result<(), BroomieError> {
    std::fs::create_dir_all(state_dir)?;
    let dest = state_dir.join(BOOT_HISTORY_FILENAME);
    let tmp = state_dir.join(format!(
        "{BOOT_HISTORY_FILENAME}.{}.tmp",
        std::process::id()
    ));
    let json = serde_json::to_string_pretty(history)
        .map_err(|e| BroomieError::Other(format!("serialize boot history failed: {e}")))?;
    std::fs::write(&tmp, json.as_bytes())?;
    std::fs::rename(&tmp, &dest)?;
    Ok(())
}

fn write_validated_export_file(
    guard: &crate::safety::SafetyGuard,
    path: &std::path::Path,
    payload: &[u8],
) -> Result<(std::path::PathBuf, u64), BroomieError> {
    let validated_path = guard.validate_recovery_target(path)?;
    if let Ok(meta) = std::fs::symlink_metadata(&validated_path)
        && meta.file_type().is_symlink()
    {
        return Err(BroomieError::SafetyViolation(SafetyError::SymlinkEscape {
            path: validated_path.clone(),
            target: std::fs::read_link(&validated_path).unwrap_or_else(|_| validated_path.clone()),
            allowed_root: validated_path
                .parent()
                .unwrap_or(&validated_path)
                .to_path_buf(),
        }));
    }
    if let Some(parent) = validated_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    guard.validate_recovery_target(&validated_path)?;
    let len = payload.len() as u64;
    std::fs::write(&validated_path, payload)?;
    Ok((validated_path, len))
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
            let history_rec = predictive_report_to_history_record(report, "", sampled_at_ms, None);
            db.insert_smart_history_sample(&history_rec)?;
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
        power_on_hours: None,
        data_units_written_tb: None,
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

fn map_security_servers_to_firewall_profiles(
    report: &broomie_analyzer::McpSecurityReport,
) -> Vec<McpDeclaredCapabilityProfile> {
    report
        .servers
        .iter()
        .map(|srv| {
            let mut tags = Vec::new();
            let mut allow_public_network = false;
            let mut allow_shell_spawn = false;
            let mut is_read_only = true;

            for cap in &srv.capabilities {
                match cap {
                    AnalyzerMcpCapabilityTag::UntrustedInput => {
                        tags.push(FirewallMcpCapabilityTag::UntrustedInput);
                        tags.push(FirewallMcpCapabilityTag::NetworkOutbound);
                        allow_public_network = true;
                    }
                    AnalyzerMcpCapabilityTag::SensitiveRead => {
                        tags.push(FirewallMcpCapabilityTag::SensitiveRead);
                        tags.push(FirewallMcpCapabilityTag::FilesystemRead);
                    }
                    AnalyzerMcpCapabilityTag::DangerousSink => {
                        tags.push(FirewallMcpCapabilityTag::DangerousSink);
                        tags.push(FirewallMcpCapabilityTag::ShellExec);
                        allow_shell_spawn = true;
                        is_read_only = false;
                    }
                }
            }
            if is_read_only {
                tags.push(FirewallMcpCapabilityTag::ReadOnly);
            }

            let mut entrypoint_patterns = Vec::new();
            if !srv.entrypoint_cmd.trim().is_empty() {
                entrypoint_patterns.push(srv.entrypoint_cmd.clone());
            }
            if !srv.server_name.trim().is_empty() {
                entrypoint_patterns.push(srv.server_name.clone());
            }

            McpDeclaredCapabilityProfile {
                server_id: srv.server_id.clone(),
                server_name: srv.server_name.clone(),
                entrypoint_patterns,
                capabilities: tags,
                allowed_paths: Vec::new(),
                allow_public_network,
                allow_shell_spawn,
                is_read_only,
            }
        })
        .collect()
}

pub(super) fn baseline_record_to_pinned(
    rec: &broomie_storage::McpBaselineRecord,
) -> McpPinnedBaseline {
    McpPinnedBaseline {
        server_id: rec.server_id.clone(),
        config_path: rec.config_path.clone(),
        server_name: rec.server_name.clone(),
        entrypoint_cmd: rec.entrypoint_cmd.clone(),
        entrypoint_blake3: rec.entrypoint_blake3.clone(),
        lockfile_blake3: rec.lockfile_blake3.clone(),
        schema_blake3: rec.schema_blake3.clone(),
        tools_count: rec.tools_count,
        resources_count: rec.resources_count,
        prompts_count: rec.prompts_count,
        canonical_manifest: rec.canonical_manifest.clone(),
    }
}

impl RealCoreBackend {
    pub(super) async fn cmd_scan_agent_usage(
        &self,
        persist_offsets: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let storage = self.storage_arc();
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let report = tokio::task::spawn_blocking(move || {
            // Offset persistence needs the writable handle; read-only scans may use a
            // read-only telemetry connection so cached offsets are still honoured.
            let storage = if persist_offsets {
                storage
            } else {
                super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?
            };
            scan_agent_usage(&paths, storage.as_deref(), persist_offsets)
                .map_err(BroomieError::from)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("scan agent usage join error: {e}")))??;

        Self::emit(&events, CoreEvent::AgentUsageReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_sample_mcp_firewall(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let inspector = self.inspector.clone();

        // Strictly never instantiate or contact `broomie-helper` when `read_only == true`.
        #[cfg(not(feature = "mutating-engine"))]
        let helper_observations: Vec<McpRuntimeObservation> = Vec::new();
        #[cfg(feature = "mutating-engine")]
        let mut helper_observations = Vec::new();
        #[cfg(feature = "mutating-engine")]
        if cfg.helper_opt_in_enabled
            && !self.read_only
            && let Ok(client) = HelperClient::from_env()
            && let Ok(Ok((_mode, ebpf_events))) = tokio::time::timeout(
                Duration::from_millis(500),
                client.stream_ebpf_events(EbpfEventFilter::default(), 512, 250),
            )
            .await
        {
            for ev in ebpf_events {
                let kind = match ev.kind {
                    EbpfEventKind::FileOpen => McpTelemetryEventKind::FileOpen,
                    EbpfEventKind::SocketConnect => McpTelemetryEventKind::SocketConnect,
                    EbpfEventKind::ProcessExec => McpTelemetryEventKind::ProcessExec,
                };
                helper_observations.push(McpRuntimeObservation {
                    pid: ev.pid,
                    kind,
                    target: ev.detail,
                    source: "ebpf".to_string(),
                });
            }
        }

        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let sigs = AgentSignatures::load(&paths)?;
            let thresholds = ClassifierThresholds {
                runaway_cpu_percent: cfg.runaway_cpu_percent,
                runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                min_runaway_age_secs: 60,
            };
            let snapshot = scan_agent_tree(inspector.as_ref(), &sigs, &thresholds)?;
            let storage = super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?;
            let baselines = match storage.as_deref() {
                Some(db) => db
                    .list_mcp_baselines()
                    .unwrap_or_default()
                    .iter()
                    .map(baseline_record_to_pinned)
                    .collect(),
                None => Vec::new(),
            };
            let sec_report = audit_mcp_security(
                &paths,
                &McpSecurityAuditOptions {
                    probe_live_schemas: false,
                    project_roots: Vec::new(),
                    baselines,
                    ..Default::default()
                },
            );
            let profiles = map_security_servers_to_firewall_profiles(&sec_report);
            Ok(sample_mcp_firewall(
                inspector.as_ref(),
                &snapshot,
                &profiles,
                &helper_observations,
                Some(&paths.home),
            ))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("sample mcp firewall join error: {e}")))??;

        Self::emit(&events, CoreEvent::McpFirewallReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_build_causal_forensics_graph(
        &self,
        since_hours: i64,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let existing_storage = self.storage.clone();
        let db_path = self.paths.broomie_telemetry_db();
        let blocked = self.storage_newer_schema_blocked.clone();
        let inspector = self.inspector.clone();
        let sampler_arc = self.bandwidth_sampler.clone();

        let graph = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let storage = super::open_storage_or_read_only(existing_storage, &db_path, &blocked)?;
            let agent_tree = AgentSignatures::load(&paths).ok().and_then(|sigs| {
                let thresholds = ClassifierThresholds {
                    runaway_cpu_percent: cfg.runaway_cpu_percent,
                    runaway_rss_bytes: cfg.runaway_rss_mb.saturating_mul(1024 * 1024),
                    min_runaway_age_secs: 60,
                };
                scan_agent_tree(inspector.as_ref(), &sigs, &thresholds).ok()
            });

            let bandwidth = sampler_arc.lock().ok().map(|mut sampler| {
                sampler.sample(inspector.as_ref(), cfg.enable_packet_bandwidth_probe)
            });

            build_causal_forensics_graph(
                storage.as_deref(),
                agent_tree.as_ref(),
                bandwidth.as_ref(),
                since_hours,
            )
            .map_err(BroomieError::from)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("causal forensics join error: {e}")))??;

        Self::emit(&events, CoreEvent::CausalForensicsReady(Box::new(graph))).await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_process_detail(
        &self,
        pid: u32,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let inspector = self.inspector.clone();
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let detail: Option<ProcessDetailSnapshot> = tokio::task::spawn_blocking(move || {
            let mut detail =
                inspect_process_detail(pid, inspector.as_ref()).map_err(BroomieError::from)?;
            if let Some(ref mut snap) = detail
                && !snap.remote_endpoints.is_empty()
            {
                let (catalog, country_db, asn_db) = open_enrichment_context(&cfg, &paths);
                snap.enriched_remotes = enrich_endpoint_strings(
                    &snap.remote_endpoints,
                    catalog,
                    country_db.as_deref(),
                    asn_db.as_deref(),
                );
            }
            Ok::<_, BroomieError>(detail)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("inspect process detail join error: {e}")))??;
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let detail = detail.ok_or_else(|| {
            BroomieError::NotFound(format!("process PID {pid} is not currently running"))
        })?;
        Self::emit(&events, CoreEvent::ProcessDetailReady(Box::new(detail))).await;
        Ok(())
    }

    pub(super) async fn cmd_quit_process(
        &self,
        pid: u32,
        force: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot quit process in read-only mode".to_string(),
            ));
        }

        let (succeeded, proc_name, message) = quit_single_process(
            self.inspector.as_ref(),
            self.signaler.as_ref(),
            pid,
            force,
            DEFAULT_QUIT_GRACE_TIMEOUT,
        )
        .await?;

        let record = AuditRecord {
            id: None,
            session_id: format!("monitor-quit-{}", Utc::now().timestamp_millis()),
            timestamp: Utc::now(),
            cleaner_id: "monitor.quit_process".to_string(),
            path: format!("pid:{pid} ({proc_name})"),
            size_bytes: 0,
            deletion_mode: if force {
                "ForceKill".to_string()
            } else {
                "GracefulTerm".to_string()
            },
            risk_level: "Caution".to_string(),
            outcome: if succeeded {
                "Succeeded".to_string()
            } else {
                "Blocked".to_string()
            },
            error_msg: (!succeeded).then(|| message.clone()),
        };

        self.guard
            .record_operations_log(std::slice::from_ref(&record));
        if let Some(storage) = self.storage.clone() {
            let audit_rec = record;
            match tokio::task::spawn_blocking(move || storage.record_audit(&audit_rec)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    tracing::warn!(%err, pid, "failed recording monitor quit audit entry");
                }
                Err(err) => {
                    tracing::warn!(%err, pid, "monitor quit audit task join error");
                }
            }
        }

        Self::emit(
            &events,
            CoreEvent::ProcessQuitResult {
                pid,
                force,
                succeeded,
                message,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_export_monitor_snapshot(
        &self,
        path: std::path::PathBuf,
        format: MonitorExportFormat,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot export monitor snapshot in read-only mode".to_string(),
            ));
        }

        let validated_path = self.guard.validate_recovery_target(&path)?;
        let mut resources = self.sample_resources_snapshot().await?;
        let inspector = self.inspector.clone();
        let guard = self.guard.clone();
        let cancel_bg = cancel.clone();

        let (written_path, bytes_written) = tokio::task::spawn_blocking(
            move || -> Result<(std::path::PathBuf, u64), BroomieError> {
                if cancel_bg.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }

                // Supplement top_processes up to 30 processes for rich exported snapshots while
                // leaving periodic ResourceMonitor sampling fast & capped at TOP_PROCESS_LIMIT.
                if resources.top_processes.len() < EXPORT_TOP_PROCESS_LIMIT
                    && let Ok(mut live) = inspector.list_processes_light()
                {
                    let seen: HashSet<u32> =
                        resources.top_processes.iter().map(|p| p.pid).collect();
                    live.retain(|p| !seen.contains(&p.pid));
                    live.sort_by(|a, b| {
                        let ac = if a.cpu_percent.is_finite() {
                            a.cpu_percent
                        } else {
                            0.0
                        };
                        let bc = if b.cpu_percent.is_finite() {
                            b.cpu_percent
                        } else {
                            0.0
                        };
                        bc.total_cmp(&ac)
                            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
                            .then_with(|| a.pid.cmp(&b.pid))
                    });
                    for proc_info in live.into_iter().take(
                        EXPORT_TOP_PROCESS_LIMIT.saturating_sub(resources.top_processes.len()),
                    ) {
                        let (score, _) =
                            compute_process_energy_score(proc_info.cpu_percent, 0.0, 0.0, None);
                        resources.top_processes.push(TopProcessEntry {
                            pid: proc_info.pid,
                            name: proc_info.name,
                            cpu_percent: proc_info.cpu_percent,
                            mem_bytes: proc_info.memory_bytes,
                            disk_write_bytes_per_sec: 0.0,
                            energy_impact_score: Some(score),
                            ppid: proc_info.ppid,
                            disk_read_bytes_per_sec: 0.0,
                            network_bytes_per_sec: None,
                        });
                    }
                }

                let hardware = sample_hardware_health();
                let smart_reports = sample_smart_predictive_reports();
                let deep_sensors = Some(sample_deep_sensors(inspector.as_ref()));
                let health = compute_health_score_with_smart_reports(
                    &resources,
                    0,
                    Some(&hardware),
                    &smart_reports,
                );

                let bundle = MonitorSnapshotExport {
                    exported_at: Utc::now(),
                    health,
                    resources,
                    deep_sensors,
                    smart_reports,
                };
                let formatted = format_monitor_snapshot(&bundle, format)?;

                write_validated_export_file(&guard, &validated_path, formatted.as_bytes())
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("export monitor snapshot join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::MonitorSnapshotExported {
                path: written_path,
                format,
                bytes_written,
            },
        )
        .await;
        Ok(())
    }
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
            power_on_hours: None,
            data_units_written_tb: None,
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

    #[tokio::test]
    async fn wave5a_quit_process_blocks_protected_pids_and_readonly_and_writes_audits() {
        use crate::config::BroomieConfig;
        use crate::events::CoreCommand;
        use broomie_platform::{MockProcessBackend, ProcessInfo, ProcessStatus};

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = broomie_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        std::fs::create_dir_all(&paths.state_dir).expect("mkdir state");

        let db_path = paths.state_dir.join("broomie.db");
        let db = StorageDb::open(&db_path).expect("open db");

        let self_pid = std::process::id();
        let mock_proc = Arc::new(MockProcessBackend::new(
            vec![
                ProcessInfo {
                    pid: 1,
                    ppid: None,
                    pgid: None,
                    name: "systemd".to_string(),
                    cmd: vec!["/sbin/init".to_string()],
                    exe: None,
                    cwd: None,
                    memory_bytes: 1024,
                    cpu_percent: 0.0,
                    written_bytes: 0,
                    run_time_secs: 1000,
                    start_time_secs: 1,
                    listening_ports: Vec::new(),
                    status: ProcessStatus::Running,
                },
                ProcessInfo {
                    pid: self_pid,
                    ppid: Some(1),
                    pgid: None,
                    name: "broomie-test".to_string(),
                    cmd: vec!["broomie-test".to_string()],
                    exe: None,
                    cwd: None,
                    memory_bytes: 1024,
                    cpu_percent: 0.1,
                    written_bytes: 0,
                    run_time_secs: 10,
                    start_time_secs: 100,
                    listening_ports: Vec::new(),
                    status: ProcessStatus::Running,
                },
                ProcessInfo {
                    pid: 44_444,
                    ppid: Some(1),
                    pgid: None,
                    name: "WindowServer".to_string(),
                    cmd: vec!["WindowServer".to_string()],
                    exe: None,
                    cwd: None,
                    memory_bytes: 4096,
                    cpu_percent: 2.0,
                    written_bytes: 0,
                    run_time_secs: 500,
                    start_time_secs: 10,
                    listening_ports: Vec::new(),
                    status: ProcessStatus::Running,
                },
                ProcessInfo {
                    pid: 55_555,
                    ppid: Some(1),
                    pgid: None,
                    name: "runaway-worker".to_string(),
                    cmd: vec!["runaway-worker".to_string()],
                    exe: None,
                    cwd: None,
                    memory_bytes: 8192,
                    cpu_percent: 88.0,
                    written_bytes: 0,
                    run_time_secs: 50,
                    start_time_secs: 200,
                    listening_ports: Vec::new(),
                    status: ProcessStatus::Running,
                },
            ],
            self_pid,
        ));

        let profile = broomie_platform::PlatformProfile::detect();
        let backend = RealCoreBackend::with_context(
            profile.clone(),
            paths.clone(),
            BroomieConfig::default(),
            Some(db),
        )
        .expect("backend init")
        .with_process_backends(mock_proc.clone(), mock_proc.clone());

        // 1. Protected PIDs (0, 1, self, WindowServer) are strictly blocked without signaling.
        for protected_pid in [0u32, 1, self_pid, 44_444] {
            let (tx, mut rx) = mpsc::channel(4);
            backend
                .cmd_quit_process(protected_pid, true, tx, CancellationToken::new())
                .await
                .expect("protected returns blocked result cleanly");
            match rx.recv().await.expect("event") {
                CoreEvent::ProcessQuitResult { pid, succeeded, .. } => {
                    assert_eq!(pid, protected_pid);
                    assert!(!succeeded, "PID {protected_pid} must be blocked");
                }
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert!(mock_proc.recorded_signals().is_empty());

        // 2. InspectProcessDetail works for live PID (including non-protected and protected) and returns NotFound for missing PID.
        let (tx, mut rx) = mpsc::channel(4);
        backend
            .cmd_inspect_process_detail(55_555, tx, CancellationToken::new())
            .await
            .expect("inspect live");
        match rx.recv().await.expect("event") {
            CoreEvent::ProcessDetailReady(detail) => {
                assert_eq!(detail.pid, 55_555);
                assert_eq!(detail.name, "runaway-worker");
                assert!(!detail.is_protected_system_pid);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        let (tx, _rx) = mpsc::channel(4);
        assert!(matches!(
            backend
                .cmd_inspect_process_detail(999_999, tx, CancellationToken::new())
                .await,
            Err(BroomieError::NotFound(_))
        ));

        // 3. Non-protected target PID signals and records to both operations.log and SQLite audits.
        let (tx, mut rx) = mpsc::channel(4);
        backend
            .cmd_quit_process(55_555, true, tx, CancellationToken::new())
            .await
            .expect("quit non-protected");
        match rx.recv().await.expect("event") {
            CoreEvent::ProcessQuitResult {
                pid,
                force,
                succeeded,
                ..
            } => {
                assert_eq!(pid, 55_555);
                assert!(force);
                assert!(succeeded);
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert_eq!(mock_proc.recorded_signals().len(), 1);
        let ops_log = std::fs::read_to_string(paths.state_dir.join("operations.log"))
            .expect("operations.log written");
        assert!(ops_log.contains("monitor.quit_process"));
        assert!(ops_log.contains("pid:55555"));
        let verify_db = StorageDb::open(&db_path).expect("reopen db");
        let db_audits = verify_db.list_audit_logs(20).expect("list audits");
        assert!(
            db_audits
                .iter()
                .any(|r| r.cleaner_id == "monitor.quit_process" && r.path.contains("55555"))
        );

        // Once killed, inspecting PID 55555 returns NotFound.
        let (tx, _rx) = mpsc::channel(4);
        assert!(matches!(
            backend
                .cmd_inspect_process_detail(55_555, tx, CancellationToken::new())
                .await,
            Err(BroomieError::NotFound(_))
        ));

        // 4. ExportMonitorSnapshot writes JSON to safe paths and rejects protected targets.
        let out_json = tmp.path().join("monitor-snap.json");
        let (tx, mut rx) = mpsc::channel(4);
        backend
            .cmd_export_monitor_snapshot(
                out_json.clone(),
                MonitorExportFormat::Json,
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("export json");
        match rx.recv().await.expect("event") {
            CoreEvent::MonitorSnapshotExported {
                path,
                format,
                bytes_written,
            } => {
                assert_eq!(format, MonitorExportFormat::Json);
                assert!(bytes_written > 100);
                let text = std::fs::read_to_string(&path).expect("read exported json");
                assert!(text.contains("\"health\""));
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let forbidden_path = std::path::PathBuf::from("/etc/broomie-monitor-forbidden.json");
        let (tx, _rx) = mpsc::channel(4);
        assert!(
            backend
                .cmd_export_monitor_snapshot(
                    forbidden_path,
                    MonitorExportFormat::Markdown,
                    tx,
                    CancellationToken::new(),
                )
                .await
                .is_err()
        );

        // 5. Read-only backend blocks both QuitProcess and ExportMonitorSnapshot (and check policy).
        let ro_backend =
            RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
                .expect("ro backend init")
                .with_read_only(true)
                .with_process_backends(mock_proc.clone(), mock_proc);
        let (tx, _rx) = mpsc::channel(4);
        assert!(matches!(
            ro_backend
                .cmd_quit_process(55_555, false, tx, CancellationToken::new())
                .await,
            Err(BroomieError::ReadOnly(_))
        ));
        let (tx, _rx) = mpsc::channel(4);
        assert!(matches!(
            ro_backend
                .cmd_export_monitor_snapshot(
                    tmp.path().join("ro.md"),
                    MonitorExportFormat::Markdown,
                    tx,
                    CancellationToken::new(),
                )
                .await,
            Err(BroomieError::ReadOnly(_))
        ));
        assert!(matches!(
            CoreCommand::InspectProcessDetail { pid: 1 }
                .command_policy()
                .access_class,
            crate::events::AccessClass::ReadOnly
        ));
        assert!(matches!(
            CoreCommand::QuitProcess {
                pid: 1,
                force: false
            }
            .command_policy()
            .access_class,
            crate::events::AccessClass::Mutating
        ));
        assert!(matches!(
            CoreCommand::ExportMonitorSnapshot {
                path: std::path::PathBuf::from("x.json"),
                format: MonitorExportFormat::Json,
            }
            .command_policy()
            .access_class,
            crate::events::AccessClass::Mutating
        ));
        assert!(matches!(
            CoreCommand::SampleSleepBlockers
                .command_policy()
                .access_class,
            crate::events::AccessClass::ReadOnly
        ));
        assert!(matches!(
            CoreCommand::SampleSocketInspection
                .command_policy()
                .access_class,
            crate::events::AccessClass::ReadOnly
        ));
        assert!(matches!(
            CoreCommand::SampleBootProfileDeltas
                .command_policy()
                .access_class,
            crate::events::AccessClass::ReadOnly
        ));
        assert!(matches!(
            CoreCommand::ExportBootProfileCsv {
                path: std::path::PathBuf::from("boot.csv"),
            }
            .command_policy()
            .access_class,
            crate::events::AccessClass::Mutating
        ));

        // 6. Phase 4 ExportBootProfileCsv safety, read-only guard, and boot history deltas.
        let (tx, mut rx) = mpsc::channel(4);
        backend
            .cmd_profile_boot_time(tx.clone(), CancellationToken::new())
            .await
            .expect("first profile_boot_time");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::BootProfileReady(_))
        ));

        let (tx, mut rx) = mpsc::channel(4);
        backend
            .cmd_sample_boot_profile_deltas(tx, CancellationToken::new())
            .await
            .expect("deltas after single run");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::BootProfileDeltasReady(_))
        ));

        let csv_out = tmp.path().join("boot-profile.csv");
        let (tx, mut rx) = mpsc::channel(4);
        backend
            .cmd_export_boot_profile_csv(csv_out.clone(), tx, CancellationToken::new())
            .await
            .expect("export boot csv");
        match rx.recv().await.expect("csv event") {
            CoreEvent::BootProfileCsvExported {
                path,
                bytes_written,
            } => {
                assert_eq!(path, csv_out);
                assert!(bytes_written > 20);
                let text = std::fs::read_to_string(&path).expect("read boot csv");
                assert!(text.contains("section,name,kind,start_ms,duration_ms"));
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let (tx, _rx) = mpsc::channel(4);
        assert!(
            backend
                .cmd_export_boot_profile_csv(
                    std::path::PathBuf::from("/etc/broomie-boot-forbidden.csv"),
                    tx,
                    CancellationToken::new(),
                )
                .await
                .is_err()
        );

        let (tx, _rx) = mpsc::channel(4);
        assert!(matches!(
            ro_backend
                .cmd_export_boot_profile_csv(
                    tmp.path().join("ro-boot.csv"),
                    tx,
                    CancellationToken::new(),
                )
                .await,
            Err(BroomieError::ReadOnly(_))
        ));
    }

    #[tokio::test]
    async fn default_sample_resources_feeds_io_tracker_from_resource_monitor_directly() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = broomie_platform::StandardPaths::for_home(home);
        let db = StorageDb::open_in_memory().expect("in-memory db");
        let backend = RealCoreBackend::with_context(
            broomie_platform::PlatformProfile::detect(),
            paths,
            crate::config::BroomieConfig::default(),
            Some(db),
        )
        .expect("real backend");

        assert!(!backend.has_custom_inspector);
        let snap1 = backend
            .sample_resources_snapshot()
            .await
            .expect("first sample");
        assert!(!snap1.top_processes.is_empty());
        let tracked_after_first = backend
            .io_tracker
            .lock()
            .expect("io_tracker lock")
            .tracked_pid_count();
        assert!(
            tracked_after_first > 0,
            "default SampleResources must feed IoTracker directly from ResourceMonitor"
        );
    }

    #[test]
    fn open_enrichment_context_reuses_cached_catalog_across_calls() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let paths = broomie_platform::StandardPaths::for_home(tmp.path().join("home"));
        let cfg = crate::config::BroomieConfig::default();

        let (cat1, _, _) = open_enrichment_context(&cfg, &paths);
        let (cat2, _, _) = open_enrichment_context(&cfg, &paths);
        let c1 = cat1.expect("embedded catalog 1");
        let c2 = cat2.expect("embedded catalog 2");
        assert!(
            std::ptr::eq(c1, c2),
            "open_enrichment_context must reuse the OnceLock-cached ServicePortCatalog"
        );
    }
}
