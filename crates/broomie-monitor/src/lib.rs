//! Real-time resource telemetry, coding agent zombie reaper, and Junk Radar.

pub mod agent_quota;
pub mod agents;
pub mod alert_sinks;
pub mod anomaly_mad;
pub mod app_groups;
pub mod backups;
pub mod boot_profile;
pub mod camera_mic;
pub mod causal_forensics;
mod cmd;
pub mod context_guard;
pub mod ecmp;
pub mod error;
pub mod export;
pub mod forecast;
pub mod hardware;
pub mod health;
pub mod idle_containers;
pub mod junk_radar;
pub mod local_llm;
pub mod mmdb;
pub mod network;
pub mod network_anomalies;
pub mod network_intel;
pub mod network_usage;
#[cfg(feature = "http-client")]
pub mod otlp;
pub mod pcap;
pub mod pool_care;
pub mod probalance;
pub mod prometheus;
pub mod resources;
pub mod sensors;
pub mod sentinel;
pub mod triggers;

pub use agent_quota::{
    AgentQuotaPolicy, AgentQuotaProtectedItem, AgentQuotaReclaimCandidate, AgentQuotaReport,
    AgentQuotaResourceKind, AgentQuotaViolation, DEFAULT_MAX_AGENT_CACHE_BYTES,
    DEFAULT_MAX_IDLE_WORKTREES, DEFAULT_MAX_STOPPED_SANDBOX_AGE_HOURS,
    DEFAULT_MAX_TRANSCRIPT_BYTES, GuardExclusionReason, HarnessQuotaRule, HarnessQuotaUsage,
    evaluate_agent_quotas, evaluate_agent_quotas_with_processes,
};
pub use agents::{
    AgentNode, AgentReaper, AgentRole, AgentSignatures, AgentState, AgentTreeSnapshot,
    AgentUsageReport, ClassifierThresholds, DailyUsageSummary, DuplicateMcpAlert,
    FLIGHT_MAX_CHECKPOINT_BYTES, FLIGHT_MAX_CHECKPOINT_FILES, FLIGHT_VAULT_MAX_BYTES,
    FLIGHT_VAULT_RETENTION_DAYS, FlightBlastRadius, FlightBlastRadiusInput, FlightCandidateFile,
    FlightCheckpointCandidates, FlightCheckpointSpec, FlightRiskLevel, FlightTimelineEvent,
    HIGH_AUTONOMY_FLAGS, HarnessSignature, HarnessUsageSummary, HelperSignature,
    HighAutonomyAgentMatch, McpAlertSeverity, McpCapabilityTag, McpContextBloatAlert,
    McpDeclaredCapabilityProfile, McpFirewallAlert, McpFirewallReport, McpRuntimeObservation,
    McpServerContextTax, McpTelemetryEventKind, McpViolationKind, ModelPricingEntry,
    PricingCatalog, ProjectUsageSummary, ReapAction, ReapReport, RollingQuotaWindow,
    UsageTokenTotals, build_flight_checkpoint_spec, build_flight_session_record,
    collect_flight_checkpoint_candidates, compute_flight_blast_radius, detect_high_autonomy_agents,
    detect_high_autonomy_flags, evaluate_mcp_firewall, format_statusline_compact,
    sample_mcp_firewall, scan_agent_tree, scan_agent_usage, scan_agent_usage_at,
};
pub use alert_sinks::{
    AlertDeliveryPolicy, AlertDeliveryReceipt, AlertNotification, AlertSinkBatchOutcome,
    AlertSinkConfig, AlertSinkError, NtfyAuth, redact_url_for_display,
};
#[cfg(feature = "http-client")]
pub use alert_sinks::{build_sink_http_request, dispatch_alert, dispatch_alert_to_sinks};
pub use anomaly_mad::{
    MAD_CONSISTENCY_FACTOR, MadAnomalyConfig, MadAnomalyScore, MadAnomalySeverity,
    detect_ring_anomalies, score_rolling_mad,
};
pub use app_groups::{
    AggregatedAppGroup, aggregate_processes_by_app, aggregate_processes_with_classifier,
};
pub use backups::{
    BackupAuditPolicy, BackupAuditRoots, BackupCoverageAuditReport, BackupCoverageGap,
    BackupGapSeverity, BackupHealthReport, BackupOversizedCache, BackupProviderKind,
    BackupProviderStatus, BackupStaleLock, CrownJewelAssetKind,
    DEFAULT_BACKUP_OVERSIZED_CACHE_BYTES, DEFAULT_BACKUP_STALE_HOURS,
    DEFAULT_BACKUP_STALE_LOCK_HOURS, ThreeTwoOneSummary, audit_backup_coverage,
    audit_backup_coverage_with, audit_backups, audit_backups_with, parse_tmutil_timestamps,
};
pub use boot_profile::{
    BootPhaseKind, BootPhaseSpan, BootProfileReport, BootServiceDelta, compute_boot_service_deltas,
    format_boot_profile_csv, parse_macos_boot_profile, parse_systemd_analyze_blame,
    parse_systemd_analyze_critical_chain, parse_systemd_analyze_summary, parse_systemd_duration_ms,
    parse_windows_boot_events_xml, profile_boot_time,
};
pub use camera_mic::{
    CameraMicSnapshot, MediaAccessProbe, MediaDeviceAccess, MediaDeviceKind,
    SystemMediaAccessProbe, parse_macos_media_access_output, parse_pactl_source_outputs,
    parse_pipewire_pw_dump_json, parse_windows_capability_access_json, sample_camera_mic,
    sample_camera_mic_with_probe,
};
pub use causal_forensics::{
    CausalEdge, CausalEdgeKind, CausalForensicsGraph, CausalForensicsInput, CausalNode,
    CausalNodeKind, CausalSpikeAttribution, ForensicsRemediationAction, TimestampedDirSnapshot,
    build_causal_forensics_graph, build_causal_forensics_graph_from_input,
};
pub use context_guard::{
    LowDiskAlert, SmartCareContextEvaluation, SmartCareDeferReason, SmartCareSchedulePolicy,
    evaluate_smart_care_context, evaluate_smart_care_context_pure, is_in_quiet_hours,
};
pub use ecmp::{
    ECMP_SINGLE_HOP_TCP_FALLBACK_TOOL, EcmpFlowPath, EcmpHopFlowSample, EcmpHopSummary,
    EcmpProbeConfig, EcmpProbeRunner, EcmpTracerouteReport, SystemEcmpProbeRunner,
    aggregate_ecmp_report, compute_rtt_jitter_ms, parse_mtr_output, parse_paris_traceroute_output,
    parse_traceroute_output, parse_tracert_output, render_rtt_sparkline_ascii, run_ecmp_traceroute,
    run_ecmp_traceroute_with_runner,
};
pub use error::MonitorError;
pub use export::{
    EXPORT_TOP_PROCESS_LIMIT, MonitorExportFormat, MonitorSnapshotExport, format_monitor_snapshot,
    format_monitor_snapshot_json, format_monitor_snapshot_markdown,
};
pub use forecast::{
    BuyDaysReclaimEstimate, DirGrowthCulprit, DiskForecastPoint, DiskForecastReport,
    ForecastConfidence, VolumeForecast, compute_disk_forecast,
    compute_disk_forecast_with_reclaim_map, estimate_buy_days,
};
pub use hardware::{
    BatteryHealth, BluetoothBatteryDevice, DiskSmartHealth, HardwareHealthSnapshot,
    SleepBlockerEntry, SmartAttributeStory, SmartDegradationVelocity, SmartErrorLogSummary,
    SmartExtendedDiagnostics, SmartHealthGrade, SmartPredictiveReport, SmartProtocol,
    SmartSelfTestRecord, SmartStoryReport, SmartTrendDelta, SsdTrimAndBenchmarkReport,
    UsbBridgeDiagnostic, apply_smart_trend_to_report, build_smart_story_report,
    compute_smart_degradation_velocity, compute_smart_trend, enrich_linux_battery_metrics,
    export_rma_diagnostic_bundle, grade_smart_report, parse_linux_battery_values,
    parse_linux_sysfs_bluetooth_batteries, parse_linux_systemd_inhibit,
    parse_linux_trim_sysfs_bytes, parse_linux_upower_bluetooth_batteries, parse_lsblk_discard_json,
    parse_macos_bluetooth_batteries_json, parse_macos_ioreg_battery,
    parse_macos_ioreg_bluetooth_batteries, parse_macos_pmset_assertions, parse_macos_trim_output,
    parse_nvme_smart_json, parse_smartctl_extended_json, parse_smartctl_json,
    parse_smartctl_predictive_json, parse_windows_bluetooth_batteries_json,
    parse_windows_fsutil_trim, parse_windows_powercfg_requests,
    predictive_report_to_history_record, probe_smart_extended_diagnostics,
    probe_ssd_trim_and_benchmark, render_rma_markdown, render_rma_pdf_bytes,
    sample_hardware_health, sample_sleep_blockers, sample_smart_predictive_reports,
    smartctl_extended_readonly_args,
};
pub use health::{
    BackupReadiness, HealthFactor, HealthGrade, SystemHealthScore, apply_backup_health_report,
    apply_smart_predictive_reports, compute_health_score, compute_health_score_with_backups,
    compute_health_score_with_hardware, compute_health_score_with_smart_reports,
};
pub use idle_containers::{
    ContainerProbeRunner, ContainerReclaimAction, ContainerReclaimOutcome, ContainerRuntimeKind,
    DEFAULT_IDLE_CONTAINER_MAX_CPU_PCT, DEFAULT_IDLE_CONTAINER_MIN_IDLE_SECS,
    DEFAULT_IDLE_CONTAINER_MIN_MEM_BYTES, IdleContainerCandidate, IdleContainerPolicy,
    IdleContainerReport, RunningContainerSample, SystemContainerProbeRunner,
    detect_idle_containers, parse_apple_container_list_json, parse_container_uptime_secs,
    parse_devpod_list_json, parse_docker_stats_and_ps, parse_human_mem_bytes,
    parse_orbstack_list_json, preview_reclaim_command, reclaim_idle_container_with_runner,
    scan_idle_containers, scan_idle_containers_with_runner, validate_container_id,
};
pub use junk_radar::{
    IoTracker, JunkReport, OsTimerCommandRunner, SnapshotOptions, TimerCommandRunner, TimerStatus,
    build_junk_report, capture_hot_dir_snapshots, capture_hot_dir_snapshots_with_options,
    collect_watch_candidates, install_radar_timer, radar_timer_status, uninstall_radar_timer,
};
pub use local_llm::{
    LiveLocalLlmSnapshot, LlmUnloadOutcome, LocalLlmCommandRunner, LocalLlmRuntimeKind,
    ResidentLlmModel, SystemLocalLlmCommandRunner, correlate_llm_processes,
    inspect_live_local_llms, inspect_live_local_llms_with, is_resident_model_idle,
    parse_docker_model_ps_output, parse_lms_ps_output, parse_ollama_ps_output,
    unload_local_llm_model, unload_local_llm_model_with_runner, validate_unload_model_name,
};
pub use mmdb::{
    GeoIpAsnInfo, MmdbMetadata, MmdbReader, discover_local_mmdb_paths, is_local_or_private_ip,
    is_public_ip, lookup_merged, normalize_ip_for_mmdb, parse_and_lookup_ip,
};
pub use network::{
    BandwidthCaptureMode, BandwidthRawSample, BandwidthSampler, DnsPostureAuditReport,
    DnsResolverAuditEntry, DnsTransportPosture, EnrichedRemoteEndpoint, LinuxSockTrafficRow,
    ListeningPortEntry, ListeningPortExposure, NETLINK_SOCK_DIAG_PROTO, NetlinkDiagChunkOutcome,
    NetlinkInetDiagEntry, NetworkConnectionGroup, NetworkGroupBy, ProcSocketEntry,
    ProcessBandwidthEntry, ProcessBandwidthSnapshot, ProcessSocketSummary, RemoteHostTraffic,
    SOCK_DIAG_BY_FAMILY, SocketConnectionRow, SocketInspectionSnapshot, SocketProtocol,
    SocketState, SystemTailscaleServeProbe, TailscaleServeExposure, TailscaleServeProbe,
    audit_dns_posture_from_config, audit_dns_posture_from_interfaces,
    build_bandwidth_samples_from_netlink_entries, build_listening_port_entries,
    build_netlink_inet_diag_request, build_socket_rows_from_netlink_entries,
    build_socket_summaries_from_netlink_entries, classify_listening_port_exposure,
    enrich_remote_endpoint, enrich_remote_host_traffic, enrich_socket_remote_endpoints,
    group_socket_connections, is_loopback_bind, parse_linux_cap_eff_has_net_raw,
    parse_linux_ss_tcp_info, parse_linux_tcp_info_bytes, parse_lsof_network_output,
    parse_lsof_socket_rows, parse_macos_nettop_csv, parse_netlink_inet_diag_messages,
    parse_proc_net_table, parse_remote_endpoint_host_port, parse_tailscale_serve_status_json,
    parse_windows_net_tcp_json, parse_windows_netstat_ano, parse_windows_netstat_ano_rows,
    sample_process_bandwidth, sample_process_network_connections,
    sample_process_network_connections_with_processes, sample_process_network_for_pids,
    sample_single_process_endpoints, sample_socket_inspection,
    sample_socket_inspection_with_processes, sample_tailscale_serve_exposures_with_probe,
};
pub use network_anomalies::{
    AlertSeverity, DEFAULT_LATENCY_TARGETS, LanNeighborEntry, NetworkAnomalyAlert,
    NetworkAnomalyDetector, NetworkAnomalyKind, NetworkInterfaceSummary, NetworkLatencySnapshot,
    WifiConnectionObservation, detect_silent_focus_mode, enrich_interfaces_with_counters,
    is_virtual_interface_name, parse_bsd_win_arp, parse_ip_neigh, parse_linux_ip_addr_and_route,
    parse_linux_iw_link, parse_linux_proc_arp, parse_macos_airport, parse_macos_ifconfig,
    parse_macos_route_default, parse_macos_scutil_dns, parse_macos_system_profiler_wifi,
    parse_nmcli_wifi, parse_resolv_conf_dns, parse_windows_net_ip_config_json,
    parse_windows_netsh_wlan, probe_network_latency, probe_network_latency_with,
    probe_network_latency_with_cancel, sample_lan_neighbors, sample_network_interfaces,
    sample_wifi_observations,
};
pub use network_intel::{
    NetworkAppRollupSummary, NetworkAsnRollupSummary, NetworkCountryRollupSummary,
    NetworkTimelineBucket, NetworkTimelineReport, ServicePortCatalog, ServicePortEntry,
    aggregate_network_timeline_records, build_flow_rollup_records_from_snapshot,
    build_network_timeline_summary,
};
pub use network_usage::{
    MAX_NETWORK_USAGE_DAYS, MAX_NETWORK_USAGE_FILE_BYTES, NETWORK_USAGE_SCHEMA_VERSION,
    NetworkUsageDayRecord, NetworkUsageExportFormat, NetworkUsageLedger, NetworkUsageResetSchedule,
    NetworkUsageSnapshot,
};
#[cfg(feature = "http-client")]
pub use otlp::{
    OtlpConfig, OtlpError, OtlpHeader, OtlpPushReceipt, build_otlp_export_payload,
    build_otlp_http_request, push_otlp_metrics,
};
pub use pcap::{
    LINKTYPE_ETHERNET, LINKTYPE_RAW, PCAP_DEFAULT_SNAPLEN, PCAP_MAGIC_LE, PCAP_VERSION_MAJOR,
    PCAP_VERSION_MINOR, PcapCaptureConfig, PcapInspectReport, PcapPacketSummary, PcapWriter,
    build_synthetic_ip_packet, export_bandwidth_snapshot_to_pcap, inspect_pcap_bytes,
    inspect_pcap_file,
};
pub use pool_care::{
    BtrfsDeviceStats, BtrfsFilesystemUsage, BtrfsScrubStatus, PoolCommandRunner, PoolHealthReport,
    PoolKind, PoolStatus, SnapshotRetentionAdvisory, StoragePoolInfo, SystemPoolCommandRunner,
    ZfsArcStats, ZfsSnapshotRow, ZpoolListEntry, ZpoolStatusEntry, inspect_storage_pools,
    inspect_storage_pools_with, inspect_storage_pools_with_at, parse_btrfs_device_stats,
    parse_btrfs_filesystem_usage_b, parse_btrfs_mounts, parse_btrfs_scrub_status,
    parse_zfs_arcstats, parse_zfs_list_hp, parse_zpool_list_hp, parse_zpool_status,
};
pub use probalance::{
    DEFAULT_BACKGROUND_COMPILER_NAMES, ProBalancePassReport, ProBalancePolicy,
    ProBalanceRestraintCandidate, ProBalanceRestraintOutcome, ProBalanceTracker,
    evaluate_probalance_candidates, evaluate_probalance_candidates_at,
    is_background_compiler_or_indexer, run_probalance_pass,
};
pub use prometheus::{
    IntoPrometheusRender, MAX_PROMETHEUS_REQUEST_BYTES, PrometheusExtendedSnapshot,
    PrometheusMetricsSnapshot, PrometheusServerConfig, PrometheusSnapshotRef, ZeroizingString,
    normalize_prometheus_bind, render_prometheus_metrics, render_prometheus_metrics_extended,
    serve_prometheus_metrics, serve_prometheus_metrics_on_listener,
    serve_prometheus_metrics_on_listener_with_config, serve_prometheus_metrics_with_config,
};
pub use resources::{
    CompactProcessSample, CoreClusterKind, DiskStats, EnergyImpactTier,
    MAX_INTERNED_PROCESS_NAME_BYTES, MAX_INTERNED_PROCESS_NAMES, MAX_PROCESS_REPLAY_RING_BYTES,
    MemoryComposition, ProcessDetailSnapshot, ProcessEnergyImpact, ProcessEnergyInput,
    ProcessNameInterner, ProcessReplayRingBuffer, ProcessTreeRow, ProcessTreeSort,
    ProcessTreeSortBy, ProcessTreeSortDir, ResolvedProcessReplaySnapshot, ResolvedReplayProcess,
    ResourceMonitor, ResourceRefreshStats, ResourceSampleCadence, ResourceSnapshot,
    SystemHardwareSpec, TELEMETRY_RING_CAPACITY, TelemetryRingSample, TopProcessEntry,
    VmPagingCounters, build_process_tree, compute_process_energy_impacts,
    compute_process_energy_score, compute_vm_paging_rates, enrich_top_processes_with_bandwidth,
    inspect_process_detail, parse_linux_cpu_clusters, parse_linux_meminfo_composition,
    parse_linux_proc_status_threads, parse_linux_vmstat_paging, parse_macos_perflevel_clusters,
    parse_macos_vm_stat_composition, parse_windows_memory_composition,
};
pub use sensors::{
    AppleSiliconSensors, DeepSensorsSnapshot, FanSensorReading, GpuDeviceTelemetry,
    LinuxHwmonGpuTelemetry, LinuxPsiMetrics, NpuTelemetry, ParsedDrmFdinfo, PdhGpuEngineInstance,
    PdhGpuUtilizationSummary, ProcessGpuUsage, PsiMetricLine, PsiResourceMetrics,
    ThermalSensorReading, ThermalThrottleState, aggregate_pdh_gpu_utilization,
    build_macos_ane_npu_telemetry, build_windows_npu_from_pdh, decode_smc_numeric_bytes,
    detect_macos_fanless_hint, merge_nvidia_smi_into_gpus, parse_amd_pp_dpm_active_mhz,
    parse_linux_accel_npu_sysfs, parse_linux_fdinfo_drm, parse_linux_hwmon_fan_reading,
    parse_linux_proc_status_ctxt_switches, parse_linux_psi_file,
    parse_linux_thermal_throttle_counts, parse_macos_ioreg_apple_silicon, parse_macos_ioreg_fans,
    parse_macos_memory_pressure, parse_macos_thermal_pressure, parse_nvidia_smi_compute_apps_csv,
    parse_nvidia_smi_gpu_csv, parse_pdh_gpu_engine_instance, parse_windows_fan_cim_json,
    parse_windows_thermal_zone_json, sample_deep_sensors,
};
pub use sentinel::{
    PersistenceEntryObservation, PersistenceLocationKind, PersistenceProbe, PersistenceWriteEvent,
    SentinelCandidate, SentinelStatus, SentinelTriggerKind, classify_persistence_path,
    classify_sentinel_fs_event, default_sentinel_watch_paths, diff_persistence_snapshots,
    evaluate_persistence_watchdog_with_probe, existing_sentinel_watch_paths,
    install_sentinel_service, run_sentinel_watcher, run_sentinel_watcher_with_ready,
    send_sentinel_notification, sentinel_service_status, uninstall_sentinel_service,
};
pub use triggers::{
    ALLOWED_TRIGGER_HOOK_PRESETS, TriggerActionKind, TriggerAlertEvent, TriggerComparator,
    TriggerEvaluationContext, TriggerEvaluator, TriggerMetric, ValidatedTriggerHook,
    default_idle_llm_vram_trigger_rule, default_public_ip_trigger_rule,
    execute_validated_trigger_hook, validate_trigger_hook_target,
};
