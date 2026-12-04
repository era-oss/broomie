//! Real-time resource telemetry, coding agent zombie reaper, and Junk Radar.

pub mod agents;
pub mod boot_profile;
mod cmd;
pub mod context_guard;
pub mod error;
pub mod hardware;
pub mod health;
pub mod junk_radar;
pub mod network;
pub mod resources;
pub mod sensors;
pub mod sentinel;

pub use agents::{
    AgentNode, AgentReaper, AgentRole, AgentSignatures, AgentState, AgentTreeSnapshot,
    ClassifierThresholds, DuplicateMcpAlert, HarnessSignature, HelperSignature, ReapAction,
    ReapReport, scan_agent_tree,
};
pub use boot_profile::{
    BootPhaseKind, BootPhaseSpan, BootProfileReport, parse_macos_boot_profile,
    parse_systemd_analyze_blame, parse_systemd_analyze_critical_chain,
    parse_systemd_analyze_summary, parse_systemd_duration_ms, parse_windows_boot_events_xml,
    profile_boot_time,
};
pub use context_guard::{
    LowDiskAlert, SmartCareContextEvaluation, SmartCareDeferReason, SmartCareSchedulePolicy,
    evaluate_smart_care_context, evaluate_smart_care_context_pure, is_in_quiet_hours,
};
pub use error::MonitorError;
pub use hardware::{
    BatteryHealth, DiskSmartHealth, HardwareHealthSnapshot, SmartHealthGrade,
    SmartPredictiveReport, SmartProtocol, SmartTrendDelta, apply_smart_trend_to_report,
    compute_smart_trend, grade_smart_report, parse_linux_battery_values, parse_macos_ioreg_battery,
    parse_nvme_smart_json, parse_smartctl_json, parse_smartctl_predictive_json,
    sample_hardware_health, sample_smart_predictive_reports,
};
pub use health::{
    HealthFactor, HealthGrade, SystemHealthScore, apply_smart_predictive_reports,
    compute_health_score, compute_health_score_with_hardware,
    compute_health_score_with_smart_reports,
};
pub use junk_radar::{
    IoTracker, JunkReport, OsTimerCommandRunner, TimerCommandRunner, TimerStatus,
    build_junk_report, capture_hot_dir_snapshots, install_radar_timer, radar_timer_status,
    uninstall_radar_timer,
};
pub use network::{
    BandwidthCaptureMode, BandwidthRawSample, BandwidthSampler, LinuxSockTrafficRow,
    ProcSocketEntry, ProcessBandwidthEntry, ProcessBandwidthSnapshot, ProcessSocketSummary,
    RemoteHostTraffic, SocketProtocol, SocketState, parse_linux_cap_eff_has_net_raw,
    parse_linux_ss_tcp_info, parse_lsof_network_output, parse_macos_nettop_csv,
    parse_proc_net_table, parse_windows_net_tcp_json, parse_windows_netstat_ano,
    sample_process_bandwidth, sample_process_network_connections,
};
pub use resources::{DiskStats, ResourceMonitor, ResourceSnapshot, TopProcessEntry};
pub use sensors::{
    AppleSiliconSensors, DeepSensorsSnapshot, GpuDeviceTelemetry, LinuxPsiMetrics, ParsedDrmFdinfo,
    ProcessGpuUsage, PsiMetricLine, PsiResourceMetrics, ThermalSensorReading,
    parse_linux_fdinfo_drm, parse_linux_psi_file, parse_macos_ioreg_apple_silicon,
    parse_macos_memory_pressure, sample_deep_sensors,
};
pub use sentinel::{
    SentinelCandidate, SentinelStatus, SentinelTriggerKind, classify_sentinel_fs_event,
    default_sentinel_watch_paths, existing_sentinel_watch_paths, install_sentinel_service,
    run_sentinel_watcher, send_sentinel_notification, sentinel_service_status,
    uninstall_sentinel_service,
};
