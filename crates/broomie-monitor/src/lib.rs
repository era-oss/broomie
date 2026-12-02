//! Real-time resource telemetry, coding agent zombie reaper, and Junk Radar.

pub mod agents;
mod cmd;
pub mod error;
pub mod hardware;
pub mod health;
pub mod junk_radar;
pub mod network;
pub mod resources;

pub use agents::{
    AgentNode, AgentReaper, AgentRole, AgentSignatures, AgentState, AgentTreeSnapshot,
    ClassifierThresholds, ReapAction, ReapReport, scan_agent_tree,
};
pub use error::MonitorError;
pub use hardware::{
    BatteryHealth, DiskSmartHealth, HardwareHealthSnapshot, parse_linux_battery_values,
    parse_macos_ioreg_battery, parse_nvme_smart_json, parse_smartctl_json, sample_hardware_health,
};
pub use health::{
    HealthFactor, HealthGrade, SystemHealthScore, compute_health_score,
    compute_health_score_with_hardware,
};
pub use junk_radar::{
    IoTracker, JunkReport, OsTimerCommandRunner, TimerCommandRunner, TimerStatus,
    build_junk_report, capture_hot_dir_snapshots, install_radar_timer, radar_timer_status,
    uninstall_radar_timer,
};
pub use network::{
    ProcSocketEntry, ProcessSocketSummary, SocketProtocol, SocketState, parse_lsof_network_output,
    parse_proc_net_table, parse_windows_netstat_ano, sample_process_network_connections,
};
pub use resources::{DiskStats, ResourceMonitor, ResourceSnapshot, TopProcessEntry};
