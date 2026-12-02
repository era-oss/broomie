//! Real-time resource telemetry, coding agent zombie reaper, and Junk Radar.

pub mod agents;
pub mod error;
pub mod health;
pub mod junk_radar;
pub mod resources;

pub use agents::{
    AgentNode, AgentReaper, AgentRole, AgentSignatures, AgentState, AgentTreeSnapshot,
    ClassifierThresholds, ReapAction, ReapReport, scan_agent_tree,
};
pub use error::MonitorError;
pub use health::{HealthFactor, HealthGrade, SystemHealthScore, compute_health_score};
pub use junk_radar::{
    IoTracker, JunkReport, OsTimerCommandRunner, TimerCommandRunner, TimerStatus,
    build_junk_report, capture_hot_dir_snapshots, install_radar_timer, radar_timer_status,
    uninstall_radar_timer,
};
pub use resources::{DiskStats, ResourceMonitor, ResourceSnapshot, TopProcessEntry};
