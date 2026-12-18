//! Cross-platform on-demand daemon engine, IPC protocol, transport hardening,
//! and background job management for Broomie.

pub mod client;
pub mod protocol;
pub mod pubsub;
pub mod server;
pub mod transport;

use std::path::PathBuf;
use std::sync::OnceLock;

pub use client::{
    DaemonClientConfig, DaemonCoreBackend, DaemonUpdatePrepOutcome, GuiDaemonQuitAction,
    RecoveryTimings, check_daemon_busy_for_self_update, connect_existing, connect_gui_or_fallback,
    connect_or_fallback, connect_or_spawn, ensure_daemon_pid_stopped,
    evaluate_gui_daemon_teardown_policy, force_stop_running_daemon,
    forward_stuck_loop_alerts_to_daemon, is_idempotent_retryable_command,
    prepare_daemon_for_self_update, resolve_daemon_spawn_exe, resolve_daemon_spawn_exe_with,
    shutdown_gui_managed_daemon_on_quit,
};
pub use protocol::{
    AGENT_BURN_DEFAULT_5H_QUOTA_USD, AgentBurnSnapshot, BackgroundJobInfo, BackgroundJobState,
    BurnThreshold, ClientFrame, ClientKind, DAEMON_PROTOCOL_VERSION, DaemonEvent, DaemonPushEvent,
    DaemonStatusInfo, DaemonTopic, DaemonTopicSet, MAX_DAEMON_FRAME_BYTES,
    MAX_PENDING_UPDATE_SAMPLE_NAMES, SafeNdjsonEnvelope, ServerFrame, daemon_protocol_schema,
    extract_safe_ndjson_envelope,
};
pub use pubsub::{
    DAEMON_EVENT_BUS_CAPACITY, DaemonEventBus, DaemonEventEnvelope, is_safe_update,
    pending_safe_updates_event, resource_tick_event, smart_grade_label,
};
pub use server::{DaemonServer, DaemonServerConfig};
pub use transport::{
    DaemonEndpoint, DaemonLock, ensure_secure_socket_dir, resolve_daemon_endpoint,
    spawn_detached_daemon, spawn_detached_daemon_with_headless,
};

/// Environment variable disabling daemon auto-connect/auto-spawn (`1` / `true`).
pub const BROOMIE_NO_DAEMON_ENV: &str = "BROOMIE_NO_DAEMON";
/// Environment variable overriding the daemon IPC socket or named pipe path.
pub const BROOMIE_DAEMON_SOCKET_ENV: &str = "BROOMIE_DAEMON_SOCKET";
/// Environment variable set on spawned daemon child processes to prevent recursive auto-spawn.
pub const BROOMIE_DAEMON_CHILD_ENV: &str = "BROOMIE_DAEMON_CHILD";
/// Internal GUI entrypoint that runs the daemon without creating a window.
pub const GUI_DAEMON_CHILD_ARG: &str = "--broomie-daemon-child";
/// Default idle timeout (seconds) before an on-demand daemon exits.
pub const DEFAULT_DAEMON_IDLE_TIMEOUT_SECS: u64 = 300;

static STARTUP_EXE: OnceLock<PathBuf> = OnceLock::new();

/// Shared build fingerprint computed by `build.rs` from `CARGO_PKG_VERSION`,
/// `DAEMON_PROTOCOL_VERSION`, and the `broomie-core` source tree.
pub const CORE_BUILD_FINGERPRINT: &str = env!("BROOMIE_CORE_BUILD_FINGERPRINT");

/// Captures and caches the current executable path once at startup.
///
/// Calling this early ensures daemon spawning continues to resolve the binary path even if
/// the executable on disk is replaced during an update (e.g. `/proc/self/exe (deleted)`).
pub fn init_startup_exe() -> PathBuf {
    startup_exe()
}

/// Returns the cached executable path captured via [`init_startup_exe`] (or `std::env::current_exe()`).
pub fn startup_exe() -> PathBuf {
    STARTUP_EXE
        .get_or_init(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("broomie")))
        .clone()
}

/// Returns the shared `broomie-core` build fingerprint.
///
/// Because `broomie` and `broomie-gui` link the same `broomie-core` crate built from the
/// same workspace sources, both binaries report an identical `build_id()`, eliminating false
/// `DaemonBuildMismatch` errors while still triggering daemon reload whenever `broomie-core`
/// sources, protocol version, or package version change.
pub fn build_id() -> &'static str {
    CORE_BUILD_FINGERPRINT
}
