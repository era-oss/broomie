//! Opt-in minimal-privilege helper daemon and client for `broomie`.
//!
//! Strictly enforces:
//! - Zero destructive file RPCs and zero arbitrary shell execution.
//! - Pre-parse peer identity verification (`SO_PEERCRED` / `LOCAL_PEERCRED` on Unix,
//!   explicit user-SID SDDL + client token verification on Windows Named Pipes).
//! - Hard RPC bounds (`MAX_HELPER_FRAME_BYTES`, `MAX_EBPF_EVENTS_PER_CALL`,
//!   `MAX_EBPF_TIMEOUT_MS`, `MAX_LOCK_TARGET_PATHS`).
//! - Pure-Rust Linux CO-RE eBPF capability/bytecode probe with clean `UserSpaceFallback`.
//! - Strictly non-boost `AdjustPrioritySafe` guardrails.
//! - Isolation from `broomie-mcp` (never imported or invoked by MCP).

pub mod client;
pub mod ebpf;
pub mod locks;
pub mod peer_auth;
pub mod priority;
pub mod protocol;
pub mod sensors;
pub mod server;
pub mod templates;

pub use client::HelperClient;
pub use ebpf::{EbpfBytecodeVerifier, EbpfCapabilityReport, probe_ebpf_support};
pub use peer_auth::{
    build_helper_pipe_sddl, resolve_helper_socket_endpoint, validate_helper_socket_override,
};
pub use priority::{
    SoftCoreRestraintMode, SoftCoreRestraintPlan, parse_linux_efficiency_core_ids,
    plan_soft_ecore_restraint,
};
pub use protocol::{
    BROOMIE_HELPER_SOCKET_ENV, EbpfEventFilter, EbpfEventKind, EbpfProbeMode, EbpfRuntimeEvent,
    HELPER_PROTOCOL_VERSION, HelperCapabilities, HelperError, HelperRejectCode, HelperRequest,
    HelperResponse, LockAccessMode, MAX_EBPF_EVENTS_PER_CALL, MAX_EBPF_TIMEOUT_MS,
    MAX_HELPER_FRAME_BYTES, MAX_LOCK_TARGET_PATHS, PrivilegedSensorReading, SafeIoPriority,
    SensorKind, SystemFileLock,
};
pub use server::{HelperServer, HelperServerConfig};
pub use templates::{
    MACOS_HELPER_LABEL, MacosSmAppServicePlan, SYSTEMD_HELPER_UNIT_NAME,
    WINDOWS_HELPER_SERVICE_NAME, WindowsHelperServicePlan, render_macos_launchd_plist,
    render_macos_sm_app_service_plan, render_systemd_unit, render_windows_service_install_plan,
};
