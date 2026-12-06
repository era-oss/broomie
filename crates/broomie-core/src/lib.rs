//! UI-agnostic async engine, [`SafetyGuard`], configuration, and `CoreCommand`/`CoreEvent` bus.

pub mod agents_catalog;
pub mod autostart;
pub mod config;
pub mod daemon;
pub mod diagnostics;
pub mod engine;
pub mod error;
pub mod events;
pub mod hidden_insights;
pub mod hygiene;
pub mod media_cache;
pub mod optimizer;
pub mod plan;
pub mod process_quit;
mod recovery_bridge;
pub mod safety;
pub mod sentinel;
pub mod slim;
pub mod smart_care;
pub mod touchid;
pub mod update;
pub mod update_install;
pub mod upgrade;

pub use agents_catalog::{
    ResolvedSupportedAgent, SupportedAgentCapability, SupportedAgentCategory,
    SupportedAgentLiveStatus, SupportedAgentsDirectory, SupportedCodingAgent,
    resolve_supported_coding_agents, supported_coding_agents_catalog,
};
#[cfg(target_os = "windows")]
pub use autostart::NativeWindowsRunKeyStore;
pub use autostart::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, WindowsRunKeyStore, autostart_status,
    autostart_status_for_os, build_linux_xdg_desktop_entry, build_macos_launch_agent_plist,
    build_windows_run_command, parse_linux_xdg_desktop_entry, parse_macos_launch_agent_plist,
    parse_windows_run_command, resolve_autostart_command, set_autostart, set_autostart_for_os,
};
pub use broomie_analyzer as analyzer;
pub use broomie_cleaners as cleaners;
pub use broomie_monitor as monitor;
pub use broomie_platform as platform;
pub use broomie_recovery as recovery;
pub use broomie_storage as storage;

pub use config::{
    BroomieConfig, DEFAULT_DEV_CACHE_SWEEP_INTERVAL_HOURS, DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS,
    DEV_CACHE_SWEEP_PROFILE_NAME, DeletionMode, ElevationPreference, HYGIENE_CADENCE_HOURS,
    HygieneProfile, IconSet, Language, ScanProfile, ThemeKind, default_dev_cache_sweep_profile,
    default_hygiene_profiles,
};
pub use daemon::{
    BROOMIE_DAEMON_CHILD_ENV, BROOMIE_DAEMON_SOCKET_ENV, BROOMIE_NO_DAEMON_ENV, BackgroundJobInfo,
    BackgroundJobState, CORE_BUILD_FINGERPRINT, ClientFrame, ClientKind, DAEMON_PROTOCOL_VERSION,
    DEFAULT_DAEMON_IDLE_TIMEOUT_SECS, DaemonClientConfig, DaemonCoreBackend, DaemonEndpoint,
    DaemonLock, DaemonServer, DaemonServerConfig, DaemonStatusInfo, DaemonUpdatePrepOutcome,
    MAX_DAEMON_FRAME_BYTES, RecoveryTimings, ServerFrame, build_id, connect_existing,
    connect_or_fallback, connect_or_spawn, daemon_protocol_schema, ensure_daemon_pid_stopped,
    ensure_secure_socket_dir, force_stop_running_daemon, init_startup_exe,
    is_idempotent_retryable_command, prepare_daemon_for_self_update, resolve_daemon_endpoint,
    resolve_daemon_spawn_exe, resolve_daemon_spawn_exe_with, spawn_detached_daemon, startup_exe,
};
pub use diagnostics::{
    DEFAULT_DIAGNOSTIC_CAPACITY, DiagnosticCounts, DiagnosticEntry, DiagnosticLevel,
    DiagnosticLogStore, DiagnosticOrigin, TracingDiagnosticLayer, clear_persisted_logs,
    diagnostics_state_path, format_bug_report, global_diagnostics, load_logs_cleared_after,
    read_recent_log_file, read_recent_log_file_after, record_diagnostic, save_logs_cleared_after,
};
#[cfg(any(test, feature = "test-support"))]
pub use engine::MockCoreBackend;
pub use engine::{RealCoreBackend, parse_virustotal_file_json};
pub use error::{BroomieError, SafetyError, is_daemon_busy_error_message};
pub use events::{
    BackendMode, BackendRuntimeInfo, CleanItemOutcome, CleanSummary, CoreBackend, CoreCommand,
    CoreEvent, DaemonControl, DevInfraInventory, RecoverySessionSummary, ScanSummary,
    VirusTotalHashVerdict,
};
pub use hidden_insights::{
    HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult, HiddenSpaceInsightGuidance,
    HiddenSpaceInsightPlan, classify_hidden_space_insight,
};
pub use hygiene::{
    DevCacheSweepCliStep, DevCacheSweepPlan, DevCacheSweepStepInfo, HygieneCliRunner,
    HygieneRunRecord, OsHygieneCliRunner, build_dev_cache_sweep_plan, estimate_next_run_rfc3339,
    hygiene_timer_status, hygiene_timer_status_with_live_query, hygiene_timer_status_with_runner,
    inspect_dev_cache_sweep_steps, inspect_dev_cache_sweep_steps_with_runner,
    install_hygiene_timer, install_hygiene_timer_with_runner, load_hygiene_run,
    parse_schtasks_query_list, parse_systemd_show_output, record_hygiene_run,
    render_launchd_hygiene_plist, render_schtasks_hygiene_args, render_systemd_hygiene_service,
    render_systemd_hygiene_timer, select_hygiene_items, uninstall_hygiene_timer,
    uninstall_hygiene_timer_with_runner, validate_hygiene_profile_name,
};
pub use media_cache::StorageMediaHashCache;
pub use optimizer::{
    BTRFS_RESIZE_SLACK_THRESHOLD_BYTES, BtrfsMountInfo, BtrfsUsageMetrics, LuksDiscardFinding,
    OptimizationAction, OptimizationApplyResult, OptimizationCategory, OptimizationOutcome,
    OptimizationRecommendation, OptimizationRegistry, OptimizationReport, OptimizationRisk,
    OptimizationRule, OptimizationSeverity, OptimizationSummary, OptimizeContext, OversizedMacosDb,
    PaccacheDryRunSummary, build_paccache_recommendations, build_vm_disk_compaction_recommendation,
    build_wsl_vhdx_recommendation, evaluate_btrfs_health_balance, evaluate_btrfs_metadata_balance,
    evaluate_btrfs_resize_max, evaluate_btrfs_snapshot_advisory,
    evaluate_btrfs_snapshot_advisory_with_audit, evaluate_hardware_health_recommendation,
    parse_btrfs_usage_metadata, parse_fstrim_verbose_summary, parse_paccache_dry_run_output,
    parse_wslconfig_sparse_vhd, probe_paccache_dry_run_preview,
};
pub use plan::{CLEANUP_PLAN_VERSION, CleanupPlan, build_cleanup_plan, verify_cleanup_plan};
pub use process_quit::{
    ActiveCleanBlockersReport, BlockingProcessGroup, BlockingProcessInstance, BlockingProcessKind,
    DEFAULT_QUIT_GRACE_TIMEOUT, QuitBlockingReport, QuitProcessTarget,
    inspect_active_clean_blockers, quit_blocking_processes,
};
pub use safety::{
    BasketItemRiskReport, SafetyGuard, clean_item_from_basket_item, clean_item_from_duplicate_path,
    clean_item_from_hygiene_path, clean_item_from_large_file, clean_item_from_remnant,
    write_clean_report_ledger,
};
pub use sentinel::{handle_sentinel_candidate, handle_sentinel_candidate_with_profile};
pub use slim::{
    CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, CPU_TYPE_POWERPC, CPU_TYPE_POWERPC64,
    CPU_TYPE_X86, CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64, MachoSliceInfo, SlimCandidate,
    SlimExecutionOutcome, SlimExecutionPlan, build_slim_execution_plan,
    execute_bundle_slim_with_runner, parse_macho_fat_slices, parse_macho_fat_slices_with_file_len,
    reclaimable_x86_64_bytes, scan_universal_apps, slim_binary_command_plan,
    slim_verification_description, slim_verify_codesign_command,
};
pub use smart_care::{SmartCareApplyResult, SmartCareReport, filter_smart_care_safe_items};
pub use touchid::{
    TouchIdStatus, build_touchid_elevation_plan, inspect_touchid_status, inspect_touchid_status_at,
    parse_pam_tid_enabled, render_sudo_local_with_tid,
};
pub use update::{
    BROOMIE_NO_UPDATE_CHECK_ENV, DEFAULT_UPDATE_REPO, InstallPackaging, ReleaseAsset, Sha256Hasher,
    UPDATE_CHECK_INTERVAL_SECS, UpdateApplyResult, UpdateCheckInfo, UpdateCheckResult,
    UpdatePackage, apply_github_release_update, apply_github_release_update_for_package,
    atomic_swap_binary_with_rollback, atomic_swap_file_from_path, check_github_release,
    check_github_release_cached, check_github_release_for_package, detect_install_packaging,
    detect_install_packaging_with, extract_binary_from_archive_bytes, host_dist_target_triple,
    is_newer_version, load_cached_update_check, parse_github_release_json,
    parse_github_release_json_for_package, parse_semver_triple, parse_sha256_checksum,
    save_cached_update_check, sha256_hex, sha256_hex_matches, strip_v_prefix,
    update_check_cache_path, verify_sha256_bytes,
};
pub use update_install::{
    SelfUpdateRequest, UpdateInstallPlan, UpdateInstallTarget, UpdateMethod, UpdateProgress,
    UpdateStage, detect_update_install_target, detect_update_install_target_with,
    detect_update_install_target_with_probe, plan_update_install, run_self_update,
    spawn_relaunch_after_exit,
};
pub use upgrade::{
    PreUpgradeSnapshotOutcome, UniversalUpgradeApplyResult, UpgradeItemExecOutcome,
    execute_universal_upgrade_plan, execute_universal_upgrade_plan_with_runner,
    try_create_pre_upgrade_snapshot, try_create_pre_upgrade_snapshot_with_runner,
};
