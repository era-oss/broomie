//! UI-agnostic async engine, [`SafetyGuard`], configuration, and `CoreCommand`/`CoreEvent` bus.

pub mod agent_ingest;
pub mod agents_catalog;
pub mod autostart;
pub mod backup_drill;
pub mod ci_clean;
pub mod config;
pub mod daemon;
pub mod dataset_catalog;
pub mod diagnostics;
pub mod engine;
pub mod error;
pub mod events;
pub mod explainer;
pub mod hidden_insights;
pub mod homebrew_zap;
pub mod hygiene;
pub mod llm;
pub mod macos_signing;
pub mod mcp_guard;
pub mod mcp_install;
pub mod media_cache;
pub mod menubar_stats;
pub mod optimizer;
pub mod plan;
pub mod policy_code;
pub mod policy_envelope;
pub mod pre_mutation;
pub mod process_quit;
pub mod proposal;
mod recovery_bridge;
pub mod remote_upgrade;
pub mod safety;
pub mod script_emit;
pub mod secret_redact;
pub mod sentinel;
pub mod sleep_mode;
pub mod slim;
pub mod smart_care;
pub mod touchid;
pub mod ui_model;
pub mod update;
pub mod update_handoff;
pub mod update_install;
pub mod update_sig;
pub mod upgrade;

pub use agent_ingest::{
    AgentIngestReport, AgentIngestServerConfig, AgentIngestSessionSummary, ContextSaturationLevel,
    DEFAULT_AGENT_INGEST_HOST, DEFAULT_AGENT_INGEST_PORT, IngestBatchOutcome,
    MAX_AGENT_INGEST_BODY_BYTES, RepoBranchAttribution, StuckLoopAlert, StuckLoopDetectorConfig,
    StuckLoopSafeAction, build_agent_ingest_report, ingest_hook_event_json,
    ingest_otlp_traces_json, parse_loopback_bind_spec, serve_agent_ingest,
    serve_agent_ingest_on_listener, validate_loopback_bind,
};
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
pub use backup_drill::{
    BackupDrillCommandRunner, BackupDrillReport, BackupDrillRequest, BackupDrillSampleSelection,
    BackupDrillToolKind, SystemBackupDrillRunner, run_backup_drill_with_runner,
    select_drill_samples,
};
pub use broomie_analyzer as analyzer;
pub use broomie_cleaners as cleaners;
pub use broomie_monitor as monitor;
pub use broomie_platform as platform;
pub use broomie_recovery as recovery;
pub use broomie_storage as storage;
pub use ci_clean::{
    CiCleanReport, CiCleanRequest, CiCleanedItem, format_github_step_summary,
    query_mount_free_bytes, resolve_ci_categories, run_ci_clean_with,
};

pub use broomie_monitor::{
    MonitorExportFormat, MonitorSnapshotExport, NetworkLatencySnapshot, NetworkUsageDayRecord,
    NetworkUsageExportFormat, NetworkUsageResetSchedule, NetworkUsageSnapshot,
    ProcessDetailSnapshot,
};
pub use broomie_platform::permissions::SystemPermissionsSnapshot;
pub use broomie_recovery::{
    PreMutationRollbackResult, PreMutationSnapshotProvider, SnapshotPruneReport, SnapshotRef,
};
pub use config::{
    BroomieConfig, CustomDiskActionHook, DEFAULT_DEV_CACHE_SWEEP_INTERVAL_HOURS,
    DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS, DEV_CACHE_SWEEP_PROFILE_NAME, DeletionMode,
    ElevationPreference, HYGIENE_CADENCE_HOURS, HYGIENE_DEFAULT_RUN_HOUR,
    HYGIENE_DEFAULT_RUN_WEEKDAY, HYGIENE_SCHEDULE_CATEGORIES, HygieneProfile, IconSet,
    KEYCHAIN_ACCOUNT_OTLP_AUTH_TOKEN, KEYCHAIN_ACCOUNT_PROMETHEUS_BEARER, Language,
    MediaSelectionLearningConfig, OnboardingPersona, OtlpDaemonConfig, PrometheusDaemonConfig,
    ScanProfile, ThemeKind, UiMode, default_dev_cache_sweep_profile, default_hygiene_profiles,
    detect_system_language, is_hygiene_schedule_category, normalize_hygiene_categories,
};
pub use daemon::{
    AGENT_BURN_DEFAULT_5H_QUOTA_USD, AgentBurnSnapshot, BROOMIE_DAEMON_CHILD_ENV,
    BROOMIE_DAEMON_SOCKET_ENV, BROOMIE_NO_DAEMON_ENV, BackgroundJobInfo, BackgroundJobState,
    BurnThreshold, CORE_BUILD_FINGERPRINT, ClientFrame, ClientKind, DAEMON_EVENT_BUS_CAPACITY,
    DAEMON_PROTOCOL_VERSION, DEFAULT_DAEMON_IDLE_TIMEOUT_SECS, DaemonClientConfig,
    DaemonCoreBackend, DaemonEndpoint, DaemonEvent, DaemonEventBus, DaemonEventEnvelope,
    DaemonLock, DaemonPushEvent, DaemonServer, DaemonServerConfig, DaemonStatusInfo, DaemonTopic,
    DaemonTopicSet, DaemonUpdatePrepOutcome, GuiDaemonQuitAction, MAX_DAEMON_FRAME_BYTES,
    MAX_PENDING_UPDATE_SAMPLE_NAMES, RecoveryTimings, SafeNdjsonEnvelope, ServerFrame, build_id,
    check_daemon_busy_for_self_update, connect_existing, connect_or_fallback, connect_or_spawn,
    daemon_protocol_schema, ensure_daemon_pid_stopped, ensure_secure_socket_dir,
    evaluate_gui_daemon_teardown_policy, extract_safe_ndjson_envelope, force_stop_running_daemon,
    init_startup_exe, is_idempotent_retryable_command, is_safe_update, pending_safe_updates_event,
    prepare_daemon_for_self_update, resolve_daemon_endpoint, resolve_daemon_spawn_exe,
    resolve_daemon_spawn_exe_with, resource_tick_event, shutdown_gui_managed_daemon_on_quit,
    smart_grade_label, spawn_detached_daemon, spawn_detached_daemon_with_headless, startup_exe,
};
pub use dataset_catalog::{
    CuratedDatasetCatalogEntry, curated_dataset_catalog, find_curated_dataset_entry,
    verify_signed_dataset_payload,
};
pub use diagnostics::{
    BreadcrumbKind, BreadcrumbStore, CLEAN_FAILED_ERROR_CODE, DEFAULT_BREADCRUMB_CAPACITY,
    DEFAULT_DIAGNOSTIC_CAPACITY, DEFAULT_LOG_ROTATE_BYTES, DiagnosticBreadcrumb,
    DiagnosticCategory, DiagnosticCounts, DiagnosticEntry, DiagnosticEnvironment, DiagnosticLevel,
    DiagnosticLogStore, DiagnosticOrigin, ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE,
    MAX_SAVED_DIAGNOSTIC_REPORTS, SuppressBenignUpstreamLayer, TracingDiagnosticLayer,
    classify_clean_outcome_error, clear_persisted_logs, current_build_target, current_git_sha,
    current_session_id, diagnostic_reports_dir, diagnostics_state_path, format_bug_report,
    format_bug_report_with_env, format_bundle_report, global_breadcrumbs, global_diagnostics,
    infer_diagnostic_category, init_process_session, install_diagnostic_panic_hook,
    is_benign_upstream_diagnostic, is_resolved_historical_schema_warning,
    is_retired_persisted_warning, load_logs_cleared_after, read_recent_log_file,
    read_recent_log_file_after, record_breadcrumb, record_diagnostic, redact_diagnostic_text,
    rotate_log_file_if_oversized, save_diagnostic_report_to_dir, save_logs_cleared_after,
    scrub_secret_value,
};
#[cfg(any(test, feature = "test-support"))]
pub use engine::MockCoreBackend;
pub use engine::flight_recorder::{
    capture_pre_session_flight_checkpoint, sandbox_capability_from_mcp_profile,
};
pub use engine::{RealCoreBackend, app_uninstall_item_preview, parse_virustotal_file_json};
pub use error::{BroomieError, SafetyError, is_daemon_busy_error_message};
pub use events::{
    AccessClass, AgentFlightSessionSummary, AiModelsVramReport, AutomationEvent, BackendMode,
    BackendRuntimeInfo, CleanItemOutcome, CleanSummary, CommandDomain, CommandPolicy,
    CommunityRulePackSyncReport, CoreBackend, CoreCommand, CoreEvent, DaemonControl,
    DatasetPackKind, DatasetStatusEntry, DevInfraInventory, FleetImportReport, FleetImportSource,
    FlightRewindReport, HelperEbpfMode, HelperServiceCapabilities, HelperServiceStatus,
    MAX_AUTOMATION_TIMELINE_LEN, RecoverySessionSummary, ScanSummary, VirusTotalHashVerdict,
    WslVhdxCompactReport, scan_dedup_key,
};
pub use explainer::{
    ExplainerCatalogStats, ExplainerKind, ExplainerProvenance, ExplainerTrust,
    PlainEnglishExplanation, embedded_explainer_stats, explain_entity, explain_entity_with_cancel,
    explain_entity_with_client,
};
pub use hidden_insights::{
    HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult, HiddenSpaceInsightGuidance,
    HiddenSpaceInsightPlan, classify_hidden_space_insight,
};
pub use homebrew_zap::{
    HomebrewZapCompileReport, HomebrewZapRejectedPath, compile_homebrew_casks_json,
    serialize_blueprints_toml, validate_homebrew_zap_blueprints_toml, validate_homebrew_zap_path,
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
pub use llm::{
    LEGACY_OLLAMA_PROFILE_ID, LEGACY_OPENAI_PROFILE_ID, LLM_PRESETS, LlmAuthKind, LlmClient,
    LlmConfig, LlmError, LlmExplainInput, LlmModelDescriptor, LlmNetworkPolicy, LlmPreset,
    LlmProbeResult, LlmProfile, LlmProtocol, LlmRawCompletion, LlmReasoningEffort,
    LlmStructuredExplanation, LlmStructuredMode, PlatformLlmTransport, delete_profile_api_key,
    find_llm_preset, llm_profile_keychain_account, migrate_legacy_explainer_to_llm,
    store_profile_api_key, validate_profile_id,
};
pub use macos_signing::{
    BROOMIE_CLI_IDENTIFIER, BROOMIE_DISABLE_LOCAL_SIGNING_ENV, BROOMIE_HELPER_IDENTIFIER,
    BROOMIE_LOCAL_SIGNING_CN, LocalSigningIdentity, MacosSignatureInfo, MacosSigningKind,
    StabilizeSigningReport, UpdateSigningOutcome, UpdateSigningPlan,
    build_local_designated_requirement, ensure_local_signing_identity, find_local_signing_identity,
    find_local_signing_identity_matching, inspect_bundle_signature, inspect_current_app_signature,
    parse_security_find_identity_matching, plan_update_signing_action, reset_macos_tcc_for_bundle,
    stabilize_installed_app_bundle, stabilize_installed_target,
    trust_local_signing_certificate_for_codesign,
};
pub use mcp_guard::{
    MAX_GUARD_LINE_BYTES, MCP_GUARD_ERR_POISONED_RESULT, MCP_GUARD_ERR_RUG_PULL,
    MCP_GUARD_ERR_TOXIC_FLOW, McpGuardEngine, McpGuardOptions, McpGuardSessionReport,
    PinnedSchemaExpectation, compute_tools_list_blake3, resolve_pinned_expectation, run_mcp_guard,
    run_mcp_guard_with_streams,
};
pub use mcp_install::{
    McpClientKind, McpClientSelection, McpClientTargetStatus, McpConfigFormat, McpInstallAction,
    McpInstallOutcome, McpInstallReport, McpInstallRequest, McpInstallTargetReport,
    detect_mcp_client_targets, install_mcp_client_configs, normalize_mcp_profile_name,
    resolve_mcp_command_path,
};
pub use media_cache::StorageMediaHashCache;
pub use menubar_stats::{
    CalendarDay, CalendarMonth, CalendarWeek, MAX_MENUBAR_MODULE_SPACING,
    MAX_MENUBAR_UPDATE_INTERVAL_SECS, MAX_WORLD_CLOCKS, MENUBAR_UPDATE_INTERVAL_OPTIONS_SECS,
    MIN_MENUBAR_UPDATE_INTERVAL_SECS, MenuBarAlertKind, MenuBarAlertSample, MenuBarAlertThresholds,
    MenuBarModule, MenuBarStatsConfig, MenuBarThresholdAlert, MenuBarWidgetStyle, NetworkSpeedUnit,
    TemperatureUnit, WorldClockEntry, build_calendar_month, evaluate_menubar_alerts,
    shift_year_month, should_show_tray_icon,
};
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
pub use policy_code::{
    MAX_POLICY_FILE_BYTES, MachinePolicyFile, POLICY_SCHEMA_VERSION, PolicyDiffEntry,
    PolicyDiffReport, PolicyEffectiveSummary, PolicyScope, PolicyValidationReport, RepoPolicyFile,
    SandboxedRepoPolicy, diff_policy_against_active, load_repo_policy, load_repo_policy_from_file,
    validate_policy_file,
};
pub use policy_envelope::{
    DEFAULT_ENVELOPE_EXPIRES_DAYS, ENVELOPE_ED25519_KEY_FILENAME, ENVELOPE_ED25519_PUB_FILENAME,
    EnvelopeItemEvaluation, MAX_ENVELOPE_EXPIRES_DAYS, MAX_POLICY_ENVELOPE_BYTES,
    POLICY_ENVELOPE_DIR_NAME, POLICY_ENVELOPE_VERSION, PolicyEnvelopeDraft,
    PolicyEnvelopeEvalReport, PolicyEnvelopeListReport, PolicyEnvelopePayload,
    PolicyEnvelopeStatus, PolicyEnvelopeSummary, PolicyEnvelopeTickOutcome,
    REVOKED_ENVELOPES_FILENAME, SignedPolicyEnvelope, cleaner_category_key,
    default_envelope_pre_mutation_policy, envelope_signing_key_path, envelope_trusted_pubkey_path,
    evaluate_and_apply_policy_envelope_with, generate_or_load_envelope_signing_key,
    inspect_policy_envelopes, inspect_policy_envelopes_at,
    is_path_in_dirty_or_unpushed_git_worktree, load_active_signed_envelopes,
    load_policy_envelope_file, load_revoked_envelope_ids, load_trusted_envelope_pubkey,
    normalize_allowed_category, policy_envelope_file_path, policy_envelopes_dir,
    query_reclaimed_today_bytes, revoke_policy_envelope, revoked_envelopes_path,
    sign_and_save_policy_envelope, sign_policy_envelope_at, sign_policy_envelope_with_keypair,
    validate_envelope_id, verify_policy_envelope, verify_policy_envelope_file,
};
pub use pre_mutation::{
    DEFAULT_PRE_MUTATION_MAX_AGE_SECS, DEFAULT_PRE_MUTATION_MAX_SNAPSHOTS,
    DEFAULT_PRE_MUTATION_SIZE_THRESHOLD_BYTES, DEFAULT_PRE_MUTATION_VAULT_MAX_BYTES,
    PreMutationDecision, PreMutationGuard, PreMutationMode, PreMutationOperationKind,
    PreMutationOutcome, PreMutationPlan, PreMutationSnapshotPolicy, build_pre_mutation_request,
    prune_pre_mutation_snapshots, rollback_pre_mutation_snapshot,
    rollback_pre_mutation_snapshot_with,
};
pub use process_quit::{
    ActiveCleanBlockersReport, BlockingProcessGroup, BlockingProcessInstance, BlockingProcessKind,
    DEFAULT_QUIT_GRACE_TIMEOUT, QuitBlockingReport, QuitProcessTarget,
    inspect_active_clean_blockers, is_protected_system_pid, quit_blocking_processes,
    quit_single_process,
};
pub use proposal::{
    CanonicalProposalPayload, PROPOSAL_DEFAULT_TTL_SECS, PROPOSAL_ED25519_KEY_FILENAME,
    PROPOSAL_KEY_FILENAME, PROPOSAL_URI_PREFIX, ProposalVerifyStatus,
    SIGNATURE_KIND_BLAKE3_KEYED_DEVICE, SIGNATURE_KIND_ED25519, SIGNATURE_KIND_ED25519_PREFIX,
    SIGNATURE_KIND_UNSIGNED_NO_KEY, SIGNED_PROPOSAL_VERSION, SignatureScheme,
    SignedCleanupProposal, VerifiedProposalInspection, build_ed25519_signed_cleanup_proposal,
    build_ed25519_signed_cleanup_proposal_with_keypair, build_signed_cleanup_proposal,
    constant_time_eq_bytes, ensure_proposal_device_key, generate_or_load_proposal_signing_key,
    load_proposal_device_key, load_proposal_signing_key, normalize_proposal_hash,
    proposal_device_key_path, proposal_ed25519_key_path, proposal_from_storage_record,
    proposal_to_storage_record, verify_proposal_with_pubkey, verify_signed_cleanup_proposal,
    verify_signed_cleanup_proposal_at,
};
pub use remote_upgrade::{
    RemoteHostProbe, RemoteHostUpgradeOutcome, RemotePackageManager, RemoteSshOutput,
    RemoteUpgradeHostSpec, RemoteUpgradePlan, RemoteUpgradeReport, RemoteUpgradeRunner,
    SystemRemoteUpgradeRunner, apply_remote_upgrade, apply_remote_upgrade_with_runner,
    plan_remote_upgrade, plan_remote_upgrade_with_runner, validate_remote_hook,
};
pub use safety::{
    BasketItemRiskReport, CleanBatchModeBreakdown, SafetyGuard, classify_clean_batch_modes,
    clean_item_from_basket_item, clean_item_from_duplicate_path, clean_item_from_hygiene_path,
    clean_item_from_large_file, clean_item_from_remnant, flush_pending_staging_drains,
    write_clean_report_ledger,
};
pub use script_emit::{
    ScriptAction, ScriptFormat, clean_items_to_script_actions, emit_script, escape_posix_arg,
    escape_powershell_arg,
};
pub use secret_redact::{
    MIN_REDACT_NEEDLE_BYTES, REDACTED_TOKEN, SecretRedactor, StreamingSecretRedactor,
    copy_redacted_stream,
};
pub use sentinel::{handle_sentinel_candidate, handle_sentinel_candidate_with_profile};
pub use sleep_mode::{
    AppSleepRestoreAllReport, CRITICAL_SERVICE_BLOCKLIST, ServiceSleepRunner, ServiceUnitKind,
    SystemServiceSleepRunner, extract_raw_unit_name, is_critical_service_unit,
    list_app_sleep_states, list_app_sleep_units, restore_all_slept_apps,
    restore_all_slept_apps_with_service_runner, sleep_app, sleep_app_with_service_runner,
    validate_sleep_service_unit, wake_app, wake_app_with_service_runner,
};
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
    ALLOWED_UPDATE_HOSTS, BROOMIE_NO_UPDATE_CHECK_ENV, ConditionalReleaseFetch,
    DEFAULT_UPDATE_REPO, InstallPackaging, ReleaseAsset, Sha256Hasher, UPDATE_CHECK_INTERVAL_SECS,
    UpdateApplyResult, UpdateChannel, UpdateCheckInfo, UpdateCheckResult, UpdatePackage,
    apply_github_release_update, apply_github_release_update_for_package,
    atomic_swap_binary_with_rollback, atomic_swap_file_from_path, check_github_release,
    check_github_release_cached, check_github_release_cached_for_channel,
    check_github_release_for_channel, check_github_release_for_package, detect_install_packaging,
    detect_install_packaging_with, extract_binary_from_archive_bytes, host_dist_target_triple,
    interpret_github_http_response, is_newer_version, load_cached_update_check,
    parse_github_release_json, parse_github_release_json_for_package,
    parse_github_releases_json_for_channel, parse_semver_triple, parse_sha256_checksum,
    save_cached_update_check, sha256_hex, sha256_hex_matches, strip_v_prefix,
    update_check_cache_path, verify_sha256_bytes,
};
pub use update_handoff::{
    DEFAULT_CRASH_WATCHDOG_DURATION, DEFAULT_PARENT_WAIT_TIMEOUT, HandoffState, StageUpdateRequest,
    TrampolineOptions, TrampolineOutcome, UPDATE_HANDOFF_FILENAME, UpdateHandoffManifest,
    confirm_post_update_boot, handoff_manifest_path, read_handoff_manifest,
    run_staged_update_trampoline, run_staged_update_trampoline_with_options,
    spawn_staged_update_trampoline, stage_and_verify_update, write_handoff_manifest_atomic,
};
pub use update_install::{
    SelfUpdateRequest, UpdateInstallPlan, UpdateInstallTarget, UpdateMethod, UpdateProgress,
    UpdateStage, cleanup_stale_update_artifacts, detect_scoop_install,
    detect_update_install_target, detect_update_install_target_with,
    detect_update_install_target_with_full_probe, detect_update_install_target_with_probe,
    plan_update_install, run_self_update, run_self_update_with_options,
    run_self_update_with_pre_swap, spawn_relaunch_after_exit,
};
pub use update_sig::{
    DEFAULT_RELEASE_MINISIGN_PUBKEY, default_release_minisign_pubkey, parse_minisign_public_key,
    resolve_minisign_pubkey, select_minisig_url, verify_sha256sums_minisig,
};
pub use upgrade::{
    PreUpgradeSnapshotOutcome, UniversalUpgradeApplyResult, UpgradeItemExecOutcome,
    UpgradeLockDiagnostic, close_locking_processes_and_retry_upgrade,
    execute_universal_upgrade_plan, execute_universal_upgrade_plan_with_locksmith,
    execute_universal_upgrade_plan_with_runner, extract_locked_candidate_paths,
    is_upgrade_lock_error, try_create_pre_upgrade_snapshot,
    try_create_pre_upgrade_snapshot_with_runner,
};
