//! Hybrid modular cleaner system, TOML rule engine, and single-pass dev cache scanner.

pub mod browser;
pub mod cleanerml;
pub mod cloud;
pub mod dev;
pub mod error;
pub mod fs_util;
pub mod messenger;
pub mod privacy;
pub mod registry;
pub mod rule_engine;
mod simple_regex;
pub mod system;
pub mod traits;
pub mod winapp2;
pub mod wipe_free;

pub use browser::{PROTECTED_SW_DOMAINS, ServiceWorkerCacheCleaner, is_protected_sw_origin};
pub use cleanerml::{
    CleanerMlImportReport, CommunityRulePackManifest, VerifiedCommunityRulePack,
    import_cleanerml_xml, install_validated_rule_toml, install_validated_winapp2_pack,
    lint_rule_definition, validate_community_rule_toml, verify_sha256_bytes,
};
pub use cloud::{
    CloudDehydrationCleaner, CloudProviderSummary, CloudStorageSummary,
    DEFAULT_CLOUD_DEHYDRATE_MIN_AGE_DAYS, DEFAULT_CLOUD_DEHYDRATE_MIN_BYTES,
    scan_cloud_storage_summary, scan_hydratable_cloud_files_in,
};
pub use dev::agent_storage::{
    ANTIGRAVITY_CLI_CONVERSATIONS_KEEP_RECENT, ANTIGRAVITY_CLI_CONVERSATIONS_STALE_DAYS,
    ANTIGRAVITY_CLI_SCRATCH_STALE_HOURS, ANTIGRAVITY_RECORDING_STALE_DAYS, AgentCleanupMode,
    AgentStorageCleaner, AgentStorageEntry, AgentStorageKind, AgentStorageReport,
    CLAUDE_TRANSCRIPT_STALE_DAYS, CODEX_LOGS_SQLITE_ADVISORY_BYTES,
    CURSOR_STATE_DB_VACUUM_THRESHOLD_BYTES, OPENCODE_GIANT_SNAPSHOT_BYTES,
    agent_storage_to_clean_items, agent_storage_to_clean_items_with_inspector,
    antigravity_conversations_clean_args, antigravity_conversations_compact_args,
    is_valid_sqlite_file, parse_agy_dry_run_summary, scan_agent_storage,
    scan_agent_storage_with_inspector, scan_agent_storage_with_root,
};
pub use dev::ai_models::{
    AiModelDuplicateCluster, AiModelEntry, AiModelInventory, AiModelReflinkDedupeReport,
    AiModelReflinkOutcome, AiModelReflinkStatus, AiModelRoots, AiModelRuntime, AiModelsCleaner,
    VectorDbFootprint, VectorDbInventory, VectorDbKind, VectorDbRoots, blake3_bytes_hex,
    blake3_file_hex, dedupe_ai_model_weights_reflink, extract_quant_hint, is_weight_filename,
    scan_ai_models, scan_ai_models_with_roots, scan_vector_dbs, scan_vector_dbs_with_roots,
    vector_db_safe_cache_clean_items,
};
pub use dev::android_gradle::{
    AndroidGradleEntry, AndroidGradleInventory, AndroidGradleKind, android_gradle_to_clean_items,
    scan_android_gradle_inventory,
};
pub use dev::docker::{
    APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID, APPLE_CONTAINER_IMAGE_PRUNE_ID,
    APPLE_CONTAINER_PRUNE_ID, APPLE_CONTAINER_VOLUME_PRUNE_ID, BuildxBuilderInfo,
    ContainerImageInfo, ContainerInventory, ContainerRuntimeKind, ContainerVolumeInfo,
    DOCKER_NETWORK_PRUNE_ID, DockerContextInfo, DockerDfBreakdown, DockerRiskTier,
    FINCH_BUILDER_PRUNE_ID, FINCH_CONTAINER_PRUNE_ID, FINCH_DANGLING_IMAGE_PRUNE_ID,
    FINCH_IMAGE_PRUNE_ID, FINCH_NETWORK_PRUNE_ID, FINCH_SYSTEM_PRUNE_ID, FINCH_VOLUME_PRUNE_ID,
    NERDCTL_BUILDER_PRUNE_ID, NERDCTL_CONTAINER_PRUNE_ID, NERDCTL_DANGLING_IMAGE_PRUNE_ID,
    NERDCTL_IMAGE_PRUNE_ID, NERDCTL_NETWORK_PRUNE_ID, NERDCTL_SYSTEM_PRUNE_ID,
    NERDCTL_VOLUME_PRUNE_ID, PODMAN_NETWORK_PRUNE_ID, build_apple_container_items_with_volumes,
    build_container_inventory_from_outputs, build_container_inventory_from_outputs_with_context,
    build_finch_items_with_volumes, build_finch_network_prune_item,
    build_nerdctl_items_with_volumes, build_nerdctl_network_prune_item, classify_agent_sandbox_tag,
    classify_docker_context_label, clean_item_is_volume_prune, conflicting_prune_ids_for,
    deduplicate_docker_contexts, docker_risk_tier, extract_docker_runtime_label,
    extract_unused_volumes_from_clean_items, format_volume_prune_notes,
    is_docker_system_prune_item, is_volume_prune_item, make_docker_context_item_id,
    parse_apple_container_images, parse_apple_container_system_df, parse_apple_container_volumes,
    parse_buildx_builders, parse_docker_contexts_json, parse_docker_images_json,
    parse_docker_volumes_json, parse_oci_tabular_system_df, parse_unused_networks,
    probe_container_inventory, reconcile_docker_volumes,
};
pub use dev::gguf::{
    GgufError, GgufMetadata, GgufVramAssessment, HostMemoryBudget, KvCacheQuant, ModelWeightFormat,
    RedundantQuantEntry, RedundantQuantGroup, VramCalculationOptions, VramFitStatus,
    VramFootprintEstimate, apply_mlx_config_json, assess_gguf_file, assess_gguf_inventory,
    classify_gguf_vram_fit, detect_redundant_quantizations, estimate_gguf_vram_footprint,
    estimate_gguf_vram_footprint_with_options, is_gguf_file, is_safetensors_file,
    normalize_base_model_key, parse_gguf_bytes, parse_gguf_header, parse_mlx_model_dir,
    parse_model_metadata_path, parse_safetensors_bytes, parse_safetensors_header,
};
pub use dev::git_hygiene::{
    GitHygieneCleaner, GitHygieneReport, GitOptimizeSummary, GitRepoBloatInfo,
    GitRepoOptimizeOutcome, GitRepoOptimizePreset, GitRepoOptimizeRequest, GitWorktreeInfo,
    find_active_git_pids_for_path, git_worktree_to_clean_item, git_worktrees_to_clean_items,
    git_worktrees_to_selected_clean_items, has_git_lock_markers, inspect_single_git_repo,
    plan_git_repo_optimize_commands, scan_git_hygiene, scan_git_hygiene_with_home,
    scan_git_hygiene_with_processes,
};
pub use dev::jvm_mobile::{
    SimulatorDeviceInfo, SimulatorRuntimeInfo, build_coresimulator_unavailable_runtime_items,
    parse_simctl_runtime_list_json, parse_simulator_device_plist,
};
pub use dev::rust::{
    CargoSweepCandidate, DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS, cargo_sweep_items_for_target,
    cargo_sweep_items_for_target_with_cancel, scan_cargo_sweep_candidates,
};
pub use dev::toolchains::{
    NixGcRootPin, NixGcRootPinKind, NixGcRootPinReport, ToolchainInventory, ToolchainStoreEntry,
    ToolchainStoreKind, ToolchainsCleaner, scan_nix_gcroot_pins, scan_nix_gcroot_pins_with_roots,
    scan_toolchains_inventory, scan_toolchains_inventory_with_extra_nix,
};
pub use dev::vm_compact::{
    VmCompactCleaner, VmCompactionPlan, VmDiskEntry, VmDiskImage, VmDiskInventory, VmDiskKind,
    VmDiskRuntime, discover_vm_disk_images, parse_wslconfig_sparse_vhd, scan_vm_disk_inventory,
};
pub use dev::xcode::{
    XcodeArtifactEntry, XcodeArtifactKind, XcodeInventory, scan_xcode_inventory,
    xcode_inventory_to_clean_items,
};
pub use dev::{AGENT_WORKTREE_ROOTS, HomeProjectScanner};
pub use error::CleanerError;
pub use fs_util::{
    active_service_working_dir_or_cloud_mount_reason, collect_active_service_working_dirs,
    is_active_service_working_dir_or_cloud_mount, is_cloud_sync_mount_path,
    is_protected_messenger_artifact, load_plain_whitelist_file, matching_process_pids,
    measure_path_dedup_inodes, measure_path_with_progress, merge_whitelist_excludes,
    parse_launchd_working_dirs, parse_systemd_service_working_dirs,
};
pub use messenger::{MessengerCacheCleaner, is_forbidden_messenger_artifact};
pub use privacy::{
    BrowserPrivacyCleaner, DomainStorageEntry, OsTracesCleaner, SUGGESTED_LOGIN_DOMAINS,
    SqliteVacuumCleaner, execute_sqlite_domain_prune, execute_sqlite_vacuum,
    inspect_browser_domain_storage, inspect_browser_domain_storage_with_cancel,
};
pub use registry::CleanerRegistry;
pub use rule_engine::{
    RuleCleanMethod, RuleCleaner, RuleDefinition, RuleTarget, execute_safe_truncate, load_rules,
};
pub use system::{
    CreativeStudioCleaner, CrictlImageInfo, DEFAULT_MIN_ATTACHMENT_AGE_DAYS,
    DEFAULT_MIN_ATTACHMENT_BYTES, GamingSandboxesCleaner, IncusImageInfo, K8sHomelabCleaner,
    MailAttachmentsCleaner, SteamCompatdataEntry, SteamCompatdataGuardStatus, SteamGamingInventory,
    WinSxSComponentStoreInfo, collect_linux_extra_distro_candidates_with,
    collect_macports_candidates_in, collect_scoop_old_version_candidates,
    collect_windows_patchcache_candidate, is_rotated_log_filename, parse_crictl_images_json,
    parse_dism_component_store_output, parse_incus_images_json, probe_winsxs_component_store,
    scan_arr_logs_and_backups, scan_disabled_snap_revisions, scan_external_volume,
    scan_heavy_attachments_in, scan_home_assistant_recorder_dbs, scan_ios_mobilesync_backups,
    scan_rotated_proxy_logs_in, scan_steam_gaming_inventory_with_roots,
    scan_uninstalled_flatpak_app_orphans,
};
pub use traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, CleanerProgress,
    ProjectActivityStatus, RiskLevel, ScanContext, ScanFilter,
};
pub use winapp2::{
    Winapp2ImportOptions, Winapp2ImportReport, index_winapp2_rules, transpile_winapp2_ini,
    transpile_winapp2_ini_with_options, validate_winapp2_target_pattern,
    verify_and_install_winapp2_pack, verify_and_install_winapp2_pack_with_options,
};
pub use wipe_free::{
    DEFAULT_WIPE_RESERVE_FREE_BYTES, WipeFreeSpaceOptions, WipeFreeSpaceReport,
    build_ssd_wear_warning, wipe_free_space, wipe_free_space_with_observer,
    wipe_free_space_with_profile, wipe_free_space_with_profile_observer,
    wipe_free_space_with_progress,
};
