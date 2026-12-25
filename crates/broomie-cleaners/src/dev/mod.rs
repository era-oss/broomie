pub mod agent_storage;
pub mod ai_dev;
pub mod ai_models;
pub mod android_gradle;
pub mod docker;
pub mod gguf;
pub mod git_hygiene;
pub mod go;
pub mod jvm_mobile;
pub mod mise;
pub mod nodejs;
pub mod other_langs;
pub mod project_scan;
pub mod python;
pub mod rust;
pub mod sdk_retention;
pub mod toolchains;
pub mod vm_compact;
pub mod xcode;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    list_processes_blocking_safe, make_item_id, matching_process_pids,
    measure_dir_if_safe_for_clean, run_blocking_scan, shared_protected_scan_context,
};
use crate::traits::{CleanItem, CleanMethod, CleanerCategory, RiskLevel, ScanContext};

pub use agent_storage::{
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
pub use ai_dev::AiDevCleaner;
pub use ai_models::{
    AiModelDuplicateCluster, AiModelEntry, AiModelInventory, AiModelReflinkDedupeReport,
    AiModelReflinkOutcome, AiModelReflinkStatus, AiModelRoots, AiModelRuntime, AiModelsCleaner,
    VectorDbFootprint, VectorDbInventory, VectorDbKind, VectorDbRoots, blake3_bytes_hex,
    blake3_file_hex, dedupe_ai_model_weights_reflink, extract_quant_hint, is_weight_filename,
    scan_ai_models, scan_ai_models_with_roots, scan_vector_dbs, scan_vector_dbs_with_roots,
    vector_db_safe_cache_clean_items,
};
pub use android_gradle::{
    AndroidGradleEntry, AndroidGradleInventory, AndroidGradleKind, android_gradle_to_clean_items,
    collect_android_gradle_retention_candidates, scan_android_gradle_inventory,
};
pub use docker::{
    APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID, APPLE_CONTAINER_IMAGE_PRUNE_ID,
    APPLE_CONTAINER_PRUNE_ID, APPLE_CONTAINER_VOLUME_PRUNE_ID, BuildxBuilderInfo,
    ContainerImageInfo, ContainerInventory, ContainerRuntimeKind, ContainerVolumeInfo,
    DOCKER_NETWORK_PRUNE_ID, DockerContextInfo, DockerDevCleaner, DockerDfBreakdown,
    DockerRiskTier, FINCH_BUILDER_PRUNE_ID, FINCH_CONTAINER_PRUNE_ID,
    FINCH_DANGLING_IMAGE_PRUNE_ID, FINCH_IMAGE_PRUNE_ID, FINCH_NETWORK_PRUNE_ID,
    FINCH_SYSTEM_PRUNE_ID, FINCH_VOLUME_PRUNE_ID, NERDCTL_BUILDER_PRUNE_ID,
    NERDCTL_CONTAINER_PRUNE_ID, NERDCTL_DANGLING_IMAGE_PRUNE_ID, NERDCTL_IMAGE_PRUNE_ID,
    NERDCTL_NETWORK_PRUNE_ID, NERDCTL_SYSTEM_PRUNE_ID, NERDCTL_VOLUME_PRUNE_ID,
    PODMAN_NETWORK_PRUNE_ID, build_apple_container_items_with_volumes,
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
pub use gguf::{
    GgufError, GgufMetadata, GgufVramAssessment, HostMemoryBudget, KvCacheQuant, ModelWeightFormat,
    RedundantQuantEntry, RedundantQuantGroup, VramCalculationOptions, VramFitStatus,
    VramFootprintEstimate, apply_mlx_config_json, assess_gguf_file, assess_gguf_inventory,
    classify_gguf_vram_fit, detect_redundant_quantizations, estimate_gguf_vram_footprint,
    estimate_gguf_vram_footprint_with_options, is_gguf_file, is_safetensors_file,
    normalize_base_model_key, parse_gguf_bytes, parse_gguf_header, parse_mlx_model_dir,
    parse_model_metadata_path, parse_safetensors_bytes, parse_safetensors_header,
};
pub use git_hygiene::{
    AgentWorktreeCreateOutcome, AgentWorktreeCreatePlan, AgentWorktreeCreateRequest,
    AgentWorktreePrunePlan, GitHygieneCleaner, GitHygieneReport, GitOptimizeSummary,
    GitRepoBloatInfo, GitRepoOptimizeOutcome, GitRepoOptimizePreset, GitRepoOptimizeRequest,
    GitWorktreeInfo, PruneWorktreeDecision, WorktreeDependencyKind, WorktreeDependencyMember,
    WorktreeSharedDependencyCluster, create_agent_worktree_plan,
    discover_worktree_shared_dependency_clusters,
    discover_worktree_shared_dependency_clusters_with_home, execute_create_agent_worktree,
    find_active_git_pids_for_path, find_active_worktree_pids, git_worktree_to_clean_item,
    git_worktrees_to_clean_items, git_worktrees_to_selected_clean_items, has_git_lock_markers,
    inspect_single_git_repo, plan_git_repo_optimize_commands, prune_stale_agent_worktrees_plan,
    prune_stale_agent_worktrees_plan_for_infos, scan_git_hygiene, scan_git_hygiene_with_home,
    scan_git_hygiene_with_processes,
};
pub use go::GoDevCleaner;
pub use jvm_mobile::{
    JvmMobileDevCleaner, SimulatorDeviceInfo, SimulatorRuntimeInfo,
    build_coresimulator_unavailable_runtime_items, parse_simctl_runtime_list_json,
    parse_simulator_device_plist,
};
pub use mise::MiseDevCleaner;
pub use nodejs::NodeDevCleaner;
pub use other_langs::OtherLangsDevCleaner;
pub use project_scan::{AGENT_WORKTREE_ROOTS, HomeProjectScanner};
pub use python::PythonDevCleaner;
pub use rust::{
    CargoSweepCandidate, CargoSweepUninstalledCandidate, DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS,
    InstalledRustToolchain, RustDevCleaner, RustcInfoSnapshot, cargo_sweep_items_for_target,
    cargo_sweep_items_for_target_with_cancel, cargo_sweep_uninstalled_items_for_target,
    discover_installed_rustup_toolchains, parse_rustc_info_json, parse_rustup_toolchain_list,
    scan_cargo_sweep_candidates, scan_cargo_sweep_uninstalled_toolchains,
};
pub use sdk_retention::{
    SdkFamily, SdkRetentionCleaner, SdkRetentionPolicy, SdkRetentionReport, SdkVersionKey,
    SdkVersionedEntry, collect_jetbrains_retention_candidates, compare_sdk_versions,
    evaluate_sdk_process_protection, parse_jetbrains_product_and_version, parse_sdk_version_key,
    scan_sdk_retention_report, scan_sdk_retention_report_with_nix_roots,
    sdk_retention_to_clean_items,
};
pub use toolchains::{
    NixGcRootPin, NixGcRootPinKind, NixGcRootPinReport, NixGenerationEntry, NixProfileRoots,
    ToolchainInventory, ToolchainStoreEntry, ToolchainStoreKind, ToolchainsCleaner,
    collect_nix_retention_candidates, parse_nix_generation_link_name, scan_nix_gcroot_pins,
    scan_nix_gcroot_pins_with_roots, scan_nix_generations, scan_nix_generations_with_roots,
    scan_toolchains_inventory, scan_toolchains_inventory_with_extra_nix,
};
pub use vm_compact::{
    VmCompactCleaner, VmCompactionPlan, VmDiskEntry, VmDiskImage, VmDiskInventory, VmDiskKind,
    VmDiskRuntime, discover_vm_disk_images, parse_wslconfig_sparse_vhd, scan_vm_disk_inventory,
};
pub use xcode::{
    XcodeArtifactEntry, XcodeArtifactKind, XcodeInventory, collect_xcode_retention_candidates,
    scan_xcode_inventory, xcode_inventory_to_clean_items,
};

pub(crate) struct DevTargetSpec<'a> {
    pub label: &'a str,
    pub env_overrides: &'a [(&'a str, &'a str)],
    pub templates: &'a [&'a str],
    pub risk: RiskLevel,
    pub notes: Option<&'a str>,
}

struct OwnedDevTarget {
    label: String,
    env_overrides: Vec<(String, String)>,
    templates: Vec<String>,
    risk: RiskLevel,
    notes: Option<String>,
}

fn resolve_env_override_paths(var_name: &str, subpath: &str, home: &Path) -> Vec<PathBuf> {
    let Some(raw) = std::env::var_os(var_name) else {
        return Vec::new();
    };
    let real_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    resolve_env_override_paths_from_raw(&raw, subpath, home, real_home.as_deref())
}

/// Resolves a single-directory environment variable override (without splitting on `:` / `;`,
/// so valid POSIX paths containing `:` are preserved intact).
pub(crate) fn resolve_single_env_override_dir(var_name: &str, home: &Path) -> Option<PathBuf> {
    let raw = std::env::var_os(var_name)?;
    if raw.is_empty() {
        return None;
    }
    let real_home = broomie_platform::StandardPaths::resolve()
        .ok()
        .map(|p| p.home);
    let is_real_home = real_home.as_deref() == Some(home);
    let base = PathBuf::from(raw);
    if !base.is_absolute() {
        return None;
    }
    if !is_real_home && !base.starts_with(home) {
        return None;
    }
    std::fs::symlink_metadata(&base)
        .ok()
        .and_then(|m| (!m.file_type().is_symlink() && m.is_dir()).then_some(base))
}

fn resolve_env_override_paths_from_raw(
    raw: &std::ffi::OsStr,
    subpath: &str,
    home: &Path,
    real_home: Option<&Path>,
) -> Vec<PathBuf> {
    if raw.is_empty() {
        return Vec::new();
    }
    let is_real_home = real_home == Some(home);

    let mut out = Vec::new();
    for base in std::env::split_paths(raw) {
        if base.as_os_str().is_empty() || !base.is_absolute() {
            continue;
        }
        // In isolated StandardPaths::for_home(tmp) tests, ignore host env vars outside `tmp`.
        if !is_real_home && !base.starts_with(home) {
            continue;
        }
        let target = if subpath.is_empty() {
            base
        } else {
            base.join(subpath)
        };
        if std::fs::symlink_metadata(&target).is_ok() {
            out.push(target);
        }
    }
    out
}

pub(crate) async fn scan_dev_targets(
    cleaner_id: &str,
    category: CleanerCategory,
    process_names: &[&str],
    specs: &[DevTargetSpec<'_>],
    ctx: &ScanContext<'_>,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let proc_names: Vec<String> = process_names.iter().map(|s| (*s).to_string()).collect();
    let active_pids = if proc_names.is_empty() {
        Vec::new()
    } else {
        let procs = list_processes_blocking_safe(ctx.inspector)?;
        matching_process_pids(&procs, &proc_names)
    };

    let cleaner_id_owned = cleaner_id.to_string();
    let owned_specs: Vec<OwnedDevTarget> = specs
        .iter()
        .map(|s| OwnedDevTarget {
            label: s.label.to_string(),
            env_overrides: s
                .env_overrides
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            templates: s.templates.iter().map(|t| (*t).to_string()).collect(),
            risk: s.risk,
            notes: s.notes.map(str::to_string),
        })
        .collect();
    let paths = ctx.paths.clone();
    let excludes = ctx.excludes.to_vec();
    let cancel_bg = cancel.clone();

    let (items, total_files, total_bytes) = run_blocking_scan(move || {
        let protected_ctx = shared_protected_scan_context(&paths);
        let mut seen = HashSet::new();
        let mut items = Vec::new();
        let mut total_files = 0u64;
        let mut total_bytes = 0u64;

        for spec in &owned_specs {
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }

            let mut candidate_roots: Vec<PathBuf> = Vec::new();
            for (var_name, subpath) in &spec.env_overrides {
                candidate_roots.extend(resolve_env_override_paths(var_name, subpath, &paths.home));
            }
            for template in &spec.templates {
                let Some(expanded) = paths.expand_template(template) else {
                    continue;
                };
                candidate_roots.extend(expand_glob_path_with_cancel(&expanded, &cancel_bg)?);
            }

            for path in candidate_roots {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if !seen.insert(path.clone()) {
                    continue;
                }
                if is_excluded(&path, &excludes) || is_protected_cleaner_target(&path) {
                    continue;
                }

                let Some((size_bytes, file_count)) =
                    measure_dir_if_safe_for_clean(&path, &protected_ctx, &cancel_bg)?
                else {
                    continue;
                };
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }

                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                let selected_by_default = active_pids.is_empty() && spec.risk == RiskLevel::Safe;
                let mut notes = spec.notes.clone();
                if !active_pids.is_empty() {
                    let guard_note = format!(
                        "Active process guard: {} running process(es) detected",
                        active_pids.len()
                    );
                    notes = Some(match notes {
                        Some(existing) => format!("{existing}; {guard_note}"),
                        None => guard_note,
                    });
                }

                let allowed_root = path.parent().map(PathBuf::from);
                items.push(CleanItem {
                    id: make_item_id(&cleaner_id_owned, &path.to_string_lossy()),
                    cleaner_id: cleaner_id_owned.clone(),
                    label: spec.label.clone(),
                    path,
                    allowed_root,
                    size_bytes,
                    file_count,
                    category,
                    risk: spec.risk,
                    method: CleanMethod::FileDelete,
                    selected_by_default,
                    requires_elevation: None,
                    active_pids: active_pids.clone(),
                    activity: None,
                    guard_process_names: proc_names.clone(),
                    guard_app_label: Some(spec.label.clone()),
                    notes,
                });
            }
        }

        Ok((items, total_files, total_bytes))
    })
    .await?;

    if total_files > 0 || total_bytes > 0 {
        emit_progress(ctx, cleaner_id, total_files, total_bytes);
    }

    Ok(items)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;
    use tempfile::TempDir;

    use super::resolve_env_override_paths_from_raw;

    #[test]
    fn env_override_resolves_real_home_or_test_subpaths() {
        let tmp = TempDir::new().expect("tempdir");
        let custom_cargo = tmp.path().join("custom-cargo");
        std::fs::create_dir_all(custom_cargo.join("registry/cache")).expect("mkdir");

        // Under test home: accepted
        let resolved = resolve_env_override_paths_from_raw(
            custom_cargo.as_os_str(),
            "registry/cache",
            tmp.path(),
            Some(Path::new("/different/real/home")),
        );
        assert_eq!(resolved, vec![custom_cargo.join("registry/cache")]);

        // Outside test home when home != real_home: ignored for test isolation
        let external = TempDir::new().expect("external");
        std::fs::create_dir_all(external.path().join("registry/cache")).expect("mkdir");
        let ignored = resolve_env_override_paths_from_raw(
            external.path().as_os_str(),
            "registry/cache",
            tmp.path(),
            Some(Path::new("/different/real/home")),
        );
        assert!(ignored.is_empty());

        // Outside home when home == real_home: accepted
        let accepted = resolve_env_override_paths_from_raw(
            external.path().as_os_str(),
            "registry/cache",
            tmp.path(),
            Some(tmp.path()),
        );
        assert_eq!(accepted, vec![external.path().join("registry/cache")]);

        // Multi-path list (e.g. CONDA_PKGS_DIRS)
        let joined = std::env::join_paths([
            custom_cargo.join("registry/cache"),
            external.path().join("registry/cache"),
        ])
        .unwrap_or_else(|_| OsString::new());
        let multi = resolve_env_override_paths_from_raw(&joined, "", tmp.path(), Some(tmp.path()));
        assert_eq!(multi.len(), 2);
    }
}
