//! Unified Local AI/LLM Model Inspector, Orphan-Blob GC, Vector DB Footprint Inspector
//! & Cross-Runtime CoW Reflink Deduplicator (`F05` / `M3`).
//!
//! Inspects Ollama manifests & blobs, Docker Model Runner OCI LLM blobs/manifests,
//! HuggingFace Hub snapshots & blobs, LM Studio, MLX, ComfyUI, SGLang, Jan, FlashInfer,
//! and local Vector DBs (Qdrant, LanceDB, Milvus, Weaviate) without mutating DB state,
//! detects orphaned blobs, and clusters/deduplicates byte-identical weights via CoW reflinks
//! after BLAKE3 verification.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use async_trait::async_trait;
use broomie_platform::cow::try_cow_clone_file;
use broomie_platform::{
    PlatformProfile, ProcessInfo, StandardPaths, SupportStatus, sha256_file_hex, sha256_hex,
};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::resolve_env_override_paths;
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_protected_cleaner_target,
    is_real_dir, list_processes_blocking_safe, make_item_id, matching_process_pids, measure_path,
    run_blocking_scan, serial_walk_dir,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const PREFILTER_CHUNK_BYTES: usize = 64 * 1024;
static REFLINK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Supported local AI/LLM model runtimes and registries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AiModelRuntime {
    Ollama,
    HuggingFace,
    LmStudio,
    Mlx,
    ComfyUi,
    FastEmbed,
    Chroma,
    Tabnine,
    Gpt4All,
    DockerModelRunner,
    SgLang,
    Jan,
    FlashInfer,
}

impl AiModelRuntime {
    /// Human-readable display label for the runtime.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Ollama => "Ollama",
            Self::HuggingFace => "HuggingFace Hub",
            Self::LmStudio => "LM Studio",
            Self::Mlx => "MLX",
            Self::ComfyUi => "ComfyUI",
            Self::FastEmbed => "FastEmbed",
            Self::Chroma => "Chroma",
            Self::Tabnine => "Tabnine",
            Self::Gpt4All => "GPT4All",
            Self::DockerModelRunner => "Docker Model Runner",
            Self::SgLang => "SGLang",
            Self::Jan => "Jan",
            Self::FlashInfer => "FlashInfer",
        }
    }
}

/// Discovered AI model or orphaned blob entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelEntry {
    pub id: String,
    pub runtime: AiModelRuntime,
    pub model_name: String,
    pub quant: Option<String>,
    pub size_bytes: u64,
    pub last_used: Option<DateTime<Utc>>,
    pub path: PathBuf,
    pub blob_paths: Vec<PathBuf>,
    pub sha256: Option<String>,
    pub is_orphan: bool,
}

/// Group of byte-identical model weight files/blobs across one or more runtimes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelDuplicateCluster {
    pub sha256_or_key: String,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub entries: Vec<AiModelEntry>,
}

/// Aggregated inventory of local AI models, orphan blobs, and deduplication clusters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelInventory {
    pub models: Vec<AiModelEntry>,
    pub orphan_blobs: Vec<AiModelEntry>,
    pub duplicate_clusters: Vec<AiModelDuplicateCluster>,
    pub total_bytes: u64,
    pub orphan_bytes: u64,
    pub duplicate_reclaimable_bytes: u64,
}

/// Explicit root directories used by [`scan_ai_models_with_roots`] for deterministic testing.
#[derive(Debug, Clone, Default)]
pub struct AiModelRoots {
    pub ollama_models_dirs: Vec<PathBuf>,
    pub huggingface_hub_dirs: Vec<PathBuf>,
    pub lm_studio_dirs: Vec<PathBuf>,
    pub mlx_dirs: Vec<PathBuf>,
    pub comfyui_dirs: Vec<PathBuf>,
    pub fastembed_dirs: Vec<PathBuf>,
    pub chroma_dirs: Vec<PathBuf>,
    pub tabnine_dirs: Vec<PathBuf>,
    pub gpt4all_dirs: Vec<PathBuf>,
    pub docker_model_dirs: Vec<PathBuf>,
    pub sglang_dirs: Vec<PathBuf>,
    pub jan_dirs: Vec<PathBuf>,
    pub flashinfer_dirs: Vec<PathBuf>,
}

impl AiModelRoots {
    /// Resolves default runtime model directories from [`StandardPaths`] and environment overrides.
    pub fn from_standard_paths(paths: &StandardPaths) -> Self {
        let cancel = CancellationToken::new();

        let mut ollama_models_dirs = resolve_env_override_paths("OLLAMA_MODELS", "", &paths.home);
        if let Some(p) = paths.expand_template("~/.ollama/models") {
            ollama_models_dirs.push(p);
        }

        let mut huggingface_hub_dirs =
            resolve_env_override_paths("HUGGINGFACE_HUB_CACHE", "", &paths.home);
        huggingface_hub_dirs.extend(resolve_env_override_paths("HF_HOME", "hub", &paths.home));
        for tmpl in [
            "$XDG_CACHE_HOME/huggingface/hub",
            "~/.cache/huggingface/hub",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                huggingface_hub_dirs.push(p);
            }
        }

        let mut lm_studio_dirs = Vec::new();
        for tmpl in ["~/.cache/lm-studio/models", "~/.lmstudio/models"] {
            if let Some(p) = paths.expand_template(tmpl) {
                lm_studio_dirs.push(p);
            }
        }

        let mut mlx_dirs = Vec::new();
        for tmpl in [
            "$XDG_CACHE_HOME/mlx",
            "~/.cache/mlx",
            "~/Library/Caches/mlx",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                mlx_dirs.push(p);
            }
        }

        let mut comfyui_dirs = Vec::new();
        for tmpl in [
            "~/ComfyUI/models/checkpoints",
            "~/ComfyUI/models/loras",
            "~/ComfyUI/models",
        ] {
            if let Some(expanded) = paths.expand_template(tmpl)
                && let Ok(found) = expand_glob_path_with_cancel(&expanded, &cancel)
            {
                comfyui_dirs.extend(found);
            }
        }

        let mut fastembed_dirs =
            resolve_env_override_paths("FASTEMBED_CACHE_PATH", "", &paths.home);
        for tmpl in [
            "$XDG_CACHE_HOME/fastembed",
            "~/.cache/fastembed",
            "~/Library/Caches/fastembed",
            "%LOCALAPPDATA%/fastembed",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                fastembed_dirs.push(p);
            }
        }

        let mut chroma_dirs = Vec::new();
        for tmpl in [
            "$XDG_CACHE_HOME/chroma/onnx_models",
            "~/.cache/chroma/onnx_models",
            "~/Library/Caches/chroma/onnx_models",
            "%LOCALAPPDATA%/chroma/onnx_models",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                chroma_dirs.push(p);
            }
        }

        let mut tabnine_dirs = Vec::new();
        for tmpl in [
            "~/.tabnine",
            "$XDG_DATA_HOME/TabNine",
            "~/.local/share/TabNine",
            "~/Library/Application Support/TabNine",
            "%APPDATA%/TabNine",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                tabnine_dirs.push(p);
            }
        }

        let mut gpt4all_dirs = Vec::new();
        for tmpl in [
            "~/.local/share/nomic.ai/GPT4All",
            "~/Library/Application Support/nomic.ai/GPT4All",
            "%LOCALAPPDATA%/nomic.ai/GPT4All",
            "$XDG_CACHE_HOME/gpt4all",
            "~/.cache/gpt4all",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                gpt4all_dirs.push(p);
            }
        }

        let mut docker_model_dirs =
            resolve_env_override_paths("DOCKER_MODEL_RUNNER_MODELS", "", &paths.home);
        for tmpl in [
            "~/.docker/models",
            "~/.docker/desktop/models",
            "$XDG_DATA_HOME/docker-model-runner/models",
            "~/.local/share/docker-model-runner/models",
            "~/Library/Containers/com.docker.docker/Data/models",
            "%LOCALAPPDATA%/Docker/models",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                docker_model_dirs.push(p);
            }
        }

        let mut sglang_dirs = resolve_env_override_paths("SGLANG_CACHE_DIR", "", &paths.home);
        for tmpl in [
            "$XDG_CACHE_HOME/sglang",
            "~/.cache/sglang",
            "~/Library/Caches/sglang",
            "%LOCALAPPDATA%/sglang/cache",
            "~/.sglang/models",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                sglang_dirs.push(p);
            }
        }

        let mut jan_dirs = resolve_env_override_paths("JAN_DATA_FOLDER", "models", &paths.home);
        for tmpl in [
            "~/jan/models",
            "~/.jan/models",
            "$XDG_DATA_HOME/Jan/data/models",
            "~/.local/share/Jan/data/models",
            "~/Library/Application Support/Jan/data/models",
            "%APPDATA%/Jan/data/models",
            "%LOCALAPPDATA%/Jan/data/models",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                jan_dirs.push(p);
            }
        }

        let mut flashinfer_dirs =
            resolve_env_override_paths("FLASHINFER_WORKSPACE_BASE", "", &paths.home);
        flashinfer_dirs.extend(resolve_env_override_paths(
            "FLASHINFER_CACHE_DIR",
            "",
            &paths.home,
        ));
        for tmpl in [
            "$XDG_CACHE_HOME/flashinfer",
            "~/.cache/flashinfer",
            "~/Library/Caches/flashinfer",
            "%LOCALAPPDATA%/flashinfer",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                flashinfer_dirs.push(p);
            }
        }

        Self {
            ollama_models_dirs: dedup_existing_dirs(ollama_models_dirs),
            huggingface_hub_dirs: dedup_existing_dirs(huggingface_hub_dirs),
            lm_studio_dirs: dedup_existing_dirs(lm_studio_dirs),
            mlx_dirs: dedup_existing_dirs(mlx_dirs),
            comfyui_dirs: dedup_existing_dirs(comfyui_dirs),
            fastembed_dirs: dedup_existing_dirs(fastembed_dirs),
            chroma_dirs: dedup_existing_dirs(chroma_dirs),
            tabnine_dirs: dedup_existing_dirs(tabnine_dirs),
            gpt4all_dirs: dedup_existing_dirs(gpt4all_dirs),
            docker_model_dirs: dedup_existing_dirs(docker_model_dirs),
            sglang_dirs: dedup_existing_dirs(sglang_dirs),
            jan_dirs: dedup_existing_dirs(jan_dirs),
            flashinfer_dirs: dedup_existing_dirs(flashinfer_dirs),
        }
    }
}

fn dedup_existing_dirs(dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for dir in dirs {
        if is_real_dir(&dir) && seen.insert(dir.clone()) {
            out.push(dir);
        }
    }
    out
}

#[derive(Debug, Clone)]
struct DedupCandidate {
    entry: AiModelEntry,
    file_path: PathBuf,
    inode_key: Option<(u64, u64)>,
}

/// Scans standard local AI/LLM runtime directories under `paths` for models, orphan blobs,
/// and cross-runtime duplicate weights.
pub fn scan_ai_models(paths: &StandardPaths, cancel: &CancellationToken) -> AiModelInventory {
    if cancel.is_cancelled() {
        return AiModelInventory::default();
    }
    let roots = AiModelRoots::from_standard_paths(paths);
    scan_ai_models_with_roots(&roots, cancel)
}

/// Scans explicit runtime root directories for models, orphan blobs, and cross-runtime
/// duplicate weights.
pub fn scan_ai_models_with_roots(
    roots: &AiModelRoots,
    cancel: &CancellationToken,
) -> AiModelInventory {
    if cancel.is_cancelled() {
        return AiModelInventory::default();
    }

    let mut models = Vec::new();
    let mut orphan_blobs = Vec::new();
    let mut dedup_candidates = Vec::new();

    for ollama_dir in &roots.ollama_models_dirs {
        if cancel.is_cancelled() {
            return AiModelInventory::default();
        }
        scan_ollama_root(
            ollama_dir,
            cancel,
            &mut models,
            &mut orphan_blobs,
            &mut dedup_candidates,
        );
    }

    for hf_dir in &roots.huggingface_hub_dirs {
        if cancel.is_cancelled() {
            return AiModelInventory::default();
        }
        scan_huggingface_root(
            hf_dir,
            cancel,
            &mut models,
            &mut orphan_blobs,
            &mut dedup_candidates,
        );
    }

    for dir in &roots.lm_studio_dirs {
        if cancel.is_cancelled() {
            return AiModelInventory::default();
        }
        scan_weight_tree(
            dir,
            AiModelRuntime::LmStudio,
            cancel,
            &mut models,
            &mut dedup_candidates,
        );
    }

    for dir in &roots.mlx_dirs {
        if cancel.is_cancelled() {
            return AiModelInventory::default();
        }
        scan_weight_tree(
            dir,
            AiModelRuntime::Mlx,
            cancel,
            &mut models,
            &mut dedup_candidates,
        );
    }

    let comfy_dirs = normalize_comfy_roots(&roots.comfyui_dirs);
    for dir in &comfy_dirs {
        if cancel.is_cancelled() {
            return AiModelInventory::default();
        }
        scan_weight_tree(
            dir,
            AiModelRuntime::ComfyUi,
            cancel,
            &mut models,
            &mut dedup_candidates,
        );
    }

    for (dirs, runtime) in [
        (&roots.fastembed_dirs, AiModelRuntime::FastEmbed),
        (&roots.chroma_dirs, AiModelRuntime::Chroma),
        (&roots.tabnine_dirs, AiModelRuntime::Tabnine),
        (&roots.gpt4all_dirs, AiModelRuntime::Gpt4All),
        (&roots.jan_dirs, AiModelRuntime::Jan),
    ] {
        for dir in dirs {
            if cancel.is_cancelled() {
                return AiModelInventory::default();
            }
            scan_weight_tree(dir, runtime, cancel, &mut models, &mut dedup_candidates);
        }
    }

    for docker_dir in &roots.docker_model_dirs {
        if cancel.is_cancelled() {
            return AiModelInventory::default();
        }
        scan_docker_model_runner_root(
            docker_dir,
            cancel,
            &mut models,
            &mut orphan_blobs,
            &mut dedup_candidates,
        );
    }

    for (dirs, runtime) in [
        (&roots.sglang_dirs, AiModelRuntime::SgLang),
        (&roots.flashinfer_dirs, AiModelRuntime::FlashInfer),
    ] {
        for dir in dirs {
            if cancel.is_cancelled() {
                return AiModelInventory::default();
            }
            scan_inference_runtime_dir(dir, runtime, cancel, &mut models, &mut dedup_candidates);
        }
    }

    if cancel.is_cancelled() {
        return AiModelInventory::default();
    }

    let (duplicate_clusters, hash_by_path) = compute_duplicate_clusters(dedup_candidates, cancel);
    if cancel.is_cancelled() {
        return AiModelInventory::default();
    }

    for model in &mut models {
        if model.sha256.is_none()
            && let Some(hash) = hash_by_path.get(&model.path)
        {
            model.sha256 = Some(hash.clone());
        } else if model.sha256.is_none()
            && model.blob_paths.len() == 1
            && let Some(hash) = hash_by_path.get(&model.blob_paths[0])
        {
            model.sha256 = Some(hash.clone());
        }
    }

    models.sort_by(|a, b| a.path.cmp(&b.path));
    orphan_blobs.sort_by(|a, b| a.path.cmp(&b.path));

    let orphan_bytes = orphan_blobs
        .iter()
        .fold(0u64, |acc, b| acc.saturating_add(b.size_bytes));
    let duplicate_reclaimable_bytes = duplicate_clusters
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.reclaimable_bytes));
    let total_bytes = compute_dedup_inventory_bytes(&models, &orphan_blobs);

    AiModelInventory {
        models,
        orphan_blobs,
        duplicate_clusters,
        total_bytes,
        orphan_bytes,
        duplicate_reclaimable_bytes,
    }
}

fn normalize_comfy_roots(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for dir in dirs {
        if !is_real_dir(dir) {
            continue;
        }
        let dir_name = dir
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase());
        if matches!(dir_name.as_deref(), Some("checkpoints" | "loras")) {
            if seen.insert(dir.clone()) {
                out.push(dir.clone());
            }
            continue;
        }
        let checkpoints = dir.join("checkpoints");
        let loras = dir.join("loras");
        let mut found_subdir = false;
        for sub in [checkpoints, loras] {
            if is_real_dir(&sub) {
                found_subdir = true;
                if seen.insert(sub.clone()) {
                    out.push(sub);
                }
            }
        }
        if !found_subdir && seen.insert(dir.clone()) {
            out.push(dir.clone());
        }
    }

    out
}

fn compute_dedup_inventory_bytes(models: &[AiModelEntry], orphans: &[AiModelEntry]) -> u64 {
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut total = 0u64;

    let mut add_file = |path: &Path| {
        if !seen_paths.insert(path.to_path_buf()) {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 && !seen_inodes.insert((meta.dev(), meta.ino())) {
                return;
            }
        }
        total = total.saturating_add(meta.len());
    };

    for entry in models.iter().chain(orphans.iter()) {
        if entry.blob_paths.is_empty() {
            add_file(&entry.path);
        } else {
            for blob in &entry.blob_paths {
                add_file(blob);
            }
        }
    }

    total
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    config: Option<OciDescriptor>,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    #[serde(default)]
    digest: String,
    #[serde(default)]
    size: u64,
}

fn digest_to_ollama_blob_name(digest: &str) -> Option<(String, Option<String>)> {
    let trimmed = digest.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return None;
    }
    if let Some(hex) = trimmed.strip_prefix("sha256:") {
        if !is_valid_sha256_hex(hex) {
            return None;
        }
        return Some((
            format!("sha256-{}", hex.to_ascii_lowercase()),
            Some(hex.to_ascii_lowercase()),
        ));
    }
    if let Some(hex) = trimmed.strip_prefix("sha256-") {
        if !is_valid_sha256_hex(hex) {
            return None;
        }
        return Some((
            format!("sha256-{}", hex.to_ascii_lowercase()),
            Some(hex.to_ascii_lowercase()),
        ));
    }
    if let Some((alg, hex)) = trimmed.split_once(':')
        && !alg.is_empty()
        && alg.bytes().all(|b| b.is_ascii_alphanumeric())
        && hex.len() >= 16
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some((
            format!("{}-{}", alg.to_ascii_lowercase(), hex.to_ascii_lowercase()),
            None,
        ));
    }
    None
}

fn resolve_oci_blob_path(
    blobs_dir: &Path,
    digest: &str,
) -> Option<(String, PathBuf, Option<String>)> {
    let trimmed = digest.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return None;
    }
    if let Some((flat_name, hex_opt)) = digest_to_ollama_blob_name(trimmed) {
        let flat_path = blobs_dir.join(&flat_name);
        if regular_file_meta(&flat_path).is_some() {
            return Some((flat_name, flat_path, hex_opt));
        }
        if let Some((alg, hex)) = trimmed.split_once(':') {
            let alg_lower = alg.to_ascii_lowercase();
            let hex_lower = hex.to_ascii_lowercase();
            let oci_rel = format!("{alg_lower}/{hex_lower}");
            let oci_path = blobs_dir.join(&alg_lower).join(&hex_lower);
            if regular_file_meta(&oci_path).is_some() {
                return Some((oci_rel, oci_path, hex_opt));
            }
        }
        return Some((flat_name, flat_path, hex_opt));
    }
    None
}

fn scan_ollama_root(
    ollama_dir: &Path,
    cancel: &CancellationToken,
    models: &mut Vec<AiModelEntry>,
    orphan_blobs: &mut Vec<AiModelEntry>,
    dedup_candidates: &mut Vec<DedupCandidate>,
) {
    scan_oci_model_root(
        ollama_dir,
        AiModelRuntime::Ollama,
        "ai.ollama",
        cancel,
        models,
        orphan_blobs,
        dedup_candidates,
    );
}

fn scan_docker_model_runner_root(
    docker_dir: &Path,
    cancel: &CancellationToken,
    models: &mut Vec<AiModelEntry>,
    orphan_blobs: &mut Vec<AiModelEntry>,
    dedup_candidates: &mut Vec<DedupCandidate>,
) {
    scan_oci_model_root(
        docker_dir,
        AiModelRuntime::DockerModelRunner,
        "ai.docker_model",
        cancel,
        models,
        orphan_blobs,
        dedup_candidates,
    );
    // Also discover any standalone .gguf/.safetensors weights placed directly under the root.
    if !cancel.is_cancelled() {
        let before_len = models.len();
        scan_weight_tree(
            docker_dir,
            AiModelRuntime::DockerModelRunner,
            cancel,
            models,
            dedup_candidates,
        );
        // Prevent double-counting any blob already tracked via manifests.
        let tracked_blobs: HashSet<PathBuf> = models[..before_len]
            .iter()
            .flat_map(|m| m.blob_paths.iter().cloned())
            .collect();
        if !tracked_blobs.is_empty() {
            let mut idx = before_len;
            while idx < models.len() {
                if tracked_blobs.contains(&models[idx].path) {
                    models.remove(idx);
                } else {
                    idx += 1;
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct OciIndexManifest {
    #[serde(default)]
    manifests: Vec<OciIndexDescriptor>,
}

#[derive(Debug, Deserialize)]
struct OciIndexDescriptor {
    #[serde(default)]
    digest: String,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

fn scan_oci_model_root(
    root_dir: &Path,
    runtime: AiModelRuntime,
    id_prefix: &str,
    cancel: &CancellationToken,
    models: &mut Vec<AiModelEntry>,
    orphan_blobs: &mut Vec<AiModelEntry>,
    dedup_candidates: &mut Vec<DedupCandidate>,
) {
    let manifests_dir = root_dir.join("manifests");
    let blobs_dir = root_dir.join("blobs");
    let mut referenced_blob_keys: HashSet<String> = HashSet::new();
    let mut manifest_sources: Vec<(PathBuf, String, OciManifest)> = Vec::new();

    if is_real_dir(&manifests_dir) {
        let mut manifest_files = Vec::new();
        for entry_res in serial_walk_dir(&manifests_dir) {
            if cancel.is_cancelled() {
                return;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            manifest_files.push(entry.path());
        }
        manifest_files.sort();

        for manifest_path in manifest_files {
            if cancel.is_cancelled() {
                return;
            }
            let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<OciManifest>(&raw) else {
                continue;
            };
            let model_name = derive_ollama_model_name(&manifests_dir, &manifest_path);
            manifest_sources.push((manifest_path, model_name, parsed));
        }
    }

    // Standard OCI layout `index.json` (used by Docker Model Runner OCI stores).
    let index_path = root_dir.join("index.json");
    if regular_file_meta(&index_path).is_some()
        && let Ok(index_raw) = std::fs::read_to_string(&index_path)
        && let Ok(index) = serde_json::from_str::<OciIndexManifest>(&index_raw)
    {
        for desc in index.manifests {
            let Some((blob_key, blob_path, _hex)) = resolve_oci_blob_path(&blobs_dir, &desc.digest)
            else {
                continue;
            };
            referenced_blob_keys.insert(blob_key);
            let Ok(raw) = std::fs::read_to_string(&blob_path) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<OciManifest>(&raw) else {
                continue;
            };
            let model_name = desc
                .annotations
                .get("org.opencontainers.image.ref.name")
                .or_else(|| desc.annotations.get("com.docker.model.name"))
                .cloned()
                .unwrap_or_else(|| desc.digest.clone());
            manifest_sources.push((blob_path, model_name, parsed));
        }
    }

    let orphan_prefix = format!("{id_prefix}.orphan");
    for (manifest_path, model_name, parsed) in manifest_sources {
        if cancel.is_cancelled() {
            return;
        }
        let mut quant = extract_quant_hint(&model_name);
        let mut blob_paths = Vec::new();
        let mut size_bytes = 0u64;
        let mut latest_mtime = std::fs::symlink_metadata(&manifest_path)
            .ok()
            .and_then(|m| m.modified().ok());

        let mut primary_blob: Option<(PathBuf, Option<String>, u64)> = None;
        let mut seen_layer_blobs = HashSet::new();

        if let Some(cfg) = &parsed.config
            && let Some((blob_key, cfg_path, _hex)) = resolve_oci_blob_path(&blobs_dir, &cfg.digest)
        {
            referenced_blob_keys.insert(blob_key);
            if let Some((actual_len, mtime)) = regular_file_meta(&cfg_path) {
                if seen_layer_blobs.insert(cfg_path.clone()) {
                    blob_paths.push(cfg_path.clone());
                    size_bytes = size_bytes.saturating_add(actual_len);
                }
                latest_mtime = max_system_time(latest_mtime, mtime);
                if quant.is_none() && actual_len <= 1024 * 1024 {
                    quant = extract_ollama_config_quant(&cfg_path);
                }
            }
        }

        for layer in &parsed.layers {
            let Some((blob_key, blob_path, hex_opt)) =
                resolve_oci_blob_path(&blobs_dir, &layer.digest)
            else {
                continue;
            };
            referenced_blob_keys.insert(blob_key);
            let disk_meta = regular_file_meta(&blob_path);
            let disk_len = disk_meta.map(|(l, _)| l).unwrap_or(0);
            if let Some((actual_len, mtime)) = disk_meta {
                if seen_layer_blobs.insert(blob_path.clone()) {
                    blob_paths.push(blob_path.clone());
                    size_bytes = size_bytes.saturating_add(actual_len);
                }
                latest_mtime = max_system_time(latest_mtime, mtime);
            }

            let mt_lower = layer.media_type.to_ascii_lowercase();
            let is_model_layer = mt_lower == "application/vnd.ollama.image.model"
                || mt_lower.ends_with(".model")
                || mt_lower.contains("gguf")
                || mt_lower.contains("safetensors")
                || mt_lower.contains("vnd.docker.ai");
            let effective_len = if disk_len > 0 { disk_len } else { layer.size };
            let is_larger_than_prev = primary_blob
                .as_ref()
                .is_none_or(|(_, _, prev)| *prev == 0 || effective_len > *prev);
            if is_model_layer || is_larger_than_prev {
                primary_blob = Some((blob_path, hex_opt, effective_len));
            }
        }

        let primary_sha256 = primary_blob.as_ref().and_then(|(_, hex, _)| hex.clone());
        let entry = AiModelEntry {
            id: make_item_id(id_prefix, &manifest_path.to_string_lossy()),
            runtime,
            model_name,
            quant,
            size_bytes,
            last_used: latest_mtime.map(DateTime::<Utc>::from),
            path: manifest_path,
            blob_paths,
            sha256: primary_sha256,
            is_orphan: false,
        };

        if let Some((weight_path, _, weight_size)) = primary_blob
            && weight_size > 0
            && regular_file_meta(&weight_path).is_some()
        {
            let mut cand_entry = entry.clone();
            cand_entry.size_bytes = weight_size;
            cand_entry.path = weight_path.clone();
            dedup_candidates.push(DedupCandidate {
                entry: cand_entry,
                inode_key: file_inode_key(&weight_path),
                file_path: weight_path,
            });
        }

        models.push(entry);
    }

    if is_real_dir(&blobs_dir) {
        let mut blob_files = Vec::new();
        for entry_res in serial_walk_dir(&blobs_dir).max_depth(3) {
            if cancel.is_cancelled() {
                return;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            blob_files.push(entry.path());
        }
        blob_files.sort();

        for blob_path in blob_files {
            if cancel.is_cancelled() {
                return;
            }
            let Ok(meta) = std::fs::symlink_metadata(&blob_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Ok(rel) = blob_path.strip_prefix(&blobs_dir) else {
                continue;
            };
            let rel_key = rel.to_string_lossy().replace('\\', "/");
            let Some(file_name) = blob_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if referenced_blob_keys.contains(&rel_key) || referenced_blob_keys.contains(file_name) {
                continue;
            }

            let sha256 = file_name
                .strip_prefix("sha256-")
                .or_else(|| rel_key.strip_prefix("sha256/").filter(|s| !s.contains('/')))
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_ascii_lowercase);
            let last_used = meta.modified().ok().map(DateTime::<Utc>::from);

            orphan_blobs.push(AiModelEntry {
                id: make_item_id(&orphan_prefix, &blob_path.to_string_lossy()),
                runtime,
                model_name: format!("orphan:{rel_key}"),
                quant: None,
                size_bytes: meta.len(),
                last_used,
                path: blob_path.clone(),
                blob_paths: vec![blob_path],
                sha256,
                is_orphan: true,
            });
        }
    }
}

fn derive_ollama_model_name(manifests_dir: &Path, manifest_path: &Path) -> String {
    let rel = manifest_path
        .strip_prefix(manifests_dir)
        .unwrap_or(manifest_path);
    let parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();

    match parts.as_slice() {
        [_registry, namespace, model, tag] if namespace == "library" => format!("{model}:{tag}"),
        [_registry, namespace, model, tag] => format!("{namespace}/{model}:{tag}"),
        [namespace, model, tag] if namespace == "library" => format!("{model}:{tag}"),
        [namespace, model, tag] => format!("{namespace}/{model}:{tag}"),
        [model, tag] => format!("{model}:{tag}"),
        _ => rel.to_string_lossy().into_owned(),
    }
}

fn extract_mlx_config_quant(cfg_path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(cfg_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return None;
    }
    let raw = std::fs::read_to_string(cfg_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    if let Some(bits) = val
        .get("quantization")
        .or_else(|| val.get("quantization_config"))
        .and_then(|q| q.get("bits"))
        .and_then(|b| b.as_u64())
    {
        return Some(format!("{bits}bit"));
    }
    if let Some(dtype) = val.get("torch_dtype").and_then(|v| v.as_str()) {
        return extract_quant_hint(dtype);
    }
    None
}

fn extract_ollama_config_quant(cfg_path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(cfg_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    for key in ["model_quantization", "file_type", "quantization"] {
        if let Some(s) = val.get(key).and_then(|v| v.as_str())
            && let Some(q) = extract_quant_hint(s)
        {
            return Some(q);
        }
    }
    None
}

fn scan_huggingface_root(
    hf_hub_dir: &Path,
    cancel: &CancellationToken,
    models: &mut Vec<AiModelEntry>,
    orphan_blobs: &mut Vec<AiModelEntry>,
    dedup_candidates: &mut Vec<DedupCandidate>,
) {
    let Ok(entries) = std::fs::read_dir(hf_hub_dir) else {
        return;
    };
    let mut model_dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    model_dirs.sort();

    for model_dir in model_dirs {
        if cancel.is_cancelled() {
            return;
        }
        if !is_real_dir(&model_dir) {
            continue;
        }
        let Some(dir_name) = model_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !dir_name.starts_with("models--") {
            continue;
        }

        let model_name = dir_name
            .strip_prefix("models--")
            .unwrap_or(dir_name)
            .replace("--", "/");
        let blobs_dir = model_dir.join("blobs");
        let snapshots_dir = model_dir.join("snapshots");

        let mut referenced_blob_names: HashSet<String> = HashSet::new();
        let mut unique_files: HashMap<PathBuf, u64> = HashMap::new();
        let mut weight_hints: Vec<(PathBuf, String, u64)> = Vec::new();
        let mut quant: Option<String> = extract_quant_hint(&model_name);
        let mut latest_mtime: Option<SystemTime> = std::fs::symlink_metadata(&model_dir)
            .ok()
            .and_then(|m| m.modified().ok());

        let mut saw_regular_snapshot_file = false;
        if is_real_dir(&snapshots_dir) {
            for entry_res in serial_walk_dir(&snapshots_dir) {
                if cancel.is_cancelled() {
                    return;
                }
                let Ok(entry) = entry_res else {
                    continue;
                };
                let entry_path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                    continue;
                };
                let file_name = entry_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();

                if meta.file_type().is_symlink() {
                    let Some(target) = resolve_hf_blob_target(&entry_path, &blobs_dir) else {
                        continue;
                    };
                    if let Some(blob_name) = target.file_name().and_then(|n| n.to_str()) {
                        referenced_blob_names.insert(blob_name.to_string());
                    }
                    if let Some((len, mtime)) = regular_file_meta(&target) {
                        unique_files.entry(target.clone()).or_insert(len);
                        latest_mtime = max_system_time(latest_mtime, mtime);
                        if quant.is_none() {
                            quant = extract_quant_hint(&file_name);
                        }
                        if is_weight_filename(&file_name) {
                            weight_hints.push((target, file_name, len));
                        }
                    }
                } else if meta.is_file() {
                    saw_regular_snapshot_file = true;
                    let len = meta.len();
                    unique_files.entry(entry_path.clone()).or_insert(len);
                    latest_mtime = max_system_time(latest_mtime, meta.modified().ok());
                    if quant.is_none() {
                        quant = extract_quant_hint(&file_name);
                    }
                    if is_weight_filename(&file_name) {
                        weight_hints.push((entry_path, file_name, len));
                    }
                }
            }
        }

        // Deduplicate size by inode on Unix so hardlinked snapshot copies aren't double-counted.
        let (blob_paths, size_bytes) = dedup_file_map(&unique_files);
        let entry = AiModelEntry {
            id: make_item_id("ai.huggingface", &model_dir.to_string_lossy()),
            runtime: AiModelRuntime::HuggingFace,
            model_name: model_name.clone(),
            quant,
            size_bytes,
            last_used: latest_mtime.map(DateTime::<Utc>::from),
            path: model_dir.clone(),
            blob_paths,
            sha256: None,
            is_orphan: false,
        };

        let mut seen_weight_paths = HashSet::new();
        for (weight_path, weight_file_name, weight_len) in weight_hints {
            if weight_len == 0 || !seen_weight_paths.insert(weight_path.clone()) {
                continue;
            }
            let mut cand_entry = entry.clone();
            cand_entry.model_name = format!("{model_name}/{weight_file_name}");
            cand_entry.quant = extract_quant_hint(&weight_file_name).or(entry.quant.clone());
            cand_entry.size_bytes = weight_len;
            cand_entry.path = weight_path.clone();
            cand_entry.blob_paths = vec![weight_path.clone()];
            dedup_candidates.push(DedupCandidate {
                entry: cand_entry,
                inode_key: file_inode_key(&weight_path),
                file_path: weight_path,
            });
        }

        if !unique_files.is_empty() || is_real_dir(&snapshots_dir) {
            models.push(entry);
        }

        if is_real_dir(&blobs_dir) && !saw_regular_snapshot_file {
            let Ok(blob_entries) = std::fs::read_dir(&blobs_dir) else {
                continue;
            };
            let mut blob_files: Vec<PathBuf> = blob_entries.flatten().map(|e| e.path()).collect();
            blob_files.sort();
            for blob_path in blob_files {
                if cancel.is_cancelled() {
                    return;
                }
                let Ok(meta) = std::fs::symlink_metadata(&blob_path) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let Some(blob_name) = blob_path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if referenced_blob_names.contains(blob_name) {
                    continue;
                }
                let sha256 = (blob_name.len() == 64
                    && blob_name.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| blob_name.to_ascii_lowercase());
                let last_used = meta.modified().ok().map(DateTime::<Utc>::from);
                orphan_blobs.push(AiModelEntry {
                    id: make_item_id("ai.huggingface.orphan", &blob_path.to_string_lossy()),
                    runtime: AiModelRuntime::HuggingFace,
                    model_name: format!("{model_name}/orphan:{blob_name}"),
                    quant: None,
                    size_bytes: meta.len(),
                    last_used,
                    path: blob_path.clone(),
                    blob_paths: vec![blob_path],
                    sha256,
                    is_orphan: true,
                });
            }
        }
    }
}

fn resolve_hf_blob_target(snapshot_file: &Path, blobs_dir: &Path) -> Option<PathBuf> {
    let target = std::fs::read_link(snapshot_file).ok()?;
    let joined = if target.is_absolute() {
        target
    } else {
        snapshot_file.parent()?.join(target)
    };
    let blobs_canon =
        std::fs::canonicalize(blobs_dir).or_else(|_| normalize_lexical(blobs_dir).ok_or(()));
    let target_canon = std::fs::canonicalize(&joined)
        .ok()
        .or_else(|| normalize_lexical(&joined))?;
    if target_canon.parent() == blobs_canon.as_deref().ok()
        || normalize_lexical(&joined).as_ref().and_then(|p| p.parent()) == Some(blobs_dir)
    {
        return regular_file_meta(&target_canon).map(|_| target_canon);
    }
    None
}

fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    Some(out)
}

fn dedup_file_map(files: &HashMap<PathBuf, u64>) -> (Vec<PathBuf>, u64) {
    let mut paths: Vec<PathBuf> = files.keys().cloned().collect();
    paths.sort();

    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut total = 0u64;

    for p in &paths {
        let len = files.get(p).copied().unwrap_or(0);
        #[cfg(unix)]
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 && !seen_inodes.insert((meta.dev(), meta.ino())) {
                continue;
            }
        }
        total = total.saturating_add(len);
    }

    (paths, total)
}

fn scan_weight_tree(
    root: &Path,
    runtime: AiModelRuntime,
    cancel: &CancellationToken,
    models: &mut Vec<AiModelEntry>,
    dedup_candidates: &mut Vec<DedupCandidate>,
) {
    if !is_real_dir(root) {
        return;
    }

    let mut weight_files = Vec::new();
    for entry_res in serial_walk_dir(root) {
        if cancel.is_cancelled() {
            return;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if is_weight_filename(&file_name) {
            weight_files.push(path);
        }
    }
    weight_files.sort();

    let runtime_prefix = runtime_id_prefix(runtime);

    for path in weight_files {
        if cancel.is_cancelled() {
            return;
        }
        let Some((size_bytes, mtime)) = regular_file_meta(&path) else {
            continue;
        };
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let model_name = rel.to_string_lossy().replace('\\', "/");
        let quant = extract_quant_hint(&model_name).or_else(|| {
            path.parent()
                .and_then(|parent| extract_mlx_config_quant(&parent.join("config.json")))
        });

        let entry = AiModelEntry {
            id: make_item_id(runtime_prefix, &path.to_string_lossy()),
            runtime,
            model_name,
            quant,
            size_bytes,
            last_used: mtime.map(DateTime::<Utc>::from),
            path: path.clone(),
            blob_paths: vec![path.clone()],
            sha256: None,
            is_orphan: false,
        };

        if size_bytes > 0 {
            dedup_candidates.push(DedupCandidate {
                entry: entry.clone(),
                inode_key: file_inode_key(&path),
                file_path: path,
            });
        }
        models.push(entry);
    }
}

fn runtime_id_prefix(runtime: AiModelRuntime) -> &'static str {
    match runtime {
        AiModelRuntime::LmStudio => "ai.lmstudio",
        AiModelRuntime::Mlx => "ai.mlx",
        AiModelRuntime::ComfyUi => "ai.comfyui",
        AiModelRuntime::Ollama => "ai.ollama",
        AiModelRuntime::HuggingFace => "ai.huggingface",
        AiModelRuntime::FastEmbed => "ai.fastembed",
        AiModelRuntime::Chroma => "ai.chroma",
        AiModelRuntime::Tabnine => "ai.tabnine",
        AiModelRuntime::Gpt4All => "ai.gpt4all",
        AiModelRuntime::DockerModelRunner => "ai.docker_model",
        AiModelRuntime::SgLang => "ai.sglang",
        AiModelRuntime::Jan => "ai.jan",
        AiModelRuntime::FlashInfer => "ai.flashinfer",
    }
}

fn scan_inference_runtime_dir(
    root: &Path,
    runtime: AiModelRuntime,
    cancel: &CancellationToken,
    models: &mut Vec<AiModelEntry>,
    dedup_candidates: &mut Vec<DedupCandidate>,
) {
    if !is_real_dir(root) || cancel.is_cancelled() {
        return;
    }
    scan_weight_tree(root, runtime, cancel, models, dedup_candidates);
    if cancel.is_cancelled() {
        return;
    }

    // Also capture non-weight compiled kernel / inference cache artifacts (e.g. .cubin/.so/.pt).
    let mut cache_files = Vec::new();
    let mut total_bytes = 0u64;
    let mut latest_mtime: Option<SystemTime> = None;

    for entry_res in serial_walk_dir(root) {
        if cancel.is_cancelled() {
            return;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if is_weight_filename(&file_name) {
            continue;
        }
        if let Some((len, mtime)) = regular_file_meta(&path)
            && len > 0
        {
            total_bytes = total_bytes.saturating_add(len);
            latest_mtime = max_system_time(latest_mtime, mtime);
            cache_files.push(path);
        }
    }

    if !cache_files.is_empty() && total_bytes > 0 {
        cache_files.sort();
        let dir_label = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| runtime.display_name().to_string());
        models.push(AiModelEntry {
            id: make_item_id(runtime_id_prefix(runtime), &root.to_string_lossy()),
            runtime,
            model_name: format!("{dir_label} (kernel/inference cache)"),
            quant: None,
            size_bytes: total_bytes,
            last_used: latest_mtime.map(DateTime::<Utc>::from),
            path: root.to_path_buf(),
            blob_paths: cache_files,
            sha256: None,
            is_orphan: false,
        });
    }
}

fn compute_duplicate_clusters(
    candidates: Vec<DedupCandidate>,
    cancel: &CancellationToken,
) -> (Vec<AiModelDuplicateCluster>, HashMap<PathBuf, String>) {
    let mut by_size: BTreeMap<u64, Vec<DedupCandidate>> = BTreeMap::new();
    let mut seen_candidate_keys = HashSet::new();

    for cand in candidates {
        if cand.entry.size_bytes == 0 {
            continue;
        }
        // Keep one candidate per (runtime, file_path) so we don't duplicate within the same path.
        if !seen_candidate_keys.insert((cand.entry.runtime, cand.file_path.clone())) {
            continue;
        }
        by_size.entry(cand.entry.size_bytes).or_default().push(cand);
    }

    let mut clusters = Vec::new();
    let mut hash_by_path: HashMap<PathBuf, String> = HashMap::new();

    for (size_bytes, bucket) in by_size {
        if cancel.is_cancelled() {
            return (Vec::new(), HashMap::new());
        }
        if bucket.len() < 2 || !has_multiple_physical_copies(&bucket) {
            continue;
        }

        let fp_results: Vec<(String, DedupCandidate)> = bucket
            .into_par_iter()
            .filter_map(|cand| {
                if cancel.is_cancelled() {
                    return None;
                }
                prefilter_fingerprint(&cand.file_path, size_bytes).map(|fp| (fp, cand))
            })
            .collect();
        if cancel.is_cancelled() {
            return (Vec::new(), HashMap::new());
        }

        let mut by_prefilter: BTreeMap<String, Vec<DedupCandidate>> = BTreeMap::new();
        for (fp, cand) in fp_results {
            by_prefilter.entry(fp).or_default().push(cand);
        }

        for (_fp, pre_group) in by_prefilter {
            if pre_group.len() < 2 || !has_multiple_physical_copies(&pre_group) {
                continue;
            }

            // Deduplicate hashing work across paths not already in `hash_by_path` and without
            // a valid pre-parsed SHA-256 digest (e.g., Ollama manifests).
            let paths_to_hash: Vec<PathBuf> = pre_group
                .iter()
                .filter(|cand| {
                    !hash_by_path.contains_key(&cand.file_path)
                        && !cand
                            .entry
                            .sha256
                            .as_deref()
                            .is_some_and(is_valid_sha256_hex)
                })
                .map(|cand| cand.file_path.clone())
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();

            let computed_hashes: Vec<(PathBuf, Option<String>)> = paths_to_hash
                .into_par_iter()
                .map(|path| {
                    if cancel.is_cancelled() {
                        return (path, None);
                    }
                    let digest = sha256_file_hex(&path, u64::MAX);
                    (path, digest)
                })
                .collect();
            if cancel.is_cancelled() {
                return (Vec::new(), HashMap::new());
            }
            for (path, digest_opt) in computed_hashes {
                if let Some(digest) = digest_opt {
                    hash_by_path.entry(path).or_insert(digest);
                }
            }

            let mut by_sha: BTreeMap<String, Vec<DedupCandidate>> = BTreeMap::new();
            for mut cand in pre_group {
                if cancel.is_cancelled() {
                    return (Vec::new(), HashMap::new());
                }
                let sha = if let Some(cached) = hash_by_path.get(&cand.file_path) {
                    Some(cached.clone())
                } else if let Some(existing) = cand
                    .entry
                    .sha256
                    .as_deref()
                    .filter(|s| is_valid_sha256_hex(s))
                {
                    let digest = existing.to_ascii_lowercase();
                    hash_by_path
                        .entry(cand.file_path.clone())
                        .or_insert_with(|| digest.clone());
                    Some(digest)
                } else {
                    None
                };
                if let Some(digest) = sha {
                    cand.entry.sha256 = Some(digest.clone());
                    by_sha.entry(digest).or_default().push(cand);
                }
            }

            for (sha256, mut group) in by_sha {
                if group.len() < 2 || !has_multiple_physical_copies(&group) {
                    continue;
                }
                group.sort_by(|a, b| a.entry.path.cmp(&b.entry.path));
                let physical_copies = count_physical_copies(&group);
                let reclaimable_bytes =
                    size_bytes.saturating_mul((physical_copies as u64).saturating_sub(1));
                let entries = group.into_iter().map(|c| c.entry).collect();

                clusters.push(AiModelDuplicateCluster {
                    sha256_or_key: sha256,
                    size_bytes,
                    reclaimable_bytes,
                    entries,
                });
            }
        }
    }

    clusters.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| a.sha256_or_key.cmp(&b.sha256_or_key))
    });

    (clusters, hash_by_path)
}

fn has_multiple_physical_copies(group: &[DedupCandidate]) -> bool {
    count_physical_copies(group) >= 2
}

fn count_physical_copies(group: &[DedupCandidate]) -> usize {
    let mut distinct_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut unkeyed_paths: HashSet<&Path> = HashSet::new();
    for cand in group {
        if let Some(ino) = cand.inode_key {
            distinct_inodes.insert(ino);
        } else {
            unkeyed_paths.insert(&cand.file_path);
        }
    }
    distinct_inodes.len().saturating_add(unkeyed_paths.len())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn prefilter_fingerprint(path: &Path, size_bytes: u64) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut sample = Vec::with_capacity(PREFILTER_CHUNK_BYTES * 2);

    let head_len = usize::try_from(size_bytes.min(PREFILTER_CHUNK_BYTES as u64))
        .unwrap_or(PREFILTER_CHUNK_BYTES);
    let mut head = vec![0u8; head_len];
    file.read_exact(&mut head).ok()?;
    sample.extend_from_slice(&head);

    if size_bytes > PREFILTER_CHUNK_BYTES as u64 {
        let tail_start = size_bytes.saturating_sub(PREFILTER_CHUNK_BYTES as u64);
        let tail_len = (size_bytes - tail_start) as usize;
        file.seek(SeekFrom::Start(tail_start)).ok()?;
        let mut tail = vec![0u8; tail_len];
        file.read_exact(&mut tail).ok()?;
        sample.extend_from_slice(&tail);
    }

    Some(sha256_hex(&sample))
}

fn file_inode_key(path: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.is_file())
            .map(|m| (m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

fn regular_file_meta(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    Some((meta.len(), meta.modified().ok()))
}

fn max_system_time(a: Option<SystemTime>, b: Option<SystemTime>) -> Option<SystemTime> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Returns `true` if `filename` has a recognized local LLM/diffusion weight extension.
pub fn is_weight_filename(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".gguf")
        || lower.ends_with(".safetensors")
        || lower.ends_with(".onnx")
        || lower.ends_with(".bin")
        || lower.ends_with(".ckpt")
}

/// Extracts a normalized quantization token (such as `q4_k_m`, `q8_0`, `fp16`) from a model
/// tag, filename, or path string.
pub fn extract_quant_hint(raw: &str) -> Option<String> {
    const QUANT_TOKENS: &[&str] = &[
        "iq2_xxs", "iq3_xxs", "iq1_s", "iq1_m", "iq2_xs", "iq2_s", "iq2_m", "iq3_xs", "iq3_s",
        "iq3_m", "iq4_nl", "iq4_xs", "q2_k_l", "q2_k", "q3_k_s", "q3_k_m", "q3_k_l", "q4_k_s",
        "q4_k_m", "q4_k_l", "q4_k", "q5_k_s", "q5_k_m", "q5_k_l", "q5_k", "q6_k", "q4_0", "q4_1",
        "q5_0", "q5_1", "q8_0", "q8_1", "mxfp4", "bf16", "fp16", "f16", "fp32", "f32", "fp8",
        "int4", "int8", "4bit", "8bit",
    ];

    let lower = raw.to_ascii_lowercase().replace('-', "_");
    for token in QUANT_TOKENS {
        if contains_token(&lower, token) {
            return Some((*token).to_string());
        }
    }
    None
}

fn contains_token(haystack: &str, token: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(token) {
        let idx = start + rel;
        let end = idx + token.len();
        let before_ok = idx == 0 || !haystack[..idx].ends_with(|c: char| c.is_ascii_alphanumeric());
        let after_ok = end == haystack.len()
            || !haystack[end..].starts_with(|c: char| c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

const AI_MODEL_PROCESS_GUARDS: &[&str] = &[
    "ollama",
    "ollama.exe",
    "huggingface-cli",
    "vllm",
    "sglang",
    "jan",
    "Jan",
    "docker",
    "lm-studio",
    "LM Studio",
    "lmstudio",
];

/// Built-in cleaner module exposing safe, manifest-checked orphaned AI model blob cleanup
/// (without ever proposing whole-folder `FileDelete` on `~/.ollama/models/blobs` or
/// `~/.docker/models/blobs`).
pub struct AiModelsCleaner;

#[async_trait]
impl CleanerModule for AiModelsCleaner {
    fn governed_roots(&self, ctx: &ScanContext<'_>) -> Vec<PathBuf> {
        let mut roots = resolve_env_override_paths("OLLAMA_MODELS", "blobs", &ctx.paths.home);
        roots.extend(resolve_env_override_paths(
            "DOCKER_MODEL_RUNNER_MODELS",
            "blobs",
            &ctx.paths.home,
        ));
        for tmpl in ["~/.ollama/models/blobs", "~/.docker/models/blobs"] {
            if let Some(default_blobs) = ctx.paths.expand_template(tmpl) {
                roots.push(default_blobs);
            }
        }
        roots
    }

    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.ai_models".to_string(),
            name: "AI Model Orphan Blobs".to_string(),
            description: "Safely identifies unreferenced Ollama model weight blobs (manifest-checked; never deletes active model manifests)".to_string(),
            category: CleanerCategory::AiAgent,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let processes = list_processes_blocking_safe(ctx.inspector)?;
        let guard_process_names: Vec<String> = AI_MODEL_PROCESS_GUARDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let active_pids = matching_process_pids(&processes, &guard_process_names);
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let inventory = scan_ai_models(&paths, &cancel_bg);
            if cancel_bg.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;
            for orphan in inventory.orphan_blobs {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if is_excluded(&orphan.path, &excludes) {
                    continue;
                }
                let (allocated_bytes, file_count) =
                    measure_path(&orphan.path, &cancel_bg).unwrap_or((orphan.size_bytes, 1));
                let file_count = file_count.max(1);
                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(allocated_bytes);
                let risk = if active_pids.is_empty() {
                    RiskLevel::Safe
                } else {
                    RiskLevel::Caution
                };
                items.push(CleanItem {
                    id: orphan.id,
                    cleaner_id: "dev.ai_models".to_string(),
                    label: format!(
                        "Orphaned {} Blob: {}",
                        orphan.runtime.display_name(),
                        orphan.model_name
                    ),
                    allowed_root: orphan.path.parent().map(Path::to_path_buf),
                    path: orphan.path,
                    size_bytes: allocated_bytes,
                    file_count,
                    category: CleanerCategory::AiAgent,
                    risk,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: active_pids.clone(),
                    activity: None,
                    guard_process_names: guard_process_names.clone(),
                    guard_app_label: Some("Ollama / Local AI Runtime".to_string()),
                    notes: Some(
                        "Unreferenced Ollama weight blob verified against all local model manifests (safe to delete when Ollama is idle)".to_string(),
                    ),
                });
            }
            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "dev.ai_models", total_files, total_bytes);
        }

        Ok(items)
    }
}

// ---------------------------------------------------------------------------
// Local Vector Databases (`Qdrant`, `LanceDB`, `Milvus`, `Weaviate`)
// ---------------------------------------------------------------------------

/// Supported local vector database engines inspected read-only for storage footprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VectorDbKind {
    Qdrant,
    LanceDb,
    Milvus,
    Weaviate,
}

impl VectorDbKind {
    /// Human-readable display label.
    #[must_use]
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Qdrant => "Qdrant",
            Self::LanceDb => "LanceDB",
            Self::Milvus => "Milvus",
            Self::Weaviate => "Weaviate",
        }
    }

    fn process_names(self) -> &'static [&'static str] {
        match self {
            Self::Qdrant => &["qdrant", "qdrant.exe"],
            Self::LanceDb => &["lancedb"],
            Self::Milvus => &["milvus", "milvus-standalone"],
            Self::Weaviate => &["weaviate"],
        }
    }
}

/// Discovered local vector database storage footprint and optional safe log/tmp cache paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorDbFootprint {
    pub id: String,
    pub kind: VectorDbKind,
    pub path: PathBuf,
    pub total_bytes: u64,
    pub file_count: u64,
    pub safe_cache_paths: Vec<PathBuf>,
    pub safe_cache_bytes: u64,
    pub active_pids: Vec<u32>,
    pub advisory: String,
}

/// Aggregated read-only report of local vector database storage footprints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorDbInventory {
    pub entries: Vec<VectorDbFootprint>,
    pub total_bytes: u64,
    pub total_safe_cache_bytes: u64,
    pub advisories: Vec<String>,
}

/// Explicit root directories used by [`scan_vector_dbs_with_roots`].
#[derive(Debug, Clone, Default)]
pub struct VectorDbRoots {
    pub qdrant_dirs: Vec<PathBuf>,
    pub lancedb_dirs: Vec<PathBuf>,
    pub milvus_dirs: Vec<PathBuf>,
    pub weaviate_dirs: Vec<PathBuf>,
}

impl VectorDbRoots {
    /// Resolves default local vector database storage directories from [`StandardPaths`].
    #[must_use]
    pub fn from_standard_paths(paths: &StandardPaths) -> Self {
        let is_real_home = paths.is_real_home();

        let mut qdrant_dirs =
            resolve_env_override_paths("QDRANT__STORAGE__STORAGE_PATH", "", &paths.home);
        qdrant_dirs.extend(resolve_env_override_paths(
            "QDRANT_STORAGE_PATH",
            "",
            &paths.home,
        ));
        for tmpl in [
            "~/.qdrant",
            "~/.local/share/qdrant",
            "$XDG_DATA_HOME/qdrant",
            "~/Library/Application Support/qdrant",
            "%LOCALAPPDATA%/qdrant",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                qdrant_dirs.push(p);
            }
        }
        if is_real_home {
            qdrant_dirs.push(PathBuf::from("/var/lib/qdrant"));
        }

        let mut lancedb_dirs = resolve_env_override_paths("LANCEDB_URI", "", &paths.home);
        lancedb_dirs.extend(resolve_env_override_paths("LANCEDB_DIR", "", &paths.home));
        for tmpl in [
            "~/.lancedb",
            "~/.local/share/lancedb",
            "$XDG_DATA_HOME/lancedb",
            "~/Library/Application Support/lancedb",
            "%LOCALAPPDATA%/lancedb",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                lancedb_dirs.push(p);
            }
        }

        let mut milvus_dirs = resolve_env_override_paths("MILVUS_DATA_DIR", "", &paths.home);
        milvus_dirs.extend(resolve_env_override_paths(
            "MILVUS_LITE_DIR",
            "",
            &paths.home,
        ));
        for tmpl in [
            "~/.milvus",
            "~/.local/share/milvus",
            "$XDG_DATA_HOME/milvus",
            "~/Library/Application Support/milvus",
            "%LOCALAPPDATA%/milvus",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                milvus_dirs.push(p);
            }
        }
        if is_real_home {
            milvus_dirs.push(PathBuf::from("/var/lib/milvus"));
        }

        let mut weaviate_dirs =
            resolve_env_override_paths("PERSISTENCE_DATA_PATH", "", &paths.home);
        for tmpl in [
            "~/.weaviate",
            "~/.local/share/weaviate",
            "$XDG_DATA_HOME/weaviate",
            "~/Library/Application Support/weaviate",
            "%LOCALAPPDATA%/weaviate",
        ] {
            if let Some(p) = paths.expand_template(tmpl) {
                weaviate_dirs.push(p);
            }
        }
        if is_real_home {
            weaviate_dirs.push(PathBuf::from("/var/lib/weaviate"));
        }

        Self {
            qdrant_dirs: dedup_existing_dirs(qdrant_dirs),
            lancedb_dirs: dedup_existing_dirs(lancedb_dirs),
            milvus_dirs: dedup_existing_dirs(milvus_dirs),
            weaviate_dirs: dedup_existing_dirs(weaviate_dirs),
        }
    }
}

/// Strictly read-only scan of local Vector DB (`Qdrant`, `LanceDB`, `Milvus`, `Weaviate`) storage footprints.
#[must_use]
pub fn scan_vector_dbs(paths: &StandardPaths, cancel: &CancellationToken) -> VectorDbInventory {
    if cancel.is_cancelled() {
        return VectorDbInventory::default();
    }
    let roots = VectorDbRoots::from_standard_paths(paths);
    scan_vector_dbs_with_roots(&roots, &[], cancel)
}

/// Deterministic root-override scan of local Vector DB footprints with live process detection.
#[must_use]
pub fn scan_vector_dbs_with_roots(
    roots: &VectorDbRoots,
    processes: &[ProcessInfo],
    cancel: &CancellationToken,
) -> VectorDbInventory {
    if cancel.is_cancelled() {
        return VectorDbInventory::default();
    }

    let mut entries = Vec::new();
    let mut seen = HashSet::new();

    for (dirs, kind) in [
        (&roots.qdrant_dirs, VectorDbKind::Qdrant),
        (&roots.lancedb_dirs, VectorDbKind::LanceDb),
        (&roots.milvus_dirs, VectorDbKind::Milvus),
        (&roots.weaviate_dirs, VectorDbKind::Weaviate),
    ] {
        let guard_names: Vec<String> = kind
            .process_names()
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let active_pids = matching_process_pids(processes, &guard_names);

        for dir in dirs {
            if cancel.is_cancelled() {
                return VectorDbInventory::default();
            }
            if !is_real_dir(dir) || !seen.insert(dir.clone()) {
                continue;
            }
            let Ok((total_bytes, file_count)) = measure_path(dir, cancel) else {
                continue;
            };
            if total_bytes == 0 && file_count == 0 {
                continue;
            }

            let mut safe_cache_paths = Vec::new();
            let mut safe_cache_bytes = 0u64;
            for sub_name in ["logs", "log", "tmp", "cache"] {
                let sub = dir.join(sub_name);
                if is_real_dir(&sub)
                    && !is_protected_cleaner_target(&sub)
                    && let Ok((sub_bytes, sub_files)) = measure_path(&sub, cancel)
                    && (sub_bytes > 0 || sub_files > 0)
                {
                    safe_cache_bytes = safe_cache_bytes.saturating_add(sub_bytes);
                    safe_cache_paths.push(sub);
                }
            }

            entries.push(VectorDbFootprint {
                id: make_item_id("ai.vectordb", &dir.to_string_lossy()),
                kind,
                path: dir.clone(),
                total_bytes,
                file_count,
                safe_cache_paths,
                safe_cache_bytes,
                active_pids: active_pids.clone(),
                advisory: format!(
                    "{} vector database storage ({}); strictly read-only advisory unless safe logs/tmp cache prune or explicit user opt-in",
                    kind.display_name(),
                    dir.display()
                ),
            });
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let total_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.total_bytes));
    let total_safe_cache_bytes = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.safe_cache_bytes));
    let advisories = entries.iter().map(|e| e.advisory.clone()).collect();

    VectorDbInventory {
        entries,
        total_bytes,
        total_safe_cache_bytes,
        advisories,
    }
}

/// Converts [`VectorDbInventory`] into conservative [`CleanItem`]s.
///
/// By default (`allow_destructive_wipe == false`), emits ONLY strictly regenerable `logs/`/`tmp/`/`cache/`
/// subdirectories (`selected_by_default = false`) and NEVER proposes deleting the vector DB data directory.
/// Even when `allow_destructive_wipe == true`, any DB wipe item remains `RiskLevel::Caution` with
/// `selected_by_default = false` and active PID guards.
#[must_use]
pub fn vector_db_safe_cache_clean_items(
    inventory: &VectorDbInventory,
    allow_destructive_wipe: bool,
) -> Vec<CleanItem> {
    let mut items = Vec::new();
    for entry in &inventory.entries {
        let guard_process_names: Vec<String> = entry
            .kind
            .process_names()
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        for cache_path in &entry.safe_cache_paths {
            if is_protected_cleaner_target(cache_path) {
                continue;
            }
            let (size_bytes, file_count) =
                measure_path(cache_path, &CancellationToken::new()).unwrap_or((0, 0));
            if size_bytes == 0 && file_count == 0 {
                continue;
            }
            items.push(CleanItem {
                id: make_item_id("ai.vectordb.cache", &cache_path.to_string_lossy()),
                cleaner_id: "dev.ai_models".to_string(),
                label: format!("{} Logs/Cache ({})", entry.kind.display_name(), cache_path.display()),
                path: cache_path.clone(),
                allowed_root: Some(entry.path.clone()),
                size_bytes,
                file_count,
                category: CleanerCategory::AiAgent,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: entry.active_pids.clone(),
                activity: None,
                guard_process_names: guard_process_names.clone(),
                guard_app_label: Some(entry.kind.display_name().to_string()),
                notes: Some("Safe vector DB log/temp cache only; preserves all vector collections and indices".to_string()),
            });
        }

        if allow_destructive_wipe && !is_protected_cleaner_target(&entry.path) {
            items.push(CleanItem {
                id: entry.id.clone(),
                cleaner_id: "dev.ai_models".to_string(),
                label: format!(
                    "{} Vector DB Store (Opt-In Wipe)",
                    entry.kind.display_name()
                ),
                path: entry.path.clone(),
                allowed_root: entry.path.parent().map(Path::to_path_buf),
                size_bytes: entry.total_bytes,
                file_count: entry.file_count,
                category: CleanerCategory::AiAgent,
                risk: RiskLevel::Caution,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: entry.active_pids.clone(),
                activity: None,
                guard_process_names,
                guard_app_label: Some(entry.kind.display_name().to_string()),
                notes: Some(entry.advisory.clone()),
            });
        }
    }
    items
}

// ---------------------------------------------------------------------------
// Pure-Rust BLAKE3 & CoW Reflink Model-Weight Deduplication
// ---------------------------------------------------------------------------

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];
const BLAKE3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const BLAKE3_BLOCK_LEN: usize = 64;
const BLAKE3_CHUNK_LEN: usize = 1024;
const BLAKE3_CHUNK_START: u32 = 1 << 0;
const BLAKE3_CHUNK_END: u32 = 1 << 1;
const BLAKE3_PARENT: u32 = 1 << 2;
const BLAKE3_ROOT: u32 = 1 << 3;

#[inline]
#[allow(clippy::too_many_arguments)]
fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(state, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(state, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn blake3_words_from_block(block: &[u8; BLAKE3_BLOCK_LEN]) -> [u32; 16] {
    let mut out = [0u32; 16];
    let (chunks, _) = block.as_chunks::<4>();
    for (i, chunk) in chunks.iter().enumerate() {
        out[i] = u32::from_le_bytes(*chunk);
    }
    out
}

fn blake3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for round in 0..7 {
        blake3_round(&mut state, &m);
        if round < 6 {
            let mut permuted = [0u32; 16];
            for (i, &idx) in BLAKE3_MSG_PERM.iter().enumerate() {
                permuted[i] = m[idx];
            }
            m = permuted;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

#[derive(Clone, Copy)]
struct Blake3Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Blake3Output {
    fn chaining_value(&self) -> [u32; 8] {
        let out = blake3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        );
        [
            out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
        ]
    }

    fn root_hash_bytes(&self) -> [u8; 32] {
        let out = blake3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags | BLAKE3_ROOT,
        );
        let mut bytes = [0u8; 32];
        for (i, word) in out[..8].iter().enumerate() {
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}

struct Blake3ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLAKE3_BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
}

impl Blake3ChunkState {
    fn new(chunk_counter: u64) -> Self {
        Self {
            cv: BLAKE3_IV,
            chunk_counter,
            block: [0u8; BLAKE3_BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
        }
    }

    fn len(&self) -> usize {
        BLAKE3_BLOCK_LEN * usize::from(self.blocks_compressed) + usize::from(self.block_len)
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            BLAKE3_CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if usize::from(self.block_len) == BLAKE3_BLOCK_LEN {
                let block_words = blake3_words_from_block(&self.block);
                let out = blake3_compress(
                    &self.cv,
                    &block_words,
                    self.chunk_counter,
                    BLAKE3_BLOCK_LEN as u32,
                    self.start_flag(),
                );
                self.cv = [
                    out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
                ];
                self.blocks_compressed += 1;
                self.block = [0u8; BLAKE3_BLOCK_LEN];
                self.block_len = 0;
            }

            let want = BLAKE3_BLOCK_LEN - usize::from(self.block_len);
            let take = want.min(input.len());
            let start = usize::from(self.block_len);
            self.block[start..start + take].copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> Blake3Output {
        Blake3Output {
            input_cv: self.cv,
            block_words: blake3_words_from_block(&self.block),
            counter: self.chunk_counter,
            block_len: u32::from(self.block_len),
            flags: self.start_flag() | BLAKE3_CHUNK_END,
        }
    }
}

fn blake3_parent_output(left_cv: [u32; 8], right_cv: [u32; 8]) -> Blake3Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Blake3Output {
        input_cv: BLAKE3_IV,
        block_words,
        counter: 0,
        block_len: BLAKE3_BLOCK_LEN as u32,
        flags: BLAKE3_PARENT,
    }
}

struct PureBlake3Hasher {
    chunk_state: Blake3ChunkState,
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: usize,
}

impl PureBlake3Hasher {
    fn new() -> Self {
        Self {
            chunk_state: Blake3ChunkState::new(0),
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
        }
    }

    fn push_stack(&mut self, cv: [u32; 8]) {
        if self.cv_stack_len < self.cv_stack.len() {
            self.cv_stack[self.cv_stack_len] = cv;
            self.cv_stack_len += 1;
        }
    }

    fn pop_stack(&mut self) -> Option<[u32; 8]> {
        if self.cv_stack_len == 0 {
            return None;
        }
        self.cv_stack_len -= 1;
        Some(self.cv_stack[self.cv_stack_len])
    }

    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while (total_chunks & 1) == 0 {
            let Some(left_cv) = self.pop_stack() else {
                break;
            };
            new_cv = blake3_parent_output(left_cv, new_cv).chaining_value();
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == BLAKE3_CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = Blake3ChunkState::new(total_chunks);
            }
            let want = BLAKE3_CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    fn finalize_hex(&self) -> String {
        let mut output = self.chunk_state.output();
        let mut remaining = self.cv_stack_len;
        while remaining > 0 {
            remaining -= 1;
            output = blake3_parent_output(self.cv_stack[remaining], output.chaining_value());
        }
        let bytes = output.root_hash_bytes();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(64);
        for b in bytes {
            hex.push(char::from(HEX[usize::from(b >> 4)]));
            hex.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        hex
    }
}

/// Computes lowercase hex BLAKE3 digest of an in-memory byte slice.
#[must_use]
pub fn blake3_bytes_hex(data: &[u8]) -> String {
    let mut hasher = PureBlake3Hasher::new();
    hasher.update(data);
    hasher.finalize_hex()
}

/// Streams a non-symlink regular file and returns its lowercase hex BLAKE3 digest.
pub fn blake3_file_hex(path: &Path) -> std::io::Result<String> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to hash symlink {}", path.display()),
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("path {} is not a regular file", path.display()),
        ));
    }
    let mut file = File::open(path)?;
    let mut hasher = PureBlake3Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(hasher.finalize_hex())
}

/// Status of an individual target weight file during CoW reflink deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AiModelReflinkStatus {
    CowCloned,
    DryRunVerified,
    SkippedAlreadyLinked,
    SkippedDigestMismatch,
    SkippedCowUnsupported,
    SkippedProtected,
    SkippedCancelled,
    Failed,
}

/// Per-file outcome emitted by [`dedupe_ai_model_weights_reflink`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelReflinkOutcome {
    pub source_path: PathBuf,
    pub target_path: PathBuf,
    pub size_bytes: u64,
    pub blake3_hex: Option<String>,
    pub status: AiModelReflinkStatus,
    pub detail: String,
}

/// Aggregate report returned by [`dedupe_ai_model_weights_reflink`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelReflinkDedupeReport {
    pub dry_run: bool,
    pub clusters_inspected: usize,
    pub cloned_files: usize,
    pub dry_run_verified_files: usize,
    pub skipped_files: usize,
    pub failed_files: usize,
    pub reclaimed_bytes: u64,
    pub outcomes: Vec<AiModelReflinkOutcome>,
}

/// Executes Copy-on-Write (CoW) reflink deduplication across duplicate model weight clusters
/// (`APFS` `fclonefileat`, `Btrfs`/`XFS` `FICLONE`, `Windows ReFS` `FSCTL_DUPLICATE_EXTENTS_TO_FILE`).
///
/// Safety guarantees:
/// - Streams and verifies identical full-file **BLAKE3** digests immediately before cloning.
/// - Never deletes unique weights or mutates files on digest mismatch or `dry_run == true`.
/// - Stages clones to a temporary sibling file and atomically replaces the target only when native
///   zero-copy CoW succeeds (`Ok(true)`); if CoW is unsupported (`Ok(false)`), removes the staging
///   file and leaves the target untouched.
pub fn dedupe_ai_model_weights_reflink(
    clusters: &[AiModelDuplicateCluster],
    dry_run: bool,
    cancel: &CancellationToken,
) -> AiModelReflinkDedupeReport {
    dedupe_ai_model_weights_reflink_with(clusters, dry_run, cancel, try_cow_clone_file)
}

fn dedupe_ai_model_weights_reflink_with<F>(
    clusters: &[AiModelDuplicateCluster],
    dry_run: bool,
    cancel: &CancellationToken,
    mut clone_fn: F,
) -> AiModelReflinkDedupeReport
where
    F: FnMut(&Path, &Path) -> std::io::Result<bool>,
{
    let mut report = AiModelReflinkDedupeReport {
        dry_run,
        ..Default::default()
    };

    for cluster in clusters {
        if cancel.is_cancelled() {
            break;
        }
        if cluster.entries.len() < 2 {
            continue;
        }
        report.clusters_inspected += 1;

        let mut member_paths: Vec<PathBuf> = Vec::new();
        let mut seen_paths = HashSet::new();
        for entry in &cluster.entries {
            let p = if entry.blob_paths.len() == 1 {
                entry.blob_paths[0].clone()
            } else {
                entry.path.clone()
            };
            if seen_paths.insert(p.clone()) {
                member_paths.push(p);
            }
        }
        if member_paths.len() < 2 {
            continue;
        }

        let Some((src_path, rest)) = member_paths.split_first() else {
            continue;
        };
        let Some((src_len, _)) = regular_file_meta(src_path) else {
            continue;
        };
        if src_len == 0 || is_protected_cleaner_target(src_path) {
            continue;
        }
        let Ok(src_blake3) = blake3_file_hex(src_path) else {
            continue;
        };
        let src_inode = file_inode_key(src_path);

        for target_path in rest {
            if cancel.is_cancelled() {
                report.skipped_files += 1;
                report.outcomes.push(AiModelReflinkOutcome {
                    source_path: src_path.clone(),
                    target_path: target_path.clone(),
                    size_bytes: src_len,
                    blake3_hex: Some(src_blake3.clone()),
                    status: AiModelReflinkStatus::SkippedCancelled,
                    detail: "cancelled before cloning".to_string(),
                });
                break;
            }

            if is_protected_cleaner_target(target_path) {
                report.skipped_files += 1;
                report.outcomes.push(AiModelReflinkOutcome {
                    source_path: src_path.clone(),
                    target_path: target_path.clone(),
                    size_bytes: src_len,
                    blake3_hex: None,
                    status: AiModelReflinkStatus::SkippedProtected,
                    detail: "protected path skipped".to_string(),
                });
                continue;
            }

            let target_meta = match std::fs::symlink_metadata(target_path) {
                Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
                _ => {
                    report.skipped_files += 1;
                    report.outcomes.push(AiModelReflinkOutcome {
                        source_path: src_path.clone(),
                        target_path: target_path.clone(),
                        size_bytes: 0,
                        blake3_hex: None,
                        status: AiModelReflinkStatus::SkippedProtected,
                        detail: "target missing, symlink, or non-regular file".to_string(),
                    });
                    continue;
                }
            };

            let target_len = target_meta.len();
            if target_len != src_len {
                report.skipped_files += 1;
                report.outcomes.push(AiModelReflinkOutcome {
                    source_path: src_path.clone(),
                    target_path: target_path.clone(),
                    size_bytes: target_len,
                    blake3_hex: None,
                    status: AiModelReflinkStatus::SkippedDigestMismatch,
                    detail: format!(
                        "size mismatch before BLAKE3 check (src {src_len} != dst {target_len})"
                    ),
                });
                continue;
            }

            let target_inode = file_inode_key(target_path);
            if src_inode.is_some() && src_inode == target_inode {
                report.skipped_files += 1;
                report.outcomes.push(AiModelReflinkOutcome {
                    source_path: src_path.clone(),
                    target_path: target_path.clone(),
                    size_bytes: target_len,
                    blake3_hex: Some(src_blake3.clone()),
                    status: AiModelReflinkStatus::SkippedAlreadyLinked,
                    detail: "source and target already share the same inode".to_string(),
                });
                continue;
            }

            let target_blake3 = match blake3_file_hex(target_path) {
                Ok(h) => h,
                Err(err) => {
                    report.failed_files += 1;
                    report.outcomes.push(AiModelReflinkOutcome {
                        source_path: src_path.clone(),
                        target_path: target_path.clone(),
                        size_bytes: target_len,
                        blake3_hex: None,
                        status: AiModelReflinkStatus::Failed,
                        detail: format!("failed hashing target with BLAKE3: {err}"),
                    });
                    continue;
                }
            };

            if target_blake3 != src_blake3 {
                report.skipped_files += 1;
                report.outcomes.push(AiModelReflinkOutcome {
                    source_path: src_path.clone(),
                    target_path: target_path.clone(),
                    size_bytes: target_len,
                    blake3_hex: Some(target_blake3),
                    status: AiModelReflinkStatus::SkippedDigestMismatch,
                    detail: "BLAKE3 digest mismatch — preserving unique weight file".to_string(),
                });
                continue;
            }

            if dry_run {
                report.dry_run_verified_files += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(target_len);
                report.outcomes.push(AiModelReflinkOutcome {
                    source_path: src_path.clone(),
                    target_path: target_path.clone(),
                    size_bytes: target_len,
                    blake3_hex: Some(src_blake3.clone()),
                    status: AiModelReflinkStatus::DryRunVerified,
                    detail: "BLAKE3 verified identical; eligible for zero-copy CoW reflink"
                        .to_string(),
                });
                continue;
            }

            let Some(parent_dir) = target_path.parent() else {
                report.failed_files += 1;
                continue;
            };
            let seq = REFLINK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let staging_path = parent_dir.join(format!(
                ".broomie-cow-weight-{}-{seq}.tmp",
                std::process::id()
            ));
            // Ensure no stale staging file occupies the path.
            if std::fs::symlink_metadata(&staging_path).is_ok() {
                drop(std::fs::remove_file(&staging_path));
            }

            match clone_fn(src_path, &staging_path) {
                Ok(true) => {
                    if let Err(err) =
                        std::fs::set_permissions(&staging_path, target_meta.permissions())
                    {
                        tracing::debug!(path = %staging_path.display(), error = %err, "failed preserving permissions on CoW weight clone");
                    }
                    match std::fs::rename(&staging_path, target_path) {
                        Ok(()) => {
                            report.cloned_files += 1;
                            report.reclaimed_bytes =
                                report.reclaimed_bytes.saturating_add(target_len);
                            report.outcomes.push(AiModelReflinkOutcome {
                                source_path: src_path.clone(),
                                target_path: target_path.clone(),
                                size_bytes: target_len,
                                blake3_hex: Some(src_blake3.clone()),
                                status: AiModelReflinkStatus::CowCloned,
                                detail: "zero-copy CoW reflink deduplication succeeded".to_string(),
                            });
                        }
                        Err(err) => {
                            drop(std::fs::remove_file(&staging_path));
                            report.failed_files += 1;
                            report.outcomes.push(AiModelReflinkOutcome {
                                source_path: src_path.clone(),
                                target_path: target_path.clone(),
                                size_bytes: target_len,
                                blake3_hex: Some(src_blake3.clone()),
                                status: AiModelReflinkStatus::Failed,
                                detail: format!("failed atomic rename over target: {err}"),
                            });
                        }
                    }
                }
                Ok(false) => {
                    drop(std::fs::remove_file(&staging_path));
                    report.skipped_files += 1;
                    report.outcomes.push(AiModelReflinkOutcome {
                        source_path: src_path.clone(),
                        target_path: target_path.clone(),
                        size_bytes: target_len,
                        blake3_hex: Some(src_blake3.clone()),
                        status: AiModelReflinkStatus::SkippedCowUnsupported,
                        detail: "filesystem does not support zero-copy CoW reflink; target preserved untouched".to_string(),
                    });
                }
                Err(err) => {
                    drop(std::fs::remove_file(&staging_path));
                    report.failed_files += 1;
                    report.outcomes.push(AiModelReflinkOutcome {
                        source_path: src_path.clone(),
                        target_path: target_path.clone(),
                        size_bytes: target_len,
                        blake3_hex: Some(src_blake3.clone()),
                        status: AiModelReflinkStatus::Failed,
                        detail: format!("CoW reflink failed: {err}"),
                    });
                }
            }
        }
    }

    report
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn cln17_digest_to_ollama_blob_name_rejects_traversal_and_non_hex() {
        assert!(digest_to_ollama_blob_name("sha256:../../etc/passwd").is_none());
        assert!(digest_to_ollama_blob_name("sha256:deadbeef").is_none());
        assert!(digest_to_ollama_blob_name("bad/algo:0123456789abcdef").is_none());
        assert!(digest_to_ollama_blob_name(&format!("sha256:{}", "z".repeat(64))).is_none());
        let valid_hex = "a".repeat(64);
        let parsed = digest_to_ollama_blob_name(&format!("sha256:{valid_hex}"));
        assert_eq!(
            parsed,
            Some((format!("sha256-{valid_hex}"), Some(valid_hex)))
        );
    }

    #[tokio::test]
    async fn ai_models_cleaner_emits_only_orphan_blobs_never_whole_blobs_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = broomie_platform::StandardPaths::for_home(tmp.path().to_path_buf());
        let blobs_dir = tmp.path().join(".ollama/models/blobs");
        let manifests_dir = tmp
            .path()
            .join(".ollama/models/manifests/registry.ollama.ai/library/llama3");
        std::fs::create_dir_all(&blobs_dir).expect("mkdir blobs");
        std::fs::create_dir_all(&manifests_dir).expect("mkdir manifests");

        let ref_hex = "1".repeat(64);
        let orphan_hex = "2".repeat(64);
        let ref_blob = blobs_dir.join(format!("sha256-{ref_hex}"));
        let orphan_blob = blobs_dir.join(format!("sha256-{orphan_hex}"));
        std::fs::write(&ref_blob, vec![b'a'; 8192]).expect("write ref blob");
        std::fs::write(&orphan_blob, vec![b'b'; 8192]).expect("write orphan blob");
        std::fs::write(
            manifests_dir.join("latest"),
            format!(r#"{{"layers":[{{"digest":"sha256:{ref_hex}","size":8192}}]}}"#),
        )
        .expect("write manifest");

        let profile = broomie_platform::PlatformProfile {
            os: broomie_platform::OsKind::MacOs {
                version: "15.2".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: broomie_platform::PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = broomie_platform::MockProcessBackend::default();
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };
        let cancel = CancellationToken::new();
        assert!(AiModelsCleaner.governed_roots(&ctx).contains(&blobs_dir));

        let items = AiModelsCleaner.scan(&ctx, &cancel).await.expect("scan");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cleaner_id, "dev.ai_models");
        assert_eq!(items[0].path, orphan_blob);
        assert!(!items.iter().any(|i| i.path == blobs_dir));
        assert!(!items.iter().any(|i| i.path == ref_blob));
    }

    #[test]
    fn m3_pure_blake3_matches_official_vectors_and_streams_multi_chunk() {
        assert_eq!(
            blake3_bytes_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            blake3_bytes_hex(b"abc"),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        let pattern = |len: usize| -> Vec<u8> { (0..len).map(|i| (i % 251) as u8).collect() };
        assert_eq!(
            blake3_bytes_hex(&pattern(1)),
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"
        );
        assert_eq!(
            blake3_bytes_hex(&pattern(1024)),
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
        );
        assert_eq!(
            blake3_bytes_hex(&pattern(1025)),
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
        );
        assert_eq!(
            blake3_bytes_hex(&pattern(2049)),
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
        );
        assert_eq!(
            blake3_bytes_hex(&pattern(4097)),
            "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"
        );
        assert_eq!(
            blake3_bytes_hex(&pattern(8192)),
            "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63"
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let file_path = tmp.path().join("multi-chunk.bin");
        let big = pattern(128 * 1024 + 37);
        std::fs::write(&file_path, &big).expect("write");
        assert_eq!(
            blake3_file_hex(&file_path).expect("file hash"),
            blake3_bytes_hex(&big)
        );
    }

    #[test]
    fn m3_dedupe_reflink_with_mock_cow_cloner_verifies_atomic_swap_and_cleanup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let p1 = tmp.path().join("a.gguf");
        let p2 = tmp.path().join("b.gguf");
        let p3 = tmp.path().join("c.gguf");
        let payload = vec![0x33u8; 8192];
        std::fs::write(&p1, &payload).expect("write p1");
        std::fs::write(&p2, &payload).expect("write p2");
        std::fs::write(&p3, &payload).expect("write p3");

        let mk_entry = |id: &str, p: &Path| AiModelEntry {
            id: id.into(),
            runtime: AiModelRuntime::Ollama,
            model_name: id.into(),
            quant: None,
            size_bytes: payload.len() as u64,
            last_used: None,
            path: p.to_path_buf(),
            blob_paths: vec![p.to_path_buf()],
            sha256: None,
            is_orphan: false,
        };
        let cluster = AiModelDuplicateCluster {
            sha256_or_key: "dummy".into(),
            size_bytes: payload.len() as u64,
            reclaimable_bytes: (payload.len() * 2) as u64,
            entries: vec![mk_entry("1", &p1), mk_entry("2", &p2), mk_entry("3", &p3)],
        };
        let cancel = CancellationToken::new();

        // Simulate CoW supported for `p2` and unsupported for `p3` (fallback regular copy).
        let mut call_idx = 0usize;
        let report =
            dedupe_ai_model_weights_reflink_with(&[cluster], false, &cancel, |src, dst| {
                call_idx += 1;
                std::fs::copy(src, dst)?;
                Ok(call_idx == 1)
            });
        assert_eq!(report.cloned_files, 1);
        assert_eq!(report.skipped_files, 1);
        assert_eq!(report.reclaimed_bytes, payload.len() as u64);
        assert_eq!(std::fs::read(&p2).expect("read p2"), payload);
        assert_eq!(std::fs::read(&p3).expect("read p3"), payload);
        // No leftover `.tmp` staging files in tempdir
        let leftover_tmps: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("readdir")
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .contains(".broomie-cow-weight-")
            })
            .collect();
        assert!(leftover_tmps.is_empty());
    }
}
