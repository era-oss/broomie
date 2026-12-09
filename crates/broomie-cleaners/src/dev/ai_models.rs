//! Unified Local AI/LLM Model Inspector, Orphan-Blob GC & Cross-Runtime Deduplicator (`F05`).
//!
//! Inspects Ollama manifests & blobs, HuggingFace Hub snapshots & blobs, LM Studio, MLX, and
//! ComfyUI weight directories without mutating filesystem state, detects orphaned blobs, and
//! clusters byte-identical weights across runtimes via fast prefiltering + SHA-256.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use async_trait::async_trait;
use broomie_platform::{
    PlatformProfile, StandardPaths, SupportStatus, sha256_file_hex, sha256_hex,
};
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::resolve_env_override_paths;
use crate::error::CleanerError;
use crate::fs_util::{
    emit_progress, expand_glob_path_with_cancel, is_excluded, is_real_dir,
    list_processes_blocking_safe, make_item_id, matching_process_pids, measure_path,
    run_blocking_scan, serial_walk_dir,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const PREFILTER_CHUNK_BYTES: usize = 64 * 1024;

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
    ] {
        for dir in dirs {
            if cancel.is_cancelled() {
                return AiModelInventory::default();
            }
            scan_weight_tree(dir, runtime, cancel, &mut models, &mut dedup_candidates);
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

fn scan_ollama_root(
    ollama_dir: &Path,
    cancel: &CancellationToken,
    models: &mut Vec<AiModelEntry>,
    orphan_blobs: &mut Vec<AiModelEntry>,
    dedup_candidates: &mut Vec<DedupCandidate>,
) {
    let manifests_dir = ollama_dir.join("manifests");
    let blobs_dir = ollama_dir.join("blobs");
    let mut referenced_blob_names: HashSet<String> = HashSet::new();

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
            let mut quant = extract_quant_hint(&model_name);
            let mut blob_paths = Vec::new();
            let mut size_bytes = 0u64;
            let mut latest_mtime = std::fs::symlink_metadata(&manifest_path)
                .ok()
                .and_then(|m| m.modified().ok());

            let mut primary_blob: Option<(PathBuf, Option<String>, u64)> = None;
            let mut seen_layer_blobs = HashSet::new();

            if let Some(cfg) = &parsed.config
                && let Some((blob_name, _hex)) = digest_to_ollama_blob_name(&cfg.digest)
            {
                referenced_blob_names.insert(blob_name.clone());
                let cfg_path = blobs_dir.join(&blob_name);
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
                let Some((blob_name, hex_opt)) = digest_to_ollama_blob_name(&layer.digest) else {
                    continue;
                };
                referenced_blob_names.insert(blob_name.clone());
                let blob_path = blobs_dir.join(&blob_name);
                let disk_meta = regular_file_meta(&blob_path);
                let disk_len = disk_meta.map(|(l, _)| l).unwrap_or(0);
                if let Some((actual_len, mtime)) = disk_meta {
                    if seen_layer_blobs.insert(blob_path.clone()) {
                        blob_paths.push(blob_path.clone());
                        size_bytes = size_bytes.saturating_add(actual_len);
                    }
                    latest_mtime = max_system_time(latest_mtime, mtime);
                }

                let is_model_layer = layer.media_type == "application/vnd.ollama.image.model"
                    || layer.media_type.ends_with(".model");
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
                id: make_item_id("ai.ollama", &manifest_path.to_string_lossy()),
                runtime: AiModelRuntime::Ollama,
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
    }

    if is_real_dir(&blobs_dir) {
        let Ok(entries) = std::fs::read_dir(&blobs_dir) else {
            return;
        };
        let mut blob_files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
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
            let Some(file_name) = blob_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if referenced_blob_names.contains(file_name) {
                continue;
            }

            let sha256 = file_name
                .strip_prefix("sha256-")
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_ascii_lowercase);
            let last_used = meta.modified().ok().map(DateTime::<Utc>::from);

            orphan_blobs.push(AiModelEntry {
                id: make_item_id("ai.ollama.orphan", &blob_path.to_string_lossy()),
                runtime: AiModelRuntime::Ollama,
                model_name: format!("orphan:{file_name}"),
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

    let runtime_prefix = match runtime {
        AiModelRuntime::LmStudio => "ai.lmstudio",
        AiModelRuntime::Mlx => "ai.mlx",
        AiModelRuntime::ComfyUi => "ai.comfyui",
        AiModelRuntime::Ollama => "ai.ollama",
        AiModelRuntime::HuggingFace => "ai.huggingface",
        AiModelRuntime::FastEmbed => "ai.fastembed",
        AiModelRuntime::Chroma => "ai.chroma",
        AiModelRuntime::Tabnine => "ai.tabnine",
        AiModelRuntime::Gpt4All => "ai.gpt4all",
    };

    for path in weight_files {
        if cancel.is_cancelled() {
            return;
        }
        let Some((size_bytes, mtime)) = regular_file_meta(&path) else {
            continue;
        };
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let model_name = rel.to_string_lossy().replace('\\', "/");
        let quant = extract_quant_hint(&model_name);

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
    "lm-studio",
    "LM Studio",
    "lmstudio",
];

/// Built-in cleaner module exposing safe, manifest-checked orphaned AI model blob cleanup
/// (without ever proposing whole-folder `FileDelete` on `~/.ollama/models/blobs`).
pub struct AiModelsCleaner;

#[async_trait]
impl CleanerModule for AiModelsCleaner {
    fn governed_roots(&self, ctx: &ScanContext<'_>) -> Vec<PathBuf> {
        let mut roots = resolve_env_override_paths("OLLAMA_MODELS", "blobs", &ctx.paths.home);
        if let Some(default_blobs) = ctx.paths.expand_template("~/.ollama/models/blobs") {
            roots.push(default_blobs);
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
}
