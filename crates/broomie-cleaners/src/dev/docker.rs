use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{emit_progress, is_excluded, make_item_id};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Item ID for full Docker system prune (`docker system prune -a -f`).
pub const DOCKER_SYSTEM_PRUNE_ID: &str = "dev.docker:docker_system_prune";
/// Item ID for granular Docker BuildKit cache prune (`docker builder prune -f`).
pub const DOCKER_BUILDER_PRUNE_ID: &str = "dev.docker:docker_builder_prune";
/// Item ID for aggressive Docker BuildKit cache prune (`docker builder prune -a -f`).
pub const DOCKER_BUILDER_ALL_PRUNE_ID: &str = "dev.docker:docker_builder_all_prune";
/// Item ID for granular Docker unused images prune (`docker image prune -a -f`).
pub const DOCKER_IMAGE_PRUNE_ID: &str = "dev.docker:docker_image_prune";
/// Item ID for conservative Docker dangling images prune (`docker image prune -f`).
pub const DOCKER_DANGLING_IMAGE_PRUNE_ID: &str = "dev.docker:docker_dangling_image_prune";
/// Item ID for granular Docker stopped containers prune (`docker container prune -f`).
pub const DOCKER_CONTAINER_PRUNE_ID: &str = "dev.docker:docker_container_prune";
/// Item ID for granular Docker unused volumes prune (`docker volume prune -f`).
pub const DOCKER_VOLUME_PRUNE_ID: &str = "dev.docker:docker_volume_prune";
/// Item ID for granular Docker unused networks prune (`docker network prune -f`).
pub const DOCKER_NETWORK_PRUNE_ID: &str = "dev.docker:docker_network_prune";
/// Item ID for removing inactive Docker `buildx` builder instances (`docker buildx rm -f ...`).
pub const DOCKER_BUILDX_INACTIVE_ID: &str = "dev.docker:docker_buildx_inactive";

/// Item ID for full Podman system prune (`podman system prune -a -f`).
pub const PODMAN_SYSTEM_PRUNE_ID: &str = "dev.docker:podman_system_prune";
/// Item ID for granular Podman unused images prune (`podman image prune -a -f`).
pub const PODMAN_IMAGE_PRUNE_ID: &str = "dev.docker:podman_image_prune";
/// Item ID for granular Podman stopped containers prune (`podman container prune -f`).
pub const PODMAN_CONTAINER_PRUNE_ID: &str = "dev.docker:podman_container_prune";
/// Item ID for granular Podman unused volumes prune (`podman volume prune -f`).
pub const PODMAN_VOLUME_PRUNE_ID: &str = "dev.docker:podman_volume_prune";
/// Item ID for granular Podman unused networks prune (`podman network prune -f`).
pub const PODMAN_NETWORK_PRUNE_ID: &str = "dev.docker:podman_network_prune";

/// Item ID for Apple `container` stopped containers prune (`container prune`).
pub const APPLE_CONTAINER_PRUNE_ID: &str = "dev.docker:apple_container_prune";
/// Item ID for Apple `container` all unused images prune (`container image prune --all`).
pub const APPLE_CONTAINER_IMAGE_PRUNE_ID: &str = "dev.docker:apple_container_image_prune";
/// Item ID for Apple `container` dangling images prune (`container image prune`).
pub const APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID: &str =
    "dev.docker:apple_container_dangling_image_prune";
/// Item ID for Apple `container` unused volumes prune (`container volume prune`).
pub const APPLE_CONTAINER_VOLUME_PRUNE_ID: &str = "dev.docker:apple_container_volume_prune";

/// Item ID for full `nerdctl` system prune (`nerdctl system prune -a -f`).
pub const NERDCTL_SYSTEM_PRUNE_ID: &str = "dev.docker:nerdctl_system_prune";
/// Item ID for granular `nerdctl` BuildKit cache prune (`nerdctl builder prune -f`).
pub const NERDCTL_BUILDER_PRUNE_ID: &str = "dev.docker:nerdctl_builder_prune";
/// Item ID for conservative `nerdctl` dangling images prune (`nerdctl image prune -f`).
pub const NERDCTL_DANGLING_IMAGE_PRUNE_ID: &str = "dev.docker:nerdctl_dangling_image_prune";
/// Item ID for granular `nerdctl` unused images prune (`nerdctl image prune -a -f`).
pub const NERDCTL_IMAGE_PRUNE_ID: &str = "dev.docker:nerdctl_image_prune";
/// Item ID for granular `nerdctl` stopped containers prune (`nerdctl container prune -f`).
pub const NERDCTL_CONTAINER_PRUNE_ID: &str = "dev.docker:nerdctl_container_prune";
/// Item ID for granular `nerdctl` unused networks prune (`nerdctl network prune -f`).
pub const NERDCTL_NETWORK_PRUNE_ID: &str = "dev.docker:nerdctl_network_prune";
/// Item ID for granular `nerdctl` unused volumes prune (`nerdctl volume prune -f`).
pub const NERDCTL_VOLUME_PRUNE_ID: &str = "dev.docker:nerdctl_volume_prune";

/// Item ID for full Finch system prune (`finch system prune -a -f`).
pub const FINCH_SYSTEM_PRUNE_ID: &str = "dev.docker:finch_system_prune";
/// Item ID for granular Finch BuildKit cache prune (`finch builder prune -f`).
pub const FINCH_BUILDER_PRUNE_ID: &str = "dev.docker:finch_builder_prune";
/// Item ID for conservative Finch dangling images prune (`finch image prune -f`).
pub const FINCH_DANGLING_IMAGE_PRUNE_ID: &str = "dev.docker:finch_dangling_image_prune";
/// Item ID for granular Finch unused images prune (`finch image prune -a -f`).
pub const FINCH_IMAGE_PRUNE_ID: &str = "dev.docker:finch_image_prune";
/// Item ID for granular Finch stopped containers prune (`finch container prune -f`).
pub const FINCH_CONTAINER_PRUNE_ID: &str = "dev.docker:finch_container_prune";
/// Item ID for granular Finch unused networks prune (`finch network prune -f`).
pub const FINCH_NETWORK_PRUNE_ID: &str = "dev.docker:finch_network_prune";
/// Item ID for granular Finch unused volumes prune (`finch volume prune -f`).
pub const FINCH_VOLUME_PRUNE_ID: &str = "dev.docker:finch_volume_prune";

/// Container runtime cleaner (`docker` / `podman` full and granular prune targets).
pub struct DockerDevCleaner;

/// Per-category reclaimable byte breakdown parsed from `docker/podman system df`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerDfBreakdown {
    pub images_bytes: u64,
    pub containers_bytes: u64,
    pub volumes_bytes: u64,
    pub build_cache_bytes: u64,
    pub other_bytes: u64,
}

/// Container runtime kind for [`ContainerInventory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContainerRuntimeKind {
    Docker,
    Podman,
    AppleContainer,
    Nerdctl,
    Finch,
}

/// Structured container image summary parsed from `docker image ls` / `podman images`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerImageInfo {
    pub repository: String,
    pub tag: String,
    pub image_id: String,
    pub size_bytes: u64,
    pub dangling: bool,
    #[serde(default)]
    pub runtime_label: Option<String>,
}

/// Structured container volume summary parsed from `docker/podman` volume listings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerVolumeInfo {
    pub name: String,
    pub driver: String,
    pub size_bytes: u64,
    pub links: u64,
    pub dangling: bool,
    #[serde(default)]
    pub runtime_label: Option<String>,
}

/// Structured `docker buildx ls` builder instance summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildxBuilderInfo {
    pub name: String,
    pub driver: String,
    pub status: String,
    pub is_active: bool,
    #[serde(default)]
    pub runtime_label: Option<String>,
}

/// Structured container runtime storage inventory with per-category reclaimable breakdown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerInventory {
    pub runtime: Option<ContainerRuntimeKind>,
    #[serde(default)]
    pub runtime_label: Option<String>,
    pub breakdown: DockerDfBreakdown,
    pub images_reclaimable_bytes: u64,
    pub containers_reclaimable_bytes: u64,
    pub volumes_reclaimable_bytes: u64,
    pub buildx_reclaimable_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub inactive_buildx_builders: Vec<String>,
    pub buildx_builders: Vec<BuildxBuilderInfo>,
    pub images: Vec<ContainerImageInfo>,
    pub volumes: Vec<ContainerVolumeInfo>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Three-tier UI risk classification for container cleanup items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DockerRiskTier {
    /// Tier 1 — Safe (regenerable build cache, dangling images).
    Safe,
    /// Tier 2 — Moderate (rebuild needed: stopped containers, unused networks/images, full system prune).
    Moderate,
    /// Tier 3 — CRITICAL / IRREVERSIBLE DATA LOSS (unused volumes).
    DangerVolumes,
}

/// Discovered Docker CLI context metadata with classified runtime label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerContextInfo {
    pub name: String,
    pub runtime_label: String,
    pub docker_endpoint: String,
    pub current: bool,
}

fn is_valid_docker_context_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with(['-', '.', '_'])
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn split_docker_item_scope(id: &str) -> (Option<&str>, &str) {
    let body = id.strip_prefix("dev.docker:").unwrap_or(id);
    if let Some(after_ctx) = body.strip_prefix("ctx:")
        && let Some((ctx_name, suffix)) = after_ctx.split_once(':')
    {
        return (Some(ctx_name), suffix);
    }
    (None, body)
}

/// Builds a context-scoped or legacy `dev.docker` clean item identifier.
pub fn make_docker_context_item_id(context_name: Option<&str>, suffix: &str) -> String {
    match context_name {
        Some(ctx) => format!("dev.docker:ctx:{ctx}:{suffix}"),
        None => make_item_id("dev.docker", suffix),
    }
}

/// Returns `true` when `id` denotes any container runtime volume prune item (legacy or context-scoped).
pub fn is_volume_prune_item(id: &str) -> bool {
    let (_, suffix) = split_docker_item_scope(id);
    matches!(
        suffix,
        "docker_volume_prune"
            | "podman_volume_prune"
            | "apple_container_volume_prune"
            | "nerdctl_volume_prune"
            | "finch_volume_prune"
    )
}

/// Returns `true` when `item` executes any container `volume prune` action.
pub fn clean_item_is_volume_prune(item: &CleanItem) -> bool {
    is_volume_prune_item(&item.id)
        || matches!(
            &item.method,
            CleanMethod::CliCommand { args, .. }
                if args.windows(2).any(|w| w == ["volume", "prune"])
        )
}

/// Returns `true` when `id` denotes a `system prune` item that explicitly preserves volumes.
pub fn is_docker_system_prune_item(id: &str) -> bool {
    let (_, suffix) = split_docker_item_scope(id);
    matches!(
        suffix,
        "docker_system_prune"
            | "podman_system_prune"
            | "nerdctl_system_prune"
            | "finch_system_prune"
    )
}

/// Classifies a container cleanup item into Tier 1 (Safe), Tier 2 (Moderate), or Tier 3 (DangerVolumes).
pub fn docker_risk_tier(item: &CleanItem) -> DockerRiskTier {
    if clean_item_is_volume_prune(item) {
        return DockerRiskTier::DangerVolumes;
    }
    let (_, suffix) = split_docker_item_scope(&item.id);
    match suffix {
        "docker_builder_prune"
        | "docker_dangling_image_prune"
        | "apple_container_dangling_image_prune"
        | "nerdctl_builder_prune"
        | "nerdctl_dangling_image_prune"
        | "finch_builder_prune"
        | "finch_dangling_image_prune" => DockerRiskTier::Safe,
        "docker_system_prune"
        | "docker_builder_all_prune"
        | "docker_image_prune"
        | "docker_container_prune"
        | "docker_network_prune"
        | "docker_buildx_inactive"
        | "podman_system_prune"
        | "podman_image_prune"
        | "podman_container_prune"
        | "podman_network_prune"
        | "apple_container_prune"
        | "apple_container_image_prune"
        | "nerdctl_system_prune"
        | "nerdctl_image_prune"
        | "nerdctl_container_prune"
        | "nerdctl_network_prune"
        | "finch_system_prune"
        | "finch_image_prune"
        | "finch_container_prune"
        | "finch_network_prune" => DockerRiskTier::Moderate,
        _ => match item.risk {
            RiskLevel::Safe => DockerRiskTier::Safe,
            _ => DockerRiskTier::Moderate,
        },
    }
}

/// Extracts the leading `[Runtime]` badge label from a container cleanup item (falling back to
/// `"Apple container"`, `"nerdctl / containerd"`, `"Finch"`, `"Podman"`, or `"Docker"` from the ID).
pub fn extract_docker_runtime_label(item: &CleanItem) -> String {
    if let Some(rest) = item.label.strip_prefix('[')
        && let Some((badge, _)) = rest.split_once(']')
        && !badge.trim().is_empty()
    {
        return badge.trim().to_string();
    }
    let (_, suffix) = split_docker_item_scope(&item.id);
    if suffix.starts_with("apple_container_") {
        "Apple container".to_string()
    } else if suffix.starts_with("nerdctl_") {
        "nerdctl / containerd".to_string()
    } else if suffix.starts_with("finch_") {
        "Finch".to_string()
    } else if suffix.starts_with("podman_") {
        "Podman".to_string()
    } else {
        "Docker".to_string()
    }
}

/// Classifies a Docker context into a friendly container runtime label.
pub fn classify_docker_context_label(name: &str, description: &str, endpoint: &str) -> String {
    let combined = format!("{name} {description} {endpoint}").to_ascii_lowercase();
    if combined.contains("orbstack") {
        "OrbStack".to_string()
    } else if combined.contains("kiri") {
        "Kiri".to_string()
    } else if combined.contains("rancher") {
        "Rancher Desktop".to_string()
    } else if combined.contains("colima") {
        "Colima".to_string()
    } else if combined.contains("desktop-linux")
        || combined.contains("docker desktop")
        || combined.contains("com.docker.docker")
        || combined.contains("docker_engine")
    {
        "Docker Desktop".to_string()
    } else if name.eq_ignore_ascii_case("default") {
        "Docker".to_string()
    } else {
        name.to_string()
    }
}

fn canonicalize_docker_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(unix_path) = trimmed.strip_prefix("unix://") {
        let p = Path::new(unix_path);
        if let Ok(canon) = std::fs::canonicalize(p) {
            return format!("unix://{}", canon.to_string_lossy());
        }
        return format!("unix://{}", unix_path.trim_end_matches('/'));
    }
    trimmed.trim_end_matches('/').to_ascii_lowercase()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerContextJsonRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    docker_endpoint: String,
    #[serde(default)]
    current: bool,
    #[serde(default)]
    endpoints: Option<serde_json::Value>,
}

/// Parses `docker context ls --format '{{json .}}'` NDJSON or JSON array output.
pub fn parse_docker_contexts_json(output: &str) -> Vec<DockerContextInfo> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut rows = Vec::new();
    if let Ok(arr) = serde_json::from_str::<Vec<DockerContextJsonRow>>(trimmed) {
        rows = arr;
    } else {
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(row) = serde_json::from_str::<DockerContextJsonRow>(line) {
                rows.push(row);
            }
        }
    }

    rows.into_iter()
        .filter(|r| is_valid_docker_context_name(r.name.trim()))
        .map(|row| {
            let name = row.name.trim().to_string();
            let raw_endpoint = if !row.docker_endpoint.trim().is_empty() {
                row.docker_endpoint.trim().to_string()
            } else {
                row.endpoints
                    .as_ref()
                    .and_then(|v| v.get("docker"))
                    .and_then(|d| d.get("Host"))
                    .and_then(|h| h.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };
            let canon_endpoint = canonicalize_docker_endpoint(&raw_endpoint);
            let label = classify_docker_context_label(
                &name,
                &row.description,
                &format!("{raw_endpoint} {canon_endpoint}"),
            );
            DockerContextInfo {
                name,
                runtime_label: label,
                docker_endpoint: if canon_endpoint.is_empty() {
                    raw_endpoint
                } else {
                    canon_endpoint
                },
                current: row.current,
            }
        })
        .collect()
}

fn docker_context_preference_rank(ctx: &DockerContextInfo) -> (u8, u8, u8, usize, &str) {
    let not_default = u8::from(ctx.name != "default");
    let has_specific_label = u8::from(ctx.runtime_label != "Docker");
    let is_current = u8::from(ctx.current);
    (
        not_default,
        is_current,
        has_specific_label,
        usize::MAX - ctx.name.len(),
        ctx.name.as_str(),
    )
}

/// Deduplicates contexts pointing at the same Docker socket/endpoint so active daemons are never
/// probed or counted twice (preferring named contexts such as `orbstack` over `default`).
pub fn deduplicate_docker_contexts(contexts: Vec<DockerContextInfo>) -> Vec<DockerContextInfo> {
    let mut by_endpoint: std::collections::BTreeMap<String, DockerContextInfo> =
        std::collections::BTreeMap::new();
    for ctx in contexts {
        let key = if ctx.docker_endpoint.is_empty() {
            format!("name:{}", ctx.name)
        } else {
            format!("ep:{}", canonicalize_docker_endpoint(&ctx.docker_endpoint))
        };
        match by_endpoint.get(&key) {
            Some(existing)
                if docker_context_preference_rank(existing)
                    >= docker_context_preference_rank(&ctx) => {}
            _ => {
                by_endpoint.insert(key, ctx);
            }
        }
    }
    let mut out: Vec<DockerContextInfo> = by_endpoint.into_values().collect();
    out.sort_by(|a, b| {
        b.current
            .cmp(&a.current)
            .then_with(|| a.runtime_label.cmp(&b.runtime_label))
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

/// Classifies a container image, repository, volume, or builder name against known coding-agent
/// sandbox signatures (`openhands-runtime`, `sweb.eval`, `nanoclaw`, `sandbox`).
pub fn classify_agent_sandbox_tag(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    ["openhands-runtime", "sweb.eval", "nanoclaw", "sandbox"]
        .into_iter()
        .find(|&tag| lower.contains(tag))
}

impl DockerDfBreakdown {
    /// Bytes reclaimed by `system prune -a -f` (excludes volumes, which require `--volumes`).
    pub fn system_prune_bytes(&self) -> u64 {
        self.images_bytes
            .saturating_add(self.containers_bytes)
            .saturating_add(self.build_cache_bytes)
            .saturating_add(self.other_bytes)
    }

    /// Total reclaimable bytes across all categories, including unused local volumes.
    pub fn total_bytes(&self) -> u64 {
        self.system_prune_bytes().saturating_add(self.volumes_bytes)
    }

    fn add_row(&mut self, kind: &str, bytes: u64) {
        match kind.trim().to_ascii_lowercase().as_str() {
            "image" | "images" => self.images_bytes = self.images_bytes.saturating_add(bytes),
            "container" | "containers" => {
                self.containers_bytes = self.containers_bytes.saturating_add(bytes);
            }
            "local volume" | "local volumes" | "volume" | "volumes" => {
                self.volumes_bytes = self.volumes_bytes.saturating_add(bytes);
            }
            "build cache" | "buildkit" | "build cache / cache" | "caches" => {
                self.build_cache_bytes = self.build_cache_bytes.saturating_add(bytes);
            }
            _ => self.other_bytes = self.other_bytes.saturating_add(bytes),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerDfRow {
    #[serde(alias = "reclaimable", default)]
    reclaimable: String,
    #[serde(
        rename = "Type",
        alias = "type",
        alias = "Kind",
        alias = "kind",
        default
    )]
    kind: String,
    #[serde(alias = "reclaimableBytes", default)]
    reclaimable_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PodmanDfReport {
    #[serde(default)]
    images: Option<Vec<PodmanImageRow>>,
    #[serde(default)]
    containers: Option<Vec<PodmanContainerRow>>,
    #[serde(default)]
    volumes: Option<Vec<PodmanVolumeRow>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PodmanImageRow {
    #[serde(default)]
    size: u64,
    #[serde(default)]
    containers: u64,
    #[serde(default)]
    reclaimable: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PodmanContainerRow {
    #[serde(default)]
    size: u64,
    #[serde(rename = "RWSize", default)]
    rw_size: Option<u64>,
    #[serde(default)]
    status: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PodmanVolumeRow {
    #[serde(default)]
    size: u64,
    #[serde(default)]
    reclaimable_size: Option<u64>,
    #[serde(default)]
    links: u64,
}

/// Parses `docker/podman system df --format '{{json .}}'` output into a per-category breakdown.
pub fn parse_docker_system_df_breakdown(output: &str) -> DockerDfBreakdown {
    let trimmed_all = output.trim();
    if trimmed_all.is_empty() {
        return DockerDfBreakdown::default();
    }

    if let Ok(rows) = serde_json::from_str::<Vec<DockerDfRow>>(trimmed_all) {
        let mut breakdown = DockerDfBreakdown::default();
        for row in rows {
            let bytes = row
                .reclaimable_bytes
                .unwrap_or_else(|| parse_human_size(&row.reclaimable));
            breakdown.add_row(&row.kind, bytes);
        }
        return breakdown;
    }

    if let Ok(report) = serde_json::from_str::<PodmanDfReport>(trimmed_all)
        && (report.images.is_some() || report.containers.is_some() || report.volumes.is_some())
    {
        let mut breakdown = DockerDfBreakdown::default();
        if let Some(images) = report.images {
            for img in images {
                let bytes =
                    img.reclaimable
                        .unwrap_or(if img.containers == 0 { img.size } else { 0 });
                breakdown.images_bytes = breakdown.images_bytes.saturating_add(bytes);
            }
        }
        if let Some(containers) = report.containers {
            for ctr in containers {
                if !ctr.status.eq_ignore_ascii_case("running") && !ctr.status.starts_with("Up") {
                    let bytes = ctr.rw_size.unwrap_or(ctr.size);
                    breakdown.containers_bytes = breakdown.containers_bytes.saturating_add(bytes);
                }
            }
        }
        if let Some(volumes) = report.volumes {
            for vol in volumes {
                let bytes =
                    vol.reclaimable_size
                        .unwrap_or(if vol.links == 0 { vol.size } else { 0 });
                breakdown.volumes_bytes = breakdown.volumes_bytes.saturating_add(bytes);
            }
        }
        return breakdown;
    }

    let mut breakdown = DockerDfBreakdown::default();
    let mut parsed_json_line = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(row) = serde_json::from_str::<DockerDfRow>(trimmed) {
            parsed_json_line = true;
            let bytes = row
                .reclaimable_bytes
                .unwrap_or_else(|| parse_human_size(&row.reclaimable));
            breakdown.add_row(&row.kind, bytes);
        } else if let Ok(rows) = serde_json::from_str::<Vec<DockerDfRow>>(trimmed) {
            parsed_json_line = true;
            for row in rows {
                let bytes = row
                    .reclaimable_bytes
                    .unwrap_or_else(|| parse_human_size(&row.reclaimable));
                breakdown.add_row(&row.kind, bytes);
            }
        }
    }
    if parsed_json_line {
        return breakdown;
    }

    parse_oci_tabular_system_df(trimmed_all)
}

/// Parses plain-text OCI `system df` table rows (used by `nerdctl`, `finch`, and `container`).
pub fn parse_oci_tabular_system_df(output: &str) -> DockerDfBreakdown {
    let mut breakdown = DockerDfBreakdown::default();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("type ")
            || lower.starts_with("type\t")
            || lower.contains("reclaimable") && lower.contains("active")
        {
            continue;
        }
        let cells: Vec<&str> = line
            .split("  ")
            .flat_map(|s| s.split('\t'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if cells.len() < 2 {
            continue;
        }
        let kind_cell = cells[0].to_ascii_lowercase();
        let is_known_kind = matches!(
            kind_cell.as_str(),
            "image"
                | "images"
                | "container"
                | "containers"
                | "local volume"
                | "local volumes"
                | "volume"
                | "volumes"
                | "build cache"
                | "buildkit"
                | "caches"
        );
        if !is_known_kind {
            continue;
        }
        let reclaimable_cell = cells.last().copied().unwrap_or_default();
        let size_token = reclaimable_cell
            .split('(')
            .next()
            .unwrap_or(reclaimable_cell)
            .trim();
        breakdown.add_row(&kind_cell, parse_human_size(size_token));
    }
    breakdown
}

/// Parses Apple `container system df` JSON (object/array/NDJSON) or tabular output.
pub fn parse_apple_container_system_df(output: &str) -> DockerDfBreakdown {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return DockerDfBreakdown::default();
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(obj) = val.as_object()
    {
        let mut breakdown = DockerDfBreakdown::default();
        let extract_reclaimable = |entry: &serde_json::Value| -> u64 {
            if let Some(n) = entry.get("reclaimableBytes").and_then(|v| v.as_u64()) {
                return n;
            }
            match entry.get("reclaimable") {
                Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
                Some(serde_json::Value::String(s)) => parse_human_size(s),
                _ => entry.get("sizeBytes").and_then(|v| v.as_u64()).unwrap_or(0),
            }
        };
        for key in [
            "images",
            "containers",
            "volumes",
            "buildCache",
            "build_cache",
        ] {
            if let Some(entry) = obj.get(key) {
                let kind = if key == "buildCache" || key == "build_cache" {
                    "build cache"
                } else {
                    key
                };
                breakdown.add_row(kind, extract_reclaimable(entry));
            }
        }
        if breakdown.total_bytes() > 0 {
            return breakdown;
        }
    }
    parse_docker_system_df_breakdown(trimmed)
}

#[derive(Debug, Deserialize)]
struct AppleContainerImageJsonRow {
    #[serde(alias = "repository", alias = "Repository", default)]
    name: String,
    #[serde(alias = "Tag", default)]
    tag: String,
    #[serde(
        alias = "ID",
        alias = "id",
        alias = "digest",
        alias = "Digest",
        default
    )]
    image_id: String,
    #[serde(alias = "Size", alias = "sizeBytes", default)]
    size: serde_json::Value,
    #[serde(default)]
    dangling: Option<bool>,
}

/// Parses Apple `container image list` / `ls` JSON or tabular output into [`ContainerImageInfo`].
pub fn parse_apple_container_images(output: &str) -> Vec<ContainerImageInfo> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut rows: Vec<AppleContainerImageJsonRow> = Vec::new();
    if let Ok(arr) = serde_json::from_str::<Vec<AppleContainerImageJsonRow>>(trimmed) {
        rows = arr;
    } else {
        for line in trimmed.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if let Ok(row) = serde_json::from_str::<AppleContainerImageJsonRow>(line) {
                rows.push(row);
            }
        }
    }
    if !rows.is_empty() {
        return rows
            .into_iter()
            .map(|row| {
                let (repository, tag) = if !row.tag.is_empty() {
                    (row.name, row.tag)
                } else if let Some((repo, t)) = row.name.rsplit_once(':')
                    && !repo.contains('/')
                {
                    (repo.to_string(), t.to_string())
                } else if let Some((repo, t)) = row.name.rsplit_once(':')
                    && !t.contains('/')
                {
                    (repo.to_string(), t.to_string())
                } else {
                    (row.name, String::new())
                };
                let size_bytes = match row.size {
                    serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
                    serde_json::Value::String(s) => parse_human_size(&s),
                    _ => 0,
                };
                let dangling = row.dangling.unwrap_or_else(|| {
                    repository.is_empty() || repository == "<none>" || tag == "<none>"
                });
                ContainerImageInfo {
                    repository,
                    tag,
                    image_id: row.image_id,
                    size_bytes,
                    dangling,
                    runtime_label: Some("Apple container".to_string()),
                }
            })
            .collect();
    }

    // Tabular fallback: `NAME  TAG  DIGEST  SIZE` (or `REPOSITORY  TAG  IMAGE ID  SIZE`)
    let mut out = Vec::new();
    for line in trimmed.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("name ") || lower.starts_with("repository ") {
            continue;
        }
        let cols: Vec<&str> = line
            .split("  ")
            .flat_map(|s| s.split('\t'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if cols.len() >= 2 {
            let repo = cols[0].to_string();
            let tag = cols.get(1).copied().unwrap_or("").to_string();
            let id = cols.get(2).copied().unwrap_or("").to_string();
            let size_bytes = cols.last().map(|s| parse_human_size(s)).unwrap_or(0);
            let dangling = repo == "<none>" || tag == "<none>";
            out.push(ContainerImageInfo {
                repository: repo,
                tag,
                image_id: id,
                size_bytes,
                dangling,
                runtime_label: Some("Apple container".to_string()),
            });
        }
    }
    out
}

/// Parses Apple `container volume list` / `ls` JSON or tabular output and reconciles mounted
/// container references from `container list --all` output.
pub fn parse_apple_container_volumes(
    volume_ls_output: Option<&str>,
    ps_output: Option<&str>,
) -> (Vec<ContainerVolumeInfo>, bool) {
    let Some(raw) = volume_ls_output.map(str::trim).filter(|s| !s.is_empty()) else {
        return (Vec::new(), false);
    };
    let mut volumes = parse_docker_volumes_json(raw);
    if volumes.is_empty() {
        for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("name ") || lower.starts_with("driver ") {
                continue;
            }
            let cols: Vec<&str> = line
                .split("  ")
                .flat_map(|s| s.split('\t'))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(name) = cols.first().filter(|n| !n.is_empty()) {
                let driver = cols.get(1).copied().unwrap_or("local").to_string();
                let size_bytes = cols.get(2).map(|s| parse_human_size(s)).unwrap_or(0);
                volumes.push(ContainerVolumeInfo {
                    name: (*name).to_string(),
                    driver,
                    size_bytes,
                    links: 0,
                    dangling: true,
                    runtime_label: Some("Apple container".to_string()),
                });
            }
        }
    }
    for v in &mut volumes {
        v.runtime_label = Some("Apple container".to_string());
    }
    if let Some(ps_raw) = ps_output {
        let counts = parse_ps_mounted_volume_counts(ps_raw);
        for v in &mut volumes {
            let links = counts.get(&v.name).copied().unwrap_or(v.links);
            v.links = links;
            v.dangling = links == 0;
        }
        return (volumes, true);
    }
    let verified = volumes.is_empty();
    (volumes, verified)
}

/// Parses `docker system df --format '{{json .}}'` output into total reclaimable bytes.
pub fn parse_docker_system_df(output: &str) -> u64 {
    parse_docker_system_df_breakdown(output).total_bytes()
}

fn is_valid_buildx_builder_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parses `docker buildx ls` tabular output and returns deduplicated, sorted inactive builder
/// names (excluding `default`, active `*`, non-local `remote`/`kubernetes`/`cloud` drivers, and
/// any builder whose header or indented node lines show active/running state).
pub fn parse_inactive_buildx_builders(output: &str) -> Vec<String> {
    let mut candidate_builders: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut blocked_builders: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut current_builder: Option<String> = None;

    for line in output.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.chars().next().is_some_and(char::is_whitespace) {
            if let Some(ref bname) = current_builder {
                let lower = line.to_ascii_lowercase();
                let is_node_inactive = lower
                    .split_whitespace()
                    .any(|tok| matches!(tok, "inactive" | "stopped"));
                let is_node_running = lower
                    .split_whitespace()
                    .any(|tok| matches!(tok, "running" | "starting" | "busy"));
                if is_node_running || (!is_node_inactive && !lower.trim().is_empty()) {
                    blocked_builders.insert(bname.clone());
                }
            }
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(raw_name) = parts.next() else {
            current_builder = None;
            continue;
        };
        let Some(second_col) = parts.next() else {
            current_builder = None;
            continue;
        };

        if raw_name.eq_ignore_ascii_case("NAME/NODE") || raw_name.eq_ignore_ascii_case("NAME") {
            current_builder = None;
            continue;
        }
        let is_selected = raw_name.ends_with('*') || second_col == "*";
        let name = raw_name.trim_end_matches('*').to_string();
        let driver = if second_col == "*" {
            parts.next().unwrap_or("")
        } else {
            second_col
        };
        let rest_lower = parts.collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        let is_local_container = driver.eq_ignore_ascii_case("docker-container");

        if !is_valid_buildx_builder_name(&name) {
            current_builder = None;
            continue;
        }

        current_builder = Some(name.clone());
        if is_selected || name == "default" || !is_local_container || rest_lower.contains("running")
        {
            blocked_builders.insert(name);
            continue;
        }
        candidate_builders.insert(name);
    }

    let mut builders: Vec<String> = candidate_builders
        .difference(&blocked_builders)
        .cloned()
        .collect();
    builders.sort();
    builders
}

/// Parses `docker buildx ls` tabular output into structured [`BuildxBuilderInfo`] records.
pub fn parse_buildx_builders(output: &str) -> Vec<BuildxBuilderInfo> {
    let mut builders = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for line in output.lines() {
        if line.trim().is_empty() || line.chars().next().is_some_and(char::is_whitespace) {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(raw_name) = parts.next() else {
            continue;
        };
        if raw_name.eq_ignore_ascii_case("NAME/NODE") || raw_name.eq_ignore_ascii_case("NAME") {
            continue;
        }
        let Some(second_col) = parts.next() else {
            continue;
        };
        let (is_active, driver, status) = if raw_name.ends_with('*') {
            (
                true,
                second_col.to_string(),
                parts.collect::<Vec<_>>().join(" "),
            )
        } else if second_col == "*" {
            let drv = parts.next().unwrap_or("").to_string();
            (true, drv, parts.collect::<Vec<_>>().join(" "))
        } else {
            (
                false,
                second_col.to_string(),
                parts.collect::<Vec<_>>().join(" "),
            )
        };
        let name = raw_name.trim_end_matches('*').to_string();
        if is_valid_buildx_builder_name(&name) && seen.insert(name.clone()) {
            builders.push(BuildxBuilderInfo {
                name,
                driver,
                status,
                is_active,
                runtime_label: None,
            });
        }
    }

    builders
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerImageJsonRow {
    #[serde(default)]
    repository: String,
    #[serde(default)]
    tag: String,
    #[serde(rename = "ID", alias = "Id", default)]
    id: String,
    #[serde(default)]
    size: serde_json::Value,
}

/// Parses `docker image ls --format '{{json .}}'` NDJSON or JSON array output into [`ContainerImageInfo`].
pub fn parse_docker_images_json(output: &str) -> Vec<ContainerImageInfo> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut rows = Vec::new();
    if let Ok(arr) = serde_json::from_str::<Vec<DockerImageJsonRow>>(trimmed) {
        rows = arr;
    } else {
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(row) = serde_json::from_str::<DockerImageJsonRow>(line) {
                rows.push(row);
            }
        }
    }
    rows.into_iter()
        .map(|row| {
            let size_bytes = match row.size {
                serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
                serde_json::Value::String(s) => parse_human_size(&s),
                _ => 0,
            };
            let dangling = row.repository == "<none>" || row.tag == "<none>";
            ContainerImageInfo {
                repository: row.repository,
                tag: row.tag,
                image_id: row.id,
                size_bytes,
                dangling,
                runtime_label: None,
            }
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerVolumeJsonRow {
    #[serde(alias = "VolumeName", alias = "name", default)]
    name: String,
    #[serde(alias = "driver", default)]
    driver: String,
    #[serde(alias = "size", default)]
    size: serde_json::Value,
    #[serde(alias = "links", default)]
    links: serde_json::Value,
}

fn parse_docker_volume_rows_internal(output: &str) -> (Vec<(ContainerVolumeInfo, bool)>, bool) {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return (Vec::new(), false);
    }
    let mut rows = Vec::new();
    let mut saw_volumes_container = false;

    if let Ok(arr) = serde_json::from_str::<Vec<DockerVolumeJsonRow>>(trimmed) {
        saw_volumes_container = true;
        rows = arr;
    } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(vols) = val.get("Volumes").and_then(|v| v.as_array())
    {
        saw_volumes_container = true;
        for v in vols {
            if let Ok(row) = serde_json::from_value::<DockerVolumeJsonRow>(v.clone()) {
                rows.push(row);
            }
        }
    } else {
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line)
                && let Some(vols) = val.get("Volumes").and_then(|v| v.as_array())
            {
                saw_volumes_container = true;
                for v in vols {
                    if let Ok(row) = serde_json::from_value::<DockerVolumeJsonRow>(v.clone()) {
                        rows.push(row);
                    }
                }
            } else if let Ok(row) = serde_json::from_str::<DockerVolumeJsonRow>(line) {
                saw_volumes_container = true;
                rows.push(row);
            }
        }
    }

    let parsed = rows
        .into_iter()
        .filter(|r| !r.name.is_empty())
        .map(|row| {
            let size_bytes = match row.size {
                serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
                serde_json::Value::String(s) => parse_human_size(&s),
                _ => 0,
            };
            let (links, has_explicit_links) = match row.links {
                serde_json::Value::Number(n) => (n.as_u64().unwrap_or(0), true),
                serde_json::Value::String(s) if !s.trim().is_empty() => {
                    match s.trim().parse::<u64>() {
                        Ok(n) => (n, true),
                        Err(_) => (0, false),
                    }
                }
                _ => (0, false),
            };
            (
                ContainerVolumeInfo {
                    name: row.name,
                    driver: if row.driver.is_empty() {
                        "local".to_string()
                    } else {
                        row.driver
                    },
                    size_bytes,
                    links,
                    dangling: links == 0,
                    runtime_label: None,
                },
                has_explicit_links,
            )
        })
        .collect();
    (parsed, saw_volumes_container)
}

/// Parses `docker system df -v` / `docker volume ls --format '{{json .}}'` volume rows into [`ContainerVolumeInfo`].
pub fn parse_docker_volumes_json(output: &str) -> Vec<ContainerVolumeInfo> {
    parse_docker_volume_rows_internal(output)
        .0
        .into_iter()
        .map(|(vol, _)| vol)
        .collect()
}

fn collect_mounts_from_ps_value(
    val: &serde_json::Value,
    container_vols: &mut std::collections::HashSet<String>,
) {
    let mounts_val = val
        .get("Mounts")
        .or_else(|| val.get("mounts"))
        .or_else(|| val.get("configuration").and_then(|c| c.get("mounts")));
    let Some(m) = mounts_val else {
        return;
    };
    if let Some(mounts_str) = m.as_str() {
        for tok in mounts_str
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            if !tok.starts_with('/') && !tok.contains('\\') {
                container_vols.insert(tok.to_string());
            }
        }
    } else if let Some(mounts_arr) = m.as_array() {
        for entry in mounts_arr {
            if let Some(name) = entry
                .get("Name")
                .or_else(|| entry.get("name"))
                .or_else(|| entry.get("Source"))
                .or_else(|| entry.get("source"))
                .and_then(|n| n.as_str())
            {
                let trimmed = name.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('/') && !trimmed.contains('\\') {
                    container_vols.insert(trimmed.to_string());
                }
            } else if let Some(s) = entry.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('/') && !trimmed.contains('\\') {
                    container_vols.insert(trimmed.to_string());
                }
            }
        }
    }
}

fn parse_ps_mounted_volume_counts(ps_output: &str) -> std::collections::HashMap<String, u64> {
    let mut counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let trimmed_all = ps_output.trim();
    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed_all) {
        for val in arr {
            let mut container_vols = std::collections::HashSet::new();
            collect_mounts_from_ps_value(&val, &mut container_vols);
            for name in container_vols {
                *counts.entry(name).or_insert(0) += 1;
            }
        }
        return counts;
    }

    for line in ps_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut container_vols: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(arr) = val.as_array() {
                for item in arr {
                    let mut per_ctr = std::collections::HashSet::new();
                    collect_mounts_from_ps_value(item, &mut per_ctr);
                    for name in per_ctr {
                        *counts.entry(name).or_insert(0) += 1;
                    }
                }
                continue;
            }
            collect_mounts_from_ps_value(&val, &mut container_vols);
        } else {
            for tok in trimmed.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                if !tok.starts_with('/') && !tok.contains('\\') {
                    container_vols.insert(tok.to_string());
                }
            }
        }
        for name in container_vols {
            *counts.entry(name).or_insert(0) += 1;
        }
    }
    counts
}

/// Reconciles Docker volume inventory from `system df -v`, falling back cleanly to
/// `volume ls` + `ps -a` mount inspection when `df -v` fails or omits volume rows (e.g. Kiri).
/// Returns `(volumes, details_verified)`.
pub fn reconcile_docker_volumes(
    df_v_output: Option<&str>,
    volume_ls_output: Option<&str>,
    ps_json_output: Option<&str>,
    runtime_label: Option<&str>,
) -> (Vec<ContainerVolumeInfo>, bool) {
    let (df_rows, saw_df_container) = df_v_output
        .map(parse_docker_volume_rows_internal)
        .unwrap_or_default();
    let ls_rows = volume_ls_output
        .map(parse_docker_volumes_json)
        .unwrap_or_default();

    let ps_counts = ps_json_output.map(parse_ps_mounted_volume_counts);
    let label = runtime_label.map(str::to_string);

    let mut by_name: std::collections::BTreeMap<String, (ContainerVolumeInfo, bool)> =
        std::collections::BTreeMap::new();
    for (mut vol, has_links) in df_rows {
        vol.runtime_label = label.clone();
        by_name.insert(vol.name.clone(), (vol, has_links));
    }

    let ls_non_empty = !ls_rows.is_empty();
    for mut vol in ls_rows {
        vol.runtime_label = label.clone();
        by_name.entry(vol.name.clone()).or_insert((vol, false));
    }

    let mut all_links_verified = saw_df_container || !by_name.is_empty();
    if by_name.is_empty() && !saw_df_container && volume_ls_output.is_none() {
        all_links_verified = false;
    }

    let mut volumes = Vec::with_capacity(by_name.len());
    for (name, (mut vol, has_explicit_links)) in by_name {
        if let Some(ref counts) = ps_counts {
            let ps_links = counts.get(&name).copied().unwrap_or(0);
            if has_explicit_links {
                vol.links = vol.links.max(ps_links);
            } else {
                vol.links = ps_links;
            }
            vol.dangling = vol.links == 0;
        } else if !has_explicit_links {
            all_links_verified = false;
            if ls_non_empty {
                vol.dangling = false;
            }
        }
        volumes.push(vol);
    }

    (volumes, all_links_verified)
}

#[derive(Debug, Deserialize)]
struct NetworkJsonRow {
    #[serde(rename = "Name", alias = "name", default)]
    name: String,
}

fn parse_ps_attached_networks(ps_output: &str) -> std::collections::HashSet<String> {
    let mut attached = std::collections::HashSet::new();
    for line in ps_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
            for val in arr {
                collect_networks_from_json_value(&val, &mut attached);
            }
        } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            collect_networks_from_json_value(&val, &mut attached);
        } else {
            for tok in trimmed
                .split(|c: char| c == ',' || c.is_whitespace())
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                attached.insert(tok.to_string());
            }
        }
    }
    attached
}

fn collect_networks_from_json_value(
    val: &serde_json::Value,
    out: &mut std::collections::HashSet<String>,
) {
    if let Some(nets_str) = val.get("Networks").and_then(|v| v.as_str()) {
        for tok in nets_str
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            out.insert(tok.to_string());
        }
    } else if let Some(nets_arr) = val.get("Networks").and_then(|v| v.as_array()) {
        for item in nets_arr {
            if let Some(s) = item.as_str()
                && !s.trim().is_empty()
            {
                out.insert(s.trim().to_string());
            }
        }
    } else if let Some(nets_obj) = val
        .get("NetworkSettings")
        .and_then(|ns| ns.get("Networks"))
        .and_then(|n| n.as_object())
    {
        for key in nets_obj.keys() {
            if !key.trim().is_empty() {
                out.insert(key.trim().to_string());
            }
        }
    }
}

/// Parses unused user-defined networks from `network ls --format '{{json .}}'` and `ps -a`.
/// Fails closed (returns empty) when `ps_output` is `None` so attached networks are never pruned.
pub fn parse_unused_networks(network_ls_output: &str, ps_output: Option<&str>) -> Vec<String> {
    let Some(ps_raw) = ps_output else {
        return Vec::new();
    };
    let trimmed = network_ls_output.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut listed = Vec::new();
    if let Ok(arr) = serde_json::from_str::<Vec<NetworkJsonRow>>(trimmed) {
        listed = arr;
    } else {
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(row) = serde_json::from_str::<NetworkJsonRow>(line) {
                listed.push(row);
            }
        }
    }

    let attached = parse_ps_attached_networks(ps_raw);
    let mut unused = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for row in listed {
        let name = row.name.trim();
        if name.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "bridge"
                | "host"
                | "none"
                | "nat"
                | "ingress"
                | "docker_gwbridge"
                | "podman"
                | "podman-default-kube-network"
        ) {
            continue;
        }
        if !attached.contains(name) && seen.insert(name.to_string()) {
            unused.push(name.to_string());
        }
    }
    unused.sort();
    unused
}

/// Assembles a structured [`ContainerInventory`] from raw CLI command outputs.
pub fn build_container_inventory_from_outputs(
    runtime: ContainerRuntimeKind,
    df_output: &str,
    buildx_ls_output: Option<&str>,
    images_json_output: Option<&str>,
    volumes_json_output: Option<&str>,
) -> ContainerInventory {
    build_container_inventory_from_outputs_with_context(
        runtime,
        None,
        df_output,
        buildx_ls_output,
        images_json_output,
        volumes_json_output,
        None,
    )
}

/// Assembles a labeled [`ContainerInventory`] from raw CLI outputs, with resilient fallback
/// when `df -v` omits volume details (falling back to `volume ls` + `ps -a`).
pub fn build_container_inventory_from_outputs_with_context(
    runtime: ContainerRuntimeKind,
    runtime_label: Option<&str>,
    df_output: &str,
    buildx_ls_output: Option<&str>,
    images_json_output: Option<&str>,
    df_v_or_volumes_output: Option<&str>,
    volume_ls_and_ps_output: Option<(Option<&str>, Option<&str>)>,
) -> ContainerInventory {
    let breakdown = parse_docker_system_df_breakdown(df_output);
    let inactive_buildx_builders = buildx_ls_output
        .map(parse_inactive_buildx_builders)
        .unwrap_or_default();
    let mut buildx_builders = buildx_ls_output
        .map(parse_buildx_builders)
        .unwrap_or_default();
    let mut images = images_json_output
        .map(parse_docker_images_json)
        .unwrap_or_default();

    let (volumes, volume_details_verified) =
        if let Some((vol_ls_out, ps_out)) = volume_ls_and_ps_output {
            reconcile_docker_volumes(df_v_or_volumes_output, vol_ls_out, ps_out, runtime_label)
        } else {
            let mut vols = df_v_or_volumes_output
                .map(parse_docker_volumes_json)
                .unwrap_or_default();
            for v in &mut vols {
                v.runtime_label = runtime_label.map(str::to_string);
            }
            (vols, df_v_or_volumes_output.is_some())
        };

    let rt_label = runtime_label.map(str::to_string);
    for b in &mut buildx_builders {
        b.runtime_label = rt_label.clone();
    }
    for img in &mut images {
        img.runtime_label = rt_label.clone();
    }

    let volumes_reclaimable_bytes = if breakdown.volumes_bytes > 0 {
        breakdown.volumes_bytes
    } else {
        volumes
            .iter()
            .filter(|v| v.dangling)
            .fold(0u64, |acc, v| acc.saturating_add(v.size_bytes))
    };

    let mut notes = Vec::new();
    if !volume_details_verified && volumes_reclaimable_bytes > 0 {
        notes.push(format!(
            "Volume details unavailable for {}: could not verify individual unused volumes.",
            runtime_label.unwrap_or("container runtime")
        ));
    }
    for img in &images {
        let full = format!("{}:{}", img.repository, img.tag);
        if let Some(tag) = classify_agent_sandbox_tag(&full) {
            notes.push(format!(
                "Agent sandbox image [{tag}]: {full} ({})",
                img.image_id
            ));
        }
    }
    for vol in &volumes {
        if let Some(tag) = classify_agent_sandbox_tag(&vol.name) {
            notes.push(format!("Agent sandbox volume [{tag}]: {}", vol.name));
        }
    }
    for builder in &buildx_builders {
        if let Some(tag) = classify_agent_sandbox_tag(&builder.name) {
            notes.push(format!("Agent sandbox builder [{tag}]: {}", builder.name));
        }
    }
    notes.sort();
    notes.dedup();

    ContainerInventory {
        runtime: Some(runtime),
        runtime_label: rt_label,
        images_reclaimable_bytes: breakdown.images_bytes,
        containers_reclaimable_bytes: breakdown.containers_bytes,
        volumes_reclaimable_bytes,
        buildx_reclaimable_bytes: breakdown.build_cache_bytes,
        total_reclaimable_bytes: breakdown
            .system_prune_bytes()
            .saturating_add(volumes_reclaimable_bytes),
        breakdown,
        inactive_buildx_builders,
        buildx_builders,
        images,
        volumes,
        notes,
    }
}

/// Formats structured volume details inside `CleanItem.notes` so modals can inspect unused volumes
/// even before `DevInfra` finishes scanning.
pub fn format_volume_prune_notes(
    base_note: &str,
    unused_volumes: &[ContainerVolumeInfo],
    details_verified: bool,
) -> String {
    if !details_verified && unused_volumes.is_empty() {
        return format!(
            "{base_note}\nVolume details unavailable (container runtime volume query returned partial output)."
        );
    }
    let mut out = format!(
        "{base_note}\nUnused local volumes ({}):",
        unused_volumes.len()
    );
    for vol in unused_volumes {
        let sandbox = classify_agent_sandbox_tag(&vol.name)
            .map(|_| " [Agent Sandbox]")
            .unwrap_or("");
        out.push_str(&format!(
            "\n- {} [driver={}, size={}]{sandbox}",
            vol.name, vol.driver, vol.size_bytes
        ));
    }
    out
}

/// Parses unused volume summary entries embedded by [`format_volume_prune_notes`].
/// Returns `(parsed_volumes, explicit_unavailable)`.
pub fn parse_volume_notes_entries(
    notes: Option<&str>,
    runtime_label: Option<&str>,
) -> (Vec<ContainerVolumeInfo>, bool) {
    let Some(raw) = notes else {
        return (Vec::new(), false);
    };
    let explicit_unavailable = raw.contains("Volume details unavailable");
    let mut parsed = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("- ") else {
            continue;
        };
        let Some((name_part, meta_part)) = rest.split_once(" [driver=") else {
            continue;
        };
        let Some((driver_part, after_driver)) = meta_part.split_once(", size=") else {
            continue;
        };
        let Some((size_part, _)) = after_driver.split_once(']') else {
            continue;
        };
        let size_bytes = size_part
            .trim()
            .parse::<u64>()
            .unwrap_or_else(|_| parse_human_size(size_part));
        parsed.push(ContainerVolumeInfo {
            name: name_part.trim().to_string(),
            driver: driver_part.trim().to_string(),
            size_bytes,
            links: 0,
            dangling: true,
            runtime_label: runtime_label.map(str::to_string),
        });
    }
    (parsed, explicit_unavailable)
}

/// Collects unused volumes (`links == 0`) affected by `items` using `dev_infra` container inventory
/// plus embedded volume metadata from selected volume-prune `CleanItem.notes`.
/// Returns `(unused_volumes, volume_details_known)`.
pub fn extract_unused_volumes_from_clean_items(
    items: &[CleanItem],
    inv: Option<&ContainerInventory>,
) -> (Vec<ContainerVolumeInfo>, bool) {
    let vol_items: Vec<&CleanItem> = items
        .iter()
        .filter(|i| clean_item_is_volume_prune(i))
        .collect();
    if vol_items.is_empty() {
        return (Vec::new(), true);
    }

    let selected_runtimes: Vec<String> = vol_items
        .iter()
        .map(|i| extract_docker_runtime_label(i))
        .collect();
    let multi_runtime = selected_runtimes.len() > 1;

    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut details_known = false;
    let mut explicit_unavailable = false;

    if let Some(inventory) = inv {
        for vol in &inventory.volumes {
            if vol.links != 0 {
                continue;
            }
            let vol_rt = vol
                .runtime_label
                .clone()
                .or_else(|| inventory.runtime_label.clone())
                .unwrap_or_else(|| match inventory.runtime {
                    Some(ContainerRuntimeKind::Podman) => "Podman".to_string(),
                    _ => "Docker".to_string(),
                });
            let matches_selected = if multi_runtime {
                selected_runtimes
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&vol_rt))
            } else if vol.runtime_label.is_some() {
                selected_runtimes.iter().any(|r| {
                    let is_other_non_docker = |s: &str| {
                        matches!(
                            s,
                            "Podman" | "Apple container" | "nerdctl / containerd" | "Finch"
                        )
                    };
                    r.eq_ignore_ascii_case(&vol_rt)
                        || (r == "Docker" && !is_other_non_docker(&vol_rt))
                        || (!is_other_non_docker(r) && vol_rt == "Docker")
                })
            } else {
                true
            };
            if matches_selected && seen.insert((vol_rt.to_ascii_lowercase(), vol.name.clone())) {
                let mut cloned = vol.clone();
                if cloned.runtime_label.is_none() {
                    cloned.runtime_label = Some(vol_rt);
                }
                out.push(cloned);
            }
        }
        if !out.is_empty()
            || (!inventory.volumes.is_empty()
                && inventory
                    .notes
                    .iter()
                    .all(|n| !n.contains("Volume details unavailable")))
        {
            details_known = true;
        }
    }

    for item in &vol_items {
        let rt = extract_docker_runtime_label(item);
        let (notes_vols, unavailable) =
            parse_volume_notes_entries(item.notes.as_deref(), Some(&rt));
        if unavailable {
            explicit_unavailable = true;
        }
        if !notes_vols.is_empty()
            || item
                .notes
                .as_deref()
                .is_some_and(|n| n.contains("Unused local volumes (0)"))
        {
            details_known = true;
        }
        for vol in notes_vols {
            if seen.insert((rt.to_ascii_lowercase(), vol.name.clone())) {
                out.push(vol);
            }
        }
    }

    if explicit_unavailable && out.is_empty() {
        details_known = false;
    }

    out.sort_by(|a, b| {
        a.runtime_label
            .cmp(&b.runtime_label)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });
    (out, details_known)
}

const MAX_DOCKER_PROBE_STDOUT_BYTES: usize = 16 * 1024 * 1024;

async fn run_probe_stdout_args(
    program: &str,
    args: &[String],
    cancel: &CancellationToken,
) -> Result<Option<String>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    let resolved = broomie_platform::find_executable_in_enriched_path(program)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| program.to_string());
    let owned_args = args.to_vec();
    let cancel_bg = cancel.clone();
    let res = tokio::task::spawn_blocking(move || {
        let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
        let should_cancel = || cancel_bg.is_cancelled();
        let path_env =
            broomie_platform::enriched_path_os().map(|p| p.to_string_lossy().into_owned());
        let env_pairs: Vec<(&str, &str)> = path_env
            .as_deref()
            .map(|p| vec![("PATH", p)])
            .unwrap_or_default();
        broomie_platform::run_command_bounded_in_dir_with_cancel(
            &resolved,
            &arg_refs,
            &env_pairs,
            None,
            Duration::from_secs(3),
            MAX_DOCKER_PROBE_STDOUT_BYTES,
            Some(&should_cancel),
        )
    })
    .await;

    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    match res {
        Ok(Ok(out)) if out.status.success() => {
            Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()))
        }
        Ok(Err(broomie_platform::BoundedCommandError::Cancelled)) => Err(CleanerError::Cancelled),
        _ => Ok(None),
    }
}

async fn run_probe_stdout(
    program: &str,
    args: &[&str],
    cancel: &CancellationToken,
) -> Result<Option<String>, CleanerError> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    run_probe_stdout_args(program, &owned, cancel).await
}

#[derive(Debug, Clone)]
struct DockerContextTarget {
    /// `--context <name>` argument when executing CLI probes/prunes (`None` for plain `docker`).
    cli_context: Option<String>,
    /// Context ID scope when emitting multiple contexts (`None` for legacy IDs).
    id_scope: Option<String>,
    runtime_label: String,
}

fn build_docker_args(cli_context: Option<&str>, base: &[&str]) -> Vec<String> {
    let mut args = Vec::with_capacity(base.len() + 2);
    if let Some(ctx) = cli_context {
        args.push("--context".to_string());
        args.push(ctx.to_string());
    }
    args.extend(base.iter().map(|s| (*s).to_string()));
    args
}

async fn resolve_docker_context_targets(
    cancel: &CancellationToken,
) -> Result<Vec<DockerContextTarget>, CleanerError> {
    let context_ls_out = run_probe_stdout(
        "docker",
        &["context", "ls", "--format", "{{json .}}"],
        cancel,
    )
    .await?;
    let deduped = context_ls_out
        .as_deref()
        .map(parse_docker_contexts_json)
        .map(deduplicate_docker_contexts)
        .unwrap_or_default();

    if deduped.is_empty() {
        return Ok(vec![DockerContextTarget {
            cli_context: None,
            id_scope: None,
            runtime_label: "Docker".to_string(),
        }]);
    }
    if deduped.len() == 1 {
        let single = &deduped[0];
        let use_plain = single.current || single.name == "default";
        return Ok(vec![DockerContextTarget {
            cli_context: if use_plain {
                None
            } else {
                Some(single.name.clone())
            },
            id_scope: None,
            runtime_label: single.runtime_label.clone(),
        }]);
    }

    Ok(deduped
        .into_iter()
        .map(|ctx| DockerContextTarget {
            cli_context: Some(ctx.name.clone()),
            id_scope: Some(ctx.name),
            runtime_label: ctx.runtime_label,
        })
        .collect())
}

struct DockerContextProbeOutput {
    target: DockerContextTarget,
    df_out: String,
    breakdown: DockerDfBreakdown,
    buildx_out: Option<String>,
    images_out: Option<String>,
    df_v_out: Option<String>,
    volume_ls_out: Option<String>,
    ps_out: Option<String>,
    inactive_builders: Vec<String>,
    buildx_bytes: u64,
    dangling_bytes: u64,
    volumes: Vec<ContainerVolumeInfo>,
    volume_details_verified: bool,
    unused_networks: Vec<String>,
}

async fn probe_single_docker_context(
    target: DockerContextTarget,
    cancel: &CancellationToken,
) -> Result<Option<DockerContextProbeOutput>, CleanerError> {
    let cli_ctx = target.cli_context.as_deref();
    let df_args = build_docker_args(cli_ctx, &["system", "df", "--format", "{{json .}}"]);
    let Some(df_out) = run_probe_stdout_args("docker", &df_args, cancel).await? else {
        return Ok(None);
    };
    let mut breakdown = parse_docker_system_df_breakdown(&df_out);

    let buildx_args = build_docker_args(cli_ctx, &["buildx", "ls"]);
    let images_args = build_docker_args(cli_ctx, &["image", "ls", "--format", "{{json .}}"]);
    let df_v_args = build_docker_args(cli_ctx, &["system", "df", "-v", "--format", "{{json .}}"]);
    let volume_ls_args = build_docker_args(cli_ctx, &["volume", "ls", "--format", "{{json .}}"]);
    let ps_args = build_docker_args(
        cli_ctx,
        &["ps", "-a", "--no-trunc", "--format", "{{json .}}"],
    );
    let network_ls_args = build_docker_args(cli_ctx, &["network", "ls", "--format", "{{json .}}"]);
    let dangling_args = build_docker_args(
        cli_ctx,
        &[
            "image",
            "ls",
            "--filter",
            "dangling=true",
            "--format",
            "{{json .}}",
        ],
    );

    let (buildx_res, images_res, df_v_res, volume_ls_res, ps_res, network_ls_res, dangling_res) = tokio::join!(
        run_probe_stdout_args("docker", &buildx_args, cancel),
        run_probe_stdout_args("docker", &images_args, cancel),
        run_probe_stdout_args("docker", &df_v_args, cancel),
        run_probe_stdout_args("docker", &volume_ls_args, cancel),
        run_probe_stdout_args("docker", &ps_args, cancel),
        run_probe_stdout_args("docker", &network_ls_args, cancel),
        run_probe_stdout_args("docker", &dangling_args, cancel),
    );
    let buildx_out = buildx_res?;
    let images_out = images_res?;
    let df_v_out = df_v_res?;
    let volume_ls_out = volume_ls_res?;
    let ps_out = ps_res?;
    let network_ls_out = network_ls_res?;
    let dangling_out = dangling_res?;

    let inactive_builders = buildx_out
        .as_deref()
        .map(parse_inactive_buildx_builders)
        .unwrap_or_default();
    let buildx_bytes = if inactive_builders.is_empty() {
        0
    } else {
        let bx_ps_args = build_docker_args(
            cli_ctx,
            &[
                "ps",
                "-a",
                "--filter",
                "name=buildx_buildkit_",
                "--size",
                "--format",
                "{{json .}}",
            ],
        );
        let bx_ps_out = run_probe_stdout_args("docker", &bx_ps_args, cancel).await?;
        parse_buildx_builder_disk_bytes(
            &inactive_builders,
            bx_ps_out.as_deref(),
            df_v_out.as_deref(),
        )
    };
    let dangling_bytes = if breakdown.images_bytes > 0 {
        dangling_out.as_deref().map_or(0, |raw| {
            parse_dangling_images_bytes(raw, breakdown.images_bytes)
        })
    } else {
        0
    };

    let (volumes, volume_details_verified) = reconcile_docker_volumes(
        df_v_out.as_deref(),
        volume_ls_out.as_deref(),
        ps_out.as_deref(),
        Some(&target.runtime_label),
    );
    if breakdown.volumes_bytes == 0 {
        let inferred_vol_bytes = volumes
            .iter()
            .filter(|v| v.dangling)
            .fold(0u64, |acc, v| acc.saturating_add(v.size_bytes));
        if inferred_vol_bytes > 0 {
            breakdown.volumes_bytes = inferred_vol_bytes;
        }
    }

    let unused_networks = network_ls_out
        .as_deref()
        .map(|net_out| parse_unused_networks(net_out, ps_out.as_deref()))
        .unwrap_or_default();

    Ok(Some(DockerContextProbeOutput {
        target,
        df_out,
        breakdown,
        buildx_out,
        images_out,
        df_v_out,
        volume_ls_out,
        ps_out,
        inactive_builders,
        buildx_bytes,
        dangling_bytes,
        volumes,
        volume_details_verified,
        unused_networks,
    }))
}

/// Probes reachable container runtimes (`docker` contexts + `podman`) and returns a structured [`ContainerInventory`].
pub async fn probe_container_inventory(
    profile: &PlatformProfile,
    cancel: &CancellationToken,
) -> Result<ContainerInventory, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let mut inventories: Vec<ContainerInventory> = Vec::new();

    if profile.has_toolchain(DevToolchain::Docker) {
        let targets = resolve_docker_context_targets(cancel).await?;
        let probe_results = futures_util::future::join_all(
            targets
                .into_iter()
                .map(|target| probe_single_docker_context(target, cancel)),
        )
        .await;
        for res in probe_results {
            if let Some(probed) = res? {
                let mut inv = build_container_inventory_from_outputs_with_context(
                    ContainerRuntimeKind::Docker,
                    Some(&probed.target.runtime_label),
                    &probed.df_out,
                    probed.buildx_out.as_deref(),
                    probed.images_out.as_deref(),
                    probed.df_v_out.as_deref(),
                    Some((probed.volume_ls_out.as_deref(), probed.ps_out.as_deref())),
                );
                if inv.volumes.is_empty() && !probed.volumes.is_empty() {
                    inv.volumes = probed.volumes;
                }
                inventories.push(inv);
            }
        }
    }

    let podman_fut = async {
        if !profile.has_toolchain(DevToolchain::Podman) {
            return Ok::<Option<ContainerInventory>, CleanerError>(None);
        }
        let Some(df_out) =
            run_probe_stdout("podman", &["system", "df", "--format", "json"], cancel).await?
        else {
            return Ok(None);
        };
        let (images_res, volumes_res, ps_res) = tokio::join!(
            run_probe_stdout("podman", &["images", "--format", "json"], cancel),
            run_probe_stdout("podman", &["volume", "ls", "--format", "json"], cancel),
            run_probe_stdout("podman", &["ps", "-a", "--format", "json"], cancel),
        );
        let inv = build_container_inventory_from_outputs_with_context(
            ContainerRuntimeKind::Podman,
            Some("Podman"),
            &df_out,
            None,
            images_res?.as_deref(),
            Some(&df_out),
            Some((volumes_res?.as_deref(), ps_res?.as_deref())),
        );
        Ok(Some(inv))
    };
    let apple_fut = probe_apple_container_inventory(cancel);
    let nerdctl_fut = probe_oci_cli_runtime_with_items(&NERDCTL_SPEC, cancel);
    let finch_fut = probe_oci_cli_runtime_with_items(&FINCH_SPEC, cancel);

    let (podman_res, apple_res, nerdctl_res, finch_res) =
        tokio::join!(podman_fut, apple_fut, nerdctl_fut, finch_fut);
    if let Some(inv) = podman_res? {
        inventories.push(inv);
    }
    if let Some(apple_inv) = apple_res? {
        inventories.push(apple_inv);
    }
    if let Some((oci_inv, _, _, _)) = nerdctl_res? {
        inventories.push(oci_inv);
    }
    if let Some((oci_inv, _, _, _)) = finch_res? {
        inventories.push(oci_inv);
    }

    Ok(merge_container_inventories(inventories))
}

async fn run_probe_first_stdout(
    program: &str,
    candidates: &[&[&str]],
    cancel: &CancellationToken,
) -> Result<Option<String>, CleanerError> {
    for args in candidates {
        if let Some(out) = run_probe_stdout(program, args, cancel).await? {
            return Ok(Some(out));
        }
    }
    Ok(None)
}

async fn probe_apple_container_inventory(
    cancel: &CancellationToken,
) -> Result<Option<ContainerInventory>, CleanerError> {
    if broomie_platform::find_executable_in_enriched_path("container").is_none() {
        return Ok(None);
    }
    let Some(df_out) = run_probe_first_stdout(
        "container",
        &[&["system", "df", "--format", "json"], &["system", "df"]],
        cancel,
    )
    .await?
    else {
        return Ok(None);
    };

    let (images_res, volumes_res, ps_res) = tokio::join!(
        run_probe_first_stdout(
            "container",
            &[&["image", "list", "--format", "json"], &["image", "ls"]],
            cancel
        ),
        run_probe_first_stdout(
            "container",
            &[&["volume", "ls", "--format", "json"], &["volume", "ls"]],
            cancel
        ),
        run_probe_first_stdout(
            "container",
            &[&["list", "--all", "--format", "json"], &["list", "--all"]],
            cancel
        ),
    );
    let breakdown = parse_apple_container_system_df(&df_out);
    let mut images = images_res?
        .as_deref()
        .map(parse_apple_container_images)
        .unwrap_or_default();
    for img in &mut images {
        img.runtime_label = Some("Apple container".to_string());
    }
    let (volumes, volume_details_verified) =
        parse_apple_container_volumes(volumes_res?.as_deref(), ps_res?.as_deref());
    let volumes_reclaimable_bytes = if breakdown.volumes_bytes > 0 {
        breakdown.volumes_bytes
    } else {
        volumes
            .iter()
            .filter(|v| v.dangling)
            .fold(0u64, |acc, v| acc.saturating_add(v.size_bytes))
    };
    let mut notes = Vec::new();
    if !volume_details_verified && volumes_reclaimable_bytes > 0 {
        notes.push(
            "Volume details unavailable for Apple container: could not verify individual unused volumes."
                .to_string(),
        );
    }
    Ok(Some(ContainerInventory {
        runtime: Some(ContainerRuntimeKind::AppleContainer),
        runtime_label: Some("Apple container".to_string()),
        images_reclaimable_bytes: breakdown.images_bytes,
        containers_reclaimable_bytes: breakdown.containers_bytes,
        volumes_reclaimable_bytes,
        buildx_reclaimable_bytes: breakdown.build_cache_bytes,
        total_reclaimable_bytes: breakdown
            .system_prune_bytes()
            .saturating_add(volumes_reclaimable_bytes),
        breakdown,
        inactive_buildx_builders: Vec::new(),
        buildx_builders: Vec::new(),
        images,
        volumes,
        notes,
    }))
}

#[derive(Debug, Clone, Copy)]
struct OciRuntimeSpec {
    program: &'static str,
    runtime_kind: ContainerRuntimeKind,
    runtime_label: &'static str,
    id_prefix: &'static str,
    default_root: &'static str,
}

const NERDCTL_SPEC: OciRuntimeSpec = OciRuntimeSpec {
    program: "nerdctl",
    runtime_kind: ContainerRuntimeKind::Nerdctl,
    runtime_label: "nerdctl / containerd",
    id_prefix: "nerdctl",
    default_root: "/var/lib/containerd",
};

const FINCH_SPEC: OciRuntimeSpec = OciRuntimeSpec {
    program: "finch",
    runtime_kind: ContainerRuntimeKind::Finch,
    runtime_label: "Finch",
    id_prefix: "finch",
    default_root: "/var/lib/finch",
};

async fn probe_oci_cli_runtime_with_items(
    spec: &OciRuntimeSpec,
    cancel: &CancellationToken,
) -> Result<Option<(ContainerInventory, u64, Vec<String>, bool)>, CleanerError> {
    if broomie_platform::find_executable_in_enriched_path(spec.program).is_none() {
        return Ok(None);
    }
    let Some(df_out) = run_probe_first_stdout(
        spec.program,
        &[
            &["system", "df", "--format", "json"],
            &["system", "df", "--format", "{{json .}}"],
            &["system", "df"],
        ],
        cancel,
    )
    .await?
    else {
        return Ok(None);
    };

    let (images_res, vol_res, ps_res, net_res) = tokio::join!(
        run_probe_first_stdout(
            spec.program,
            &[
                &["images", "--format", "json"],
                &["images", "--format", "{{json .}}"],
            ],
            cancel,
        ),
        run_probe_first_stdout(
            spec.program,
            &[
                &["volume", "ls", "--format", "json"],
                &["volume", "ls", "--format", "{{json .}}"],
                &["volume", "ls"],
            ],
            cancel,
        ),
        run_probe_first_stdout(
            spec.program,
            &[
                &["ps", "-a", "--format", "json"],
                &["ps", "-a", "--format", "{{json .}}"],
            ],
            cancel,
        ),
        run_probe_first_stdout(
            spec.program,
            &[
                &["network", "ls", "--format", "json"],
                &["network", "ls", "--format", "{{json .}}"],
            ],
            cancel,
        ),
    );
    let images_out = images_res?;
    let vol_out = vol_res?;
    let ps_out = ps_res?;
    let net_out = net_res?;

    let mut inv = build_container_inventory_from_outputs_with_context(
        spec.runtime_kind,
        Some(spec.runtime_label),
        &df_out,
        None,
        images_out.as_deref(),
        Some(&df_out),
        Some((vol_out.as_deref(), ps_out.as_deref())),
    );
    let verified = !inv.volumes.is_empty()
        || (vol_out.is_some()
            && !inv
                .notes
                .iter()
                .any(|n| n.contains("Volume details unavailable")));
    let dangling_bytes = images_out
        .as_deref()
        .map(|o| parse_dangling_images_bytes(o, inv.breakdown.images_bytes))
        .unwrap_or(0);
    let unused_nets = net_out
        .as_deref()
        .map(|n| parse_unused_networks(n, ps_out.as_deref()))
        .unwrap_or_default();
    if inv.runtime.is_none() {
        inv.runtime = Some(spec.runtime_kind);
    }
    Ok(Some((inv, dangling_bytes, unused_nets, verified)))
}

fn merge_container_inventories(mut inventories: Vec<ContainerInventory>) -> ContainerInventory {
    if inventories.is_empty() {
        return ContainerInventory::default();
    }
    if inventories.len() == 1 {
        return inventories.remove(0);
    }

    let mut merged = ContainerInventory {
        runtime: inventories.iter().find_map(|i| i.runtime),
        ..ContainerInventory::default()
    };
    let mut labels: Vec<String> = Vec::new();
    for inv in inventories {
        if let Some(lbl) = inv.runtime_label
            && !lbl.trim().is_empty()
            && !labels.contains(&lbl)
        {
            labels.push(lbl);
        }
        merged.breakdown.images_bytes = merged
            .breakdown
            .images_bytes
            .saturating_add(inv.breakdown.images_bytes);
        merged.breakdown.containers_bytes = merged
            .breakdown
            .containers_bytes
            .saturating_add(inv.breakdown.containers_bytes);
        merged.breakdown.volumes_bytes = merged
            .breakdown
            .volumes_bytes
            .saturating_add(inv.breakdown.volumes_bytes);
        merged.breakdown.build_cache_bytes = merged
            .breakdown
            .build_cache_bytes
            .saturating_add(inv.breakdown.build_cache_bytes);
        merged.breakdown.other_bytes = merged
            .breakdown
            .other_bytes
            .saturating_add(inv.breakdown.other_bytes);
        merged.images_reclaimable_bytes = merged
            .images_reclaimable_bytes
            .saturating_add(inv.images_reclaimable_bytes);
        merged.containers_reclaimable_bytes = merged
            .containers_reclaimable_bytes
            .saturating_add(inv.containers_reclaimable_bytes);
        merged.volumes_reclaimable_bytes = merged
            .volumes_reclaimable_bytes
            .saturating_add(inv.volumes_reclaimable_bytes);
        merged.buildx_reclaimable_bytes = merged
            .buildx_reclaimable_bytes
            .saturating_add(inv.buildx_reclaimable_bytes);
        merged.total_reclaimable_bytes = merged
            .total_reclaimable_bytes
            .saturating_add(inv.total_reclaimable_bytes);
        merged
            .inactive_buildx_builders
            .extend(inv.inactive_buildx_builders);
        merged.buildx_builders.extend(inv.buildx_builders);
        merged.images.extend(inv.images);
        merged.volumes.extend(inv.volumes);
        merged.notes.extend(inv.notes);
    }
    if !labels.is_empty() {
        merged.runtime_label = Some(labels.join(", "));
    }
    merged.notes.sort();
    merged.notes.dedup();
    merged
}

/// Returns legacy item IDs that are mutually exclusive with `selected_id` so UI selection never
/// combines a full `system prune` with the granular prunes it already covers.
///
/// Unused volume prune remains independent because `system prune -a -f` preserves volumes.
pub fn conflicting_prune_item_ids(selected_id: &str) -> &'static [&'static str] {
    match selected_id {
        DOCKER_SYSTEM_PRUNE_ID => &[
            DOCKER_BUILDER_PRUNE_ID,
            DOCKER_BUILDER_ALL_PRUNE_ID,
            DOCKER_IMAGE_PRUNE_ID,
            DOCKER_DANGLING_IMAGE_PRUNE_ID,
            DOCKER_CONTAINER_PRUNE_ID,
            DOCKER_NETWORK_PRUNE_ID,
        ],
        DOCKER_BUILDER_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID, DOCKER_BUILDER_ALL_PRUNE_ID],
        DOCKER_BUILDER_ALL_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID, DOCKER_BUILDER_PRUNE_ID],
        DOCKER_IMAGE_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID, DOCKER_DANGLING_IMAGE_PRUNE_ID],
        DOCKER_DANGLING_IMAGE_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID, DOCKER_IMAGE_PRUNE_ID],
        DOCKER_CONTAINER_PRUNE_ID | DOCKER_NETWORK_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID],
        PODMAN_SYSTEM_PRUNE_ID => &[
            PODMAN_IMAGE_PRUNE_ID,
            PODMAN_CONTAINER_PRUNE_ID,
            PODMAN_NETWORK_PRUNE_ID,
        ],
        PODMAN_IMAGE_PRUNE_ID | PODMAN_CONTAINER_PRUNE_ID | PODMAN_NETWORK_PRUNE_ID => {
            &[PODMAN_SYSTEM_PRUNE_ID]
        }
        APPLE_CONTAINER_IMAGE_PRUNE_ID => &[APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID],
        APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID => &[APPLE_CONTAINER_IMAGE_PRUNE_ID],
        NERDCTL_SYSTEM_PRUNE_ID => &[
            NERDCTL_BUILDER_PRUNE_ID,
            NERDCTL_DANGLING_IMAGE_PRUNE_ID,
            NERDCTL_IMAGE_PRUNE_ID,
            NERDCTL_CONTAINER_PRUNE_ID,
            NERDCTL_NETWORK_PRUNE_ID,
        ],
        NERDCTL_IMAGE_PRUNE_ID => &[NERDCTL_SYSTEM_PRUNE_ID, NERDCTL_DANGLING_IMAGE_PRUNE_ID],
        NERDCTL_DANGLING_IMAGE_PRUNE_ID => &[NERDCTL_SYSTEM_PRUNE_ID, NERDCTL_IMAGE_PRUNE_ID],
        NERDCTL_BUILDER_PRUNE_ID | NERDCTL_CONTAINER_PRUNE_ID | NERDCTL_NETWORK_PRUNE_ID => {
            &[NERDCTL_SYSTEM_PRUNE_ID]
        }
        FINCH_SYSTEM_PRUNE_ID => &[
            FINCH_BUILDER_PRUNE_ID,
            FINCH_DANGLING_IMAGE_PRUNE_ID,
            FINCH_IMAGE_PRUNE_ID,
            FINCH_CONTAINER_PRUNE_ID,
            FINCH_NETWORK_PRUNE_ID,
        ],
        FINCH_IMAGE_PRUNE_ID => &[FINCH_SYSTEM_PRUNE_ID, FINCH_DANGLING_IMAGE_PRUNE_ID],
        FINCH_DANGLING_IMAGE_PRUNE_ID => &[FINCH_SYSTEM_PRUNE_ID, FINCH_IMAGE_PRUNE_ID],
        FINCH_BUILDER_PRUNE_ID | FINCH_CONTAINER_PRUNE_ID | FINCH_NETWORK_PRUNE_ID => {
            &[FINCH_SYSTEM_PRUNE_ID]
        }
        _ => &[],
    }
}

/// Context-aware conflict resolver: maps legacy and context-scoped `dev.docker:ctx:<ctx>:<suffix>`
/// IDs to conflicting IDs within the SAME `(runtime, context)` scope.
pub fn conflicting_prune_ids_for(selected_id: &str) -> Vec<String> {
    let (ctx, suffix) = split_docker_item_scope(selected_id);
    let legacy = format!("dev.docker:{suffix}");
    conflicting_prune_item_ids(&legacy)
        .iter()
        .map(|conf| {
            let conf_suffix = conf.strip_prefix("dev.docker:").unwrap_or(conf);
            make_docker_context_item_id(ctx, conf_suffix)
        })
        .collect()
}

/// Removes redundant granular container-runtime prune items within each context scope when a
/// covering superset prune item (such as full `system prune`, `builder prune -a`, or
/// `image prune -a`) is present in `items`.
pub fn deduplicate_overlapping_prune_items(items: &mut Vec<CleanItem>) {
    let mut covered_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    // Group flags per context scope (`None` for legacy/non-Docker, `Some(ctx)` for named Docker contexts).
    #[derive(Default)]
    struct ScopeMask {
        docker_full: bool,
        builder_all: bool,
        image_all: bool,
        podman_full: bool,
        apple_img_all: bool,
        nerdctl_full: bool,
        nerdctl_img_all: bool,
        finch_full: bool,
        finch_img_all: bool,
    }
    let mut scopes: std::collections::BTreeMap<Option<String>, ScopeMask> =
        std::collections::BTreeMap::new();
    for item in items.iter() {
        let (ctx, suffix) = split_docker_item_scope(&item.id);
        let entry = scopes.entry(ctx.map(str::to_string)).or_default();
        match suffix {
            "docker_system_prune" => entry.docker_full = true,
            "docker_builder_all_prune" => entry.builder_all = true,
            "docker_image_prune" => entry.image_all = true,
            "podman_system_prune" => entry.podman_full = true,
            "apple_container_image_prune" => entry.apple_img_all = true,
            "nerdctl_system_prune" => entry.nerdctl_full = true,
            "nerdctl_image_prune" => entry.nerdctl_img_all = true,
            "finch_system_prune" => entry.finch_full = true,
            "finch_image_prune" => entry.finch_img_all = true,
            _ => {}
        }
    }

    for (ctx_opt, mask) in &scopes {
        let ctx_ref = ctx_opt.as_deref();
        if mask.docker_full {
            for conf in conflicting_prune_item_ids(DOCKER_SYSTEM_PRUNE_ID) {
                let sfx = conf.strip_prefix("dev.docker:").unwrap_or(conf);
                covered_ids.insert(make_docker_context_item_id(ctx_ref, sfx));
            }
        } else {
            if mask.builder_all {
                covered_ids.insert(make_docker_context_item_id(ctx_ref, "docker_builder_prune"));
            }
            if mask.image_all {
                covered_ids.insert(make_docker_context_item_id(
                    ctx_ref,
                    "docker_dangling_image_prune",
                ));
            }
        }
        if mask.podman_full {
            for conf in conflicting_prune_item_ids(PODMAN_SYSTEM_PRUNE_ID) {
                let sfx = conf.strip_prefix("dev.docker:").unwrap_or(conf);
                covered_ids.insert(make_docker_context_item_id(ctx_ref, sfx));
            }
        }
        if mask.apple_img_all {
            covered_ids.insert(APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID.to_string());
        }
        if mask.nerdctl_full {
            for conf in conflicting_prune_item_ids(NERDCTL_SYSTEM_PRUNE_ID) {
                covered_ids.insert((*conf).to_string());
            }
        } else if mask.nerdctl_img_all {
            covered_ids.insert(NERDCTL_DANGLING_IMAGE_PRUNE_ID.to_string());
        }
        if mask.finch_full {
            for conf in conflicting_prune_item_ids(FINCH_SYSTEM_PRUNE_ID) {
                covered_ids.insert((*conf).to_string());
            }
        } else if mask.finch_img_all {
            covered_ids.insert(FINCH_DANGLING_IMAGE_PRUNE_ID.to_string());
        }
    }

    items.retain(|item| !covered_ids.contains(&item.id));
}

/// Computes total non-overlapping reclaimable bytes across a slice of container-runtime items
/// without removing granular selectable entries from the caller's list.
pub fn compute_non_overlapping_prune_bytes(items: &[CleanItem]) -> u64 {
    let mut deduped = items.to_vec();
    deduplicate_overlapping_prune_items(&mut deduped);
    deduped
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes))
}

/// Parses human-readable Docker size strings such as `"1.23GB (45%)"`, `"450MiB"`, `"1,234.5K"`,
/// or scientific notation (`"1.5e3 KB"`) into bytes.
pub fn parse_human_size(raw: &str) -> u64 {
    let head = raw.split('(').next().unwrap_or("").trim();
    if head.is_empty() || head == "0B" {
        return 0;
    }

    let bytes = head.as_bytes();
    let mut split_idx = 0usize;
    while split_idx < bytes.len() {
        let b = bytes[split_idx];
        if b.is_ascii_digit() || b == b'.' || b == b',' {
            split_idx += 1;
        } else {
            break;
        }
    }
    if split_idx > 0 && split_idx < bytes.len() && matches!(bytes[split_idx], b'e' | b'E') {
        let mut exp_idx = split_idx + 1;
        if exp_idx < bytes.len() && matches!(bytes[exp_idx], b'+' | b'-') {
            exp_idx += 1;
        }
        let digit_start = exp_idx;
        while exp_idx < bytes.len() && bytes[exp_idx].is_ascii_digit() {
            exp_idx += 1;
        }
        if exp_idx > digit_start {
            split_idx = exp_idx;
        }
    }

    let (num_str, unit_str) = head.split_at(split_idx);
    let cleaned_num = num_str.trim().replace(',', "");
    if cleaned_num.is_empty() {
        return 0;
    }
    let Ok(val) = cleaned_num.parse::<f64>() else {
        return 0;
    };
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }

    let multiplier: f64 = match unit_str.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "kib" => 1_024.0,
        "m" | "mb" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "g" | "gb" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "t" | "tb" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        _ => 1.0,
    };

    let product = val * multiplier;
    if !product.is_finite() || product >= u64::MAX as f64 {
        u64::MAX
    } else {
        product.max(0.0) as u64
    }
}

/// Parses `docker image ls --filter dangling=true --format '{{json .}}'` output into
/// reclaimable dangling-image bytes (capped at `max_reclaimable_images_bytes` when non-zero).
pub fn parse_dangling_images_bytes(output: &str, max_reclaimable_images_bytes: u64) -> u64 {
    let raw: u64 = parse_docker_images_json(output)
        .into_iter()
        .filter(|img| img.dangling)
        .fold(0u64, |acc, img| acc.saturating_add(img.size_bytes));
    if max_reclaimable_images_bytes > 0 {
        raw.min(max_reclaimable_images_bytes)
    } else {
        raw
    }
}

fn matches_buildx_builder_resource(resource_name: &str, builder_name: &str) -> bool {
    let expected_prefix = format!("buildx_buildkit_{builder_name}");
    let trimmed = resource_name.trim().trim_start_matches('/');
    let Some(rest) = trimmed.strip_prefix(&expected_prefix) else {
        return false;
    };
    let digits = rest.strip_suffix("_state").unwrap_or(rest);
    rest.is_empty() || digits.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerPsSizeRow {
    #[serde(default)]
    names: String,
    #[serde(default)]
    size: String,
    #[serde(default)]
    size_rw: Option<u64>,
}

/// Estimates total disk bytes consumed by inactive `docker-container` buildx builders from
/// `docker ps -a --filter name=buildx_buildkit_ --size --format '{{json .}}'` and optional
/// `docker system df -v --format '{{json .}}'` outputs.
pub fn parse_buildx_builder_disk_bytes(
    builders: &[String],
    ps_json_output: Option<&str>,
    df_v_output: Option<&str>,
) -> u64 {
    let valid_builders: Vec<&str> = builders
        .iter()
        .map(String::as_str)
        .filter(|name| is_valid_buildx_builder_name(name) && *name != "default")
        .collect();
    if valid_builders.is_empty() {
        return 0;
    }

    let matches_any = |resource_name: &str| {
        valid_builders
            .iter()
            .any(|b| matches_buildx_builder_resource(resource_name, b))
    };

    let mut total_bytes = 0u64;
    let mut seen_containers = std::collections::HashSet::new();

    if let Some(ps_raw) = ps_json_output {
        for line in ps_raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(row) = serde_json::from_str::<DockerPsSizeRow>(trimmed) {
                for name in row.names.split(',').map(str::trim) {
                    if matches_any(name) && seen_containers.insert(name.to_string()) {
                        let bytes = row.size_rw.unwrap_or_else(|| parse_human_size(&row.size));
                        total_bytes = total_bytes.saturating_add(bytes);
                        break;
                    }
                }
            }
        }
    }

    if let Some(df_v_raw) = df_v_output {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(df_v_raw.trim())
            && let Some(ctrs) = val.get("Containers").and_then(|c| c.as_array())
        {
            for ctr in ctrs {
                if let Ok(row) = serde_json::from_value::<DockerPsSizeRow>(ctr.clone()) {
                    for name in row.names.split(',').map(str::trim) {
                        if matches_any(name) && seen_containers.insert(name.to_string()) {
                            let bytes = row.size_rw.unwrap_or_else(|| parse_human_size(&row.size));
                            total_bytes = total_bytes.saturating_add(bytes);
                            break;
                        }
                    }
                }
            }
        }
        for vol in parse_docker_volumes_json(df_v_raw) {
            if matches_any(&vol.name) {
                total_bytes = total_bytes.saturating_add(vol.size_bytes);
            }
        }
    }

    total_bytes
}

#[allow(clippy::too_many_arguments)]
fn make_cli_item_for_scope(
    id_scope: Option<&str>,
    suffix: &str,
    runtime_label: Option<&str>,
    label: &str,
    path: PathBuf,
    size_bytes: u64,
    risk: RiskLevel,
    program: &str,
    cli_context: Option<&str>,
    base_args: &[&str],
    notes: &str,
) -> CleanItem {
    let owned_args: Vec<String> = if program == "docker" {
        build_docker_args(cli_context, base_args)
    } else {
        base_args.iter().map(|s| (*s).to_string()).collect()
    };
    let tagged_label = match runtime_label {
        Some(rt) => format!("[{rt}] {label}"),
        None => label.to_string(),
    };
    CleanItem {
        id: make_docker_context_item_id(id_scope, suffix),
        cleaner_id: "dev.docker".to_string(),
        label: tagged_label,
        path,
        allowed_root: None,
        size_bytes,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk,
        method: CleanMethod::CliCommand {
            program: program.to_string(),
            args: owned_args,
        },
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(notes.to_string()),
    }
}

/// Builds the full-prune and granular Docker cleanup items for a parsed `docker system df` breakdown.
pub fn build_docker_items(breakdown: &DockerDfBreakdown) -> Vec<CleanItem> {
    build_docker_items_with_dangling(breakdown, 0)
}

/// Builds the full-prune and granular Docker cleanup items with measured dangling-image bytes.
pub fn build_docker_items_with_dangling(
    breakdown: &DockerDfBreakdown,
    dangling_images_bytes: u64,
) -> Vec<CleanItem> {
    build_docker_items_for_context(
        None,
        None,
        "Docker",
        breakdown,
        dangling_images_bytes,
        &[],
        true,
    )
}

/// Builds Docker cleanup items scoped to an optional CLI `--context` and friendly runtime label.
pub fn build_docker_items_for_context(
    id_scope: Option<&str>,
    cli_context: Option<&str>,
    runtime_label: &str,
    breakdown: &DockerDfBreakdown,
    dangling_images_bytes: u64,
    unused_volumes: &[ContainerVolumeInfo],
    volume_details_verified: bool,
) -> Vec<CleanItem> {
    let docker_root = PathBuf::from("/var/lib/docker");
    let ctx_cmd_prefix = cli_context
        .map(|c| format!("docker --context {c}"))
        .unwrap_or_else(|| "docker".to_string());
    let vol_note = format_volume_prune_notes(
        &format!(
            "Granular prune: executes `{ctx_cmd_prefix} volume prune -f` (unused local volumes; verify no unmounted data volumes are needed)."
        ),
        unused_volumes,
        volume_details_verified,
    );
    vec![
        make_cli_item_for_scope(
            id_scope,
            "docker_system_prune",
            Some(runtime_label),
            "Full Prune (Images, Containers & Build Cache)",
            docker_root.clone(),
            breakdown.system_prune_bytes(),
            RiskLevel::Caution,
            "docker",
            cli_context,
            &["system", "prune", "-a", "-f"],
            &format!(
                "Full prune (preserves volumes): executes `{ctx_cmd_prefix} system prune -a -f`. Mutually exclusive with granular builder/image/container/network prunes."
            ),
        ),
        make_cli_item_for_scope(
            id_scope,
            "docker_builder_prune",
            Some(runtime_label),
            "BuildKit Cache (builder prune)",
            docker_root.clone(),
            breakdown.build_cache_bytes,
            RiskLevel::Safe,
            "docker",
            cli_context,
            &["builder", "prune", "-f"],
            &format!(
                "Granular prune: executes `{ctx_cmd_prefix} builder prune -f` (BuildKit build cache only)."
            ),
        ),
        make_cli_item_for_scope(
            id_scope,
            "docker_image_prune",
            Some(runtime_label),
            "Unused Images (image prune -a)",
            docker_root.clone(),
            breakdown.images_bytes,
            RiskLevel::Moderate,
            "docker",
            cli_context,
            &["image", "prune", "-a", "-f"],
            &format!(
                "Granular prune: executes `{ctx_cmd_prefix} image prune -a -f` (all unused images)."
            ),
        ),
        make_cli_item_for_scope(
            id_scope,
            "docker_container_prune",
            Some(runtime_label),
            "Stopped Containers (container prune)",
            docker_root.clone(),
            breakdown.containers_bytes,
            RiskLevel::Moderate,
            "docker",
            cli_context,
            &["container", "prune", "-f"],
            &format!(
                "Granular prune: executes `{ctx_cmd_prefix} container prune -f` (stopped containers only)."
            ),
        ),
        make_cli_item_for_scope(
            id_scope,
            "docker_volume_prune",
            Some(runtime_label),
            "Unused Volumes (volume prune)",
            docker_root.clone(),
            breakdown.volumes_bytes,
            RiskLevel::Caution,
            "docker",
            cli_context,
            &["volume", "prune", "-f"],
            &vol_note,
        ),
        make_cli_item_for_scope(
            id_scope,
            "docker_builder_all_prune",
            Some(runtime_label),
            "All BuildKit Cache (builder prune -a)",
            docker_root.clone(),
            breakdown.build_cache_bytes,
            RiskLevel::Moderate,
            "docker",
            cli_context,
            &["builder", "prune", "-a", "-f"],
            &format!(
                "Granular prune: executes `{ctx_cmd_prefix} builder prune -a -f` (removes all unused BuildKit cache, including non-dangling layers)."
            ),
        ),
        make_cli_item_for_scope(
            id_scope,
            "docker_dangling_image_prune",
            Some(runtime_label),
            "Dangling Images (image prune)",
            docker_root,
            dangling_images_bytes,
            RiskLevel::Safe,
            "docker",
            cli_context,
            &["image", "prune", "-f"],
            &format!(
                "Conservative prune: executes `{ctx_cmd_prefix} image prune -f` (removes untagged dangling images only)."
            ),
        ),
    ]
}

/// Builds a granular Docker unused network prune item (`network prune -f`).
pub fn build_docker_network_prune_item(
    id_scope: Option<&str>,
    cli_context: Option<&str>,
    runtime_label: &str,
    unused_networks: &[String],
) -> Option<CleanItem> {
    if unused_networks.is_empty() {
        return None;
    }
    let ctx_cmd_prefix = cli_context
        .map(|c| format!("docker --context {c}"))
        .unwrap_or_else(|| "docker".to_string());
    let preview: String = unused_networks
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let extra = if unused_networks.len() > 5 {
        format!(" (+{} more)", unused_networks.len() - 5)
    } else {
        String::new()
    };
    let mut item = make_cli_item_for_scope(
        id_scope,
        "docker_network_prune",
        Some(runtime_label),
        &format!("Unused Networks ({})", unused_networks.len()),
        PathBuf::from("/var/lib/docker"),
        0,
        RiskLevel::Moderate,
        "docker",
        cli_context,
        &["network", "prune", "-f"],
        &format!(
            "Granular prune: executes `{ctx_cmd_prefix} network prune -f` ({} unused network(s): {preview}{extra}).",
            unused_networks.len()
        ),
    );
    item.file_count = unused_networks.len() as u64;
    Some(item)
}

/// Builds a cleanup item that removes all detected inactive Docker `buildx` builders.
pub fn build_inactive_buildx_item(builders: &[String]) -> Option<CleanItem> {
    build_inactive_buildx_item_with_size(builders, 0)
}

/// Builds a cleanup item that removes all detected inactive Docker `buildx` builders with a
/// measured container/volume size estimate.
pub fn build_inactive_buildx_item_with_size(
    builders: &[String],
    size_bytes: u64,
) -> Option<CleanItem> {
    build_inactive_buildx_item_for_context(None, None, "Docker", builders, size_bytes)
}

/// Builds a context-scoped inactive `buildx` builder removal item.
pub fn build_inactive_buildx_item_for_context(
    id_scope: Option<&str>,
    cli_context: Option<&str>,
    runtime_label: &str,
    builders: &[String],
    size_bytes: u64,
) -> Option<CleanItem> {
    let valid: Vec<String> = builders
        .iter()
        .filter(|name| is_valid_buildx_builder_name(name) && name.as_str() != "default")
        .cloned()
        .collect();
    if valid.is_empty() {
        return None;
    }

    let mut args = build_docker_args(cli_context, &["buildx", "rm", "-f"]);
    args.extend(valid.iter().cloned());

    let listed = valid.join(", ");
    let cmd_preview = args.join(" ");
    let mut item = make_cli_item_for_scope(
        id_scope,
        "docker_buildx_inactive",
        Some(runtime_label),
        &format!("Inactive Buildx Builders ({})", valid.len()),
        PathBuf::from("/var/lib/docker"),
        size_bytes,
        RiskLevel::Moderate,
        "docker",
        cli_context,
        &[],
        &format!(
            "Removes {} inactive Docker buildx builder(s): {listed}. Executes `docker {cmd_preview}`.",
            valid.len()
        ),
    );
    item.file_count = valid.len() as u64;
    item.method = CleanMethod::CliCommand {
        program: "docker".to_string(),
        args,
    };
    Some(item)
}

/// Builds the full-prune and granular Podman cleanup items for a parsed `podman system df` breakdown.
pub fn build_podman_items(path: PathBuf, breakdown: &DockerDfBreakdown) -> Vec<CleanItem> {
    build_podman_items_with_volumes(path, breakdown, &[], true)
}

/// Builds Podman cleanup items including volume list details in the volume prune notes.
pub fn build_podman_items_with_volumes(
    path: PathBuf,
    breakdown: &DockerDfBreakdown,
    unused_volumes: &[ContainerVolumeInfo],
    volume_details_verified: bool,
) -> Vec<CleanItem> {
    let vol_note = format_volume_prune_notes(
        "Granular prune: executes `podman volume prune -f` (unused local volumes).",
        unused_volumes,
        volume_details_verified,
    );
    vec![
        make_cli_item_for_scope(
            None,
            "podman_system_prune",
            Some("Podman"),
            "Full Prune (Images & Containers)",
            path.clone(),
            breakdown.system_prune_bytes(),
            RiskLevel::Caution,
            "podman",
            None,
            &["system", "prune", "-a", "-f"],
            "Full prune (preserves volumes): executes `podman system prune -a -f`. Mutually exclusive with granular image/container/network prunes.",
        ),
        make_cli_item_for_scope(
            None,
            "podman_image_prune",
            Some("Podman"),
            "Unused Images (image prune -a)",
            path.clone(),
            breakdown.images_bytes,
            RiskLevel::Moderate,
            "podman",
            None,
            &["image", "prune", "-a", "-f"],
            "Granular prune: executes `podman image prune -a -f` (all unused images).",
        ),
        make_cli_item_for_scope(
            None,
            "podman_container_prune",
            Some("Podman"),
            "Stopped Containers (container prune)",
            path.clone(),
            breakdown.containers_bytes,
            RiskLevel::Moderate,
            "podman",
            None,
            &["container", "prune", "-f"],
            "Granular prune: executes `podman container prune -f` (stopped containers only).",
        ),
        make_cli_item_for_scope(
            None,
            "podman_volume_prune",
            Some("Podman"),
            "Unused Volumes (volume prune)",
            path,
            breakdown.volumes_bytes,
            RiskLevel::Caution,
            "podman",
            None,
            &["volume", "prune", "-f"],
            &vol_note,
        ),
    ]
}

/// Builds a granular Podman unused network prune item (`podman network prune -f`).
pub fn build_podman_network_prune_item(
    path: PathBuf,
    unused_networks: &[String],
) -> Option<CleanItem> {
    if unused_networks.is_empty() {
        return None;
    }
    let preview: String = unused_networks
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let mut item = make_cli_item_for_scope(
        None,
        "podman_network_prune",
        Some("Podman"),
        &format!("Unused Networks ({})", unused_networks.len()),
        path,
        0,
        RiskLevel::Moderate,
        "podman",
        None,
        &["network", "prune", "-f"],
        &format!(
            "Granular prune: executes `podman network prune -f` ({} unused network(s): {preview}).",
            unused_networks.len()
        ),
    );
    item.file_count = unused_networks.len() as u64;
    Some(item)
}

/// Builds cleanup items for Apple `container` CLI (`container prune`, `container image prune [--all]`,
/// and `container volume prune`).
pub fn build_apple_container_items_with_volumes(
    path: PathBuf,
    breakdown: &DockerDfBreakdown,
    dangling_images_bytes: u64,
    unused_volumes: &[ContainerVolumeInfo],
    volume_details_verified: bool,
) -> Vec<CleanItem> {
    let vol_note = format_volume_prune_notes(
        "CRITICAL: executes `container volume prune` (permanently deletes unused Apple container volumes).",
        unused_volumes,
        volume_details_verified,
    );
    vec![
        make_cli_item_for_scope(
            None,
            "apple_container_dangling_image_prune",
            Some("Apple container"),
            "Dangling Images (container image prune)",
            path.clone(),
            dangling_images_bytes,
            RiskLevel::Safe,
            "container",
            None,
            &["image", "prune"],
            "Conservative prune: executes `container image prune` (untagged dangling images only).",
        ),
        make_cli_item_for_scope(
            None,
            "apple_container_prune",
            Some("Apple container"),
            "Stopped Containers (container prune)",
            path.clone(),
            breakdown.containers_bytes,
            RiskLevel::Moderate,
            "container",
            None,
            &["prune"],
            "Granular prune: executes `container prune` (stopped Apple container instances only).",
        ),
        make_cli_item_for_scope(
            None,
            "apple_container_image_prune",
            Some("Apple container"),
            "All Unused Images (container image prune --all)",
            path.clone(),
            breakdown.images_bytes,
            RiskLevel::Moderate,
            "container",
            None,
            &["image", "prune", "--all"],
            "Granular prune: executes `container image prune --all` (all unused images; mutually exclusive with dangling-only image prune).",
        ),
        make_cli_item_for_scope(
            None,
            "apple_container_volume_prune",
            Some("Apple container"),
            "Unused Volumes (container volume prune)",
            path,
            breakdown.volumes_bytes,
            RiskLevel::Caution,
            "container",
            None,
            &["volume", "prune"],
            &vol_note,
        ),
    ]
}

fn build_oci_runtime_items_with_volumes(
    spec: OciRuntimeSpec,
    path: PathBuf,
    breakdown: &DockerDfBreakdown,
    dangling_images_bytes: u64,
    unused_volumes: &[ContainerVolumeInfo],
    volume_details_verified: bool,
) -> Vec<CleanItem> {
    let prog = spec.program;
    let prefix = spec.id_prefix;
    let rt_lbl = spec.runtime_label;
    let vol_note = format_volume_prune_notes(
        &format!("CRITICAL: executes `{prog} volume prune -f` (unused local volumes)."),
        unused_volumes,
        volume_details_verified,
    );
    vec![
        make_cli_item_for_scope(
            None,
            &format!("{prefix}_system_prune"),
            Some(rt_lbl),
            "Full Prune (Images, Containers & Build Cache)",
            path.clone(),
            breakdown.system_prune_bytes(),
            RiskLevel::Caution,
            prog,
            None,
            &["system", "prune", "-a", "-f"],
            &format!(
                "Full prune (preserves volumes): executes `{prog} system prune -a -f`. Mutually exclusive with granular builder/image/container/network prunes."
            ),
        ),
        make_cli_item_for_scope(
            None,
            &format!("{prefix}_builder_prune"),
            Some(rt_lbl),
            "BuildKit Cache (builder prune)",
            path.clone(),
            breakdown.build_cache_bytes,
            RiskLevel::Safe,
            prog,
            None,
            &["builder", "prune", "-f"],
            &format!("Conservative prune: executes `{prog} builder prune -f`."),
        ),
        make_cli_item_for_scope(
            None,
            &format!("{prefix}_dangling_image_prune"),
            Some(rt_lbl),
            "Dangling Images (image prune)",
            path.clone(),
            dangling_images_bytes,
            RiskLevel::Safe,
            prog,
            None,
            &["image", "prune", "-f"],
            &format!("Conservative prune: executes `{prog} image prune -f`."),
        ),
        make_cli_item_for_scope(
            None,
            &format!("{prefix}_image_prune"),
            Some(rt_lbl),
            "Unused Images (image prune -a)",
            path.clone(),
            breakdown.images_bytes,
            RiskLevel::Moderate,
            prog,
            None,
            &["image", "prune", "-a", "-f"],
            &format!("Granular prune: executes `{prog} image prune -a -f`."),
        ),
        make_cli_item_for_scope(
            None,
            &format!("{prefix}_container_prune"),
            Some(rt_lbl),
            "Stopped Containers (container prune)",
            path.clone(),
            breakdown.containers_bytes,
            RiskLevel::Moderate,
            prog,
            None,
            &["container", "prune", "-f"],
            &format!("Granular prune: executes `{prog} container prune -f`."),
        ),
        make_cli_item_for_scope(
            None,
            &format!("{prefix}_volume_prune"),
            Some(rt_lbl),
            "Unused Volumes (volume prune)",
            path,
            breakdown.volumes_bytes,
            RiskLevel::Caution,
            prog,
            None,
            &["volume", "prune", "-f"],
            &vol_note,
        ),
    ]
}

fn build_oci_network_prune_item(
    spec: OciRuntimeSpec,
    path: PathBuf,
    unused_networks: &[String],
) -> Option<CleanItem> {
    if unused_networks.is_empty() {
        return None;
    }
    let prog = spec.program;
    let preview: String = unused_networks
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let mut item = make_cli_item_for_scope(
        None,
        &format!("{}_network_prune", spec.id_prefix),
        Some(spec.runtime_label),
        &format!("Unused Networks ({})", unused_networks.len()),
        path,
        0,
        RiskLevel::Moderate,
        prog,
        None,
        &["network", "prune", "-f"],
        &format!(
            "Granular prune: executes `{prog} network prune -f` ({} unused network(s): {preview}).",
            unused_networks.len()
        ),
    );
    item.file_count = unused_networks.len() as u64;
    Some(item)
}

/// Builds `nerdctl` cleanup items for parsed `nerdctl system df` + optional volume list.
pub fn build_nerdctl_items_with_volumes(
    path: PathBuf,
    breakdown: &DockerDfBreakdown,
    dangling_images_bytes: u64,
    unused_volumes: &[ContainerVolumeInfo],
    volume_details_verified: bool,
) -> Vec<CleanItem> {
    build_oci_runtime_items_with_volumes(
        NERDCTL_SPEC,
        path,
        breakdown,
        dangling_images_bytes,
        unused_volumes,
        volume_details_verified,
    )
}

/// Builds `nerdctl network prune -f` item when unused networks exist.
pub fn build_nerdctl_network_prune_item(
    path: PathBuf,
    unused_networks: &[String],
) -> Option<CleanItem> {
    build_oci_network_prune_item(NERDCTL_SPEC, path, unused_networks)
}

/// Builds Finch cleanup items for parsed `finch system df` + optional volume list.
pub fn build_finch_items_with_volumes(
    path: PathBuf,
    breakdown: &DockerDfBreakdown,
    dangling_images_bytes: u64,
    unused_volumes: &[ContainerVolumeInfo],
    volume_details_verified: bool,
) -> Vec<CleanItem> {
    build_oci_runtime_items_with_volumes(
        FINCH_SPEC,
        path,
        breakdown,
        dangling_images_bytes,
        unused_volumes,
        volume_details_verified,
    )
}

/// Builds `finch network prune -f` item when unused networks exist.
pub fn build_finch_network_prune_item(
    path: PathBuf,
    unused_networks: &[String],
) -> Option<CleanItem> {
    build_oci_network_prune_item(FINCH_SPEC, path, unused_networks)
}

#[async_trait]
impl CleanerModule for DockerDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.docker".to_string(),
            name: "Docker & Podman Caches".to_string(),
            description:
                "Full or granular prune for container images, containers, networks, volumes, and BuildKit cache"
                    .to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Caution,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        let has_oci_cli = broomie_platform::find_executable_in_enriched_path("container").is_some()
            || broomie_platform::find_executable_in_enriched_path("nerdctl").is_some()
            || broomie_platform::find_executable_in_enriched_path("finch").is_some();
        if profile.has_toolchain(DevToolchain::Docker)
            || profile.has_toolchain(DevToolchain::Podman)
            || has_oci_cli
        {
            SupportStatus::Supported
        } else {
            SupportStatus::Unavailable {
                reason: "Neither docker, podman, container, nerdctl, nor finch detected in PATH"
                    .to_string(),
            }
        }
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let mut items = Vec::new();

        let docker_root = if cfg!(target_os = "macos") {
            ctx.paths
                .expand_template("~/Library/Containers/com.docker.docker")
                .unwrap_or_else(|| PathBuf::from("/var/lib/docker"))
        } else if cfg!(target_os = "windows") {
            ctx.paths
                .expand_template("%LOCALAPPDATA%/Docker")
                .unwrap_or_else(|| PathBuf::from("/var/lib/docker"))
        } else {
            PathBuf::from("/var/lib/docker")
        };
        if ctx.profile.has_toolchain(DevToolchain::Docker)
            && !is_excluded(&docker_root, ctx.excludes)
            && !is_excluded(Path::new("/var/lib/docker"), ctx.excludes)
        {
            let targets = resolve_docker_context_targets(cancel).await?;
            let results = futures_util::future::join_all(
                targets
                    .into_iter()
                    .map(|target| probe_single_docker_context(target, cancel)),
            )
            .await;

            for res in results {
                let Some(probed) = res? else {
                    continue;
                };
                let unused_vols: Vec<ContainerVolumeInfo> = probed
                    .volumes
                    .iter()
                    .filter(|v| v.links == 0 && v.dangling)
                    .cloned()
                    .collect();

                if probed.breakdown.total_bytes() > 0 || !unused_vols.is_empty() {
                    let docker_items = build_docker_items_for_context(
                        probed.target.id_scope.as_deref(),
                        probed.target.cli_context.as_deref(),
                        &probed.target.runtime_label,
                        &probed.breakdown,
                        probed.dangling_bytes,
                        &unused_vols,
                        probed.volume_details_verified,
                    );
                    items.extend(docker_items.into_iter().filter(|item| {
                        item.size_bytes > 0
                            || (is_volume_prune_item(&item.id) && !unused_vols.is_empty())
                    }));
                }

                if let Some(network_item) = build_docker_network_prune_item(
                    probed.target.id_scope.as_deref(),
                    probed.target.cli_context.as_deref(),
                    &probed.target.runtime_label,
                    &probed.unused_networks,
                ) {
                    items.push(network_item);
                }

                if let Some(buildx_item) = build_inactive_buildx_item_for_context(
                    probed.target.id_scope.as_deref(),
                    probed.target.cli_context.as_deref(),
                    &probed.target.runtime_label,
                    &probed.inactive_builders,
                    probed.buildx_bytes,
                ) {
                    items.push(buildx_item);
                }
            }
        }

        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let podman_path = ctx
            .paths
            .expand_template("$XDG_DATA_HOME/containers")
            .unwrap_or_else(|| PathBuf::from("/var/lib/containers"));
        if ctx.profile.has_toolchain(DevToolchain::Podman)
            && !is_excluded(&podman_path, ctx.excludes)
            && let Some(df_out) =
                run_probe_stdout("podman", &["system", "df", "--format", "json"], cancel).await?
        {
            let breakdown = parse_docker_system_df_breakdown(&df_out);
            let (vol_ls_res, ps_res, net_ls_res) = tokio::join!(
                run_probe_stdout("podman", &["volume", "ls", "--format", "json"], cancel),
                run_probe_stdout("podman", &["ps", "-a", "--format", "json"], cancel),
                run_probe_stdout("podman", &["network", "ls", "--format", "json"], cancel),
            );
            let vol_ls_out = vol_ls_res?;
            let ps_out = ps_res?;
            let net_ls_out = net_ls_res?;

            let (podman_vols, podman_vols_verified) = reconcile_docker_volumes(
                Some(&df_out),
                vol_ls_out.as_deref(),
                ps_out.as_deref(),
                Some("Podman"),
            );
            let unused_podman_vols: Vec<ContainerVolumeInfo> = podman_vols
                .into_iter()
                .filter(|v| v.links == 0 && v.dangling)
                .collect();

            if breakdown.total_bytes() > 0 || !unused_podman_vols.is_empty() {
                items.extend(
                    build_podman_items_with_volumes(
                        podman_path.clone(),
                        &breakdown,
                        &unused_podman_vols,
                        podman_vols_verified,
                    )
                    .into_iter()
                    .filter(|item| {
                        item.size_bytes > 0
                            || (is_volume_prune_item(&item.id) && !unused_podman_vols.is_empty())
                    }),
                );
            }

            if let Some(net_raw) = net_ls_out {
                let unused_nets = parse_unused_networks(&net_raw, ps_out.as_deref());
                if let Some(net_item) = build_podman_network_prune_item(podman_path, &unused_nets) {
                    items.push(net_item);
                }
            }
        }

        if !items.is_empty() || !cancel.is_cancelled() {
            let apple_root = ctx
                .paths
                .expand_template("~/Library/Application Support/com.apple.container")
                .unwrap_or_else(|| PathBuf::from("/var/lib/container"));
            if !is_excluded(&apple_root, ctx.excludes)
                && let Some(apple_inv) = probe_apple_container_inventory(cancel).await?
            {
                let dangling_bytes = apple_inv
                    .images
                    .iter()
                    .filter(|img| img.dangling)
                    .fold(0u64, |acc, img| acc.saturating_add(img.size_bytes));
                let unused_vols: Vec<ContainerVolumeInfo> = apple_inv
                    .volumes
                    .iter()
                    .filter(|v| v.links == 0 && v.dangling)
                    .cloned()
                    .collect();
                let verified = !unused_vols.is_empty()
                    || (!apple_inv.volumes.is_empty()
                        && !apple_inv
                            .notes
                            .iter()
                            .any(|n| n.contains("Volume details unavailable")));
                if apple_inv.breakdown.total_bytes() > 0 || !unused_vols.is_empty() {
                    items.extend(
                        build_apple_container_items_with_volumes(
                            apple_root,
                            &apple_inv.breakdown,
                            dangling_bytes,
                            &unused_vols,
                            verified,
                        )
                        .into_iter()
                        .filter(|item| {
                            item.size_bytes > 0
                                || (is_volume_prune_item(&item.id) && !unused_vols.is_empty())
                        }),
                    );
                }
            }

            for spec in [NERDCTL_SPEC, FINCH_SPEC] {
                let root = if spec.program == "finch" {
                    ctx.paths
                        .expand_template("~/.finch")
                        .unwrap_or_else(|| PathBuf::from(spec.default_root))
                } else {
                    PathBuf::from(spec.default_root)
                };
                if is_excluded(&root, ctx.excludes) {
                    continue;
                }
                if let Some((inv, dangling_bytes, unused_nets, verified)) =
                    probe_oci_cli_runtime_with_items(&spec, cancel).await?
                {
                    let unused_vols: Vec<ContainerVolumeInfo> = inv
                        .volumes
                        .iter()
                        .filter(|v| v.links == 0 && v.dangling)
                        .cloned()
                        .collect();
                    if inv.breakdown.total_bytes() > 0 || !unused_vols.is_empty() {
                        items.extend(
                            build_oci_runtime_items_with_volumes(
                                spec,
                                root.clone(),
                                &inv.breakdown,
                                dangling_bytes,
                                &unused_vols,
                                verified,
                            )
                            .into_iter()
                            .filter(|item| {
                                item.size_bytes > 0
                                    || (is_volume_prune_item(&item.id) && !unused_vols.is_empty())
                            }),
                        );
                    }
                    if let Some(net_item) = build_oci_network_prune_item(spec, root, &unused_nets) {
                        items.push(net_item);
                    }
                }
            }
        }

        if !items.is_empty() {
            let total_bytes = compute_non_overlapping_prune_bytes(&items);
            emit_progress(ctx, "dev.docker", items.len() as u64, total_bytes);
        }

        Ok(items)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn docker_and_podman_keep_granular_selectable_without_double_counting_totals() {
        let docker_bd = DockerDfBreakdown {
            images_bytes: 1_000_000,
            containers_bytes: 200_000,
            volumes_bytes: 500_000,
            build_cache_bytes: 300_000,
            other_bytes: 50_000,
        };
        let podman_bd = DockerDfBreakdown {
            images_bytes: 800_000,
            containers_bytes: 100_000,
            volumes_bytes: 400_000,
            build_cache_bytes: 0,
            other_bytes: 0,
        };

        let mut items = build_docker_items_with_dangling(&docker_bd, 250_000);
        assert_eq!(
            items
                .iter()
                .find(|i| i.id == DOCKER_DANGLING_IMAGE_PRUNE_ID)
                .expect("dangling item")
                .size_bytes,
            250_000
        );
        items.extend(build_podman_items(
            PathBuf::from("/var/lib/containers"),
            &podman_bd,
        ));

        let total = compute_non_overlapping_prune_bytes(&items);
        assert_eq!(total, docker_bd.total_bytes() + podman_bd.total_bytes());

        // Pairwise granular deduplication without full system prune
        let mut granular_only = vec![
            items
                .iter()
                .find(|i| i.id == DOCKER_BUILDER_PRUNE_ID)
                .unwrap()
                .clone(),
            items
                .iter()
                .find(|i| i.id == DOCKER_BUILDER_ALL_PRUNE_ID)
                .unwrap()
                .clone(),
            items
                .iter()
                .find(|i| i.id == DOCKER_IMAGE_PRUNE_ID)
                .unwrap()
                .clone(),
            items
                .iter()
                .find(|i| i.id == DOCKER_DANGLING_IMAGE_PRUNE_ID)
                .unwrap()
                .clone(),
        ];
        assert_eq!(
            compute_non_overlapping_prune_bytes(&granular_only),
            docker_bd.build_cache_bytes + docker_bd.images_bytes
        );
        deduplicate_overlapping_prune_items(&mut granular_only);
        let kept: Vec<&str> = granular_only.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(
            kept,
            vec![DOCKER_BUILDER_ALL_PRUNE_ID, DOCKER_IMAGE_PRUNE_ID]
        );
    }

    #[test]
    fn dangling_images_and_inactive_buildx_parsers_measure_disk_bytes() {
        let dangling_ndjson = r#"{"Repository":"<none>","Tag":"<none>","ID":"sha256:aaa","Size":"250MB"}
{"Repository":"<none>","Tag":"<none>","ID":"sha256:bbb","Size":"150MB"}
{"Repository":"alpine","Tag":"latest","ID":"sha256:ccc","Size":"10MB"}"#;
        assert_eq!(parse_dangling_images_bytes(dangling_ndjson, 0), 400_000_000);
        assert_eq!(
            parse_dangling_images_bytes(dangling_ndjson, 300_000_000),
            300_000_000
        );

        let ps_out = r#"{"Names":"buildx_buildkit_local-box0","Size":"12MB (virtual 180MB)"}
{"Names":"buildx_buildkit_local-box-extra0","Size":"99MB (virtual 200MB)"}"#;
        let df_v_out = r#"{"Volumes":[{"Name":"buildx_buildkit_local-box0_state","Driver":"local","Size":"38MB","Links":1}]}"#;
        let bytes = parse_buildx_builder_disk_bytes(
            &["local-box".to_string()],
            Some(ps_out),
            Some(df_v_out),
        );
        assert_eq!(bytes, 50_000_000);

        let item = build_inactive_buildx_item_with_size(&["local-box".to_string()], bytes)
            .expect("buildx item");
        assert_eq!(item.size_bytes, 50_000_000);
    }

    #[test]
    fn parses_and_deduplicates_docker_contexts_and_classifies_runtimes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let orb_sock = tmp.path().join("orbstack.sock");
        std::fs::write(&orb_sock, b"").expect("sock");
        #[cfg(unix)]
        let symlink_sock = {
            let link = tmp.path().join("docker.sock");
            std::os::unix::fs::symlink(&orb_sock, &link).expect("symlink");
            link
        };
        #[cfg(not(unix))]
        let symlink_sock = orb_sock.clone();

        let ep1 = serde_json::to_string(&format!("unix://{}", symlink_sock.display()))
            .expect("json endpoint");
        let ep2 = serde_json::to_string(&format!("unix://{}", orb_sock.display()))
            .expect("json endpoint");
        let ndjson = format!(
            concat!(
                "{{\"Name\":\"default\",\"Description\":\"Current DOCKER_HOST\",\"DockerEndpoint\":{},\"Current\":true}}\n",
                "{{\"Name\":\"orbstack\",\"Description\":\"OrbStack\",\"DockerEndpoint\":{},\"Current\":false}}\n",
                "{{\"Name\":\"kiri\",\"Description\":\"Kiri runtime\",\"DockerEndpoint\":\"unix:///tmp/kiri-test.sock\",\"Current\":false}}\n",
                "{{\"Name\":\"desktop-linux\",\"Description\":\"Docker Desktop\",\"DockerEndpoint\":\"unix:///tmp/desktop-test.sock\",\"Current\":false}}\n",
                "{{\"Name\":\"colima\",\"Description\":\"colima\",\"DockerEndpoint\":\"unix:///tmp/colima-test.sock\",\"Current\":false}}\n",
                "{{\"Name\":\"rancher-desktop\",\"Description\":\"Rancher Desktop\",\"DockerEndpoint\":\"unix:///tmp/rancher-test.sock\",\"Current\":false}}\n",
                "{{\"Name\":\"-evil;ctx\",\"Description\":\"bad\",\"DockerEndpoint\":\"unix:///tmp/evil.sock\",\"Current\":false}}"
            ),
            ep1, ep2
        );

        let parsed = parse_docker_contexts_json(&ndjson);
        assert!(parsed.iter().all(|c| c.name != "-evil;ctx"));
        assert_eq!(parsed.len(), 6);

        let deduped = deduplicate_docker_contexts(parsed);
        assert_eq!(
            deduped.len(),
            5,
            "default + orbstack pointing to same socket must dedup"
        );
        let orb = deduped
            .iter()
            .find(|c| c.runtime_label == "OrbStack")
            .expect("orbstack");
        assert_eq!(orb.name, "orbstack", "named orbstack must beat default");
        assert!(deduped.iter().any(|c| c.runtime_label == "Kiri"));
        assert!(deduped.iter().any(|c| c.runtime_label == "Docker Desktop"));
        assert!(deduped.iter().any(|c| c.runtime_label == "Colima"));
        assert!(deduped.iter().any(|c| c.runtime_label == "Rancher Desktop"));
    }

    #[test]
    fn kiri_volume_fallback_and_unused_network_detection_preserve_mounted_resources() {
        // Kiri `df -v` fails or omits Volumes -> fallback to `volume ls` + `ps -a`
        let vol_ls = r#"{"Name":"mounted_pg","Driver":"local","Mountpoint":"/var/lib/docker/volumes/mounted_pg/_data"}
{"Name":"openhands-runtime-vol","Driver":"local","Mountpoint":"/var/lib/docker/volumes/openhands/_data"}"#;
        let ps_out = r#"{"Names":"api-1","Mounts":"mounted_pg,/tmp/host_dir","Networks":"app_net"}
{"Names":"worker-1","Mounts":"","Networks":"bridge,monitoring_net"}"#;

        let (vols, verified) =
            reconcile_docker_volumes(None, Some(vol_ls), Some(ps_out), Some("Kiri"));
        assert!(verified);
        let mounted = vols
            .iter()
            .find(|v| v.name == "mounted_pg")
            .expect("mounted");
        assert_eq!(mounted.links, 1);
        assert!(!mounted.dangling);
        assert_eq!(mounted.runtime_label.as_deref(), Some("Kiri"));

        let unmounted = vols
            .iter()
            .find(|v| v.name == "openhands-runtime-vol")
            .expect("unmounted");
        assert_eq!(unmounted.links, 0);
        assert!(unmounted.dangling);

        // If `ps -a` fails alongside `volume ls`, fallback must mark details unverified instead of dangling!
        let (unverified_vols, verified_when_ps_fails) =
            reconcile_docker_volumes(None, Some(vol_ls), None, Some("Kiri"));
        assert!(!verified_when_ps_fails);
        assert!(unverified_vols.iter().all(|v| !v.dangling));

        // Network prune ignores builtins + attached networks and keeps unused user networks
        let net_ls = r#"{"Name":"bridge"}
{"Name":"host"}
{"Name":"none"}
{"Name":"app_net"}
{"Name":"monitoring_net"}
{"Name":"stale_ci_net"}"#;
        let unused_nets = parse_unused_networks(net_ls, Some(ps_out));
        assert_eq!(unused_nets, vec!["stale_ci_net"]);
        assert!(
            parse_unused_networks(net_ls, None).is_empty(),
            "fail-safe when ps fails"
        );
    }

    #[test]
    fn context_scoped_conflicts_risk_tiers_and_volume_notes_work_across_runtimes() {
        let orb_bd = DockerDfBreakdown {
            images_bytes: 500,
            containers_bytes: 200,
            volumes_bytes: 300,
            build_cache_bytes: 100,
            other_bytes: 0,
        };
        let kiri_bd = DockerDfBreakdown {
            images_bytes: 400,
            containers_bytes: 100,
            volumes_bytes: 200,
            build_cache_bytes: 50,
            other_bytes: 0,
        };
        let kiri_vol = vec![ContainerVolumeInfo {
            name: "sandbox_vol".to_string(),
            driver: "local".to_string(),
            size_bytes: 200,
            links: 0,
            dangling: true,
            runtime_label: Some("Kiri".to_string()),
        }];

        let mut all_items = build_docker_items_for_context(
            Some("orbstack"),
            Some("orbstack"),
            "OrbStack",
            &orb_bd,
            50,
            &[],
            true,
        );
        if let Some(net) = build_docker_network_prune_item(
            Some("orbstack"),
            Some("orbstack"),
            "OrbStack",
            &["unused_orb_net".to_string()],
        ) {
            all_items.push(net);
        }
        all_items.extend(build_docker_items_for_context(
            Some("kiri"),
            Some("kiri"),
            "Kiri",
            &kiri_bd,
            0,
            &kiri_vol,
            true,
        ));

        for item in &all_items {
            assert!(item.label.starts_with('['));
        }

        // Risk tiers
        let orb_builder = all_items
            .iter()
            .find(|i| i.id == "dev.docker:ctx:orbstack:docker_builder_prune")
            .unwrap();
        let orb_system = all_items
            .iter()
            .find(|i| i.id == "dev.docker:ctx:orbstack:docker_system_prune")
            .unwrap();
        let orb_net = all_items
            .iter()
            .find(|i| i.id == "dev.docker:ctx:orbstack:docker_network_prune")
            .unwrap();
        let kiri_vol_item = all_items
            .iter()
            .find(|i| i.id == "dev.docker:ctx:kiri:docker_volume_prune")
            .unwrap();
        assert_eq!(docker_risk_tier(orb_builder), DockerRiskTier::Safe);
        assert_eq!(docker_risk_tier(orb_system), DockerRiskTier::Moderate);
        assert_eq!(docker_risk_tier(orb_net), DockerRiskTier::Moderate);
        assert_eq!(
            docker_risk_tier(kiri_vol_item),
            DockerRiskTier::DangerVolumes
        );
        assert!(is_volume_prune_item(&kiri_vol_item.id));
        assert!(is_volume_prune_item(DOCKER_VOLUME_PRUNE_ID));
        assert!(is_volume_prune_item(PODMAN_VOLUME_PRUNE_ID));
        assert!(!is_volume_prune_item(&orb_system.id));

        // Context-scoped conflict resolution only affects same context, never other contexts
        let orb_sys_conflicts = conflicting_prune_ids_for(&orb_system.id);
        assert!(
            orb_sys_conflicts.contains(&"dev.docker:ctx:orbstack:docker_network_prune".to_string())
        );
        assert!(
            !orb_sys_conflicts.contains(&"dev.docker:ctx:kiri:docker_builder_prune".to_string())
        );
        assert!(!orb_sys_conflicts.contains(&kiri_vol_item.id));

        assert_eq!(
            compute_non_overlapping_prune_bytes(&all_items),
            orb_bd.total_bytes() + kiri_bd.total_bytes()
        );

        let (parsed_vols, known) =
            extract_unused_volumes_from_clean_items(std::slice::from_ref(kiri_vol_item), None);
        assert!(known);
        assert_eq!(parsed_vols.len(), 1);
        assert_eq!(parsed_vols[0].name, "sandbox_vol");
        assert_eq!(parsed_vols[0].runtime_label.as_deref(), Some("Kiri"));
    }

    #[test]
    fn apple_container_nerdctl_finch_parsers_tiers_and_conflicts() {
        // 1. Apple `container` JSON + tabular system df / image ls / volume ls parsers
        let apple_df_json = r#"{
            "images": {"total": 4, "active": 1, "reclaimableBytes": 1200000},
            "containers": {"total": 2, "active": 0, "reclaimable": "300KB"},
            "volumes": {"total": 3, "active": 1, "reclaimable": "500MB"}
        }"#;
        let apple_bd = parse_apple_container_system_df(apple_df_json);
        assert_eq!(apple_bd.images_bytes, 1_200_000);
        assert_eq!(apple_bd.containers_bytes, 300_000);
        assert_eq!(apple_bd.volumes_bytes, 500_000_000);

        let apple_imgs = parse_apple_container_images(
            "NAME              TAG      DIGEST        SIZE\n<none>            <none>   sha256:abcd   120MB\nghcr.io/app/web   latest   sha256:ef01   450MB\n",
        );
        assert_eq!(apple_imgs.len(), 2);
        assert!(apple_imgs[0].dangling);
        assert_eq!(apple_imgs[0].size_bytes, 120_000_000);
        assert!(!apple_imgs[1].dangling);

        let (apple_vols, verified) = parse_apple_container_volumes(
            Some(
                "NAME           DRIVER   SIZE\nsandbox-vol    local    500MB\nactive-vol     local    100MB\n",
            ),
            Some("[{\"Mounts\": [\"active-vol\"]}]"),
        );
        assert!(verified);
        assert_eq!(apple_vols.len(), 2);
        assert!(apple_vols[0].dangling && apple_vols[0].links == 0);
        assert!(!apple_vols[1].dangling && apple_vols[1].links == 1);

        let apple_items = build_apple_container_items_with_volumes(
            PathBuf::from("/tmp/apple-container"),
            &apple_bd,
            120_000_000,
            &apple_vols[..1],
            true,
        );
        assert_eq!(apple_items.len(), 4);
        assert!(
            apple_items
                .iter()
                .all(|i| extract_docker_runtime_label(i) == "Apple container")
        );
        let a_dangling = apple_items
            .iter()
            .find(|i| i.id == APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID)
            .unwrap();
        let a_prune = apple_items
            .iter()
            .find(|i| i.id == APPLE_CONTAINER_PRUNE_ID)
            .unwrap();
        let a_all_img = apple_items
            .iter()
            .find(|i| i.id == APPLE_CONTAINER_IMAGE_PRUNE_ID)
            .unwrap();
        let a_vol = apple_items
            .iter()
            .find(|i| i.id == APPLE_CONTAINER_VOLUME_PRUNE_ID)
            .unwrap();
        assert_eq!(docker_risk_tier(a_dangling), DockerRiskTier::Safe);
        assert_eq!(docker_risk_tier(a_prune), DockerRiskTier::Moderate);
        assert_eq!(docker_risk_tier(a_all_img), DockerRiskTier::Moderate);
        assert_eq!(docker_risk_tier(a_vol), DockerRiskTier::DangerVolumes);
        assert!(is_volume_prune_item(&a_vol.id));
        assert!(clean_item_is_volume_prune(a_vol));
        assert!(
            conflicting_prune_ids_for(&a_all_img.id)
                .contains(&APPLE_CONTAINER_DANGLING_IMAGE_PRUNE_ID.to_string())
        );

        // 2. Tabular `nerdctl` / `finch` system df + item tiers + conflict deduplication
        let table_df = "\
TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE
Images          5         2         4.2GB     1.8GB (42%)
Containers      3         1         120MB     85MB (71%)
Local Volumes   4         2         2.0GB     900MB (45%)
Build Cache     12        0         650MB     650MB
";
        let oci_bd = parse_docker_system_df_breakdown(table_df);
        assert_eq!(oci_bd.images_bytes, 1_800_000_000);
        assert_eq!(oci_bd.containers_bytes, 85_000_000);
        assert_eq!(oci_bd.volumes_bytes, 900_000_000);
        assert_eq!(oci_bd.build_cache_bytes, 650_000_000);

        let mut nerdctl_items = build_nerdctl_items_with_volumes(
            PathBuf::from("/var/lib/containerd"),
            &oci_bd,
            200_000_000,
            &[],
            true,
        );
        if let Some(net) =
            build_nerdctl_network_prune_item(PathBuf::from("/var/lib/containerd"), &["net1".into()])
        {
            nerdctl_items.push(net);
        }
        assert!(
            nerdctl_items
                .iter()
                .all(|i| extract_docker_runtime_label(i) == "nerdctl / containerd")
        );
        assert_eq!(
            docker_risk_tier(
                nerdctl_items
                    .iter()
                    .find(|i| i.id == NERDCTL_BUILDER_PRUNE_ID)
                    .unwrap()
            ),
            DockerRiskTier::Safe
        );
        assert_eq!(
            docker_risk_tier(
                nerdctl_items
                    .iter()
                    .find(|i| i.id == NERDCTL_DANGLING_IMAGE_PRUNE_ID)
                    .unwrap()
            ),
            DockerRiskTier::Safe
        );
        assert_eq!(
            docker_risk_tier(
                nerdctl_items
                    .iter()
                    .find(|i| i.id == NERDCTL_SYSTEM_PRUNE_ID)
                    .unwrap()
            ),
            DockerRiskTier::Moderate
        );
        assert!(is_docker_system_prune_item(NERDCTL_SYSTEM_PRUNE_ID));
        assert!(is_volume_prune_item(NERDCTL_VOLUME_PRUNE_ID));
        assert_eq!(
            compute_non_overlapping_prune_bytes(&nerdctl_items),
            oci_bd.total_bytes()
        );

        let mut finch_items = build_finch_items_with_volumes(
            PathBuf::from("/tmp/.finch"),
            &oci_bd,
            200_000_000,
            &[],
            true,
        );
        if let Some(net) =
            build_finch_network_prune_item(PathBuf::from("/tmp/.finch"), &["fnet".into()])
        {
            finch_items.push(net);
        }
        assert!(
            finch_items
                .iter()
                .all(|i| extract_docker_runtime_label(i) == "Finch")
        );
        assert_eq!(
            docker_risk_tier(
                finch_items
                    .iter()
                    .find(|i| i.id == FINCH_VOLUME_PRUNE_ID)
                    .unwrap()
            ),
            DockerRiskTier::DangerVolumes
        );
        assert!(is_volume_prune_item(FINCH_VOLUME_PRUNE_ID));
        assert!(is_docker_system_prune_item(FINCH_SYSTEM_PRUNE_ID));
        assert_eq!(
            compute_non_overlapping_prune_bytes(&finch_items),
            oci_bd.total_bytes()
        );
    }

    #[test]
    fn parse_human_size_handles_single_letter_commas_and_scientific_notation() {
        assert_eq!(parse_human_size("2.5K"), 2_500);
        assert_eq!(parse_human_size("3M"), 3_000_000);
        assert_eq!(parse_human_size("1.5G"), 1_500_000_000);
        assert_eq!(parse_human_size("1T"), 1_000_000_000_000);
        assert_eq!(parse_human_size("1,234.5 KB"), 1_234_500);
        assert_eq!(parse_human_size("1,000,000B"), 1_000_000);
        assert_eq!(parse_human_size("1.5e3 KB"), 1_500_000);
        assert_eq!(parse_human_size("2.5E+2 MiB"), 250 * 1_048_576);
        assert_eq!(parse_human_size("0B"), 0);
        assert_eq!(parse_human_size("-5GB"), 0);
        assert_eq!(parse_human_size("1.23GB (45%)"), 1_230_000_000);
    }
}
