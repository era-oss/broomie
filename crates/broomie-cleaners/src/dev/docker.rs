use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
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
}

/// Structured container image summary parsed from `docker image ls` / `podman images`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerImageInfo {
    pub repository: String,
    pub tag: String,
    pub image_id: String,
    pub size_bytes: u64,
    pub dangling: bool,
}

/// Structured container volume summary parsed from `docker/podman` volume listings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerVolumeInfo {
    pub name: String,
    pub driver: String,
    pub size_bytes: u64,
    pub links: u64,
    pub dangling: bool,
}

/// Structured `docker buildx ls` builder instance summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildxBuilderInfo {
    pub name: String,
    pub driver: String,
    pub status: String,
    pub is_active: bool,
}

/// Structured container runtime storage inventory with per-category reclaimable breakdown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerInventory {
    pub runtime: Option<ContainerRuntimeKind>,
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
            "images" => self.images_bytes = self.images_bytes.saturating_add(bytes),
            "containers" => self.containers_bytes = self.containers_bytes.saturating_add(bytes),
            "local volumes" | "volumes" => {
                self.volumes_bytes = self.volumes_bytes.saturating_add(bytes);
            }
            "build cache" => {
                self.build_cache_bytes = self.build_cache_bytes.saturating_add(bytes);
            }
            _ => self.other_bytes = self.other_bytes.saturating_add(bytes),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerDfRow {
    #[serde(default)]
    reclaimable: String,
    #[serde(rename = "Type", default)]
    kind: String,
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
            breakdown.add_row(&row.kind, parse_human_size(&row.reclaimable));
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
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(row) = serde_json::from_str::<DockerDfRow>(trimmed) {
            breakdown.add_row(&row.kind, parse_human_size(&row.reclaimable));
        } else if let Ok(rows) = serde_json::from_str::<Vec<DockerDfRow>>(trimmed) {
            for row in rows {
                breakdown.add_row(&row.kind, parse_human_size(&row.reclaimable));
            }
        }
    }
    breakdown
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
            }
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerVolumeJsonRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    driver: String,
    #[serde(default)]
    size: serde_json::Value,
    #[serde(default)]
    links: serde_json::Value,
}

/// Parses `docker system df -v` / `docker volume ls --format '{{json .}}'` volume rows into [`ContainerVolumeInfo`].
pub fn parse_docker_volumes_json(output: &str) -> Vec<ContainerVolumeInfo> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut rows = Vec::new();
    if let Ok(arr) = serde_json::from_str::<Vec<DockerVolumeJsonRow>>(trimmed) {
        rows = arr;
    } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(vols) = val.get("Volumes").and_then(|v| v.as_array())
    {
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
            if let Ok(row) = serde_json::from_str::<DockerVolumeJsonRow>(line) {
                rows.push(row);
            }
        }
    }
    rows.into_iter()
        .filter(|r| !r.name.is_empty())
        .map(|row| {
            let size_bytes = match row.size {
                serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
                serde_json::Value::String(s) => parse_human_size(&s),
                _ => 0,
            };
            let links = match row.links {
                serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
                serde_json::Value::String(s) => s.trim().parse::<u64>().unwrap_or(0),
                _ => 0,
            };
            ContainerVolumeInfo {
                name: row.name,
                driver: row.driver,
                size_bytes,
                links,
                dangling: links == 0,
            }
        })
        .collect()
}

/// Assembles a structured [`ContainerInventory`] from raw CLI command outputs.
pub fn build_container_inventory_from_outputs(
    runtime: ContainerRuntimeKind,
    df_output: &str,
    buildx_ls_output: Option<&str>,
    images_json_output: Option<&str>,
    volumes_json_output: Option<&str>,
) -> ContainerInventory {
    let breakdown = parse_docker_system_df_breakdown(df_output);
    let inactive_buildx_builders = buildx_ls_output
        .map(parse_inactive_buildx_builders)
        .unwrap_or_default();
    let buildx_builders = buildx_ls_output
        .map(parse_buildx_builders)
        .unwrap_or_default();
    let images = images_json_output
        .map(parse_docker_images_json)
        .unwrap_or_default();
    let volumes = volumes_json_output
        .map(parse_docker_volumes_json)
        .unwrap_or_default();

    let mut notes = Vec::new();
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
        images_reclaimable_bytes: breakdown.images_bytes,
        containers_reclaimable_bytes: breakdown.containers_bytes,
        volumes_reclaimable_bytes: breakdown.volumes_bytes,
        buildx_reclaimable_bytes: breakdown.build_cache_bytes,
        total_reclaimable_bytes: breakdown.total_bytes(),
        breakdown,
        inactive_buildx_builders,
        buildx_builders,
        images,
        volumes,
        notes,
    }
}

fn build_tokio_command(program: &str) -> Command {
    let mut cmd = match broomie_platform::find_executable_in_enriched_path(program) {
        Some(exe) => Command::new(exe),
        None => Command::new(program),
    };
    if let Some(path) = broomie_platform::enriched_path_os() {
        cmd.env("PATH", path);
    }
    cmd.kill_on_drop(true);
    cmd
}

async fn run_probe_stdout(
    program: &str,
    args: &[&str],
    cancel: &CancellationToken,
) -> Result<Option<String>, CleanerError> {
    let mut cmd = build_tokio_command(program);
    cmd.args(args);
    let fut = cmd.output();
    tokio::select! {
        () = cancel.cancelled() => Err(CleanerError::Cancelled),
        res = tokio::time::timeout(Duration::from_secs(3), fut) => match res {
            Ok(Ok(out)) if out.status.success() => {
                Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()))
            }
            _ => Ok(None),
        }
    }
}

/// Probes the active container runtime (`docker` or `podman`) and returns a structured [`ContainerInventory`].
pub async fn probe_container_inventory(
    profile: &PlatformProfile,
    cancel: &CancellationToken,
) -> Result<ContainerInventory, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    if profile.has_toolchain(DevToolchain::Docker)
        && let Some(df_out) = run_probe_stdout(
            "docker",
            &["system", "df", "--format", "{{json .}}"],
            cancel,
        )
        .await?
    {
        let buildx_out = run_probe_stdout("docker", &["buildx", "ls"], cancel).await?;
        let images_out =
            run_probe_stdout("docker", &["image", "ls", "--format", "{{json .}}"], cancel).await?;
        let volumes_out = run_probe_stdout(
            "docker",
            &["system", "df", "-v", "--format", "{{json .}}"],
            cancel,
        )
        .await?;
        return Ok(build_container_inventory_from_outputs(
            ContainerRuntimeKind::Docker,
            &df_out,
            buildx_out.as_deref(),
            images_out.as_deref(),
            volumes_out.as_deref(),
        ));
    }

    if profile.has_toolchain(DevToolchain::Podman)
        && let Some(df_out) =
            run_probe_stdout("podman", &["system", "df", "--format", "json"], cancel).await?
    {
        let images_out =
            run_probe_stdout("podman", &["images", "--format", "json"], cancel).await?;
        let volumes_out =
            run_probe_stdout("podman", &["volume", "ls", "--format", "json"], cancel).await?;
        return Ok(build_container_inventory_from_outputs(
            ContainerRuntimeKind::Podman,
            &df_out,
            None,
            images_out.as_deref(),
            volumes_out.as_deref(),
        ));
    }

    Ok(ContainerInventory::default())
}

/// Returns item IDs that are mutually exclusive with `selected_id` so UI selection never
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
        ],
        DOCKER_BUILDER_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID, DOCKER_BUILDER_ALL_PRUNE_ID],
        DOCKER_BUILDER_ALL_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID, DOCKER_BUILDER_PRUNE_ID],
        DOCKER_IMAGE_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID, DOCKER_DANGLING_IMAGE_PRUNE_ID],
        DOCKER_DANGLING_IMAGE_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID, DOCKER_IMAGE_PRUNE_ID],
        DOCKER_CONTAINER_PRUNE_ID => &[DOCKER_SYSTEM_PRUNE_ID],
        PODMAN_SYSTEM_PRUNE_ID => &[PODMAN_IMAGE_PRUNE_ID, PODMAN_CONTAINER_PRUNE_ID],
        PODMAN_IMAGE_PRUNE_ID | PODMAN_CONTAINER_PRUNE_ID => &[PODMAN_SYSTEM_PRUNE_ID],
        _ => &[],
    }
}

/// Removes redundant granular container-runtime prune items when the corresponding full
/// `system prune` item is already present in `items`.
pub fn deduplicate_overlapping_prune_items(items: &mut Vec<CleanItem>) {
    let has_docker_full = items.iter().any(|i| i.id == DOCKER_SYSTEM_PRUNE_ID);
    let has_podman_full = items.iter().any(|i| i.id == PODMAN_SYSTEM_PRUNE_ID);

    if has_docker_full {
        let covered = conflicting_prune_item_ids(DOCKER_SYSTEM_PRUNE_ID);
        items.retain(|item| !covered.contains(&item.id.as_str()));
    }
    if has_podman_full {
        let covered = conflicting_prune_item_ids(PODMAN_SYSTEM_PRUNE_ID);
        items.retain(|item| !covered.contains(&item.id.as_str()));
    }
}

/// Parses human-readable Docker size strings such as `"1.23GB (45%)"` or `"450MiB"` into bytes.
pub fn parse_human_size(raw: &str) -> u64 {
    let head = raw.split('(').next().unwrap_or("").trim();
    if head.is_empty() || head == "0B" {
        return 0;
    }

    let split_idx = head
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(head.len());
    let (num_str, unit_str) = head.split_at(split_idx);
    let Ok(val) = num_str.trim().parse::<f64>() else {
        return 0;
    };

    let multiplier: f64 = match unit_str.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1_024.0,
        "mb" => 1_000_000.0,
        "mib" => 1_048_576.0,
        "gb" => 1_000_000_000.0,
        "gib" => 1_073_741_824.0,
        "tb" => 1_000_000_000_000.0,
        "tib" => 1_099_511_627_776.0,
        _ => 1.0,
    };

    (val * multiplier).max(0.0) as u64
}

async fn probe_inactive_buildx_builders(
    cancel: &CancellationToken,
) -> Result<Vec<String>, CleanerError> {
    let mut cmd = build_tokio_command("docker");
    cmd.args(["buildx", "ls"]);
    let fut = cmd.output();

    tokio::select! {
        () = cancel.cancelled() => Err(CleanerError::Cancelled),
        res = tokio::time::timeout(Duration::from_secs(3), fut) => match res {
            Ok(Ok(out)) if out.status.success() => {
                Ok(parse_inactive_buildx_builders(&String::from_utf8_lossy(&out.stdout)))
            }
            _ => Ok(Vec::new()),
        }
    }
}

async fn probe_reclaimable_breakdown(
    program: &str,
    cancel: &CancellationToken,
) -> Result<Option<DockerDfBreakdown>, CleanerError> {
    let mut cmd = build_tokio_command(program);
    cmd.args(["system", "df", "--format", "{{json .}}"]);
    let fut = cmd.output();

    tokio::select! {
        () = cancel.cancelled() => Err(CleanerError::Cancelled),
        res = tokio::time::timeout(Duration::from_secs(3), fut) => match res {
            Ok(Ok(out)) if out.status.success() => {
                Ok(Some(parse_docker_system_df_breakdown(&String::from_utf8_lossy(&out.stdout))))
            }
            _ => Ok(None),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_cli_item(
    suffix: &str,
    label: &str,
    path: PathBuf,
    size_bytes: u64,
    risk: RiskLevel,
    program: &str,
    args: &[&str],
    notes: &str,
) -> CleanItem {
    CleanItem {
        id: make_item_id("dev.docker", suffix),
        cleaner_id: "dev.docker".to_string(),
        label: label.to_string(),
        path,
        allowed_root: None,
        size_bytes,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk,
        method: CleanMethod::CliCommand {
            program: program.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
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
    let docker_root = PathBuf::from("/var/lib/docker");
    vec![
        make_cli_item(
            "docker_system_prune",
            "Docker Full Prune (Images, Containers & Build Cache)",
            docker_root.clone(),
            breakdown.system_prune_bytes(),
            RiskLevel::Caution,
            "docker",
            &["system", "prune", "-a", "-f"],
            "Full prune (preserves volumes): executes `docker system prune -a -f`. Mutually exclusive with granular builder/image/container prunes.",
        ),
        make_cli_item(
            "docker_builder_prune",
            "Docker BuildKit Cache (builder prune)",
            docker_root.clone(),
            breakdown.build_cache_bytes,
            RiskLevel::Safe,
            "docker",
            &["builder", "prune", "-f"],
            "Granular prune: executes `docker builder prune -f` (BuildKit build cache only).",
        ),
        make_cli_item(
            "docker_image_prune",
            "Docker Unused Images (image prune -a)",
            docker_root.clone(),
            breakdown.images_bytes,
            RiskLevel::Moderate,
            "docker",
            &["image", "prune", "-a", "-f"],
            "Granular prune: executes `docker image prune -a -f` (all unused images).",
        ),
        make_cli_item(
            "docker_container_prune",
            "Docker Stopped Containers (container prune)",
            docker_root.clone(),
            breakdown.containers_bytes,
            RiskLevel::Moderate,
            "docker",
            &["container", "prune", "-f"],
            "Granular prune: executes `docker container prune -f` (stopped containers only).",
        ),
        make_cli_item(
            "docker_volume_prune",
            "Docker Unused Volumes (volume prune)",
            docker_root.clone(),
            breakdown.volumes_bytes,
            RiskLevel::Caution,
            "docker",
            &["volume", "prune", "-f"],
            "Granular prune: executes `docker volume prune -f` (unused local volumes; verify no unmounted data volumes are needed).",
        ),
        make_cli_item(
            "docker_builder_all_prune",
            "Docker All BuildKit Cache (builder prune -a)",
            docker_root.clone(),
            breakdown.build_cache_bytes,
            RiskLevel::Moderate,
            "docker",
            &["builder", "prune", "-a", "-f"],
            "Granular prune: executes `docker builder prune -a -f` (removes all unused BuildKit cache, including non-dangling layers).",
        ),
        make_cli_item(
            "docker_dangling_image_prune",
            "Docker Dangling Images (image prune)",
            docker_root,
            0,
            RiskLevel::Safe,
            "docker",
            &["image", "prune", "-f"],
            "Conservative prune: executes `docker image prune -f` (removes untagged dangling images only).",
        ),
    ]
}

/// Builds a cleanup item that removes all detected inactive Docker `buildx` builders.
pub fn build_inactive_buildx_item(builders: &[String]) -> Option<CleanItem> {
    let valid: Vec<String> = builders
        .iter()
        .filter(|name| is_valid_buildx_builder_name(name) && name.as_str() != "default")
        .cloned()
        .collect();
    if valid.is_empty() {
        return None;
    }

    let mut args = vec!["buildx".to_string(), "rm".to_string(), "-f".to_string()];
    args.extend(valid.iter().cloned());

    let listed = valid.join(", ");
    let cmd_preview = valid.join(" ");
    let mut item = make_cli_item(
        "docker_buildx_inactive",
        &format!("Docker Inactive Buildx Builders ({})", valid.len()),
        PathBuf::from("/var/lib/docker"),
        0,
        RiskLevel::Moderate,
        "docker",
        &[],
        &format!(
            "Removes {} inactive Docker buildx builder(s): {listed}. Executes `docker buildx rm -f {cmd_preview}`.",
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
    vec![
        make_cli_item(
            "podman_system_prune",
            "Podman Full Prune (Images & Containers)",
            path.clone(),
            breakdown.system_prune_bytes(),
            RiskLevel::Caution,
            "podman",
            &["system", "prune", "-a", "-f"],
            "Full prune (preserves volumes): executes `podman system prune -a -f`. Mutually exclusive with granular image/container prunes.",
        ),
        make_cli_item(
            "podman_image_prune",
            "Podman Unused Images (image prune -a)",
            path.clone(),
            breakdown.images_bytes,
            RiskLevel::Moderate,
            "podman",
            &["image", "prune", "-a", "-f"],
            "Granular prune: executes `podman image prune -a -f` (all unused images).",
        ),
        make_cli_item(
            "podman_container_prune",
            "Podman Stopped Containers (container prune)",
            path.clone(),
            breakdown.containers_bytes,
            RiskLevel::Moderate,
            "podman",
            &["container", "prune", "-f"],
            "Granular prune: executes `podman container prune -f` (stopped containers only).",
        ),
        make_cli_item(
            "podman_volume_prune",
            "Podman Unused Volumes (volume prune)",
            path,
            breakdown.volumes_bytes,
            RiskLevel::Caution,
            "podman",
            &["volume", "prune", "-f"],
            "Granular prune: executes `podman volume prune -f` (unused local volumes).",
        ),
    ]
}

#[async_trait]
impl CleanerModule for DockerDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.docker".to_string(),
            name: "Docker & Podman Caches".to_string(),
            description:
                "Full or granular prune for container images, containers, volumes, and BuildKit cache"
                    .to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Caution,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        if profile.has_toolchain(DevToolchain::Docker)
            || profile.has_toolchain(DevToolchain::Podman)
        {
            SupportStatus::Supported
        } else {
            SupportStatus::Unavailable {
                reason: "Neither docker nor podman detected in PATH".to_string(),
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
        let mut total_bytes = 0u64;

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
            if let Some(breakdown) = probe_reclaimable_breakdown("docker", cancel).await?
                && breakdown.total_bytes() > 0
            {
                total_bytes = total_bytes.saturating_add(breakdown.total_bytes());
                let mut docker_items = build_docker_items(&breakdown);
                deduplicate_overlapping_prune_items(&mut docker_items);
                items.extend(docker_items.into_iter().filter(|item| item.size_bytes > 0));
            }

            let inactive_builders = probe_inactive_buildx_builders(cancel).await?;
            if let Some(buildx_item) = build_inactive_buildx_item(&inactive_builders) {
                items.push(buildx_item);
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
            && let Some(breakdown) = probe_reclaimable_breakdown("podman", cancel).await?
            && breakdown.total_bytes() > 0
        {
            total_bytes = total_bytes.saturating_add(breakdown.total_bytes());
            items.extend(
                build_podman_items(podman_path, &breakdown)
                    .into_iter()
                    .filter(|item| item.size_bytes > 0),
            );
        }

        if !items.is_empty() {
            emit_progress(ctx, "dev.docker", items.len() as u64, total_bytes);
        }

        Ok(items)
    }
}
