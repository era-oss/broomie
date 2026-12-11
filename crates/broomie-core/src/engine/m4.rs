use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use broomie_analyzer::{
    FleetInventory, SshStdioFleetTransport, import_ssh_config, import_tailscale_status_json,
    run_fleet_proposals, run_fleet_status,
};
use broomie_cleaners::{
    CleanerRegistry, CommunityRulePackManifest, RiskLevel, ScanContext, ScanFilter,
    VerifiedCommunityRulePack, scan_nix_gcroot_pins,
};
use broomie_monitor::{
    DiskForecastPoint, DiskForecastReport, PoolHealthReport, PrometheusExtendedSnapshot,
    PrometheusMetricsSnapshot, ResourceMonitor, TriggerAlertEvent, audit_backups,
    compute_disk_forecast_with_reclaim_map, compute_health_score_with_backups,
    inspect_storage_pools, sample_deep_sensors, sample_hardware_health,
    sample_smart_predictive_reports, scan_agent_usage,
};
use broomie_platform::{PlatformProfile, ProcessInspector, StandardPaths};
use broomie_storage::StorageDb;
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::ci_clean::{
    CiCleanRequest, query_mount_free_bytes, resolve_ci_categories, run_ci_clean_with,
};
use crate::config::{BroomieConfig, DeletionMode};
use crate::error::BroomieError;
use crate::events::{CommunityRulePackSyncReport, CoreEvent, FleetImportReport, FleetImportSource};
use crate::policy_code::{diff_policy_against_active, validate_policy_file};
use crate::update_sig::DEFAULT_RELEASE_MINISIGN_PUBKEY;

use super::RealCoreBackend;
use super::v13::TriggerTelemetryCache;

const MAX_COMMUNITY_PACK_BYTES: usize = 4 * 1024 * 1024;
const MAX_COMMUNITY_SIG_BYTES: usize = 64 * 1024;
const TAILSCALE_STATUS_MAX_BYTES: usize = 4 * 1024 * 1024;
const FORECAST_CACHE_TTL: Duration = Duration::from_secs(300);
const POOL_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(serde::Deserialize)]
struct RemotePackIndex {
    #[serde(flatten)]
    manifest: CommunityRulePackManifest,
    #[serde(default)]
    pack_file: Option<String>,
    #[serde(default)]
    signature_file: Option<String>,
    #[cfg_attr(not(feature = "http-client"), allow(dead_code))]
    #[serde(default)]
    pack_url: Option<String>,
    #[cfg_attr(not(feature = "http-client"), allow(dead_code))]
    #[serde(default)]
    signature_url: Option<String>,
}

fn sanitize_rule_filename_component(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        "community_pack".to_string()
    } else {
        trimmed.to_string()
    }
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), BroomieError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(BroomieError::Other(format!(
            "refusing to write through symlink '{}'",
            path.display()
        )));
    }
    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("broomie"),
        std::process::id()
    );
    let tmp_path = path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));
    std::fs::write(&tmp_path, bytes)?;
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

fn resolve_fleet_inventory_path(
    config: &BroomieConfig,
    paths: &StandardPaths,
    explicit: Option<&Path>,
) -> PathBuf {
    explicit
        .map(Path::to_path_buf)
        .or_else(|| config.fleet_inventory_path.clone())
        .unwrap_or_else(|| paths.config_dir.join("fleet.toml"))
}

fn read_bounded_non_symlink(path: &Path, max_bytes: usize) -> Result<Vec<u8>, BroomieError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| BroomieError::Other(format!("failed to inspect '{}': {e}", path.display())))?;
    if meta.file_type().is_symlink() {
        return Err(BroomieError::Other(format!(
            "refusing symlink input '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(BroomieError::Other(format!(
            "expected regular file at '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(BroomieError::Other(format!(
            "file '{}' exceeds max size limit ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(std::fs::read(path)?)
}

fn read_tailscale_status_command() -> Result<String, BroomieError> {
    let mut child = Command::new("tailscale")
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            BroomieError::Other(format!("failed to invoke `tailscale status --json`: {e}"))
        })?;

    let mut stdout_buf = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take((TAILSCALE_STATUS_MAX_BYTES + 1) as u64)
            .read_to_end(&mut stdout_buf)?;
    }
    if stdout_buf.len() > TAILSCALE_STATUS_MAX_BYTES {
        drop(child.kill());
        drop(child.wait());
        return Err(BroomieError::Other(
            "`tailscale status --json` output exceeded 4 MiB limit".to_string(),
        ));
    }
    let status = child.wait()?;
    if !status.success() {
        let mut stderr_buf = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            drop(stderr.read_to_string(&mut stderr_buf));
        }
        return Err(BroomieError::Other(format!(
            "`tailscale status --json` failed ({status}): {}",
            stderr_buf.trim()
        )));
    }
    String::from_utf8(stdout_buf)
        .map_err(|e| BroomieError::Other(format!("invalid UTF-8 from tailscale status: {e}")))
}

fn find_longest_mount_for_path(path: &Path, mounts: &[String]) -> Option<String> {
    let path_str = path.to_string_lossy();
    let mut best: Option<&String> = None;
    for mp in mounts {
        if path_str.starts_with(mp.as_str()) && best.is_none_or(|prev| mp.len() > prev.len()) {
            best = Some(mp);
        }
    }
    best.cloned()
}

fn load_local_community_pack_bundle(
    source_path: &Path,
) -> Result<(CommunityRulePackManifest, Vec<u8>, String), BroomieError> {
    let meta = std::fs::symlink_metadata(source_path).map_err(|e| {
        BroomieError::Other(format!(
            "community pack source '{}' not accessible: {e}",
            source_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(BroomieError::Other(format!(
            "refusing symlink community pack source '{}'",
            source_path.display()
        )));
    }

    let (base_dir, manifest_path) = if meta.is_dir() {
        let json_p = source_path.join("manifest.json");
        let toml_p = source_path.join("manifest.toml");
        if json_p.is_file() {
            (source_path.to_path_buf(), json_p)
        } else if toml_p.is_file() {
            (source_path.to_path_buf(), toml_p)
        } else {
            return Err(BroomieError::Other(format!(
                "directory '{}' missing manifest.json or manifest.toml",
                source_path.display()
            )));
        }
    } else if meta.is_file() {
        let parent = source_path
            .parent()
            .ok_or_else(|| BroomieError::Other("manifest path has no parent dir".to_string()))?;
        (parent.to_path_buf(), source_path.to_path_buf())
    } else {
        return Err(BroomieError::Other(format!(
            "community pack source '{}' is neither file nor directory",
            source_path.display()
        )));
    };

    let raw_manifest = read_bounded_non_symlink(&manifest_path, 512 * 1024)?;
    let manifest_text = std::str::from_utf8(&raw_manifest)
        .map_err(|e| BroomieError::Other(format!("manifest is not valid UTF-8: {e}")))?;
    let index: RemotePackIndex = if manifest_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
    {
        toml::from_str(manifest_text)
            .map_err(|e| BroomieError::Other(format!("invalid manifest TOML: {e}")))?
    } else {
        serde_json::from_str(manifest_text)
            .map_err(|e| BroomieError::Other(format!("invalid manifest JSON: {e}")))?
    };

    let canon_base = std::fs::canonicalize(&base_dir)?;
    let resolve_child = |candidate: &Path| -> Result<PathBuf, BroomieError> {
        let c = std::fs::canonicalize(candidate)?;
        if !c.starts_with(&canon_base) {
            return Err(BroomieError::Other(format!(
                "community pack asset '{}' escapes source directory",
                candidate.display()
            )));
        }
        Ok(c)
    };

    let pack_candidates: Vec<PathBuf> = if let Some(ref pf) = index.pack_file {
        vec![base_dir.join(pf)]
    } else {
        vec![
            base_dir.join("pack.toml"),
            base_dir.join("pack.xml"),
            base_dir.join("rules.toml"),
            base_dir.join(format!("{}.toml", index.manifest.id)),
            base_dir.join(format!("{}.xml", index.manifest.id)),
        ]
    };
    let pack_path = pack_candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| {
            BroomieError::Other(format!(
                "no community rule pack payload found in '{}'",
                base_dir.display()
            ))
        })?;
    let pack_path = resolve_child(&pack_path)?;
    let pack_bytes = read_bounded_non_symlink(&pack_path, MAX_COMMUNITY_PACK_BYTES)?;

    let sig_candidates: Vec<PathBuf> = if let Some(ref sf) = index.signature_file {
        vec![base_dir.join(sf)]
    } else {
        let pack_str = pack_path.to_string_lossy();
        vec![
            PathBuf::from(format!("{pack_str}.sig")),
            PathBuf::from(format!("{pack_str}.minisig")),
            base_dir.join("pack.sig"),
            base_dir.join("pack.minisig"),
            base_dir.join("rules.sig"),
            base_dir.join("rules.minisig"),
        ]
    };
    let sig_path = sig_candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| {
            BroomieError::Other(format!(
                "no community rule pack signature file found in '{}'",
                base_dir.display()
            ))
        })?;
    let sig_path = resolve_child(&sig_path)?;
    let sig_bytes = read_bounded_non_symlink(&sig_path, MAX_COMMUNITY_SIG_BYTES)?;
    let sig_text = String::from_utf8(sig_bytes)
        .map_err(|e| BroomieError::Other(format!("signature is not valid UTF-8: {e}")))?;

    Ok((index.manifest, pack_bytes, sig_text))
}

#[cfg(feature = "http-client")]
fn fetch_https_community_pack_bundle(
    source_url: &str,
    allowed_private_cidrs: &[String],
    cancel: &CancellationToken,
) -> Result<(CommunityRulePackManifest, Vec<u8>, String), BroomieError> {
    use broomie_platform::http::{HttpRequestOptions, IpCidr, SsrfPolicy, execute as execute_http};

    let mut parsed_cidrs = Vec::with_capacity(allowed_private_cidrs.len());
    for raw in allowed_private_cidrs {
        parsed_cidrs.push(
            raw.parse::<IpCidr>()
                .map_err(|e| BroomieError::Other(format!("invalid private CIDR '{raw}': {e}")))?,
        );
    }
    let ssrf_policy = SsrfPolicy {
        allowed_private_cidrs: parsed_cidrs,
        ..SsrfPolicy::default()
    };

    let fetch_bytes = |url: &str, max_bytes: u64| -> Result<Vec<u8>, BroomieError> {
        let mut opts = HttpRequestOptions::get(url);
        opts.https_only = true;
        opts.max_redirects = 0;
        opts.timeout = Duration::from_secs(10);
        opts.connect_timeout = Some(Duration::from_secs(5));
        opts.max_response_bytes = max_bytes;
        opts.ssrf_policy = ssrf_policy.clone();
        opts.user_agent = Some(format!("broomie/{}", env!("CARGO_PKG_VERSION")));
        let resp = execute_http(&opts, cancel).map_err(|e| BroomieError::Other(e.to_string()))?;
        if !(200..300).contains(&resp.status) {
            return Err(BroomieError::Other(format!(
                "community pack fetch '{url}' returned HTTP {}",
                resp.status
            )));
        }
        Ok(resp.body)
    };

    let trimmed = source_url.trim_end_matches('/');
    let manifest_url = if trimmed.ends_with(".json") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/manifest.json")
    };
    let manifest_bytes = fetch_bytes(&manifest_url, 512 * 1024)?;
    let index: RemotePackIndex = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| BroomieError::Other(format!("invalid remote manifest JSON: {e}")))?;

    let base_url = manifest_url
        .rsplit_once('/')
        .map(|(b, _)| b)
        .unwrap_or(trimmed);
    let pack_url = index.pack_url.unwrap_or_else(|| {
        let fname = index
            .pack_file
            .unwrap_or_else(|| format!("{}.toml", index.manifest.id));
        format!("{base_url}/{fname}")
    });
    let sig_url = index.signature_url.unwrap_or_else(|| {
        if let Some(sf) = index.signature_file {
            format!("{base_url}/{sf}")
        } else {
            format!("{pack_url}.sig")
        }
    });

    let pack_bytes = fetch_bytes(&pack_url, MAX_COMMUNITY_PACK_BYTES as u64)?;
    let sig_bytes = fetch_bytes(&sig_url, MAX_COMMUNITY_SIG_BYTES as u64)?;
    let sig_text = String::from_utf8(sig_bytes)
        .map_err(|e| BroomieError::Other(format!("remote signature is not valid UTF-8: {e}")))?;

    Ok((index.manifest, pack_bytes, sig_text))
}

fn install_verified_community_pack(
    paths: &StandardPaths,
    verified: &VerifiedCommunityRulePack,
) -> Result<PathBuf, BroomieError> {
    let pack_dir_name = sanitize_rule_filename_component(&verified.manifest.id);
    let pack_dir = paths
        .broomie_user_rules_dir()
        .join("community")
        .join(&pack_dir_name);
    std::fs::create_dir_all(&pack_dir)?;

    for (idx, rule) in verified.rules.iter().enumerate() {
        let rule_name = sanitize_rule_filename_component(&rule.id);
        let target = pack_dir.join(format!("{idx:03}_{rule_name}.toml"));
        let toml_text = toml::to_string_pretty(rule)
            .map_err(|e| BroomieError::Other(format!("failed to serialize verified rule: {e}")))?;
        write_file_atomic(&target, toml_text.as_bytes())?;
    }

    let manifest_path = pack_dir.join("manifest.json");
    let manifest_json = serde_json::to_vec_pretty(&verified.manifest)
        .map_err(|e| BroomieError::Other(format!("failed to serialize pack manifest: {e}")))?;
    write_file_atomic(&manifest_path, &manifest_json)?;
    Ok(pack_dir)
}

fn compute_disk_forecast_from_storage(
    storage: Option<&StorageDb>,
    mount: Option<&str>,
    lookback_days: u32,
    safe_reclaim_paths_and_sizes: &[(PathBuf, u64)],
) -> Result<DiskForecastReport, BroomieError> {
    let lookback_i64 = i64::from(lookback_days.clamp(1, 365));
    let since_dt = Utc::now() - chrono::Duration::days(lookback_i64);
    let since_ms = since_dt.timestamp_millis();

    let resources = ResourceMonitor::new().map(|mut m| m.sample()).ok();
    let disks = resources
        .as_ref()
        .map(|r| r.disks.clone())
        .unwrap_or_default();

    let (snapshots, dir_growth) = match storage {
        Some(db) => {
            let snaps = db.list_disk_snapshots(mount, 256)?;
            let growth = db.query_dir_growth(since_dt)?;
            (snaps, growth)
        }
        None => (Vec::new(), Vec::new()),
    };

    let mut mount_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut mount_names: Vec<String> = Vec::new();
    for d in &disks {
        let mp = d.mount_point.to_string_lossy().into_owned();
        if mount.is_some_and(|m| m != mp) {
            continue;
        }
        mount_totals.insert(mp.clone(), d.total_bytes);
        mount_names.push(mp);
    }

    let mut points: Vec<DiskForecastPoint> = Vec::new();
    let mut mounts_with_history: BTreeMap<String, usize> = BTreeMap::new();

    for snap in &snapshots {
        if snap.captured_at_ms < since_ms {
            continue;
        }
        let target_mount = if mount_totals.contains_key(&snap.root_path) {
            snap.root_path.clone()
        } else if let Some(mapped) =
            find_longest_mount_for_path(Path::new(&snap.root_path), &mount_names)
        {
            mapped
        } else if mount.is_none_or(|m| m == snap.root_path) {
            snap.root_path.clone()
        } else {
            continue;
        };
        let total_bytes = mount_totals
            .get(&target_mount)
            .copied()
            .unwrap_or_else(|| snap.total_bytes.saturating_mul(2).max(1));
        let used_bytes = snap.total_bytes.min(total_bytes);
        points.push(DiskForecastPoint {
            mount_point: target_mount.clone(),
            timestamp_ms: snap.captured_at_ms,
            used_bytes,
            total_bytes,
        });
        *mounts_with_history.entry(target_mount).or_insert(0) += 1;
    }

    let now_ms = Utc::now().timestamp_millis();
    for d in &disks {
        let mp = d.mount_point.to_string_lossy().into_owned();
        if mount.is_some_and(|m| m != mp) {
            continue;
        }
        if mounts_with_history.get(&mp).copied().unwrap_or(0) < 2 {
            points.push(DiskForecastPoint {
                mount_point: mp,
                timestamp_ms: now_ms,
                used_bytes: d.total_bytes.saturating_sub(d.available_bytes),
                total_bytes: d.total_bytes,
            });
        }
    }

    let mut reclaim_by_mount: BTreeMap<String, u64> = BTreeMap::new();
    for (path, size) in safe_reclaim_paths_and_sizes {
        if let Some(mp) = find_longest_mount_for_path(path, &mount_names) {
            *reclaim_by_mount.entry(mp).or_insert(0) += *size;
        }
    }

    Ok(compute_disk_forecast_with_reclaim_map(
        &points,
        &dir_growth,
        &reclaim_by_mount,
        None,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_prometheus_extended_snapshot_from_parts(
    paths: &StandardPaths,
    storage: Option<&StorageDb>,
    inspector: &dyn ProcessInspector,
    telemetry_cache: &Mutex<TriggerTelemetryCache>,
    pending_triggers: &Mutex<Vec<TriggerAlertEvent>>,
    resources_override: Option<broomie_monitor::ResourceSnapshot>,
) -> PrometheusExtendedSnapshot {
    let resources =
        resources_override.or_else(|| ResourceMonitor::new().map(|mut m| m.sample()).ok());
    let hardware = Some(sample_hardware_health());
    let smart_reports = sample_smart_predictive_reports();
    let backup_health = Some(audit_backups(paths));
    let sensors = Some(sample_deep_sensors(inspector));
    let agent_usage = scan_agent_usage(paths, storage, false).ok();
    let health_score = resources.as_ref().map(|res| {
        compute_health_score_with_backups(
            res,
            0,
            hardware.as_ref(),
            &smart_reports,
            backup_health.as_ref(),
        )
    });
    let disk_forecast = cached_disk_forecast_from_parts(storage, telemetry_cache).ok();
    let pool_health = cached_pool_health_from_parts(telemetry_cache).ok();
    let junk_report = storage.and_then(|db| {
        let since = Utc::now() - chrono::Duration::hours(24);
        broomie_monitor::build_junk_report(db, since, 5).ok()
    });
    let active_triggers = pending_triggers
        .lock()
        .map(|p| p.clone())
        .unwrap_or_default();

    PrometheusExtendedSnapshot {
        base: PrometheusMetricsSnapshot {
            resources,
            hardware,
            smart_reports,
            sensors,
            agent_usage,
            health_score,
        },
        disk_forecast,
        pool_health,
        backup_health,
        junk_report,
        active_triggers,
    }
}

pub(crate) fn cached_disk_forecast_from_parts(
    storage: Option<&StorageDb>,
    telemetry_cache: &Mutex<TriggerTelemetryCache>,
) -> Result<DiskForecastReport, BroomieError> {
    if let Ok(guard) = telemetry_cache.lock()
        && let Some((ts, ref cached)) = guard.disk_forecast
        && ts.elapsed() < FORECAST_CACHE_TTL
    {
        return Ok(cached.clone());
    }
    let report = compute_disk_forecast_from_storage(storage, None, 30, &[])?;
    if let Ok(mut guard) = telemetry_cache.lock() {
        guard.disk_forecast = Some((Instant::now(), report.clone()));
    }
    Ok(report)
}

pub(crate) fn cached_pool_health_from_parts(
    telemetry_cache: &Mutex<TriggerTelemetryCache>,
) -> Result<PoolHealthReport, BroomieError> {
    if let Ok(guard) = telemetry_cache.lock()
        && let Some((ts, ref cached)) = guard.pool_health
        && ts.elapsed() < POOL_CACHE_TTL
    {
        return Ok(cached.clone());
    }
    let report = inspect_storage_pools();
    if let Ok(mut guard) = telemetry_cache.lock() {
        guard.pool_health = Some((Instant::now(), report.clone()));
    }
    Ok(report)
}

async fn scan_safe_reclaim_summary_async(
    profile: PlatformProfile,
    paths: StandardPaths,
    inspector: Arc<dyn ProcessInspector>,
    cfg: BroomieConfig,
    cancel: CancellationToken,
) -> Vec<(PathBuf, u64)> {
    let ctx = ScanContext {
        profile: &profile,
        paths: &paths,
        inspector: inspector.as_ref(),
        idle_days_threshold: cfg.idle_days,
        excludes: &cfg.excludes,
        whitelist_domains: &cfg.whitelist_domains,
        scan_home_projects: false,
        include_recent_projects: false,
        progress_tx: None,
    };
    let Ok(reg) = CleanerRegistry::with_builtins(&paths) else {
        return Vec::new();
    };
    let filter = ScanFilter {
        categories: None,
        only_ids: None,
        include_elevation_locked: false,
    };
    match reg.scan_all(&ctx, &filter, &cancel).await {
        Ok(items) => items
            .into_iter()
            .filter(|i| i.risk == RiskLevel::Safe && i.size_bytes > 0)
            .map(|i| (i.path, i.size_bytes))
            .collect(),
        Err(_) => Vec::new(),
    }
}

impl RealCoreBackend {
    pub(crate) fn build_prometheus_extended_snapshot_sync(&self) -> PrometheusExtendedSnapshot {
        let storage_ro = self.open_ro_storage().ok().flatten();
        build_prometheus_extended_snapshot_from_parts(
            &self.paths,
            storage_ro.as_deref(),
            self.inspector.as_ref(),
            &self.trigger_telemetry_cache,
            &self.pending_trigger_alerts,
            None,
        )
    }

    pub(super) async fn cmd_forecast_disk_exhaustion(
        &self,
        mount: Option<String>,
        lookback_days: Option<u32>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let reclaim_pairs = if cancel.is_cancelled() {
            Vec::new()
        } else {
            scan_safe_reclaim_summary_async(
                self.profile.clone(),
                self.paths.clone(),
                Arc::clone(&self.inspector),
                cfg,
                cancel.clone(),
            )
            .await
        };
        let storage = self.open_ro_storage()?;
        let lookback = lookback_days.unwrap_or(30);
        let cache_full = mount.is_none() && lookback == 30;
        let report = tokio::task::spawn_blocking(move || {
            compute_disk_forecast_from_storage(
                storage.as_deref(),
                mount.as_deref(),
                lookback,
                &reclaim_pairs,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("forecast disk exhaustion join error: {e}")))??;

        if cache_full && let Ok(mut guard) = self.trigger_telemetry_cache.lock() {
            guard.disk_forecast = Some((Instant::now(), report.clone()));
        }
        Self::emit(&events, CoreEvent::DiskForecastReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_storage_pools(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let report = tokio::task::spawn_blocking(inspect_storage_pools)
            .await
            .map_err(|e| BroomieError::Other(format!("inspect storage pools join error: {e}")))?;
        if let Ok(mut guard) = self.trigger_telemetry_cache.lock() {
            guard.pool_health = Some((Instant::now(), report.clone()));
        }
        Self::emit(&events, CoreEvent::StoragePoolsInspected(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_nix_gc_roots(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let report = tokio::task::spawn_blocking(move || scan_nix_gcroot_pins(&cancel))
            .await
            .map_err(|e| BroomieError::Other(format!("inspect nix gc roots join error: {e}")))?;
        Self::emit(&events, CoreEvent::NixGcRootsInspected(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_run_fleet_status(
        &self,
        inventory_path: Option<PathBuf>,
        tag: Option<String>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let inv_path = resolve_fleet_inventory_path(&cfg, &self.paths, inventory_path.as_deref());
        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let inv = FleetInventory::from_toml_file(&inv_path)
                .map_err(|e| BroomieError::Other(e.to_string()))?;
            let transport = SshStdioFleetTransport::system(Duration::from_secs(inv.timeout_secs));
            run_fleet_status(&inv, &transport, None, tag.as_deref(), &cancel)
                .map_err(|e| BroomieError::Other(e.to_string()))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("run fleet status join error: {e}")))??;
        Self::emit(&events, CoreEvent::FleetStatusReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_run_fleet_proposals(
        &self,
        inventory_path: Option<PathBuf>,
        tag: Option<String>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let inv_path = resolve_fleet_inventory_path(&cfg, &self.paths, inventory_path.as_deref());
        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let inv = FleetInventory::from_toml_file(&inv_path)
                .map_err(|e| BroomieError::Other(e.to_string()))?;
            let transport = SshStdioFleetTransport::system(Duration::from_secs(inv.timeout_secs));
            run_fleet_proposals(&inv, &transport, None, tag.as_deref(), &cancel)
                .map_err(|e| BroomieError::Other(e.to_string()))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("run fleet proposals join error: {e}")))??;
        Self::emit(&events, CoreEvent::FleetProposalsReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_import_fleet_targets(
        &self,
        source: FleetImportSource,
        inventory_path: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let inv_path = resolve_fleet_inventory_path(&cfg, &self.paths, inventory_path.as_deref());
        let default_ssh_cfg = self.paths.home.join(".ssh").join("config");
        let report =
            tokio::task::spawn_blocking(move || -> Result<FleetImportReport, BroomieError> {
                let imported_hosts = match source {
                    FleetImportSource::SshConfig { path } => {
                        let target = path.unwrap_or(default_ssh_cfg);
                        import_ssh_config(&target)
                            .map_err(|e| BroomieError::Other(e.to_string()))?
                    }
                    FleetImportSource::TailscaleStatus { json_path } => {
                        let raw = match json_path {
                            Some(p) => {
                                let bytes =
                                    read_bounded_non_symlink(&p, TAILSCALE_STATUS_MAX_BYTES)?;
                                String::from_utf8(bytes).map_err(|e| {
                                    BroomieError::Other(format!("tailscale JSON not UTF-8: {e}"))
                                })?
                            }
                            None => read_tailscale_status_command()?,
                        };
                        import_tailscale_status_json(&raw)
                            .map_err(|e| BroomieError::Other(e.to_string()))?
                    }
                };

                let mut inv = if inv_path.exists() {
                    FleetInventory::from_toml_file(&inv_path)
                        .map_err(|e| BroomieError::Other(e.to_string()))?
                } else {
                    FleetInventory::default()
                };
                let imported_count = imported_hosts.len();
                let preview = imported_hosts.clone();
                inv.merge_hosts(imported_hosts)
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                inv.validate()
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                let toml_out = inv
                    .to_toml_string()
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                write_file_atomic(&inv_path, toml_out.as_bytes())?;

                Ok(FleetImportReport {
                    inventory_path: inv_path,
                    imported_count,
                    total_hosts: inv.hosts.len(),
                    hosts: preview,
                })
            })
            .await
            .map_err(|e| BroomieError::Other(format!("import fleet targets join error: {e}")))??;
        Self::emit(&events, CoreEvent::FleetTargetsImported(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_sync_community_rule_pack(
        &self,
        source: String,
        pinned_pubkey_hex: Option<String>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(
            move || -> Result<CommunityRulePackSyncReport, BroomieError> {
                let trimmed = source.trim();
                if trimmed.is_empty() {
                    return Err(BroomieError::Other(
                        "community rule pack source cannot be empty".to_string(),
                    ));
                }
                if trimmed.starts_with("http://") {
                    return Err(BroomieError::Other(
                        "insecure http:// URL rejected for community rule pack sync; use https:// or local directory".to_string(),
                    ));
                }

                let (manifest, pack_bytes, sig_text) = if trimmed.starts_with("https://") {
                    #[cfg(feature = "http-client")]
                    {
                        fetch_https_community_pack_bundle(
                            trimmed,
                            &cfg.allowed_private_cidrs,
                            &cancel,
                        )?
                    }
                    #[cfg(not(feature = "http-client"))]
                    {
                        let _ = (&cfg, &cancel);
                        return Err(BroomieError::Other(
                            "remote HTTPS community rule pack sync requires the `http-client` feature"
                                .to_string(),
                        ));
                    }
                } else {
                    load_local_community_pack_bundle(Path::new(trimmed))?
                };

                let pubkey = pinned_pubkey_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_RELEASE_MINISIGN_PUBKEY);

                let verified = manifest
                    .verify_signed_community_rule_pack(&pack_bytes, &sig_text, pubkey)
                    .map_err(|e| BroomieError::Other(e.to_string()))?;

                let installed_path = if dry_run {
                    None
                } else {
                    Some(install_verified_community_pack(&paths, &verified)?)
                };

                Ok(CommunityRulePackSyncReport {
                    manifest: verified.manifest,
                    installed_path,
                    rules_installed: verified.rules.len(),
                    warnings: verified.warnings,
                    dry_run,
                })
            },
        )
        .await
        .map_err(|e| {
            BroomieError::Other(format!("sync community rule pack join error: {e}"))
        })??;

        Self::emit(
            &events,
            CoreEvent::CommunityRulePackSynced(Box::new(report)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_validate_policy_code(
        &self,
        path: PathBuf,
        repo_root: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let report =
            tokio::task::spawn_blocking(move || validate_policy_file(&path, repo_root.as_deref()))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("validate policy code join error: {e}"))
                })?;
        Self::emit(&events, CoreEvent::PolicyCodeValidated(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_diff_policy_code(
        &self,
        path: PathBuf,
        repo_root: Option<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let report = tokio::task::spawn_blocking(move || {
            diff_policy_against_active(&path, repo_root.as_deref(), &cfg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("diff policy code join error: {e}")))??;
        Self::emit(&events, CoreEvent::PolicyCodeDiffed(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_run_ci_clean(
        &self,
        request: CiCleanRequest,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let categories = resolve_ci_categories(&request.categories)?;
        let cfg = self.read_config();
        let ctx = ScanContext {
            profile: &self.profile,
            paths: &self.paths,
            inspector: self.inspector.as_ref(),
            idle_days_threshold: cfg.idle_days,
            excludes: &cfg.excludes,
            whitelist_domains: &cfg.whitelist_domains,
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };
        let filter = ScanFilter {
            categories: Some(categories),
            only_ids: None,
            include_elevation_locked: false,
        };
        let combined_reg = CleanerRegistry::with_builtins(&self.paths)?;
        let items = combined_reg.scan_all(&ctx, &filter, &cancel).await?;

        let guard = self.guard.clone();
        let inspector = Arc::clone(&self.inspector);
        let storage = self.storage.clone();
        let mount_opt = request.target_mount.clone();
        let report = tokio::task::spawn_blocking(move || {
            run_ci_clean_with(
                &request,
                &items,
                || query_mount_free_bytes(mount_opt.as_deref()),
                |item, dry_run| {
                    let mode = if dry_run {
                        DeletionMode::DryRun
                    } else {
                        DeletionMode::Permanent
                    };
                    let summary = guard.execute_clean(
                        std::slice::from_ref(item),
                        mode,
                        false,
                        inspector.as_ref(),
                        storage.as_deref(),
                        &cancel,
                    )?;
                    if summary.failed_count > 0 && summary.succeeded_count == 0 {
                        let reason = summary
                            .outcomes
                            .first()
                            .and_then(|o| o.error.clone())
                            .unwrap_or_else(|| "clean failed".to_string());
                        return Err(BroomieError::Other(reason));
                    }
                    Ok(summary.freed_bytes)
                },
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("run ci-clean join error: {e}")))??;

        Self::emit(&events, CoreEvent::CiCleanCompleted(Box::new(report))).await;
        Ok(())
    }
}
