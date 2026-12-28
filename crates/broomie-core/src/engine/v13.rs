use std::collections::HashMap;
#[cfg(feature = "mutating-engine")]
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

#[cfg(all(test, unix))]
use std::process::{Command, Stdio};

use broomie_analyzer::{
    BatchUninstallItem, FilenameSanitizeOptions, FilenameSanitizeReport, MachineBundle,
    apply_filename_sanitization, execute_batch_uninstall_queue, list_installed_apps,
    plan_batch_uninstall_queue, plan_filename_sanitization, scan_corrupted_videos_and_elf,
    scan_local_pup_threats, verify_machine_bundle_live,
};
use broomie_cleaners::{
    Winapp2ImportOptions, WipeFreeSpaceOptions, transpile_winapp2_ini_with_options,
    verify_and_install_winapp2_pack_with_options,
    verify_sha256_bytes as cleaners_verify_sha256_bytes, wipe_free_space,
};
#[cfg(feature = "mutating-engine")]
use broomie_helper::{HelperClient, LockAccessMode, MAX_LOCK_TARGET_PATHS};
use broomie_monitor::{
    AlertSeverity, DiskForecastReport, HardwareHealthSnapshot, MmdbReader, NetworkAnomalyAlert,
    NetworkTimelineReport, PcapCaptureConfig, PoolHealthReport, ProBalancePassReport,
    ResourceSnapshot, ServicePortCatalog, SmartPredictiveReport, TriggerActionKind,
    TriggerAlertEvent, TriggerEvaluationContext, TriggerMetric, aggregate_processes_by_app,
    build_flow_rollup_records_from_snapshot, build_network_timeline_summary,
    detect_silent_focus_mode, discover_local_mmdb_paths, execute_validated_trigger_hook,
    export_bandwidth_snapshot_to_pcap, inspect_pcap_file, is_local_or_private_ip,
    run_probalance_pass, sample_hardware_health, sample_lan_neighbors, sample_network_interfaces,
    sample_process_network_connections_with_processes, sample_smart_predictive_reports,
    sample_wifi_observations, validate_trigger_hook_target,
};
#[cfg(feature = "mutating-engine")]
use broomie_platform::FileLockHolder;
use broomie_platform::{
    FileLockReport, ProcessInspector, StandardPaths, compute_protected_ancestors,
    inspect_file_locks_userspace, pick_window_target,
};
use broomie_recovery::{
    ConflictPolicy, QUARANTINE_CIPHER_SUITE, QuarantineMetadata, QuarantineRestoreRequest,
    purge_quarantined_file, quarantine_file, restore_quarantined_file,
};
use broomie_storage::{QuarantineEntryRecord, StorageDb, TriggerRuleRecord};
use chrono::Utc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::config::BroomieConfig;
use crate::error::BroomieError;
use crate::events::{AutomationEvent, CoreEvent, DatasetPackKind, DatasetStatusEntry};
use crate::explainer::{ExplainerKind, explain_entity_with_cancel};
use crate::sleep_mode::{list_app_sleep_states, sleep_app, wake_app};
use crate::update::{Sha256Hasher, validate_https_url};

use super::{RealCoreBackend, open_storage_ro_graceful};

pub(crate) const MAX_RETAINED_V13_ALERTS: usize = 256;
const MAX_DATASET_PACK_BYTES: u64 = 256 * 1024 * 1024;
const MAX_BUNDLE_JSON_BYTES: u64 = 16 * 1024 * 1024;
const TRIGGER_HARDWARE_TTL: Duration = Duration::from_secs(60);
const TRIGGER_PUBLIC_IP_TTL: Duration = Duration::from_secs(120);
const PUBLIC_IP_CACHE_HIT_TTL: Duration = Duration::from_secs(300);
const PUBLIC_IP_CACHE_MISS_TTL: Duration = Duration::from_secs(30);
const LATENCY_CACHE_TTL: Duration = Duration::from_secs(30);
const LATENCY_CACHE_MISS_TTL: Duration = Duration::from_secs(30);
const LATENCY_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const NETWORK_USAGE_SAVE_INTERVAL: Duration = Duration::from_secs(60);
const TRIGGER_RULES_CACHE_TTL: Duration = Duration::from_secs(15);
const PERIODIC_WIFI_LAN_ANOMALY_INTERVAL: Duration = Duration::from_secs(60);
const MAX_CACHED_MMDB_PATHS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
struct MmdbFileKey {
    len: u64,
    modified: Option<SystemTime>,
}

struct CachedMmdb {
    key: MmdbFileKey,
    reader: Arc<MmdbReader>,
}

pub(super) fn embedded_service_port_catalog() -> Option<&'static ServicePortCatalog> {
    static CATALOG: OnceLock<Option<ServicePortCatalog>> = OnceLock::new();
    CATALOG
        .get_or_init(|| ServicePortCatalog::embedded().ok())
        .as_ref()
}

pub(super) fn open_mmdb_cached(path: &Path) -> Option<Arc<MmdbReader>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedMmdb>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    open_mmdb_cached_in(cache, path)
}

fn evict_mmdb_cache_path(cache: &Mutex<HashMap<PathBuf, CachedMmdb>>, path: &Path) {
    if let Ok(mut guard) = cache.lock() {
        guard.remove(path);
    }
}

fn open_mmdb_cached_in(
    cache: &Mutex<HashMap<PathBuf, CachedMmdb>>,
    path: &Path,
) -> Option<Arc<MmdbReader>> {
    let Ok(meta) = std::fs::metadata(path) else {
        evict_mmdb_cache_path(cache, path);
        return None;
    };
    if !meta.is_file() {
        evict_mmdb_cache_path(cache, path);
        return None;
    }
    let key = MmdbFileKey {
        len: meta.len(),
        modified: meta.modified().ok(),
    };
    if let Ok(guard) = cache.lock()
        && let Some(entry) = guard.get(path)
        && entry.key == key
    {
        return Some(Arc::clone(&entry.reader));
    }
    let Ok(reader) = MmdbReader::open(path) else {
        evict_mmdb_cache_path(cache, path);
        return None;
    };
    let reader = Arc::new(reader);
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_CACHED_MMDB_PATHS && !guard.contains_key(path) {
            guard.clear();
        }
        guard.insert(
            path.to_path_buf(),
            CachedMmdb {
                key,
                reader: Arc::clone(&reader),
            },
        );
    }
    Some(reader)
}

#[derive(Default)]
pub(crate) struct TriggerTelemetryCache {
    hardware: Option<(Instant, HardwareHealthSnapshot)>,
    smart_reports: Option<(Instant, Vec<SmartPredictiveReport>)>,
    trigger_rules: Option<(Instant, Vec<TriggerRuleRecord>)>,
    trigger_rules_gen: u64,
    pub(super) disk_forecast: Option<(Instant, DiskForecastReport)>,
    pub(super) pool_health: Option<(Instant, PoolHealthReport)>,
    pub(super) wifi_lan_anomaly_probe_at: Option<Instant>,
}

pub(crate) fn should_probe_wifi_lan_anomalies(
    last_probe: Option<Instant>,
    now: Instant,
    min_interval: Duration,
) -> bool {
    last_probe.is_none_or(|prev| now.saturating_duration_since(prev) >= min_interval)
}

pub fn is_lock_related_error_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("ebusy")
        || lower.contains("etxtbsy")
        || lower.contains("error_sharing_violation")
        || lower.contains("error_lock_violation")
        || lower.contains("in use")
        || lower.contains("locked")
        || lower.contains("resource busy")
}

#[cfg(feature = "mutating-engine")]
fn access_mode_label(mode: LockAccessMode) -> String {
    match mode {
        LockAccessMode::Read => "read".to_string(),
        LockAccessMode::Write => "write".to_string(),
        LockAccessMode::ReadWrite => "read-write".to_string(),
        LockAccessMode::AdvisoryLock => "advisory-lock".to_string(),
        LockAccessMode::Unknown => "unknown".to_string(),
    }
}

pub(crate) async fn inspect_locks_merged(
    target_paths: Vec<PathBuf>,
    inspector: Arc<dyn ProcessInspector>,
    helper_opt_in_enabled: bool,
    read_only: bool,
) -> Result<FileLockReport, BroomieError> {
    #[cfg(feature = "mutating-engine")]
    let bounded_paths: Vec<PathBuf> = target_paths
        .into_iter()
        .take(MAX_LOCK_TARGET_PATHS)
        .collect();
    #[cfg(not(feature = "mutating-engine"))]
    let bounded_paths: Vec<PathBuf> = {
        let _ = (helper_opt_in_enabled, read_only);
        target_paths.into_iter().take(256).collect()
    };
    let paths_for_userspace = bounded_paths.clone();
    let inspector_bg = inspector.clone();

    #[cfg_attr(not(feature = "mutating-engine"), allow(unused_mut))]
    let mut report = tokio::task::spawn_blocking(move || {
        inspect_file_locks_userspace(&paths_for_userspace, inspector_bg.as_ref())
            .map_err(|e| BroomieError::Other(e.to_string()))
    })
    .await
    .map_err(|e| BroomieError::Other(format!("inspect file locks join error: {e}")))??;

    #[cfg(feature = "mutating-engine")]
    if helper_opt_in_enabled
        && !read_only
        && !bounded_paths.is_empty()
        && let Ok(client) = HelperClient::from_env()
        && let Ok(Ok(sys_locks)) = tokio::time::timeout(
            Duration::from_millis(400),
            client.inspect_system_locks(bounded_paths),
        )
        .await
    {
        report.used_helper = true;
        let mut seen: HashSet<(u32, PathBuf)> = report
            .holders
            .iter()
            .map(|h| (h.pid, h.matched_path.clone()))
            .collect();
        for lock in sys_locks {
            if seen.insert((lock.pid, lock.path.clone())) {
                report.holders.push(FileLockHolder {
                    pid: lock.pid,
                    process_name: lock.process_name,
                    exe: None,
                    matched_path: lock.path,
                    fd_or_handle: "helper".to_string(),
                    access_mode: access_mode_label(lock.mode),
                    is_elevated_target: true,
                });
            }
        }
    }

    Ok(report)
}

pub async fn maybe_emit_failure_locks(
    failed_operation: &str,
    target_paths: Vec<PathBuf>,
    error_messages: &[&str],
    events: &mpsc::Sender<CoreEvent>,
    inspector: Arc<dyn ProcessInspector>,
    helper_opt_in_enabled: bool,
    read_only: bool,
) {
    if target_paths.is_empty()
        || !error_messages
            .iter()
            .any(|msg| is_lock_related_error_message(msg))
    {
        return;
    }

    match inspect_locks_merged(
        target_paths.clone(),
        inspector,
        helper_opt_in_enabled,
        read_only,
    )
    .await
    {
        Ok(lock_report) => {
            RealCoreBackend::emit(
                events,
                CoreEvent::FileLocksDetectedForFailure {
                    failed_operation: failed_operation.to_string(),
                    target_paths,
                    lock_report: Box::new(lock_report),
                },
            )
            .await;
        }
        Err(err) => {
            tracing::debug!(
                %err,
                failed_operation,
                "auto-locksmith inspection after failure failed"
            );
        }
    }
}

fn push_retained_bounded<T>(buf: &mut Vec<T>, item: T) {
    if buf.len() >= MAX_RETAINED_V13_ALERTS {
        let excess = buf.len() + 1 - MAX_RETAINED_V13_ALERTS;
        buf.drain(..excess);
    }
    buf.push(item);
}

pub(super) fn resolve_mmdb_paths(
    cfg: &BroomieConfig,
    paths: &StandardPaths,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let data_sub = paths.data_dir.join("data");
    let (mut country, mut asn) = discover_local_mmdb_paths(&data_sub);
    if country.is_none() || asn.is_none() {
        let (c2, a2) = discover_local_mmdb_paths(&paths.data_dir);
        if country.is_none() {
            country = c2;
        }
        if asn.is_none() {
            asn = a2;
        }
    }
    if let Some(ref custom) = cfg.geoip_mmdb_path
        && custom.is_file()
    {
        country = Some(custom.clone());
    }
    (country, asn)
}

fn dataset_filename(kind: DatasetPackKind) -> &'static str {
    match kind {
        DatasetPackKind::GeoIpCountryMmdb => "GeoLite2-Country.mmdb",
        DatasetPackKind::GeoIpAsnMmdb => "GeoLite2-ASN.mmdb",
        DatasetPackKind::Winapp2Ini => "Winapp2.ini",
        DatasetPackKind::NsrlBloomFilter => "nsrl_bloom.bin",
        DatasetPackKind::PupSignatures => broomie_analyzer::PUP_SIGNATURE_PACK_FILENAME,
        DatasetPackKind::HomebrewCaskZap => broomie_analyzer::HOMEBREW_CASK_ZAP_PACK_FILENAME,
    }
}

fn dataset_display_name(kind: DatasetPackKind) -> &'static str {
    match kind {
        DatasetPackKind::GeoIpCountryMmdb => "GeoIP Country/City MMDB",
        DatasetPackKind::GeoIpAsnMmdb => "GeoIP ASN MMDB",
        DatasetPackKind::Winapp2Ini => "Winapp2.ini Community Cleaner Pack",
        DatasetPackKind::NsrlBloomFilter => "NSRL Bloom Filter (nsrl_bloom.bin)",
        DatasetPackKind::PupSignatures => "Offline PUP / Adware Signatures Pack",
        DatasetPackKind::HomebrewCaskZap => "Homebrew Cask zap App Blueprints",
    }
}

pub(crate) fn list_dataset_statuses(
    paths: &StandardPaths,
    cfg: &BroomieConfig,
) -> Vec<DatasetStatusEntry> {
    let data_dir = paths.data_dir.join("data");
    [
        DatasetPackKind::GeoIpCountryMmdb,
        DatasetPackKind::GeoIpAsnMmdb,
        DatasetPackKind::Winapp2Ini,
        DatasetPackKind::NsrlBloomFilter,
        DatasetPackKind::HomebrewCaskZap,
        DatasetPackKind::PupSignatures,
    ]
    .into_iter()
    .map(|kind| {
        let default_path = data_dir.join(dataset_filename(kind));
        let candidate = match kind {
            DatasetPackKind::GeoIpCountryMmdb => cfg
                .geoip_mmdb_path
                .as_ref()
                .filter(|p| p.is_file())
                .cloned()
                .unwrap_or(default_path),
            DatasetPackKind::Winapp2Ini => cfg
                .winapp2_ini_path
                .as_ref()
                .filter(|p| p.is_file())
                .cloned()
                .unwrap_or(default_path),
            DatasetPackKind::NsrlBloomFilter => cfg
                .nsrl_bloom_path
                .as_ref()
                .filter(|p| p.is_file())
                .cloned()
                .unwrap_or(default_path),
            DatasetPackKind::GeoIpAsnMmdb
            | DatasetPackKind::PupSignatures
            | DatasetPackKind::HomebrewCaskZap => default_path,
        };
        let meta = std::fs::symlink_metadata(&candidate).ok();
        let installed = meta
            .as_ref()
            .is_some_and(|m| !m.file_type().is_symlink() && m.is_file());
        let (size_bytes, sha256) = if installed {
            let len = meta.as_ref().map(|m| m.len());
            let hash = broomie_platform::sha256_file_hex(&candidate, MAX_DATASET_PACK_BYTES);
            (len, hash)
        } else {
            (None, None)
        };
        DatasetStatusEntry {
            kind,
            name: dataset_display_name(kind).to_string(),
            installed,
            path: installed.then_some(candidate),
            size_bytes,
            sha256,
            note: (!installed)
                .then(|| "Not installed; install opt-in via InstallDatasetPack".to_string()),
        }
    })
    .collect()
}

fn validate_sha256_hex_format(expected: &str) -> Result<String, BroomieError> {
    let trimmed = expected.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BroomieError::Other(
            "expected_sha256 must be a 64-character lowercase/uppercase hex digest".to_string(),
        ));
    }
    Ok(trimmed)
}

fn ensure_safe_data_subdir(paths: &StandardPaths) -> Result<PathBuf, BroomieError> {
    let data_subdir = paths.data_dir.join("data");
    if let Ok(meta) = std::fs::symlink_metadata(&data_subdir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(BroomieError::Other(format!(
                "refusing dataset write into symlinked or non-directory '{}'",
                data_subdir.display()
            )));
        }
    } else {
        std::fs::create_dir_all(&data_subdir)?;
    }
    Ok(data_subdir)
}

fn install_staged_dataset_file(
    paths: &StandardPaths,
    data_dir: &Path,
    kind: DatasetPackKind,
    staged: tempfile::NamedTempFile,
    byte_len: u64,
    expected_norm: Option<&str>,
    winapp2_trim_installed: bool,
) -> Result<(), BroomieError> {
    match kind {
        DatasetPackKind::Winapp2Ini => {
            const MAX_WINAPP2_INI_BYTES: u64 = 16 * 1024 * 1024;
            if byte_len > MAX_WINAPP2_INI_BYTES {
                return Err(BroomieError::Other(format!(
                    "Winapp2.ini exceeds {} MiB limit",
                    MAX_WINAPP2_INI_BYTES / (1024 * 1024)
                )));
            }
            let text = std::fs::read_to_string(staged.path()).map_err(|e| {
                BroomieError::Other(format!("Winapp2.ini must be valid UTF-8: {e}"))
            })?;
            let opts = Winapp2ImportOptions {
                trim_installed: winapp2_trim_installed,
            };
            verify_and_install_winapp2_pack_with_options(
                paths,
                &text,
                expected_norm,
                false,
                &opts,
            )?;
        }
        DatasetPackKind::PupSignatures => {
            const MAX_PUP_PACK_BYTES: u64 = 2 * 1024 * 1024;
            if byte_len > MAX_PUP_PACK_BYTES {
                return Err(BroomieError::Other(format!(
                    "PUP signature pack exceeds {} MiB limit",
                    MAX_PUP_PACK_BYTES / (1024 * 1024)
                )));
            }
            let text = std::fs::read_to_string(staged.path()).map_err(|e| {
                BroomieError::Other(format!("PUP signature pack must be valid UTF-8: {e}"))
            })?;
            broomie_analyzer::validate_pup_signature_pack(&text)
                .map_err(|e| BroomieError::Other(format!("PUP signature pack invalid: {e}")))?;
            let dest = data_dir.join(dataset_filename(kind));
            if let Ok(meta) = std::fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                return Err(BroomieError::Other(format!(
                    "refusing to overwrite symlinked dataset '{}'",
                    dest.display()
                )));
            }
            staged.as_file().sync_all()?;
            staged
                .persist(&dest)
                .map_err(|e| BroomieError::Io(e.error))?;
        }
        DatasetPackKind::HomebrewCaskZap => {
            const MAX_HOMEBREW_ZAP_BYTES: u64 = 16 * 1024 * 1024;
            if byte_len > MAX_HOMEBREW_ZAP_BYTES {
                return Err(BroomieError::Other(format!(
                    "Homebrew Cask zap pack exceeds {} MiB limit",
                    MAX_HOMEBREW_ZAP_BYTES / (1024 * 1024)
                )));
            }
            let text = std::fs::read_to_string(staged.path()).map_err(|e| {
                BroomieError::Other(format!("Homebrew Cask zap pack must be valid UTF-8: {e}"))
            })?;
            let trimmed = text.trim_start();
            let validated_toml = if trimmed.starts_with('[') || trimmed.starts_with('{') {
                let compiled = crate::homebrew_zap::compile_homebrew_casks_json(&text, paths)?;
                if compiled.blueprints.is_empty() {
                    return Err(BroomieError::Other(
                        "Homebrew Cask zap JSON yielded zero safe blueprints".to_string(),
                    ));
                }
                compiled.generated_toml
            } else {
                let entries =
                    crate::homebrew_zap::validate_homebrew_zap_blueprints_toml(&text, paths)?;
                crate::homebrew_zap::serialize_blueprints_toml(&entries)?
            };
            let dest = data_dir.join(dataset_filename(kind));
            if let Ok(meta) = std::fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                return Err(BroomieError::Other(format!(
                    "refusing to overwrite symlinked dataset '{}'",
                    dest.display()
                )));
            }
            let mut out_staged = tempfile::Builder::new()
                .prefix(".homebrew-zap-staging-")
                .tempfile_in(data_dir)?;
            std::io::Write::write_all(out_staged.as_file_mut(), validated_toml.as_bytes())?;
            out_staged.as_file().sync_all()?;
            out_staged
                .persist(&dest)
                .map_err(|e| BroomieError::Io(e.error))?;
        }
        DatasetPackKind::GeoIpCountryMmdb | DatasetPackKind::GeoIpAsnMmdb => {
            let dest = data_dir.join(dataset_filename(kind));
            if let Ok(meta) = std::fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                return Err(BroomieError::Other(format!(
                    "refusing to overwrite symlinked dataset '{}'",
                    dest.display()
                )));
            }
            staged.as_file().sync_all()?;
            staged
                .persist(&dest)
                .map_err(|e| BroomieError::Io(e.error))?;
            if let Err(err) = MmdbReader::open(&dest) {
                drop(std::fs::remove_file(&dest));
                return Err(BroomieError::Other(format!(
                    "installed MMDB failed validation and was removed: {err}"
                )));
            }
        }
        DatasetPackKind::NsrlBloomFilter => {
            let dest = data_dir.join(dataset_filename(kind));
            if let Ok(meta) = std::fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                return Err(BroomieError::Other(format!(
                    "refusing to overwrite symlinked dataset '{}'",
                    dest.display()
                )));
            }
            staged.as_file().sync_all()?;
            staged
                .persist(&dest)
                .map_err(|e| BroomieError::Io(e.error))?;
            if let Err(err) = broomie_recovery::NsrlBloomFilter::load_from_path(&dest) {
                drop(std::fs::remove_file(&dest));
                return Err(BroomieError::Other(format!(
                    "installed NSRL Bloom filter failed validation and was removed: {err}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "http-client")]
fn build_dataset_http_options(url: &str) -> broomie_platform::http::HttpRequestOptions {
    let mut opts = broomie_platform::http::HttpRequestOptions::get(url.trim());
    opts.timeout = Duration::from_secs(60);
    opts.connect_timeout = Some(Duration::from_secs(10));
    opts.max_response_bytes = MAX_DATASET_PACK_BYTES;
    opts.max_redirects = 5;
    opts.https_only = true;
    opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
    opts
}

struct DatasetHashingWriter<'a, W: std::io::Write> {
    inner: &'a mut W,
    hasher: Sha256Hasher,
    bytes: u64,
}

impl<W: std::io::Write> std::io::Write for DatasetHashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes = self.bytes.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn stream_local_dataset_hashing<W: std::io::Write>(
    src_path: &Path,
    dest: &mut W,
) -> Result<(u64, String), BroomieError> {
    use std::io::Read;

    let meta = std::fs::symlink_metadata(src_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_DATASET_PACK_BYTES {
        return Err(BroomieError::Other(format!(
            "invalid local dataset file '{}'",
            src_path.display()
        )));
    }
    let mut file = std::fs::File::open(src_path)?;
    let mut writer = DatasetHashingWriter {
        inner: dest,
        hasher: Sha256Hasher::new(),
        bytes: 0,
    };
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.bytes.saturating_add(n as u64) > MAX_DATASET_PACK_BYTES {
                    return Err(BroomieError::Other(format!(
                        "local dataset exceeds {} MiB safety limit",
                        MAX_DATASET_PACK_BYTES / (1024 * 1024)
                    )));
                }
                std::io::Write::write_all(&mut writer, &buf[..n])?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(BroomieError::Io(err)),
        }
    }
    std::io::Write::flush(&mut writer)?;
    if writer.bytes == 0 {
        return Err(BroomieError::Other(
            "local dataset file returned empty body".to_string(),
        ));
    }
    Ok((writer.bytes, writer.hasher.finalize_hex()))
}

fn stream_dataset_http_hashing<W: std::io::Write>(
    url: &str,
    dest: &mut W,
    cancel: &CancellationToken,
) -> Result<(u64, String), BroomieError> {
    validate_https_url(url, "dataset pack")?;
    #[cfg(not(feature = "http-client"))]
    {
        let _ = (dest, cancel);
        Err(BroomieError::Other(
            "http-client feature is disabled in read-only build".to_string(),
        ))
    }
    #[cfg(feature = "http-client")]
    {
        let opts = build_dataset_http_options(url);
        let mut writer = DatasetHashingWriter {
            inner: dest,
            hasher: Sha256Hasher::new(),
            bytes: 0,
        };
        let summary = broomie_platform::http::stream_to_writer(&opts, &mut writer, cancel)
            .map_err(|err| match err {
                broomie_platform::http::HttpClientError::Cancelled => BroomieError::Cancelled,
                broomie_platform::http::HttpClientError::Io(io_err) => BroomieError::Io(io_err),
                other => BroomieError::Other(format!("dataset download failed: {other}")),
            })?;
        if summary.bytes_written == 0 {
            return Err(BroomieError::Other(
                "dataset download returned empty body".to_string(),
            ));
        }
        Ok((summary.bytes_written, writer.hasher.finalize_hex()))
    }
}

// Only the `sh`-driven tests build a child to read from; Windows has no equivalent fixture.
#[cfg(all(test, unix))]
pub(crate) fn read_bounded_child_stdout(
    mut child: std::process::Child,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, BroomieError> {
    use std::io::Read;

    let Some(stdout) = child.stdout.take() else {
        drop(child.kill());
        drop(child.wait());
        return Err(BroomieError::Other(format!(
            "{label} child stdout pipe was not captured"
        )));
    };
    let stderr = child.stderr.take();
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(err_pipe) = stderr {
            drop(err_pipe.take(64 * 1024).read_to_end(&mut buf));
        }
        buf
    });

    let mut limited = stdout.take(max_bytes.saturating_add(1));
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    let mut read_err: Option<std::io::Error> = None;
    loop {
        match limited.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if (out.len() as u64) > max_bytes {
                    drop(limited);
                    drop(child.kill());
                    drop(child.wait());
                    drop(stderr_handle.join());
                    return Err(BroomieError::Other(format!(
                        "{label} exceeds {} MiB safety limit",
                        max_bytes / (1024 * 1024)
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                read_err = Some(err);
                break;
            }
        }
    }
    drop(limited);

    if let Some(err) = read_err {
        drop(child.kill());
        drop(child.wait());
        drop(stderr_handle.join());
        return Err(BroomieError::Other(format!(
            "failed reading {label} stream: {err}"
        )));
    }

    let status = child.wait().map_err(|err| {
        BroomieError::Other(format!("failed waiting for {label} child process: {err}"))
    })?;
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(BroomieError::Other(format!(
            "{label} failed (status {status}): {}",
            stderr.trim()
        )));
    }
    if out.is_empty() {
        return Err(BroomieError::Other(format!("{label} returned empty body")));
    }
    Ok(out)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_lsappinfo_pid(stdout: &str) -> Option<u32> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((_, rhs)) = trimmed.split_once('=')
            && let Ok(pid) = rhs.trim().trim_matches('"').parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
        if let Ok(pid) = trimmed.parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

fn probalance_foreground_pid(inspector: &dyn ProcessInspector) -> Option<u32> {
    #[cfg(target_os = "windows")]
    {
        let _ = inspector;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetForegroundWindow, GetWindowThreadProcessId,
        };
        // SAFETY: `GetForegroundWindow` returns the current foreground window handle or null.
        let fg = unsafe { GetForegroundWindow() };
        if fg.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        // SAFETY: `fg` is non-null and `pid` is a valid stack out-pointer.
        unsafe {
            GetWindowThreadProcessId(fg, &mut pid);
        }
        (pid > 0).then_some(pid)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = inspector;
        // Query LaunchServices directly via `lsappinfo` rather than spawning `osascript`
        // (System Events) every 5s, avoiding TCC Automation prompts and AppleEvents overhead.
        let front = broomie_platform::run_command_bounded(
            "/usr/bin/lsappinfo",
            &["front"],
            &[],
            Duration::from_millis(750),
            4096,
        )
        .ok()?;
        if !front.status.success() {
            return None;
        }
        let asn = String::from_utf8_lossy(&front.stdout).trim().to_string();
        if asn.is_empty() {
            return None;
        }
        let info = broomie_platform::run_command_bounded(
            "/usr/bin/lsappinfo",
            &["info", "-only", "pid", &asn],
            &[],
            Duration::from_millis(750),
            4096,
        )
        .ok()?;
        if !info.status.success() {
            return None;
        }
        parse_lsappinfo_pid(&String::from_utf8_lossy(&info.stdout))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        pick_window_target(inspector).ok().flatten().map(|w| w.pid)
    }
}

impl RealCoreBackend {
    pub(super) fn open_ro_storage(&self) -> Result<Option<Arc<StorageDb>>, BroomieError> {
        if let Some(ref db) = self.storage {
            return Ok(Some(Arc::clone(db)));
        }
        Ok(open_storage_ro_graceful(
            &self.paths.broomie_telemetry_db(),
            Some(&self.storage_newer_schema_blocked),
        )?
        .map(Arc::new))
    }

    fn require_rw_storage(&self) -> Result<Arc<StorageDb>, BroomieError> {
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "writable database operations are disabled in read-only mode".to_string(),
            ));
        }
        self.storage.as_ref().map(Arc::clone).ok_or_else(|| {
            BroomieError::Other("telemetry database is unavailable for writing".to_string())
        })
    }

    pub(super) async fn cmd_inspect_file_locks(
        &self,
        target_paths: Vec<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let helper_opt_in = self.with_config(|c| c.helper_opt_in_enabled);
        let report = inspect_locks_merged(
            target_paths,
            self.inspector.clone(),
            helper_opt_in,
            self.read_only,
        )
        .await?;
        Self::emit(&events, CoreEvent::FileLocksReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_sample_aggregated_apps(
        &self,
        include_background_services: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let inspector = self.inspector.clone();
        let groups = tokio::task::spawn_blocking(move || {
            let procs = inspector
                .list_processes()
                .map_err(|e| BroomieError::Other(e.to_string()))?;
            Ok::<_, BroomieError>(aggregate_processes_by_app(
                &procs,
                None,
                None,
                include_background_services,
            ))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("sample aggregated apps join error: {e}")))??;
        Self::emit(&events, CoreEvent::AggregatedAppsReady(groups)).await;
        Ok(())
    }

    fn snapshot_trigger_rules_gen(&self) -> Option<u64> {
        self.trigger_telemetry_cache
            .lock()
            .ok()
            .map(|guard| guard.trigger_rules_gen)
    }

    fn store_cached_trigger_rules_if_gen(&self, expected_gen: u64, rules: &[TriggerRuleRecord]) {
        if let Ok(mut guard) = self.trigger_telemetry_cache.lock()
            && guard.trigger_rules_gen == expected_gen
        {
            guard.trigger_rules = Some((Instant::now(), rules.to_vec()));
        }
    }

    fn begin_trigger_rules_mutation(&self) -> Option<u64> {
        self.trigger_telemetry_cache.lock().ok().map(|mut guard| {
            guard.trigger_rules_gen = guard.trigger_rules_gen.wrapping_add(1);
            guard.trigger_rules = None;
            guard.trigger_rules_gen
        })
    }

    fn finish_trigger_rules_mutation(&self, started_gen: Option<u64>, rules: &[TriggerRuleRecord]) {
        if let Ok(mut guard) = self.trigger_telemetry_cache.lock() {
            let uncontended = started_gen.is_some_and(|g| guard.trigger_rules_gen == g);
            guard.trigger_rules_gen = guard.trigger_rules_gen.wrapping_add(1);
            if uncontended {
                guard.trigger_rules = Some((Instant::now(), rules.to_vec()));
            } else {
                guard.trigger_rules = None;
            }
        }
    }

    fn invalidate_cached_trigger_rules(&self) {
        if let Ok(mut guard) = self.trigger_telemetry_cache.lock() {
            guard.trigger_rules_gen = guard.trigger_rules_gen.wrapping_add(1);
            guard.trigger_rules = None;
        }
    }

    /// Returns cached trigger rules within `TRIGGER_RULES_CACHE_TTL`, refreshing from SQLite
    /// when cold or invalidated by trigger CRUD operations.
    pub(crate) async fn cached_trigger_rules(
        &self,
    ) -> Result<Vec<TriggerRuleRecord>, BroomieError> {
        let read_gen = {
            let guard = self.trigger_telemetry_cache.lock().ok();
            if let Some(ref g) = guard
                && let Some((ts, ref rules)) = g.trigger_rules
                && ts.elapsed() < TRIGGER_RULES_CACHE_TTL
            {
                return Ok(rules.clone());
            }
            guard.map(|g| g.trigger_rules_gen)
        };
        let storage = self.open_ro_storage()?;
        let rules = match storage.as_ref() {
            Some(db) => {
                let db_clone = Arc::clone(db);
                tokio::task::spawn_blocking(move || db_clone.list_trigger_rules())
                    .await
                    .map_err(|e| {
                        BroomieError::Other(format!("list trigger rules join error: {e}"))
                    })??
            }
            None => Vec::new(),
        };
        if let Some(expected_gen) = read_gen {
            self.store_cached_trigger_rules_if_gen(expected_gen, &rules);
        }
        Ok(rules)
    }

    pub(super) async fn cmd_list_trigger_rules(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let read_gen = self.snapshot_trigger_rules_gen();
        let storage = self.open_ro_storage()?;
        let rules = match storage {
            Some(db) => tokio::task::spawn_blocking(move || db.list_trigger_rules())
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("list trigger rules join error: {e}"))
                })??,
            None => Vec::new(),
        };
        if let Some(expected_gen) = read_gen {
            self.store_cached_trigger_rules_if_gen(expected_gen, &rules);
        }
        Self::emit(&events, CoreEvent::TriggerRulesReady(rules)).await;
        Ok(())
    }

    pub(super) async fn cmd_upsert_trigger_rule(
        &self,
        rule: TriggerRuleRecord,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if rule.action_kind.eq_ignore_ascii_case("hook")
            && let Some(ref target) = rule.action_target
        {
            validate_trigger_hook_target(target)
                .map_err(|e| BroomieError::Other(format!("invalid trigger hook: {e}")))?;
        } else if rule.action_kind.eq_ignore_ascii_case("webhook")
            && let Some(ref target) = rule.action_target
        {
            validate_trigger_webhook_url(target)?;
        }
        let db = self.require_rw_storage()?;
        let mutation_gen = self.begin_trigger_rules_mutation();
        let rules =
            tokio::task::spawn_blocking(move || -> Result<Vec<TriggerRuleRecord>, BroomieError> {
                db.upsert_trigger_rule(&rule)?;
                Ok(db.list_trigger_rules()?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("upsert trigger rule join error: {e}")))??;
        self.finish_trigger_rules_mutation(mutation_gen, &rules);
        Self::emit(&events, CoreEvent::TriggerRulesReady(rules)).await;
        Ok(())
    }

    pub(super) async fn cmd_delete_trigger_rule(
        &self,
        id: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let db = self.require_rw_storage()?;
        let mutation_gen = self.begin_trigger_rules_mutation();
        let rules =
            tokio::task::spawn_blocking(move || -> Result<Vec<TriggerRuleRecord>, BroomieError> {
                db.delete_trigger_rule(&id)?;
                Ok(db.list_trigger_rules()?)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("delete trigger rule join error: {e}")))??;
        self.finish_trigger_rules_mutation(mutation_gen, &rules);
        Self::emit(&events, CoreEvent::TriggerRulesReady(rules)).await;
        Ok(())
    }

    async fn cached_or_sample_hardware(&self) -> Option<HardwareHealthSnapshot> {
        if let Ok(guard) = self.trigger_telemetry_cache.lock()
            && let Some((ts, ref snap)) = guard.hardware
            && ts.elapsed() < TRIGGER_HARDWARE_TTL
        {
            return Some(snap.clone());
        }
        let snap = tokio::task::spawn_blocking(sample_hardware_health)
            .await
            .ok()?;
        if let Ok(mut guard) = self.trigger_telemetry_cache.lock() {
            guard.hardware = Some((Instant::now(), snap.clone()));
        }
        Some(snap)
    }

    async fn cached_or_sample_smart_reports(&self) -> Vec<SmartPredictiveReport> {
        if let Ok(guard) = self.trigger_telemetry_cache.lock()
            && let Some((ts, ref reports)) = guard.smart_reports
            && ts.elapsed() < TRIGGER_HARDWARE_TTL
        {
            return reports.clone();
        }
        let reports = tokio::task::spawn_blocking(sample_smart_predictive_reports)
            .await
            .unwrap_or_default();
        if let Ok(mut guard) = self.trigger_telemetry_cache.lock() {
            guard.smart_reports = Some((Instant::now(), reports.clone()));
        }
        reports
    }

    async fn cached_or_fetch_public_ip(&self) -> Option<String> {
        if let Some((ip, _sampled_at, fetched_at)) = self
            .public_ip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            let ttl = if ip.is_some() {
                TRIGGER_PUBLIC_IP_TTL
            } else {
                PUBLIC_IP_CACHE_MISS_TTL
            };
            if fetched_at.elapsed() < ttl {
                return ip;
            }
        }
        let started_at = Utc::now();
        let ip = tokio::task::spawn_blocking(fetch_public_ip_https_sync)
            .await
            .ok()
            .flatten();
        let mut guard = self
            .public_ip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .as_ref()
            .is_none_or(|(_, existing_ts, _)| *existing_ts <= started_at)
        {
            *guard = Some((ip.clone(), Utc::now(), Instant::now()));
        }
        ip
    }

    pub(crate) async fn evaluate_triggers_with_snapshots(
        &self,
        resources: &ResourceSnapshot,
        hardware: Option<&HardwareHealthSnapshot>,
    ) -> Result<Vec<TriggerAlertEvent>, BroomieError> {
        let read_gen = self.snapshot_trigger_rules_gen();
        let storage = self.open_ro_storage()?;
        let rules = match storage.as_ref() {
            Some(db) => {
                let db_clone = Arc::clone(db);
                tokio::task::spawn_blocking(move || db_clone.list_trigger_rules())
                    .await
                    .map_err(|e| {
                        BroomieError::Other(format!("list trigger rules join error: {e}"))
                    })??
            }
            None => Vec::new(),
        };
        if let Some(expected_gen) = read_gen {
            self.store_cached_trigger_rules_if_gen(expected_gen, &rules);
        }
        self.evaluate_triggers_with_rules(resources, hardware, &rules, storage)
            .await
    }

    async fn evaluate_triggers_with_rules(
        &self,
        resources: &ResourceSnapshot,
        hardware: Option<&HardwareHealthSnapshot>,
        rules: &[TriggerRuleRecord],
        storage: Option<Arc<StorageDb>>,
    ) -> Result<Vec<TriggerAlertEvent>, BroomieError> {
        if rules.is_empty() {
            return Ok(Vec::new());
        }
        let public_ip_trigger_opt_in = self.with_config(|c| c.public_ip_trigger_opt_in);

        let enabled_metrics: Vec<TriggerMetric> = rules
            .iter()
            .filter(|r| r.enabled)
            .filter_map(|r| TriggerMetric::from_str_id(&r.metric))
            .collect();
        if enabled_metrics.is_empty() {
            return Ok(Vec::new());
        }

        let needs_hardware = hardware.is_none()
            && enabled_metrics.iter().any(|m| {
                matches!(
                    m,
                    TriggerMetric::NvmeTempCelsius
                        | TriggerMetric::CpuTempCelsius
                        | TriggerMetric::BatteryPercent
                        | TriggerMetric::SmartDegraded
                )
            });
        let needs_smart = enabled_metrics
            .iter()
            .any(|m| matches!(m, TriggerMetric::SmartDegraded));
        let needs_public_ip = public_ip_trigger_opt_in
            && enabled_metrics
                .iter()
                .any(|m| matches!(m, TriggerMetric::PublicIpChanged));
        let needs_disk_forecast = enabled_metrics
            .iter()
            .any(|m| matches!(m, TriggerMetric::DiskDaysRemaining));
        let needs_idle_llm_vram = enabled_metrics
            .iter()
            .any(|m| matches!(m, TriggerMetric::IdleLlmVramPressurePercent));

        let owned_hardware = if needs_hardware {
            self.cached_or_sample_hardware().await
        } else {
            None
        };
        let hw_ref = hardware.or(owned_hardware.as_ref());
        let smart_reports = if needs_smart {
            self.cached_or_sample_smart_reports().await
        } else {
            Vec::new()
        };
        let public_ip = if needs_public_ip {
            self.cached_or_fetch_public_ip().await
        } else {
            None
        };
        let disk_forecast = if needs_disk_forecast {
            let storage_clone = match storage {
                Some(db) => Some(db),
                None => self.open_ro_storage()?,
            };
            let cache_clone = Arc::clone(&self.trigger_telemetry_cache);
            tokio::task::spawn_blocking(move || {
                super::m4::cached_disk_forecast_from_parts(storage_clone.as_deref(), &cache_clone)
            })
            .await
            .ok()
            .and_then(Result::ok)
        } else {
            None
        };

        let idle_llm_probe = if needs_idle_llm_vram {
            let inspector = self.inspector.clone();
            tokio::task::spawn_blocking(move || {
                let sensors = broomie_monitor::sample_deep_sensors(inspector.as_ref());
                let llm_snap = broomie_monitor::inspect_live_local_llms(Some(&sensors));
                (llm_snap, sensors)
            })
            .await
            .ok()
        } else {
            None
        };

        let now = Utc::now();
        let mut ctx =
            TriggerEvaluationContext::from_snapshots(resources, hw_ref, &smart_reports, now);
        ctx.public_ip_opt_in = public_ip_trigger_opt_in;
        ctx.public_ip = public_ip;
        if let Some(ref forecast) = disk_forecast {
            ctx = ctx.with_disk_forecast(forecast);
        }
        if let Some((ref llm_snap, ref sensors)) = idle_llm_probe {
            ctx = ctx.with_local_llm_snapshot(llm_snap, Some(sensors), 60);
        }

        let fired = {
            let mut eval = self
                .trigger_evaluator
                .lock()
                .map_err(|_| BroomieError::Other("trigger evaluator mutex poisoned".to_string()))?;
            eval.evaluate(rules, &ctx)
        };

        if !fired.is_empty() && !self.read_only {
            if let Some(db) = self.storage.as_ref().map(Arc::clone) {
                let fired_ids: Vec<(String, i64)> = fired
                    .iter()
                    .map(|a| (a.rule_id.clone(), a.triggered_at.timestamp_millis()))
                    .collect();
                drop(
                    tokio::task::spawn_blocking(move || {
                        for (rule_id, ts_ms) in fired_ids {
                            if let Err(err) = db.mark_trigger_rule_fired(&rule_id, ts_ms) {
                                tracing::debug!(
                                    rule_id = %rule_id,
                                    %err,
                                    "failed to record trigger rule fired timestamp"
                                );
                            }
                        }
                    })
                    .await,
                );
                self.invalidate_cached_trigger_rules();
            }
            self.dispatch_fired_trigger_alerts(&fired).await;
        }

        Ok(fired)
    }

    fn record_pending_trigger_alerts(&self, fired: &[TriggerAlertEvent]) {
        if !fired.is_empty()
            && let Ok(mut pending) = self.pending_trigger_alerts.lock()
        {
            for alert in fired {
                if !pending.iter().any(|existing| existing.id == alert.id) {
                    push_retained_bounded(&mut pending, alert.clone());
                }
            }
        }
    }

    /// Periodic background tick called by `DaemonServer` (every 5s) over warm snapshots.
    pub async fn run_v13_trigger_tick(
        &self,
        resources: &ResourceSnapshot,
        hardware: Option<&HardwareHealthSnapshot>,
    ) -> Result<Vec<TriggerAlertEvent>, BroomieError> {
        let fired = self
            .evaluate_triggers_with_snapshots(resources, hardware)
            .await?;
        self.record_pending_trigger_alerts(&fired);
        Ok(fired)
    }

    /// Variant of [`Self::run_v13_trigger_tick`] reusing pre-loaded trigger rules to avoid
    /// redundant SQLite queries inside the 5s daemon loop.
    pub(crate) async fn run_v13_trigger_tick_with_rules(
        &self,
        resources: &ResourceSnapshot,
        hardware: Option<&HardwareHealthSnapshot>,
        rules: &[TriggerRuleRecord],
    ) -> Result<Vec<TriggerAlertEvent>, BroomieError> {
        let fired = self
            .evaluate_triggers_with_rules(resources, hardware, rules, None)
            .await?;
        self.record_pending_trigger_alerts(&fired);
        Ok(fired)
    }

    pub(super) async fn cmd_evaluate_triggers_now(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let resources = self.sample_resources_snapshot().await?;
        let newly_fired = self
            .evaluate_triggers_with_snapshots(&resources, None)
            .await?;

        let mut combined = {
            let mut pending = self.pending_trigger_alerts.lock().map_err(|_| {
                BroomieError::Other("pending trigger alerts mutex poisoned".to_string())
            })?;
            std::mem::take(&mut *pending)
        };
        for alert in newly_fired {
            if !combined.iter().any(|existing| existing.id == alert.id) {
                combined.push(alert);
            }
        }

        let timeline_events: Vec<AutomationEvent> = combined
            .iter()
            .map(|alert| AutomationEvent {
                timestamp: alert.triggered_at,
                kind: "trigger".to_string(),
                title: alert.rule_name.clone(),
                detail: alert.detail.clone(),
                severity: AlertSeverity::Warning,
            })
            .collect();
        Self::emit(&events, CoreEvent::TriggersEvaluated(combined)).await;
        for ev in timeline_events {
            Self::emit(&events, CoreEvent::AutomationEventRecorded(ev)).await;
        }
        Ok(())
    }

    pub(super) async fn cmd_sleep_app(
        &self,
        app_id: String,
        display_name: String,
        pids: Vec<u32>,
        unit_names: Vec<String>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let db = self.require_rw_storage()?;
        let inspector = self.inspector.clone();
        let signaler = self.signaler.clone();
        let record = tokio::task::spawn_blocking(move || {
            sleep_app(
                &db,
                inspector.as_ref(),
                signaler.as_ref(),
                &app_id,
                &display_name,
                &pids,
                &unit_names,
                dry_run,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("sleep app join error: {e}")))??;
        let timeline_event = (!dry_run).then(|| AutomationEvent {
            timestamp: Utc::now(),
            kind: "app_sleep".to_string(),
            title: record.display_name.clone(),
            detail: format!("App Sleep: {}", record.state),
            severity: AlertSeverity::Info,
        });
        Self::emit(&events, CoreEvent::AppSleepUpdated(Box::new(record))).await;
        if let Some(ev) = timeline_event {
            Self::emit(&events, CoreEvent::AutomationEventRecorded(ev)).await;
        }
        Ok(())
    }

    pub(super) async fn cmd_wake_app(
        &self,
        app_id: String,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let db = self.require_rw_storage()?;
        let inspector = self.inspector.clone();
        let signaler = self.signaler.clone();
        let record = tokio::task::spawn_blocking(move || {
            wake_app(&db, inspector.as_ref(), signaler.as_ref(), &app_id, dry_run)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("wake app join error: {e}")))??;
        let timeline_event = (!dry_run).then(|| AutomationEvent {
            timestamp: Utc::now(),
            kind: "app_sleep".to_string(),
            title: record.display_name.clone(),
            detail: format!("App Wake: {}", record.state),
            severity: AlertSeverity::Info,
        });
        Self::emit(&events, CoreEvent::AppSleepUpdated(Box::new(record))).await;
        if let Some(ev) = timeline_event {
            Self::emit(&events, CoreEvent::AutomationEventRecorded(ev)).await;
        }
        Ok(())
    }

    pub(super) async fn cmd_restore_all_app_sleep(
        &self,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let db = self.require_rw_storage()?;
        let inspector = self.inspector.clone();
        let signaler = self.signaler.clone();
        let report = tokio::task::spawn_blocking(move || {
            crate::sleep_mode::restore_all_slept_apps(
                &db,
                inspector.as_ref(),
                signaler.as_ref(),
                dry_run,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("restore all app sleep join error: {e}")))??;
        let timeline_event = (!dry_run).then(|| AutomationEvent {
            timestamp: Utc::now(),
            kind: "app_sleep".to_string(),
            title: "App Sleep Restore All".to_string(),
            detail: format!(
                "Restored {} app(s) and {} OS service unit(s)",
                report.restored_apps.len(),
                report.restored_units.len()
            ),
            severity: AlertSeverity::Info,
        });
        Self::emit(
            &events,
            CoreEvent::AppSleepRestoreAllReady(Box::new(report)),
        )
        .await;
        if let Some(ev) = timeline_event {
            Self::emit(&events, CoreEvent::AutomationEventRecorded(ev)).await;
        }
        Ok(())
    }

    pub(super) async fn cmd_list_app_sleep_states(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.open_ro_storage()?;
        let states = match storage {
            Some(db) => tokio::task::spawn_blocking(move || list_app_sleep_states(&db))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("list app sleep states join error: {e}"))
                })??,
            None => Vec::new(),
        };
        Self::emit(&events, CoreEvent::AppSleepStatesReady(states)).await;
        Ok(())
    }

    /// Runs a ProBalance pass (shared by `RunProBalancePass` and daemon periodic tick).
    pub async fn run_v13_probalance_pass(
        &self,
        dry_run: bool,
    ) -> Result<ProBalancePassReport, BroomieError> {
        let policy = self.with_config(|c| c.probalance_policy.clone());
        let inspector = self.inspector.clone();
        let tracker = Arc::clone(&self.probalance_tracker);
        let report =
            tokio::task::spawn_blocking(move || -> Result<ProBalancePassReport, BroomieError> {
                let procs = inspector
                    .list_processes_light()
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                let protected = compute_protected_ancestors(std::process::id(), &procs);
                let fg_pid = probalance_foreground_pid(inspector.as_ref());
                let mut guard = tracker.lock().map_err(|_| {
                    BroomieError::Other("probalance tracker mutex poisoned".to_string())
                })?;
                Ok(run_probalance_pass(
                    &procs, fg_pid, &protected, &policy, &mut guard, dry_run,
                ))
            })
            .await
            .map_err(|e| BroomieError::Other(format!("probalance pass join error: {e}")))??;
        Ok(report)
    }

    pub(super) async fn cmd_run_probalance_pass(
        &self,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let report = self.run_v13_probalance_pass(dry_run).await?;
        let timeline_events: Vec<AutomationEvent> = report
            .outcomes
            .iter()
            .filter(|o| o.applied)
            .map(|o| AutomationEvent {
                timestamp: report.evaluated_at,
                kind: "probalance".to_string(),
                title: format!("{} (PID {})", o.process_name, o.pid),
                detail: o.note.clone(),
                severity: AlertSeverity::Info,
            })
            .collect();
        Self::emit(&events, CoreEvent::ProBalancePassReady(Box::new(report))).await;
        for ev in timeline_events {
            Self::emit(&events, CoreEvent::AutomationEventRecorded(ev)).await;
        }
        Ok(())
    }

    /// Periodic 60s Network Time Machine rollup persistence tick for `DaemonServer`.
    pub async fn run_v13_network_rollup_tick(&self) -> Result<usize, BroomieError> {
        if self.read_only {
            return Ok(0);
        }
        let (time_machine_enabled, (country_path, asn_path), packet_probe) =
            self.with_config(|c| {
                (
                    c.network_time_machine_enabled,
                    resolve_mmdb_paths(c, &self.paths),
                    c.enable_packet_bandwidth_probe,
                )
            });
        if !time_machine_enabled {
            return Ok(0);
        }
        let Some(db) = self.storage.as_ref().map(Arc::clone) else {
            return Ok(0);
        };
        let sampler = Arc::clone(&self.bandwidth_sampler);
        let inspector = Arc::clone(&self.inspector);

        tokio::task::spawn_blocking(move || -> Result<usize, BroomieError> {
            let procs = inspector
                .list_processes_light()
                .map_err(|e| BroomieError::Other(e.to_string()))?;
            let snapshot = {
                let mut guard = sampler.lock().map_err(|_| {
                    BroomieError::Other("bandwidth sampler mutex poisoned".to_string())
                })?;
                guard.sample_with_processes(&procs, packet_probe)
            };
            if snapshot.processes.is_empty() {
                return Ok(0);
            }
            let app_groups = aggregate_processes_by_app(&procs, Some(&snapshot), None, true);
            let mut app_groups_by_pid = HashMap::new();
            for grp in app_groups {
                for pid in grp.pids {
                    app_groups_by_pid.insert(pid, grp.group_id.clone());
                }
            }
            let catalog = embedded_service_port_catalog();
            let country_db = country_path.as_deref().and_then(open_mmdb_cached);
            let asn_db = asn_path.as_deref().and_then(open_mmdb_cached);
            let records = build_flow_rollup_records_from_snapshot(
                &snapshot,
                60,
                &app_groups_by_pid,
                catalog,
                country_db.as_deref(),
                asn_db.as_deref(),
            );
            if records.is_empty() {
                return Ok(0);
            }
            Ok(db.insert_network_flow_rollups_batch(&records)?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("network rollup tick join error: {e}")))?
    }

    pub(super) async fn cmd_sample_network_timeline(
        &self,
        since_hours: i64,
        bucket_secs: u32,
        process_filter: Option<String>,
        country_filter: Option<String>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.open_ro_storage()?;
        let report = match storage {
            Some(db) => tokio::task::spawn_blocking(move || {
                build_network_timeline_summary(
                    &db,
                    since_hours,
                    bucket_secs,
                    process_filter.as_deref(),
                    country_filter.as_deref(),
                )
            })
            .await
            .map_err(|e| BroomieError::Other(format!("network timeline join error: {e}")))??,
            None => NetworkTimelineReport {
                generated_at: Utc::now(),
                since_hours: since_hours.clamp(1, 720),
                bucket_secs: bucket_secs.max(60),
                total_rx_bytes: 0,
                total_tx_bytes: 0,
                buckets: Vec::new(),
                top_apps: Vec::new(),
                top_asns: Vec::new(),
                top_countries: Vec::new(),
                record_count: 0,
            },
        };
        Self::emit(&events, CoreEvent::NetworkTimelineReady(Box::new(report))).await;
        Ok(())
    }

    fn claim_periodic_wifi_lan_probe(&self, now: Instant) -> bool {
        let Ok(mut cache) = self.trigger_telemetry_cache.lock() else {
            return true;
        };
        if should_probe_wifi_lan_anomalies(
            cache.wifi_lan_anomaly_probe_at,
            now,
            PERIODIC_WIFI_LAN_ANOMALY_INTERVAL,
        ) {
            cache.wifi_lan_anomaly_probe_at = Some(now);
            true
        } else {
            false
        }
    }

    async fn evaluate_network_anomalies_live(
        &self,
        probe_wifi_and_lan: bool,
    ) -> Result<Vec<NetworkAnomalyAlert>, BroomieError> {
        let (alerts, _) = self
            .evaluate_network_anomalies_live_with_context(probe_wifi_and_lan)
            .await?;
        Ok(alerts)
    }

    async fn evaluate_network_anomalies_live_with_context(
        &self,
        probe_wifi_and_lan: bool,
    ) -> Result<
        (
            Vec<NetworkAnomalyAlert>,
            Option<crate::events::NetworkContextSnapshot>,
        ),
        BroomieError,
    > {
        let cfg_silent = self.with_config(|c| c.network_silent_mode);
        let inspector = Arc::clone(&self.inspector);
        let detector = Arc::clone(&self.anomaly_detector);

        tokio::task::spawn_blocking(
            move || -> Result<
                (
                    Vec<NetworkAnomalyAlert>,
                    Option<crate::events::NetworkContextSnapshot>,
                ),
                BroomieError,
            > {
                let procs = inspector
                    .list_processes_light()
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                let sockets = sample_process_network_connections_with_processes(&procs, 5000);
                let (wifi, lan) = if probe_wifi_and_lan {
                    (sample_wifi_observations(), sample_lan_neighbors())
                } else {
                    (Vec::new(), Vec::new())
                };
                let silent_mode = cfg_silent || detect_silent_focus_mode(&procs, cfg_silent);
                let now = Utc::now();

                let mut guard = detector.lock().map_err(|_| {
                    BroomieError::Other("network anomaly detector mutex poisoned".to_string())
                })?;
                let mut alerts = guard.detect_first_seen_binaries(&procs, &sockets, silent_mode, now);
                let ctx = if probe_wifi_and_lan {
                    alerts.extend(guard.evaluate_wifi_observations(&wifi, silent_mode, now));
                    alerts.extend(guard.evaluate_lan_neighbors(&lan, silent_mode, now));
                    let interfaces = sample_network_interfaces(&wifi);
                    let dns_posture = Some(broomie_monitor::audit_dns_posture_from_interfaces(
                        &interfaces,
                        &[],
                    ));
                    let tailscale_exposures =
                        broomie_monitor::sample_tailscale_serve_exposures_with_probe(
                            &broomie_monitor::SystemTailscaleServeProbe,
                        );
                    Some(crate::events::NetworkContextSnapshot {
                        wifi,
                        lan_neighbors: lan,
                        interfaces,
                        dns_posture,
                        tailscale_exposures,
                        public_ip: None,
                        public_ip_updated_at: None,
                        latency: None,
                        sampled_at: now,
                    })
                } else {
                    None
                };
                Ok((alerts, ctx))
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("network anomaly scan join error: {e}")))?
    }

    /// Periodic daemon tick for Network Anomaly detection (retaining events between polls).
    pub async fn run_v13_network_anomaly_tick(
        &self,
    ) -> Result<Vec<NetworkAnomalyAlert>, BroomieError> {
        let probe_wifi_lan = self.claim_periodic_wifi_lan_probe(Instant::now());
        let alerts = self.evaluate_network_anomalies_live(probe_wifi_lan).await?;
        if !alerts.is_empty()
            && let Ok(mut pending) = self.pending_network_anomalies.lock()
        {
            for alert in &alerts {
                if !pending.iter().any(|existing| existing.id == alert.id) {
                    push_retained_bounded(&mut pending, alert.clone());
                }
            }
        }
        Ok(alerts)
    }

    pub(super) async fn cmd_sample_network_anomalies(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let (live_alerts, ctx) = self
            .evaluate_network_anomalies_live_with_context(true)
            .await?;
        let mut combined = {
            let mut pending = self.pending_network_anomalies.lock().map_err(|_| {
                BroomieError::Other("pending network anomalies mutex poisoned".to_string())
            })?;
            std::mem::take(&mut *pending)
        };
        for alert in live_alerts {
            if !combined.iter().any(|existing| existing.id == alert.id) {
                combined.push(alert);
            }
        }
        let timeline_events: Vec<AutomationEvent> = combined
            .iter()
            .map(|alert| AutomationEvent {
                timestamp: alert.detected_at,
                kind: "anomaly".to_string(),
                title: alert.title.clone(),
                detail: alert.detail.clone(),
                severity: alert.severity,
            })
            .collect();
        if let Some(ctx) = ctx {
            Self::emit(&events, CoreEvent::NetworkContextReady(Box::new(ctx))).await;
        }
        Self::emit(&events, CoreEvent::NetworkAnomaliesReady(combined)).await;
        for ev in timeline_events {
            Self::emit(&events, CoreEvent::AutomationEventRecorded(ev)).await;
        }
        Ok(())
    }

    pub(super) fn network_usage_path(&self) -> PathBuf {
        self.paths.data_dir.join("network_usage.json")
    }

    pub(super) fn record_network_usage_sample(
        &self,
        raw_rx: u64,
        raw_tx: u64,
        uptime_secs: Option<u64>,
    ) {
        let schedule = self.with_config(|c| c.menubar_stats.net_reset_schedule);
        let now = Utc::now();
        let (changed, should_save) = {
            let mut ledger = self
                .network_usage_ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = ledger.record_sample(raw_rx, raw_tx, uptime_secs, now, schedule);
            if changed {
                self.network_usage_gen.fetch_add(1, Ordering::AcqRel);
            }
            if !changed || self.read_only {
                (changed, false)
            } else {
                let mut guard = self
                    .last_network_usage_save
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let should_save =
                    guard.is_none_or(|prev| prev.elapsed() >= NETWORK_USAGE_SAVE_INTERVAL);
                if should_save {
                    // Reserve the save slot before spawning so slow disk I/O does not queue
                    // redundant background writes.
                    *guard = Some(Instant::now());
                }
                (true, should_save)
            }
        };
        if changed && !self.read_only && should_save {
            let path = self.network_usage_path();
            let ledger = Arc::clone(&self.network_usage_ledger);
            let save_lock = Arc::clone(&self.network_usage_save_lock);
            let gen_counter = Arc::clone(&self.network_usage_gen);
            let saved_gen = Arc::clone(&self.network_usage_saved_gen);
            let last_save = Arc::clone(&self.last_network_usage_save);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                drop(handle.spawn_blocking(move || {
                    if let Err(err) = persist_network_usage_latest(
                        &path,
                        &ledger,
                        &save_lock,
                        &gen_counter,
                        &saved_gen,
                        &last_save,
                    ) {
                        tracing::debug!(%err, path = %path.display(), "failed to persist network usage ledger");
                    }
                }));
            } else if let Err(err) = persist_network_usage_latest(
                &path,
                &ledger,
                &save_lock,
                &gen_counter,
                &saved_gen,
                &last_save,
            ) {
                tracing::debug!(%err, path = %path.display(), "failed to persist network usage ledger");
            }
        }
    }

    fn cached_public_ip_pair(&self) -> (Option<String>, Option<chrono::DateTime<Utc>>) {
        if !self.with_config(|c| c.menubar_stats.show_public_ip) {
            return (None, None);
        }
        let guard = self
            .public_ip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_ref() {
            Some((ip, sampled_at, _)) => (ip.clone(), Some(*sampled_at)),
            None => (None, None),
        }
    }

    pub(super) async fn cmd_sample_public_ip(
        &self,
        force: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only {
            let (ip, sampled_at) = self
                .public_ip_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map_or((None, Utc::now()), |(ip, ts, _)| (ip.clone(), *ts));
            Self::emit(&events, CoreEvent::PublicIpReady { ip, sampled_at }).await;
            return Ok(());
        }
        let cancel_bg = cancel.clone();
        self.cmd_sample_public_ip_with(force, events, cancel, move || {
            fetch_public_ip_https_sync_with_cancel(&cancel_bg)
        })
        .await
    }

    async fn cmd_sample_public_ip_with<F>(
        &self,
        force: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
        fetch_fn: F,
    ) -> Result<(), BroomieError>
    where
        F: FnOnce() -> Option<String> + Send + 'static,
    {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if !force {
            let cached = self
                .public_ip_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some((ip, sampled_at, fetched_at)) = cached {
                let ttl = if ip.is_some() {
                    PUBLIC_IP_CACHE_HIT_TTL
                } else {
                    PUBLIC_IP_CACHE_MISS_TTL
                };
                if fetched_at.elapsed() < ttl {
                    Self::emit(&events, CoreEvent::PublicIpReady { ip, sampled_at }).await;
                    return Ok(());
                }
            }
        }
        let mut handle = tokio::task::spawn_blocking(fetch_fn);
        let ip = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                handle.abort();
                return Err(BroomieError::Cancelled);
            }
            res = &mut handle => {
                res.map_err(|e| BroomieError::Other(format!("public ip probe join error: {e}")))?
            }
        };
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let sampled_at = Utc::now();
        *self
            .public_ip_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((ip.clone(), sampled_at, Instant::now()));
        Self::emit(&events, CoreEvent::PublicIpReady { ip, sampled_at }).await;
        Ok(())
    }

    pub(super) async fn cmd_get_network_usage(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let schedule = self.with_config(|c| c.menubar_stats.net_reset_schedule);
        let snapshot = self
            .network_usage_ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot(schedule);
        Self::emit(&events, CoreEvent::NetworkUsageUpdated(snapshot)).await;
        Ok(())
    }

    pub(super) async fn cmd_reset_network_usage(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot reset network usage ledger in read-only mode".to_string(),
            ));
        }
        let schedule = self.with_config(|c| c.menubar_stats.net_reset_schedule);
        let snapshot = {
            let mut ledger = self
                .network_usage_ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let raw_rx = ledger.last_raw_rx_bytes;
            let raw_tx = ledger.last_raw_tx_bytes;
            ledger.reset(raw_rx, raw_tx, Utc::now());
            self.network_usage_gen.fetch_add(1, Ordering::AcqRel);
            ledger.snapshot(schedule)
        };
        let path = self.network_usage_path();
        let ledger = Arc::clone(&self.network_usage_ledger);
        let save_lock = Arc::clone(&self.network_usage_save_lock);
        let gen_counter = Arc::clone(&self.network_usage_gen);
        let saved_gen = Arc::clone(&self.network_usage_saved_gen);
        let last_save = Arc::clone(&self.last_network_usage_save);
        tokio::task::spawn_blocking(move || {
            persist_network_usage_latest(
                &path,
                &ledger,
                &save_lock,
                &gen_counter,
                &saved_gen,
                &last_save,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("network usage save join error: {e}")))??;
        Self::emit(&events, CoreEvent::NetworkUsageUpdated(snapshot)).await;
        Ok(())
    }

    pub(super) async fn cmd_export_network_usage_report(
        &self,
        path: PathBuf,
        format: broomie_monitor::NetworkUsageExportFormat,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot export network usage report in read-only mode".to_string(),
            ));
        }
        let validated_path = self.guard.validate_recovery_target(&path)?;
        let schedule = self.with_config(|c| c.menubar_stats.net_reset_schedule);
        let report_text = {
            let ledger = self
                .network_usage_ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ledger.export_report(format, schedule, Utc::now())
        };
        let guard = self.guard.clone();
        let target = validated_path.clone();
        let cancel_bg = cancel.clone();
        tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
            use std::io::Write;
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            let existing_target_err = |target: &Path| -> BroomieError {
                if let Ok(meta) = std::fs::symlink_metadata(target) {
                    if meta.file_type().is_symlink() {
                        return BroomieError::SafetyViolation(
                            crate::error::SafetyError::SymlinkEscape {
                                path: target.to_path_buf(),
                                target: std::fs::read_link(target)
                                    .unwrap_or_else(|_| target.to_path_buf()),
                                allowed_root: target.parent().unwrap_or(target).to_path_buf(),
                            },
                        );
                    }
                    if meta.is_dir() {
                        return BroomieError::Other(format!(
                            "export target '{}' is a directory",
                            target.display()
                        ));
                    }
                }
                BroomieError::Other(format!(
                    "refusing to overwrite existing file '{}'",
                    target.display()
                ))
            };
            if std::fs::symlink_metadata(&target).is_ok() {
                return Err(existing_target_err(&target));
            }
            let parent = match target.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => {
                    std::fs::create_dir_all(dir)?;
                    dir
                }
                _ => Path::new("."),
            };
            guard.validate_recovery_target(&target)?;
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            let base = target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("network_usage_report");
            static EXPORT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
            struct RemoveTempOnDrop(PathBuf);
            impl Drop for RemoveTempOnDrop {
                fn drop(&mut self) {
                    drop(std::fs::remove_file(&self.0));
                }
            }
            let pid = std::process::id();
            let (mut file, tmp_path) = {
                let mut created = None;
                let mut last_err = None;
                for attempt in 0..16_u64 {
                    let nanos = SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    let seq = EXPORT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
                    let candidate =
                        parent.join(format!(".{base}.{pid}.{nanos}.{seq}.{attempt}.tmp"));
                    let mut open_opts = std::fs::OpenOptions::new();
                    open_opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        open_opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
                    }
                    match open_opts.open(&candidate) {
                        Ok(f) => {
                            created = Some((f, candidate));
                            break;
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                            last_err = Some(err);
                        }
                        Err(err) => return Err(BroomieError::Io(err)),
                    }
                }
                match created {
                    Some(pair) => pair,
                    None => {
                        return Err(BroomieError::Io(last_err.unwrap_or_else(|| {
                            std::io::Error::new(
                                std::io::ErrorKind::AlreadyExists,
                                "failed to create unique temp file for export",
                            )
                        })));
                    }
                }
            };
            // Guard only after `open()` succeeds so collisions never delete foreign files.
            let _tmp_guard = RemoveTempOnDrop(tmp_path.clone());
            file.write_all(report_text.as_bytes())?;
            file.sync_all()?;
            drop(file);
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            // `hard_link` atomically fails with AlreadyExists if `target` appeared in the
            // meantime, never follows symlinks, and never silently overwrites existing files.
            match std::fs::hard_link(&tmp_path, &target) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(existing_target_err(&target))
                }
                Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
                    // Fallback for filesystems without hard links (e.g. FAT32/exFAT/network mounts).
                    let mut open_opts = std::fs::OpenOptions::new();
                    open_opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        open_opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
                    }
                    let mut direct_file = match open_opts.open(&target) {
                        Ok(f) => f,
                        Err(open_err) if open_err.kind() == std::io::ErrorKind::AlreadyExists => {
                            return Err(existing_target_err(&target));
                        }
                        Err(open_err) => return Err(BroomieError::Io(open_err)),
                    };
                    let direct_res = (|| -> Result<(), std::io::Error> {
                        direct_file.write_all(report_text.as_bytes())?;
                        direct_file.sync_all()?;
                        Ok(())
                    })();
                    drop(direct_file);
                    if let Err(write_err) = direct_res {
                        drop(std::fs::remove_file(&target));
                        return Err(BroomieError::Io(write_err));
                    }
                    Ok(())
                }
                Err(err) => Err(BroomieError::Io(err)),
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("network usage export join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::NetworkUsageExported {
                path: validated_path,
                format,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_sample_network_context(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let show_latency =
            !self.read_only && self.with_config(|c| c.menubar_stats.show_latency_probe);
        let (public_ip, public_ip_updated_at) = self.cached_public_ip_pair();
        let latency_cache = Arc::clone(&self.latency_cache);
        Self::cmd_sample_network_context_with(events, cancel, move |cancel_bg| {
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            let wifi = sample_wifi_observations();
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            let lan_neighbors = sample_lan_neighbors();
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            let interfaces = sample_network_interfaces(&wifi);
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            let dns_posture = Some(broomie_monitor::audit_dns_posture_from_interfaces(
                &interfaces,
                &[],
            ));
            let tailscale_exposures = broomie_monitor::sample_tailscale_serve_exposures_with_probe(
                &broomie_monitor::SystemTailscaleServeProbe,
            );
            if cancel_bg.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            let latency = if show_latency {
                let cached = latency_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let cache_hit = cached.and_then(|(snap_opt, ts)| {
                    let ttl = if snap_opt.is_some() {
                        LATENCY_CACHE_TTL
                    } else {
                        LATENCY_CACHE_MISS_TTL
                    };
                    (ts.elapsed() < ttl).then_some(snap_opt)
                });
                if let Some(cached_snap) = cache_hit {
                    cached_snap
                } else {
                    let fresh = broomie_monitor::probe_network_latency_with_cancel(
                        broomie_monitor::DEFAULT_LATENCY_TARGETS,
                        LATENCY_PROBE_TIMEOUT,
                        || cancel_bg.is_cancelled(),
                    );
                    if cancel_bg.is_cancelled() {
                        return Err(BroomieError::Cancelled);
                    }
                    *latency_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some((fresh.clone(), Instant::now()));
                    fresh
                }
            } else {
                None
            };
            Ok(crate::events::NetworkContextSnapshot {
                wifi,
                lan_neighbors,
                interfaces,
                dns_posture,
                tailscale_exposures,
                public_ip,
                public_ip_updated_at,
                latency,
                sampled_at: Utc::now(),
            })
        })
        .await
    }

    async fn cmd_sample_network_context_with<F>(
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
        sample_fn: F,
    ) -> Result<(), BroomieError>
    where
        F: FnOnce(CancellationToken) -> Result<crate::events::NetworkContextSnapshot, BroomieError>
            + Send
            + 'static,
    {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let cancel_bg = cancel.clone();
        let mut handle = tokio::task::spawn_blocking(move || sample_fn(cancel_bg));
        let ctx = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                handle.abort();
                return Err(BroomieError::Cancelled);
            }
            res = &mut handle => {
                res.map_err(|e| BroomieError::Other(format!("network context sample join error: {e}")))??
            }
        };
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        Self::emit(&events, CoreEvent::NetworkContextReady(Box::new(ctx))).await;
        Ok(())
    }

    pub(super) async fn cmd_export_network_pcap(
        &self,
        out_path: PathBuf,
        max_packets: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        self.guard.validate_recovery_target(&out_path)?;
        let packet_probe = self.with_config(|c| c.enable_packet_bandwidth_probe);
        let sampler = Arc::clone(&self.bandwidth_sampler);
        let inspector = Arc::clone(&self.inspector);
        let out_bg = out_path.clone();

        let report = tokio::task::spawn_blocking(
            move || -> Result<broomie_monitor::PcapInspectReport, BroomieError> {
                let snapshot = {
                    let mut guard = sampler.lock().map_err(|_| {
                        BroomieError::Other("bandwidth sampler mutex poisoned".to_string())
                    })?;
                    guard.sample(inspector.as_ref(), packet_probe)
                };
                let pcap_cfg = PcapCaptureConfig {
                    max_packets: max_packets.clamp(1, 100_000),
                    ..Default::default()
                };
                Ok(export_bandwidth_snapshot_to_pcap(
                    &snapshot, &out_bg, &pcap_cfg,
                )?)
            },
        )
        .await
        .map_err(|e| BroomieError::Other(format!("export network pcap join error: {e}")))??;

        Self::emit(
            &events,
            CoreEvent::NetworkPcapExported {
                out_path,
                packet_count: report.packet_count,
                bytes_written: report.total_bytes,
            },
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_inspect_network_pcap(
        &self,
        path: PathBuf,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let report = tokio::task::spawn_blocking(move || inspect_pcap_file(&path, limit))
            .await
            .map_err(|e| BroomieError::Other(format!("inspect network pcap join error: {e}")))??;
        Self::emit(&events, CoreEvent::NetworkPcapInspected(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_import_winapp2_ini(
        &self,
        source_label: String,
        ini_content: String,
        expected_sha256: Option<String>,
        dry_run: bool,
        trim_installed: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let options = Winapp2ImportOptions { trim_installed };
            if dry_run {
                if let Some(ref exp) = expected_sha256 {
                    cleaners_verify_sha256_bytes(ini_content.as_bytes(), exp)?;
                }
                let mut report = transpile_winapp2_ini_with_options(
                    &source_label,
                    &ini_content,
                    Some(&paths),
                    &options,
                );
                if report.source_label.trim().is_empty() {
                    report.source_label = "Winapp2.ini".to_string();
                }
                Ok(report)
            } else {
                let mut report = verify_and_install_winapp2_pack_with_options(
                    &paths,
                    &ini_content,
                    expected_sha256.as_deref(),
                    false,
                    &options,
                )?;
                if !source_label.trim().is_empty() {
                    report.source_label = source_label;
                }
                Ok(report)
            }
        })
        .await
        .map_err(|e| BroomieError::Other(format!("import winapp2 ini join error: {e}")))??;

        Self::emit(&events, CoreEvent::Winapp2ImportReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_explain_entity(
        &self,
        kind: ExplainerKind,
        identifier: String,
        detail: Option<String>,
        use_ai_fallback: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cfg = self.read_config();
        let paths = self.paths.clone();
        let cancel_bg = cancel.clone();
        let explanation = tokio::task::spawn_blocking(move || {
            explain_entity_with_cancel(
                kind,
                &identifier,
                detail.as_deref(),
                use_ai_fallback,
                &cfg,
                &paths,
                &cancel_bg,
            )
        })
        .await
        .map_err(|e| BroomieError::Other(format!("explain entity join error: {e}")))?;
        Self::emit(&events, CoreEvent::EntityExplained(Box::new(explanation))).await;
        Ok(())
    }

    pub(super) async fn cmd_pick_window_target(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let inspector = Arc::clone(&self.inspector);
        let picked = tokio::task::spawn_blocking(move || {
            pick_window_target(inspector.as_ref()).map_err(|e| BroomieError::Other(e.to_string()))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("pick window target join error: {e}")))??;
        Self::emit(&events, CoreEvent::WindowTargetPicked(Box::new(picked))).await;
        Ok(())
    }

    pub(super) async fn cmd_run_batch_silent_uninstall(
        &self,
        items: Vec<BatchUninstallItem>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let installed = list_installed_apps(&profile, &paths)?;
            let plan = plan_batch_uninstall_queue(items, dry_run);
            Ok(execute_batch_uninstall_queue(
                &plan, &paths, &installed, &cancel_bg,
            )?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("batch silent uninstall join error: {e}")))??;
        Self::emit(
            &events,
            CoreEvent::BatchUninstallCompleted(Box::new(report)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_scan_filename_sanitize(
        &self,
        root: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || {
            plan_filename_sanitization(&root, &FilenameSanitizeOptions::default(), &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("scan filename sanitize join error: {e}")))??;
        Self::emit(&events, CoreEvent::FilenameSanitizeReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_apply_filename_sanitize(
        &self,
        report: Box<FilenameSanitizeReport>,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        self.guard.validate_recovery_target(&report.root)?;
        for cand in &report.candidates {
            self.guard.validate_recovery_target(&cand.original_path)?;
            self.guard.validate_recovery_target(&cand.sanitized_path)?;
        }
        let result =
            tokio::task::spawn_blocking(move || apply_filename_sanitization(&report, dry_run))
                .await
                .map_err(|e| {
                    BroomieError::Other(format!("apply filename sanitize join error: {e}"))
                })??;
        Self::emit(
            &events,
            CoreEvent::FilenameSanitizeApplied(Box::new(result)),
        )
        .await;
        Ok(())
    }

    pub(super) async fn cmd_scan_corrupted_videos_and_elf(
        &self,
        root: PathBuf,
        min_elf_bytes: u64,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || {
            scan_corrupted_videos_and_elf(&root, min_elf_bytes, &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("scan videos/elf join error: {e}")))??;
        Self::emit(&events, CoreEvent::MediaElfHygieneReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_wipe_free_space(
        &self,
        options: WipeFreeSpaceOptions,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        self.guard.validate_recovery_target(&options.target_dir)?;
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || wipe_free_space(&options, &cancel_bg))
            .await
            .map_err(|e| BroomieError::Other(format!("wipe free space join error: {e}")))??;
        Self::emit(&events, CoreEvent::WipeFreeSpaceCompleted(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_scan_pup_threats(
        &self,
        custom_roots: Vec<PathBuf>,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let cancel_bg = cancel.clone();
        let report = tokio::task::spawn_blocking(move || {
            scan_local_pup_threats(&paths, &custom_roots, &cancel_bg)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("scan pup threats join error: {e}")))??;
        Self::emit(&events, CoreEvent::PupScanReady(Box::new(report))).await;
        Ok(())
    }

    pub(super) async fn cmd_quarantine_file(
        &self,
        path: PathBuf,
        reason: String,
        rule_id: String,
        severity: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        self.guard.validate_path(&path, None)?;
        let db = self.require_rw_storage()?;
        let paths = self.paths.clone();

        let rec =
            tokio::task::spawn_blocking(move || -> Result<QuarantineEntryRecord, BroomieError> {
                quarantine_file_with_db(&path, &paths, &db, reason, rule_id, severity)
            })
            .await
            .map_err(|e| BroomieError::Other(format!("quarantine file join error: {e}")))??;

        self.invalidate_disk_scan_metrics();
        Self::emit(&events, CoreEvent::QuarantineUpdated(Box::new(rec))).await;
        Ok(())
    }

    pub(super) async fn cmd_list_quarantine_entries(
        &self,
        status_filter: Option<String>,
        limit: usize,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let storage = self.open_ro_storage()?;
        let entries = match storage {
            Some(db) => tokio::task::spawn_blocking(move || {
                db.list_quarantine_entries(status_filter.as_deref(), limit)
            })
            .await
            .map_err(|e| {
                BroomieError::Other(format!("list quarantine entries join error: {e}"))
            })??,
            None => Vec::new(),
        };
        Self::emit(&events, CoreEvent::QuarantineEntriesReady(entries)).await;
        Ok(())
    }

    pub(super) async fn cmd_restore_quarantined_file(
        &self,
        entry_id: String,
        dest_override: Option<PathBuf>,
        conflict_policy: ConflictPolicy,
        dry_run: bool,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let db = self.require_rw_storage()?;
        let guard = self.guard.clone();
        let paths = self.paths.clone();

        let outcome = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let rec = db.get_quarantine_entry(&entry_id)?.ok_or_else(|| {
                BroomieError::Other(format!("quarantine entry '{entry_id}' not found"))
            })?;
            let target_check = dest_override
                .as_deref()
                .unwrap_or_else(|| Path::new(&rec.original_path));
            guard.validate_recovery_target(target_check)?;
            let req = QuarantineRestoreRequest {
                entry_id: rec.id.clone(),
                original_path: PathBuf::from(&rec.original_path),
                quarantine_path: PathBuf::from(&rec.quarantine_path),
                blake3_hex: rec.blake3_hex,
                size_bytes: rec.size_bytes,
                unix_mode: rec.unix_mode,
                dest_override,
            };
            let outcome = restore_quarantined_file(&req, &paths, conflict_policy, dry_run)?;
            if !dry_run && !outcome.skipped {
                db.mark_quarantine_status(
                    &rec.id,
                    "restored",
                    Some(Utc::now().timestamp_millis()),
                )?;
            }
            Ok(outcome)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("restore quarantined file join error: {e}")))??;

        Self::emit(&events, CoreEvent::QuarantineRestored(Box::new(outcome))).await;
        Ok(())
    }

    pub(super) async fn cmd_purge_quarantined_file(
        &self,
        entry_id: String,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let db = self.require_rw_storage()?;
        let paths = self.paths.clone();
        let id_ret = entry_id.clone();

        tokio::task::spawn_blocking(move || -> Result<(), BroomieError> {
            let rec = db.get_quarantine_entry(&entry_id)?.ok_or_else(|| {
                BroomieError::Other(format!("quarantine entry '{entry_id}' not found"))
            })?;
            purge_quarantined_file(Path::new(&rec.quarantine_path), &paths)?;
            db.mark_quarantine_status(&rec.id, "purged", Some(Utc::now().timestamp_millis()))?;
            Ok(())
        })
        .await
        .map_err(|e| BroomieError::Other(format!("purge quarantined file join error: {e}")))??;

        Self::emit(&events, CoreEvent::QuarantinePurged { entry_id: id_ret }).await;
        Ok(())
    }

    pub(super) async fn cmd_verify_machine_bundle(
        &self,
        baseline_path: PathBuf,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        let profile = self.profile.clone();
        let paths = self.paths.clone();
        let cancel_bg = cancel.clone();
        let diff = tokio::task::spawn_blocking(move || -> Result<_, BroomieError> {
            let meta = std::fs::symlink_metadata(&baseline_path)?;
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() > MAX_BUNDLE_JSON_BYTES
            {
                return Err(BroomieError::Other(format!(
                    "invalid machine bundle file '{}'",
                    baseline_path.display()
                )));
            }
            let raw = std::fs::read_to_string(&baseline_path)?;
            let bundle: MachineBundle = serde_json::from_str(&raw)
                .map_err(|e| BroomieError::Other(format!("invalid machine bundle JSON: {e}")))?;
            Ok(verify_machine_bundle_live(
                &bundle, &profile, &paths, &cancel_bg,
            )?)
        })
        .await
        .map_err(|e| BroomieError::Other(format!("verify machine bundle join error: {e}")))??;

        Self::emit(&events, CoreEvent::MachineBundleVerified(Box::new(diff))).await;
        Ok(())
    }

    pub(super) async fn cmd_install_dataset_pack(
        &self,
        kind: DatasetPackKind,
        local_path: Option<PathBuf>,
        url: Option<String>,
        expected_sha256: Option<String>,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let cfg = self.read_config();

        let statuses = tokio::task::spawn_blocking(move || -> Result<Vec<DatasetStatusEntry>, BroomieError> {
            let expected_norm = match expected_sha256.as_deref() {
                Some(raw) => Some(validate_sha256_hex_format(raw)?),
                None => None,
            };

            let data_dir = ensure_safe_data_subdir(&paths)?;
            let mut staged = tempfile::Builder::new()
                .prefix(".dataset-staging-")
                .tempfile_in(&data_dir)?;
            let cancel = CancellationToken::new();

            let (byte_len, actual_sha256) = match (local_path, url) {
                (Some(src_path), _) => {
                    stream_local_dataset_hashing(&src_path, staged.as_file_mut())?
                }
                (None, Some(remote_url)) => {
                    let catalog_match = crate::dataset_catalog::find_curated_dataset_entry(kind)
                        .filter(|entry| entry.default_url == remote_url.trim());
                    if expected_norm.is_none() && catalog_match.is_none() {
                        return Err(BroomieError::Other(
                            "expected_sha256 is mandatory when downloading a dataset pack from a URL"
                                .to_string(),
                        ));
                    }
                    let (len, sha) =
                        stream_dataset_http_hashing(&remote_url, staged.as_file_mut(), &cancel)?;
                    if let Some(entry) = catalog_match
                        && entry.signature_required
                    {
                        let mut sig_buf = Vec::new();
                        stream_dataset_http_hashing(&entry.signature_url, &mut sig_buf, &cancel)?;
                        if sig_buf.len() > 64 * 1024 {
                            return Err(BroomieError::Other(
                                "dataset Minisign signature exceeds 64 KiB limit".to_string(),
                            ));
                        }
                        let sig_text = String::from_utf8(sig_buf).map_err(|e| {
                            BroomieError::Other(format!(
                                "dataset Minisign signature is not valid UTF-8: {e}"
                            ))
                        })?;
                        let payload_bytes = std::fs::read(staged.path())?;
                        crate::dataset_catalog::verify_signed_dataset_payload(
                            &payload_bytes,
                            expected_norm.as_deref().or(entry.default_sha256.as_deref()),
                            Some(&sig_text),
                            Some(&entry.signing_pubkey),
                            true,
                        )?;
                    }
                    (len, sha)
                }
                (None, None) => {
                    return Err(BroomieError::Other(
                        "InstallDatasetPack requires either local_path or url".to_string(),
                    ));
                }
            };

            if let Some(ref exp) = expected_norm
                && actual_sha256 != *exp
            {
                return Err(BroomieError::Other(format!(
                    "dataset SHA-256 verification failed: expected {exp}, got {actual_sha256}"
                )));
            }

            install_staged_dataset_file(
                &paths,
                &data_dir,
                kind,
                staged,
                byte_len,
                expected_norm.as_deref(),
                cfg.winapp2_trim_installed,
            )?;

            Ok(list_dataset_statuses(&paths, &cfg))
        })
        .await
        .map_err(|e| BroomieError::Other(format!("install dataset pack join error: {e}")))??;

        Self::emit(&events, CoreEvent::DatasetStatusReady(statuses)).await;
        Ok(())
    }

    pub(super) async fn cmd_list_dataset_statuses(
        &self,
        events: mpsc::Sender<CoreEvent>,
    ) -> Result<(), BroomieError> {
        let paths = self.paths.clone();
        let cfg = self.read_config();
        let statuses = tokio::task::spawn_blocking(move || list_dataset_statuses(&paths, &cfg))
            .await
            .map_err(|e| BroomieError::Other(format!("list dataset statuses join error: {e}")))?;
        Self::emit(&events, CoreEvent::DatasetStatusReady(statuses)).await;
        Ok(())
    }
}

fn parse_webhook_host_and_port(authority: &str) -> Result<(String, u16), BroomieError> {
    if authority.is_empty() || authority.contains('@') {
        return Err(BroomieError::Other(
            "invalid trigger webhook URL authority".to_string(),
        ));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, rest)) = after_open.split_once(']') else {
            return Err(BroomieError::Other(
                "malformed IPv6 bracket in trigger webhook URL".to_string(),
            ));
        };
        let port = if rest.is_empty() {
            443
        } else if let Some(port_s) = rest.strip_prefix(':') {
            let p: u16 = port_s.parse().map_err(|_| {
                BroomieError::Other("invalid port in trigger webhook URL".to_string())
            })?;
            if p == 0 {
                return Err(BroomieError::Other(
                    "port 0 is disallowed in trigger webhook URL".to_string(),
                ));
            }
            p
        } else {
            return Err(BroomieError::Other(
                "unexpected characters after IPv6 host in trigger webhook URL".to_string(),
            ));
        };
        return Ok((ipv6_host.to_ascii_lowercase(), port));
    }

    if let Some((host, port_s)) = authority.rsplit_once(':') {
        let p: u16 = port_s
            .parse()
            .map_err(|_| BroomieError::Other("invalid port in trigger webhook URL".to_string()))?;
        if p == 0 {
            return Err(BroomieError::Other(
                "port 0 is disallowed in trigger webhook URL".to_string(),
            ));
        }
        Ok((host.to_ascii_lowercase(), p))
    } else {
        Ok((authority.to_ascii_lowercase(), 443))
    }
}

pub(crate) fn validate_trigger_webhook_url(
    raw: &str,
) -> Result<(String, String, u16), BroomieError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BroomieError::Other(
            "invalid or empty trigger webhook URL".to_string(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(BroomieError::Other(
            "trigger webhook URL must use https://".to_string(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = parse_webhook_host_and_port(authority)?;
    let host_clean = host.trim_end_matches('.');
    if host_clean.is_empty()
        || host_clean == "localhost"
        || host_clean.ends_with(".localhost")
        || host_clean.ends_with(".local")
        || host_clean.ends_with(".internal")
    {
        return Err(BroomieError::Other(format!(
            "refusing SSRF-blocked internal trigger webhook host `{host}`"
        )));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>()
        && is_local_or_private_ip(ip)
    {
        return Err(BroomieError::Other(format!(
            "refusing SSRF-blocked non-public IP in trigger webhook `{ip}`"
        )));
    }
    Ok((trimmed.to_string(), host, port))
}

fn dispatch_trigger_webhook_sync(url: &str, alert: &TriggerAlertEvent) -> Result<(), BroomieError> {
    let (norm_url, _host, _port) = validate_trigger_webhook_url(url)?;
    #[cfg(not(feature = "http-client"))]
    {
        let _ = (&norm_url, alert);
        Err(BroomieError::Other(
            "http-client feature is disabled in read-only build".to_string(),
        ))
    }
    #[cfg(feature = "http-client")]
    {
        let payload = serde_json::json!({
            "event": "broomie_trigger",
            "id": alert.id,
            "rule_id": alert.rule_id,
            "rule_name": alert.rule_name,
            "metric": alert.metric.as_str(),
            "observed_value": alert.observed_value,
            "threshold_value": alert.threshold_value,
            "title": alert.title,
            "detail": alert.detail,
            "triggered_at": alert.triggered_at.to_rfc3339(),
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| BroomieError::Other(format!("failed serializing webhook payload: {e}")))?;

        let mut opts = broomie_platform::http::HttpRequestOptions::post(norm_url, body);
        opts.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        opts.timeout = Duration::from_secs(5);
        opts.connect_timeout = Some(Duration::from_secs(3));
        opts.max_redirects = 0;
        opts.https_only = true;
        opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
        opts.max_response_bytes = 4096;

        let resp =
            broomie_platform::http::execute(&opts, &CancellationToken::new()).map_err(|err| {
                BroomieError::Other(format!("trigger webhook dispatch failed: {err}"))
            })?;
        if !(200..300).contains(&resp.status) {
            return Err(BroomieError::Other(format!(
                "trigger webhook returned HTTP {}",
                resp.status
            )));
        }
        Ok(())
    }
}

impl RealCoreBackend {
    /// Emits an alert across OS desktop notifications (when on a real user home) and all
    /// configured outbound homelab push alert sinks (`alert_sinks`) asynchronously without
    /// blocking caller hot paths.
    pub(crate) fn dispatch_core_alert_with_options(
        &self,
        title: String,
        message: String,
        severity: broomie_monitor::AlertSeverity,
        source: &'static str,
        tags: Vec<String>,
        allow_desktop: bool,
    ) {
        if allow_desktop && self.paths.is_real_home() {
            let desktop_title = title.clone();
            let desktop_body = message.clone();
            let urgency = match severity {
                broomie_monitor::AlertSeverity::Info => {
                    broomie_platform::notifications::NotificationUrgency::Low
                }
                broomie_monitor::AlertSeverity::Warning => {
                    broomie_platform::notifications::NotificationUrgency::Normal
                }
                broomie_monitor::AlertSeverity::Critical => {
                    broomie_platform::notifications::NotificationUrgency::Critical
                }
            };
            let send_desktop = move || {
                let notification = broomie_platform::notifications::DesktopNotification::new(
                    desktop_title,
                    desktop_body,
                )
                .with_urgency(urgency);
                if let Err(err) =
                    broomie_platform::notifications::send_desktop_notification(&notification)
                {
                    tracing::debug!(%err, "desktop notification failed");
                }
            };
            if tokio::runtime::Handle::try_current().is_ok() {
                drop(tokio::task::spawn_blocking(send_desktop));
            } else {
                std::thread::spawn(send_desktop);
            }
        }

        if self.with_config(|c| c.alert_sinks.is_empty()) {
            return;
        }
        let cfg = self.read_config();
        if cfg.alert_sinks.is_empty() {
            return;
        }
        #[cfg(feature = "http-client")]
        {
            let hostname =
                (!self.profile.hostname.is_empty()).then(|| self.profile.hostname.clone());
            let mut alert = broomie_monitor::AlertNotification::new(title, message, severity);
            alert.host = hostname;
            alert.source = source.to_string();
            alert.tags = tags;

            let deliver = move || {
                let outcomes = dispatch_alert_to_sinks_for_config(&cfg, &alert);
                for outcome in outcomes {
                    if let Err(err) = outcome.result {
                        tracing::warn!(
                            sink = outcome.sink_kind,
                            index = outcome.sink_index,
                            %err,
                            "alert sink delivery failed"
                        );
                    }
                }
            };
            if tokio::runtime::Handle::try_current().is_ok() {
                drop(tokio::task::spawn_blocking(deliver));
            } else {
                std::thread::spawn(deliver);
            }
        }
        #[cfg(not(feature = "http-client"))]
        let _ = (source, tags);
    }

    pub(crate) fn dispatch_smart_transition_alerts(&self, alerts: &[CoreEvent]) {
        for ev in alerts {
            if let CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            } = ev
            {
                let severity = match new_grade {
                    broomie_monitor::SmartHealthGrade::Failing => {
                        broomie_monitor::AlertSeverity::Critical
                    }
                    broomie_monitor::SmartHealthGrade::Warning => {
                        broomie_monitor::AlertSeverity::Warning
                    }
                    broomie_monitor::SmartHealthGrade::Healthy
                    | broomie_monitor::SmartHealthGrade::Unknown => {
                        broomie_monitor::AlertSeverity::Info
                    }
                };
                let reason_text = if reasons.is_empty() {
                    "threshold crossed".to_string()
                } else {
                    reasons.join("; ")
                };
                self.dispatch_core_alert_with_options(
                    format!("SMART health degraded: {device_id} ({new_grade:?})"),
                    format!(
                        "Drive {device_id} transitioned from {previous_grade:?} to {new_grade:?}: {reason_text}"
                    ),
                    severity,
                    "smart_monitor",
                    vec!["smart".to_string(), format!("{new_grade:?}").to_ascii_lowercase()],
                    true,
                );
            }
        }
    }

    async fn dispatch_fired_trigger_alerts(&self, alerts: &[TriggerAlertEvent]) {
        for alert in alerts {
            let mut extra_detail: Option<String> = None;
            match alert.action_kind {
                TriggerActionKind::Hook => {
                    if let Some(ref target) = alert.action_target {
                        match validate_trigger_hook_target(target) {
                            Ok(validated) => {
                                let rule_id = alert.rule_id.clone();
                                let res = tokio::task::spawn_blocking(move || {
                                    execute_validated_trigger_hook(&validated)
                                })
                                .await;
                                if let Ok(Err(err)) = res {
                                    tracing::warn!(rule_id, %err, "trigger hook execution failed");
                                }
                            }
                            Err(err) => {
                                tracing::warn!(rule_id = %alert.rule_id, %err, "rejected invalid trigger hook");
                            }
                        }
                    }
                }
                TriggerActionKind::OsNotification => {}
                TriggerActionKind::Webhook => {
                    if let Some(ref target) = alert.action_target {
                        let url = target.clone();
                        let alert_clone = alert.clone();
                        let rule_id = alert.rule_id.clone();
                        let res = tokio::task::spawn_blocking(move || {
                            dispatch_trigger_webhook_sync(&url, &alert_clone)
                        })
                        .await;
                        if let Ok(Err(err)) = res {
                            tracing::warn!(rule_id, %err, "trigger webhook dispatch failed");
                        }
                    }
                }
                TriggerActionKind::DryRunCleanPreview => {
                    if !self.read_only {
                        let summary = format!(
                            "Trigger '{}' ({}) dry-run preview (zero deletions)",
                            alert.rule_name, alert.rule_id
                        );
                        match self
                            .create_signed_cleanup_proposal_internal(
                                crate::ScanProfile::Quick,
                                crate::DeletionMode::DryRun,
                                summary,
                                true,
                                &CancellationToken::new(),
                            )
                            .await
                        {
                            Ok(prop) => {
                                extra_detail = Some(format!(
                                    "Created dry-run proposal {} ({} items, {} bytes reclaimable; zero deletions).",
                                    prop.uri,
                                    prop.plan.items.len(),
                                    prop.plan.selected_bytes
                                ));
                            }
                            Err(err) => {
                                tracing::warn!(rule_id = %alert.rule_id, %err, "trigger DryRunCleanPreview failed");
                            }
                        }
                    }
                }
                TriggerActionKind::SuggestAppSleep => {
                    let auto_sleep = alert.action_target.as_deref().is_some_and(|t| {
                        t.eq_ignore_ascii_case("auto") || t.eq_ignore_ascii_case("apply")
                    });
                    let inspector = self.inspector.clone();
                    let signaler = self.signaler.clone();
                    let storage = self.storage.clone();
                    let read_only = self.read_only;
                    let self_pid = std::process::id();
                    let msg = tokio::task::spawn_blocking(move || {
                        let procs = inspector.list_processes().unwrap_or_default();
                        let groups = aggregate_processes_by_app(&procs, None, None, false);
                        let candidate = groups.into_iter().find(|g| {
                            !g.is_background_service
                                && !g.pids.is_empty()
                                && !g.pids.contains(&self_pid)
                                && g.pids.iter().all(|p| *p > 1)
                        });
                        match candidate {
                            Some(grp) => {
                                if auto_sleep && !read_only
                                    && let Some(db) = storage.as_deref()
                                {
                                    match crate::sleep_mode::sleep_app(
                                        db,
                                        inspector.as_ref(),
                                        signaler.as_ref(),
                                        &grp.group_id,
                                        &grp.display_name,
                                        &grp.pids,
                                        &[],
                                        false,
                                    ) {
                                        Ok(_) => format!(
                                            "Auto-slept background app '{}' ({} PIDs, {} MiB).",
                                            grp.display_name,
                                            grp.pids.len(),
                                            grp.total_memory_bytes / (1024 * 1024)
                                        ),
                                        Err(err) => format!(
                                            "Suggested app sleep for '{}' (auto-sleep skipped: {err}).",
                                            grp.display_name
                                        ),
                                    }
                                } else {
                                    format!(
                                        "App Sleep candidate: '{}' ({} PIDs, {} MiB).",
                                        grp.display_name,
                                        grp.pids.len(),
                                        grp.total_memory_bytes / (1024 * 1024)
                                    )
                                }
                            }
                            None => "No eligible idle background app group found for App Sleep.".to_string(),
                        }
                    })
                    .await
                    .ok();
                    extra_detail = msg;
                }
                TriggerActionKind::ProBalanceRestrain => {
                    if !self.read_only {
                        match self.run_v13_probalance_pass(false).await {
                            Ok(report) => {
                                extra_detail = Some(format!(
                                    "ProBalance processed {} candidate(s) (skipped {} protected).",
                                    report.outcomes.len(),
                                    report.skipped_protected_count
                                ));
                            }
                            Err(err) => {
                                tracing::warn!(rule_id = %alert.rule_id, %err, "trigger ProBalanceRestrain failed");
                            }
                        }
                    }
                }
            }

            let message = match extra_detail {
                Some(extra) => format!("{} — {extra}", alert.detail),
                None => alert.detail.clone(),
            };
            let allow_desktop = matches!(
                alert.action_kind,
                TriggerActionKind::OsNotification
                    | TriggerActionKind::DryRunCleanPreview
                    | TriggerActionKind::SuggestAppSleep
                    | TriggerActionKind::ProBalanceRestrain
            );
            self.dispatch_core_alert_with_options(
                alert.title.clone(),
                message,
                broomie_monitor::AlertSeverity::Warning,
                "trigger_evaluator",
                vec![alert.metric.as_str().to_string(), alert.rule_id.clone()],
                allow_desktop,
            );
        }
    }
}

#[cfg(feature = "http-client")]
fn sink_targets_private_lan_http(
    sink: &broomie_monitor::AlertSinkConfig,
    allowed_cidrs: &[String],
) -> bool {
    if allowed_cidrs.is_empty() {
        return false;
    }
    let url_str = match sink {
        broomie_monitor::AlertSinkConfig::Ntfy { topic_url, .. } => topic_url.as_str(),
        broomie_monitor::AlertSinkConfig::Gotify { server_url, .. } => server_url.as_str(),
        broomie_monitor::AlertSinkConfig::Discord { webhook_url, .. }
        | broomie_monitor::AlertSinkConfig::Slack { webhook_url } => webhook_url.as_str(),
        broomie_monitor::AlertSinkConfig::Telegram { api_base_url, .. } => api_base_url
            .as_deref()
            .unwrap_or("https://api.telegram.org"),
        broomie_monitor::AlertSinkConfig::GenericWebhook { url, .. } => url.as_str(),
    };
    let Some(rest) = url_str.trim().strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let Ok((host, _)) = parse_webhook_host_and_port(authority) else {
        return false;
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback() || is_local_or_private_ip(ip);
    }
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || !host.contains('.')
}

#[cfg(feature = "http-client")]
pub(crate) fn dispatch_alert_to_sinks_for_config(
    cfg: &crate::config::BroomieConfig,
    alert: &broomie_monitor::AlertNotification,
) -> Vec<broomie_monitor::AlertSinkBatchOutcome> {
    let cancel = CancellationToken::new();
    let mut outcomes = Vec::with_capacity(cfg.alert_sinks.len());
    for (sink_index, sink) in cfg.alert_sinks.iter().enumerate() {
        let https_only = !sink_targets_private_lan_http(sink, &cfg.allowed_private_cidrs);
        let policy = broomie_monitor::AlertDeliveryPolicy {
            allowed_private_cidrs: cfg.allowed_private_cidrs.clone(),
            https_only,
            ..broomie_monitor::AlertDeliveryPolicy::default()
        };
        outcomes.push(broomie_monitor::AlertSinkBatchOutcome {
            sink_index,
            sink_kind: sink.kind_name(),
            result: broomie_monitor::dispatch_alert(sink, alert, &policy, &cancel),
        });
    }
    outcomes
}

pub(super) fn persist_network_usage_latest(
    path: &Path,
    ledger: &Arc<Mutex<broomie_monitor::NetworkUsageLedger>>,
    save_lock: &Arc<Mutex<()>>,
    gen_counter: &Arc<AtomicU64>,
    saved_gen: &Arc<AtomicU64>,
    last_save: &Arc<Mutex<Option<Instant>>>,
) -> Result<(), std::io::Error> {
    let _save_guard = save_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (snapshot, cur_gen) = {
        let guard = ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cur_gen = gen_counter.load(Ordering::Acquire);
        if cur_gen <= saved_gen.load(Ordering::Acquire) {
            return Ok(());
        }
        (guard.clone(), cur_gen)
    };
    snapshot.save_atomic(path)?;
    saved_gen.store(cur_gen, Ordering::Release);
    *last_save
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
    Ok(())
}

#[cfg(feature = "http-client")]
fn fetch_public_ip_https_sync_with_cancel(cancel: &CancellationToken) -> Option<String> {
    if cancel.is_cancelled() {
        return None;
    }
    let mut opts = broomie_platform::http::HttpRequestOptions::get("https://api.ipify.org");
    opts.timeout = Duration::from_secs(3);
    opts.connect_timeout = Some(Duration::from_secs(2));
    opts.max_redirects = 2;
    opts.https_only = true;
    opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
    opts.max_response_bytes = 64;

    let resp = broomie_platform::http::execute(&opts, cancel).ok()?;
    if cancel.is_cancelled() || !(200..300).contains(&resp.status) {
        return None;
    }
    let ip_str = String::from_utf8(resp.body).ok()?;
    let trimmed = ip_str.trim();
    let parsed = trimmed.parse::<IpAddr>().ok()?;
    if is_local_or_private_ip(parsed) {
        return None;
    }
    Some(parsed.to_string())
}

#[cfg(not(feature = "http-client"))]
fn fetch_public_ip_https_sync_with_cancel(_cancel: &CancellationToken) -> Option<String> {
    None
}

fn fetch_public_ip_https_sync() -> Option<String> {
    fetch_public_ip_https_sync_with_cancel(&CancellationToken::new())
}

#[cfg(feature = "http-client")]
struct DisabledOtlpKeychain;

#[cfg(feature = "http-client")]
impl broomie_platform::KeychainBackend for DisabledOtlpKeychain {
    fn backend_name(&self) -> &'static str {
        "disabled"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn get_secret(
        &self,
        _service: &str,
        _key: &str,
    ) -> Result<Option<zeroize::Zeroizing<String>>, broomie_platform::PlatformError> {
        Ok(None)
    }

    fn set_secret(
        &self,
        _service: &str,
        _key: &str,
        _value: &str,
    ) -> Result<(), broomie_platform::PlatformError> {
        Err(broomie_platform::PlatformError::Unsupported(
            "disabled".to_string(),
        ))
    }

    fn delete_secret(
        &self,
        _service: &str,
        _key: &str,
    ) -> Result<bool, broomie_platform::PlatformError> {
        Ok(false)
    }
}

impl RealCoreBackend {
    pub(crate) async fn push_otlp_once_report(
        &self,
        cancel: &CancellationToken,
    ) -> crate::events::OtlpPushReport {
        let cfg = self.read_config();
        let now = Utc::now();
        if cfg.otlp.endpoint.trim().is_empty() {
            return crate::events::OtlpPushReport {
                succeeded: false,
                status_code: None,
                metrics_sent: 0,
                endpoint: String::new(),
                message: "OTLP endpoint is not configured".to_string(),
                pushed_at: now,
            };
        }
        let endpoint = broomie_monitor::redact_url_for_display(&cfg.otlp.endpoint);
        if !cfg.otlp.enabled {
            return crate::events::OtlpPushReport {
                succeeded: false,
                status_code: None,
                metrics_sent: 0,
                endpoint,
                message: "OTLP exporter is disabled (opt-in required in config.toml)".to_string(),
                pushed_at: now,
            };
        }
        #[cfg(feature = "http-client")]
        {
            let auth_header = if self.paths.is_real_home() {
                cfg.otlp
                    .resolve_auth_header(&broomie_platform::OsKeychainBackend)
            } else {
                cfg.otlp.resolve_auth_header(&DisabledOtlpKeychain)
            };
            let host_name =
                (!self.profile.hostname.is_empty()).then(|| self.profile.hostname.clone());
            let otlp_cfg = broomie_monitor::OtlpConfig {
                enabled: cfg.otlp.enabled,
                endpoint: cfg.otlp.endpoint.clone(),
                service_name: cfg.otlp.service_name.clone(),
                host_name,
                headers: auth_header.into_iter().collect(),
                allowed_private_cidrs: cfg.otlp.allowed_private_cidrs.clone(),
                https_only: cfg.otlp.https_only,
                ..broomie_monitor::OtlpConfig::default()
            };
            let resources = self.sample_resources_snapshot().await.ok();
            let paths = self.paths.clone();
            let storage = self.open_ro_storage().ok().flatten();
            let inspector = Arc::clone(&self.inspector);
            let cache = Arc::clone(&self.trigger_telemetry_cache);
            let pending = Arc::clone(&self.pending_trigger_alerts);
            let cancel_bg = cancel.clone();
            match tokio::task::spawn_blocking(move || {
                let snap = super::m4::build_prometheus_extended_snapshot_from_parts(
                    &paths,
                    storage.as_deref(),
                    inspector.as_ref(),
                    &cache,
                    &pending,
                    resources,
                );
                broomie_monitor::push_otlp_metrics(&snap, &otlp_cfg, Some(&cancel_bg))
            })
            .await
            {
                Ok(Ok(receipt)) => crate::events::OtlpPushReport {
                    succeeded: true,
                    status_code: Some(receipt.status),
                    metrics_sent: receipt.metrics_sent,
                    endpoint,
                    message: format!(
                        "HTTP {} · {} metrics pushed",
                        receipt.status, receipt.metrics_sent
                    ),
                    pushed_at: Utc::now(),
                },
                Ok(Err(err)) => {
                    let status_code = match err {
                        broomie_monitor::OtlpError::HttpStatus { status, .. } => Some(status),
                        _ => None,
                    };
                    crate::events::OtlpPushReport {
                        succeeded: false,
                        status_code,
                        metrics_sent: 0,
                        endpoint,
                        message: err.to_string(),
                        pushed_at: Utc::now(),
                    }
                }
                Err(err) => crate::events::OtlpPushReport {
                    succeeded: false,
                    status_code: None,
                    metrics_sent: 0,
                    endpoint,
                    message: format!("OTLP push join error: {err}"),
                    pushed_at: Utc::now(),
                },
            }
        }
        #[cfg(not(feature = "http-client"))]
        {
            let _ = cancel;
            crate::events::OtlpPushReport {
                succeeded: false,
                status_code: None,
                metrics_sent: 0,
                endpoint,
                message: "HTTP client feature is disabled in this build".to_string(),
                pushed_at: now,
            }
        }
    }

    pub(super) async fn cmd_push_otlp_metrics_now(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot push OTLP metrics in read-only mode".to_string(),
            ));
        }
        let report = self.push_otlp_once_report(&cancel).await;
        Self::emit(&events, CoreEvent::OtlpPushCompleted(report)).await;
        Ok(())
    }

    pub(super) async fn cmd_test_alert_sinks_now(
        &self,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Result<(), BroomieError> {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        if self.read_only {
            return Err(BroomieError::ReadOnly(
                "cannot send test notifications to alert sinks in read-only mode".to_string(),
            ));
        }
        let cfg = self.read_config();
        let tested_at = Utc::now();
        if cfg.alert_sinks.is_empty() {
            Self::emit(
                &events,
                CoreEvent::AlertSinksTested {
                    results: Vec::new(),
                    tested_at,
                },
            )
            .await;
            return Ok(());
        }
        #[cfg(feature = "http-client")]
        let results = {
            let hostname =
                (!self.profile.hostname.is_empty()).then(|| self.profile.hostname.clone());
            tokio::task::spawn_blocking(move || {
                let mut alert = broomie_monitor::AlertNotification::new(
                    "Broomie Test Alert",
                    "Manual alert sink verification triggered from System Monitor.",
                    broomie_monitor::AlertSeverity::Info,
                );
                alert.host = hostname;
                alert.source = "monitor_test".to_string();
                alert.tags = vec!["test".to_string(), "broomie".to_string()];
                let outcomes = dispatch_alert_to_sinks_for_config(&cfg, &alert);
                outcomes
                    .into_iter()
                    .map(|o| {
                        let target = cfg
                            .alert_sinks
                            .get(o.sink_index)
                            .map(broomie_monitor::AlertSinkConfig::redacted_target)
                            .unwrap_or_default();
                        match o.result {
                            Ok(receipt) => crate::events::AlertSinkTestStatus {
                                sink_index: o.sink_index,
                                sink_kind: o.sink_kind.to_string(),
                                redacted_target: target,
                                succeeded: true,
                                status_code: Some(receipt.status),
                                message: format!("HTTP {}", receipt.status),
                            },
                            Err(err) => {
                                let status_code = match err {
                                    broomie_monitor::AlertSinkError::HttpStatus {
                                        status, ..
                                    } => Some(status),
                                    _ => None,
                                };
                                crate::events::AlertSinkTestStatus {
                                    sink_index: o.sink_index,
                                    sink_kind: o.sink_kind.to_string(),
                                    redacted_target: target,
                                    succeeded: false,
                                    status_code,
                                    message: err.to_string(),
                                }
                            }
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .map_err(|e| BroomieError::Other(format!("alert sink test join error: {e}")))?
        };
        #[cfg(not(feature = "http-client"))]
        let results: Vec<crate::events::AlertSinkTestStatus> = cfg
            .alert_sinks
            .iter()
            .enumerate()
            .map(|(sink_index, sink)| crate::events::AlertSinkTestStatus {
                sink_index,
                sink_kind: sink.kind_name().to_string(),
                redacted_target: sink.redacted_target(),
                succeeded: false,
                status_code: None,
                message: "HTTP client feature is disabled in this build".to_string(),
            })
            .collect();

        Self::emit(&events, CoreEvent::AlertSinksTested { results, tested_at }).await;
        Ok(())
    }
}

pub(crate) fn quarantine_file_with_db(
    path: &Path,
    paths: &StandardPaths,
    db: &broomie_storage::StorageDb,
    reason: String,
    rule_id: String,
    severity: String,
) -> Result<QuarantineEntryRecord, BroomieError> {
    let outcome = quarantine_file(
        path,
        paths,
        QuarantineMetadata {
            entry_id: String::new(),
            reason,
            rule_id,
            severity,
        },
    )?;
    let rec = QuarantineEntryRecord {
        id: outcome.entry_id,
        original_path: outcome.original_path.to_string_lossy().into_owned(),
        quarantine_path: outcome.quarantine_path.to_string_lossy().into_owned(),
        blake3_hex: outcome.blake3_hex,
        size_bytes: outcome.size_bytes,
        unix_mode: outcome.unix_mode,
        reason: outcome.reason,
        rule_id: outcome.rule_id,
        severity: outcome.severity,
        cipher_suite: QUARANTINE_CIPHER_SUITE.to_string(),
        nonce_hex: outcome.nonce_hex,
        quarantined_at_ms: outcome.quarantined_at_ms,
        restored_at_ms: None,
        status: "quarantined".to_string(),
    };
    if let Err(db_err) = db.upsert_quarantine_entry(&rec) {
        let req = QuarantineRestoreRequest {
            entry_id: rec.id.clone(),
            original_path: PathBuf::from(&rec.original_path),
            quarantine_path: PathBuf::from(&rec.quarantine_path),
            blake3_hex: rec.blake3_hex.clone(),
            size_bytes: rec.size_bytes,
            unix_mode: rec.unix_mode,
            dest_override: None,
        };
        match restore_quarantined_file(&req, paths, ConflictPolicy::Skip, false) {
            Ok(restored) if !restored.skipped => {
                if let Err(rm_err) = std::fs::remove_file(&rec.quarantine_path)
                    && rm_err.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::warn!(
                        blob = %rec.quarantine_path,
                        %rm_err,
                        "failed removing rolled-back quarantine blob"
                    );
                }
            }
            Ok(_) => {
                tracing::warn!(
                    path = %rec.original_path,
                    blob = %rec.quarantine_path,
                    "skipped rollback restore because destination reappeared concurrently"
                );
            }
            Err(restore_err) => {
                tracing::error!(
                    path = %rec.original_path,
                    blob = %rec.quarantine_path,
                    %restore_err,
                    "failed rolling back quarantine after DB error"
                );
            }
        }
        return Err(db_err.into());
    }
    Ok(rec)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[cfg(feature = "http-client")]
    #[test]
    fn dataset_http_options_enforce_https_ssrf_and_byte_cap() {
        let opts = build_dataset_http_options("https://example.com/pack.bin?a=1");
        assert!(opts.https_only);
        assert_eq!(opts.max_redirects, 5);
        assert_eq!(opts.max_response_bytes, MAX_DATASET_PACK_BYTES);
        assert_eq!(
            opts.ssrf_policy,
            broomie_platform::http::SsrfPolicy::public_only()
        );
        assert_eq!(opts.url, "https://example.com/pack.bin?a=1");
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_child_stdout_kills_child_immediately_on_overflow() {
        let child = Command::new("sh")
            .args([
                "-c",
                "while :; do printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; done",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh stream");
        let err = read_bounded_child_stdout(child, 1024, "test stream")
            .expect_err("oversized stream must fail");
        assert!(
            err.to_string().contains("safety limit"),
            "unexpected error: {err}"
        );

        let small = Command::new("sh")
            .args(["-c", "printf 'hello'"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh small");
        let bytes = read_bounded_child_stdout(small, 1024, "test stream")
            .expect("small stream must succeed");
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn parse_lsappinfo_pid_extracts_positive_pid() {
        assert_eq!(parse_lsappinfo_pid("\"pid\"=4321\n"), Some(4321));
        assert_eq!(parse_lsappinfo_pid("  pid = 987 \n"), Some(987));
        assert_eq!(parse_lsappinfo_pid("0\n"), None);
        assert_eq!(parse_lsappinfo_pid("not-a-pid"), None);
    }

    #[test]
    fn core16_webhook_validation_blocks_ssrf_and_non_https_urls() {
        assert!(validate_trigger_webhook_url("http://hooks.example.com/1").is_err());
        assert!(validate_trigger_webhook_url("file:///etc/passwd").is_err());
        assert!(validate_trigger_webhook_url("https://localhost/hook").is_err());
        assert!(validate_trigger_webhook_url("https://127.0.0.1:8443/hook").is_err());
        assert!(validate_trigger_webhook_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_trigger_webhook_url("https://10.0.0.5/internal").is_err());
        assert!(validate_trigger_webhook_url("https://192.168.1.10/hook").is_err());
        assert!(validate_trigger_webhook_url("https://100.64.0.1/hook").is_err());
        assert!(validate_trigger_webhook_url("https://[::1]/hook").is_err());
        assert!(validate_trigger_webhook_url("https://[fe80::1]/hook").is_err());
        assert!(validate_trigger_webhook_url("https://metadata.google.internal/x").is_err());
        assert!(validate_trigger_webhook_url("https://user@hooks.example.com/x").is_err());

        let (norm, host, port) =
            validate_trigger_webhook_url("https://hooks.slack.com/services/T00/B00/XXX")
                .expect("public HTTPS webhook allowed");
        assert_eq!(norm, "https://hooks.slack.com/services/T00/B00/XXX");
        assert_eq!(host, "hooks.slack.com");
        assert_eq!(port, 443);

        let (_norm2, host2, port2) =
            validate_trigger_webhook_url("https://93.184.216.34:8443/webhook")
                .expect("public IP HTTPS webhook allowed");
        assert_eq!(host2, "93.184.216.34");
        assert_eq!(port2, 8443);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn core16_evaluate_triggers_dispatches_validated_hook_and_rejects_ssrf_webhook() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let backend = RealCoreBackend::new_with_paths(paths).expect("backend");
        let (tx, _rx) = mpsc::channel(16);

        // SSRF webhook rule must be rejected on upsert.
        let bad_webhook = TriggerRuleRecord {
            id: "ssrf-hook".into(),
            name: "SSRF Webhook".into(),
            enabled: true,
            metric: "cpu_percent".into(),
            comparator: "gte".into(),
            threshold_value: 0.0,
            sustained_secs: 0,
            action_kind: "webhook".into(),
            action_target: Some("https://127.0.0.1/internal".into()),
            cooldown_secs: 60,
            last_triggered_ms: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        assert!(
            backend
                .cmd_upsert_trigger_rule(bad_webhook, tx.clone())
                .await
                .is_err()
        );

        // Non-shell Hook executable (`/usr/bin/touch` or `/bin/touch`) must actually execute when fired.
        let touch_bin = ["/usr/bin/touch", "/bin/touch"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .expect("touch binary available");
        let marker = tmp.path().join("hook-fired.marker");
        let hook_rule = TriggerRuleRecord {
            id: "hook-touch".into(),
            name: "Touch Marker Hook".into(),
            enabled: true,
            metric: "cpu_percent".into(),
            comparator: "gte".into(),
            threshold_value: 0.0,
            sustained_secs: 0,
            action_kind: "hook".into(),
            action_target: Some(format!("{touch_bin} {}", marker.display())),
            cooldown_secs: 60,
            last_triggered_ms: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        backend
            .cmd_upsert_trigger_rule(hook_rule, tx)
            .await
            .expect("upsert valid hook rule");

        let mut resources = backend
            .sample_resources_snapshot()
            .await
            .expect("sample resources");
        resources.cpu_total_percent = 25.0;
        let fired = backend
            .evaluate_triggers_with_snapshots(&resources, None)
            .await
            .expect("evaluate triggers");
        assert_eq!(fired.len(), 1);
        assert!(
            marker.is_file(),
            "validated non-shell Hook target must execute when rule fires"
        );
    }

    #[test]
    fn quarantine_db_failure_rolls_back_bqv_and_restores_original_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let src = paths.home.join("suspect.bin");
        std::fs::create_dir_all(&paths.home).expect("mkdir home");
        std::fs::write(&src, b"suspicious payload bytes").expect("write source");

        let db_path = paths.broomie_telemetry_db();
        {
            let _rw = broomie_storage::StorageDb::open(&db_path).expect("init db");
        }
        let ro_db = broomie_storage::StorageDb::open_read_only(&db_path)
            .expect("open ro db")
            .expect("ro db present");

        let err = quarantine_file_with_db(
            &src,
            &paths,
            &ro_db,
            "test-db-failure".to_string(),
            "rule.test".to_string(),
            "high".to_string(),
        )
        .expect_err("read-only DB failure must roll back quarantine");
        let _ = err;

        // Original file must remain intact and ZERO orphan `.bqv` blobs may linger.
        assert_eq!(
            std::fs::read(&src).expect("original file restored"),
            b"suspicious payload bytes"
        );
        let blobs_dir = paths.data_dir.join("quarantine/blobs");
        let bqv_count = std::fs::read_dir(&blobs_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("bqv"))
            .count();
        assert_eq!(
            bqv_count, 0,
            "failed DB write must leave zero orphan .bqv files"
        );
    }

    #[tokio::test]
    async fn trigger_dry_run_clean_preview_creates_proposal_with_zero_deletion_and_pushes_alert() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let db = broomie_storage::StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
        let cfg = BroomieConfig {
            idle_days: 0,
            ..BroomieConfig::default()
        };

        let stale_file = paths.home.join(".cache/dummy.tmp");
        std::fs::create_dir_all(stale_file.parent().expect("parent")).expect("mkdir cache");
        std::fs::write(&stale_file, b"keep-me-untouched").expect("write stale");

        let backend = RealCoreBackend::with_context(
            broomie_platform::PlatformProfile::detect(),
            paths.clone(),
            cfg,
            Some(db),
        )
        .expect("real backend");

        let (tx, _rx) = mpsc::channel(16);
        let rule = TriggerRuleRecord {
            id: "dry-run-clean-rule".into(),
            name: "Disk Dry Run Preview".into(),
            enabled: true,
            metric: "cpu_percent".into(),
            comparator: "gte".into(),
            threshold_value: 0.0,
            sustained_secs: 0,
            action_kind: "dry_run_clean_preview".into(),
            action_target: None,
            cooldown_secs: 60,
            last_triggered_ms: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        backend
            .cmd_upsert_trigger_rule(rule, tx)
            .await
            .expect("upsert trigger rule");

        let mut resources = backend
            .sample_resources_snapshot()
            .await
            .expect("sample resources");
        resources.cpu_total_percent = 50.0;
        let fired = backend
            .evaluate_triggers_with_snapshots(&resources, None)
            .await
            .expect("evaluate triggers");
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].action_kind, TriggerActionKind::DryRunCleanPreview);

        // Two-Tier Boundary: DryRunCleanPreview creates a SignedCleanupProposal in DB and NEVER deletes!
        assert!(
            stale_file.is_file(),
            "DryRunCleanPreview trigger must perform ZERO deletions"
        );
        let proposals = backend
            .storage_arc()
            .expect("storage")
            .list_signed_cleanup_proposals(10)
            .expect("list proposals");
        assert!(
            !proposals.is_empty(),
            "DryRunCleanPreview must persist a signed cleanup proposal"
        );
        assert_eq!(proposals[0].status, "pending");
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn dispatch_alert_to_sinks_for_config_honors_private_cidr_allowlist() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept webhook");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .expect("set read timeout");
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&raw);
                        if let Some(hdr_end) = text.find("\r\n\r\n") {
                            let content_len = text[..hdr_end]
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if raw.len() >= hdr_end + 4 + content_len {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .expect("write mock webhook 200 OK");
            String::from_utf8_lossy(&raw).into_owned()
        });

        let sink = broomie_monitor::AlertSinkConfig::GenericWebhook {
            url: format!("http://127.0.0.1:{port}/hooks/alerts"),
            headers: vec![],
        };
        let alert = broomie_monitor::AlertNotification::new(
            "Headless Alert Test",
            "Disk threshold reached",
            broomie_monitor::AlertSeverity::Warning,
        );

        // 1. Strict default (no allowed_private_cidrs) blocks loopback HTTP sink!
        let strict_cfg = BroomieConfig {
            alert_sinks: vec![sink.clone()],
            ..BroomieConfig::default()
        };
        let blocked_outcomes = dispatch_alert_to_sinks_for_config(&strict_cfg, &alert);
        assert_eq!(blocked_outcomes.len(), 1);
        assert!(blocked_outcomes[0].result.is_err());

        // 2. Opted-in loopback CIDR delivers to homelab sink cleanly!
        let opted_cfg = BroomieConfig {
            alert_sinks: vec![sink],
            allowed_private_cidrs: vec!["127.0.0.0/8".to_string()],
            ..BroomieConfig::default()
        };
        let ok_outcomes = dispatch_alert_to_sinks_for_config(&opted_cfg, &alert);
        assert_eq!(ok_outcomes.len(), 1);
        assert!(
            ok_outcomes[0].result.is_ok(),
            "opted-in loopback sink failed: {:?}",
            ok_outcomes[0].result
        );

        let raw_req = handle.join().expect("server thread");
        assert!(raw_req.contains("Headless Alert Test"));
    }

    #[test]
    fn periodic_wifi_lan_anomaly_probe_is_throttled_to_at_least_60s() {
        let t0 = Instant::now();
        assert!(should_probe_wifi_lan_anomalies(
            None,
            t0,
            PERIODIC_WIFI_LAN_ANOMALY_INTERVAL
        ));
        assert!(!should_probe_wifi_lan_anomalies(
            Some(t0),
            t0 + Duration::from_secs(5),
            PERIODIC_WIFI_LAN_ANOMALY_INTERVAL
        ));
        assert!(!should_probe_wifi_lan_anomalies(
            Some(t0),
            t0 + Duration::from_secs(59),
            PERIODIC_WIFI_LAN_ANOMALY_INTERVAL
        ));
        assert!(should_probe_wifi_lan_anomalies(
            Some(t0),
            t0 + Duration::from_secs(60),
            PERIODIC_WIFI_LAN_ANOMALY_INTERVAL
        ));
    }

    #[tokio::test]
    async fn sample_resources_lite_omits_processes_while_keeping_cpu_and_memory() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let backend = RealCoreBackend::with_context(
            crate::platform::PlatformProfile::detect(),
            paths,
            BroomieConfig::default(),
            None,
        )
        .expect("backend");
        let snap = backend
            .sample_resources_lite_snapshot()
            .await
            .expect("lite snapshot");
        assert!(snap.top_processes.is_empty());
        assert!(snap.process_energy.is_empty());
        assert!(snap.mem_total_bytes > 0);
        assert!(snap.hardware_spec.is_some());
    }

    #[tokio::test]
    async fn otlp_push_and_alert_sink_test_commands_report_disabled_when_unconfigured() {
        use crate::events::{CoreBackend, CoreCommand};
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let backend = RealCoreBackend::with_context(
            crate::platform::PlatformProfile::detect(),
            paths,
            BroomieConfig::default(),
            None,
        )
        .expect("backend");
        let (tx, mut rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        backend
            .execute(CoreCommand::PushOtlpMetricsNow, tx.clone(), cancel.clone())
            .await
            .expect("PushOtlpMetricsNow succeeds gracefully");
        let ev1 = rx.recv().await.expect("otlp event");
        assert!(matches!(
            ev1,
            CoreEvent::OtlpPushCompleted(ref r) if !r.succeeded
        ));

        backend
            .execute(CoreCommand::TestAlertSinksNow, tx, cancel)
            .await
            .expect("TestAlertSinksNow succeeds gracefully");
        let ev2 = rx.recv().await.expect("alert sinks event");
        assert!(matches!(
            ev2,
            CoreEvent::AlertSinksTested { ref results, .. } if results.is_empty()
        ));
    }

    #[tokio::test]
    async fn trigger_rules_cache_generation_blocks_stale_read_after_delete() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = StandardPaths::for_home(tmp.path().to_path_buf());
        let db = broomie_storage::StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
        let backend = RealCoreBackend::with_context(
            crate::platform::PlatformProfile::detect(),
            paths,
            BroomieConfig::default(),
            Some(db),
        )
        .expect("backend");

        let (tx, _rx) = mpsc::channel(8);
        let rule = TriggerRuleRecord {
            id: "r-stale-race".into(),
            name: "Race Rule".into(),
            enabled: true,
            metric: "cpu_percent".into(),
            comparator: "gte".into(),
            threshold_value: 90.0,
            sustained_secs: 0,
            action_kind: "notify".into(),
            action_target: None,
            cooldown_secs: 60,
            last_triggered_ms: None,
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        backend
            .cmd_upsert_trigger_rule(rule.clone(), tx.clone())
            .await
            .expect("upsert");

        // Snapshot generation BEFORE deletion (simulating a concurrent read in flight).
        let stale_gen = backend.snapshot_trigger_rules_gen().expect("snapshot gen");
        let stale_rules = vec![rule];

        // Delete the rule (bumps generation and caches `[]`).
        backend
            .cmd_delete_trigger_rule("r-stale-race".into(), tx)
            .await
            .expect("delete");

        // Stale read completes after delete and tries to store `[R1]` with `stale_gen`.
        backend.store_cached_trigger_rules_if_gen(stale_gen, &stale_rules);

        // Cache MUST still reflect the deletion (`[]`), never resurrecting `r-stale-race`.
        let cached = backend
            .cached_trigger_rules()
            .await
            .expect("cached trigger rules");
        assert!(
            cached.is_empty(),
            "stale read must not resurrect deleted trigger rule in cache: {cached:?}"
        );
    }

    #[test]
    fn open_mmdb_cached_evicts_entry_when_file_deleted_corrupted_or_non_file() {
        fn encode_ctrl_len(type_code: u8, len: usize, out: &mut Vec<u8>) {
            assert!(len < 29);
            if type_code >= 8 {
                out.push(len as u8);
                out.push(type_code - 7);
            } else {
                out.push((type_code << 5) | (len as u8));
            }
        }
        fn encode_str(s: &str, out: &mut Vec<u8>) {
            encode_ctrl_len(2, s.len(), out);
            out.extend_from_slice(s.as_bytes());
        }
        fn encode_uint(type_code: u8, val: u64, out: &mut Vec<u8>) {
            let bytes = val.to_be_bytes();
            let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(8);
            let slice = &bytes[first_nz..];
            encode_ctrl_len(type_code, slice.len(), out);
            out.extend_from_slice(slice);
        }
        fn minimal_valid_mmdb_bytes() -> Vec<u8> {
            // 1 empty 24-bit node (left=1, right=1 => not found), 16-byte data separator,
            // metadata marker, and minimal required metadata map.
            let mut out = vec![0, 0, 1, 0, 0, 1];
            out.extend_from_slice(&[0u8; 16]);
            out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
            encode_ctrl_len(7, 7, &mut out);
            encode_str("node_count", &mut out);
            encode_uint(6, 1, &mut out);
            encode_str("record_size", &mut out);
            encode_uint(5, 24, &mut out);
            encode_str("ip_version", &mut out);
            encode_uint(5, 6, &mut out);
            encode_str("database_type", &mut out);
            encode_str("GeoLite2-Test", &mut out);
            encode_str("binary_format_major_version", &mut out);
            encode_uint(5, 2, &mut out);
            encode_str("binary_format_minor_version", &mut out);
            encode_uint(5, 0, &mut out);
            encode_str("build_epoch", &mut out);
            encode_uint(9, 1_700_000_000, &mut out);
            out
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let mmdb_path = tmp.path().join("GeoLite2-Test.mmdb");
        let valid_bytes = minimal_valid_mmdb_bytes();
        let cache: Mutex<HashMap<PathBuf, CachedMmdb>> = Mutex::new(HashMap::new());

        // 1. Load valid MMDB -> cached.
        std::fs::write(&mmdb_path, &valid_bytes).expect("write valid mmdb");
        assert!(open_mmdb_cached_in(&cache, &mmdb_path).is_some());
        assert!(cache.lock().expect("lock").contains_key(&mmdb_path));

        // 2. Delete file -> metadata fails -> entry must be evicted.
        std::fs::remove_file(&mmdb_path).expect("remove mmdb");
        assert!(open_mmdb_cached_in(&cache, &mmdb_path).is_none());
        assert!(!cache.lock().expect("lock").contains_key(&mmdb_path));

        // 3. Re-load valid MMDB, then corrupt it -> MmdbReader::open fails -> entry evicted.
        std::fs::write(&mmdb_path, &valid_bytes).expect("rewrite valid mmdb");
        assert!(open_mmdb_cached_in(&cache, &mmdb_path).is_some());
        assert!(cache.lock().expect("lock").contains_key(&mmdb_path));
        std::fs::write(&mmdb_path, b"corrupt-not-mmdb").expect("write corrupt");
        assert!(open_mmdb_cached_in(&cache, &mmdb_path).is_none());
        assert!(!cache.lock().expect("lock").contains_key(&mmdb_path));

        // 4. Re-load valid MMDB, then replace with directory -> !is_file() -> entry evicted.
        std::fs::write(&mmdb_path, &valid_bytes).expect("rewrite valid mmdb 2");
        assert!(open_mmdb_cached_in(&cache, &mmdb_path).is_some());
        assert!(cache.lock().expect("lock").contains_key(&mmdb_path));
        std::fs::remove_file(&mmdb_path).expect("remove file");
        std::fs::create_dir(&mmdb_path).expect("mkdir at mmdb_path");
        assert!(open_mmdb_cached_in(&cache, &mmdb_path).is_none());
        assert!(!cache.lock().expect("lock").contains_key(&mmdb_path));
    }

    #[tokio::test]
    async fn cmd_sample_network_context_returns_cancelled_immediately_while_probe_blocks() {
        let (tx, mut rx) = mpsc::channel(4);
        let cancel = CancellationToken::new();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let cancel_trigger = cancel.clone();
        let task = tokio::spawn(async move {
            RealCoreBackend::cmd_sample_network_context_with(tx, cancel_trigger, move |cancel_bg| {
                started_tx.send(()).ok();
                release_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .ok();
                if cancel_bg.is_cancelled() {
                    return Err(BroomieError::Cancelled);
                }
                Ok(crate::events::NetworkContextSnapshot {
                    wifi: Vec::new(),
                    lan_neighbors: Vec::new(),
                    interfaces: Vec::new(),
                    dns_posture: None,
                    tailscale_exposures: Vec::new(),
                    public_ip: None,
                    public_ip_updated_at: None,
                    latency: None,
                    sampled_at: Utc::now(),
                })
            })
            .await
        });

        // Wait until the blocking probe has entered the blocking thread pool.
        tokio::time::timeout(std::time::Duration::from_secs(2), started_rx)
            .await
            .expect("blocking probe should start within timeout")
            .expect("blocking probe should signal start");

        // Cancel while the blocking probe is still blocked on `release_rx`.
        cancel.cancel();

        let res = tokio::time::timeout(std::time::Duration::from_millis(500), task)
            .await
            .expect("cmd_sample_network_context must return immediately on cancel without waiting for blocking probe")
            .expect("task join");
        assert!(
            matches!(res, Err(BroomieError::Cancelled)),
            "expected Cancelled, got {res:?}"
        );
        assert!(
            rx.try_recv().is_err(),
            "cancelled sample must not emit NetworkContextReady"
        );

        // Release the background blocking thread cleanly so test teardown doesn't wait.
        release_tx.send(()).ok();
    }

    #[tokio::test]
    async fn v13_ticks_use_single_light_process_scan_without_listening_ports() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let db = StorageDb::open_in_memory().expect("in-memory db");
        let mock = Arc::new(broomie_platform::MockProcessBackend::new(
            vec![broomie_platform::ProcessInfo {
                pid: 4242,
                ppid: Some(1),
                pgid: Some(4242),
                name: "nonexistent-test-proc".to_string(),
                cmd: vec!["nonexistent-test-proc".to_string()],
                exe: None,
                cwd: None,
                status: broomie_platform::ProcessStatus::Sleeping,
                cpu_percent: 0.0,
                memory_bytes: 1024,
                written_bytes: 0,
                start_time_secs: 100,
                run_time_secs: 10,
                listening_ports: vec![8080],
            }],
            9999,
        ));
        let backend = RealCoreBackend::with_context(
            broomie_platform::PlatformProfile::detect(),
            paths,
            crate::config::BroomieConfig::default(),
            Some(db),
        )
        .expect("real backend")
        .with_process_backends(mock.clone(), mock.clone());

        let _ = backend
            .run_v13_probalance_pass(true)
            .await
            .expect("probalance pass");
        assert_eq!(mock.list_full_calls(), 0);
        assert_eq!(mock.list_light_calls(), 1);

        let _ = backend
            .run_v13_network_rollup_tick()
            .await
            .expect("network rollup tick");
        assert_eq!(mock.list_full_calls(), 0);
        assert_eq!(
            mock.list_light_calls(),
            2,
            "network rollup tick must only scan processes once"
        );

        let _ = backend
            .evaluate_network_anomalies_live(false)
            .await
            .expect("network anomaly tick");
        assert_eq!(mock.list_full_calls(), 0);
        assert_eq!(mock.list_light_calls(), 3);
    }

    #[tokio::test]
    async fn sample_public_ip_honors_cache_force_and_cancel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let backend = RealCoreBackend::new_with_paths(paths).expect("real backend");
        let (tx, mut rx) = mpsc::channel(8);

        // Cancelled before entry must not call fetch_fn.
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = backend
            .cmd_sample_public_ip_with(false, tx.clone(), cancelled, || {
                panic!("fetch_fn must not run when cancelled")
            })
            .await
            .expect_err("cancelled");
        assert!(matches!(err, BroomieError::Cancelled));

        // First call populates cache.
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c1 = std::sync::Arc::clone(&calls);
        backend
            .cmd_sample_public_ip_with(false, tx.clone(), CancellationToken::new(), move || {
                c1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some("203.0.113.10".to_string())
            })
            .await
            .expect("first fetch");
        let ev1 = rx.recv().await.expect("ev1");
        assert!(matches!(
            ev1,
            CoreEvent::PublicIpReady {
                ip: Some(ref ip),
                ..
            } if ip == "203.0.113.10"
        ));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Second non-forced call hits cache.
        let c2 = std::sync::Arc::clone(&calls);
        backend
            .cmd_sample_public_ip_with(false, tx.clone(), CancellationToken::new(), move || {
                c2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some("198.51.100.1".to_string())
            })
            .await
            .expect("cached fetch");
        let ev2 = rx.recv().await.expect("ev2");
        assert!(matches!(
            ev2,
            CoreEvent::PublicIpReady {
                ip: Some(ref ip),
                ..
            } if ip == "203.0.113.10"
        ));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Forced call bypasses cache.
        let c3 = std::sync::Arc::clone(&calls);
        backend
            .cmd_sample_public_ip_with(true, tx, CancellationToken::new(), move || {
                c3.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some("198.51.100.99".to_string())
            })
            .await
            .expect("forced fetch");
        let ev3 = rx.recv().await.expect("ev3");
        assert!(matches!(
            ev3,
            CoreEvent::PublicIpReady {
                ip: Some(ref ip),
                ..
            } if ip == "198.51.100.99"
        ));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn network_usage_records_resets_persists_and_exports() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home.clone());
        let backend = RealCoreBackend::new_with_paths(paths).expect("real backend");
        let (tx, mut rx) = mpsc::channel(8);

        backend.record_network_usage_sample(1_000, 500, Some(100));
        backend.record_network_usage_sample(5_096, 2_548, Some(102));

        backend
            .cmd_get_network_usage(tx.clone())
            .await
            .expect("get usage");
        let ev = rx.recv().await.expect("usage event");
        match ev {
            CoreEvent::NetworkUsageUpdated(snap) => {
                assert_eq!(snap.cumulative_rx_bytes, 4_096);
                assert_eq!(snap.cumulative_tx_bytes, 2_048);
                assert_eq!(snap.session_rx_bytes, 4_096);
                assert_eq!(snap.session_tx_bytes, 2_048);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let export_path = dir.path().join("exports").join("usage.csv");
        backend
            .cmd_export_network_usage_report(
                export_path.clone(),
                broomie_monitor::NetworkUsageExportFormat::Csv,
                tx.clone(),
                CancellationToken::new(),
            )
            .await
            .expect("export usage");
        let ev2 = rx.recv().await.expect("export event");
        assert!(matches!(
            ev2,
            CoreEvent::NetworkUsageExported {
                format: broomie_monitor::NetworkUsageExportFormat::Csv,
                ..
            }
        ));
        let csv = std::fs::read_to_string(&export_path).expect("read csv");
        assert!(csv.starts_with("date,rx_bytes,tx_bytes,total_bytes\n"));
        assert!(csv.contains(",4096,2048,6144\n"));

        backend
            .cmd_reset_network_usage(tx.clone())
            .await
            .expect("reset usage");
        let ev3 = rx.recv().await.expect("reset event");
        match ev3 {
            CoreEvent::NetworkUsageUpdated(snap) => {
                assert_eq!(snap.cumulative_rx_bytes, 0);
                assert_eq!(snap.cumulative_tx_bytes, 0);
                assert!(snap.daily.is_empty());
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(
            backend.network_usage_path().is_file(),
            "reset must persist network_usage.json immediately"
        );

        // Exporting over an existing file must fail cleanly instead of overwriting.
        let overwrite_err = backend
            .cmd_export_network_usage_report(
                export_path.clone(),
                broomie_monitor::NetworkUsageExportFormat::Csv,
                tx,
                CancellationToken::new(),
            )
            .await
            .expect_err("must refuse overwriting existing export");
        assert!(overwrite_err.to_string().contains("refusing to overwrite"));
    }

    #[tokio::test]
    async fn network_usage_drop_flushes_dirty_ledger_and_reset_preserves_anchor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let usage_path = paths.data_dir.join("network_usage.json");

        {
            let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("real backend");
            backend.record_network_usage_sample(10_000, 5_000, Some(100));
            backend.record_network_usage_sample(12_000, 6_000, Some(105));
            let (tx, mut rx) = mpsc::channel(4);
            backend.cmd_reset_network_usage(tx).await.expect("reset");
            let _ = rx.recv().await;
            // After reset, anchor must remain (12_000, 6_000) so next sample counts delta only.
            backend.record_network_usage_sample(13_000, 6_500, Some(110));
            let ledger = backend.network_usage_ledger.lock().expect("ledger lock");
            assert_eq!(ledger.cumulative_rx_bytes, 1_000);
            assert_eq!(ledger.cumulative_tx_bytes, 500);
            assert_eq!(ledger.last_raw_rx_bytes, 13_000);
            assert_eq!(ledger.last_raw_tx_bytes, 6_500);
        }

        // Drop must have flushed the latest dirty state to disk.
        let reloaded = broomie_monitor::NetworkUsageLedger::load_from_path(&usage_path)
            .expect("reloaded ledger");
        assert_eq!(reloaded.cumulative_rx_bytes, 1_000);
        assert_eq!(reloaded.cumulative_tx_bytes, 500);
    }

    #[tokio::test]
    async fn network_usage_stale_saver_cannot_overwrite_newer_reset() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let backend = RealCoreBackend::new_with_paths(paths).expect("real backend");

        backend.record_network_usage_sample(100, 100, Some(10));
        backend.record_network_usage_sample(5_100, 2_100, Some(20));

        // Hold save_lock to simulate a stalled pre-reset saver thread.
        let save_guard = backend.network_usage_save_lock.lock().expect("save lock");
        let path = backend.network_usage_path();
        let ledger = Arc::clone(&backend.network_usage_ledger);
        let save_lock = Arc::clone(&backend.network_usage_save_lock);
        let gen_counter = Arc::clone(&backend.network_usage_gen);
        let saved_gen = Arc::clone(&backend.network_usage_saved_gen);
        let last_save = Arc::clone(&backend.last_network_usage_save);
        let stalled = tokio::task::spawn_blocking(move || {
            persist_network_usage_latest(
                &path,
                &ledger,
                &save_lock,
                &gen_counter,
                &saved_gen,
                &last_save,
            )
        });

        // Perform reset while stalled saver waits on save_lock.
        let reset_ev = {
            let mut l = backend.network_usage_ledger.lock().expect("ledger");
            let rx = l.last_raw_rx_bytes;
            let tx = l.last_raw_tx_bytes;
            l.reset(rx, tx, Utc::now());
            backend.network_usage_gen.fetch_add(1, Ordering::AcqRel);
            l.snapshot(broomie_monitor::NetworkUsageResetSchedule::Never)
        };
        assert_eq!(reset_ev.cumulative_rx_bytes, 0);
        drop(save_guard);

        stalled.await.expect("join").expect("persist ok");
        let reloaded =
            broomie_monitor::NetworkUsageLedger::load_from_path(&backend.network_usage_path())
                .expect("reloaded ledger");
        assert_eq!(reloaded.cumulative_rx_bytes, 0);
        assert_eq!(reloaded.cumulative_tx_bytes, 0);
    }

    #[tokio::test]
    async fn public_ip_cancelled_after_fetch_does_not_populate_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let backend = RealCoreBackend::new_with_paths(paths).expect("real backend");
        let (tx, _rx) = mpsc::channel(4);

        let cancel = CancellationToken::new();
        let cancel_in_fn = cancel.clone();
        let err = backend
            .cmd_sample_public_ip_with(true, tx, cancel, move || {
                cancel_in_fn.cancel();
                Some("203.0.113.77".to_string())
            })
            .await
            .expect_err("must cancel");
        assert!(matches!(err, BroomieError::Cancelled));
        assert!(
            backend
                .public_ip_cache
                .lock()
                .expect("cache lock")
                .is_none(),
            "cancelled fetch must not write public_ip_cache"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn network_usage_export_rejects_symlink_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).expect("mkdir home");
        let paths = StandardPaths::for_home(home);
        let backend = RealCoreBackend::new_with_paths(paths).expect("real backend");
        let (tx, _rx) = mpsc::channel::<CoreEvent>(4);

        {
            let target_real = dir.path().join("real.csv");
            std::fs::write(&target_real, "keep").expect("write real");
            let symlink_path = dir.path().join("link.csv");
            std::os::unix::fs::symlink(&target_real, &symlink_path).expect("symlink");
            let err = backend
                .cmd_export_network_usage_report(
                    symlink_path,
                    broomie_monitor::NetworkUsageExportFormat::Csv,
                    tx,
                    CancellationToken::new(),
                )
                .await
                .expect_err("must reject symlink");
            assert!(matches!(err, BroomieError::SafetyViolation(_)));
            assert_eq!(
                std::fs::read_to_string(&target_real).expect("read real"),
                "keep"
            );
        }
        #[cfg(not(unix))]
        let _ = (backend, tx);
    }
}
