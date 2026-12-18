use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use broomie_platform::{
    PlatformError, PlatformProfile, ProcessInfo, ProcessInspector, StandardPaths, SupportStatus,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use crate::browser::ServiceWorkerCacheCleaner;
use crate::cloud::CloudDehydrationCleaner;
use crate::dev::{
    AgentStorageCleaner, AiDevCleaner, AiModelsCleaner, DockerDevCleaner, GitHygieneCleaner,
    GoDevCleaner, HomeProjectScanner, JvmMobileDevCleaner, MiseDevCleaner, NodeDevCleaner,
    OtherLangsDevCleaner, PythonDevCleaner, RustDevCleaner, SdkRetentionCleaner, ToolchainsCleaner,
    VmCompactCleaner,
};
use crate::error::CleanerError;
use crate::messenger::MessengerCacheCleaner;
use crate::privacy::{BrowserPrivacyCleaner, OsTracesCleaner, SqliteVacuumCleaner};
use crate::rule_engine::{RuleCleaner, load_rules};
#[cfg(target_os = "linux")]
use crate::system::LinuxSystemCleaner;
#[cfg(target_os = "macos")]
use crate::system::MacosSystemCleaner;
#[cfg(target_os = "windows")]
use crate::system::WindowsSystemCleaner;
use crate::system::{
    CommonSystemCleaner, CreativeStudioCleaner, GamingSandboxesCleaner, InstallerCleaner,
    K8sHomelabCleaner, MailAttachmentsCleaner,
};
use crate::traits::{CleanItem, CleanMethod, CleanerModule, ScanContext, ScanFilter};

tokio::task_local! {
    static SWEEP_DAYS_OVERRIDE: Option<u64>;
}

pub(crate) fn current_sweep_days_override() -> Option<u64> {
    SWEEP_DAYS_OVERRIDE.try_with(|v| *v).ok().flatten()
}

/// Registry of built-in and rule-driven [`CleanerModule`] implementations.
#[derive(Default)]
pub struct CleanerRegistry {
    modules: Vec<Arc<dyn CleanerModule>>,
}

impl CleanerRegistry {
    /// Creates an empty [`CleanerRegistry`].
    pub fn new() -> Self {
        Self {
            modules: Vec::new(),
        }
    }

    /// Registers a [`CleanerModule`].
    pub fn register(&mut self, module: Arc<dyn CleanerModule>) {
        self.modules.push(module);
    }

    /// Constructs a [`CleanerRegistry`] populated with all OS-appropriate built-in cleaners
    /// and declarative TOML rules (including overrides from `paths.broomie_user_rules_dir()`).
    pub fn with_builtins(paths: &StandardPaths) -> Result<Self, CleanerError> {
        let mut registry = Self::new();

        // Gaming/sandboxes, Creative Studio, and K8s/Homelab cleaners run before generic
        // CommonSystemCleaner so save-protected Steam compatdata & specialized caches win dedup.
        registry.register(Arc::new(GamingSandboxesCleaner));
        registry.register(Arc::new(CreativeStudioCleaner));
        registry.register(Arc::new(K8sHomelabCleaner));

        // System cleaners (compile-time OS gating + runtime PlatformProfile filtering).
        registry.register(Arc::new(CommonSystemCleaner));
        registry.register(Arc::new(InstallerCleaner));
        registry.register(Arc::new(MailAttachmentsCleaner));
        registry.register(Arc::new(MessengerCacheCleaner));
        registry.register(Arc::new(CloudDehydrationCleaner::new()));
        #[cfg(target_os = "linux")]
        registry.register(Arc::new(LinuxSystemCleaner));
        #[cfg(target_os = "macos")]
        registry.register(Arc::new(MacosSystemCleaner));
        #[cfg(target_os = "windows")]
        registry.register(Arc::new(WindowsSystemCleaner));

        // Global developer toolchain cleaners.
        registry.register(Arc::new(RustDevCleaner));
        registry.register(Arc::new(GoDevCleaner));
        registry.register(Arc::new(NodeDevCleaner));
        registry.register(Arc::new(PythonDevCleaner));
        registry.register(Arc::new(DockerDevCleaner));
        registry.register(Arc::new(JvmMobileDevCleaner));
        registry.register(Arc::new(MiseDevCleaner));
        registry.register(Arc::new(OtherLangsDevCleaner));
        registry.register(Arc::new(AiDevCleaner));
        registry.register(Arc::new(AiModelsCleaner));
        registry.register(Arc::new(SdkRetentionCleaner));
        registry.register(Arc::new(ToolchainsCleaner));
        registry.register(Arc::new(VmCompactCleaner));

        // Single-pass $HOME project artifact scanner and Git worktree hygiene scanner.
        registry.register(Arc::new(HomeProjectScanner::new()));
        registry.register(Arc::new(GitHygieneCleaner));

        // Privacy & SQLite maintenance cleaners.
        registry.register(Arc::new(SqliteVacuumCleaner));
        registry.register(Arc::new(BrowserPrivacyCleaner));
        registry.register(Arc::new(ServiceWorkerCacheCleaner));
        registry.register(Arc::new(OsTracesCleaner));

        // Specialized AI coding agent storage, SQLite VACUUM, and revision/checkpoint pruner
        // (registered before RuleCleaner so age-gated FileDelete paths win deduplication).
        registry.register(Arc::new(AgentStorageCleaner));

        // Embedded TOML rules + user overrides.
        for rule in load_rules(paths)? {
            registry.register(Arc::new(RuleCleaner::new(rule)));
        }

        Ok(registry)
    }

    /// Returns all registered modules regardless of host support.
    pub fn modules(&self) -> &[Arc<dyn CleanerModule>] {
        &self.modules
    }

    /// Returns modules matching `filter` and supported on `profile`.
    pub fn matching_modules(
        &self,
        profile: &PlatformProfile,
        filter: &ScanFilter,
    ) -> Vec<Arc<dyn CleanerModule>> {
        self.modules
            .iter()
            .filter(|m| {
                let meta = m.meta();
                if let Some(cats) = &filter.categories
                    && !cats.contains(&meta.category)
                {
                    return false;
                }
                if let Some(ids) = &filter.only_ids {
                    let mod_prefix = format!("{}:", meta.id);
                    let matches_id = ids
                        .iter()
                        .any(|id| id == &meta.id || id.starts_with(&mod_prefix));
                    if !matches_id {
                        return false;
                    }
                }
                match m.support_status(profile) {
                    SupportStatus::Supported => true,
                    SupportStatus::NeedsElevation(_) => filter.include_elevation_locked,
                    SupportStatus::Unavailable { .. } => false,
                }
            })
            .cloned()
            .collect()
    }

    /// Scans all matching and supported modules under `ctx` and `filter`.
    pub async fn scan_all(
        &self,
        ctx: &ScanContext<'_>,
        filter: &ScanFilter,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        self.scan_all_inner(ctx, filter, cancel).await
    }

    /// Scans all matching and supported modules under `ctx` and `filter`, forwarding an optional
    /// `--sweep-days` override to `HomeProjectScanner` so Rust `target/` directories are walked
    /// once rather than re-scanned afterward.
    pub async fn scan_all_with_sweep_days(
        &self,
        ctx: &ScanContext<'_>,
        filter: &ScanFilter,
        sweep_days: Option<u64>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        SWEEP_DAYS_OVERRIDE
            .scope(sweep_days, self.scan_all_inner(ctx, filter, cancel))
            .await
    }

    async fn scan_all_inner(
        &self,
        ctx: &ScanContext<'_>,
        filter: &ScanFilter,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        let selected = self.matching_modules(ctx.profile, filter);
        let caching_inspector = CachingProcessInspector::new(ctx.inspector);
        let cached_ctx = ScanContext {
            profile: ctx.profile,
            paths: ctx.paths,
            inspector: &caching_inspector,
            idle_days_threshold: ctx.idle_days_threshold,
            excludes: ctx.excludes,
            whitelist_domains: ctx.whitelist_domains,
            scan_home_projects: ctx.scan_home_projects,
            include_recent_projects: ctx.include_recent_projects,
            progress_tx: ctx.progress_tx.clone(),
        };
        let (specialized, rule_cleaners): (Vec<_>, Vec<_>) =
            selected.into_iter().partition(|m| !m.is_rule_cleaner());
        let (specialized_main, fallback_sweeps): (Vec<_>, Vec<_>) = specialized
            .into_iter()
            .partition(|m| m.meta().id != "system.macos");

        let mut governed_roots: Vec<(String, PathBuf)> = Vec::new();
        for module in &specialized_main {
            let owner_id = module.meta().id;
            for root in module.governed_roots(&cached_ctx) {
                governed_roots.push((owner_id.clone(), normalize_dedup_path(&root)));
            }
        }

        let mut all_items = Vec::new();
        let mut seen_file_delete_paths: Vec<PathBuf> = Vec::new();
        let mut seen_sweep_paths: Vec<PathBuf> = Vec::new();

        // Phase 1: specialized built-ins (including SdkRetentionCleaner & AgentStorageCleaner) run
        // first so their age-gated / Keep-Latest-N items deterministically win deduplication.
        run_scan_phase(
            specialized_main,
            &cached_ctx,
            filter,
            cancel,
            &governed_roots,
            &mut seen_file_delete_paths,
            &mut seen_sweep_paths,
            &mut all_items,
        )
        .await?;

        // Phase 2: declarative RuleCleaners run after Phase 1.
        run_scan_phase(
            rule_cleaners,
            &cached_ctx,
            filter,
            cancel,
            &governed_roots,
            &mut seen_file_delete_paths,
            &mut seen_sweep_paths,
            &mut all_items,
        )
        .await?;

        // Phase 3: generic OS cache/log sweepers (e.g. `system.macos`) run last so dedicated
        // browser/app/agent/dev process guards & Keep-Latest-N policies always take precedence.
        run_scan_phase(
            fallback_sweeps,
            &cached_ctx,
            filter,
            cancel,
            &governed_roots,
            &mut seen_file_delete_paths,
            &mut seen_sweep_paths,
            &mut all_items,
        )
        .await?;

        Ok(all_items)
    }
}

fn normalize_dedup_path(path: &Path) -> PathBuf {
    let lex = crate::fs_util::normalize_lexical_path(path);
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        PathBuf::from(
            lex.to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase(),
        )
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        lex
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

const SCAN_MODULE_CONCURRENCY: usize = 8;

async fn run_scan_phase(
    modules: Vec<Arc<dyn CleanerModule>>,
    ctx: &ScanContext<'_>,
    filter: &ScanFilter,
    cancel: &CancellationToken,
    governed_roots: &[(String, PathBuf)],
    seen_file_delete_paths: &mut Vec<PathBuf>,
    seen_sweep_paths: &mut Vec<PathBuf>,
    all_items: &mut Vec<CleanItem>,
) -> Result<(), CleanerError> {
    if modules.is_empty() {
        return Ok(());
    }
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }

    let sem = Semaphore::new(SCAN_MODULE_CONCURRENCY);
    let mut futs = FuturesUnordered::new();

    for (idx, module) in modules.into_iter().enumerate() {
        let sem_ref = &sem;
        futs.push(async move {
            let _permit = sem_ref
                .acquire()
                .await
                .map_err(|_| CleanerError::Cancelled)?;
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let meta = module.meta();
            let scan_span = tracing::info_span!("cleaner_scan", module = %meta.id);
            async move {
                match module.scan(ctx, cancel).await {
                    Ok(items) => Ok((idx, items)),
                    Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
                    Err(err) => {
                        let (io_kind, os_errno) = match &err {
                            CleanerError::Io(io_err) => {
                                (Some(io_err.kind()), io_err.raw_os_error())
                            }
                            _ => (None, None),
                        };
                        tracing::warn!(
                            module = %meta.id,
                            cleaner = %meta.name,
                            category = ?meta.category,
                            ?io_kind,
                            os_errno,
                            error_code = "CLEANER_SCAN",
                            error = %err,
                            "cleaner module scan failed"
                        );
                        Err(CleanerError::ModuleScanFailed {
                            module_id: meta.id,
                            module_name: meta.name,
                            message: err.to_string(),
                        })
                    }
                }
            }
            .instrument(scan_span)
            .await
        });
    }

    let mut phase_results: Vec<(usize, Vec<CleanItem>)> = Vec::with_capacity(futs.len());
    while let Some(res) = futs.next().await {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        phase_results.push(res?);
    }

    phase_results.sort_by_key(|(idx, _)| *idx);

    for (_idx, mut items) in phase_results {
        if !filter.include_elevation_locked {
            items.retain(|item| item.requires_elevation.is_none());
        }
        if let Some(ids) = &filter.only_ids {
            items.retain(|item| ids.contains(&item.cleaner_id) || ids.contains(&item.id));
        }
        items.retain(|item| {
            if !matches!(item.method, CleanMethod::FileDelete) {
                return true;
            }
            let norm = normalize_dedup_path(&item.path);
            let blocked_by_governed = governed_roots
                .iter()
                .any(|(owner_id, root)| *owner_id != item.cleaner_id && paths_overlap(&norm, root));
            if blocked_by_governed {
                return false;
            }
            if item.cleaner_id == "dev.rust.sweep" {
                if seen_sweep_paths
                    .iter()
                    .any(|existing| paths_overlap(&norm, existing))
                {
                    return false;
                }
                seen_sweep_paths.push(norm);
                return true;
            }
            if seen_file_delete_paths
                .iter()
                .any(|existing| paths_overlap(&norm, existing))
            {
                return false;
            }
            seen_file_delete_paths.push(norm);
            true
        });
        all_items.extend(items);
    }

    Ok(())
}

/// Caches the process snapshot for the duration of a single [`CleanerRegistry::scan_all`] pass
/// so modules do not repeatedly re-enumerate `/proc` or spawn `lsof`.
struct CachingProcessInspector<'a> {
    inner: &'a dyn ProcessInspector,
    cached: OnceLock<Vec<ProcessInfo>>,
    cached_light: OnceLock<Vec<ProcessInfo>>,
    full_init_lock: Mutex<()>,
    light_init_lock: Mutex<()>,
}

impl<'a> CachingProcessInspector<'a> {
    fn new(inner: &'a dyn ProcessInspector) -> Self {
        Self {
            inner,
            cached: OnceLock::new(),
            cached_light: OnceLock::new(),
            full_init_lock: Mutex::new(()),
            light_init_lock: Mutex::new(()),
        }
    }
}

impl ProcessInspector for CachingProcessInspector<'_> {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        if let Some(procs) = self.cached.get() {
            return Ok(procs.clone());
        }
        let _guard = self
            .full_init_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(procs) = self.cached.get() {
            return Ok(procs.clone());
        }
        let procs = self.inner.list_processes()?;
        if self.cached.set(procs.clone()).is_err() {
            tracing::trace!("process cache populated concurrently");
        }
        Ok(procs)
    }

    fn list_processes_light(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        if let Some(procs) = self.cached_light.get() {
            return Ok(procs.clone());
        }
        let _guard = self
            .light_init_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(procs) = self.cached_light.get() {
            return Ok(procs.clone());
        }
        let procs = self.inner.list_processes_light()?;
        if self.cached_light.set(procs.clone()).is_err() {
            tracing::trace!("light process cache populated concurrently");
        }
        Ok(procs)
    }

    fn inspect_process_light(&self, pid: u32) -> Result<Option<ProcessInfo>, PlatformError> {
        if let Some(procs) = self.cached_light.get() {
            return Ok(procs.iter().find(|p| p.pid == pid).cloned());
        }
        if let Some(procs) = self.cached.get() {
            return Ok(procs.iter().find(|p| p.pid == pid).cloned());
        }
        self.inner.inspect_process_light(pid)
    }

    fn is_process_alive(&self, pid: u32) -> bool {
        self.inner.is_process_alive(pid)
    }

    fn current_pid(&self) -> u32 {
        self.inner.current_pid()
    }

    fn protected_ancestor_pids(&self) -> Vec<u32> {
        self.inner.protected_ancestor_pids()
    }
}
