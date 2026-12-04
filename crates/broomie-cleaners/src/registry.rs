use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use broomie_platform::{
    PlatformError, PlatformProfile, ProcessInfo, ProcessInspector, StandardPaths, SupportStatus,
};
use tokio_util::sync::CancellationToken;

use crate::browser::ServiceWorkerCacheCleaner;
use crate::cloud::CloudDehydrationCleaner;
use crate::dev::{
    AgentStorageCleaner, AiDevCleaner, DockerDevCleaner, GoDevCleaner, HomeProjectScanner,
    JvmMobileDevCleaner, MiseDevCleaner, NodeDevCleaner, OtherLangsDevCleaner, PythonDevCleaner,
    RustDevCleaner,
};
use crate::error::CleanerError;
use crate::privacy::{BrowserPrivacyCleaner, SqliteVacuumCleaner};
use crate::rule_engine::{RuleCleaner, load_rules};
#[cfg(target_os = "linux")]
use crate::system::LinuxSystemCleaner;
#[cfg(target_os = "macos")]
use crate::system::MacosSystemCleaner;
#[cfg(target_os = "windows")]
use crate::system::WindowsSystemCleaner;
use crate::system::{CommonSystemCleaner, InstallerCleaner, MailAttachmentsCleaner};
use crate::traits::{CleanItem, CleanMethod, CleanerModule, ScanContext, ScanFilter};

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

        // System cleaners (compile-time OS gating + runtime PlatformProfile filtering).
        registry.register(Arc::new(CommonSystemCleaner));
        registry.register(Arc::new(InstallerCleaner));
        registry.register(Arc::new(MailAttachmentsCleaner));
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

        // Single-pass $HOME project artifact scanner.
        registry.register(Arc::new(HomeProjectScanner::new()));

        // Privacy & SQLite maintenance cleaners.
        registry.register(Arc::new(SqliteVacuumCleaner));
        registry.register(Arc::new(BrowserPrivacyCleaner));
        registry.register(Arc::new(ServiceWorkerCacheCleaner));

        // Embedded TOML rules + user overrides.
        for rule in load_rules(paths)? {
            registry.register(Arc::new(RuleCleaner::new(rule)));
        }

        // Specialized AI coding agent storage, SQLite VACUUM, and revision/checkpoint pruner.
        registry.register(Arc::new(AgentStorageCleaner));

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
        let mut all_items = Vec::new();
        let mut seen_file_delete_paths: HashSet<PathBuf> = HashSet::new();

        for module in selected {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let meta = module.meta();
            let mut items = match module.scan(&cached_ctx, cancel).await {
                Ok(items) => items,
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => {
                    tracing::warn!(
                        module = %meta.id,
                        cleaner = %meta.name,
                        category = ?meta.category,
                        error = %err,
                        "cleaner module scan failed"
                    );
                    return Err(CleanerError::ModuleScanFailed {
                        module_id: meta.id,
                        module_name: meta.name,
                        message: err.to_string(),
                    });
                }
            };
            if !filter.include_elevation_locked {
                items.retain(|item| item.requires_elevation.is_none());
            }
            if let Some(ids) = &filter.only_ids {
                items.retain(|item| ids.contains(&item.cleaner_id) || ids.contains(&item.id));
            }
            items.retain(|item| {
                !matches!(item.method, CleanMethod::FileDelete)
                    || seen_file_delete_paths.insert(item.path.clone())
            });
            all_items.extend(items);
        }

        Ok(all_items)
    }
}

/// Caches the process snapshot for the duration of a single [`CleanerRegistry::scan_all`] pass
/// so modules do not repeatedly re-enumerate `/proc` or spawn `lsof`.
struct CachingProcessInspector<'a> {
    inner: &'a dyn ProcessInspector,
    cached: OnceLock<Vec<ProcessInfo>>,
}

impl<'a> CachingProcessInspector<'a> {
    fn new(inner: &'a dyn ProcessInspector) -> Self {
        Self {
            inner,
            cached: OnceLock::new(),
        }
    }
}

impl ProcessInspector for CachingProcessInspector<'_> {
    fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        if let Some(procs) = self.cached.get() {
            return Ok(procs.clone());
        }
        let procs = self.inner.list_processes()?;
        if self.cached.set(procs.clone()).is_err() {
            tracing::trace!("process cache populated concurrently");
        }
        Ok(procs)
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
