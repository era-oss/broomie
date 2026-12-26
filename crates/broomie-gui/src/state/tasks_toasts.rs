#[cfg(feature = "rune-ui")]
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use broomie_core::platform::OsKind;
use broomie_core::{
    BackendMode, BackgroundJobInfo, BackgroundJobState, CoreCommand, DEFAULT_UPDATE_REPO,
    DeletionMode, Language, UPDATE_CHECK_INTERVAL_SECS, UpdateCheckResult, UpdateMethod,
    UpdatePackage,
};
use broomie_i18n::{tr, tr_fmt, tr_plural};

use super::formatting::{format_bytes_localized, now_epoch_ms};
use super::modals::{GuiToast, GuiToastLevel, build_daemon_busy_force_update_modal};
use super::palette::{GuiListKind, GuiSection};
use super::permissions::{PermissionId, PermissionStatus, baseline_for_profile_with_touchid};
use super::{DevCachesSubView, GuiState};

const MAX_ACTIVE_TOASTS: usize = 6;

/// Independent concurrent execution slots managed by `GuiTaskManager`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TaskSlot {
    DashboardInit,
    MonitorInit,
    MonitorTick,
    MonitorProbe,
    MonitorProcessInspect,
    MonitorExport,
    CleanerScan,
    SmartCareScan,
    DevScan,
    DevAiModels,
    DevAgentStorage,
    DevGitHygiene,
    DevInfra,
    DiskTree,
    DiskMeta,
    DiskReconcile,
    BasketRisk,
    BlockerInspect,
    BlockerQuit,
    DiskInsightCleanup,
    LargeFiles,
    Dupes,
    MediaDupes,
    MediaThumbnails,
    BrokenFiles,
    HygieneScan,
    ExternalScan,
    RecoveryMeta,
    RecoveryScan,
    RecoveryImage,
    RecoveryPreview,
    RecoveryExport,
    RecoveryEmptyTrash,
    Agents,
    Radar,
    Apps,
    Startup,
    Persistence,
    VirusTotal,
    Optimize,
    Hygiene,
    Privacy,
    Plan,
    Update,
    DaemonJobs,
    ConfigSave,
    Mutation,
}

impl TaskSlot {
    /// Stable kebab-case key slug used by UI elements and tests.
    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::DashboardInit => "dashboard-init",
            Self::MonitorInit => "monitor-init",
            Self::MonitorTick => "monitor-tick",
            Self::MonitorProbe => "monitor-probe",
            Self::MonitorProcessInspect => "monitor-process-inspect",
            Self::MonitorExport => "monitor-export",
            Self::CleanerScan => "cleaner-scan",
            Self::SmartCareScan => "smart-care-scan",
            Self::DevScan => "dev-scan",
            Self::DevAiModels => "dev-ai-models",
            Self::DevAgentStorage => "dev-agent-storage",
            Self::DevGitHygiene => "dev-git-hygiene",
            Self::DevInfra => "dev-infra",
            Self::DiskTree => "disk-tree",
            Self::DiskMeta => "disk-meta",
            Self::DiskReconcile => "disk-reconcile",
            Self::BasketRisk => "basket-risk",
            Self::BlockerInspect => "blocker-inspect",
            Self::BlockerQuit => "blocker-quit",
            Self::DiskInsightCleanup => "disk-insight-cleanup",
            Self::LargeFiles => "large-files",
            Self::Dupes => "dupes",
            Self::MediaDupes => "media-dupes",
            Self::MediaThumbnails => "media-thumbnails",
            Self::BrokenFiles => "broken-files",
            Self::HygieneScan => "hygiene-scan",
            Self::ExternalScan => "external-scan",
            Self::RecoveryMeta => "recovery-meta",
            Self::RecoveryScan => "recovery-scan",
            Self::RecoveryImage => "recovery-image",
            Self::RecoveryPreview => "recovery-preview",
            Self::RecoveryExport => "recovery-export",
            Self::RecoveryEmptyTrash => "recovery-empty-trash",
            Self::Agents => "agents",
            Self::Radar => "radar",
            Self::Apps => "apps",
            Self::Startup => "startup",
            Self::Persistence => "persistence",
            Self::VirusTotal => "virustotal",
            Self::Optimize => "optimize",
            Self::Hygiene => "hygiene",
            Self::Privacy => "privacy",
            Self::Plan => "plan",
            Self::Update => "update",
            Self::DaemonJobs => "daemon-jobs",
            Self::ConfigSave => "config-save",
            Self::Mutation => "mutation",
        }
    }

    /// Concise human-readable label for this slot (EN/VI).
    pub fn default_label(self, lang: Language) -> &'static str {
        match self {
            Self::DashboardInit => tr(lang, "gui.state.dashboard_refresh"),
            Self::MonitorInit => tr(lang, "gui.state.monitor_telemetry_refresh"),
            Self::MonitorTick => tr(lang, "gui.state.live_telemetry_poll"),
            Self::MonitorProbe => tr(lang, "gui.state.monitor_network_probe"),
            Self::MonitorProcessInspect => tr(lang, "gui.state.monitor_process_inspect"),
            Self::MonitorExport => tr(lang, "gui.state.monitor_export"),
            Self::CleanerScan => tr(lang, "gui.state.cleaner_privacy_scan"),
            Self::SmartCareScan => tr(lang, "dash.smart_care_label"),
            Self::DevScan => tr(lang, "gui.state.developer_cleanup_scan"),
            Self::DevAiModels => tr(lang, "gui.state.ai_model_inventory_scan"),
            Self::DevAgentStorage => tr(lang, "gui.state.agent_storage_scan"),
            Self::DevGitHygiene => tr(lang, "gui.state.git_hygiene_scan"),
            Self::DevInfra => tr(lang, "gui.state.dev_infrastructure_scan"),
            Self::DiskTree => tr(lang, "gui.state.disk_space_lens_scan"),
            Self::DiskMeta => tr(lang, "gui.state.disk_metadata_insights"),
            Self::DiskReconcile => tr(lang, "gui.state.disk_volume_reconcile"),
            Self::BasketRisk => tr(lang, "gui.state.collector_basket_risk_check"),
            Self::BlockerInspect => tr(lang, "gui.state.running_apps_check"),
            Self::BlockerQuit => tr(lang, "gui.state.close_running_apps"),
            Self::DiskInsightCleanup => tr(lang, "gui.state.hidden_space_insight_cleanup"),
            Self::LargeFiles => tr(lang, "gui.state.large_old_files_scan"),
            Self::Dupes => tr(lang, "gui.state.duplicate_files_scan"),
            Self::MediaDupes => tr(lang, "gui.state.media_duplicates_scan"),
            Self::MediaThumbnails => tr(lang, "gui.state.media_thumbnails_load"),
            Self::BrokenFiles => tr(lang, "gui.state.broken_files_hygiene_scan"),
            Self::HygieneScan => tr(lang, "gui.disk.hygiene_section"),
            Self::ExternalScan => tr(lang, "gui.state.external_volume_scan"),
            Self::RecoveryMeta => tr(lang, "gui.state.recovery_trash_audit"),
            Self::RecoveryScan => tr(lang, "gui.state.deep_recovery_scan"),
            Self::RecoveryImage => tr(lang, "gui.state.disk_imaging_rescue"),
            Self::RecoveryPreview => tr(lang, "gui.state.recovery_file_preview"),
            Self::RecoveryExport => tr(lang, "gui.state.recovery_export_restore"),
            Self::RecoveryEmptyTrash => tr(lang, "gui.palette.empty_trash"),
            Self::Agents => tr(lang, "gui.state.coding_agents_scan"),
            Self::Radar => tr(lang, "gui.state.junk_radar_audit"),
            Self::Apps => tr(lang, "gui.state.apps_remnants_scan"),
            Self::Startup => tr(lang, "gui.state.startup_permissions_check"),
            Self::Persistence => tr(lang, "gui.state.persistence_audit"),
            Self::VirusTotal => tr(lang, "gui.state.virustotal_hash_lookup"),
            Self::Optimize => tr(lang, "gui.state.system_optimization_scan"),
            Self::Hygiene => tr(lang, "gui.state.auto_hygiene_operation"),
            Self::Privacy => tr(lang, "gui.state.privacy_trace_scan"),
            Self::Plan => tr(lang, "gui.state.cleanup_plan_evaluation"),
            Self::Update => tr(lang, "gui.state.update_check_apply"),
            Self::DaemonJobs => tr(lang, "gui.state.logs_daemon_query"),
            Self::ConfigSave => tr(lang, "settings.save"),
            Self::Mutation => tr(lang, "gui.state.cleanup_system_action"),
        }
    }

    /// Returns `true` for read-only / scanner slots governed by `SpawnPolicy::IgnoreIfRunning`.
    #[must_use]
    pub const fn is_scan_slot(self) -> bool {
        matches!(
            self,
            Self::DashboardInit
                | Self::MonitorInit
                | Self::MonitorTick
                | Self::MonitorProbe
                | Self::MonitorProcessInspect
                | Self::CleanerScan
                | Self::SmartCareScan
                | Self::DevScan
                | Self::DevAiModels
                | Self::DevAgentStorage
                | Self::DevGitHygiene
                | Self::DevInfra
                | Self::DiskTree
                | Self::DiskMeta
                | Self::DiskReconcile
                | Self::LargeFiles
                | Self::Dupes
                | Self::MediaDupes
                | Self::BrokenFiles
                | Self::HygieneScan
                | Self::ExternalScan
                | Self::RecoveryMeta
                | Self::RecoveryScan
                | Self::Agents
                | Self::Radar
                | Self::Apps
                | Self::Startup
                | Self::Persistence
                | Self::Optimize
                | Self::Privacy
                | Self::DaemonJobs
        )
    }

    /// Returns `true` for Tier 1 critical mutations, recovery writes, and self-updates.
    #[must_use]
    pub const fn is_mutation_priority(self) -> bool {
        matches!(
            self,
            Self::ConfigSave
                | Self::Mutation
                | Self::Update
                | Self::RecoveryExport
                | Self::RecoveryEmptyTrash
                | Self::RecoveryImage
                | Self::DiskInsightCleanup
                | Self::BlockerQuit
                | Self::Hygiene
        )
    }

    /// Returns `true` for Tier 4 secondary probes that sit below active/background scans.
    #[must_use]
    pub const fn is_secondary_probe_priority(self) -> bool {
        matches!(
            self,
            Self::MonitorInit
                | Self::MonitorProbe
                | Self::MonitorProcessInspect
                | Self::Startup
                | Self::DaemonJobs
                | Self::BasketRisk
                | Self::BlockerInspect
                | Self::RecoveryPreview
                | Self::Plan
                | Self::VirusTotal
        )
    }

    /// Returns the primary [`GuiSection`] owning this slot for Tier 2 active-view priority.
    #[must_use]
    pub const fn owning_section(self) -> Option<GuiSection> {
        match self {
            Self::DashboardInit | Self::SmartCareScan => Some(GuiSection::Dashboard),
            Self::CleanerScan | Self::ExternalScan => Some(GuiSection::Cleaner),
            Self::DevScan
            | Self::DevAiModels
            | Self::DevAgentStorage
            | Self::DevGitHygiene
            | Self::DevInfra => Some(GuiSection::DevCaches),
            Self::DiskTree
            | Self::DiskMeta
            | Self::DiskReconcile
            | Self::LargeFiles
            | Self::Dupes
            | Self::MediaDupes
            | Self::BrokenFiles
            | Self::HygieneScan => Some(GuiSection::Disk),
            Self::RecoveryScan | Self::RecoveryMeta => Some(GuiSection::Recovery),
            Self::Agents => Some(GuiSection::Agents),
            Self::Radar => Some(GuiSection::JunkRadar),
            Self::Apps | Self::Persistence => Some(GuiSection::AppsStartup),
            Self::Optimize | Self::Privacy => Some(GuiSection::Optimize),
            Self::MonitorInit
            | Self::MonitorProbe
            | Self::MonitorProcessInspect
            | Self::MonitorExport
            | Self::MonitorTick => Some(GuiSection::Monitor),
            Self::Startup => Some(GuiSection::Settings),
            Self::DaemonJobs => Some(GuiSection::Logs),
            Self::BasketRisk
            | Self::BlockerInspect
            | Self::BlockerQuit
            | Self::DiskInsightCleanup
            | Self::MediaThumbnails
            | Self::RecoveryImage
            | Self::RecoveryPreview
            | Self::RecoveryExport
            | Self::RecoveryEmptyTrash
            | Self::VirusTotal
            | Self::Hygiene
            | Self::Plan
            | Self::Update
            | Self::ConfigSave
            | Self::Mutation => None,
        }
    }

    /// Returns `true` when this slot is silent and must never surface on the bottom progress bar.
    #[must_use]
    pub const fn is_silent_on_bottom_bar(self) -> bool {
        matches!(
            self,
            Self::MonitorTick
                | Self::MonitorProcessInspect
                | Self::MediaThumbnails
                | Self::ConfigSave
        )
    }
}

/// Calm 2.5s post-completion notice rendered on the unified bottom progress bar after the last
/// active job completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedJobNotice {
    pub label: String,
    pub duration_secs: u64,
    pub cancelled: bool,
    pub failed: bool,
    pub expires_at_ms: u64,
}

/// Source identity of the primary item shown on the unified bottom progress bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BottomProgressSource {
    LocalGuiSlot(TaskSlot),
    DaemonJob(String),
    SyntheticUpdate,
}

/// View-model snapshot rendered by [`crate::components::progress_bar::render_bottom_progress_bar`].
#[derive(Debug, Clone, PartialEq)]
pub enum BottomProgressView {
    Running {
        source: BottomProgressSource,
        title: String,
        detail: String,
        progress_fraction: Option<f32>,
        elapsed_secs: u64,
        total_active: usize,
        cancellable: bool,
    },
    Completed(CompletedJobNotice),
}

/// Snapshot of an active user-visible task running inside `GuiTaskManager`.
#[derive(Debug, Clone, PartialEq)]
pub struct RunningTaskInfo {
    pub slot: TaskSlot,
    pub label: String,
    pub detail: String,
    pub total_steps: usize,
    pub completed_steps: usize,
    pub started_at_ms: u64,
    pub progress_fraction: Option<f32>,
}

/// Maximum number of decoded/raw media thumbnails retained in the bounded LRU cache.
pub const MEDIA_THUMBNAIL_CACHE_CAP: usize = 256;

impl GuiState {
    /// Returns `true` while another modal, drawer, wizard overlay, or preflight blocker check
    /// is active so the "New Version Available" popup queues until it completes or closes.
    #[must_use]
    pub fn has_active_modal_for_update_popup(&self) -> bool {
        self.onboarding_open
            || self.confirm_modal.is_some()
            || self.running_apps_modal.is_some()
            || self.pending_blocker_check.is_some()
            || self.ready_action_after_blocker_check.is_some()
            || self.elevation_prompt.is_some()
            || self.command_palette.open
            || self.shortcuts_modal_open
            || self.jobs_drawer_open
            || self.log_detail_modal_open
            || self.supported_agents_catalog_open
            || self.triggers_modal_open
            || self.recovery.evacuation_wizard_open
    }

    /// Maximum number of failed media thumbnail paths retained to bound memory on long sessions.
    pub const MAX_FAILED_MEDIA_THUMBNAILS: usize = 1024;

    /// Records a failed media thumbnail path, evicting older entries if past
    /// [`Self::MAX_FAILED_MEDIA_THUMBNAILS`].
    pub fn record_media_thumbnail_failed(&mut self, path: PathBuf) {
        if self.media_thumbnails_failed.len() >= Self::MAX_FAILED_MEDIA_THUMBNAILS
            && !self.media_thumbnails_failed.contains(&path)
        {
            self.media_thumbnails_failed.pop_first();
        }
        self.media_thumbnails_failed.insert(path);
    }

    /// Promotes `path` inside [`Self::media_thumbnail_lru`] and evicts oldest entries past 256
    /// across bytes cache, decoded pixels, and pending request markers uniformly.
    pub fn record_media_thumbnail_lru(&mut self, path: &Path) {
        self.media_thumbnail_lru.retain(|p| p != path);
        self.media_thumbnail_lru.push_back(path.to_path_buf());
        while self.media_thumbnail_lru.len() > MEDIA_THUMBNAIL_CACHE_CAP {
            if let Some(old) = self.media_thumbnail_lru.pop_front() {
                self.media_thumbnail_cache.remove(&old);
                self.media_thumbnails_requested.remove(&old);
                #[cfg(feature = "rune-ui")]
                self.widgets.remove_media_thumbnail(&old);
            }
        }
    }

    /// Returns `true` when any visible item on the current Media Duplicates page still needs a
    /// thumbnail loaded (not cached, not in-flight, and not terminally failed).
    #[must_use]
    pub fn visible_media_thumbnails_need_load(&self) -> bool {
        let Some(rep) = &self.media_duplicates else {
            return false;
        };
        let (_, _, m_start, m_end) = self.list_page_window(
            GuiListKind::DiskMediaDupes,
            rep.groups.len(),
            super::GUI_LIST_PAGE_SIZE,
        );
        rep.groups[m_start..m_end]
            .iter()
            .flat_map(|grp| grp.items.iter())
            .take(MEDIA_THUMBNAIL_CACHE_CAP)
            .any(|item| {
                !self.has_media_thumbnail(&item.path)
                    && !self.media_thumbnails_requested.contains(&item.path)
                    && !self.media_thumbnails_failed.contains(&item.path)
            })
    }

    /// Returns `true` if a decoded or raw cached thumbnail is present without modifying LRU order.
    pub fn has_media_thumbnail(&self, path: &Path) -> bool {
        #[cfg(feature = "rune-ui")]
        let has_pixels = self.widgets.media_thumbnail_pixels.contains_key(path);
        #[cfg(not(feature = "rune-ui"))]
        let has_pixels = false;
        has_pixels || self.media_thumbnail_cache.contains_key(path)
    }

    /// Returns `true` if a decoded or raw cached thumbnail is present, promoting it in LRU order.
    pub fn has_or_touch_media_thumbnail(&mut self, path: &Path) -> bool {
        let present = self.has_media_thumbnail(path);
        if present {
            self.record_media_thumbnail_lru(path);
            #[cfg(feature = "rune-ui")]
            self.widgets.touch_media_thumbnail(path);
        }
        present
    }

    /// Stores off-thread decoded RGBA8 thumbnail pixels into unified bounded LRU state.
    #[cfg(feature = "rune-ui")]
    pub fn insert_media_thumbnail_rgba(
        &mut self,
        path: PathBuf,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    ) {
        self.media_thumbnails_requested.remove(&path);
        if width == 0 || height == 0 || rgba.is_empty() {
            self.record_media_thumbnail_failed(path);
            return;
        }
        self.media_thumbnails_failed.remove(&path);
        self.record_media_thumbnail_lru(&path);
        self.widgets
            .insert_media_thumbnail_rgba(&path, width, height, rgba);
    }

    /// Clears transient confirm-modal and preflight review state cleanly when cancelled or closed.
    pub fn clear_confirm_modal_state(&mut self) {
        self.confirm_modal = None;
        self.uninstall_review = None;
        self.basket_risk_review = None;
        self.pending_blocker_check = None;
        self.ready_action_after_blocker_check = None;
        self.pending_lock_retry_command = None;
        self.pending_lock_retry_in_flight = false;
    }

    /// Defers any visible "New Version Available" modal and opens the DaemonBusy force-update modal.
    pub fn open_daemon_busy_force_update_modal(&mut self, msg: &str) {
        if self.update_available_modal.take().is_some() {
            self.update_modal_pending = true;
        }
        let lang = self.active_lang();
        let bg_items = self.active_background_work_for_update();
        self.confirm_modal = Some(build_daemon_busy_force_update_modal(
            lang,
            self.update_check.as_ref(),
            self.update_method,
            &bg_items,
            msg,
        ));
        self.status_message = tr(lang, "update.daemon_busy_redirect").to_string();
        self.busy = false;
    }

    /// Fail-closes an in-flight collector basket preflight risk inspection with `msg`.
    pub fn fail_basket_risk_review(&mut self, msg: impl Into<String>) {
        if let Some(review) = &mut self.basket_risk_review {
            review.scanning = false;
            review.error = Some(msg.into());
        }
    }

    /// Clears pending active-blocker inspection state and surfaces `msg` if the blockers modal is open.
    pub fn fail_blocker_inspect(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.pending_blocker_check = None;
        self.ready_action_after_blocker_check = None;
        self.busy = false;
        if let Some(modal) = &mut self.running_apps_modal {
            modal.busy = false;
            modal.status_error = Some(msg);
        }
    }

    /// Clears active blocker-quit busy state and surfaces `msg` in the running-apps modal.
    pub fn fail_blocker_quit(&mut self, msg: impl Into<String>) {
        if let Some(modal) = &mut self.running_apps_modal {
            modal.busy = false;
            modal.status_error = Some(msg.into());
        }
    }

    /// Applies a `CoreEvent::Error` scoped to a specific active [`TaskSlot`].
    pub fn apply_task_slot_error(&mut self, slot: TaskSlot, msg: impl Into<String>) {
        match slot {
            TaskSlot::BasketRisk => self.fail_basket_risk_review(msg),
            TaskSlot::BlockerInspect => self.fail_blocker_inspect(msg),
            TaskSlot::BlockerQuit => self.fail_blocker_quit(msg),
            _ => {}
        }
    }

    /// Builds the shared GUI background check if the session is due for an attempt.
    pub(crate) fn automatic_update_check(&self, now: Instant) -> Option<CoreCommand> {
        (self.config.auto_check_updates
            && !self.update_checking
            && !self.update_applying
            && self.last_update_apply.is_none()
            && self.last_auto_update_check.is_none_or(|attempted| {
                now.saturating_duration_since(attempted)
                    >= Duration::from_secs(UPDATE_CHECK_INTERVAL_SECS)
            }))
        .then(|| CoreCommand::CheckUpdate {
            repo: DEFAULT_UPDATE_REPO.to_string(),
            target_package: UpdatePackage::Gui,
            force: false,
            current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        })
    }

    /// Records a successfully scheduled attempt; unlike `update_check`, this includes failures.
    pub(crate) fn mark_automatic_update_check_started(&mut self, now: Instant) {
        self.last_auto_update_check = Some(now);
        self.update_checking = true;
    }

    /// Returns `true` when `res` should open the automatic "New Version Available" popup.
    #[must_use]
    pub fn should_open_update_popup(&self, res: &UpdateCheckResult) -> bool {
        if !res.update_available
            || self.update_applying
            || self.last_update_apply.is_some()
            || self.section == GuiSection::Update
        {
            return false;
        }
        let latest_norm = broomie_core::strip_v_prefix(&res.latest_version);
        if latest_norm.is_empty() || self.config.is_update_version_skipped(latest_norm) {
            return false;
        }
        if self
            .dismissed_update_version
            .as_deref()
            .is_some_and(|d| broomie_core::strip_v_prefix(d).eq_ignore_ascii_case(latest_norm))
        {
            return false;
        }
        true
    }

    /// Opens the queued "New Version Available" popup once no other blocking overlay remains open.
    pub fn maybe_flush_pending_update_popup(&mut self) {
        if !self.update_modal_pending || self.has_active_modal_for_update_popup() {
            return;
        }
        self.update_modal_pending = false;
        if self.update_available_modal.is_none()
            && let Some(upd) = self.update_check.clone()
            && self.should_open_update_popup(&upd)
        {
            self.update_available_modal = Some(upd);
        }
    }

    /// Dismisses the "New Version Available" popup for the current session ("Remind Me Later").
    pub fn remind_later_update_popup(&mut self) {
        let ver = self
            .update_available_modal
            .as_ref()
            .or(self.update_check.as_ref())
            .map(|u| broomie_core::strip_v_prefix(&u.latest_version).to_string())
            .filter(|v| !v.is_empty());
        if let Some(ver) = ver {
            self.dismissed_update_version = Some(ver);
        }
        self.update_available_modal = None;
        self.update_modal_pending = false;
    }

    /// Marks the currently announced update version as permanently skipped in [`Self::config`].
    pub fn skip_current_update_version(&mut self) {
        let ver = self
            .update_available_modal
            .as_ref()
            .or(self.update_check.as_ref())
            .map(|u| broomie_core::strip_v_prefix(&u.latest_version).to_string())
            .filter(|v| !v.is_empty());
        if let Some(ver) = ver {
            self.config.skipped_update_version = Some(ver.clone());
            self.settings_draft.skipped_update_version = Some(ver);
        }
        self.update_available_modal = None;
        self.update_modal_pending = false;
        self.update_banner_dismissed = true;
    }

    /// Resolves the planned release asset name, SHA-256 checksum URL, and optional byte size
    /// for `upd` based on [`Self::update_install_target`] (so macOS `.app` displays `.dmg`,
    /// Linux AppImage displays `.AppImage`, and Windows MSI displays `.msi`).
    #[must_use]
    pub fn planned_update_asset_display(
        &self,
        upd: &UpdateCheckResult,
    ) -> (Option<String>, Option<String>, Option<u64>) {
        if let Some(triple) = broomie_core::host_dist_target_triple(&self.profile)
            && let Ok(plan) = broomie_core::plan_update_install(
                upd,
                &self.update_install_target,
                triple,
                broomie_core::UpdatePackage::Gui,
            )
        {
            let name = (!plan.asset_name.is_empty()).then_some(plan.asset_name);
            let sha = (!plan.sha256_url.is_empty()).then_some(plan.sha256_url);
            return (name, sha, plan.asset_size);
        }
        let fallback_size = upd.asset_name.as_deref().and_then(|name| {
            upd.assets
                .iter()
                .find(|a| a.name == name)
                .and_then(|a| a.size)
        });
        (
            upd.asset_name.clone(),
            upd.sha256_url.clone(),
            fallback_size,
        )
    }

    /// Returns `(manager, package, upgrade_command)` when [`Self::update_method`] is
    /// [`UpdateMethod::ExternalPackageManager`].
    #[must_use]
    pub fn external_update_manager_details(&self) -> Option<(String, String, String)> {
        if self.update_method != UpdateMethod::ExternalPackageManager {
            return None;
        }
        if let Some((mgr, pkg, cmd)) = self.update_install_target.external_manager_info() {
            return Some((mgr.to_string(), pkg.to_string(), cmd.to_string()));
        }
        Some((
            "package manager".to_string(),
            "broomie".to_string(),
            "Upgrade via your package manager or download from GitHub Releases.".to_string(),
        ))
    }

    /// Returns `(page, total_pages, start_idx, end_idx)` clamped to `total_items`.
    pub fn list_page_window(
        &self,
        kind: GuiListKind,
        total_items: usize,
        page_size: usize,
    ) -> (usize, usize, usize, usize) {
        if total_items == 0 || page_size == 0 {
            return (0, 1, 0, 0);
        }
        let total_pages = total_items.div_ceil(page_size);
        let raw = self.list_pages.get(&kind).copied().unwrap_or(0);
        let page = raw.min(total_pages.saturating_sub(1));
        let start = page * page_size;
        let end = (start + page_size).min(total_items);
        (page, total_pages, start, end)
    }

    /// Resets the pagination cursor for `kind` back to page 0.
    pub fn reset_list_page(&mut self, kind: GuiListKind) {
        self.list_pages.remove(&kind);
    }

    /// Applies a coalesced batch of streamed recovery candidates in `O(1)` per item.
    pub fn apply_recovery_candidate_batch(
        &mut self,
        batch: Vec<(String, broomie_core::recovery::RecoveryCandidate)>,
    ) {
        for (session_id, candidate) in batch {
            self.recovery.active_session_id = Some(session_id);
            self.recovery.upsert_candidate(candidate);
        }
    }

    /// Closes any active elevation prompt without authenticating.
    pub fn cancel_elevation_prompt(&mut self) {
        self.clear_pending_elevation_auth();
        self.elevation_prompt = None;
        self.maybe_flush_pending_update_popup();
    }

    /// Rebuilds the zero-I/O permissions baseline when platform profile changes before live probe.
    pub fn sync_permissions_baseline(&mut self) {
        let prev_note = self.permissions_snapshot.last_action_note.take();
        let prev_probed = self.permissions_snapshot.folders_probed;
        let prev_checked = self.permissions_snapshot.checked_at_label.take();
        let prev_signing = self.permissions_snapshot.macos_signature.take();
        let prev_stale_tcc = self.permissions_snapshot.stale_tcc_likely;
        if prev_checked.is_none() {
            let mut next = baseline_for_profile_with_touchid(
                &self.profile,
                self.touchid_status.as_ref(),
                self.active_lang(),
            );
            next.last_action_note = prev_note;
            if self.permissions_snapshot.is_macos == next.is_macos {
                next.folders_probed = prev_probed;
            }
            next.macos_signature = prev_signing;
            next.stale_tcc_likely = prev_stale_tcc;
            self.permissions_snapshot = next;
        } else {
            self.permissions_snapshot.last_action_note = prev_note;
            self.permissions_snapshot.checked_at_label = prev_checked;
            self.permissions_snapshot.macos_signature = prev_signing;
            self.permissions_snapshot.stale_tcc_likely = prev_stale_tcc;
            self.sync_touchid_permission();
        }
    }

    /// Synchronizes the `TouchIdSudo` entry in [`Self::permissions_snapshot`] with [`Self::touchid_status`].
    pub fn sync_touchid_permission(&mut self) {
        let is_macos = matches!(self.profile.os, OsKind::MacOs { .. });
        let Some(tid) = &self.touchid_status else {
            return;
        };
        if let Some(entry) = self
            .permissions_snapshot
            .entries
            .iter_mut()
            .find(|e| e.id == PermissionId::TouchIdSudo)
        {
            if !is_macos {
                entry.status = PermissionStatus::NotRequired;
                entry.can_grant = false;
            } else if tid.enabled {
                entry.status = PermissionStatus::Granted;
                entry.detail = format!("Active via {}", tid.sudo_local_path.display());
                entry.can_grant = false;
            } else {
                entry.status = PermissionStatus::ActionRequired;
                entry.detail = "Disabled — enable Touch ID for quick sudo confirmation".to_string();
                entry.can_grant = true;
            }
        }
    }

    /// Removes any existing toast with `source`, then pushes a fresh toast so rapid
    /// mode toggles never stack duplicate notifications.
    pub fn replace_toast_by_source(
        &mut self,
        level: GuiToastLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) {
        let src = source.into();
        let ids: Vec<u64> = self
            .toasts
            .iter()
            .filter(|t| t.source == src)
            .map(|t| t.id)
            .collect();
        for id in ids {
            self.dismiss_toast(id);
        }
        self.push_toast(level, src, message, detail);
    }

    /// Pushes a floating toast notification, deduplicating active toasts with the same
    /// `(level, message)` by bumping `repeat_count` and refreshing `created_at_ms`.
    pub fn push_toast(
        &mut self,
        level: GuiToastLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) {
        self.push_toast_with_undo(level, source, message, detail, None);
    }

    /// Pushes a floating toast notification with an optional `undo_session_id` (used on live
    /// Trash clean `Success` toasts to expose a 1-click `Undo` button directly in the toast).
    pub fn push_toast_with_undo(
        &mut self,
        level: GuiToastLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
        undo_session_id: Option<String>,
    ) {
        let source = source.into();
        let message = message.into();
        let now_ms = now_epoch_ms();
        let dedupe_key = format!("{level:?}:{message}");

        if let Some(existing) = self
            .toasts
            .iter_mut()
            .find(|toast| toast.level == level && toast.message == message)
        {
            existing.repeat_count = existing.repeat_count.saturating_add(1);
            existing.created_at_ms = now_ms;
            if detail.is_some() {
                existing.detail = detail;
            }
            if undo_session_id.is_some() {
                existing.undo_session_id = undo_session_id;
            }
            let existing_id = existing.id;
            let ttl_secs = existing.ttl_ms as f64 / 1_000.0;
            #[cfg(feature = "rune-ui")]
            {
                let _ = self.widgets.toast_stack.step(rune_kit::ToastEvent::Shown {
                    key: dedupe_key,
                    options: existing_id,
                    secs: Some(ttl_secs),
                    now: now_ms as f64 / 1_000.0,
                });
            }
            #[cfg(not(feature = "rune-ui"))]
            let _ = (existing_id, ttl_secs, dedupe_key);
            return;
        }

        let ttl_ms = match level {
            GuiToastLevel::Info | GuiToastLevel::Success => 4_000,
            GuiToastLevel::Warn => 6_000,
            GuiToastLevel::Error => 8_000,
        };
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.saturating_add(1);
        self.toasts.push(GuiToast {
            id,
            level,
            source,
            message,
            detail,
            repeat_count: 1,
            created_at_ms: now_ms,
            ttl_ms,
            undo_session_id,
        });
        #[cfg(feature = "rune-ui")]
        {
            let _ = self.widgets.toast_stack.step(rune_kit::ToastEvent::Shown {
                key: dedupe_key,
                options: id,
                secs: Some(ttl_ms as f64 / 1_000.0),
                now: now_ms as f64 / 1_000.0,
            });
        }
        #[cfg(not(feature = "rune-ui"))]
        let _ = dedupe_key;
        while self.toasts.len() > MAX_ACTIVE_TOASTS {
            let removed = self.toasts.remove(0);
            #[cfg(feature = "rune-ui")]
            {
                let entry_id = self
                    .widgets
                    .toast_stack
                    .entries()
                    .iter()
                    .find(|e| e.options == removed.id)
                    .map(|e| e.id);
                if let Some(eid) = entry_id {
                    let _ = self
                        .widgets
                        .toast_stack
                        .step(rune_kit::ToastEvent::Dismissed {
                            id: Some(eid),
                            now: now_ms as f64 / 1_000.0,
                        });
                }
                self.widgets.toast_heights.remove(&removed.id);
            }
            let _ = removed;
        }
    }

    /// Dismisses the active toast matching `id`.
    pub fn dismiss_toast(&mut self, id: u64) {
        self.toasts.retain(|toast| toast.id != id);
        #[cfg(feature = "rune-ui")]
        {
            let now = now_epoch_ms() as f64 / 1_000.0;
            let entry_id = self
                .widgets
                .toast_stack
                .entries()
                .iter()
                .find(|e| e.options == id)
                .map(|e| e.id);
            if let Some(eid) = entry_id {
                let _ = self
                    .widgets
                    .toast_stack
                    .step(rune_kit::ToastEvent::Dismissed { id: Some(eid), now });
            }
            self.widgets.toast_heights.remove(&id);
        }
    }

    /// Dismisses all active toasts.
    pub fn dismiss_all_toasts(&mut self) {
        self.toasts.clear();
        #[cfg(feature = "rune-ui")]
        {
            let _ = self
                .widgets
                .toast_stack
                .step(rune_kit::ToastEvent::Dismissed {
                    id: None,
                    now: now_epoch_ms() as f64 / 1_000.0,
                });
            self.widgets.toast_heights.clear();
        }
    }

    /// Expands the Sonner toast stack and pauses all auto-dismiss timers while hovered.
    pub fn toast_stack_pointer_over(&mut self) {
        #[cfg(feature = "rune-ui")]
        {
            let _ = self
                .widgets
                .toast_stack
                .step(rune_kit::ToastEvent::PointerOver {
                    now: now_epoch_ms() as f64 / 1_000.0,
                });
        }
    }

    /// Collapses the Sonner toast stack and resumes auto-dismiss timers with their remaining TTL.
    pub fn toast_stack_pointer_left(&mut self) {
        #[cfg(feature = "rune-ui")]
        {
            let now_ms = now_epoch_ms();
            let now = now_ms as f64 / 1_000.0;
            let _ = self
                .widgets
                .toast_stack
                .step(rune_kit::ToastEvent::PointerLeft { now });
            // Align GuiToast timestamps with the resumed ToastStack deadlines.
            for entry in self.widgets.toast_stack.entries() {
                if let rune_kit::ToastTimer::Running { due } = entry.timer
                    && let Some(toast) = self.toasts.iter_mut().find(|t| t.id == entry.options)
                {
                    let remaining_ms = ((due - now).max(0.1) * 1_000.0) as u64;
                    toast.created_at_ms = now_ms;
                    toast.ttl_ms = remaining_ms;
                }
            }
        }
    }

    /// Prunes toasts whose TTL has elapsed as of `now_ms`. Returns `true` if any toast was removed.
    /// Auto-pauses while the pointer is hovering over the expanded Sonner toast stack.
    pub fn prune_expired_toasts(&mut self, now_ms: u64) -> bool {
        #[cfg(feature = "rune-ui")]
        {
            if self.widgets.toast_stack.stack().expanded() {
                return false;
            }
        }
        let before = self.toasts.len();
        self.toasts
            .retain(|toast| now_ms.saturating_sub(toast.created_at_ms) < toast.ttl_ms);
        let removed_any = self.toasts.len() != before;
        #[cfg(feature = "rune-ui")]
        if removed_any {
            let live_ids: BTreeSet<u64> = self.toasts.iter().map(|t| t.id).collect();
            let stale_entry_ids: Vec<u64> = self
                .widgets
                .toast_stack
                .entries()
                .iter()
                .filter(|e| !live_ids.contains(&e.options))
                .map(|e| e.id)
                .collect();
            let now = now_ms as f64 / 1_000.0;
            for eid in stale_entry_ids {
                let _ = self
                    .widgets
                    .toast_stack
                    .step(rune_kit::ToastEvent::Dismissed { id: Some(eid), now });
            }
            self.widgets
                .toast_heights
                .retain(|id, _| live_ids.contains(id));
        }
        removed_any
    }

    /// Returns the shortest remaining TTL across active toasts, if any (`None` while paused).
    pub fn next_toast_expiry_ms(&self, now_ms: u64) -> Option<u64> {
        #[cfg(feature = "rune-ui")]
        if self.widgets.toast_stack.stack().expanded() {
            return None;
        }
        self.toasts
            .iter()
            .map(|t| {
                t.created_at_ms
                    .saturating_add(t.ttl_ms)
                    .saturating_sub(now_ms)
                    .max(1)
            })
            .min()
    }
}

impl GuiState {
    /// Returns the deletion mode enforced for regenerable dev/AI caches (`Trash` is coerced to `Permanent`).
    pub fn effective_dev_cache_deletion_mode(&self) -> DeletionMode {
        if self.dev_deletion_mode == DeletionMode::Trash {
            DeletionMode::Permanent
        } else {
            self.dev_deletion_mode
        }
    }

    /// Returns the deletion mode enforced for Docker CLI prunes (`Dry-Run` or `Permanent` CLI prune).
    pub fn effective_docker_deletion_mode(&self) -> DeletionMode {
        match self.dev_deletion_mode {
            DeletionMode::DryRun => DeletionMode::DryRun,
            DeletionMode::Trash | DeletionMode::Permanent | DeletionMode::Shred => {
                DeletionMode::Permanent
            }
        }
    }

    /// Returns the deletion mode active for the current `DevCaches` subview.
    pub fn active_dev_deletion_mode(&self) -> DeletionMode {
        if self.dev_caches_subview == DevCachesSubView::GitHygiene {
            self.git_worktree_deletion_mode
        } else if self.dev_caches_subview == DevCachesSubView::Docker {
            self.effective_docker_deletion_mode()
        } else {
            self.effective_dev_cache_deletion_mode()
        }
    }

    /// Returns the deletion mode scoped to the active section (`DevCaches` vs global cleanup).
    pub fn active_deletion_mode(&self) -> DeletionMode {
        if self.section == GuiSection::DevCaches {
            self.active_dev_deletion_mode()
        } else {
            self.deletion_mode
        }
    }

    /// Updates the deletion mode for the active section/subview without overwriting peer scopes.
    pub fn set_active_deletion_mode(&mut self, mode: DeletionMode) {
        if self.section == GuiSection::DevCaches {
            if self.dev_caches_subview == DevCachesSubView::GitHygiene {
                self.git_worktree_deletion_mode = mode;
            } else if self.dev_caches_subview == DevCachesSubView::Docker {
                self.dev_deletion_mode = if mode == DeletionMode::DryRun {
                    DeletionMode::DryRun
                } else {
                    DeletionMode::Permanent
                };
            } else {
                self.dev_deletion_mode = if mode == DeletionMode::Trash {
                    DeletionMode::Permanent
                } else {
                    mode
                };
            }
        } else {
            self.deletion_mode = mode;
        }
    }

    /// Returns active user/section tasks currently running (excluding silent background slots
    /// such as `MonitorTick` and `MediaThumbnails`).
    pub fn visible_running_tasks(&self) -> Vec<&RunningTaskInfo> {
        self.running_tasks
            .iter()
            .filter(|t| !t.slot.is_silent_on_bottom_bar())
            .collect()
    }

    /// Total number of running operations surfaced in the Jobs drawer, header button, and sidebar pill.
    pub fn active_jobs_and_tasks_count(&self) -> usize {
        let running_daemon_jobs = self
            .background_jobs
            .iter()
            .filter(|j| j.state == BackgroundJobState::Running)
            .count();
        running_daemon_jobs + self.visible_running_tasks().len()
    }

    /// Clears `last_completed_job` once `now_ms >= expires_at_ms`, returning `true` when changed.
    pub fn prune_expired_completed_job(&mut self, now_ms: u64) -> bool {
        if self
            .last_completed_job
            .as_ref()
            .is_some_and(|n| now_ms >= n.expires_at_ms)
        {
            self.last_completed_job = None;
            true
        } else {
            false
        }
    }

    /// Returns `true` when the unified bottom progress bar should be mounted (nonzero height).
    #[must_use]
    pub fn has_visible_bottom_progress(&self) -> bool {
        self.bottom_progress_snapshot(now_epoch_ms()).is_some()
    }

    /// Selects the highest-priority active job (4-tier deterministic selector) or recent 2.5s
    /// completion notice for the unified bottom progress bar.
    #[must_use]
    pub fn bottom_progress_snapshot(&self, now_ms: u64) -> Option<BottomProgressView> {
        use std::cmp::Reverse;

        struct Candidate {
            source: BottomProgressSource,
            priority: u8,
            title: String,
            detail: String,
            progress_fraction: Option<f32>,
            elapsed_secs: u64,
            cancellable: bool,
            started_order: u64,
            stable_key: String,
        }

        let lang = self.active_lang();
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut has_local_update_slot = false;

        for task in &self.running_tasks {
            if task.slot.is_silent_on_bottom_bar() {
                continue;
            }
            if task.slot == TaskSlot::Update {
                has_local_update_slot = true;
            }
            let priority = if task.slot.is_mutation_priority() {
                100
            } else if task.slot.is_secondary_probe_priority() {
                20
            } else if task.slot.owning_section() == Some(self.section) {
                70
            } else {
                40
            };
            let title = if task.total_steps > 1 || task.label.trim().is_empty() {
                task.slot.default_label(lang).to_string()
            } else {
                task.label.clone()
            };
            let cancellable = if task.slot == TaskSlot::Update {
                self.update_progress.as_ref().is_none_or(|p| {
                    matches!(
                        p.stage,
                        broomie_core::UpdateStage::Checking
                            | broomie_core::UpdateStage::Downloading
                    )
                })
            } else {
                true
            };
            candidates.push(Candidate {
                source: BottomProgressSource::LocalGuiSlot(task.slot),
                priority,
                title,
                detail: task.detail.clone(),
                progress_fraction: task.progress_fraction.map(|f| f.clamp(0.0, 1.0)),
                elapsed_secs: now_ms.saturating_sub(task.started_at_ms) / 1000,
                cancellable,
                started_order: task.started_at_ms,
                stable_key: format!("0:{}", task.slot.key_slug()),
            });
        }

        if self.update_applying && !has_local_update_slot {
            let (progress_fraction, detail) = if let Some(p) = &self.update_progress {
                let frac = p.overall_fraction().clamp(0.0, 1.0);
                let det = match p.total_bytes {
                    Some(total) if p.stage == broomie_core::UpdateStage::Downloading => tr_fmt(
                        lang,
                        "tasks.update_downloading",
                        &[
                            ("done", &format_bytes_localized(lang, p.downloaded_bytes)),
                            ("total", &format_bytes_localized(lang, total)),
                        ],
                    ),
                    _ => tr(lang, p.stage.i18n_key()).to_string(),
                };
                (Some(frac), det)
            } else {
                (None, String::new())
            };
            candidates.push(Candidate {
                source: BottomProgressSource::SyntheticUpdate,
                priority: 100,
                title: tr(lang, "update.applying").to_string(),
                detail,
                progress_fraction,
                elapsed_secs: 0,
                cancellable: false,
                started_order: 0,
                stable_key: "1:synthetic-update".to_string(),
            });
        }

        let now_utc = chrono::Utc::now();
        for job in &self.background_jobs {
            if job.state != BackgroundJobState::Running {
                continue;
            }
            let elapsed_secs = (now_utc - job.started_at).num_seconds().max(0) as u64;
            let started_ms = job.started_at.timestamp_millis().max(0) as u64;
            candidates.push(Candidate {
                source: BottomProgressSource::DaemonJob(job.job_id.clone()),
                priority: 20,
                title: job.label.clone(),
                detail: format!(
                    "{} • {} {}",
                    tr(lang, "jobs.status_running"),
                    job.event_count,
                    tr(lang, "jobs.events_suffix")
                ),
                progress_fraction: None,
                elapsed_secs,
                cancellable: true,
                started_order: started_ms,
                stable_key: format!("2:{}", job.job_id),
            });
        }

        let total_active = candidates.len();
        if total_active > 0 {
            candidates.sort_by(|a, b| {
                (
                    Reverse(a.priority),
                    Reverse(a.progress_fraction.is_some()),
                    a.started_order,
                    &a.stable_key,
                )
                    .cmp(&(
                        Reverse(b.priority),
                        Reverse(b.progress_fraction.is_some()),
                        b.started_order,
                        &b.stable_key,
                    ))
            });
            let primary = candidates.into_iter().next()?;
            return Some(BottomProgressView::Running {
                source: primary.source,
                title: primary.title,
                detail: primary.detail,
                progress_fraction: primary.progress_fraction,
                elapsed_secs: primary.elapsed_secs,
                total_active,
                cancellable: primary.cancellable,
            });
        }

        if let Some(notice) = &self.last_completed_job
            && now_ms < notice.expires_at_ms
        {
            return Some(BottomProgressView::Completed(notice.clone()));
        }

        None
    }

    /// Returns human-readable descriptions of active non-update background tasks or running daemon
    /// jobs that block a normal (non-forced) self-update.
    pub fn active_background_work_for_update(&self) -> Vec<String> {
        let lang = self.active_lang();
        let mut items = Vec::new();
        let local_tasks: Vec<&RunningTaskInfo> = self
            .visible_running_tasks()
            .into_iter()
            .filter(|t| t.slot != TaskSlot::Update)
            .collect();
        if !local_tasks.is_empty() {
            let preview: Vec<&str> = local_tasks
                .iter()
                .take(2)
                .map(|t| t.label.as_str())
                .collect();
            let suffix = if local_tasks.len() > 2 {
                format!(", +{}", local_tasks.len() - 2)
            } else {
                String::new()
            };
            items.push(format!(
                "{} ({}: {}{})",
                tr_plural(lang, "gui_p.update.bg_local_tasks", local_tasks.len()),
                local_tasks.len(),
                preview.join(", "),
                suffix,
            ));
        }

        let running_jobs: Vec<&BackgroundJobInfo> = self
            .background_jobs
            .iter()
            .filter(|j| j.state == BackgroundJobState::Running)
            .collect();
        if !running_jobs.is_empty() {
            let preview: Vec<&str> = running_jobs
                .iter()
                .take(2)
                .map(|j| j.label.as_str())
                .collect();
            let suffix = if running_jobs.len() > 2 {
                format!(", +{}", running_jobs.len() - 2)
            } else {
                String::new()
            };
            items.push(format!(
                "{} ({}: {}{})",
                tr_plural(lang, "gui_p.update.bg_daemon_jobs", running_jobs.len()),
                running_jobs.len(),
                preview.join(", "),
                suffix,
            ));
        } else {
            let daemon_active_jobs = match (&self.daemon_status, &self.runtime_info.mode) {
                (Some(info), _) if info.active_jobs > 0 => info.active_jobs,
                (_, BackendMode::Daemon { active_jobs, .. }) if *active_jobs > 0 => *active_jobs,
                _ => 0,
            };
            if daemon_active_jobs > 0 {
                items.push(format!(
                    "{} ({daemon_active_jobs})",
                    tr_plural(lang, "gui_p.update.bg_daemon_jobs", daemon_active_jobs)
                ));
            }
        }
        items
    }
}

impl Drop for GuiState {
    fn drop(&mut self) {
        self.clear_session_elevation_password();
        self.clear_pending_passwordless_fallback();
    }
}

pub(super) fn is_blocker_task_error_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("inspect_active_clean_blockers")
        || lower.contains("inspectactivecleanblockers")
        || lower.contains("quit_blocking_processes")
        || lower.contains("quitblockingprocesses")
        || lower.contains("active clean blocker")
        || lower.contains("blocking process")
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_core::MockCoreBackend;

    #[test]
    fn list_pagination_windows_clamp_and_reset_for_dev_agent_and_optimize_lists() {
        let backend = MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let kinds = [
            GuiListKind::DevAiDuplicates,
            GuiListKind::DevAiModels,
            GuiListKind::DevAiOrphans,
            GuiListKind::DevAgentStorage,
            GuiListKind::DevGitWorktrees,
            GuiListKind::DevGitRepos,
            GuiListKind::DevInfraXcode,
            GuiListKind::DevInfraAndroidGradle,
            GuiListKind::DevInfraToolchains,
            GuiListKind::DevInfraVmDisks,
            GuiListKind::AgentsMcpServers,
            GuiListKind::AgentsMcpToxicFlows,
            GuiListKind::OptimizeRules,
            GuiListKind::RadarSentinelEvents,
        ];
        for kind in kinds {
            gui.list_pages.insert(kind, 9);
            assert_eq!(gui.list_page_window(kind, 0, 25), (0, 1, 0, 0));
            assert_eq!(gui.list_page_window(kind, 60, 25), (2, 3, 50, 60));
            gui.reset_list_page(kind);
            assert_eq!(gui.list_page_window(kind, 60, 25), (0, 3, 0, 25));
        }
    }

    #[test]
    fn media_thumbnail_terminal_failure_breaks_reload_loop_and_clears_on_rescan() {
        use broomie_core::CoreEvent;
        use broomie_core::analyzer::{
            MediaDuplicateGroup, MediaDuplicateReport, MediaItem, MediaKind,
        };
        use std::path::PathBuf;

        let backend = MockCoreBackend::new();
        let mut gui = GuiState::from_backend(&backend);
        let broken = PathBuf::from("/tmp/broken_photo.heic");
        let valid = PathBuf::from("/tmp/good_photo.png");

        let mk_item = |path: PathBuf| MediaItem {
            path,
            kind: MediaKind::Image,
            size_bytes: 2048,
            width: Some(100),
            height: Some(100),
            bitrate: None,
            duration_ms: None,
            is_lossless: false,
            dhash: Some(42),
            audio_key: None,
            exif_taken_at: None,
            acoustic_fp: None,
            is_recommended_keep: false,
        };
        let report = MediaDuplicateReport {
            scanned_images: 2,
            scanned_audio: 0,
            scanned_video: 0,
            cache_hits: 0,
            video_skipped_no_ffmpeg: false,
            groups: vec![MediaDuplicateGroup {
                group_key: "g1".to_string(),
                kind: MediaKind::Image,
                max_hamming_distance: 4,
                wasted_bytes: 2048,
                items: vec![mk_item(broken.clone()), mk_item(valid.clone())],
            }],
            total_wasted_bytes: 2048,
        };
        gui.apply_event(CoreEvent::MediaDuplicatesReady(report.clone()));
        assert!(gui.visible_media_thumbnails_need_load());

        // Simulate requesting both thumbnails, one succeeding and one returning empty PNG bytes.
        gui.media_thumbnails_requested.insert(broken.clone());
        gui.media_thumbnails_requested.insert(valid.clone());
        gui.apply_event(CoreEvent::MediaThumbnailReady {
            path: valid.clone(),
            png_bytes: vec![1, 2, 3, 4],
        });
        gui.apply_event(CoreEvent::MediaThumbnailReady {
            path: broken.clone(),
            png_bytes: Vec::new(),
        });

        assert!(gui.has_media_thumbnail(&valid));
        assert!(!gui.has_media_thumbnail(&broken));
        assert!(gui.media_thumbnails_failed.contains(&broken));
        assert!(!gui.media_thumbnails_failed.contains(&valid));
        assert!(
            !gui.visible_media_thumbnails_need_load(),
            "terminal thumbnail failure must break continuous reload loop"
        );

        // Rescanning clears terminal failures so repaired files can retry cleanly.
        gui.apply_event(CoreEvent::MediaDuplicatesReady(report));
        assert!(gui.media_thumbnails_failed.is_empty());
        assert!(gui.visible_media_thumbnails_need_load());

        // Visible page with > MEDIA_THUMBNAIL_CACHE_CAP items must not thrash LRU once cap is met.
        let many_items: Vec<MediaItem> = (0..(MEDIA_THUMBNAIL_CACHE_CAP + 40))
            .map(|i| mk_item(PathBuf::from(format!("/tmp/page_item_{i}.png"))))
            .collect();
        gui.apply_event(CoreEvent::MediaDuplicatesReady(MediaDuplicateReport {
            scanned_images: many_items.len() as u64,
            scanned_audio: 0,
            scanned_video: 0,
            cache_hits: 0,
            video_skipped_no_ffmpeg: false,
            groups: vec![MediaDuplicateGroup {
                group_key: "huge".to_string(),
                kind: MediaKind::Image,
                max_hamming_distance: 4,
                wasted_bytes: 0,
                items: many_items.clone(),
            }],
            total_wasted_bytes: 0,
        }));
        for item in many_items.iter().take(MEDIA_THUMBNAIL_CACHE_CAP) {
            gui.apply_event(CoreEvent::MediaThumbnailReady {
                path: item.path.clone(),
                png_bytes: vec![9, 9],
            });
        }
        assert!(
            !gui.visible_media_thumbnails_need_load(),
            "items beyond MEDIA_THUMBNAIL_CACHE_CAP on a single page must not trigger LRU thrash"
        );
    }
}
