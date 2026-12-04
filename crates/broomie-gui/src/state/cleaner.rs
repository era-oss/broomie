use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::cleaners::dev::docker::{
    conflicting_prune_item_ids, deduplicate_overlapping_prune_items,
};
use broomie_core::cleaners::privacy::os_traces_to_clean_items;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, DomainStorageEntry, ProjectActivityStatus, RiskLevel,
    agent_storage_to_clean_items, git_worktrees_to_clean_items,
};
use broomie_core::platform::ElevationPlan;
use broomie_core::{
    CleanItemOutcome, CleanSummary, DeletionMode, DiagnosticLevel, Language, ScanProfile,
    ScanSummary,
};

use super::modals::{ElevationTarget, GuiCleanAction, GuiElevationPrompt, GuiToastLevel};
use super::{GuiSection, GuiState, format_bytes, format_deletion_mode};

/// Category filter pill in the Cleaner view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanerCategoryFilter {
    #[default]
    All,
    System,
    Browser,
    App,
    Privacy,
    Installers,
    ExternalVolume,
}

impl CleanerCategoryFilter {
    pub const ALL: [Self; 7] = [
        Self::All,
        Self::System,
        Self::Browser,
        Self::App,
        Self::Privacy,
        Self::Installers,
        Self::ExternalVolume,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::All => "gui.cleaner.cat_all",
            Self::System => "gui.cleaner.cat_system",
            Self::Browser => "gui.cleaner.cat_browser",
            Self::App => "gui.cleaner.cat_app",
            Self::Privacy => "gui.cleaner.cat_privacy",
            Self::Installers => "gui.cleaner.cat_installers",
            Self::ExternalVolume => "gui.cleaner.cat_external",
        }
    }
}

/// Risk filter pill in the Cleaner view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RiskFilter {
    #[default]
    All,
    Safe,
    Moderate,
    Caution,
}

impl RiskFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::Safe, Self::Moderate, Self::Caution];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::All => "gui.cleaner.risk_all",
            Self::Safe => "gui.cleaner.risk_safe",
            Self::Moderate => "gui.cleaner.risk_moderate",
            Self::Caution => "gui.cleaner.risk_caution",
        }
    }

    pub const fn matches(self, risk: RiskLevel) -> bool {
        match self {
            Self::All => true,
            Self::Safe => matches!(risk, RiskLevel::Safe),
            Self::Moderate => matches!(risk, RiskLevel::Moderate),
            Self::Caution => matches!(risk, RiskLevel::Caution),
        }
    }
}

/// Preset options for Rust `cargo sweep` incremental cleanup in Dev Caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CargoSweepOption {
    #[default]
    Off,
    Days14,
    Days30,
    Days60,
}

impl CargoSweepOption {
    pub const ALL: [Self; 4] = [Self::Off, Self::Days14, Self::Days30, Self::Days60];

    pub const fn days(self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Days14 => Some(14),
            Self::Days30 => Some(30),
            Self::Days60 => Some(60),
        }
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Off => "dev.cargo_sweep_off",
            Self::Days14 => "dev.cargo_sweep_14d",
            Self::Days30 => "dev.cargo_sweep_30d",
            Self::Days60 => "dev.cargo_sweep_60d",
        }
    }
}

/// Sub-tabs within the Dev Caches view (`F05` / `F06` / `F07` / `F08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevCachesSubView {
    #[default]
    DevCaches,
    AiModels,
    AgentStorage,
    GitHygiene,
    DevInfra,
}

impl DevCachesSubView {
    pub const ALL: [Self; 5] = [
        Self::DevCaches,
        Self::AiModels,
        Self::AgentStorage,
        Self::GitHygiene,
        Self::DevInfra,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::DevCaches => "nav.section.dev_caches",
            Self::AiModels => "ai_models.title",
            Self::AgentStorage => "agent_storage.title",
            Self::GitHygiene => "git_hygiene.title",
            Self::DevInfra => "dev_infra.mobile_sdk",
        }
    }
}

/// Aggregated item counts and deduplicated byte totals for a Cleanup / Dev Caches list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanSelectionStats {
    pub visible_count: usize,
    pub visible_selected_count: usize,
    pub visible_total_bytes: u64,
    pub visible_selected_bytes: u64,
    pub section_count: usize,
    pub section_selected_count: usize,
    pub section_total_bytes: u64,
    pub section_selected_bytes: u64,
}

impl GuiState {
    /// Returns items belonging to general cleaner categories (System, Browser, App, Privacy, etc.).
    pub fn cleaner_items(&self) -> Vec<&CleanItem> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .items
                    .iter()
                    .filter(|item| !is_dev_category(item.category))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns items belonging to general cleaner categories filtered by active Cleaner controls.
    pub fn filtered_cleaner_items(&self) -> Vec<&CleanItem> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.cleaner_items()
            .into_iter()
            .filter(|item| {
                if self.cleaner_admin_only && item.requires_elevation.is_none() {
                    return false;
                }
                if !self.cleaner_risk_filter.matches(item.risk) {
                    return false;
                }
                let cat_ok = match self.cleaner_category_filter {
                    CleanerCategoryFilter::All => true,
                    CleanerCategoryFilter::System => item.category == CleanerCategory::System,
                    CleanerCategoryFilter::Browser => item.category == CleanerCategory::Browser,
                    CleanerCategoryFilter::App => {
                        matches!(
                            item.category,
                            CleanerCategory::App | CleanerCategory::Remnant
                        )
                    }
                    CleanerCategoryFilter::Privacy => item.category == CleanerCategory::Privacy,
                    CleanerCategoryFilter::Installers => {
                        item.cleaner_id.contains("installer")
                            || item.label.to_ascii_lowercase().contains("installer")
                            || item.label.to_ascii_lowercase().contains(".dmg")
                            || item.label.to_ascii_lowercase().contains(".pkg")
                    }
                    CleanerCategoryFilter::ExternalVolume => false,
                };
                if !cat_ok {
                    return false;
                }
                if !query.is_empty() {
                    let hay = format!("{} {} {}", item.label, item.path.display(), item.cleaner_id)
                        .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    /// Returns items belonging to developer caches and AI agent caches.
    pub fn dev_cache_items(&self) -> Vec<&CleanItem> {
        self.scan_summary
            .as_ref()
            .map(|summary| {
                summary
                    .items
                    .iter()
                    .filter(|item| is_dev_category(item.category))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns filtered dev cache items matching the search query.
    pub fn filtered_dev_cache_items(&self) -> Vec<&CleanItem> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.dev_cache_items()
            .into_iter()
            .filter(|item| {
                if query.is_empty() {
                    return true;
                }
                let hay = format!("{} {} {}", item.label, item.path.display(), item.cleaner_id)
                    .to_ascii_lowercase();
                hay.contains(&query)
            })
            .collect()
    }

    /// Replaces `self.scan_summary` with `incoming`, pruning vanished IDs from
    /// [`Self::selected_clean_ids`] and seeding newly discovered `selected_by_default` items
    /// while respecting Docker/Podman Full-vs-Granular prune mutual exclusion.
    pub fn sync_scan_summary(&mut self, mut incoming: ScanSummary) {
        let prev_ids: BTreeSet<String> = self
            .scan_summary
            .as_ref()
            .map(|scan| scan.items.iter().map(|item| item.id.clone()).collect())
            .unwrap_or_default();
        let present_ids: BTreeSet<String> =
            incoming.items.iter().map(|item| item.id.clone()).collect();

        self.selected_clean_ids
            .retain(|id| present_ids.contains(id));

        for item in &incoming.items {
            if !prev_ids.contains(&item.id)
                && item.selected_by_default
                && !conflicting_prune_item_ids(&item.id)
                    .iter()
                    .any(|conflict| self.selected_clean_ids.contains(*conflict))
            {
                self.selected_clean_ids.insert(item.id.clone());
            }
        }

        recompute_scan_bytes(&mut incoming, &self.selected_clean_ids);
        self.scan_summary = Some(incoming);
    }

    /// Toggles selection of `item_id`, enforcing Docker/Podman Full-vs-Granular mutual exclusion.
    pub fn toggle_item_selection(&mut self, item_id: &str) {
        if !self.selected_clean_ids.remove(item_id) {
            for &conflict in conflicting_prune_item_ids(item_id) {
                self.selected_clean_ids.remove(conflict);
            }
            self.selected_clean_ids.insert(item_id.to_string());
        }
        if let Some(scan) = &mut self.scan_summary {
            recompute_scan_bytes(scan, &self.selected_clean_ids);
        }
    }

    fn select_ids_respecting_conflicts(&mut self, ids: Vec<String>) {
        for id in ids {
            if !conflicting_prune_item_ids(&id)
                .iter()
                .any(|c| self.selected_clean_ids.contains(*c))
            {
                self.selected_clean_ids.insert(id);
            }
        }
        if let Some(scan) = &mut self.scan_summary {
            recompute_scan_bytes(scan, &self.selected_clean_ids);
        }
    }

    fn deselect_ids(&mut self, ids: &BTreeSet<String>) {
        self.selected_clean_ids.retain(|id| !ids.contains(id));
        if let Some(scan) = &mut self.scan_summary {
            recompute_scan_bytes(scan, &self.selected_clean_ids);
        }
    }

    /// Returns `true` when every selectable item currently visible in Cleaner is selected
    /// (accounting for container-runtime mutual exclusion). Returns `false` when empty.
    pub fn are_all_filtered_cleaner_items_selected(&self) -> bool {
        if self.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume {
            return self.are_all_external_items_selected();
        }
        are_all_selectable_selected(&self.filtered_cleaner_items(), &self.selected_clean_ids)
    }

    /// Returns item counts and deduplicated byte totals for the Cleaner view.
    pub fn cleaner_selection_stats(&self) -> CleanSelectionStats {
        compute_selection_stats(
            &self.cleaner_items(),
            &self.filtered_cleaner_items(),
            &self.selected_clean_ids,
        )
    }

    /// Selects all safe, non-elevated items currently visible in Cleaner.
    pub fn select_safe_cleaner_items(&mut self) {
        let ids: Vec<String> = self
            .filtered_cleaner_items()
            .into_iter()
            .filter(|item| item.risk == RiskLevel::Safe && item.requires_elevation.is_none())
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
    }

    /// Selects all items currently visible in Cleaner (respecting container mutual exclusion).
    pub fn select_all_cleaner_items(&mut self) {
        if self.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume {
            self.select_all_external_items();
            return;
        }
        let ids: Vec<String> = self
            .filtered_cleaner_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
    }

    /// Deselects all items currently visible in Cleaner without disturbing hidden filter selections.
    pub fn deselect_filtered_cleaner_items(&mut self) {
        if self.cleaner_category_filter == CleanerCategoryFilter::ExternalVolume {
            self.clear_external_selection();
            return;
        }
        let visible_ids: BTreeSet<String> = self
            .filtered_cleaner_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&visible_ids);
    }

    /// Toggles between selecting all visible Cleaner items and deselecting them.
    pub fn toggle_select_all_cleaner_items(&mut self) {
        if self.are_all_filtered_cleaner_items_selected() {
            self.deselect_filtered_cleaner_items();
        } else {
            self.select_all_cleaner_items();
        }
    }

    /// Clears all selected items across Cleaner (including items hidden by active filters).
    pub fn clear_cleaner_selection(&mut self) {
        let cleaner_ids: BTreeSet<String> = self
            .cleaner_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&cleaner_ids);
    }

    /// Returns `true` when every selectable item currently visible in Dev Caches is selected
    /// (accounting for container-runtime mutual exclusion). Returns `false` when empty.
    pub fn are_all_filtered_dev_cache_items_selected(&self) -> bool {
        are_all_selectable_selected(&self.filtered_dev_cache_items(), &self.selected_clean_ids)
    }

    /// Returns item counts and deduplicated byte totals for the Dev Caches tab.
    pub fn dev_cache_selection_stats(&self) -> CleanSelectionStats {
        compute_selection_stats(
            &self.dev_cache_items(),
            &self.filtered_dev_cache_items(),
            &self.selected_clean_ids,
        )
    }

    /// Selects safe and stale non-elevated items currently visible in Dev Caches.
    pub fn select_safe_stale_dev_items(&mut self) {
        let ids: Vec<String> = self
            .filtered_dev_cache_items()
            .into_iter()
            .filter(|item| {
                item.risk == RiskLevel::Safe
                    && item.requires_elevation.is_none()
                    && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
            })
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
    }

    /// Selects all items currently visible in Dev Caches (respecting container mutual exclusion).
    pub fn select_all_dev_cache_items(&mut self) {
        let ids: Vec<String> = self
            .filtered_dev_cache_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.select_ids_respecting_conflicts(ids);
    }

    /// Deselects all items currently visible in Dev Caches.
    pub fn deselect_filtered_dev_cache_items(&mut self) {
        let visible_ids: BTreeSet<String> = self
            .filtered_dev_cache_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&visible_ids);
    }

    /// Toggles between selecting all visible Dev Caches items and deselecting them.
    pub fn toggle_select_all_dev_cache_items(&mut self) {
        if self.are_all_filtered_dev_cache_items_selected() {
            self.deselect_filtered_dev_cache_items();
        } else {
            self.select_all_dev_cache_items();
        }
    }

    /// Clears all selected items across Dev Caches.
    pub fn clear_dev_cache_selection(&mut self) {
        let dev_ids: BTreeSet<String> = self
            .dev_cache_items()
            .into_iter()
            .map(|item| item.id.clone())
            .collect();
        self.deselect_ids(&dev_ids);
    }

    /// Toggles selection of an external volume clean item ID.
    pub fn toggle_external_item_selection(&mut self, item_id: &str) {
        if !self.selected_external_ids.remove(item_id) {
            self.selected_external_ids.insert(item_id.to_string());
        }
    }

    /// Returns `true` when all discovered external volume items are selected.
    pub fn are_all_external_items_selected(&self) -> bool {
        !self.external_items.is_empty()
            && self
                .external_items
                .iter()
                .all(|item| self.selected_external_ids.contains(&item.id))
    }

    /// Selects all discovered external volume items.
    pub fn select_all_external_items(&mut self) {
        for item in &self.external_items {
            self.selected_external_ids.insert(item.id.clone());
        }
    }

    /// Clears all selected external volume items.
    pub fn clear_external_selection(&mut self) {
        self.selected_external_ids.clear();
    }

    /// Toggles between selecting all and clearing external volume items.
    pub fn toggle_select_all_external_items(&mut self) {
        if self.are_all_external_items_selected() {
            self.clear_external_selection();
        } else {
            self.select_all_external_items();
        }
    }

    /// Returns `(selected_count, total_count, selected_bytes, total_bytes)` for External Volume.
    pub fn external_selection_stats(&self) -> (usize, usize, u64, u64) {
        let total_count = self.external_items.len();
        let mut selected_count = 0usize;
        let mut selected_bytes = 0u64;
        let mut total_bytes = 0u64;
        for item in &self.external_items {
            total_bytes = total_bytes.saturating_add(item.size_bytes);
            if self.selected_external_ids.contains(&item.id) {
                selected_count += 1;
                selected_bytes = selected_bytes.saturating_add(item.size_bytes);
            }
        }
        (selected_count, total_count, selected_bytes, total_bytes)
    }

    /// Returns selected external volume [`CleanItem`]s.
    pub fn selected_external_clean_items(&self) -> Vec<CleanItem> {
        self.external_items
            .iter()
            .filter(|item| self.selected_external_ids.contains(&item.id))
            .cloned()
            .collect()
    }

    /// Returns `true` if `item_id` is currently selected for cleaning.
    pub fn is_item_selected(&self, item_id: &str) -> bool {
        self.selected_clean_ids.contains(item_id)
    }

    /// Returns selected [`CleanItem`]s belonging to `section`, deduplicating overlapping
    /// container-runtime prune items.
    pub fn selected_items_for_section(&self, section: GuiSection) -> Vec<CleanItem> {
        let mut items: Vec<CleanItem> = match section {
            GuiSection::Cleaner => self
                .cleaner_items()
                .into_iter()
                .filter(|item| self.is_item_selected(&item.id))
                .cloned()
                .collect(),
            GuiSection::DevCaches => self
                .dev_cache_items()
                .into_iter()
                .filter(|item| self.is_item_selected(&item.id))
                .cloned()
                .collect(),
            GuiSection::Disk => self.selected_large_file_clean_items(),
            GuiSection::Dashboard
            | GuiSection::Monitor
            | GuiSection::Agents
            | GuiSection::JunkRadar
            | GuiSection::AppsStartup
            | GuiSection::Optimize
            | GuiSection::Settings
            | GuiSection::Update
            | GuiSection::Logs
            | GuiSection::Recovery => Vec::new(),
        };
        deduplicate_overlapping_prune_items(&mut items);
        items
    }

    /// Initiates cleaning for `section`, opening [`Self::elevation_prompt`] when non-dry-run
    /// unprivileged execution encounters items requiring elevation.
    pub fn begin_clean_section(
        &mut self,
        section: GuiSection,
        mode: DeletionMode,
    ) -> GuiCleanAction {
        let items = self.selected_items_for_section(section);
        self.resolve_clean_action(items, mode)
    }

    pub(crate) fn resolve_clean_action(
        &mut self,
        items: Vec<CleanItem>,
        mode: DeletionMode,
    ) -> GuiCleanAction {
        if items.is_empty() {
            return GuiCleanAction::NothingSelected;
        }
        let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
            .iter()
            .filter_map(|item| {
                item.requires_elevation
                    .as_ref()
                    .map(|plan| (item.clone(), plan.clone()))
            })
            .collect();
        if mode != DeletionMode::DryRun
            && self.profile.privilege == broomie_core::platform::PrivilegeLevel::User
            && !elevated_items.is_empty()
        {
            self.elevation_prompt = Some(GuiElevationPrompt {
                target: ElevationTarget::CleanBatch {
                    items: items.clone(),
                    elevated_items: elevated_items.clone(),
                    mode,
                },
                items,
                elevated_items,
                optimization: None,
                mode: Some(mode),
                password_supported: self.profile.supports_password_elevation(),
                error: None,
                attempts: 0,
                submitting: false,
            });
            GuiCleanAction::NeedsElevation
        } else {
            GuiCleanAction::Ready(items)
        }
    }

    /// Opens [`Self::elevation_prompt`] for a single `item_id` if present and requiring elevation.
    pub fn request_elevate_item(&mut self, item_id: &str, mode: DeletionMode) -> bool {
        let Some(item) = self
            .scan_summary
            .as_ref()
            .and_then(|summary| summary.items.iter().find(|i| i.id == item_id))
            .cloned()
        else {
            return false;
        };
        let Some(plan) = item.requires_elevation.clone() else {
            return false;
        };
        let items = vec![item.clone()];
        let elevated_items = vec![(item, plan)];
        self.elevation_prompt = Some(GuiElevationPrompt {
            target: ElevationTarget::CleanBatch {
                items: items.clone(),
                elevated_items: elevated_items.clone(),
                mode,
            },
            items,
            elevated_items,
            optimization: None,
            mode: Some(mode),
            password_supported: self.profile.supports_password_elevation(),
            error: None,
            attempts: 0,
            submitting: false,
        });
        true
    }

    /// Returns the last [`CleanItemOutcome`] recorded for `item_id` (for remaining/dry-run items).
    pub fn cleaner_item_outcome(&self, item_id: &str) -> Option<&CleanItemOutcome> {
        self.cleaner_item_outcomes.get(item_id)
    }

    pub(crate) fn apply_clean_completed_event(&mut self, summary: CleanSummary) {
        self.elevation_prompt = None;
        self.cleaner_item_outcomes.clear();
        if summary.mode != DeletionMode::DryRun {
            self.prune_cleaned_outcomes(&summary);
        }
        for outcome in &summary.outcomes {
            if summary.mode == DeletionMode::DryRun || !is_cleaned_item_outcome(outcome) {
                self.cleaner_item_outcomes
                    .insert(outcome.item_id.clone(), outcome.clone());
            }
        }
        self.clean_banner_visible = true;
        if matches!(summary.mode, DeletionMode::Permanent | DeletionMode::Shred) {
            self.deletion_mode = DeletionMode::Trash;
        }
        if summary.failed_count > 0 {
            self.record_clean_failures(
                "broomie_gui::clean",
                &format!("Clean completed with {} failure(s)", summary.failed_count),
                &summary,
            );
            self.push_toast(
                GuiToastLevel::Error,
                "Cleaner",
                format!(
                    "Clean completed with {} failure(s) ({} succeeded)",
                    summary.failed_count, summary.succeeded_count
                ),
                None,
            );
        } else {
            self.push_toast(
                GuiToastLevel::Success,
                "Cleaner",
                format!(
                    "Cleaned {} item(s) ({} freed)",
                    summary.succeeded_count,
                    super::format_bytes(summary.freed_bytes)
                ),
                None,
            );
        }
        self.status_message = format!(
            "Clean complete ({}): {} freed, {} succeeded, {} skipped, {} failed",
            format_deletion_mode(summary.mode),
            super::format_bytes(summary.freed_bytes),
            summary.succeeded_count,
            summary.skipped_count,
            summary.failed_count
        );
        self.clean_summary = Some(summary);
        self.busy = false;
    }

    pub(crate) fn prune_cleaned_outcomes(&mut self, summary: &CleanSummary) {
        let pruned_ids: BTreeSet<String> = summary
            .outcomes
            .iter()
            .filter(|outcome| {
                outcome.error.is_none()
                    && matches!(
                        outcome.outcome.as_str(),
                        "Deleted" | "Trashed" | "Dehydrated"
                    )
            })
            .map(|outcome| outcome.item_id.clone())
            .collect();
        if !pruned_ids.is_empty() {
            self.selected_clean_ids
                .retain(|id| !pruned_ids.contains(id));
            self.selected_external_ids
                .retain(|id| !pruned_ids.contains(id));
            self.external_items
                .retain(|item| !pruned_ids.contains(&item.id));
            if let Some(scan) = &mut self.scan_summary {
                scan.items.retain(|item| !pruned_ids.contains(&item.id));
                recompute_scan_bytes(scan, &self.selected_clean_ids);
            }
            if let Some(report) = &mut self.smart_care_report {
                report
                    .safe_clean_items
                    .retain(|item| !pruned_ids.contains(&item.id));
                let mut dedup_safe = report.safe_clean_items.clone();
                deduplicate_overlapping_prune_items(&mut dedup_safe);
                report.safe_reclaimable_bytes = dedup_safe
                    .iter()
                    .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
            }
        }

        let pruned_paths: BTreeSet<PathBuf> = summary
            .outcomes
            .iter()
            .filter(|outcome| {
                outcome.error.is_none()
                    && matches!(
                        outcome.outcome.as_str(),
                        "Deleted" | "Trashed" | "Dehydrated"
                    )
            })
            .map(|outcome| outcome.path.clone())
            .collect();
        if !pruned_paths.is_empty() {
            self.large_files
                .retain(|entry| !pruned_paths.contains(&entry.path));
            self.selected_large_paths
                .retain(|path| !pruned_paths.contains(path));
            self.selected_media_paths
                .retain(|path| !pruned_paths.contains(path));
            self.selected_dupe_paths
                .retain(|path| !pruned_paths.contains(path));
            self.selected_hygiene_paths
                .retain(|path| !pruned_paths.contains(path));
            self.selected_broken_paths
                .retain(|path| !pruned_paths.contains(path));
            for p in &pruned_paths {
                self.collector_basket.remove(p);
            }
            if let Some(report) = &mut self.media_duplicates {
                for group in &mut report.groups {
                    group
                        .items
                        .retain(|item| !pruned_paths.contains(&item.path));
                    if !group.items.is_empty()
                        && !group.items.iter().any(|item| item.is_recommended_keep)
                    {
                        group.items[0].is_recommended_keep = true;
                    }
                    group.wasted_bytes = group
                        .items
                        .iter()
                        .filter(|item| !item.is_recommended_keep)
                        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
                }
                report.groups.retain(|group| group.items.len() >= 2);
                report.total_wasted_bytes = report
                    .groups
                    .iter()
                    .fold(0u64, |acc, group| acc.saturating_add(group.wasted_bytes));
            }
            if let Some(dupes) = &mut self.duplicates {
                for group in &mut dupes.groups {
                    group.paths.retain(|p| !pruned_paths.contains(p));
                    group.wasted_bytes = group
                        .file_size
                        .saturating_mul(group.paths.len().saturating_sub(1) as u64);
                }
                dupes.groups.retain(|g| g.paths.len() >= 2);
                dupes.total_wasted_bytes = dupes
                    .groups
                    .iter()
                    .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));
            }
            if let Some(hygiene) = &mut self.hygiene {
                hygiene.empty_dirs.retain(|p| !pruned_paths.contains(p));
                hygiene
                    .broken_symlinks
                    .retain(|p| !pruned_paths.contains(p));
            }
            if let Some(broken) = &mut self.broken_files {
                broken
                    .broken_files
                    .retain(|e| !pruned_paths.contains(&e.path));
                broken
                    .bad_extensions
                    .retain(|e| !pruned_paths.contains(&e.path));
            }
            self.orphaned_app_data
                .retain(|o| !pruned_paths.contains(&o.path));
            if let Some((_, remnants)) = &mut self.factory_reset_preview {
                remnants.retain(|r| !pruned_paths.contains(&r.path));
            }
            if let Some((_, remnants)) = &mut self.forced_uninstall_preview {
                remnants.retain(|r| !pruned_paths.contains(&r.path));
            }
            if let Some((_, items)) = &mut self.sentinel_leftover_items {
                items.retain(|item| !pruned_paths.contains(&item.path));
            }
            self.prune_media_selection();
            self.prune_dupe_selection();
        }
    }

    /// Returns `true` if `domain` is currently present in `config.whitelist_domains`.
    pub fn is_domain_allowlisted(&self, domain: &str) -> bool {
        let needle = domain.trim();
        self.config
            .whitelist_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(needle))
    }

    /// Returns browser domain storage entries filtered by [`Self::search_query`].
    pub fn filtered_browser_domains(&self) -> Vec<&DomainStorageEntry> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.browser_domains
            .iter()
            .filter(|entry| {
                if query.is_empty() {
                    return true;
                }
                let hay =
                    format!("{} {}", entry.domain, entry.browsers.join(" ")).to_ascii_lowercase();
                hay.contains(&query)
            })
            .collect()
    }

    pub(crate) fn record_clean_failures(
        &mut self,
        source: &str,
        fallback_message: &str,
        summary: &CleanSummary,
    ) {
        let mut recorded_any = false;
        for outcome in &summary.outcomes {
            if outcome.error.is_some() || outcome.outcome.eq_ignore_ascii_case("failed") {
                recorded_any = true;
                let err_text = outcome.error.as_deref().unwrap_or("Unknown clean failure");
                let entry = self.make_diagnostic(
                    DiagnosticLevel::Error,
                    source,
                    format!("Failed to clean {}: {err_text}", outcome.path.display()),
                    Some(format!(
                        "item_id={}\noutcome={}\nerror={err_text}",
                        outcome.item_id, outcome.outcome
                    )),
                );
                self.push_diagnostic(entry, false);
            }
        }
        if !recorded_any {
            let entry = self.make_diagnostic(
                DiagnosticLevel::Error,
                source,
                fallback_message.to_string(),
                None,
            );
            self.push_diagnostic(entry, false);
        }
    }

    /// Converts orphaned AI/LLM model blobs into Trash-safe [`CleanItem`]s.
    pub fn ai_model_orphan_clean_items(&self) -> Vec<CleanItem> {
        let Some(inv) = &self.ai_models else {
            return Vec::new();
        };
        inv.orphan_blobs
            .iter()
            .map(|entry| CleanItem {
                id: entry.id.clone(),
                cleaner_id: "dev.ai_models.orphan".to_string(),
                label: format!(
                    "{} orphan: {}",
                    entry.runtime.display_name(),
                    entry.model_name
                ),
                path: entry.path.clone(),
                allowed_root: entry.path.parent().map(std::path::Path::to_path_buf),
                size_bytes: entry.size_bytes,
                file_count: 1,
                category: CleanerCategory::AiAgent,
                risk: RiskLevel::Moderate,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                notes: Some("Unreferenced AI model blob / partial download".to_string()),
            })
            .collect()
    }

    /// Toggles selection of an Agent Storage entry ID.
    pub fn toggle_agent_storage_selection(&mut self, id: &str) {
        if !self.selected_agent_storage_ids.remove(id) {
            self.selected_agent_storage_ids.insert(id.to_string());
        }
    }

    /// Returns `true` when all discovered Agent Storage entries are selected.
    pub fn are_all_agent_storage_selected(&self) -> bool {
        self.agent_storage.as_ref().is_some_and(|report| {
            !report.entries.is_empty()
                && report
                    .entries
                    .iter()
                    .all(|e| self.selected_agent_storage_ids.contains(&e.id))
        })
    }

    /// Toggles between selecting all and clearing Agent Storage entries.
    pub fn toggle_select_all_agent_storage(&mut self) {
        if self.are_all_agent_storage_selected() {
            self.selected_agent_storage_ids.clear();
        } else if let Some(report) = &self.agent_storage {
            for entry in &report.entries {
                self.selected_agent_storage_ids.insert(entry.id.clone());
            }
        }
    }

    /// Returns `(selected_count, total_count, selected_bytes, total_bytes)` for Agent Storage.
    pub fn agent_storage_selection_stats(&self) -> (usize, usize, u64, u64) {
        let Some(report) = &self.agent_storage else {
            return (0, 0, 0, 0);
        };
        let total_count = report.entries.len();
        let mut selected_count = 0usize;
        let mut selected_bytes = 0u64;
        for entry in &report.entries {
            if self.selected_agent_storage_ids.contains(&entry.id) {
                selected_count += 1;
                selected_bytes = selected_bytes.saturating_add(entry.size_bytes);
            }
        }
        (
            selected_count,
            total_count,
            selected_bytes,
            report.total_bytes,
        )
    }

    /// Converts selected Agent Storage entries into [`CleanItem`]s via `agent_storage_to_clean_items`.
    pub fn selected_agent_storage_clean_items(&self) -> Vec<CleanItem> {
        let Some(report) = &self.agent_storage else {
            return Vec::new();
        };
        agent_storage_to_clean_items(report)
            .into_iter()
            .filter(|item| self.selected_agent_storage_ids.contains(&item.id))
            .collect()
    }

    /// Converts orphaned Git worktree admin directories into Trash-safe [`CleanItem`]s.
    ///
    /// Dirty worktrees are never included (`git_worktrees_to_clean_items` emits only orphaned ones).
    pub fn orphaned_worktree_clean_items(&self) -> Vec<CleanItem> {
        let Some(report) = &self.git_hygiene else {
            return Vec::new();
        };
        git_worktrees_to_clean_items(report)
    }

    /// Converts safe-to-clean OS activity trace entries into [`CleanItem`]s.
    pub fn os_trace_clean_items(&self) -> Vec<CleanItem> {
        os_traces_to_clean_items(&self.os_traces)
    }
}

fn are_all_selectable_selected(items: &[&CleanItem], selected_ids: &BTreeSet<String>) -> bool {
    !items.is_empty()
        && items.iter().all(|item| {
            selected_ids.contains(&item.id)
                || conflicting_prune_item_ids(&item.id)
                    .iter()
                    .any(|conflict| selected_ids.contains(*conflict))
        })
}

fn deduplicated_bytes(items: &[&CleanItem]) -> u64 {
    let mut owned: Vec<CleanItem> = items.iter().map(|item| (*item).clone()).collect();
    deduplicate_overlapping_prune_items(&mut owned);
    owned
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes))
}

fn compute_selection_stats(
    section_items: &[&CleanItem],
    visible_items: &[&CleanItem],
    selected_ids: &BTreeSet<String>,
) -> CleanSelectionStats {
    let visible_selected: Vec<&CleanItem> = visible_items
        .iter()
        .copied()
        .filter(|item| selected_ids.contains(&item.id))
        .collect();
    let section_selected: Vec<&CleanItem> = section_items
        .iter()
        .copied()
        .filter(|item| selected_ids.contains(&item.id))
        .collect();
    CleanSelectionStats {
        visible_count: visible_items.len(),
        visible_selected_count: visible_selected.len(),
        visible_total_bytes: deduplicated_bytes(visible_items),
        visible_selected_bytes: deduplicated_bytes(&visible_selected),
        section_count: section_items.len(),
        section_selected_count: section_selected.len(),
        section_total_bytes: deduplicated_bytes(section_items),
        section_selected_bytes: deduplicated_bytes(&section_selected),
    }
}

/// Formats localized selected count and deduplicated reclaimable byte totals for Cleanup views.
pub fn format_selection_summary(
    lang: Language,
    scanned: bool,
    stats: CleanSelectionStats,
) -> String {
    if !scanned {
        return match lang {
            Language::En => "Not scanned yet".to_string(),
            Language::Vi => "Chưa quét".to_string(),
        };
    }
    if stats.visible_count == stats.section_count {
        match lang {
            Language::En => format!(
                "{} / {} selected · {} / {} reclaimable",
                stats.visible_selected_count,
                stats.visible_count,
                format_bytes(stats.visible_selected_bytes),
                format_bytes(stats.visible_total_bytes),
            ),
            Language::Vi => format!(
                "Đã chọn {} / {} · {} / {} có thể dọn",
                stats.visible_selected_count,
                stats.visible_count,
                format_bytes(stats.visible_selected_bytes),
                format_bytes(stats.visible_total_bytes),
            ),
        }
    } else {
        match lang {
            Language::En => format!(
                "Shown: {} / {} selected ({}) · Total selected: {} ({})",
                stats.visible_selected_count,
                stats.visible_count,
                format_bytes(stats.visible_selected_bytes),
                stats.section_selected_count,
                format_bytes(stats.section_selected_bytes),
            ),
            Language::Vi => format!(
                "Đang hiện: {} / {} đã chọn ({}) · Tổng đã chọn: {} ({})",
                stats.visible_selected_count,
                stats.visible_count,
                format_bytes(stats.visible_selected_bytes),
                stats.section_selected_count,
                format_bytes(stats.section_selected_bytes),
            ),
        }
    }
}

pub(crate) fn recompute_scan_bytes(scan: &mut ScanSummary, selected_ids: &BTreeSet<String>) {
    let mut dedup_all = scan.items.clone();
    deduplicate_overlapping_prune_items(&mut dedup_all);
    scan.total_bytes = dedup_all
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut dedup_selected: Vec<CleanItem> = scan
        .items
        .iter()
        .filter(|item| selected_ids.contains(&item.id))
        .cloned()
        .collect();
    deduplicate_overlapping_prune_items(&mut dedup_selected);
    scan.selected_bytes = dedup_selected
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
}

pub(crate) fn merge_scan_summary(
    existing: Option<ScanSummary>,
    incoming: ScanSummary,
) -> ScanSummary {
    let Some(prev) = existing else {
        return incoming;
    };

    let mut merged_items = match incoming.profile {
        ScanProfile::Deep => return incoming,
        ScanProfile::Quick => {
            let mut kept: Vec<CleanItem> = prev
                .items
                .into_iter()
                .filter(|item| is_dev_category(item.category))
                .collect();
            kept.extend(incoming.items);
            kept
        }
        ScanProfile::Dev => {
            let mut kept: Vec<CleanItem> = prev
                .items
                .into_iter()
                .filter(|item| !is_dev_category(item.category))
                .collect();
            kept.extend(incoming.items);
            kept
        }
    };

    let mut dedup_all = merged_items.clone();
    deduplicate_overlapping_prune_items(&mut dedup_all);
    let total_bytes = dedup_all
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    let mut dedup_selected: Vec<CleanItem> = merged_items
        .iter()
        .filter(|item| item.selected_by_default)
        .cloned()
        .collect();
    deduplicate_overlapping_prune_items(&mut dedup_selected);
    let selected_bytes = dedup_selected
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));

    merged_items.sort_by(|a, b| a.id.cmp(&b.id));

    ScanSummary {
        profile: incoming.profile,
        items: merged_items,
        total_bytes,
        selected_bytes,
        duration_ms: incoming.duration_ms,
    }
}

pub(crate) fn is_cleaned_item_outcome(outcome: &CleanItemOutcome) -> bool {
    outcome.error.is_none()
        && matches!(
            outcome.outcome.as_str(),
            "Deleted" | "Trashed" | "Dehydrated"
        )
}

pub(crate) fn is_dev_category(category: CleanerCategory) -> bool {
    matches!(
        category,
        CleanerCategory::DevGlobal | CleanerCategory::DevProject | CleanerCategory::AiAgent
    )
}

#[cfg(test)]
mod tests {
    use broomie_core::cleaners::{CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::platform::PlatformProfile;
    use broomie_core::{BroomieConfig, CoreEvent};

    use super::*;

    fn test_item(id: &str, label: &str) -> CleanItem {
        CleanItem {
            id: id.to_string(),
            cleaner_id: "system.cache".to_string(),
            label: label.to_string(),
            path: PathBuf::from(format!("/tmp/{id}")),
            allowed_root: Some(PathBuf::from("/tmp")),
            size_bytes: 2048,
            file_count: 3,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            notes: None,
        }
    }

    #[test]
    fn live_clean_prunes_cleaned_items_and_preserves_skipped_failed_outcomes() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![
                test_item("ok-1", "Cleaned Cache"),
                test_item("skip-1", "Locked Cache"),
                test_item("fail-1", "Permission Cache"),
            ],
            total_bytes: 6144,
            selected_bytes: 6144,
            duration_ms: 5,
        }));
        assert_eq!(state.cleaner_items().len(), 3);

        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "s-1".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 2048,
            succeeded_count: 1,
            failed_count: 1,
            skipped_count: 1,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "ok-1".to_string(),
                    path: PathBuf::from("/tmp/ok-1"),
                    size_bytes: 2048,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "skip-1".to_string(),
                    path: PathBuf::from("/tmp/skip-1"),
                    size_bytes: 2048,
                    outcome: "Skipped".to_string(),
                    error: Some("Locked by running process".to_string()),
                },
                CleanItemOutcome {
                    item_id: "fail-1".to_string(),
                    path: PathBuf::from("/tmp/fail-1"),
                    size_bytes: 2048,
                    outcome: "Failed".to_string(),
                    error: Some("Permission denied".to_string()),
                },
            ],
        }));

        assert!(state.clean_banner_visible);
        assert!(!state.is_item_selected("ok-1"));
        let remaining_ids: Vec<&str> = state
            .cleaner_items()
            .iter()
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(remaining_ids, vec!["skip-1", "fail-1"]);
        assert!(state.cleaner_item_outcome("ok-1").is_none());
        assert_eq!(
            state
                .cleaner_item_outcome("skip-1")
                .map(|o| o.outcome.as_str()),
            Some("Skipped")
        );
        assert_eq!(
            state
                .cleaner_item_outcome("fail-1")
                .and_then(|o| o.error.as_deref()),
            Some("Permission denied")
        );

        // Fresh scan clears stale post-clean outcomes and banner.
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![test_item("skip-1", "Locked Cache")],
            total_bytes: 2048,
            selected_bytes: 2048,
            duration_ms: 4,
        }));
        assert!(!state.clean_banner_visible);
        assert!(state.cleaner_item_outcome("skip-1").is_none());
        assert!(state.cleaner_item_outcome("fail-1").is_none());
    }

    #[test]
    fn dry_run_clean_preserves_all_items_and_records_preview_outcomes() {
        let mut state = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![test_item("dry-1", "Preview Cache")],
            total_bytes: 2048,
            selected_bytes: 2048,
            duration_ms: 2,
        }));
        state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "dry-s".to_string(),
            mode: DeletionMode::DryRun,
            freed_bytes: 2048,
            succeeded_count: 1,
            failed_count: 0,
            skipped_count: 0,
            outcomes: vec![CleanItemOutcome {
                item_id: "dry-1".to_string(),
                path: PathBuf::from("/tmp/dry-1"),
                size_bytes: 2048,
                outcome: "DryRun".to_string(),
                error: None,
            }],
        }));

        assert!(state.clean_banner_visible);
        assert_eq!(state.cleaner_items().len(), 1);
        assert_eq!(
            state
                .cleaner_item_outcome("dry-1")
                .map(|o| o.outcome.as_str()),
            Some("DryRun")
        );
    }
}
