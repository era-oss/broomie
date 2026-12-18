use std::cmp::Ordering;
use std::path::Path;

use broomie_core::analyzer::{
    AppRemnant, BrowserExtensionInfo, InstalledApp, OrphanedAppEntry, OutdatedPackage,
    PersistenceEntry, RemnantConfidence, UpgradeDecision, UpgradePlan, UpgradePlanItem,
    is_personal_user_data_remnant,
};
use broomie_core::cleaners::CleanItem;
use broomie_core::platform::{PrivilegeLevel, TrustStatus};
use broomie_core::{
    DeletionMode, OptimizationAction, OptimizationRecommendation, clean_item_from_remnant,
};
use broomie_i18n::tr;

use super::GuiState;
use super::modals::{
    ElevationTarget, GuiConfirmAction, GuiConfirmModal, GuiElevationPrompt, GuiOptimizeAction,
    GuiOptimizeConfirmOutcome, UninstallLeftoverChoice, UninstallReviewState,
};

/// Sub-tabs within the Apps & Startup view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsSubView {
    #[default]
    Uninstaller,
    Orphans,
    Outdated,
    Startup,
    Extensions,
    Persistence,
}

impl AppsSubView {
    pub const ALL: [Self; 6] = [
        Self::Uninstaller,
        Self::Orphans,
        Self::Outdated,
        Self::Startup,
        Self::Extensions,
        Self::Persistence,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Uninstaller => "gui.apps.tab_uninstaller",
            Self::Orphans => "gui.apps.tab_orphaned",
            Self::Outdated => "gui.apps.tab_outdated",
            Self::Startup => "gui.apps.tab_startup",
            Self::Extensions => "privacy.extensions",
            Self::Persistence => "persistence.title",
        }
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::Extensions | Self::Persistence)
    }

    #[must_use]
    pub const fn visible_in(self, mode: super::GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }
}

/// Sub-tabs within the Optimize & Utilities view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptimizeSubView {
    #[default]
    Rules,
    Hygiene,
    Utilities,
}

impl OptimizeSubView {
    pub const ALL: [Self; 3] = [Self::Rules, Self::Hygiene, Self::Utilities];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Rules => "gui.opt.tab_optimizations",
            Self::Hygiene => "gui.opt.tab_hygiene",
            Self::Utilities => "gui.opt.tab_doctor",
        }
    }
}

/// Sort field for the installed applications list in the Uninstaller sub-view.
pub use broomie_core::ui_model::AppSortBy;

/// Sort field for the Orphaned App Data list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OrphanSortBy {
    #[default]
    Confidence,
    Size,
    Name,
    Kind,
}

impl OrphanSortBy {
    pub const ALL: [Self; 4] = [Self::Confidence, Self::Size, Self::Name, Self::Kind];

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Confidence => "confidence",
            Self::Size => "size",
            Self::Name => "name",
            Self::Kind => "kind",
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Confidence | Self::Size)
    }
}

/// Confidence filter for Orphaned App Data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemnantConfidenceFilter {
    Definite,
    High,
    Medium,
    Low,
}

impl RemnantConfidenceFilter {
    pub const fn matches(self, c: RemnantConfidence) -> bool {
        match self {
            Self::Definite => matches!(c, RemnantConfidence::Definite),
            Self::High => matches!(c, RemnantConfidence::High),
            Self::Medium => matches!(c, RemnantConfidence::Medium),
            Self::Low => matches!(c, RemnantConfidence::Low),
        }
    }
}

impl GuiState {
    /// Selects an optimization recommendation by `id` for detail inspection.
    pub fn select_optimization(&mut self, id: &str) {
        self.selected_opt_id = Some(id.to_string());
        if self
            .pending_opt_confirm
            .as_ref()
            .is_some_and(|pending| pending.id != id)
        {
            self.pending_opt_confirm = None;
        }
    }

    /// Returns the currently selected [`OptimizationRecommendation`], falling back to the first
    /// scanned recommendation when no explicit selection is active.
    pub fn selected_optimization(&self) -> Option<&OptimizationRecommendation> {
        let report = self.optimizations.as_ref()?;
        if let Some(id) = &self.selected_opt_id
            && let Some(found) = report.recommendations.iter().find(|r| &r.id == id)
        {
            return Some(found);
        }
        report.recommendations.first()
    }

    /// Returns the number of active popover filters in Optimize -> Rules.
    #[must_use]
    pub fn opt_filter_active_count(&self) -> usize {
        usize::from(self.opt_category_filter.is_some()) + usize::from(self.opt_actionable_only)
    }

    /// Resets Optimize -> Rules popover filter facets and closes any open filter menu.
    pub fn reset_optimize_filters(&mut self) {
        self.opt_category_filter = None;
        self.opt_actionable_only = false;
        self.active_filter_menu = None;
        self.keyboard_list_cursor = None;
    }

    /// Returns optimization recommendations matching active Optimize filters and search query.
    pub fn filtered_optimizations(&self) -> Vec<&OptimizationRecommendation> {
        let Some(report) = &self.optimizations else {
            return Vec::new();
        };
        let query = self.search_query.trim().to_ascii_lowercase();
        report
            .recommendations
            .iter()
            .filter(|rec| {
                if self.opt_actionable_only
                    && matches!(rec.action, OptimizationAction::Advisory { .. })
                {
                    return false;
                }
                if let Some(cat) = self.opt_category_filter
                    && rec.category != cat
                {
                    return false;
                }
                if let Some(sev) = self.opt_severity_filter
                    && rec.severity != sev
                {
                    return false;
                }
                if !query.is_empty() {
                    let hay = format!("{} {} {}", rec.title, rec.id, rec.summary.root_cause)
                        .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    /// Initiates the explicit-consent gate for an optimization recommendation without executing it.
    pub fn request_apply_optimization(&mut self, id: &str) -> GuiOptimizeAction {
        let Some(rec) = self
            .optimizations
            .as_ref()
            .and_then(|report| report.recommendations.iter().find(|r| r.id == id))
            .cloned()
        else {
            return GuiOptimizeAction::NotFound;
        };

        self.selected_opt_id = Some(rec.id.clone());
        match &rec.action {
            OptimizationAction::Advisory { .. } => {
                self.pending_opt_confirm = None;
                GuiOptimizeAction::AdvisoryOnly
            }
            OptimizationAction::Command { .. } => {
                self.pending_opt_confirm = Some(rec);
                GuiOptimizeAction::NeedsConfirmation
            }
        }
    }

    /// Confirms the currently pending optimization after explicit user consent, opening
    /// [`Self::elevation_prompt`] when admin privileges are required on a `User` profile.
    pub fn confirm_pending_optimization(&mut self) -> GuiOptimizeConfirmOutcome {
        let Some(rec) = self.pending_opt_confirm.clone() else {
            return GuiOptimizeConfirmOutcome::NonePending;
        };

        let OptimizationAction::Command {
            requires_elevation, ..
        } = &rec.action
        else {
            self.pending_opt_confirm = None;
            return GuiOptimizeConfirmOutcome::NonePending;
        };

        if requires_elevation.is_some() && self.profile.privilege == PrivilegeLevel::User {
            self.elevation_prompt = Some(GuiElevationPrompt {
                target: ElevationTarget::Optimize(Box::new(rec.clone())),
                items: Vec::new(),
                elevated_items: Vec::new(),
                optimization: Some(rec),
                mode: None,
                password_supported: self.profile.supports_password_elevation(),
                error: None,
                attempts: 0,
                submitting: false,
            });
            GuiOptimizeConfirmOutcome::NeedsElevation
        } else {
            GuiOptimizeConfirmOutcome::Ready(Box::new(rec))
        }
    }

    /// Cancels any pending optimization confirmation without executing it.
    pub fn cancel_pending_optimization(&mut self) {
        self.pending_opt_confirm = None;
    }

    /// Rebuilds cached filtered & sorted installed app indices on [`GuiState`].
    pub fn rebuild_apps_cache(&mut self) {
        let global_query = self.search_query.trim().to_ascii_lowercase();
        let local_query = self.apps_search_query.trim().to_ascii_lowercase();
        let mut indices = self.compute_filtered_installed_app_indices(&global_query, &local_query);
        let _ = &mut indices;
        self.cached_filtered_app_indices = indices;
        self.cached_app_filter_key = (
            self.installed_apps.len(),
            self.search_query.clone(),
            self.apps_search_query.clone(),
            self.apps_source_filter.clone(),
            self.apps_sort_by,
            self.apps_sort_desc,
        );
    }

    fn is_apps_cache_valid(&self) -> bool {
        self.cached_app_filter_key.0 == self.installed_apps.len()
            && self.cached_app_filter_key.1 == self.search_query
            && self.cached_app_filter_key.2 == self.apps_search_query
            && self.cached_app_filter_key.3 == self.apps_source_filter
            && self.cached_app_filter_key.4 == self.apps_sort_by
            && self.cached_app_filter_key.5 == self.apps_sort_desc
    }

    fn compute_filtered_installed_app_indices(
        &self,
        global_query: &str,
        local_query: &str,
    ) -> Vec<usize> {
        let mut out: Vec<usize> = self
            .installed_apps
            .iter()
            .enumerate()
            .filter_map(|(idx, app)| {
                if let Some(src) = &self.apps_source_filter
                    && !super::format_app_source(app.source).eq_ignore_ascii_case(src)
                    && !format!("{:?}", app.source).eq_ignore_ascii_case(src)
                {
                    return None;
                }
                if !global_query.is_empty() || !local_query.is_empty() {
                    let hay = format!(
                        "{} {} {} {}",
                        app.name,
                        app.identifier,
                        app.version.as_deref().unwrap_or_default(),
                        app.install_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    )
                    .to_ascii_lowercase();
                    if !global_query.is_empty() && !hay.contains(global_query) {
                        return None;
                    }
                    if !local_query.is_empty() && !hay.contains(local_query) {
                        return None;
                    }
                }
                Some(idx)
            })
            .collect();

        let desc = self.apps_sort_desc;
        out.sort_by(|&ia, &ib| {
            let a = &self.installed_apps[ia];
            let b = &self.installed_apps[ib];
            let primary = match self.apps_sort_by {
                AppSortBy::Name => {
                    let o = a
                        .name
                        .bytes()
                        .map(|c| c.to_ascii_lowercase())
                        .cmp(b.name.bytes().map(|c| c.to_ascii_lowercase()));
                    if desc { o.reverse() } else { o }
                }
                AppSortBy::Size => cmp_opt_ord(
                    a.estimated_size_bytes.as_ref(),
                    b.estimated_size_bytes.as_ref(),
                    desc,
                ),
                AppSortBy::InstallDate => {
                    cmp_opt_ord(a.installed_at.as_ref(), b.installed_at.as_ref(), desc)
                }
                AppSortBy::Source => {
                    let o =
                        super::format_app_source(a.source).cmp(super::format_app_source(b.source));
                    if desc { o.reverse() } else { o }
                }
            };
            primary
                .then_with(|| {
                    a.name
                        .bytes()
                        .map(|c| c.to_ascii_lowercase())
                        .cmp(b.name.bytes().map(|c| c.to_ascii_lowercase()))
                })
                .then_with(|| a.identifier.cmp(&b.identifier))
        });
        out
    }

    /// Returns count of filtered installed apps in `O(1)` when cache is warm.
    pub fn filtered_installed_apps_len(&self) -> usize {
        if self.is_apps_cache_valid() {
            self.cached_filtered_app_indices.len()
        } else {
            let global_query = self.search_query.trim().to_ascii_lowercase();
            let local_query = self.apps_search_query.trim().to_ascii_lowercase();
            self.compute_filtered_installed_app_indices(&global_query, &local_query)
                .len()
        }
    }

    /// Returns filtered installed app at `idx` in `O(1)` when cache is warm.
    pub fn filtered_installed_app_at(&self, idx: usize) -> Option<&InstalledApp> {
        if self.is_apps_cache_valid() {
            self.cached_filtered_app_indices
                .get(idx)
                .and_then(|&src| self.installed_apps.get(src))
        } else {
            let global_query = self.search_query.trim().to_ascii_lowercase();
            let local_query = self.apps_search_query.trim().to_ascii_lowercase();
            let indices = self.compute_filtered_installed_app_indices(&global_query, &local_query);
            indices
                .get(idx)
                .and_then(|&src| self.installed_apps.get(src))
        }
    }

    /// Returns filtered & sorted installed apps based on `apps_search_query`, global
    /// `search_query`, `apps_source_filter`, `apps_sort_by`, and `apps_sort_desc`.
    pub fn filtered_installed_apps(&self) -> Vec<&InstalledApp> {
        if self.is_apps_cache_valid() {
            return self
                .cached_filtered_app_indices
                .iter()
                .filter_map(|&idx| self.installed_apps.get(idx))
                .collect();
        }
        let global_query = self.search_query.trim().to_ascii_lowercase();
        let local_query = self.apps_search_query.trim().to_ascii_lowercase();
        self.compute_filtered_installed_app_indices(&global_query, &local_query)
            .into_iter()
            .filter_map(|idx| self.installed_apps.get(idx))
            .collect()
    }
}

fn cmp_opt_ord<T: Ord>(a: Option<&T>, b: Option<&T>, desc: bool) -> Ordering {
    match (a, b) {
        (Some(x), Some(y)) => {
            let o = x.cmp(y);
            if desc { o.reverse() } else { o }
        }
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

impl GuiState {
    /// Returns the currently selected [`InstalledApp`].
    pub fn selected_installed_app(&self) -> Option<&InstalledApp> {
        if let Some(id) = &self.selected_app_id
            && let Some(app) = self.installed_apps.iter().find(|a| &a.identifier == id)
        {
            return Some(app);
        }
        self.installed_apps.first()
    }

    /// Returns remnants associated with `app_name` / `identifier` (excluding the app's install path).
    pub fn remnants_for_app(&self, app: &InstalledApp) -> Vec<&AppRemnant> {
        let name_lower = app.name.trim().to_ascii_lowercase();
        let id_lower = app.identifier.trim().to_ascii_lowercase();
        self.app_remnants
            .iter()
            .filter(|r| {
                if app
                    .install_path
                    .as_deref()
                    .is_some_and(|inst| r.path == inst)
                {
                    return false;
                }
                let r_lower = r.app_name.trim().to_ascii_lowercase();
                if r_lower.is_empty() {
                    return false;
                }
                r_lower == name_lower
                    || r_lower == id_lower
                    || (name_lower.len() >= 3 && r_lower.contains(&name_lower))
                    || (r_lower.len() >= 3 && id_lower.contains(&r_lower))
            })
            .collect()
    }

    /// Opens the Uninstall Review & Confirm modal for the currently selected installed app.
    pub fn open_uninstall_review_modal(&mut self, scanning: bool) -> Option<String> {
        let app = self.selected_installed_app().cloned()?;
        let app_id = app.identifier.clone();
        let app_name = app.name.clone();
        let remnants_only = self.uninstall_remnants_only;
        let keep_data = self.uninstall_keep_data;
        let mode = self.deletion_mode;
        let is_system_app = app.is_system_app();
        let system_app_reason = app.system_app_reason().map(str::to_string);
        let official_warning = app.official_uninstaller_warning().map(str::to_string);
        let is_danger =
            is_system_app || matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
        let requires_checkbox = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);

        let leftovers: Vec<UninstallLeftoverChoice> = self
            .remnants_for_app(&app)
            .into_iter()
            .cloned()
            .map(|remnant| {
                let is_personal_data = is_personal_user_data_remnant(&remnant.path, remnant.kind);
                let selected = !keep_data || !is_personal_data;
                UninstallLeftoverChoice {
                    remnant,
                    selected,
                    is_personal_data,
                }
            })
            .collect();

        let lang = self.active_lang();
        let title = if is_system_app {
            format!(
                "{} — {}",
                tr(lang, "gui.modal.confirm_uninstall_title"),
                tr(lang, "gui.apps.system_app_badge")
            )
        } else {
            tr(lang, "gui.modal.confirm_uninstall_title").to_string()
        };

        self.uninstall_review = Some(UninstallReviewState {
            app,
            is_system_app,
            system_app_reason,
            official_warning,
            scanning,
            scan_error: None,
            selected_idx: 0,
            scroll_offset: 0,
            leftovers,
        });

        self.confirm_modal = Some(GuiConfirmModal {
            title,
            message: format!(
                "{} '{app_name}' ({app_id})?",
                if remnants_only {
                    "Remove remnants for"
                } else {
                    "Uninstall and remove remnants for"
                }
            ),
            is_danger,
            requires_checkbox,
            danger_acknowledged: false,
            item_count: 1,
            total_bytes: 0,
            mode: Some(mode),
            action: GuiConfirmAction::UninstallApp {
                app_identifier: app_id.clone(),
                remnants_only,
                mode,
                keep_data,
            },
        });
        self.sync_uninstall_modal_totals();
        Some(app_id)
    }

    /// Recomputes `item_count` and `total_bytes` on the active Uninstall modal from checked items.
    pub fn sync_uninstall_modal_totals(&mut self) {
        let Some(review) = &self.uninstall_review else {
            return;
        };
        let Some(modal) = &mut self.confirm_modal else {
            return;
        };
        let GuiConfirmAction::UninstallApp { remnants_only, .. } = modal.action else {
            return;
        };
        let (leftover_count, leftover_bytes) = review.selected_leftover_totals();
        let app_count = usize::from(!remnants_only);
        let app_bytes = if remnants_only {
            0
        } else {
            review.app.estimated_size_bytes.unwrap_or(0)
        };
        modal.item_count = app_count.saturating_add(leftover_count);
        modal.total_bytes = app_bytes.saturating_add(leftover_bytes);
    }

    /// Toggles a single leftover item checkbox in the active Uninstall Review modal.
    pub fn toggle_uninstall_leftover(&mut self, index: usize) {
        if let Some(review) = &mut self.uninstall_review
            && let Some(item) = review.leftovers.get_mut(index)
        {
            item.selected = !item.selected;
        }
        self.sync_uninstall_modal_totals();
    }

    /// Selects or deselects all leftover items in the active Uninstall Review modal.
    pub fn set_all_uninstall_leftovers(&mut self, selected: bool) {
        if let Some(review) = &mut self.uninstall_review {
            for item in &mut review.leftovers {
                item.selected = selected;
            }
        }
        self.sync_uninstall_modal_totals();
    }

    /// Returns filtered and sorted orphaned app data entries.
    pub fn filtered_orphaned_app_data(&self) -> Vec<&OrphanedAppEntry> {
        let local_query = self.orphan_search_query.trim().to_lowercase();
        let lang = self.active_lang();
        let mut out: Vec<&OrphanedAppEntry> = self
            .orphaned_app_data
            .iter()
            .filter(|entry| {
                if let Some(conf) = self.orphan_confidence_filter
                    && !conf.matches(entry.confidence)
                {
                    return false;
                }
                if let Some(kind) = self.orphan_kind_filter
                    && entry.kind != kind
                {
                    return false;
                }
                if !local_query.is_empty() {
                    let display_title =
                        super::friendly_orphan_title_localized(lang, &entry.app_guess);
                    let hay = format!(
                        "{} {} {} {} {} {}",
                        entry.app_guess,
                        display_title,
                        entry.path.display(),
                        entry.reason,
                        super::format_remnant_kind(entry.kind),
                        super::format_remnant_kind_localized(lang, entry.kind),
                    )
                    .to_lowercase();
                    if !hay.contains(&local_query) {
                        return false;
                    }
                }
                true
            })
            .collect();

        let desc = self.orphan_sort_desc;
        out.sort_by(|a, b| {
            let primary = match self.orphan_sort_by {
                OrphanSortBy::Confidence => {
                    let o = a.confidence.cmp(&b.confidence);
                    if desc { o.reverse() } else { o }
                }
                OrphanSortBy::Size => {
                    let o = a.size_bytes.cmp(&b.size_bytes);
                    if desc { o.reverse() } else { o }
                }
                OrphanSortBy::Name => {
                    let o = a
                        .app_guess
                        .to_ascii_lowercase()
                        .cmp(&b.app_guess.to_ascii_lowercase());
                    if desc { o.reverse() } else { o }
                }
                OrphanSortBy::Kind => {
                    let o =
                        super::format_remnant_kind(a.kind).cmp(super::format_remnant_kind(b.kind));
                    if desc { o.reverse() } else { o }
                }
            };
            primary
                .then_with(|| b.confidence.cmp(&a.confidence))
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| a.path.cmp(&b.path))
        });
        out
    }

    /// Returns the currently inspected [`OrphanedAppEntry`], falling back to the first
    /// visible filtered entry (or first scanned entry) when none is explicitly selected.
    pub fn selected_orphan_entry(&self) -> Option<&OrphanedAppEntry> {
        if let Some(id) = &self.selected_orphan_id
            && let Some(found) = self.orphaned_app_data.iter().find(|o| &o.id == id)
        {
            return Some(found);
        }
        self.filtered_orphaned_app_data()
            .into_iter()
            .next()
            .or_else(|| self.orphaned_app_data.first())
    }

    /// Returns `true` if any Orphaned App Data filter or local search is currently active.
    pub fn has_active_orphan_filters(&self) -> bool {
        self.orphan_confidence_filter.is_some()
            || self.orphan_kind_filter.is_some()
            || !self.orphan_search_query.trim().is_empty()
    }

    /// Returns `true` when at least one filtered orphan entry exists and all of them are selected.
    pub fn are_all_filtered_orphans_selected(&self) -> bool {
        let visible = self.filtered_orphaned_app_data();
        !visible.is_empty()
            && visible
                .iter()
                .all(|e| self.selected_orphan_ids.contains(&e.id))
    }

    /// Toggles selection of an orphan entry ID.
    pub fn toggle_orphan_selection(&mut self, id: &str) {
        if !self.selected_orphan_ids.remove(id) {
            self.selected_orphan_ids.insert(id.to_string());
        }
    }

    /// Selects all high/definite-confidence orphaned app data entries.
    pub fn select_high_confidence_orphans(&mut self) {
        let ids: Vec<String> = self
            .orphaned_app_data
            .iter()
            .filter(|e| {
                matches!(
                    e.confidence,
                    RemnantConfidence::Definite | RemnantConfidence::High
                )
            })
            .map(|e| e.id.clone())
            .collect();
        for id in ids {
            self.selected_orphan_ids.insert(id);
        }
    }

    /// Toggles selection across all currently visible filtered orphan entries.
    pub fn toggle_select_all_visible_orphans(&mut self) {
        let visible_ids: Vec<String> = self
            .filtered_orphaned_app_data()
            .into_iter()
            .map(|e| e.id.clone())
            .collect();
        if visible_ids.is_empty() {
            return;
        }
        let all_selected = visible_ids
            .iter()
            .all(|id| self.selected_orphan_ids.contains(id));
        if all_selected {
            for id in visible_ids {
                self.selected_orphan_ids.remove(&id);
            }
        } else {
            for id in visible_ids {
                self.selected_orphan_ids.insert(id);
            }
        }
    }

    /// Clears all selected orphan entry IDs.
    pub fn clear_orphan_selection(&mut self) {
        self.selected_orphan_ids.clear();
    }

    /// Resets all Orphaned App Data filters and local search query.
    pub fn reset_orphan_filters(&mut self) {
        self.orphan_confidence_filter = None;
        self.orphan_kind_filter = None;
        self.orphan_search_query.clear();
        #[cfg(feature = "rune-ui")]
        self.widgets.orphan_search_edit.clear();
    }

    /// Returns filtered outdated packages.
    pub fn filtered_outdated_packages(&self) -> Vec<&OutdatedPackage> {
        let Some(report) = &self.outdated_report else {
            return Vec::new();
        };
        let query = self.search_query.trim().to_ascii_lowercase();
        report
            .packages
            .iter()
            .filter(|pkg| {
                if !outdated_manager_matches_filter(
                    &pkg.manager,
                    self.outdated_manager_filter.as_deref(),
                ) {
                    return false;
                }
                if !query.is_empty() {
                    let hay = format!("{} {}", pkg.name, pkg.manager).to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    /// Returns universal upgrade plan items matching [`Self::outdated_manager_filter`] and [`Self::search_query`].
    pub fn filtered_universal_upgrade_items(&self) -> Vec<&UpgradePlanItem> {
        let Some(plan) = &self.universal_upgrade_plan else {
            return Vec::new();
        };
        let query = self.search_query.trim().to_ascii_lowercase();
        plan.items
            .iter()
            .filter(|item| {
                if !outdated_manager_matches_filter(
                    &item.candidate.manager,
                    self.outdated_manager_filter.as_deref(),
                ) {
                    return false;
                }
                if !query.is_empty() {
                    let hay = format!("{} {}", item.candidate.name, item.candidate.manager)
                        .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    /// Returns a view of [`Self::universal_upgrade_plan`] scoped to the active manager filter and
    /// search query, with summary counts recomputed.
    pub fn filtered_universal_upgrade_plan(&self) -> Option<UpgradePlan> {
        let plan = self.universal_upgrade_plan.as_ref()?;
        if self.outdated_manager_filter.is_none() && self.search_query.trim().is_empty() {
            return Some(plan.clone());
        }
        let items: Vec<UpgradePlanItem> = self
            .filtered_universal_upgrade_items()
            .into_iter()
            .cloned()
            .collect();
        let mut ready_count = 0usize;
        let mut skipped_pinned_count = 0usize;
        let mut skipped_cooldown_count = 0usize;
        let mut skipped_version_count = 0usize;
        let mut manual_only_count = 0usize;
        for item in &items {
            match item.decision {
                UpgradeDecision::Ready => ready_count += 1,
                UpgradeDecision::SkippedPinned => skipped_pinned_count += 1,
                UpgradeDecision::SkippedCooldown { .. } => skipped_cooldown_count += 1,
                UpgradeDecision::SkippedVersion { .. } => skipped_version_count += 1,
                UpgradeDecision::ManualOnly { .. } => manual_only_count += 1,
                UpgradeDecision::SkippedFiltered => {}
            }
        }
        Some(UpgradePlan {
            generated_at: plan.generated_at,
            policy: plan.policy.clone(),
            checked_managers: plan.checked_managers.clone(),
            items,
            ready_count,
            skipped_pinned_count,
            skipped_cooldown_count,
            skipped_version_count,
            manual_only_count,
        })
    }

    /// Toggles selection of a Universal App bundle path for slimming.
    pub fn toggle_slim_selection(&mut self, path: &Path) {
        if !self.selected_slim_paths.remove(path) {
            self.selected_slim_paths.insert(path.to_path_buf());
        }
    }

    /// Returns filtered browser extensions matching [`Self::search_query`].
    pub fn filtered_browser_extensions(&self) -> Vec<&BrowserExtensionInfo> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.browser_extensions
            .iter()
            .filter(|ext| {
                if query.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {} {} {} {}",
                    ext.name,
                    ext.id,
                    ext.browser,
                    ext.profile,
                    ext.permissions.join(" "),
                    ext.risk_flags.join(" ")
                )
                .to_ascii_lowercase();
                hay.contains(&query)
            })
            .collect()
    }

    /// Converts pending `factory_reset_preview` remnants into [`CleanItem`]s for Trash confirmation.
    pub fn factory_reset_clean_items(&self) -> Vec<CleanItem> {
        self.factory_reset_preview
            .as_ref()
            .map(|(_, remnants)| remnants.iter().map(clean_item_from_remnant).collect())
            .unwrap_or_default()
    }

    /// Converts pending `forced_uninstall_preview` remnants into [`CleanItem`]s for Trash confirmation.
    pub fn forced_uninstall_clean_items(&self) -> Vec<CleanItem> {
        self.forced_uninstall_preview
            .as_ref()
            .map(|(_, remnants)| remnants.iter().map(clean_item_from_remnant).collect())
            .unwrap_or_default()
    }

    /// Returns persistence entries filtered by [`Self::persistence_hide_verified_os`] and [`Self::search_query`].
    pub fn filtered_persistence_entries(&self) -> Vec<&PersistenceEntry> {
        let Some(report) = &self.persistence_audit else {
            return Vec::new();
        };
        let query = self.search_query.trim().to_ascii_lowercase();
        report
            .entries
            .iter()
            .filter(|entry| {
                if self.persistence_hide_verified_os
                    && entry.trust.status == TrustStatus::VerifiedOs
                {
                    return false;
                }
                if !query.is_empty() {
                    let exe = entry
                        .executable_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default();
                    let hay = format!("{} {} {} {}", entry.name, entry.id, exe, entry.trust.detail)
                        .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
            .collect()
    }
}

/// Returns `true` when `manager` belongs to a developer / language toolchain ecosystem.
pub fn is_dev_package_manager(manager: &str) -> bool {
    matches!(
        manager.to_ascii_lowercase().as_str(),
        "cargo"
            | "rustup"
            | "uv"
            | "pip"
            | "pipx"
            | "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "go"
            | "deno"
            | "mise"
            | "gem"
            | "composer"
    )
}

/// Checks whether a package manager ID satisfies `outdated_manager_filter`.
pub fn outdated_manager_matches_filter(manager: &str, filter: Option<&str>) -> bool {
    match filter {
        None => true,
        Some("cat:os") => !is_dev_package_manager(manager),
        Some("cat:dev") => is_dev_package_manager(manager),
        Some(mgr) => manager.eq_ignore_ascii_case(mgr),
    }
}

/// Checks whether `(manager, name)` matches any entry in `pinned` (unscoped or `manager:name`).
pub fn is_package_pinned(pinned: &[String], manager: &str, name: &str) -> bool {
    let scoped = format!("{manager}:{name}");
    pinned.iter().any(|pin| {
        let trimmed = pin.trim();
        trimmed.eq_ignore_ascii_case(name) || trimmed.eq_ignore_ascii_case(&scoped)
    })
}

/// Recomputes summary decision counts on [`UpgradePlan`] after in-place pin/filter toggles.
pub fn recompute_upgrade_plan_counts(plan: &mut UpgradePlan) {
    let mut ready = 0usize;
    let mut pinned = 0usize;
    let mut cooldown = 0usize;
    let mut skipped_version = 0usize;
    let mut manual = 0usize;
    for item in &plan.items {
        match item.decision {
            UpgradeDecision::Ready => ready += 1,
            UpgradeDecision::SkippedPinned => pinned += 1,
            UpgradeDecision::SkippedCooldown { .. } => cooldown += 1,
            UpgradeDecision::SkippedVersion { .. } => skipped_version += 1,
            UpgradeDecision::ManualOnly { .. } => manual += 1,
            UpgradeDecision::SkippedFiltered => {}
        }
    }
    plan.ready_count = ready;
    plan.skipped_pinned_count = pinned;
    plan.skipped_cooldown_count = cooldown;
    plan.skipped_version_count = skipped_version;
    plan.manual_only_count = manual;
}

impl GuiState {
    /// Toggles pinned status for `(manager, name)` across `config.pinned_packages`,
    /// `settings_draft.pinned_packages`, and any cached `universal_upgrade_plan`.
    /// Returns `true` when the package is now pinned, `false` when unpinned.
    pub fn toggle_package_pin(&mut self, manager: &str, name: &str) -> bool {
        let scoped = format!("{manager}:{name}");
        let was_pinned = is_package_pinned(&self.config.pinned_packages, manager, name)
            || is_package_pinned(&self.settings_draft.pinned_packages, manager, name);
        let remove_matches = |list: &mut Vec<String>| {
            list.retain(|pin| {
                let trimmed = pin.trim();
                !trimmed.eq_ignore_ascii_case(name) && !trimmed.eq_ignore_ascii_case(&scoped)
            });
        };
        if was_pinned {
            remove_matches(&mut self.config.pinned_packages);
            remove_matches(&mut self.settings_draft.pinned_packages);
        } else {
            if !is_package_pinned(&self.config.pinned_packages, manager, name) {
                self.config.pinned_packages.push(scoped.clone());
            }
            if !is_package_pinned(&self.settings_draft.pinned_packages, manager, name) {
                self.settings_draft.pinned_packages.push(scoped);
            }
        }
        if let Some(plan) = &mut self.universal_upgrade_plan {
            plan.policy.pinned_packages = self.config.pinned_packages.clone();
            for item in &mut plan.items {
                if item.candidate.manager.eq_ignore_ascii_case(manager)
                    && item.candidate.name.eq_ignore_ascii_case(name)
                {
                    if was_pinned {
                        if matches!(item.decision, UpgradeDecision::SkippedPinned) {
                            item.decision = if item.candidate.requires_elevation
                                || item.candidate.manager.eq_ignore_ascii_case("sparkle")
                                || item.candidate.argv.is_empty()
                            {
                                UpgradeDecision::ManualOnly {
                                    reason: "Manual upgrade required".to_string(),
                                }
                            } else {
                                UpgradeDecision::Ready
                            };
                        }
                    } else {
                        item.decision = UpgradeDecision::SkippedPinned;
                    }
                }
            }
            if let Some(plan) = &mut self.universal_upgrade_plan {
                recompute_upgrade_plan_counts(plan);
            }
        }
        !was_pinned
    }

    /// Persists skipping `version` of `(manager, name)` in `config` and updates any cached
    /// `universal_upgrade_plan` in place, returning the updated `BroomieConfig` to save.
    pub fn skip_package_version(
        &mut self,
        manager: &str,
        name: &str,
        version: &str,
    ) -> broomie_core::BroomieConfig {
        let norm = broomie_core::analyzer::normalize_version_for_skip(version);
        if !norm.is_empty() {
            self.config.skip_package_version(manager, name, &norm);
            self.settings_draft
                .skip_package_version(manager, name, &norm);
            if let Some(plan) = &mut self.universal_upgrade_plan {
                let key = broomie_core::analyzer::package_skip_key(manager, name);
                plan.policy.skipped_versions.insert(key, norm.clone());
                for item in &mut plan.items {
                    if item.candidate.manager.eq_ignore_ascii_case(manager)
                        && item.candidate.name.eq_ignore_ascii_case(name)
                        && broomie_core::analyzer::normalize_version_for_skip(
                            &item.candidate.latest_version,
                        )
                        .eq_ignore_ascii_case(&norm)
                    {
                        item.decision = UpgradeDecision::SkippedVersion {
                            skipped_version: norm.clone(),
                        };
                    }
                }
                recompute_upgrade_plan_counts(plan);
            }
        }
        self.config.clone()
    }
}
