use std::cmp::Ordering;
use std::path::Path;

use broomie_core::analyzer::{
    AppRemnant, BrowserExtensionInfo, InstalledApp, OrphanedAppEntry, OutdatedPackage,
    PersistenceEntry, RemnantConfidence,
};
use broomie_core::cleaners::CleanItem;
use broomie_core::platform::{PrivilegeLevel, TrustStatus};
use broomie_core::{OptimizationAction, OptimizationRecommendation, clean_item_from_remnant};

use super::GuiState;
use super::modals::{
    ElevationTarget, GuiElevationPrompt, GuiOptimizeAction, GuiOptimizeConfirmOutcome,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppSortBy {
    #[default]
    Name,
    Size,
    InstallDate,
    Source,
}

impl AppSortBy {
    pub const ALL: [Self; 4] = [Self::Name, Self::Size, Self::InstallDate, Self::Source];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Size => "Size",
            Self::InstallDate => "Install Date",
            Self::Source => "Source",
        }
    }

    pub const fn key_slug(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Size => "size",
            Self::InstallDate => "date",
            Self::Source => "source",
        }
    }

    pub const fn default_desc(self) -> bool {
        matches!(self, Self::Size | Self::InstallDate)
    }
}

/// Confidence filter for Orphaned App Data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemnantConfidenceFilter {
    High,
    Medium,
    Low,
}

impl RemnantConfidenceFilter {
    pub const fn matches(self, c: RemnantConfidence) -> bool {
        match self {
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

    /// Returns filtered & sorted installed apps based on `apps_search_query`, global
    /// `search_query`, `apps_source_filter`, `apps_sort_by`, and `apps_sort_desc`.
    pub fn filtered_installed_apps(&self) -> Vec<&InstalledApp> {
        let global_query = self.search_query.trim().to_ascii_lowercase();
        let local_query = self.apps_search_query.trim().to_ascii_lowercase();
        let mut out: Vec<&InstalledApp> = self
            .installed_apps
            .iter()
            .filter(|app| {
                if let Some(src) = &self.apps_source_filter
                    && !format!("{:?}", app.source).eq_ignore_ascii_case(src)
                {
                    return false;
                }
                let hay = if !global_query.is_empty() || !local_query.is_empty() {
                    format!(
                        "{} {} {} {}",
                        app.name,
                        app.identifier,
                        app.version.as_deref().unwrap_or_default(),
                        app.install_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    )
                    .to_ascii_lowercase()
                } else {
                    String::new()
                };
                if !global_query.is_empty() && !hay.contains(&global_query) {
                    return false;
                }
                if !local_query.is_empty() && !hay.contains(&local_query) {
                    return false;
                }
                true
            })
            .collect();

        let desc = self.apps_sort_desc;
        out.sort_by(|a, b| {
            let primary = match self.apps_sort_by {
                AppSortBy::Name => {
                    let o = a
                        .name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase());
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
                    let o = format!("{:?}", a.source).cmp(&format!("{:?}", b.source));
                    if desc { o.reverse() } else { o }
                }
            };
            primary
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.identifier.cmp(&b.identifier))
        });
        out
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

    /// Returns remnants associated with `app_name` / `identifier` (or all remnants if unmatched).
    pub fn remnants_for_app(&self, app: &InstalledApp) -> Vec<&AppRemnant> {
        let name_lower = app.name.to_ascii_lowercase();
        let id_lower = app.identifier.to_ascii_lowercase();
        self.app_remnants
            .iter()
            .filter(|r| {
                let r_lower = r.app_name.to_ascii_lowercase();
                r_lower == name_lower
                    || r_lower.contains(&name_lower)
                    || id_lower.contains(&r_lower)
            })
            .collect()
    }

    /// Returns filtered orphaned app data entries.
    pub fn filtered_orphaned_app_data(&self) -> Vec<&OrphanedAppEntry> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.orphaned_app_data
            .iter()
            .filter(|entry| {
                if let Some(conf) = self.orphan_confidence_filter
                    && !conf.matches(entry.confidence)
                {
                    return false;
                }
                if !query.is_empty() {
                    let hay = format!("{} {}", entry.app_guess, entry.path.display())
                        .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    /// Toggles selection of an orphan entry ID.
    pub fn toggle_orphan_selection(&mut self, id: &str) {
        if !self.selected_orphan_ids.remove(id) {
            self.selected_orphan_ids.insert(id.to_string());
        }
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
                if let Some(mgr) = &self.outdated_manager_filter
                    && !pkg.manager.eq_ignore_ascii_case(mgr)
                {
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
