use broomie_core::cleaners::CleanItem;
use broomie_core::platform::{
    ElevationPassword, ElevationPlan, ElevationTool, OsKind, PrivilegeLevel, StandardPaths,
};
use broomie_core::{
    AutoStartMode, CoreBackend, ElevationPreference, Language, OptimizationAction,
    OptimizationRecommendation, ThemeKind, app_uninstall_item_preview, clean_item_from_remnant,
    load_logs_cleared_after,
};
use broomie_i18n::tr;

use super::modals::{ElevationTarget, GuiConfirmAction, GuiElevationPrompt, GuiToastLevel};
use super::palette::GuiSection;
use super::{DeletionMode, GuiState};

impl GuiState {
    /// Creates an initial [`GuiState`] from an existing [`CoreBackend`].
    pub fn from_backend(backend: &dyn CoreBackend) -> Self {
        let mut state = Self::new(backend.profile(), backend.config());
        state.runtime_info = backend.runtime_info();
        state.backend_read_only = backend.is_read_only();
        let paths = backend.paths();
        state.disk_root = paths.home.clone();
        state.logs_cleared_after = load_logs_cleared_after(&paths);
        let prefs = super::ui_prefs::load_gui_ui_prefs(&paths.config_dir);
        state.ui_font_scale = prefs.font_scale;
        state.ui_reduced_motion = prefs.reduced_motion;
        state.prefs_config_dir = Some(paths.config_dir);
        state.export_dir = Some(paths.data_dir.join("exports"));
        state
    }

    /// Returns `true` when reduced motion is active via persisted GUI toggle, environment override
    /// (`BROOMIE_REDUCED_MOTION=1` / `PREFERS_REDUCED_MOTION=1`), or OS host preference.
    pub fn effective_reduced_motion(&self, host_reduced_motion: bool) -> bool {
        self.ui_reduced_motion
            || host_reduced_motion
            || super::ui_prefs::env_reduced_motion().unwrap_or(false)
    }

    /// Persists the current UI accessibility preferences when `prefs_config_dir` is configured.
    pub fn persist_ui_prefs(&self) {
        if let Some(dir) = &self.prefs_config_dir {
            let prefs = super::ui_prefs::GuiUiPreferences {
                font_scale: self.ui_font_scale,
                reduced_motion: self.ui_reduced_motion,
            };
            if let Err(err) = super::ui_prefs::save_gui_ui_prefs(dir, &prefs) {
                tracing::warn!(%err, dir = %dir.display(), "failed to persist GUI UI preferences");
            }
        }
    }

    /// Sets the clamped UI font scale (`0.9..=1.3`) and persists it immediately.
    pub fn set_ui_font_scale(&mut self, scale: f32) {
        self.ui_font_scale = super::ui_prefs::clamp_font_scale(scale);
        self.persist_ui_prefs();
    }

    /// Steps the UI font scale by `delta_steps` (`0.1x` increments) and persists it immediately.
    pub fn step_ui_font_scale(&mut self, delta_steps: i32) {
        self.ui_font_scale = super::ui_prefs::step_font_scale(self.ui_font_scale, delta_steps);
        self.persist_ui_prefs();
    }

    /// Resets the UI font scale to `1.0x` and persists it immediately.
    pub fn reset_ui_font_scale(&mut self) {
        self.ui_font_scale = super::ui_prefs::FONT_SCALE_DEFAULT;
        self.persist_ui_prefs();
    }

    /// Sets the GUI reduced-motion preference and persists it immediately.
    pub fn set_ui_reduced_motion(&mut self, enabled: bool) {
        self.ui_reduced_motion = enabled;
        self.persist_ui_prefs();
    }

    /// Toggles the GUI reduced-motion preference and persists it immediately.
    pub fn toggle_ui_reduced_motion(&mut self) {
        self.ui_reduced_motion = !self.ui_reduced_motion;
        self.persist_ui_prefs();
    }

    /// Resolves the target export directory for SVG/PNG view snapshots.
    pub fn resolved_export_dir(&self) -> std::path::PathBuf {
        if let Some(dir) = &self.export_dir {
            return dir.clone();
        }
        if !self.disk_root.as_os_str().is_empty() {
            return self.disk_root.join(".broomie-exports");
        }
        std::env::temp_dir().join("broomie-exports")
    }

    /// Returns the active UI language, honoring live preview edits when `settings_dirty` is set.
    pub fn active_lang(&self) -> Language {
        if self.settings_dirty {
            self.settings_draft.lang
        } else {
            self.config.lang
        }
    }

    /// Returns the active UI theme, honoring live preview edits when `settings_dirty` is set.
    pub fn active_theme(&self) -> ThemeKind {
        if self.settings_dirty {
            self.settings_draft.theme
        } else {
            self.config.theme
        }
    }

    /// Returns the active `minimize_to_tray` setting, honoring unsaved draft edits when dirty.
    pub fn active_minimize_to_tray(&self) -> bool {
        if self.settings_dirty {
            self.settings_draft.minimize_to_tray
        } else {
            self.config.minimize_to_tray
        }
    }

    /// Returns the active [`ElevationPreference`], honoring unsaved draft edits when dirty.
    pub fn active_elevation_preference(&self) -> ElevationPreference {
        if self.settings_dirty {
            self.settings_draft.elevation_preference
        } else {
            self.config.elevation_preference
        }
    }

    /// Localized short label for an [`ElevationPreference`] option.
    pub fn elevation_preference_label(&self, pref: ElevationPreference) -> &'static str {
        let lang = self.active_lang();
        match pref {
            ElevationPreference::Auto => tr(lang, "elevation.pref.auto"),
            ElevationPreference::InAppPassword => tr(lang, "elevation.pref.in_app"),
            ElevationPreference::NativePrompt => tr(lang, "elevation.pref.native"),
        }
    }

    /// Localized description for an [`ElevationPreference`] option.
    pub fn elevation_preference_description(&self, pref: ElevationPreference) -> &'static str {
        let lang = self.active_lang();
        match pref {
            ElevationPreference::Auto => tr(lang, "elevation.pref.auto_desc"),
            ElevationPreference::InAppPassword => tr(lang, "elevation.pref.in_app_desc"),
            ElevationPreference::NativePrompt => tr(lang, "elevation.pref.native_desc"),
        }
    }

    /// Platform-specific native authentication guidance shown in Settings & Permissions.
    pub fn elevation_platform_hint(&self) -> &'static str {
        let lang = self.active_lang();
        match &self.profile.os {
            OsKind::Windows { .. } => tr(lang, "elevation.hint.windows"),
            OsKind::MacOs { .. } => {
                if self.touchid_status.as_ref().is_some_and(|t| t.enabled) {
                    tr(lang, "elevation.hint.macos_touchid")
                } else {
                    tr(lang, "elevation.hint.macos")
                }
            }
            OsKind::Linux(_) => {
                if self
                    .profile
                    .elevation_tools
                    .contains(&ElevationTool::Pkexec)
                {
                    tr(lang, "elevation.hint.linux_polkit")
                } else {
                    tr(lang, "elevation.hint.linux_sudo_only")
                }
            }
        }
    }

    fn elevation_badge_for_authenticated_op(&self) -> (GuiToastLevel, &'static str) {
        let lang = self.active_lang();
        let pref = self.active_elevation_preference();
        if pref == ElevationPreference::NativePrompt || !self.profile.supports_password_elevation()
        {
            (
                GuiToastLevel::Info,
                tr(lang, "elevation.badge.native_ready"),
            )
        } else if self.passwordless_elevation_active {
            (
                GuiToastLevel::Success,
                tr(lang, "elevation.badge.sudo_active"),
            )
        } else if self.session_elevation_password.is_some() {
            (
                GuiToastLevel::Success,
                tr(lang, "elevation.badge.session_cached"),
            )
        } else {
            (
                GuiToastLevel::Warn,
                tr(lang, "elevation.badge.password_prompt"),
            )
        }
    }

    fn uninstall_app_item_for_identifier(&self, app_identifier: &str) -> Option<CleanItem> {
        let app = self
            .uninstall_review
            .as_ref()
            .map(|r| &r.app)
            .filter(|a| {
                a.identifier.eq_ignore_ascii_case(app_identifier)
                    || a.name.eq_ignore_ascii_case(app_identifier)
            })
            .or_else(|| {
                self.installed_apps.iter().find(|a| {
                    a.identifier.eq_ignore_ascii_case(app_identifier)
                        || a.name.eq_ignore_ascii_case(app_identifier)
                })
            })?;
        let home = if self.disk_root.as_os_str().is_empty() {
            std::env::temp_dir()
        } else {
            self.disk_root.clone()
        };
        let paths = StandardPaths::for_home(home);
        app_uninstall_item_preview(app, &self.profile, &paths)
    }

    /// Builds the preview [`CleanItem`] batch (selected remnants + app bundle/package) for an
    /// active or pending [`GuiConfirmAction::UninstallApp`].
    pub fn uninstall_preview_items_for_action(&self, action: &GuiConfirmAction) -> Vec<CleanItem> {
        let GuiConfirmAction::UninstallApp {
            app_identifier,
            remnants_only,
            ..
        } = action
        else {
            return Vec::new();
        };
        let mut items: Vec<CleanItem> = if let Some(review) = &self.uninstall_review {
            review
                .leftovers
                .iter()
                .filter(|c| c.selected)
                .map(|c| clean_item_from_remnant(&c.remnant))
                .collect()
        } else {
            Vec::new()
        };
        if !*remnants_only
            && let Some(app_item) = self.uninstall_app_item_for_identifier(app_identifier)
        {
            items.push(app_item);
        }
        items
    }

    /// Returns `true` when `action` (including elevated `.app`/package uninstalls) requires
    /// administrator elevation under the current [`PlatformProfile`].
    pub fn confirm_action_requires_elevation(&self, action: &GuiConfirmAction) -> bool {
        if action.requires_elevation(&self.profile, &self.slim_candidates) {
            return true;
        }
        if self.profile.privilege != PrivilegeLevel::User {
            return false;
        }
        if let GuiConfirmAction::UninstallApp {
            app_identifier,
            remnants_only: false,
            mode,
            ..
        } = action
            && *mode != DeletionMode::DryRun
        {
            return self
                .uninstall_app_item_for_identifier(app_identifier)
                .is_some_and(|item| item.requires_elevation.is_some());
        }
        false
    }

    /// Returns the subtle status badge shown in the Confirm Modal for elevated actions.
    pub fn confirm_modal_elevation_badge(&self) -> Option<(GuiToastLevel, &'static str)> {
        let modal = self.confirm_modal.as_ref()?;
        if !self.confirm_action_requires_elevation(&modal.action) {
            return None;
        }
        Some(self.elevation_badge_for_authenticated_op())
    }

    /// Returns the subtle status badge shown in the Optimization inline confirm box when elevated.
    pub fn optimization_confirm_elevation_badge(
        &self,
        rec: &OptimizationRecommendation,
    ) -> Option<(GuiToastLevel, &'static str)> {
        if self.profile.privilege != PrivilegeLevel::User {
            return None;
        }
        let OptimizationAction::Command {
            requires_elevation: Some(_),
            ..
        } = &rec.action
        else {
            return None;
        };
        Some(self.elevation_badge_for_authenticated_op())
    }

    /// Builds a [`GuiElevationPrompt`] when `action` requires elevation, or `None` otherwise.
    pub fn build_elevation_prompt_for_confirm(
        &self,
        action: &GuiConfirmAction,
    ) -> Option<GuiElevationPrompt> {
        if self.profile.privilege != PrivilegeLevel::User
            || !self.confirm_action_requires_elevation(action)
        {
            return None;
        }
        match action {
            GuiConfirmAction::UninstallApp {
                app_identifier,
                remnants_only,
                mode,
                keep_data,
            } => {
                if *mode == DeletionMode::DryRun || *remnants_only {
                    return None;
                }
                let items = self.uninstall_preview_items_for_action(action);
                let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
                    .iter()
                    .filter_map(|item| {
                        item.requires_elevation
                            .as_ref()
                            .map(|plan| (item.clone(), plan.clone()))
                    })
                    .collect();
                if elevated_items.is_empty() {
                    return None;
                }
                let selected_remnant_paths =
                    self.uninstall_review.as_ref().map(|r| r.selected_paths());
                let password_supported = self.profile.supports_password_elevation()
                    && elevated_items
                        .iter()
                        .all(|(_, plan)| plan.sudo_stdin_command().is_some());
                Some(GuiElevationPrompt {
                    target: ElevationTarget::UninstallApp {
                        app_identifier: app_identifier.clone(),
                        remnants_only: *remnants_only,
                        mode: *mode,
                        keep_data: *keep_data,
                        selected_remnant_paths,
                        allow_permanent_for_elevated: *mode == DeletionMode::Trash,
                    },
                    items,
                    elevated_items,
                    optimization: None,
                    mode: Some(*mode),
                    password_supported,
                    error: None,
                    attempts: 0,
                    submitting: false,
                })
            }
            GuiConfirmAction::CleanItems { items, mode, .. }
            | GuiConfirmAction::CleanGitWorktrees { items, mode, .. }
            | GuiConfirmAction::CleanMediaDuplicates { items, mode }
            | GuiConfirmAction::CleanExactDuplicates { items, mode }
            | GuiConfirmAction::CleanHygiene { items, mode }
            | GuiConfirmAction::CleanBrokenFiles { items, mode }
            | GuiConfirmAction::CleanOrphans { items, mode }
            | GuiConfirmAction::CleanExternalVolume { items, mode } => {
                if *mode == DeletionMode::DryRun {
                    return None;
                }
                let elevated_items: Vec<(CleanItem, ElevationPlan)> = items
                    .iter()
                    .filter_map(|item| {
                        item.requires_elevation
                            .as_ref()
                            .map(|plan| (item.clone(), plan.clone()))
                    })
                    .collect();
                if elevated_items.is_empty() {
                    return None;
                }
                let password_supported = self.profile.supports_password_elevation()
                    && elevated_items
                        .iter()
                        .all(|(_, plan)| plan.sudo_stdin_command().is_some());
                Some(GuiElevationPrompt {
                    target: ElevationTarget::CleanBatch {
                        items: items.clone(),
                        elevated_items: elevated_items.clone(),
                        mode: *mode,
                        allow_permanent_for_elevated: *mode == DeletionMode::Trash,
                    },
                    items: items.clone(),
                    elevated_items,
                    optimization: None,
                    mode: Some(*mode),
                    password_supported,
                    error: None,
                    attempts: 0,
                    submitting: false,
                })
            }
            GuiConfirmAction::ApplyOptimization {
                recommendation,
                dry_run: false,
            } => {
                let OptimizationAction::Command {
                    requires_elevation: Some(plan),
                    ..
                } = &recommendation.action
                else {
                    return None;
                };
                let password_supported = self.profile.supports_password_elevation()
                    && plan.sudo_stdin_command().is_some();
                Some(GuiElevationPrompt {
                    target: ElevationTarget::Optimize(recommendation.clone()),
                    items: Vec::new(),
                    elevated_items: Vec::new(),
                    optimization: Some((**recommendation).clone()),
                    mode: None,
                    password_supported,
                    error: None,
                    attempts: 0,
                    submitting: false,
                })
            }
            GuiConfirmAction::SetTouchId {
                enabled,
                dry_run: false,
            } => {
                if !matches!(self.profile.os, OsKind::MacOs { .. }) {
                    return None;
                }
                Some(GuiElevationPrompt {
                    target: ElevationTarget::TouchId {
                        enabled: *enabled,
                        dry_run: false,
                    },
                    items: Vec::new(),
                    elevated_items: Vec::new(),
                    optimization: None,
                    mode: None,
                    password_supported: self.profile.supports_password_elevation(),
                    error: None,
                    attempts: 0,
                    submitting: false,
                })
            }
            GuiConfirmAction::SlimUniversalApps {
                paths,
                dry_run: false,
            } => Some(GuiElevationPrompt {
                target: ElevationTarget::Slim {
                    paths: paths.clone(),
                    dry_run: false,
                },
                items: Vec::new(),
                elevated_items: Vec::new(),
                optimization: None,
                mode: None,
                password_supported: self.profile.supports_password_elevation(),
                error: None,
                attempts: 0,
                submitting: false,
            }),
            _ => None,
        }
    }

    /// Clears any buffered TOCTOU password fallback prompt.
    pub fn clear_pending_passwordless_fallback(&mut self) {
        self.pending_passwordless_fallback = None;
    }

    /// Returns `true` when an administrator password is cached in memory for this session.
    #[must_use]
    pub fn has_cached_session_elevation_password(&self) -> bool {
        self.session_elevation_password.is_some()
    }

    /// Returns a zeroizing clone of the in-memory session elevation password, if cached.
    #[must_use]
    pub fn cached_session_elevation_password(&self) -> Option<ElevationPassword> {
        self.session_elevation_password.clone()
    }

    pub(crate) fn clear_pending_elevation_password_only(&mut self) {
        if let Some(mut pending) = self.pending_elevation_password.take() {
            pending.clear();
        }
    }

    /// Clears any in-flight pending elevation password and cached-fallback prompt.
    pub fn clear_pending_elevation_auth(&mut self) {
        self.clear_pending_elevation_password_only();
        self.pending_cached_elevation_fallback = None;
    }

    /// Zeroizes and clears the in-memory cached session elevation password and pending auth state.
    pub fn clear_session_elevation_password(&mut self) {
        if let Some(mut cached) = self.session_elevation_password.take() {
            cached.clear();
        }
        self.clear_pending_elevation_auth();
    }

    pub(crate) fn promote_pending_elevation_password(&mut self) {
        if let Some(pwd) = self.pending_elevation_password.take() {
            if let Some(mut prev) = self.session_elevation_password.take() {
                prev.clear();
            }
            if !pwd.is_empty() {
                self.session_elevation_password = Some(pwd);
            }
        }
    }

    /// Opens [`Self::elevation_prompt`] when a non-interactive `sudo -n` dispatch hits auth failure.
    pub fn try_open_passwordless_fallback(&mut self, msg: &str) -> bool {
        let Some(mut fallback) = self.pending_passwordless_fallback.take() else {
            return false;
        };
        self.passwordless_elevation_active = false;
        fallback.submitting = false;
        fallback.attempts = fallback.attempts.saturating_add(1);
        fallback.error = Some(format!(
            "{} ({msg})",
            tr(self.active_lang(), "elevation.fallback.sudo_expired")
        ));
        self.elevation_prompt = Some(fallback);
        true
    }

    /// Opens [`Self::elevation_prompt`] when a cached session password fails auth mid-session.
    pub fn try_open_cached_elevation_fallback(&mut self, msg: &str) -> bool {
        let Some(mut fallback) = self.pending_cached_elevation_fallback.take() else {
            return false;
        };
        if let Some(mut cached) = self.session_elevation_password.take() {
            cached.clear();
        }
        self.clear_pending_elevation_password_only();
        fallback.submitting = false;
        fallback.attempts = fallback.attempts.saturating_add(1);
        fallback.error = Some(format!(
            "{} ({msg})",
            tr(self.active_lang(), "elevation.fallback.cached_failed")
        ));
        self.elevation_prompt = Some(fallback);
        true
    }
}

impl GuiState {
    /// Returns configured hygiene profiles, backfilling any missing built-in profiles such as
    /// `dev-cache-sweep` from older config files.
    pub fn ensured_hygiene_profiles(&self) -> Vec<broomie_core::config::HygieneProfile> {
        let mut profiles = self.config.hygiene_profiles.clone();
        for builtin in broomie_core::config::default_hygiene_profiles() {
            if !profiles.iter().any(|p| p.name == builtin.name) {
                profiles.push(builtin);
            }
        }
        profiles
    }

    /// Returns editable draft hygiene profiles, backfilling missing built-in profiles without
    /// altering card order.
    pub fn ensured_draft_hygiene_profiles(&self) -> Vec<broomie_core::config::HygieneProfile> {
        let mut profiles = self.settings_draft.hygiene_profiles.clone();
        for builtin in broomie_core::config::default_hygiene_profiles() {
            if !profiles.iter().any(|p| p.name == builtin.name) {
                profiles.push(builtin);
            }
        }
        profiles
    }

    /// Refreshes the cached `dev-cache-sweep` step/tool availability summary outside `render()`.
    pub fn refresh_dev_sweep_steps(&mut self) {
        let stale_days = self
            .ensured_draft_hygiene_profiles()
            .into_iter()
            .find(|p| p.is_dev_cache_sweep())
            .map(|p| p.effective_stale_days(self.config.idle_days))
            .unwrap_or(broomie_core::DEFAULT_DEV_CACHE_SWEEP_STALE_DAYS);
        self.dev_sweep_steps = broomie_core::inspect_dev_cache_sweep_steps(stale_days);
    }

    /// Marks `section` cache as freshly loaded at `Instant::now()`.
    pub fn mark_section_loaded(&mut self, section: GuiSection) {
        self.section_cache.entry(section).or_default().mark_loaded();
    }

    /// Marks `section` cache dirty so the next `Navigate` triggers a refresh.
    pub fn mark_section_dirty(&mut self, section: GuiSection) {
        self.section_cache.entry(section).or_default().mark_dirty();
    }

    /// Returns `true` when `section` has never loaded, is marked dirty, or exceeded its TTL.
    pub fn section_needs_refresh(&self, section: GuiSection) -> bool {
        let ttl = match section {
            GuiSection::Dashboard
            | GuiSection::Monitor
            | GuiSection::Agents
            | GuiSection::Logs
            | GuiSection::Settings
            | GuiSection::Update
            | GuiSection::About => std::time::Duration::from_secs(30),
            GuiSection::Cleaner
            | GuiSection::DevCaches
            | GuiSection::Disk
            | GuiSection::Schedules
            | GuiSection::Recovery
            | GuiSection::JunkRadar
            | GuiSection::AppsStartup
            | GuiSection::Optimize => std::time::Duration::from_secs(300),
        };
        self.section_cache
            .get(&section)
            .is_none_or(|meta| meta.needs_refresh(ttl))
    }

    /// Lightweight fingerprint of telemetry shown in live monitor charts/badges so background ticks
    /// can skip redundant UI redraws when values have not changed meaningfully.
    pub fn resources_fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        let detailed = self.section == GuiSection::Monitor;
        detailed.hash(&mut h);
        if let Some(r) = &self.resources {
            if detailed {
                ((r.cpu_total_percent * 10.0) as i64).hash(&mut h);
                r.mem_used_bytes.hash(&mut h);
                r.swap_used_bytes.hash(&mut h);
                r.net_rx_bytes_per_sec.to_bits().hash(&mut h);
                r.net_tx_bytes_per_sec.to_bits().hash(&mut h);
                r.load_avg[0].to_bits().hash(&mut h);
                r.top_processes.len().hash(&mut h);
                for p in r.top_processes.iter().take(12) {
                    p.pid.hash(&mut h);
                    ((p.cpu_percent * 10.0) as i64).hash(&mut h);
                    p.mem_bytes.hash(&mut h);
                }
                r.disks.len().hash(&mut h);
                for d in &r.disks {
                    d.read_bytes_per_sec.to_bits().hash(&mut h);
                    d.write_bytes_per_sec.to_bits().hash(&mut h);
                }
            } else {
                // Quantize Dashboard/background telemetry to integer % CPU/RAM/Swap and coarse
                // network buckets so 0.1% jitter does not force full UI redraws every tick.
                let cpu_pct = if r.cpu_total_percent.is_finite() {
                    r.cpu_total_percent.round() as i64
                } else {
                    0
                };
                let mem_pct = if r.mem_total_bytes > 0 {
                    ((r.mem_used_bytes as f64 / r.mem_total_bytes as f64) * 100.0).round() as u64
                } else {
                    0
                };
                let swap_pct = if r.swap_total_bytes > 0 {
                    ((r.swap_used_bytes as f64 / r.swap_total_bytes as f64) * 100.0).round() as u64
                } else {
                    0
                };
                let rx_bucket = if r.net_rx_bytes_per_sec.is_finite() {
                    (r.net_rx_bytes_per_sec.max(0.0) / (64.0 * 1024.0)).round() as u64
                } else {
                    0
                };
                let tx_bucket = if r.net_tx_bytes_per_sec.is_finite() {
                    (r.net_tx_bytes_per_sec.max(0.0) / (64.0 * 1024.0)).round() as u64
                } else {
                    0
                };
                let load_q = if r.load_avg[0].is_finite() {
                    r.load_avg[0].max(0.0).round() as u64
                } else {
                    0
                };
                cpu_pct.hash(&mut h);
                mem_pct.hash(&mut h);
                swap_pct.hash(&mut h);
                rx_bucket.hash(&mut h);
                tx_bucket.hash(&mut h);
                load_q.hash(&mut h);
                r.disks.len().hash(&mut h);
                for d in r.disks.iter().take(3) {
                    let used = d.total_bytes.saturating_sub(d.available_bytes);
                    let pct = if d.total_bytes > 0 {
                        ((used as f64 / d.total_bytes as f64) * 100.0).round() as u64
                    } else {
                        0
                    };
                    pct.hash(&mut h);
                }
            }
        }
        if detailed {
            self.cpu_history.len().hash(&mut h);
            if let Some(last) = self.cpu_history.back() {
                last.to_bits().hash(&mut h);
            }
            self.mem_history.len().hash(&mut h);
            if let Some(last) = self.mem_history.back() {
                last.to_bits().hash(&mut h);
            }
        } else {
            self.cpu_history.is_empty().hash(&mut h);
            self.mem_history.is_empty().hash(&mut h);
        }
        self.deep_sensors
            .as_ref()
            .map(|d| {
                (
                    d.gpus.len(),
                    d.apple_silicon.is_some(),
                    d.linux_psi.is_some(),
                )
            })
            .hash(&mut h);
        h.finish()
    }

    /// Lightweight fingerprint of Coding Agents snapshot to avoid redundant UI redraws on unchanged polls.
    pub fn agents_fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        if let Some(a) = &self.agents {
            a.total_agents.hash(&mut h);
            a.active_count.hash(&mut h);
            a.zombie_count.hash(&mut h);
            a.orphan_count.hash(&mut h);
            a.runaway_count.hash(&mut h);
            a.roots.len().hash(&mut h);
            for row in self.cached_flattened_agents.iter().take(16) {
                row.pid.hash(&mut h);
                ((row.cpu_percent * 10.0) as i64).hash(&mut h);
                row.memory_bytes.hash(&mut h);
                std::mem::discriminant(&row.state).hash(&mut h);
            }
        }
        h.finish()
    }

    /// Lightweight fingerprint of active network socket/connection counts.
    pub fn process_network_fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.process_network.len().hash(&mut h);
        for c in self.process_network.iter().take(12) {
            c.pid.hash(&mut h);
            c.tcp_established.hash(&mut h);
            c.tcp_listen.hash(&mut h);
            c.udp_sockets.hash(&mut h);
        }
        h.finish()
    }
}

/// Computes the `(enabled, mode)` arguments for toggling OS login auto-start from `state`.
///
/// Enabling from a disabled state defaults to [`AutoStartMode::Daemon`]; disabling preserves the
/// currently configured mode when known.
pub fn next_autostart_toggle_target(state: &GuiState) -> (bool, AutoStartMode) {
    let enabled = state
        .auto_start_status
        .as_ref()
        .map(|st| st.enabled)
        .unwrap_or(state.config.start_with_system);
    let next_enabled = !enabled;
    let mode = match &state.auto_start_status {
        Some(st) if st.enabled => st.mode,
        _ => state.selected_autostart_mode,
    };
    (next_enabled, mode)
}
