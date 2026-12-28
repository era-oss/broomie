use broomie_core::{
    BackendMode, DiagnosticCounts, DiagnosticEntry, DiagnosticEnvironment, DiagnosticLevel,
    DiagnosticOrigin, current_build_target, current_git_sha, current_session_id,
    global_breadcrumbs, global_diagnostics, infer_diagnostic_category,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use super::modals::GuiToastLevel;
use super::{GuiSection, GuiState, TaskSlot};

pub(crate) const MAX_DIAGNOSTIC_LOGS: usize = 500;
pub(crate) const SYNTHETIC_DIAG_ID_BIT: u64 = 1u64 << 63;

fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    let hay = haystack.as_bytes();
    if needle_lower.len() > hay.len() {
        return false;
    }
    hay.windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Severity filter applied to the Error Logs view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GuiLogFilter {
    #[default]
    All,
    Errors,
    Warnings,
}

/// Session origin filter applied to the Error Logs view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GuiLogSessionFilter {
    #[default]
    All,
    CurrentSession,
    History,
}

impl GuiState {
    /// Records a [`DiagnosticEntry`] into [`Self::diagnostic_logs`], deduplicating by live
    /// `id > 0` or recent `(level, source, message)`, keeping up to 500 newest-first entries,
    /// tracking unread errors when away from [`GuiSection::Logs`], and optionally emitting a
    /// toast for warnings and errors. Guarantees every retained entry has a unique non-zero `id`.
    pub fn push_diagnostic(&mut self, mut entry: DiagnosticEntry, emit_toast: bool) {
        if broomie_core::is_benign_upstream_diagnostic(entry.level, &entry.source, &entry.message) {
            return;
        }
        if self.prepare_or_dedup_diagnostic(&mut entry, 20, Some(5)) {
            return;
        }

        let level = entry.level;
        let source = entry.source.clone();
        let message = entry.message.clone();
        let detail = entry.detail.clone();

        self.diagnostic_logs.push(entry);
        sort_and_cap_diagnostics(&mut self.diagnostic_logs);

        if level == DiagnosticLevel::Error && self.section != GuiSection::Logs {
            self.unread_error_count = self.unread_error_count.saturating_add(1);
        }

        if emit_toast {
            match level {
                DiagnosticLevel::Error => {
                    self.push_toast(GuiToastLevel::Error, source, message, detail);
                }
                DiagnosticLevel::Warn => {
                    self.push_toast(GuiToastLevel::Warn, source, message, detail);
                }
                DiagnosticLevel::Info => {}
            }
        }
    }

    /// Merges historical [`DiagnosticEntry`] records (e.g. from `CoreEvent::DiagnosticLogsReady`)
    /// without spamming toast notifications or inflating unread counts. Entries timestamped at or
    /// before [`Self::logs_cleared_after`] are filtered out so cleared logs never resurrect.
    /// Guarantees every retained entry has a unique non-zero `id` so persisted entries (`id == 0`)
    /// can be individually selected in Error Logs.
    pub fn merge_diagnostic_logs(&mut self, entries: Vec<DiagnosticEntry>) {
        for mut entry in entries {
            if broomie_core::is_benign_upstream_diagnostic(
                entry.level,
                &entry.source,
                &entry.message,
            ) || broomie_core::is_resolved_historical_schema_warning(
                &entry,
                broomie_core::storage::LATEST_SCHEMA_VERSION,
            ) || broomie_core::is_retired_persisted_warning(&entry)
            {
                continue;
            }
            if let Some(cleared_at) = self.logs_cleared_after
                && entry.timestamp <= cleared_at
            {
                continue;
            }
            if self.prepare_or_dedup_diagnostic(&mut entry, usize::MAX, None) {
                continue;
            }
            self.diagnostic_logs.push(entry);
        }
        sort_and_cap_diagnostics(&mut self.diagnostic_logs);
    }

    fn prepare_or_dedup_diagnostic(
        &mut self,
        entry: &mut DiagnosticEntry,
        max_scan: usize,
        max_age_secs: Option<i64>,
    ) -> bool {
        if entry.id > 0
            && let Some(existing_idx) = self.diagnostic_logs.iter().position(|e| e.id == entry.id)
        {
            let same_event = {
                let existing = &self.diagnostic_logs[existing_idx];
                existing.level == entry.level
                    && existing.source == entry.source
                    && existing.message == entry.message
            };
            if same_event {
                self.merge_into_existing(existing_idx, entry);
                return true;
            }
            // Cross-process or synthetic ID collision with a distinct log message: clear the
            // colliding ID so this entry either merges by content below or receives a unique ID.
            entry.id = 0;
        }

        if let Some(existing_idx) = self.diagnostic_logs.iter().take(max_scan).position(|e| {
            e.level == entry.level
                && e.source == entry.source
                && e.message == entry.message
                && max_age_secs.is_none_or(|max_secs| {
                    (entry.timestamp - e.timestamp).num_seconds().abs() <= max_secs
                })
        }) {
            self.merge_into_existing(existing_idx, entry);
            return true;
        }

        if entry.id == 0 || self.diagnostic_logs.iter().any(|e| e.id == entry.id) {
            entry.id = self.alloc_unique_diag_id();
        }
        false
    }

    fn merge_into_existing(&mut self, existing_idx: usize, entry: &mut DiagnosticEntry) {
        let existing_id = self.diagnostic_logs[existing_idx].id;
        let can_upgrade_live_id = entry.id > 0
            && entry.id < SYNTHETIC_DIAG_ID_BIT
            && !self
                .diagnostic_logs
                .iter()
                .enumerate()
                .any(|(idx, other)| idx != existing_idx && other.id == entry.id);
        if (existing_id == 0 || existing_id >= SYNTHETIC_DIAG_ID_BIT) && can_upgrade_live_id {
            if self.selected_log_id == Some(existing_id) {
                self.selected_log_id = Some(entry.id);
            }
            self.diagnostic_logs[existing_idx].id = entry.id;
        } else if existing_id == 0 {
            let fresh_id = self.alloc_unique_diag_id();
            if self.selected_log_id == Some(0) {
                self.selected_log_id = Some(fresh_id);
            }
            self.diagnostic_logs[existing_idx].id = fresh_id;
        }
        let existing = &mut self.diagnostic_logs[existing_idx];
        // A PersistedFile row read back from `broomie.log` during `ListDiagnosticLogs` for a
        // Live event already captured in this session must not inflate `occurrence_count`.
        let is_persisted_echo_of_live = existing.origin == DiagnosticOrigin::Live
            && entry.origin == DiagnosticOrigin::PersistedFile
            && (entry.timestamp - existing.timestamp).num_seconds().abs() <= 1
            && (existing.session_id.is_none()
                || entry.session_id.is_none()
                || existing.session_id == entry.session_id);
        if !is_persisted_echo_of_live {
            let added_count = entry.occurrence_count.max(1);
            let new_count = existing.occurrence_count.saturating_add(added_count);
            let prev_first = existing.first_seen_at.unwrap_or(existing.timestamp);
            let entry_first = entry.first_seen_at.unwrap_or(entry.timestamp);
            let prev_last = existing.last_seen_at.unwrap_or(existing.timestamp);
            let entry_last = entry.last_seen_at.unwrap_or(entry.timestamp);
            if new_count > 1 {
                existing.first_seen_at = Some(prev_first.min(entry_first));
                existing.last_seen_at = Some(prev_last.max(entry_last));
            }
            existing.occurrence_count = new_count;
            if entry.timestamp > existing.timestamp {
                existing.timestamp = entry.timestamp;
            }
        }
        if existing.detail.is_none() && entry.detail.is_some() {
            existing.detail = entry.detail.take();
        }
        if existing.error_code.is_none() && entry.error_code.is_some() {
            existing.error_code = entry.error_code.take();
        }
        if existing.os_errno.is_none() && entry.os_errno.is_some() {
            existing.os_errno = entry.os_errno.take();
        }
        if existing.callsite.is_none() && entry.callsite.is_some() {
            existing.callsite = entry.callsite.take();
        }
        if existing.thread_name.is_none() && entry.thread_name.is_some() {
            existing.thread_name = entry.thread_name.take();
        }
        if existing.span_trace.is_empty() && !entry.span_trace.is_empty() {
            existing.span_trace = std::mem::take(&mut entry.span_trace);
        }
        if existing.origin == DiagnosticOrigin::PersistedFile
            && entry.origin == DiagnosticOrigin::Live
        {
            existing.origin = DiagnosticOrigin::Live;
        }
    }

    /// Sets the active severity filter for the Error Logs view.
    pub fn set_log_filter(&mut self, filter: GuiLogFilter) {
        self.log_filter = filter;
    }

    /// Sets the active session origin filter for the Error Logs view.
    pub fn set_log_session_filter(&mut self, filter: GuiLogSessionFilter) {
        self.log_session_filter = filter;
    }

    /// Selects a diagnostic log entry by `id` for detail inspection.
    pub fn select_log(&mut self, id: u64) {
        self.selected_log_id = Some(id);
    }

    /// Opens the spacious diagnostic detail modal if an entry is available to display.
    pub fn open_log_detail_modal(&mut self) {
        if self.selected_diagnostic().is_some() {
            self.log_detail_modal_open = true;
        }
    }

    /// Closes the diagnostic detail modal while preserving [`Self::selected_log_id`].
    pub fn close_log_detail_modal(&mut self) {
        self.log_detail_modal_open = false;
    }

    /// Returns the currently selected diagnostic entry within [`Self::filtered_diagnostics`],
    /// falling back to the first visible filtered entry if no explicit selection matches.
    pub fn selected_diagnostic(&self) -> Option<&DiagnosticEntry> {
        let filtered = self.filtered_diagnostics();
        self.selected_log_id
            .and_then(|id| filtered.iter().copied().find(|e| e.id == id))
            .or_else(|| filtered.into_iter().next())
    }

    /// Clears all retained diagnostic logs, selection, unread count, and the process-wide
    /// [`global_diagnostics`] store, recording [`Self::logs_cleared_after`] so reloaded file logs
    /// older than the clear timestamp never resurrect.
    pub fn clear_diagnostics(&mut self) {
        self.diagnostic_logs.clear();
        self.selected_log_id = None;
        self.log_detail_modal_open = false;
        self.log_raw_detail_expanded.clear();
        self.unread_error_count = 0;
        self.logs_cleared_after = Some(Utc::now());
        global_diagnostics().clear();
    }

    /// Marks all unread diagnostic errors as read.
    pub fn mark_logs_read(&mut self) {
        self.unread_error_count = 0;
    }

    /// Returns diagnostic entries matching [`Self::log_filter`], [`Self::log_session_filter`],
    /// and [`Self::search_query`].
    pub fn filtered_diagnostics(&self) -> Vec<&DiagnosticEntry> {
        let query = self.search_query.trim().to_ascii_lowercase();
        let query_bytes = query.as_bytes();
        self.diagnostic_logs
            .iter()
            .filter(|entry| {
                let level_ok = match self.log_filter {
                    GuiLogFilter::All => true,
                    GuiLogFilter::Errors => entry.level == DiagnosticLevel::Error,
                    GuiLogFilter::Warnings => entry.level == DiagnosticLevel::Warn,
                };
                if !level_ok {
                    return false;
                }
                let session_ok = match self.log_session_filter {
                    GuiLogSessionFilter::All => true,
                    GuiLogSessionFilter::CurrentSession => !entry.is_persisted_history(),
                    GuiLogSessionFilter::History => entry.is_persisted_history(),
                };
                if !session_ok {
                    return false;
                }
                if !query_bytes.is_empty()
                    && !contains_ascii_case_insensitive(&entry.source, query_bytes)
                    && !contains_ascii_case_insensitive(&entry.message, query_bytes)
                    && !entry
                        .detail
                        .as_deref()
                        .is_some_and(|d| contains_ascii_case_insensitive(d, query_bytes))
                {
                    return false;
                }
                true
            })
            .collect()
    }

    /// Returns `(current_session_count, persisted_history_count)` across [`Self::diagnostic_logs`].
    pub fn diagnostic_session_counts(&self) -> (usize, usize) {
        let mut live = 0usize;
        let mut history = 0usize;
        for entry in &self.diagnostic_logs {
            if entry.is_persisted_history() {
                history += 1;
            } else {
                live += 1;
            }
        }
        (live, history)
    }

    /// Builds a [`DiagnosticEnvironment`] snapshot strictly from cached in-memory GUI state
    /// (zero blocking syscalls or filesystem probes) for attaching to bug reports.
    #[must_use]
    pub fn build_diagnostic_environment(&self) -> DiagnosticEnvironment {
        let mut breadcrumbs = global_breadcrumbs().snapshot();
        if breadcrumbs.len() > 15 {
            let keep_from = breadcrumbs.len() - 15;
            breadcrumbs = breadcrumbs.split_off(keep_from);
        }
        let runtime_mode = match &self.runtime_info.mode {
            BackendMode::Standalone => "Standalone".to_string(),
            BackendMode::Daemon {
                pid,
                uptime_secs,
                active_jobs,
                ..
            } => format!("Daemon (pid={pid}, up={uptime_secs}s, jobs={active_jobs})"),
        };
        let macos_signing_mode = self
            .permissions_snapshot
            .macos_signature
            .as_ref()
            .map(|s| format!("{:?}", s.kind));
        let tcc_fda_status = self
            .permissions_snapshot
            .entries
            .iter()
            .find(|e| e.id == super::permissions::PermissionId::FullDiskAccess)
            .map(|e| format!("{:?}", e.status));
        let locale = format!("{:?}", self.active_lang()).to_ascii_lowercase();
        DiagnosticEnvironment {
            ui_frontend: "GUI".to_string(),
            build_id: broomie_core::daemon::build_id().to_string(),
            git_sha: current_git_sha(),
            build_target: current_build_target().to_string(),
            session_id: current_session_id().to_string(),
            schema_version: broomie_core::storage::LATEST_SCHEMA_VERSION,
            runtime_mode,
            install_source: format!("{:?}", self.update_install_target),
            macos_signing_mode,
            tcc_fda_status,
            ui_mode: if self.ui_mode.is_power() {
                "Power".to_string()
            } else {
                "Standard".to_string()
            },
            active_view: format!("{:?}", self.section),
            locale,
            breadcrumbs,
        }
    }

    /// Computes severity counts across [`Self::diagnostic_logs`].
    pub fn diagnostic_counts(&self) -> DiagnosticCounts {
        let mut counts = DiagnosticCounts::default();
        for entry in &self.diagnostic_logs {
            match entry.level {
                DiagnosticLevel::Error => counts.errors += 1,
                DiagnosticLevel::Warn => counts.warnings += 1,
                DiagnosticLevel::Info => counts.infos += 1,
            }
        }
        counts
    }

    /// Records a structured command execution failure with full module/feature/section/slot/backend
    /// traceability into [`Self::diagnostic_logs`], [`Self::status_message`], and active elevation prompt.
    pub fn record_command_error(
        &mut self,
        cmd_module: &str,
        cmd_feature: &str,
        slot: TaskSlot,
        msg: impl Into<String>,
    ) {
        let msg = msg.into();
        if cmd_feature.contains("InspectCollectorBasketRisks") {
            self.fail_basket_risk_review(msg.clone());
        }
        if cmd_feature.contains("InspectActiveCleanBlockers") {
            self.fail_blocker_inspect(msg.clone());
        } else if cmd_feature.contains("QuitBlockingProcesses") {
            self.fail_blocker_quit(msg.clone());
        }
        if slot == TaskSlot::MonitorProbe && cmd_feature.contains("SamplePublicIp") {
            self.public_ip_refreshing = false;
        }
        match slot {
            TaskSlot::Mutation => {
                self.clear_pending_elevation_auth();
                if let Some(prompt) = &mut self.elevation_prompt
                    && prompt.submitting
                {
                    prompt.submitting = false;
                    prompt.error = Some(msg.clone());
                }
            }
            TaskSlot::Update => {
                self.update_checking = false;
                self.update_applying = false;
                self.update_progress = None;
                self.update_prompt_after_check = false;
                self.update_force_after_check = false;
            }
            TaskSlot::RecoveryScan => {
                self.recovery.scanning = false;
            }
            TaskSlot::RecoveryImage => {
                self.recovery.imaging = false;
            }
            TaskSlot::RecoveryExport => {
                self.recovery.exporting = false;
            }
            _ => {}
        }
        let formatted_msg = format!("[{cmd_feature}] {msg}");
        let detail = format!(
            "module={cmd_module}\nfeature={cmd_feature}\nsection={:?}\ntask_slot={slot:?}\nbackend={:?}",
            self.section, self.runtime_info.mode
        );
        if broomie_core::is_daemon_busy_error_message(&msg)
            && matches!(slot, TaskSlot::Update | TaskSlot::Mutation)
        {
            let mut entry = self.make_diagnostic(
                DiagnosticLevel::Warn,
                "broomie_gui::core",
                formatted_msg,
                Some(detail),
            );
            entry.error_code = Some("DAEMON_BUSY".to_string());
            self.push_diagnostic(entry, true);
            self.open_daemon_busy_force_update_modal(&msg);
            self.busy = !self.running_tasks.is_empty();
            return;
        }
        let mut entry = self.make_diagnostic(
            DiagnosticLevel::Error,
            "broomie_gui::core",
            formatted_msg.clone(),
            Some(detail),
        );
        entry.error_code = Some(format!("CMD_{cmd_feature}"));
        self.push_diagnostic(entry, true);
        self.status_message = broomie_i18n::tr_fmt(
            self.active_lang(),
            "gui_m.logs.error_prefix",
            &[("msg", &formatted_msg)],
        );
        self.busy = !self.running_tasks.is_empty();
    }

    /// Records background release-check unavailability without changing the status bar, showing
    /// a toast, incrementing unread errors, or replacing a previous successful check result.
    pub fn record_silent_update_check_failure(
        &mut self,
        cmd_module: &str,
        cmd_feature: &str,
        msg: impl Into<String>,
    ) {
        let msg = msg.into();
        self.update_checking = false;
        self.update_prompt_after_check = false;
        self.update_force_after_check = false;
        tracing::debug!(%msg, "silent background update check failed");
        let detail = format!(
            "module={cmd_module}\nfeature={cmd_feature}\nsection={:?}\nbackend={:?}\nsilent_auto_check=true",
            self.section, self.runtime_info.mode
        );
        let entry = self.make_diagnostic(
            DiagnosticLevel::Info,
            "broomie_gui::core",
            format!("[{cmd_feature}] {msg}"),
            Some(detail),
        );
        self.push_diagnostic(entry, false);
        self.busy = false;
    }

    pub(crate) fn alloc_unique_diag_id(&mut self) -> u64 {
        loop {
            let seq = self.next_synthetic_diag_id;
            self.next_synthetic_diag_id = self.next_synthetic_diag_id.saturating_add(1);
            let candidate = SYNTHETIC_DIAG_ID_BIT | (seq & !SYNTHETIC_DIAG_ID_BIT);
            if candidate != SYNTHETIC_DIAG_ID_BIT
                && !self.diagnostic_logs.iter().any(|e| e.id == candidate)
            {
                return candidate;
            }
        }
    }

    pub(crate) fn make_diagnostic(
        &mut self,
        level: DiagnosticLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) -> DiagnosticEntry {
        let source = source.into();
        let message = message.into();
        let category = infer_diagnostic_category(&source, &message, detail.as_deref(), None);
        let thread_name = std::thread::current().name().map(str::to_string);
        DiagnosticEntry {
            id: self.alloc_unique_diag_id(),
            timestamp: Utc::now(),
            level,
            source,
            message,
            detail,
            origin: DiagnosticOrigin::Live,
            category,
            thread_name,
            session_id: Some(current_session_id().to_string()),
            app_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            schema_version: Some(broomie_core::storage::LATEST_SCHEMA_VERSION),
            ..Default::default()
        }
    }
}

fn sort_and_cap_diagnostics(entries: &mut Vec<DiagnosticEntry>) {
    entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    entries.truncate(MAX_DIAGNOSTIC_LOGS);
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use broomie_core::BroomieConfig;
    use broomie_core::platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel};
    use chrono::Duration as ChronoDuration;

    use super::*;

    fn test_state() -> GuiState {
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "logs-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        GuiState::new(profile, BroomieConfig::default())
    }

    #[test]
    fn merge_diagnostic_logs_assigns_unique_ids_to_persisted_entries_and_preserves_selection() {
        let mut state = test_state();
        let ts = Utc::now();
        let persisted = vec![
            DiagnosticEntry {
                id: 0,
                timestamp: ts,
                level: DiagnosticLevel::Error,
                source: "broomie_core::safety".to_string(),
                message: "first persisted error".to_string(),
                detail: None,
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
            DiagnosticEntry {
                id: 0,
                timestamp: ts,
                level: DiagnosticLevel::Error,
                source: "broomie_core::safety".to_string(),
                message: "second persisted error".to_string(),
                detail: None,
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
            DiagnosticEntry {
                id: 0,
                timestamp: ts - ChronoDuration::seconds(10),
                level: DiagnosticLevel::Warn,
                source: "broomie_gui".to_string(),
                message: "third persisted warn".to_string(),
                detail: None,
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
        ];

        state.merge_diagnostic_logs(persisted.clone());
        assert_eq!(state.diagnostic_logs.len(), 3);

        let ids: HashSet<u64> = state.diagnostic_logs.iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 3, "every persisted entry must get a unique id");
        assert!(!ids.contains(&0), "persisted entries must not retain id 0");

        let second = state
            .diagnostic_logs
            .iter()
            .find(|e| e.message == "second persisted error")
            .expect("second persisted error present");
        let second_id = second.id;
        state.select_log(second_id);
        assert_eq!(
            state.selected_diagnostic().map(|e| e.message.as_str()),
            Some("second persisted error")
        );

        // Reloading the same persisted log batch + one newer entry must keep the exact
        // selected entry intact instead of colliding or resetting IDs.
        let mut reloaded = persisted;
        reloaded.push(DiagnosticEntry {
            id: 0,
            timestamp: ts + ChronoDuration::seconds(5),
            level: DiagnosticLevel::Error,
            source: "broomie_daemon".to_string(),
            message: "newest persisted error".to_string(),
            detail: None,
            origin: DiagnosticOrigin::PersistedFile,
            ..Default::default()
        });
        state.merge_diagnostic_logs(reloaded);
        assert_eq!(state.diagnostic_logs.len(), 4);
        let reloaded_ids: HashSet<u64> = state.diagnostic_logs.iter().map(|e| e.id).collect();
        assert_eq!(reloaded_ids.len(), 4);
        assert_eq!(state.selected_log_id, Some(second_id));
        assert_eq!(
            state.selected_diagnostic().map(|e| e.message.as_str()),
            Some("second persisted error")
        );
    }

    #[test]
    fn push_diagnostic_handles_identical_messages_beyond_dedup_and_colliding_live_ids() {
        let mut state = test_state();
        let ts = Utc::now();

        // Identical (level, source, message) outside the 5s dedup window both keep unique IDs.
        state.push_diagnostic(
            DiagnosticEntry {
                id: 0,
                timestamp: ts - ChronoDuration::seconds(30),
                level: DiagnosticLevel::Error,
                source: "broomie_core::safety".to_string(),
                message: "repeated failure".to_string(),
                detail: Some("occurrence=1".to_string()),
                origin: DiagnosticOrigin::Live,
                ..Default::default()
            },
            false,
        );
        state.push_diagnostic(
            DiagnosticEntry {
                id: 0,
                timestamp: ts,
                level: DiagnosticLevel::Error,
                source: "broomie_core::safety".to_string(),
                message: "repeated failure".to_string(),
                detail: Some("occurrence=2".to_string()),
                origin: DiagnosticOrigin::Live,
                ..Default::default()
            },
            false,
        );
        assert_eq!(state.diagnostic_logs.len(), 2);
        assert_ne!(state.diagnostic_logs[0].id, state.diagnostic_logs[1].id);
        assert_ne!(state.diagnostic_logs[0].id, 0);
        assert_ne!(state.diagnostic_logs[1].id, 0);

        let older_id = state.diagnostic_logs[1].id;
        state.select_log(older_id);
        assert_eq!(
            state
                .selected_diagnostic()
                .and_then(|e| e.detail.as_deref()),
            Some("occurrence=1")
        );

        // Cross-process live ID collision (e.g., GUI local id=1 vs daemon id=1) keeps both.
        state.push_diagnostic(
            DiagnosticEntry {
                id: 1,
                timestamp: ts + ChronoDuration::seconds(1),
                level: DiagnosticLevel::Warn,
                source: "broomie_gui".to_string(),
                message: "local gui warning".to_string(),
                detail: None,
                origin: DiagnosticOrigin::Live,
                ..Default::default()
            },
            false,
        );
        state.merge_diagnostic_logs(vec![DiagnosticEntry {
            id: 1,
            timestamp: ts + ChronoDuration::seconds(2),
            level: DiagnosticLevel::Error,
            source: "broomie_daemon".to_string(),
            message: "daemon error with same id".to_string(),
            detail: None,
            origin: DiagnosticOrigin::Live,
            ..Default::default()
        }]);
        assert_eq!(state.diagnostic_logs.len(), 4);
        let ids: HashSet<u64> = state.diagnostic_logs.iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 4);

        // Filtering to Errors falls back to visible Error entry without losing selected Warn.
        let warn_id = state
            .diagnostic_logs
            .iter()
            .find(|e| e.message == "local gui warning")
            .expect("warn entry")
            .id;
        state.select_log(warn_id);
        state.set_log_filter(GuiLogFilter::Errors);
        assert_eq!(
            state.selected_diagnostic().map(|e| e.level),
            Some(DiagnosticLevel::Error)
        );
        state.set_log_filter(GuiLogFilter::All);
        assert_eq!(state.selected_diagnostic().map(|e| e.id), Some(warn_id));
    }

    #[test]
    fn warning_filter_single_selection_isolates_one_persisted_warning_at_a_time() {
        let mut state = test_state();
        let ts = Utc::now();
        state.merge_diagnostic_logs(vec![
            DiagnosticEntry {
                id: 0,
                timestamp: ts,
                level: DiagnosticLevel::Warn,
                source: "broomie_gui".to_string(),
                message: "failed to connect to daemon; falling back".to_string(),
                detail: Some("warn-detail-1".to_string()),
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
            DiagnosticEntry {
                id: 0,
                timestamp: ts - ChronoDuration::seconds(2),
                level: DiagnosticLevel::Warn,
                source: "broomie_core::updater".to_string(),
                message: "github rate limit approaching".to_string(),
                detail: Some("warn-detail-2".to_string()),
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
            DiagnosticEntry {
                id: 0,
                timestamp: ts - ChronoDuration::seconds(20),
                level: DiagnosticLevel::Warn,
                source: "broomie_gui".to_string(),
                message: "stale socket cleanup warning".to_string(),
                detail: Some("warn-detail-3".to_string()),
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
        ]);
        state.set_log_filter(GuiLogFilter::Warnings);
        let visible = state.filtered_diagnostics();
        assert_eq!(visible.len(), 3);
        let ids: HashSet<u64> = visible.iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 3);
        assert!(!ids.contains(&0));

        let second_id = visible[1].id;
        state.select_log(second_id);
        state.open_log_detail_modal();
        assert!(state.log_detail_modal_open);
        assert_eq!(state.selected_diagnostic().map(|e| e.id), Some(second_id));
        assert_eq!(
            state
                .selected_diagnostic()
                .and_then(|e| e.detail.as_deref()),
            Some("warn-detail-2")
        );

        state.close_log_detail_modal();
        assert!(!state.log_detail_modal_open);
        assert_eq!(state.selected_log_id, Some(second_id));
    }

    #[test]
    fn session_filter_and_origin_counts_distinguish_live_and_persisted_history() {
        let mut state = test_state();
        let ts = Utc::now();
        state.merge_diagnostic_logs(vec![DiagnosticEntry {
            id: 0,
            timestamp: ts - ChronoDuration::hours(2),
            level: DiagnosticLevel::Error,
            source: "broomie_core::legacy".to_string(),
            message: "yesterday error".to_string(),
            detail: None,
            origin: DiagnosticOrigin::PersistedFile,
            ..Default::default()
        }]);
        state.push_diagnostic(
            DiagnosticEntry {
                id: 5,
                timestamp: ts,
                level: DiagnosticLevel::Warn,
                source: "broomie_gui::live".to_string(),
                message: "current session warning".to_string(),
                detail: None,
                origin: DiagnosticOrigin::Live,
                ..Default::default()
            },
            false,
        );

        assert_eq!(state.diagnostic_session_counts(), (1, 1));
        assert_eq!(state.filtered_diagnostics().len(), 2);

        state.set_log_session_filter(GuiLogSessionFilter::CurrentSession);
        let live_only = state.filtered_diagnostics();
        assert_eq!(live_only.len(), 1);
        assert_eq!(live_only[0].message, "current session warning");
        assert!(!live_only[0].is_persisted_history());

        state.set_log_session_filter(GuiLogSessionFilter::History);
        let history_only = state.filtered_diagnostics();
        assert_eq!(history_only.len(), 1);
        assert_eq!(history_only[0].message, "yesterday error");
        assert!(history_only[0].is_persisted_history());

        // Merging a matching live event upgrades a previously persisted entry's origin to Live.
        state.set_log_session_filter(GuiLogSessionFilter::All);
        state.merge_diagnostic_logs(vec![DiagnosticEntry {
            id: 42,
            timestamp: ts - ChronoDuration::hours(2),
            level: DiagnosticLevel::Error,
            source: "broomie_core::legacy".to_string(),
            message: "yesterday error".to_string(),
            detail: None,
            origin: DiagnosticOrigin::Live,
            ..Default::default()
        }]);
        assert_eq!(state.diagnostic_session_counts(), (2, 0));
    }

    #[test]
    fn record_command_error_daemon_busy_opens_force_update_modal_and_clears_update_flags() {
        let mut state = test_state();
        state.update_checking = true;
        state.update_applying = true;
        state.update_prompt_after_check = true;
        state.update_force_after_check = true;
        state.update_progress = Some(broomie_core::UpdateProgress::stage(
            broomie_core::UpdateStage::Checking,
            "Checking",
        ));
        state.update_check = Some(broomie_core::UpdateCheckResult {
            current_version: "0.8.0".to_string(),
            latest_version: "0.9.0".to_string(),
            update_available: true,
            ..Default::default()
        });
        state.busy = true;

        let daemon_busy_msg = broomie_core::BroomieError::DaemonBusy {
            active_jobs: 2,
            active_mutating_tasks: 1,
        }
        .to_string();
        state.record_command_error(
            "broomie_core::update",
            "Update -> ApplyUpdate",
            TaskSlot::Update,
            daemon_busy_msg,
        );

        assert!(!state.update_checking);
        assert!(!state.update_applying);
        assert!(!state.update_prompt_after_check);
        assert!(!state.update_force_after_check);
        assert!(state.update_progress.is_none());
        assert!(!state.busy);

        let modal = state
            .confirm_modal
            .as_ref()
            .expect("DaemonBusy must open Force Update confirm modal");
        assert!(matches!(
            modal.action,
            crate::state::GuiConfirmAction::ApplyUpdate { force: true }
        ));
        assert!(modal.is_danger);
        assert_eq!(
            state.status_message,
            broomie_i18n::tr(broomie_core::Language::En, "update.daemon_busy_redirect")
        );
        assert_eq!(state.unread_error_count, 0);
        assert_eq!(
            state.diagnostic_logs.first().map(|e| e.level),
            Some(DiagnosticLevel::Warn)
        );
        assert_eq!(
            state.toasts.last().map(|t| t.level),
            Some(GuiToastLevel::Warn)
        );

        // Non-DaemonBusy command errors also clear update_force_after_check and log as Error.
        state.confirm_modal = None;
        state.update_force_after_check = true;
        state.record_command_error(
            "broomie_core::update",
            "Update -> CheckUpdate",
            TaskSlot::Update,
            "network timeout",
        );
        assert!(!state.update_force_after_check);
        assert!(state.confirm_modal.is_none());
        assert_eq!(
            state.diagnostic_logs.first().map(|e| e.level),
            Some(DiagnosticLevel::Error)
        );
    }

    #[test]
    fn gui_logs_suppresses_benign_winit_and_resolved_persisted_schema_warnings() {
        let mut state = test_state();
        let now = Utc::now();

        // Benign winit WARN is dropped in `push_diagnostic` with zero toasts.
        state.push_diagnostic(
            DiagnosticEntry {
                id: 10,
                timestamp: now,
                level: DiagnosticLevel::Warn,
                source: "winit::platform_impl::macos::window_delegate".to_string(),
                message: "got screen with invalid display ID display_id=12".to_string(),
                detail: None,
                origin: DiagnosticOrigin::Live,
                ..Default::default()
            },
            true,
        );
        assert!(state.diagnostic_logs.is_empty());
        assert!(state.toasts.is_empty());

        // Real winit ERROR is preserved.
        state.push_diagnostic(
            DiagnosticEntry {
                id: 11,
                timestamp: now,
                level: DiagnosticLevel::Error,
                source: "winit::platform_impl::macos::window_delegate".to_string(),
                message: "got screen with invalid display ID display_id=12".to_string(),
                detail: None,
                origin: DiagnosticOrigin::Live,
                ..Default::default()
            },
            true,
        );
        assert_eq!(state.diagnostic_logs.len(), 1);
        assert_eq!(state.toasts.len(), 1);

        // `merge_diagnostic_logs` drops benign winit WARN & resolved persisted schema v7/v1,
        // while keeping unresolved future schema v99/v11 and live warnings.
        state.merge_diagnostic_logs(vec![
            DiagnosticEntry {
                id: 0,
                timestamp: now,
                level: DiagnosticLevel::Warn,
                source: "winit::platform_impl::macos::window_delegate".to_string(),
                message: "got screen with invalid display ID display_id=1".to_string(),
                detail: None,
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
            DiagnosticEntry {
                id: 0,
                timestamp: now,
                level: DiagnosticLevel::Warn,
                source: "broomie_core::engine".to_string(),
                message: "database schema version 7 is newer than supported version 1".to_string(),
                detail: None,
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
            DiagnosticEntry {
                id: 0,
                timestamp: now,
                level: DiagnosticLevel::Warn,
                source: "broomie_core::engine".to_string(),
                message: "database schema version 99 is newer than supported version 11"
                    .to_string(),
                detail: None,
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            },
            DiagnosticEntry {
                id: 12,
                timestamp: now,
                level: DiagnosticLevel::Warn,
                source: "broomie_core::engine".to_string(),
                message: "database schema version 7 is newer than supported version 1".to_string(),
                detail: None,
                origin: DiagnosticOrigin::Live,
                ..Default::default()
            },
        ]);

        assert_eq!(state.diagnostic_logs.len(), 3);
        assert!(state.diagnostic_logs.iter().any(|e| e.id == 12));
        assert!(
            state
                .diagnostic_logs
                .iter()
                .any(|e| e.message.contains("version 99"))
        );
    }

    #[test]
    fn merge_diagnostic_logs_does_not_inflate_occurrence_count_for_persisted_live_echo() {
        let mut state = test_state();
        let now = Utc::now();
        let msg = "Refused elevated destructive command in Trash mode; elevated system items cannot move to OS Trash";
        state.push_diagnostic(
            DiagnosticEntry {
                id: 1,
                timestamp: now,
                level: DiagnosticLevel::Warn,
                source: "broomie_core::safety::executor".to_string(),
                message: msg.to_string(),
                detail: Some("error_code=\"ELEVATED_TRASH_UNSUPPORTED\"".to_string()),
                origin: DiagnosticOrigin::Live,
                ..Default::default()
            },
            false,
        );
        assert_eq!(state.diagnostic_logs.len(), 1);
        assert_eq!(state.diagnostic_logs[0].occurrence_count, 1);

        // Two consecutive `ListDiagnosticLogs` reloads reading the exact same persisted line
        // within <= 1s of the `Live` event must NOT inflate `occurrence_count` to 3.
        for delta_ms in [0i64, 400] {
            state.merge_diagnostic_logs(vec![DiagnosticEntry {
                id: 0,
                timestamp: now + chrono::Duration::milliseconds(delta_ms),
                level: DiagnosticLevel::Warn,
                source: "broomie_core::safety::executor".to_string(),
                message: msg.to_string(),
                detail: Some("error_code=\"ELEVATED_TRASH_UNSUPPORTED\"".to_string()),
                origin: DiagnosticOrigin::PersistedFile,
                ..Default::default()
            }]);
        }
        assert_eq!(state.diagnostic_logs.len(), 1);
        assert_eq!(
            state.diagnostic_logs[0].occurrence_count, 1,
            "persisted file echo of a live diagnostic must not multiply occurrence_count"
        );

        // A genuinely older persisted occurrence (> 1s earlier) still counts.
        state.merge_diagnostic_logs(vec![DiagnosticEntry {
            id: 0,
            timestamp: now - chrono::Duration::seconds(60),
            level: DiagnosticLevel::Warn,
            source: "broomie_core::safety::executor".to_string(),
            message: msg.to_string(),
            detail: Some("error_code=\"ELEVATED_TRASH_UNSUPPORTED\"".to_string()),
            origin: DiagnosticOrigin::PersistedFile,
            ..Default::default()
        }]);
        assert_eq!(state.diagnostic_logs[0].occurrence_count, 2);
    }
}
