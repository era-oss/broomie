use broomie_core::{DiagnosticCounts, DiagnosticEntry, DiagnosticLevel, global_diagnostics};
use chrono::Utc;
use serde::{Deserialize, Serialize};

use super::GuiSection;
use super::GuiState;
use super::modals::GuiToastLevel;

pub(crate) const MAX_DIAGNOSTIC_LOGS: usize = 500;
pub(crate) const SYNTHETIC_DIAG_ID_BIT: u64 = 1u64 << 63;

/// Severity filter applied to the Error Logs view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GuiLogFilter {
    #[default]
    All,
    Errors,
    Warnings,
}

impl GuiState {
    /// Records a [`DiagnosticEntry`] into [`Self::diagnostic_logs`], deduplicating by live
    /// `id > 0` or recent `(level, source, message)`, keeping up to 500 newest-first entries,
    /// tracking unread errors when away from [`GuiSection::Logs`], and optionally emitting a
    /// toast for warnings and errors.
    pub fn push_diagnostic(&mut self, entry: DiagnosticEntry, emit_toast: bool) {
        if entry.id > 0 && self.diagnostic_logs.iter().any(|e| e.id == entry.id) {
            return;
        }
        if let Some(existing) = self.diagnostic_logs.iter_mut().take(20).find(|e| {
            e.level == entry.level
                && e.source == entry.source
                && e.message == entry.message
                && (entry.timestamp - e.timestamp).num_seconds().abs() <= 5
        }) {
            if existing.id == 0 && entry.id > 0 {
                existing.id = entry.id;
            }
            if existing.detail.is_none() && entry.detail.is_some() {
                existing.detail = entry.detail;
            }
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
    pub fn merge_diagnostic_logs(&mut self, entries: Vec<DiagnosticEntry>) {
        for entry in entries {
            if let Some(cleared_at) = self.logs_cleared_after
                && entry.timestamp <= cleared_at
            {
                continue;
            }
            if entry.id > 0 && self.diagnostic_logs.iter().any(|e| e.id == entry.id) {
                continue;
            }
            if let Some(existing) = self.diagnostic_logs.iter_mut().find(|e| {
                e.level == entry.level && e.source == entry.source && e.message == entry.message
            }) {
                if (existing.id == 0 || existing.id >= SYNTHETIC_DIAG_ID_BIT)
                    && entry.id > 0
                    && entry.id < SYNTHETIC_DIAG_ID_BIT
                {
                    if self.selected_log_id == Some(existing.id) {
                        self.selected_log_id = Some(entry.id);
                    }
                    existing.id = entry.id;
                }
                if existing.detail.is_none() && entry.detail.is_some() {
                    existing.detail = entry.detail;
                }
                continue;
            }
            self.diagnostic_logs.push(entry);
        }
        sort_and_cap_diagnostics(&mut self.diagnostic_logs);
    }

    /// Sets the active severity filter for the Error Logs view.
    pub fn set_log_filter(&mut self, filter: GuiLogFilter) {
        self.log_filter = filter;
    }

    /// Selects a diagnostic log entry by `id` for detail inspection.
    pub fn select_log(&mut self, id: u64) {
        self.selected_log_id = Some(id);
    }

    /// Clears all retained diagnostic logs, selection, unread count, and the process-wide
    /// [`global_diagnostics`] store, recording [`Self::logs_cleared_after`] so reloaded file logs
    /// older than the clear timestamp never resurrect.
    pub fn clear_diagnostics(&mut self) {
        self.diagnostic_logs.clear();
        self.selected_log_id = None;
        self.unread_error_count = 0;
        self.logs_cleared_after = Some(Utc::now());
        global_diagnostics().clear();
    }

    /// Marks all unread diagnostic errors as read.
    pub fn mark_logs_read(&mut self) {
        self.unread_error_count = 0;
    }

    /// Returns diagnostic entries matching [`Self::log_filter`] and [`Self::search_query`].
    pub fn filtered_diagnostics(&self) -> Vec<&DiagnosticEntry> {
        let query = self.search_query.trim().to_ascii_lowercase();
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
                if !query.is_empty() {
                    let hay = format!(
                        "{} {} {}",
                        entry.source,
                        entry.message,
                        entry.detail.as_deref().unwrap_or_default()
                    )
                    .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return false;
                    }
                }
                true
            })
            .collect()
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
        slot: impl std::fmt::Debug,
        msg: impl Into<String>,
    ) {
        let msg = msg.into();
        if let Some(prompt) = &mut self.elevation_prompt
            && prompt.submitting
        {
            prompt.submitting = false;
            prompt.error = Some(msg.clone());
        }
        self.update_checking = false;
        self.update_applying = false;
        self.recovery.scanning = false;
        self.recovery.imaging = false;
        self.recovery.exporting = false;
        let formatted_msg = format!("[{cmd_feature}] {msg}");
        let detail = format!(
            "module={cmd_module}\nfeature={cmd_feature}\nsection={:?}\ntask_slot={slot:?}\nbackend={:?}",
            self.section, self.runtime_info.mode
        );
        let entry = self.make_diagnostic(
            DiagnosticLevel::Error,
            "broomie_gui::core",
            formatted_msg.clone(),
            Some(detail),
        );
        self.push_diagnostic(entry, true);
        self.status_message = format!("Error: {formatted_msg}");
        self.busy = false;
    }

    pub(crate) fn make_diagnostic(
        &mut self,
        level: DiagnosticLevel,
        source: impl Into<String>,
        message: impl Into<String>,
        detail: Option<String>,
    ) -> DiagnosticEntry {
        let seq = self.next_synthetic_diag_id;
        self.next_synthetic_diag_id = self.next_synthetic_diag_id.saturating_add(1);
        DiagnosticEntry {
            id: SYNTHETIC_DIAG_ID_BIT | seq,
            timestamp: Utc::now(),
            level,
            source: source.into(),
            message: message.into(),
            detail,
        }
    }
}

fn sort_and_cap_diagnostics(entries: &mut Vec<DiagnosticEntry>) {
    entries.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
    entries.truncate(MAX_DIAGNOSTIC_LOGS);
}
