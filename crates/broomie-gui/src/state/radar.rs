use broomie_core::storage::AuditRecord;

use super::GuiState;

/// Sub-tabs within the Junk Radar & Sentinel view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RadarSubView {
    #[default]
    WritersGrowth,
    Sentinel,
    Audit,
    CausalForensics,
}

impl RadarSubView {
    pub const ALL: [Self; 4] = [
        Self::WritersGrowth,
        Self::Sentinel,
        Self::Audit,
        Self::CausalForensics,
    ];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::WritersGrowth => "gui.radar.tab_writers",
            Self::Sentinel => "gui.radar.tab_sentinel",
            Self::Audit => "gui.radar.tab_audit",
            Self::CausalForensics => "forensics.tab_label",
        }
    }

    #[must_use]
    pub const fn is_power_only(self) -> bool {
        matches!(self, Self::Audit | Self::CausalForensics)
    }

    #[must_use]
    pub const fn visible_in(self, mode: super::GuiUiMode) -> bool {
        !self.is_power_only() || mode.is_power()
    }
}

/// Time window presets for Junk Radar growth reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RadarWindow {
    Hours24,
    #[default]
    Days7,
    Days30,
}

impl RadarWindow {
    pub const ALL: [Self; 3] = [Self::Hours24, Self::Days7, Self::Days30];

    pub const fn since_hours(self) -> i64 {
        match self {
            Self::Hours24 => 24,
            Self::Days7 => 24 * 7,
            Self::Days30 => 24 * 30,
        }
    }

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Hours24 => "gui.radar.window_24h",
            Self::Days7 => "gui.radar.window_7d",
            Self::Days30 => "gui.radar.window_30d",
        }
    }
}

impl GuiState {
    /// Marks a Sentinel event record acknowledged locally when `SentinelEventAcknowledged` arrives.
    pub(crate) fn mark_sentinel_event_acknowledged(&mut self, id: i64) {
        for ev in &mut self.sentinel_events {
            if ev.id == Some(id) {
                ev.acknowledged = true;
            }
        }
    }

    /// Rebuilds cached filtered audit log indices on [`GuiState`].
    pub fn rebuild_audit_cache(&mut self) {
        self.cached_filtered_audit_indices = self.compute_filtered_audit_indices();
        self.cached_audit_filter_key = (
            self.audit_logs.len(),
            self.search_query.clone(),
            self.audit_mode_filter.clone(),
            self.audit_outcome_filter.clone(),
        );
    }

    fn is_audit_cache_valid(&self) -> bool {
        self.cached_audit_filter_key.0 == self.audit_logs.len()
            && self.cached_audit_filter_key.1 == self.search_query
            && self.cached_audit_filter_key.2 == self.audit_mode_filter
            && self.cached_audit_filter_key.3 == self.audit_outcome_filter
    }

    fn compute_filtered_audit_indices(&self) -> Vec<usize> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.audit_logs
            .iter()
            .enumerate()
            .filter_map(|(idx, rec)| {
                if let Some(mode) = &self.audit_mode_filter
                    && !rec.deletion_mode.eq_ignore_ascii_case(mode)
                {
                    return None;
                }
                if let Some(outcome) = &self.audit_outcome_filter
                    && !rec.outcome.eq_ignore_ascii_case(outcome)
                {
                    return None;
                }
                if !query.is_empty() {
                    let hay = format!("{} {} {}", rec.cleaner_id, rec.path, rec.outcome)
                        .to_ascii_lowercase();
                    if !hay.contains(&query) {
                        return None;
                    }
                }
                Some(idx)
            })
            .collect()
    }

    /// Returns count of filtered audit logs in `O(1)` when cache is warm.
    pub fn filtered_audit_logs_len(&self) -> usize {
        if self.is_audit_cache_valid() {
            self.cached_filtered_audit_indices.len()
        } else {
            self.compute_filtered_audit_indices().len()
        }
    }

    /// Returns filtered audit log at `idx` in `O(1)` when cache is warm.
    pub fn filtered_audit_log_at(&self, idx: usize) -> Option<&AuditRecord> {
        if self.is_audit_cache_valid() {
            self.cached_filtered_audit_indices
                .get(idx)
                .and_then(|&src| self.audit_logs.get(src))
        } else {
            let indices = self.compute_filtered_audit_indices();
            indices.get(idx).and_then(|&src| self.audit_logs.get(src))
        }
    }

    /// Returns audit records filtered by active search query, mode filter, and outcome filter.
    pub fn filtered_audit_logs(&self) -> Vec<&AuditRecord> {
        if self.is_audit_cache_valid() {
            return self
                .cached_filtered_audit_indices
                .iter()
                .filter_map(|&idx| self.audit_logs.get(idx))
                .collect();
        }
        self.compute_filtered_audit_indices()
            .into_iter()
            .filter_map(|idx| self.audit_logs.get(idx))
            .collect()
    }
}
