use broomie_core::storage::AuditRecord;

use super::GuiState;

/// Sub-tabs within the Junk Radar & Sentinel view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RadarSubView {
    #[default]
    WritersGrowth,
    Sentinel,
    Audit,
}

impl RadarSubView {
    pub const ALL: [Self; 3] = [Self::WritersGrowth, Self::Sentinel, Self::Audit];

    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::WritersGrowth => "gui.radar.tab_writers",
            Self::Sentinel => "gui.radar.tab_sentinel",
            Self::Audit => "gui.radar.tab_audit",
        }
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

    /// Returns audit records filtered by active search query, mode filter, and outcome filter.
    pub fn filtered_audit_logs(&self) -> Vec<&AuditRecord> {
        let query = self.search_query.trim().to_ascii_lowercase();
        self.audit_logs
            .iter()
            .filter(|rec| {
                if let Some(mode) = &self.audit_mode_filter
                    && !rec.deletion_mode.eq_ignore_ascii_case(mode)
                {
                    return false;
                }
                if let Some(outcome) = &self.audit_outcome_filter
                    && !rec.outcome.eq_ignore_ascii_case(outcome)
                {
                    return false;
                }
                if !query.is_empty() {
                    let hay = format!("{} {} {}", rec.cleaner_id, rec.path, rec.outcome)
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
