//! Cross-platform persistent network usage ledger, reset schedules, and report exports.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Datelike, Local, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

/// Current on-disk schema version for [`NetworkUsageLedger`].
pub const NETWORK_USAGE_SCHEMA_VERSION: u32 = 1;
/// Maximum number of daily rollup entries retained in [`NetworkUsageLedger::daily`].
pub const MAX_NETWORK_USAGE_DAYS: usize = 90;
/// Maximum persisted ledger JSON file size accepted by [`NetworkUsageLedger::load_from_path`]
/// and emitted by [`NetworkUsageLedger::save_atomic`] (2 MiB).
pub const MAX_NETWORK_USAGE_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Minimum uptime drop (seconds) treated as a reboot under [`NetworkUsageResetSchedule::OnBoot`].
const REBOOT_UPTIME_DROP_TOLERANCE_SECS: u64 = 5;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Automatic reset schedule for the persistent network usage ledger.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkUsageResetSchedule {
    #[default]
    Never,
    Daily,
    Weekly,
    Monthly,
    OnBoot,
}

impl NetworkUsageResetSchedule {
    /// All supported reset schedules in display order.
    pub const ALL: &'static [Self] = &[
        Self::Never,
        Self::Daily,
        Self::Weekly,
        Self::Monthly,
        Self::OnBoot,
    ];

    /// Stable machine-readable identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
            Self::OnBoot => "on_boot",
        }
    }

    /// Translation key for UI labels.
    #[must_use]
    pub const fn i18n_key(self) -> &'static str {
        match self {
            Self::Never => "menubar.net.reset_never",
            Self::Daily => "menubar.net.reset_daily",
            Self::Weekly => "menubar.net.reset_weekly",
            Self::Monthly => "menubar.net.reset_monthly",
            Self::OnBoot => "menubar.net.reset_on_boot",
        }
    }

    /// Parses a reset schedule identifier (trimmed, ASCII case-insensitive).
    #[must_use]
    pub fn from_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "never" => Some(Self::Never),
            "daily" => Some(Self::Daily),
            "weekly" => Some(Self::Weekly),
            "monthly" => Some(Self::Monthly),
            "on_boot" => Some(Self::OnBoot),
            _ => None,
        }
    }
}

/// Supported export formats for network usage reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkUsageExportFormat {
    Csv,
    Json,
    Markdown,
}

impl NetworkUsageExportFormat {
    /// All supported export formats in display order.
    pub const ALL: &'static [Self] = &[Self::Csv, Self::Json, Self::Markdown];

    /// Default file extension without a leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Markdown => "md",
        }
    }

    /// Human-readable format label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Csv => "CSV",
            Self::Json => "JSON",
            Self::Markdown => "Markdown",
        }
    }
}

/// Per-day RX/TX byte accumulator keyed by local `YYYY-MM-DD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkUsageDayRecord {
    /// Local calendar date in `YYYY-MM-DD` format.
    pub date: String,
    /// Bytes received on this day.
    pub rx_bytes: u64,
    /// Bytes transmitted on this day.
    pub tx_bytes: u64,
}

/// Read-only usage snapshot emitted to GUI/events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkUsageSnapshot {
    /// UTC timestamp when the ledger was first created.
    pub started_at: DateTime<Utc>,
    /// UTC timestamp of the most recent explicit or scheduled reset.
    pub last_reset_at: DateTime<Utc>,
    /// Cumulative received bytes since `last_reset_at`.
    pub cumulative_rx_bytes: u64,
    /// Cumulative transmitted bytes since `last_reset_at`.
    pub cumulative_tx_bytes: u64,
    /// Received bytes accumulated during the current session (since creation or reset).
    pub session_rx_bytes: u64,
    /// Transmitted bytes accumulated during the current session (since creation or reset).
    pub session_tx_bytes: u64,
    /// Active automatic reset schedule.
    pub reset_schedule: NetworkUsageResetSchedule,
    /// Daily RX/TX history (capped to [`MAX_NETWORK_USAGE_DAYS`] entries).
    pub daily: Vec<NetworkUsageDayRecord>,
}

/// Persistent network usage ledger tracking cumulative, session, and daily RX/TX totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkUsageLedger {
    /// Schema version (`NETWORK_USAGE_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// UTC timestamp when this ledger was created.
    pub started_at: DateTime<Utc>,
    /// UTC timestamp of the most recent reset.
    pub last_reset_at: DateTime<Utc>,
    /// Cumulative received bytes since `last_reset_at`.
    pub cumulative_rx_bytes: u64,
    /// Cumulative transmitted bytes since `last_reset_at`.
    pub cumulative_tx_bytes: u64,
    /// Received bytes accumulated in the current session.
    pub session_rx_bytes: u64,
    /// Transmitted bytes accumulated in the current session.
    pub session_tx_bytes: u64,
    /// Last observed raw OS RX counter value.
    pub last_raw_rx_bytes: u64,
    /// Last observed raw OS TX counter value.
    pub last_raw_tx_bytes: u64,
    /// Last observed system uptime in seconds, used for `OnBoot` resets.
    pub boot_uptime_secs: Option<u64>,
    /// Daily rollup records (`YYYY-MM-DD`), retained up to [`MAX_NETWORK_USAGE_DAYS`].
    #[serde(default)]
    pub daily: Vec<NetworkUsageDayRecord>,
    /// Whether the first OS counter sample has anchored `last_raw_*_bytes`.
    #[serde(default)]
    pub initialized: bool,
}

#[derive(Serialize)]
struct JsonExportReport {
    schema_version: u32,
    exported_at: DateTime<Utc>,
    #[serde(flatten)]
    snapshot: NetworkUsageSnapshot,
}

impl NetworkUsageLedger {
    /// Creates a new uninitialized ledger anchored at `now`.
    #[must_use]
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            schema_version: NETWORK_USAGE_SCHEMA_VERSION,
            started_at: now,
            last_reset_at: now,
            cumulative_rx_bytes: 0,
            cumulative_tx_bytes: 0,
            session_rx_bytes: 0,
            session_tx_bytes: 0,
            last_raw_rx_bytes: 0,
            last_raw_tx_bytes: 0,
            boot_uptime_secs: None,
            daily: Vec::new(),
            initialized: false,
        }
    }

    /// Records a raw cumulative OS interface counter sample.
    ///
    /// On the very first sample (`!initialized`), anchors `last_raw_rx_bytes`/`last_raw_tx_bytes`
    /// without counting pre-existing OS boot bytes as a session delta and returns `false`.
    /// Thereafter returns `true` when totals changed or a scheduled reset occurred.
    pub fn record_sample(
        &mut self,
        raw_rx: u64,
        raw_tx: u64,
        uptime_secs: Option<u64>,
        now: DateTime<Utc>,
        schedule: NetworkUsageResetSchedule,
    ) -> bool {
        if !self.initialized {
            self.last_raw_rx_bytes = raw_rx;
            self.last_raw_tx_bytes = raw_tx;
            self.boot_uptime_secs = uptime_secs;
            self.initialized = true;
            return false;
        }

        let counters_dropped = raw_rx < self.last_raw_rx_bytes || raw_tx < self.last_raw_tx_bytes;
        let uptime_dropped = matches!(
            (self.boot_uptime_secs, uptime_secs),
            (Some(prev), Some(curr)) if curr.saturating_add(REBOOT_UPTIME_DROP_TOLERANCE_SECS) < prev
        );
        let now_local = now.with_timezone(&Local).date_naive();
        let last_reset_local = self.last_reset_at.with_timezone(&Local).date_naive();

        let should_reset = match schedule {
            NetworkUsageResetSchedule::Never => false,
            NetworkUsageResetSchedule::Daily => now_local > last_reset_local,
            NetworkUsageResetSchedule::Weekly => {
                let prev = last_reset_local.iso_week();
                let curr = now_local.iso_week();
                (curr.year(), curr.week()) > (prev.year(), prev.week())
            }
            NetworkUsageResetSchedule::Monthly => {
                (now_local.year(), now_local.month())
                    > (last_reset_local.year(), last_reset_local.month())
            }
            NetworkUsageResetSchedule::OnBoot => match (self.boot_uptime_secs, uptime_secs) {
                (Some(_), Some(_)) => uptime_dropped,
                (None, None) => counters_dropped,
                (Some(_), None) | (None, Some(_)) => false,
            },
        };

        if should_reset {
            self.reset(raw_rx, raw_tx, now);
            if uptime_secs.is_some() {
                self.boot_uptime_secs = uptime_secs;
            }
            return true;
        }

        let delta_rx = if raw_rx < self.last_raw_rx_bytes {
            raw_rx
        } else {
            raw_rx - self.last_raw_rx_bytes
        };
        let delta_tx = if raw_tx < self.last_raw_tx_bytes {
            raw_tx
        } else {
            raw_tx - self.last_raw_tx_bytes
        };

        self.last_raw_rx_bytes = raw_rx;
        self.last_raw_tx_bytes = raw_tx;
        if uptime_secs.is_some() {
            self.boot_uptime_secs = uptime_secs;
        }

        if delta_rx == 0 && delta_tx == 0 {
            return false;
        }

        self.cumulative_rx_bytes = self.cumulative_rx_bytes.saturating_add(delta_rx);
        self.cumulative_tx_bytes = self.cumulative_tx_bytes.saturating_add(delta_tx);
        self.session_rx_bytes = self.session_rx_bytes.saturating_add(delta_rx);
        self.session_tx_bytes = self.session_tx_bytes.saturating_add(delta_tx);

        let date_key = now_local.format("%Y-%m-%d").to_string();
        if let Some(day) = self.daily.iter_mut().find(|d| d.date == date_key) {
            day.rx_bytes = day.rx_bytes.saturating_add(delta_rx);
            day.tx_bytes = day.tx_bytes.saturating_add(delta_tx);
        } else {
            self.daily.push(NetworkUsageDayRecord {
                date: date_key,
                rx_bytes: delta_rx,
                tx_bytes: delta_tx,
            });
            self.trim_daily_records();
        }
        true
    }

    /// Resets cumulative, session, and daily totals and re-anchors raw OS counters.
    pub fn reset(&mut self, raw_rx: u64, raw_tx: u64, now: DateTime<Utc>) {
        self.last_reset_at = now;
        self.cumulative_rx_bytes = 0;
        self.cumulative_tx_bytes = 0;
        self.session_rx_bytes = 0;
        self.session_tx_bytes = 0;
        self.last_raw_rx_bytes = raw_rx;
        self.last_raw_tx_bytes = raw_tx;
        self.daily.clear();
        self.initialized = true;
    }

    /// Builds a read-only [`NetworkUsageSnapshot`] using the provided `schedule`.
    #[must_use]
    pub fn snapshot(&self, schedule: NetworkUsageResetSchedule) -> NetworkUsageSnapshot {
        NetworkUsageSnapshot {
            started_at: self.started_at,
            last_reset_at: self.last_reset_at,
            cumulative_rx_bytes: self.cumulative_rx_bytes,
            cumulative_tx_bytes: self.cumulative_tx_bytes,
            session_rx_bytes: self.session_rx_bytes,
            session_tx_bytes: self.session_tx_bytes,
            reset_schedule: schedule,
            daily: self.daily.clone(),
        }
    }

    /// Formats a usage report as CSV, pretty JSON, or Markdown table.
    #[must_use]
    pub fn export_report(
        &self,
        format: NetworkUsageExportFormat,
        schedule: NetworkUsageResetSchedule,
        now: DateTime<Utc>,
    ) -> String {
        match format {
            NetworkUsageExportFormat::Csv => {
                let mut out = String::from("date,rx_bytes,tx_bytes,total_bytes\n");
                for day in &self.daily {
                    if !is_canonical_date(&day.date) {
                        continue;
                    }
                    let date = sanitize_csv_cell(&day.date);
                    let total = day.rx_bytes.saturating_add(day.tx_bytes);
                    out.push_str(&format!(
                        "{date},{},{},{}\n",
                        day.rx_bytes, day.tx_bytes, total
                    ));
                }
                out
            }
            NetworkUsageExportFormat::Json => {
                let report = JsonExportReport {
                    schema_version: self.schema_version,
                    exported_at: now,
                    snapshot: self.snapshot(schedule),
                };
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
            }
            NetworkUsageExportFormat::Markdown => {
                let cum_total = self
                    .cumulative_rx_bytes
                    .saturating_add(self.cumulative_tx_bytes);
                let session_total = self.session_rx_bytes.saturating_add(self.session_tx_bytes);
                let mut out = String::new();
                out.push_str("# Network Usage Report\n\n");
                out.push_str(&format!("- **Exported at:** {}\n", now.to_rfc3339()));
                out.push_str(&format!(
                    "- **Started at:** {}\n",
                    self.started_at.to_rfc3339()
                ));
                out.push_str(&format!(
                    "- **Last reset at:** {}\n",
                    self.last_reset_at.to_rfc3339()
                ));
                out.push_str(&format!("- **Reset schedule:** `{}`\n", schedule.id()));
                out.push_str(&format!(
                    "- **Cumulative bytes:** RX {} / TX {} / Total {}\n",
                    self.cumulative_rx_bytes, self.cumulative_tx_bytes, cum_total
                ));
                out.push_str(&format!(
                    "- **Session bytes:** RX {} / TX {} / Total {}\n\n",
                    self.session_rx_bytes, self.session_tx_bytes, session_total
                ));
                out.push_str("| Date | RX (bytes) | TX (bytes) | Total (bytes) |\n");
                out.push_str("| :--- | ---: | ---: | ---: |\n");
                for day in &self.daily {
                    if !is_canonical_date(&day.date) {
                        continue;
                    }
                    let date = sanitize_md_cell(&day.date);
                    let total = day.rx_bytes.saturating_add(day.tx_bytes);
                    out.push_str(&format!(
                        "| {date} | {} | {} | {} |\n",
                        day.rx_bytes, day.tx_bytes, total
                    ));
                }
                out
            }
        }
    }

    /// Loads a persisted ledger JSON file if it exists, is a regular non-symlink file, fits
    /// within [`MAX_NETWORK_USAGE_FILE_BYTES`], and parses cleanly with the current schema version.
    #[must_use]
    pub fn load_from_path(path: &Path) -> Option<Self> {
        let meta = fs::symlink_metadata(path).ok()?;
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_file() || meta.len() > MAX_NETWORK_USAGE_FILE_BYTES {
            return None;
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(path).ok()?;
        let mut buf = Vec::new();
        file.take(MAX_NETWORK_USAGE_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .ok()?;
        if buf.len() as u64 > MAX_NETWORK_USAGE_FILE_BYTES {
            return None;
        }
        let mut ledger: Self = serde_json::from_slice(&buf).ok()?;
        if ledger.schema_version != NETWORK_USAGE_SCHEMA_VERSION {
            return None;
        }
        ledger.trim_daily_records();
        Some(ledger)
    }

    /// Persists the ledger atomically by writing and syncing a sibling temporary file and
    /// renaming it into place.
    pub fn save_atomic(&self, path: &Path) -> Result<(), io::Error> {
        let parent = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => {
                fs::create_dir_all(dir)?;
                dir
            }
            _ => Path::new("."),
        };
        let encoded = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        if encoded.len() as u64 > MAX_NETWORK_USAGE_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "network usage ledger exceeds 2 MiB size limit",
            ));
        }

        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("network_usage.json");
        let pid = std::process::id();
        let (mut tmp_file, tmp_path) = {
            let mut created = None;
            let mut last_err = None;
            for attempt in 0..8_u64 {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
                let candidate =
                    parent.join(format!(".{base_name}.{pid}.{nanos}.{seq}.{attempt}.tmp"));
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&candidate)
                {
                    Ok(file) => {
                        created = Some((file, candidate));
                        break;
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        last_err = Some(err);
                    }
                    Err(err) => return Err(err),
                }
            }
            match created {
                Some(pair) => pair,
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::AlreadyExists, "failed to create temp file")
                    }));
                }
            }
        };

        let write_result = (|| -> Result<(), io::Error> {
            tmp_file.write_all(&encoded)?;
            tmp_file.sync_all()?;
            drop(tmp_file);
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if write_result.is_err() {
            drop(fs::remove_file(&tmp_path));
        }
        write_result
    }

    fn trim_daily_records(&mut self) {
        let mut merged: BTreeMap<NaiveDate, (u64, u64)> = BTreeMap::new();
        for entry in self.daily.drain(..) {
            let Ok(date) = NaiveDate::parse_from_str(&entry.date, "%Y-%m-%d") else {
                continue;
            };
            if entry.date.len() != 10 || entry.date != date.format("%Y-%m-%d").to_string() {
                continue;
            }
            let totals = merged.entry(date).or_insert((0, 0));
            totals.0 = totals.0.saturating_add(entry.rx_bytes);
            totals.1 = totals.1.saturating_add(entry.tx_bytes);
        }
        self.daily = merged
            .into_iter()
            .map(|(date, (rx_bytes, tx_bytes))| NetworkUsageDayRecord {
                date: date.format("%Y-%m-%d").to_string(),
                rx_bytes,
                tx_bytes,
            })
            .collect();
        if self.daily.len() > MAX_NETWORK_USAGE_DAYS {
            let excess = self.daily.len() - MAX_NETWORK_USAGE_DAYS;
            self.daily.drain(0..excess);
        }
    }
}

fn is_canonical_date(raw: &str) -> bool {
    raw.len() == 10
        && NaiveDate::parse_from_str(raw, "%Y-%m-%d")
            .ok()
            .is_some_and(|date| date.format("%Y-%m-%d").to_string() == raw)
}

fn sanitize_csv_cell(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    if matches!(
        cleaned.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    ) {
        format!("'{cleaned}")
    } else {
        cleaned
    }
}

fn sanitize_md_cell(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ").replace('|', "\\|")
}

#[cfg(test)]
mod tests {
    use chrono::{Duration as ChronoDuration, TimeZone};

    use super::*;

    fn utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, hh, mm, ss)
            .single()
            .expect("valid UTC timestamp")
    }

    fn local_as_utc(y: i32, m: u32, d: u32, hh: u32, mm: u32, ss: u32) -> DateTime<Utc> {
        Local
            .with_ymd_and_hms(y, m, d, hh, mm, ss)
            .earliest()
            .expect("valid local timestamp")
            .with_timezone(&Utc)
    }

    #[test]
    fn first_sample_anchors_without_counting_boot_bytes_and_tracks_deltas() {
        let t0 = utc(2026, 6, 15, 10, 0, 0);
        let mut ledger = NetworkUsageLedger::new(t0);

        assert!(!ledger.initialized);
        let changed0 = ledger.record_sample(
            1_000_000,
            500_000,
            Some(3600),
            t0,
            NetworkUsageResetSchedule::Never,
        );
        assert!(!changed0);
        assert!(ledger.initialized);
        assert_eq!(ledger.cumulative_rx_bytes, 0);
        assert_eq!(ledger.cumulative_tx_bytes, 0);
        assert_eq!(ledger.session_rx_bytes, 0);
        assert_eq!(ledger.session_tx_bytes, 0);
        assert_eq!(ledger.last_raw_rx_bytes, 1_000_000);
        assert_eq!(ledger.last_raw_tx_bytes, 500_000);
        assert_eq!(ledger.boot_uptime_secs, Some(3600));

        // Identical sample -> no change
        assert!(!ledger.record_sample(
            1_000_000,
            500_000,
            Some(3610),
            t0 + ChronoDuration::seconds(10),
            NetworkUsageResetSchedule::Never,
        ));

        // Positive delta
        assert!(ledger.record_sample(
            1_004_096,
            502_048,
            Some(3620),
            t0 + ChronoDuration::seconds(20),
            NetworkUsageResetSchedule::Never,
        ));
        assert_eq!(ledger.cumulative_rx_bytes, 4_096);
        assert_eq!(ledger.cumulative_tx_bytes, 2_048);
        assert_eq!(ledger.session_rx_bytes, 4_096);
        assert_eq!(ledger.session_tx_bytes, 2_048);
        assert_eq!(ledger.daily.len(), 1);
        let expected_day = t0
            .with_timezone(&Local)
            .date_naive()
            .format("%Y-%m-%d")
            .to_string();
        assert_eq!(ledger.daily[0].date, expected_day);
        assert_eq!(ledger.daily[0].rx_bytes, 4_096);
        assert_eq!(ledger.daily[0].tx_bytes, 2_048);

        // Counter wrap / drop under Never schedule adds new raw counter instead of resetting
        assert!(ledger.record_sample(
            512,
            256,
            Some(3630),
            t0 + ChronoDuration::seconds(30),
            NetworkUsageResetSchedule::Never,
        ));
        assert_eq!(ledger.cumulative_rx_bytes, 4_608);
        assert_eq!(ledger.cumulative_tx_bytes, 2_304);
        assert_eq!(ledger.session_rx_bytes, 4_608);
        assert_eq!(ledger.session_tx_bytes, 2_304);
    }

    #[test]
    fn reset_schedules_cover_never_daily_weekly_monthly_and_on_boot() {
        let base = local_as_utc(2026, 6, 15, 23, 55, 0); // Monday, ISO week 25

        // Never: stays accumulated across month boundary
        let mut never = NetworkUsageLedger::new(base);
        never.record_sample(100, 100, Some(100), base, NetworkUsageResetSchedule::Never);
        never.record_sample(300, 200, Some(200), base, NetworkUsageResetSchedule::Never);
        assert!(never.record_sample(
            500,
            300,
            Some(10),
            local_as_utc(2026, 7, 20, 12, 0, 0),
            NetworkUsageResetSchedule::Never,
        ));
        assert_eq!(never.cumulative_rx_bytes, 400);
        assert_eq!(never.daily.len(), 2);

        // Daily: resets on local date advance and preserves boot_uptime_secs when uptime is None
        let mut daily = NetworkUsageLedger::new(base);
        daily.record_sample(100, 100, Some(100), base, NetworkUsageResetSchedule::Daily);
        daily.record_sample(400, 250, Some(120), base, NetworkUsageResetSchedule::Daily);
        assert_eq!(daily.cumulative_rx_bytes, 300);
        let next_day = local_as_utc(2026, 6, 16, 0, 5, 0);
        assert!(daily.record_sample(600, 300, None, next_day, NetworkUsageResetSchedule::Daily));
        assert_eq!(daily.cumulative_rx_bytes, 0);
        assert_eq!(daily.session_rx_bytes, 0);
        assert!(daily.daily.is_empty());
        assert_eq!(daily.last_reset_at, next_day);
        assert_eq!(daily.boot_uptime_secs, Some(120));

        // Weekly: does NOT reset on Tuesday of same ISO week, DOES reset next Monday
        let mut weekly = NetworkUsageLedger::new(base);
        weekly.record_sample(100, 100, Some(100), base, NetworkUsageResetSchedule::Weekly);
        weekly.record_sample(250, 200, Some(120), base, NetworkUsageResetSchedule::Weekly);
        assert!(weekly.record_sample(
            350,
            250,
            Some(200),
            local_as_utc(2026, 6, 16, 12, 0, 0),
            NetworkUsageResetSchedule::Weekly,
        ));
        assert_eq!(weekly.cumulative_rx_bytes, 250);
        assert!(weekly.record_sample(
            400,
            300,
            Some(300),
            local_as_utc(2026, 6, 22, 0, 1, 0),
            NetworkUsageResetSchedule::Weekly,
        ));
        assert_eq!(weekly.cumulative_rx_bytes, 0);
        assert!(weekly.daily.is_empty());

        // Monthly: does NOT reset within June, DOES reset on July 1
        let mut monthly = NetworkUsageLedger::new(base);
        monthly.record_sample(
            100,
            100,
            Some(100),
            base,
            NetworkUsageResetSchedule::Monthly,
        );
        monthly.record_sample(
            500,
            400,
            Some(200),
            base,
            NetworkUsageResetSchedule::Monthly,
        );
        assert!(monthly.record_sample(
            600,
            450,
            Some(300),
            local_as_utc(2026, 6, 30, 23, 59, 0),
            NetworkUsageResetSchedule::Monthly,
        ));
        assert_eq!(monthly.cumulative_rx_bytes, 500);
        assert!(monthly.record_sample(
            700,
            500,
            Some(400),
            local_as_utc(2026, 7, 1, 0, 0, 1),
            NetworkUsageResetSchedule::Monthly,
        ));
        assert_eq!(monthly.cumulative_rx_bytes, 0);

        // OnBoot: ignores tiny <=5s uptime jitter, resets on >5s uptime drop; when uptime is known
        // and strictly rising, a counter drop (e.g. Wi-Fi toggle) must NOT wipe totals.
        let mut on_boot = NetworkUsageLedger::new(base);
        on_boot.record_sample(
            1000,
            500,
            Some(600),
            base,
            NetworkUsageResetSchedule::OnBoot,
        );
        on_boot.record_sample(
            1500,
            800,
            Some(596),
            base,
            NetworkUsageResetSchedule::OnBoot,
        );
        assert_eq!(on_boot.cumulative_rx_bytes, 500);
        // Uptime drop > 5s triggers reset
        assert!(on_boot.record_sample(
            2000,
            900,
            Some(120),
            base + ChronoDuration::seconds(30),
            NetworkUsageResetSchedule::OnBoot,
        ));
        assert_eq!(on_boot.cumulative_rx_bytes, 0);
        assert_eq!(on_boot.boot_uptime_secs, Some(120));

        // When uptime is known and strictly rising (100 -> 120), a counter drop (e.g. Wi-Fi
        // off/on) must NOT wipe cumulative/session/daily totals.
        let mut on_boot_rising = NetworkUsageLedger::new(base);
        on_boot_rising.record_sample(
            1000,
            500,
            Some(100),
            base,
            NetworkUsageResetSchedule::OnBoot,
        );
        on_boot_rising.record_sample(
            1500,
            800,
            Some(110),
            base + ChronoDuration::seconds(10),
            NetworkUsageResetSchedule::OnBoot,
        );
        assert_eq!(on_boot_rising.cumulative_rx_bytes, 500);
        assert_eq!(on_boot_rising.session_rx_bytes, 500);
        assert_eq!(on_boot_rising.daily.len(), 1);
        assert!(on_boot_rising.record_sample(
            200,
            50,
            Some(120),
            base + ChronoDuration::seconds(20),
            NetworkUsageResetSchedule::OnBoot,
        ));
        assert_eq!(on_boot_rising.cumulative_rx_bytes, 700);
        assert_eq!(on_boot_rising.cumulative_tx_bytes, 350);
        assert_eq!(on_boot_rising.session_rx_bytes, 700);
        assert_eq!(on_boot_rising.daily.len(), 1);
        assert_eq!(on_boot_rising.daily[0].rx_bytes, 700);
        assert_eq!(on_boot_rising.last_raw_rx_bytes, 200);
        assert_eq!(on_boot_rising.boot_uptime_secs, Some(120));

        // Transient uptime lookup failure (Some -> None) with a counter drop must NOT wipe totals
        // and must preserve the previous boot_uptime_secs anchor.
        assert!(on_boot_rising.record_sample(
            50,
            10,
            None,
            base + ChronoDuration::seconds(25),
            NetworkUsageResetSchedule::OnBoot,
        ));
        assert_eq!(on_boot_rising.cumulative_rx_bytes, 750);
        assert_eq!(on_boot_rising.cumulative_tx_bytes, 360);
        assert_eq!(on_boot_rising.session_rx_bytes, 750);
        assert_eq!(on_boot_rising.daily.len(), 1);
        assert_eq!(on_boot_rising.boot_uptime_secs, Some(120));

        // When uptime is unavailable (None), counter drop still triggers OnBoot reset.
        let mut on_boot_no_uptime = NetworkUsageLedger::new(base);
        on_boot_no_uptime.record_sample(1000, 500, None, base, NetworkUsageResetSchedule::OnBoot);
        on_boot_no_uptime.record_sample(
            1500,
            800,
            None,
            base + ChronoDuration::seconds(10),
            NetworkUsageResetSchedule::OnBoot,
        );
        assert!(on_boot_no_uptime.record_sample(
            100,
            50,
            None,
            base + ChronoDuration::seconds(20),
            NetworkUsageResetSchedule::OnBoot,
        ));
        assert_eq!(on_boot_no_uptime.cumulative_rx_bytes, 0);
        assert_eq!(on_boot_no_uptime.last_raw_rx_bytes, 100);
    }

    #[test]
    fn daily_history_caps_at_90_days() {
        let start = utc(2026, 1, 1, 12, 0, 0);
        let mut ledger = NetworkUsageLedger::new(start);
        ledger.record_sample(0, 0, None, start, NetworkUsageResetSchedule::Never);

        for day in 0..105_i64 {
            let ts = start + ChronoDuration::days(day);
            let raw = (day as u64 + 1) * 100;
            ledger.record_sample(raw, raw / 2, None, ts, NetworkUsageResetSchedule::Never);
        }

        assert_eq!(ledger.daily.len(), MAX_NETWORK_USAGE_DAYS);
        assert_eq!(
            ledger.daily.first().map(|d| d.date.as_str()),
            Some(
                (start + ChronoDuration::days(15))
                    .with_timezone(&Local)
                    .date_naive()
                    .format("%Y-%m-%d")
                    .to_string()
                    .as_str()
            )
        );
        assert_eq!(
            ledger.daily.last().map(|d| d.date.as_str()),
            Some(
                (start + ChronoDuration::days(104))
                    .with_timezone(&Local)
                    .date_naive()
                    .format("%Y-%m-%d")
                    .to_string()
                    .as_str()
            )
        );
    }

    #[test]
    fn exports_csv_json_and_markdown_cleanly() {
        let t0 = utc(2026, 6, 15, 8, 0, 0);
        let mut ledger = NetworkUsageLedger::new(t0);
        ledger.record_sample(10, 20, Some(60), t0, NetworkUsageResetSchedule::Daily);
        ledger.record_sample(1010, 520, Some(70), t0, NetworkUsageResetSchedule::Daily);

        let expected_date = t0
            .with_timezone(&Local)
            .date_naive()
            .format("%Y-%m-%d")
            .to_string();

        let csv = ledger.export_report(
            NetworkUsageExportFormat::Csv,
            NetworkUsageResetSchedule::Daily,
            t0,
        );
        assert_eq!(
            csv,
            format!("date,rx_bytes,tx_bytes,total_bytes\n{expected_date},1000,500,1500\n")
        );

        let json_str = ledger.export_report(
            NetworkUsageExportFormat::Json,
            NetworkUsageResetSchedule::Daily,
            t0,
        );
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert_eq!(parsed["schema_version"], NETWORK_USAGE_SCHEMA_VERSION);
        assert_eq!(parsed["reset_schedule"], "daily");
        assert_eq!(parsed["cumulative_rx_bytes"], 1000);
        assert_eq!(parsed["cumulative_tx_bytes"], 500);
        assert_eq!(parsed["daily"][0]["date"], expected_date);

        let md = ledger.export_report(
            NetworkUsageExportFormat::Markdown,
            NetworkUsageResetSchedule::Daily,
            t0,
        );
        assert!(md.contains("# Network Usage Report"));
        assert!(md.contains("| Date | RX (bytes) | TX (bytes) | Total (bytes) |"));
        assert!(md.contains(&format!("| {expected_date} | 1000 | 500 | 1500 |")));

        // Crafted non-date / formula / Markdown-breaking entries must not be emitted
        ledger.daily.push(NetworkUsageDayRecord {
            date: "=CMD|'/C calc'!A0\n|evil|".to_string(),
            rx_bytes: 1,
            tx_bytes: 2,
        });
        let safe_csv = ledger.export_report(
            NetworkUsageExportFormat::Csv,
            NetworkUsageResetSchedule::Daily,
            t0,
        );
        assert!(!safe_csv.contains("=CMD"));
        let safe_md = ledger.export_report(
            NetworkUsageExportFormat::Markdown,
            NetworkUsageResetSchedule::Daily,
            t0,
        );
        assert!(!safe_md.contains("=CMD"));
        assert!(!safe_md.contains("|evil|"));
    }

    #[test]
    fn atomic_save_load_roundtrip_and_corrupt_or_oversized_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ledger_path = dir.path().join("nested").join("network_usage.json");
        assert!(NetworkUsageLedger::load_from_path(&ledger_path).is_none());

        let t0 = utc(2026, 6, 15, 9, 30, 0);
        let mut ledger = NetworkUsageLedger::new(t0);
        ledger.record_sample(100, 50, Some(300), t0, NetworkUsageResetSchedule::Weekly);
        ledger.record_sample(2100, 1050, Some(360), t0, NetworkUsageResetSchedule::Weekly);
        ledger.save_atomic(&ledger_path).expect("save atomic");

        let loaded = NetworkUsageLedger::load_from_path(&ledger_path).expect("load ledger");
        assert_eq!(loaded, ledger);

        // Corrupt JSON falls back cleanly
        fs::write(&ledger_path, "{not-valid-json").expect("corrupt write");
        assert!(NetworkUsageLedger::load_from_path(&ledger_path).is_none());

        // Wrong schema version falls back cleanly
        let bad_schema = serde_json::json!({
            "schema_version": 99,
            "started_at": t0.to_rfc3339(),
            "last_reset_at": t0.to_rfc3339(),
            "cumulative_rx_bytes": 1,
            "cumulative_tx_bytes": 1,
            "session_rx_bytes": 1,
            "session_tx_bytes": 1,
            "last_raw_rx_bytes": 1,
            "last_raw_tx_bytes": 1,
            "boot_uptime_secs": null
        });
        fs::write(
            &ledger_path,
            serde_json::to_string(&bad_schema).expect("serialize bad schema"),
        )
        .expect("write bad schema");
        assert!(NetworkUsageLedger::load_from_path(&ledger_path).is_none());

        // Oversized (> 2 MiB) falls back cleanly
        let oversized = vec![b' '; (MAX_NETWORK_USAGE_FILE_BYTES + 1) as usize];
        fs::write(&ledger_path, oversized).expect("write oversized");
        assert!(NetworkUsageLedger::load_from_path(&ledger_path).is_none());

        // Duplicate dates merge and invalid dates are dropped on load
        let crafted = serde_json::json!({
            "schema_version": NETWORK_USAGE_SCHEMA_VERSION,
            "started_at": t0.to_rfc3339(),
            "last_reset_at": t0.to_rfc3339(),
            "cumulative_rx_bytes": 500,
            "cumulative_tx_bytes": 250,
            "session_rx_bytes": 500,
            "session_tx_bytes": 250,
            "last_raw_rx_bytes": 500,
            "last_raw_tx_bytes": 250,
            "boot_uptime_secs": 100,
            "initialized": true,
            "daily": [
                { "date": "2026-06-15", "rx_bytes": 100, "tx_bytes": 50 },
                { "date": "=SUM(1,2)", "rx_bytes": 999, "tx_bytes": 999 },
                { "date": "2026-06-15", "rx_bytes": 400, "tx_bytes": 200 },
                { "date": "2026-6-1", "rx_bytes": 1, "tx_bytes": 1 }
            ]
        });
        fs::write(
            &ledger_path,
            serde_json::to_string(&crafted).expect("serialize crafted"),
        )
        .expect("write crafted");
        let sanitized = NetworkUsageLedger::load_from_path(&ledger_path).expect("load sanitized");
        assert_eq!(sanitized.daily.len(), 1);
        assert_eq!(sanitized.daily[0].date, "2026-06-15");
        assert_eq!(sanitized.daily[0].rx_bytes, 500);
        assert_eq!(sanitized.daily[0].tx_bytes, 250);

        // Symlink paths are rejected
        #[cfg(unix)]
        {
            let link_path = dir.path().join("nested").join("network_usage_link.json");
            std::os::unix::fs::symlink(&ledger_path, &link_path).expect("symlink");
            assert!(NetworkUsageLedger::load_from_path(&link_path).is_none());
        }
    }

    #[test]
    fn enum_helpers_and_windows_style_path_json_safety() {
        for sched in NetworkUsageResetSchedule::ALL {
            assert_eq!(NetworkUsageResetSchedule::from_id(sched.id()), Some(*sched));
            assert_eq!(
                NetworkUsageResetSchedule::from_id(&sched.id().to_ascii_uppercase()),
                Some(*sched)
            );
            assert!(sched.i18n_key().starts_with("menubar.net.reset_"));
        }
        assert_eq!(
            NetworkUsageResetSchedule::Never.i18n_key(),
            "menubar.net.reset_never"
        );
        assert_eq!(
            NetworkUsageResetSchedule::Daily.i18n_key(),
            "menubar.net.reset_daily"
        );
        assert_eq!(
            NetworkUsageResetSchedule::Weekly.i18n_key(),
            "menubar.net.reset_weekly"
        );
        assert_eq!(
            NetworkUsageResetSchedule::Monthly.i18n_key(),
            "menubar.net.reset_monthly"
        );
        assert_eq!(
            NetworkUsageResetSchedule::OnBoot.i18n_key(),
            "menubar.net.reset_on_boot"
        );
        assert_eq!(NetworkUsageResetSchedule::from_id("unknown"), None);

        assert_eq!(NetworkUsageExportFormat::ALL.len(), 3);
        assert_eq!(NetworkUsageExportFormat::Csv.extension(), "csv");
        assert_eq!(NetworkUsageExportFormat::Json.extension(), "json");
        assert_eq!(NetworkUsageExportFormat::Markdown.extension(), "md");
        assert_eq!(NetworkUsageExportFormat::Csv.label(), "CSV");
        assert_eq!(NetworkUsageExportFormat::Json.label(), "JSON");
        assert_eq!(NetworkUsageExportFormat::Markdown.label(), "Markdown");

        // Verify serde serialization round-trips safely alongside Windows-style paths
        let payload = serde_json::json!({
            "ledger_path": "C:\\Users\\alice\\AppData\\Local\\broomie\\network_usage.json",
            "posix_path": "/home/alice/.local/share/broomie/network_usage.json",
            "schedule": NetworkUsageResetSchedule::OnBoot,
            "format": NetworkUsageExportFormat::Markdown
        });
        let raw = serde_json::to_string(&payload).expect("serialize");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("deserialize");
        assert_eq!(parsed["schedule"], "on_boot");
        assert_eq!(parsed["format"], "markdown");
        assert_eq!(
            parsed["ledger_path"],
            "C:\\Users\\alice\\AppData\\Local\\broomie\\network_usage.json"
        );
        assert_eq!(
            parsed["posix_path"],
            "/home/alice/.local/share/broomie/network_usage.json"
        );
    }
}
