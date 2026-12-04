use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;

/// Daily aggregated space reclaimed from `audit_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyReclaimedBucket {
    /// UTC calendar date in `YYYY-MM-DD` format.
    pub date: String,
    /// Total bytes reclaimed on `date`.
    pub bytes: u64,
    /// Number of non-dry-run cleaned items on `date`.
    pub item_count: u64,
}

/// Per-cleaner aggregated space reclaimed from `audit_logs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanerReclaimedBucket {
    /// Cleaner or rule identifier.
    pub cleaner_id: String,
    /// Total bytes reclaimed by `cleaner_id`.
    pub bytes: u64,
    /// Number of non-dry-run cleaned items by `cleaner_id`.
    pub item_count: u64,
}

/// Aggregated space-reclaimed analytics over a trailing day window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceReclaimedAnalytics {
    /// Requested lookback window in days.
    pub days: i64,
    /// Total bytes reclaimed in the window.
    pub total_bytes: u64,
    /// Total cleaned items in the window.
    pub total_items: u64,
    /// Per-day breakdown sorted chronologically ascending by `date`.
    pub daily: Vec<DailyReclaimedBucket>,
    /// Per-cleaner breakdown sorted by `bytes` descending, then `item_count` descending.
    pub by_cleaner: Vec<CleanerReclaimedBucket>,
}

pub(crate) fn query_reclaimed_space_analytics(
    conn: &Connection,
    days: i64,
) -> Result<SpaceReclaimedAnalytics, StorageError> {
    if days <= 0 {
        return Ok(SpaceReclaimedAnalytics {
            days,
            ..SpaceReclaimedAnalytics::default()
        });
    }

    let cutoff_ms = Duration::try_days(days)
        .and_then(|dur| Utc::now().checked_sub_signed(dur))
        .map_or(i64::MIN, |dt| dt.timestamp_millis());

    let mut stmt = match conn.prepare_cached(
        "SELECT timestamp_ms, cleaner_id, size_bytes
         FROM audit_logs
         WHERE timestamp_ms >= ?1
           AND outcome IN ('Trashed', 'Deleted', 'Shredded')
           AND deletion_mode != 'DryRun'",
    ) {
        Ok(stmt) => stmt,
        Err(err) if is_missing_table_error(&err) => {
            return Ok(SpaceReclaimedAnalytics {
                days,
                ..SpaceReclaimedAnalytics::default()
            });
        }
        Err(err) => return Err(StorageError::Sqlite(err)),
    };

    let rows = stmt.query_map(params![cutoff_ms], |row| {
        let ts_ms: i64 = row.get(0)?;
        let cleaner_id: String = row.get(1)?;
        let size_i64: i64 = row.get(2)?;
        Ok((ts_ms, cleaner_id, u64::try_from(size_i64).unwrap_or(0)))
    })?;

    let mut total_bytes = 0_u64;
    let mut total_items = 0_u64;
    let mut daily_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut cleaner_map: HashMap<String, (u64, u64)> = HashMap::new();

    for row in rows {
        let (ts_ms, cleaner_id, size_bytes) = row?;
        total_bytes = total_bytes.saturating_add(size_bytes);
        total_items = total_items.saturating_add(1);

        let date_str = DateTime::from_timestamp_millis(ts_ms)
            .unwrap_or(DateTime::UNIX_EPOCH)
            .format("%Y-%m-%d")
            .to_string();
        let daily_entry = daily_map.entry(date_str).or_insert((0, 0));
        daily_entry.0 = daily_entry.0.saturating_add(size_bytes);
        daily_entry.1 = daily_entry.1.saturating_add(1);

        let cleaner_entry = cleaner_map.entry(cleaner_id).or_insert((0, 0));
        cleaner_entry.0 = cleaner_entry.0.saturating_add(size_bytes);
        cleaner_entry.1 = cleaner_entry.1.saturating_add(1);
    }

    let daily = daily_map
        .into_iter()
        .map(|(date, (bytes, item_count))| DailyReclaimedBucket {
            date,
            bytes,
            item_count,
        })
        .collect();

    let mut by_cleaner: Vec<CleanerReclaimedBucket> = cleaner_map
        .into_iter()
        .map(|(cleaner_id, (bytes, item_count))| CleanerReclaimedBucket {
            cleaner_id,
            bytes,
            item_count,
        })
        .collect();
    by_cleaner.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.item_count.cmp(&a.item_count))
            .then_with(|| a.cleaner_id.cmp(&b.cleaner_id))
    });

    Ok(SpaceReclaimedAnalytics {
        days,
        total_bytes,
        total_items,
        daily,
        by_cleaner,
    })
}
