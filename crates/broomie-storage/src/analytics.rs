use chrono::{Duration, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::is_missing_table_error;
use crate::snapshots::value_ref_to_u64;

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

    let _snapshot_tx = DeferredReadTx::begin(conn)?;

    let mut daily_stmt = match conn.prepare_cached(
        "SELECT strftime('%Y-%m-%d', timestamp_ms / 1000, 'unixepoch') AS day,
                TOTAL(CASE WHEN size_bytes > 0 THEN size_bytes ELSE 0 END) AS total_bytes,
                COUNT(*) AS item_count
         FROM audit_logs
         WHERE timestamp_ms >= ?1
           AND outcome IN ('Trashed', 'Deleted', 'Shredded')
           AND deletion_mode != 'DryRun'
         GROUP BY day
         ORDER BY day ASC",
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

    let daily_rows = daily_stmt.query_map(params![cutoff_ms], |row| {
        let date: Option<String> = row.get(0)?;
        let bytes = value_ref_to_u64(row.get_ref(1)?, 1, "total_bytes")?;
        let count_i64: i64 = row.get(2)?;
        Ok(DailyReclaimedBucket {
            date: date.unwrap_or_else(|| "1970-01-01".to_string()),
            bytes,
            item_count: u64::try_from(count_i64).unwrap_or(0),
        })
    })?;

    let mut total_bytes = 0_u64;
    let mut total_items = 0_u64;
    let mut daily = Vec::new();
    for row in daily_rows {
        let bucket = row?;
        total_bytes = total_bytes.saturating_add(bucket.bytes);
        total_items = total_items.saturating_add(bucket.item_count);
        daily.push(bucket);
    }

    let mut cleaner_stmt = match conn.prepare_cached(
        "SELECT cleaner_id,
                TOTAL(CASE WHEN size_bytes > 0 THEN size_bytes ELSE 0 END) AS total_bytes,
                COUNT(*) AS item_count
         FROM audit_logs
         WHERE timestamp_ms >= ?1
           AND outcome IN ('Trashed', 'Deleted', 'Shredded')
           AND deletion_mode != 'DryRun'
         GROUP BY cleaner_id
         ORDER BY total_bytes DESC, item_count DESC, cleaner_id ASC",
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

    let cleaner_rows = cleaner_stmt.query_map(params![cutoff_ms], |row| {
        let cleaner_id: String = row.get(0)?;
        let bytes = value_ref_to_u64(row.get_ref(1)?, 1, "total_bytes")?;
        let count_i64: i64 = row.get(2)?;
        Ok(CleanerReclaimedBucket {
            cleaner_id,
            bytes,
            item_count: u64::try_from(count_i64).unwrap_or(0),
        })
    })?;

    let mut by_cleaner = Vec::new();
    for row in cleaner_rows {
        by_cleaner.push(row?);
    }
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

struct DeferredReadTx<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> DeferredReadTx<'a> {
    fn begin(conn: &'a Connection) -> Result<Self, StorageError> {
        conn.execute_batch("BEGIN DEFERRED")?;
        Ok(Self { conn, active: true })
    }
}

impl Drop for DeferredReadTx<'_> {
    fn drop(&mut self) {
        if self.active {
            self.conn.execute_batch("ROLLBACK").ok();
            self.active = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analytics_uses_total_without_i64_sum_overflow() {
        let conn = Connection::open_in_memory().expect("open in-memory");
        conn.execute_batch(
            "CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                cleaner_id TEXT NOT NULL,
                path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                deletion_mode TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                outcome TEXT NOT NULL,
                error_msg TEXT
            );",
        )
        .expect("create audit_logs");

        let now_ms = Utc::now().timestamp_millis();
        let half_over = (i64::MAX / 2) + 4_096;
        for idx in 0..2 {
            conn.execute(
                "INSERT INTO audit_logs (
                    session_id, timestamp_ms, cleaner_id, path, size_bytes,
                    deletion_mode, risk_level, outcome, error_msg
                 ) VALUES (?1, ?2, 'cache.big', '/tmp/big', ?3, 'Delete', 'Safe', 'Deleted', NULL)",
                params![format!("s-{idx}"), now_ms, half_over],
            )
            .expect("insert large size row");
        }

        let res = query_reclaimed_space_analytics(&conn, 7).expect("TOTAL must avoid i64 overflow");
        assert_eq!(res.total_items, 2);
        assert!(res.total_bytes > i64::MAX as u64);
        assert_eq!(res.by_cleaner.len(), 1);
        assert!(res.by_cleaner[0].bytes > i64::MAX as u64);
    }
}
